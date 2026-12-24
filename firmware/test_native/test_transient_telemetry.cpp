#include "test_support.h"

#include <string.h>
#include <atomic>
#include <mutex>
#include <thread>

#include "rangelink_production/ranging_authorization.h"
#include "rangelink_production/transient_telemetry.h"
#include "rangelink_production/uwb_emergency_stop.h"
#include "rangelink_production/uwb_event_mailbox.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

bool allBytesZero(const void *value, size_t length) {
    const uint8_t *bytes = static_cast<const uint8_t *>(value);
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

struct FailingGlobalTerminator final : public RangingAuthorizationTerminator {
    UwbEmergencyStopLatch &emergency;
    size_t calls;
    uint8_t visited[4];

    explicit FailingGlobalTerminator(UwbEmergencyStopLatch &latch)
        : emergency(latch), calls(0), visited{} {}

    bool stopAndZeroizeRecord(uint8_t record_index) override {
        if (calls < sizeof(visited)) visited[calls] = record_index;
        ++calls;
        if (record_index == 1U) {
            emergency.request();
            return false;
        }
        return !emergency.latched();
    }
};

} // namespace

bool testRawSamplesShareReceiverBudget() {
    RL_CHECK_EQ(kRawSampleStreamIntervalMs, 240U);
    uint64_t last_sent = 240;
    RL_CHECK(!rawSampleCadenceDue(last_sent, 239, kRawSampleStreamIntervalMs));
    RL_CHECK(!rawSampleCadenceDue(last_sent, 479, kRawSampleStreamIntervalMs));
    RL_CHECK(rawSampleCadenceDue(last_sent, 480, kRawSampleStreamIntervalMs));
    // A delayed owner sends one current flush, not every elapsed tick.
    last_sent = 2000;
    RL_CHECK(!rawSampleCadenceDue(last_sent, 2001, kRawSampleStreamIntervalMs));
    RL_CHECK(rawSampleCadenceDue(last_sent, 2240, kRawSampleStreamIntervalMs));

    UwbEventMailbox<2> mailbox;
    ProductionUwbEvent started = {};
    started.type = ProductionUwbEventType::SessionStarted;
    started.start_generation = 1;
    RL_CHECK(mailbox.publish(started) == UwbEventPublish::Queued);
    ProductionUwbEvent sample = {};
    sample.type = ProductionUwbEventType::RangingSample;
    sample.valid = true;
    for (int32_t index = 0; index < 100; ++index) {
        sample.distance_mm = index;
        (void)mailbox.publish(sample);
    }
    sample.record_index = 1;
    sample.distance_mm = 777;
    RL_CHECK(mailbox.publish(sample) == UwbEventPublish::Queued);
    sample.valid = false;
    sample.distance_mm = 0;
    RL_CHECK(mailbox.publish(sample) == UwbEventPublish::Ignored);
    ProductionUwbEvent out = {};
    RL_CHECK(mailbox.take(out));
    RL_CHECK(out.type == ProductionUwbEventType::SessionStarted);
    RL_CHECK(mailbox.take(out));
    RL_CHECK_EQ(out.record_index, 0U);
    RL_CHECK_EQ(out.distance_mm, 99);
    // Publication after copy/clear belongs to the next take; it cannot be
    // cleared later by a completion callback for the previously taken value.
    sample.valid = true;
    sample.record_index = 0;
    sample.distance_mm = 100;
    (void)mailbox.publish(sample);
    RL_CHECK(mailbox.take(out));
    RL_CHECK_EQ(out.record_index, 1U);
    RL_CHECK_EQ(out.distance_mm, 777);
    RL_CHECK(mailbox.take(out));
    RL_CHECK_EQ(out.distance_mm, 100);
    RL_CHECK(!mailbox.take(out));
    RL_CHECK(allBytesZero(&out, sizeof(out)));
    RL_CHECK_EQ(mailbox.samples_replaced, 99U);
    RL_CHECK_EQ(mailbox.state_high_water, 1U);
    for (uint64_t index = 0; index < 4; ++index) {
        started.start_generation = index + 1;
        RL_CHECK(mailbox.publish(started) == UwbEventPublish::Queued);
    }
    RL_CHECK(mailbox.publish(started) == UwbEventPublish::StateOverflow);
    RL_CHECK_EQ(mailbox.state_overflows, 1U);
    for (uint64_t index = 0; index < 4; ++index) {
        RL_CHECK(mailbox.take(out));
        RL_CHECK_EQ(out.start_generation, index + 1);
    }
    (void)mailbox.publish(sample);
    (void)mailbox.publish(started);
    mailbox.clear();
    RL_CHECK(!mailbox.take(out));
    RL_CHECK(allBytesZero(&out, sizeof(out)));
    // The target uses one event_mux around publish and the entire take. Run
    // that same ownership boundary with simultaneous host producers/consumer.
    std::mutex event_mutex;
    std::atomic<unsigned> completed{0};
    std::atomic<bool> coherent{true};
    constexpr uint64_t publications = 20000;
    uint64_t observed[2] = {};
    auto producer = [&](uint8_t record) {
        for (uint64_t seq = 1; seq <= publications; ++seq) {
            ProductionUwbEvent value = {};
            value.type = ProductionUwbEventType::RangingSample;
            value.valid = true;
            value.record_index = record;
            value.start_generation = seq;
            value.observed_monotonic_ms = seq * 3;
            value.observed_epoch_ms = seq * 7;
            value.distance_mm = static_cast<int32_t>(seq);
            std::lock_guard<std::mutex> lock(event_mutex);
            (void)mailbox.publish(value);
        }
        completed.fetch_add(1);
    };
    std::thread first(producer, 0);
    std::thread second(producer, 1);
    while (true) {
        ProductionUwbEvent value = {};
        bool available;
        {
            std::lock_guard<std::mutex> lock(event_mutex);
            available = mailbox.take(value);
            if (!available && completed.load() == 2) break;
        }
        if (!available) { std::this_thread::yield(); continue; }
        const uint64_t seq = value.start_generation;
        const uint8_t record = value.record_index;
        if (seq <= observed[record] || value.observed_monotonic_ms != seq * 3 ||
            value.observed_epoch_ms != seq * 7 || value.distance_mm != static_cast<int32_t>(seq)) {
            coherent.store(false);
        }
        observed[record] = seq;
    }
    first.join();
    second.join();
    RL_CHECK(coherent.load());
    RL_CHECK_EQ(observed[0], publications);
    RL_CHECK_EQ(observed[1], publications);
    return true;
}

bool testDistanceTelemetryRequiresMeasurement() {
    ProductionUwbEvent event = {};
    event.valid = true;
    event.type = ProductionUwbEventType::SessionStarted;
    RL_CHECK(!productionUwbDistanceMeasurementValid(event));
    event.type = ProductionUwbEventType::SessionFault;
    RL_CHECK(!productionUwbDistanceMeasurementValid(event));
    event.type = ProductionUwbEventType::RangingSample;
    RL_CHECK(productionUwbDistanceMeasurementValid(event)); // measured zero
    event.distance_mm = -1000;
    RL_CHECK(productionUwbDistanceMeasurementValid(event));
    event.distance_mm = 99000;
    RL_CHECK(productionUwbDistanceMeasurementValid(event));
    event.distance_mm = 99001;
    RL_CHECK(!productionUwbDistanceMeasurementValid(event));
    event.distance_mm = -1001;
    RL_CHECK(!productionUwbDistanceMeasurementValid(event));
    event.distance_mm = 2401;
    event.valid = false;
    RL_CHECK(!productionUwbDistanceMeasurementValid(event));
    return true;
}

bool testTransientUwbTelemetrySecureDiscard() {
    constexpr uint64_t epoch = UINT64_C(1700000000000);
    RL_CHECK_EQ(uwbEpochAtCapture(900, epoch, 900), epoch);
    RL_CHECK_EQ(uwbEpochAtCapture(900, epoch, 8400), epoch + 7500);
    RL_CHECK_EQ(uwbEpochAtCapture(900, 0, 8400), 0U);
    RL_CHECK_EQ(uwbEpochAtCapture(900, epoch, 899), 0U);
    RL_CHECK_EQ(uwbEpochAtCapture(900, UINT64_MAX - 3, 904), 0U);
    RL_CHECK(!productionUwbStartDeadlineValid(epoch + 1000, uwbEpochAtCapture(900, epoch, 8400)));
    RL_CHECK(!productionUwbStartDeadlineValid(0, 0));
    RL_CHECK(!productionUwbStartDeadlineValid(UINT64_C(1700000001000), 0));
    RL_CHECK(productionUwbStartDeadlineValid(0, UINT64_C(1700000002000)));
    RL_CHECK(productionUwbStartDeadlineValid(
        UINT64_C(1700000003000), UINT64_C(1700000002000)));
    RL_CHECK(!productionUwbStartDeadlineValid(
        UINT64_C(1700000001000), UINT64_C(1700000002000)));

    ProductionUwbEvent latest_samples[2] = {};
    latest_samples[0].type = ProductionUwbEventType::RangingSample;
    latest_samples[0].device_id = fixedValue<DeviceId>(41);
    latest_samples[0].registration_id = fixedValue<FixedBytes<16>>(53);
    latest_samples[0].observed_epoch_ms = UINT64_C(1700000000000);
    latest_samples[0].distance_mm = 987;
    latest_samples[0].valid = true;
    bool sample_pending[2] = {true, false};
    uint8_t next_sample_index = 1;
    secureDiscardTransientUwbTelemetry(latest_samples, sample_pending, next_sample_index);
    RL_CHECK(allBytesZero(latest_samples, sizeof(latest_samples)));
    RL_CHECK(allBytesZero(sample_pending, sizeof(sample_pending)));
    RL_CHECK_EQ(next_sample_index, 0U);
    RL_CHECK(!sample_pending[0]);

    // Model a radio task that already entered an iteration before another core
    // times out the barrier. Every subsequent reset-release/RX/TX decision uses
    // the same production latch predicate and must remain blocked until the
    // explicit post-task reinitialization owner clears it.
    UwbEmergencyStopLatch emergency;
    RL_CHECK(productionUwbHardwareActionAllowed(emergency, true));
    const bool iteration_was_in_flight =
        productionUwbHardwareActionAllowed(emergency, true);
    emergency.request();
    RL_CHECK(iteration_was_in_flight);
    bool reset_low = true;
    size_t reset_release_calls = 0;
    size_t start_rx_calls = 0;
    size_t start_tx_calls = 0;
    if (productionUwbHardwareActionAllowed(emergency, true)) {
        reset_low = false;
        ++reset_release_calls;
    }
    if (productionUwbHardwareActionAllowed(emergency, true)) ++start_rx_calls;
    if (productionUwbHardwareActionAllowed(emergency, true)) ++start_tx_calls;
    RL_CHECK(reset_low);
    RL_CHECK_EQ(reset_release_calls, 0U);
    RL_CHECK_EQ(start_rx_calls, 0U);
    RL_CHECK_EQ(start_tx_calls, 0U);

    // A global trust-loss stop cannot short-circuit after a wedged owner. All
    // desired slots are visited for RAM zeroization and the emergency latch
    // remains authoritative for an already in-flight stale task.
    UwbEmergencyStopLatch global_emergency;
    FailingGlobalTerminator terminator(global_emergency);
    RL_CHECK(!stopAndZeroizeAllRangingRecords(terminator, 4));
    RL_CHECK_EQ(terminator.calls, 4U);
    for (size_t index = 0; index < sizeof(terminator.visited); ++index) {
        RL_CHECK_EQ(terminator.visited[index], index);
    }
    RL_CHECK(global_emergency.latched());
    RL_CHECK(!productionUwbHardwareActionAllowed(global_emergency, true));

    emergency.clearForReinitialization();
    RL_CHECK(productionUwbHardwareActionAllowed(emergency, true));
    return true;
}
