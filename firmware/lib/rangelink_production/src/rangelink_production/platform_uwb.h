#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/ble_application.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/ranging_authorization.h"

namespace rangelink {
namespace production {

enum class ProductionUwbEventType : uint8_t {
    SessionStarted = 0,
    RangingSample,
    SessionFault,
};

struct ProductionUwbEvent {
    ProductionUwbEventType type;
    uint8_t record_index;
    core::DeviceId device_id;
    core::FixedBytes<16> registration_id;
    uint64_t start_generation;
    uint64_t status_generation;
    uint32_t policy_revision;
    uint64_t observed_monotonic_ms;
    uint64_t observed_epoch_ms;
    int32_t distance_mm;
    int16_t quality;
    bool valid;
};

// Only an actual valid measurement may update a distance automation. Session
// lifecycle events have no distance, even if their zero-initialized value is 0.
inline bool productionUwbDistanceMeasurementValid(const ProductionUwbEvent &event) {
    return event.type == ProductionUwbEventType::RangingSample && event.valid &&
        event.distance_mm >= -1000 && event.distance_mm <= 99000;
}

// The radio task owns the capture instant. Only the main task samples the
// trusted epoch, so advance that reference by the elapsed time on the same timer.
inline uint64_t uwbEpochAtCapture(uint64_t reference_monotonic_ms,
                                  uint64_t reference_epoch_ms,
                                  uint64_t capture_monotonic_ms) {
    if (reference_epoch_ms == 0 || capture_monotonic_ms < reference_monotonic_ms) return 0;
    const uint64_t elapsed_ms = capture_monotonic_ms - reference_monotonic_ms;
    if (elapsed_ms > UINT64_MAX - reference_epoch_ms) return 0;
    return reference_epoch_ms + elapsed_ms;
}

inline bool productionUwbStartDeadlineValid(
    uint64_t start_deadline_ms,
    uint64_t now_epoch_ms
) {
    return now_epoch_ms != 0 &&
        (start_deadline_ms == 0 || now_epoch_ms <= start_deadline_ms);
}

#if defined(ARDUINO_ARCH_ESP32)

class ProductionUwbRadio final : public RangingAuthorizationTerminator {
public:
    ProductionUwbRadio();
    ~ProductionUwbRadio();

    // Performs the DW3000 reset/identity/configuration probe synchronously,
    // never creates the radio task, and never enables RX or TX.  RSTn is
    // asserted and all transient state is scrubbed before return.
    bool reserveRuntimeStorage();
    bool probeOffline();
    bool begin();
    void stop();
    void reconcile(
        const BoardBleApplication &application,
        const PersistentState &state,
        uint64_t monotonic_ms,
        uint64_t epoch_ms
    );
    bool pollEvent(ProductionUwbEvent &output);
    bool stopAndZeroizeRecord(uint8_t record_index) override;

    bool running() const;
    bool standbyReady() const;
    bool healthy() const;
    bool faulted() const;

private:
    struct Impl;
    Impl *impl_;
};

#endif

} // namespace production
} // namespace rangelink
