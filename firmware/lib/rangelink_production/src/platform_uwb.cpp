#include "rangelink_production/platform_uwb.h"

#if defined(ARDUINO_ARCH_ESP32)

#include <Arduino.h>
#include <SPI.h>
#include <dw3000.h>
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <new>
#include <string.h>
#if defined(RANGELINK_INTEGRATION)
#include <atomic>
#endif

#include "rangelink_core/lease_scheduler.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/psts_crypto.h"
#include "rangelink_production/uwb_emergency_stop.h"
#include "rangelink_production/uwb_round.h"
#include "rangelink_production/uwb_control.h"
#include "rangelink_production/uwb_event_mailbox.h"

extern SPISettings _fastSPI;
extern dwt_txconfig_t txconfig_options;
extern dwt_txconfig_t txconfig_options_ch9;

namespace rangelink {
namespace production {
namespace {

constexpr int kPinReset = 27;
constexpr int kPinIrq = 34;
constexpr int kPinChipSelect = 4;
constexpr uint16_t kTxAntennaDelay = 16385;
constexpr uint16_t kRxAntennaDelay = 16385;
// Keep the DW3000 hardware PAN aligned with the already hardware-verified
// diagnostic firmware. 0x0013 is a FiRa header field carried on the wire; it
// is not the PAN configured in the transceiver.
constexpr uint16_t kHardwarePanId = 0xDECA;
constexpr uint16_t kFiraHeaderField = 0x0013;
constexpr uint16_t kShortAddressFrameControl = 0x2B49;
constexpr uint16_t kExtendedAddressFrameControl = 0x2F49;
constexpr uint16_t kHeaderTermination = 0x3F00;
constexpr uint8_t kSecurityControl = 0x26;
constexpr size_t kFiraMicBytes = 8;
constexpr size_t kMaximumMacFrameBytes = 127;
constexpr size_t kProtectedHeaderInformationBytes = 16;
// Two 240 ms blocks cover the largest gap between hopped config-4 control
// frames. Bound an absent phone's radio lease so it cannot hold the other
// phone off the receiver for 1.5 seconds on every scan through the peers.
constexpr uint64_t kRoundAcquisitionTimeoutMs = 500;
constexpr uint64_t kFailedLeaseRetryMs = 100;
constexpr uint64_t kQuietPeerRetryMs = 720;
constexpr uint8_t kSilentLeasesBeforeBackoff = 4;
constexpr uint64_t kRadioSetupRetryMs = 500;
constexpr uint64_t kLeaseRequestTimeoutMs = 5000;
// Two start/fault notifications per durable phone are
// the maximum non-coalescible burst. Samples are produced serially by this
// sole radio task and drained by every Arduino loop iteration.
constexpr size_t kEventQueueCapacity = kPersistentRegistrationCapacity * 2U;
static_assert(kEventQueueCapacity == 16U,
              "UWB event queue must cover two events per durable phone");
// The radio task has bounded 127-byte MAC-frame locals and no migration/TLS
// call chain. Five KiB preserves substantial interrupt/call-depth margin while
// allowing BLE, mDNS and the LAN owner to coexist in INTERNAL DRAM. The task
// carries STS keys and is therefore never placed in unencrypted WROVER PSRAM.
constexpr uint32_t kRadioTaskStackBytes = 5120;

static_assert(kProductionUwbRrmSlot == kProductionUwbRimSlot + 1,
              "RRM must follow RIM");
static_assert(kProductionUwbRfmSlot == kProductionUwbRrmSlot + 1,
              "RFM must follow RRM");
static_assert(kProductionUwbMeasurementSlot == kProductionUwbRfmSlot + 1,
              "MRM must follow RFM");
static_assert(kProductionUwbResultSlot == kProductionUwbMeasurementSlot + 1,
              "RRRM must follow MRM");
static_assert(STS_KEY1_ID == STS_KEY0_ID + 4 &&
              STS_KEY2_ID == STS_KEY0_ID + 8 &&
              STS_KEY3_ID == STS_KEY0_ID + 12 &&
              STS_IV0_ID == STS_KEY0_ID + 16 &&
              STS_IV1_ID == STS_IV0_ID + 4 &&
              STS_IV2_ID == STS_IV0_ID + 8 &&
              STS_IV3_ID == STS_IV0_ID + 12,
              "STS burst requires consecutive key and IV registers");

uint16_t readLe16(const uint8_t *value) {
    return static_cast<uint16_t>(value[0]) |
        (static_cast<uint16_t>(value[1]) << 8U);
}

uint32_t readLe32(const uint8_t *value) {
    return static_cast<uint32_t>(value[0]) |
        (static_cast<uint32_t>(value[1]) << 8U) |
        (static_cast<uint32_t>(value[2]) << 16U) |
        (static_cast<uint32_t>(value[3]) << 24U);
}

void writeLe16(uint8_t *output, uint16_t value) {
    output[0] = static_cast<uint8_t>(value);
    output[1] = static_cast<uint8_t>(value >> 8U);
}

void writeLe32(uint8_t *output, uint32_t value) {
    output[0] = static_cast<uint8_t>(value);
    output[1] = static_cast<uint8_t>(value >> 8U);
    output[2] = static_cast<uint8_t>(value >> 16U);
    output[3] = static_cast<uint8_t>(value >> 24U);
}

void writeBe32(uint8_t *output, uint32_t value) {
    output[0] = static_cast<uint8_t>(value >> 24U);
    output[1] = static_cast<uint8_t>(value >> 16U);
    output[2] = static_cast<uint8_t>(value >> 8U);
    output[3] = static_cast<uint8_t>(value);
}

uint64_t radioMonotonicMs() {
    const int64_t microseconds = esp_timer_get_time();
    return microseconds <= 0 ? 0 : static_cast<uint64_t>(microseconds / 1000);
}

size_t firaHeaderLength(uint8_t address_length) {
    return address_length == 2U || address_length == 8U
        ? 26U + address_length : 0;
}

size_t protectedHeaderOffset(uint8_t address_length) {
    return 8U + address_length;
}

size_t sessionIdOffset(uint8_t address_length) {
    return 16U + address_length;
}

size_t phyStsIndexOffset(uint8_t address_length) {
    return 20U + address_length;
}

size_t headerTerminationOffset(uint8_t address_length) {
    return 24U + address_length;
}

uint16_t frameControlForAddressLength(uint8_t address_length) {
    return address_length == 8U
        ? kExtendedAddressFrameControl : kShortAddressFrameControl;
}

enum class RadioState : uint8_t {
    Idle = 0,
    WaitControl,
    WaitRim,
    WaitFinal,
    WaitMeasurement,
};

struct DesiredSession {
    bool occupied;
    ProductionBleSession session;
    uint64_t status_generation;
    uint32_t policy_revision;
};

struct DesiredMetadata {
    bool occupied;
    core::DeviceId device_id;
    core::FixedBytes<16> registration_id;
    uint64_t start_generation;
    uint64_t status_generation;
    uint32_t policy_revision;
};

struct MeasurementReport {
    uint32_t phy_sts_index;
    uint16_t next_round_index;
    uint32_t remote_round_trip_rctu;
    uint32_t remote_reply_rctu;
    bool hopping_mode;
};

struct ActiveRadioSession {
    bool occupied;
    DesiredSession desired;
    UwbControlKeyWindow control_keys;
    uint32_t control_sts_index;
    uint64_t round_deadline_ms;
    uint64_t rim_rx_timestamp;
    uint64_t response_tx_timestamp;
    uint64_t final_rx_timestamp;
    uint64_t measurement_rx_timestamp;
    uint64_t final_wait_started_ms;
    uint64_t measurement_wait_started_ms;
    int16_t last_sts_quality;
    uint8_t bad_rim_frames;
    bool sts_key_loaded;
};

bool sameDesiredSession(
    const DesiredSession &entry,
    const ProductionBleSession &session,
    const PersistentRegistration &registration
) {
    return entry.occupied &&
        entry.session.start_generation == session.start_generation &&
        entry.session.credential_generation == session.credential_generation &&
        entry.session.start_deadline_ms == session.start_deadline_ms &&
        core::fixedBytesEqual(entry.session.session_handle,
                              session.session_handle) &&
        entry.status_generation == registration.status_generation &&
        entry.policy_revision == registration.policy_revision;
}

} // namespace

struct ProductionUwbRadio::Impl {
    portMUX_TYPE desired_mux;
    portMUX_TYPE event_mux;
    portMUX_TYPE revocation_mux;
    portMUX_TYPE reset_gate_mux;
    DesiredSession desired[kPersistentRegistrationCapacity];
    uint32_t desired_revision;
    uint64_t latest_monotonic_ms;
    uint64_t latest_epoch_ms;
    UwbEventMailbox<kPersistentRegistrationCapacity, kEventQueueCapacity> events;
    core::LeaseScheduler scheduler;
    bool scheduler_known[kPersistentRegistrationCapacity];
    core::DeviceId scheduler_devices[kPersistentRegistrationCapacity];
    uint64_t retry_after_ms[kPersistentRegistrationCapacity];
    uint8_t missed_rounds[kPersistentRegistrationCapacity]{};
    uint8_t last_success_record = UINT8_MAX;
    uint64_t last_success_ms = 0;
    uint64_t failed_start_generation[kPersistentRegistrationCapacity];
    core::FixedBytes<16> control_session_handle[kPersistentRegistrationCapacity]{};
    uint32_t accepted_control_index[kPersistentRegistrationCapacity]{};
    bool record_known[kPersistentRegistrationCapacity];
    DesiredMetadata record_identity[kPersistentRegistrationCapacity];
    ActiveRadioSession active;
    RadioState radio_state;
    dwt_config_t radio_config;
    TaskHandle_t task_handle;
#if defined(RANGELINK_INTEGRATION)
    std::atomic<uint32_t> diagnostic_counts[32]{};
    std::atomic<uint32_t> diagnostic_payload_size{0};
    std::atomic<uint32_t> diagnostic_control_timing{0};
    uint32_t diagnostic_poll_gap_us = 0;
    uint32_t diagnostic_report_ms = 0;
    std::atomic<uint32_t> diagnostic_work_histogram[9]{};
    std::atomic<uint32_t> diagnostic_work_max_us{0};
    std::atomic<uint32_t> diagnostic_radio_stack_bytes{0};
#endif
    volatile bool run_requested;
    volatile bool hardware_ready;
    volatile bool runtime_faulted;
    UwbEmergencyStopLatch emergency_stop;
    uint32_t applied_desired_revision;
    uint32_t revocation_request_generation;
    uint32_t revocation_ack_generation;
    uint8_t revocation_record_index;

#if defined(RANGELINK_INTEGRATION)
    static uint32_t timingBucket(uint32_t microseconds) {
        if (microseconds < 250U) return 0;
        if (microseconds < 500U) return 1;
        if (microseconds < 1000U) return 2;
        if (microseconds < 1500U) return 3;
        if (microseconds < 2000U) return 4;
        if (microseconds < 3000U) return 5;
        if (microseconds < 5000U) return 6;
        if (microseconds < 10000U) return 7;
        return 8;
    }

    static uint32_t freshSystemTimeCoarse() {
        // DW3000 SYS_TIME stays latched across reads until an SPI write.
        // Writing zero to this W1C status register changes no event bits.
        dwt_write32bitreg(SYS_STATUS_ID, 0);
        return dwt_readsystimestamphi32();
    }

#endif

    Impl()
        : desired_mux(portMUX_INITIALIZER_UNLOCKED),
          event_mux(portMUX_INITIALIZER_UNLOCKED),
          revocation_mux(portMUX_INITIALIZER_UNLOCKED),
          reset_gate_mux(portMUX_INITIALIZER_UNLOCKED), desired_revision(1),
          latest_monotonic_ms(0), latest_epoch_ms(0), scheduler(1),
          radio_state(RadioState::Idle),
          task_handle(nullptr), run_requested(false), hardware_ready(false),
          runtime_faulted(false),
          applied_desired_revision(0),
          revocation_request_generation(0), revocation_ack_generation(0),
          revocation_record_index(UINT8_MAX) {
        memset(desired, 0, sizeof(desired));
        events.clear();
        memset(scheduler_known, 0, sizeof(scheduler_known));
        memset(scheduler_devices, 0, sizeof(scheduler_devices));
        memset(retry_after_ms, 0, sizeof(retry_after_ms));
        memset(failed_start_generation, 0, sizeof(failed_start_generation));
        memset(record_known, 0, sizeof(record_known));
        memset(record_identity, 0, sizeof(record_identity));
        memset(&active, 0, sizeof(active));
        radio_config = {
            5,
            DWT_PLEN_64,
            DWT_PAC8,
            9,
            9,
            DWT_SFD_IEEE_4Z,
            DWT_BR_6M8,
            DWT_PHRMODE_STD,
            DWT_PHRRATE_STD,
            (64 + 1 + 8 - 8),
            DWT_STS_MODE_ND,
            DWT_STS_LEN_64,
            DWT_PDOA_M0,
        };
    }

    ~Impl() {
        CryptoProvider::secureZero(desired, sizeof(desired));
        CryptoProvider::secureZero(&active, sizeof(active));
        events.clear();
    }

    static void IRAM_ATTR irqHandler(void *argument) {
        Impl *self = static_cast<Impl *>(argument);
        if (self == nullptr || self->task_handle == nullptr) return;
#if defined(RANGELINK_INTEGRATION)
        self->diagnostic_counts[27].fetch_add(1, std::memory_order_relaxed);
#endif
        BaseType_t higher_priority_woken = pdFALSE;
        vTaskNotifyGiveFromISR(self->task_handle, &higher_priority_woken);
        if (higher_priority_woken == pdTRUE) portYIELD_FROM_ISR();
    }

    static void taskEntry(void *argument) {
        static_cast<Impl *>(argument)->run();
    }

    void configureInterrupts() {
        const uint32_t mask =
            SYS_ENABLE_LO_RXFR_ENABLE_BIT_MASK |
            SYS_ENABLE_LO_RXFCG_ENABLE_BIT_MASK |
            SYS_ENABLE_LO_RXFTO_ENABLE_BIT_MASK |
            SYS_ENABLE_LO_RXPTO_ENABLE_BIT_MASK |
            SYS_ENABLE_LO_RXPHE_ENABLE_BIT_MASK |
            SYS_ENABLE_LO_RXFCE_ENABLE_BIT_MASK |
            SYS_ENABLE_LO_RXFSL_ENABLE_BIT_MASK |
            SYS_ENABLE_LO_CIAERR_ENABLE_BIT_MASK |
            SYS_ENABLE_LO_ARFE_ENABLE_BIT_MASK |
            SYS_ENABLE_LO_TXFRS_ENABLE_BIT_MASK;
        dwt_setinterrupt(mask, 0, DWT_ENABLE_INT_ONLY);
    }

    bool radioOperationAllowed() const {
        return productionUwbHardwareActionAllowed(
            emergency_stop, run_requested);
    }

    void assertResetLowLocked() {
        pinMode(kPinReset, OUTPUT);
        digitalWrite(kPinReset, LOW);
    }

    void requestEmergencyStop() {
        // The reset gate serializes the only pin-release path in hardReset()
        // against this out-of-band kill. Once latched, the old radio task can
        // only reassert LOW; it cannot clear the latch or release RSTn.
        portENTER_CRITICAL(&reset_gate_mux);
        emergency_stop.request();
        run_requested = false;
        assertResetLowLocked();
        portEXIT_CRITICAL(&reset_gate_mux);
    }

    void reassertEmergencyReset() {
        portENTER_CRITICAL(&reset_gate_mux);
        if (emergency_stop.latched()) assertResetLowLocked();
        portEXIT_CRITICAL(&reset_gate_mux);
    }

    bool initializeHardware() {
        // Release a fail-closed reset asserted by a previous barrier timeout
        // before reinitializing the sole radio-task hardware owner.
        portENTER_CRITICAL(&reset_gate_mux);
        emergency_stop.clearForReinitialization();
        pinMode(kPinReset, INPUT);
        portEXIT_CRITICAL(&reset_gate_mux);
        delay(2);
        _fastSPI = SPISettings(7000000L, MSBFIRST, SPI_MODE0);
        spiBegin(kPinIrq, kPinReset);
        spiSelect(kPinChipSelect);
        delay(5);
        dwt_softreset();
        delay(5);
        if (!dwt_checkidlerc() || dwt_initialise(DWT_DW_INIT) == DWT_ERROR ||
            dwt_configure(&radio_config) == DWT_ERROR) return false;
        applyCommonRadioConfiguration();
        dwt_configurestsmode(DWT_STS_MODE_OFF);
        dwt_forcetrxoff();
        hardware_ready = true;
        return true;
    }

    void applyCommonRadioConfiguration() {
        dwt_txconfig_t *tx = radio_config.chan == 9
            ? &txconfig_options_ch9 : &txconfig_options;
        dwt_configuretxrf(tx);
        dwt_setrxantennadelay(kRxAntennaDelay);
        dwt_settxantennadelay(kTxAntennaDelay);
        dwt_setlnapamode(DWT_LNA_ENABLE | DWT_PA_ENABLE);
        dwt_setpanid(kHardwarePanId);
        dwt_configureframefilter(DWT_FF_DISABLE, DWT_FF_DISABLE);
        configureInterrupts();
    }

    bool hardReset() {
        if (!radioOperationAllowed()) {
            reassertEmergencyReset();
            return false;
        }
        pinMode(kPinReset, OUTPUT);
        digitalWrite(kPinReset, LOW);
        delay(2);

        bool released = false;
        portENTER_CRITICAL(&reset_gate_mux);
        if (radioOperationAllowed()) {
            pinMode(kPinReset, INPUT);
            released = true;
        } else {
            assertResetLowLocked();
        }
        portEXIT_CRITICAL(&reset_gate_mux);
        if (!released) return false;
        delay(10);
        if (!radioOperationAllowed()) {
            reassertEmergencyReset();
            return false;
        }
        return true;
    }

    bool waitForIdleRc(uint32_t timeout_ms) {
        const uint32_t started = millis();
        do {
            if (!radioOperationAllowed()) return false;
            if (dwt_checkidlerc()) return true;
            delay(1);
        } while (millis() - started < timeout_ms);
        return false;
    }

    bool configureSessionPhy(const ProductionBleSession &session) {
        if (!radioOperationAllowed()) return false;
        radio_config.chan = session.channel;
        radio_config.txCode = session.preamble_index;
        radio_config.rxCode = session.preamble_index;
        dwt_forcetrxoff();
        for (uint8_t attempt = 0; attempt < 2; ++attempt) {
            if (!hardReset()) return false;
            if (!waitForIdleRc(50) ||
                dwt_initialise(DWT_DW_INIT) == DWT_ERROR ||
                dwt_configure(&radio_config) != DWT_SUCCESS) continue;
            if (!radioOperationAllowed()) {
                reassertEmergencyReset();
                return false;
            }
            applyCommonRadioConfiguration();
            const uint16_t short_address = static_cast<uint16_t>(
                session.board_address[0] |
                (static_cast<uint16_t>(session.board_address[1]) << 8U)
            );
            dwt_setaddress16(short_address);
            dwt_configurestsmode(DWT_STS_MODE_ND);
            if (radioOperationAllowed()) return true;
            reassertEmergencyReset();
            return false;
        }
        return false;
    }

    void snapshotClocks(uint64_t &monotonic_ms, uint64_t &epoch_ms) {
        portENTER_CRITICAL(&desired_mux);
        const uint64_t reference_monotonic_ms = latest_monotonic_ms;
        const uint64_t reference_epoch_ms = latest_epoch_ms;
        monotonic_ms = radioMonotonicMs();
        portEXIT_CRITICAL(&desired_mux);
        epoch_ms = uwbEpochAtCapture(reference_monotonic_ms, reference_epoch_ms, monotonic_ms);
    }

    void enqueueEvent(const ProductionUwbEvent &event) {
        portENTER_CRITICAL(&event_mux);
        // The timeout owner latches emergency/run=false before taking this
        // queue lock to scrub it. An iteration that was already in flight can
        // therefore neither repopulate PII nor publish a post-stop sample.
        if (!radioOperationAllowed()) {
            portEXIT_CRITICAL(&event_mux);
            return;
        }
        const UwbEventPublish result = events.publish(event);
        if (result == UwbEventPublish::StateOverflow) {
            // A state-only overflow is an explicit runtime fault, never a
            // silently discarded start ACK. The owner exits and wipes radio
            // state before another session can start.
            runtime_faulted = true;
            run_requested = false;
        }
        portEXIT_CRITICAL(&event_mux);
    }

    void discardEvents() {
        portENTER_CRITICAL(&event_mux);
        events.clear();
        portEXIT_CRITICAL(&event_mux);
    }

    void forceRadioOffAndWipeHardwareSts() {
        dwt_forcetrxoff();
        dwt_configurestsmode(DWT_STS_MODE_OFF);
        dwt_sts_cp_key_t empty_key = {};
        dwt_sts_cp_iv_t empty_iv = {};
        dwt_configurestskey(&empty_key);
        dwt_configurestsiv(&empty_iv);
        dwt_configurestsloadiv();
        CryptoProvider::secureZero(&empty_key, sizeof(empty_key));
        CryptoProvider::secureZero(&empty_iv, sizeof(empty_iv));
    }

    void serviceImmediateRevocation() {
        uint32_t generation = 0;
        uint8_t record_index = UINT8_MAX;
        portENTER_CRITICAL(&revocation_mux);
        if (revocation_request_generation != revocation_ack_generation) {
            generation = revocation_request_generation;
            record_index = revocation_record_index;
        }
        portEXIT_CRITICAL(&revocation_mux);
        if (generation == 0 ||
            record_index >= kPersistentRegistrationCapacity) return;

        if (active.occupied &&
            active.desired.session.record_index == record_index) {
            clearActive();
        }
        if (scheduler_known[record_index]) {
            (void)scheduler.removeDevice(scheduler_devices[record_index]);
            scheduler_known[record_index] = false;
        }
        core::clearFixedBytes(scheduler_devices[record_index]);
        retry_after_ms[record_index] = 0;
        missed_rounds[record_index] = 0;
        if (last_success_record == record_index) last_success_record = UINT8_MAX;
        failed_start_generation[record_index] = 0;
        record_known[record_index] = false;
        CryptoProvider::secureZero(&record_identity[record_index],
                                   sizeof(record_identity[record_index]));
        discardEvents();

        portENTER_CRITICAL(&revocation_mux);
        if (revocation_request_generation == generation) {
            revocation_ack_generation = generation;
        }
        portEXIT_CRITICAL(&revocation_mux);
    }

    bool stopAndZeroizeRecord(uint8_t record_index) {
        if (record_index >= kPersistentRegistrationCapacity) return false;

        // The owner task destroys the desired copy first, then waits for the
        // radio task to stop any in-flight exchange and wipe its active copy.
        portENTER_CRITICAL(&desired_mux);
        CryptoProvider::secureZero(&desired[record_index],
                                   sizeof(desired[record_index]));
        ++desired_revision;
        if (desired_revision == 0) desired_revision = 1;
        portEXIT_CRITICAL(&desired_mux);
        discardEvents();

        if (task_handle == nullptr) {
            // A stopped task clears active before publishing task_handle=null.
            // There can be no concurrent reader in this branch.
            CryptoProvider::secureZero(&active, sizeof(active));
            radio_state = RadioState::Idle;
            return true;
        }
        if (!run_requested) return false;

        uint32_t generation = 0;
        portENTER_CRITICAL(&revocation_mux);
        generation = revocation_request_generation == UINT32_MAX
            ? 1U : revocation_request_generation + 1U;
        revocation_record_index = record_index;
        revocation_request_generation = generation;
        portEXIT_CRITICAL(&revocation_mux);
        xTaskNotifyGive(task_handle);

        constexpr uint32_t kBarrierTimeoutMs = 250;
        const uint32_t started = millis();
        while (millis() - started < kBarrierTimeoutMs) {
            uint32_t acknowledged = 0;
            portENTER_CRITICAL(&revocation_mux);
            acknowledged = revocation_ack_generation;
            portEXIT_CRITICAL(&revocation_mux);
            if (acknowledged == generation) return true;
            delay(1);
        }

        // Never acknowledge authorization removal while a wedged radio task
        // might still transmit. Assert the DW3000 reset pin without issuing a
        // competing SPI operation, fault the runtime, and let the LAN
        // operation fail without a success result.
        requestEmergencyStop();
        hardware_ready = false;
        runtime_faulted = true;
        discardEvents();
        if (task_handle != nullptr) xTaskNotifyGive(task_handle);
        detachInterrupt(kPinIrq);
        return false;
    }

    ProductionUwbEvent makeEvent(
        uint8_t record_index,
        ProductionUwbEventType type
    ) {
        ProductionUwbEvent event = {};
        event.type = type;
        event.record_index = record_index;
        if (active.occupied && active.desired.session.record_index == record_index) {
            event.device_id = active.desired.session.device_id;
            event.registration_id = active.desired.session.registration_id;
            event.start_generation = active.desired.session.start_generation;
            event.status_generation = active.desired.status_generation;
            event.policy_revision = active.desired.policy_revision;
        } else if (record_index < kPersistentRegistrationCapacity &&
                   record_known[record_index]) {
            const DesiredMetadata &identity = record_identity[record_index];
            event.device_id = identity.device_id;
            event.registration_id = identity.registration_id;
            event.start_generation = identity.start_generation;
            event.status_generation = identity.status_generation;
            event.policy_revision = identity.policy_revision;
        }
        snapshotClocks(event.observed_monotonic_ms, event.observed_epoch_ms);
        return event;
    }

    bool copyDesiredByDevice(
        const core::DeviceId &device_id,
        DesiredSession &output,
        uint8_t &record_index
    ) {
        bool found = false;
        portENTER_CRITICAL(&desired_mux);
        for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
            if (desired[index].occupied &&
                core::fixedBytesEqual(desired[index].session.device_id, device_id)) {
                output = desired[index];
                record_index = static_cast<uint8_t>(index);
                found = true;
                break;
            }
        }
        portEXIT_CRITICAL(&desired_mux);
        return found;
    }

    void synchronizeDesiredState(uint64_t now_ms) {
        DesiredMetadata metadata[kPersistentRegistrationCapacity] = {};
        portENTER_CRITICAL(&desired_mux);
        for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
            const DesiredSession &entry = desired[index];
            metadata[index].occupied = entry.occupied;
            if (!entry.occupied) continue;
            metadata[index].device_id = entry.session.device_id;
            metadata[index].registration_id = entry.session.registration_id;
            metadata[index].start_generation = entry.session.start_generation;
            metadata[index].status_generation = entry.status_generation;
            metadata[index].policy_revision = entry.policy_revision;
        }
        applied_desired_revision = desired_revision;
        portEXIT_CRITICAL(&desired_mux);

        for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
            const DesiredMetadata &next = metadata[index];
            if (scheduler_known[index] &&
                (!next.occupied || !core::fixedBytesEqual(
                    scheduler_devices[index], next.device_id))) {
                (void)scheduler.removeDevice(scheduler_devices[index]);
                scheduler_known[index] = false;
                core::clearFixedBytes(scheduler_devices[index]);
            }
            if (!next.occupied || !record_known[index] ||
                next.start_generation != record_identity[index].start_generation) {
                missed_rounds[index] = 0;
                retry_after_ms[index] = 0;
                if (last_success_record == index) last_success_record = UINT8_MAX;
            }
            if (!next.occupied) {
                record_known[index] = false;
                CryptoProvider::secureZero(&record_identity[index],
                                           sizeof(record_identity[index]));
                continue;
            }
            record_known[index] = true;
            record_identity[index] = next;

            if (!scheduler_known[index]) {
                if (scheduler.upsertDevice(
                        next.device_id, true, kLeaseRequestTimeoutMs) !=
                    core::LeaseRequestStatus::Accepted) {
                    continue;
                }
                scheduler_known[index] = true;
                scheduler_devices[index] = next.device_id;
            }
            const bool failed_generation =
                failed_start_generation[index] == next.start_generation;
            (void)scheduler.setEligible(next.device_id, !failed_generation);
            if (!failed_generation && now_ms >= retry_after_ms[index]) {
                (void)scheduler.requestLease(next.device_id, now_ms);
            }
        }
    }

    bool activeStillDesired() {
        uint32_t revision = 0;
        portENTER_CRITICAL(&desired_mux);
        revision = desired_revision;
        portEXIT_CRITICAL(&desired_mux);
        if (revision == applied_desired_revision || !active.occupied) return true;

        bool matches = false;
        portENTER_CRITICAL(&desired_mux);
        const uint8_t index = active.desired.session.record_index;
        if (index < kPersistentRegistrationCapacity) {
            const DesiredSession &entry = desired[index];
            matches = entry.occupied &&
                entry.session.start_generation ==
                    active.desired.session.start_generation &&
                entry.session.credential_generation ==
                    active.desired.session.credential_generation &&
                core::fixedBytesEqual(entry.session.session_handle,
                                      active.desired.session.session_handle);
            if (matches) {
                active.desired.status_generation = entry.status_generation;
                active.desired.policy_revision = entry.policy_revision;
            }
        }
        portEXIT_CRITICAL(&desired_mux);
        if (matches) applied_desired_revision = revision;
        return matches;
    }

    bool loadStsForIndex(uint32_t crypto_sts_index);

    bool indexForSlot(uint8_t slot, uint32_t &output) const {
        return active.occupied && pstsIndexForRoundSlot(
            active.control_sts_index,
            0,
            slot,
            output
        );
    }

    bool armControlReceiver() {
        if (!radioOperationAllowed()) return false;
        dwt_forcetrxoff();
        dwt_configurestsmode(DWT_STS_MODE_OFF);
        dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
        dwt_setrxtimeout(0);
        if (!radioOperationAllowed() ||
            dwt_rxenable(DWT_START_RX_IMMEDIATE) != DWT_SUCCESS ||
            !radioOperationAllowed()) {
            reassertEmergencyReset();
            return false;
        }
        // Rearming after an unrelated frame or RX error must retain this
        // lease's deadline. Only a new lease/completed round starts a budget.
        radio_state = RadioState::WaitControl;
        return true;
    }

    bool armRimReceiver();

    bool waitForTxComplete(uint32_t timeout_ms) {
        const uint32_t started = millis();
        while (millis() - started < timeout_ms) {
            if (!radioOperationAllowed()) return false;
            if ((dwt_read32bitreg(SYS_STATUS_ID) &
                 SYS_STATUS_TXFRS_BIT_MASK) != 0) return true;
            delayMicroseconds(20);
        }
        return false;
    }

    bool sendSp3Response() {
        if (!radioOperationAllowed()) return false;
        uint32_t response_index = 0;
        uint32_t final_index = 0;
        if (!indexForSlot(kProductionUwbRrmSlot, response_index) ||
            !indexForSlot(kProductionUwbRfmSlot, final_index)) return false;
        const uint64_t target =
            (active.rim_rx_timestamp + UINT64_C(2000) * UUS_TO_DWT_TIME) &
            UINT64_C(0xFFFFFFFFFE00);
        if (!loadStsForIndex(response_index)) return false;
        dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
        dwt_setdelayedtrxtime(static_cast<uint32_t>(target >> 8U));
        dwt_writetxfctrl(0, 0, 1);
        dwt_modify32bitoffsetreg(
            TX_FCTRL_ID, 0, ~TX_FCTRL_TXPSR_BIT_MASK,
            static_cast<uint32_t>(DWT_PLEN_64) << TX_FCTRL_TXPSR_BIT_OFFSET);
        if (!radioOperationAllowed() ||
            dwt_starttx(DWT_START_TX_DELAYED) != DWT_SUCCESS ||
            !waitForTxComplete(20)) return false;
        if (!radioOperationAllowed()) {
            reassertEmergencyReset();
            return false;
        }
        active.response_tx_timestamp = get_tx_timestamp_u64();
        dwt_write32bitreg(SYS_STATUS_ID, SYS_STATUS_TXFRS_BIT_MASK);
        if (!loadStsForIndex(final_index)) return false;
        dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
        dwt_setrxtimeout(5000);
        if (!radioOperationAllowed() ||
            dwt_rxenable(DWT_START_RX_IMMEDIATE) != DWT_SUCCESS ||
            !radioOperationAllowed()) {
            reassertEmergencyReset();
            return false;
        }
        active.final_wait_started_ms = radioMonotonicMs();
        radio_state = RadioState::WaitFinal;
        return true;
    }

    bool armMeasurementReceiver() {
        if (!radioOperationAllowed()) return false;
        dwt_forcetrxoff();
        dwt_configurestsmode(DWT_STS_MODE_OFF);
        dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
        dwt_setrxtimeout(5000);
        if (!radioOperationAllowed() ||
            dwt_rxenable(DWT_START_RX_IMMEDIATE) != DWT_SUCCESS ||
            !radioOperationAllowed()) {
            reassertEmergencyReset();
            return false;
        }
        active.measurement_wait_started_ms = radioMonotonicMs();
        radio_state = RadioState::WaitMeasurement;
        return true;
    }

    bool parseMeasurementPayload(
        const uint8_t *payload,
        size_t payload_length,
        uint32_t phy_sts_index,
        MeasurementReport &report
    ) {
        if (payload == nullptr || payload_length < 2 || !active.occupied) return false;
        const uint16_t ie_header = readLe16(payload);
        const size_t ie_length = ie_header & 0x07FFU;
        const uint8_t group_id = static_cast<uint8_t>((ie_header >> 11U) & 0x0FU);
        if ((ie_header & 0x8000U) == 0 || group_id != 2U ||
            ie_length + 2U > payload_length || ie_length < 11U) return false;
        const uint8_t *cursor = payload + 2;
        const uint8_t *const end = cursor + ie_length;
        if (cursor + 5 > end || cursor[0] != 0xFF || cursor[1] != 0x18 ||
            cursor[2] != 0x5A || cursor[3] != 4) return false;
        cursor += 4;
        const uint8_t control = *cursor++;
        const bool round_index_present = (control & 0x02U) != 0;
        const uint8_t reply_count = static_cast<uint8_t>((control >> 2U) & 0x3FU);
        if (reply_count == 0) return false;
        uint16_t next_round_index = 0;
        if (round_index_present) {
            if (cursor + 2 > end) return false;
            next_round_index = readLe16(cursor);
            cursor += 2;
        }
        const size_t address_length = active.desired.session.address_length;
        const size_t reply_entry_length = address_length + 4U;
        if (cursor + 4U + static_cast<size_t>(reply_count) * reply_entry_length > end) {
            return false;
        }
        const uint32_t first_round_trip = readLe32(cursor);
        cursor += 4;
        uint32_t local_reply = 0;
        bool local_found = false;
        for (uint8_t index = 0; index < reply_count; ++index) {
            const uint8_t *entry = cursor +
                static_cast<size_t>(index) * reply_entry_length;
            if (memcmp(entry, active.desired.session.board_address,
                       address_length) == 0) {
                local_reply = readLe32(entry + address_length);
                local_found = true;
                break;
            }
        }
        if (!local_found && reply_count == 1) {
            local_reply = readLe32(cursor + address_length);
            local_found = true;
        }
        if (!local_found) return false;
        report.phy_sts_index = phy_sts_index;
        report.next_round_index = next_round_index;
        report.remote_round_trip_rctu = first_round_trip +
            readLe32(cursor + address_length) - local_reply;
        report.remote_reply_rctu = local_reply;
        report.hopping_mode = (control & 0x01U) != 0;
        return true;
    }

    bool decodeMeasurementReport(
        const uint8_t *frame,
        size_t received_length,
        MeasurementReport &report
    ) {
        if (!active.occupied || frame == nullptr) return false;
        const ProductionBleSession &session = active.desired.session;
        const size_t header_length = firaHeaderLength(session.address_length);
        if (header_length == 0 ||
            received_length < header_length + kFiraMicBytes + 2U ||
            readLe16(frame) != frameControlForAddressLength(session.address_length) ||
            memcmp(frame + 2, session.board_address, session.address_length) != 0) {
            return false;
        }
        const size_t security_offset = 2U + session.address_length;
        const size_t pan_offset = security_offset + 1U;
        const size_t oui_offset = pan_offset + 2U;
        if (frame[security_offset] != kSecurityControl ||
            readLe16(frame + pan_offset) != kFiraHeaderField ||
            frame[oui_offset] != 0xFF || frame[oui_offset + 1U] != 0x18 ||
            frame[oui_offset + 2U] != 0x5A ||
            readLe16(frame + headerTerminationOffset(session.address_length)) !=
                kHeaderTermination) return false;

        uint8_t protected_information[kProtectedHeaderInformationBytes] = {};
        const size_t protected_offset = protectedHeaderOffset(session.address_length);
        if (ProvisionedStsCrypto::decryptHeaderInformation(
                session.psts, frame + protected_offset,
                protected_information) != PstsStatus::Ok) return false;
        const size_t session_relative =
            sessionIdOffset(session.address_length) - protected_offset;
        const size_t phy_relative =
            phyStsIndexOffset(session.address_length) - protected_offset;
        const uint32_t session_id = readLe32(
            protected_information + session_relative);
        const uint32_t phy_sts_index = readLe32(
            protected_information + phy_relative);
        uint32_t expected_index = 0;
        const bool header_valid = session_id == session.session_id &&
            indexForSlot(kProductionUwbMeasurementSlot, expected_index) &&
            phy_sts_index == expected_index;
        CryptoProvider::secureZero(protected_information,
                                   sizeof(protected_information));
        if (!header_valid) return false;

        const size_t lengths[2] = {
            received_length >= 2U ? received_length - 2U : 0U,
            received_length,
        };
        uint8_t plaintext[kMaximumMacFrameBytes] = {};
        for (size_t length_index = 0; length_index < 2; ++length_index) {
            const size_t frame_length = lengths[length_index];
            if (frame_length < header_length + kFiraMicBytes ||
                frame_length > kMaximumMacFrameBytes ||
                (length_index == 1 && lengths[1] == lengths[0])) continue;
            const size_t ciphertext_length =
                frame_length - header_length - kFiraMicBytes;
            const uint8_t *ciphertext = frame + header_length;
            const uint8_t *tag = ciphertext + ciphertext_length;
            if (ProvisionedStsCrypto::decryptPayload(
                    session.psts, session.phone_address,
                    session.address_length, phy_sts_index,
                    frame, header_length, ciphertext, ciphertext_length,
                    tag, plaintext) != PstsStatus::Ok) continue;
            const bool parsed = parseMeasurementPayload(
                plaintext, ciphertext_length, phy_sts_index, report);
            CryptoProvider::secureZero(plaintext, sizeof(plaintext));
            if (parsed) return true;
        }
        CryptoProvider::secureZero(plaintext, sizeof(plaintext));
        return false;
    }

    size_t buildResultReportFrame(
        const MeasurementReport &measurement,
        int32_t tof_rctu,
        uint8_t frame[kMaximumMacFrameBytes]
    ) {
        const ProductionBleSession &session = active.desired.session;
        const size_t header_length = firaHeaderLength(session.address_length);
        if (header_length == 0) return 0;
        memset(frame, 0, kMaximumMacFrameBytes);
        writeLe16(frame, frameControlForAddressLength(session.address_length));
        memcpy(frame + 2, session.phone_address, session.address_length);
        const size_t security_offset = 2U + session.address_length;
        const size_t pan_offset = security_offset + 1U;
        const size_t oui_offset = pan_offset + 2U;
        frame[security_offset] = kSecurityControl;
        writeLe16(frame + pan_offset, kFiraHeaderField);
        frame[oui_offset] = 0xFF; frame[oui_offset + 1U] = 0x18;
        frame[oui_offset + 2U] = 0x5A;
        const size_t protected_offset = protectedHeaderOffset(session.address_length);
        memset(frame + protected_offset, 0x08,
               kProtectedHeaderInformationBytes);
        writeLe32(frame + sessionIdOffset(session.address_length),
                  session.session_id);
        writeLe32(frame + phyStsIndexOffset(session.address_length),
                  measurement.phy_sts_index + 1U);
        writeLe16(frame + headerTerminationOffset(session.address_length),
                  kHeaderTermination);
        uint8_t encrypted_information[16] = {};
        if (ProvisionedStsCrypto::encryptHeaderInformation(
                session.psts, frame + protected_offset,
                encrypted_information) != PstsStatus::Ok) return 0;
        memcpy(frame + protected_offset, encrypted_information,
               sizeof(encrypted_information));
        CryptoProvider::secureZero(encrypted_information,
                                   sizeof(encrypted_information));

        const bool negative_tof = tof_rctu < 0;
        const size_t ie_length = negative_tof ? 13U : 9U;
        uint8_t plaintext[15] = {};
        writeLe16(plaintext, static_cast<uint16_t>(
            0x8000U | (2U << 11U) | ie_length));
        plaintext[2] = 0xFF; plaintext[3] = 0x18;
        plaintext[4] = 0x5A; plaintext[5] = 5;
        plaintext[6] = static_cast<uint8_t>(
            0x01U | (negative_tof ? 0x10U : 0U));
        writeLe32(plaintext + 7,
                  negative_tof ? 0U : static_cast<uint32_t>(tof_rctu));
        if (negative_tof) {
            writeLe32(plaintext + 11,
                      static_cast<uint32_t>(-static_cast<int64_t>(tof_rctu)));
        }
        const size_t plaintext_length = ie_length + 2U;
        uint8_t tag[kFiraMicBytes] = {};
        const uint32_t crypto_sts_index = measurement.phy_sts_index + 1U;
        const PstsStatus encrypted = ProvisionedStsCrypto::encryptPayload(
            session.psts, session.board_address, session.address_length,
            crypto_sts_index, frame, header_length, plaintext,
            plaintext_length, frame + header_length, tag);
        CryptoProvider::secureZero(plaintext, sizeof(plaintext));
        if (encrypted != PstsStatus::Ok) return 0;
        memcpy(frame + header_length + plaintext_length, tag, sizeof(tag));
        CryptoProvider::secureZero(tag, sizeof(tag));
        return header_length + plaintext_length + kFiraMicBytes;
    }

    bool sendResultReport(
        const MeasurementReport &measurement,
        int32_t tof_rctu
    ) {
        if (!radioOperationAllowed()) return false;
        uint8_t frame[kMaximumMacFrameBytes] = {};
        const size_t frame_length = buildResultReportFrame(
            measurement, tof_rctu, frame);
        if (frame_length == 0) return false;
        const uint64_t target =
            (active.measurement_rx_timestamp +
             UINT64_C(2000) * UUS_TO_DWT_TIME) &
            UINT64_C(0xFFFFFFFFFE00);
        dwt_forcetrxoff();
        dwt_configurestsmode(DWT_STS_MODE_OFF);
        dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
        dwt_setdelayedtrxtime(static_cast<uint32_t>(target >> 8U));
        if (dwt_writetxdata(static_cast<uint16_t>(frame_length), frame, 0) !=
            DWT_SUCCESS) return false;
        dwt_writetxfctrl(static_cast<uint16_t>(frame_length + 2U), 0, 0);
        if (!radioOperationAllowed() ||
            dwt_starttx(DWT_START_TX_DELAYED) != DWT_SUCCESS ||
            !waitForTxComplete(20)) return false;
        if (!radioOperationAllowed()) {
            reassertEmergencyReset();
            return false;
        }
        dwt_write32bitreg(SYS_STATUS_ID, SYS_STATUS_TXFRS_BIT_MASK);
        CryptoProvider::secureZero(frame, sizeof(frame));
        return true;
    }

    void clearActive() {
        if (!emergency_stop.latched()) forceRadioOffAndWipeHardwareSts();
        CryptoProvider::secureZero(&active, sizeof(active));
        radio_state = RadioState::Idle;
    }

    bool configureActive(const core::DeviceId &device_id) {
#if defined(RANGELINK_INTEGRATION)
        diagnostic_counts[0].fetch_add(1, std::memory_order_relaxed);
#endif
        DesiredSession selected = {};
        uint8_t record_index = 0;
        if (!radioOperationAllowed()) return false;
        if (!copyDesiredByDevice(device_id, selected, record_index)) return false;
        uint64_t now_ms = 0;
        uint64_t epoch_ms = 0;
        snapshotClocks(now_ms, epoch_ms);
        const bool deadline_valid = productionUwbStartDeadlineValid(
            selected.session.start_deadline_ms, epoch_ms);
        const bool address_valid = selected.session.address_length == 2U ||
            selected.session.address_length == 8U;
        if (!deadline_valid || !address_valid) {
            failed_start_generation[record_index] =
                selected.session.start_generation;
            (void)scheduler.setEligible(device_id, false);
            ProductionUwbEvent event = makeEvent(
                record_index, ProductionUwbEventType::SessionFault);
            enqueueEvent(event);
            CryptoProvider::secureZero(&selected, sizeof(selected));
            return false;
        }
        clearActive();
        if (!radioOperationAllowed()) {
            CryptoProvider::secureZero(&selected, sizeof(selected));
            return false;
        }
        active.occupied = true;
        active.desired = selected;
        active.control_sts_index = 0;
        if (!core::fixedBytesEqual(control_session_handle[record_index],
                                   selected.session.session_handle)) {
            control_session_handle[record_index] = selected.session.session_handle;
            accepted_control_index[record_index] = 0;
        }
        const uint32_t reference_index = accepted_control_index[record_index] != 0
            ? accepted_control_index[record_index] : selected.session.psts.phy_sts_index_init;
        const bool keys_ready = prepareUwbControlKeyWindow(
            selected.session.psts, reference_index, active.control_keys);
        if (!keys_ready || !configureSessionPhy(selected.session) || !armControlReceiver()) {
#if defined(RANGELINK_INTEGRATION)
            diagnostic_counts[1].fetch_add(1, std::memory_order_relaxed);
#endif
            (void)scheduler.setEligible(device_id, false);
            if (keys_ready && radioOperationAllowed()) {
                // A lease switch reconfigures the DW3000 even for a running
                // session. Drop this request, not the whole start generation.
                // The next grant rechecks desired state and the original deadline.
                retry_after_ms[record_index] = radioMonotonicMs() + kRadioSetupRetryMs;
            } else {
                failed_start_generation[record_index] =
                    selected.session.start_generation;
                ProductionUwbEvent event = makeEvent(
                    record_index, ProductionUwbEventType::SessionFault);
                enqueueEvent(event);
            }
            clearActive();
            CryptoProvider::secureZero(&selected, sizeof(selected));
            return false;
        }
        active.round_deadline_ms = radioMonotonicMs() + kRoundAcquisitionTimeoutMs;
        // Once the BLE owner has acknowledged this start it clears the
        // deadline. Switching phones must not fill the state-event FIFO.
        if (selected.session.start_deadline_ms != 0) {
            ProductionUwbEvent event = makeEvent(
                record_index, ProductionUwbEventType::SessionStarted);
            event.valid = true;
            enqueueEvent(event);
        }
        CryptoProvider::secureZero(&selected, sizeof(selected));
        return true;
    }

    void selectNext(core::RoundOutcome outcome) {
        if (!radioOperationAllowed()) {
            clearActive();
            return;
        }
        const uint64_t now_ms = radioMonotonicMs();
        uint8_t previous_record = UINT8_MAX;
        if (active.occupied) {
            previous_record = active.desired.session.record_index;
            if (outcome == core::RoundOutcome::Success) {
                last_success_ms = now_ms;
                last_success_record = previous_record;
                missed_rounds[previous_record] = 0;
            }
            if (outcome == core::RoundOutcome::Timeout ||
                outcome == core::RoundOutcome::ProtocolError) {
                // Count only silent acquisition windows while another phone
                // is working. Shared absence and loss after authenticated
                // control must not consume the returning phone's fast retries.
                uint8_t &missed = missed_rounds[previous_record];
                const bool silent = outcome == core::RoundOutcome::Timeout &&
                    active.control_sts_index == 0 && last_success_record != UINT8_MAX &&
                    last_success_record != previous_record && now_ms - last_success_ms <= 1500;
                if (!silent) missed = 0;
                else if (missed < kSilentLeasesBeforeBackoff) ++missed;
                const bool quiet = missed == kSilentLeasesBeforeBackoff;
                retry_after_ms[previous_record] = now_ms +
                    (quiet ? kQuietPeerRetryMs : kFailedLeaseRetryMs);
            }
        }
        synchronizeDesiredState(now_ms);
        const core::SchedulerDecision decision =
            scheduler.onRoundBoundary(now_ms, outcome);
        if (!decision.has_active) {
            clearActive();
            return;
        }
        const bool same_device = active.occupied &&
            core::fixedBytesEqual(active.desired.session.device_id,
                                  decision.active_device);
        if (same_device && outcome == core::RoundOutcome::Success &&
            decision.action == core::SchedulerAction::Continued) {
            active.bad_rim_frames = 0;
            // Begin a new acquisition. The replay floor remains per session.
            active.control_sts_index = 0;
            active.round_deadline_ms = now_ms + kRoundAcquisitionTimeoutMs;
            if (!advanceUwbControlKeyWindow(active.desired.session.psts, active.control_keys)) {
                failed_start_generation[previous_record] = active.desired.session.start_generation;
                (void)scheduler.setEligible(decision.active_device, false);
                enqueueEvent(makeEvent(previous_record, ProductionUwbEventType::SessionFault));
                clearActive();
            } else if (!armControlReceiver()) {
                // Transient RX failure also occurs when no switch is due.
                // Reacquire through the normal checked setup on the next grant.
                (void)scheduler.setEligible(decision.active_device, false);
                retry_after_ms[previous_record] = radioMonotonicMs() + kFailedLeaseRetryMs;
                clearActive();
            }
            return;
        }
        if (same_device && outcome == core::RoundOutcome::None) return;
        clearActive();
        (void)configureActive(decision.active_device);
    }

    void handleControl(uint32_t status);

    void handleRim(uint32_t status) {
        active.rim_rx_timestamp = get_rx_timestamp_u64();
        int16_t quality = 0;
        const int sts_margin = dwt_readstsquality(&quality);
        active.last_sts_quality = quality;
        dwt_write32bitreg(SYS_STATUS_ID,
                          SYS_STATUS_RXFR_BIT_MASK | SYS_STATUS_ALL_RX_ERR);
        if (sts_margin < 0) {
#if defined(RANGELINK_INTEGRATION)
            diagnostic_counts[3].fetch_add(1, std::memory_order_relaxed);
#endif
            if (!armControlReceiver()) selectNext(core::RoundOutcome::ProtocolError);
            return;
        }
        active.bad_rim_frames = 0;
#if defined(RANGELINK_INTEGRATION)
        diagnostic_counts[2].fetch_add(1, std::memory_order_relaxed);
#endif
        if (!sendSp3Response()) selectNext(core::RoundOutcome::Timeout);
        (void)status;
    }

    void handleFinal(uint32_t status) {
#if defined(RANGELINK_INTEGRATION)
        diagnostic_counts[4].fetch_add(1, std::memory_order_relaxed);
#endif
        active.final_rx_timestamp = get_rx_timestamp_u64();
        int16_t quality = 0;
        const int sts_margin = dwt_readstsquality(&quality);
        active.last_sts_quality = quality;
        dwt_write32bitreg(SYS_STATUS_ID,
                          SYS_STATUS_RXFR_BIT_MASK | SYS_STATUS_ALL_RX_ERR);
        if (sts_margin < 0 || !armMeasurementReceiver()) {
            selectNext(core::RoundOutcome::ProtocolError);
        }
        (void)status;
    }

    void emitSample(int32_t distance_mm, bool valid) {
        if (!radioOperationAllowed()) return;
        const uint8_t record_index = active.desired.session.record_index;
        ProductionUwbEvent sample = makeEvent(
            record_index, ProductionUwbEventType::RangingSample);
        sample.valid = valid;
        sample.distance_mm = valid ? distance_mm : 0;
        sample.quality = active.last_sts_quality;
        enqueueEvent(sample);
    }

    void handleMeasurement(uint32_t status) {
#if defined(RANGELINK_INTEGRATION)
        diagnostic_counts[5].fetch_add(1, std::memory_order_relaxed);
#endif
        active.measurement_rx_timestamp = get_rx_timestamp_u64();
        const uint16_t received_length = static_cast<uint16_t>(
            dwt_read32bitreg(RX_FINFO_ID) & RX_FINFO_RXFLEN_BIT_MASK);
        uint8_t frame[kMaximumMacFrameBytes] = {};
        if (received_length != 0 && received_length <= sizeof(frame)) {
            dwt_readrxdata(frame, received_length, 0);
        }
        dwt_write32bitreg(SYS_STATUS_ID,
                          SYS_STATUS_RXFR_BIT_MASK | SYS_STATUS_ALL_RX_ERR);
        MeasurementReport measurement = {};
        const bool decoded = received_length <= sizeof(frame) &&
            decodeMeasurementReport(frame, received_length, measurement);
#if defined(RANGELINK_INTEGRATION)
        if (decoded) diagnostic_counts[6].fetch_add(1, std::memory_order_relaxed);
#endif
        const uint32_t local_reply = static_cast<uint32_t>(
            active.response_tx_timestamp - active.rim_rx_timestamp);
        const uint32_t local_round_trip = static_cast<uint32_t>(
            active.final_rx_timestamp - active.response_tx_timestamp);
        int32_t tof_rctu = 0;
        const bool timing_valid = decoded && calculateDeferredDsTwrTofRctu(
            measurement.remote_round_trip_rctu,
            measurement.remote_reply_rctu,
            local_reply,
            local_round_trip,
            tof_rctu);
        const bool sent = timing_valid &&
            sendResultReport(measurement, tof_rctu);
        const int32_t distance_mm = timing_valid
            ? distanceMillimetersFromRctu(tof_rctu) : -1;
        // A successfully authenticated exchange can have a small negative ToF
        // at close range. Keep its signed distance; only failed exchanges or
        // values outside the LAN measurement contract are invalid.
        const bool valid = sent && distance_mm >= -1000 && distance_mm <= 99000;
        emitSample(distance_mm, valid);
#if defined(RANGELINK_INTEGRATION)
        if (valid) {
            diagnostic_counts[7].fetch_add(1, std::memory_order_relaxed);
        }
#endif
        CryptoProvider::secureZero(frame, sizeof(frame));
        selectNext(sent ? core::RoundOutcome::Success
                        : core::RoundOutcome::ProtocolError);
        (void)status;
    }

    void processRadio() {
        if (!radioOperationAllowed() || !active.occupied ||
            radio_state == RadioState::Idle) return;
        // Check before status dispatch: a stream of other peers' frames or
        // receive errors must not keep returning ahead of the lease timeout.
        if (radio_state == RadioState::WaitControl &&
            radioMonotonicMs() >= active.round_deadline_ms) {
#if defined(RANGELINK_INTEGRATION)
            diagnostic_counts[9].fetch_add(1, std::memory_order_relaxed);
#endif
            selectNext(core::RoundOutcome::Timeout);
            return;
        }
        const uint32_t status = dwt_read32bitreg(SYS_STATUS_ID);
        // The pinned DW3000 driver's own ISR dispatches SP3 on RXFR, but
        // data frames only on RXFCG. Do not read a partial SP0 payload/MIC.
        const bool data_frame = radio_state == RadioState::WaitControl ||
            radio_state == RadioState::WaitMeasurement;
        const uint32_t ready_bit = data_frame ? SYS_STATUS_RXFCG_BIT_MASK
            : SYS_STATUS_RXFR_BIT_MASK;
        if ((status & ready_bit) != 0) {
            if (radio_state == RadioState::WaitControl) handleControl(status);
            else if (radio_state == RadioState::WaitRim) handleRim(status);
            else if (radio_state == RadioState::WaitFinal) handleFinal(status);
            else handleMeasurement(status);
            return;
        }
        if ((status & (SYS_STATUS_ALL_RX_TO | SYS_STATUS_ALL_RX_ERR)) != 0) {
#if defined(RANGELINK_INTEGRATION)
            diagnostic_counts[8].fetch_add(1, std::memory_order_relaxed);
#endif
            dwt_write32bitreg(SYS_STATUS_ID,
                              SYS_STATUS_ALL_RX_TO | SYS_STATUS_ALL_RX_ERR);
            if (radio_state == RadioState::WaitControl) {
                if (!armControlReceiver()) selectNext(core::RoundOutcome::ProtocolError);
            } else selectNext(core::RoundOutcome::Timeout);
            return;
        }
        const uint64_t now_ms = radioMonotonicMs();
        if ((radio_state == RadioState::WaitControl || radio_state == RadioState::WaitRim) &&
            now_ms >= active.round_deadline_ms) {
#if defined(RANGELINK_INTEGRATION)
            diagnostic_counts[9].fetch_add(1, std::memory_order_relaxed);
#endif
            selectNext(core::RoundOutcome::Timeout);
        } else if (radio_state == RadioState::WaitFinal &&
                   now_ms - active.final_wait_started_ms > 25U) {
            selectNext(core::RoundOutcome::Timeout);
        } else if (radio_state == RadioState::WaitMeasurement &&
                   now_ms - active.measurement_wait_started_ms > 25U) {
            selectNext(core::RoundOutcome::Timeout);
        }
    }

    void run() {
#if defined(RANGELINK_INTEGRATION)
        uint32_t previous_poll_us = micros();
        RadioState previous_poll_state = RadioState::Idle;
        uint32_t stack_sample_ms = 0;
#endif
        while (run_requested) {
            serviceImmediateRevocation();
            if (!radioOperationAllowed()) break;
            if (!activeStillDesired()) {
                selectNext(core::RoundOutcome::Yield);
            }
            if (!radioOperationAllowed()) break;
#if defined(RANGELINK_INTEGRATION)
            const uint32_t poll_us = micros();
            diagnostic_poll_gap_us = previous_poll_state == RadioState::WaitControl &&
                radio_state == RadioState::WaitControl ? poll_us - previous_poll_us : 0;
            previous_poll_us = poll_us;
            previous_poll_state = radio_state;
#endif
            processRadio();
            if (!radioOperationAllowed()) break;
            const uint64_t now_ms = radioMonotonicMs();
            if (!active.occupied && radio_state == RadioState::Idle) {
#if defined(RANGELINK_INTEGRATION)
                // Scan only this live task's stack, outside a radio exchange.
                if (static_cast<uint32_t>(now_ms) - stack_sample_ms >= 5000U) {
                    diagnostic_radio_stack_bytes.store(uxTaskGetStackHighWaterMark(nullptr), std::memory_order_relaxed);
                    stack_sample_ms = static_cast<uint32_t>(now_ms);
                }
#endif
                synchronizeDesiredState(now_ms);
                const core::SchedulerDecision decision =
                    scheduler.onRoundBoundary(now_ms, core::RoundOutcome::None);
                if (decision.has_active) {
                    (void)configureActive(decision.active_device);
                }
            }
            const bool finishing_control = radio_state == RadioState::WaitControl &&
                (dwt_read32bitreg(SYS_STATUS_ID) & SYS_STATUS_RXFR_BIT_MASK) != 0;
            if (finishing_control || radio_state == RadioState::WaitRim ||
                radio_state == RadioState::WaitFinal ||
                radio_state == RadioState::WaitMeasurement) {
                // SP3 has no MAC/FCS completion interrupt. Bound the complete
                // 2ms-slot exchange; the idle/control wait still yields.
                delayMicroseconds(40);
            } else {
                // A latched/coalesced IRQ must not defer the control frame
                // beyond its following 2ms RIM slot. The idle task may sleep.
                (void)ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(
                    radio_state == RadioState::WaitControl ? 1 : 20));
            }
        }
        clearActive();
        discardEvents();
        if (!emergency_stop.latched()) {
            dwt_setinterrupt(UINT32_MAX, UINT32_MAX, DWT_DISABLE_INT);
        } else {
            reassertEmergencyReset();
        }
        hardware_ready = false;
        task_handle = nullptr;
        vTaskDelete(nullptr);
    }

    void reconcile(
        const BoardBleApplication &application,
        const PersistentState &state,
        uint64_t monotonic_ms,
        uint64_t epoch_ms
    ) {
        bool changed = false;
        portENTER_CRITICAL(&desired_mux);
        latest_monotonic_ms = monotonic_ms;
        latest_epoch_ms = epoch_ms;
        for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
            const ProductionBleSession *session = application.sessionAt(index);
            const PersistentRegistration &registration = state.registrations[index];
            const bool valid = productionRangingSessionAuthorized(
                registration, session, index, epoch_ms);
            DesiredSession &entry = desired[index];
            if (!valid) {
                if (entry.occupied) {
                    CryptoProvider::secureZero(&entry, sizeof(entry));
                    changed = true;
                }
                continue;
            }
            if (!sameDesiredSession(entry, *session, registration)) {
                CryptoProvider::secureZero(&entry, sizeof(entry));
                entry.occupied = true;
                entry.session = *session;
                entry.status_generation = registration.status_generation;
                entry.policy_revision = registration.policy_revision;
                changed = true;
            }
        }
        if (changed) {
            ++desired_revision;
            if (desired_revision == 0) desired_revision = 1;
        }
        portEXIT_CRITICAL(&desired_mux);
        // Drop both queued telemetry and session-start acknowledgements when
        // wall-clock trust is lost. Events produced by the radio-task race
        // after this flush carry epoch 0 and are filtered by pollEvent().
        if (epoch_ms == 0) discardEvents();
        if (changed && task_handle != nullptr) xTaskNotifyGive(task_handle);
    }
};

bool IRAM_ATTR ProductionUwbRadio::Impl::loadStsForIndex(uint32_t crypto_sts_index){
        if (!radioOperationAllowed() || !active.occupied ||
            crypto_sts_index == 0) return false;
        const ProvisionedStsMaterial &material = active.desired.session.psts;
        uint8_t sts_v[16] = {};
        memcpy(sts_v, material.sts_v, sizeof(sts_v));
        writeBe32(sts_v + 8, crypto_sts_index);
        bool allowed = radioOperationAllowed();
        if (allowed) {
            dwt_forcetrxoff();
            if (!active.sts_key_loaded) {
                // Exactly the bytes written by dwt_configurestskey/iv, in
                // one SPI transaction rather than eight per-register calls.
                uint8_t registers[32] = {};
                ProvisionedStsCrypto::encodeDw3000Registers(
                    material.authentication_key, registers);
                ProvisionedStsCrypto::encodeDw3000Registers(
                    sts_v, registers + 16);
                dwt_writetodevice(STS_KEY0_ID, 0, sizeof(registers), registers);
                CryptoProvider::secureZero(registers, sizeof(registers));
                active.sts_key_loaded = true;
            } else {
                uint8_t iv_registers[16] = {};
                ProvisionedStsCrypto::encodeDw3000Registers(sts_v, iv_registers);
                dwt_writetodevice(STS_IV0_ID, 0, sizeof(iv_registers),
                                  iv_registers);
                CryptoProvider::secureZero(iv_registers, sizeof(iv_registers));
            }
            dwt_configurestsloadiv();
            allowed = radioOperationAllowed();
        }
        CryptoProvider::secureZero(sts_v, sizeof(sts_v));
        if (!allowed) reassertEmergencyReset();
        return allowed;
    }

bool IRAM_ATTR ProductionUwbRadio::Impl::armRimReceiver(){
        if (!radioOperationAllowed()) return false;
        uint32_t rim_index = 0;
        if (!indexForSlot(kProductionUwbRimSlot, rim_index) ||
            !loadStsForIndex(rim_index)) return false;
        dwt_configurestsmode(DWT_STS_MODE_ND);
        dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
        // WaitControl already disabled RXWTOE. Only later slots enable it.
        if (!radioOperationAllowed() ||
            dwt_rxenable(DWT_START_RX_IMMEDIATE) != DWT_SUCCESS ||
            !radioOperationAllowed()) {
            reassertEmergencyReset();
            return false;
        }
        radio_state = RadioState::WaitRim;
        active.round_deadline_ms = radioMonotonicMs() + 25U;
        return true;
    }

void IRAM_ATTR ProductionUwbRadio::Impl::handleControl(uint32_t status){
#if defined(RANGELINK_INTEGRATION)
        diagnostic_counts[10].fetch_add(1, std::memory_order_relaxed);
        const uint32_t control_work_started = micros();
        // A slot-readiness diagnostic uses the raw RMARKER in the system
        // clock domain, without CIA first-path/antenna timestamp adjustments.
        // RIM/RFM timestamps used for authenticated ranging stay adjusted.
        const uint32_t control_rx_coarse = dwt_read32bitreg(RX_TIME_RAW_ID);
        constexpr uint32_t slot_coarse = static_cast<uint32_t>(UINT64_C(2000) * UUS_TO_DWT_TIME / 256U);
        const uint32_t dispatch_coarse = freshSystemTimeCoarse() - control_rx_coarse;
        if (static_cast<int32_t>(dispatch_coarse) >= 0 && dispatch_coarse >= slot_coarse) {
            diagnostic_counts[28].fetch_add(1, std::memory_order_relaxed);
        }
        const uint32_t read_started = micros();
#endif
        const uint16_t received_length = static_cast<uint16_t>(
            dwt_read32bitreg(RX_FINFO_ID) & RX_FINFO_RXFLEN_BIT_MASK);
        uint8_t frame[kMaximumMacFrameBytes] = {};
        if (received_length != 0 && received_length <= sizeof(frame)) {
            dwt_readrxdata(frame, received_length, 0);
        }
        // Both the authenticated and rejected paths clear all RX flags
        // immediately before rearming. Avoid a duplicate status transaction.
#if defined(RANGELINK_INTEGRATION)
        const uint32_t authentication_started = micros();
#endif
        UwbControlStatus result = UwbControlStatus::InvalidFrame;
        uint32_t control_index = 0;
        ProvisionedStsMaterial rotated = {};
        uint8_t schedule_issue = 0;
        const ProductionBleSession &session = active.desired.session;
        if (session.address_length == 2U && received_length <= sizeof(frame)) {
            const size_t lengths[2] = {
                received_length >= 2U ? received_length - 2U : 0U,
                received_length,
            };
            for (size_t index = 0; index < 2; ++index) {
                const UwbControlStatus checked = authenticateUwbControlFrame(
                    session.psts, frame, lengths[index], session.session_id,
                    session.phone_address, session.board_address,
                    accepted_control_index[session.record_index], control_index, &rotated, &schedule_issue,
                    &active.control_keys);
                if (checked == UwbControlStatus::UnsupportedSchedule) {
#if defined(RANGELINK_INTEGRATION)
                    if (schedule_issue >= 32U && schedule_issue <= 123U) {
                        diagnostic_payload_size.store(schedule_issue - 32U, std::memory_order_relaxed);
                        diagnostic_counts[26].fetch_add(1, std::memory_order_relaxed);
                    }
                    if (schedule_issue >= 1U && schedule_issue <= 10U) {
                        diagnostic_counts[15U + schedule_issue].fetch_add(1, std::memory_order_relaxed);
                    }
#endif
                }
                if (checked == UwbControlStatus::Ok) {
                    result = checked;
                    break;
                }
                if (result == UwbControlStatus::InvalidFrame) result = checked;
            }
        }
        CryptoProvider::secureZero(frame, sizeof(frame));
#if defined(RANGELINK_INTEGRATION)
        size_t diagnostic = 11;
        if (result == UwbControlStatus::WrongSession) diagnostic = 12;
        else if (result == UwbControlStatus::AuthenticationFailed) diagnostic = 13;
        else if (result == UwbControlStatus::UnsupportedSchedule) diagnostic = 14;
        else if (result == UwbControlStatus::Ok) diagnostic = 15;
        diagnostic_counts[diagnostic].fetch_add(1, std::memory_order_relaxed);
#endif
        if (result == UwbControlStatus::Ok && radioOperationAllowed()) {
            active.desired.session.psts = rotated;
            active.sts_key_loaded = false;
            ProvisionedStsCrypto::clear(rotated);
            active.control_sts_index = control_index;
            accepted_control_index[session.record_index] = control_index;
#if defined(RANGELINK_INTEGRATION)
            const uint32_t authentication_finished = micros();
#endif
            if (!armRimReceiver()) {
                selectNext(core::RoundOutcome::ProtocolError);
                return;
            }
#if defined(RANGELINK_INTEGRATION)
            const uint32_t arm_finished = micros();
            diagnostic_control_timing.store(
                (static_cast<int32_t>(dispatch_coarse) < 0 ? 15U :
                    timingBucket(static_cast<uint32_t>(static_cast<uint64_t>(dispatch_coarse) * 256U / UUS_TO_DWT_TIME))) |
                (timingBucket(authentication_started - read_started) << 4U) |
                (timingBucket(authentication_finished - authentication_started) << 8U) |
                (timingBucket(arm_finished - authentication_finished) << 12U) |
                ((status & SYS_STATUS_CIADONE_BIT_MASK) != 0 ? 1U << 16U : 0U) |
                (static_cast<int32_t>(dispatch_coarse) < 0 ? 1U << 17U : 0U) |
                (timingBucket(diagnostic_poll_gap_us) << 20U),
                std::memory_order_relaxed);
            // Include the SPI key/IV load and RX arm in the readiness time.
            // Finishing authentication alone does not mean RIM can be received.
            const uint32_t ready_coarse = freshSystemTimeCoarse() - control_rx_coarse;
            const bool late = static_cast<int32_t>(ready_coarse) >= 0 && ready_coarse >= slot_coarse;
            if (static_cast<int32_t>(ready_coarse) >= 0) {
                diagnostic_counts[late ? 29U : 30U].fetch_add(1, std::memory_order_relaxed);
            }
            const uint32_t work_us = micros() - control_work_started;
            diagnostic_work_histogram[timingBucket(work_us)].fetch_add(1, std::memory_order_relaxed);
            if (work_us > diagnostic_work_max_us.load(std::memory_order_relaxed)) {
                diagnostic_work_max_us.store(work_us, std::memory_order_relaxed);
            }
            if (work_us >= 1000U) {
                diagnostic_counts[31].fetch_add(1, std::memory_order_relaxed);
            }
#endif
        } else {
            ProvisionedStsCrypto::clear(rotated);
            if (!armControlReceiver()) selectNext(core::RoundOutcome::ProtocolError);
        }
    }

ProductionUwbRadio::ProductionUwbRadio() : impl_(nullptr) {}

ProductionUwbRadio::~ProductionUwbRadio() {
    stop();
    if (impl_ != nullptr) {
        impl_->~Impl();
        CryptoProvider::secureZero(impl_, sizeof(*impl_));
        heap_caps_free(impl_);
        impl_ = nullptr;
    }
}

bool ProductionUwbRadio::reserveRuntimeStorage() {
    if (impl_ != nullptr) {
        return impl_->task_handle == nullptr && !impl_->run_requested;
    }
    void *storage = heap_caps_aligned_alloc(
        alignof(Impl), sizeof(Impl),
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (storage == nullptr) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] UWB storage reservation failed");
#endif
        return false;
    }
    impl_ = new (storage) Impl();
    return true;
}

bool ProductionUwbRadio::probeOffline() {
    if (impl_ != nullptr &&
        (impl_->task_handle != nullptr || impl_->run_requested)) return false;
    if (!ProvisionedStsCrypto::selfTest() || !reserveRuntimeStorage()) {
        return false;
    }
    const bool ready = impl_->initializeHardware();
    if (ready) dwt_forcetrxoff();
    // This is both the no-RF postcondition and the failure cleanup: no probe
    // return path may leave the transceiver released from reset. Keep the
    // zero-session owner allocated so later Wi-Fi/LAN heap fragmentation
    // cannot prevent the production runtime from starting UWB.
    impl_->requestEmergencyStop();
    impl_->hardware_ready = false;
    impl_->runtime_faulted = !ready;
    return ready;
}

bool ProductionUwbRadio::begin() {
    if (impl_ != nullptr && impl_->run_requested) return impl_->hardware_ready;
    // A timed-out revocation may have requested task shutdown without yet
    // receiving the task's final clearActive acknowledgement. Never create a
    // second hardware owner while that task is still exiting.
    if (impl_ != nullptr && impl_->task_handle != nullptr) return false;
    if (!ProvisionedStsCrypto::selfTest()) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] UWB STS self-test failed");
#endif
        return false;
    }
    if (!reserveRuntimeStorage()) {
        return false;
    }
    if (!impl_->initializeHardware()) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] UWB hardware init failed");
#endif
        impl_->runtime_faulted = true;
        return false;
    }
    impl_->runtime_faulted = false;
    impl_->run_requested = true;
    const BaseType_t created = xTaskCreatePinnedToCore(
        Impl::taskEntry, "rangelink-uwb", kRadioTaskStackBytes, impl_,
        configMAX_PRIORITIES - 3, &impl_->task_handle, 1);
    if (created != pdPASS || impl_->task_handle == nullptr) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] UWB task creation failed");
#endif
        impl_->run_requested = false;
        impl_->runtime_faulted = true;
        return false;
    }
    attachInterruptArg(kPinIrq, Impl::irqHandler, impl_, RISING);
    impl_->configureInterrupts();
#if defined(RANGELINK_INTEGRATION)
    Serial.println("[RANGELINK][INTEGRATION] UWB runtime started");
#endif
    return true;
}

void ProductionUwbRadio::stop() {
    if (impl_ == nullptr) return;
    impl_->run_requested = false;
    if (impl_->task_handle != nullptr) xTaskNotifyGive(impl_->task_handle);
    const uint32_t started = millis();
    while (impl_->task_handle != nullptr && millis() - started < 250U) {
        delay(1);
    }
    detachInterrupt(kPinIrq);
    if (impl_->task_handle != nullptr) impl_->runtime_faulted = true;
}

void ProductionUwbRadio::reconcile(
    const BoardBleApplication &application,
    const PersistentState &state,
    uint64_t monotonic_ms,
    uint64_t epoch_ms
) {
    if (impl_ != nullptr && impl_->run_requested) {
        impl_->reconcile(application, state, monotonic_ms, epoch_ms);
    }
}

bool ProductionUwbRadio::pollEvent(ProductionUwbEvent &output) {
    if (impl_ == nullptr) return false;
#if defined(RANGELINK_INTEGRATION)
    // Main-task diagnostics only: no serial work in the 2ms radio exchange.
    const uint32_t report_ms = millis();
    if (report_ms - impl_->diagnostic_report_ms >= 5000U) {
        impl_->diagnostic_report_ms = report_ms;
        uint32_t replaced, overflows, high_water;
        portENTER_CRITICAL(&impl_->event_mux);
        replaced = impl_->events.samples_replaced;
        overflows = impl_->events.state_overflows;
        high_water = impl_->events.state_high_water;
        portEXIT_CRITICAL(&impl_->event_mux);
        // All formatting/heap/stack queries run in the loop owner after unlock.
        Serial.printf("[RANGELINK][INTEGRATION] uwb tMs=%u mailbox=%u/%u/%u stack=%u/%u internal=%u/%u/%u workMaxUs=%u timing=%06x counts=",
            static_cast<unsigned>(report_ms),
            static_cast<unsigned>(replaced), static_cast<unsigned>(overflows), static_cast<unsigned>(high_water),
            static_cast<unsigned>(impl_->diagnostic_radio_stack_bytes.load(std::memory_order_relaxed)),
            static_cast<unsigned>(uxTaskGetStackHighWaterMark(nullptr)),
            static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
            static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
            static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
            static_cast<unsigned>(impl_->diagnostic_work_max_us.load(std::memory_order_relaxed)),
            static_cast<unsigned>(impl_->diagnostic_control_timing.load(std::memory_order_relaxed)));
        for (size_t index = 0; index < 32; ++index) {
            Serial.printf("%s%u", index == 0 ? "" : ",",
                static_cast<unsigned>(impl_->diagnostic_counts[index].load(std::memory_order_relaxed)));
        }
        Serial.print(" workHist=");
        for (size_t index = 0; index < 9; ++index) {
            Serial.printf("%s%u", index == 0 ? "" : ",",
                static_cast<unsigned>(impl_->diagnostic_work_histogram[index].load(std::memory_order_relaxed)));
        }
        Serial.println();
    }
#endif
    CryptoProvider::secureZero(&output, sizeof(output));
    while (true) {
        bool available = false;
        portENTER_CRITICAL(&impl_->event_mux);
        available = impl_->events.take(output);
        portEXIT_CRITICAL(&impl_->event_mux);
        if (!available) return false;
        if (output.observed_epoch_ms != 0) return true;
        CryptoProvider::secureZero(&output, sizeof(output));
    }
}

bool ProductionUwbRadio::stopAndZeroizeRecord(uint8_t record_index) {
    if (record_index >= kPersistentRegistrationCapacity) return false;
    return impl_ == nullptr || impl_->stopAndZeroizeRecord(record_index);
}

bool ProductionUwbRadio::running() const {
    return impl_ != nullptr && impl_->run_requested;
}

bool ProductionUwbRadio::standbyReady() const {
    return impl_ != nullptr && !impl_->run_requested &&
        impl_->task_handle == nullptr && !impl_->runtime_faulted;
}

bool ProductionUwbRadio::healthy() const {
    return impl_ != nullptr && impl_->run_requested && impl_->hardware_ready &&
        !impl_->runtime_faulted;
}

bool ProductionUwbRadio::faulted() const {
    return impl_ != nullptr && impl_->runtime_faulted;
}

} // namespace production
} // namespace rangelink

#endif
