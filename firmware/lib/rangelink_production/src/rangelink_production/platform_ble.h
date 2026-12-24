#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/wire.h"

namespace rangelink {
namespace production {

// Small, allocator-independent lifecycle primitive used by the ESP32 GATT
// server for credential-bearing INTERNAL-RAM blocks.  Keeping the ownership
// protocol outside the Arduino guard lets the same zeroize-before-reuse/free
// contract run under the native sanitizers with an adversarial allocator.
enum class ProductionBleStorageStatus : uint8_t {
    Ok = 0,
    AlreadyAllocated,
    NotAllocated,
    Busy,
    InvalidConfiguration,
    AllocationFailed,
    InitializationFailed,
};

struct ProductionBleStorageCallbacks {
    void *context;
    void *(*allocate)(void *context, size_t size);
    bool (*initialize)(void *context, void *storage, size_t size);
    void (*destroy)(void *context, void *storage, size_t size);
    void (*scrub)(void *context, void *storage, size_t size);
    void (*deallocate)(void *context, void *storage);
};

class ProductionBleInternalStorage {
public:
    ProductionBleInternalStorage();
    ProductionBleInternalStorage(
        size_t size,
        const ProductionBleStorageCallbacks &callbacks
    );
    ~ProductionBleInternalStorage();

    ProductionBleInternalStorage(const ProductionBleInternalStorage &) = delete;
    ProductionBleInternalStorage &operator=(
        const ProductionBleInternalStorage &
    ) = delete;

    ProductionBleStorageStatus configure(
        size_t size,
        const ProductionBleStorageCallbacks &callbacks
    );
    ProductionBleStorageStatus acquire();
    ProductionBleStorageStatus release();

    void *data();
    const void *data() const;
    size_t size() const;
    bool allocated() const;

private:
    enum class State : uint8_t {
        Empty = 0,
        Allocating,
        Live,
        Releasing,
    };

    size_t size_;
    ProductionBleStorageCallbacks callbacks_;
    void *storage_;
    State state_;
};

// A link retains keys and replay history while idle, but only a transfer owns
// an input record sized to its validated length. Each link has a distinct owner; completed data
// remains live until its consumer explicitly resets it.
class ProductionBleInboundRecord {
public:
    ProductionBleInboundRecord() = default;
    ~ProductionBleInboundRecord();
    ProductionBleInboundRecord(const ProductionBleInboundRecord &) = delete;
    ProductionBleInboundRecord &operator=(const ProductionBleInboundRecord &) = delete;
    ProductionBleStorageStatus configure(
        const ProductionBleStorageCallbacks &callbacks
    );
    WireStatus accept(const uint8_t *fragment, size_t length, uint64_t now_ms);
    WireStatus tick(uint64_t now_ms);
    void reset();
    bool complete() const;
    const uint8_t *record() const;
    size_t recordLength() const;

private:
    // A record is a leaf allocation. Keep its destruction separate from the
    // generic GATT owner, which itself contains this record; a shared generic
    // destroy dispatch would form an unbounded cycle in the stack call graph.
    FragmentReassemblerView *input_ = nullptr;
    size_t storage_bytes_ = 0;
    bool busy_ = false;
    ProductionBleStorageCallbacks callbacks_{};
};

} // namespace production
} // namespace rangelink

#if defined(ARDUINO_ARCH_ESP32)

#include <Arduino.h>
#include <esp_gap_ble_api.h>
#include <esp_gatt_common_api.h>
#include <esp_gatts_api.h>

#include "rangelink_production/ble_application.h"
#include "rangelink_production/ble_channel_renewal.h"
#include "rangelink_production/admission_control.h"
#include "rangelink_production/ble_handshake.h"
#include "rangelink_production/board_identity_bootstrap.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/wire.h"

namespace rangelink {
namespace production {

constexpr size_t kProductionGattConnectionCapacity = 2;
constexpr size_t kProductionGattInboundQueueCapacity = 4;
constexpr size_t kProductionGattMaximumFragmentBytes = 244; // local ATT MTU 247 - 3
// The certificate bootstrap uses this one shared buffer, while handshake and
// application caches retain their smaller per-connection bounds.
constexpr size_t kProductionGattOutboundRecordBytes = kBoardIdentityRecordBytes;
static_assert(kProductionGattOutboundRecordBytes >= kBleHandshakeRecordBytes &&
              kProductionGattOutboundRecordBytes >= kBleResponseCacheBytes,
              "Shared outbound storage must cover each response type");

struct ProductionGattInboundFragment {
    uint16_t length;
    uint8_t bytes[kProductionGattMaximumFragmentBytes];
};

struct ProductionGattConnectionContext {
    bool reserved;
    bool ready;
    bool initialize_pending;
    bool disconnect_pending;
    bool disconnect_requested;
    bool tx_indications_enabled;
    bool handshake_restart_pending;
    bool telemetry_notifications_enabled;
    bool indication_inflight;
    bool confirmation_pending;
    bool confirmation_ok;
    bool congested;
    uint16_t connection_id;
    uint16_t att_mtu;
    uint8_t inbound_head;
    uint8_t inbound_tail;
    uint8_t inbound_count;
    AbsoluteAdmissionDeadline authentication_deadline;
    ProductionGattInboundFragment inbound[kProductionGattInboundQueueCapacity];
    ProductionBleInboundRecord reassembler;
    FragmentEmitter emitter;
    BoardBleHandshake *handshake;
    BleApplicationConnectionState application_connection;
    uint8_t outbound_fragment[kProductionGattMaximumFragmentBytes];
    size_t outbound_fragment_length;

    ProductionGattConnectionContext();
};

class ProductionBleGattServer {
public:
    ProductionBleGattServer();
    ~ProductionBleGattServer();

    // Initializes the controller, Bluedroid, application, attribute table and
    // GATT service and waits for the asynchronous service-ready callback.
    // Advertising is never configured or started by this probe. The validated
    // enabled stack is suspended logically and handed to begin() without a
    // second Bluedroid enable/registration cycle in the same boot.
    bool probeOffline(
        PersistentState &state,
        BoardBleApplication &application,
        uint32_t timeout_ms
    );
    // Reserves and zero-initializes the large credential-bearing connection
    // buffers before Wi-Fi/LAN fragment the internal heap. No controller,
    // callback, service or advertisement is started by this operation.
    bool reserveRuntimeStorage();
    bool begin(PersistentState &state, BoardBleApplication &application);
    void loop(uint64_t monotonic_ms, uint64_t epoch_ms);
    void stop();

    bool running() const;
    bool ready() const;
    bool faulted() const;
    size_t connectedCount() const;

private:
    enum class CompleteRecordStatus : uint8_t {
        Started = 0,
        Deferred,
        Failed,
    };

    static ProductionBleGattServer *active_instance_;

    PersistentState *state_;
    BoardBleApplication *application_;
    BleChannelRenewal channel_renewal_;
    // A free context is always allocated from INTERNAL RAM before advertising,
    // but a second context is allocated only while a first link is live and a
    // second connection can actually be accepted. The bounded response record
    // is exclusive across links: indication confirmation makes responses
    // naturally serial, while each link retains its own handshake/channel and
    // inbound reassembly state.
    ProductionGattConnectionContext *connections_[kProductionGattConnectionCapacity];
    ProductionBleInternalStorage connection_storage_[kProductionGattConnectionCapacity];
    ProductionBleInternalStorage handshake_storage_[kProductionGattConnectionCapacity];
    ProductionBleInternalStorage outbound_record_storage_;
    int8_t outbound_record_owner_;
    mutable portMUX_TYPE callback_mux_;
    esp_gatt_if_t gatts_if_;
    uint16_t handles_[11];
    uint32_t next_transfer_id_;
    bool runtime_storage_reserved_;
    bool probe_handoff_ready_;
    bool running_;
    bool service_ready_;
    bool advertising_;
    bool advertising_start_pending_;
    uint32_t advertising_retry_at_ms_;
    bool advertising_configured_;
    bool scan_response_configured_;
    bool advertising_requested_;
    bool advertising_permitted_;
    bool faulted_;
    uint8_t callback_fragment_[kProductionGattMaximumFragmentBytes];

    static void gapCallback(esp_gap_ble_cb_event_t event, esp_ble_gap_cb_param_t *param);
    static void gattsCallback(
        esp_gatts_cb_event_t event,
        esp_gatt_if_t gatts_if,
        esp_ble_gatts_cb_param_t *param
    );
    void onGapEvent(esp_gap_ble_cb_event_t event, esp_ble_gap_cb_param_t *param);
    void onGattsEvent(
        esp_gatts_cb_event_t event,
        esp_gatt_if_t gatts_if,
        esp_ble_gatts_cb_param_t *param
    );

    bool initializeBluetoothStack();
    bool shutdownBluetoothStack();
    bool beginInternal(
        PersistentState &state,
        BoardBleApplication &application,
        bool permit_advertising
    );
    bool allocateOneConnectionStorage();
    bool allocateInitialConnectionStorage();
    void trimIdleConnectionStorage(size_t keep_count);
    void freeConnectionStorage();
    bool acquireOutboundRecord(size_t index);
    void releaseOutboundRecord(size_t index);
    void freeOutboundRecordStorage();
    void initializeConnection(size_t index);
    void releaseConnection(size_t index);
    int findConnection(uint16_t connection_id) const;
    int reserveConnection(uint16_t connection_id);
    bool enqueueFragment(uint16_t connection_id, const uint8_t *value, size_t length);
    bool popFragment(size_t index, size_t &length);
    void requestDisconnect(size_t index);
    void processConnection(size_t index, uint64_t monotonic_ms, uint64_t epoch_ms);
    CompleteRecordStatus processCompleteRecord(
        size_t index, uint64_t monotonic_ms, uint64_t epoch_ms);
    bool beginOutbound(size_t index, size_t record_length);
    void sendNextFragment(size_t index);
    void startAdvertisingIfPossible();
};

} // namespace production
} // namespace rangelink

#endif
