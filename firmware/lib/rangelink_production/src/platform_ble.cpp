#include "rangelink_production/platform_ble.h"
#include "rangelink_production/board_identity_bootstrap.h"

#include <new>

namespace rangelink {
namespace production {

namespace {

bool validStorageCallbacks(const ProductionBleStorageCallbacks &callbacks) {
    return callbacks.allocate != nullptr && callbacks.initialize != nullptr &&
        callbacks.destroy != nullptr && callbacks.scrub != nullptr &&
        callbacks.deallocate != nullptr;
}

bool initializeInboundRecord(void *, void *storage, size_t size) {
    if (storage == nullptr || size < sizeof(FragmentReassemblerView) + protocol::kRecordHeaderBytes ||
        size > sizeof(FragmentReassemblerView) + protocol::kMaxRecordBytes) return false;
    uint8_t *buffer = static_cast<uint8_t *>(storage) + sizeof(FragmentReassemblerView);
    new (storage) FragmentReassemblerView(buffer, size - sizeof(FragmentReassemblerView));
    return true;
}

void destroyInboundRecord(void *, void *storage, size_t size) {
    if (storage != nullptr && size >= sizeof(FragmentReassemblerView)) {
        static_cast<FragmentReassemblerView *>(storage)->~FragmentReassemblerView();
    }
}

} // namespace

ProductionBleInternalStorage::ProductionBleInternalStorage()
    : size_(0), callbacks_{}, storage_(nullptr), state_(State::Empty) {}

ProductionBleInternalStorage::ProductionBleInternalStorage(
    size_t size,
    const ProductionBleStorageCallbacks &callbacks
) : ProductionBleInternalStorage() {
    (void)configure(size, callbacks);
}

ProductionBleInternalStorage::~ProductionBleInternalStorage() {
    (void)release();
}

ProductionBleStorageStatus ProductionBleInternalStorage::configure(
    size_t size,
    const ProductionBleStorageCallbacks &callbacks
) {
    if (state_ == State::Live) {
        return ProductionBleStorageStatus::AlreadyAllocated;
    }
    if (state_ != State::Empty) return ProductionBleStorageStatus::Busy;
    if (size == 0 || !validStorageCallbacks(callbacks)) {
        return ProductionBleStorageStatus::InvalidConfiguration;
    }
    size_ = size;
    callbacks_ = callbacks;
    return ProductionBleStorageStatus::Ok;
}

ProductionBleStorageStatus ProductionBleInternalStorage::acquire() {
    if (state_ == State::Live) {
        return ProductionBleStorageStatus::AlreadyAllocated;
    }
    if (state_ != State::Empty) return ProductionBleStorageStatus::Busy;
    if (size_ == 0 || !validStorageCallbacks(callbacks_)) {
        return ProductionBleStorageStatus::InvalidConfiguration;
    }

    // Keep the candidate private until both zeroization and construction have
    // completed.  A callback that re-enters this owner observes Busy and can
    // neither alias nor release a partially initialized secret-bearing block.
    state_ = State::Allocating;
    void *candidate = callbacks_.allocate(callbacks_.context, size_);
    if (candidate == nullptr) {
        state_ = State::Empty;
        return ProductionBleStorageStatus::AllocationFailed;
    }
    callbacks_.scrub(callbacks_.context, candidate, size_);
    if (!callbacks_.initialize(callbacks_.context, candidate, size_)) {
        callbacks_.scrub(callbacks_.context, candidate, size_);
        callbacks_.deallocate(callbacks_.context, candidate);
        state_ = State::Empty;
        return ProductionBleStorageStatus::InitializationFailed;
    }
    storage_ = candidate;
    state_ = State::Live;
    return ProductionBleStorageStatus::Ok;
}

ProductionBleStorageStatus ProductionBleInternalStorage::release() {
    if (state_ == State::Empty) {
        return ProductionBleStorageStatus::NotAllocated;
    }
    if (state_ != State::Live) return ProductionBleStorageStatus::Busy;

    state_ = State::Releasing;
    void *candidate = storage_;
    storage_ = nullptr;
    callbacks_.destroy(callbacks_.context, candidate, size_);
    callbacks_.scrub(callbacks_.context, candidate, size_);
    callbacks_.deallocate(callbacks_.context, candidate);
    state_ = State::Empty;
    return ProductionBleStorageStatus::Ok;
}

void *ProductionBleInternalStorage::data() {
    return state_ == State::Live ? storage_ : nullptr;
}

const void *ProductionBleInternalStorage::data() const {
    return state_ == State::Live ? storage_ : nullptr;
}

size_t ProductionBleInternalStorage::size() const { return size_; }
bool ProductionBleInternalStorage::allocated() const {
    return state_ == State::Live && storage_ != nullptr;
}

ProductionBleStorageStatus ProductionBleInboundRecord::configure(
    const ProductionBleStorageCallbacks &callbacks
) {
    if (busy_) return ProductionBleStorageStatus::Busy;
    if (input_ != nullptr) return ProductionBleStorageStatus::AlreadyAllocated;
    ProductionBleStorageCallbacks owned_callbacks = callbacks;
    owned_callbacks.initialize = initializeInboundRecord;
    owned_callbacks.destroy = destroyInboundRecord;
    if (!validStorageCallbacks(owned_callbacks)) return ProductionBleStorageStatus::InvalidConfiguration;
    callbacks_ = owned_callbacks;
    return ProductionBleStorageStatus::Ok;
}

ProductionBleInboundRecord::~ProductionBleInboundRecord() { reset(); }

WireStatus ProductionBleInboundRecord::accept(
    const uint8_t *fragment, size_t length, uint64_t now_ms
) {
    if (busy_) return WireStatus::ResourceLimit;
    if (input_ == nullptr) {
        FragmentHeader header = {};
        const WireStatus parsed = parseFragmentHeader(fragment, length, header);
        if (parsed != WireStatus::Ok) return parsed;
        // Reject invalid initial fragments before asking the INTERNAL heap for
        // storage. A small handshake must not require a maximum-size record.
        if ((header.flags & static_cast<uint8_t>(protocol::FragmentFlag::Start)) == 0 ||
            (header.flags & static_cast<uint8_t>(protocol::FragmentFlag::Abort)) != 0 ||
            header.offset != 0 || header.transfer_id == 0 ||
            header.total_length < protocol::kRecordHeaderBytes ||
            header.total_length > protocol::kMaxRecordBytes) {
            return WireStatus::InvalidTransfer;
        }
        if (!validStorageCallbacks(callbacks_)) return WireStatus::ResourceLimit;
        busy_ = true;
        const size_t bytes = sizeof(FragmentReassemblerView) + header.total_length;
        void *candidate = callbacks_.allocate(callbacks_.context, bytes);
        if (candidate == nullptr) {
            busy_ = false;
            return WireStatus::ResourceLimit;
        }
        callbacks_.scrub(callbacks_.context, candidate, bytes);
        if (!initializeInboundRecord(nullptr, candidate, bytes)) {
            callbacks_.scrub(callbacks_.context, candidate, bytes);
            callbacks_.deallocate(callbacks_.context, candidate);
            busy_ = false;
            return WireStatus::ResourceLimit;
        }
        storage_bytes_ = bytes;
        input_ = static_cast<FragmentReassemblerView *>(candidate);
        busy_ = false;
    }
    const WireStatus accepted = input_->accept(fragment, length, now_ms);
    if (accepted != WireStatus::InProgress && accepted != WireStatus::Complete) {
        reset();
    }
    return accepted;
}

WireStatus ProductionBleInboundRecord::tick(uint64_t now_ms) {
    if (input_ == nullptr) return WireStatus::Ok;
    const WireStatus status = input_->tick(now_ms);
    if (status == WireStatus::Timeout) reset();
    return status;
}

void ProductionBleInboundRecord::reset() {
    if (busy_ || input_ == nullptr) return;
    busy_ = true;
    void *candidate = input_;
    const size_t bytes = storage_bytes_;
    input_ = nullptr;
    storage_bytes_ = 0;
    destroyInboundRecord(nullptr, candidate, bytes);
    callbacks_.scrub(callbacks_.context, candidate, bytes);
    callbacks_.deallocate(callbacks_.context, candidate);
    busy_ = false;
}

bool ProductionBleInboundRecord::complete() const {
    return input_ != nullptr && input_->complete();
}

const uint8_t *ProductionBleInboundRecord::record() const {
    return input_ != nullptr ? input_->record() : nullptr;
}

size_t ProductionBleInboundRecord::recordLength() const {
    return input_ != nullptr ? input_->recordLength() : 0;
}

} // namespace production
} // namespace rangelink

#if defined(ARDUINO_ARCH_ESP32)

#include <esp_bt.h>
#include <esp_bt_main.h>
#include <esp_heap_caps.h>
#include <new>
#include <string.h>

#include "rangelink_production/ble_capabilities.h"
#include "rangelink_production/crypto_provider.h"

// Arduino-ESP32 releases BLE controller memory before setup() unless an
// Arduino BLE library registers itself or the application provides this
// strong hook. RangeLink owns Bluedroid through the raw ESP-IDF GATT APIs, so
// no Arduino BLE constructor is linked to advertise that ownership. Once the
// core releases this memory it cannot be recovered during the same boot.
extern "C" bool bleInUse(void) { return true; }

namespace rangelink {
namespace production {
namespace {

constexpr uint16_t kGattApplicationId = 0x524c;
constexpr uint16_t kLocalAttMtu = 247;
constexpr uint16_t kReconnectAdvertisingInterval = 0x0050; // 50 ms in 0.625 ms units.
constexpr size_t kCapabilityMaximumBytes = 256;
constexpr uint64_t kPreAuthenticationDeadlineMs = 15000;

#if defined(RANGELINK_INTEGRATION)
void reportIntegrationBleHeapClass() {
    const size_t largest = heap_caps_get_largest_free_block(
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (largest < 32768) {
        Serial.println("[RANGELINK][INTEGRATION] BLE largest heap below 32 KiB");
    } else if (largest < 49152) {
        Serial.println("[RANGELINK][INTEGRATION] BLE largest heap below 48 KiB");
    } else {
        Serial.println("[RANGELINK][INTEGRATION] BLE largest heap at least 48 KiB");
    }
}
#endif

enum AttributeIndex : size_t {
    ServiceIndex = 0,
    CapabilitiesDeclarationIndex,
    CapabilitiesValueIndex,
    ControlRxDeclarationIndex,
    ControlRxValueIndex,
    ControlTxDeclarationIndex,
    ControlTxValueIndex,
    ControlTxCccdIndex,
    TelemetryDeclarationIndex,
    TelemetryValueIndex,
    TelemetryCccdIndex,
    AttributeCount,
};

static_assert(AttributeCount == 11, "handle table contract changed");
static_assert(kProductionGattMaximumFragmentBytes == kLocalAttMtu - 3U,
              "fragment buffer must match local ATT MTU");

uint16_t primary_service_uuid = ESP_GATT_UUID_PRI_SERVICE;
uint16_t characteristic_declaration_uuid = ESP_GATT_UUID_CHAR_DECLARE;
uint16_t client_configuration_uuid = ESP_GATT_UUID_CHAR_CLIENT_CONFIG;
uint8_t read_property = ESP_GATT_CHAR_PROP_BIT_READ;
uint8_t write_property = ESP_GATT_CHAR_PROP_BIT_WRITE;
uint8_t indicate_property = ESP_GATT_CHAR_PROP_BIT_INDICATE;
uint8_t notify_property = ESP_GATT_CHAR_PROP_BIT_NOTIFY;
uint8_t empty_value[1] = {};
uint8_t cccd_value[2] = {};
uint8_t capabilities[kCapabilityMaximumBytes] = {};
uint16_t capabilities_length = 0;

// ESP-IDF Bluedroid stores 128-bit UUIDs least-significant byte first.
uint8_t service_uuid[16] = {
    0x01, 0x40, 0x13, 0x3f, 0xb8, 0x54, 0x39, 0x9a,
    0x42, 0x4f, 0x6d, 0x7e, 0x01, 0x10, 0x0a, 0x7a,
};
uint8_t capabilities_uuid[16] = {
    0x01, 0x40, 0x13, 0x3f, 0xb8, 0x54, 0x39, 0x9a,
    0x42, 0x4f, 0x6d, 0x7e, 0x02, 0x10, 0x0a, 0x7a,
};
uint8_t control_rx_uuid[16] = {
    0x01, 0x40, 0x13, 0x3f, 0xb8, 0x54, 0x39, 0x9a,
    0x42, 0x4f, 0x6d, 0x7e, 0x03, 0x10, 0x0a, 0x7a,
};
uint8_t control_tx_uuid[16] = {
    0x01, 0x40, 0x13, 0x3f, 0xb8, 0x54, 0x39, 0x9a,
    0x42, 0x4f, 0x6d, 0x7e, 0x04, 0x10, 0x0a, 0x7a,
};
uint8_t telemetry_uuid[16] = {
    0x01, 0x40, 0x13, 0x3f, 0xb8, 0x54, 0x39, 0x9a,
    0x42, 0x4f, 0x6d, 0x7e, 0x05, 0x10, 0x0a, 0x7a,
};

esp_gatts_attr_db_t attribute_database[AttributeCount] = {
    {{ESP_GATT_AUTO_RSP},
     {ESP_UUID_LEN_16, reinterpret_cast<uint8_t *>(&primary_service_uuid),
      ESP_GATT_PERM_READ, ESP_UUID_LEN_128, ESP_UUID_LEN_128, service_uuid}},
    {{ESP_GATT_AUTO_RSP},
     {ESP_UUID_LEN_16, reinterpret_cast<uint8_t *>(&characteristic_declaration_uuid),
      ESP_GATT_PERM_READ, 1, 1, &read_property}},
    {{ESP_GATT_AUTO_RSP},
     {ESP_UUID_LEN_128, capabilities_uuid, ESP_GATT_PERM_READ,
      kCapabilityMaximumBytes, 0, capabilities}},
    {{ESP_GATT_AUTO_RSP},
     {ESP_UUID_LEN_16, reinterpret_cast<uint8_t *>(&characteristic_declaration_uuid),
      ESP_GATT_PERM_READ, 1, 1, &write_property}},
    {{ESP_GATT_RSP_BY_APP},
     {ESP_UUID_LEN_128, control_rx_uuid, ESP_GATT_PERM_WRITE,
      kProductionGattMaximumFragmentBytes, 0, empty_value}},
    {{ESP_GATT_AUTO_RSP},
     {ESP_UUID_LEN_16, reinterpret_cast<uint8_t *>(&characteristic_declaration_uuid),
      ESP_GATT_PERM_READ, 1, 1, &indicate_property}},
    {{ESP_GATT_AUTO_RSP},
     {ESP_UUID_LEN_128, control_tx_uuid, ESP_GATT_PERM_READ,
      kProductionGattMaximumFragmentBytes, 0, empty_value}},
    {{ESP_GATT_RSP_BY_APP},
     {ESP_UUID_LEN_16, reinterpret_cast<uint8_t *>(&client_configuration_uuid),
      ESP_GATT_PERM_READ | ESP_GATT_PERM_WRITE, 2, 2, cccd_value}},
    {{ESP_GATT_AUTO_RSP},
     {ESP_UUID_LEN_16, reinterpret_cast<uint8_t *>(&characteristic_declaration_uuid),
      ESP_GATT_PERM_READ, 1, 1, &notify_property}},
    {{ESP_GATT_AUTO_RSP},
     {ESP_UUID_LEN_128, telemetry_uuid, ESP_GATT_PERM_READ,
      kProductionGattMaximumFragmentBytes, 0, empty_value}},
    {{ESP_GATT_RSP_BY_APP},
     {ESP_UUID_LEN_16, reinterpret_cast<uint8_t *>(&client_configuration_uuid),
      ESP_GATT_PERM_READ | ESP_GATT_PERM_WRITE, 2, 2, cccd_value}},
};

esp_ble_adv_data_t advertising_data = {
    .set_scan_rsp = false,
    // A 128-bit service UUID plus flags fits the 31-byte primary payload.
    // Keep the name in scan response so Android's UUID filter is never
    // silently truncated by Bluedroid.
    .include_name = false,
    .include_txpower = false,
    .min_interval = 0x0018,
    .max_interval = 0x0028,
    .appearance = 0,
    .manufacturer_len = 0,
    .p_manufacturer_data = nullptr,
    .service_data_len = 0,
    .p_service_data = nullptr,
    .service_uuid_len = sizeof(service_uuid),
    .p_service_uuid = service_uuid,
    .flag = static_cast<uint8_t>(ESP_BLE_ADV_FLAG_GEN_DISC |
                                 ESP_BLE_ADV_FLAG_BREDR_NOT_SPT),
};

esp_ble_adv_data_t scan_response_data = {
    .set_scan_rsp = true,
    .include_name = true,
    .include_txpower = false,
    .min_interval = 0,
    .max_interval = 0,
    .appearance = 0,
    .manufacturer_len = 0,
    .p_manufacturer_data = nullptr,
    .service_data_len = 0,
    .p_service_data = nullptr,
    .service_uuid_len = 0,
    .p_service_uuid = nullptr,
    .flag = 0,
};

esp_ble_adv_params_t advertising_parameters = {
    .adv_int_min = kReconnectAdvertisingInterval,
    .adv_int_max = kReconnectAdvertisingInterval,
    .adv_type = ADV_TYPE_IND,
    .own_addr_type = BLE_ADDR_TYPE_PUBLIC,
    .peer_addr = {},
    .peer_addr_type = BLE_ADDR_TYPE_PUBLIC,
    .channel_map = ADV_CHNL_ALL,
    .adv_filter_policy = ADV_FILTER_ALLOW_SCAN_ANY_CON_ANY,
};

void *allocateBleInternalStorage(void *, size_t size) {
    static_assert(alignof(ProductionGattConnectionContext) <=
                      alignof(uint64_t),
                  "BLE typed storage requires stronger alignment");
    return heap_caps_aligned_alloc(
        alignof(uint64_t), size,
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

bool initializeGattConnectionStorage(void *, void *storage, size_t size) {
    if (storage == nullptr || size != sizeof(ProductionGattConnectionContext)) {
        return false;
    }
    ProductionGattConnectionContext *connection =
        new (storage) ProductionGattConnectionContext();
    const ProductionBleStorageCallbacks callbacks = {
        nullptr, allocateBleInternalStorage, nullptr, nullptr,
        [](void *, void *buffer, size_t length) {
            CryptoProvider::secureZero(buffer, length);
        },
        [](void *, void *buffer) { heap_caps_free(buffer); },
    };
    if (connection->reassembler.configure(callbacks) != ProductionBleStorageStatus::Ok) {
        connection->~ProductionGattConnectionContext();
        return false;
    }
    return true;
}

void destroyGattConnectionStorage(void *, void *storage, size_t size) {
    if (storage == nullptr || size != sizeof(ProductionGattConnectionContext)) return;
    static_cast<ProductionGattConnectionContext *>(storage)
        ->~ProductionGattConnectionContext();
}

bool initializeHandshakeStorage(void *, void *storage, size_t size) {
    if (storage == nullptr || size != sizeof(BoardBleHandshake)) return false;
    new (storage) BoardBleHandshake();
    return true;
}

void destroyHandshakeStorage(void *, void *storage, size_t size) {
    if (storage != nullptr && size == sizeof(BoardBleHandshake)) {
        static_cast<BoardBleHandshake *>(storage)->~BoardBleHandshake();
    }
}

bool initializeRawBleStorage(void *, void *storage, size_t size) {
    return storage != nullptr && size != 0;
}

void destroyRawBleStorage(void *, void *, size_t) {}

void scrubBleInternalStorage(void *, void *storage, size_t size) {
    if (storage != nullptr && size != 0) CryptoProvider::secureZero(storage, size);
}

void freeBleInternalStorage(void *, void *storage) {
    if (storage != nullptr) heap_caps_free(storage);
}

ProductionBleStorageCallbacks gattConnectionStorageCallbacks() {
    return {
        nullptr,
        allocateBleInternalStorage,
        initializeGattConnectionStorage,
        destroyGattConnectionStorage,
        scrubBleInternalStorage,
        freeBleInternalStorage,
    };
}

ProductionBleStorageCallbacks rawBleStorageCallbacks() {
    return {
        nullptr,
        allocateBleInternalStorage,
        initializeRawBleStorage,
        destroyRawBleStorage,
        scrubBleInternalStorage,
        freeBleInternalStorage,
    };
}

ProductionBleStorageCallbacks handshakeStorageCallbacks() {
    return {nullptr, allocateBleInternalStorage, initializeHandshakeStorage,
            destroyHandshakeStorage, scrubBleInternalStorage, freeBleInternalStorage};
}

// Keep both pieces below the observed 10 KiB fragmented-heap ceiling. Each
// connection owns independent replay history, keys and input reassembly.
static_assert(sizeof(BoardBleHandshake) <= 10240, "BLE handshake allocation too large");
static_assert(sizeof(ProductionGattConnectionContext) <= 2048,
              "BLE transport allocation too large");

} // namespace

ProductionBleGattServer *ProductionBleGattServer::active_instance_ = nullptr;

ProductionGattConnectionContext::ProductionGattConnectionContext()
    : reserved(false), ready(false), initialize_pending(false),
      disconnect_pending(false), disconnect_requested(false),
      tx_indications_enabled(false), handshake_restart_pending(false),
      telemetry_notifications_enabled(false),
      indication_inflight(false), confirmation_pending(false),
      confirmation_ok(false), congested(false), connection_id(0),
      att_mtu(protocol::kMinimumAttMtu), inbound_head(0), inbound_tail(0),
      inbound_count(0), handshake(nullptr), outbound_fragment_length(0) {
    memset(inbound, 0, sizeof(inbound));
    memset(outbound_fragment, 0, sizeof(outbound_fragment));
}

ProductionBleGattServer::ProductionBleGattServer()
    : state_(nullptr), application_(nullptr),
      outbound_record_owner_(-1),
      callback_mux_(portMUX_INITIALIZER_UNLOCKED), gatts_if_(ESP_GATT_IF_NONE),
      next_transfer_id_(1), runtime_storage_reserved_(false),
      probe_handoff_ready_(false),
      running_(false), service_ready_(false),
      advertising_(false), advertising_start_pending_(false),
      advertising_retry_at_ms_(0), advertising_configured_(false),
      scan_response_configured_(false),
      advertising_requested_(false), advertising_permitted_(false),
      faulted_(false) {
    memset(connections_, 0, sizeof(connections_));
    const ProductionBleStorageCallbacks connection_callbacks =
        gattConnectionStorageCallbacks();
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        (void)connection_storage_[index].configure(
            sizeof(ProductionGattConnectionContext), connection_callbacks);
        (void)handshake_storage_[index].configure(
            sizeof(BoardBleHandshake), handshakeStorageCallbacks());
    }
    (void)outbound_record_storage_.configure(
        kProductionGattOutboundRecordBytes, rawBleStorageCallbacks());
    memset(handles_, 0, sizeof(handles_));
    memset(callback_fragment_, 0, sizeof(callback_fragment_));
}

ProductionBleGattServer::~ProductionBleGattServer() {
    runtime_storage_reserved_ = false;
    stop();
    freeConnectionStorage();
    freeOutboundRecordStorage();
}

bool ProductionBleGattServer::allocateOneConnectionStorage() {
    size_t vacant = kProductionGattConnectionCapacity;
    portENTER_CRITICAL(&callback_mux_);
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        if (connections_[index] == nullptr &&
            !connection_storage_[index].allocated()) {
            vacant = index;
            break;
        }
    }
    portEXIT_CRITICAL(&callback_mux_);
    if (vacant == kProductionGattConnectionCapacity) return false;

    // Allocate the larger piece first so the small transport cannot split the
    // only block large enough for the handshake and replay cache.
    if (handshake_storage_[vacant].acquire() != ProductionBleStorageStatus::Ok) {
        return false;
    }
    if (connection_storage_[vacant].acquire() != ProductionBleStorageStatus::Ok) {
        (void)handshake_storage_[vacant].release();
        return false;
    }
    ProductionGattConnectionContext *candidate =
        static_cast<ProductionGattConnectionContext *>(
            connection_storage_[vacant].data());
    candidate->handshake = static_cast<BoardBleHandshake *>(handshake_storage_[vacant].data());
    bool published = candidate != nullptr;
    portENTER_CRITICAL(&callback_mux_);
    for (size_t index = 0; published &&
         index < kProductionGattConnectionCapacity; ++index) {
        published = connections_[index] != candidate;
    }
    if (published && connections_[vacant] == nullptr) {
        connections_[vacant] = candidate;
    } else {
        published = false;
    }
    portEXIT_CRITICAL(&callback_mux_);
    if (!published) {
        // Do not touch an aliased live block.  A conforming heap allocator can
        // never return such a candidate; retaining it is the fail-closed choice
        // for a corrupted allocator instead of wiping another connection.
        return false;
    }
    return true;
}

bool ProductionBleGattServer::allocateInitialConnectionStorage() {
    bool acquired_outbound = false;
    if (!outbound_record_storage_.allocated()) {
        if (outbound_record_storage_.acquire() !=
                ProductionBleStorageStatus::Ok) {
            return false;
        }
        acquired_outbound = true;
    }
    bool has_connection = false;
    portENTER_CRITICAL(&callback_mux_);
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        has_connection = has_connection || connections_[index] != nullptr;
    }
    portEXIT_CRITICAL(&callback_mux_);
    if (!has_connection && !allocateOneConnectionStorage()) {
        if (acquired_outbound) freeOutboundRecordStorage();
        return false;
    }
    return true;
}

bool ProductionBleGattServer::reserveRuntimeStorage() {
    if (running_ || active_instance_ != nullptr) return false;
    if (runtime_storage_reserved_) {
        return outbound_record_storage_.allocated() && connections_[0] != nullptr;
    }
    if (!allocateInitialConnectionStorage()) return false;
    runtime_storage_reserved_ = true;
    return true;
}

void ProductionBleGattServer::trimIdleConnectionStorage(size_t keep_count) {
    if (keep_count > kProductionGattConnectionCapacity) {
        keep_count = kProductionGattConnectionCapacity;
    }
    size_t allocated = 0;
    portENTER_CRITICAL(&callback_mux_);
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        if (connections_[index] != nullptr) ++allocated;
    }
    portEXIT_CRITICAL(&callback_mux_);
    for (size_t offset = 0; allocated > keep_count &&
         offset < kProductionGattConnectionCapacity; ++offset) {
        const size_t index = kProductionGattConnectionCapacity - 1U - offset;
        bool detached = false;
        portENTER_CRITICAL(&callback_mux_);
        ProductionGattConnectionContext *context = connections_[index];
        if (context != nullptr && !context->reserved) {
            connections_[index] = nullptr;
            detached = true;
        }
        portEXIT_CRITICAL(&callback_mux_);
        if (detached) {
            (void)connection_storage_[index].release();
            (void)handshake_storage_[index].release();
            --allocated;
        }
    }
}

void ProductionBleGattServer::freeConnectionStorage() {
    trimIdleConnectionStorage(0);
}

bool ProductionBleGattServer::acquireOutboundRecord(size_t index) {
    if (index >= kProductionGattConnectionCapacity ||
        connections_[index] == nullptr || !connections_[index]->reserved ||
        !outbound_record_storage_.allocated() || outbound_record_owner_ >= 0) {
        return false;
    }
    void *record = outbound_record_storage_.data();
    if (record == nullptr) return false;
    CryptoProvider::secureZero(record, outbound_record_storage_.size());
    outbound_record_owner_ = static_cast<int8_t>(index);
    return true;
}

void ProductionBleGattServer::releaseOutboundRecord(size_t index) {
    if (index >= kProductionGattConnectionCapacity ||
        outbound_record_owner_ != static_cast<int8_t>(index)) return;
    void *record = outbound_record_storage_.data();
    if (record != nullptr) {
        CryptoProvider::secureZero(record, outbound_record_storage_.size());
    }
    outbound_record_owner_ = -1;
}

void ProductionBleGattServer::freeOutboundRecordStorage() {
    if (outbound_record_owner_ >= 0) return;
    (void)outbound_record_storage_.release();
}

bool ProductionBleGattServer::initializeBluetoothStack() {
    esp_bt_controller_status_t controller_status = esp_bt_controller_get_status();
#if defined(RANGELINK_INTEGRATION)
    if (controller_status == ESP_BT_CONTROLLER_STATUS_IDLE) {
        Serial.println("[RANGELINK][INTEGRATION] BLE begin controller idle");
    } else if (controller_status == ESP_BT_CONTROLLER_STATUS_INITED) {
        Serial.println("[RANGELINK][INTEGRATION] BLE begin controller initialized");
    } else if (controller_status == ESP_BT_CONTROLLER_STATUS_ENABLED) {
        Serial.println("[RANGELINK][INTEGRATION] BLE begin controller enabled");
    }
#endif
    if (controller_status == ESP_BT_CONTROLLER_STATUS_IDLE) {
        const esp_err_t released = esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT);
        if (released != ESP_OK && released != ESP_ERR_INVALID_STATE) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] BLE classic memory release failed");
#endif
            return false;
        }
        esp_bt_controller_config_t configuration = BT_CONTROLLER_INIT_CONFIG_DEFAULT();
        const esp_err_t initialized = esp_bt_controller_init(&configuration);
        if (initialized != ESP_OK) {
#if defined(RANGELINK_INTEGRATION)
            if (initialized == ESP_ERR_NO_MEM) {
                Serial.println(
                    "[RANGELINK][INTEGRATION] BLE controller init out of memory");
            } else if (initialized == ESP_ERR_INVALID_STATE) {
                Serial.println(
                    "[RANGELINK][INTEGRATION] BLE controller init invalid state");
            } else if (initialized == ESP_ERR_INVALID_ARG) {
                Serial.println(
                    "[RANGELINK][INTEGRATION] BLE controller init invalid argument");
            } else if (initialized == ESP_ERR_NOT_SUPPORTED) {
                Serial.println(
                    "[RANGELINK][INTEGRATION] BLE controller init unsupported");
            } else {
                Serial.println(
                    "[RANGELINK][INTEGRATION] BLE controller init failed");
            }
            reportIntegrationBleHeapClass();
#endif
            return false;
        }
        controller_status = esp_bt_controller_get_status();
    }
    if (controller_status == ESP_BT_CONTROLLER_STATUS_INITED &&
        esp_bt_controller_enable(ESP_BT_MODE_BLE) != ESP_OK) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] BLE controller enable failed");
#endif
        return false;
    }
    if (esp_bt_controller_get_status() != ESP_BT_CONTROLLER_STATUS_ENABLED) return false;

    esp_bluedroid_status_t bluedroid_status = esp_bluedroid_get_status();
    if (bluedroid_status == ESP_BLUEDROID_STATUS_UNINITIALIZED) {
        const esp_err_t initialized = esp_bluedroid_init();
        if (initialized != ESP_OK) {
#if defined(RANGELINK_INTEGRATION)
            if (initialized == ESP_ERR_NO_MEM) {
                Serial.println(
                    "[RANGELINK][INTEGRATION] BLE host init out of memory");
            } else {
                Serial.println(
                    "[RANGELINK][INTEGRATION] BLE host init failed");
            }
            reportIntegrationBleHeapClass();
#endif
            return false;
        }
        bluedroid_status = esp_bluedroid_get_status();
    }
    if (bluedroid_status == ESP_BLUEDROID_STATUS_INITIALIZED &&
        esp_bluedroid_enable() != ESP_OK) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] BLE host enable failed");
#endif
        return false;
    }
    return esp_bluedroid_get_status() == ESP_BLUEDROID_STATUS_ENABLED;
}

bool ProductionBleGattServer::shutdownBluetoothStack() {
    // ESP-IDF documents controller init/deinit as one-shot operations within
    // a boot.  The offline health probe is followed by the normal runtime, so
    // de-initializing here would make every later begin() fail with
    // ESP_ERR_INVALID_STATE.  Disable both layers to quiesce RF and tasks that
    // can emit protocol traffic, while retaining their initialized state for
    // a same-mode re-enable.
    bool clean = true;
    esp_bluedroid_status_t bluedroid_status = esp_bluedroid_get_status();
    if (bluedroid_status == ESP_BLUEDROID_STATUS_ENABLED) {
        clean = esp_bluedroid_disable() == ESP_OK && clean;
        bluedroid_status = esp_bluedroid_get_status();
    }
    if (bluedroid_status != ESP_BLUEDROID_STATUS_INITIALIZED &&
        bluedroid_status != ESP_BLUEDROID_STATUS_UNINITIALIZED) {
        clean = false;
    }

    esp_bt_controller_status_t controller_status = esp_bt_controller_get_status();
    if (controller_status == ESP_BT_CONTROLLER_STATUS_ENABLED) {
        clean = esp_bt_controller_disable() == ESP_OK && clean;
        controller_status = esp_bt_controller_get_status();
    }
    if (controller_status != ESP_BT_CONTROLLER_STATUS_INITED &&
        controller_status != ESP_BT_CONTROLLER_STATUS_IDLE) {
        clean = false;
    }
#if defined(RANGELINK_INTEGRATION)
    if (bluedroid_status == ESP_BLUEDROID_STATUS_INITIALIZED) {
        Serial.println("[RANGELINK][INTEGRATION] BLE stop host initialized");
    } else if (bluedroid_status == ESP_BLUEDROID_STATUS_UNINITIALIZED) {
        Serial.println("[RANGELINK][INTEGRATION] BLE stop host uninitialized");
    }
    if (controller_status == ESP_BT_CONTROLLER_STATUS_INITED) {
        Serial.println("[RANGELINK][INTEGRATION] BLE stop controller initialized");
    } else if (controller_status == ESP_BT_CONTROLLER_STATUS_IDLE) {
        Serial.println("[RANGELINK][INTEGRATION] BLE stop controller idle");
    }
#endif
    return clean;
}

bool ProductionBleGattServer::beginInternal(
    PersistentState &state,
    BoardBleApplication &application,
    bool permit_advertising
) {
    if (probe_handoff_ready_) {
        if (!permit_advertising || state_ != &state ||
            application_ != &application || active_instance_ != this ||
            !service_ready_ || faulted_ || advertising_ ||
            advertising_configured_ || advertising_requested_ ||
            scan_response_configured_ ||
            advertising_permitted_ ||
            esp_bt_controller_get_status() !=
                ESP_BT_CONTROLLER_STATUS_ENABLED ||
            esp_bluedroid_get_status() != ESP_BLUEDROID_STATUS_ENABLED ||
            !allocateInitialConnectionStorage()) {
            return false;
        }
        portENTER_CRITICAL(&callback_mux_);
        probe_handoff_ready_ = false;
        running_ = true;
        advertising_requested_ = true;
        advertising_permitted_ = true;
        portEXIT_CRITICAL(&callback_mux_);
        if (esp_ble_gap_config_adv_data(&advertising_data) != ESP_OK ||
            esp_ble_gap_config_adv_data(&scan_response_data) != ESP_OK) {
            stop();
            faulted_ = true;
            return false;
        }
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] BLE probe handoff activated");
#endif
        return true;
    }
    if (running_) return state_ == &state && application_ == &application;
    if (application.state() != &state || active_instance_ != nullptr) {
        return false;
    }
    // The encoder writes a size_t; avoid depending on its width in the GATT DB.
    size_t encoded_capabilities_length = 0;
    if (!encodeProductionBoardCapabilities(
            capabilities, sizeof(capabilities), encoded_capabilities_length) ||
        encoded_capabilities_length == 0 || encoded_capabilities_length > UINT16_MAX) {
        return false;
    }
    // An offline GATT probe cannot accept a connection and therefore allocates
    // neither credential-bearing connection state nor the shared response
    // record.  A service that can advertise reserves both before any Bluetooth
    // controller, callback, or writer-visible side effect.
    if (permit_advertising && !allocateInitialConnectionStorage()) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] BLE connection storage allocation failed");
        reportIntegrationBleHeapClass();
#endif
        return false;
    }
    capabilities_length = static_cast<uint16_t>(encoded_capabilities_length);
    attribute_database[CapabilitiesValueIndex].att_desc.length = capabilities_length;

    state_ = &state;
    application_ = &application;
    application.setChannelRenewal(channel_renewal_);
    faulted_ = false;
    probe_handoff_ready_ = false;
    service_ready_ = false;
    advertising_ = false;
    advertising_start_pending_ = false;
    advertising_retry_at_ms_ = millis();
    advertising_configured_ = false;
    scan_response_configured_ = false;
    advertising_requested_ = permit_advertising;
    advertising_permitted_ = permit_advertising;
    gatts_if_ = ESP_GATT_IF_NONE;
    memset(handles_, 0, sizeof(handles_));
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        if (connections_[index] != nullptr) {
            initializeConnection(index);
            connections_[index]->reserved = false;
        }
    }
    if (!initializeBluetoothStack()) {
        (void)shutdownBluetoothStack();
        if (runtime_storage_reserved_) {
            for (size_t index = 0;
                 index < kProductionGattConnectionCapacity; ++index) {
                if (connections_[index] != nullptr) initializeConnection(index);
            }
            void *record = outbound_record_storage_.data();
            if (record != nullptr) {
                CryptoProvider::secureZero(
                    record, outbound_record_storage_.size());
            }
        } else {
            freeConnectionStorage();
            freeOutboundRecordStorage();
        }
        state_ = nullptr;
        application_ = nullptr;
        faulted_ = true;
        return false;
    }
    active_instance_ = this;
    running_ = true;
    char device_name[24] = {};
    const int name_length = snprintf(
        device_name, sizeof(device_name), "RangeLink-%02X%02X%02X",
        state.provisioning.board_id.bytes[13],
        state.provisioning.board_id.bytes[14],
        state.provisioning.board_id.bytes[15]
    );
    if (name_length <= 0 || static_cast<size_t>(name_length) >= sizeof(device_name) ||
        esp_ble_gap_register_callback(gapCallback) != ESP_OK ||
        esp_ble_gatts_register_callback(gattsCallback) != ESP_OK ||
        esp_ble_gap_set_device_name(device_name) != ESP_OK ||
        esp_ble_gatt_set_local_mtu(kLocalAttMtu) != ESP_OK ||
        (permit_advertising &&
         (esp_ble_gap_config_adv_data(&advertising_data) != ESP_OK ||
          esp_ble_gap_config_adv_data(&scan_response_data) != ESP_OK)) ||
        esp_ble_gatts_app_register(kGattApplicationId) != ESP_OK) {
        stop();
        faulted_ = true;
        return false;
    }
    return true;
}

bool ProductionBleGattServer::probeOffline(
    PersistentState &state,
    BoardBleApplication &application,
    uint32_t timeout_ms
) {
    if (timeout_ms == 0 || !beginInternal(state, application, false)) {
        return false;
    }
    const uint32_t started = millis();
    while (!ready() && !faulted() && millis() - started < timeout_ms) {
        delay(1);
    }
    const bool service_initialized = ready() && !faulted() &&
        !advertising_ && !advertising_configured_ &&
        !scan_response_configured_ &&
        !advertising_requested_ && !advertising_permitted_;
    if (!service_initialized) {
        stop();
        return false;
    }
    portENTER_CRITICAL(&callback_mux_);
    running_ = false;
    probe_handoff_ready_ = true;
    portEXIT_CRITICAL(&callback_mux_);
    return true;
}

bool ProductionBleGattServer::begin(
    PersistentState &state,
    BoardBleApplication &application
) {
    return beginInternal(state, application, true);
}

void ProductionBleGattServer::initializeConnection(size_t index) {
    if (index >= kProductionGattConnectionCapacity || connections_[index] == nullptr) return;
    ProductionGattConnectionContext &context = *connections_[index];
    context.reassembler.reset();
    context.emitter.reset();
    context.handshake->reset();
    context.application_connection.reset();
    CryptoProvider::secureZero(context.inbound, sizeof(context.inbound));
    CryptoProvider::secureZero(context.outbound_fragment,
                               sizeof(context.outbound_fragment));
    context.ready = false;
    context.initialize_pending = false;
    context.disconnect_pending = false;
    context.disconnect_requested = false;
    context.tx_indications_enabled = false;
    context.handshake_restart_pending = false;
    context.telemetry_notifications_enabled = false;
    context.indication_inflight = false;
    context.confirmation_pending = false;
    context.confirmation_ok = false;
    context.congested = false;
    context.att_mtu = protocol::kMinimumAttMtu;
    context.inbound_head = 0;
    context.inbound_tail = 0;
    context.inbound_count = 0;
    context.authentication_deadline.clear();
    context.outbound_fragment_length = 0;
}

void ProductionBleGattServer::releaseConnection(size_t index) {
    if (index >= kProductionGattConnectionCapacity || connections_[index] == nullptr) return;
    ProductionGattConnectionContext &context = *connections_[index];
    if (application_ != nullptr) application_->disconnect(*context.handshake);
    initializeConnection(index);
    releaseOutboundRecord(index);
    portENTER_CRITICAL(&callback_mux_);
    context.connection_id = 0;
    context.reserved = false;
    portEXIT_CRITICAL(&callback_mux_);
    advertising_requested_ = advertising_permitted_;
}

int ProductionBleGattServer::findConnection(uint16_t connection_id) const {
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        if (connections_[index] != nullptr && connections_[index]->reserved &&
            connections_[index]->connection_id == connection_id) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

int ProductionBleGattServer::reserveConnection(uint16_t connection_id) {
    int result = -1;
    portENTER_CRITICAL(&callback_mux_);
    if (findConnection(connection_id) < 0) {
        for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
            ProductionGattConnectionContext *candidate = connections_[index];
            if (candidate != nullptr && !candidate->reserved) {
                ProductionGattConnectionContext &context = *candidate;
                context.reserved = true;
                context.ready = false;
                context.connection_id = connection_id;
                context.initialize_pending = true;
                result = static_cast<int>(index);
                break;
            }
        }
    }
    portEXIT_CRITICAL(&callback_mux_);
    return result;
}

bool ProductionBleGattServer::enqueueFragment(
    uint16_t connection_id,
    const uint8_t *value,
    size_t length
) {
    if (value == nullptr || length < protocol::kFragmentHeaderBytes ||
        length > kProductionGattMaximumFragmentBytes) return false;
    bool queued = false;
    portENTER_CRITICAL(&callback_mux_);
    const int index = findConnection(connection_id);
    if (index >= 0) {
        ProductionGattConnectionContext &context = *connections_[index];
        if (context.ready && !context.disconnect_pending &&
            !context.disconnect_requested && context.tx_indications_enabled &&
            context.inbound_count < kProductionGattInboundQueueCapacity) {
            ProductionGattInboundFragment &slot = context.inbound[context.inbound_tail];
            memcpy(slot.bytes, value, length);
            slot.length = static_cast<uint16_t>(length);
            context.inbound_tail = static_cast<uint8_t>(
                (context.inbound_tail + 1U) % kProductionGattInboundQueueCapacity
            );
            ++context.inbound_count;
            queued = true;
        } else {
            context.disconnect_requested = true;
        }
    }
    portEXIT_CRITICAL(&callback_mux_);
    return queued;
}

bool ProductionBleGattServer::popFragment(size_t index, size_t &length) {
    length = 0;
    if (index >= kProductionGattConnectionCapacity || connections_[index] == nullptr) return false;
    bool popped = false;
    portENTER_CRITICAL(&callback_mux_);
    ProductionGattConnectionContext &context = *connections_[index];
    if (context.reserved && context.ready && context.inbound_count != 0) {
        ProductionGattInboundFragment &slot = context.inbound[context.inbound_head];
        length = slot.length;
        memcpy(callback_fragment_, slot.bytes, length);
        CryptoProvider::secureZero(&slot, sizeof(slot));
        context.inbound_head = static_cast<uint8_t>(
            (context.inbound_head + 1U) % kProductionGattInboundQueueCapacity
        );
        --context.inbound_count;
        popped = true;
    }
    portEXIT_CRITICAL(&callback_mux_);
    return popped;
}

void ProductionBleGattServer::requestDisconnect(size_t index) {
    if (index >= kProductionGattConnectionCapacity || connections_[index] == nullptr) return;
    portENTER_CRITICAL(&callback_mux_);
    if (connections_[index]->reserved) connections_[index]->disconnect_requested = true;
    portEXIT_CRITICAL(&callback_mux_);
}

ProductionBleGattServer::CompleteRecordStatus
ProductionBleGattServer::processCompleteRecord(
    size_t index, uint64_t monotonic_ms, uint64_t epoch_ms
) {
    ProductionGattConnectionContext &context = *connections_[index];
    const uint8_t *record = context.reassembler.record();
    const size_t record_length = context.reassembler.recordLength();
    if (record == nullptr || record_length == 0 || epoch_ms == 0) {
        return CompleteRecordStatus::Failed;
    }
    RecordHeader header = {};
    size_t expected_length = 0;
    if (parseRecordHeader(record, record_length, header, expected_length) != WireStatus::Ok) {
        return CompleteRecordStatus::Failed;
    }
    if (outbound_record_owner_ >= 0) return CompleteRecordStatus::Deferred;
    ScopedBleRuntimeMemoryLease memory_lease;
    if (!memory_lease.valid()) return CompleteRecordStatus::Deferred;
    if (!acquireOutboundRecord(index)) return CompleteRecordStatus::Failed;
    uint8_t *outbound_record =
        static_cast<uint8_t *>(outbound_record_storage_.data());
    const size_t outbound_capacity = outbound_record_storage_.size();
    if (outbound_record == nullptr || outbound_capacity != kProductionGattOutboundRecordBytes) {
        releaseOutboundRecord(index);
        return CompleteRecordStatus::Failed;
    }
    size_t response_length = 0;
    // Android can reopen a GATT client on the same physical BLE link. Its
    // renewed subscription is a new application connection, not permission
    // to use the old secure channel. Retire that channel before a full hello.
    portENTER_CRITICAL(&callback_mux_);
    const bool restart_requested = context.handshake_restart_pending;
    context.handshake_restart_pending = false;
    portEXIT_CRITICAL(&callback_mux_);
    if (restart_requested && context.handshake->state() == BleHandshakeState::Established &&
        header.message_type == static_cast<uint16_t>(protocol::MessageType::ClientHello) &&
        header.flags == 0 && header.sequence == 0 && !core::fixedBytesAreZero(header.request_id)) {
        application_->disconnect(*context.handshake);
        context.handshake->reset();
        context.application_connection.reset();
        context.authentication_deadline.arm(monotonic_ms, kPreAuthenticationDeadlineMs);
    }
    if (context.handshake->state() == BleHandshakeState::Idle &&
        header.message_type == static_cast<uint16_t>(protocol::MessageType::BoardIdentityRequest)) {
        RegistrationAccess *access = application_->registrationAccess();
#if defined(RANGELINK_INTEGRATION)
        Serial.printf("[RANGELINK][INTEGRATION] BLE identity window=%u configured=%u free=%u largest=%u\n",
            access != nullptr && access->windowOpen(),
            access != nullptr && access->configured(),
            static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
            static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
#endif
        if (!buildBoardIdentityResult(state_->provisioning,
                access != nullptr && access->configured() && access->windowOpen(),
                record, record_length, outbound_record, outbound_capacity, response_length)) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] BLE identity response failed");
#endif
            releaseOutboundRecord(index);
            return CompleteRecordStatus::Failed;
        }
    } else if (context.handshake->state() == BleHandshakeState::Idle &&
        header.message_type == static_cast<uint16_t>(protocol::MessageType::ClientHello)) {
        const BleHandshakeStatus status = context.handshake->acceptClientHello(
            record, record_length, state_->provisioning, epoch_ms,
            outbound_record, outbound_capacity, response_length,
            application_->handshakeWorkspace()
        );
        if (status != BleHandshakeStatus::Ok &&
            status != BleHandshakeStatus::ExactDuplicate) {
            releaseOutboundRecord(index);
            return CompleteRecordStatus::Failed;
        }
    } else if (context.handshake->state() == BleHandshakeState::AwaitingClientFinish &&
               header.message_type ==
                   static_cast<uint16_t>(protocol::MessageType::ClientFinish)) {
        const BleHandshakeStatus status = context.handshake->acceptClientFinish(
            record, record_length, epoch_ms, outbound_record,
            outbound_capacity, response_length, application_->handshakeWorkspace()
        );
        if (status != BleHandshakeStatus::Ok &&
            status != BleHandshakeStatus::ExactDuplicate) {
            releaseOutboundRecord(index);
            return CompleteRecordStatus::Failed;
        }
    } else if (context.handshake->established(epoch_ms)) {
        const BleApplicationStatus status = application_->process(
            *context.handshake, context.application_connection,
            record, record_length, epoch_ms, outbound_record,
            outbound_capacity, response_length
        );
        if (status == BleApplicationStatus::HandshakeRequired || response_length == 0) {
            releaseOutboundRecord(index);
            return CompleteRecordStatus::Failed;
        }
    } else {
        releaseOutboundRecord(index);
        return CompleteRecordStatus::Failed;
    }
    if (response_length == 0 || !beginOutbound(index, response_length)) {
        releaseOutboundRecord(index);
        return CompleteRecordStatus::Failed;
    }
    return CompleteRecordStatus::Started;
}

bool ProductionBleGattServer::beginOutbound(size_t index, size_t record_length) {
    ProductionGattConnectionContext &context = *connections_[index];
    uint8_t *outbound_record =
        static_cast<uint8_t *>(outbound_record_storage_.data());
    if (context.emitter.active() || context.indication_inflight ||
        outbound_record_owner_ != static_cast<int8_t>(index) ||
        outbound_record == nullptr || record_length == 0 ||
        record_length > outbound_record_storage_.size()) return false;
    uint32_t transfer_id = next_transfer_id_++;
    if (next_transfer_id_ == 0) next_transfer_id_ = 1;
    if (transfer_id == 0) transfer_id = next_transfer_id_++;
    return context.emitter.begin(
        outbound_record, record_length, transfer_id, context.att_mtu
    ) == WireStatus::Ok;
}

void ProductionBleGattServer::sendNextFragment(size_t index) {
    ProductionGattConnectionContext &context = *connections_[index];
    if (!context.emitter.active() || context.indication_inflight ||
        context.congested || !context.tx_indications_enabled ||
        gatts_if_ == ESP_GATT_IF_NONE || handles_[ControlTxValueIndex] == 0) return;
    size_t fragment_length = 0;
    const WireStatus emitted = context.emitter.next(
        context.outbound_fragment, sizeof(context.outbound_fragment), fragment_length
    );
    if ((emitted != WireStatus::InProgress && emitted != WireStatus::Complete) ||
        fragment_length == 0 || esp_ble_gatts_send_indicate(
            gatts_if_, context.connection_id, handles_[ControlTxValueIndex],
            static_cast<uint16_t>(fragment_length), context.outbound_fragment, true
        ) != ESP_OK) {
        requestDisconnect(index);
        return;
    }
    portENTER_CRITICAL(&callback_mux_);
    context.outbound_fragment_length = fragment_length;
    context.indication_inflight = true;
    portEXIT_CRITICAL(&callback_mux_);
}

void ProductionBleGattServer::processConnection(
    size_t index,
    uint64_t monotonic_ms,
    uint64_t epoch_ms
) {
    ProductionGattConnectionContext &context = *connections_[index];
    bool initialize = false;
    bool disconnected = false;
    bool disconnect = false;
    bool confirmation = false;
    bool confirmation_ok = false;
    portENTER_CRITICAL(&callback_mux_);
    initialize = context.initialize_pending;
    if (initialize) context.initialize_pending = false;
    disconnected = context.disconnect_pending;
    if (disconnected) context.disconnect_pending = false;
    disconnect = context.disconnect_requested;
    if (disconnect) context.disconnect_requested = false;
    confirmation = context.confirmation_pending;
    confirmation_ok = context.confirmation_ok;
    if (confirmation) {
        context.confirmation_pending = false;
        context.indication_inflight = false;
    }
    portEXIT_CRITICAL(&callback_mux_);

    if (disconnected) {
        releaseConnection(index);
        return;
    }
    if (initialize) {
        const uint16_t connection_id = context.connection_id;
        initializeConnection(index);
        portENTER_CRITICAL(&callback_mux_);
        context.reserved = true;
        context.connection_id = connection_id;
        context.authentication_deadline.arm(
            monotonic_ms, kPreAuthenticationDeadlineMs);
        context.ready = true;
        portEXIT_CRITICAL(&callback_mux_);
    }
    const bool secure_channel_expired =
        context.handshake->state() == BleHandshakeState::Established &&
        (!context.handshake->established(epoch_ms) ||
         (context.application_connection.renewal_confirm_pending &&
          epoch_ms > context.application_connection.renewal_confirm_deadline_ms));
    if (disconnect || (confirmation && !confirmation_ok) || epoch_ms == 0 ||
        secure_channel_expired) {
#if defined(RANGELINK_INTEGRATION)
        Serial.printf("[RANGELINK][INTEGRATION] BLE close state=%u requested=%u confirmationFailed=%u epochMissing=%u expired=%u\n",
            static_cast<unsigned>(context.handshake->state()), disconnect,
            confirmation && !confirmation_ok, epoch_ms == 0, secure_channel_expired);
#endif
        // Do not wait for an asynchronous DISCONNECT event to revoke an
        // expired/failed secure channel. This clears its BLE session, crosses
        // the synchronous UWB+LAN telemetry barrier, and zeroizes channel state
        // before requesting link closure.
        if (application_ != nullptr) {
            application_->disconnect(*context.handshake);
        }
        context.handshake->reset();
        context.application_connection.reset();
        context.reassembler.reset();
        context.emitter.reset();
        releaseOutboundRecord(index);
        CryptoProvider::secureZero(context.inbound, sizeof(context.inbound));
        CryptoProvider::secureZero(context.outbound_fragment,
                                   sizeof(context.outbound_fragment));
        portENTER_CRITICAL(&callback_mux_);
        context.ready = false;
        context.inbound_head = 0;
        context.inbound_tail = 0;
        context.inbound_count = 0;
        context.outbound_fragment_length = 0;
        portEXIT_CRITICAL(&callback_mux_);
        esp_ble_gatts_close(gatts_if_, context.connection_id);
        return;
    }
    if (!context.ready) return;
    if (confirmation && confirmation_ok && !context.emitter.active()) {
        // FragmentEmitter resets immediately after producing its last fragment,
        // but the shared record remains borrowed until the peer confirms that
        // indication.  Only then may another connection overwrite it.
        releaseOutboundRecord(index);
    }
    if (context.handshake->established(epoch_ms)) {
        context.authentication_deadline.clear();
    } else if (context.authentication_deadline.expired(monotonic_ms)) {
        requestDisconnect(index);
        return;
    }
    if (context.reassembler.tick(monotonic_ms) == WireStatus::Timeout) {
        requestDisconnect(index);
        return;
    }
    if (context.indication_inflight) return;
    if (context.emitter.active()) {
        sendNextFragment(index);
        return;
    }

    if (context.reassembler.complete()) {
        const CompleteRecordStatus processed =
            processCompleteRecord(index, monotonic_ms, epoch_ms);
        if (processed == CompleteRecordStatus::Deferred) return;
        context.reassembler.reset();
        if (processed != CompleteRecordStatus::Started) {
            requestDisconnect(index);
            return;
        }
        sendNextFragment(index);
        return;
    }

    size_t fragment_length = 0;
    if (!popFragment(index, fragment_length)) return;
    const WireStatus accepted = context.reassembler.accept(
        callback_fragment_, fragment_length, monotonic_ms
    );
    CryptoProvider::secureZero(callback_fragment_, fragment_length);
    if (accepted == WireStatus::Complete) {
        const CompleteRecordStatus processed =
            processCompleteRecord(index, monotonic_ms, epoch_ms);
        if (processed == CompleteRecordStatus::Deferred) return;
        context.reassembler.reset();
        if (processed != CompleteRecordStatus::Started) {
            requestDisconnect(index);
            return;
        }
        sendNextFragment(index);
    } else if (accepted == WireStatus::Aborted) {
        context.reassembler.reset();
    } else if (accepted != WireStatus::InProgress) {
#if defined(RANGELINK_INTEGRATION)
        Serial.printf("[RANGELINK][INTEGRATION] BLE reassembly failed code=%u free=%u largest=%u\n",
            static_cast<unsigned>(accepted),
            static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
            static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
#endif
        requestDisconnect(index);
    }
}

void ProductionBleGattServer::startAdvertisingIfPossible() {
    if (!running_ || faulted_) return;
    const uint32_t now_ms = millis();
    bool may_prepare = false;
    size_t connected = 0;
    portENTER_CRITICAL(&callback_mux_);
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        if (connections_[index] != nullptr && connections_[index]->reserved) ++connected;
    }
    may_prepare = advertising_permitted_ && service_ready_ &&
        advertising_configured_ && scan_response_configured_ &&
        advertising_requested_ && !advertising_ && !advertising_start_pending_ &&
        static_cast<int32_t>(now_ms - advertising_retry_at_ms_) >= 0 &&
        connected < kProductionGattConnectionCapacity;
    portEXIT_CRITICAL(&callback_mux_);
    if (!may_prepare) return;

    // A CONNECT callback may run as soon as advertising starts.  Publish one
    // fully constructed INTERNAL-RAM context first; if the second allocation
    // is unavailable the existing link continues, but second-link advertising
    // remains closed and is retried by a later owner-loop iteration.
    if (connected == 0) trimIdleConnectionStorage(1);
    size_t free_contexts = 0;
    portENTER_CRITICAL(&callback_mux_);
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        if (connections_[index] != nullptr && !connections_[index]->reserved) {
            ++free_contexts;
        }
    }
    portEXIT_CRITICAL(&callback_mux_);
    if (free_contexts == 0 && !allocateOneConnectionStorage()) {
        portENTER_CRITICAL(&callback_mux_);
        advertising_retry_at_ms_ = now_ms + 250U;
        portEXIT_CRITICAL(&callback_mux_);
        return;
    }

    bool should_start = false;
    portENTER_CRITICAL(&callback_mux_);
    connected = 0;
    free_contexts = 0;
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        if (connections_[index] != nullptr && connections_[index]->reserved) {
            ++connected;
        } else if (connections_[index] != nullptr) {
            ++free_contexts;
        }
    }
    should_start = advertising_permitted_ && service_ready_ &&
        advertising_configured_ && scan_response_configured_ &&
        advertising_requested_ && !advertising_ && !advertising_start_pending_ &&
        connected < kProductionGattConnectionCapacity && free_contexts != 0;
    if (should_start) {
        advertising_requested_ = false;
        advertising_start_pending_ = true;
    }
    portEXIT_CRITICAL(&callback_mux_);
    if (should_start && esp_ble_gap_start_advertising(&advertising_parameters) != ESP_OK) {
        portENTER_CRITICAL(&callback_mux_);
        advertising_start_pending_ = false;
        advertising_requested_ = advertising_permitted_;
        advertising_retry_at_ms_ = now_ms + 250U;
        portEXIT_CRITICAL(&callback_mux_);
    }
}

void ProductionBleGattServer::loop(uint64_t monotonic_ms, uint64_t epoch_ms) {
    if (!running_) return;
    if (application_ != nullptr) channel_renewal_.tick(*application_, epoch_ms);
    RegistrationAccess *access = application_ != nullptr ? application_->registrationAccess() : nullptr;
    if (access != nullptr) access->tick(monotonic_ms);
    const uint16_t interval = access != nullptr && access->windowOpen()
        ? 0xA0 : kReconnectAdvertisingInterval;
    // Reconnect advertising uses 50 ms after long absences. The physical
    // registration window retains its 100-150 ms interval.
    if (!advertising_start_pending_ && advertising_parameters.adv_int_min != interval) {
        if (!advertising_ || esp_ble_gap_stop_advertising() == ESP_OK) {
            advertising_parameters.adv_int_min = interval;
            advertising_parameters.adv_int_max = interval == 0xA0
                ? 0xF0 : kReconnectAdvertisingInterval;
        }
    }
    // The runtime owner expires application leases before entering GATT,
    // including when GATT is stopped or a start attempt fails.
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        if (connections_[index] != nullptr && connections_[index]->reserved) {
            processConnection(index, monotonic_ms, epoch_ms);
        }
    }
    startAdvertisingIfPossible();
}

void ProductionBleGattServer::stop() {
    BleRenewalMemoryGate::cancelRuntimeWait();
    channel_renewal_.cancel();
    if (!running_ && active_instance_ != this) return;
    portENTER_CRITICAL(&callback_mux_);
    running_ = false;
    probe_handoff_ready_ = false;
    advertising_requested_ = false;
    advertising_permitted_ = false;
    portEXIT_CRITICAL(&callback_mux_);
    if (advertising_) (void)esp_ble_gap_stop_advertising();
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        if (connections_[index] != nullptr && connections_[index]->reserved &&
            gatts_if_ != ESP_GATT_IF_NONE) {
            (void)esp_ble_gatts_close(gatts_if_, connections_[index]->connection_id);
        }
        releaseConnection(index);
    }
    if (handles_[ServiceIndex] != 0) {
        (void)esp_ble_gatts_stop_service(handles_[ServiceIndex]);
    }
    if (gatts_if_ != ESP_GATT_IF_NONE) (void)esp_ble_gatts_app_unregister(gatts_if_);
    const bool stack_stopped = shutdownBluetoothStack();
    gatts_if_ = ESP_GATT_IF_NONE;
    service_ready_ = false;
    advertising_ = false;
    advertising_start_pending_ = false;
    advertising_retry_at_ms_ = millis();
    advertising_configured_ = false;
    scan_response_configured_ = false;
    state_ = nullptr;
    application_ = nullptr;
    faulted_ = faulted_ || !stack_stopped;
    memset(handles_, 0, sizeof(handles_));
    if (active_instance_ == this) active_instance_ = nullptr;
    if (runtime_storage_reserved_) {
        void *record = outbound_record_storage_.data();
        if (record != nullptr) {
            CryptoProvider::secureZero(record, outbound_record_storage_.size());
        }
    } else {
        freeConnectionStorage();
        freeOutboundRecordStorage();
    }
}

bool ProductionBleGattServer::running() const { return running_; }
bool ProductionBleGattServer::ready() const { return running_ && service_ready_; }
bool ProductionBleGattServer::faulted() const { return faulted_; }

size_t ProductionBleGattServer::connectedCount() const {
    size_t count = 0;
    portENTER_CRITICAL(&callback_mux_);
    for (size_t index = 0; index < kProductionGattConnectionCapacity; ++index) {
        if (connections_[index] != nullptr && connections_[index]->reserved) ++count;
    }
    portEXIT_CRITICAL(&callback_mux_);
    return count;
}

void ProductionBleGattServer::gapCallback(
    esp_gap_ble_cb_event_t event,
    esp_ble_gap_cb_param_t *param
) {
    if (active_instance_ != nullptr) active_instance_->onGapEvent(event, param);
}

void ProductionBleGattServer::gattsCallback(
    esp_gatts_cb_event_t event,
    esp_gatt_if_t gatts_if,
    esp_ble_gatts_cb_param_t *param
) {
    if (active_instance_ != nullptr) {
        active_instance_->onGattsEvent(event, gatts_if, param);
    }
}

void ProductionBleGattServer::onGapEvent(
    esp_gap_ble_cb_event_t event,
    esp_ble_gap_cb_param_t *param
) {
    if (param == nullptr || !running_) return;
    portENTER_CRITICAL(&callback_mux_);
    if (event == ESP_GAP_BLE_ADV_DATA_SET_COMPLETE_EVT) {
        advertising_configured_ = param->adv_data_cmpl.status == ESP_BT_STATUS_SUCCESS;
        faulted_ = faulted_ || !advertising_configured_;
    } else if (event == ESP_GAP_BLE_SCAN_RSP_DATA_SET_COMPLETE_EVT) {
        scan_response_configured_ =
            param->scan_rsp_data_cmpl.status == ESP_BT_STATUS_SUCCESS;
        faulted_ = faulted_ || !scan_response_configured_;
    } else if (event == ESP_GAP_BLE_ADV_START_COMPLETE_EVT) {
        advertising_start_pending_ = false;
        advertising_ = param->adv_start_cmpl.status == ESP_BT_STATUS_SUCCESS;
        if (!advertising_) {
            advertising_requested_ = advertising_permitted_;
            advertising_retry_at_ms_ = millis() + 250U;
        }
    } else if (event == ESP_GAP_BLE_ADV_STOP_COMPLETE_EVT) {
        advertising_ = false;
        advertising_start_pending_ = false;
        advertising_requested_ = advertising_permitted_;
    }
    portEXIT_CRITICAL(&callback_mux_);
}

void ProductionBleGattServer::onGattsEvent(
    esp_gatts_cb_event_t event,
    esp_gatt_if_t gatts_if,
    esp_ble_gatts_cb_param_t *param
) {
    if (param == nullptr || !running_) return;
    if (event == ESP_GATTS_REG_EVT) {
        if (param->reg.status != ESP_GATT_OK || param->reg.app_id != kGattApplicationId) {
            faulted_ = true;
            return;
        }
        gatts_if_ = gatts_if;
        if (esp_ble_gatts_create_attr_tab(
                attribute_database, gatts_if_, AttributeCount, 0) != ESP_OK) {
            faulted_ = true;
        }
        return;
    }
    if (gatts_if_ == ESP_GATT_IF_NONE ||
        (gatts_if != ESP_GATT_IF_NONE && gatts_if != gatts_if_)) return;

    switch (event) {
        case ESP_GATTS_READ_EVT: {
            esp_gatt_status_t status = ESP_GATT_INVALID_HANDLE;
            esp_gatt_rsp_t response = {};
            response.attr_value.handle = param->read.handle;
            const bool tx = param->read.handle == handles_[ControlTxCccdIndex];
            const bool telemetry =
                param->read.handle == handles_[TelemetryCccdIndex];
            if (tx || telemetry) {
                uint16_t value = 0;
                portENTER_CRITICAL(&callback_mux_);
                const int index = findConnection(param->read.conn_id);
                if (index >= 0) {
                    if (tx && connections_[index]->tx_indications_enabled) value = 2;
                    if (telemetry &&
                        connections_[index]->telemetry_notifications_enabled) value = 1;
                    status = param->read.offset <= 2 ? ESP_GATT_OK
                                                    : ESP_GATT_INVALID_OFFSET;
                }
                portEXIT_CRITICAL(&callback_mux_);
                if (status == ESP_GATT_OK) {
                    const uint8_t encoded[2] = {
                        static_cast<uint8_t>(value & 0xffU),
                        static_cast<uint8_t>((value >> 8U) & 0xffU),
                    };
                    response.attr_value.offset = param->read.offset;
                    response.attr_value.len = static_cast<uint16_t>(
                        2U - param->read.offset
                    );
                    if (response.attr_value.len != 0) {
                        memcpy(response.attr_value.value,
                               encoded + param->read.offset,
                               response.attr_value.len);
                    }
                }
            }
            if (param->read.need_rsp) {
                (void)esp_ble_gatts_send_response(
                    gatts_if_, param->read.conn_id, param->read.trans_id,
                    status, &response
                );
            }
            break;
        }
        case ESP_GATTS_CREAT_ATTR_TAB_EVT:
            if (param->add_attr_tab.status != ESP_GATT_OK ||
                param->add_attr_tab.num_handle != AttributeCount) {
                faulted_ = true;
            } else {
                memcpy(handles_, param->add_attr_tab.handles, sizeof(handles_));
                if (esp_ble_gatts_start_service(handles_[ServiceIndex]) != ESP_OK) {
                    faulted_ = true;
                }
            }
            break;
        case ESP_GATTS_START_EVT:
            portENTER_CRITICAL(&callback_mux_);
            service_ready_ = param->start.status == ESP_GATT_OK;
            faulted_ = faulted_ || !service_ready_;
            portEXIT_CRITICAL(&callback_mux_);
            break;
        case ESP_GATTS_CONNECT_EVT:
            portENTER_CRITICAL(&callback_mux_);
            advertising_ = false;
            advertising_start_pending_ = false;
            advertising_requested_ = advertising_permitted_;
            portEXIT_CRITICAL(&callback_mux_);
            if (reserveConnection(param->connect.conn_id) < 0) {
                (void)esp_ble_gatts_close(gatts_if_, param->connect.conn_id);
            }
            break;
        case ESP_GATTS_DISCONNECT_EVT: {
            portENTER_CRITICAL(&callback_mux_);
            const int index = findConnection(param->disconnect.conn_id);
            if (index >= 0) {
                connections_[index]->ready = false;
                connections_[index]->disconnect_pending = true;
            }
            // Disconnecting one link does not stop advertising for another
            // free slot. Reissuing start here caused INVALID_STATE and used
            // to permanently fault the server during multi-phone retries.
            advertising_requested_ = advertising_permitted_;
            portEXIT_CRITICAL(&callback_mux_);
            break;
        }
        case ESP_GATTS_MTU_EVT: {
            uint16_t mtu = param->mtu.mtu;
            if (mtu < protocol::kMinimumAttMtu) mtu = protocol::kMinimumAttMtu;
            if (mtu > kLocalAttMtu) mtu = kLocalAttMtu;
            portENTER_CRITICAL(&callback_mux_);
            const int index = findConnection(param->mtu.conn_id);
            if (index >= 0) connections_[index]->att_mtu = mtu;
            portEXIT_CRITICAL(&callback_mux_);
            break;
        }
        case ESP_GATTS_WRITE_EVT: {
            esp_gatt_status_t status = ESP_GATT_INVALID_HANDLE;
            if (param->write.is_prep) {
                status = ESP_GATT_REQ_NOT_SUPPORTED;
            } else if (param->write.handle == handles_[ControlRxValueIndex]) {
                status = enqueueFragment(
                    param->write.conn_id, param->write.value, param->write.len
                ) ? ESP_GATT_OK : ESP_GATT_NO_RESOURCES;
            } else if (param->write.handle == handles_[ControlTxCccdIndex] ||
                       param->write.handle == handles_[TelemetryCccdIndex]) {
                if (param->write.len != 2) {
                    status = ESP_GATT_INVALID_ATTR_LEN;
                } else {
                    const uint16_t value = static_cast<uint16_t>(
                        param->write.value[0] |
                        (static_cast<uint16_t>(param->write.value[1]) << 8U)
                    );
                    const bool tx = param->write.handle == handles_[ControlTxCccdIndex];
                    const bool valid = tx ? (value == 0 || value == 2)
                                          : (value == 0 || value == 1);
                    portENTER_CRITICAL(&callback_mux_);
                    const int index = findConnection(param->write.conn_id);
                    if (valid && index >= 0) {
                        if (tx) {
                            ProductionGattConnectionContext &context = *connections_[index];
                            context.handshake_restart_pending = context.handshake_restart_pending ||
                                context.tx_indications_enabled;
                            context.tx_indications_enabled = value == 2;
                        }
                        else connections_[index]->telemetry_notifications_enabled = value == 1;
                        status = ESP_GATT_OK;
                    } else {
                        status = ESP_GATT_REQ_NOT_SUPPORTED;
                    }
                    portEXIT_CRITICAL(&callback_mux_);
                }
            }
            if (param->write.need_rsp) {
                (void)esp_ble_gatts_send_response(
                    gatts_if_, param->write.conn_id, param->write.trans_id,
                    status, nullptr
                );
            }
            break;
        }
        case ESP_GATTS_CONF_EVT: {
            portENTER_CRITICAL(&callback_mux_);
            const int index = findConnection(param->conf.conn_id);
            if (index >= 0) {
                connections_[index]->confirmation_ok =
                    param->conf.status == ESP_GATT_OK;
                connections_[index]->confirmation_pending = true;
            }
            portEXIT_CRITICAL(&callback_mux_);
            break;
        }
        case ESP_GATTS_CONGEST_EVT: {
            portENTER_CRITICAL(&callback_mux_);
            const int index = findConnection(param->congest.conn_id);
            if (index >= 0) connections_[index]->congested = param->congest.congested;
            portEXIT_CRITICAL(&callback_mux_);
            break;
        }
        case ESP_GATTS_UNREG_EVT:
            gatts_if_ = ESP_GATT_IF_NONE;
            break;
        default:
            break;
    }
}

} // namespace production
} // namespace rangelink

#endif
