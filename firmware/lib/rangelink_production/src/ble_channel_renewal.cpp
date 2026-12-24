#include "rangelink_production/ble_channel_renewal.h"

#include <string.h>
#include <new>
#include <stdlib.h>
#include "rangelink_production/byte_order.h"
#include "rangelink_production/cbor.h"
#if defined(ARDUINO_ARCH_ESP32)
#include <esp_heap_caps.h>
#include <freertos/FreeRTOS.h>
// Renewal timing uses millis() in every ESP32 build, including production.
#include <Arduino.h>
#include <freertos/task.h>
#endif

namespace rangelink {
namespace production {
namespace {
using protocol::MessageType;
using protocol::RecordFlag;
std::atomic<uint32_t> crypto_memory_owner{0};
std::atomic<bool> runtime_memory_waiting{false};
std::atomic<bool> tls_handshake_reserved{false};
std::atomic<bool> worker_stack_reserved{false};

bool key(CborReader &reader, uint64_t expected) {
    uint64_t value = 0;
    return reader.readUnsigned(value) == CborStatus::Ok && value == expected;
}
bool fixed(CborReader &reader, uint8_t *output, size_t size) {
    const uint8_t *value = nullptr;
    size_t length = 0;
    if (reader.readBytes(value, length) != CborStatus::Ok || length != size) return false;
    memcpy(output, value, size);
    return true;
}
bool equal(const uint8_t *a, const uint8_t *b, size_t size) {
    return CryptoProvider::constantTimeEqual(a, b, size);
}
bool nonzero(const uint8_t *value, size_t size) {
    uint8_t aggregate = 0;
    for (size_t i = 0; i < size; ++i) aggregate |= value[i];
    return aggregate != 0;
}
struct Request {
    uint8_t nonce[32];
    uint64_t phase;
    core::FixedBytes<16> registration;
    uint64_t credential;
    core::FixedBytes<16> session;
    const uint8_t *record;
    size_t length;
    ~Request() { CryptoProvider::secureZero(this, sizeof(*this)); }
};
bool parse(const OpenedRecord &opened, Request &request) {
    CborReader reader(opened.body, opened.body_length);
    size_t fields = 0;
    return reader.readMapHeader(fields) == CborStatus::Ok && fields == 6 &&
        key(reader, 0) && fixed(reader, request.nonce, 32) && nonzero(request.nonce, 32) &&
        key(reader, 1) && reader.readUnsigned(request.phase) == CborStatus::Ok && request.phase <= 3 && request.phase != 1 &&
        key(reader, 2) && fixed(reader, request.registration.bytes, 16) &&
        key(reader, 3) && reader.readUnsigned(request.credential) == CborStatus::Ok &&
        request.credential != 0 && request.credential <= UINT32_MAX &&
        key(reader, 4) && fixed(reader, request.session.bytes, 16) &&
        key(reader, 5) && reader.readBytes(request.record, request.length) == CborStatus::Ok &&
        request.length <= protocol::kBleRenewalInnerRecordMaxBytes && reader.finished() &&
        (request.phase == 0 ? request.length != 0 : request.length == 0);
}
bool digest(const uint8_t *value, size_t length, uint8_t output[32]) {
    const ByteSpan span = {value, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}
class PlaintextWipe {
public:
    PlaintextWipe(uint8_t *value, size_t size) : value_(value), size_(size) {}
    ~PlaintextWipe() { CryptoProvider::secureZero(value_, size_); }
private:
    uint8_t *value_;
    size_t size_;
};
}

bool BleRenewalMemoryGate::tryRuntime() {
    runtime_memory_waiting.store(true, std::memory_order_release);
    uint32_t expected = 0;
    if (!crypto_memory_owner.compare_exchange_strong(expected, 2, std::memory_order_acq_rel)) return false;
    runtime_memory_waiting.store(false, std::memory_order_release);
    return true;
}
void BleRenewalMemoryGate::releaseRuntime() { crypto_memory_owner.store(0, std::memory_order_release); }
bool BleRenewalMemoryGate::tryTlsRecord() {
    // Do not publish runtime_memory_waiting here: the worker must be able to
    // finish its next ECC operation and retire its stack before TLS resumes.
    if (worker_stack_reserved.load(std::memory_order_acquire)) return false;
    return tryRuntime();
}
void BleRenewalMemoryGate::reserveWorkerStack(bool reserved) {
    worker_stack_reserved.store(reserved, std::memory_order_release);
}
bool BleRenewalMemoryGate::tryWorker() {
    if (!workerAdmissionAllowed() || runtime_memory_waiting.load(std::memory_order_acquire)) return false;
    uint32_t expected = 0;
    return crypto_memory_owner.compare_exchange_strong(expected, 1, std::memory_order_acq_rel);
}
void BleRenewalMemoryGate::releaseWorker() { crypto_memory_owner.store(0, std::memory_order_release); }
void BleRenewalMemoryGate::cancelRuntimeWait() { runtime_memory_waiting.store(false, std::memory_order_release); }
void BleRenewalMemoryGate::reserveForTlsHandshake(bool reserved) { tls_handshake_reserved.store(reserved, std::memory_order_release); }
bool BleRenewalMemoryGate::workerAdmissionAllowed() { return !tls_handshake_reserved.load(std::memory_order_acquire); }

struct BleChannelRenewal::WorkerData {
    // This state lives in the same private INTERNAL allocation as the
    // original request and is scrubbed by releaseWork on every exit.
    enum class Step : uint8_t { Verify, Generate, Sign, Derive, Done } step;
    uint8_t ephemeral_private[32], ephemeral_public[65], nonce[32], connection[4], transcript[32];
    uint64_t resume_ms;
    uint8_t input[160];
    size_t input_length;
    uint8_t output[256];
    size_t output_length;
    uint8_t context[32];
    uint8_t client_identity[65];
    uint8_t board_private[32];
    uint8_t client_ephemeral[65];
    uint8_t client_signature[64];
    ChannelSecrets secrets;
    uint8_t binding[32];
    uint64_t expiry;
    uint32_t longest_crypto_ms;
};

struct BleChannelRenewal::WorkerTask {
#if defined(ARDUINO_ARCH_ESP32)
    StaticTask_t task_control;
    StackType_t stack[4096 / sizeof(StackType_t)];
#endif
};

BleChannelRenewal::BleChannelRenewal()
    : work_(Work::Owned), cancelled_(false), task_(nullptr), active_(false), phase_(0),
      record_index_(UINT8_MAX), credential_generation_(0), status_generation_(0),
      policy_revision_(0), start_generation_(0), started_at_ms_(0), deadline_ms_(0), data_(nullptr), task_memory_(nullptr) {
    clearOwned();
}

BleChannelRenewal::~BleChannelRenewal() {
    cancel();
    // Firmware owns this service for the process lifetime; native fixtures
    // execute work synchronously and therefore always release here.
    (void)releaseWork();
}

bool BleChannelRenewal::allocateWork() {
    if (data_ != nullptr || !BleRenewalMemoryGate::workerAdmissionAllowed()) return false;
#if defined(ARDUINO_ARCH_ESP32)
    // Leave a bounded reserve for the live TLS/GATT record paths while ECC
    // allocates its temporary MPIs. A failed preparation never extends expiry.
    if (heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) <
        sizeof(WorkerData) + sizeof(WorkerTask) + 4096U) return false;
    void *memory = heap_caps_malloc(sizeof(WorkerData), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
#else
    void *memory = malloc(sizeof(WorkerData));
#endif
    if (memory == nullptr) return false;
    data_ = ::new (memory) WorkerData{};
    return true;
}

bool BleChannelRenewal::releaseTask() {
#if defined(ARDUINO_ARCH_ESP32)
    if (task_ != nullptr) {
        if (eTaskGetState(static_cast<TaskHandle_t>(task_)) != eSuspended) return false;
        vTaskDelete(static_cast<TaskHandle_t>(task_));
        task_ = nullptr;
    }
    if (task_memory_ != nullptr) {
        CryptoProvider::secureZero(task_memory_, sizeof(WorkerTask));
        heap_caps_free(task_memory_);
        task_memory_ = nullptr;
    }
#else
    (void)task_memory_;
#endif
    BleRenewalMemoryGate::reserveWorkerStack(false);
    return true;
}

bool BleChannelRenewal::releaseWork() {
    if (!releaseTask()) return false;
    if (data_ == nullptr) return true;
    data_->~WorkerData();
    CryptoProvider::secureZero(data_, sizeof(WorkerData));
#if defined(ARDUINO_ARCH_ESP32)
    heap_caps_free(data_);
#else
    free(data_);
#endif
    data_ = nullptr;
    return true;
}

bool BleChannelRenewal::startWorker() {
#if defined(ARDUINO_ARCH_ESP32)
    if (data_ == nullptr || task_ != nullptr) return false;
    BleRenewalMemoryGate::reserveWorkerStack(true);
    task_memory_ = static_cast<WorkerTask *>(heap_caps_malloc(sizeof(WorkerTask), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    if (task_memory_ == nullptr) {
        BleRenewalMemoryGate::reserveWorkerStack(false);
        return false;
    }
    task_ = xTaskCreateStaticPinnedToCore(workerEntry, "rangelink-renew",
        sizeof(task_memory_->stack), this, tskIDLE_PRIORITY + 1,
        task_memory_->stack, &task_memory_->task_control, 0);
    if (task_ == nullptr) {
        (void)releaseTask();
        return false;
    }
    return true;
#else
    return data_ != nullptr && task_ == nullptr;
#endif
}

void BleChannelRenewal::workerEntry(void *argument) {
#if defined(ARDUINO_ARCH_ESP32)
    auto *self = static_cast<BleChannelRenewal *>(argument);
    self->executePendingWork();
    vTaskSuspend(nullptr);
#else
    (void)argument;
#endif
}

bool BleChannelRenewal::take(Work expected) {
    return work_.compare_exchange_strong(expected, Work::Owned, std::memory_order_acq_rel);
}

void BleChannelRenewal::clearOwned() {
    CryptoProvider::secureZero(renewal_nonce_, sizeof(renewal_nonce_));
    CryptoProvider::secureZero(owner_binding_, sizeof(owner_binding_));
    CryptoProvider::secureZero(input_fingerprint_, sizeof(input_fingerprint_));
    core::clearFixedBytes(registration_id_);
    core::clearFixedBytes(session_handle_);
    credential_generation_ = 0;
    status_generation_ = 0;
    policy_revision_ = 0;
    start_generation_ = 0;
    started_at_ms_ = 0;
    deadline_ms_ = 0;
    phase_ = 0;
    record_index_ = UINT8_MAX;
    active_ = false;
    cancelled_.store(false, std::memory_order_release);
    work_.store(releaseWork() ? Work::Idle : Work::Retiring, std::memory_order_release);
}

void BleChannelRenewal::cancel(const uint8_t *owner_binding) {
    if (!active_ || (owner_binding != nullptr && !equal(owner_binding, owner_binding_, 32))) return;
    cancelled_.store(true, std::memory_order_release);
    const Work state = work_.load(std::memory_order_acquire);
    if (state != Work::Running && state != Work::Owned && take(state)) clearOwned();
}

bool BleChannelRenewal::retireForTlsHandshake() {
    cancel();
    if (!active_ && work_.load(std::memory_order_acquire) == Work::Retiring && releaseWork()) {
        work_.store(Work::Idle, std::memory_order_release);
    }
    return !active_ && work_.load(std::memory_order_acquire) == Work::Idle;
}

bool BleChannelRenewal::current(const BoardBleApplication &application, uint64_t now) const {
    if (!active_ || application.state_ == nullptr || record_index_ >= kPersistentRegistrationCapacity ||
        now == 0 || now < started_at_ms_ || now > deadline_ms_) return false;
    const PersistentRegistration &registration = application.state_->registrations[record_index_];
    const ProductionBleSession &session = application.sessions_[record_index_];
    return productionRangingSessionAuthorized(registration, &session, record_index_, now) &&
        core::fixedBytesEqual(registration.registration_id, registration_id_) &&
        registration.credential_generation == credential_generation_ &&
        registration.status_generation == status_generation_ && registration.policy_revision == policy_revision_ &&
        session.start_generation == start_generation_ &&
        core::fixedBytesEqual(session.session_handle, session_handle_) &&
        equal(session.owner_channel_binding, owner_binding_, 32);
}

void BleChannelRenewal::releaseCompletedTask() {
    const Work state = work_.load(std::memory_order_acquire);
    if (state == Work::Yielded || state == Work::Complete ||
        state == Work::Failed || state == Work::Retiring) (void)releaseTask();
}

void BleChannelRenewal::tick(const BoardBleApplication &application, uint64_t now) {
    releaseCompletedTask();
    if (!active_ && work_.load(std::memory_order_acquire) == Work::Retiring && releaseWork()) {
        work_.store(Work::Idle, std::memory_order_release);
    }
    if (active_ && (cancelled_.load(std::memory_order_acquire) || !current(application, now))) {
        cancel();
        return;
    }
    // Merely yielding the CPU still pins the 4 KiB stack and blocks TLS.
    // Allow the LAN owner to flush the newest samples before the next scalar
    // operation. Neither the transaction nor the old channel gets extended.
    if (active_ && work_.load(std::memory_order_acquire) == Work::Yielded &&
        task_ == nullptr && data_ != nullptr) {
        if (!data_->resume_ms) data_->resume_ms = core::saturatingAddMilliseconds(now, 35);
        if (now < data_->resume_ms || !BleRenewalMemoryGate::workerAdmissionAllowed()) return;
        data_->resume_ms = 0;
        work_.store(Work::HelloQueued, std::memory_order_release);
        if (!startWorker()) work_.store(Work::Failed, std::memory_order_release);
    }
}

void BleChannelRenewal::queue(uint8_t phase, const uint8_t *record, size_t length, uint64_t epoch) {
    phase_ = phase;
    data_->expiry = core::saturatingAddMilliseconds(epoch, protocol::kBleChannelLifetimeMs);
    data_->input_length = length;
    memcpy(data_->input, record, length);
    work_.store(Work::HelloQueued, std::memory_order_release);
    if (!startWorker()) work_.store(Work::Failed, std::memory_order_release);
}

bool BleChannelRenewal::performHandshake() {
    WorkerData &data = *data_;
    auto operation = [this, &data](auto calculate) {
        while (!BleRenewalMemoryGate::tryWorker()) {
            if (cancelled_.load(std::memory_order_acquire)) return false;
#if defined(ARDUINO_ARCH_ESP32)
            vTaskDelay(1);
#else
            return false;
#endif
        }
#if defined(ARDUINO_ARCH_ESP32)
        const uint32_t started = millis();
#endif
        const bool valid = !cancelled_.load(std::memory_order_acquire) && calculate();
#if defined(ARDUINO_ARCH_ESP32)
        const uint32_t duration = millis() - started;
        if (duration > data.longest_crypto_ms) data.longest_crypto_ms = duration;
#else
        (void)data;
#endif
        BleRenewalMemoryGate::releaseWorker();
#if defined(ARDUINO_ARCH_ESP32)
        // Hand the next allocation opportunity to pending TLS or a returning
        // phone before starting another memory-intensive scalar operation.
        vTaskDelay(1);
#endif
        return valid;
    };
    using Step = WorkerData::Step;
    if (data.step == Step::Verify) {
        const ByteSpan client_parts[] = {{data.context, 32}, {data.client_ephemeral, 65}};
        if (!operation([&] { return verifyDomainSeparated(data.client_identity, protocol::kBleRenewalClientSignatureDomain,
            client_parts, 2, data.client_signature) == CryptoStatus::Ok; })) return false;
        data.step = Step::Generate;
        return true;
    }
    if (data.step == Step::Generate) {
        if (!operation([&] { return CryptoProvider::generateP256KeyPair(data.ephemeral_private, data.ephemeral_public) == CryptoStatus::Ok; }) ||
            CryptoProvider::randomBytes(data.nonce, 32) != CryptoStatus::Ok ||
            CryptoProvider::randomBytes(data.connection, 4) != CryptoStatus::Ok || !nonzero(data.connection, 4)) return false;
        data.step = Step::Sign;
        return true;
    }
    if (data.step == Step::Derive) {
        HandshakeInputs inputs{};
        PlaintextWipe wipe(reinterpret_cast<uint8_t *>(&inputs), sizeof(inputs));
        if (!operation([&] { return CryptoProvider::p256Ecdh(data.ephemeral_private, data.client_ephemeral,
                inputs.ecdh_shared_secret) == CryptoStatus::Ok; })) return false;
        memcpy(inputs.client_nonce, data.context, 32);
        memcpy(inputs.server_nonce, data.nonce, 32);
        memcpy(inputs.hello_transcript_hash, data.transcript, 32);
        inputs.connection_id = readBe32(data.connection);
        if (deriveChannelSecrets(inputs, data.secrets) != CryptoStatus::Ok) return false;
        const ByteSpan binding_parts[] = {{data.transcript, 32}, {data.secrets.secure_channel_id, 16}};
        if (hashDomainSeparated(protocol::kBleRenewalBindingDomain, binding_parts, 2, data.binding) != CryptoStatus::Ok) return false;
        data.step = Step::Done;
        return true;
    }
    if (data.step != Step::Sign) return false;
    uint8_t signature[64]{};
    PlaintextWipe wipe(signature, sizeof(signature));
    auto encode = [&](bool signed_body) {
        CborWriter writer(data.output, sizeof(data.output));
        writer.writeMapHeader(signed_body ? 5 : 4);
        writer.writeUnsigned(0); writer.writeBytes(data.ephemeral_public, 65);
        writer.writeUnsigned(1); writer.writeBytes(data.nonce, 32);
        writer.writeUnsigned(2); writer.writeBytes(data.connection, 4);
        writer.writeUnsigned(3); writer.writeUnsigned(data.expiry);
        if (signed_body) { writer.writeUnsigned(4); writer.writeBytes(signature, 64); }
        data.output_length = writer.size();
        return writer.ok();
    };
    if (!encode(false)) return false;
    const ByteSpan server_parts[] = {{data.context, 32}, {data.input, data.input_length},
        {data.output, data.output_length}};
    if (!operation([&] { return signDomainSeparated(data.board_private, protocol::kBleRenewalServerSignatureDomain,
        server_parts, 3, signature) == CryptoStatus::Ok; }) || !encode(true)) return false;
    CryptoProvider::secureZero(data.board_private, sizeof(data.board_private));
    const ByteSpan transcript_parts[] = {{data.context, 32}, {data.input, data.input_length},
        {data.output, data.output_length}};
    if (hashDomainSeparated(protocol::kBleRenewalTranscriptDomain, transcript_parts, 3,
        data.transcript) != CryptoStatus::Ok) return false;
    data.step = Step::Derive;
    return true;
}

void BleChannelRenewal::executePendingWork() {
    Work expected = Work::HelloQueued;
    if (!work_.compare_exchange_strong(expected, Work::Running, std::memory_order_acq_rel)) return;
    const bool valid = !cancelled_.load(std::memory_order_acquire) && performHandshake() &&
        !cancelled_.load(std::memory_order_acquire);
    if (valid && data_->step != WorkerData::Step::Done) {
        work_.store(Work::Yielded, std::memory_order_release);
        return;
    }
    CryptoProvider::secureZero(data_->ephemeral_private, sizeof(data_->ephemeral_private));
    CryptoProvider::secureZero(data_->board_private, sizeof(data_->board_private));
    CryptoProvider::secureZero(data_->input, sizeof(data_->input));
    if (!valid) {
        CryptoProvider::secureZero(&data_->secrets, sizeof(data_->secrets));
        CryptoProvider::secureZero(data_->output, sizeof(data_->output));
        data_->output_length = 0;
    }
#if defined(RANGELINK_INTEGRATION)
    if (data_->longest_crypto_ms < 250U) Serial.println("[RANGELINK][INTEGRATION] BLE renewal crypto slice below 250ms");
    else if (data_->longest_crypto_ms < 500U) Serial.println("[RANGELINK][INTEGRATION] BLE renewal crypto slice below 500ms");
    else Serial.println("[RANGELINK][INTEGRATION] BLE renewal crypto slice at least 500ms");
    Serial.printf("[RANGELINK][INTEGRATION] BLE renewal worker ok=%u stack_free=%u heap_free=%u\n",
        valid ? 1U : 0U, static_cast<unsigned>(uxTaskGetStackHighWaterMark(nullptr)),
        static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
#endif
    work_.store(valid ? Work::Complete : Work::Failed, std::memory_order_release);
}

bool BleChannelRenewal::isRequest(uint16_t type) {
    return type == static_cast<uint16_t>(MessageType::ChannelRenewalQuery) ||
        type == static_cast<uint16_t>(MessageType::ChannelRenewalRequest) ||
        type == static_cast<uint16_t>(MessageType::ChannelRenewalConfirm);
}

BleApplicationStatus BleChannelRenewal::request(
    BoardBleApplication &application, BoardBleHandshake &handshake,
    BleApplicationConnectionState &connection, const OpenedRecord &opened,
    uint64_t now, uint8_t *body, size_t capacity, size_t &length, uint16_t &response_type
) {
    length = 0;
    tick(application, now);
    CborReader reader(opened.body, opened.body_length);
    CborWriter writer(body, capacity);
    size_t fields = 0;
    if (opened.header.message_type == static_cast<uint16_t>(MessageType::ChannelRenewalQuery)) {
        uint64_t version = 0;
        if (reader.readMapHeader(fields) != CborStatus::Ok || fields != 1 || !key(reader, 0) ||
            reader.readUnsigned(version) != CborStatus::Ok || version != protocol::kBleRenewalVersion ||
            !reader.finished()) return BleApplicationStatus::InvalidBody;
        writer.writeMapHeader(3);
        writer.writeUnsigned(0); writer.writeUnsigned(protocol::kBleRenewalVersion);
        writer.writeUnsigned(1); writer.writeUnsigned(protocol::kBleChannelLifetimeMs);
        writer.writeUnsigned(2); writer.writeUnsigned(protocol::kBleRenewAheadMs);
        response_type = static_cast<uint16_t>(MessageType::ChannelRenewalCapabilities);
        connection.renewal_negotiated = true;
    } else if (opened.header.message_type == static_cast<uint16_t>(MessageType::ChannelRenewalConfirm)) {
        uint8_t nonce[32] = {}, binding[32] = {};
        const bool valid = connection.renewal_confirm_pending &&
            now <= connection.renewal_confirm_deadline_ms &&
            reader.readMapHeader(fields) == CborStatus::Ok && fields == 2 &&
            key(reader, 0) && fixed(reader, nonce, 32) && key(reader, 1) && fixed(reader, binding, 32) &&
            reader.finished() && equal(nonce, connection.renewal_nonce, 32) &&
            equal(binding, handshake.secureChannelBinding(), 32);
        CryptoProvider::secureZero(nonce, sizeof(nonce));
        CryptoProvider::secureZero(binding, sizeof(binding));
        if (!valid) return BleApplicationStatus::Unauthorized;
        writer.writeMapHeader(3);
        writer.writeUnsigned(0); writer.writeBytes(opened.header.request_id.bytes, 16);
        writer.writeUnsigned(1); writer.writeUnsigned(opened.header.sequence);
        writer.writeUnsigned(2); writer.writeUnsigned(application.state_->board_revision);
        response_type = static_cast<uint16_t>(MessageType::Ack);
        connection.renewal_confirm_pending = false;
        connection.renewal_confirm_deadline_ms = 0;
        CryptoProvider::secureZero(connection.renewal_nonce, sizeof(connection.renewal_nonce));
    } else {
        Request incoming = {};
        if (!connection.renewal_negotiated || !parse(opened, incoming)) return BleApplicationStatus::InvalidBody;
        uint8_t state = 0; // pending
        const uint8_t *inner = nullptr;
        size_t inner_length = 0;
        const bool same = active_ && equal(owner_binding_, handshake.secureChannelBinding(), 32) &&
            equal(renewal_nonce_, incoming.nonce, 32) &&
            core::fixedBytesEqual(registration_id_, incoming.registration) &&
            credential_generation_ == incoming.credential && core::fixedBytesEqual(session_handle_, incoming.session);
        if (incoming.phase == 3) {
            if (same) cancel();
            state = 3;
        } else if (incoming.phase == 0 && !active_) {
            int index = -1;
            for (size_t i = 0; i < kPersistentRegistrationCapacity; ++i) {
                const auto &registration = application.state_->registrations[i];
                const auto &session = application.sessions_[i];
                if (productionRangingSessionAuthorized(registration, &session, i, now) &&
                    core::fixedBytesEqual(registration.registration_id, incoming.registration) &&
                    core::fixedBytesEqual(registration.device_id, handshake.clientDeviceId()) &&
                    equal(registration.identity_public_key, handshake.clientIdentityPublicKey(), 65) &&
                    registration.credential_generation == incoming.credential &&
                    core::fixedBytesEqual(session.session_handle, incoming.session) &&
                    equal(session.owner_channel_binding, handshake.secureChannelBinding(), 32)) index = static_cast<int>(i);
            }
            if (index < 0) return BleApplicationStatus::Forbidden;
            uint8_t generation[4] = {}, expected_nonce[32] = {};
            writeBe32(generation, static_cast<uint32_t>(incoming.credential));
            const ByteSpan parts[] = {{handshake.secureChannelBinding(), 32}, {incoming.nonce, 32},
                {handshake.clientDeviceId().bytes, 16}, {incoming.registration.bytes, 16},
                {generation, sizeof(generation)}, {incoming.session.bytes, 16}};
            const bool valid = hashDomainSeparated(protocol::kBleRenewalContextDomain, parts, 6, expected_nonce) == CryptoStatus::Ok;
            if (!valid || !take(Work::Idle)) return BleApplicationStatus::ResourceLimit;
            if (!allocateWork()) {
                clearOwned(); return BleApplicationStatus::ResourceLimit;
            }
            CborReader hello(incoming.record, incoming.length);
            size_t hello_fields = 0;
            if (incoming.length > sizeof(data_->input) ||
                validateCanonicalCbor(incoming.record, incoming.length) != CborStatus::Ok ||
                hello.readMapHeader(hello_fields) != CborStatus::Ok || hello_fields != 2 ||
                !key(hello, 0) || !fixed(hello, data_->client_ephemeral, 65) ||
                !key(hello, 1) || !fixed(hello, data_->client_signature, 64) || !hello.finished() ||
                !digest(incoming.record, incoming.length, input_fingerprint_)) {
                clearOwned(); return BleApplicationStatus::InvalidBody;
            }
            memcpy(data_->context, expected_nonce, 32);
            memcpy(data_->client_identity, handshake.clientIdentityPublicKey(), 65);
            memcpy(data_->board_private, application.state_->provisioning.board_identity_private_key, 32);
            CryptoProvider::secureZero(expected_nonce, sizeof(expected_nonce));
            const auto &registration = application.state_->registrations[index];
            const auto &session = application.sessions_[index];
            active_ = true;
            record_index_ = static_cast<uint8_t>(index);
            memcpy(renewal_nonce_, incoming.nonce, 32);
            memcpy(owner_binding_, handshake.secureChannelBinding(), 32);
            registration_id_ = incoming.registration;
            session_handle_ = incoming.session;
            credential_generation_ = static_cast<uint32_t>(incoming.credential);
            status_generation_ = registration.status_generation;
            policy_revision_ = registration.policy_revision;
            start_generation_ = session.start_generation;
            started_at_ms_ = now;
            deadline_ms_ = core::saturatingAddMilliseconds(now, protocol::kBleRenewalTransactionLifetimeMs);
            if (deadline_ms_ > handshake.expiresAtMs()) deadline_ms_ = handshake.expiresAtMs();
            queue(0, incoming.record, incoming.length, now);
        } else if (!same) {
            state = 2; // another phone owns the bounded worker transaction
        } else {
            if (!current(application, now) || cancelled_.load(std::memory_order_acquire)) {
                cancel();
                return BleApplicationStatus::Expired;
            }
            Work work = work_.load(std::memory_order_acquire);
            if (work == Work::Failed) { cancel(); return BleApplicationStatus::Unauthorized; }
            if (incoming.phase == 0) {
                uint8_t fingerprint[32] = {};
                const bool exact = digest(incoming.record, incoming.length, fingerprint) &&
                    equal(fingerprint, input_fingerprint_, 32);
                CryptoProvider::secureZero(fingerprint, sizeof(fingerprint));
                if (!exact) return BleApplicationStatus::IdempotencyConflict;
            }
            if (work == Work::Complete) {
                state = 1;
                inner = data_->output;
                inner_length = data_->output_length;
            }
        }
        writer.writeMapHeader(4);
        writer.writeUnsigned(0); writer.writeBytes(incoming.nonce, 32);
        writer.writeUnsigned(1); writer.writeUnsigned(incoming.phase);
        writer.writeUnsigned(2); writer.writeUnsigned(state);
        writer.writeUnsigned(3); writer.writeBytes(inner, inner_length);
        response_type = static_cast<uint16_t>(MessageType::ChannelRenewalResult);
    }
    length = writer.size();
    return writer.ok() ? BleApplicationStatus::Ok : BleApplicationStatus::ResourceLimit;
}

BleApplicationStatus BleChannelRenewal::commit(
    BoardBleApplication &application, BoardBleHandshake &handshake,
    BleApplicationConnectionState &connection, const uint8_t *record, size_t length,
    uint64_t now, uint8_t *plaintext, size_t plaintext_capacity,
    uint8_t *response, size_t response_capacity, size_t &response_length
) {
    response_length = 0;
    PlaintextWipe wipe(plaintext, plaintext_capacity);
    if (connection.renewal_confirm_pending) {
        if (now > connection.renewal_confirm_deadline_ms) return BleApplicationStatus::Expired;
        RecordHeader header = {};
        size_t expected_length = 0;
        OpenedRecord duplicate = {};
        if (parseRecordHeader(record, length, header, expected_length) != WireStatus::Ok ||
            handshake.secureChannel().open(record, length, plaintext, plaintext_capacity, duplicate) != SecureRecordStatus::ExactDuplicate ||
            header.sequence != connection.last_request_sequence ||
            !core::fixedBytesEqual(header.request_id, connection.last_request_id) ||
            handshake.secureChannel().nextTransmitSequence() != connection.last_response_sequence + 1U) return BleApplicationStatus::InvalidRecord;
        response_length = handshake.secureChannel().lastEncodedRecordLength();
        if (response_length > response_capacity) { response_length = 0; return BleApplicationStatus::ResourceLimit; }
        memcpy(response, handshake.secureChannel().lastEncodedRecord(), response_length);
        return BleApplicationStatus::ExactDuplicate;
    }
    if (!connection.renewal_negotiated || !current(application, now) ||
        !equal(owner_binding_, handshake.secureChannelBinding(), 32) ||
        cancelled_.load(std::memory_order_acquire) || data_ == nullptr || !take(Work::Complete)) return BleApplicationStatus::InvalidState;
    OpenedRecord opened = {};
    size_t expected_length = 0;
    uint8_t aead_nonce[12] = {};
    writeBe32(aead_nonce, data_->secrets.connection_id);
    writeBe64(aead_nonce + 4, 1);
    const bool decrypted = parseRecordHeader(record, length, opened.header, expected_length) == WireStatus::Ok &&
        opened.header.sequence == 1 && opened.header.body_length <= plaintext_capacity &&
        expected_length == length && length == protocol::kRecordHeaderBytes + opened.header.body_length + protocol::kAeadTagBytes &&
        CryptoProvider::aes256GcmDecrypt(data_->secrets.client_to_server_key, aead_nonce,
            record, protocol::kRecordHeaderBytes, record + protocol::kRecordHeaderBytes,
            opened.header.body_length, record + protocol::kRecordHeaderBytes + opened.header.body_length,
            plaintext) == CryptoStatus::Ok &&
        validateCanonicalCbor(plaintext, opened.header.body_length) == CborStatus::Ok;
    CryptoProvider::secureZero(aead_nonce, sizeof(aead_nonce));
    opened.body = plaintext;
    opened.body_length = decrypted ? opened.header.body_length : 0;
    uint8_t nonce[32] = {}, old_binding[32] = {}, new_binding[32] = {};
    CborReader reader(opened.body, opened.body_length);
    size_t fields = 0;
    const bool valid = decrypted && opened.header.sequence == 1 &&
        opened.header.message_type == static_cast<uint16_t>(MessageType::ChannelRenewalCommit) &&
        opened.header.flags == static_cast<uint16_t>(RecordFlag::Encrypted) &&
        now < data_->expiry && data_->expiry > handshake.expiresAtMs() &&
        equal(data_->client_identity, handshake.clientIdentityPublicKey(), 65) &&
        reader.readMapHeader(fields) == CborStatus::Ok && fields == 3 &&
        key(reader, 0) && fixed(reader, nonce, 32) && key(reader, 1) && fixed(reader, old_binding, 32) &&
        key(reader, 2) && fixed(reader, new_binding, 32) && reader.finished() &&
        equal(nonce, renewal_nonce_, 32) && equal(old_binding, owner_binding_, 32) &&
        equal(new_binding, data_->binding, 32);
    CryptoProvider::secureZero(nonce, sizeof(nonce));
    CryptoProvider::secureZero(old_binding, sizeof(old_binding));
    CryptoProvider::secureZero(new_binding, sizeof(new_binding));
    if (!valid) { clearOwned(); return BleApplicationStatus::Unauthorized; }
    uint8_t result_body[128] = {};
    CborWriter writer(result_body, sizeof(result_body));
    writer.writeMapHeader(3);
    writer.writeUnsigned(0); writer.writeBytes(renewal_nonce_, 32);
    writer.writeUnsigned(1); writer.writeBytes(data_->binding, 32);
    writer.writeUnsigned(2); writer.writeUnsigned(data_->expiry);
    core::MessageFingerprint commit_fingerprint{};
    RecordHeader result_header = opened.header;
    result_header.message_type = static_cast<uint16_t>(MessageType::ChannelRenewalCommitted);
    result_header.flags = static_cast<uint16_t>(RecordFlag::Encrypted) | static_cast<uint16_t>(RecordFlag::Response);
    result_header.body_length = static_cast<uint32_t>(writer.size());
    const size_t result_length = protocol::kRecordHeaderBytes + writer.size() + protocol::kAeadTagBytes;
    writeBe32(aead_nonce, data_->secrets.connection_id);
    writeBe64(aead_nonce + 4, 1);
    const bool sealed = writer.ok() && result_length <= response_capacity &&
        encodeRecordHeader(result_header, response) == WireStatus::Ok &&
        CryptoProvider::aes256GcmEncrypt(data_->secrets.server_to_client_key, aead_nonce,
            response, protocol::kRecordHeaderBytes, result_body, writer.size(),
            response + protocol::kRecordHeaderBytes, response + protocol::kRecordHeaderBytes + writer.size()) == CryptoStatus::Ok &&
        digest(record, length, commit_fingerprint.bytes);
    CryptoProvider::secureZero(result_body, sizeof(result_body));
    CryptoProvider::secureZero(aead_nonce, sizeof(aead_nonce));
    if (!sealed || !handshake.adoptRenewal(data_->secrets, data_->binding, data_->expiry, now,
        commit_fingerprint, response, result_length)) {
        clearOwned(); response_length = 0; return BleApplicationStatus::CryptoFailure;
    }
    response_length = result_length;
    // No session ID/address/key/index/start-generation change and no radio
    // teardown. The runtime owner has not yielded since current() was checked.
    ProductionBleSession &session = application.sessions_[record_index_];
    memcpy(session.owner_channel_binding, handshake.secureChannelBinding(), 32);
    session.channel_expires_at_ms = handshake.expiresAtMs();
    connection.reset();
    connection.renewal_negotiated = true;
    connection.renewal_confirm_pending = true;
    connection.renewal_confirm_deadline_ms = core::saturatingAddMilliseconds(now, 5000);
    memcpy(connection.renewal_nonce, renewal_nonce_, 32);
    connection.last_request_sequence = 1;
    connection.last_response_sequence = 1;
    connection.last_request_id = opened.header.request_id;
    clearOwned();
    return BleApplicationStatus::Ok;
}

} // namespace production
} // namespace rangelink
