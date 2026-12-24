#pragma once

#include <atomic>
#include "rangelink_production/ble_application.h"

namespace rangelink {
namespace production {

// ECC and TLS/BLE record processing share scarce INTERNAL allocator space.
// Runtime callers never wait: a busy lease defers one loop iteration. A
// waiting runtime caller has priority over the worker's next ECC operation.
class BleRenewalMemoryGate {
public:
    static bool tryRuntime();
    static bool tryTlsRecord();
    static void releaseRuntime();
    static bool tryWorker();
    static void releaseWorker();
    static void cancelRuntimeWait();
    static void reserveForTlsHandshake(bool reserved);
    static bool workerAdmissionAllowed();
    // Set/released by the runtime owner around the worker's INTERNAL stack.
    static void reserveWorkerStack(bool reserved);
};

class ScopedBleRuntimeMemoryLease {
public:
    ScopedBleRuntimeMemoryLease() : acquired_(BleRenewalMemoryGate::tryRuntime()) {}
    ~ScopedBleRuntimeMemoryLease() { if (acquired_) BleRenewalMemoryGate::releaseRuntime(); }
    bool valid() const { return acquired_; }
    ScopedBleRuntimeMemoryLease(const ScopedBleRuntimeMemoryLease &) = delete;
    ScopedBleRuntimeMemoryLease &operator=(const ScopedBleRuntimeMemoryLease &) = delete;
private:
    bool acquired_;
};

// Dynamic TLS buffers must wait for the entire worker stack lifetime, not
// just an individual ECC operation. BLE polling can still make progress.
class ScopedTlsRecordMemoryLease {
public:
    ScopedTlsRecordMemoryLease() : acquired_(BleRenewalMemoryGate::tryTlsRecord()) {}
    ~ScopedTlsRecordMemoryLease() { if (acquired_) BleRenewalMemoryGate::releaseRuntime(); }
    bool valid() const { return acquired_; }
    ScopedTlsRecordMemoryLease(const ScopedTlsRecordMemoryLease &) = delete;
    ScopedTlsRecordMemoryLease &operator=(const ScopedTlsRecordMemoryLease &) = delete;
private:
    bool acquired_;
};

// One bounded crypto worker serves both GATT peers. Only executePendingWork()
// runs off the runtime owner; it never dereferences application/state/GATT data.
class BleChannelRenewal final {
public:
    BleChannelRenewal();
    BleChannelRenewal(const BleChannelRenewal &) = delete;
    BleChannelRenewal &operator=(const BleChannelRenewal &) = delete;

    ~BleChannelRenewal();
    bool startWorker();
    void executePendingWork();
    void tick(const BoardBleApplication &application, uint64_t now_epoch_ms);
    void cancel(const uint8_t *owner_binding = nullptr);
    bool retireForTlsHandshake();
    void releaseCompletedTask();
    static bool isRequest(uint16_t message_type);

    BleApplicationStatus request(
        BoardBleApplication &application, BoardBleHandshake &handshake,
        BleApplicationConnectionState &connection, const OpenedRecord &opened,
        uint64_t now_epoch_ms, uint8_t *body, size_t capacity,
        size_t &length, uint16_t &response_type);
    BleApplicationStatus commit(
        BoardBleApplication &application, BoardBleHandshake &handshake,
        BleApplicationConnectionState &connection, const uint8_t *record, size_t length,
        uint64_t now_epoch_ms, uint8_t *plaintext, size_t plaintext_capacity,
        uint8_t *response, size_t response_capacity, size_t &response_length);

private:
    enum class Work : uint32_t { Idle, HelloQueued, Running, Yielded, Complete, Failed, Owned, Retiring };
    std::atomic<Work> work_;
    std::atomic<bool> cancelled_;
    void *task_;
    bool active_;
    uint8_t phase_;
    uint8_t record_index_;
    uint8_t renewal_nonce_[32];
    uint8_t owner_binding_[32];
    uint8_t input_fingerprint_[32];
    core::FixedBytes<16> registration_id_;
    core::FixedBytes<16> session_handle_;
    uint32_t credential_generation_;
    uint64_t status_generation_;
    uint32_t policy_revision_;
    uint64_t start_generation_;
    uint64_t started_at_ms_;
    uint64_t deadline_ms_;
    struct WorkerData;
    WorkerData *data_;
    struct WorkerTask;
    WorkerTask *task_memory_;
    bool releaseTask();

    bool allocateWork();
    bool releaseWork();
    bool performHandshake();

    bool current(const BoardBleApplication &application, uint64_t now_epoch_ms) const;
    bool take(Work expected);
    void clearOwned();
    void queue(uint8_t phase, const uint8_t *record, size_t length, uint64_t epoch_ms);
    static void workerEntry(void *argument);
};

} // namespace production
} // namespace rangelink
