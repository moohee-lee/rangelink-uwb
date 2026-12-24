#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"

namespace rangelink {
namespace core {

constexpr size_t kLeaseSchedulerCapacity = 8;

enum class LeaseRequestStatus : uint8_t {
    Accepted = 0,
    NotFound,
    NotEligible,
    InvalidTimeout,
    CapacityFull,
};

enum class RoundOutcome : uint8_t {
    None = 0,
    Success,
    Timeout,
    ProtocolError,
    Yield,
};

enum class SchedulerAction : uint8_t {
    None = 0,
    Acquired,
    Continued,
    Switched,
    Released,
};

struct SchedulerDecision {
    SchedulerAction action;
    bool has_previous;
    DeviceId previous_device;
    bool has_active;
    DeviceId active_device;
};

struct LeaseDeviceSnapshot {
    bool occupied;
    bool eligible;
    bool requested;
    bool active;
    bool removal_pending;
    DeviceId device_id;
    uint64_t expires_at_ms;
    uint32_t timeout_count;
    uint32_t protocol_error_count;
};

class LeaseScheduler {
public:
    explicit LeaseScheduler(uint8_t max_consecutive_rounds = 1);

    LeaseRequestStatus upsertDevice(
        const DeviceId &device_id,
        bool eligible,
        uint64_t request_timeout_ms
    );
    bool setEligible(const DeviceId &device_id, bool eligible);
    bool removeDevice(const DeviceId &device_id);
    LeaseRequestStatus requestLease(const DeviceId &device_id, uint64_t now_ms);

    // The active radio owner changes only here. RoundOutcome describes the
    // round that just ended for the current owner.
    SchedulerDecision onRoundBoundary(uint64_t now_ms, RoundOutcome completed_round);

    bool hasActiveDevice() const;
    const DeviceId *activeDevice() const;
    size_t deviceCount() const;
    bool snapshot(const DeviceId &device_id, LeaseDeviceSnapshot &output) const;

private:
    struct Entry {
        bool occupied;
        bool eligible;
        bool requested;
        bool removal_pending;
        DeviceId device_id;
        uint64_t request_timeout_ms;
        uint64_t expires_at_ms;
        uint32_t timeout_count;
        uint32_t protocol_error_count;
    };

    Entry entries_[kLeaseSchedulerCapacity];
    int active_index_;
    uint8_t cursor_;
    uint8_t active_round_count_;
    uint8_t max_consecutive_rounds_;
    size_t device_count_;

    int findIndex(const DeviceId &device_id) const;
    int findFreeIndex() const;
    int findNextRequested(int after_index, int excluded_index) const;
    bool entryCanRun(int index) const;
    void clearEntry(int index);
    void expireRequests(uint64_t now_ms);
    SchedulerDecision makeDecision(
        SchedulerAction action,
        int previous_index,
        const DeviceId *previous_copy
    ) const;
};

} // namespace core
} // namespace rangelink
