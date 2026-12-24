#include "rangelink_core/lease_scheduler.h"

#include <string.h>

namespace rangelink {
namespace core {

LeaseScheduler::LeaseScheduler(uint8_t max_consecutive_rounds)
    : active_index_(-1),
      cursor_(static_cast<uint8_t>(kLeaseSchedulerCapacity - 1U)),
      active_round_count_(0),
      max_consecutive_rounds_(max_consecutive_rounds == 0 ? 1 : max_consecutive_rounds),
      device_count_(0) {
    memset(entries_, 0, sizeof(entries_));
}

int LeaseScheduler::findIndex(const DeviceId &device_id) const {
    for (size_t index = 0; index < kLeaseSchedulerCapacity; ++index) {
        if (entries_[index].occupied && fixedBytesEqual(entries_[index].device_id, device_id)) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

int LeaseScheduler::findFreeIndex() const {
    for (size_t index = 0; index < kLeaseSchedulerCapacity; ++index) {
        if (!entries_[index].occupied) return static_cast<int>(index);
    }
    return -1;
}

bool LeaseScheduler::entryCanRun(int index) const {
    if (index < 0 || index >= static_cast<int>(kLeaseSchedulerCapacity)) return false;
    const Entry &entry = entries_[index];
    return entry.occupied && entry.eligible && entry.requested && !entry.removal_pending;
}

int LeaseScheduler::findNextRequested(int after_index, int excluded_index) const {
    const size_t start = after_index < 0
        ? 0U
        : (static_cast<size_t>(after_index) + 1U) % kLeaseSchedulerCapacity;
    for (size_t offset = 0; offset < kLeaseSchedulerCapacity; ++offset) {
        const int index = static_cast<int>((start + offset) % kLeaseSchedulerCapacity);
        if (index != excluded_index && entryCanRun(index)) return index;
    }
    return -1;
}

void LeaseScheduler::clearEntry(int index) {
    if (index < 0 || index >= static_cast<int>(kLeaseSchedulerCapacity)) return;
    if (!entries_[index].occupied) return;
    volatile uint8_t *cursor = reinterpret_cast<volatile uint8_t *>(&entries_[index]);
    for (size_t byte = 0; byte < sizeof(Entry); ++byte) cursor[byte] = 0;
    --device_count_;
}

LeaseRequestStatus LeaseScheduler::upsertDevice(
    const DeviceId &device_id,
    bool eligible,
    uint64_t request_timeout_ms
) {
    if (request_timeout_ms == 0) return LeaseRequestStatus::InvalidTimeout;
    int index = findIndex(device_id);
    if (index < 0) {
        index = findFreeIndex();
        if (index < 0) return LeaseRequestStatus::CapacityFull;
        entries_[index].occupied = true;
        entries_[index].device_id = device_id;
        ++device_count_;
    }

    Entry &entry = entries_[index];
    entry.request_timeout_ms = request_timeout_ms;
    entry.eligible = eligible;
    if (!eligible) entry.requested = false;
    return LeaseRequestStatus::Accepted;
}

bool LeaseScheduler::setEligible(const DeviceId &device_id, bool eligible) {
    const int index = findIndex(device_id);
    if (index < 0) return false;
    entries_[index].eligible = eligible;
    if (!eligible) entries_[index].requested = false;
    return true;
}

bool LeaseScheduler::removeDevice(const DeviceId &device_id) {
    const int index = findIndex(device_id);
    if (index < 0) return false;
    if (index == active_index_) {
        entries_[index].eligible = false;
        entries_[index].requested = false;
        entries_[index].removal_pending = true;
    } else {
        clearEntry(index);
    }
    return true;
}

LeaseRequestStatus LeaseScheduler::requestLease(const DeviceId &device_id, uint64_t now_ms) {
    const int index = findIndex(device_id);
    if (index < 0) return LeaseRequestStatus::NotFound;
    Entry &entry = entries_[index];
    if (!entry.eligible || entry.removal_pending) return LeaseRequestStatus::NotEligible;
    if (entry.request_timeout_ms == 0) return LeaseRequestStatus::InvalidTimeout;
    entry.requested = true;
    entry.expires_at_ms = saturatingAddMilliseconds(now_ms, entry.request_timeout_ms);
    return LeaseRequestStatus::Accepted;
}

void LeaseScheduler::expireRequests(uint64_t now_ms) {
    for (size_t index = 0; index < kLeaseSchedulerCapacity; ++index) {
        Entry &entry = entries_[index];
        if (entry.occupied && entry.requested && now_ms >= entry.expires_at_ms) {
            entry.requested = false;
        }
    }
}

SchedulerDecision LeaseScheduler::makeDecision(
    SchedulerAction action,
    int previous_index,
    const DeviceId *previous_copy
) const {
    SchedulerDecision decision = {};
    decision.action = action;
    decision.has_previous = previous_index >= 0 && previous_copy != nullptr;
    if (decision.has_previous) decision.previous_device = *previous_copy;
    decision.has_active = active_index_ >= 0 && entryCanRun(active_index_);
    if (decision.has_active) decision.active_device = entries_[active_index_].device_id;
    return decision;
}

SchedulerDecision LeaseScheduler::onRoundBoundary(
    uint64_t now_ms,
    RoundOutcome completed_round
) {
    const int previous_index = active_index_;
    DeviceId previous_device = {};
    const bool had_previous = previous_index >= 0 && entries_[previous_index].occupied;
    if (had_previous) previous_device = entries_[previous_index].device_id;

    if (active_index_ >= 0 && entries_[active_index_].occupied) {
        Entry &active = entries_[active_index_];
        switch (completed_round) {
            case RoundOutcome::Success:
                if (active_round_count_ != UINT8_MAX) ++active_round_count_;
                break;
            case RoundOutcome::Timeout:
                if (active.timeout_count != UINT32_MAX) ++active.timeout_count;
                active.requested = false;
                break;
            case RoundOutcome::ProtocolError:
                if (active.protocol_error_count != UINT32_MAX) ++active.protocol_error_count;
                active.requested = false;
                break;
            case RoundOutcome::Yield:
                active.requested = false;
                break;
            case RoundOutcome::None:
                break;
        }
    }

    expireRequests(now_ms);

    if (!entryCanRun(active_index_)) {
        active_index_ = -1;
        active_round_count_ = 0;
    }

    for (size_t index = 0; index < kLeaseSchedulerCapacity; ++index) {
        if (entries_[index].occupied && entries_[index].removal_pending &&
            static_cast<int>(index) != active_index_) {
            clearEntry(static_cast<int>(index));
        }
    }

    if (active_index_ >= 0) {
        const bool rotation_due = active_round_count_ >= max_consecutive_rounds_;
        const int next = rotation_due
            ? findNextRequested(active_index_, active_index_)
            : -1;
        if (next >= 0) {
            cursor_ = static_cast<uint8_t>(next);
            active_index_ = next;
            active_round_count_ = 0;
            return makeDecision(
                SchedulerAction::Switched,
                had_previous ? previous_index : -1,
                had_previous ? &previous_device : nullptr
            );
        }
        return makeDecision(
            SchedulerAction::Continued,
            had_previous ? previous_index : -1,
            had_previous ? &previous_device : nullptr
        );
    }

    const int next = findNextRequested(cursor_, -1);
    if (next >= 0) {
        cursor_ = static_cast<uint8_t>(next);
        active_index_ = next;
        active_round_count_ = 0;
        return makeDecision(
            had_previous ? SchedulerAction::Switched : SchedulerAction::Acquired,
            had_previous ? previous_index : -1,
            had_previous ? &previous_device : nullptr
        );
    }

    return makeDecision(
        had_previous ? SchedulerAction::Released : SchedulerAction::None,
        had_previous ? previous_index : -1,
        had_previous ? &previous_device : nullptr
    );
}

bool LeaseScheduler::hasActiveDevice() const {
    return active_index_ >= 0 &&
           active_index_ < static_cast<int>(kLeaseSchedulerCapacity) &&
           entries_[active_index_].occupied;
}

const DeviceId *LeaseScheduler::activeDevice() const {
    return hasActiveDevice() ? &entries_[active_index_].device_id : nullptr;
}

size_t LeaseScheduler::deviceCount() const {
    return device_count_;
}

bool LeaseScheduler::snapshot(
    const DeviceId &device_id,
    LeaseDeviceSnapshot &output
) const {
    const int index = findIndex(device_id);
    if (index < 0) return false;
    const Entry &entry = entries_[index];
    output.occupied = entry.occupied;
    output.eligible = entry.eligible;
    output.requested = entry.requested;
    output.active = index == active_index_ && entry.occupied;
    output.removal_pending = entry.removal_pending;
    output.device_id = entry.device_id;
    output.expires_at_ms = entry.expires_at_ms;
    output.timeout_count = entry.timeout_count;
    output.protocol_error_count = entry.protocol_error_count;
    return true;
}

} // namespace core
} // namespace rangelink
