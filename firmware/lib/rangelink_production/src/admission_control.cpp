#include "rangelink_production/admission_control.h"

#include <string.h>

#include "rangelink_core/fixed_types.h"

namespace rangelink {
namespace production {

AbsoluteAdmissionDeadline::AbsoluteAdmissionDeadline()
    : started_at_ms_(0), expires_at_ms_(0), active_(false) {}

void AbsoluteAdmissionDeadline::arm(uint64_t now_ms, uint64_t duration_ms) {
    started_at_ms_ = now_ms;
    expires_at_ms_ = core::saturatingAddMilliseconds(now_ms, duration_ms);
    active_ = duration_ms != 0;
}

void AbsoluteAdmissionDeadline::clear() {
    started_at_ms_ = 0;
    expires_at_ms_ = 0;
    active_ = false;
}

bool AbsoluteAdmissionDeadline::active() const {
    return active_;
}

bool AbsoluteAdmissionDeadline::expired(uint64_t now_ms) const {
    if (!active_) return false;
    // A backwards monotonic sample cannot safely extend unauthenticated work.
    return now_ms < started_at_ms_ || now_ms >= expires_at_ms_;
}

Ipv4PeerCooldownTable::Ipv4PeerCooldownTable() {
    memset(entries_, 0, sizeof(entries_));
}

bool Ipv4PeerCooldownTable::isBlocked(uint32_t address, uint64_t now_ms) {
    for (size_t index = 0; index < kLanPeerCooldownCapacity; ++index) {
        Entry &entry = entries_[index];
        if (!entry.occupied || entry.address != address) continue;
        if (now_ms < entry.recorded_at_ms || now_ms < entry.blocked_until_ms) {
            return true;
        }
        memset(&entry, 0, sizeof(entry));
        return false;
    }
    return false;
}

void Ipv4PeerCooldownTable::recordFailure(
    uint32_t address,
    uint64_t now_ms
) {
    size_t selected = kLanPeerCooldownCapacity;
    for (size_t index = 0; index < kLanPeerCooldownCapacity; ++index) {
        if (entries_[index].occupied && entries_[index].address == address) {
            selected = index;
            break;
        }
        if (selected == kLanPeerCooldownCapacity && !entries_[index].occupied) {
            selected = index;
        }
    }
    if (selected == kLanPeerCooldownCapacity) {
        selected = 0;
        for (size_t index = 1; index < kLanPeerCooldownCapacity; ++index) {
            if (entries_[index].blocked_until_ms <
                    entries_[selected].blocked_until_ms) {
                selected = index;
            }
        }
    }
    Entry &entry = entries_[selected];
    entry.address = address;
    entry.recorded_at_ms = now_ms;
    entry.blocked_until_ms = core::saturatingAddMilliseconds(
        now_ms, kLanPeerCooldownMs);
    entry.occupied = true;
}

void Ipv4PeerCooldownTable::recordAuthenticated(uint32_t address) {
    for (size_t index = 0; index < kLanPeerCooldownCapacity; ++index) {
        Entry &entry = entries_[index];
        if (entry.occupied && entry.address == address) {
            memset(&entry, 0, sizeof(entry));
            return;
        }
    }
}

} // namespace production
} // namespace rangelink
