#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

constexpr size_t kLanPeerCooldownCapacity = 4;
constexpr uint64_t kLanPeerCooldownMs = 30000;

class AbsoluteAdmissionDeadline {
public:
    AbsoluteAdmissionDeadline();

    void arm(uint64_t now_ms, uint64_t duration_ms);
    void clear();
    bool active() const;
    bool expired(uint64_t now_ms) const;

private:
    uint64_t started_at_ms_;
    uint64_t expires_at_ms_;
    bool active_;
};

class Ipv4PeerCooldownTable {
public:
    Ipv4PeerCooldownTable();

    bool isBlocked(uint32_t address, uint64_t now_ms);
    void recordFailure(uint32_t address, uint64_t now_ms);
    void recordAuthenticated(uint32_t address);

private:
    struct Entry {
        uint32_t address;
        uint64_t recorded_at_ms;
        uint64_t blocked_until_ms;
        bool occupied;
    };

    Entry entries_[kLanPeerCooldownCapacity];
};

} // namespace production
} // namespace rangelink
