#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {
namespace diagnostic {

constexpr uint32_t kSnapshotMagic = 0x524C4431U;
constexpr uint32_t kJournalMagic = 0x524C4A31U;
constexpr size_t kBootCapacity = 8;

// Scalar diagnostics only. No task memory, frame, credential or peer data.
struct Snapshot {
    uint32_t magic;
    uint32_t boot;
    uint64_t uptime_ms;
    uint32_t heartbeat_ms;
    uint32_t free_internal;
    uint32_t largest_internal;
    uint32_t minimum_internal;
    int32_t tls_read;
    int32_t tls_write;
    uint32_t allocation_bytes;
    uint32_t allocation_caps;
    uint32_t planned_restart;
    uint32_t fault_flags;
    uint32_t reserved;
    uint32_t checksum;
};

struct BootRecord {
    uint32_t sequence;
    uint32_t reset_reason;
    uint32_t previous_valid;
    uint32_t reserved;
    Snapshot previous;
};

struct Journal {
    uint32_t magic;
    uint32_t sequence;
    uint32_t count;
    uint32_t reserved;
    BootRecord rows[kBootCapacity];
    BootRecord last_abnormal;
    uint32_t checksum;
};

uint32_t checksum(const void *data, size_t length);
void seal(Snapshot &value);
bool valid(const Snapshot &value, uint32_t expected_boot);
bool valid(const Journal &value);
void initialize(Journal &value);
bool append(Journal &value, uint32_t reset_reason, const Snapshot *previous);

// Only the integration image implements these platform hooks.
void begin();
void poll();
void heartbeat(uint32_t now_ms);
void tlsFailure(bool reading, int32_t code);
void allocationFailure(uint32_t bytes, uint32_t caps);
void plannedRestart(uint32_t reason);

}  // namespace diagnostic
}  // namespace production
}  // namespace rangelink
