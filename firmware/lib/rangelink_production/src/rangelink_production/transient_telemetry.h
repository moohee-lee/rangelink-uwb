#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/platform_uwb.h"

namespace rangelink {
namespace production {

// One board-wide flush clock. All newly measured phones share this tick;
// no phone-specific pacing and no attempt to replay missed ticks.
constexpr uint64_t kRawSampleStreamIntervalMs = 240;
constexpr uint64_t kRawSampleMaximumAgeMs = 1000;

// Share a bounded receiver budget across all registered phones. Each record
// retains only its newest measurement and the caller rotates eligible records.
inline bool rawSampleCadenceDue(uint64_t last_sent_ms,
                                uint64_t now_ms,
                                uint64_t interval_ms) {
    return now_ms >= last_sent_ms && now_ms - last_sent_ms >= interval_ms;
}

// Clears every transient event that may contain a phone identity or precise
// distance and resets the queue metadata that could make an old event visible
// after a trust-boundary restart. Sequence/rate-limit counters are deliberately
// not reset because they carry no private payload and must remain monotonic.
template <size_t RecordCapacity>
void secureDiscardTransientUwbTelemetry(
    ProductionUwbEvent (&latest_samples)[RecordCapacity],
    bool (&sample_pending)[RecordCapacity],
    uint8_t &next_sample_index
) {
    CryptoProvider::secureZero(latest_samples, sizeof(latest_samples));
    CryptoProvider::secureZero(sample_pending, sizeof(sample_pending));
    next_sample_index = 0;
}

} // namespace production
} // namespace rangelink
