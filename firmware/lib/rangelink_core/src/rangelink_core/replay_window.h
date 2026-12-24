#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"

namespace rangelink {
namespace core {

constexpr size_t kReplayDuplicateCacheCapacity = 64;

enum class ReplayStatus : uint8_t {
    Accepted = 0,
    CachedDuplicate,
    SequenceConflict,
    OutOfOrder,
    SequenceGap,
    TooOld,
    InvalidSequence,
    NotInitialized,
    StaleEpoch,
    FutureEpoch,
};

class ReplayWindow {
public:
    ReplayWindow();

    // Epoch changes must be authenticated by the caller. Reusing or moving an
    // epoch backwards never clears replay history.
    bool beginEpoch(uint64_t epoch);
    ReplayStatus observe(
        uint64_t epoch,
        uint64_t sequence,
        const MessageFingerprint &fingerprint
    );

    // Restores the default-constructed state in place.  Assigning a fresh
    // ReplayWindow instead materializes the whole duplicate cache as a stack
    // temporary, which is what made BoardSecureChannel::reset() a 3,136-byte
    // reachable frame under the production stack budget.
    void reset();

    bool initialized() const;
    uint64_t epoch() const;
    uint64_t highestSequence() const;
    uint64_t seenBitmap() const;

private:
    bool initialized_;
    uint64_t epoch_;
    uint64_t highest_sequence_;
    uint64_t seen_bitmap_;
    // Sequences are accepted contiguously. The high watermark and bitmap
    // already identify each live ring slot; storing another sequence and an
    // occupied flag per entry wastes 1 KiB for every secure connection.
    MessageFingerprint cache_[kReplayDuplicateCacheCapacity];

    void clearHistory();
    void cacheMessage(uint64_t sequence, const MessageFingerprint &fingerprint);
    const MessageFingerprint *cachedMessage(uint64_t sequence) const;
};

} // namespace core
} // namespace rangelink
