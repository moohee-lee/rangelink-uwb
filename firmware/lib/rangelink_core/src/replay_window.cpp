#include "rangelink_core/replay_window.h"

#include <string.h>

namespace rangelink {
namespace core {

ReplayWindow::ReplayWindow()
    : initialized_(false), epoch_(0), highest_sequence_(0), seen_bitmap_(0) {
    memset(cache_, 0, sizeof(cache_));
}

void ReplayWindow::reset() {
    // Exactly the constructor's post-state, written through this object.
    initialized_ = false;
    epoch_ = 0;
    highest_sequence_ = 0;
    seen_bitmap_ = 0;
    memset(cache_, 0, sizeof(cache_));
}

void ReplayWindow::clearHistory() {
    highest_sequence_ = 0;
    seen_bitmap_ = 0;
    memset(cache_, 0, sizeof(cache_));
}

bool ReplayWindow::beginEpoch(uint64_t epoch) {
    if (epoch == 0) return false;
    if (initialized_ && epoch <= epoch_) return false;
    initialized_ = true;
    epoch_ = epoch;
    clearHistory();
    return true;
}

void ReplayWindow::cacheMessage(
    uint64_t sequence,
    const MessageFingerprint &fingerprint
) {
    cache_[sequence % kReplayDuplicateCacheCapacity] = fingerprint;
}

const MessageFingerprint *ReplayWindow::cachedMessage(uint64_t sequence) const {
    if (sequence == 0 || sequence > highest_sequence_) return nullptr;
    const uint64_t offset = highest_sequence_ - sequence;
    if (offset >= kReplayDuplicateCacheCapacity ||
        (seen_bitmap_ & (UINT64_C(1) << offset)) == 0) return nullptr;
    return &cache_[sequence % kReplayDuplicateCacheCapacity];
}

ReplayStatus ReplayWindow::observe(
    uint64_t epoch,
    uint64_t sequence,
    const MessageFingerprint &fingerprint
) {
    if (!initialized_) return ReplayStatus::NotInitialized;
    if (epoch < epoch_) return ReplayStatus::StaleEpoch;
    if (epoch > epoch_) return ReplayStatus::FutureEpoch;
    if (sequence == 0) return ReplayStatus::InvalidSequence;

    if (seen_bitmap_ == 0) {
        if (sequence != 1) return ReplayStatus::SequenceGap;
        highest_sequence_ = sequence;
        seen_bitmap_ = 1;
        cacheMessage(sequence, fingerprint);
        return ReplayStatus::Accepted;
    }

    if (sequence > highest_sequence_) {
        if (highest_sequence_ == UINT64_MAX || sequence != highest_sequence_ + 1U) {
            return ReplayStatus::SequenceGap;
        }
        seen_bitmap_ = static_cast<uint64_t>((seen_bitmap_ << 1U) | UINT64_C(1));
        highest_sequence_ = sequence;
        cacheMessage(sequence, fingerprint);
        return ReplayStatus::Accepted;
    }

    const uint64_t offset = highest_sequence_ - sequence;
    if (offset >= kReplayDuplicateCacheCapacity) return ReplayStatus::TooOld;

    const uint64_t mask = UINT64_C(1) << offset;
    if ((seen_bitmap_ & mask) != 0) {
        const MessageFingerprint *cached = cachedMessage(sequence);
        if (cached != nullptr && fixedBytesEqual(*cached, fingerprint)) {
            return ReplayStatus::CachedDuplicate;
        }
        return ReplayStatus::SequenceConflict;
    }

    // Strict LAN sequencing never fills a historical hole. Reaching this path
    // means the caller supplied a lower unseen/out-of-order value.
    return ReplayStatus::OutOfOrder;
}

bool ReplayWindow::initialized() const {
    return initialized_;
}

uint64_t ReplayWindow::epoch() const {
    return epoch_;
}

uint64_t ReplayWindow::highestSequence() const {
    return highest_sequence_;
}

uint64_t ReplayWindow::seenBitmap() const {
    return seen_bitmap_;
}

} // namespace core
} // namespace rangelink
