#pragma once

#include <stddef.h>
#include <stdint.h>

#include <new>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {

// A fixed, pre-reserved frame replaces large automatic objects on the ESP32
// setup/loop stack.  Its caller owns an exclusive operation-scoped lease on
// either object storage or a bounded INTERNAL-heap arena reserved before the
// protected operation begins. This helper only partitions that
// already-exclusive backing store into disjoint banks. Reusing an active bank
// fails closed instead of aliasing it. Every exit destroys the placed object
// and scrubs the entire bank, including padding; allocation and fallback are
// deliberately outside this helper.
template <typename Frame, size_t StorageBytes>
class ScopedPrivateWorkingFrame final {
public:
    ScopedPrivateWorkingFrame(
        uint8_t (&storage)[StorageBytes],
        bool &in_use
    ) : storage_(storage), in_use_(in_use), known_zero_(nullptr),
        frame_(nullptr) {
        enter(true);
    }

    ScopedPrivateWorkingFrame(
        uint8_t (&storage)[StorageBytes],
        bool &in_use,
        bool &known_zero
    ) : storage_(storage), in_use_(in_use), known_zero_(&known_zero),
        frame_(nullptr) {
        enter(false);
    }

private:
    void enter(bool scrub_entry) {
        static_assert(sizeof(Frame) <= StorageBytes,
                      "private working-frame storage is too small");
        static_assert(alignof(Frame) <= alignof(max_align_t),
                      "private working-frame alignment is unsupported");
        if (in_use_) return;
        in_use_ = true;
        if (scrub_entry || known_zero_ == nullptr || !*known_zero_) {
            CryptoProvider::secureZero(storage_, StorageBytes);
        }
        frame_ = ::new (static_cast<void *>(storage_)) Frame{};
        if (known_zero_ != nullptr) *known_zero_ = false;
    }

public:
    ~ScopedPrivateWorkingFrame() {
        if (frame_ == nullptr) return;
        frame_->~Frame();
        CryptoProvider::secureZero(storage_, StorageBytes);
        if (known_zero_ != nullptr) *known_zero_ = true;
        in_use_ = false;
    }

    ScopedPrivateWorkingFrame(const ScopedPrivateWorkingFrame &) = delete;
    ScopedPrivateWorkingFrame &operator=(
        const ScopedPrivateWorkingFrame &) = delete;

    bool valid() const { return frame_ != nullptr; }
    Frame &get() { return *frame_; }
    const Frame &get() const { return *frame_; }

private:
    uint8_t *storage_;
    bool &in_use_;
    bool *known_zero_;
    Frame *frame_;
};

// Task-safe variant for process-lifetime objects whose public operations can
// be reached from distinct firmware tasks.  The aligned 32-bit gate maps to
// the ESP32 toolchain's native atomic primitive (no byte-sized libatomic
// helper), permits exactly one owner, and never spins, allocates, or falls
// back.  A contender therefore fails ResourceLimit before touching storage.
template <typename Frame, size_t StorageBytes>
class ScopedAtomicPrivateWorkingFrame final {
public:
    ScopedAtomicPrivateWorkingFrame(
        uint8_t (&storage)[StorageBytes],
        uint32_t &in_use
    ) : storage_(storage), in_use_(in_use), frame_(nullptr), acquired_(false) {
        static_assert(sizeof(Frame) <= StorageBytes,
                      "atomic private working-frame storage is too small");
        static_assert(alignof(Frame) <= alignof(max_align_t),
                      "atomic private working-frame alignment is unsupported");
        uint32_t expected = 0;
        acquired_ = __atomic_compare_exchange_n(
            &in_use_, &expected, UINT32_C(1), false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
        if (!acquired_) return;
        CryptoProvider::secureZero(storage_, StorageBytes);
        frame_ = ::new (static_cast<void *>(storage_)) Frame{};
    }

    ~ScopedAtomicPrivateWorkingFrame() {
        if (!acquired_) return;
        if (frame_ != nullptr) frame_->~Frame();
        CryptoProvider::secureZero(storage_, StorageBytes);
        frame_ = nullptr;
        __atomic_store_n(&in_use_, UINT32_C(0), __ATOMIC_RELEASE);
        acquired_ = false;
    }

    ScopedAtomicPrivateWorkingFrame(
        const ScopedAtomicPrivateWorkingFrame &) = delete;
    ScopedAtomicPrivateWorkingFrame &operator=(
        const ScopedAtomicPrivateWorkingFrame &) = delete;

    bool valid() const { return frame_ != nullptr; }
    Frame &get() { return *frame_; }
    const Frame &get() const { return *frame_; }

private:
    uint8_t *storage_;
    uint32_t &in_use_;
    Frame *frame_;
    bool acquired_;
};

template <size_t StorageBytes>
inline void scrubPrivateWorkingStorage(
    uint8_t (&storage)[StorageBytes],
    bool &in_use
) {
    CryptoProvider::secureZero(storage, StorageBytes);
    in_use = false;
}

template <size_t StorageBytes>
inline void scrubAtomicPrivateWorkingStorage(
    uint8_t (&storage)[StorageBytes],
    uint32_t &in_use
) {
    CryptoProvider::secureZero(storage, StorageBytes);
    __atomic_store_n(&in_use, UINT32_C(0), __ATOMIC_RELEASE);
}

} // namespace production
} // namespace rangelink
