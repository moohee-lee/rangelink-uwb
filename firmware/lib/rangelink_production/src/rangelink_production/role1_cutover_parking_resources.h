#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

// Small injectable owner for the large canonical-v4 read buffer.  Production
// supplies INTERNAL-heap callbacks once during adapter begin; native tests can
// force every allocation/cleanup outcome without emulating ESP-IDF.  No
// allocation is exposed after reserve(), so an authenticated request can
// never cross the irreversible writer latch before this resource exists.
class Role1CutoverParkingResourceOwner final {
public:
    struct Operations {
        void *context;
        void *(*allocate)(void *context, size_t bytes);
        void (*scrub)(void *context, void *memory, size_t bytes);
        void (*release)(void *context, void *memory);
    };

    Role1CutoverParkingResourceOwner()
        : memory_(nullptr), capacity_(0), operations_{} {}

    ~Role1CutoverParkingResourceOwner() { clear(); }

    Role1CutoverParkingResourceOwner(
        const Role1CutoverParkingResourceOwner &) = delete;
    Role1CutoverParkingResourceOwner &operator=(
        const Role1CutoverParkingResourceOwner &) = delete;

    bool reserve(const Operations &operations, size_t capacity) {
        if (memory_ != nullptr || capacity_ != 0U || capacity == 0U ||
            operations.allocate == nullptr || operations.scrub == nullptr ||
            operations.release == nullptr) {
            return false;
        }
        void *const allocated = operations.allocate(
            operations.context, capacity);
        if (allocated == nullptr) return false;
        operations_ = operations;
        memory_ = static_cast<uint8_t *>(allocated);
        capacity_ = capacity;
        operations_.scrub(operations_.context, memory_, capacity_);
        return true;
    }

    void clear() {
        if (memory_ != nullptr) {
            operations_.scrub(operations_.context, memory_, capacity_);
            operations_.release(operations_.context, memory_);
        }
        memory_ = nullptr;
        capacity_ = 0;
        operations_ = {};
    }

    bool ready(size_t expected_capacity) const {
        return memory_ != nullptr && capacity_ == expected_capacity &&
            expected_capacity != 0U;
    }

    uint8_t *data() { return memory_; }
    const uint8_t *data() const { return memory_; }
    size_t capacity() const { return capacity_; }

    bool overlaps(const void *other, size_t other_size) const {
        if (memory_ == nullptr || other == nullptr || capacity_ == 0U ||
            other_size == 0U) {
            return false;
        }
        const uintptr_t left = reinterpret_cast<uintptr_t>(memory_);
        const uintptr_t right = reinterpret_cast<uintptr_t>(other);
        if (left > UINTPTR_MAX - capacity_ ||
            right > UINTPTR_MAX - other_size) {
            return true;
        }
        return left < right + other_size && right < left + capacity_;
    }

private:
    uint8_t *memory_;
    size_t capacity_;
    Operations operations_;
};

} // namespace production
} // namespace rangelink

