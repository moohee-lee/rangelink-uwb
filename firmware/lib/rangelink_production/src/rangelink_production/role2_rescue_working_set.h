#pragma once

#include <new>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <utility>

namespace rangelink {
namespace production {

// Process-lifetime owner for one typed Role-2 working set. Production supplies
// INTERNAL-RAM allocation callbacks before any rescue listener or authenticated
// ingress exists. Acquisitions never allocate, are exclusive, and return only a
// typed RAII lease; the backing mutable byte range is never exposed publicly.
// Releasing a lease destroys the typed value, scrubs its complete object
// representation, and reconstructs an empty value for the next acquisition.
template <typename T>
class Role2RescueWorkingSetOwner final {
public:
    struct Operations {
        void *context;
        void *(*allocate)(void *context, size_t bytes);
        void (*scrub)(void *context, void *memory, size_t bytes);
        void (*release)(void *context, void *memory);
    };

    class Lease final {
    public:
        Lease() : owner_(nullptr), value_(nullptr) {}
        ~Lease() { reset(); }

        Lease(const Lease &) = delete;
        Lease &operator=(const Lease &) = delete;

        Lease(Lease &&other) noexcept
            : owner_(other.owner_), value_(other.value_) {
            other.owner_ = nullptr;
            other.value_ = nullptr;
        }

        Lease &operator=(Lease &&other) noexcept {
            if (this == &other) return *this;
            reset();
            owner_ = other.owner_;
            value_ = other.value_;
            other.owner_ = nullptr;
            other.value_ = nullptr;
            return *this;
        }

        bool valid() const {
            return owner_ != nullptr && value_ != nullptr;
        }

        T *operator->() { return value_; }
        const T *operator->() const { return value_; }
        T &operator*() { return *value_; }
        const T &operator*() const { return *value_; }

        void reset() {
            if (owner_ != nullptr) owner_->releaseLease(value_);
            owner_ = nullptr;
            value_ = nullptr;
        }

    private:
        Lease(Role2RescueWorkingSetOwner *owner, T *value)
            : owner_(owner), value_(value) {}

        Role2RescueWorkingSetOwner *owner_;
        T *value_;

        friend class Role2RescueWorkingSetOwner;
    };

    Role2RescueWorkingSetOwner()
        : value_(nullptr), operations_{}, active_(false) {}

    ~Role2RescueWorkingSetOwner() { clear(); }

    Role2RescueWorkingSetOwner(
        const Role2RescueWorkingSetOwner &) = delete;
    Role2RescueWorkingSetOwner &operator=(
        const Role2RescueWorkingSetOwner &) = delete;
    Role2RescueWorkingSetOwner(Role2RescueWorkingSetOwner &&) = delete;
    Role2RescueWorkingSetOwner &operator=(
        Role2RescueWorkingSetOwner &&) = delete;

    bool reserve(const Operations &operations) {
        if (value_ != nullptr || active_ ||
            operations.allocate == nullptr ||
            operations.scrub == nullptr ||
            operations.release == nullptr) {
            return false;
        }
        void *const storage = operations.allocate(
            operations.context, sizeof(T));
        if (storage == nullptr) return false;
        if ((reinterpret_cast<uintptr_t>(storage) % alignof(T)) != 0U) {
            operations.scrub(operations.context, storage, sizeof(T));
            operations.release(operations.context, storage);
            return false;
        }
        operations_ = operations;
        operations_.scrub(operations_.context, storage, sizeof(T));
        value_ = new (storage) T();
        return true;
    }

    Lease tryAcquire() {
        if (value_ == nullptr || active_) return Lease();
        active_ = true;
        return Lease(this, value_);
    }

    bool ready() const { return value_ != nullptr; }
    bool busy() const { return active_; }

    bool overlaps(const void *other, size_t other_size) const {
        if (value_ == nullptr || other == nullptr || other_size == 0U) {
            return false;
        }
        const uintptr_t left = reinterpret_cast<uintptr_t>(value_);
        const uintptr_t right = reinterpret_cast<uintptr_t>(other);
        if (left > UINTPTR_MAX - sizeof(T) ||
            right > UINTPTR_MAX - other_size) {
            return true;
        }
        return left < right + other_size && right < left + sizeof(T);
    }

private:
    void releaseLease(T *expected) {
        if (!active_ || value_ == nullptr || expected != value_) return;
        value_->~T();
        operations_.scrub(operations_.context, value_, sizeof(T));
        value_ = new (static_cast<void *>(value_)) T();
        active_ = false;
    }

    void clear() {
        if (value_ != nullptr) {
            value_->~T();
            operations_.scrub(operations_.context, value_, sizeof(T));
            operations_.release(operations_.context, value_);
        }
        value_ = nullptr;
        operations_ = {};
        active_ = false;
    }

    T *value_;
    Operations operations_;
    bool active_;
};

// Companion owner for a process-lifetime typed object whose constructor needs
// arguments and whose methods provide their own synchronization. It shares the
// same no-raw-buffer contract and exists so ESP platform pimpls cannot silently
// fall back to a PSRAM-capable default heap.
template <typename T>
class Role2InternalObjectOwner final {
public:
    struct Operations {
        void *context;
        void *(*allocate)(void *context, size_t bytes);
        void (*scrub)(void *context, void *memory, size_t bytes);
        void (*release)(void *context, void *memory);
    };

    Role2InternalObjectOwner() : value_(nullptr), operations_{} {}
    ~Role2InternalObjectOwner() { clear(); }

    Role2InternalObjectOwner(const Role2InternalObjectOwner &) = delete;
    Role2InternalObjectOwner &operator=(
        const Role2InternalObjectOwner &) = delete;
    Role2InternalObjectOwner(Role2InternalObjectOwner &&) = delete;
    Role2InternalObjectOwner &operator=(
        Role2InternalObjectOwner &&) = delete;

    template <typename... Args>
    bool reserve(const Operations &operations, Args &&...args) {
        if (value_ != nullptr || operations.allocate == nullptr ||
            operations.scrub == nullptr || operations.release == nullptr) {
            return false;
        }
        void *const storage = operations.allocate(
            operations.context, sizeof(T));
        if (storage == nullptr) return false;
        if ((reinterpret_cast<uintptr_t>(storage) % alignof(T)) != 0U) {
            operations.scrub(operations.context, storage, sizeof(T));
            operations.release(operations.context, storage);
            return false;
        }
        operations_ = operations;
        operations_.scrub(operations_.context, storage, sizeof(T));
        value_ = new (storage) T(std::forward<Args>(args)...);
        return true;
    }

    bool ready() const { return value_ != nullptr; }
    T *get() { return value_; }
    const T *get() const { return value_; }

private:
    void clear() {
        if (value_ != nullptr) {
            value_->~T();
            operations_.scrub(operations_.context, value_, sizeof(T));
            operations_.release(operations_.context, value_);
        }
        value_ = nullptr;
        operations_ = {};
    }

    T *value_;
    Operations operations_;
};

// Inline variant for an object that already lives inside an explicitly
// reserved INTERNAL owner. initialize() performs no allocation; it only binds
// the mandatory scrub operation and constructs the typed value. Like the
// allocated owner, it grants one move-only lease and scrubs/reconstructs the
// complete object representation on every release.
template <typename T>
class Role2InlineWorkingSetOwner final {
public:
    struct Operations {
        void *context;
        void (*scrub)(void *context, void *memory, size_t bytes);
    };

    class Lease final {
    public:
        Lease() : owner_(nullptr), value_(nullptr) {}
        ~Lease() { reset(); }

        Lease(const Lease &) = delete;
        Lease &operator=(const Lease &) = delete;

        Lease(Lease &&other) noexcept
            : owner_(other.owner_), value_(other.value_) {
            other.owner_ = nullptr;
            other.value_ = nullptr;
        }

        Lease &operator=(Lease &&other) noexcept {
            if (this == &other) return *this;
            reset();
            owner_ = other.owner_;
            value_ = other.value_;
            other.owner_ = nullptr;
            other.value_ = nullptr;
            return *this;
        }

        bool valid() const {
            return owner_ != nullptr && value_ != nullptr;
        }

        T *operator->() { return value_; }
        const T *operator->() const { return value_; }
        T &operator*() { return *value_; }
        const T &operator*() const { return *value_; }

        void reset() {
            if (owner_ != nullptr) owner_->releaseLease(value_);
            owner_ = nullptr;
            value_ = nullptr;
        }

    private:
        Lease(Role2InlineWorkingSetOwner *owner, T *value)
            : owner_(owner), value_(value) {}

        Role2InlineWorkingSetOwner *owner_;
        T *value_;

        friend class Role2InlineWorkingSetOwner;
    };

    Role2InlineWorkingSetOwner()
        : value_(nullptr), operations_{nullptr, nullptr}, active_(false) {
        // Keep one explicit, source-attributed initialization operation. This
        // preserves deterministic all-byte zero state without allowing GCC to
        // merge two aggregate initializers into an orphan callgraph edge.
        memset(storage_, 0, sizeof(storage_));
    }

    ~Role2InlineWorkingSetOwner() { clear(); }

    Role2InlineWorkingSetOwner(const Role2InlineWorkingSetOwner &) = delete;
    Role2InlineWorkingSetOwner &operator=(
        const Role2InlineWorkingSetOwner &) = delete;
    Role2InlineWorkingSetOwner(Role2InlineWorkingSetOwner &&) = delete;
    Role2InlineWorkingSetOwner &operator=(
        Role2InlineWorkingSetOwner &&) = delete;

    bool initialize(const Operations &operations) {
        if (value_ != nullptr || active_ || operations.scrub == nullptr) {
            return false;
        }
        operations_ = operations;
        operations_.scrub(operations_.context, storage_, sizeof(storage_));
        value_ = new (static_cast<void *>(storage_)) T();
        return true;
    }

    Lease tryAcquire() {
        if (value_ == nullptr || active_) return Lease();
        active_ = true;
        return Lease(this, value_);
    }

    bool ready() const { return value_ != nullptr; }
    bool busy() const { return active_; }

private:
    void releaseLease(T *expected) {
        if (!active_ || value_ == nullptr || expected != value_) return;
        value_->~T();
        operations_.scrub(operations_.context, storage_, sizeof(storage_));
        value_ = new (static_cast<void *>(storage_)) T();
        active_ = false;
    }

    void clear() {
        if (value_ != nullptr) {
            value_->~T();
            operations_.scrub(
                operations_.context, storage_, sizeof(storage_));
        }
        value_ = nullptr;
        operations_ = {};
        active_ = false;
    }

    alignas(T) uint8_t storage_[sizeof(T)];
    T *value_;
    Operations operations_;
    bool active_;
};

} // namespace production
} // namespace rangelink
