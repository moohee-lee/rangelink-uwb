#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {

// One process-lifetime, INTERNAL-RAM working set shared by the mutually
// exclusive Role-1 replay-floor catch-up and Consumed live-root phases.  It is
// deliberately smaller than, and physically independent of, the sole 20 KiB
// persistent-image ScratchLease.  Callers must keep this owner alive for the
// complete boot reconciliation.
constexpr size_t kRole1MigrationBootWorkingSetBytes = 8192U;

enum class Role1MigrationBootWorkingPhase : uint8_t {
    Idle = 0,
    ReplayFloorCatchUp,
    ConsumedLiveRoots,
};

class Role1MigrationBootWorkingSet final {
public:
    Role1MigrationBootWorkingSet()
        : phase_(Role1MigrationBootWorkingPhase::Idle) {
        CryptoProvider::secureZero(storage_, sizeof(storage_));
    }

    ~Role1MigrationBootWorkingSet() {
        CryptoProvider::secureZero(storage_, sizeof(storage_));
        phase_ = Role1MigrationBootWorkingPhase::Idle;
    }

    Role1MigrationBootWorkingSet(
        const Role1MigrationBootWorkingSet &) = delete;
    Role1MigrationBootWorkingSet &operator=(
        const Role1MigrationBootWorkingSet &) = delete;

    void *tryAcquire(Role1MigrationBootWorkingPhase phase) {
        if (phase == Role1MigrationBootWorkingPhase::Idle ||
            phase_ != Role1MigrationBootWorkingPhase::Idle) {
            return nullptr;
        }
        CryptoProvider::secureZero(storage_, sizeof(storage_));
        phase_ = phase;
        return storage_;
    }

    bool release(Role1MigrationBootWorkingPhase phase) {
        if (phase == Role1MigrationBootWorkingPhase::Idle ||
            phase_ != phase) {
            return false;
        }
        CryptoProvider::secureZero(storage_, sizeof(storage_));
        phase_ = Role1MigrationBootWorkingPhase::Idle;
        return true;
    }

    bool idle() const {
        return phase_ == Role1MigrationBootWorkingPhase::Idle;
    }

    bool overlaps(const void *memory, size_t length) const {
        if (memory == nullptr || length == 0U) return false;
        const uintptr_t left_begin = reinterpret_cast<uintptr_t>(storage_);
        const uintptr_t right_begin = reinterpret_cast<uintptr_t>(memory);
        if (right_begin > UINTPTR_MAX - length) return true;
        const uintptr_t left_end = left_begin + sizeof(storage_);
        const uintptr_t right_end = right_begin + length;
        return left_begin < right_end && right_begin < left_end;
    }

private:
    alignas(max_align_t) uint8_t storage_[
        kRole1MigrationBootWorkingSetBytes];
    Role1MigrationBootWorkingPhase phase_;
};

} // namespace production
} // namespace rangelink
