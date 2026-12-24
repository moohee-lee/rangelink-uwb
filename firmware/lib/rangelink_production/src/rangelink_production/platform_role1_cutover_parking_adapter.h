#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/role1_cutover_parking_resources.h"

namespace rangelink {
namespace production {

// Allocation-free until reserve().  This is the exact memory owner used by
// the ESP adapter, and is intentionally host-testable: production supplies
// INTERNAL-heap operations while native tests inject allocation, alignment,
// construction, scrub, and release failures.  The exact legacy-v4 block is
// reserved at boot before the protected request store is read; the larger
// typed working object is reserved only for a recovered/live request, still
// before physical-root reads and every durable boundary.  Keeping them in two
// blocks caps the post-boot largest contiguous INTERNAL allocation at the
// working-set size; no allocation is possible after a writer boundary.
class Role1CutoverParkingAdapterMemoryArena final {
public:
    using Operations = Role1CutoverParkingResourceOwner::Operations;
    using ConstructWorking = bool (*)(
        void *context, void *memory, size_t bytes);
    using DestroyWorking = void (*)(
        void *context, void *memory, size_t bytes);

    Role1CutoverParkingAdapterMemoryArena()
        : working_owner_{}, legacy_owner_{}, working_bytes_(0),
          legacy_bytes_(0),
          destroy_context_(nullptr), destroy_working_(nullptr),
          working_constructed_(false) {}

    ~Role1CutoverParkingAdapterMemoryArena() { clear(); }

    Role1CutoverParkingAdapterMemoryArena(
        const Role1CutoverParkingAdapterMemoryArena &) = delete;
    Role1CutoverParkingAdapterMemoryArena &operator=(
        const Role1CutoverParkingAdapterMemoryArena &) = delete;

    bool reserveLegacy(
        const Operations &operations,
        size_t legacy_bytes
    ) {
        if (legacyReady(legacy_bytes)) return true;
        if (legacy_owner_.capacity() != 0U || legacy_bytes == 0U) {
            return false;
        }
        if (!legacy_owner_.reserve(operations, legacy_bytes)) return false;
        legacy_bytes_ = legacy_bytes;
        return true;
    }

    bool reserveWorking(
        const Operations &operations,
        size_t working_bytes,
        size_t working_alignment,
        void *lifecycle_context,
        ConstructWorking construct_working,
        DestroyWorking destroy_working
    ) {
        if (workingReady(working_bytes)) return true;
        if (working_owner_.capacity() != 0U || !legacyReady(legacy_bytes_) ||
            working_bytes == 0U || working_alignment == 0U ||
            (working_alignment & (working_alignment - 1U)) != 0U ||
            construct_working == nullptr || destroy_working == nullptr) {
            return false;
        }
        if (!working_owner_.reserve(operations, working_bytes)) return false;
        const uintptr_t address =
            reinterpret_cast<uintptr_t>(working_owner_.data());
        if ((address & (working_alignment - 1U)) != 0U ||
            !construct_working(
                lifecycle_context, working_owner_.data(), working_bytes)) {
            working_owner_.clear();
            return false;
        }
        working_bytes_ = working_bytes;
        destroy_context_ = lifecycle_context;
        destroy_working_ = destroy_working;
        working_constructed_ = true;
        if (working_owner_.overlaps(
                legacy_owner_.data(), legacy_owner_.capacity())) {
            clearWorking();
            return false;
        }
        return true;
    }

    void clearWorking() {
        if (working_constructed_ && destroy_working_ != nullptr) {
            destroy_working_(
                destroy_context_, working_owner_.data(), working_bytes_);
        }
        working_constructed_ = false;
        destroy_context_ = nullptr;
        destroy_working_ = nullptr;
        working_owner_.clear();
        working_bytes_ = 0U;
    }

    void clear() {
        clearWorking();
        // The byte-only legacy reservation remains available across rejected
        // live requests, but terminal/restart/destruction clears it here.
        legacy_owner_.clear();
        legacy_bytes_ = 0U;
    }

    bool workingReady(size_t working_bytes) const {
        return working_constructed_ && working_bytes != 0U &&
            working_bytes_ == working_bytes &&
            working_owner_.ready(working_bytes);
    }

    bool legacyReady(size_t legacy_bytes) const {
        return legacy_bytes != 0U && legacy_bytes_ == legacy_bytes &&
            legacy_owner_.ready(legacy_bytes);
    }

    bool ready(size_t working_bytes, size_t legacy_bytes) const {
        return workingReady(working_bytes) && legacyReady(legacy_bytes) &&
            !working_owner_.overlaps(
                legacy_owner_.data(), legacy_owner_.capacity());
    }

    void *workingData() {
        return working_constructed_ ? working_owner_.data() : nullptr;
    }
    const void *workingData() const {
        return working_constructed_ ? working_owner_.data() : nullptr;
    }
    uint8_t *legacyData() {
        return legacy_owner_.capacity() != 0U
            ? legacy_owner_.data()
            : nullptr;
    }
    const uint8_t *legacyData() const {
        return legacy_owner_.capacity() != 0U
            ? legacy_owner_.data()
            : nullptr;
    }
    size_t legacyCapacity() const {
        return legacy_owner_.capacity() != 0U ? legacy_bytes_ : 0U;
    }
    size_t reservedBytes() const {
        return working_owner_.capacity() <=
                SIZE_MAX - legacy_owner_.capacity()
            ? working_owner_.capacity() + legacy_owner_.capacity()
            : 0U;
    }
    size_t largestBlockBytes() const {
        return working_owner_.capacity() > legacy_owner_.capacity()
            ? working_owner_.capacity()
            : legacy_owner_.capacity();
    }
    bool overlaps(const void *other, size_t other_size) const {
        return working_owner_.overlaps(other, other_size) ||
            legacy_owner_.overlaps(other, other_size);
    }

private:
    Role1CutoverParkingResourceOwner working_owner_;
    Role1CutoverParkingResourceOwner legacy_owner_;
    size_t working_bytes_;
    size_t legacy_bytes_;
    void *destroy_context_;
    DestroyWorking destroy_working_;
    bool working_constructed_;
};

} // namespace production
} // namespace rangelink

#if defined(ARDUINO_ARCH_ESP32) && \
    defined(RANGELINK_OTA_IMAGE_ROLE) && RANGELINK_OTA_IMAGE_ROLE == 1

#include "rangelink_production/persistent_state.h"
#include "rangelink_production/role1_cutover_parking_ingress.h"
#include "rangelink_production/role1_cutover_parking_orchestrator.h"

namespace rangelink {
namespace production {

class AtomicMigrationAuthorityStore;
class AtomicMigrationLifecycleLatch;
class AtomicOtaJournalStore;
class AtomicRole1MigrationTransportJournal;
class AtomicV5CapsuleStore;
class EspProtectedNvsStore;
class EspRole1MigrationTransportJournalBlobStore;

// Role-1-only composition root for the post-migration cutover request.  It
// owns the protected one-shot request journal and operational-intent owner,
// while all existing authority/lifecycle/OTA/transport roots remain owned by
// the migration subsystem.  No verification context, raw consumed record, or
// legacy image is accepted through this public API.
class ProductionRole1CutoverParkingAdapter final
    : public Role1CutoverParkingAuthenticatedIngress {
public:
    ProductionRole1CutoverParkingAdapter();
    ~ProductionRole1CutoverParkingAdapter() override;
    ProductionRole1CutoverParkingAdapter(
        const ProductionRole1CutoverParkingAdapter &) = delete;
    ProductionRole1CutoverParkingAdapter &operator=(
        const ProductionRole1CutoverParkingAdapter &) = delete;

    // Called after boot reconciliation but before a final migration transport
    // or LAN bridge is attached.  Empty normal boot retains only the small
    // owner plus the exact legacy byte arena retained as an availability
    // reservation.  A recovered durable request lazily reserves only the
    // typed working set before physical-root binding and before the recovery
    // writer barrier; failure after observing it is restart-only.
    bool begin(
        PersistentState &state,
        AtomicPersistentStore &state_store,
        EspProtectedNvsStore &protected_store,
        AtomicOtaJournalStore &ota_journal_store,
        AtomicRole1MigrationTransportJournal &transport_journal,
        EspRole1MigrationTransportJournalBlobStore &transport_blobs,
        AtomicMigrationLifecycleLatch &lifecycle,
        AtomicMigrationAuthorityStore &authority,
        AtomicV5CapsuleStore &capsules,
        Role1CutoverParkingWriterBarrier &writer_barrier,
        AtomicPersistentStore::ScratchLease &boot_scratch
    );

    bool ready() const;
    bool durableRequestPending() const;
    bool cutoverAdvanceRequired() const;
    bool uncertainRestartRequested() const;
    bool restartRequested() const;
    bool quarantined() const;

    // Requires the subsystem to have synchronously stopped LAN/BLE/UWB and
    // released the bridge-owned 8 KiB wire arena.  The adapter fresh-reads
    // the physical active v4 slot into the exact 17,785-byte arena reserved
    // at boot before the protected request store is read,
    // revalidates it with this sole lease, and advances one durable boundary.
    // No allocation is permitted after the writer latch.  Terminal/restart
    // paths destroy, scrub, and release the entire heavy arena.
    Role1CutoverParkingStatus advanceOne(
        AtomicPersistentStore::ScratchLease &scratch
    );

    bool readyForAuthenticatedCutover() const override;
    bool maintenanceAdmissionDownstreamAnchor(
        bool &present,
        uint8_t image_hash[32]
    ) const override;
    bool maintenanceAdmissionCommitEvidence(
        const LanMaintenanceAdmission &admission,
        uint8_t image_hash[32]
    ) const override;
    Role1CutoverParkingIngressStatus preflightAuthenticatedCutover(
        const LanEnvelope &exact_envelope,
        const uint8_t *exact_frame,
        size_t exact_frame_length,
        const Role1MigrationAuthenticatedSessionBinding &live_binding,
        Role1MaintenanceIngressPlane ingress_plane
    ) override;
    Role1CutoverParkingIngressStatus acceptAuthenticatedCutover(
        const LanEnvelope &exact_envelope,
        const uint8_t *exact_frame,
        size_t exact_frame_length,
        const Role1MigrationAuthenticatedSessionBinding &live_binding,
        Role1MaintenanceIngressPlane ingress_plane
    ) override;
    void authenticatedCutoverResultWritten(
        const core::RequestId &campaign_operation_id
    ) override;
    void authenticatedCutoverResultUncertain(
        const core::RequestId &campaign_operation_id
    ) override;

private:
    struct Impl;
    Impl *impl_;
};

} // namespace production
} // namespace rangelink

#endif
