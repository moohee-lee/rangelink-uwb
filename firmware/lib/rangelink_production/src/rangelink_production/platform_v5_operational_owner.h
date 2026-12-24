#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/platform_v5_operational_boot.h"
#include "rangelink_production/v5_active_publication.h"

namespace rangelink {
namespace production {

// Pure/testable policy used by the concrete owner.  A frozen schema-v4 image
// is permitted only during the exact RescueToOperational terminal handoff;
// stable ACTIVE and forward-update boots must perform zero v4 slot reads.
bool v5OperationalOwnerRequiresFrozenLegacy(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal
);

// Full comparison for the independently rebuilt physical observation.  This
// deliberately compares every security-relevant scalar, digest, capability,
// protected-root and volatile selection-lease field without struct padding.
bool v5OperationalBootObservationsExact(
    const OtaBootObservation &left,
    const OtaBootObservation &right
);

struct V5OperationalPromotionRecoveryFacts {
    V5CapsuleStatus capsule_status;
    MigrationLifecycleStatus lifecycle_status;
    MigrationLifecycleState lifecycle_state;
    bool journal_root_exact;
    bool offline_security_passed;
    bool physical_observation_exact;
    bool live_roots_exact;
};

// Final pure mutation fence.  The production recovery API is private to the
// owner, and the owner calls it only when these independently obtained fresh
// facts describe ACTIVE + exact logical NONE.
bool v5OperationalPromotionRecoveryEligible(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal,
    const V5OperationalPromotionRecoveryFacts &facts
);

enum class V5OperationalOwnerRestartCause : uint8_t {
    JournalRepair = 0,
    PublicationRecovery,
    ActivationReload,
};

constexpr size_t kV5OperationalOwnerMaximumReconcilePasses = 4;

struct V5OperationalOwnerRestartState {
    size_t passes_started;
    bool journal_repair_restarted;
    bool publication_restarted;
    bool activation_restarted;
};

// Bounded, pure restart accounting used by the concrete iterative reconciler.
// Each durable mutation boundary can request at most one fresh full-root pass;
// repair + publication + activation therefore fit exactly four passes.
bool v5OperationalOwnerBeginReconcilePass(
    V5OperationalOwnerRestartState &state
);
bool v5OperationalOwnerRequestRestart(
    V5OperationalOwnerRestartState &state,
    V5OperationalOwnerRestartCause cause
);

#if defined(RANGELINK_NATIVE_TESTING)
// Native verification seam for the exact private-allocation primitive used by
// the Role-3 owner. It exposes counters only, never the allocation pointer.
struct V5OperationalOwnerAllocationTestSnapshot {
    size_t allocation_attempts;
    size_t successful_allocations;
    size_t releases;
    size_t live_allocations;
    size_t last_allocation_size;
    size_t last_allocation_alignment;
    bool last_release_zeroized;
};

void v5OperationalOwnerResetAllocationTesting();
void v5OperationalOwnerSetAllocationFailureForTesting(bool fail);
V5OperationalOwnerAllocationTestSnapshot
v5OperationalOwnerAllocationSnapshotForTesting();
bool v5OperationalOwnerExerciseAllocationForTesting();
size_t v5OperationalOwnerAllocationProbeSizeForTesting();
size_t v5OperationalOwnerAllocationProbeAlignmentForTesting();
#endif

// Short-lived owner of the only Role-3 schema-v4 read.  `prepare` performs no
// reads unless the pure policy above requires the terminal handoff, and clear
// or destruction always wipes the complete caller-provided secret buffer.
class V5OperationalLegacySourceSession final {
public:
    V5OperationalLegacySourceSession(uint8_t *buffer, size_t capacity);
    ~V5OperationalLegacySourceSession();

    bool prepare(
        const MigrationAuthorityRecord &authority,
        const OtaJournalRecord &journal,
        StateBlobStore &legacy_blobs,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    V5OperationalLegacySourceView view() const;
    bool loaded() const;
    void clear();

    V5OperationalLegacySourceSession(
        const V5OperationalLegacySourceSession &) = delete;
    V5OperationalLegacySourceSession &operator=(
        const V5OperationalLegacySourceSession &) = delete;

private:
    uint8_t *buffer_;
    size_t capacity_;
    size_t length_;
};

#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_OTA_IMAGE_ROLE) && \
    RANGELINK_OTA_IMAGE_ROLE == 3

enum class ProductionV5OperationalOwnerStatus : uint8_t {
    ActiveRuntimeReady = 0,
    NotInitialized,
    SecurityFailure,
    RecoveryRequired,
    ForwardRollbackRequired,
    EvidenceMismatch,
    StorageFailure,
    ResourceLimit,
    Quarantined,
};

struct ProductionV5OperationalOwnerResult {
    ProductionV5OperationalOwnerStatus status;
    ProductionV5OperationalBootStatus boot_status;
    V5ActivePublicationStatus publication_status;
    bool active_runtime_allowed;
};

// Process-lifetime Role-3 composition owner.  It owns every store/verifier,
// decoded secret state, scratch buffer and pointer-bearing one-shot permit for
// longer than any synchronous boot/publication call.  No raw permit, store or
// mutable decoded state escapes this boundary.
class ProductionV5OperationalOwner final {
public:
    ProductionV5OperationalOwner();
    ~ProductionV5OperationalOwner();

    // Opens the encrypted protected store, verifies the irreversible hardware
    // security posture and immediately performs a fresh reconciliation.
    ProductionV5OperationalOwnerResult begin();

    // Re-runs publication recovery and the complete physical/root boot gate.
    // This is safe after a failed storage attempt or a successful publication.
    ProductionV5OperationalOwnerResult reconcile();

    bool activeRuntimeReady() const;
    ProductionV5OperationalOwnerStatus status() const;

    ProductionV5OperationalOwner(
        const ProductionV5OperationalOwner &) = delete;
    ProductionV5OperationalOwner &operator=(
        const ProductionV5OperationalOwner &) = delete;

private:
    // Phase 2 deliberately exposes no full-state writer. The retained opaque
    // permit cannot leave this owner; Phase 3 must introduce a BoardContext-
    // owned typed delta and per-field policy before normal mutation is opened.
    struct Impl;
    Impl *impl_;
};

#endif

} // namespace production
} // namespace rangelink
