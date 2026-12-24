#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/migration_authority.h"

namespace rangelink {
namespace production {

enum class V5ActivePublicationStatus : uint8_t {
    Published = 0,
    NoPendingPublication,
    InvalidArgument,
    ResourceLimit,
    EvidenceMismatch,
    StorageFailure,
    RecoveryRequired,
    Quarantined,
};

struct V5ActivePublicationResult {
    V5ActivePublicationStatus status;
    V5CapsuleStatus capsule_status;
    MigrationAuthorityStatus authority_status;
    bool authority_published;
};

// Same-owner Role-3 publication transaction.  `publish` consumes the boot
// issuer's non-movable V5ActiveWritePermit, writes/readbacks only the adjacent
// capsule, then publishes that exact immutable image through the authority WAL.
// `recover` starts from fresh A/B loads and is the only supported treatment of
// PromotionRequired.  No method accepts raw authority records, capsule
// references, board identity, epoch or generation supplied by an application.
class V5ActivePublicationCoordinator final {
public:
    V5ActivePublicationCoordinator(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        AtomicV5CapsuleStore &capsules,
        V5CapsuleBlobStore &capsule_blobs
    );

    V5ActivePublicationResult publish(
        V5ActiveWritePermit &permit,
        PersistentState &state_in_out,
        uint8_t *workspace,
        size_t workspace_capacity
    );

#if defined(RANGELINK_NATIVE_TESTING)
    // Native power-cut harness only. Production recovery is callable solely by
    // the concrete Role-3 owner after its fresh OTA/lifecycle/hardware/image
    // preflight; exposing a generic runtime recovery entry would bypass it.
    V5ActivePublicationResult recoverForTesting(
        PersistentState &state_out,
        uint8_t *workspace,
        size_t workspace_capacity
    );
#endif

    V5ActivePublicationCoordinator(
        const V5ActivePublicationCoordinator &
    ) = delete;
    V5ActivePublicationCoordinator &operator=(
        const V5ActivePublicationCoordinator &
    ) = delete;

private:
    // An exact authority-referenced capsule returns NoPendingPublication; an
    // exact adjacent successor is promoted without rewriting it.  The private
    // boundary prevents non-owner code from invoking mutation before the
    // Role-3 physical/live-root preflight.
    V5ActivePublicationResult recover(
        PersistentState &state_out,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    V5ActivePublicationResult result(
        V5ActivePublicationStatus status,
        V5CapsuleStatus capsule_status,
        MigrationAuthorityStatus authority_status,
        bool authority_published
    ) const;
    V5ActivePublicationStatus mapCapsule(V5CapsuleStatus status) const;
    V5ActivePublicationStatus mapAuthority(
        MigrationAuthorityStatus status
    ) const;
    V5ActivePublicationResult publishLoadedSuccessor(
        const V5CapsuleMetadata &expected,
        PersistentState &state_out,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    V5ActivePublicationResult recoverLoadedSuccessor(
        const V5CapsuleMetadata &expected,
        PersistentState &state_out,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    V5ActivePublicationResult verifyFinalRoots(
        const V5CapsuleMetadata *expected,
        bool authority_published,
        PersistentState &state_out,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    AtomicMigrationAuthorityStore &authority_;
    MigrationAuthorityBlobStore &authority_blobs_;
    MigrationAuthorityCommitJournal &authority_journal_;
    AtomicV5CapsuleStore &capsules_;
    V5CapsuleBlobStore &capsule_blobs_;

    friend class ProductionV5OperationalOwner;
};

} // namespace production
} // namespace rangelink
