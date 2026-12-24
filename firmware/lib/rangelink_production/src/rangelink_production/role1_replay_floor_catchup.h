#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/role1_migration_boot_working_set.h"
#include "rangelink_production/role1_migration_transport_journal.h"

namespace rangelink {
namespace production {

// Phase-2 compatibility resumes only after one exact transport-journal
// campaign has been folded back into the protected v4 root and that root has
// been republished through the RescueVerified capsule/authority lineage.
// These statuses deliberately do not expose a generic state/capsule commit.
enum class Role1ReplayFloorCatchUpStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    ResourceLimit,
    HashFailure,
    IoFailure,
    ReadbackFailure,
    FrozenRootMismatch,
    PairingMismatch,
    ExportMismatch,
    UnexpectedV4Successor,
    LifecycleMismatch,
    RescueEvidenceMismatch,
    AuthorityMismatch,
    CapsuleMismatch,
    RecoveryPending,
    GenerationExhausted,
    Quarantined,
};

// Opaque, single-attempt capability for the only v5 capsule mutation allowed
// while the authority remains RescueVerified.  The transport-neutral
// coordinator mints it after checking the completed journal export, exact
// frozen/merged v4 pair, LegacyPermitted lifecycle and parked-rescue evidence.
// It is consumed before any capsule write and cannot be copied or moved.
class Role1ReplayFloorCatchUpPermit {
public:
    Role1ReplayFloorCatchUpPermit();
    ~Role1ReplayFloorCatchUpPermit();
    Role1ReplayFloorCatchUpPermit(
        const Role1ReplayFloorCatchUpPermit &) = delete;
    Role1ReplayFloorCatchUpPermit &operator=(
        const Role1ReplayFloorCatchUpPermit &) = delete;
    Role1ReplayFloorCatchUpPermit(
        Role1ReplayFloorCatchUpPermit &&) = delete;
    Role1ReplayFloorCatchUpPermit &operator=(
        Role1ReplayFloorCatchUpPermit &&) = delete;
    bool valid() const;

private:
    void clear() { CryptoProvider::secureZero(this, sizeof(*this)); }

    bool valid_;
    uint64_t source_journal_generation_;
    uint8_t export_digest_[kV5DigestBytes];
    uint64_t board_epoch_;
    uint8_t board_id_[16];
    V5CapsuleReference predecessor_capsule_;
    V5CapsuleMetadata successor_capsule_;
    V5LegacySourceIdentity frozen_source_;
    V5LegacySourceIdentity merged_source_;
    uint64_t merged_rx_next_sequence_;
    uint64_t merged_tx_next_sequence_;

    friend class AtomicV5CapsuleStore;
    friend class Role1ReplayFloorCatchUpCoordinator;
};

// Separate one-shot capability for the post-authority lifecycle publication.
// Keeping it distinct from the capsule permit makes a reset between those
// two durable linearization points recoverable without making either permit
// reusable.
class Role1ReplayFloorLifecycleCatchUpPermit {
public:
    Role1ReplayFloorLifecycleCatchUpPermit();
    ~Role1ReplayFloorLifecycleCatchUpPermit();
    Role1ReplayFloorLifecycleCatchUpPermit(
        const Role1ReplayFloorLifecycleCatchUpPermit &) = delete;
    Role1ReplayFloorLifecycleCatchUpPermit &operator=(
        const Role1ReplayFloorLifecycleCatchUpPermit &) = delete;
    Role1ReplayFloorLifecycleCatchUpPermit(
        Role1ReplayFloorLifecycleCatchUpPermit &&) = delete;
    Role1ReplayFloorLifecycleCatchUpPermit &operator=(
        Role1ReplayFloorLifecycleCatchUpPermit &&) = delete;
    bool valid() const;

private:
    void clear() { CryptoProvider::secureZero(this, sizeof(*this)); }

    bool valid_;
    uint64_t source_journal_generation_;
    uint8_t export_digest_[kV5DigestBytes];
    MigrationLifecycleRootIdentity current_root_;
    V5LegacySourceIdentity frozen_source_;
    V5LegacySourceIdentity merged_source_;

    friend class AtomicMigrationLifecycleLatch;
    friend class Role1ReplayFloorCatchUpCoordinator;
};

// Trusted local coordinator implementing the journal's final one-shot merge
// verifier.  No network parser receives this API.  Every call reconstructs
// the unique expected v4 successor from the frozen predecessor, so retries
// after any write boundary either recover that same transaction or fail
// closed; they never apply a second state mutation.
class Role1ReplayFloorCatchUpCoordinator final
    : public Role1MigrationReplayFloorMergeVerifier {
public:
    Role1ReplayFloorCatchUpCoordinator(
        Role1MigrationTransportJournalBlobStore &transport_journal_blobs,
        StateBlobStore &v4_blobs,
        V5CapsuleBlobStore &capsule_blobs,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationLifecycleVerifier &lifecycle_verifier,
        MigrationEvidenceVerifier &rescue_evidence_verifier,
        PersistentState &state_scratch,
        uint8_t *workspace,
        size_t workspace_capacity,
        Role1MigrationTransportJournalWorkingSet &
            transport_journal_working_set,
        Role1MigrationBootWorkingSet &working_set
    );

    bool recoverOrConsumeReplayFloorMerge(
        const Role1MigrationReplayFloorExport &requested,
        Role1MigrationReplayFloorMergeObservation &observation
    ) override;

    Role1ReplayFloorCatchUpStatus lastStatus() const;

private:
    Role1ReplayFloorCatchUpStatus attestExport(
        const Role1MigrationReplayFloorExport &requested
    );
    Role1ReplayFloorCatchUpStatus recoverOrMergeV4(
        const Role1MigrationReplayFloorExport &requested,
        V5LegacySourceIdentity &merged_source,
        uint8_t &merged_slot,
        uint64_t &merged_rx,
        uint64_t &merged_tx
    );
    Role1ReplayFloorCatchUpStatus attestCatchUpAuthorityBoundary(
        const Role1MigrationReplayFloorExport &requested,
        const V5LegacySourceIdentity &merged_source
    );
    Role1ReplayFloorCatchUpStatus finishCatchUp(
        const Role1MigrationReplayFloorExport &requested,
        const V5LegacySourceIdentity &merged_source,
        uint8_t merged_slot,
        uint64_t merged_rx,
        uint64_t merged_tx,
        Role1MigrationReplayFloorMergeObservation &observation
    );

    Role1MigrationTransportJournalBlobStore &transport_journal_blobs_;
    StateBlobStore &v4_blobs_;
    V5CapsuleBlobStore &capsule_blobs_;
    MigrationAuthorityBlobStore &authority_blobs_;
    MigrationAuthorityCommitJournal &authority_journal_;
    MigrationLifecycleVerifier &lifecycle_verifier_;
    MigrationEvidenceVerifier &rescue_evidence_verifier_;
    PersistentState &state_scratch_;
    uint8_t *workspace_;
    size_t workspace_capacity_;
    Role1MigrationTransportJournalWorkingSet &
        transport_journal_working_set_;
    AtomicRole1MigrationTransportJournal transport_journal_reader_;
    Role1MigrationBootWorkingSet &working_set_;
    Role1ReplayFloorCatchUpStatus last_status_;
};

} // namespace production
} // namespace rangelink
