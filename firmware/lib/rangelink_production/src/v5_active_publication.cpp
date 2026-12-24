#include "rangelink_production/v5_active_publication.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

bool sameCapsule(
    const V5CapsuleMetadata &left,
    const V5CapsuleMetadata &right
) {
    return left.capsule_generation == right.capsule_generation &&
        left.board_epoch == right.board_epoch &&
        left.payload_schema == right.payload_schema &&
        left.payload_length == right.payload_length &&
        left.payload_storage_generation ==
            right.payload_storage_generation &&
        left.feature_mask == right.feature_mask &&
        left.encoded_length == right.encoded_length &&
        v5ActivationIdEqual(left.activation_id, right.activation_id) &&
        left.source.schema == right.source.schema &&
        left.source.storage_generation == right.source.storage_generation &&
        left.source.board_epoch == right.source.board_epoch &&
        left.source.encoded_length == right.source.encoded_length &&
        CryptoProvider::constantTimeEqual(
            left.board_id, right.board_id, sizeof(left.board_id)) &&
        CryptoProvider::constantTimeEqual(
            left.source.image_sha256, right.source.image_sha256,
            sizeof(left.source.image_sha256)) &&
        CryptoProvider::constantTimeEqual(
            left.payload_sha256, right.payload_sha256,
            sizeof(left.payload_sha256)) &&
        CryptoProvider::constantTimeEqual(
            left.image_sha256, right.image_sha256,
            sizeof(left.image_sha256));
}

} // namespace

V5ActivePublicationCoordinator::V5ActivePublicationCoordinator(
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    AtomicV5CapsuleStore &capsules,
    V5CapsuleBlobStore &capsule_blobs
) : authority_(authority), authority_blobs_(authority_blobs),
    authority_journal_(authority_journal), capsules_(capsules),
    capsule_blobs_(capsule_blobs) {}

V5ActivePublicationResult V5ActivePublicationCoordinator::result(
    V5ActivePublicationStatus status,
    V5CapsuleStatus capsule_status,
    MigrationAuthorityStatus authority_status,
    bool authority_published
) const {
    const V5ActivePublicationResult value = {
        status, capsule_status, authority_status, authority_published,
    };
    return value;
}

V5ActivePublicationStatus V5ActivePublicationCoordinator::mapCapsule(
    V5CapsuleStatus status
) const {
    if (status == V5CapsuleStatus::ResourceLimit) {
        return V5ActivePublicationStatus::ResourceLimit;
    }
    if (status == V5CapsuleStatus::Quarantined ||
        status == V5CapsuleStatus::DivergentSlots) {
        return V5ActivePublicationStatus::Quarantined;
    }
    if (status == V5CapsuleStatus::IoFailure ||
        status == V5CapsuleStatus::ReadbackFailure) {
        return V5ActivePublicationStatus::StorageFailure;
    }
    if (status == V5CapsuleStatus::NotLoaded ||
        status == V5CapsuleStatus::PromotionRequired) {
        return V5ActivePublicationStatus::RecoveryRequired;
    }
    return V5ActivePublicationStatus::EvidenceMismatch;
}

V5ActivePublicationStatus V5ActivePublicationCoordinator::mapAuthority(
    MigrationAuthorityStatus status
) const {
    if (status == MigrationAuthorityStatus::ResourceLimit) {
        return V5ActivePublicationStatus::ResourceLimit;
    }
    if (status == MigrationAuthorityStatus::Quarantined ||
        status == MigrationAuthorityStatus::DivergentSlots ||
        status == MigrationAuthorityStatus::CommitJournalMismatch) {
        return V5ActivePublicationStatus::Quarantined;
    }
    if (status == MigrationAuthorityStatus::IoFailure ||
        status == MigrationAuthorityStatus::ReadbackFailure) {
        return V5ActivePublicationStatus::StorageFailure;
    }
    if (status == MigrationAuthorityStatus::RecoveryPending ||
        status == MigrationAuthorityStatus::NotLoaded) {
        return V5ActivePublicationStatus::RecoveryRequired;
    }
    return V5ActivePublicationStatus::EvidenceMismatch;
}

V5ActivePublicationResult V5ActivePublicationCoordinator::verifyFinalRoots(
    const V5CapsuleMetadata *expected,
    bool authority_published,
    PersistentState &state_out,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    MigrationAuthorityRecord authority_record = {};
    MigrationAuthorityMetadata authority_metadata = {};
    const MigrationAuthorityStatus authority_status = authority_.load(
        authority_blobs_, authority_journal_, workspace, workspace_capacity,
        authority_record, authority_metadata);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        clearPersistentState(state_out);
        return result(mapAuthority(authority_status), V5CapsuleStatus::NotLoaded,
                      authority_status, authority_published);
    }
    if (authority_record.phase != MigrationPhase::Active) {
        clearPersistentState(state_out);
        return result(V5ActivePublicationStatus::EvidenceMismatch,
                      V5CapsuleStatus::NotLoaded,
                      MigrationAuthorityStatus::IllegalTransition,
                      authority_published);
    }

    V5CapsuleMetadata loaded = {};
    const V5CapsuleStatus capsule_status = capsules_.loadReferenced(
        capsule_blobs_, authority_record.capsule, workspace,
        workspace_capacity, state_out, loaded);
    const bool exact = capsule_status == V5CapsuleStatus::Ok &&
        validateAuthorityCapsuleBinding(
            authority_record, loaded, capsules_.activeSlot()) ==
            MigrationAuthorityStatus::Ok &&
        (expected == nullptr || sameCapsule(*expected, loaded));
    if (!exact) {
        clearPersistentState(state_out);
        return result(
            capsule_status == V5CapsuleStatus::Ok
                ? V5ActivePublicationStatus::EvidenceMismatch
                : mapCapsule(capsule_status),
            capsule_status,
            capsule_status == V5CapsuleStatus::Ok
                ? MigrationAuthorityStatus::CapsuleMismatch
                : MigrationAuthorityStatus::Ok,
            authority_published);
    }
    return result(
        authority_published ? V5ActivePublicationStatus::Published
                            : V5ActivePublicationStatus::NoPendingPublication,
        V5CapsuleStatus::Ok, MigrationAuthorityStatus::Ok,
        authority_published);
}

V5ActivePublicationResult
V5ActivePublicationCoordinator::publishLoadedSuccessor(
    const V5CapsuleMetadata &expected,
    PersistentState &state_out,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    V5LoadedCapsuleEvidence evidence;
    const V5CapsuleStatus evidence_status = capsules_.issueLoadedEvidence(
        capsule_blobs_, workspace, workspace_capacity, evidence);
    if (evidence_status != V5CapsuleStatus::Ok) {
        clearPersistentState(state_out);
        return result(mapCapsule(evidence_status), evidence_status,
                      MigrationAuthorityStatus::NotLoaded, false);
    }
    MigrationAuthorityMetadata published = {};
    const MigrationAuthorityStatus authority_status =
        authority_.publishActiveCapsuleSuccessor(
            authority_blobs_, authority_journal_, evidence, workspace,
            workspace_capacity, published);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        clearPersistentState(state_out);
        return result(mapAuthority(authority_status), V5CapsuleStatus::Ok,
                      authority_status, false);
    }
    return verifyFinalRoots(
        &expected, true, state_out, workspace, workspace_capacity);
}

V5ActivePublicationResult
V5ActivePublicationCoordinator::recoverLoadedSuccessor(
    const V5CapsuleMetadata &expected,
    PersistentState &state_out,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    V5PromotionRequiredEvidence promotion;
    const V5CapsuleStatus evidence_status =
        capsules_.issuePromotionRequiredEvidence(
            capsule_blobs_, workspace, workspace_capacity, promotion);
    if (evidence_status != V5CapsuleStatus::Ok) {
        clearPersistentState(state_out);
        return result(mapCapsule(evidence_status), evidence_status,
                      MigrationAuthorityStatus::NotLoaded, false);
    }
    MigrationAuthorityMetadata published = {};
    const MigrationAuthorityStatus authority_status =
        authority_.recoverActiveCapsuleSuccessor(
            authority_blobs_, authority_journal_, promotion, workspace,
            workspace_capacity, published);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        clearPersistentState(state_out);
        return result(mapAuthority(authority_status), V5CapsuleStatus::Ok,
                      authority_status, false);
    }
    return verifyFinalRoots(
        &expected, true, state_out, workspace, workspace_capacity);
}

V5ActivePublicationResult V5ActivePublicationCoordinator::publish(
    V5ActiveWritePermit &permit,
    PersistentState &state_in_out,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kV5CapsuleMaximumBytes) {
        // commitActive owns exact one-shot consumption even for resource
        // failures; route this attempt through it instead of returning with a
        // live permit.
    }
    V5CapsuleMetadata committed = {};
    const V5CapsuleStatus capsule_status = capsules_.commitActive(
        capsule_blobs_, permit, state_in_out, workspace, workspace_capacity,
        committed);
    if (capsule_status != V5CapsuleStatus::Ok) {
        clearPersistentState(state_in_out);
        return result(mapCapsule(capsule_status), capsule_status,
                      MigrationAuthorityStatus::NotLoaded, false);
    }
    return publishLoadedSuccessor(
        committed, state_in_out, workspace, workspace_capacity);
}

V5ActivePublicationResult V5ActivePublicationCoordinator::recover(
    PersistentState &state_out,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    clearPersistentState(state_out);
    if (workspace == nullptr ||
        workspace_capacity < kV5CapsuleMaximumBytes) {
        return result(V5ActivePublicationStatus::ResourceLimit,
                      V5CapsuleStatus::ResourceLimit,
                      MigrationAuthorityStatus::ResourceLimit, false);
    }
    MigrationAuthorityRecord authority_record = {};
    MigrationAuthorityMetadata authority_metadata = {};
    const MigrationAuthorityStatus authority_status = authority_.load(
        authority_blobs_, authority_journal_, workspace, workspace_capacity,
        authority_record, authority_metadata);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        return result(mapAuthority(authority_status),
                      V5CapsuleStatus::NotLoaded, authority_status, false);
    }
    if (authority_record.phase != MigrationPhase::Active) {
        return result(V5ActivePublicationStatus::EvidenceMismatch,
                      V5CapsuleStatus::NotLoaded,
                      MigrationAuthorityStatus::IllegalTransition, false);
    }

    V5CapsuleMetadata loaded = {};
    const V5CapsuleStatus capsule_status = capsules_.loadReferenced(
        capsule_blobs_, authority_record.capsule, workspace,
        workspace_capacity, state_out, loaded);
    if (capsule_status == V5CapsuleStatus::Ok) {
        return verifyFinalRoots(
            nullptr, false, state_out, workspace, workspace_capacity);
    }
    if (capsule_status != V5CapsuleStatus::PromotionRequired) {
        clearPersistentState(state_out);
        return result(mapCapsule(capsule_status), capsule_status,
                      MigrationAuthorityStatus::Ok, false);
    }
    return recoverLoadedSuccessor(
        loaded, state_out, workspace, workspace_capacity);
}

#if defined(RANGELINK_NATIVE_TESTING)
V5ActivePublicationResult
V5ActivePublicationCoordinator::recoverForTesting(
    PersistentState &state_out,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return recover(state_out, workspace, workspace_capacity);
}
#endif

} // namespace production
} // namespace rangelink
