#include "rangelink_production/platform_role1_migration_boot_reconciler.h"

#include <limits.h>
#include <new>
#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

bool bytesZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return true;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    return left != nullptr && right != nullptr &&
        CryptoProvider::constantTimeEqual(left, right, length);
}

bool sourceEqual(
    const V5LegacySourceIdentity &left,
    const V5LegacySourceIdentity &right
) {
    return left.schema == right.schema &&
        left.storage_generation == right.storage_generation &&
        left.board_epoch == right.board_epoch &&
        left.encoded_length == right.encoded_length &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256));
}

bool consumedShapeValid(const Role1MigrationTransportRecord &record) {
    const Role1MigrationTransportCampaignBinding &campaign = record.campaign;
    return record.stage == Role1MigrationTransportStage::Consumed &&
        record.journal_generation != 0 &&
        record.transport_progress ==
            Role1MigrationTransportProgress::TerminalDelivered &&
        record.exact_write_kind == Role1MigrationExactWriteKind::Terminal &&
        record.exact_write_state ==
            Role1MigrationExactWriteState::Completed &&
        record.attempt_state ==
            Role1MigrationTransportAttemptState::Completed &&
        !core::fixedBytesAreZero(campaign.board_id) &&
        campaign.board_epoch != 0 &&
        !core::fixedBytesAreZero(campaign.pairing_credential_id) &&
        campaign.credential_key_id != 0 &&
        campaign.credential_generation != 0 &&
        campaign.credential_epoch != 0 &&
        campaign.frozen_v4_generation != 0 &&
        campaign.frozen_v4_generation != UINT64_MAX &&
        !bytesZero(campaign.frozen_v4_digest,
                   sizeof(campaign.frozen_v4_digest)) &&
        record.merged_v4_generation > campaign.frozen_v4_generation &&
        record.merged_v4_generation != UINT64_MAX &&
        !bytesZero(record.merged_v4_digest,
                   sizeof(record.merged_v4_digest)) &&
        record.merged_rx_next_sequence != 0 &&
        record.merged_tx_next_sequence != 0 &&
        record.catchup_capsule_generation != 0 &&
        record.catchup_capsule_generation != UINT64_MAX &&
        !bytesZero(record.catchup_capsule_digest,
                   sizeof(record.catchup_capsule_digest)) &&
        record.catchup_authority_generation != 0 &&
        record.catchup_authority_generation != UINT64_MAX &&
        !bytesZero(record.catchup_authority_digest,
                   sizeof(record.catchup_authority_digest)) &&
        !bytesZero(record.floor_merge_receipt_digest,
                   sizeof(record.floor_merge_receipt_digest)) &&
        record.catchup_phase ==
            Role1MigrationReplayFloorCatchUpPhase::RescueVerified &&
        record.parked_terminal_generation != 0 &&
        record.parked_terminal_generation != UINT64_MAX &&
        !bytesZero(record.parked_terminal_digest,
                   sizeof(record.parked_terminal_digest));
}

bool stateIdentityAndFloorsMatch(
    const PersistentState &state,
    const Role1MigrationTransportRecord &record
) {
    const Role1MigrationTransportCampaignBinding &campaign = record.campaign;
    return state.storage_generation >= record.merged_v4_generation &&
        state.board_epoch == campaign.board_epoch &&
        state.provisioning.board_identity_provisioned &&
        core::fixedBytesEqual(state.provisioning.board_id,
                              campaign.board_id) &&
        state.pairing.pairing_provisioned &&
        core::fixedBytesEqual(state.pairing.credential_id,
                              campaign.pairing_credential_id) &&
        state.pairing.key_id == campaign.credential_key_id &&
        state.pairing.credential_generation ==
            campaign.credential_generation &&
        state.pairing.epoch == campaign.credential_epoch &&
        state.pairing.next_receive_sequence >=
            record.merged_rx_next_sequence &&
        state.pairing.next_transmit_sequence >=
            record.merged_tx_next_sequence;
}

Role1MigrationConsumedLiveRootStatus inspectCurrentV4Source(
    AtomicPersistentStore &state_store,
    AtomicPersistentStore::ScratchLease &scratch,
    StateBlobStore &blobs,
    PersistentState &state,
    const Role1MigrationTransportRecord &record,
    V5LegacySourceIdentity &source
) {
    CryptoProvider::secureZero(&source, sizeof(source));
    if (!state_store.loaded() || !scratch.valid() ||
        scratch.data() == nullptr ||
        scratch.capacity() < kPersistentImageMaximumBytes) {
        return Role1MigrationConsumedLiveRootStatus::ResourceLimit;
    }
    size_t encoded_length = 0;
    if (!blobs.readSlot(
            state_store.activeSlot(), scratch.data(), scratch.capacity(),
            encoded_length)) {
        return Role1MigrationConsumedLiveRootStatus::StateFailure;
    }
    const V5CapsuleStatus inspected = inspectLegacySourceForV5(
        scratch.data(), encoded_length, state, source);
    CryptoProvider::secureZero(scratch.data(), encoded_length);
    const bool exact_shape = inspected == V5CapsuleStatus::Ok &&
        source.schema == kPersistentSchemaVersionV4 &&
        source.encoded_length == kLegacyPersistentV4EncodedBytes &&
        source.storage_generation == state.storage_generation &&
        source.board_epoch == state.board_epoch &&
        stateIdentityAndFloorsMatch(state, record) &&
        (state.storage_generation != record.merged_v4_generation ||
         bytesEqual(source.image_sha256, record.merged_v4_digest,
                    sizeof(source.image_sha256)));
    if (exact_shape) return Role1MigrationConsumedLiveRootStatus::Ok;
    return inspected == V5CapsuleStatus::ResourceLimit
        ? Role1MigrationConsumedLiveRootStatus::ResourceLimit
        : inspected == V5CapsuleStatus::IoFailure
            ? Role1MigrationConsumedLiveRootStatus::StateFailure
            : Role1MigrationConsumedLiveRootStatus::StateMismatch;
}

V5LegacySourceIdentity mergedSource(
    const Role1MigrationTransportRecord &record
) {
    V5LegacySourceIdentity source = {};
    source.schema = kPersistentSchemaVersionV4;
    source.storage_generation = record.merged_v4_generation;
    source.board_epoch = record.campaign.board_epoch;
    source.encoded_length = kLegacyPersistentV4EncodedBytes;
    memcpy(source.image_sha256, record.merged_v4_digest,
           sizeof(source.image_sha256));
    return source;
}

bool capsuleMatches(
    const V5CapsuleMetadata &capsule,
    const MigrationAuthorityRecord &authority,
    const V5LegacySourceIdentity &merged,
    const Role1MigrationTransportRecord &record,
    const PersistentState &decoded
) {
    return capsule.capsule_generation ==
            record.catchup_capsule_generation &&
        bytesEqual(capsule.image_sha256,
                   record.catchup_capsule_digest,
                   sizeof(capsule.image_sha256)) &&
        capsule.board_epoch == record.campaign.board_epoch &&
        bytesEqual(capsule.board_id, record.campaign.board_id.bytes,
                   sizeof(capsule.board_id)) &&
        v5ActivationIdEqual(capsule.activation_id,
                            authority.activation_id) &&
        sourceEqual(capsule.source, merged) &&
        capsule.payload_schema == kPersistentSchemaVersionV4 &&
        capsule.payload_storage_generation ==
            record.merged_v4_generation &&
        capsule.payload_length == kLegacyPersistentV4EncodedBytes &&
        capsule.feature_mask == kV5Phase2FeatureMask &&
        decoded.storage_generation == record.merged_v4_generation &&
        stateIdentityAndFloorsMatch(decoded, record);
}

bool authorityMatches(
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &metadata,
    const V5LegacySourceIdentity &merged,
    const Role1MigrationTransportRecord &record
) {
    return authority.phase == MigrationPhase::RescueVerified &&
        metadata.slot <= 1U &&
        metadata.phase == authority.phase &&
        metadata.record_generation == authority.record_generation &&
        authority.record_generation ==
            record.catchup_authority_generation &&
        bytesEqual(metadata.image_sha256,
                   record.catchup_authority_digest,
                   sizeof(metadata.image_sha256)) &&
        authority.board_epoch == record.campaign.board_epoch &&
        bytesEqual(authority.board_id, record.campaign.board_id.bytes,
                   sizeof(authority.board_id)) &&
        sourceEqual(authority.source, merged) &&
        authority.capsule.capsule_generation ==
            record.catchup_capsule_generation &&
        authority.capsule.payload_storage_generation ==
            record.merged_v4_generation &&
        bytesEqual(authority.capsule.image_sha256,
                   record.catchup_capsule_digest,
                   sizeof(authority.capsule.image_sha256)) &&
        authority.ota_journal.phase ==
            MigrationBoundOtaPhase::ParkedRescueConfirmed &&
        authority.ota_journal.generation ==
            record.parked_terminal_generation &&
        bytesEqual(authority.ota_journal.transaction_digest,
                   record.parked_terminal_digest,
                   sizeof(authority.ota_journal.transaction_digest));
}

bool acceptedParkedReceiptIsExactNone(
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &metadata,
    const AtomicOtaJournalStore &ota,
    const OtaJournalRecord &ota_record
) {
    return authority.phase == MigrationPhase::RescueVerified &&
        metadata.slot <= 1U &&
        metadata.phase == authority.phase &&
        metadata.record_generation == authority.record_generation &&
        !bytesZero(metadata.image_sha256,
                   sizeof(metadata.image_sha256)) &&
        authority.ota_journal.phase ==
            MigrationBoundOtaPhase::ParkedRescueConfirmed &&
        authority.ota_journal.generation != 0 &&
        authority.ota_journal.generation != UINT64_MAX &&
        !bytesZero(authority.ota_journal.transaction_digest,
                   sizeof(authority.ota_journal.transaction_digest)) &&
        ota.loaded() && !ota.quarantined() &&
        !ota.recoveredFromCorruptPeer() &&
        validateOtaJournalRecord(ota_record) == OtaJournalStatus::Ok &&
        ota_record.phase == OtaJournalPhase::None &&
        ota_record.generation == authority.ota_journal.generation + 1U;
}

class LiveStateFailureClear final {
public:
    explicit LiveStateFailureClear(PersistentState &state)
        : state_(state), keep_(false) {
        clearPersistentState(state_);
    }
    ~LiveStateFailureClear() {
        if (!keep_) clearPersistentState(state_);
    }
    void keep() { keep_ = true; }
private:
    PersistentState &state_;
    bool keep_;
};

template <typename T>
class BootWorkingLease final {
public:
    BootWorkingLease(
        Role1MigrationBootWorkingSet &owner,
        Role1MigrationBootWorkingPhase phase
    ) : owner_(owner), phase_(phase), value_(nullptr) {
        void *memory = owner_.tryAcquire(phase_);
        if (memory != nullptr) value_ = new (memory) T{};
    }

    ~BootWorkingLease() {
        if (value_ == nullptr) return;
        value_->~T();
        owner_.release(phase_);
        value_ = nullptr;
    }

    BootWorkingLease(const BootWorkingLease &) = delete;
    BootWorkingLease &operator=(const BootWorkingLease &) = delete;

    T *get() { return value_; }

private:
    Role1MigrationBootWorkingSet &owner_;
    Role1MigrationBootWorkingPhase phase_;
    T *value_;
};

struct ConsumedLiveRootWorkingSet final {
    V5LegacySourceIdentity live_v4_source;
    AtomicMigrationAuthorityStore authority_store;
    MigrationAuthorityRecord authority;
    MigrationAuthorityMetadata authority_metadata;
    V5LegacySourceIdentity merged;
    AtomicV5CapsuleStore capsules;
    V5CapsuleMetadata capsule;
    MigrationLifecycleRootIdentity lifecycle_root;
    AtomicOtaJournalStore ota;
    OtaJournalRecord ota_record;
};

static_assert(
    sizeof(ConsumedLiveRootWorkingSet) <=
        kRole1MigrationBootWorkingSetBytes,
    "Consumed live-root working set exceeds the INTERNAL boot arena");
static_assert(
    alignof(ConsumedLiveRootWorkingSet) <= alignof(max_align_t),
    "Consumed live-root working set alignment exceeds boot arena");

ProductionRole1MigrationBootStatus bootStatusForLiveRootFailure(
    Role1MigrationConsumedLiveRootStatus status
) {
    if (status == Role1MigrationConsumedLiveRootStatus::Quarantined) {
        return ProductionRole1MigrationBootStatus::Quarantined;
    }
    if (status == Role1MigrationConsumedLiveRootStatus::ResourceLimit) {
        return ProductionRole1MigrationBootStatus::ResourceLimit;
    }
    return ProductionRole1MigrationBootStatus::RecoveryRequired;
}

TrustedRole1MigrationPlanStatus planStatusForLiveRootFailure(
    Role1MigrationConsumedLiveRootStatus status
) {
    if (status == Role1MigrationConsumedLiveRootStatus::Quarantined) {
        return TrustedRole1MigrationPlanStatus::Quarantined;
    }
    if (status == Role1MigrationConsumedLiveRootStatus::ResourceLimit) {
        return TrustedRole1MigrationPlanStatus::ResourceLimit;
    }
    return TrustedRole1MigrationPlanStatus::RecoveryRequired;
}

} // namespace

ProductionRole1MigrationConsumedLiveRootVerifier::
ProductionRole1MigrationConsumedLiveRootVerifier(
    AtomicPersistentStore &v4_store,
    AtomicPersistentStore::ScratchLease &v4_scratch,
    StateBlobStore &v4_blobs,
    V5CapsuleBlobStore &capsule_blobs,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    AtomicMigrationLifecycleLatch &lifecycle,
    MigrationLifecycleBlobStore &lifecycle_blobs,
        MigrationEvidenceVerifier &rescue_evidence_verifier,
        OtaJournalBlobStore &ota_blobs,
        PersistentState &live_state,
        Role1MigrationBootWorkingSet &working_set
) : v4_store_(v4_store), v4_scratch_(v4_scratch),
    v4_blobs_(v4_blobs), capsule_blobs_(capsule_blobs),
    authority_blobs_(authority_blobs),
    authority_journal_(authority_journal), lifecycle_(lifecycle),
    lifecycle_blobs_(lifecycle_blobs),
    rescue_evidence_verifier_(rescue_evidence_verifier),
    ota_blobs_(ota_blobs), live_state_(live_state),
    working_set_(working_set),
    last_status_(Role1MigrationConsumedLiveRootStatus::InvalidArgument) {}

Role1MigrationConsumedLiveRootStatus
ProductionRole1MigrationConsumedLiveRootVerifier::lastStatus() const {
    return last_status_;
}

bool ProductionRole1MigrationConsumedLiveRootVerifier::
verifyConsumedLiveRoots(const Role1MigrationTransportRecord &consumed) {
    LiveStateFailureClear state_guard(live_state_);
    if (working_set_.overlaps(v4_scratch_.data(),
                              v4_scratch_.capacity())) {
        last_status_ = Role1MigrationConsumedLiveRootStatus::ResourceLimit;
        return false;
    }
    BootWorkingLease<ConsumedLiveRootWorkingSet> working_lease(
        working_set_, Role1MigrationBootWorkingPhase::ConsumedLiveRoots);
    ConsumedLiveRootWorkingSet *working_ptr = working_lease.get();
    if (working_ptr == nullptr) {
        last_status_ = Role1MigrationConsumedLiveRootStatus::ResourceLimit;
        return false;
    }
    ConsumedLiveRootWorkingSet &working = *working_ptr;
    if (!v4_scratch_.valid() || v4_scratch_.data() == nullptr ||
        v4_scratch_.capacity() < kV5CapsuleMaximumBytes) {
        last_status_ = Role1MigrationConsumedLiveRootStatus::ResourceLimit;
        return false;
    }
    if (!consumedShapeValid(consumed)) {
        last_status_ =
            Role1MigrationConsumedLiveRootStatus::TransportMismatch;
        return false;
    }

    StateCodecStatus state_status = v4_store_.load(
        v4_blobs_, live_state_, v4_scratch_);
    if (state_status != StateCodecStatus::Ok) {
        last_status_ = state_status == StateCodecStatus::ResourceLimit
            ? Role1MigrationConsumedLiveRootStatus::ResourceLimit
            : state_status == StateCodecStatus::Quarantined ||
                    state_status == StateCodecStatus::DivergentSlots
                ? Role1MigrationConsumedLiveRootStatus::Quarantined
                : Role1MigrationConsumedLiveRootStatus::StateFailure;
        return false;
    }
    if (!stateIdentityAndFloorsMatch(live_state_, consumed)) {
        last_status_ = Role1MigrationConsumedLiveRootStatus::StateMismatch;
        return false;
    }
    last_status_ = inspectCurrentV4Source(
        v4_store_, v4_scratch_, v4_blobs_, live_state_, consumed,
        working.live_v4_source);
    if (last_status_ != Role1MigrationConsumedLiveRootStatus::Ok) {
        return false;
    }

    const MigrationAuthorityStatus authority_status =
        working.authority_store.load(
        authority_blobs_, authority_journal_, v4_scratch_.data(),
        v4_scratch_.capacity(), working.authority,
        working.authority_metadata);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        last_status_ = authority_status ==
                    MigrationAuthorityStatus::ResourceLimit
            ? Role1MigrationConsumedLiveRootStatus::ResourceLimit
            : authority_status == MigrationAuthorityStatus::Quarantined ||
                    authority_status ==
                        MigrationAuthorityStatus::DivergentSlots
                ? Role1MigrationConsumedLiveRootStatus::Quarantined
                : Role1MigrationConsumedLiveRootStatus::AuthorityFailure;
        return false;
    }
    working.merged = mergedSource(consumed);
    if (!authorityMatches(
            working.authority, working.authority_metadata,
            working.merged, consumed)) {
        last_status_ =
            Role1MigrationConsumedLiveRootStatus::AuthorityMismatch;
        return false;
    }

    clearPersistentState(live_state_);
    const V5CapsuleStatus capsule_status = working.capsules.loadReferenced(
        capsule_blobs_, working.authority.capsule, v4_scratch_.data(),
        v4_scratch_.capacity(), live_state_, working.capsule);
    if (capsule_status != V5CapsuleStatus::Ok) {
        last_status_ = capsule_status == V5CapsuleStatus::ResourceLimit
            ? Role1MigrationConsumedLiveRootStatus::ResourceLimit
            : capsule_status == V5CapsuleStatus::Quarantined ||
                    capsule_status == V5CapsuleStatus::DivergentSlots
                ? Role1MigrationConsumedLiveRootStatus::Quarantined
                : Role1MigrationConsumedLiveRootStatus::CapsuleFailure;
        return false;
    }
    if (!capsuleMatches(
            working.capsule, working.authority, working.merged, consumed,
            live_state_)) {
        last_status_ = Role1MigrationConsumedLiveRootStatus::CapsuleMismatch;
        return false;
    }

    const MigrationLifecycleStatus lifecycle_loaded = lifecycle_.load(
        lifecycle_blobs_, consumed.campaign.board_id.bytes);
    if (lifecycle_loaded != MigrationLifecycleStatus::Ok ||
        !lifecycle_.bindAuthorityStorage(
            authority_blobs_, authority_journal_, v4_scratch_.data(),
            v4_scratch_.capacity())) {
        lifecycle_.clearTransientBindings();
        last_status_ = lifecycle_loaded ==
                    MigrationLifecycleStatus::Quarantined ||
                lifecycle_loaded ==
                    MigrationLifecycleStatus::DivergentSlots
            ? Role1MigrationConsumedLiveRootStatus::Quarantined
            : Role1MigrationConsumedLiveRootStatus::LifecycleFailure;
        return false;
    }
    working.lifecycle_root.authority = working.authority;
    memcpy(working.lifecycle_root.authority_image_sha256,
           working.authority_metadata.image_sha256,
           sizeof(working.lifecycle_root.authority_image_sha256));
    MigrationLifecycleState lifecycle_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    const bool lifecycle_exact = lifecycle_.attestMigrationLifecycle(
            working.lifecycle_root, lifecycle_state) &&
        lifecycle_state == MigrationLifecycleState::LegacyPermitted;
    lifecycle_.clearTransientBindings();
    if (!lifecycle_exact) {
        last_status_ = Role1MigrationConsumedLiveRootStatus::LifecycleFailure;
        return false;
    }
    if (!rescue_evidence_verifier_.verifyMigrationEvidence(
            MigrationEvidencePurpose::CurrentRescueImage,
            MigrationReceiptKind::ParkedRescue, working.authority)) {
        last_status_ =
            Role1MigrationConsumedLiveRootStatus::RescueEvidenceMismatch;
        return false;
    }

    const OtaJournalStatus ota_status = working.ota.load(
        ota_blobs_, working.ota_record);
    const bool exact_none = ota_status == OtaJournalStatus::Ok &&
        working.ota.loaded() && !working.ota.quarantined() &&
        !working.ota.recoveredFromCorruptPeer() &&
        working.ota_record.phase == OtaJournalPhase::None &&
        working.ota_record.generation ==
            consumed.parked_terminal_generation + 1U;
    if (!exact_none) {
        if (ota_status == OtaJournalStatus::Quarantined ||
            ota_status == OtaJournalStatus::DivergentSlots ||
            working.ota.quarantined()) {
            last_status_ =
                Role1MigrationConsumedLiveRootStatus::Quarantined;
        } else if (ota_status == OtaJournalStatus::Ok) {
            last_status_ =
                Role1MigrationConsumedLiveRootStatus::JournalMismatch;
        } else {
            last_status_ =
                Role1MigrationConsumedLiveRootStatus::JournalFailure;
        }
        return false;
    }

    // Leave the exact current v4 root in the caller-owned live state only
    // after every other durable root has passed. No capsule-decoded payload
    // may escape as the runtime state.
    clearPersistentState(live_state_);
    state_status = v4_store_.load(
        v4_blobs_, live_state_, v4_scratch_);
    if (state_status != StateCodecStatus::Ok ||
        !stateIdentityAndFloorsMatch(live_state_, consumed)) {
        last_status_ = state_status == StateCodecStatus::ResourceLimit
            ? Role1MigrationConsumedLiveRootStatus::ResourceLimit
            : state_status == StateCodecStatus::Quarantined ||
                    state_status == StateCodecStatus::DivergentSlots
                ? Role1MigrationConsumedLiveRootStatus::Quarantined
                : state_status == StateCodecStatus::Ok
                    ? Role1MigrationConsumedLiveRootStatus::StateMismatch
                    : Role1MigrationConsumedLiveRootStatus::StateFailure;
        return false;
    }
    last_status_ = inspectCurrentV4Source(
        v4_store_, v4_scratch_, v4_blobs_, live_state_, consumed,
        working.live_v4_source);
    if (last_status_ != Role1MigrationConsumedLiveRootStatus::Ok) {
        return false;
    }
    state_guard.keep();
    return true;
}

ProductionRole1MigrationBootReconciler::
ProductionRole1MigrationBootReconciler(
    AtomicRole1MigrationTransportJournal &transport,
    Role1MigrationTransportJournalBlobStore &transport_blobs,
    ProductionRole1MigrationPlanOwner &plan_owner,
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    Role1MigrationReplayFloorMergeVerifier &floor_merge_verifier,
    Role1MigrationConsumedLiveRootVerifier &live_root_verifier,
    uint8_t *workspace,
    size_t workspace_capacity
) : transport_(transport), transport_blobs_(transport_blobs),
    plan_owner_(plan_owner), authority_(authority),
    authority_blobs_(authority_blobs),
    authority_journal_(authority_journal), ota_journal_(ota_journal),
    ota_blobs_(ota_blobs), floor_merge_verifier_(floor_merge_verifier),
    live_root_verifier_(live_root_verifier), workspace_(workspace),
    workspace_capacity_(workspace_capacity),
    normal_runtime_allowed_(false) {}

ProductionRole1MigrationBootResult
ProductionRole1MigrationBootReconciler::result(
    ProductionRole1MigrationBootStatus status,
    Role1MigrationTransportStatus transport_status,
    TrustedRole1MigrationPlanStatus plan_status,
    Role1MigrationTransportStage stage,
    bool allow_normal_runtime
) {
    normal_runtime_allowed_ = allow_normal_runtime;
    ProductionRole1MigrationBootResult output = {};
    output.status = status;
    output.transport_status = transport_status;
    output.plan_status = plan_status;
    output.transport_stage = stage;
    output.normal_runtime_allowed = allow_normal_runtime;
    return output;
}

ProductionRole1MigrationBootResult
ProductionRole1MigrationBootReconciler::reconcile(
    Role1MigrationTransportRecord &transport_record,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    OtaJournalRecord &ota_record,
    const OtaTerminalReceipt *fresh_terminal_receipt,
    VerifiedOtaTerminalReceipt *fresh_terminal_proof,
    V5LoadedCapsuleEvidence *fresh_capsule
) {
    normal_runtime_allowed_ = false;
    const Role1MigrationTransportStage no_stage =
        Role1MigrationTransportStage::Prepared;
    if (workspace_ == nullptr ||
        workspace_capacity_ < kV5CapsuleMaximumBytes) {
        return result(
            ProductionRole1MigrationBootStatus::ResourceLimit,
            Role1MigrationTransportStatus::ResourceLimit,
            TrustedRole1MigrationPlanStatus::ResourceLimit,
            no_stage, false);
    }

    Role1MigrationTransportBootDecision decision = {};
    Role1MigrationTransportStatus transport_status = transport_.load(
        transport_blobs_, transport_record, decision);
    if (transport_status == Role1MigrationTransportStatus::Empty) {
        return result(
            ProductionRole1MigrationBootStatus::NoCampaign,
            transport_status, TrustedRole1MigrationPlanStatus::InvalidState,
            no_stage, false);
    }
    if (transport_status != Role1MigrationTransportStatus::Ok) {
        const bool quarantined =
            transport_status == Role1MigrationTransportStatus::Quarantined ||
            transport_status ==
                Role1MigrationTransportStatus::DivergentSlots ||
            transport_status ==
                Role1MigrationTransportStatus::GenerationGap ||
            transport_.quarantined();
        return result(
            quarantined
                ? ProductionRole1MigrationBootStatus::Quarantined
                : ProductionRole1MigrationBootStatus::RecoveryRequired,
            transport_status,
            quarantined ? TrustedRole1MigrationPlanStatus::Quarantined
                        : TrustedRole1MigrationPlanStatus::RecoveryRequired,
            no_stage, false);
    }

    transport_status = transport_.recoverAfterBoot(
        transport_blobs_, transport_record, decision);
    if (transport_status != Role1MigrationTransportStatus::Ok) {
        const bool quarantined =
            transport_status == Role1MigrationTransportStatus::Quarantined ||
            transport_.quarantined();
        return result(
            quarantined
                ? ProductionRole1MigrationBootStatus::Quarantined
                : ProductionRole1MigrationBootStatus::RecoveryRequired,
            transport_status,
            quarantined ? TrustedRole1MigrationPlanStatus::Quarantined
                        : TrustedRole1MigrationPlanStatus::RecoveryRequired,
            transport_record.stage, false);
    }

    switch (transport_record.stage) {
        case Role1MigrationTransportStage::PreFreezeIntent:
        case Role1MigrationTransportStage::Prepared:
            return result(
                ProductionRole1MigrationBootStatus::StickyPreparation,
                transport_status,
                TrustedRole1MigrationPlanStatus::InvalidState,
                transport_record.stage, false);
        case Role1MigrationTransportStage::Accepted:
        case Role1MigrationTransportStage::Frozen:
        case Role1MigrationTransportStage::CompatibilityTerminal:
            return result(
                ProductionRole1MigrationBootStatus::StickyMaintenance,
                transport_status,
                TrustedRole1MigrationPlanStatus::InvalidState,
                transport_record.stage, false);
        case Role1MigrationTransportStage::Quarantined:
            return result(
                ProductionRole1MigrationBootStatus::Quarantined,
                Role1MigrationTransportStatus::Quarantined,
                TrustedRole1MigrationPlanStatus::Quarantined,
                transport_record.stage, false);
        case Role1MigrationTransportStage::Consumed:
            if (!live_root_verifier_.verifyConsumedLiveRoots(
                    transport_record)) {
                const Role1MigrationConsumedLiveRootStatus live_status =
                    live_root_verifier_.lastStatus();
                return result(
                    bootStatusForLiveRootFailure(live_status),
                    transport_status,
                    planStatusForLiveRootFailure(live_status),
                    transport_record.stage, false);
            }
            return result(
                ProductionRole1MigrationBootStatus::NormalRuntimeAllowed,
                transport_status, TrustedRole1MigrationPlanStatus::AlreadyComplete,
                transport_record.stage, true);
        case Role1MigrationTransportStage::Completed:
            break;
    }

    Role1MigrationReplayFloorExport exact_terminal = {};
    transport_status = transport_.exportFinalReplayFloors(exact_terminal);
    CryptoProvider::secureZero(&exact_terminal, sizeof(exact_terminal));
    if (transport_status != Role1MigrationTransportStatus::Ok) {
        return result(
            ProductionRole1MigrationBootStatus::StickyTransportResume,
            transport_status,
            TrustedRole1MigrationPlanStatus::InvalidState,
            transport_record.stage, false);
    }

    const TrustedRole1MigrationPlanStatus plan_status =
        plan_owner_.acceptRescueValidationTerminal(
            authority_, authority_blobs_, authority_journal_,
            authority_record, authority_metadata, ota_journal_, ota_blobs_,
            ota_record, fresh_terminal_receipt, fresh_terminal_proof,
            fresh_capsule, workspace_, workspace_capacity_);
    if (plan_status != TrustedRole1MigrationPlanStatus::Ok &&
        plan_status != TrustedRole1MigrationPlanStatus::AlreadyComplete) {
        const ProductionRole1MigrationBootStatus status =
            plan_status ==
                    TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof
                ? ProductionRole1MigrationBootStatus::
                    AwaitingFreshTerminalProof
                : plan_status == TrustedRole1MigrationPlanStatus::Quarantined
                    ? ProductionRole1MigrationBootStatus::Quarantined
                    : plan_status ==
                            TrustedRole1MigrationPlanStatus::ResourceLimit
                        ? ProductionRole1MigrationBootStatus::ResourceLimit
                        : ProductionRole1MigrationBootStatus::RecoveryRequired;
        return result(
            status, Role1MigrationTransportStatus::Ok, plan_status,
            transport_record.stage, false);
    }

    // Repeat the cross-store readback in this ordering owner. The trusted
    // accept call already verifies this boundary, but catch-up must not depend
    // on a status value after a later storage change or integration mistake.
    const MigrationAuthorityStatus accepted_authority = authority_.load(
        authority_blobs_, authority_journal_, workspace_,
        workspace_capacity_, authority_record, authority_metadata);
    const OtaJournalStatus accepted_ota = ota_journal_.load(
        ota_blobs_, ota_record);
    if (accepted_authority != MigrationAuthorityStatus::Ok ||
        accepted_ota != OtaJournalStatus::Ok ||
        !acceptedParkedReceiptIsExactNone(
            authority_record, authority_metadata, ota_journal_,
            ota_record)) {
        const bool quarantined =
            accepted_authority == MigrationAuthorityStatus::Quarantined ||
            accepted_authority ==
                MigrationAuthorityStatus::DivergentSlots ||
            accepted_ota == OtaJournalStatus::Quarantined ||
            accepted_ota == OtaJournalStatus::DivergentSlots ||
            authority_.quarantined() || ota_journal_.quarantined();
        return result(
            quarantined
                ? ProductionRole1MigrationBootStatus::Quarantined
                : ProductionRole1MigrationBootStatus::RecoveryRequired,
            Role1MigrationTransportStatus::Ok,
            quarantined ? TrustedRole1MigrationPlanStatus::Quarantined
                        : TrustedRole1MigrationPlanStatus::RecoveryRequired,
            transport_record.stage, false);
    }

    transport_status = transport_.consumeFinalReplayFloorMerge(
        transport_blobs_, floor_merge_verifier_, transport_record);
    if (transport_status != Role1MigrationTransportStatus::Ok) {
        return result(
            transport_status == Role1MigrationTransportStatus::Quarantined ||
                    transport_status ==
                        Role1MigrationTransportStatus::DivergentSlots ||
                    transport_status ==
                        Role1MigrationTransportStatus::GenerationGap
                ? ProductionRole1MigrationBootStatus::Quarantined
                : ProductionRole1MigrationBootStatus::RecoveryRequired,
            transport_status, plan_status, transport_record.stage, false);
    }

    // A successful in-memory mutation is insufficient. Re-open the A/B
    // transport root and require the physical post-merge record before the
    // cross-root verifier is even called.
    Role1MigrationTransportBootDecision consumed_decision = {};
    transport_status = transport_.load(
        transport_blobs_, transport_record, consumed_decision);
    if (transport_status != Role1MigrationTransportStatus::Ok ||
        transport_record.stage != Role1MigrationTransportStage::Consumed ||
        consumed_decision.mode !=
            Role1MigrationTransportBootMode::StickyPostMerge) {
        return result(
            transport_status == Role1MigrationTransportStatus::Quarantined ||
                    transport_.quarantined()
                ? ProductionRole1MigrationBootStatus::Quarantined
                : ProductionRole1MigrationBootStatus::RecoveryRequired,
            transport_status, plan_status, transport_record.stage, false);
    }
    if (!live_root_verifier_.verifyConsumedLiveRoots(transport_record)) {
        const Role1MigrationConsumedLiveRootStatus live_status =
            live_root_verifier_.lastStatus();
        return result(
            bootStatusForLiveRootFailure(live_status),
            transport_status,
            planStatusForLiveRootFailure(live_status),
            transport_record.stage, false);
    }
    return result(
        ProductionRole1MigrationBootStatus::NormalRuntimeAllowed,
        transport_status, plan_status, transport_record.stage, true);
}

bool ProductionRole1MigrationBootReconciler::normalRuntimeAllowed() const {
    return normal_runtime_allowed_;
}

} // namespace production
} // namespace rangelink
