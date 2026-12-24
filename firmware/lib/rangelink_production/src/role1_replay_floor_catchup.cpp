#include "rangelink_production/role1_replay_floor_catchup.h"

#include <limits.h>
#include <new>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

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

struct CatchUpExportWorkingSet final {
    Role1MigrationTransportRecord record;
    Role1MigrationTransportBootDecision decision;
    Role1MigrationReplayFloorExport observed;
};

struct CatchUpAuthorityBoundaryWorkingSet final {
    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord current;
    MigrationAuthorityMetadata metadata;
    V5LegacySourceIdentity frozen_source;
};

struct CatchUpFinishWorkingSet final {
    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord current;
    MigrationAuthorityMetadata current_metadata;
    V5LegacySourceIdentity frozen_source;
    AtomicV5CapsuleStore capsules;
    V5CapsuleMetadata loaded_capsule;
    V5CapsuleMetadata expected_capsule;
    Role1ReplayFloorCatchUpPermit capsule_permit;
    V5LoadedCapsuleEvidence capsule_evidence;
    MigrationAuthorityRecord next;
    MigrationAuthorityMetadata committed_metadata;
    MigrationAuthorityRecord readback;
    MigrationAuthorityMetadata readback_metadata;
    Role1ReplayFloorLifecycleCatchUpPermit lifecycle_permit;
    MigrationLifecycleRootIdentity caught_up_root;
};

static_assert(
    sizeof(CatchUpExportWorkingSet) <=
        kRole1MigrationBootWorkingSetBytes,
    "Replay-floor export working set exceeds the INTERNAL boot arena");
static_assert(
    sizeof(CatchUpAuthorityBoundaryWorkingSet) <=
        kRole1MigrationBootWorkingSetBytes,
    "Replay-floor authority working set exceeds the INTERNAL boot arena");
static_assert(
    sizeof(CatchUpFinishWorkingSet) <=
        kRole1MigrationBootWorkingSetBytes,
    "Replay-floor finish working set exceeds the INTERNAL boot arena");
static_assert(
    alignof(CatchUpExportWorkingSet) <= alignof(max_align_t) &&
        alignof(CatchUpAuthorityBoundaryWorkingSet) <=
            alignof(max_align_t) &&
        alignof(CatchUpFinishWorkingSet) <= alignof(max_align_t),
    "Replay-floor working set alignment exceeds boot arena");

constexpr uint8_t kMergeReceiptDomain[] =
    "RangeLink-v2/role1-replay-floor-catchup-receipt-v1";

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

bool capsuleReferenceEqual(
    const V5CapsuleReference &left,
    const V5CapsuleReference &right
) {
    return left.slot == right.slot &&
        left.capsule_generation == right.capsule_generation &&
        left.payload_storage_generation ==
            right.payload_storage_generation &&
        left.encoded_length == right.encoded_length &&
        v5ActivationIdEqual(left.activation_id, right.activation_id) &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256));
}

V5CapsuleReference capsuleReference(
    const V5CapsuleMetadata &metadata,
    uint8_t slot
) {
    V5CapsuleReference reference = {};
    reference.slot = slot;
    reference.capsule_generation = metadata.capsule_generation;
    reference.payload_storage_generation =
        metadata.payload_storage_generation;
    reference.encoded_length = metadata.encoded_length;
    reference.activation_id = metadata.activation_id;
    memcpy(reference.image_sha256, metadata.image_sha256,
           sizeof(reference.image_sha256));
    return reference;
}

Role1ReplayFloorCatchUpStatus mapStateStatus(StateCodecStatus status) {
    switch (status) {
        case StateCodecStatus::Ok:
            return Role1ReplayFloorCatchUpStatus::Ok;
        case StateCodecStatus::ResourceLimit:
            return Role1ReplayFloorCatchUpStatus::ResourceLimit;
        case StateCodecStatus::HashFailure:
            return Role1ReplayFloorCatchUpStatus::HashFailure;
        case StateCodecStatus::IoFailure:
            return Role1ReplayFloorCatchUpStatus::IoFailure;
        case StateCodecStatus::ReadbackFailure:
            return Role1ReplayFloorCatchUpStatus::ReadbackFailure;
        case StateCodecStatus::GenerationExhausted:
            return Role1ReplayFloorCatchUpStatus::GenerationExhausted;
        case StateCodecStatus::Quarantined:
        case StateCodecStatus::DivergentSlots:
            return Role1ReplayFloorCatchUpStatus::Quarantined;
        default:
            return Role1ReplayFloorCatchUpStatus::FrozenRootMismatch;
    }
}

Role1ReplayFloorCatchUpStatus mapCapsuleStatus(V5CapsuleStatus status) {
    switch (status) {
        case V5CapsuleStatus::Ok:
            return Role1ReplayFloorCatchUpStatus::Ok;
        case V5CapsuleStatus::ResourceLimit:
            return Role1ReplayFloorCatchUpStatus::ResourceLimit;
        case V5CapsuleStatus::HashFailure:
            return Role1ReplayFloorCatchUpStatus::HashFailure;
        case V5CapsuleStatus::IoFailure:
            return Role1ReplayFloorCatchUpStatus::IoFailure;
        case V5CapsuleStatus::ReadbackFailure:
            return Role1ReplayFloorCatchUpStatus::ReadbackFailure;
        case V5CapsuleStatus::GenerationExhausted:
            return Role1ReplayFloorCatchUpStatus::GenerationExhausted;
        case V5CapsuleStatus::Quarantined:
        case V5CapsuleStatus::DivergentSlots:
            return Role1ReplayFloorCatchUpStatus::Quarantined;
        default:
            return Role1ReplayFloorCatchUpStatus::CapsuleMismatch;
    }
}

Role1ReplayFloorCatchUpStatus mapAuthorityStatus(
    MigrationAuthorityStatus status
) {
    switch (status) {
        case MigrationAuthorityStatus::Ok:
            return Role1ReplayFloorCatchUpStatus::Ok;
        case MigrationAuthorityStatus::ResourceLimit:
            return Role1ReplayFloorCatchUpStatus::ResourceLimit;
        case MigrationAuthorityStatus::HashFailure:
            return Role1ReplayFloorCatchUpStatus::HashFailure;
        case MigrationAuthorityStatus::IoFailure:
            return Role1ReplayFloorCatchUpStatus::IoFailure;
        case MigrationAuthorityStatus::ReadbackFailure:
            return Role1ReplayFloorCatchUpStatus::ReadbackFailure;
        case MigrationAuthorityStatus::RecoveryPending:
            return Role1ReplayFloorCatchUpStatus::RecoveryPending;
        case MigrationAuthorityStatus::GenerationExhausted:
            return Role1ReplayFloorCatchUpStatus::GenerationExhausted;
        case MigrationAuthorityStatus::Quarantined:
        case MigrationAuthorityStatus::DivergentSlots:
            return Role1ReplayFloorCatchUpStatus::Quarantined;
        default:
            return Role1ReplayFloorCatchUpStatus::AuthorityMismatch;
    }
}

bool exportShapeValid(const Role1MigrationReplayFloorExport &requested) {
    const Role1MigrationTransportCampaignBinding &campaign =
        requested.campaign;
    return requested.source_journal_generation != 0 &&
        requested.source_journal_generation != UINT64_MAX &&
        requested.rx_next_sequence != 0 &&
        requested.rx_next_sequence != UINT64_MAX &&
        requested.tx_next_sequence != 0 &&
        requested.tx_next_sequence != UINT64_MAX &&
        !bytesZero(requested.export_digest,
                   sizeof(requested.export_digest)) &&
        !core::fixedBytesAreZero(campaign.board_id) &&
        campaign.board_epoch != 0 &&
        !core::fixedBytesAreZero(campaign.pairing_credential_id) &&
        campaign.credential_key_id != 0 &&
        campaign.credential_generation != 0 &&
        campaign.credential_epoch != 0 &&
        campaign.frozen_v4_generation != 0 &&
        campaign.frozen_v4_generation != UINT64_MAX &&
        !bytesZero(campaign.frozen_v4_digest,
                   sizeof(campaign.frozen_v4_digest));
}

bool campaignEqual(
    const Role1MigrationTransportCampaignBinding &left,
    const Role1MigrationTransportCampaignBinding &right
) {
    return core::fixedBytesEqual(left.board_id, right.board_id) &&
        left.board_epoch == right.board_epoch &&
        core::fixedBytesEqual(left.pairing_credential_id,
                              right.pairing_credential_id) &&
        left.credential_key_id == right.credential_key_id &&
        left.credential_generation == right.credential_generation &&
        left.credential_epoch == right.credential_epoch &&
        left.frozen_v4_generation == right.frozen_v4_generation &&
        bytesEqual(left.frozen_v4_digest, right.frozen_v4_digest,
                   sizeof(left.frozen_v4_digest)) &&
        bytesEqual(left.signed_manifest_digest,
                   right.signed_manifest_digest,
                   sizeof(left.signed_manifest_digest)) &&
        bytesEqual(left.root_campaign_operation_id.bytes,
                   right.root_campaign_operation_id.bytes,
                   sizeof(left.root_campaign_operation_id.bytes));
}

bool pairingMatchesCampaign(
    const PersistentState &state,
    const Role1MigrationTransportCampaignBinding &campaign
) {
    return state.board_epoch == campaign.board_epoch &&
        state.provisioning.board_identity_provisioned &&
        core::fixedBytesEqual(state.provisioning.board_id,
                              campaign.board_id) &&
        state.pairing.pairing_provisioned &&
        core::fixedBytesEqual(state.pairing.credential_id,
                              campaign.pairing_credential_id) &&
        state.pairing.key_id == campaign.credential_key_id &&
        state.pairing.credential_generation ==
            campaign.credential_generation &&
        state.pairing.epoch == campaign.credential_epoch;
}

StateCodecStatus readStateSlot(
    StateBlobStore &store,
    uint8_t slot,
    uint8_t *workspace,
    size_t workspace_capacity,
    PersistentState &state,
    size_t &length,
    uint8_t digest[kV5DigestBytes]
) {
    clearPersistentState(state);
    length = 0;
    CryptoProvider::secureZero(digest, kV5DigestBytes);
    if (workspace == nullptr ||
        workspace_capacity < kPersistentImageMaximumBytes) {
        return StateCodecStatus::ResourceLimit;
    }
    if (!store.readSlot(slot, workspace, workspace_capacity, length)) {
        return StateCodecStatus::IoFailure;
    }
    const StateCodecStatus decoded = decodePersistentState(
        workspace, length, state);
    if (decoded != StateCodecStatus::Ok) return decoded;
    const ByteSpan span = {workspace, length};
    const CryptoStatus hashed = CryptoProvider::sha256(&span, 1, digest);
    if (hashed == CryptoStatus::Ok) return StateCodecStatus::Ok;
    clearPersistentState(state);
    return hashed == CryptoStatus::ResourceLimit
        ? StateCodecStatus::ResourceLimit : StateCodecStatus::HashFailure;
}

bool ordinaryInvalidStateSlot(StateCodecStatus status) {
    return status == StateCodecStatus::Empty ||
        status == StateCodecStatus::TooShort ||
        status == StateCodecStatus::BadMagic ||
        status == StateCodecStatus::LengthMismatch ||
        status == StateCodecStatus::CrcMismatch ||
        status == StateCodecStatus::InvalidField;
}

bool authorityRootIdentity(
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &metadata,
    MigrationLifecycleRootIdentity &root
) {
    if (metadata.slot > 1U || metadata.record_generation !=
            authority.record_generation || metadata.phase != authority.phase ||
        bytesZero(metadata.image_sha256,
                  sizeof(metadata.image_sha256))) {
        return false;
    }
    root = {};
    root.authority = authority;
    memcpy(root.authority_image_sha256, metadata.image_sha256,
           sizeof(root.authority_image_sha256));
    return true;
}

bool attestCatchUpBoundary(
    MigrationLifecycleVerifier &lifecycle,
    MigrationEvidenceVerifier &rescue,
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &metadata,
    const V5LegacySourceIdentity &frozen_source,
    const V5LegacySourceIdentity &merged_source
) {
    MigrationLifecycleRootIdentity root = {};
    MigrationLifecycleState state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    const bool root_valid = authorityRootIdentity(
        authority, metadata, root);
    const bool lifecycle_valid = root_valid &&
        (lifecycle.attestMigrationLifecycle(root, state) ||
         lifecycle.attestRescueVerifiedReplayFloorCatchUp(
             root, frozen_source, merged_source, state));
    const bool ok = lifecycle_valid &&
        state == MigrationLifecycleState::LegacyPermitted &&
        rescue.verifyMigrationEvidence(
            MigrationEvidencePurpose::CurrentRescueImage,
            MigrationReceiptKind::ParkedRescue, authority);
    CryptoProvider::secureZero(&root, sizeof(root));
    return ok;
}

bool authorityRecordExact(
    const MigrationAuthorityRecord &left,
    const MigrationAuthorityRecord &right
) {
    // One encoding buffer plus two digests. Two resident 512-byte authority
    // encodings put this reachable frame over the production frame bound, and
    // comparing the exact encoded length together with the full SHA-256 of the
    // canonical encoding is the same byte-for-byte equality test.
    uint8_t image[kMigrationAuthorityRecordBytes] = {};
    uint8_t left_digest[32] = {};
    uint8_t right_digest[32] = {};
    size_t left_length = 0;
    size_t right_length = 0;
    bool exact = encodeMigrationAuthority(
                     left, image, sizeof(image), left_length) ==
        MigrationAuthorityStatus::Ok;
    if (exact) {
        const ByteSpan span = {image, left_length};
        exact = CryptoProvider::sha256(&span, 1, left_digest) ==
            CryptoStatus::Ok;
    }
    if (exact) {
        CryptoProvider::secureZero(image, sizeof(image));
        exact = encodeMigrationAuthority(
                    right, image, sizeof(image), right_length) ==
            MigrationAuthorityStatus::Ok;
    }
    if (exact) {
        const ByteSpan span = {image, right_length};
        exact = CryptoProvider::sha256(&span, 1, right_digest) ==
            CryptoStatus::Ok;
    }
    exact = exact && left_length == right_length &&
        bytesEqual(left_digest, right_digest, sizeof(left_digest));
    CryptoProvider::secureZero(image, sizeof(image));
    CryptoProvider::secureZero(left_digest, sizeof(left_digest));
    CryptoProvider::secureZero(right_digest, sizeof(right_digest));
    return exact;
}

Role1ReplayFloorCatchUpStatus hashMergeReceipt(
    const Role1MigrationReplayFloorMergeObservation &observation,
    uint8_t output[kV5DigestBytes]
) {
    uint8_t canonical[320] = {};
    size_t position = 0;
    auto append = [&](const void *bytes, size_t length) {
        if (bytes == nullptr || length > sizeof(canonical) - position) {
            return false;
        }
        memcpy(canonical + position, bytes, length);
        position += length;
        return true;
    };
    auto appendU64 = [&](uint64_t value) {
        if (sizeof(uint64_t) > sizeof(canonical) - position) return false;
        writeBe64(canonical + position, value);
        position += sizeof(uint64_t);
        return true;
    };
    const uint8_t phase = static_cast<uint8_t>(observation.catchup_phase);
    const bool encoded =
        append(kMergeReceiptDomain, sizeof(kMergeReceiptDomain) - 1U) &&
        append(observation.export_digest,
               sizeof(observation.export_digest)) &&
        append(observation.campaign.board_id.bytes,
               sizeof(observation.campaign.board_id.bytes)) &&
        appendU64(observation.campaign.board_epoch) &&
        appendU64(observation.source_journal_generation) &&
        appendU64(observation.merged_v4_generation) &&
        append(observation.merged_v4_digest,
               sizeof(observation.merged_v4_digest)) &&
        appendU64(observation.merged_rx_next_sequence) &&
        appendU64(observation.merged_tx_next_sequence) &&
        appendU64(observation.catchup_capsule_generation) &&
        append(observation.catchup_capsule_digest,
               sizeof(observation.catchup_capsule_digest)) &&
        appendU64(observation.catchup_authority_generation) &&
        append(observation.catchup_authority_digest,
               sizeof(observation.catchup_authority_digest)) &&
        append(&phase, sizeof(phase)) &&
        appendU64(observation.parked_terminal_generation) &&
        append(observation.parked_terminal_digest,
               sizeof(observation.parked_terminal_digest));
    const ByteSpan span = {canonical, position};
    const CryptoStatus status = encoded
        ? CryptoProvider::sha256(&span, 1, output)
        : CryptoStatus::ResourceLimit;
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (status == CryptoStatus::Ok) {
        return Role1ReplayFloorCatchUpStatus::Ok;
    }
    CryptoProvider::secureZero(output, kV5DigestBytes);
    return status == CryptoStatus::ResourceLimit
        ? Role1ReplayFloorCatchUpStatus::ResourceLimit
        : Role1ReplayFloorCatchUpStatus::HashFailure;
}

} // namespace

Role1ReplayFloorCatchUpPermit::Role1ReplayFloorCatchUpPermit()
    : valid_(false), source_journal_generation_(0), export_digest_{},
      board_epoch_(0), board_id_{}, predecessor_capsule_{},
      successor_capsule_{}, frozen_source_{}, merged_source_{},
      merged_rx_next_sequence_(0), merged_tx_next_sequence_(0) {}

Role1ReplayFloorCatchUpPermit::~Role1ReplayFloorCatchUpPermit() { clear(); }

bool Role1ReplayFloorCatchUpPermit::valid() const { return valid_; }

Role1ReplayFloorLifecycleCatchUpPermit::
Role1ReplayFloorLifecycleCatchUpPermit()
    : valid_(false), source_journal_generation_(0), export_digest_{},
      current_root_{}, frozen_source_{}, merged_source_{} {}

Role1ReplayFloorLifecycleCatchUpPermit::
~Role1ReplayFloorLifecycleCatchUpPermit() { clear(); }

bool Role1ReplayFloorLifecycleCatchUpPermit::valid() const {
    return valid_;
}

Role1ReplayFloorCatchUpCoordinator::Role1ReplayFloorCatchUpCoordinator(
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
) : transport_journal_blobs_(transport_journal_blobs),
    v4_blobs_(v4_blobs), capsule_blobs_(capsule_blobs),
    authority_blobs_(authority_blobs),
    authority_journal_(authority_journal),
    lifecycle_verifier_(lifecycle_verifier),
    rescue_evidence_verifier_(rescue_evidence_verifier),
    state_scratch_(state_scratch), workspace_(workspace),
    workspace_capacity_(workspace_capacity),
    transport_journal_working_set_(transport_journal_working_set),
    transport_journal_reader_(transport_journal_working_set_),
    working_set_(working_set),
    last_status_(Role1ReplayFloorCatchUpStatus::InvalidArgument) {}

Role1ReplayFloorCatchUpStatus
Role1ReplayFloorCatchUpCoordinator::lastStatus() const {
    return last_status_;
}

bool Role1ReplayFloorCatchUpCoordinator::recoverOrConsumeReplayFloorMerge(
    const Role1MigrationReplayFloorExport &requested,
    Role1MigrationReplayFloorMergeObservation &observation
) {
    CryptoProvider::secureZero(&observation, sizeof(observation));
    if (!exportShapeValid(requested) || workspace_ == nullptr ||
        workspace_capacity_ < kPersistentImageMaximumBytes ||
        working_set_.overlaps(workspace_, workspace_capacity_)) {
        last_status_ = workspace_ == nullptr ||
                workspace_capacity_ < kPersistentImageMaximumBytes ||
                working_set_.overlaps(workspace_, workspace_capacity_)
            ? Role1ReplayFloorCatchUpStatus::ResourceLimit
            : Role1ReplayFloorCatchUpStatus::InvalidArgument;
        return false;
    }
    last_status_ = attestExport(requested);
    if (last_status_ != Role1ReplayFloorCatchUpStatus::Ok) return false;
    V5LegacySourceIdentity merged_source = {};
    uint8_t merged_slot = 0;
    uint64_t merged_rx = 0;
    uint64_t merged_tx = 0;
    last_status_ = recoverOrMergeV4(
        requested, merged_source, merged_slot, merged_rx, merged_tx);
    if (last_status_ != Role1ReplayFloorCatchUpStatus::Ok) {
        CryptoProvider::secureZero(&merged_source,
                                   sizeof(merged_source));
        return false;
    }
    last_status_ = finishCatchUp(
        requested, merged_source, merged_slot, merged_rx, merged_tx,
        observation);
    CryptoProvider::secureZero(&merged_source, sizeof(merged_source));
    if (last_status_ != Role1ReplayFloorCatchUpStatus::Ok) {
        CryptoProvider::secureZero(&observation, sizeof(observation));
        return false;
    }
    return true;
}

Role1ReplayFloorCatchUpStatus
Role1ReplayFloorCatchUpCoordinator::attestExport(
    const Role1MigrationReplayFloorExport &requested
) {
    BootWorkingLease<CatchUpExportWorkingSet> lease(
        working_set_, Role1MigrationBootWorkingPhase::ReplayFloorCatchUp);
    CatchUpExportWorkingSet *working_ptr = lease.get();
    if (working_ptr == nullptr) {
        return Role1ReplayFloorCatchUpStatus::ResourceLimit;
    }
    CatchUpExportWorkingSet &working = *working_ptr;
    const Role1MigrationTransportStatus loaded =
        transport_journal_reader_.load(
        transport_journal_blobs_, working.record, working.decision);
    if (loaded != Role1MigrationTransportStatus::Ok ||
        working.decision.mode !=
            Role1MigrationTransportBootMode::StickyFloorMerge ||
        working.record.stage != Role1MigrationTransportStage::Completed) {
        return loaded == Role1MigrationTransportStatus::IoFailure
            ? Role1ReplayFloorCatchUpStatus::IoFailure
            : loaded == Role1MigrationTransportStatus::HashFailure
                ? Role1ReplayFloorCatchUpStatus::HashFailure
                : loaded == Role1MigrationTransportStatus::ResourceLimit
                    ? Role1ReplayFloorCatchUpStatus::ResourceLimit
                    : loaded == Role1MigrationTransportStatus::Quarantined ||
                            transport_journal_reader_.quarantined()
                        ? Role1ReplayFloorCatchUpStatus::Quarantined
                        : Role1ReplayFloorCatchUpStatus::ExportMismatch;
    }
    const Role1MigrationTransportStatus exported =
        transport_journal_reader_.exportFinalReplayFloors(
            working.observed);
    const bool exact = exported == Role1MigrationTransportStatus::Ok &&
        working.observed.source_journal_generation ==
            requested.source_journal_generation &&
        campaignEqual(working.observed.campaign, requested.campaign) &&
        working.observed.rx_next_sequence == requested.rx_next_sequence &&
        working.observed.tx_next_sequence == requested.tx_next_sequence &&
        bytesEqual(working.observed.export_digest, requested.export_digest,
                   sizeof(working.observed.export_digest));
    if (exact) return Role1ReplayFloorCatchUpStatus::Ok;
    if (exported == Role1MigrationTransportStatus::HashFailure) {
        return Role1ReplayFloorCatchUpStatus::HashFailure;
    }
    if (exported == Role1MigrationTransportStatus::ResourceLimit) {
        return Role1ReplayFloorCatchUpStatus::ResourceLimit;
    }
    return Role1ReplayFloorCatchUpStatus::ExportMismatch;
}

Role1ReplayFloorCatchUpStatus
Role1ReplayFloorCatchUpCoordinator::recoverOrMergeV4(
    const Role1MigrationReplayFloorExport &requested,
    V5LegacySourceIdentity &merged_source,
    uint8_t &merged_slot,
    uint64_t &merged_rx,
    uint64_t &merged_tx
) {
    CryptoProvider::secureZero(&merged_source, sizeof(merged_source));
    merged_slot = 0;
    merged_rx = 0;
    merged_tx = 0;
    const Role1MigrationTransportCampaignBinding &campaign =
        requested.campaign;

    StateCodecStatus slot_status[2] = {};
    uint64_t slot_generation[2] = {};
    uint8_t slot_digest[2][kV5DigestBytes] = {};
    size_t slot_length[2] = {};
    for (uint8_t slot = 0; slot < 2U; ++slot) {
        slot_status[slot] = readStateSlot(
            v4_blobs_, slot, workspace_, workspace_capacity_,
            state_scratch_, slot_length[slot], slot_digest[slot]);
        if (slot_status[slot] == StateCodecStatus::Ok) {
            slot_generation[slot] = state_scratch_.storage_generation;
        } else if (!ordinaryInvalidStateSlot(slot_status[slot])) {
            clearPersistentState(state_scratch_);
            return mapStateStatus(slot_status[slot]);
        }
    }

    int frozen_index = -1;
    for (uint8_t slot = 0; slot < 2U; ++slot) {
        if (slot_status[slot] == StateCodecStatus::Ok &&
            slot_generation[slot] == campaign.frozen_v4_generation &&
            bytesEqual(slot_digest[slot], campaign.frozen_v4_digest,
                       sizeof(campaign.frozen_v4_digest))) {
            if (frozen_index != -1) {
                clearPersistentState(state_scratch_);
                return Role1ReplayFloorCatchUpStatus::FrozenRootMismatch;
            }
            frozen_index = slot;
        }
    }
    if (frozen_index < 0) {
        clearPersistentState(state_scratch_);
        return Role1ReplayFloorCatchUpStatus::FrozenRootMismatch;
    }

    size_t frozen_length = 0;
    uint8_t frozen_digest[kV5DigestBytes] = {};
    const StateCodecStatus frozen_status = readStateSlot(
        v4_blobs_, static_cast<uint8_t>(frozen_index), workspace_,
        workspace_capacity_, state_scratch_, frozen_length,
        frozen_digest);
    if (frozen_status != StateCodecStatus::Ok ||
        !bytesEqual(frozen_digest, campaign.frozen_v4_digest,
                    sizeof(frozen_digest))) {
        clearPersistentState(state_scratch_);
        CryptoProvider::secureZero(frozen_digest,
                                   sizeof(frozen_digest));
        return frozen_status == StateCodecStatus::Ok
            ? Role1ReplayFloorCatchUpStatus::FrozenRootMismatch
            : mapStateStatus(frozen_status);
    }
    CryptoProvider::secureZero(frozen_digest, sizeof(frozen_digest));
    if (!pairingMatchesCampaign(state_scratch_, campaign)) {
        clearPersistentState(state_scratch_);
        return Role1ReplayFloorCatchUpStatus::PairingMismatch;
    }
    if (state_scratch_.storage_generation == UINT64_MAX) {
        clearPersistentState(state_scratch_);
        return Role1ReplayFloorCatchUpStatus::GenerationExhausted;
    }
    merged_rx = state_scratch_.pairing.next_receive_sequence >
            requested.rx_next_sequence
        ? state_scratch_.pairing.next_receive_sequence
        : requested.rx_next_sequence;
    merged_tx = state_scratch_.pairing.next_transmit_sequence >
            requested.tx_next_sequence
        ? state_scratch_.pairing.next_transmit_sequence
        : requested.tx_next_sequence;
    if (merged_rx == 0 || merged_rx == UINT64_MAX ||
        merged_tx == 0 || merged_tx == UINT64_MAX) {
        clearPersistentState(state_scratch_);
        return Role1ReplayFloorCatchUpStatus::ExportMismatch;
    }

    state_scratch_.pairing.next_receive_sequence = merged_rx;
    state_scratch_.pairing.next_transmit_sequence = merged_tx;
    // Transport sequence replay entries are no longer meaningful after the
    // floor jump. Logical request/operation result caches are deliberately
    // retained so an application operation cannot be re-executed merely by
    // completing migration. The migration terminal itself remains stable in
    // the separate transport journal until this receipt is consumed.
    CryptoProvider::secureZero(
        state_scratch_.lan_results,
        sizeof(state_scratch_.lan_results));

    const uint64_t frozen_generation = state_scratch_.storage_generation;
    state_scratch_.storage_generation = frozen_generation + 1U;
    size_t expected_length = 0;
    const StateCodecStatus encoded = encodePersistentState(
        state_scratch_, workspace_, workspace_capacity_, expected_length);
    if (encoded != StateCodecStatus::Ok) {
        clearPersistentState(state_scratch_);
        return mapStateStatus(encoded);
    }
    V5LegacySourceIdentity expected_source = {};
    const V5CapsuleStatus inspected = inspectLegacySourceForV5(
        workspace_, expected_length, state_scratch_, expected_source);
    if (inspected != V5CapsuleStatus::Ok) {
        clearPersistentState(state_scratch_);
        return mapCapsuleStatus(inspected);
    }
    state_scratch_.storage_generation = frozen_generation;

    // No protected v4 byte changes until the exact RescueVerified parked
    // boundary, LegacyPermitted lifecycle, and current rescue image have been
    // freshly attested against this unique computed successor.  The same
    // check accepts only the narrowly tagged authority->lifecycle recovery
    // mismatch after a prior power cut.
    const Role1ReplayFloorCatchUpStatus boundary =
        attestCatchUpAuthorityBoundary(requested, expected_source);
    if (boundary != Role1ReplayFloorCatchUpStatus::Ok) {
        clearPersistentState(state_scratch_);
        CryptoProvider::secureZero(&expected_source,
                                   sizeof(expected_source));
        return boundary;
    }

    int successor_index = -1;
    for (uint8_t slot = 0; slot < 2U; ++slot) {
        if (slot_status[slot] != StateCodecStatus::Ok ||
            slot == static_cast<uint8_t>(frozen_index)) {
            continue;
        }
        if (slot_generation[slot] == expected_source.storage_generation &&
            bytesEqual(slot_digest[slot], expected_source.image_sha256,
                       sizeof(expected_source.image_sha256))) {
            successor_index = slot;
        } else if (slot_generation[slot] < frozen_generation) {
            // The ordinary A/B predecessor is expected before the one-shot
            // merge. AtomicPersistentStore::load below validates adjacency
            // and exact readback before that slot can be overwritten.
            continue;
        } else {
            clearPersistentState(state_scratch_);
            CryptoProvider::secureZero(&expected_source,
                                       sizeof(expected_source));
            return Role1ReplayFloorCatchUpStatus::UnexpectedV4Successor;
        }
    }

    if (successor_index < 0) {
        AtomicPersistentStore writer;
        const StateCodecStatus loaded = writer.load(
            v4_blobs_, state_scratch_);
        if (loaded != StateCodecStatus::Ok ||
            state_scratch_.storage_generation != frozen_generation ||
            !pairingMatchesCampaign(state_scratch_, campaign)) {
            clearPersistentState(state_scratch_);
            CryptoProvider::secureZero(&expected_source,
                                       sizeof(expected_source));
            return loaded == StateCodecStatus::Ok
                ? Role1ReplayFloorCatchUpStatus::FrozenRootMismatch
                : mapStateStatus(loaded);
        }
        state_scratch_.pairing.next_receive_sequence = merged_rx;
        state_scratch_.pairing.next_transmit_sequence = merged_tx;
        CryptoProvider::secureZero(
            state_scratch_.lan_results,
            sizeof(state_scratch_.lan_results));
        const StateCodecStatus committed = writer.commit(
            v4_blobs_, state_scratch_);
        if (committed != StateCodecStatus::Ok) {
            clearPersistentState(state_scratch_);
            CryptoProvider::secureZero(&expected_source,
                                       sizeof(expected_source));
            return mapStateStatus(committed);
        }
        uint8_t readback_digest[kV5DigestBytes] = {};
        size_t readback_length = 0;
        const uint8_t target = writer.activeSlot();
        const StateCodecStatus readback = readStateSlot(
            v4_blobs_, target, workspace_, workspace_capacity_,
            state_scratch_, readback_length, readback_digest);
        const bool exact = readback == StateCodecStatus::Ok &&
            state_scratch_.storage_generation ==
                expected_source.storage_generation &&
            bytesEqual(readback_digest, expected_source.image_sha256,
                       sizeof(readback_digest)) &&
            state_scratch_.pairing.next_receive_sequence == merged_rx &&
            state_scratch_.pairing.next_transmit_sequence == merged_tx;
        CryptoProvider::secureZero(readback_digest,
                                   sizeof(readback_digest));
        if (!exact) {
            clearPersistentState(state_scratch_);
            CryptoProvider::secureZero(&expected_source,
                                       sizeof(expected_source));
            return readback == StateCodecStatus::Ok
                ? Role1ReplayFloorCatchUpStatus::ReadbackFailure
                : mapStateStatus(readback);
        }
        successor_index = target;
    } else {
        uint8_t readback_digest[kV5DigestBytes] = {};
        size_t readback_length = 0;
        const StateCodecStatus readback = readStateSlot(
            v4_blobs_, static_cast<uint8_t>(successor_index), workspace_,
            workspace_capacity_, state_scratch_, readback_length,
            readback_digest);
        const bool exact = readback == StateCodecStatus::Ok &&
            bytesEqual(readback_digest, expected_source.image_sha256,
                       sizeof(readback_digest)) &&
            state_scratch_.pairing.next_receive_sequence == merged_rx &&
            state_scratch_.pairing.next_transmit_sequence == merged_tx;
        CryptoProvider::secureZero(readback_digest,
                                   sizeof(readback_digest));
        if (!exact) {
            clearPersistentState(state_scratch_);
            CryptoProvider::secureZero(&expected_source,
                                       sizeof(expected_source));
            return Role1ReplayFloorCatchUpStatus::ReadbackFailure;
        }
    }
    merged_source = expected_source;
    merged_slot = static_cast<uint8_t>(successor_index);
    clearPersistentState(state_scratch_);
    CryptoProvider::secureZero(&expected_source, sizeof(expected_source));
    return Role1ReplayFloorCatchUpStatus::Ok;
}

Role1ReplayFloorCatchUpStatus
Role1ReplayFloorCatchUpCoordinator::attestCatchUpAuthorityBoundary(
    const Role1MigrationReplayFloorExport &requested,
    const V5LegacySourceIdentity &merged_source
) {
    BootWorkingLease<CatchUpAuthorityBoundaryWorkingSet> lease(
        working_set_, Role1MigrationBootWorkingPhase::ReplayFloorCatchUp);
    CatchUpAuthorityBoundaryWorkingSet *working_ptr = lease.get();
    if (working_ptr == nullptr) {
        return Role1ReplayFloorCatchUpStatus::ResourceLimit;
    }
    CatchUpAuthorityBoundaryWorkingSet &working = *working_ptr;
    const MigrationAuthorityStatus loaded = working.authority.load(
        authority_blobs_, authority_journal_, workspace_,
        workspace_capacity_, working.current, working.metadata);
    if (loaded != MigrationAuthorityStatus::Ok) {
        return mapAuthorityStatus(loaded);
    }
    working.frozen_source.schema = kPersistentSchemaVersionV4;
    working.frozen_source.storage_generation =
        requested.campaign.frozen_v4_generation;
    working.frozen_source.board_epoch = requested.campaign.board_epoch;
    working.frozen_source.encoded_length = kLegacyPersistentV4EncodedBytes;
    memcpy(working.frozen_source.image_sha256,
           requested.campaign.frozen_v4_digest,
           sizeof(working.frozen_source.image_sha256));
    const bool root_shape =
        working.current.phase == MigrationPhase::RescueVerified &&
        working.current.ota_journal.phase ==
            MigrationBoundOtaPhase::ParkedRescueConfirmed &&
        working.current.board_epoch == requested.campaign.board_epoch &&
        bytesEqual(working.current.board_id,
                   requested.campaign.board_id.bytes,
                   sizeof(working.current.board_id)) &&
        (sourceEqual(working.current.source, working.frozen_source) ||
         sourceEqual(working.current.source, merged_source));
    const bool attested = root_shape && attestCatchUpBoundary(
        lifecycle_verifier_, rescue_evidence_verifier_, working.current,
        working.metadata, working.frozen_source, merged_source);
    if (attested) return Role1ReplayFloorCatchUpStatus::Ok;
    return root_shape
        ? Role1ReplayFloorCatchUpStatus::LifecycleMismatch
        : Role1ReplayFloorCatchUpStatus::AuthorityMismatch;
}

Role1ReplayFloorCatchUpStatus
Role1ReplayFloorCatchUpCoordinator::finishCatchUp(
    const Role1MigrationReplayFloorExport &requested,
    const V5LegacySourceIdentity &merged_source,
    uint8_t merged_slot,
    uint64_t merged_rx,
    uint64_t merged_tx,
    Role1MigrationReplayFloorMergeObservation &observation
) {
    BootWorkingLease<CatchUpFinishWorkingSet> lease(
        working_set_, Role1MigrationBootWorkingPhase::ReplayFloorCatchUp);
    CatchUpFinishWorkingSet *working_ptr = lease.get();
    if (working_ptr == nullptr) {
        return Role1ReplayFloorCatchUpStatus::ResourceLimit;
    }
    CatchUpFinishWorkingSet &working = *working_ptr;
    MigrationAuthorityStatus authority_status = working.authority.load(
        authority_blobs_, authority_journal_, workspace_,
        workspace_capacity_, working.current, working.current_metadata);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        return mapAuthorityStatus(authority_status);
    }
    const Role1MigrationTransportCampaignBinding &campaign =
        requested.campaign;
    const bool common_authority =
        working.current.phase == MigrationPhase::RescueVerified &&
        working.current.ota_journal.phase ==
            MigrationBoundOtaPhase::ParkedRescueConfirmed &&
        working.current.board_epoch == campaign.board_epoch &&
        bytesEqual(working.current.board_id, campaign.board_id.bytes,
                   sizeof(working.current.board_id));
    working.frozen_source.schema = kPersistentSchemaVersionV4;
    working.frozen_source.storage_generation =
        campaign.frozen_v4_generation;
    working.frozen_source.board_epoch = campaign.board_epoch;
    working.frozen_source.encoded_length = kLegacyPersistentV4EncodedBytes;
    memcpy(working.frozen_source.image_sha256, campaign.frozen_v4_digest,
           sizeof(working.frozen_source.image_sha256));
    if (!common_authority ||
        !attestCatchUpBoundary(
            lifecycle_verifier_, rescue_evidence_verifier_,
            working.current, working.current_metadata,
            working.frozen_source, merged_source)) {
        return common_authority
            ? Role1ReplayFloorCatchUpStatus::LifecycleMismatch
            : Role1ReplayFloorCatchUpStatus::AuthorityMismatch;
    }
    const bool already_authoritative = sourceEqual(
        working.current.source, merged_source);
    if (!already_authoritative &&
        !sourceEqual(working.current.source, working.frozen_source)) {
        return Role1ReplayFloorCatchUpStatus::FrozenRootMismatch;
    }

    V5CapsuleStatus capsule_status = working.capsules.loadReferenced(
        capsule_blobs_, working.current.capsule, workspace_,
        workspace_capacity_, state_scratch_, working.loaded_capsule);
    const bool promotion_required =
        capsule_status == V5CapsuleStatus::PromotionRequired;
    clearPersistentState(state_scratch_);
    if (already_authoritative) {
        if (capsule_status != V5CapsuleStatus::Ok ||
            !sourceEqual(working.loaded_capsule.source, merged_source) ||
            working.loaded_capsule.payload_storage_generation !=
                merged_source.storage_generation ||
            !capsuleReferenceEqual(
                working.current.capsule,
                capsuleReference(working.loaded_capsule,
                                 working.current.capsule.slot))) {
            return Role1ReplayFloorCatchUpStatus::CapsuleMismatch;
        }
    } else if (capsule_status != V5CapsuleStatus::Ok &&
               capsule_status != V5CapsuleStatus::PromotionRequired) {
        return mapCapsuleStatus(capsule_status);
    }

    uint8_t expected_capsule_slot = working.current.capsule.slot;
    if (!already_authoritative) {
        size_t legacy_length = 0;
        if (!v4_blobs_.readSlot(
                merged_slot, workspace_, workspace_capacity_,
                legacy_length) ||
            verifyLegacySourceImageForV5(
                workspace_, legacy_length, merged_source) !=
                V5CapsuleStatus::Ok ||
            working.current.capsule.capsule_generation == UINT64_MAX) {
            return Role1ReplayFloorCatchUpStatus::FrozenRootMismatch;
        }
        size_t expected_length = 0;
        capsule_status = encodeV5CapsuleFromLegacy(
            workspace_, legacy_length, state_scratch_,
            working.current.activation_id,
            working.current.capsule.capsule_generation + 1U,
            kV5Phase2FeatureMask, workspace_, workspace_capacity_,
            expected_length, working.expected_capsule);
        clearPersistentState(state_scratch_);
        if (capsule_status != V5CapsuleStatus::Ok) {
            return mapCapsuleStatus(capsule_status);
        }
        expected_capsule_slot =
            static_cast<uint8_t>(working.current.capsule.slot ^ 1U);
        const bool successor_loaded =
            working.loaded_capsule.capsule_generation ==
                working.expected_capsule.capsule_generation &&
            bytesEqual(working.loaded_capsule.image_sha256,
                       working.expected_capsule.image_sha256,
                       sizeof(working.loaded_capsule.image_sha256));
        if (promotion_required && !successor_loaded) {
            return Role1ReplayFloorCatchUpStatus::CapsuleMismatch;
        }
        if (!successor_loaded) {
            working.capsule_permit.valid_ = true;
            working.capsule_permit.source_journal_generation_ =
                requested.source_journal_generation;
            memcpy(working.capsule_permit.export_digest_,
                   requested.export_digest,
                   sizeof(working.capsule_permit.export_digest_));
            working.capsule_permit.board_epoch_ = campaign.board_epoch;
            memcpy(working.capsule_permit.board_id_,
                   campaign.board_id.bytes,
                   sizeof(working.capsule_permit.board_id_));
            working.capsule_permit.predecessor_capsule_ =
                working.current.capsule;
            working.capsule_permit.successor_capsule_ =
                working.expected_capsule;
            working.capsule_permit.frozen_source_ = working.frozen_source;
            working.capsule_permit.merged_source_ = merged_source;
            working.capsule_permit.merged_rx_next_sequence_ = merged_rx;
            working.capsule_permit.merged_tx_next_sequence_ = merged_tx;
            capsule_status = working.capsules.
                recoverOrCommitRescueVerifiedCatchUp(
                    capsule_blobs_, working.capsule_permit, v4_blobs_,
                    merged_slot,
                    state_scratch_, workspace_, workspace_capacity_,
                    working.loaded_capsule);
            clearPersistentState(state_scratch_);
            if (capsule_status != V5CapsuleStatus::Ok) {
                return mapCapsuleStatus(capsule_status);
            }
        } else {
            working.loaded_capsule = working.expected_capsule;
        }

        capsule_status = working.capsules.issueLoadedEvidence(
            capsule_blobs_, workspace_, workspace_capacity_,
            working.capsule_evidence);
        if (capsule_status != V5CapsuleStatus::Ok) {
            return mapCapsuleStatus(capsule_status);
        }
        // Re-attest immediately before the authority publication. The capsule
        // write must never turn stale lifecycle/rescue evidence into a root.
        if (!attestCatchUpBoundary(
                lifecycle_verifier_, rescue_evidence_verifier_,
                working.current, working.current_metadata,
                working.frozen_source, merged_source)) {
            return Role1ReplayFloorCatchUpStatus::RescueEvidenceMismatch;
        }
        working.next = working.current;
        if (working.next.record_generation == UINT64_MAX) {
            return Role1ReplayFloorCatchUpStatus::GenerationExhausted;
        }
        ++working.next.record_generation;
        working.next.source = merged_source;
        working.next.capsule = capsuleReference(
            working.expected_capsule, expected_capsule_slot);
        authority_status = working.authority.commit(
            authority_blobs_, authority_journal_, working.next,
            &working.capsule_evidence, nullptr, 0,
            &rescue_evidence_verifier_, workspace_, workspace_capacity_,
            working.committed_metadata);
        if (authority_status != MigrationAuthorityStatus::Ok) {
            return mapAuthorityStatus(authority_status);
        }
        authority_status = working.authority.load(
            authority_blobs_, authority_journal_, workspace_,
            workspace_capacity_, working.readback,
            working.readback_metadata);
        const bool exact = authority_status ==
                MigrationAuthorityStatus::Ok &&
            authorityRecordExact(working.readback, working.next) &&
            working.readback_metadata.record_generation ==
                working.committed_metadata.record_generation &&
            bytesEqual(working.readback_metadata.image_sha256,
                       working.committed_metadata.image_sha256,
                       sizeof(working.readback_metadata.image_sha256));
        if (!exact) {
            return authority_status == MigrationAuthorityStatus::Ok
                ? Role1ReplayFloorCatchUpStatus::ReadbackFailure
                : mapAuthorityStatus(authority_status);
        }
        working.current = working.readback;
        working.current_metadata = working.readback_metadata;
    }

    // Authority is the durable ordering point: lifecycle never advances to
    // the merged source while the authoritative root still names the frozen
    // source.  A reset after authority publication is recovered only through
    // this new transport-journal-bound one-shot permit.
    working.lifecycle_permit.valid_ =
        requested.source_journal_generation != 0 &&
        !bytesZero(requested.export_digest,
                   sizeof(requested.export_digest)) &&
        sourceEqual(working.current.source, merged_source) &&
        authorityRootIdentity(
            working.current, working.current_metadata,
            working.lifecycle_permit.current_root_);
    working.lifecycle_permit.source_journal_generation_ =
        requested.source_journal_generation;
    memcpy(working.lifecycle_permit.export_digest_, requested.export_digest,
           sizeof(working.lifecycle_permit.export_digest_));
    working.lifecycle_permit.frozen_source_ = working.frozen_source;
    working.lifecycle_permit.merged_source_ = merged_source;
    MigrationLifecycleState caught_up_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    if (!working.lifecycle_permit.valid() ||
        !lifecycle_verifier_.
            recoverOrCommitRescueVerifiedReplayFloorCatchUp(
                working.lifecycle_permit, caught_up_state) ||
        caught_up_state != MigrationLifecycleState::LegacyPermitted) {
        return Role1ReplayFloorCatchUpStatus::LifecycleMismatch;
    }
    const bool lifecycle_readback = authorityRootIdentity(
            working.current, working.current_metadata,
            working.caught_up_root) &&
        lifecycle_verifier_.attestMigrationLifecycle(
            working.caught_up_root, caught_up_state) &&
        caught_up_state == MigrationLifecycleState::LegacyPermitted;
    if (!lifecycle_readback) {
        return Role1ReplayFloorCatchUpStatus::ReadbackFailure;
    }

    observation.source_journal_generation =
        requested.source_journal_generation;
    observation.campaign = requested.campaign;
    observation.merged_v4_generation = merged_source.storage_generation;
    memcpy(observation.merged_v4_digest, merged_source.image_sha256,
           sizeof(observation.merged_v4_digest));
    observation.merged_rx_next_sequence = merged_rx;
    observation.merged_tx_next_sequence = merged_tx;
    observation.catchup_capsule_generation =
        working.current.capsule.capsule_generation;
    memcpy(observation.catchup_capsule_digest,
           working.current.capsule.image_sha256,
           sizeof(observation.catchup_capsule_digest));
    observation.catchup_authority_generation =
        working.current.record_generation;
    memcpy(observation.catchup_authority_digest,
           working.current_metadata.image_sha256,
           sizeof(observation.catchup_authority_digest));
    memcpy(observation.export_digest, requested.export_digest,
           sizeof(observation.export_digest));
    observation.catchup_phase =
        Role1MigrationReplayFloorCatchUpPhase::RescueVerified;
    observation.parked_terminal_generation =
        working.current.ota_journal.generation;
    memcpy(observation.parked_terminal_digest,
           working.current.ota_journal.transaction_digest,
           sizeof(observation.parked_terminal_digest));
    const Role1ReplayFloorCatchUpStatus receipt_status = hashMergeReceipt(
        observation, observation.merge_receipt_digest);
    return receipt_status;
}

} // namespace production
} // namespace rangelink
