#include "rangelink_production/platform_role1_migration_continuation.h"

#include <limits.h>
#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/ota_transaction_contract.h"

#if defined(ARDUINO_ARCH_ESP32)
#include <esp_random.h>
#include <esp_system.h>

#include "rangelink_production/platform_ota.h"
#endif

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kActivationDomain[] =
    "RangeLink-v2/role1-first-shadow-activation";

bool bytesZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return true;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

bool bytesEqual(
    const uint8_t *left,
    const uint8_t *right,
    size_t length
) {
    return left != nullptr && right != nullptr &&
        CryptoProvider::constantTimeEqual(left, right, length);
}

bool requestIdEqual(
    const core::RequestId &left,
    const core::RequestId &right
) {
    return bytesEqual(left.bytes, right.bytes, sizeof(left.bytes));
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

bool partitionEqual(
    const OtaPartitionIdentity &left,
    const OtaPartitionIdentity &right
) {
    return left.slot == right.slot && left.address == right.address &&
        left.size == right.size;
}

bool migrationImageMatchesContract(
    const MigrationRescueIdentity &expected,
    const OtaImageContract &observed
) {
    const uint8_t expected_subtype =
        observed.partition.slot == OtaImageSlot::Ota0
        ? kMigrationOta0PartitionSubtype : kMigrationOta1PartitionSubtype;
    return expected.partition_type == kMigrationAppPartitionType &&
        expected.partition_subtype == expected_subtype &&
        expected.reader_abi == observed.reader_abi &&
        expected.partition_address == observed.partition.address &&
        expected.partition_size == observed.partition.size &&
        expected.image_length == observed.image_size &&
        expected.software_version == observed.software_version &&
        expected.secure_version == observed.secure_version &&
        bytesEqual(expected.image_sha256, observed.image_digest,
                   sizeof(expected.image_sha256));
}

bool observedImageMatchesContract(
    const OtaObservedImage &observed,
    const OtaImageContract &contract
) {
    return observed.evidence_status == OtaImageEvidenceStatus::Verified &&
        partitionEqual(observed.partition, contract.partition) &&
        observed.image_size == contract.image_size &&
        observed.software_version == contract.software_version &&
        observed.secure_version == contract.secure_version &&
        observed.state == OtaPlatformImageState::Valid &&
        bytesEqual(observed.image_digest, contract.image_digest,
                   sizeof(observed.image_digest)) &&
        bytesEqual(observed.capability.product_id, contract.product_id,
                   sizeof(observed.capability.product_id)) &&
        observed.capability.role == contract.role &&
        observed.capability.reader_abi == contract.reader_abi &&
        observed.capability.writer_schema == contract.writer_schema &&
        observed.capability.readable_schema_mask ==
            contract.readable_schema_mask &&
        observed.capability.journal_abi == contract.journal_abi &&
        observed.capability.authority_abi == contract.authority_abi &&
        observed.capability.feature_mask == contract.feature_mask &&
        observed.capability.verified_image_length ==
            contract.verified_image_length;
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

bool buildManifestPreflightContext(
    const PersistentState &state,
    const OtaManifestV2 &manifest,
    OtaV2VerificationContext &context
) {
    CryptoProvider::secureZero(&context, sizeof(context));
    OtaImageSlot target_slot = OtaImageSlot::Ota0;
    if (manifest.target_partition == OtaPartition::Ota0) {
        target_slot = OtaImageSlot::Ota0;
    } else if (manifest.target_partition == OtaPartition::Ota1) {
        target_slot = OtaImageSlot::Ota1;
    } else {
        return false;
    }
    OtaPartitionIdentity target = {};
    if (manifest.image_role != OtaImageRole::V5RescueMigrator ||
        !canonicalOtaPartitionIdentity(target_slot, target) ||
        manifest.target_partition_address != target.address ||
        manifest.target_partition_size != target.size) {
        return false;
    }
    context.base.board_id = state.provisioning.board_id;
    memcpy(context.base.product_id.bytes, kRangeLinkOtaProductId,
           sizeof(context.base.product_id.bytes));
    memcpy(context.base.ota_public_key,
           state.provisioning.ota_public_key,
           sizeof(context.base.ota_public_key));
    context.base.installed_software_version =
        state.provisioning.installed_software_version;
    context.base.minimum_secure_version =
        state.provisioning.minimum_secure_version;
    context.base.inactive_partition = manifest.target_partition;
    context.base.ota_key_provisioned =
        state.provisioning.ota_key_provisioned;
    context.inactive_partition_address = target.address;
    context.inactive_partition_size = target.size;
    context.allowed_image_role_mask =
        otaImageRoleMask(OtaImageRole::V5RescueMigrator);
    context.minimum_reader_abi = kRangeLinkOtaReaderAbi;
    context.required_journal_abi = kRangeLinkOtaJournalAbi;
    context.required_authority_abi = kRangeLinkMigrationAuthorityAbi;
    context.allowed_feature_mask = kV5Phase2FeatureMask;
    return true;
}

void writeBe16(uint8_t output[2], uint16_t value) {
    output[0] = static_cast<uint8_t>(value >> 8U);
    output[1] = static_cast<uint8_t>(value);
}

void writeBe32(uint8_t output[4], uint32_t value) {
    output[0] = static_cast<uint8_t>(value >> 24U);
    output[1] = static_cast<uint8_t>(value >> 16U);
    output[2] = static_cast<uint8_t>(value >> 8U);
    output[3] = static_cast<uint8_t>(value);
}

void writeBe64(uint8_t output[8], uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(
            value >> (56U - index * 8U));
    }
}

bool deriveActivationId(
    const MigrationAuthorityRecord &authority,
    V5ActivationId &activation
) {
    CryptoProvider::secureZero(&activation, sizeof(activation));
    uint8_t fields[22] = {};
    writeBe16(fields, authority.source.schema);
    writeBe64(fields + 2, authority.source.storage_generation);
    writeBe64(fields + 10, authority.source.board_epoch);
    writeBe32(fields + 18, authority.source.encoded_length);
    uint8_t digest[32] = {};
    const ByteSpan spans[] = {
        {kActivationDomain, sizeof(kActivationDomain) - 1U},
        {authority.board_id, sizeof(authority.board_id)},
        {fields, sizeof(fields)},
        {authority.source.image_sha256,
         sizeof(authority.source.image_sha256)},
    };
    const CryptoStatus status = CryptoProvider::sha256(spans, 4, digest);
    CryptoProvider::secureZero(fields, sizeof(fields));
    if (status != CryptoStatus::Ok) {
        CryptoProvider::secureZero(digest, sizeof(digest));
        return false;
    }
    memcpy(activation.bytes, digest, sizeof(activation.bytes));
    CryptoProvider::secureZero(digest, sizeof(digest));
    // This deterministic value is an identity, not a secret.  Preserve the
    // non-zero structural invariant even in the astronomically unlikely all-
    // zero truncation case, so reboot recovery derives the same value.
    if (v5ActivationIdIsZero(activation)) {
        activation.bytes[sizeof(activation.bytes) - 1U] = 1U;
    }
    return true;
}

Role1MigrationContinuationStatus mapStateStatus(StateCodecStatus status) {
    if (status == StateCodecStatus::ResourceLimit) {
        return Role1MigrationContinuationStatus::ResourceLimit;
    }
    if (status == StateCodecStatus::DivergentSlots ||
        status == StateCodecStatus::Quarantined) {
        return Role1MigrationContinuationStatus::Quarantined;
    }
    return Role1MigrationContinuationStatus::PersistenceFailure;
}

Role1MigrationContinuationStatus mapAuthorityStatus(
    MigrationAuthorityStatus status
) {
    if (status == MigrationAuthorityStatus::ResourceLimit) {
        return Role1MigrationContinuationStatus::ResourceLimit;
    }
    if (status == MigrationAuthorityStatus::Quarantined ||
        status == MigrationAuthorityStatus::DivergentSlots ||
        status == MigrationAuthorityStatus::CommitJournalMismatch) {
        return Role1MigrationContinuationStatus::Quarantined;
    }
    if (status == MigrationAuthorityStatus::SourceMismatch ||
        status == MigrationAuthorityStatus::CapsuleMismatch ||
        status == MigrationAuthorityStatus::EvidenceMismatch) {
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    return Role1MigrationContinuationStatus::PersistenceFailure;
}

Role1MigrationContinuationStatus mapCapsuleStatus(V5CapsuleStatus status) {
    if (status == V5CapsuleStatus::ResourceLimit) {
        return Role1MigrationContinuationStatus::ResourceLimit;
    }
    if (status == V5CapsuleStatus::Quarantined ||
        status == V5CapsuleStatus::DivergentSlots) {
        return Role1MigrationContinuationStatus::Quarantined;
    }
    if (status == V5CapsuleStatus::RootMismatch) {
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    return Role1MigrationContinuationStatus::PersistenceFailure;
}

Role1MigrationContinuationStatus mapLifecycleStatus(
    MigrationLifecycleStatus status
) {
    if (status == MigrationLifecycleStatus::Quarantined ||
        status == MigrationLifecycleStatus::DivergentSlots ||
        status == MigrationLifecycleStatus::ForbiddenRepairRequired) {
        return Role1MigrationContinuationStatus::Quarantined;
    }
    if (status == MigrationLifecycleStatus::LifecycleMismatch) {
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    return Role1MigrationContinuationStatus::PersistenceFailure;
}

Role1MigrationContinuationStatus mapJournalStatus(OtaJournalStatus status) {
    if (status == OtaJournalStatus::ResourceLimit) {
        return Role1MigrationContinuationStatus::ResourceLimit;
    }
    if (status == OtaJournalStatus::Quarantined ||
        status == OtaJournalStatus::DivergentSlots ||
        status == OtaJournalStatus::GenerationGap ||
        status == OtaJournalStatus::ImpossibleHistory) {
        return Role1MigrationContinuationStatus::Quarantined;
    }
    return Role1MigrationContinuationStatus::PersistenceFailure;
}

Role1MigrationContinuationStatus mapOwnerStatus(
    TrustedRole1MigrationPlanStatus status
) {
    if (status == TrustedRole1MigrationPlanStatus::Ok) {
        return Role1MigrationContinuationStatus::Ok;
    }
    if (status == TrustedRole1MigrationPlanStatus::AlreadyComplete) {
        return Role1MigrationContinuationStatus::AlreadyComplete;
    }
    if (status == TrustedRole1MigrationPlanStatus::ResourceLimit) {
        return Role1MigrationContinuationStatus::ResourceLimit;
    }
    if (status == TrustedRole1MigrationPlanStatus::Quarantined) {
        return Role1MigrationContinuationStatus::Quarantined;
    }
    return Role1MigrationContinuationStatus::PersistenceFailure;
}

bool observationMatchesFrozenState(
    const OtaBootObservation &observation,
    const PersistentState &state,
    const V5LegacySourceIdentity &source
) {
    return observation.status == OtaObservationStatus::Complete &&
        observation.journal_quality == OtaJournalQuality::Clean &&
        observation.current_boot_session_nonce != 0 &&
        observation.local_health == OtaLocalHealth::Passed &&
        observation.protected_state.status ==
            OtaProtectedStateStatus::Loaded &&
        observation.protected_state.board_identity_provisioned &&
        state.provisioning.board_identity_provisioned &&
        bytesEqual(observation.protected_state.board_id,
                   state.provisioning.board_id.bytes,
                   sizeof(observation.protected_state.board_id)) &&
        observation.protected_state.active_generation ==
            source.storage_generation &&
        bytesEqual(observation.protected_state.active_digest,
                   source.image_sha256,
                   sizeof(observation.protected_state.active_digest)) &&
        observation.protected_state.installed_software_version ==
            state.provisioning.installed_software_version &&
        observation.protected_state.minimum_secure_version ==
            state.provisioning.minimum_secure_version &&
        !observation.protected_state.ota_pending_confirmation;
}

bool checkpointState(
    AtomicRole1CompatibilityCheckpointStore &checkpoint,
    Role1CompatibilityCheckpointBlobStore &blobs,
    Role1CompatibilityCheckpointState expected
) {
    Role1CompatibilityCheckpointRecord record = {};
    Role1CompatibilityCheckpointMetadata metadata = {};
    Role1CompatibilityCheckpointStatus status = checkpoint.load(
        blobs, record, metadata);
    if (status == Role1CompatibilityCheckpointStatus::RepairRequired) {
        status = checkpoint.repairRedundancy(blobs);
        if (status == Role1CompatibilityCheckpointStatus::Ok) {
            status = checkpoint.load(blobs, record, metadata);
        }
    }
    const bool terminal_status = expected ==
            Role1CompatibilityCheckpointState::Consumed
        ? status == Role1CompatibilityCheckpointStatus::Empty
        : status == Role1CompatibilityCheckpointStatus::Ok;
    const bool exact = terminal_status &&
        record.state == expected && metadata.state == expected &&
        record.generation == metadata.generation &&
        !metadata.redundancy_degraded;
    CryptoProvider::secureZero(&record, sizeof(record));
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    return exact;
}

} // namespace

ProductionRole1MigrationLocalContinuation::
ProductionRole1MigrationLocalContinuation(
    Role1MigrationContinuationPlatformOps &platform,
    AtomicPersistentStore &legacy_store,
    StateBlobStore &legacy_blobs,
    AtomicMigrationLifecycleLatch &lifecycle,
    MigrationLifecycleBlobStore &lifecycle_blobs,
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    AtomicV5CapsuleStore &capsules,
    V5CapsuleBlobStore &capsule_blobs,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    AtomicRole1CompatibilityCheckpointStore &checkpoint,
    Role1CompatibilityCheckpointBlobStore &checkpoint_blobs
) : platform_(platform), legacy_store_(legacy_store),
    legacy_blobs_(legacy_blobs), lifecycle_(lifecycle),
    lifecycle_blobs_(lifecycle_blobs), authority_(authority),
    authority_blobs_(authority_blobs),
    authority_journal_(authority_journal), capsules_(capsules),
    capsule_blobs_(capsule_blobs), ota_journal_(ota_journal),
    ota_blobs_(ota_blobs), checkpoint_(checkpoint),
    checkpoint_blobs_(checkpoint_blobs), scratch_lease_(), state_{},
    frozen_source_{}, authority_record_{}, authority_metadata_{},
    capsule_metadata_{}, ota_record_{}, operation_id_{},
    publication_observation_{}, publication_running_image_{},
    publication_receipt_{}, shadow_next_{},
    observation_sequence_(0), active_(false), prepared_(false),
    irreversible_(false), terminal_(false) {}

ProductionRole1MigrationLocalContinuation::
~ProductionRole1MigrationLocalContinuation() {
    if (active_) {
        finishAttempt(irreversible_
            ? Role1NormalWriterDisposition::KeepFrozen
            : Role1NormalWriterDisposition::ReopenAllowed);
    }
    CryptoProvider::secureZero(&operation_id_, sizeof(operation_id_));
    scrubPublicationWorkingSet();
}

void ProductionRole1MigrationLocalContinuation::
scrubPublicationWorkingSet() {
    CryptoProvider::secureZero(
        &publication_observation_, sizeof(publication_observation_));
    CryptoProvider::secureZero(
        &publication_running_image_, sizeof(publication_running_image_));
    CryptoProvider::secureZero(
        &publication_receipt_, sizeof(publication_receipt_));
    CryptoProvider::secureZero(&shadow_next_, sizeof(shadow_next_));
}

bool ProductionRole1MigrationLocalContinuation::operationMatches(
    const core::RequestId &operation_id
) const {
    return active_ && !bytesZero(operation_id.bytes,
                                sizeof(operation_id.bytes)) &&
        requestIdEqual(operation_id_, operation_id);
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::loadFreshLegacyRoot(
    V5LegacySourceIdentity &source,
    size_t &encoded_length
) {
    CryptoProvider::secureZero(&source, sizeof(source));
    encoded_length = 0;
    if (!scratch_lease_.valid()) {
        scratch_lease_ = legacy_store_.acquireScratchLease();
    }
    if (!scratch_lease_.valid() || scratch_lease_.data() == nullptr ||
        scratch_lease_.capacity() < kPersistentImageMaximumBytes) {
        return Role1MigrationContinuationStatus::ResourceLimit;
    }
    const StateCodecStatus loaded = legacy_store_.load(
        legacy_blobs_, state_, scratch_lease_);
    if (loaded != StateCodecStatus::Ok) return mapStateStatus(loaded);
    if (!legacy_blobs_.readSlot(
            legacy_store_.activeSlot(), scratch_lease_.data(),
            scratch_lease_.capacity(), encoded_length)) {
        return Role1MigrationContinuationStatus::PersistenceFailure;
    }
    const V5CapsuleStatus inspected = inspectLegacySourceForV5(
        scratch_lease_.data(), encoded_length, state_, source);
    if (inspected != V5CapsuleStatus::Ok) {
        return mapCapsuleStatus(inspected);
    }
    if (source.schema != kPersistentSchemaVersionV4 ||
        source.storage_generation != state_.storage_generation ||
        source.board_epoch != state_.board_epoch ||
        !state_.provisioning.board_identity_provisioned ||
        !state_.provisioning.ota_key_provisioned ||
        bytesZero(state_.provisioning.board_id.bytes,
                  sizeof(state_.provisioning.board_id.bytes)) ||
        bytesZero(state_.provisioning.ota_public_key,
                  sizeof(state_.provisioning.ota_public_key))) {
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    return Role1MigrationContinuationStatus::Ok;
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::reloadAuthority() {
    // load() is also the exact power-cut recovery owner for an already
    // durable PREPARED commit.  Except for a proven-empty store, conservatively
    // classify every observation as potentially mutating so no later failure
    // can reopen normal writers over a recovered root.
    const bool irreversible_before_load = irreversible_;
    irreversible_ = true;
    MigrationAuthorityStatus status = authority_.load(
        authority_blobs_, authority_journal_, scratch_lease_.data(),
        scratch_lease_.capacity(), authority_record_, authority_metadata_);
    if (status == MigrationAuthorityStatus::RecoveryPending) {
        status = authority_.load(
            authority_blobs_, authority_journal_, scratch_lease_.data(),
            scratch_lease_.capacity(), authority_record_,
            authority_metadata_);
    }
    if (status != MigrationAuthorityStatus::Ok) {
        if (status == MigrationAuthorityStatus::Empty) {
            irreversible_ = irreversible_before_load;
        }
        return mapAuthorityStatus(status);
    }
    if (authority_record_.record_generation !=
            authority_metadata_.record_generation ||
        authority_record_.phase != authority_metadata_.phase ||
        authority_record_.board_epoch != state_.board_epoch ||
        !bytesEqual(authority_record_.board_id,
                    state_.provisioning.board_id.bytes,
                    sizeof(authority_record_.board_id))) {
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    return Role1MigrationContinuationStatus::Ok;
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::loadAndRepairLifecycle() {
    MigrationLifecycleStatus status = lifecycle_.load(
        lifecycle_blobs_, authority_record_.board_id);
    if (status == MigrationLifecycleStatus::Degraded) {
        status = lifecycle_.repairRedundancy(lifecycle_blobs_);
        if (status == MigrationLifecycleStatus::Ok) {
            status = lifecycle_.load(
                lifecycle_blobs_, authority_record_.board_id);
        }
    }
    if (status != MigrationLifecycleStatus::Ok) {
        return mapLifecycleStatus(status);
    }
    if (lifecycle_.state() != MigrationLifecycleState::LegacyPermitted ||
        !lifecycle_.bindAuthorityStorage(
            authority_blobs_, authority_journal_, scratch_lease_.data(),
            scratch_lease_.capacity())) {
        lifecycle_.clearTransientBindings();
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    return Role1MigrationContinuationStatus::Ok;
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::reloadFrozenRootExact() {
    V5LegacySourceIdentity fresh = {};
    size_t length = 0;
    const Role1MigrationContinuationStatus status =
        loadFreshLegacyRoot(fresh, length);
    const bool exact = status == Role1MigrationContinuationStatus::Ok &&
        sourceEqual(fresh, frozen_source_) &&
        length == frozen_source_.encoded_length;
    CryptoProvider::secureZero(&fresh, sizeof(fresh));
    return exact ? Role1MigrationContinuationStatus::Ok
                 : status == Role1MigrationContinuationStatus::Ok
                    ? Role1MigrationContinuationStatus::FrozenRootMismatch
                    : status;
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::verifyCompletedMigrationState() {
    if (!sourceEqual(authority_record_.source, frozen_source_) ||
        static_cast<uint8_t>(authority_record_.phase) <
            static_cast<uint8_t>(MigrationPhase::RescueVerified)) {
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    const V5CapsuleStatus capsule_status = capsules_.loadReferenced(
        capsule_blobs_, authority_record_.capsule, scratch_lease_.data(),
        scratch_lease_.capacity(), state_, capsule_metadata_);
    if (capsule_status != V5CapsuleStatus::Ok) {
        return mapCapsuleStatus(capsule_status);
    }
    if (validateAuthorityCapsuleBinding(
            authority_record_, capsule_metadata_, capsules_.activeSlot()) !=
            MigrationAuthorityStatus::Ok ||
        !sourceEqual(capsule_metadata_.source, frozen_source_)) {
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    OtaJournalStatus journal_status = ota_journal_.load(
        ota_blobs_, ota_record_);
    if (journal_status == OtaJournalStatus::RepairRequired) {
        journal_status = ota_journal_.repairRedundancy(
            ota_blobs_, ota_record_);
        if (journal_status == OtaJournalStatus::Ok) {
            journal_status = ota_journal_.load(ota_blobs_, ota_record_);
        }
    }
    if (journal_status != OtaJournalStatus::Ok) {
        return mapJournalStatus(journal_status);
    }
    if (!platform_.revalidateFrozenAuthority(operation_id_)) {
        return Role1MigrationContinuationStatus::AuthenticationRejected;
    }
    if (!checkpointState(
            checkpoint_, checkpoint_blobs_,
            Role1CompatibilityCheckpointState::Consumed)) {
        return Role1MigrationContinuationStatus::PersistenceFailure;
    }
    if (authority_record_.phase == MigrationPhase::RescueVerified) {
        const bool parked =
            authority_record_.ota_journal.phase ==
                MigrationBoundOtaPhase::ParkedRescueConfirmed &&
            ota_record_.phase == OtaJournalPhase::RescueParked;
        const bool recovered =
            authority_record_.ota_journal.phase ==
                MigrationBoundOtaPhase::
                    RescueReturnRecoveryMaintenanceConfirmed &&
            ota_record_.phase ==
                OtaJournalPhase::RescueReturnRecoveryMaintenance;
        if ((!parked && !recovered) ||
            authority_record_.ota_journal.generation !=
                ota_record_.generation ||
            !bytesEqual(
                authority_record_.ota_journal.transaction_digest,
                ota_record_.transaction.transaction_digest,
                sizeof(authority_record_.ota_journal.transaction_digest))) {
            return Role1MigrationContinuationStatus::FrozenRootMismatch;
        }
    }
    return Role1MigrationContinuationStatus::Ok;
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::synchronizeShadow(
    const V5LegacySourceIdentity &fresh_source,
    size_t legacy_length
) {
    if (legacy_length != fresh_source.encoded_length ||
        !sourceEqual(authority_record_.source, fresh_source)) {
        // A retained compatibility receipt is bound to the authority source.
        // Advancing only source here would make the later checkpoint invalid.
        // LAN replay/TX reservations therefore belong to the separate durable
        // migration-transport journal, never to this frozen v4 root.
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }

    // Call-scoped working set instead of a local authority record per branch.
    // Two resident 512-byte records put this reachable frame over the
    // production frame bound; the guard scrubs on entry and on every exit.
    ScopedPublicationWorkingSet shadow_working(*this);
    if (authority_record_.phase == MigrationPhase::Legacy) {
        MigrationLifecycleAttestation attestation;
        const MigrationAuthorityStatus attested =
            authority_.issueLifecycleAttestation(lifecycle_, attestation);
        if (attested != MigrationAuthorityStatus::Ok) {
            return mapAuthorityStatus(attested);
        }
        V5ActivationId activation = {};
        if (!deriveActivationId(authority_record_, activation)) {
            return Role1MigrationContinuationStatus::ResourceLimit;
        }
        V5ShadowWritePermit permit;
        const MigrationAuthorityStatus issued =
            authority_.issueShadowWritePermit(
                attestation, nullptr, activation, scratch_lease_.data(),
                scratch_lease_.capacity(), permit);
        if (issued != MigrationAuthorityStatus::Ok) {
            CryptoProvider::secureZero(&activation, sizeof(activation));
            return mapAuthorityStatus(issued);
        }
        irreversible_ = true;
        const V5CapsuleStatus committed =
            capsules_.recoverOrCommitFirstShadow(
                capsule_blobs_, permit, legacy_blobs_,
                legacy_store_.activeSlot(), state_, scratch_lease_.data(),
                scratch_lease_.capacity(),
                capsule_metadata_);
        CryptoProvider::secureZero(&activation, sizeof(activation));
        if (committed != V5CapsuleStatus::Ok) {
            return mapCapsuleStatus(committed);
        }

        V5LoadedCapsuleEvidence evidence;
        const V5CapsuleStatus evidenced = capsules_.issueLoadedEvidence(
            capsule_blobs_, scratch_lease_.data(),
            scratch_lease_.capacity(), evidence);
        if (evidenced != V5CapsuleStatus::Ok) {
            return mapCapsuleStatus(evidenced);
        }
        MigrationAuthorityRecord &next = shadow_next_;
        next = authority_record_;
        if (next.record_generation == UINT64_MAX) {
            return Role1MigrationContinuationStatus::PersistenceFailure;
        }
        ++next.record_generation;
        next.phase = MigrationPhase::ShadowValidated;
        next.required_reader_abi = kMigrationV5ReaderAbi;
        next.feature_mask = kV5Phase2FeatureMask;
        next.activation_id = capsule_metadata_.activation_id;
        next.capsule = capsuleReference(
            capsule_metadata_, capsules_.activeSlot());
        next.source = capsule_metadata_.source;
        const MigrationAuthorityStatus published = authority_.commit(
            authority_blobs_, authority_journal_, next, &evidence,
            nullptr, 0, nullptr, scratch_lease_.data(),
            scratch_lease_.capacity(), authority_metadata_);
        CryptoProvider::secureZero(&next, sizeof(next));
        if (published != MigrationAuthorityStatus::Ok) {
            return mapAuthorityStatus(published);
        }
        const Role1MigrationContinuationStatus reloaded = reloadAuthority();
        if (reloaded != Role1MigrationContinuationStatus::Ok) {
            return reloaded;
        }
    }

    if (authority_record_.phase != MigrationPhase::ShadowValidated ||
        !sourceEqual(authority_record_.source, fresh_source)) {
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    V5CapsuleStatus loaded = capsules_.loadReferenced(
        capsule_blobs_, authority_record_.capsule, scratch_lease_.data(),
        scratch_lease_.capacity(), state_, capsule_metadata_);
    if (loaded != V5CapsuleStatus::Ok &&
        loaded != V5CapsuleStatus::PromotionRequired) {
        return mapCapsuleStatus(loaded);
    }
    if (!sourceEqual(capsule_metadata_.source, fresh_source)) {
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    if (loaded == V5CapsuleStatus::PromotionRequired) {
        // The capsule store has exact-readback selected only the adjacent
        // generation.  Promote that immutable image; never rewrite it.
        irreversible_ = true;
        V5LoadedCapsuleEvidence evidence;
        const V5CapsuleStatus evidenced = capsules_.issueLoadedEvidence(
            capsule_blobs_, scratch_lease_.data(),
            scratch_lease_.capacity(), evidence);
        if (evidenced != V5CapsuleStatus::Ok) {
            return mapCapsuleStatus(evidenced);
        }
        MigrationAuthorityRecord &next = shadow_next_;
        next = authority_record_;
        if (next.record_generation == UINT64_MAX) {
            return Role1MigrationContinuationStatus::PersistenceFailure;
        }
        ++next.record_generation;
        next.capsule = capsuleReference(
            capsule_metadata_, capsules_.activeSlot());
        next.source = capsule_metadata_.source;
        const MigrationAuthorityStatus promoted = authority_.commit(
            authority_blobs_, authority_journal_, next, &evidence,
            nullptr, 0, nullptr, scratch_lease_.data(),
            scratch_lease_.capacity(), authority_metadata_);
        CryptoProvider::secureZero(&next, sizeof(next));
        if (promoted != MigrationAuthorityStatus::Ok) {
            return mapAuthorityStatus(promoted);
        }
        const Role1MigrationContinuationStatus reloaded = reloadAuthority();
        if (reloaded != Role1MigrationContinuationStatus::Ok) {
            return reloaded;
        }
        loaded = capsules_.loadReferenced(
            capsule_blobs_, authority_record_.capsule,
            scratch_lease_.data(), scratch_lease_.capacity(), state_,
            capsule_metadata_);
        if (loaded != V5CapsuleStatus::Ok) return mapCapsuleStatus(loaded);
    }
    return validateAuthorityCapsuleBinding(
               authority_record_, capsule_metadata_,
               capsules_.activeSlot()) == MigrationAuthorityStatus::Ok
        ? Role1MigrationContinuationStatus::Ok
        : Role1MigrationContinuationStatus::FrozenRootMismatch;
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::loadReferencedCapsuleEvidence(
    V5LoadedCapsuleEvidence &evidence
) {
    const V5CapsuleStatus loaded = capsules_.loadReferenced(
        capsule_blobs_, authority_record_.capsule, scratch_lease_.data(),
        scratch_lease_.capacity(), state_, capsule_metadata_);
    if (loaded != V5CapsuleStatus::Ok) return mapCapsuleStatus(loaded);
    if (validateAuthorityCapsuleBinding(
            authority_record_, capsule_metadata_, capsules_.activeSlot()) !=
            MigrationAuthorityStatus::Ok ||
        !sourceEqual(capsule_metadata_.source, frozen_source_)) {
        return Role1MigrationContinuationStatus::FrozenRootMismatch;
    }
    const V5CapsuleStatus issued = capsules_.issueLoadedEvidence(
        capsule_blobs_, scratch_lease_.data(), scratch_lease_.capacity(),
        evidence);
    return issued == V5CapsuleStatus::Ok
        ? Role1MigrationContinuationStatus::Ok : mapCapsuleStatus(issued);
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::buildPlan(
    const OtaManifestV2 &signed_manifest,
    const OtaImageContract &running_image,
    const OtaBootObservation &observation,
    Role1RescueInstallPlan &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    OtaPartitionIdentity expected_target = {};
    const OtaImageSlot target_slot =
        observation.running_partition.slot == OtaImageSlot::Ota0
        ? OtaImageSlot::Ota1 : OtaImageSlot::Ota0;
    if (!observationMatchesFrozenState(
            observation, state_, frozen_source_) ||
        observation.running_state != OtaPlatformImageState::Valid ||
        observation.running_image.evidence_status !=
            OtaImageEvidenceStatus::Verified ||
        !observedImageMatchesContract(
            observation.running_image, running_image) ||
        !partitionEqual(observation.running_partition,
                        observation.boot_partition) ||
        !partitionEqual(observation.running_partition,
                        running_image.partition) ||
        !canonicalOtaPartitionIdentity(target_slot, expected_target) ||
        running_image.role != OtaImageRole::CompatibilityOperational ||
        !otaImageRoleContractValid(
            running_image.role, running_image.reader_abi,
            running_image.writer_schema,
            running_image.readable_schema_mask, running_image.journal_abi,
            running_image.authority_abi, running_image.feature_mask) ||
        !bytesEqual(running_image.product_id, kRangeLinkOtaProductId,
                    sizeof(running_image.product_id)) ||
        !migrationImageMatchesContract(
            authority_record_.primary_image, running_image) ||
        observation.hardware_secure_floor_status !=
            OtaHardwareSecureFloorStatus::Complete ||
        observation.hardware_secure_floor !=
            authority_record_.secure_floor.observed_hardware_secure_floor ||
        state_.provisioning.minimum_secure_version !=
            authority_record_.secure_floor.source_image_secure_version ||
        signed_manifest.image_role != OtaImageRole::V5RescueMigrator ||
        signed_manifest.target_partition !=
            (target_slot == OtaImageSlot::Ota0
                ? OtaPartition::Ota0 : OtaPartition::Ota1) ||
        signed_manifest.target_partition_address != expected_target.address ||
        signed_manifest.target_partition_size != expected_target.size) {
        return Role1MigrationContinuationStatus::ManifestRejected;
    }

    output.signed_manifest = signed_manifest;
    if (!buildManifestPreflightContext(
            state_, signed_manifest, output.verification_context)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return Role1MigrationContinuationStatus::ManifestRejected;
    }
    output.compatibility_source = running_image;
    output.source_minimum_secure_version =
        state_.provisioning.minimum_secure_version;
    output.persistent_state_generation = frozen_source_.storage_generation;
    output.persistent_state_installed_software_version =
        state_.provisioning.installed_software_version;
    memcpy(output.persistent_state_digest, frozen_source_.image_sha256,
           sizeof(output.persistent_state_digest));
    return Role1MigrationContinuationStatus::Ok;
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::deriveSignedRescueInstallPlan(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &operation_id,
    const OtaManifestV2 &signed_manifest,
    Role1RescueInstallPlan &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (active_ || terminal_ ||
        bytesZero(operation_id.bytes, sizeof(operation_id.bytes)) ||
        bytesZero(binding.board_id.bytes, sizeof(binding.board_id.bytes)) ||
        !platform_.beginAuthenticatedFreeze(binding, operation_id)) {
        return active_ || terminal_
            ? Role1MigrationContinuationStatus::InvalidState
            : Role1MigrationContinuationStatus::AuthenticationRejected;
    }
    active_ = true;
    operation_id_ = operation_id;
    prepared_ = false;
    irreversible_ = false;

    size_t legacy_length = 0;
    Role1MigrationContinuationStatus status = loadFreshLegacyRoot(
        frozen_source_, legacy_length);
    if (status == Role1MigrationContinuationStatus::Ok &&
        !bytesEqual(binding.board_id.bytes,
                    state_.provisioning.board_id.bytes,
                    sizeof(binding.board_id.bytes))) {
        status = Role1MigrationContinuationStatus::AuthenticationRejected;
    }
    // Authenticate the reusable artifact against the frozen board identity,
    // protected OTA key/version policy and its declared canonical target
    // before authority.load() can complete a PREPARED commit or any journal
    // redundancy repair can write.  Full running/boot/authority binding is
    // checked again below before artifact delivery is admitted.
    OtaV2VerificationContext preflight_context = {};
    if (status == Role1MigrationContinuationStatus::Ok) {
        VerifiedOtaManifestEvidence preflight_evidence;
        const bool context_ok = buildManifestPreflightContext(
            state_, signed_manifest, preflight_context);
        const OtaStatus verified = context_ok
            ? makeVerifiedOtaManifestV2Evidence(
                signed_manifest, preflight_context, preflight_evidence)
            : OtaStatus::InvalidArgument;
        if (verified != OtaStatus::Ok) {
            status = verified == OtaStatus::ResourceLimit
                ? Role1MigrationContinuationStatus::ResourceLimit
                : Role1MigrationContinuationStatus::ManifestRejected;
        }
    }
    CryptoProvider::secureZero(
        &preflight_context, sizeof(preflight_context));
    if (status == Role1MigrationContinuationStatus::Ok) {
        status = reloadAuthority();
    }
    if (status == Role1MigrationContinuationStatus::Ok &&
        static_cast<uint8_t>(authority_record_.phase) >=
            static_cast<uint8_t>(MigrationPhase::RescueVerified)) {
        irreversible_ = true;
        status = verifyCompletedMigrationState();
        finishAttempt(Role1NormalWriterDisposition::KeepFrozen);
        if (status == Role1MigrationContinuationStatus::Ok) {
            terminal_ = true;
            return Role1MigrationContinuationStatus::AlreadyComplete;
        }
        return status;
    }
    OtaJournalStatus journal_status = OtaJournalStatus::InvalidArgument;
    if (status == Role1MigrationContinuationStatus::Ok) {
        journal_status = ota_journal_.load(ota_blobs_, ota_record_);
        if (journal_status == OtaJournalStatus::RepairRequired) {
            journal_status = ota_journal_.repairRedundancy(
                ota_blobs_, ota_record_);
            if (journal_status == OtaJournalStatus::Ok) {
                journal_status = ota_journal_.load(
                    ota_blobs_, ota_record_);
            }
        }
        if (journal_status != OtaJournalStatus::Ok) {
            status = mapJournalStatus(journal_status);
        }
    }

    OtaBootObservation observation = {};
    OtaImageContract running_image = {};
    if (status == Role1MigrationContinuationStatus::Ok &&
        (!platform_.revalidateFrozenAuthority(operation_id_) ||
         !platform_.observeFrozenCompatibility(
             state_, legacy_store_, legacy_blobs_, scratch_lease_,
             ota_record_, observation, running_image))) {
        status = Role1MigrationContinuationStatus::AuthenticationRejected;
    }
    if (status == Role1MigrationContinuationStatus::Ok) {
        status = buildPlan(
            signed_manifest, running_image, observation, output);
    }
    if (status == Role1MigrationContinuationStatus::Ok) {
        VerifiedOtaManifestEvidence verified_manifest;
        const OtaStatus verified = makeVerifiedOtaManifestV2Evidence(
            output.signed_manifest, output.verification_context,
            verified_manifest);
        if (verified != OtaStatus::Ok) {
            status = verified == OtaStatus::ResourceLimit
                ? Role1MigrationContinuationStatus::ResourceLimit
                : Role1MigrationContinuationStatus::ManifestRejected;
        }
    }
    CryptoProvider::secureZero(&observation, sizeof(observation));
    CryptoProvider::secureZero(&running_image, sizeof(running_image));
    // No attacker-selected durable transition is reachable before the
    // reusable signed artifact has passed the board-local preflight above.
    if (status == Role1MigrationContinuationStatus::Ok &&
        !platform_.revalidateFrozenAuthority(operation_id_)) {
        status = Role1MigrationContinuationStatus::AuthenticationRejected;
    }
    if (status == Role1MigrationContinuationStatus::Ok) {
        status = loadAndRepairLifecycle();
    }
    if (status == Role1MigrationContinuationStatus::Ok) {
        status = synchronizeShadow(frozen_source_, legacy_length);
    }
    if (status == Role1MigrationContinuationStatus::Ok) {
        irreversible_ = true;
        status = reloadFrozenRootExact();
    }
    lifecycle_.clearTransientBindings();
    if (status != Role1MigrationContinuationStatus::Ok) {
        CryptoProvider::secureZero(&output, sizeof(output));
        finishAttempt(irreversible_
            ? Role1NormalWriterDisposition::KeepFrozen
            : Role1NormalWriterDisposition::ReopenAllowed);
    }
    return status;
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::runOwnerPublication(
    ProductionRole1MigrationPlanOwner &owner,
    bool installed_rescue_required
) {
    Role1MigrationContinuationStatus status = reloadFrozenRootExact();
    if (status != Role1MigrationContinuationStatus::Ok) return status;
    status = reloadAuthority();
    if (status != Role1MigrationContinuationStatus::Ok) return status;
    if (authority_record_.phase != MigrationPhase::ShadowValidated) {
        return static_cast<uint8_t>(authority_record_.phase) >=
                static_cast<uint8_t>(MigrationPhase::RescueVerified)
            ? Role1MigrationContinuationStatus::AlreadyComplete
            : Role1MigrationContinuationStatus::InvalidState;
    }
    V5LoadedCapsuleEvidence capsule_evidence;
    status = loadReferencedCapsuleEvidence(capsule_evidence);
    if (status != Role1MigrationContinuationStatus::Ok) return status;

    OtaJournalStatus journal_status = ota_journal_.load(
        ota_blobs_, ota_record_);
    if (journal_status == OtaJournalStatus::RepairRequired) {
        journal_status = ota_journal_.repairRedundancy(
            ota_blobs_, ota_record_);
        if (journal_status == OtaJournalStatus::Ok) {
            journal_status = ota_journal_.load(ota_blobs_, ota_record_);
        }
    }
    if (journal_status != OtaJournalStatus::Ok) {
        return mapJournalStatus(journal_status);
    }

    // Call-scoped working set instead of locals. Three resident OTA records
    // put this reachable frame over the production frame bound; the guard
    // scrubs them on entry and on every exit path.
    ScopedPublicationWorkingSet publication_working(*this);
    OtaTerminalReceipt &receipt = publication_receipt_;
    OtaBootObservation &observation = publication_observation_;
    OtaImageContract &running_image = publication_running_image_;
    VerifiedOtaTerminalReceipt verified;
    OtaTerminalReceipt *receipt_ptr = nullptr;
    VerifiedOtaTerminalReceipt *proof_ptr = nullptr;
    if (!installed_rescue_required &&
        ota_record_.phase == OtaJournalPhase::Confirmed) {
        if (observation_sequence_ == UINT64_MAX ||
            !platform_.observeFrozenCompatibility(
                state_, legacy_store_, legacy_blobs_, scratch_lease_,
                ota_record_, observation, running_image) ||
            !observationMatchesFrozenState(
                observation, state_, frozen_source_) ||
            !makeOtaTerminalReceipt(ota_record_, observation, receipt)) {
            CryptoProvider::secureZero(&observation, sizeof(observation));
            CryptoProvider::secureZero(&running_image,
                                       sizeof(running_image));
            return Role1MigrationContinuationStatus::FrozenRootMismatch;
        }
        ++observation_sequence_;
        const OtaJournalStatus proof_status =
            ota_journal_.makeVerifiedTerminalReceipt(
                ota_blobs_, ota_record_, observation,
                observation_sequence_, verified);
        CryptoProvider::secureZero(&observation, sizeof(observation));
        CryptoProvider::secureZero(&running_image, sizeof(running_image));
        if (proof_status != OtaJournalStatus::Ok) {
            return mapJournalStatus(proof_status);
        }
        receipt_ptr = &receipt;
        proof_ptr = &verified;
    } else if (!installed_rescue_required &&
               ota_record_.phase != OtaJournalPhase::None &&
               ota_record_.phase != OtaJournalPhase::ImageVerified &&
               ota_record_.phase !=
                   OtaJournalPhase::RescueValidationTargetWriteIntent) {
        return Role1MigrationContinuationStatus::InvalidState;
    } else if (installed_rescue_required &&
               (ota_record_.phase != OtaJournalPhase::ImageVerified ||
                !owner.hasVerifiedInstalledRescue())) {
        return Role1MigrationContinuationStatus::InvalidState;
    }
    if (!platform_.revalidateFrozenAuthority(operation_id_)) {
        return Role1MigrationContinuationStatus::AuthenticationRejected;
    }

    irreversible_ = true;
    const TrustedRole1MigrationPlanStatus owner_status =
        owner.beginOrResumeRescueValidation(
            checkpoint_, checkpoint_blobs_, authority_, authority_blobs_,
            authority_journal_, authority_record_, authority_metadata_,
            ota_journal_, ota_blobs_, ota_record_, receipt_ptr, proof_ptr,
            &capsule_evidence, scratch_lease_.data(),
            scratch_lease_.capacity());
    CryptoProvider::secureZero(&receipt, sizeof(receipt));
    if (!installed_rescue_required && owner_status ==
            TrustedRole1MigrationPlanStatus::NeedsInstalledRescueEvidence) {
        return Role1MigrationContinuationStatus::Ok;
    }
    return mapOwnerStatus(owner_status);
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::
prepareRescueInstallPublication(
    const core::RequestId &operation_id,
    ProductionRole1MigrationPlanOwner &owner
) {
    if (!operationMatches(operation_id) || prepared_ || terminal_ ||
        !platform_.revalidateFrozenAuthority(operation_id)) {
        return !operationMatches(operation_id)
            ? Role1MigrationContinuationStatus::AuthenticationRejected
            : Role1MigrationContinuationStatus::InvalidState;
    }
    const Role1MigrationContinuationStatus status =
        runOwnerPublication(owner, false);
    if (status == Role1MigrationContinuationStatus::AlreadyComplete) {
        finishAttempt(Role1NormalWriterDisposition::KeepFrozen);
        terminal_ = true;
        return status;
    }
    // runOwnerPublication() updated this exact in-memory record and minted the
    // one-shot phase-12 target permit from the same journal observation.  A
    // load here would deliberately revoke that volatile permit and advance
    // the observation serial.  The permit envelope check below already
    // re-reads the selected physical journal slot and fails closed on drift.
    const bool prepared_exact =
        status == Role1MigrationContinuationStatus::Ok &&
        ota_record_.phase ==
            OtaJournalPhase::RescueValidationTargetWriteIntent &&
        owner.rescueArtifactTargetWriteIntentReady() &&
        checkpointState(checkpoint_, checkpoint_blobs_,
                        Role1CompatibilityCheckpointState::Present);
    if (prepared_exact) {
        prepared_ = true;
        return Role1MigrationContinuationStatus::Ok;
    }
    return status == Role1MigrationContinuationStatus::AlreadyComplete
        ? status : Role1MigrationContinuationStatus::PersistenceFailure;
}

Role1MigrationContinuationStatus
ProductionRole1MigrationLocalContinuation::publishVerifiedRescueInstall(
    const core::RequestId &operation_id,
    ProductionRole1MigrationPlanOwner &owner
) {
    if (!operationMatches(operation_id) || !prepared_ || terminal_ ||
        !platform_.revalidateFrozenAuthority(operation_id)) {
        return !operationMatches(operation_id)
            ? Role1MigrationContinuationStatus::AuthenticationRejected
            : Role1MigrationContinuationStatus::InvalidState;
    }
    const Role1MigrationContinuationStatus status =
        runOwnerPublication(owner, true);
    OtaJournalStatus journal_status = ota_journal_.load(
        ota_blobs_, ota_record_);
    const bool exact =
        (status == Role1MigrationContinuationStatus::Ok ||
         status == Role1MigrationContinuationStatus::AlreadyComplete) &&
        journal_status == OtaJournalStatus::Ok &&
        ota_record_.phase == OtaJournalPhase::ImageVerified &&
        checkpointState(checkpoint_, checkpoint_blobs_,
                        Role1CompatibilityCheckpointState::Consumed) &&
        !owner.hasVerifiedInstalledRescue();
    if (!exact) {
        return status == Role1MigrationContinuationStatus::Ok ||
                status == Role1MigrationContinuationStatus::AlreadyComplete
            ? Role1MigrationContinuationStatus::PersistenceFailure : status;
    }
    finishAttempt(Role1NormalWriterDisposition::KeepFrozen);
    terminal_ = true;
    return Role1MigrationContinuationStatus::Ok;
}

void ProductionRole1MigrationLocalContinuation::abortRole1Migration(
    const core::RequestId &operation_id
) {
    if (!operationMatches(operation_id)) return;
    finishAttempt(irreversible_
        ? Role1NormalWriterDisposition::KeepFrozen
        : Role1NormalWriterDisposition::ReopenAllowed);
}

void ProductionRole1MigrationLocalContinuation::finishAttempt(
    Role1NormalWriterDisposition disposition
) {
    if (!active_) return;
    const core::RequestId operation = operation_id_;
    lifecycle_.clearTransientBindings();
    clearPersistentState(state_);
    CryptoProvider::secureZero(&frozen_source_, sizeof(frozen_source_));
    CryptoProvider::secureZero(&authority_record_,
                               sizeof(authority_record_));
    CryptoProvider::secureZero(&authority_metadata_,
                               sizeof(authority_metadata_));
    CryptoProvider::secureZero(&capsule_metadata_,
                               sizeof(capsule_metadata_));
    CryptoProvider::secureZero(&ota_record_, sizeof(ota_record_));
    scratch_lease_.release();
    active_ = false;
    prepared_ = false;
    platform_.endAuthenticatedFreeze(operation, disposition);
    CryptoProvider::secureZero(&operation_id_, sizeof(operation_id_));
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_MIGRATION_CONTINUATION_STANDALONE)
bool ProductionRole1MigrationLocalContinuation::
scratchLeaseHeldForTesting() const {
    return scratch_lease_.valid();
}

bool ProductionRole1MigrationLocalContinuation::irreversibleForTesting()
    const {
    return irreversible_;
}
#endif

#if defined(ARDUINO_ARCH_ESP32)

EspRole1MigrationContinuationPlatformOps::
EspRole1MigrationContinuationPlatformOps(
    EspRole1MigrationLiveController &controller
) : controller_(controller), boot_session_nonce_(
        (static_cast<uint64_t>(esp_random()) << 32U) |
        static_cast<uint64_t>(esp_random())), active_operation_id_{},
    active_(false) {
    if (boot_session_nonce_ == 0) boot_session_nonce_ = 1;
}

bool EspRole1MigrationContinuationPlatformOps::beginAuthenticatedFreeze(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &operation_id
) {
    if (active_ || !controller_.revalidateAndFreeze(binding, operation_id)) {
        return false;
    }
    active_operation_id_ = operation_id;
    active_ = true;
    return true;
}

bool EspRole1MigrationContinuationPlatformOps::revalidateFrozenAuthority(
    const core::RequestId &operation_id
) {
    return active_ && requestIdEqual(active_operation_id_, operation_id) &&
        controller_.revalidateFrozen(operation_id);
}

bool EspRole1MigrationContinuationPlatformOps::observeFrozenCompatibility(
    PersistentState &state,
    AtomicPersistentStore &legacy_store,
    StateBlobStore &legacy_blobs,
    AtomicPersistentStore::ScratchLease &scratch_lease,
    const OtaJournalRecord &journal,
    OtaBootObservation &observation,
    OtaImageContract &running_image
) {
    CryptoProvider::secureZero(&observation, sizeof(observation));
    CryptoProvider::secureZero(&running_image, sizeof(running_image));
    EspOtaCoordinatorPlatform ota;
    OtaLocalHealth fresh_health = OtaLocalHealth::Pending;
    if (!active_ ||
        !controller_.observeFrozenLocalHealth(
            active_operation_id_, fresh_health) ||
        fresh_health != OtaLocalHealth::Passed) {
        return false;
    }
    if (!ota.begin(state, legacy_store, legacy_blobs, scratch_lease)) {
        return false;
    }
    struct ScopedEnd final {
        EspOtaCoordinatorPlatform &platform;
        ~ScopedEnd() { platform.endScratchSession(); }
    } end{ota};
    if (!ota.buildObservation(
            journal, OtaJournalQuality::Clean, fresh_health,
            observation)) {
        return false;
    }
    observation.current_boot_session_nonce = boot_session_nonce_;
    const OtaObservedImage &image = observation.running_image;
    if (image.evidence_status != OtaImageEvidenceStatus::Verified) {
        return false;
    }
    memcpy(running_image.product_id, image.capability.product_id,
           sizeof(running_image.product_id));
    running_image.role = image.capability.role;
    running_image.reader_abi = image.capability.reader_abi;
    running_image.writer_schema = image.capability.writer_schema;
    running_image.readable_schema_mask =
        image.capability.readable_schema_mask;
    running_image.journal_abi = image.capability.journal_abi;
    running_image.authority_abi = image.capability.authority_abi;
    running_image.feature_mask = image.capability.feature_mask;
    running_image.partition = image.partition;
    running_image.image_size = image.image_size;
    running_image.verified_image_length =
        image.capability.verified_image_length;
    running_image.software_version = image.software_version;
    running_image.secure_version = image.secure_version;
    memcpy(running_image.image_digest, image.image_digest,
           sizeof(running_image.image_digest));
    return true;
}

void EspRole1MigrationContinuationPlatformOps::endAuthenticatedFreeze(
    const core::RequestId &operation_id,
    Role1NormalWriterDisposition disposition
) {
    controller_.releaseFrozen(operation_id, disposition);
    active_ = false;
    CryptoProvider::secureZero(
        &active_operation_id_, sizeof(active_operation_id_));
}

#endif

} // namespace production
} // namespace rangelink
