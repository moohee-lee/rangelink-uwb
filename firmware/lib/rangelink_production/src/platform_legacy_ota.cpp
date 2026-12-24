#include "rangelink_production/platform_legacy_ota.h"

#if defined(ARDUINO_ARCH_ESP32)

#include <esp_efuse.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/private_working_frame.h"

namespace rangelink {
namespace production {
namespace {

class ScopedWorkspaceWipe {
public:
    ScopedWorkspaceWipe(uint8_t *workspace, size_t capacity)
        : workspace_(workspace), length_(workspace == nullptr ? 0U
              : (capacity < kPersistentImageMaximumBytes
                    ? capacity : kPersistentImageMaximumBytes)) {}
    ~ScopedWorkspaceWipe() {
        if (workspace_ != nullptr && length_ != 0) {
            CryptoProvider::secureZero(workspace_, length_);
        }
    }
private:
    uint8_t *workspace_;
    size_t length_;
};

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    return CryptoProvider::constantTimeEqual(left, right, length);
}

bool bridgeIdentityEqual(
    const LegacyOtaBridgeIdentity &left,
    const LegacyOtaBridgeIdentity &right
) {
    return left.schema_version == right.schema_version &&
        left.receipt_generation == right.receipt_generation &&
        bytesEqual(left.receipt_digest, right.receipt_digest,
                   sizeof(left.receipt_digest));
}

bool authorityRecordEqual(
    const MigrationAuthorityRecord &left,
    const MigrationAuthorityRecord &right
) {
    uint8_t image[kMigrationAuthorityRecordBytes] = {};
    uint8_t left_digest[32] = {};
    uint8_t right_digest[32] = {};
    size_t left_length = 0;
    size_t right_length = 0;
    bool encoded = encodeMigrationAuthority(
            left, image, sizeof(image), left_length) ==
            MigrationAuthorityStatus::Ok &&
        left_length == kMigrationAuthorityRecordBytes;
    if (encoded) {
        const ByteSpan span = {image, left_length};
        encoded = CryptoProvider::sha256(&span, 1, left_digest) ==
            CryptoStatus::Ok;
    }
    CryptoProvider::secureZero(image, sizeof(image));
    if (encoded) {
        encoded = encodeMigrationAuthority(
                right, image, sizeof(image), right_length) ==
                MigrationAuthorityStatus::Ok &&
            right_length == left_length;
    }
    if (encoded) {
        const ByteSpan span = {image, right_length};
        encoded = CryptoProvider::sha256(&span, 1, right_digest) ==
            CryptoStatus::Ok;
    }
    const bool equal = encoded && bytesEqual(
        left_digest, right_digest, sizeof(left_digest));
    CryptoProvider::secureZero(image, sizeof(image));
    CryptoProvider::secureZero(left_digest, sizeof(left_digest));
    CryptoProvider::secureZero(right_digest, sizeof(right_digest));
    return equal;
}

struct LegacyFinalizeWorkingFrame final {
    MigrationBootstrapIdentity bootstrap;
    MigrationAuthorityRecord expected_root;
    MigrationPristineCompatibilityBootstrapPermit permit;
};

struct LegacyAuthorizeWorkingFrame final {
    VerifiedLegacyOtaBridgeAction verified_action;
    LegacyOtaBridgeDecision decision;
};

struct LegacyRecoverWorkingFrame final {
    LegacyOtaBridgeDecision selected;
    MigrationPristineCompatibilityBootstrapPermit permit;
};

static_assert(sizeof(LegacyAuthorizeWorkingFrame) <= 512,
              "legacy authorization frame exceeds private bank");
static_assert(sizeof(LegacyRecoverWorkingFrame) <= 2048,
              "legacy recovery frame exceeds private bank");

bool migrationSourceEqual(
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

bool migrationImageEqual(
    const MigrationRescueIdentity &left,
    const MigrationRescueIdentity &right
) {
    return left.partition_type == right.partition_type &&
        left.partition_subtype == right.partition_subtype &&
        left.reader_abi == right.reader_abi &&
        left.partition_address == right.partition_address &&
        left.partition_size == right.partition_size &&
        left.image_length == right.image_length &&
        left.secure_version == right.secure_version &&
        left.software_version == right.software_version &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256));
}

bool migrationOtaEqual(
    const MigrationOtaJournalIdentity &left,
    const MigrationOtaJournalIdentity &right
) {
    return left.generation == right.generation && left.phase == right.phase &&
        bytesEqual(left.transaction_digest, right.transaction_digest,
                   sizeof(left.transaction_digest));
}

bool bootstrapIdentityEqual(
    const MigrationBootstrapIdentity &left,
    const MigrationBootstrapIdentity &right
) {
    return left.proof_kind == right.proof_kind &&
        left.board_epoch == right.board_epoch &&
        bytesEqual(left.board_id, right.board_id, sizeof(left.board_id)) &&
        migrationSourceEqual(left.legacy_source, right.legacy_source) &&
        migrationImageEqual(left.compatibility_image,
                            right.compatibility_image) &&
        migrationImageEqual(left.failed_compatibility_image,
                            right.failed_compatibility_image) &&
        migrationOtaEqual(left.compatibility_ota,
                          right.compatibility_ota) &&
        left.secure_floor.source_image_secure_version ==
            right.secure_floor.source_image_secure_version &&
        left.secure_floor.observed_hardware_secure_floor ==
            right.secure_floor.observed_hardware_secure_floor;
}

bool migrationImageFromContract(
    const OtaImageContract &image,
    MigrationRescueIdentity &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!isCanonicalOtaPartition(image.partition) || image.image_size == 0 ||
        image.image_size != image.verified_image_length ||
        image.secure_version == 0 || image.software_version == 0) {
        return false;
    }
    output.partition_type = kMigrationAppPartitionType;
    output.partition_subtype = image.partition.slot == OtaImageSlot::Ota0
        ? kMigrationOta0PartitionSubtype : kMigrationOta1PartitionSubtype;
    output.reader_abi = image.reader_abi;
    output.partition_address = image.partition.address;
    output.partition_size = image.partition.size;
    output.image_length = image.image_size;
    output.secure_version = image.secure_version;
    output.software_version = image.software_version;
    memcpy(output.image_sha256, image.image_digest,
           sizeof(output.image_sha256));
    return true;
}

bool buildCompatibilityBootstrap(
    const LegacyOtaBridgeIdentity &identity,
    const PersistentState &state,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationBootstrapIdentity &bootstrap,
    MigrationAuthorityRecord &root
) {
    CryptoProvider::secureZero(&bootstrap, sizeof(bootstrap));
    CryptoProvider::secureZero(&root, sizeof(root));
    if (workspace == nullptr ||
        workspace_capacity < kPersistentImageMaximumBytes ||
        state.storage_generation != identity.target_state_generation ||
        state.board_epoch != identity.board_epoch ||
        !state.provisioning.board_identity_provisioned ||
        memcmp(state.provisioning.board_id.bytes, identity.board_id,
               sizeof(identity.board_id)) != 0 ||
        state.provisioning.ota_pending_confirmation ||
        state.provisioning.installed_software_version !=
            identity.target_image.software_version ||
        state.provisioning.minimum_secure_version !=
            identity.target_image.secure_version) {
        return false;
    }
    size_t encoded_length = 0;
    if (encodePersistentState(
            state, workspace, workspace_capacity, encoded_length) !=
            StateCodecStatus::Ok ||
        encoded_length != kLegacyPersistentV4EncodedBytes) {
        return false;
    }
    const ByteSpan state_image = {workspace, encoded_length};
    uint8_t state_digest[32] = {};
    const bool state_exact = CryptoProvider::sha256(
            &state_image, 1, state_digest) == CryptoStatus::Ok &&
        bytesEqual(state_digest, identity.target_state_digest,
                   sizeof(state_digest));
    CryptoProvider::secureZero(state_digest, sizeof(state_digest));
    if (!state_exact) return false;

    bootstrap.proof_kind =
        MigrationBootstrapProofKind::LegacyConfirmedCompatibilityBridge;
    bootstrap.board_epoch = identity.board_epoch;
    memcpy(bootstrap.board_id, identity.board_id,
           sizeof(bootstrap.board_id));
    bootstrap.legacy_source.schema = kPersistentSchemaVersionV4;
    bootstrap.legacy_source.storage_generation =
        identity.target_state_generation;
    bootstrap.legacy_source.board_epoch = identity.board_epoch;
    bootstrap.legacy_source.encoded_length =
        static_cast<uint32_t>(encoded_length);
    memcpy(bootstrap.legacy_source.image_sha256,
           identity.target_state_digest,
           sizeof(bootstrap.legacy_source.image_sha256));
    if (!migrationImageFromContract(
            identity.target_image, bootstrap.compatibility_image)) {
        CryptoProvider::secureZero(&bootstrap, sizeof(bootstrap));
        return false;
    }
    bootstrap.compatibility_ota.generation = identity.receipt_generation;
    bootstrap.compatibility_ota.phase =
        MigrationBoundOtaPhase::CompatibilityBridgeConfirmed;
    memcpy(bootstrap.compatibility_ota.transaction_digest,
           identity.receipt_digest,
           sizeof(bootstrap.compatibility_ota.transaction_digest));
    bootstrap.secure_floor.source_image_secure_version =
        identity.target_image.secure_version;
    bootstrap.secure_floor.observed_hardware_secure_floor =
        identity.observed_hardware_secure_floor;

    root.record_generation = 1;
    root.phase = MigrationPhase::Legacy;
    root.required_reader_abi = 0;
    root.feature_mask = kV5Phase2FeatureMask;
    root.board_epoch = bootstrap.board_epoch;
    memcpy(root.board_id, bootstrap.board_id, sizeof(root.board_id));
    root.source = bootstrap.legacy_source;
    root.ota_journal = bootstrap.compatibility_ota;
    root.primary_image = bootstrap.compatibility_image;
    root.primary_ota = bootstrap.compatibility_ota;
    root.secure_floor = bootstrap.secure_floor;
    return true;
}

bool buildRollbackBootstrap(
    const LegacyOtaBridgeIdentity &identity,
    const PersistentState &state,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationBootstrapIdentity &bootstrap,
    MigrationAuthorityRecord &root
) {
    CryptoProvider::secureZero(&bootstrap, sizeof(bootstrap));
    CryptoProvider::secureZero(&root, sizeof(root));
    if (workspace == nullptr ||
        workspace_capacity < kPersistentImageMaximumBytes ||
        state.storage_generation != identity.rollback_state_generation ||
        state.board_epoch != identity.board_epoch ||
        !state.provisioning.board_identity_provisioned ||
        memcmp(state.provisioning.board_id.bytes, identity.board_id,
               sizeof(identity.board_id)) != 0 ||
        state.provisioning.ota_pending_confirmation ||
        state.provisioning.installed_software_version !=
            identity.source_image.software_version ||
        state.provisioning.minimum_secure_version !=
            identity.source_image.secure_version) {
        return false;
    }
    size_t encoded_length = 0;
    if (encodePersistentState(
            state, workspace, workspace_capacity, encoded_length) !=
            StateCodecStatus::Ok ||
        encoded_length != kLegacyPersistentV4EncodedBytes) {
        return false;
    }
    const ByteSpan state_image = {workspace, encoded_length};
    uint8_t state_digest[32] = {};
    const bool state_exact = CryptoProvider::sha256(
            &state_image, 1, state_digest) == CryptoStatus::Ok &&
        bytesEqual(state_digest, identity.rollback_state_digest,
                   sizeof(state_digest));
    CryptoProvider::secureZero(state_digest, sizeof(state_digest));
    if (!state_exact) return false;

    bootstrap.proof_kind =
        MigrationBootstrapProofKind::LegacyRollbackCompatibilityBridge;
    bootstrap.board_epoch = identity.board_epoch;
    memcpy(bootstrap.board_id, identity.board_id,
           sizeof(bootstrap.board_id));
    bootstrap.legacy_source.schema = kPersistentSchemaVersionV4;
    bootstrap.legacy_source.storage_generation =
        identity.rollback_state_generation;
    bootstrap.legacy_source.board_epoch = identity.board_epoch;
    bootstrap.legacy_source.encoded_length =
        static_cast<uint32_t>(encoded_length);
    memcpy(bootstrap.legacy_source.image_sha256,
           identity.rollback_state_digest,
           sizeof(bootstrap.legacy_source.image_sha256));
    if (!migrationImageFromContract(
            identity.source_image, bootstrap.compatibility_image) ||
        !migrationImageFromContract(
            identity.target_image,
            bootstrap.failed_compatibility_image)) {
        CryptoProvider::secureZero(&bootstrap, sizeof(bootstrap));
        return false;
    }
    bootstrap.compatibility_ota.generation = identity.receipt_generation;
    bootstrap.compatibility_ota.phase = MigrationBoundOtaPhase::
        CompatibilityRollbackBridgeCompleted;
    memcpy(bootstrap.compatibility_ota.transaction_digest,
           identity.receipt_digest,
           sizeof(bootstrap.compatibility_ota.transaction_digest));
    bootstrap.secure_floor.source_image_secure_version =
        identity.source_image.secure_version;
    bootstrap.secure_floor.observed_hardware_secure_floor =
        identity.observed_hardware_secure_floor;

    root.record_generation = 1;
    root.phase = MigrationPhase::Legacy;
    root.required_reader_abi = 0;
    root.feature_mask = kV5Phase2FeatureMask;
    root.board_epoch = bootstrap.board_epoch;
    memcpy(root.board_id, bootstrap.board_id, sizeof(root.board_id));
    root.source = bootstrap.legacy_source;
    root.ota_journal = bootstrap.compatibility_ota;
    root.primary_image = bootstrap.compatibility_image;
    root.rescue = bootstrap.failed_compatibility_image;
    root.primary_ota = bootstrap.compatibility_ota;
    root.secure_floor = bootstrap.secure_floor;
    return true;
}

bool partitionMatches(
    const esp_partition_t *partition,
    const OtaPartitionIdentity &expected
) {
    if (partition == nullptr || partition->type != ESP_PARTITION_TYPE_APP ||
        partition->address != expected.address ||
        partition->size != expected.size) {
        return false;
    }
    const esp_partition_subtype_t subtype = expected.slot == OtaImageSlot::Ota0
        ? ESP_PARTITION_SUBTYPE_APP_OTA_0 : ESP_PARTITION_SUBTYPE_APP_OTA_1;
    return partition->subtype == subtype;
}

} // namespace

EspLegacyOtaBridgePlatform::EspLegacyOtaBridgePlatform()
    : state_(nullptr), state_store_(nullptr), state_blobs_(nullptr),
      bridge_blobs_(nullptr), authority_blobs_(nullptr),
      authority_journal_(nullptr), lifecycle_blobs_(nullptr),
      scratch_lease_(nullptr),
      fresh_journal_(nullptr), fresh_observation_(nullptr),
      boot_session_nonce_(0), fresh_observation_sequence_(0), bridge_store_{},
      action_issuer_{}, authority_store_{}, lifecycle_{}, authority_record_{},
      authority_metadata_{}, callback_evidence_(nullptr),
      callback_action_(LegacyOtaBridgeAction::Quarantine),
      callback_purpose_(MigrationPristineMutationPurpose::Normal),
      callback_bootstrap_{}, callback_authority_{},
      callback_context_active_(false), callback_bootstrap_active_(false),
      private_working_storage_{}, private_working_in_use_(false),
      private_authorize_storage_{}, private_authorize_in_use_(false),
      ready_(false) {
    scrubAtomicPrivateWorkingStorage(
        private_working_storage_, private_working_in_use_);
    scrubAtomicPrivateWorkingStorage(
        private_authorize_storage_, private_authorize_in_use_);
}

bool EspLegacyOtaBridgePlatform::begin(
    PersistentState &state,
    AtomicPersistentStore &state_store,
    StateBlobStore &state_blobs,
    LegacyOtaBridgeStageBlobStore &bridge_blobs,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationLifecycleBlobStore &lifecycle_blobs,
    AtomicPersistentStore::ScratchLease &scratch_lease
) {
    state_ = &state;
    state_store_ = &state_store;
    state_blobs_ = &state_blobs;
    bridge_blobs_ = &bridge_blobs;
    authority_blobs_ = &authority_blobs;
    authority_journal_ = &authority_journal;
    lifecycle_blobs_ = &lifecycle_blobs;
    scratch_lease_ = &scratch_lease;
    fresh_journal_ = nullptr;
    fresh_observation_ = nullptr;
    boot_session_nonce_ = 0;
    fresh_observation_sequence_ = 0;
    clearPristineCallbackContext();
    const MigrationLifecycleStatus lifecycle_status =
        state.provisioning.board_identity_provisioned
        ? lifecycle_.load(
            lifecycle_blobs, state.provisioning.board_id.bytes)
        : MigrationLifecycleStatus::InvalidArgument;
    bool lifecycle_ready = lifecycle_status == MigrationLifecycleStatus::Ok ||
        lifecycle_status == MigrationLifecycleStatus::Empty ||
        lifecycle_status == MigrationLifecycleStatus::PristineRepairRequired ||
        lifecycle_status == MigrationLifecycleStatus::ForbiddenRepairRequired;
    if (lifecycle_status == MigrationLifecycleStatus::Degraded) {
        lifecycle_ready = lifecycle_.repairRedundancy(lifecycle_blobs) ==
            MigrationLifecycleStatus::Ok;
    }
    ready_ = lifecycle_ready && state_store.loaded() &&
        !state_store.quarantined() &&
        scratch_lease.valid() && scratch_lease.data() != nullptr &&
        scratch_lease.capacity() >= kPersistentImageMaximumBytes;
    if (!ready_) endScratchSession();
    return ready_;
}

bool EspLegacyOtaBridgePlatform::beginBootSession(
    uint64_t nonzero_boot_session_nonce
) {
    if (!ready_ || nonzero_boot_session_nonce == 0 ||
        boot_session_nonce_ != 0 ||
        !action_issuer_.beginBootSession(nonzero_boot_session_nonce)) {
        ready_ = false;
        return false;
    }
    boot_session_nonce_ = nonzero_boot_session_nonce;
    return true;
}

void EspLegacyOtaBridgePlatform::endScratchSession() {
    state_ = nullptr;
    state_store_ = nullptr;
    state_blobs_ = nullptr;
    bridge_blobs_ = nullptr;
    authority_blobs_ = nullptr;
    authority_journal_ = nullptr;
    lifecycle_blobs_ = nullptr;
    lifecycle_.clearTransientBindings();
    scratch_lease_ = nullptr;
    fresh_journal_ = nullptr;
    fresh_observation_ = nullptr;
    boot_session_nonce_ = 0;
    fresh_observation_sequence_ = 0;
    clearPristineCallbackContext();
    ready_ = false;
}

LegacyOtaBridgeStoreStatus EspLegacyOtaBridgePlatform::loadDurableStage(
    LegacyOtaBridgeDurableStageObservation &observation
) {
    if (!ready_ || bridge_blobs_ == nullptr || scratch_lease_ == nullptr ||
        !scratch_lease_->valid()) {
        observation = {};
        observation.status = LegacyOtaBridgeDurableStageStatus::ReadFailure;
        return LegacyOtaBridgeStoreStatus::NotLoaded;
    }
    return bridge_store_.load(
        *bridge_blobs_, scratch_lease_->data(), scratch_lease_->capacity(),
        observation);
}

LegacyOtaBridgeStoreStatus
EspLegacyOtaBridgePlatform::repairDurableStage() {
    if (!ready_ || bridge_blobs_ == nullptr || scratch_lease_ == nullptr ||
        !scratch_lease_->valid()) {
        return LegacyOtaBridgeStoreStatus::NotLoaded;
    }
    return bridge_store_.repairRedundancy(
        *bridge_blobs_, scratch_lease_->data(), scratch_lease_->capacity());
}

void EspLegacyOtaBridgePlatform::bindFreshObservation(
    uint64_t observation_sequence,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    fresh_observation_sequence_ = observation_sequence;
    fresh_journal_ = &journal;
    fresh_observation_ = &observation;
}

void EspLegacyOtaBridgePlatform::clearPristineCallbackContext() {
    callback_evidence_ = nullptr;
    callback_action_ = LegacyOtaBridgeAction::Quarantine;
    callback_purpose_ = MigrationPristineMutationPurpose::Normal;
    CryptoProvider::secureZero(&callback_bootstrap_,
                               sizeof(callback_bootstrap_));
    CryptoProvider::secureZero(&callback_authority_,
                               sizeof(callback_authority_));
    callback_context_active_ = false;
    callback_bootstrap_active_ = false;
}

bool EspLegacyOtaBridgePlatform::loadAuthorityForPristineAction() {
    if (!ready_ || authority_blobs_ == nullptr ||
        authority_journal_ == nullptr || scratch_lease_ == nullptr ||
        !scratch_lease_->valid()) {
        return false;
    }
    CryptoProvider::secureZero(&authority_record_,
                               sizeof(authority_record_));
    CryptoProvider::secureZero(&authority_metadata_,
                               sizeof(authority_metadata_));
    const MigrationAuthorityStatus status = authority_store_.load(
        *authority_blobs_, *authority_journal_, scratch_lease_->data(),
        scratch_lease_->capacity(), authority_record_, authority_metadata_);
    return status == MigrationAuthorityStatus::Empty ||
        status == MigrationAuthorityStatus::Ok;
}

bool EspLegacyOtaBridgePlatform::authorizePristineAction(
    LegacyOtaBridgeAction expected,
    const VerifiedLegacyOtaBridgeEvidence *evidence,
    MigrationPristineMutationPurpose purpose,
    MigrationPristineCompatibilityBootstrapPermit &permit
) {
    ScopedAtomicPrivateWorkingFrame<LegacyAuthorizeWorkingFrame, 512>
        private_frame(
            private_authorize_storage_, private_authorize_in_use_);
    if (!private_frame.valid()) return false;
    LegacyAuthorizeWorkingFrame &frame = private_frame.get();
    clearPristineCallbackContext();
    if (!ready_ || fresh_journal_ == nullptr || fresh_observation_ == nullptr ||
        boot_session_nonce_ == 0 || fresh_observation_sequence_ == 0 ||
        fresh_observation_->current_boot_session_nonce !=
            boot_session_nonce_) {
        return false;
    }
    VerifiedLegacyOtaBridgeAction &verified_action = frame.verified_action;
    LegacyOtaBridgeDecision &decision = frame.decision;
    const LegacyOtaBridgeDurableStageObservation &durable =
        bridge_store_.observation();
    if (!action_issuer_.issue(
            fresh_observation_sequence_, *fresh_journal_,
            *fresh_observation_, evidence, durable, verified_action,
            decision) || decision.action != expected ||
        !loadAuthorityForPristineAction()) {
        return false;
    }
    const MigrationPristineMutationPurpose observed_purpose =
        durable.status != LegacyOtaBridgeDurableStageStatus::FirstWriteTorn
        ? MigrationPristineMutationPurpose::Normal
        : expected == LegacyOtaBridgeAction::StageCompatibilityBootstrap
            ? MigrationPristineMutationPurpose::
                RecoverFirstCompatibilityWrite
            : expected == LegacyOtaBridgeAction::StageRollback
                ? MigrationPristineMutationPurpose::
                    RecoverFirstRollbackWrite
                : MigrationPristineMutationPurpose::Normal;
    if (observed_purpose != purpose) return false;

    callback_evidence_ = evidence;
    callback_action_ = expected;
    callback_purpose_ = purpose;
    callback_context_active_ = true;
    const MigrationAuthorityStatus issued =
        authority_store_.issuePristineCompatibilityBootstrapPermit(
            *this, verified_action, expected, purpose,
            scratch_lease_->data(), scratch_lease_->capacity(), permit);
    if (issued != MigrationAuthorityStatus::Ok) {
        clearPristineCallbackContext();
        return false;
    }
    return true;
}

bool EspLegacyOtaBridgePlatform::recoverTornFirstWrite(
    uint64_t observation_sequence,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    const VerifiedLegacyOtaBridgeEvidence &evidence,
    const LegacyOtaBridgeDurableStageObservation &durable_stage
) {
    ScopedAtomicPrivateWorkingFrame<LegacyRecoverWorkingFrame, 2048>
        private_frame(private_working_storage_, private_working_in_use_);
    if (!private_frame.valid()) return false;
    LegacyRecoverWorkingFrame &frame = private_frame.get();
    if (!evidence.valid() ||
        durable_stage.status !=
            LegacyOtaBridgeDurableStageStatus::FirstWriteTorn ||
        durable_stage.torn_slot > 1 ||
        durable_stage.store_observation_serial == 0 ||
        bridge_store_.observation().status != durable_stage.status ||
        bridge_store_.observation().torn_slot != durable_stage.torn_slot ||
        bridge_store_.observation().store_observation_serial !=
            durable_stage.store_observation_serial) {
        return false;
    }
    bindFreshObservation(observation_sequence, journal, observation);
    LegacyOtaBridgeDecision &selected = frame.selected;
    selected = reconcileLegacyOtaBridge(
        journal, observation, &evidence,
        LegacyOtaBridgeDurableStageObservation{
            LegacyOtaBridgeDurableStageStatus::Absent, {}, 0, 0xff});
    if (selected.action !=
            LegacyOtaBridgeAction::StageCompatibilityBootstrap &&
        selected.action != LegacyOtaBridgeAction::StageRollback) {
        return false;
    }
    const MigrationPristineMutationPurpose purpose =
        selected.action ==
                LegacyOtaBridgeAction::StageCompatibilityBootstrap
            ? MigrationPristineMutationPurpose::
                RecoverFirstCompatibilityWrite
            : MigrationPristineMutationPurpose::RecoverFirstRollbackWrite;
    const LegacyOtaBridgeDurableStageStatus recovered_status =
        selected.action ==
                LegacyOtaBridgeAction::StageCompatibilityBootstrap
            ? LegacyOtaBridgeDurableStageStatus::StagedExact
            : LegacyOtaBridgeDurableStageStatus::RollbackStagedExact;
    MigrationPristineCompatibilityBootstrapPermit &permit = frame.permit;
    if (!authorizePristineAction(
            selected.action, &evidence, purpose, permit)) {
        return false;
    }
    const bool consumed =
        authority_store_.consumePristineCompatibilityBootstrapPermitBinding(
            permit, selected.action, purpose, evidence.identity(),
            boot_session_nonce_, observation_sequence, recovered_status,
            durable_stage.torn_slot,
            durable_stage.store_observation_serial,
            scratch_lease_->data(), scratch_lease_->capacity());
    clearPristineCallbackContext();
    const LegacyOtaBridgeDurableStageObservation &recovered =
        bridge_store_.observation();
    return consumed && bridge_store_.loaded() && !bridge_store_.degraded() &&
        !bridge_store_.quarantined() && recovered.status == recovered_status &&
        bridgeIdentityEqual(recovered.identity, evidence.identity()) &&
        recovered.torn_slot == 0xff;
}

bool EspLegacyOtaBridgePlatform::
consumePristineCompatibilityMutationAdmission(
    const LegacyOtaBridgeIdentity &identity,
    LegacyOtaBridgeAction action,
    MigrationPristineMutationPurpose purpose,
    LegacyOtaBridgeDurableStageStatus first_write_status,
    uint8_t torn_slot,
    uint64_t store_observation_serial,
    uint64_t boot_session_nonce,
    uint64_t observation_sequence,
    uint64_t bridge_action_issuer_serial,
    uint64_t authority_observation_serial,
    const MigrationLifecycleRootIdentity *existing_root
) {
    const bool common = ready_ && callback_context_active_ &&
        callback_evidence_ != nullptr && callback_evidence_->valid() &&
        bridgeIdentityEqual(identity, callback_evidence_->identity()) &&
        action == callback_action_ && purpose == callback_purpose_ &&
        boot_session_nonce != 0 && boot_session_nonce == boot_session_nonce_ &&
        observation_sequence != 0 &&
        observation_sequence == fresh_observation_sequence_ &&
        bridge_action_issuer_serial != 0 && authority_observation_serial != 0;
    if (!common) return false;

    if (lifecycle_blobs_ == nullptr ||
        lifecycle_.stagePristineCompatibilityBootstrap(
            *lifecycle_blobs_, identity, action) !=
            MigrationLifecycleStatus::Ok) {
        return false;
    }

    const bool recovery = purpose == MigrationPristineMutationPurpose::
            RecoverFirstCompatibilityWrite ||
        purpose == MigrationPristineMutationPurpose::
            RecoverFirstRollbackWrite;
    if (!recovery) {
        return first_write_status ==
                LegacyOtaBridgeDurableStageStatus::Absent &&
            torn_slot == 0xff && store_observation_serial == 0 &&
            (existing_root == nullptr ||
             (action == LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap ||
              action == LegacyOtaBridgeAction::FinalizeRolledBackBootstrap));
    }
    const LegacyOtaBridgeDurableStageObservation before =
        bridge_store_.observation();
    const LegacyOtaBridgeDurableStageStatus expected_status =
        purpose == MigrationPristineMutationPurpose::
                RecoverFirstCompatibilityWrite
            ? LegacyOtaBridgeDurableStageStatus::StagedExact
            : LegacyOtaBridgeDurableStageStatus::RollbackStagedExact;
    if (existing_root != nullptr || first_write_status != expected_status ||
        before.status != LegacyOtaBridgeDurableStageStatus::FirstWriteTorn ||
        before.torn_slot != torn_slot ||
        before.store_observation_serial != store_observation_serial ||
        torn_slot > 1 || store_observation_serial == 0 ||
        (purpose == MigrationPristineMutationPurpose::
                RecoverFirstCompatibilityWrite &&
         action != LegacyOtaBridgeAction::StageCompatibilityBootstrap) ||
        (purpose == MigrationPristineMutationPurpose::
                RecoverFirstRollbackWrite &&
         action != LegacyOtaBridgeAction::StageRollback)) {
        return false;
    }
    const LegacyOtaBridgeStoreStatus repaired =
        bridge_store_.recoverFirstWriteAuthorized(
            *bridge_blobs_, expected_status, *callback_evidence_,
            scratch_lease_->data(), scratch_lease_->capacity());
    const LegacyOtaBridgeDurableStageObservation &after =
        bridge_store_.observation();
    return repaired == LegacyOtaBridgeStoreStatus::Ok &&
        bridge_store_.loaded() && !bridge_store_.degraded() &&
        !bridge_store_.quarantined() && after.status == expected_status &&
        bridgeIdentityEqual(after.identity, identity) &&
        after.torn_slot == 0xff;
}

bool EspLegacyOtaBridgePlatform::stagePristineCompatibilityBootstrap(
    const MigrationBootstrapIdentity &expected
) {
    if (!callback_bootstrap_active_ ||
        !bootstrapIdentityEqual(expected, callback_bootstrap_) ||
        !bridge_store_.loaded() || bridge_store_.degraded() ||
        bridge_store_.quarantined()) {
        return false;
    }
    const LegacyOtaBridgeDurableStageStatus status =
        bridge_store_.observation().status;
    return expected.proof_kind == MigrationBootstrapProofKind::
                LegacyConfirmedCompatibilityBridge
        ? status == LegacyOtaBridgeDurableStageStatus::StagedExact
        : expected.proof_kind == MigrationBootstrapProofKind::
                LegacyRollbackCompatibilityBridge &&
            status == LegacyOtaBridgeDurableStageStatus::RollbackStagedExact;
}

bool EspLegacyOtaBridgePlatform::completeCompatibilityBootstrap(
    const MigrationBootstrapIdentity &expected,
    const MigrationLifecycleRootIdentity &root
) {
    if (!callback_bootstrap_active_ || bridge_blobs_ == nullptr ||
        lifecycle_blobs_ == nullptr || authority_blobs_ == nullptr ||
        authority_journal_ == nullptr ||
        scratch_lease_ == nullptr || !scratch_lease_->valid() ||
        !bootstrapIdentityEqual(expected, callback_bootstrap_) ||
        !authorityRecordEqual(root.authority, callback_authority_) ||
        !bridgeIdentityEqual(
            bridge_store_.observation().identity,
            callback_evidence_ != nullptr
                ? callback_evidence_->identity()
                : bridge_store_.observation().identity)) {
        return false;
    }
    if (!lifecycle_.bindAuthorityStorage(
            *authority_blobs_, *authority_journal_, scratch_lease_->data(),
            scratch_lease_->capacity()) ||
        lifecycle_.completeCompatibilityBootstrap(
            *lifecycle_blobs_, expected, root) !=
            MigrationLifecycleStatus::Ok) {
        return false;
    }
    const LegacyOtaBridgeIdentity &identity =
        bridge_store_.observation().identity;
    const LegacyOtaBridgeStoreStatus completed =
        expected.proof_kind == MigrationBootstrapProofKind::
                LegacyConfirmedCompatibilityBridge
            ? bridge_store_.completeCompatibility(
                *bridge_blobs_, identity, root, scratch_lease_->data(),
                scratch_lease_->capacity())
            : expected.proof_kind == MigrationBootstrapProofKind::
                    LegacyRollbackCompatibilityBridge
                ? bridge_store_.completeRollback(
                    *bridge_blobs_, identity, root,
                    scratch_lease_->data(), scratch_lease_->capacity())
                : LegacyOtaBridgeStoreStatus::IllegalTransition;
    return completed == LegacyOtaBridgeStoreStatus::Ok;
}

bool EspLegacyOtaBridgePlatform::consumeCompletedCompatibilityBootstrap(
    const MigrationBootstrapIdentity &expected,
    const MigrationLifecycleRootIdentity &root
) {
    if (!callback_bootstrap_active_ || bridge_blobs_ == nullptr ||
        authority_blobs_ == nullptr || authority_journal_ == nullptr ||
        scratch_lease_ == nullptr || !scratch_lease_->valid() ||
        !bootstrapIdentityEqual(expected, callback_bootstrap_) ||
        !authorityRecordEqual(root.authority, callback_authority_)) {
        return false;
    }
    MigrationLifecycleState lifecycle_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    if (!lifecycle_.bindAuthorityStorage(
            *authority_blobs_, *authority_journal_, scratch_lease_->data(),
            scratch_lease_->capacity()) ||
        !lifecycle_.attestMigrationLifecycle(root, lifecycle_state) ||
        lifecycle_state != MigrationLifecycleState::LegacyPermitted) {
        return false;
    }
    const LegacyOtaBridgeIdentity &identity =
        bridge_store_.observation().identity;
    const LegacyOtaBridgeStoreStatus consumed =
        expected.proof_kind == MigrationBootstrapProofKind::
                LegacyConfirmedCompatibilityBridge
            ? bridge_store_.consumeCompatibility(
                *bridge_blobs_, identity, root, scratch_lease_->data(),
                scratch_lease_->capacity())
            : expected.proof_kind == MigrationBootstrapProofKind::
                    LegacyRollbackCompatibilityBridge
                ? bridge_store_.consumeRollback(
                    *bridge_blobs_, identity, root,
                    scratch_lease_->data(), scratch_lease_->capacity())
                : LegacyOtaBridgeStoreStatus::IllegalTransition;
    return consumed == LegacyOtaBridgeStoreStatus::Ok;
}

bool EspLegacyOtaBridgePlatform::actionAuthorized(
    LegacyOtaBridgeAction expected,
    const VerifiedLegacyOtaBridgeEvidence *evidence
) const {
    return ready_ && fresh_journal_ != nullptr &&
        fresh_observation_ != nullptr && bridge_store_.loaded() &&
        !bridge_store_.degraded() && !bridge_store_.quarantined() &&
        reconcileLegacyOtaBridge(
            *fresh_journal_, *fresh_observation_, evidence,
            bridge_store_.observation()).action == expected;
}

bool EspLegacyOtaBridgePlatform::currentPlatformIdentityMatches(
    const OtaPartitionIdentity &expected,
    uint32_t expected_secure_floor
) const {
    return isCanonicalOtaPartition(expected) &&
        expected_secure_floor != 0 &&
        esp_efuse_read_secure_version() == expected_secure_floor &&
        partitionMatches(esp_ota_get_running_partition(), expected) &&
        partitionMatches(esp_ota_get_boot_partition(), expected);
}

bool EspLegacyOtaBridgePlatform::stageCompatibilityBootstrap(
    const VerifiedLegacyOtaBridgeEvidence &evidence
) {
    return evidence.valid() && actionAuthorized(
            LegacyOtaBridgeAction::StageCompatibilityBootstrap, &evidence) &&
        bridge_store_.stageCompatibility(
            *bridge_blobs_, evidence, scratch_lease_->data(),
            scratch_lease_->capacity()) == LegacyOtaBridgeStoreStatus::Ok;
}

bool EspLegacyOtaBridgePlatform::markLegacyRunningImageValid(
    const VerifiedLegacyOtaBridgeEvidence &evidence
) {
    return evidence.valid() && actionAuthorized(
            LegacyOtaBridgeAction::MarkRunningImageValid, &evidence) &&
        currentPlatformIdentityMatches(
            evidence.identity().target_image.partition,
            evidence.identity().observed_hardware_secure_floor) &&
        esp_ota_mark_app_valid_cancel_rollback() == ESP_OK;
}

bool EspLegacyOtaBridgePlatform::commitLegacyConfirmedProtectedState(
    const VerifiedLegacyOtaBridgeEvidence &evidence
) {
    if (!evidence.valid() || !actionAuthorized(
            LegacyOtaBridgeAction::CommitConfirmedProtectedState,
            &evidence) || state_ == nullptr || state_store_ == nullptr ||
        state_blobs_ == nullptr || scratch_lease_ == nullptr ||
        !currentPlatformIdentityMatches(
            evidence.identity().target_image.partition,
            evidence.identity().observed_hardware_secure_floor)) {
        return false;
    }
    const LegacyOtaBridgeIdentity &identity = evidence.identity();
    if (state_->storage_generation != identity.source_state_generation ||
        state_->provisioning.installed_software_version !=
            identity.source_image.software_version ||
        !state_->provisioning.ota_pending_confirmation) {
        return false;
    }
    const OtaStatus confirmed = confirmOtaBoot(
        *state_,
        identity.target_image.partition.slot == OtaImageSlot::Ota0
            ? OtaPartition::Ota0 : OtaPartition::Ota1,
        identity.target_image.software_version,
        identity.target_image.secure_version,
        identity.target_image.image_digest, true, true);
    if (confirmed != OtaStatus::Ok ||
        state_store_->commit(
            *state_blobs_, *state_, *scratch_lease_) !=
            StateCodecStatus::Ok) {
        (void)state_store_->load(
            *state_blobs_, *state_, *scratch_lease_);
        return false;
    }
    uint8_t digest[32] = {};
    size_t length = 0;
    const bool read = state_blobs_->readSlot(
        state_store_->activeSlot(), scratch_lease_->data(),
        scratch_lease_->capacity(), length);
    const ByteSpan image = {scratch_lease_->data(), length};
    const bool exact = read && length == kLegacyPersistentV4EncodedBytes &&
        state_->storage_generation == identity.target_state_generation &&
        CryptoProvider::sha256(&image, 1, digest) == CryptoStatus::Ok &&
        bytesEqual(digest, identity.target_state_digest, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    CryptoProvider::secureZero(
        scratch_lease_->data(), scratch_lease_->capacity());
    return exact;
}

bool EspLegacyOtaBridgePlatform::finalizeCompatibilityBootstrap(
    const LegacyOtaBridgeIdentity &identity
) {
    if (!actionAuthorized(
            LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap,
            nullptr) || state_ == nullptr || scratch_lease_ == nullptr ||
        authority_blobs_ == nullptr || authority_journal_ == nullptr ||
        !bridgeIdentityEqual(bridge_store_.observation().identity, identity)) {
        return false;
    }
    ScopedAtomicPrivateWorkingFrame<LegacyFinalizeWorkingFrame, 2048>
        private_frame(private_working_storage_, private_working_in_use_);
    if (!private_frame.valid()) return false;
    LegacyFinalizeWorkingFrame &frame = private_frame.get();
    ScopedWorkspaceWipe wipe(
        scratch_lease_->data(), scratch_lease_->capacity());
    MigrationBootstrapIdentity &bootstrap = frame.bootstrap;
    MigrationAuthorityRecord &expected_root = frame.expected_root;
    if (!buildCompatibilityBootstrap(
            identity, *state_, scratch_lease_->data(),
            scratch_lease_->capacity(), bootstrap, expected_root)) {
        return false;
    }
    MigrationPristineCompatibilityBootstrapPermit &permit = frame.permit;
    if (!authorizePristineAction(
            LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap,
            nullptr, MigrationPristineMutationPurpose::Normal, permit)) {
        return false;
    }
    callback_bootstrap_ = bootstrap;
    callback_authority_ = expected_root;
    callback_bootstrap_active_ = true;
    const MigrationAuthorityStatus bootstrapped =
        authority_store_.bootstrapLegacy(
            *authority_blobs_, *authority_journal_, expected_root,
            bootstrap, *this, permit, identity, boot_session_nonce_,
            fresh_observation_sequence_, scratch_lease_->data(),
            scratch_lease_->capacity(), authority_metadata_);
    clearPristineCallbackContext();
    return bootstrapped == MigrationAuthorityStatus::Ok;
}

bool EspLegacyOtaBridgePlatform::stageLegacyRollback(
    const VerifiedLegacyOtaBridgeEvidence &evidence
) {
    return evidence.valid() && actionAuthorized(
            LegacyOtaBridgeAction::StageRollback, &evidence) &&
        bridge_store_.stageRollback(
            *bridge_blobs_, evidence, scratch_lease_->data(),
            scratch_lease_->capacity()) == LegacyOtaBridgeStoreStatus::Ok;
}

bool EspLegacyOtaBridgePlatform::rollbackLegacyRunningImageAndReboot(
    const VerifiedLegacyOtaBridgeEvidence &evidence
) {
    if (!evidence.valid() || !actionAuthorized(
            LegacyOtaBridgeAction::RollbackRunningImage, &evidence) ||
        scratch_lease_ == nullptr ||
        !currentPlatformIdentityMatches(
            evidence.identity().target_image.partition,
            evidence.identity().observed_hardware_secure_floor)) {
        return false;
    }
    scratch_lease_->release();
    scratch_lease_ = nullptr;
    ready_ = false;
    return esp_ota_mark_app_invalid_rollback_and_reboot() == ESP_OK;
}

bool EspLegacyOtaBridgePlatform::clearRolledBackLegacyPendingState(
    const LegacyOtaBridgeIdentity &identity
) {
    if (!actionAuthorized(
            LegacyOtaBridgeAction::ClearRolledBackPendingState, nullptr) ||
        state_ == nullptr || state_store_ == nullptr ||
        state_blobs_ == nullptr || scratch_lease_ == nullptr ||
        !bridgeIdentityEqual(bridge_store_.observation().identity, identity) ||
        !currentPlatformIdentityMatches(
            identity.source_image.partition,
            identity.observed_hardware_secure_floor) ||
        state_->storage_generation != identity.source_state_generation ||
        !state_->provisioning.ota_pending_confirmation ||
        state_->provisioning.ota_pending_partition !=
            static_cast<uint8_t>(identity.target_image.partition.slot) ||
        state_->provisioning.ota_pending_software_version !=
            identity.target_image.software_version ||
        state_->provisioning.ota_pending_secure_version !=
            identity.target_image.secure_version ||
        !bytesEqual(state_->provisioning.ota_pending_image_digest,
                    identity.target_image.image_digest,
                    sizeof(identity.target_image.image_digest))) {
        return false;
    }
    state_->provisioning.ota_pending_confirmation = false;
    state_->provisioning.ota_pending_partition = 0;
    state_->provisioning.ota_pending_software_version = 0;
    state_->provisioning.ota_pending_secure_version = 0;
    CryptoProvider::secureZero(
        state_->provisioning.ota_pending_image_digest,
        sizeof(state_->provisioning.ota_pending_image_digest));
    if (state_store_->commit(
            *state_blobs_, *state_, *scratch_lease_) !=
            StateCodecStatus::Ok) {
        (void)state_store_->load(
            *state_blobs_, *state_, *scratch_lease_);
        return false;
    }
    uint8_t digest[32] = {};
    size_t length = 0;
    const bool read = state_blobs_->readSlot(
        state_store_->activeSlot(), scratch_lease_->data(),
        scratch_lease_->capacity(), length);
    const ByteSpan image = {scratch_lease_->data(), length};
    const bool exact = read && length == kLegacyPersistentV4EncodedBytes &&
        state_->storage_generation == identity.rollback_state_generation &&
        CryptoProvider::sha256(&image, 1, digest) == CryptoStatus::Ok &&
        bytesEqual(digest, identity.rollback_state_digest, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    CryptoProvider::secureZero(
        scratch_lease_->data(), scratch_lease_->capacity());
    return exact;
}

bool EspLegacyOtaBridgePlatform::finalizeRolledBackBootstrap(
    const LegacyOtaBridgeIdentity &identity
) {
    if (!actionAuthorized(
            LegacyOtaBridgeAction::FinalizeRolledBackBootstrap, nullptr) ||
        state_ == nullptr || scratch_lease_ == nullptr ||
        authority_blobs_ == nullptr || authority_journal_ == nullptr ||
        !bridgeIdentityEqual(bridge_store_.observation().identity, identity)) {
        return false;
    }
    ScopedAtomicPrivateWorkingFrame<LegacyFinalizeWorkingFrame, 2048>
        private_frame(private_working_storage_, private_working_in_use_);
    if (!private_frame.valid()) return false;
    LegacyFinalizeWorkingFrame &frame = private_frame.get();
    ScopedWorkspaceWipe wipe(
        scratch_lease_->data(), scratch_lease_->capacity());
    MigrationBootstrapIdentity &bootstrap = frame.bootstrap;
    MigrationAuthorityRecord &expected_root = frame.expected_root;
    if (!buildRollbackBootstrap(
            identity, *state_, scratch_lease_->data(),
            scratch_lease_->capacity(), bootstrap, expected_root)) {
        return false;
    }
    MigrationPristineCompatibilityBootstrapPermit &permit = frame.permit;
    if (!authorizePristineAction(
            LegacyOtaBridgeAction::FinalizeRolledBackBootstrap,
            nullptr, MigrationPristineMutationPurpose::Normal, permit)) {
        return false;
    }
    callback_bootstrap_ = bootstrap;
    callback_authority_ = expected_root;
    callback_bootstrap_active_ = true;
    const MigrationAuthorityStatus bootstrapped =
        authority_store_.bootstrapLegacy(
            *authority_blobs_, *authority_journal_, expected_root,
            bootstrap, *this, permit, identity, boot_session_nonce_,
            fresh_observation_sequence_, scratch_lease_->data(),
            scratch_lease_->capacity(), authority_metadata_);
    clearPristineCallbackContext();
    return bootstrapped == MigrationAuthorityStatus::Ok;
}

} // namespace production
} // namespace rangelink

#endif
