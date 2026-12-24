#include "rangelink_production/role1_cutover_parking_orchestrator.h"

#include <new>
#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    return left != nullptr && right != nullptr &&
        CryptoProvider::constantTimeEqual(left, right, length);
}

bool bytesZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return true;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

OtaImageSlot slotForMigrationImage(const MigrationRescueIdentity &image) {
    return image.partition_subtype == kMigrationOta0PartitionSubtype
        ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
}

bool contractMatchesMigrationImage(
    const OtaImageContract &contract,
    const MigrationRescueIdentity &image,
    OtaImageRole role
) {
    return contract.role == role &&
        contract.partition.slot == slotForMigrationImage(image) &&
        contract.partition.address == image.partition_address &&
        contract.partition.size == image.partition_size &&
        contract.image_size == image.image_length &&
        contract.verified_image_length == image.image_length &&
        contract.software_version == image.software_version &&
        contract.secure_version == image.secure_version &&
        contract.reader_abi == image.reader_abi &&
        bytesEqual(contract.product_id, kRangeLinkOtaProductId,
                   sizeof(contract.product_id)) &&
        bytesEqual(contract.image_digest, image.image_sha256,
                   sizeof(contract.image_digest));
}

bool requestCampaignExact(
    const Role1CutoverParkingAuthenticatedRequest &request,
    const Role1MigrationTransportRecord &transport,
    const MigrationAuthorityRecord &authority
) {
    // `campaign.signed_manifest_digest` authenticates the already-consumed
    // Role-2 RescueMigrator transport campaign.  The request manifest is a
    // distinct Role-3 V5Operational authorization and is verified below by
    // the fresh protected-key evidence source, then bound to the staged
    // operational intent.  Comparing those two cross-domain digests would
    // reject every legitimate production cutover (or encourage a caller to
    // reuse a manifest under the wrong semantic role).
    return
        transport.stage == Role1MigrationTransportStage::Consumed &&
        transport.attempt_state ==
            Role1MigrationTransportAttemptState::Completed &&
        transport.transport_progress ==
            Role1MigrationTransportProgress::TerminalDelivered &&
        transport.exact_write_kind ==
            Role1MigrationExactWriteKind::Terminal &&
        transport.exact_write_state ==
            Role1MigrationExactWriteState::Completed &&
        transport.journal_generation != 0 &&
        core::fixedBytesEqual(
            request.campaign_operation_id,
            transport.campaign.root_campaign_operation_id) &&
        transport.campaign.board_epoch == authority.board_epoch &&
        bytesEqual(transport.campaign.board_id.bytes, authority.board_id,
                   sizeof(authority.board_id)) &&
        transport.parked_terminal_generation ==
            authority.ota_journal.generation &&
        bytesEqual(transport.parked_terminal_digest,
                   authority.ota_journal.transaction_digest,
                   sizeof(transport.parked_terminal_digest));
}

// The two encoded images are caller-owned scratch rather than locals: as locals
// they made this helper a 1,568-byte reachable frame. The comparison itself is
// unchanged, and both buffers are still zeroized before returning.
bool transportRecordsEqual(
    const Role1MigrationTransportRecord &left,
    const Role1MigrationTransportRecord &right,
    uint8_t left_image[kRole1MigrationTransportJournalEncodedBytes],
    uint8_t right_image[kRole1MigrationTransportJournalEncodedBytes]
) {
    const bool encoded = encodeRole1MigrationTransportRecord(
            left, left_image) == Role1MigrationTransportStatus::Ok &&
        encodeRole1MigrationTransportRecord(
            right, right_image) == Role1MigrationTransportStatus::Ok;
    const bool equal = encoded && bytesEqual(
        left_image, right_image, kRole1MigrationTransportJournalEncodedBytes);
    CryptoProvider::secureZero(
        left_image, kRole1MigrationTransportJournalEncodedBytes);
    CryptoProvider::secureZero(
        right_image, kRole1MigrationTransportJournalEncodedBytes);
    return equal;
}

bool metadataMatchesAuthority(
    const MigrationAuthorityMetadata &metadata,
    const MigrationAuthorityRecord &authority,
    uint64_t expected_generation,
    const uint8_t expected_image[kV5DigestBytes]
) {
    return metadata.slot <= 1U &&
        metadata.phase == authority.phase &&
        metadata.record_generation == authority.record_generation &&
        authority.record_generation == expected_generation &&
        bytesEqual(metadata.image_sha256, expected_image,
                   kV5DigestBytes);
}

OtaImageContract contractForAuthorityImage(
    const MigrationRescueIdentity &image,
    OtaImageRole role
) {
    OtaImageContract contract = {};
    memcpy(contract.product_id, kRangeLinkOtaProductId,
           sizeof(contract.product_id));
    contract.role = role;
    contract.reader_abi = image.reader_abi;
    contract.writer_schema = role == OtaImageRole::V5Operational
        ? kOtaV5StateSchemaVersion : kPersistentSchemaVersionV4;
    contract.readable_schema_mask = role == OtaImageRole::V5Operational
        ? otaReadableSchemaBit(kPersistentSchemaVersionV4) |
              otaReadableSchemaBit(kOtaV5StateSchemaVersion)
        : otaReadableSchemaBit(kPersistentSchemaVersionV3) |
              otaReadableSchemaBit(kPersistentSchemaVersionV4) |
              otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    contract.journal_abi = kRangeLinkOtaJournalAbi;
    contract.authority_abi = kRangeLinkMigrationAuthorityAbi;
    contract.partition.slot = slotForMigrationImage(image);
    contract.partition.address = image.partition_address;
    contract.partition.size = image.partition_size;
    contract.image_size = image.image_length;
    contract.verified_image_length = image.image_length;
    contract.software_version = image.software_version;
    contract.secure_version = image.secure_version;
    memcpy(contract.image_digest, image.image_sha256,
           sizeof(contract.image_digest));
    return contract;
}

bool operationalTargetEqual(
    const MigrationOperationalTargetIdentity &left,
    const MigrationOperationalTargetIdentity &right
) {
    return bytesEqual(left.product_id, right.product_id,
                      sizeof(left.product_id)) &&
        left.role == right.role && left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.partition_type == right.partition_type &&
        left.partition_subtype == right.partition_subtype &&
        left.partition_address == right.partition_address &&
        left.partition_size == right.partition_size &&
        left.image_length == right.image_length &&
        left.verified_image_length == right.verified_image_length &&
        left.secure_version == right.secure_version &&
        left.software_version == right.software_version &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256)) &&
        bytesEqual(left.verified_manifest_sha256,
                   right.verified_manifest_sha256,
                   sizeof(left.verified_manifest_sha256)) &&
        bytesEqual(left.manifest_tbs_sha256,
                   right.manifest_tbs_sha256,
                   sizeof(left.manifest_tbs_sha256)) &&
        bytesEqual(left.ota_transaction_digest,
                   right.ota_transaction_digest,
                   sizeof(left.ota_transaction_digest));
}

bool buildVerifiedOperationalTarget(
    const MigrationAuthorityRecord &authority,
    const MigrationOperationalIntentRecord *existing_intent,
    const OtaManifestV2 &signed_manifest,
    const OtaV2VerificationContext &trusted_context,
    const OtaReceiptLink &verified_maintenance_predecessor,
    OtaTransactionContractInput &input,
    uint8_t authorization[kV5DigestBytes],
    bool &initial_arm
) {
    CryptoProvider::secureZero(&input, sizeof(input));
    CryptoProvider::secureZero(authorization, kV5DigestBytes);
    initial_arm = authority.phase == MigrationPhase::RescueVerified;
    if ((!initial_arm && authority.phase != MigrationPhase::CutoverArmed) ||
        signed_manifest.image_role !=
            OtaImageRole::V5Operational ||
        !signed_manifest.production_profile ||
        !bytesEqual(trusted_context.base.board_id.bytes,
                    authority.board_id, sizeof(authority.board_id)) ||
        !bytesEqual(trusted_context.base.product_id.bytes,
                    kRangeLinkOtaProductId,
                    sizeof(trusted_context.base.product_id.bytes))) {
        return false;
    }

    VerifiedOtaManifestEvidence evidence;
    OtaImageContract manifest_target = {};
    if (makeVerifiedOtaManifestV2Evidence(
            signed_manifest, trusted_context, evidence) != OtaStatus::Ok ||
        makeOtaImageContract(
            signed_manifest, manifest_target) !=
            OtaTransactionContractStatus::Ok ||
        manifest_target.partition.slot !=
            slotForMigrationImage(authority.primary_image) ||
        manifest_target.partition.address !=
            authority.primary_image.partition_address ||
        manifest_target.partition.size !=
            authority.primary_image.partition_size ||
        manifest_target.secure_version != authority.rescue.secure_version) {
        CryptoProvider::secureZero(&manifest_target,
                                   sizeof(manifest_target));
        return false;
    }

    uint8_t transaction_digest[kV5DigestBytes] = {};
    if (initial_arm) {
        if (existing_intent != nullptr ||
            authority.ota_journal.generation > UINT64_MAX - 2U ||
            verified_maintenance_predecessor.journal_generation !=
                authority.ota_journal.generation + 2U ||
            verified_maintenance_predecessor.phase !=
                OtaJournalPhase::RescueMaintenance ||
            verified_maintenance_predecessor.transaction_kind !=
                OtaTransactionKind::EnterParkedRescueForMaintenance ||
            bytesZero(
                verified_maintenance_predecessor.transaction_digest,
                sizeof(verified_maintenance_predecessor.
                           transaction_digest))) {
            CryptoProvider::secureZero(&manifest_target,
                                       sizeof(manifest_target));
            return false;
        }
        input.kind = OtaTransactionKind::RescueToOperational;
        memcpy(input.board_id, authority.board_id,
               sizeof(input.board_id));
        input.verified_manifest = evidence;
        input.source = contractForAuthorityImage(
            authority.rescue, OtaImageRole::V5RescueMigrator);
        input.target = manifest_target;
        input.source_minimum_secure_version =
            authority.secure_floor.source_image_secure_version;
        input.persistent_state_generation =
            authority.source.storage_generation;
        input.persistent_state_installed_software_version =
            authority.primary_image.software_version;
        memcpy(input.persistent_state_digest,
               authority.source.image_sha256,
               sizeof(input.persistent_state_digest));
        memcpy(input.target_persistent_state_digest,
               authority.source.image_sha256,
               sizeof(input.target_persistent_state_digest));
        input.predecessor_receipt = verified_maintenance_predecessor;
        VerifiedOtaTransaction verified;
        if (!contractMatchesMigrationImage(
                input.source, authority.rescue,
                OtaImageRole::V5RescueMigrator) ||
            makeVerifiedSignedV2OtaTransaction(
                signed_manifest, input, verified) !=
                OtaTransactionContractStatus::Ok ||
            !verified.valid() ||
            calculateOtaTransactionDigest(
                input, transaction_digest) !=
                OtaTransactionContractStatus::Ok) {
            CryptoProvider::secureZero(&input, sizeof(input));
            CryptoProvider::secureZero(&manifest_target,
                                       sizeof(manifest_target));
            CryptoProvider::secureZero(transaction_digest,
                                       sizeof(transaction_digest));
            return false;
        }
    } else {
        if (existing_intent == nullptr ||
            existing_intent->generation == 0 ||
            existing_intent->board_epoch != authority.board_epoch ||
            !bytesEqual(existing_intent->board_id, authority.board_id,
                        sizeof(authority.board_id)) ||
            existing_intent->maintenance_intent_generation !=
                authority.maintenance_intent.generation ||
            !bytesEqual(existing_intent->maintenance_intent_digest,
                        authority.maintenance_intent.transaction_digest,
                        sizeof(authority.maintenance_intent.
                                   transaction_digest))) {
            CryptoProvider::secureZero(&manifest_target,
                                       sizeof(manifest_target));
            return false;
        }
        memcpy(transaction_digest,
               existing_intent->target.ota_transaction_digest,
               sizeof(transaction_digest));
    }

    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    uint8_t tbs_digest[kV5DigestBytes] = {};
    const bool tbs_ok = encodeOtaManifestV2Tbs(
            signed_manifest, tbs) == OtaStatus::Ok;
    const ByteSpan span = {tbs, sizeof(tbs)};
    const bool tbs_hashed = tbs_ok &&
        CryptoProvider::sha256(&span, 1, tbs_digest) == CryptoStatus::Ok;
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    if (!tbs_hashed) {
        CryptoProvider::secureZero(&manifest_target,
                                   sizeof(manifest_target));
        CryptoProvider::secureZero(transaction_digest,
                                   sizeof(transaction_digest));
        CryptoProvider::secureZero(tbs_digest, sizeof(tbs_digest));
        return false;
    }

    MigrationOperationalTargetIdentity target = {};
    memcpy(target.product_id, manifest_target.product_id,
           sizeof(target.product_id));
    target.role = manifest_target.role;
    target.reader_abi = manifest_target.reader_abi;
    target.writer_schema = manifest_target.writer_schema;
    target.readable_schema_mask = manifest_target.readable_schema_mask;
    target.journal_abi = manifest_target.journal_abi;
    target.authority_abi = manifest_target.authority_abi;
    target.feature_mask = manifest_target.feature_mask;
    target.partition_type = kMigrationAppPartitionType;
    target.partition_subtype = manifest_target.partition.slot ==
            OtaImageSlot::Ota0
        ? kMigrationOta0PartitionSubtype
        : kMigrationOta1PartitionSubtype;
    target.partition_address = manifest_target.partition.address;
    target.partition_size = manifest_target.partition.size;
    target.image_length = manifest_target.image_size;
    target.verified_image_length = manifest_target.verified_image_length;
    target.secure_version = manifest_target.secure_version;
    target.software_version = manifest_target.software_version;
    memcpy(target.image_sha256, manifest_target.image_digest,
           sizeof(target.image_sha256));
    memcpy(target.verified_manifest_sha256, evidence.digest(),
           sizeof(target.verified_manifest_sha256));
    memcpy(target.manifest_tbs_sha256, tbs_digest,
           sizeof(target.manifest_tbs_sha256));
    memcpy(target.ota_transaction_digest, transaction_digest,
           sizeof(target.ota_transaction_digest));
    uint8_t ota_key_digest[kV5DigestBytes] = {};
    const ByteSpan key_span = {
        trusted_context.base.ota_public_key,
        sizeof(trusted_context.base.ota_public_key)};
    const bool key_hashed = CryptoProvider::sha256(
            &key_span, 1, ota_key_digest) == CryptoStatus::Ok;
    const bool existing_exact = key_hashed &&
        (initial_arm || (existing_intent != nullptr &&
         operationalTargetEqual(target, existing_intent->target) &&
         bytesEqual(
             ota_key_digest, existing_intent->ota_public_key_sha256,
             sizeof(ota_key_digest))));
    const bool authorized = existing_exact &&
        calculateMigrationOperationalTargetAuthorization(
            target, authorization) == MigrationAuthorityStatus::Ok &&
        (initial_arm || bytesEqual(
            authorization, authority.maintenance_intent.transaction_digest,
            kV5DigestBytes));
    CryptoProvider::secureZero(&target, sizeof(target));
    CryptoProvider::secureZero(&manifest_target, sizeof(manifest_target));
    CryptoProvider::secureZero(transaction_digest,
                               sizeof(transaction_digest));
    CryptoProvider::secureZero(tbs_digest, sizeof(tbs_digest));
    CryptoProvider::secureZero(ota_key_digest, sizeof(ota_key_digest));
    if (!authorized) {
        CryptoProvider::secureZero(&input, sizeof(input));
        CryptoProvider::secureZero(authorization, kV5DigestBytes);
    }
    return authorized;
}

bool parkingJournalMatchesAuthority(
    const OtaJournalRecord &journal,
    const MigrationAuthorityRecord &authority,
    OtaJournalPhase expected_phase
) {
    const uint64_t generation_delta =
        expected_phase == OtaJournalPhase::ImageVerified ? 2U : 3U;
    return validateOtaJournalRecord(journal) == OtaJournalStatus::Ok &&
        (expected_phase == OtaJournalPhase::ImageVerified ||
         expected_phase == OtaJournalPhase::BootSelected) &&
        journal.phase == expected_phase &&
        journal.transaction.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance &&
        authority.ota_journal.generation <=
            UINT64_MAX - generation_delta &&
        journal.generation == authority.ota_journal.generation +
            generation_delta &&
        bytesEqual(journal.transaction.board_id, authority.board_id,
                   sizeof(authority.board_id)) &&
        journal.transaction.predecessor_receipt.journal_generation ==
            authority.ota_journal.generation &&
        journal.transaction.predecessor_receipt.phase ==
            OtaJournalPhase::RescueParked &&
        journal.transaction.predecessor_receipt.transaction_kind ==
            OtaTransactionKind::RescueValidation &&
        bytesEqual(journal.transaction.predecessor_receipt.
                       transaction_digest,
                   authority.ota_journal.transaction_digest,
                   sizeof(authority.ota_journal.transaction_digest)) &&
        journal.transaction.source_partition.address ==
            authority.primary_image.partition_address &&
        journal.transaction.source_partition.size ==
            authority.primary_image.partition_size &&
        journal.transaction.source_image_size ==
            authority.primary_image.image_length &&
        bytesEqual(journal.transaction.source_image_digest,
                   authority.primary_image.image_sha256,
                   sizeof(authority.primary_image.image_sha256)) &&
        journal.transaction.target_partition.address ==
            authority.rescue.partition_address &&
        journal.transaction.target_partition.size ==
            authority.rescue.partition_size &&
        journal.transaction.target_image_size ==
            authority.rescue.image_length &&
        bytesEqual(journal.transaction.target_image_digest,
                   authority.rescue.image_sha256,
                   sizeof(authority.rescue.image_sha256));
}

Role1CutoverParkingStatus mapPlan(TrustedRole1MigrationPlanStatus status) {
    switch (status) {
        case TrustedRole1MigrationPlanStatus::Ok:
            return Role1CutoverParkingStatus::AuthorityPeersArmed;
        case TrustedRole1MigrationPlanStatus::AlreadyComplete:
            return Role1CutoverParkingStatus::RecoveryRequired;
        case TrustedRole1MigrationPlanStatus::PeerReplicationRequired:
            return Role1CutoverParkingStatus::PeerReplicationRequired;
        case TrustedRole1MigrationPlanStatus::IntentFailure:
            return Role1CutoverParkingStatus::IntentFailure;
        case TrustedRole1MigrationPlanStatus::LifecycleFailure:
            return Role1CutoverParkingStatus::LifecycleFailure;
        case TrustedRole1MigrationPlanStatus::Quarantined:
            return Role1CutoverParkingStatus::Quarantined;
        case TrustedRole1MigrationPlanStatus::RecoveryRequired:
            return Role1CutoverParkingStatus::RecoveryRequired;
        case TrustedRole1MigrationPlanStatus::EvidenceFailure:
        case TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof:
            return Role1CutoverParkingStatus::EvidenceFailure;
        case TrustedRole1MigrationPlanStatus::InvalidArgument:
        case TrustedRole1MigrationPlanStatus::InvalidState:
            return Role1CutoverParkingStatus::RequestRejected;
        default:
            return Role1CutoverParkingStatus::AuthorityFailure;
    }
}

Role1CutoverParkingStatus mapEvidence(
    Role1CutoverParkingEvidenceStatus status
) {
    switch (status) {
        case Role1CutoverParkingEvidenceStatus::Ok:
            return Role1CutoverParkingStatus::EvidenceFailure;
        case Role1CutoverParkingEvidenceStatus::Unavailable:
            return Role1CutoverParkingStatus::NeedsFreshEvidence;
        case Role1CutoverParkingEvidenceStatus::Quarantined:
            return Role1CutoverParkingStatus::Quarantined;
        case Role1CutoverParkingEvidenceStatus::InvalidState:
        case Role1CutoverParkingEvidenceStatus::StorageFailure:
            return Role1CutoverParkingStatus::EvidenceFailure;
    }
    return Role1CutoverParkingStatus::EvidenceFailure;
}

class ScopedActive final {
public:
    explicit ScopedActive(bool &active) : active_(active), entered_(!active) {
        if (entered_) active_ = true;
    }
    ~ScopedActive() {
        if (entered_) active_ = false;
    }
    bool entered() const { return entered_; }

private:
    bool &active_;
    bool entered_;
};

template <typename T>
void reconstructOpaque(T &value) {
    value.~T();
    new (&value) T();
}

} // namespace

Role1CutoverParkingWorkspace::Role1CutoverParkingWorkspace()
    : active_(false), transport_decision_{},
      reloaded_transport_decision_{}, verified_transport_{},
      reloaded_transport_{}, transport_compare_left_{},
      transport_compare_right_{}, verified_maintenance_predecessor_{},
      intent_evidence_{}, verified_target_{}, trusted_context_{},
      trusted_input_{}, target_authorization_{}, runtime_{},
      lifecycle_attestation_{}, capsule_{}, continuation_{}, acceptance_{},
      transaction_{}, maintenance_permit_{}, selection_capability_{} {}

Role1CutoverParkingWorkspace::~Role1CutoverParkingWorkspace() {
    active_ = false;
    CryptoProvider::secureZero(
        &transport_decision_, sizeof(transport_decision_));
    CryptoProvider::secureZero(
        &reloaded_transport_decision_,
        sizeof(reloaded_transport_decision_));
    CryptoProvider::secureZero(
        &verified_transport_, sizeof(verified_transport_));
    CryptoProvider::secureZero(
        &reloaded_transport_, sizeof(reloaded_transport_));
    CryptoProvider::secureZero(
        transport_compare_left_, sizeof(transport_compare_left_));
    CryptoProvider::secureZero(
        transport_compare_right_, sizeof(transport_compare_right_));
    CryptoProvider::secureZero(
        &verified_maintenance_predecessor_,
        sizeof(verified_maintenance_predecessor_));
    CryptoProvider::secureZero(&trusted_context_, sizeof(trusted_context_));
    CryptoProvider::secureZero(&trusted_input_, sizeof(trusted_input_));
    CryptoProvider::secureZero(
        target_authorization_, sizeof(target_authorization_));
}

void Role1CutoverParkingWorkspace::resetValues() {
    CryptoProvider::secureZero(
        &transport_decision_, sizeof(transport_decision_));
    CryptoProvider::secureZero(
        &reloaded_transport_decision_,
        sizeof(reloaded_transport_decision_));
    CryptoProvider::secureZero(
        &verified_transport_, sizeof(verified_transport_));
    CryptoProvider::secureZero(
        &reloaded_transport_, sizeof(reloaded_transport_));
    CryptoProvider::secureZero(
        transport_compare_left_, sizeof(transport_compare_left_));
    CryptoProvider::secureZero(
        transport_compare_right_, sizeof(transport_compare_right_));
    CryptoProvider::secureZero(
        &verified_maintenance_predecessor_,
        sizeof(verified_maintenance_predecessor_));
    CryptoProvider::secureZero(&trusted_context_, sizeof(trusted_context_));
    CryptoProvider::secureZero(&trusted_input_, sizeof(trusted_input_));
    CryptoProvider::secureZero(
        target_authorization_, sizeof(target_authorization_));
    reconstructOpaque(intent_evidence_);
    reconstructOpaque(verified_target_);
    reconstructOpaque(runtime_);
    reconstructOpaque(lifecycle_attestation_);
    reconstructOpaque(capsule_);
    reconstructOpaque(continuation_);
    reconstructOpaque(acceptance_);
    reconstructOpaque(transaction_);
    reconstructOpaque(maintenance_permit_);
    reconstructOpaque(selection_capability_);
}

bool Role1CutoverParkingWorkspace::acquire() {
    if (active_) return false;
    resetValues();
    active_ = true;
    return true;
}

void Role1CutoverParkingWorkspace::release() {
    if (!active_) return;
    resetValues();
    active_ = false;
}

#if defined(RANGELINK_NATIVE_TESTING)
bool Role1CutoverParkingWorkspace::cleanForTesting() const {
    return !active_ &&
        bytesZero(reinterpret_cast<const uint8_t *>(&transport_decision_),
                  sizeof(transport_decision_)) &&
        bytesZero(
            reinterpret_cast<const uint8_t *>(
                &reloaded_transport_decision_),
            sizeof(reloaded_transport_decision_)) &&
        bytesZero(reinterpret_cast<const uint8_t *>(&verified_transport_),
                  sizeof(verified_transport_)) &&
        bytesZero(reinterpret_cast<const uint8_t *>(&reloaded_transport_),
                  sizeof(reloaded_transport_)) &&
        bytesZero(reinterpret_cast<const uint8_t *>(
                      &verified_maintenance_predecessor_),
                  sizeof(verified_maintenance_predecessor_)) &&
        bytesZero(reinterpret_cast<const uint8_t *>(&trusted_context_),
                  sizeof(trusted_context_)) &&
        bytesZero(reinterpret_cast<const uint8_t *>(&trusted_input_),
                  sizeof(trusted_input_)) &&
        bytesZero(target_authorization_, sizeof(target_authorization_)) &&
        !intent_evidence_.valid() && !verified_target_.valid() &&
        !runtime_.valid() && !lifecycle_attestation_.valid() &&
        !capsule_.valid() && !continuation_.valid() &&
        !acceptance_.valid() && !transaction_.valid() &&
        !maintenance_permit_.valid() &&
        !selection_capability_.valid();
}
#endif

class Role1CutoverParkingWorkspaceGuard final {
public:
    explicit Role1CutoverParkingWorkspaceGuard(
        Role1CutoverParkingWorkspace &working
    ) : working_(working), entered_(working_.acquire()) {}
    ~Role1CutoverParkingWorkspaceGuard() {
        if (entered_) working_.release();
    }
    bool entered() const { return entered_; }

private:
    Role1CutoverParkingWorkspace &working_;
    bool entered_;
};

VerifiedRole1OperationalTarget::VerifiedRole1OperationalTarget()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      initial_arm_(false), authority_record_generation_(0),
      authority_image_sha256_{}, context_{}, input_{},
      target_authorization_{} {}

VerifiedRole1OperationalTarget::~VerifiedRole1OperationalTarget() {
    clear();
}

bool VerifiedRole1OperationalTarget::valid() const { return valid_; }

void VerifiedRole1OperationalTarget::clear() {
    valid_ = false;
    issuer_ = nullptr;
    issuer_serial_ = 0;
    initial_arm_ = false;
    authority_record_generation_ = 0;
    CryptoProvider::secureZero(authority_image_sha256_,
                               sizeof(authority_image_sha256_));
    CryptoProvider::secureZero(&context_, sizeof(context_));
    CryptoProvider::secureZero(&input_, sizeof(input_));
    CryptoProvider::secureZero(target_authorization_,
                               sizeof(target_authorization_));
}

Role1CutoverParkingEvidenceSource::Role1CutoverParkingEvidenceSource()
    : target_serial_(0), target_outstanding_(false) {}

Role1CutoverParkingEvidenceSource::~Role1CutoverParkingEvidenceSource() {
    target_outstanding_ = false;
}

bool Role1CutoverParkingEvidenceSource::
consumeAndDiscardVerifiedOperationalTarget(
    VerifiedRole1OperationalTarget &target,
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &metadata
) {
    OtaV2VerificationContext context = {};
    OtaTransactionContractInput input = {};
    uint8_t authorization[kV5DigestBytes] = {};
    bool initial_arm = false;
    const bool consumed = consumeVerifiedOperationalTarget(
        target, authority, metadata, context, input, authorization,
        initial_arm);
    CryptoProvider::secureZero(&context, sizeof(context));
    CryptoProvider::secureZero(&input, sizeof(input));
    CryptoProvider::secureZero(authorization, sizeof(authorization));
    return consumed && initial_arm;
}

bool Role1CutoverParkingEvidenceSource::verifyAndSealOperationalTarget(
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &metadata,
    const MigrationOperationalIntentRecord *existing_intent,
    const OtaManifestV2 &signed_manifest,
    const OtaV2VerificationContext &trusted_context,
    const OtaReceiptLink &verified_maintenance_predecessor,
    VerifiedRole1OperationalTarget &target
) {
    target_outstanding_ = false;
    target.clear();
    // Built straight into the target's resident contract input. A second
    // resident OtaTransactionContractInput on the stack put this reachable
    // frame over the production frame bound, and the copy at the end was the
    // only reason a local existed. Every failure path clears the target again,
    // so a partially built input is never observable.
    uint8_t authorization[kV5DigestBytes] = {};
    bool initial_arm = false;
    const bool metadata_exact = metadata.slot <= 1U &&
        metadata.phase == authority.phase &&
        metadata.record_generation == authority.record_generation &&
        !bytesZero(metadata.image_sha256,
                   sizeof(metadata.image_sha256));
    const bool verified = metadata_exact && target_serial_ != UINT64_MAX &&
        buildVerifiedOperationalTarget(
            authority, existing_intent, signed_manifest, trusted_context,
            verified_maintenance_predecessor, target.input_, authorization,
            initial_arm);
    if (verified) {
        ++target_serial_;
        target.valid_ = true;
        target.issuer_ = this;
        target.issuer_serial_ = target_serial_;
        target.initial_arm_ = initial_arm;
        target.authority_record_generation_ = authority.record_generation;
        memcpy(target.authority_image_sha256_, metadata.image_sha256,
               sizeof(target.authority_image_sha256_));
        target.context_ = trusted_context;
        memcpy(target.target_authorization_, authorization,
               sizeof(target.target_authorization_));
        target_outstanding_ = true;
    } else {
        target.clear();
    }
    CryptoProvider::secureZero(authorization, sizeof(authorization));
    return verified;
}

bool Role1CutoverParkingEvidenceSource::
consumeVerifiedOperationalTarget(
    VerifiedRole1OperationalTarget &target,
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &metadata,
    OtaV2VerificationContext &context,
    OtaTransactionContractInput &input,
    uint8_t authorization[kV5DigestBytes],
    bool &initial_arm
) {
    CryptoProvider::secureZero(&context, sizeof(context));
    CryptoProvider::secureZero(&input, sizeof(input));
    CryptoProvider::secureZero(authorization, kV5DigestBytes);
    initial_arm = false;
    const bool current = target_outstanding_ && target.valid_ &&
        target.issuer_ == this && target.issuer_serial_ == target_serial_;
    const bool accepted = current &&
        target.authority_record_generation_ == authority.record_generation &&
        metadataMatchesAuthority(
            metadata, authority, target.authority_record_generation_,
            target.authority_image_sha256_) &&
        target.initial_arm_ ==
            (authority.phase == MigrationPhase::RescueVerified);
    if (accepted) {
        context = target.context_;
        input = target.input_;
        memcpy(authorization, target.target_authorization_,
               kV5DigestBytes);
        initial_arm = target.initial_arm_;
    }
    target.clear();
    if (current) target_outstanding_ = false;
    return accepted;
}

Role1RescueMaintenanceBootSelectionStatus
Role1RescueMaintenanceBootSelector::consumeCapability(
    MigrationRescueMaintenanceBootSelectionCapability &capability,
    Role1RescueMaintenanceBootSelection &selection
) {
    CryptoProvider::secureZero(&selection, sizeof(selection));
    if (!capability.valid_ || capability.issuer_ == nullptr) {
        capability.clear();
        return Role1RescueMaintenanceBootSelectionStatus::InvalidCapability;
    }
    selection.authority_record_generation =
        capability.authority_record_generation_;
    memcpy(selection.authority_image_sha256,
           capability.authority_image_sha256_,
           sizeof(selection.authority_image_sha256));
    selection.board_epoch = capability.board_epoch_;
    memcpy(selection.board_id, capability.board_id_,
           sizeof(selection.board_id));
    selection.rescue_partition = capability.rescue_partition_;
    selection.rescue_image_length = capability.rescue_image_length_;
    memcpy(selection.rescue_image_sha256,
           capability.rescue_image_sha256_,
           sizeof(selection.rescue_image_sha256));
    selection.authorized_journal_phase = capability.ota_journal_phase_;
    selection.ota_journal_generation =
        capability.ota_journal_generation_;
    memcpy(selection.ota_transaction_digest,
           capability.ota_transaction_digest_,
           sizeof(selection.ota_transaction_digest));
    selection.maintenance_intent_generation =
        capability.maintenance_intent_generation_;
    memcpy(selection.maintenance_intent_digest,
           capability.maintenance_intent_digest_,
           sizeof(selection.maintenance_intent_digest));
    AtomicMigrationAuthorityStore *const issuer = capability.issuer_;
    if (!issuer->consumeRescueMaintenanceBootSelectionBinding(capability)) {
        CryptoProvider::secureZero(&selection, sizeof(selection));
        return Role1RescueMaintenanceBootSelectionStatus::EvidenceDrift;
    }
    return Role1RescueMaintenanceBootSelectionStatus::Prepared;
}

Role1RescueMaintenanceBootSelectionStatus
Role1RescueMaintenanceBootSelector::authorizeBootSelectedCommit(
    MigrationRescueMaintenanceBootSelectionCapability &capability
) {
    Role1RescueMaintenanceBootSelection selection = {};
    Role1RescueMaintenanceBootSelectionStatus status =
        consumeCapability(capability, selection);
    if (status == Role1RescueMaintenanceBootSelectionStatus::Prepared &&
        selection.authorized_journal_phase !=
            OtaJournalPhase::ImageVerified) {
        status = Role1RescueMaintenanceBootSelectionStatus::EvidenceDrift;
    }
    CryptoProvider::secureZero(&selection, sizeof(selection));
    return status;
}

Role1RescueMaintenanceBootSelectionStatus
Role1RescueMaintenanceBootSelector::select(
    MigrationRescueMaintenanceBootSelectionCapability &capability
) {
    Role1RescueMaintenanceBootSelection selection = {};
    const Role1RescueMaintenanceBootSelectionStatus consumed =
        consumeCapability(capability, selection);
    if (consumed != Role1RescueMaintenanceBootSelectionStatus::Prepared ||
        selection.authorized_journal_phase !=
            OtaJournalPhase::BootSelected) {
        CryptoProvider::secureZero(&selection, sizeof(selection));
        return consumed == Role1RescueMaintenanceBootSelectionStatus::Prepared
            ? Role1RescueMaintenanceBootSelectionStatus::EvidenceDrift
            : consumed;
    }
    const Role1RescueMaintenanceBootSelectionStatus status =
        applySelection(selection);
    CryptoProvider::secureZero(&selection, sizeof(selection));
    return status;
}

Role1CutoverParkingStatus
Role1CutoverParkingOrchestrator::preflightInitialRequest(
    const Role1CutoverParkingAuthenticatedRequest &request,
    Role1CutoverParkingEvidenceSource &evidence_source,
    Role1CutoverParkingWorkspace &working,
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    AtomicMigrationLifecycleLatch &lifecycle,
    MigrationLifecycleBlobStore &lifecycle_blobs,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    OtaJournalRecord &ota_record,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    Role1CutoverParkingWorkspaceGuard working_guard(working);
    if (!working_guard.entered() || workspace == nullptr ||
        workspace_capacity < kMigrationOperationalIntentWorkspaceBytes) {
        return Role1CutoverParkingStatus::InvalidArgument;
    }
    lifecycle.clearTransientBindings();
    const MigrationAuthorityStatus authority_status = authority.load(
        authority_blobs, authority_journal, workspace, workspace_capacity,
        authority_record, authority_metadata);
    const OtaJournalStatus ota_status = ota_journal.load(
        ota_blobs, ota_record);
    const MigrationLifecycleStatus lifecycle_status =
        authority_status == MigrationAuthorityStatus::Ok
            ? lifecycle.load(lifecycle_blobs, authority_record.board_id)
            : MigrationLifecycleStatus::InvalidArgument;
    if (authority_status == MigrationAuthorityStatus::Quarantined ||
        ota_status == OtaJournalStatus::Quarantined ||
        lifecycle_status == MigrationLifecycleStatus::Quarantined ||
        lifecycle_status == MigrationLifecycleStatus::DivergentSlots ||
        authority.quarantined() || ota_journal.quarantined() ||
        lifecycle.quarantined()) {
        return Role1CutoverParkingStatus::Quarantined;
    }
    if (authority_status != MigrationAuthorityStatus::Ok) {
        return Role1CutoverParkingStatus::AuthorityFailure;
    }
    if (ota_status != OtaJournalStatus::Ok) {
        return Role1CutoverParkingStatus::JournalFailure;
    }
    if (lifecycle_status != MigrationLifecycleStatus::Ok) {
        return Role1CutoverParkingStatus::LifecycleFailure;
    }
    if (authority_record.phase != MigrationPhase::RescueVerified ||
        lifecycle.state() != MigrationLifecycleState::LegacyPermitted ||
        ota_record.phase != OtaJournalPhase::None ||
        authority_record.ota_journal.generation == UINT64_MAX ||
        ota_record.generation !=
            authority_record.ota_journal.generation + 1U ||
        !lifecycle.bindAuthorityStorage(
            authority_blobs, authority_journal, workspace,
            workspace_capacity)) {
        lifecycle.clearTransientBindings();
        return Role1CutoverParkingStatus::RequestRejected;
    }

    const Role1CutoverParkingEvidenceStatus runtime_status =
        evidence_source.issueRuntimeAndLifecycle(
            authority, working.runtime_, working.lifecycle_attestation_);
    if (runtime_status != Role1CutoverParkingEvidenceStatus::Ok) {
        lifecycle.clearTransientBindings();
        return mapEvidence(runtime_status);
    }
    const MigrationAuthorityStatus predecessor_status = authority.
        verifyAcceptedParkedRescueOperationalPredecessor(
            working.runtime_, working.lifecycle_attestation_, ota_journal,
            ota_blobs, ota_record, workspace, workspace_capacity,
            working.verified_maintenance_predecessor_);
    lifecycle.clearTransientBindings();
    if (predecessor_status == MigrationAuthorityStatus::Quarantined) {
        return Role1CutoverParkingStatus::Quarantined;
    }
    if (predecessor_status != MigrationAuthorityStatus::Ok) {
        return Role1CutoverParkingStatus::EvidenceFailure;
    }

    const Role1CutoverParkingEvidenceStatus target_status =
        evidence_source.issueVerifiedOperationalTarget(
            authority_record, authority_metadata, nullptr,
            request.signed_operational_manifest,
            working.verified_maintenance_predecessor_,
            working.verified_target_);
    CryptoProvider::secureZero(
        &working.verified_maintenance_predecessor_,
        sizeof(working.verified_maintenance_predecessor_));
    if (target_status != Role1CutoverParkingEvidenceStatus::Ok) {
        return mapEvidence(target_status);
    }
    return evidence_source.consumeAndDiscardVerifiedOperationalTarget(
               working.verified_target_, authority_record,
               authority_metadata)
        ? Role1CutoverParkingStatus::PreflightAccepted
        : Role1CutoverParkingStatus::RequestRejected;
}

Role1CutoverParkingOrchestrator::Role1CutoverParkingOrchestrator(
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    AtomicMigrationOperationalIntentStore &intent,
    MigrationOperationalIntentBlobStore &intent_blobs,
    AtomicMigrationLifecycleLatch &lifecycle,
    MigrationLifecycleBlobStore &lifecycle_blobs,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    OtaJournalRecord &ota_record,
    AtomicRole1MigrationTransportJournal &transport,
    Role1MigrationTransportJournalBlobStore &transport_blobs,
    Role1MigrationTransportRecord &transport_record,
    Role1MigrationConsumedLiveRootVerifier &live_root_verifier
) : authority_(authority), authority_blobs_(authority_blobs),
    authority_journal_(authority_journal),
    authority_record_(authority_record),
    authority_metadata_(authority_metadata), intent_(intent),
    intent_blobs_(intent_blobs), lifecycle_(lifecycle),
    lifecycle_blobs_(lifecycle_blobs), ota_journal_(ota_journal),
    ota_blobs_(ota_blobs), ota_record_(ota_record), transport_(transport),
    transport_blobs_(transport_blobs),
    transport_record_(transport_record),
    live_root_verifier_(live_root_verifier), coordinator_(), active_(false) {}

Role1CutoverParkingOrchestrator::~Role1CutoverParkingOrchestrator() {
    lifecycle_.clearTransientBindings();
}

Role1CutoverParkingStatus Role1CutoverParkingOrchestrator::advance(
    const Role1CutoverParkingAuthenticatedRequest &request,
    Role1CutoverParkingEvidenceSource &evidence_source,
    Role1RescueMaintenanceBootSelector &selector,
    Role1CutoverParkingWorkspace &working,
    const uint8_t *cutover_legacy_image,
    size_t cutover_legacy_length,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedActive call(active_);
    Role1CutoverParkingWorkspaceGuard working_guard(working);
    if (!call.entered() || !working_guard.entered() ||
        workspace == nullptr ||
        workspace_capacity < kMigrationOperationalIntentWorkspaceBytes ||
        cutover_legacy_image == nullptr || cutover_legacy_length == 0) {
        return Role1CutoverParkingStatus::InvalidArgument;
    }
    lifecycle_.clearTransientBindings();
    const Role1MigrationTransportStatus transport_status = transport_.load(
        transport_blobs_, transport_record_, working.transport_decision_);
    if (transport_status == Role1MigrationTransportStatus::Quarantined ||
        transport_status ==
            Role1MigrationTransportStatus::DivergentSlots ||
        transport_status ==
            Role1MigrationTransportStatus::GenerationGap ||
        transport_.quarantined()) {
        return Role1CutoverParkingStatus::Quarantined;
    }
    if (transport_status != Role1MigrationTransportStatus::Ok) {
        return Role1CutoverParkingStatus::TransportFailure;
    }
    if (transport_record_.stage !=
            Role1MigrationTransportStage::Consumed ||
        working.transport_decision_.mode !=
            Role1MigrationTransportBootMode::StickyPostMerge) {
        return Role1CutoverParkingStatus::CampaignMismatch;
    }
    const MigrationAuthorityStatus authority_status = authority_.load(
        authority_blobs_, authority_journal_, workspace, workspace_capacity,
        authority_record_, authority_metadata_);
    if (authority_status == MigrationAuthorityStatus::Quarantined) {
        return Role1CutoverParkingStatus::Quarantined;
    }
    if (authority_status != MigrationAuthorityStatus::Ok) {
        return authority_status == MigrationAuthorityStatus::RecoveryPending
            ? Role1CutoverParkingStatus::RecoveryRequired
            : Role1CutoverParkingStatus::AuthorityFailure;
    }

    bool repaired_ota_peer = false;
    OtaJournalStatus ota_status = ota_journal_.load(
        ota_blobs_, ota_record_);
    if (ota_status == OtaJournalStatus::RepairRequired ||
        (ota_status == OtaJournalStatus::Ok &&
         ota_journal_.recoveredFromCorruptPeer())) {
        ota_status = ota_journal_.repairRedundancy(
            ota_blobs_, ota_record_);
        if (ota_status == OtaJournalStatus::Ok) {
            ota_status = ota_journal_.load(ota_blobs_, ota_record_);
            repaired_ota_peer = ota_status == OtaJournalStatus::Ok;
        }
    }
    if (ota_status == OtaJournalStatus::Quarantined ||
        ota_journal_.quarantined()) {
        return Role1CutoverParkingStatus::Quarantined;
    }
    if (ota_status != OtaJournalStatus::Ok) {
        return Role1CutoverParkingStatus::JournalFailure;
    }
    if (repaired_ota_peer) {
        return Role1CutoverParkingStatus::NeedsFreshEvidence;
    }

    bool repaired_lifecycle_peer = false;
    MigrationLifecycleStatus lifecycle_status = lifecycle_.load(
        lifecycle_blobs_, authority_record_.board_id);
    if (lifecycle_status ==
            MigrationLifecycleStatus::ForbiddenRepairRequired) {
        lifecycle_status = lifecycle_.repairRedundancy(lifecycle_blobs_);
        if (lifecycle_status == MigrationLifecycleStatus::Ok) {
            lifecycle_status = lifecycle_.load(
                lifecycle_blobs_, authority_record_.board_id);
            repaired_lifecycle_peer =
                lifecycle_status == MigrationLifecycleStatus::Ok;
        }
    }
    if (lifecycle_status == MigrationLifecycleStatus::Quarantined ||
        lifecycle_status == MigrationLifecycleStatus::DivergentSlots ||
        lifecycle_.quarantined()) {
        return Role1CutoverParkingStatus::Quarantined;
    }
    if (lifecycle_status != MigrationLifecycleStatus::Ok) {
        return Role1CutoverParkingStatus::LifecycleFailure;
    }
    if (repaired_lifecycle_peer) {
        return Role1CutoverParkingStatus::NeedsFreshEvidence;
    }

    if (authority_record_.phase == MigrationPhase::RescueVerified) {
        working.verified_transport_ = transport_record_;
        if (!live_root_verifier_.verifyConsumedLiveRoots(
                working.verified_transport_)) {
            return live_root_verifier_.lastStatus() ==
                    Role1MigrationConsumedLiveRootStatus::Quarantined
                ? Role1CutoverParkingStatus::Quarantined
                : Role1CutoverParkingStatus::EvidenceFailure;
        }
        // The verifier performs independent physical reads and may invoke
        // platform callbacks. Re-open every mutation authority afterward and
        // reject a transport record that changed after verification.
        const Role1MigrationTransportStatus reloaded_transport_status =
            transport_.load(
                transport_blobs_, working.reloaded_transport_,
                working.reloaded_transport_decision_);
        const MigrationAuthorityStatus reloaded_authority_status =
            authority_.load(
                authority_blobs_, authority_journal_, workspace,
                workspace_capacity, authority_record_,
                authority_metadata_);
        const OtaJournalStatus reloaded_ota_status = ota_journal_.load(
            ota_blobs_, ota_record_);
        const MigrationLifecycleStatus reloaded_lifecycle_status =
            lifecycle_.load(
                lifecycle_blobs_, authority_record_.board_id);
        if (reloaded_transport_status ==
                Role1MigrationTransportStatus::Quarantined ||
            reloaded_authority_status ==
                MigrationAuthorityStatus::Quarantined ||
            reloaded_ota_status == OtaJournalStatus::Quarantined ||
            reloaded_lifecycle_status ==
                MigrationLifecycleStatus::Quarantined ||
            transport_.quarantined() || authority_.quarantined() ||
            ota_journal_.quarantined() || lifecycle_.quarantined()) {
            CryptoProvider::secureZero(
                &working.reloaded_transport_,
                sizeof(working.reloaded_transport_));
            return Role1CutoverParkingStatus::Quarantined;
        }
        const bool exact_recheck =
            reloaded_transport_status ==
                Role1MigrationTransportStatus::Ok &&
            working.reloaded_transport_decision_.mode ==
                Role1MigrationTransportBootMode::StickyPostMerge &&
            transportRecordsEqual(
                working.verified_transport_,
                working.reloaded_transport_,
                working.transport_compare_left_,
                working.transport_compare_right_) &&
            reloaded_authority_status == MigrationAuthorityStatus::Ok &&
            authority_record_.phase == MigrationPhase::RescueVerified &&
            reloaded_ota_status == OtaJournalStatus::Ok &&
            reloaded_lifecycle_status == MigrationLifecycleStatus::Ok;
        if (exact_recheck) {
            transport_record_ = working.reloaded_transport_;
        }
        CryptoProvider::secureZero(
            &working.verified_transport_,
            sizeof(working.verified_transport_));
        CryptoProvider::secureZero(
            &working.reloaded_transport_,
            sizeof(working.reloaded_transport_));
        if (!exact_recheck) {
            return Role1CutoverParkingStatus::RecoveryRequired;
        }
    }

    if (!requestCampaignExact(
            request, transport_record_, authority_record_)) {
        return Role1CutoverParkingStatus::CampaignMismatch;
    }

    if (authority_record_.phase == MigrationPhase::Active) {
        // A retained Role-1 request with ACTIVE authority means the wrong
        // runtime is executing or a completed cutover was rolled back.  It is
        // never generic success and must not authorize another restart.
        return Role1CutoverParkingStatus::Quarantined;
    }
    if (authority_record_.phase != MigrationPhase::RescueVerified &&
        authority_record_.phase != MigrationPhase::CutoverArmed) {
        return Role1CutoverParkingStatus::RequestRejected;
    }
    const MigrationOperationalIntentRecord *existing_intent = nullptr;
    if (authority_record_.phase == MigrationPhase::CutoverArmed) {
        const MigrationOperationalIntentStatus intent_status =
            intent_.loadForAuthority(
                intent_blobs_, authority_record_.board_id,
                authority_record_.board_epoch, authority_record_,
                authority_metadata_, working.intent_evidence_);
        if (intent_status ==
                MigrationOperationalIntentStatus::Quarantined ||
            intent_.quarantined()) {
            return Role1CutoverParkingStatus::Quarantined;
        }
        if (intent_status != MigrationOperationalIntentStatus::Ok ||
            !working.intent_evidence_.valid()) {
            return Role1CutoverParkingStatus::IntentFailure;
        }
        existing_intent = &working.intent_evidence_.record_;
    }

    if (authority_record_.phase == MigrationPhase::RescueVerified) {
        if (lifecycle_.state() != MigrationLifecycleState::LegacyPermitted ||
            ota_record_.phase != OtaJournalPhase::None ||
            authority_record_.ota_journal.generation == UINT64_MAX ||
            ota_record_.generation !=
                authority_record_.ota_journal.generation + 1U) {
            return Role1CutoverParkingStatus::RequestRejected;
        }
        // Before publishing the first irreversible CutoverArmed root, prove
        // that the signed operational transaction names the exact
        // maintenance receipt that the currently accepted parked-rescue
        // receipt and the physically current logical-NONE journal will
        // produce.  This deliberately uses separate fresh evidence from the
        // subsequent arm operation so neither proof can be retained as a
        // reusable boolean.
        if (!lifecycle_.bindAuthorityStorage(
                authority_blobs_, authority_journal_, workspace,
                workspace_capacity)) {
            return Role1CutoverParkingStatus::LifecycleFailure;
        }
        const Role1CutoverParkingEvidenceStatus predecessor_evidence =
            evidence_source.issueRuntimeAndLifecycle(
                authority_, working.runtime_,
                working.lifecycle_attestation_);
        if (predecessor_evidence !=
                Role1CutoverParkingEvidenceStatus::Ok) {
            lifecycle_.clearTransientBindings();
            return mapEvidence(predecessor_evidence);
        }
        const MigrationAuthorityStatus predecessor_status = authority_.
            verifyAcceptedParkedRescueOperationalPredecessor(
                working.runtime_, working.lifecycle_attestation_,
                ota_journal_, ota_blobs_, ota_record_, workspace,
                workspace_capacity,
                working.verified_maintenance_predecessor_);
        lifecycle_.clearTransientBindings();
        if (predecessor_status == MigrationAuthorityStatus::Quarantined) {
            return Role1CutoverParkingStatus::Quarantined;
        }
        if (predecessor_status != MigrationAuthorityStatus::Ok) {
            return Role1CutoverParkingStatus::EvidenceFailure;
        }
    }

    const Role1CutoverParkingEvidenceStatus target_status =
        evidence_source.issueVerifiedOperationalTarget(
            authority_record_, authority_metadata_, existing_intent,
            request.signed_operational_manifest,
            working.verified_maintenance_predecessor_,
            working.verified_target_);
    CryptoProvider::secureZero(
        &working.verified_maintenance_predecessor_,
        sizeof(working.verified_maintenance_predecessor_));
    if (target_status != Role1CutoverParkingEvidenceStatus::Ok) {
        return mapEvidence(target_status);
    }
    bool initial_arm = false;
    if (!evidence_source.consumeVerifiedOperationalTarget(
            working.verified_target_, authority_record_,
            authority_metadata_, working.trusted_context_,
            working.trusted_input_, working.target_authorization_,
            initial_arm) ||
        initial_arm !=
            (authority_record_.phase == MigrationPhase::RescueVerified) ||
        (authority_record_.phase == MigrationPhase::CutoverArmed &&
         !bytesEqual(working.target_authorization_,
                     authority_record_.maintenance_intent.
                         transaction_digest,
                     sizeof(working.target_authorization_)))) {
        return Role1CutoverParkingStatus::RequestRejected;
    }
    CryptoProvider::secureZero(
        working.target_authorization_,
        sizeof(working.target_authorization_));

    if (authority_record_.phase == MigrationPhase::RescueVerified) {
        const Role1CutoverParkingEvidenceStatus evidence_status =
            evidence_source.issueRuntimeAndCommitCapsule(
                authority_, working.runtime_, working.capsule_);
        if (evidence_status != Role1CutoverParkingEvidenceStatus::Ok) {
            return mapEvidence(evidence_status);
        }
        const TrustedRole1MigrationPlanStatus armed =
            coordinator_.stageAndArmCutover(
            authority_, authority_blobs_, authority_journal_,
            authority_record_, authority_metadata_, intent_, intent_blobs_,
            request.signed_operational_manifest,
            working.trusted_context_, working.trusted_input_,
            working.runtime_, working.capsule_, cutover_legacy_image,
            cutover_legacy_length, workspace, workspace_capacity);
        return mapPlan(armed);
    }
    CryptoProvider::secureZero(
        &working.trusted_context_, sizeof(working.trusted_context_));
    CryptoProvider::secureZero(
        &working.trusted_input_, sizeof(working.trusted_input_));

    if (!authority_.bothSlotsAtLeastArmed()) {
        const Role1CutoverParkingEvidenceStatus evidence_status =
            evidence_source.issueRuntimeAndCommitCapsule(
                authority_, working.runtime_, working.capsule_);
        if (evidence_status != Role1CutoverParkingEvidenceStatus::Ok) {
            return mapEvidence(evidence_status);
        }
        const TrustedRole1MigrationPlanStatus replicated =
            coordinator_.replicateCutoverArmedPeer(
                authority_, authority_blobs_, authority_journal_,
                authority_record_, authority_metadata_, intent_,
                intent_blobs_, working.runtime_, working.capsule_,
                cutover_legacy_image, cutover_legacy_length, workspace,
                workspace_capacity);
        const Role1CutoverParkingStatus mapped = mapPlan(replicated);
        return replicated == TrustedRole1MigrationPlanStatus::Ok ||
                replicated ==
                    TrustedRole1MigrationPlanStatus::AlreadyComplete
            ? Role1CutoverParkingStatus::AuthorityPeersArmed : mapped;
    }

    if (lifecycle_.state() == MigrationLifecycleState::LegacyPermitted) {
        const Role1CutoverParkingEvidenceStatus evidence_status =
            evidence_source.issueRuntime(authority_, working.runtime_);
        if (evidence_status != Role1CutoverParkingEvidenceStatus::Ok) {
            return mapEvidence(evidence_status);
        }
        const TrustedRole1MigrationPlanStatus forbidden =
            coordinator_.forbidLegacyAfterBothAuthorityPeersArmed(
                authority_, authority_blobs_, authority_journal_,
                authority_record_, lifecycle_, lifecycle_blobs_,
                &working.runtime_, workspace, workspace_capacity);
        return forbidden == TrustedRole1MigrationPlanStatus::Ok ||
                forbidden ==
                    TrustedRole1MigrationPlanStatus::AlreadyComplete
            ? Role1CutoverParkingStatus::LegacyForbiddenCommitted
            : mapPlan(forbidden);
    }
    if (lifecycle_.state() != MigrationLifecycleState::LegacyForbidden) {
        return Role1CutoverParkingStatus::LifecycleFailure;
    }

    if (ota_record_.phase == OtaJournalPhase::None) {
        if (!lifecycle_.bindAuthorityStorage(
                authority_blobs_, authority_journal_, workspace,
                workspace_capacity)) {
            return Role1CutoverParkingStatus::LifecycleFailure;
        }
        const Role1CutoverParkingEvidenceStatus evidence_status =
            evidence_source.issueRuntimeAndLifecycle(
                authority_, working.runtime_,
                working.lifecycle_attestation_);
        if (evidence_status != Role1CutoverParkingEvidenceStatus::Ok) {
            lifecycle_.clearTransientBindings();
            return mapEvidence(evidence_status);
        }
        const MigrationAuthorityStatus issued =
            authority_.issueAcceptedParkedRescueContinuation(
                working.runtime_, working.lifecycle_attestation_,
                ota_journal_, ota_blobs_, ota_record_, workspace,
                workspace_capacity, working.continuation_,
                working.acceptance_);
        const OtaTransactionContractStatus built =
            issued == MigrationAuthorityStatus::Ok
                ? makeVerifiedEnterParkedRescueTransaction(
                      working.continuation_, working.transaction_)
                : OtaTransactionContractStatus::InvalidArgument;
        const OtaJournalStatus begun =
            built == OtaTransactionContractStatus::Ok
                ? ota_journal_.beginTransactionAfterAcceptedParkedRescue(
                      ota_blobs_, ota_record_, working.acceptance_,
                      working.transaction_)
                : OtaJournalStatus::InvalidField;
        lifecycle_.clearTransientBindings();
        const MigrationAuthorityStatus reloaded_authority = authority_.load(
            authority_blobs_, authority_journal_, workspace,
            workspace_capacity, authority_record_, authority_metadata_);
        const OtaJournalStatus reloaded_ota = ota_journal_.load(
            ota_blobs_, ota_record_);
        if (issued == MigrationAuthorityStatus::Quarantined ||
            reloaded_authority == MigrationAuthorityStatus::Quarantined ||
            reloaded_ota == OtaJournalStatus::Quarantined) {
            return Role1CutoverParkingStatus::Quarantined;
        }
        if (issued != MigrationAuthorityStatus::Ok ||
            built != OtaTransactionContractStatus::Ok) {
            return Role1CutoverParkingStatus::EvidenceFailure;
        }
        if (begun != OtaJournalStatus::Ok ||
            reloaded_authority != MigrationAuthorityStatus::Ok ||
            reloaded_ota != OtaJournalStatus::Ok ||
            ota_record_.phase != OtaJournalPhase::ImageVerified) {
            return Role1CutoverParkingStatus::RecoveryRequired;
        }
        return Role1CutoverParkingStatus::ParkingTransactionCommitted;
    }

    if (ota_record_.phase == OtaJournalPhase::ImageVerified) {
        if (!parkingJournalMatchesAuthority(
                ota_record_, authority_record_,
                OtaJournalPhase::ImageVerified)) {
            return Role1CutoverParkingStatus::IntentFailure;
        }
        if (!lifecycle_.bindAuthorityStorage(
                authority_blobs_, authority_journal_, workspace,
                workspace_capacity)) {
            return Role1CutoverParkingStatus::LifecycleFailure;
        }
        const Role1CutoverParkingEvidenceStatus evidence_status =
            evidence_source.issueRuntimeAndLifecycle(
                authority_, working.runtime_,
                working.lifecycle_attestation_);
        if (evidence_status != Role1CutoverParkingEvidenceStatus::Ok) {
            lifecycle_.clearTransientBindings();
            return mapEvidence(evidence_status);
        }
        MigrationAuthorityStatus permit_status =
            authority_.issueRescueMaintenancePermit(
                working.runtime_, working.lifecycle_attestation_,
                working.maintenance_permit_);
        if (permit_status == MigrationAuthorityStatus::Ok) {
            permit_status = authority_.
                consumeRescueMaintenancePermitForBootSelection(
                    working.maintenance_permit_,
                    authority_record_.ota_journal,
                    authority_record_.maintenance_intent, ota_journal_,
                    ota_blobs_, ota_record_, workspace, workspace_capacity,
                    working.selection_capability_);
        }
        Role1RescueMaintenanceBootSelectionStatus selected =
            Role1RescueMaintenanceBootSelectionStatus::InvalidCapability;
        if (permit_status == MigrationAuthorityStatus::Ok) {
            selected = selector.authorizeBootSelectedCommit(
                working.selection_capability_);
        }
        OtaJournalStatus boot_selected_status = OtaJournalStatus::InvalidField;
        if (selected ==
                Role1RescueMaintenanceBootSelectionStatus::Prepared) {
            // BOOT_SELECTED is write-ahead intent. The ImageVerified
            // capability authorizes only this durable transition and has
            // already been burned. A later advance must load BOOT_SELECTED
            // again and mint a distinct capability before platform otadata is
            // touched.
            boot_selected_status = ota_journal_.advance(
                ota_blobs_, ota_record_, OtaJournalPhase::ImageVerified,
                OtaJournalPhase::BootSelected);
            if (boot_selected_status == OtaJournalStatus::Ok) {
                boot_selected_status = ota_journal_.load(
                    ota_blobs_, ota_record_);
            }
        }
        lifecycle_.clearTransientBindings();
        if (permit_status == MigrationAuthorityStatus::Quarantined) {
            return Role1CutoverParkingStatus::Quarantined;
        }
        if (permit_status != MigrationAuthorityStatus::Ok) {
            return Role1CutoverParkingStatus::EvidenceFailure;
        }
        if (boot_selected_status == OtaJournalStatus::Quarantined ||
            ota_journal_.quarantined()) {
            return Role1CutoverParkingStatus::Quarantined;
        }
        if (selected !=
                Role1RescueMaintenanceBootSelectionStatus::Prepared) {
            return Role1CutoverParkingStatus::EvidenceFailure;
        }
        if (boot_selected_status != OtaJournalStatus::Ok ||
            !parkingJournalMatchesAuthority(
                ota_record_, authority_record_,
                OtaJournalPhase::BootSelected)) {
            return Role1CutoverParkingStatus::RecoveryRequired;
        }
        return Role1CutoverParkingStatus::BootSelectionJournalCommitted;
    }

    if (ota_record_.phase == OtaJournalPhase::BootSelected) {
        if (!parkingJournalMatchesAuthority(
                ota_record_, authority_record_,
                OtaJournalPhase::BootSelected) ||
            !lifecycle_.bindAuthorityStorage(
                authority_blobs_, authority_journal_, workspace,
                workspace_capacity)) {
            return Role1CutoverParkingStatus::Quarantined;
        }
        const Role1CutoverParkingEvidenceStatus evidence_status =
            evidence_source.issueRuntimeAndLifecycle(
                authority_, working.runtime_,
                working.lifecycle_attestation_);
        if (evidence_status != Role1CutoverParkingEvidenceStatus::Ok) {
            lifecycle_.clearTransientBindings();
            return mapEvidence(evidence_status);
        }
        MigrationAuthorityStatus permit_status =
            authority_.issueRescueMaintenancePermit(
                working.runtime_, working.lifecycle_attestation_,
                working.maintenance_permit_);
        if (permit_status == MigrationAuthorityStatus::Ok) {
            permit_status = authority_.
                consumeRescueMaintenancePermitForBootSelection(
                    working.maintenance_permit_,
                    authority_record_.ota_journal,
                    authority_record_.maintenance_intent, ota_journal_,
                    ota_blobs_, ota_record_, workspace, workspace_capacity,
                    working.selection_capability_);
        }
        Role1RescueMaintenanceBootSelectionStatus selected =
            Role1RescueMaintenanceBootSelectionStatus::InvalidCapability;
        if (permit_status == MigrationAuthorityStatus::Ok) {
            selected = selector.select(working.selection_capability_);
        }
        lifecycle_.clearTransientBindings();
        if (permit_status == MigrationAuthorityStatus::Quarantined ||
            selected ==
                Role1RescueMaintenanceBootSelectionStatus::UnsafePlatformState) {
            return Role1CutoverParkingStatus::Quarantined;
        }
        if (permit_status != MigrationAuthorityStatus::Ok) {
            return Role1CutoverParkingStatus::EvidenceFailure;
        }
        if (selected == Role1RescueMaintenanceBootSelectionStatus::Selected) {
            return Role1CutoverParkingStatus::BootSelectionApplied;
        }
        if (selected ==
                Role1RescueMaintenanceBootSelectionStatus::AlreadySelected) {
            return Role1CutoverParkingStatus::BootSelectionAlreadyApplied;
        }
        return Role1CutoverParkingStatus::BootSelectionFailure;
    }

    if (ota_record_.transaction.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance &&
        (ota_record_.phase == OtaJournalPhase::RunningPending ||
         ota_record_.phase == OtaJournalPhase::HealthPassed ||
         ota_record_.phase == OtaJournalPhase::RescueMaintenance)) {
        // These phases prove the rescue runtime has already run. Seeing them
        // while Role-1 is executing is rollback/role confusion, not success.
        return Role1CutoverParkingStatus::Quarantined;
    }
    return Role1CutoverParkingStatus::RecoveryRequired;
}

} // namespace production
} // namespace rangelink
