#include "rangelink_production/migration_authority.h"

#include "rangelink_production/legacy_ota_bridge.h"
#include "rangelink_production/migration_operational_intent.h"
#include "rangelink_production/ota_transaction_contract.h"

#if defined(ARDUINO_ARCH_ESP32)
#include <esp_heap_caps.h>
#endif

#include <new>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/private_working_frame.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kAuthorityMagic[4] = {'R', 'L', 'A', '5'};
constexpr uint8_t kOperationalTargetAuthorizationDomain[] =
    "RangeLink-v2/migration-operational-target-v2";
constexpr uint8_t kLegacyEmptyJournalIdentityDomain[] =
    "RangeLink-v2/migration-legacy-empty-journal-v1";
constexpr size_t kOperationalTargetCanonicalBytes = 192;
bool pristineBridgeIdentityExactValid(
    const LegacyOtaBridgeIdentity &identity,
    uint8_t canonical[kMigrationLegacyBridgeCanonicalBytes]
);
constexpr size_t kAuthorityPayloadGenerationOffset = 264;
constexpr size_t kAuthorityPrimaryOffset = 276;
constexpr size_t kAuthorityPrimaryOtaPhaseOffset = 336;
constexpr size_t kAuthorityPrimaryOtaGenerationOffset = 344;
constexpr size_t kAuthorityPrimaryOtaDigestOffset = 352;
constexpr size_t kAuthorityIntentOffset = 384;
constexpr size_t kAuthorityIntentDigestOffset = 412;
constexpr size_t kAuthorityCrcOffset = 504;
constexpr size_t kAuthorityCrcEnd =
    kAuthorityCrcOffset + sizeof(uint32_t);
constexpr size_t kAuthorityReservedHeaderOffset = 13;
constexpr size_t kAuthorityReservedHeaderBytes = 3;
constexpr size_t kAuthorityReservedSourceOffset = 86;
constexpr size_t kAuthorityReservedSourceBytes = 2;
constexpr size_t kAuthorityReservedOldCrcOffset = 272;
constexpr size_t kAuthorityReservedOldCrcBytes = 4;
constexpr size_t kAuthorityReservedPrimaryOtaOffset = 337;
constexpr size_t kAuthorityReservedPrimaryOtaBytes = 7;
constexpr size_t kAuthoritySecureFloorOffset = 444;
constexpr size_t kAuthorityMaintenanceOtaPhaseOffset = 452;
constexpr size_t kAuthorityMaintenanceOtaGenerationOffset = 460;
constexpr size_t kAuthorityMaintenanceOtaDigestOffset = 468;
constexpr size_t kAuthorityReservedMaintenanceOtaOffset = 453;
constexpr size_t kAuthorityReservedMaintenanceOtaBytes = 7;
constexpr size_t kAuthorityReservedTailOffset = 500;
constexpr size_t kAuthorityReservedTailBytes = 4;
constexpr size_t kAuthorityReservedAfterCrcOffset = 508;
constexpr size_t kAuthorityReservedAfterCrcBytes = 4;
constexpr uint8_t kCommitMagic[4] = {'R', 'L', 'C', 'J'};
constexpr size_t kCommitCrcOffset = 120;
constexpr size_t kCommitCrcEnd = kCommitCrcOffset + sizeof(uint32_t);
constexpr size_t kCommitReservedTwoOffset = 30;
constexpr size_t kCommitReservedTwoBytes = 2;
constexpr size_t kCommitReservedThreeOffset = 112;
constexpr size_t kCommitReservedThreeBytes = 8;
constexpr size_t kCommitReservedFourOffset = 124;
constexpr size_t kCommitReservedFourBytes = 4;

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return length == 0;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate |= bytes[index];
    }
    return aggregate == 0;
}

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    return CryptoProvider::constantTimeEqual(left, right, length);
}

bool sourceEqual(
    const V5LegacySourceIdentity &left,
    const V5LegacySourceIdentity &right
);
bool rescueEqual(
    const MigrationRescueIdentity &left,
    const MigrationRescueIdentity &right
);
bool otaIdentityEqual(
    const MigrationOtaJournalIdentity &left,
    const MigrationOtaJournalIdentity &right
);
bool maintenanceIntentEqual(
    const MigrationMaintenanceIntentIdentity &left,
    const MigrationMaintenanceIntentIdentity &right
);
bool secureFloorEqual(
    const MigrationSecureFloorIdentity &left,
    const MigrationSecureFloorIdentity &right
);

bool legacyJournalIdentityEqual(
    const MigrationLegacyJournalIdentity &left,
    const MigrationLegacyJournalIdentity &right
) {
    return left.schema_version == right.schema_version &&
        left.generation == right.generation &&
        left.phase == right.phase &&
        left.persisted == right.persisted &&
        left.active_slot == right.active_slot &&
        left.encoded_length == right.encoded_length &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256));
}

bool legacyMutationActionValid(MigrationLegacyMutationAction action) {
    return action == MigrationLegacyMutationAction::BeginFlash ||
        action == MigrationLegacyMutationAction::PublishJournal;
}

bool operationalTargetIdentityValid(
    const MigrationOperationalTargetIdentity &target
) {
    const bool ota0 = target.partition_subtype ==
            kMigrationOta0PartitionSubtype &&
        target.partition_address == kMigrationOta0PartitionAddress;
    const bool ota1 = target.partition_subtype ==
            kMigrationOta1PartitionSubtype &&
        target.partition_address == kMigrationOta1PartitionAddress;
    return memcmp(target.product_id, kRangeLinkOtaProductId,
                  sizeof(target.product_id)) == 0 &&
        target.role == OtaImageRole::V5Operational &&
        otaImageRoleContractValid(
            target.role, target.reader_abi, target.writer_schema,
            target.readable_schema_mask, target.journal_abi,
            target.authority_abi, target.feature_mask) &&
        target.partition_type == kMigrationAppPartitionType &&
        (ota0 || ota1) &&
        target.partition_size == kMigrationOperationalPartitionBytes &&
        target.image_length != 0 &&
        target.image_length <= target.partition_size &&
        target.verified_image_length == target.image_length &&
        target.secure_version != 0 && target.software_version != 0 &&
        !bytesAreZero(target.image_sha256,
                      sizeof(target.image_sha256)) &&
        !bytesAreZero(target.verified_manifest_sha256,
                      sizeof(target.verified_manifest_sha256)) &&
        !bytesAreZero(target.manifest_tbs_sha256,
                      sizeof(target.manifest_tbs_sha256)) &&
        !bytesAreZero(target.ota_transaction_digest,
                      sizeof(target.ota_transaction_digest));
}

bool operationalTargetMatchesPrimaryPartition(
    const MigrationOperationalTargetIdentity &target,
    const MigrationRescueIdentity &primary
) {
    return target.partition_type == primary.partition_type &&
        target.partition_subtype == primary.partition_subtype &&
        target.partition_address == primary.partition_address &&
        target.partition_size == primary.partition_size;
}

bool runningCapabilityMatchesRescue(
    const OtaImageCapabilityBinding &capability,
    const MigrationRescueIdentity &rescue
) {
    return memcmp(capability.product_id, kRangeLinkOtaProductId,
                  sizeof(capability.product_id)) == 0 &&
        capability.role == OtaImageRole::V5RescueMigrator &&
        capability.reader_abi == rescue.reader_abi &&
        capability.verified_image_length == rescue.image_length &&
        otaImageCapabilityBindingValid(capability);
}

bool rescueOtaBindingEqual(
    const RescueOtaSessionBinding &left,
    const RescueOtaSessionBinding &right
) {
    return left.authority_serial == right.authority_serial &&
        left.board_epoch == right.board_epoch &&
        left.boot_session_nonce == right.boot_session_nonce &&
        left.credential_epoch == right.credential_epoch &&
        left.credential_generation == right.credential_generation &&
        left.credential_key_id == right.credential_key_id &&
        left.maintenance_intent_generation ==
            right.maintenance_intent_generation &&
        left.rescue_software_version == right.rescue_software_version &&
        left.intended_target_software_version ==
            right.intended_target_software_version &&
        left.frozen_state_generation == right.frozen_state_generation &&
        left.exact_secure_version == right.exact_secure_version &&
        left.running_rescue_partition == right.running_rescue_partition &&
        left.running_rescue_partition_address ==
            right.running_rescue_partition_address &&
        left.running_rescue_partition_size ==
            right.running_rescue_partition_size &&
        left.target_partition == right.target_partition &&
        left.target_partition_address == right.target_partition_address &&
        left.target_partition_size == right.target_partition_size &&
        left.intended_target_image_size ==
            right.intended_target_image_size &&
        left.intended_target_role == right.intended_target_role &&
        left.intended_reader_abi == right.intended_reader_abi &&
        left.intended_writer_schema == right.intended_writer_schema &&
        left.intended_readable_schema_mask ==
            right.intended_readable_schema_mask &&
        left.intended_journal_abi == right.intended_journal_abi &&
        left.intended_authority_abi == right.intended_authority_abi &&
        left.intended_feature_mask == right.intended_feature_mask &&
        bytesEqual(left.board_id, right.board_id,
                   sizeof(left.board_id)) &&
        bytesEqual(left.product_id, right.product_id,
                   sizeof(left.product_id)) &&
        bytesEqual(left.rescue_image_digest, right.rescue_image_digest,
                   sizeof(left.rescue_image_digest)) &&
        bytesEqual(left.frozen_state_root, right.frozen_state_root,
                   sizeof(left.frozen_state_root)) &&
        bytesEqual(left.discovery_scope_hash, right.discovery_scope_hash,
                   sizeof(left.discovery_scope_hash)) &&
        bytesEqual(left.product_ca_spki_digest,
                   right.product_ca_spki_digest,
                   sizeof(left.product_ca_spki_digest)) &&
        bytesEqual(left.tls_uri_san_digest, right.tls_uri_san_digest,
                   sizeof(left.tls_uri_san_digest)) &&
        bytesEqual(left.controller_credential_id,
                   right.controller_credential_id,
                   sizeof(left.controller_credential_id)) &&
        bytesEqual(left.controller_token_verifier,
                   right.controller_token_verifier,
                   sizeof(left.controller_token_verifier)) &&
        bytesEqual(left.ota_public_key_digest,
                   right.ota_public_key_digest,
                   sizeof(left.ota_public_key_digest)) &&
        bytesEqual(left.intended_target_image_digest,
                   right.intended_target_image_digest,
                   sizeof(left.intended_target_image_digest)) &&
        bytesEqual(left.intended_verified_manifest_digest,
                   right.intended_verified_manifest_digest,
                   sizeof(left.intended_verified_manifest_digest)) &&
        left.production_hardware_lockdown_complete ==
            right.production_hardware_lockdown_complete;
}

bool rescueOtaPartition(
    const MigrationRescueIdentity &identity,
    OtaPartition &partition
) {
    if (identity.partition_type != kMigrationAppPartitionType ||
        identity.partition_size != kMigrationOperationalPartitionBytes) {
        return false;
    }
    if (identity.partition_subtype == kMigrationOta0PartitionSubtype &&
        identity.partition_address == kMigrationOta0PartitionAddress) {
        partition = OtaPartition::Ota0;
        return true;
    }
    if (identity.partition_subtype == kMigrationOta1PartitionSubtype &&
        identity.partition_address == kMigrationOta1PartitionAddress) {
        partition = OtaPartition::Ota1;
        return true;
    }
    return false;
}

bool rescueOtaTargetPartition(
    const MigrationOperationalTargetIdentity &identity,
    OtaPartition &partition
) {
    MigrationRescueIdentity projected = {};
    projected.partition_type = identity.partition_type;
    projected.partition_subtype = identity.partition_subtype;
    projected.partition_address = identity.partition_address;
    projected.partition_size = identity.partition_size;
    return rescueOtaPartition(projected, partition);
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

bool otaCapabilityEqual(
    const OtaImageCapabilityBinding &left,
    const OtaImageCapabilityBinding &right
) {
    return bytesEqual(left.product_id, right.product_id,
                      sizeof(left.product_id)) &&
        left.role == right.role && left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.verified_image_length == right.verified_image_length;
}

bool freshnessEqual(
    const MigrationEvidenceVerifier::OperationalInstallFreshness &left,
    const MigrationEvidenceVerifier::OperationalInstallFreshness &right
) {
    return left.pre_tls_admission_serial ==
            right.pre_tls_admission_serial &&
        left.boot_session_nonce == right.boot_session_nonce &&
        left.observation_sequence == right.observation_sequence &&
        left.credential_epoch == right.credential_epoch &&
        left.credential_generation == right.credential_generation &&
        left.credential_key_id == right.credential_key_id &&
        bytesEqual(left.controller_credential_id,
                   right.controller_credential_id,
                   sizeof(left.controller_credential_id)) &&
        bytesEqual(left.controller_token_verifier,
                   right.controller_token_verifier,
                   sizeof(left.controller_token_verifier)) &&
        bytesEqual(left.session_nonce, right.session_nonce,
                   sizeof(left.session_nonce)) &&
        bytesEqual(left.tls_transcript_sha256,
                   right.tls_transcript_sha256,
                   sizeof(left.tls_transcript_sha256)) &&
        bytesEqual(left.challenge_sha256, right.challenge_sha256,
                   sizeof(left.challenge_sha256)) &&
        bytesEqual(left.running_rescue_sha256,
                   right.running_rescue_sha256,
                   sizeof(left.running_rescue_sha256)) &&
        otaCapabilityEqual(left.running_rescue_capability,
                           right.running_rescue_capability) &&
        operationalTargetEqual(left.authorized_target,
                               right.authorized_target) &&
        left.hardware_observation_sequence ==
            right.hardware_observation_sequence &&
        left.hardware_hardening_flags == right.hardware_hardening_flags &&
        bytesEqual(left.hardware_identity_sha256,
                   right.hardware_identity_sha256,
                   sizeof(left.hardware_identity_sha256));
}

bool rescueSessionClaimsEqual(
    const MigrationRescueOtaSessionClaims &left,
    const MigrationRescueOtaSessionClaims &right
) {
    return left.authority_observation_serial ==
            right.authority_observation_serial &&
        left.authority_record_generation ==
            right.authority_record_generation &&
        bytesEqual(left.authority_image_sha256,
                   right.authority_image_sha256,
                   sizeof(left.authority_image_sha256)) &&
        left.board_epoch == right.board_epoch &&
        bytesEqual(left.board_id, right.board_id,
                   sizeof(left.board_id)) &&
        bytesEqual(left.product_id, right.product_id,
                   sizeof(left.product_id)) &&
        left.predecessor_kind == right.predecessor_kind &&
        otaIdentityEqual(left.predecessor_receipt,
                         right.predecessor_receipt) &&
        maintenanceIntentEqual(left.maintenance_intent,
                               right.maintenance_intent) &&
        sourceEqual(left.frozen_legacy_source,
                    right.frozen_legacy_source) &&
        rescueEqual(left.running_rescue, right.running_rescue) &&
        rescueEqual(left.primary_partition, right.primary_partition) &&
        operationalTargetEqual(left.authorized_target,
                               right.authorized_target) &&
        secureFloorEqual(left.secure_floor, right.secure_floor) &&
        left.lifecycle_state == right.lifecycle_state &&
        freshnessEqual(left.freshness, right.freshness);
}

bool otaPartitionMatchesMigration(
    const OtaPartitionIdentity &partition,
    const MigrationRescueIdentity &image
) {
    const OtaImageSlot expected_slot = image.partition_subtype ==
            kMigrationOta0PartitionSubtype
        ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
    return partition.slot == expected_slot &&
        partition.address == image.partition_address &&
        partition.size == image.partition_size;
}

bool otaPartitionMatchesOperationalTarget(
    const OtaPartitionIdentity &partition,
    const MigrationOperationalTargetIdentity &target
) {
    const OtaImageSlot expected_slot = target.partition_subtype ==
            kMigrationOta0PartitionSubtype
        ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
    return partition.slot == expected_slot &&
        partition.address == target.partition_address &&
        partition.size == target.partition_size;
}

bool targetCapabilityMatchesOperationalTarget(
    const OtaImageCapabilityBinding &capability,
    const MigrationOperationalTargetIdentity &target
) {
    return bytesEqual(capability.product_id, target.product_id,
                      sizeof(capability.product_id)) &&
        capability.role == target.role &&
        capability.reader_abi == target.reader_abi &&
        capability.writer_schema == target.writer_schema &&
        capability.readable_schema_mask == target.readable_schema_mask &&
        capability.journal_abi == target.journal_abi &&
        capability.authority_abi == target.authority_abi &&
        capability.feature_mask == target.feature_mask &&
        capability.verified_image_length ==
            target.verified_image_length;
}

bool predecessorMatchesClaims(
    const OtaReceiptLink &link,
    const MigrationRescueOtaSessionClaims &claims
) {
    OtaJournalPhase phase = OtaJournalPhase::None;
    OtaTransactionKind kind = OtaTransactionKind::Unknown;
    if (claims.predecessor_receipt.phase ==
            MigrationBoundOtaPhase::RescueMaintenanceConfirmed) {
        phase = OtaJournalPhase::RescueMaintenance;
        kind = OtaTransactionKind::EnterParkedRescueForMaintenance;
    } else if (claims.predecessor_receipt.phase ==
                   MigrationBoundOtaPhase::
                       RescueRecoveryMaintenanceConfirmed) {
        phase = OtaJournalPhase::RescueRecoveryMaintenance;
        kind = OtaTransactionKind::RescueToOperational;
    } else if (claims.predecessor_receipt.phase ==
                   MigrationBoundOtaPhase::
                       RescueReturnRecoveryMaintenanceConfirmed) {
        phase = OtaJournalPhase::RescueReturnRecoveryMaintenance;
        kind = OtaTransactionKind::RescueValidation;
    } else {
        return false;
    }
    return link.journal_generation ==
            claims.predecessor_receipt.generation &&
        link.phase == phase && link.transaction_kind == kind &&
        bytesEqual(link.transaction_digest,
                   claims.predecessor_receipt.transaction_digest,
                   sizeof(link.transaction_digest));
}

bool rescueToOperationalTransactionMatchesClaims(
    const OtaJournalTransaction &transaction,
    const MigrationRescueOtaSessionClaims &claims
) {
    const MigrationOperationalTargetIdentity &target =
        claims.authorized_target;
    return transaction.kind == OtaTransactionKind::RescueToOperational &&
        transaction.flags == 0 &&
        bytesEqual(transaction.transaction_digest,
                   target.ota_transaction_digest,
                   sizeof(transaction.transaction_digest)) &&
        bytesEqual(transaction.board_id, claims.board_id,
                   sizeof(transaction.board_id)) &&
        otaPartitionMatchesMigration(
            transaction.source_partition, claims.running_rescue) &&
        otaPartitionMatchesOperationalTarget(
            transaction.target_partition, target) &&
        transaction.source_image_size ==
            claims.running_rescue.image_length &&
        transaction.target_image_size == target.image_length &&
        transaction.source_software_version ==
            claims.running_rescue.software_version &&
        transaction.target_software_version == target.software_version &&
        transaction.source_secure_version ==
            claims.secure_floor.observed_hardware_secure_floor &&
        transaction.source_minimum_secure_version ==
            claims.secure_floor.source_image_secure_version &&
        transaction.target_secure_version == target.secure_version &&
        bytesEqual(transaction.source_image_digest,
                   claims.running_rescue.image_sha256,
                   sizeof(transaction.source_image_digest)) &&
        bytesEqual(transaction.target_image_digest, target.image_sha256,
                   sizeof(transaction.target_image_digest)) &&
        otaCapabilityEqual(
            transaction.source_capability,
            claims.freshness.running_rescue_capability) &&
        targetCapabilityMatchesOperationalTarget(
            transaction.target_capability, target) &&
        transaction.persistent_state_generation ==
            claims.frozen_legacy_source.storage_generation &&
        transaction.persistent_state_installed_software_version ==
            claims.primary_partition.software_version &&
        bytesEqual(transaction.persistent_state_digest,
                   claims.frozen_legacy_source.image_sha256,
                   sizeof(transaction.persistent_state_digest)) &&
        bytesEqual(transaction.target_persistent_state_digest,
                   transaction.persistent_state_digest,
                   sizeof(transaction.target_persistent_state_digest)) &&
        predecessorMatchesClaims(transaction.predecessor_receipt, claims);
}

void encodeOperationalTargetCanonical(
    const MigrationOperationalTargetIdentity &target,
    uint8_t output[kOperationalTargetCanonicalBytes]
) {
    memset(output, 0, kOperationalTargetCanonicalBytes);
    memcpy(output, target.product_id, sizeof(target.product_id));
    output[16] = static_cast<uint8_t>(target.role);
    writeBe16(output + 17, target.reader_abi);
    writeBe16(output + 19, target.writer_schema);
    writeBe32(output + 21, target.readable_schema_mask);
    writeBe16(output + 25, target.journal_abi);
    writeBe16(output + 27, target.authority_abi);
    writeBe32(output + 29, target.feature_mask);
    output[33] = target.partition_type;
    output[34] = target.partition_subtype;
    writeBe32(output + 35, target.partition_address);
    writeBe32(output + 39, target.partition_size);
    writeBe32(output + 43, target.image_length);
    writeBe32(output + 47, target.verified_image_length);
    writeBe32(output + 51, target.secure_version);
    writeBe64(output + 55, target.software_version);
    memcpy(output + 63, target.image_sha256,
           sizeof(target.image_sha256));
    memcpy(output + 95, target.manifest_tbs_sha256,
           sizeof(target.manifest_tbs_sha256));
    memcpy(output + 127, target.verified_manifest_sha256,
           sizeof(target.verified_manifest_sha256));
    memcpy(output + 159, target.ota_transaction_digest,
           sizeof(target.ota_transaction_digest));
    // Byte 191 is reserved zero.
}

bool phaseValid(MigrationPhase phase) {
    return static_cast<uint8_t>(phase) <=
        static_cast<uint8_t>(MigrationPhase::Active);
}

bool sourceValid(
    const V5LegacySourceIdentity &source,
    uint64_t board_epoch
) {
    const size_t expected_length =
        source.schema == kPersistentSchemaVersionV3
            ? kLegacyPersistentV3EncodedBytes
            : source.schema == kPersistentSchemaVersionV4
                ? kLegacyPersistentV4EncodedBytes
                : 0;
    return expected_length != 0 && source.storage_generation != 0 &&
        source.board_epoch == board_epoch && source.board_epoch != 0 &&
        source.encoded_length == expected_length &&
        !bytesAreZero(source.image_sha256, sizeof(source.image_sha256));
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

bool capsuleMetadataValid(const V5CapsuleMetadata &capsule) {
    return capsule.capsule_generation != 0 && capsule.board_epoch != 0 &&
        !bytesAreZero(capsule.board_id, sizeof(capsule.board_id)) &&
        !v5ActivationIdIsZero(capsule.activation_id) &&
        sourceValid(capsule.source, capsule.board_epoch) &&
        capsule.payload_schema == kV5CapsulePayloadSchemaVersion &&
        capsule.payload_length == kLegacyPersistentV4EncodedBytes &&
        capsule.payload_storage_generation >=
            capsule.source.storage_generation &&
        capsule.feature_mask == kV5Phase2FeatureMask &&
        !bytesAreZero(capsule.payload_sha256,
                      sizeof(capsule.payload_sha256)) &&
        capsule.encoded_length == kV5Phase2CapsuleEncodedBytes &&
        !bytesAreZero(capsule.image_sha256,
                      sizeof(capsule.image_sha256));
}

bool sourceMovesForward(
    const V5LegacySourceIdentity &current,
    const V5LegacySourceIdentity &next
) {
    if (next.storage_generation < current.storage_generation) return false;
    if (current.schema == kPersistentSchemaVersionV4 &&
        next.schema == kPersistentSchemaVersionV3) {
        return false;
    }
    if (next.storage_generation == current.storage_generation) {
        return sourceEqual(current, next);
    }
    return next.board_epoch == current.board_epoch;
}

bool capsuleReferenceEmpty(const V5CapsuleReference &capsule) {
    return capsule.slot == kMigrationNoCapsuleSlot &&
        capsule.capsule_generation == 0 &&
        capsule.payload_storage_generation == 0 &&
        capsule.encoded_length == 0 &&
        v5ActivationIdIsZero(capsule.activation_id) &&
        bytesAreZero(capsule.image_sha256, sizeof(capsule.image_sha256));
}

bool capsuleReferenceValid(
    const V5CapsuleReference &capsule,
    const V5ActivationId &activation_id
) {
    return capsule.slot <= 1U && capsule.capsule_generation != 0 &&
        capsule.payload_storage_generation != 0 &&
        capsule.encoded_length == kV5Phase2CapsuleEncodedBytes &&
        v5ActivationIdEqual(capsule.activation_id, activation_id) &&
        !bytesAreZero(capsule.image_sha256, sizeof(capsule.image_sha256));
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

bool capsuleMovesForward(
    const V5CapsuleReference &current,
    const V5CapsuleReference &next
) {
    if (next.capsule_generation < current.capsule_generation ||
        next.payload_storage_generation <
            current.payload_storage_generation) {
        return false;
    }
    if (next.capsule_generation == current.capsule_generation) {
        return capsuleReferenceEqual(current, next);
    }
    return next.capsule_generation == current.capsule_generation + 1U &&
        v5ActivationIdEqual(current.activation_id, next.activation_id);
}

bool rescueEmpty(const MigrationRescueIdentity &rescue) {
    return rescue.partition_type == 0 && rescue.partition_subtype == 0 &&
        rescue.reader_abi == 0 && rescue.partition_address == 0 &&
        rescue.partition_size == 0 && rescue.image_length == 0 &&
        rescue.secure_version == 0 && rescue.software_version == 0 &&
        bytesAreZero(rescue.image_sha256, sizeof(rescue.image_sha256));
}

bool rescueValid(
    const MigrationRescueIdentity &rescue,
    uint16_t required_reader_abi
) {
    const bool ota0 =
        rescue.partition_type == kMigrationAppPartitionType &&
        rescue.partition_subtype == kMigrationOta0PartitionSubtype &&
        rescue.partition_address == kMigrationOta0PartitionAddress;
    const bool ota1 =
        rescue.partition_type == kMigrationAppPartitionType &&
        rescue.partition_subtype == kMigrationOta1PartitionSubtype &&
        rescue.partition_address == kMigrationOta1PartitionAddress;
    return (ota0 || ota1) &&
        rescue.reader_abi >= required_reader_abi &&
        rescue.partition_size == kMigrationOperationalPartitionBytes &&
        (rescue.partition_address & UINT32_C(0xFFFF)) == 0 &&
        rescue.image_length != 0 &&
        rescue.image_length <= rescue.partition_size &&
        rescue.software_version != 0 &&
        !bytesAreZero(rescue.image_sha256, sizeof(rescue.image_sha256));
}

bool rescueEqual(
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

bool imageReplacesInSameSlot(
    const MigrationRescueIdentity &current,
    const MigrationRescueIdentity &next
) {
    return rescueValid(current, kMigrationV5ReaderAbi) &&
        rescueValid(next, kMigrationV5ReaderAbi) &&
        current.partition_type == next.partition_type &&
        current.partition_subtype == next.partition_subtype &&
        current.partition_address == next.partition_address &&
        current.partition_size == next.partition_size &&
        next.reader_abi >= current.reader_abi &&
        next.secure_version == current.secure_version &&
        next.software_version >= current.software_version;
}

bool rescueOnAlternateSlot(
    const MigrationRescueIdentity &left,
    const MigrationRescueIdentity &right
) {
    return left.partition_type == kMigrationAppPartitionType &&
        right.partition_type == kMigrationAppPartitionType &&
        left.partition_subtype != right.partition_subtype &&
        left.partition_address != right.partition_address;
}

bool maintenanceIntentEmpty(
    const MigrationMaintenanceIntentIdentity &intent
) {
    return intent.generation == 0 && intent.source_partition_type == 0 &&
        intent.source_partition_subtype == 0 &&
        intent.rescue_partition_type == 0 &&
        intent.rescue_partition_subtype == 0 &&
        intent.source_partition_address == 0 &&
        intent.source_partition_size == 0 &&
        intent.rescue_partition_address == 0 &&
        intent.rescue_partition_size == 0 &&
        bytesAreZero(intent.transaction_digest,
                     sizeof(intent.transaction_digest));
}

bool maintenanceIntentValid(
    const MigrationMaintenanceIntentIdentity &intent,
    const MigrationRescueIdentity &primary,
    const MigrationRescueIdentity &rescue
) {
    return intent.generation != 0 &&
        intent.source_partition_type == primary.partition_type &&
        intent.source_partition_subtype == primary.partition_subtype &&
        intent.rescue_partition_type == rescue.partition_type &&
        intent.rescue_partition_subtype == rescue.partition_subtype &&
        intent.source_partition_address == primary.partition_address &&
        intent.source_partition_size == primary.partition_size &&
        intent.rescue_partition_address == rescue.partition_address &&
        intent.rescue_partition_size == rescue.partition_size &&
        rescueOnAlternateSlot(primary, rescue) &&
        !bytesAreZero(intent.transaction_digest,
                      sizeof(intent.transaction_digest));
}

bool maintenanceIntentEqual(
    const MigrationMaintenanceIntentIdentity &left,
    const MigrationMaintenanceIntentIdentity &right
) {
    return left.generation == right.generation &&
        left.source_partition_type == right.source_partition_type &&
        left.source_partition_subtype == right.source_partition_subtype &&
        left.rescue_partition_type == right.rescue_partition_type &&
        left.rescue_partition_subtype == right.rescue_partition_subtype &&
        left.source_partition_address == right.source_partition_address &&
        left.source_partition_size == right.source_partition_size &&
        left.rescue_partition_address == right.rescue_partition_address &&
        left.rescue_partition_size == right.rescue_partition_size &&
        bytesEqual(left.transaction_digest, right.transaction_digest,
                   sizeof(left.transaction_digest));
}

bool maintenanceIntentMovesForward(
    const MigrationMaintenanceIntentIdentity &current,
    const MigrationMaintenanceIntentIdentity &next
) {
    if (maintenanceIntentEqual(current, next)) return true;
    return current.generation != UINT64_MAX &&
        next.generation == current.generation + 1U &&
        !bytesEqual(current.transaction_digest, next.transaction_digest,
                    sizeof(current.transaction_digest));
}

bool secureFloorEmpty(const MigrationSecureFloorIdentity &floor) {
    return floor.source_image_secure_version == 0 &&
        floor.observed_hardware_secure_floor == 0;
}

bool secureFloorValid(
    const MigrationSecureFloorIdentity &floor,
    const MigrationRescueIdentity &primary
) {
    return floor.source_image_secure_version != 0 &&
        floor.source_image_secure_version == primary.secure_version &&
        floor.observed_hardware_secure_floor ==
            floor.source_image_secure_version;
}

bool secureFloorEqual(
    const MigrationSecureFloorIdentity &left,
    const MigrationSecureFloorIdentity &right
) {
    return left.source_image_secure_version ==
            right.source_image_secure_version &&
        left.observed_hardware_secure_floor ==
            right.observed_hardware_secure_floor;
}

bool rescueValidationReceiptPhase(MigrationBoundOtaPhase phase);
bool rescueMaintenanceReceiptPhase(MigrationBoundOtaPhase phase);
bool recordFieldsValid(const MigrationAuthorityRecord &record);

bool rescueRotatesForward(
    const MigrationAuthorityRecord &current,
    const MigrationAuthorityRecord &next
) {
    return rescueValid(current.rescue, current.required_reader_abi) &&
        rescueValid(next.rescue, next.required_reader_abi) &&
        current.rescue.partition_type == next.rescue.partition_type &&
        current.rescue.partition_subtype != next.rescue.partition_subtype &&
        current.rescue.partition_address != next.rescue.partition_address &&
        next.rescue.secure_version >= current.rescue.secure_version &&
        next.rescue.software_version >= current.rescue.software_version &&
        next.rescue.reader_abi >= current.rescue.reader_abi &&
        // Phase 2 deliberately does not raise the hardware anti-rollback
        // floor: both images must remain bootable throughout a two-slot role
        // swap.  A floor-raising protocol needs an additional typed state and
        // is release-blocked outside this core.
        next.rescue.secure_version == current.rescue.secure_version &&
        next.ota_journal.phase ==
            MigrationBoundOtaPhase::ParkedRescueConfirmed &&
        next.ota_journal.generation > current.ota_journal.generation &&
        !bytesEqual(next.ota_journal.transaction_digest,
                    current.ota_journal.transaction_digest,
                    sizeof(next.ota_journal.transaction_digest));
}

bool activeRoleSwapMovesForward(
    const MigrationAuthorityRecord &current,
    const MigrationAuthorityRecord &next
) {
    return rescueRotatesForward(current, next) &&
        rescueValid(next.primary_image, next.required_reader_abi) &&
        next.primary_image.partition_type ==
            current.rescue.partition_type &&
        next.primary_image.partition_subtype ==
            current.rescue.partition_subtype &&
        next.primary_image.partition_address ==
            current.rescue.partition_address &&
        next.primary_image.partition_size ==
            current.rescue.partition_size &&
        next.primary_image.reader_abi >= current.primary_image.reader_abi &&
        next.primary_image.software_version >=
            current.primary_image.software_version &&
        next.primary_image.secure_version ==
            current.primary_image.secure_version &&
        next.primary_ota.phase ==
            MigrationBoundOtaPhase::OperationalConfirmed &&
        next.primary_ota.generation > current.primary_ota.generation &&
        !bytesEqual(next.primary_ota.transaction_digest,
                    current.primary_ota.transaction_digest,
                    sizeof(next.primary_ota.transaction_digest)) &&
        maintenanceIntentMovesForward(current.maintenance_intent,
                                      next.maintenance_intent) &&
        !maintenanceIntentEqual(current.maintenance_intent,
                                next.maintenance_intent) &&
        rescueMaintenanceReceiptPhase(next.maintenance_ota.phase) &&
        next.maintenance_ota.generation >
            current.maintenance_ota.generation &&
        !bytesEqual(next.maintenance_ota.transaction_digest,
                    current.maintenance_ota.transaction_digest,
                    sizeof(next.maintenance_ota.transaction_digest));
}

bool otaIdentityValid(const MigrationOtaJournalIdentity &ota) {
    if (ota.phase == MigrationBoundOtaPhase::None) {
        return ota.generation == 0 &&
            bytesAreZero(ota.transaction_digest,
                         sizeof(ota.transaction_digest));
    }
    return (ota.phase ==
                MigrationBoundOtaPhase::CompatibilityBridgeConfirmed ||
            ota.phase == MigrationBoundOtaPhase::
                CompatibilityRollbackBridgeCompleted ||
            ota.phase == MigrationBoundOtaPhase::Confirmed ||
            ota.phase == MigrationBoundOtaPhase::ParkedRescueConfirmed ||
            ota.phase ==
                MigrationBoundOtaPhase::RescueMaintenanceConfirmed ||
            ota.phase == MigrationBoundOtaPhase::
                RescueRecoveryMaintenanceConfirmed ||
            ota.phase == MigrationBoundOtaPhase::
                RescueReturnRecoveryMaintenanceConfirmed ||
            ota.phase == MigrationBoundOtaPhase::OperationalConfirmed) &&
        ota.generation != 0 &&
        !bytesAreZero(ota.transaction_digest,
                      sizeof(ota.transaction_digest));
}

bool otaConfirmed(const MigrationOtaJournalIdentity &ota) {
    return (ota.phase ==
                MigrationBoundOtaPhase::CompatibilityBridgeConfirmed ||
            ota.phase == MigrationBoundOtaPhase::Confirmed ||
            ota.phase == MigrationBoundOtaPhase::ParkedRescueConfirmed ||
            ota.phase ==
                MigrationBoundOtaPhase::RescueMaintenanceConfirmed ||
            ota.phase == MigrationBoundOtaPhase::
                RescueRecoveryMaintenanceConfirmed ||
            ota.phase == MigrationBoundOtaPhase::
                RescueReturnRecoveryMaintenanceConfirmed ||
            ota.phase == MigrationBoundOtaPhase::OperationalConfirmed) &&
        ota.generation != 0 &&
        !bytesAreZero(ota.transaction_digest,
                      sizeof(ota.transaction_digest));
}

bool rescueValidationReceiptPhase(MigrationBoundOtaPhase phase) {
    return phase == MigrationBoundOtaPhase::ParkedRescueConfirmed ||
        phase == MigrationBoundOtaPhase::
            RescueReturnRecoveryMaintenanceConfirmed;
}

bool rescueMaintenanceReceiptPhase(MigrationBoundOtaPhase phase) {
    return phase == MigrationBoundOtaPhase::RescueMaintenanceConfirmed ||
        phase == MigrationBoundOtaPhase::RescueRecoveryMaintenanceConfirmed;
}

bool otaMovesForward(
    const MigrationOtaJournalIdentity &current,
    const MigrationOtaJournalIdentity &next
) {
    if (!otaIdentityValid(current) || !otaIdentityValid(next)) return false;
    if (static_cast<uint8_t>(next.phase) <
        static_cast<uint8_t>(current.phase)) return false;
    if (next.generation < current.generation) return false;
    if (next.generation == current.generation) {
        return current.phase == next.phase &&
            bytesEqual(current.transaction_digest, next.transaction_digest,
                       sizeof(current.transaction_digest));
    }
    return next.phase != MigrationBoundOtaPhase::None &&
        !bytesEqual(current.transaction_digest, next.transaction_digest,
                    sizeof(current.transaction_digest));
}

bool otaIdentityEqual(
    const MigrationOtaJournalIdentity &left,
    const MigrationOtaJournalIdentity &right
) {
    return left.generation == right.generation && left.phase == right.phase &&
        bytesEqual(left.transaction_digest, right.transaction_digest,
                   sizeof(left.transaction_digest));
}

bool receiptForKind(
    const MigrationAuthorityRecord &record,
    MigrationReceiptKind kind,
    MigrationOtaJournalIdentity &receipt
) {
    CryptoProvider::secureZero(&receipt, sizeof(receipt));
    if (kind == MigrationReceiptKind::Primary) {
        if (record.primary_ota.phase == MigrationBoundOtaPhase::None) {
            return false;
        }
        receipt = record.primary_ota;
        return true;
    }
    if (kind == MigrationReceiptKind::ParkedRescue &&
        rescueValidationReceiptPhase(record.ota_journal.phase)) {
        receipt = record.ota_journal;
        return true;
    }
    if (kind == MigrationReceiptKind::Maintenance &&
        rescueMaintenanceReceiptPhase(record.maintenance_ota.phase)) {
        receipt = record.maintenance_ota;
        return true;
    }
    if (kind == MigrationReceiptKind::Recovery) {
        if (record.maintenance_ota.phase == MigrationBoundOtaPhase::
                RescueRecoveryMaintenanceConfirmed) {
            receipt = record.maintenance_ota;
            return true;
        }
        if (record.ota_journal.phase == MigrationBoundOtaPhase::
                RescueReturnRecoveryMaintenanceConfirmed) {
            receipt = record.ota_journal;
            return true;
        }
    }
    return false;
}

bool otaPartitionEqualLocal(
    const OtaPartitionIdentity &left,
    const OtaPartitionIdentity &right
) {
    return left.slot == right.slot && left.address == right.address &&
        left.size == right.size;
}

bool otaPartitionValidForMigration(const OtaPartitionIdentity &partition) {
    return partition.size == kMigrationOperationalPartitionBytes &&
        ((partition.slot == OtaImageSlot::Ota0 &&
          partition.address == kMigrationOta0PartitionAddress) ||
         (partition.slot == OtaImageSlot::Ota1 &&
          partition.address == kMigrationOta1PartitionAddress));
}

bool otaCapabilityValidForMigration(
    const OtaImageCapabilityBinding &capability,
    uint32_t image_size
) {
    return bytesEqual(capability.product_id, kRangeLinkOtaProductId,
                      sizeof(capability.product_id)) &&
        capability.verified_image_length == image_size && image_size != 0 &&
        otaImageRoleContractValid(
            capability.role, capability.reader_abi,
            capability.writer_schema, capability.readable_schema_mask,
            capability.journal_abi, capability.authority_abi,
            capability.feature_mask);
}

bool terminalStateValid(OtaTerminalImageState state) {
    return state == OtaTerminalImageState::Valid ||
        state == OtaTerminalImageState::Invalid ||
        state == OtaTerminalImageState::Aborted;
}

bool terminalImageIntrinsicValid(const OtaTerminalImageIdentity &image) {
    return otaPartitionValidForMigration(image.partition) &&
        image.image_size <= image.partition.size &&
        image.software_version != 0 && image.secure_version != 0 &&
        !bytesAreZero(image.image_digest, sizeof(image.image_digest)) &&
        terminalStateValid(image.state) &&
        otaCapabilityValidForMigration(image.capability, image.image_size);
}

bool terminalImageEqual(
    const OtaTerminalImageIdentity &left,
    const OtaTerminalImageIdentity &right
) {
    return otaPartitionEqualLocal(left.partition, right.partition) &&
        left.image_size == right.image_size &&
        bytesEqual(left.image_digest, right.image_digest,
                   sizeof(left.image_digest)) &&
        left.software_version == right.software_version &&
        left.secure_version == right.secure_version &&
        left.state == right.state &&
        bytesEqual(left.capability.product_id,
                   right.capability.product_id,
                   sizeof(left.capability.product_id)) &&
        left.capability.role == right.capability.role &&
        left.capability.reader_abi == right.capability.reader_abi &&
        left.capability.writer_schema == right.capability.writer_schema &&
        left.capability.readable_schema_mask ==
            right.capability.readable_schema_mask &&
        left.capability.journal_abi == right.capability.journal_abi &&
        left.capability.authority_abi == right.capability.authority_abi &&
        left.capability.feature_mask == right.capability.feature_mask &&
        left.capability.verified_image_length ==
            right.capability.verified_image_length;
}

bool terminalReceiptEqual(
    const OtaTerminalReceipt &left,
    const OtaTerminalReceipt &right
) {
    return left.journal_generation == right.journal_generation &&
        left.phase == right.phase &&
        left.transaction_kind == right.transaction_kind &&
        bytesEqual(left.transaction_digest, right.transaction_digest,
                   sizeof(left.transaction_digest)) &&
        left.predecessor_receipt.journal_generation ==
            right.predecessor_receipt.journal_generation &&
        left.predecessor_receipt.phase ==
            right.predecessor_receipt.phase &&
        left.predecessor_receipt.transaction_kind ==
            right.predecessor_receipt.transaction_kind &&
        bytesEqual(left.predecessor_receipt.transaction_digest,
                   right.predecessor_receipt.transaction_digest,
                   sizeof(left.predecessor_receipt.transaction_digest)) &&
        bytesEqual(left.board_id, right.board_id,
                   sizeof(left.board_id)) &&
        otaPartitionEqualLocal(left.running_partition,
                               right.running_partition) &&
        otaPartitionEqualLocal(left.boot_partition,
                               right.boot_partition) &&
        left.hardware_secure_floor_observed ==
            right.hardware_secure_floor_observed &&
        left.hardware_secure_floor == right.hardware_secure_floor &&
        terminalImageEqual(left.source, right.source) &&
        terminalImageEqual(left.target, right.target) &&
        left.protected_state == right.protected_state &&
        left.board_identity_provisioned ==
            right.board_identity_provisioned &&
        left.persistent_state_generation ==
            right.persistent_state_generation &&
        bytesEqual(left.persistent_state_digest,
                   right.persistent_state_digest,
                   sizeof(left.persistent_state_digest)) &&
        left.persistent_installed_software_version ==
            right.persistent_installed_software_version &&
        left.persistent_minimum_secure_version ==
            right.persistent_minimum_secure_version &&
        left.ota_pending_confirmation ==
            right.ota_pending_confirmation &&
        left.ota_pending_partition == right.ota_pending_partition &&
        left.ota_pending_software_version ==
            right.ota_pending_software_version &&
        left.ota_pending_secure_version ==
            right.ota_pending_secure_version &&
        bytesEqual(left.ota_pending_image_digest,
                   right.ota_pending_image_digest,
                   sizeof(left.ota_pending_image_digest));
}

bool receiptPendingEmpty(const OtaTerminalReceipt &receipt) {
    return !receipt.ota_pending_confirmation &&
        receipt.ota_pending_partition == OtaImageSlot::Ota0 &&
        receipt.ota_pending_software_version == 0 &&
        receipt.ota_pending_secure_version == 0 &&
        bytesAreZero(receipt.ota_pending_image_digest,
                     sizeof(receipt.ota_pending_image_digest));
}

bool receiptEnvelopeValid(
    const MigrationAuthorityRecord &current,
    const OtaTerminalReceipt &receipt
) {
    return receipt.journal_generation != 0 &&
        !bytesAreZero(receipt.transaction_digest,
                      sizeof(receipt.transaction_digest)) &&
        receipt.board_identity_provisioned &&
        bytesEqual(receipt.board_id, current.board_id,
                   sizeof(receipt.board_id)) &&
        receipt.hardware_secure_floor_observed &&
        receipt.protected_state == OtaObservedProtectedRootState::Loaded &&
        receiptPendingEmpty(receipt) &&
        terminalImageIntrinsicValid(receipt.source) &&
        terminalImageIntrinsicValid(receipt.target) &&
        receipt.source.partition.slot != receipt.target.partition.slot &&
        receipt.source.secure_version == receipt.target.secure_version &&
        receipt.source.secure_version == receipt.hardware_secure_floor &&
        receipt.persistent_state_generation != 0 &&
        !bytesAreZero(receipt.persistent_state_digest,
                      sizeof(receipt.persistent_state_digest)) &&
        receipt.persistent_minimum_secure_version != 0;
}

bool terminalImageToMigrationIdentity(
    const OtaTerminalImageIdentity &image,
    MigrationRescueIdentity &identity
) {
    CryptoProvider::secureZero(&identity, sizeof(identity));
    if (!terminalImageIntrinsicValid(image)) return false;
    identity.partition_type = kMigrationAppPartitionType;
    identity.partition_subtype = image.partition.slot == OtaImageSlot::Ota0
        ? kMigrationOta0PartitionSubtype
        : kMigrationOta1PartitionSubtype;
    identity.reader_abi = image.capability.reader_abi;
    identity.partition_address = image.partition.address;
    identity.partition_size = image.partition.size;
    identity.image_length = image.image_size;
    identity.secure_version = image.secure_version;
    identity.software_version = image.software_version;
    memcpy(identity.image_sha256, image.image_digest,
           sizeof(identity.image_sha256));
    return true;
}

bool terminalImageMatchesMigrationIdentity(
    const OtaTerminalImageIdentity &image,
    const MigrationRescueIdentity &identity,
    OtaImageRole expected_role,
    OtaTerminalImageState expected_state
) {
    MigrationRescueIdentity converted = {};
    const bool matches =
        image.capability.role == expected_role &&
        image.state == expected_state &&
        terminalImageToMigrationIdentity(image, converted) &&
        rescueEqual(converted, identity);
    CryptoProvider::secureZero(&converted, sizeof(converted));
    return matches;
}

bool receiptFrozenRootMatches(
    const MigrationAuthorityRecord &current,
    const OtaTerminalReceipt &receipt
) {
    return receipt.persistent_state_generation ==
            current.source.storage_generation &&
        bytesEqual(receipt.persistent_state_digest,
                   current.source.image_sha256,
                   sizeof(receipt.persistent_state_digest)) &&
        receipt.persistent_installed_software_version ==
            current.primary_image.software_version &&
        receipt.persistent_minimum_secure_version ==
            current.secure_floor.source_image_secure_version &&
        receipt.hardware_secure_floor ==
            current.secure_floor.observed_hardware_secure_floor;
}

MigrationOtaJournalIdentity otaIdentityFromReceipt(
    const OtaTerminalReceipt &receipt,
    MigrationBoundOtaPhase phase
) {
    MigrationOtaJournalIdentity identity = {};
    identity.generation = receipt.journal_generation;
    identity.phase = phase;
    memcpy(identity.transaction_digest, receipt.transaction_digest,
           sizeof(identity.transaction_digest));
    return identity;
}

bool receiptIdentityMatches(
    const MigrationOtaJournalIdentity &identity,
    const OtaTerminalReceipt &receipt,
    MigrationBoundOtaPhase phase
) {
    const MigrationOtaJournalIdentity expected =
        otaIdentityFromReceipt(receipt, phase);
    return otaIdentityEqual(identity, expected);
}

bool receiptRunningAndBootAre(
    const OtaTerminalReceipt &receipt,
    const OtaPartitionIdentity &partition
);

bool compatibilityReceiptAnchorsRescueValidation(
    const MigrationAuthorityRecord &current,
    const OtaTerminalReceipt &receipt
) {
    return (current.phase == MigrationPhase::Legacy ||
            current.phase == MigrationPhase::ShadowValidated) &&
        recordFieldsValid(current) && receiptEnvelopeValid(current, receipt) &&
        receipt.phase == OtaJournalPhase::Confirmed &&
        receipt.transaction_kind == OtaTransactionKind::CompatibilityUpdate &&
        receiptIdentityMatches(
            current.primary_ota, receipt,
            MigrationBoundOtaPhase::Confirmed) &&
        receiptIdentityMatches(
            current.ota_journal, receipt,
            MigrationBoundOtaPhase::Confirmed) &&
        terminalImageMatchesMigrationIdentity(
            receipt.target, current.primary_image,
            OtaImageRole::CompatibilityOperational,
            OtaTerminalImageState::Valid) &&
        receiptRunningAndBootAre(receipt, receipt.target.partition) &&
        receiptFrozenRootMatches(current, receipt);
}

bool receiptRunningAndBootAre(
    const OtaTerminalReceipt &receipt,
    const OtaPartitionIdentity &partition
) {
    return otaPartitionEqualLocal(receipt.running_partition, partition) &&
        otaPartitionEqualLocal(receipt.boot_partition, partition);
}

bool receiptSourceAndTargetMatchPreActiveRoot(
    const MigrationAuthorityRecord &current,
    const OtaTerminalReceipt &receipt
) {
    return terminalImageMatchesMigrationIdentity(
               receipt.source, current.primary_image,
               OtaImageRole::CompatibilityOperational,
               OtaTerminalImageState::Valid) &&
        terminalImageMatchesMigrationIdentity(
               receipt.target, current.rescue,
               OtaImageRole::V5RescueMigrator,
               OtaTerminalImageState::Valid) &&
        receiptFrozenRootMatches(current, receipt);
}

bool receiptContinuesAcceptedParkedRescue(
    const MigrationAuthorityRecord &current,
    const OtaTerminalReceipt &receipt
) {
    return receipt.predecessor_receipt.journal_generation ==
            current.ota_journal.generation &&
        receipt.predecessor_receipt.phase ==
            OtaJournalPhase::RescueParked &&
        receipt.predecessor_receipt.transaction_kind ==
            OtaTransactionKind::RescueValidation &&
        bytesEqual(receipt.predecessor_receipt.transaction_digest,
                   current.ota_journal.transaction_digest,
                   sizeof(current.ota_journal.transaction_digest));
}

bool receiptPurposeAllowed(
    const MigrationAuthorityRecord &current,
    MigrationReceiptKind kind,
    OtaAuthorityAcceptancePurpose purpose,
    const OtaTerminalReceipt &receipt
) {
    if (purpose == OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt) {
        return true;
    }
    if (purpose == OtaAuthorityAcceptancePurpose::BeginRescueValidation) {
        return kind == MigrationReceiptKind::Primary &&
            current.phase == MigrationPhase::Legacy &&
            receipt.phase == OtaJournalPhase::Confirmed &&
            receipt.transaction_kind ==
                OtaTransactionKind::CompatibilityUpdate;
    }
    if (purpose ==
            OtaAuthorityAcceptancePurpose::BeginParkedRescueMaintenance) {
        return kind == MigrationReceiptKind::ParkedRescue &&
            current.phase == MigrationPhase::CutoverArmed &&
            receipt.phase == OtaJournalPhase::RescueParked &&
            receipt.transaction_kind == OtaTransactionKind::RescueValidation;
    }
    const bool maintenance_or_recovery =
        kind == MigrationReceiptKind::Maintenance ||
        kind == MigrationReceiptKind::Recovery;
    if (purpose ==
            OtaAuthorityAcceptancePurpose::AcquireRescueMaintenanceLease) {
        return maintenance_or_recovery &&
            current.phase == MigrationPhase::CutoverArmed &&
            (receipt.phase == OtaJournalPhase::RescueMaintenance ||
             receipt.phase == OtaJournalPhase::RescueRecoveryMaintenance ||
             receipt.phase ==
                OtaJournalPhase::RescueReturnRecoveryMaintenance);
    }
    return purpose == OtaAuthorityAcceptancePurpose::BeginRescueToOperational &&
        maintenance_or_recovery &&
        current.phase == MigrationPhase::CutoverArmed &&
        (receipt.phase == OtaJournalPhase::RescueMaintenance ||
         receipt.phase == OtaJournalPhase::RescueRecoveryMaintenance ||
         receipt.phase ==
            OtaJournalPhase::RescueReturnRecoveryMaintenance);
}

bool terminalImageMatchesMigrationWithRollbackState(
    const OtaTerminalImageIdentity &image,
    const MigrationRescueIdentity &identity,
    OtaImageRole expected_role
) {
    if (image.state != OtaTerminalImageState::Invalid &&
        image.state != OtaTerminalImageState::Aborted) {
        return false;
    }
    MigrationRescueIdentity converted = {};
    const bool matches = image.capability.role == expected_role &&
        terminalImageToMigrationIdentity(image, converted) &&
        rescueEqual(converted, identity);
    CryptoProvider::secureZero(&converted, sizeof(converted));
    return matches;
}

bool terminalImagePartitionMatchesMigration(
    const OtaTerminalImageIdentity &image,
    const MigrationRescueIdentity &identity,
    OtaImageRole expected_role
) {
    return image.capability.role == expected_role &&
        image.partition.address == identity.partition_address &&
        image.partition.size == identity.partition_size &&
        ((image.partition.slot == OtaImageSlot::Ota0 &&
          identity.partition_subtype == kMigrationOta0PartitionSubtype) ||
         (image.partition.slot == OtaImageSlot::Ota1 &&
          identity.partition_subtype == kMigrationOta1PartitionSubtype));
}

bool authorityReceiptBinding(
    const MigrationAuthorityRecord &current,
    const OtaTerminalReceipt &receipt,
    MigrationReceiptKind &kind,
    MigrationEvidencePurpose &purpose
) {
    if (!recordFieldsValid(current) ||
        !receiptEnvelopeValid(current, receipt)) {
        return false;
    }
    if (!secureFloorEmpty(current.secure_floor) &&
        (receipt.hardware_secure_floor !=
             current.secure_floor.observed_hardware_secure_floor ||
         receipt.source.secure_version !=
             current.secure_floor.source_image_secure_version ||
         receipt.target.secure_version !=
             current.secure_floor.source_image_secure_version)) {
        return false;
    }

    if (receipt.phase == OtaJournalPhase::Confirmed &&
        receipt.transaction_kind == OtaTransactionKind::CompatibilityUpdate &&
        (current.phase == MigrationPhase::Legacy ||
         current.phase == MigrationPhase::ShadowValidated) &&
        receiptIdentityMatches(
            current.primary_ota, receipt,
            MigrationBoundOtaPhase::Confirmed) &&
        receiptIdentityMatches(
            current.ota_journal, receipt,
            MigrationBoundOtaPhase::Confirmed) &&
        terminalImageMatchesMigrationIdentity(
            receipt.target, current.primary_image,
            OtaImageRole::CompatibilityOperational,
            OtaTerminalImageState::Valid) &&
        receiptRunningAndBootAre(receipt, receipt.target.partition) &&
        receipt.persistent_state_generation ==
            current.source.storage_generation &&
        bytesEqual(receipt.persistent_state_digest,
                   current.source.image_sha256,
                   sizeof(receipt.persistent_state_digest)) &&
        receipt.persistent_installed_software_version ==
            current.primary_image.software_version &&
        receipt.persistent_minimum_secure_version ==
            current.secure_floor.source_image_secure_version) {
        kind = MigrationReceiptKind::Primary;
        purpose = MigrationEvidencePurpose::CompatibilityReceipt;
        return true;
    }

    if (receipt.phase == OtaJournalPhase::RescueParked &&
        receipt.transaction_kind == OtaTransactionKind::RescueValidation &&
        (current.phase == MigrationPhase::RescueVerified ||
         current.phase == MigrationPhase::CutoverArmed) &&
        receiptIdentityMatches(
            current.ota_journal, receipt,
            MigrationBoundOtaPhase::ParkedRescueConfirmed) &&
        receiptSourceAndTargetMatchPreActiveRoot(current, receipt) &&
        receiptRunningAndBootAre(receipt, receipt.source.partition)) {
        kind = MigrationReceiptKind::ParkedRescue;
        purpose = MigrationEvidencePurpose::ParkedRescueReceipt;
        return true;
    }

    if (receipt.phase ==
            OtaJournalPhase::RescueReturnRecoveryMaintenance &&
        receipt.transaction_kind == OtaTransactionKind::RescueValidation &&
        (current.phase == MigrationPhase::RescueVerified ||
         current.phase == MigrationPhase::CutoverArmed) &&
        receiptIdentityMatches(
            current.ota_journal, receipt,
            MigrationBoundOtaPhase::
                RescueReturnRecoveryMaintenanceConfirmed) &&
        terminalImageMatchesMigrationWithRollbackState(
            receipt.source, current.primary_image,
            OtaImageRole::CompatibilityOperational) &&
        terminalImageMatchesMigrationIdentity(
            receipt.target, current.rescue,
            OtaImageRole::V5RescueMigrator,
            OtaTerminalImageState::Valid) &&
        receiptFrozenRootMatches(current, receipt) &&
        receiptRunningAndBootAre(receipt, receipt.target.partition)) {
        kind = MigrationReceiptKind::Recovery;
        purpose = MigrationEvidencePurpose::RescueReturnRecoveryReceipt;
        return true;
    }

    if (receipt.phase == OtaJournalPhase::RescueMaintenance &&
        receipt.transaction_kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance &&
        current.phase == MigrationPhase::CutoverArmed &&
        receiptIdentityMatches(
            current.maintenance_ota, receipt,
            MigrationBoundOtaPhase::RescueMaintenanceConfirmed) &&
        receiptSourceAndTargetMatchPreActiveRoot(current, receipt) &&
        receiptRunningAndBootAre(receipt, receipt.target.partition) &&
        receiptContinuesAcceptedParkedRescue(current, receipt)) {
        kind = MigrationReceiptKind::Maintenance;
        purpose = MigrationEvidencePurpose::RescueMaintenanceReceipt;
        return true;
    }

    if (receipt.phase == OtaJournalPhase::RescueRecoveryMaintenance &&
        receipt.transaction_kind == OtaTransactionKind::RescueToOperational &&
        current.phase == MigrationPhase::CutoverArmed &&
        receiptIdentityMatches(
            current.maintenance_ota, receipt,
            MigrationBoundOtaPhase::
                RescueRecoveryMaintenanceConfirmed) &&
        terminalImageMatchesMigrationIdentity(
            receipt.source, current.rescue,
            OtaImageRole::V5RescueMigrator,
            OtaTerminalImageState::Valid) &&
        terminalImagePartitionMatchesMigration(
            receipt.target, current.primary_image,
            OtaImageRole::V5Operational) &&
        (receipt.target.state == OtaTerminalImageState::Invalid ||
         receipt.target.state == OtaTerminalImageState::Aborted) &&
        receiptFrozenRootMatches(current, receipt) &&
        receiptRunningAndBootAre(receipt, receipt.source.partition)) {
        kind = MigrationReceiptKind::Recovery;
        purpose = MigrationEvidencePurpose::RescueRecoveryReceipt;
        return true;
    }

    if (receipt.phase == OtaJournalPhase::Confirmed &&
        receipt.transaction_kind == OtaTransactionKind::RescueToOperational &&
        current.phase == MigrationPhase::Active &&
        receiptIdentityMatches(
            current.primary_ota, receipt,
            MigrationBoundOtaPhase::OperationalConfirmed) &&
        terminalImageMatchesMigrationIdentity(
            receipt.source, current.rescue,
            OtaImageRole::V5RescueMigrator,
            OtaTerminalImageState::Valid) &&
        terminalImageMatchesMigrationIdentity(
            receipt.target, current.primary_image,
            OtaImageRole::V5Operational,
            OtaTerminalImageState::Valid) &&
        receiptRunningAndBootAre(receipt, receipt.target.partition) &&
        receipt.persistent_state_generation ==
            current.source.storage_generation &&
        bytesEqual(receipt.persistent_state_digest,
                   current.source.image_sha256,
                   sizeof(receipt.persistent_state_digest)) &&
        receipt.persistent_minimum_secure_version ==
            current.secure_floor.source_image_secure_version) {
        kind = MigrationReceiptKind::Primary;
        purpose = MigrationEvidencePurpose::ActiveOperationalCutover;
        return true;
    }
    return false;
}

bool receiptIdentityChanged(
    const MigrationAuthorityRecord &current,
    const MigrationAuthorityRecord &next
) {
    return !otaIdentityEqual(current.ota_journal, next.ota_journal) ||
        !otaIdentityEqual(current.primary_ota, next.primary_ota) ||
        !otaIdentityEqual(current.maintenance_ota, next.maintenance_ota);
}

bool bootstrapIdentityValid(const MigrationBootstrapIdentity &bootstrap) {
    if (bootstrap.board_epoch == 0 ||
        bytesAreZero(bootstrap.board_id, sizeof(bootstrap.board_id)) ||
        !sourceValid(bootstrap.legacy_source, bootstrap.board_epoch)) {
        return false;
    }
    if (bootstrap.proof_kind ==
        MigrationBootstrapProofKind::ConfirmedCompatibilityImage) {
        return rescueValid(
                bootstrap.compatibility_image, kMigrationV5ReaderAbi) &&
            rescueEmpty(bootstrap.failed_compatibility_image) &&
            secureFloorValid(bootstrap.secure_floor,
                             bootstrap.compatibility_image) &&
            bootstrap.compatibility_ota.phase ==
                MigrationBoundOtaPhase::Confirmed &&
            otaConfirmed(bootstrap.compatibility_ota);
    }
    if (bootstrap.proof_kind ==
        MigrationBootstrapProofKind::LegacyConfirmedCompatibilityBridge) {
        return rescueValid(
                bootstrap.compatibility_image, kMigrationV5ReaderAbi) &&
            rescueEmpty(bootstrap.failed_compatibility_image) &&
            secureFloorValid(bootstrap.secure_floor,
                             bootstrap.compatibility_image) &&
            bootstrap.compatibility_ota.phase ==
                MigrationBoundOtaPhase::CompatibilityBridgeConfirmed &&
            otaConfirmed(bootstrap.compatibility_ota);
    }
    if (bootstrap.proof_kind == MigrationBootstrapProofKind::
            LegacyRollbackCompatibilityBridge) {
        return rescueValid(
                bootstrap.compatibility_image, kMigrationV5ReaderAbi) &&
            rescueValid(
                bootstrap.failed_compatibility_image,
                kMigrationV5ReaderAbi) &&
            rescueOnAlternateSlot(
                bootstrap.compatibility_image,
                bootstrap.failed_compatibility_image) &&
            secureFloorValid(bootstrap.secure_floor,
                             bootstrap.compatibility_image) &&
            bootstrap.failed_compatibility_image.secure_version ==
                bootstrap.secure_floor.source_image_secure_version &&
            bootstrap.compatibility_ota.phase == MigrationBoundOtaPhase::
                CompatibilityRollbackBridgeCompleted &&
            bootstrap.compatibility_ota.generation != 0 &&
            !bytesAreZero(
                bootstrap.compatibility_ota.transaction_digest,
                sizeof(bootstrap.compatibility_ota.transaction_digest));
    }
    return bootstrap.proof_kind ==
            MigrationBootstrapProofKind::FactoryProvisionedAllowedLatch &&
        // A factory seed is an attestation of the exact signed application
        // that is already executing.  An empty image/floor pair cannot be
        // reconciled with the schema-2 lifecycle latch, whose rollback floor
        // is deliberately non-zero and hardware-observed.
        rescueValid(bootstrap.compatibility_image, kMigrationV5ReaderAbi) &&
        rescueEmpty(bootstrap.failed_compatibility_image) &&
        secureFloorValid(bootstrap.secure_floor,
                         bootstrap.compatibility_image) &&
        bootstrap.compatibility_ota.phase == MigrationBoundOtaPhase::None &&
        bootstrap.compatibility_ota.generation == 0 &&
        bytesAreZero(bootstrap.compatibility_ota.transaction_digest,
                     sizeof(bootstrap.compatibility_ota.transaction_digest));
}

bool recordFieldsValid(const MigrationAuthorityRecord &record) {
    if (record.record_generation == 0 || !phaseValid(record.phase) ||
        record.board_epoch == 0 ||
        bytesAreZero(record.board_id, sizeof(record.board_id)) ||
        record.feature_mask != kV5Phase2FeatureMask ||
        !sourceValid(record.source, record.board_epoch) ||
        !otaIdentityValid(record.ota_journal)) {
        return false;
    }

    if (!otaIdentityValid(record.primary_ota) ||
        !otaIdentityValid(record.maintenance_ota)) return false;
    if (record.phase == MigrationPhase::Legacy) {
        const bool factory = record.ota_journal.phase ==
                MigrationBoundOtaPhase::None &&
            record.primary_ota.phase == MigrationBoundOtaPhase::None &&
            // Factory provisioning preserves the immutable identity of the
            // shipped application and the exact pre-burned hardware floor.
            // OTA identities remain None because no field OTA occurred.
            rescueValid(record.primary_image, kMigrationV5ReaderAbi) &&
            rescueEmpty(record.rescue) &&
            secureFloorValid(record.secure_floor, record.primary_image);
        const bool compatibility =
            (record.ota_journal.phase ==
                 MigrationBoundOtaPhase::CompatibilityBridgeConfirmed ||
             record.ota_journal.phase ==
                 MigrationBoundOtaPhase::Confirmed) &&
            record.primary_ota.phase == record.ota_journal.phase &&
            otaIdentityEqual(record.ota_journal, record.primary_ota) &&
            rescueValid(record.primary_image, kMigrationV5ReaderAbi) &&
            rescueEmpty(record.rescue) &&
            secureFloorValid(record.secure_floor, record.primary_image);
        const bool rollback = record.ota_journal.phase ==
                MigrationBoundOtaPhase::
                    CompatibilityRollbackBridgeCompleted &&
            otaIdentityEqual(record.ota_journal, record.primary_ota) &&
            rescueValid(record.primary_image, kMigrationV5ReaderAbi) &&
            rescueValid(record.rescue, kMigrationV5ReaderAbi) &&
            rescueOnAlternateSlot(record.primary_image, record.rescue) &&
            secureFloorValid(record.secure_floor, record.primary_image) &&
            record.rescue.secure_version ==
                record.secure_floor.source_image_secure_version;
        return record.required_reader_abi == 0 &&
            v5ActivationIdIsZero(record.activation_id) &&
            capsuleReferenceEmpty(record.capsule) &&
            maintenanceIntentEmpty(record.maintenance_intent) &&
            record.maintenance_ota.phase == MigrationBoundOtaPhase::None &&
            (factory || compatibility || rollback);
    }
    if (record.required_reader_abi != kMigrationV5ReaderAbi ||
        v5ActivationIdIsZero(record.activation_id) ||
        !capsuleReferenceValid(record.capsule, record.activation_id)) {
        return false;
    }
    if (!secureFloorValid(record.secure_floor, record.primary_image)) {
        return false;
    }
    if (record.capsule.payload_storage_generation <
        record.source.storage_generation) {
        return false;
    }
    if (record.phase != MigrationPhase::Active &&
        record.capsule.payload_storage_generation !=
            record.source.storage_generation) {
        return false;
    }
    if (record.phase == MigrationPhase::ShadowValidated) {
        return rescueEmpty(record.rescue) &&
            maintenanceIntentEmpty(record.maintenance_intent) &&
            record.maintenance_ota.phase == MigrationBoundOtaPhase::None &&
            rescueValid(record.primary_image, kMigrationV5ReaderAbi) &&
            (record.ota_journal.phase ==
                 MigrationBoundOtaPhase::CompatibilityBridgeConfirmed ||
             record.ota_journal.phase ==
                 MigrationBoundOtaPhase::Confirmed) &&
            record.primary_ota.phase == record.ota_journal.phase &&
            otaIdentityEqual(record.ota_journal, record.primary_ota) &&
            otaConfirmed(record.ota_journal);
    }
    if (!rescueValid(record.rescue, record.required_reader_abi) ||
        !rescueValid(record.primary_image, record.required_reader_abi) ||
        !rescueOnAlternateSlot(record.primary_image, record.rescue) ||
        record.rescue.secure_version !=
            record.secure_floor.source_image_secure_version ||
        record.primary_image.secure_version !=
            record.secure_floor.source_image_secure_version ||
        !rescueValidationReceiptPhase(record.ota_journal.phase) ||
        !otaConfirmed(record.ota_journal)) {
        return false;
    }
    if (record.phase == MigrationPhase::RescueVerified) {
        return (record.primary_ota.phase ==
                    MigrationBoundOtaPhase::CompatibilityBridgeConfirmed ||
                record.primary_ota.phase ==
                    MigrationBoundOtaPhase::Confirmed) &&
            maintenanceIntentEmpty(record.maintenance_intent) &&
            record.maintenance_ota.phase == MigrationBoundOtaPhase::None;
    }
    if (!maintenanceIntentValid(record.maintenance_intent,
                                record.primary_image, record.rescue)) {
        return false;
    }
    if (record.phase == MigrationPhase::CutoverArmed) {
        const bool maintenance_receipt =
            record.maintenance_ota.phase == MigrationBoundOtaPhase::None ||
            rescueMaintenanceReceiptPhase(record.maintenance_ota.phase);
        return maintenance_receipt && (record.primary_ota.phase ==
                MigrationBoundOtaPhase::CompatibilityBridgeConfirmed ||
            record.primary_ota.phase ==
                MigrationBoundOtaPhase::Confirmed);
    }
    return record.primary_ota.phase ==
            MigrationBoundOtaPhase::OperationalConfirmed &&
        (rescueMaintenanceReceiptPhase(record.maintenance_ota.phase) ||
         record.ota_journal.phase == MigrationBoundOtaPhase::
            RescueReturnRecoveryMaintenanceConfirmed);
}

bool commitEvidenceVerified(
    const MigrationAuthorityRecord *current,
    const MigrationAuthorityRecord &next,
    MigrationEvidenceVerifier *verifier
) {
    const bool first_active = next.phase == MigrationPhase::Active &&
        (current == nullptr || current->phase != MigrationPhase::Active);
    const bool active_rotation = current != nullptr &&
        current->phase == MigrationPhase::Active &&
        next.phase == MigrationPhase::Active &&
        (!rescueEqual(current->rescue, next.rescue) ||
         !rescueEqual(current->primary_image, next.primary_image) ||
         !otaIdentityEqual(current->ota_journal, next.ota_journal) ||
         !otaIdentityEqual(current->primary_ota, next.primary_ota) ||
         !maintenanceIntentEqual(current->maintenance_intent,
                                 next.maintenance_intent));
    if (first_active || active_rotation) {
        return verifier != nullptr && verifier->verifyMigrationEvidence(
            MigrationEvidencePurpose::ActiveOperationalCutover,
            MigrationReceiptKind::Primary, next);
    }

    const bool first_armed = next.phase == MigrationPhase::CutoverArmed &&
        (current == nullptr || current->phase !=
            MigrationPhase::CutoverArmed);
    if (first_armed) {
        const bool recovery = next.ota_journal.phase ==
            MigrationBoundOtaPhase::
                RescueReturnRecoveryMaintenanceConfirmed;
        return verifier != nullptr && verifier->verifyMigrationEvidence(
            recovery ? MigrationEvidencePurpose::ArmRescueRecovery
                     : MigrationEvidencePurpose::EnterRescueMaintenance,
            recovery ? MigrationReceiptKind::Recovery
                     : MigrationReceiptKind::ParkedRescue,
            next);
    }

    const bool maintenance_receipt_changed =
        rescueMaintenanceReceiptPhase(next.maintenance_ota.phase) &&
        (current == nullptr || !otaIdentityEqual(
            current->maintenance_ota, next.maintenance_ota));
    if (maintenance_receipt_changed) {
        const bool recovery = next.maintenance_ota.phase ==
            MigrationBoundOtaPhase::RescueRecoveryMaintenanceConfirmed;
        return verifier != nullptr && verifier->verifyMigrationEvidence(
            recovery ? MigrationEvidencePurpose::RescueRecoveryReceipt
                     : MigrationEvidencePurpose::RescueMaintenanceReceipt,
            recovery ? MigrationReceiptKind::Recovery
                     : MigrationReceiptKind::Maintenance,
            next);
    }

    const bool parked_changed =
        rescueValidationReceiptPhase(next.ota_journal.phase) &&
        (current == nullptr ||
         !otaIdentityEqual(current->ota_journal, next.ota_journal) ||
         !rescueEqual(current->rescue, next.rescue));
    if (parked_changed) {
        const bool recovery = next.ota_journal.phase ==
            MigrationBoundOtaPhase::
                RescueReturnRecoveryMaintenanceConfirmed;
        return verifier != nullptr && verifier->verifyMigrationEvidence(
            recovery
                ? MigrationEvidencePurpose::RescueReturnRecoveryReceipt
                : MigrationEvidencePurpose::ParkedRescueReceipt,
            recovery ? MigrationReceiptKind::Recovery
                     : MigrationReceiptKind::ParkedRescue,
            next);
    }

    const bool compatibility_changed =
        (next.ota_journal.phase ==
             MigrationBoundOtaPhase::CompatibilityBridgeConfirmed ||
         next.ota_journal.phase == MigrationBoundOtaPhase::
             CompatibilityRollbackBridgeCompleted ||
         next.ota_journal.phase == MigrationBoundOtaPhase::Confirmed) &&
        (current == nullptr ||
         !otaIdentityEqual(current->ota_journal, next.ota_journal) ||
         !rescueEqual(current->primary_image, next.primary_image));
    if (compatibility_changed) {
        const MigrationEvidencePurpose purpose =
            next.ota_journal.phase ==
                    MigrationBoundOtaPhase::CompatibilityBridgeConfirmed
                ? MigrationEvidencePurpose::CompatibilityBridge
                : next.ota_journal.phase == MigrationBoundOtaPhase::
                        CompatibilityRollbackBridgeCompleted
                    ? MigrationEvidencePurpose::
                        CompatibilityRollbackBridge
                : MigrationEvidencePurpose::CompatibilityReceipt;
        return verifier != nullptr && verifier->verifyMigrationEvidence(
            purpose,
            MigrationReceiptKind::Primary, next);
    }
    if (next.ota_journal.phase != MigrationBoundOtaPhase::None) return true;
    return next.phase == MigrationPhase::Legacy &&
        (current == nullptr ||
         (current->phase == MigrationPhase::Legacy &&
          current->ota_journal.phase == MigrationBoundOtaPhase::None));
}

uint32_t authorityCrc(const uint8_t *image, size_t length) {
    uint32_t value = UINT32_C(0xFFFFFFFF);
    for (size_t index = 0; index < length; ++index) {
        const uint8_t byte =
            index >= kAuthorityCrcOffset && index < kAuthorityCrcOffset + 4U
                ? 0U
                : image[index];
        value ^= byte;
        for (uint8_t bit = 0; bit < 8; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(
                -(static_cast<int32_t>(value & 1U)));
            value = (value >> 1U) ^ (UINT32_C(0xEDB88320) & mask);
        }
    }
    return ~value;
}

uint32_t commitCrc(const uint8_t *image, size_t length) {
    uint32_t value = UINT32_C(0xFFFFFFFF);
    for (size_t index = 0; index < length; ++index) {
        const uint8_t byte =
            index >= kCommitCrcOffset && index < kCommitCrcOffset + 4U
                ? 0U
                : image[index];
        value ^= byte;
        for (uint8_t bit = 0; bit < 8; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(
                -(static_cast<int32_t>(value & 1U)));
            value = (value >> 1U) ^ (UINT32_C(0xEDB88320) & mask);
        }
    }
    return ~value;
}

MigrationAuthorityStatus hashImage(
    const uint8_t *image,
    size_t length,
    uint8_t digest[kV5DigestBytes]
) {
    if (image == nullptr || digest == nullptr || length == 0) {
        return MigrationAuthorityStatus::InvalidArgument;
    }
    const ByteSpan span = {image, length};
    const CryptoStatus status = CryptoProvider::sha256(&span, 1, digest);
    if (status == CryptoStatus::Ok) return MigrationAuthorityStatus::Ok;
    return status == CryptoStatus::ResourceLimit
        ? MigrationAuthorityStatus::ResourceLimit
        : MigrationAuthorityStatus::HashFailure;
}

bool commitStateValid(MigrationAuthorityCommitState state) {
    return state == MigrationAuthorityCommitState::Prepared ||
        state == MigrationAuthorityCommitState::Completed;
}

bool commitRecordFieldsValid(
    const MigrationAuthorityCommitRecord &record
) {
    if (record.journal_generation == 0 ||
        !commitStateValid(record.state) || record.target_slot > 1U ||
        !phaseValid(record.next_phase) || record.next_record_generation == 0 ||
        bytesAreZero(record.next_image_sha256,
                     sizeof(record.next_image_sha256))) {
        return false;
    }
    if (record.previous_present) {
        if (record.previous_slot > 1U ||
            record.previous_slot == record.target_slot ||
            !phaseValid(record.previous_phase) ||
            record.previous_record_generation == 0 ||
            record.previous_record_generation == UINT64_MAX ||
            record.next_record_generation !=
                record.previous_record_generation + 1U ||
            bytesAreZero(record.previous_image_sha256,
                         sizeof(record.previous_image_sha256))) {
            return false;
        }
    } else if (record.previous_slot != kMigrationNoCapsuleSlot ||
               record.previous_phase != MigrationPhase::Legacy ||
               record.previous_record_generation != 0 ||
               !bytesAreZero(record.previous_image_sha256,
                             sizeof(record.previous_image_sha256)) ||
               record.next_record_generation != 1U ||
               record.next_phase != MigrationPhase::Legacy) {
        return false;
    }
    MigrationAuthorityRecord next = {};
    if (decodeMigrationAuthority(
            record.next_authority_image,
            sizeof(record.next_authority_image), next) !=
            MigrationAuthorityStatus::Ok ||
        next.record_generation != record.next_record_generation ||
        next.phase != record.next_phase) {
        return false;
    }
    uint8_t digest[kV5DigestBytes] = {};
    const MigrationAuthorityStatus hashed = hashImage(
        record.next_authority_image, sizeof(record.next_authority_image),
        digest);
    const bool matches = hashed == MigrationAuthorityStatus::Ok &&
        bytesEqual(digest, record.next_image_sha256, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    return matches;
}

bool commitOperationEqual(
    const MigrationAuthorityCommitRecord &left,
    const MigrationAuthorityCommitRecord &right
) {
    return left.target_slot == right.target_slot &&
        left.previous_present == right.previous_present &&
        left.previous_slot == right.previous_slot &&
        left.previous_phase == right.previous_phase &&
        left.next_phase == right.next_phase &&
        left.previous_record_generation ==
            right.previous_record_generation &&
        left.next_record_generation == right.next_record_generation &&
        bytesEqual(left.previous_image_sha256,
                   right.previous_image_sha256,
                   sizeof(left.previous_image_sha256)) &&
        bytesEqual(left.next_image_sha256, right.next_image_sha256,
                   sizeof(left.next_image_sha256)) &&
        bytesEqual(left.next_authority_image, right.next_authority_image,
                   sizeof(left.next_authority_image));
}

bool slotFailureBlocksFallback(MigrationAuthorityStatus status) {
    switch (status) {
        case MigrationAuthorityStatus::Ok:
        case MigrationAuthorityStatus::Empty:
        case MigrationAuthorityStatus::TooShort:
        case MigrationAuthorityStatus::CrcMismatch:
            return false;
        default:
            return true;
    }
}

struct AuthoritySlotInspection {
    MigrationAuthorityStatus status;
    bool valid;
    MigrationAuthorityRecord record;
    MigrationAuthorityMetadata metadata;
};

struct CommitSlotInspection {
    MigrationAuthorityStatus status;
    bool valid;
    MigrationAuthorityCommitRecord record;
    uint8_t image_sha256[kV5DigestBytes];
};

struct AuthorityLoadWorkingFrame final {
    MigrationAuthorityCommitRecord commit_record;
    MigrationAuthorityRecord intended;
    AuthoritySlotInspection previous;
    AuthoritySlotInspection target;
    MigrationAuthorityCommitRecord completed;
    union Alternative final {
        AuthoritySlotInspection roots[2];
        AuthoritySlotInspection peer;
    } alternative;
};

struct AuthorityStorageMatchWorkingFrame final {
    MigrationAuthorityCommitRecord marker;
    AuthoritySlotInspection roots[2];
    AuthoritySlotInspection active;
    AuthoritySlotInspection previous;
};

struct AuthorityCommitWorkingFrame final {
    V5CapsuleMetadata capsule_metadata;
    uint8_t next_digest[kV5DigestBytes];
    MigrationAuthorityCommitRecord prepared;
    AuthoritySlotInspection target;
    MigrationAuthorityCommitRecord completed;
    AuthoritySlotInspection predecessor_readback;
    MigrationOperationalIntentEvidence final_intent_evidence;
};

struct AuthoritySelectCommitWorkingFrame final {
    CommitSlotInspection slots[2];
    MigrationAuthorityCommitRecord readback;
    uint8_t digest[kV5DigestBytes];
};

struct AuthorityEnsureReplicationWorkingFrame final {
    CommitSlotInspection peer;
    MigrationAuthorityCommitRecord selected;
};

struct AuthorityPreTlsWorkingFrame final {
    MigrationLifecycleRootIdentity expected_root;
    MigrationEvidenceVerifier::RescueOtaPreTlsFreshness freshness;
    uint8_t target_authorization[kV5DigestBytes];
};

struct AuthorityOperationalInstallWorkingFrame final {
    MigrationLifecycleRootIdentity expected_root;
    MigrationEvidenceVerifier::OperationalInstallFreshness freshness;
    uint8_t target_authorization[kV5DigestBytes];
};

struct AuthorityConsumeAdmissionWorkingFrame final {
    OtaJournalTransaction transaction;
    MigrationLifecycleRootIdentity expected_root;
    MigrationEvidenceVerifier::OperationalInstallFreshness freshness;
    MigrationRescueOtaSessionClaims live_claims;
};

struct AuthorityAcceptedContinuationWorkingFrame final {
    MigrationLifecycleRootIdentity expected_root;
    OtaTerminalReceipt fresh_receipt;
    OtaReceiptLink calculated_predecessor;
    OtaJournalRecord selected_none;
};

struct AuthorityLifecycleCapsuleWorkingFrame final {
    MigrationLifecycleRootIdentity expected_lifecycle;
    V5CapsuleMetadata capsule_metadata;
};

struct AuthorityBootSelectionWorkingFrame final {
    MigrationLifecycleRootIdentity expected_root;
    OtaJournalRecord selected;
};

struct AuthorityPristineConsumeWorkingFrame final {
    uint8_t expected_canonical[kMigrationLegacyBridgeCanonicalBytes];
    MigrationLifecycleRootIdentity existing_root;
};

struct AuthorityPristineIssueWorkingFrame final {
    LegacyOtaBridgeIdentity identity;
    uint8_t bridge_canonical[kMigrationLegacyBridgeCanonicalBytes];
};

struct AuthorityOtaAcceptanceOuterFrame final {
    OtaTerminalReceipt receipt;
    MigrationAuthorityRecord successor;
    V5CapsuleMetadata capsule;
};

struct AuthorityCutoverReplicationOuterFrame final {
    MigrationAuthorityRecord next;
    MigrationAuthorityMetadata current_metadata;
    MigrationOperationalIntentEvidence intent_evidence;
    uint64_t permit_slot_generations[2];
    uint8_t permit_slot_sha256[2][kV5DigestBytes];
    uint8_t permit_next_sha256[kV5DigestBytes];
};

struct AuthorityPublishActiveOuterFrame final {
    V5CapsuleMetadata candidate;
    MigrationAuthorityRecord next;
};

// Four disjoint banks model the deepest real call path:
// issue acceptance -> commit -> storage verification -> journal selection.
struct AuthorityPrivateWorkingSet final {
    alignas(max_align_t) uint8_t primary[4608];
    alignas(max_align_t) uint8_t secondary[3328];
    alignas(max_align_t) uint8_t tertiary[2304];
    alignas(max_align_t) uint8_t outer[1792];
    bool primary_in_use;
    bool secondary_in_use;
    bool tertiary_in_use;
    bool outer_in_use;
    bool primary_known_zero;
    bool secondary_known_zero;
    bool tertiary_known_zero;
    bool outer_known_zero;
};

#if defined(ARDUINO_ARCH_ESP32)
static_assert(sizeof(AuthorityPrivateWorkingSet) == 12040,
              "authority INTERNAL working-set ABI changed");
static_assert(sizeof(AtomicMigrationAuthorityStore) == 2024,
              "authority owner target ABI changed");
#endif

static_assert(sizeof(AuthorityLoadWorkingFrame) <= 4608,
              "authority load frame exceeds primary bank");
static_assert(sizeof(AuthorityCommitWorkingFrame) <= 4608,
              "authority commit frame exceeds primary bank");
static_assert(sizeof(AuthorityStorageMatchWorkingFrame) <= 3328,
              "authority storage frame exceeds secondary bank");
static_assert(sizeof(AuthorityEnsureReplicationWorkingFrame) <= 3328,
              "authority replication frame exceeds secondary bank");
static_assert(sizeof(AuthoritySelectCommitWorkingFrame) <= 2304,
              "authority selection frame exceeds tertiary bank");
static_assert(sizeof(AuthorityPreTlsWorkingFrame) <= 4608,
              "authority pre-TLS frame exceeds primary bank");
static_assert(sizeof(AuthorityOperationalInstallWorkingFrame) <= 4608,
              "authority operational-install frame exceeds primary bank");
static_assert(sizeof(AuthorityConsumeAdmissionWorkingFrame) <= 4608,
              "authority admission frame exceeds primary bank");
static_assert(sizeof(AuthorityAcceptedContinuationWorkingFrame) <= 4608,
              "authority accepted-continuation frame exceeds primary bank");
static_assert(sizeof(AuthorityLifecycleCapsuleWorkingFrame) <= 4608,
              "authority lifecycle/capsule frame exceeds primary bank");
static_assert(sizeof(AuthorityBootSelectionWorkingFrame) <= 4608,
              "authority boot-selection frame exceeds primary bank");
static_assert(sizeof(AuthorityPristineConsumeWorkingFrame) <= 4608,
              "authority pristine-consume frame exceeds primary bank");
static_assert(sizeof(AuthorityPristineIssueWorkingFrame) <= 4608,
              "authority pristine-issue frame exceeds primary bank");
static_assert(sizeof(AuthorityOtaAcceptanceOuterFrame) <= 1792,
              "authority OTA-acceptance frame exceeds outer bank");
static_assert(sizeof(AuthorityCutoverReplicationOuterFrame) <= 1792,
              "authority cutover-replication frame exceeds outer bank");
static_assert(sizeof(AuthorityPublishActiveOuterFrame) <= 1792,
              "authority active-publication frame exceeds outer bank");

constexpr size_t kAuthorityPrivateWorkingSetPoolCapacity = 2;
constexpr uint32_t kAuthorityWorkingSetPoolTransition = UINT32_MAX;
constexpr uint32_t kAuthorityWorkingSetPoolAnchor = UINT32_C(1);

// State is either empty (0), exclusively transitioning (UINT32_MAX), or a
// ready arena represented by one anchor reference plus one reference per
// lease. The first lease reserves both INTERNAL slots transactionally, before
// any authority operation can observe or mutate protected storage. A nested
// lifecycle authority therefore never allocates after its outer authority has
// committed. The last lease owns the ready -> transition -> empty sequence and
// securely releases the whole arena.
alignas(uint32_t) static uint32_t g_authority_working_set_pool_state = 0;
alignas(uint32_t) static uint32_t g_authority_private_working_set_leased[
    kAuthorityPrivateWorkingSetPoolCapacity];
static AuthorityPrivateWorkingSet *g_authority_private_working_sets[
    kAuthorityPrivateWorkingSetPoolCapacity];

void scrubAuthorityWorkingSet(AuthorityPrivateWorkingSet &working) {
    // Wipe the complete allocation rather than just named fields: the Xtensa
    // layout contains tail padding which can otherwise retain private bytes.
    CryptoProvider::secureZero(&working, sizeof(working));
    working.primary_known_zero = true;
    working.secondary_known_zero = true;
    working.tertiary_known_zero = true;
    working.outer_known_zero = true;
}

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
bool g_authority_working_set_allocation_fail_for_testing = false;
bool g_authority_working_set_second_allocation_fail_for_testing = false;
#endif

#if defined(RANGELINK_NATIVE_TESTING)
MigrationAuthorityWorkingSetAllocationTestSnapshot
    g_authority_working_set_allocation_testing = {
        0, 0, 0, 0, 0, 0, true};
#endif

void releaseAuthorityWorkingSetStorage(AuthorityPrivateWorkingSet *working) {
    if (working == nullptr) return;
    CryptoProvider::secureZero(
        static_cast<void *>(working), sizeof(AuthorityPrivateWorkingSet));
#if defined(RANGELINK_NATIVE_TESTING)
    const uint8_t *const scrubbed =
        reinterpret_cast<const uint8_t *>(working);
    bool zeroized = true;
    for (size_t index = 0; index < sizeof(*working); ++index) {
        zeroized = zeroized && scrubbed[index] == 0U;
    }
    g_authority_working_set_allocation_testing.all_releases_zeroized =
        g_authority_working_set_allocation_testing.
            all_releases_zeroized && zeroized;
    ++g_authority_working_set_allocation_testing.releases;
    if (g_authority_working_set_allocation_testing.live_allocations != 0U) {
        --g_authority_working_set_allocation_testing.live_allocations;
    }
#endif
#if defined(ARDUINO_ARCH_ESP32)
    heap_caps_free(working);
#else
    ::operator delete(working);
#endif
}

AuthorityPrivateWorkingSet *allocateAuthorityWorkingSetStorage(size_t slot) {
    (void)slot;
#if defined(RANGELINK_NATIVE_TESTING)
    ++g_authority_working_set_allocation_testing.allocation_attempts;
    g_authority_working_set_allocation_testing.last_allocation_size =
        sizeof(AuthorityPrivateWorkingSet);
    g_authority_working_set_allocation_testing.last_allocation_alignment =
        alignof(AuthorityPrivateWorkingSet);
#endif
#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    if (g_authority_working_set_allocation_fail_for_testing ||
        (g_authority_working_set_second_allocation_fail_for_testing &&
         slot == 1U)) {
        return nullptr;
    }
#endif

#if defined(ARDUINO_ARCH_ESP32)
    void *const storage = heap_caps_aligned_alloc(
        alignof(AuthorityPrivateWorkingSet),
        sizeof(AuthorityPrivateWorkingSet),
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
#else
    void *const storage = ::operator new(
        sizeof(AuthorityPrivateWorkingSet), std::nothrow);
#endif
    if (storage == nullptr) return nullptr;
    if ((reinterpret_cast<uintptr_t>(storage) %
         alignof(AuthorityPrivateWorkingSet)) != 0U) {
        auto *const misaligned =
            static_cast<AuthorityPrivateWorkingSet *>(storage);
        releaseAuthorityWorkingSetStorage(misaligned);
        return nullptr;
    }
    auto *const working =
        ::new (storage) AuthorityPrivateWorkingSet{};
    scrubAuthorityWorkingSet(*working);
#if defined(RANGELINK_NATIVE_TESTING)
    ++g_authority_working_set_allocation_testing.successful_allocations;
    ++g_authority_working_set_allocation_testing.live_allocations;
#endif
    return working;
}

bool initializeAuthorityWorkingSetArena() {
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(
            &g_authority_working_set_pool_state, &expected,
            kAuthorityWorkingSetPoolTransition, false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return expected != kAuthorityWorkingSetPoolTransition;
    }

    AuthorityPrivateWorkingSet *const first =
        allocateAuthorityWorkingSetStorage(0);
    if (first == nullptr) {
        __atomic_store_n(
            &g_authority_working_set_pool_state, UINT32_C(0),
            __ATOMIC_RELEASE);
        return false;
    }
    AuthorityPrivateWorkingSet *const second =
        allocateAuthorityWorkingSetStorage(1);
    if (second == nullptr) {
        releaseAuthorityWorkingSetStorage(first);
        __atomic_store_n(
            &g_authority_working_set_pool_state, UINT32_C(0),
            __ATOMIC_RELEASE);
        return false;
    }

    g_authority_private_working_sets[0] = first;
    g_authority_private_working_sets[1] = second;
    __atomic_store_n(
        &g_authority_working_set_pool_state,
        kAuthorityWorkingSetPoolAnchor, __ATOMIC_RELEASE);
    return true;
}

bool acquireAuthorityWorkingSetArenaReference() {
    constexpr size_t kMaximumStateClaimAttempts = 4;
    for (size_t attempt = 0; attempt < kMaximumStateClaimAttempts;
         ++attempt) {
        uint32_t state = __atomic_load_n(
            &g_authority_working_set_pool_state, __ATOMIC_ACQUIRE);
        if (state == 0U) {
            if (!initializeAuthorityWorkingSetArena()) return false;
            continue;
        }
        if (state == kAuthorityWorkingSetPoolTransition ||
            state >= kAuthorityWorkingSetPoolAnchor +
                kAuthorityPrivateWorkingSetPoolCapacity) {
            return false;
        }
        if (__atomic_compare_exchange_n(
                &g_authority_working_set_pool_state, &state,
                state + UINT32_C(1), false,
                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return true;
        }
    }
    return false;
}

void releaseAuthorityWorkingSetArenaReference() {
    const uint32_t previous = __atomic_fetch_sub(
        &g_authority_working_set_pool_state, UINT32_C(1),
        __ATOMIC_ACQ_REL);
    if (previous != kAuthorityWorkingSetPoolAnchor + UINT32_C(1)) return;

    uint32_t expected = kAuthorityWorkingSetPoolAnchor;
    if (!__atomic_compare_exchange_n(
            &g_authority_working_set_pool_state, &expected,
            kAuthorityWorkingSetPoolTransition, false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return;
    }

    AuthorityPrivateWorkingSet *const first =
        g_authority_private_working_sets[0];
    AuthorityPrivateWorkingSet *const second =
        g_authority_private_working_sets[1];
    g_authority_private_working_sets[0] = nullptr;
    g_authority_private_working_sets[1] = nullptr;
    releaseAuthorityWorkingSetStorage(first);
    releaseAuthorityWorkingSetStorage(second);
    __atomic_store_n(
        &g_authority_working_set_pool_state, UINT32_C(0),
        __ATOMIC_RELEASE);
}

AuthorityPrivateWorkingSet *acquireAuthorityWorkingSet() {
    if (!acquireAuthorityWorkingSetArenaReference()) return nullptr;
    for (size_t index = 0;
         index < kAuthorityPrivateWorkingSetPoolCapacity; ++index) {
        uint32_t expected = 0;
        if (__atomic_compare_exchange_n(
                &g_authority_private_working_set_leased[index], &expected,
                UINT32_C(1), false,
                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            AuthorityPrivateWorkingSet *const working =
                g_authority_private_working_sets[index];
            if (working == nullptr) {
                __atomic_store_n(
                    &g_authority_private_working_set_leased[index],
                    UINT32_C(0), __ATOMIC_RELEASE);
                releaseAuthorityWorkingSetArenaReference();
                return nullptr;
            }
            scrubAuthorityWorkingSet(*working);
            return working;
        }
    }
    releaseAuthorityWorkingSetArenaReference();
    return nullptr;
}

void releaseAuthorityWorkingSet(AuthorityPrivateWorkingSet *working) {
    if (working == nullptr) return;
    for (size_t slot = 0;
         slot < kAuthorityPrivateWorkingSetPoolCapacity; ++slot) {
        if (working != g_authority_private_working_sets[slot]) continue;
        scrubAuthorityWorkingSet(*working);
        __atomic_store_n(
            &g_authority_private_working_set_leased[slot], UINT32_C(0),
            __ATOMIC_RELEASE);
        releaseAuthorityWorkingSetArenaReference();
        return;
    }
}

[[maybe_unused]] size_t leasedAuthorityWorkingSetCount() {
    size_t count = 0;
    for (size_t index = 0;
         index < kAuthorityPrivateWorkingSetPoolCapacity; ++index) {
        count += __atomic_load_n(
            &g_authority_private_working_set_leased[index],
            __ATOMIC_ACQUIRE) != 0 ? 1U : 0U;
    }
    return count;
}

MigrationAuthorityStatus inspectAuthoritySlot(
    MigrationAuthorityBlobStore &store,
    uint8_t slot,
    uint8_t *workspace,
    size_t workspace_capacity,
    AuthoritySlotInspection &inspection
) {
    CryptoProvider::secureZero(&inspection, sizeof(inspection));
    inspection.status = MigrationAuthorityStatus::Empty;
    size_t length = 0;
    if (!store.readAuthoritySlot(
            slot, workspace, workspace_capacity, length)) {
        inspection.status = MigrationAuthorityStatus::IoFailure;
        return inspection.status;
    }
    if (length == 0) return inspection.status;
    inspection.status = decodeMigrationAuthority(
        workspace, length, inspection.record);
    if (inspection.status != MigrationAuthorityStatus::Ok) {
        return inspection.status;
    }
    inspection.status = hashImage(
        workspace, length, inspection.metadata.image_sha256);
    if (inspection.status != MigrationAuthorityStatus::Ok) {
        return inspection.status;
    }
    inspection.valid = true;
    inspection.metadata.slot = slot;
    inspection.metadata.record_generation =
        inspection.record.record_generation;
    inspection.metadata.phase = inspection.record.phase;
    return inspection.status;
}

bool metadataSameImage(
    const MigrationAuthorityMetadata &left,
    const MigrationAuthorityMetadata &right
) {
    return left.record_generation == right.record_generation &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256));
}

bool recordIdentityStable(
    const MigrationAuthorityRecord &current,
    const MigrationAuthorityRecord &next
) {
    return current.board_epoch == next.board_epoch &&
        bytesEqual(current.board_id, next.board_id,
                   sizeof(current.board_id));
}

MigrationAuthorityStatus selectCommitRecord(
    MigrationAuthorityCommitJournal &journal,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityCommitRecord &selected_record,
    uint8_t &selected_slot,
    AuthorityPrivateWorkingSet &working
);

MigrationAuthorityStatus inspectCommitSlot(
    MigrationAuthorityCommitJournal &journal,
    uint8_t slot,
    uint8_t *workspace,
    size_t workspace_capacity,
    CommitSlotInspection &inspection
);

bool commitTransitionValid(
    const MigrationAuthorityCommitRecord &older,
    const MigrationAuthorityCommitRecord &newer
);

bool authorityInspectionMatches(
    const AuthoritySlotInspection &inspection,
    uint64_t generation,
    const uint8_t expected_sha[kV5DigestBytes]
);

MigrationAuthorityStatus readExactAuthorityRoot(
    MigrationAuthorityBlobStore &store,
    uint8_t slot,
    uint64_t generation,
    const uint8_t expected_sha[kV5DigestBytes],
    uint8_t *workspace,
    size_t workspace_capacity,
    AuthoritySlotInspection &inspection
);

MigrationAuthorityStatus persistCommitRecord(
    MigrationAuthorityCommitJournal &journal,
    uint8_t slot,
    const MigrationAuthorityCommitRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity
);

MigrationAuthorityStatus ensureCompletedCommitReplication(
    MigrationAuthorityCommitJournal &journal,
    uint8_t selected_slot,
    const MigrationAuthorityCommitRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity,
    AuthorityPrivateWorkingSet &working
);

} // namespace

AtomicMigrationAuthorityStore::PrivateWorkingSetOwner::
PrivateWorkingSetOwner()
    : allocation_(nullptr), operation_active_(0) {}

AtomicMigrationAuthorityStore::PrivateWorkingSetOwner::
~PrivateWorkingSetOwner() {
    releaseAuthorityWorkingSet(
        static_cast<AuthorityPrivateWorkingSet *>(allocation_));
    allocation_ = nullptr;
    __atomic_store_n(&operation_active_, UINT32_C(0), __ATOMIC_RELEASE);
}

void *AtomicMigrationAuthorityStore::PrivateWorkingSetOwner::acquire() {
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(
            &operation_active_, &expected, UINT32_C(1), false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return nullptr;
    }
    allocation_ = acquireAuthorityWorkingSet();
    if (allocation_ == nullptr) {
        __atomic_store_n(
            &operation_active_, UINT32_C(0), __ATOMIC_RELEASE);
    }
    return allocation_;
}

void AtomicMigrationAuthorityStore::PrivateWorkingSetOwner::release() {
    if (allocation_ == nullptr) return;
    releaseAuthorityWorkingSet(
        static_cast<AuthorityPrivateWorkingSet *>(allocation_));
    allocation_ = nullptr;
    __atomic_store_n(&operation_active_, UINT32_C(0), __ATOMIC_RELEASE);
}

void *AtomicMigrationAuthorityStore::PrivateWorkingSetOwner::current() const {
    return allocation_;
}

AtomicMigrationAuthorityStore::PrivateWorkingSetOwner::Lease::Lease(
    PrivateWorkingSetOwner &owner
) : owner_(&owner), allocation_(owner.acquire()) {}

AtomicMigrationAuthorityStore::PrivateWorkingSetOwner::Lease::~Lease() {
    if (allocation_ != nullptr && owner_ != nullptr) owner_->release();
    allocation_ = nullptr;
    owner_ = nullptr;
}

void *AtomicMigrationAuthorityStore::PrivateWorkingSetOwner::Lease::get()
    const {
    return allocation_;
}

AtomicMigrationAuthorityStore::AtomicMigrationAuthorityStore()
    : private_working_set_(), observed_(false), loaded_(false),
      quarantined_(false),
      slot_valid_{false, false},
      slot_phase_{MigrationPhase::Legacy, MigrationPhase::Legacy},
      active_slot_(0), current_image_sha256_{}, current_{},
      bound_store_(nullptr), bound_journal_(nullptr),
      observation_serial_(0),
      mutation_reservation_(MutationReservation::None),
      operational_intent_arm_issuer_(nullptr),
      operational_intent_arm_store_(nullptr),
      operational_intent_arm_issuer_serial_(0),
      operational_intent_arm_slot_generation_{},
      operational_intent_arm_slot_sha256_{},
      operational_intent_arm_next_generation_(0),
      operational_intent_arm_next_sha256_{},
      operational_intent_arm_runtime_verified_(false),
      operational_intent_peer_observation_serial_(0),
      operational_intent_peer_stage_serial_(0),
      rescue_validation_begin_outstanding_(false),
      rescue_validation_begin_serial_(0),
      journal_loaded_(false),
      journal_active_slot_(0), journal_generation_(0),
      bootstrap_commit_authorized_(false),
      ota_receipt_commit_authorized_(false),
      shadow_permit_outstanding_(false),
      shadow_permit_serial_(0),
      active_permit_outstanding_(false),
      active_permit_serial_(0),
      receipt_ack_outstanding_(false),
      receipt_ack_serial_(0),
      rescue_maintenance_permit_outstanding_(false),
      rescue_maintenance_permit_serial_(0),
      accepted_parked_continuation_outstanding_(false),
      accepted_parked_continuation_serial_(0),
      rescue_maintenance_boot_selection_outstanding_(false),
      rescue_maintenance_boot_selection_serial_(0),
      operational_install_permit_outstanding_(false),
      operational_install_permit_serial_(0),
      operational_admission_outstanding_(false),
      operational_admission_serial_(0),
      rescue_pre_tls_admission_outstanding_(false),
      rescue_pre_tls_admission_serial_(0),
      rescue_pre_tls_boot_session_nonce_(0),
      rescue_pre_tls_observation_sequence_(0),
      rescue_pre_tls_binding_{},
      rescue_pre_tls_consumed_serial_(0),
      rescue_pre_tls_consumed_record_generation_(0),
      rescue_pre_tls_consumed_authority_sha256_{},
      legacy_mutation_permit_outstanding_(false),
      legacy_mutation_permit_serial_(0),
      lifecycle_forbid_permit_outstanding_(false),
      lifecycle_forbid_permit_serial_(0),
      pristine_bootstrap_permit_outstanding_(false),
      pristine_bootstrap_permit_serial_(0),
      ota_acceptance_outstanding_(false), ota_acceptance_serial_(0),
      ota_acceptance_purpose_(
          OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt),
      ota_acceptance_receipt_{} {}

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
void AtomicMigrationAuthorityStore::
setWorkingSetAllocationFailureForTesting(bool fail) {
    g_authority_working_set_allocation_fail_for_testing = fail;
}

void AtomicMigrationAuthorityStore::
setWorkingSetSecondAllocationFailureForTesting(bool fail) {
    g_authority_working_set_second_allocation_fail_for_testing = fail;
}

bool AtomicMigrationAuthorityStore::workingSetAvailableForTesting() const {
    return !g_authority_working_set_allocation_fail_for_testing &&
        (private_working_set_.current() != nullptr ||
         leasedAuthorityWorkingSetCount() <
            kAuthorityPrivateWorkingSetPoolCapacity);
}

bool AtomicMigrationAuthorityStore::acquireWorkingSetForTesting() {
    return private_working_set_.acquire() != nullptr;
}

void AtomicMigrationAuthorityStore::releaseWorkingSetForTesting() {
    private_working_set_.release();
}

size_t AtomicMigrationAuthorityStore::workingSetPoolCapacityForTesting() {
    return kAuthorityPrivateWorkingSetPoolCapacity;
}

size_t AtomicMigrationAuthorityStore::workingSetPoolLeasedForTesting() {
    return leasedAuthorityWorkingSetCount();
}

size_t AtomicMigrationAuthorityStore::workingSetBytesForTesting() {
    return sizeof(AuthorityPrivateWorkingSet);
}

size_t AtomicMigrationAuthorityStore::workingSetAlignmentForTesting() {
    return alignof(AuthorityPrivateWorkingSet);
}

bool AtomicMigrationAuthorityStore::workingSetPoolScrubbedForTesting() {
    if (leasedAuthorityWorkingSetCount() != 0U ||
        __atomic_load_n(
            &g_authority_working_set_pool_state, __ATOMIC_ACQUIRE) != 0U ||
        g_authority_private_working_sets[0] != nullptr ||
        g_authority_private_working_sets[1] != nullptr) {
        return false;
    }
#if defined(RANGELINK_NATIVE_TESTING)
    return g_authority_working_set_allocation_testing.live_allocations == 0U &&
        g_authority_working_set_allocation_testing.all_releases_zeroized;
#else
    return true;
#endif
}

int AtomicMigrationAuthorityStore::workingSetSlotForTesting() const {
    void *const current = private_working_set_.current();
    if (current == nullptr) return -1;
    for (size_t slot = 0; slot < kAuthorityPrivateWorkingSetPoolCapacity;
         ++slot) {
        if (current == g_authority_private_working_sets[slot]) {
            return static_cast<int>(slot);
        }
    }
    return -1;
}

void AtomicMigrationAuthorityStore::dirtyWorkingSetForTesting(uint8_t value) {
    auto *const current = static_cast<AuthorityPrivateWorkingSet *>(
        private_working_set_.current());
    if (current == nullptr) return;
    memset(current, value, sizeof(*current));
}

#if defined(RANGELINK_NATIVE_TESTING)
void AtomicMigrationAuthorityStore::resetWorkingSetAllocationTesting() {
    if (__atomic_load_n(
            &g_authority_working_set_pool_state, __ATOMIC_ACQUIRE) != 0U ||
        leasedAuthorityWorkingSetCount() != 0U) {
        return;
    }
    g_authority_working_set_allocation_testing = {
        0, 0, 0, 0, 0, 0, true};
    g_authority_working_set_allocation_fail_for_testing = false;
    g_authority_working_set_second_allocation_fail_for_testing = false;
}

MigrationAuthorityWorkingSetAllocationTestSnapshot
AtomicMigrationAuthorityStore::workingSetAllocationSnapshotForTesting() {
    return g_authority_working_set_allocation_testing;
}
#endif

void AtomicMigrationAuthorityStore::resetForTesting() {
    this->~AtomicMigrationAuthorityStore();
    ::new (this) AtomicMigrationAuthorityStore();
}
#endif

MigrationAuthorityStatus AtomicMigrationAuthorityStore::inspectReadOnly(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityRecord &record,
    MigrationAuthorityMetadata &metadata
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityLoadWorkingFrame, 4608> scoped_frame(
        working->primary, working->primary_in_use,
        working->primary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    if (workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes) {
        return MigrationAuthorityStatus::ResourceLimit;
    }

    // Acquire every bounded working resource before touching caller outputs.
    // Pool exhaustion therefore has no observable state or output mutation.
    AuthorityLoadWorkingFrame &frame = scoped_frame.get();
    CryptoProvider::secureZero(&record, sizeof(record));
    CryptoProvider::secureZero(&metadata, sizeof(metadata));

    MigrationAuthorityCommitRecord &commit_record = frame.commit_record;
    uint8_t commit_slot = 0;
    MigrationAuthorityStatus status = selectCommitRecord(
        journal, workspace, workspace_capacity, commit_record, commit_slot,
        *working);
    if (status == MigrationAuthorityStatus::Empty) {
        AuthoritySlotInspection (&roots)[2] = frame.alternative.roots;
        inspectAuthoritySlot(store, 0, workspace, workspace_capacity,
                             roots[0]);
        inspectAuthoritySlot(store, 1, workspace, workspace_capacity,
                             roots[1]);
        if (roots[0].status == MigrationAuthorityStatus::Empty &&
            roots[1].status == MigrationAuthorityStatus::Empty) {
            return MigrationAuthorityStatus::Empty;
        }
        if (slotFailureBlocksFallback(roots[0].status) ||
            slotFailureBlocksFallback(roots[1].status)) {
            return slotFailureBlocksFallback(roots[0].status)
                ? roots[0].status : roots[1].status;
        }
        return MigrationAuthorityStatus::CommitJournalMismatch;
    }
    if (status != MigrationAuthorityStatus::Ok) return status;

    // A selected PREPARED record, or a valid but not-yet-replicated prior
    // journal generation, is recoverable only by the explicit maintenance
    // loader.  The read-only classifier never promotes or mirrors it.
    ScopedPrivateWorkingFrame<CommitSlotInspection, 2304> peer_frame(
        working->tertiary, working->tertiary_in_use,
        working->tertiary_known_zero);
    if (!peer_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    CommitSlotInspection &peer = peer_frame.get();
    const uint8_t peer_slot = static_cast<uint8_t>(commit_slot ^ 1U);
    const MigrationAuthorityStatus peer_status = inspectCommitSlot(
        journal, peer_slot, workspace, workspace_capacity, peer);
    if (peer_status != MigrationAuthorityStatus::Ok || !peer.valid) {
        return slotFailureBlocksFallback(peer_status)
            ? peer_status : MigrationAuthorityStatus::RecoveryPending;
    }
    const bool exact_completed_pair =
        commit_record.state == MigrationAuthorityCommitState::Completed &&
        peer.record.state == MigrationAuthorityCommitState::Completed &&
        peer.record.journal_generation ==
            commit_record.journal_generation &&
        commitOperationEqual(peer.record, commit_record);
    if (!exact_completed_pair) {
        if (commit_record.state == MigrationAuthorityCommitState::Prepared &&
            peer.record.state == MigrationAuthorityCommitState::Prepared &&
            peer.record.journal_generation ==
                commit_record.journal_generation &&
            commitOperationEqual(peer.record, commit_record)) {
            return MigrationAuthorityStatus::RecoveryPending;
        }
        if (commitTransitionValid(peer.record, commit_record) ||
            commitTransitionValid(commit_record, peer.record)) {
            return MigrationAuthorityStatus::RecoveryPending;
        }
        return MigrationAuthorityStatus::CommitJournalMismatch;
    }

    MigrationAuthorityRecord &intended = frame.intended;
    status = decodeMigrationAuthority(
        commit_record.next_authority_image,
        sizeof(commit_record.next_authority_image), intended);
    if (status != MigrationAuthorityStatus::Ok) {
        return MigrationAuthorityStatus::CommitJournalMismatch;
    }

    AuthoritySlotInspection &previous = frame.previous;
    if (commit_record.previous_present) {
        status = readExactAuthorityRoot(
            store, commit_record.previous_slot,
            commit_record.previous_record_generation,
            commit_record.previous_image_sha256, workspace,
            workspace_capacity, previous);
        if (status != MigrationAuthorityStatus::Ok) return status;
        if (validateMigrationTransition(previous.record, intended) !=
            MigrationAuthorityStatus::Ok) {
            return MigrationAuthorityStatus::CommitJournalMismatch;
        }
    } else {
        const uint8_t root_peer = static_cast<uint8_t>(
            commit_record.target_slot ^ 1U);
        AuthoritySlotInspection &peer_root = frame.alternative.peer;
        inspectAuthoritySlot(store, root_peer, workspace,
                             workspace_capacity, peer_root);
        if (peer_root.status != MigrationAuthorityStatus::Empty) {
            return slotFailureBlocksFallback(peer_root.status)
                ? peer_root.status
                : MigrationAuthorityStatus::CommitJournalMismatch;
        }
    }

    AuthoritySlotInspection &target = frame.target;
    status = inspectAuthoritySlot(
        store, commit_record.target_slot, workspace, workspace_capacity,
        target);
    if (status != MigrationAuthorityStatus::Ok) return status;
    if (!authorityInspectionMatches(
            target, commit_record.next_record_generation,
            commit_record.next_image_sha256)) {
        return MigrationAuthorityStatus::CommitJournalMismatch;
    }

    record = target.record;
    metadata = target.metadata;
    metadata.slot = commit_record.target_slot;
    return MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus AtomicMigrationAuthorityStore::load(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityRecord &record,
    MigrationAuthorityMetadata &metadata
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityLoadWorkingFrame, 4608> scoped_frame(
        working->primary, working->primary_in_use,
        working->primary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityLoadWorkingFrame &frame = scoped_frame.get();
    CryptoProvider::secureZero(&record, sizeof(record));
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    CryptoProvider::secureZero(&current_, sizeof(current_));
    CryptoProvider::secureZero(current_image_sha256_,
                               sizeof(current_image_sha256_));
    observed_ = false;
    loaded_ = false;
    quarantined_ = false;
    slot_valid_[0] = false;
    slot_valid_[1] = false;
    journal_loaded_ = false;
    journal_generation_ = 0;
    bootstrap_commit_authorized_ = false;
    ota_receipt_commit_authorized_ = false;
    shadow_permit_outstanding_ = false;
    active_permit_outstanding_ = false;
    receipt_ack_outstanding_ = false;
    rescue_maintenance_permit_outstanding_ = false;
    accepted_parked_continuation_outstanding_ = false;
    rescue_maintenance_boot_selection_outstanding_ = false;
    operational_install_permit_outstanding_ = false;
    operational_admission_outstanding_ = false;
    rescue_pre_tls_admission_outstanding_ = false;
    if (rescue_pre_tls_consumed_serial_ == 0) {
        CryptoProvider::secureZero(&rescue_pre_tls_binding_,
                                   sizeof(rescue_pre_tls_binding_));
    }
    legacy_mutation_permit_outstanding_ = false;
    lifecycle_forbid_permit_outstanding_ = false;
    pristine_bootstrap_permit_outstanding_ = false;
    ota_acceptance_outstanding_ = false;
    rescue_validation_begin_outstanding_ = false;
    mutation_reservation_ = MutationReservation::None;
    operational_intent_arm_issuer_ = nullptr;
    operational_intent_arm_store_ = nullptr;
    operational_intent_arm_issuer_serial_ = 0;
    CryptoProvider::secureZero(
        operational_intent_arm_slot_generation_,
        sizeof(operational_intent_arm_slot_generation_));
    CryptoProvider::secureZero(
        operational_intent_arm_slot_sha256_,
        sizeof(operational_intent_arm_slot_sha256_));
    operational_intent_arm_next_generation_ = 0;
    CryptoProvider::secureZero(
        operational_intent_arm_next_sha256_,
        sizeof(operational_intent_arm_next_sha256_));
    operational_intent_arm_runtime_verified_ = false;
    operational_intent_peer_observation_serial_ = 0;
    operational_intent_peer_stage_serial_ = 0;
    CryptoProvider::secureZero(&ota_acceptance_receipt_,
                               sizeof(ota_acceptance_receipt_));
    bound_store_ = &store;
    bound_journal_ = &journal;
    if (observation_serial_ == UINT64_MAX) {
        quarantined_ = true;
        return MigrationAuthorityStatus::GenerationExhausted;
    }
    ++observation_serial_;
    if (workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes) {
        quarantined_ = true;
        return MigrationAuthorityStatus::ResourceLimit;
    }
    MigrationAuthorityCommitRecord &commit_record = frame.commit_record;
    uint8_t commit_slot = 0;
    MigrationAuthorityStatus status = selectCommitRecord(
        journal, workspace, workspace_capacity, commit_record, commit_slot,
        *working);
    if (status == MigrationAuthorityStatus::Empty) {
        AuthoritySlotInspection (&roots)[2] = frame.alternative.roots;
        inspectAuthoritySlot(store, 0, workspace, workspace_capacity,
                             roots[0]);
        inspectAuthoritySlot(store, 1, workspace, workspace_capacity,
                             roots[1]);
        if (roots[0].status == MigrationAuthorityStatus::Empty &&
            roots[1].status == MigrationAuthorityStatus::Empty) {
            observed_ = true;
            return MigrationAuthorityStatus::Empty;
        }
        quarantined_ = true;
        if (slotFailureBlocksFallback(roots[0].status) ||
            slotFailureBlocksFallback(roots[1].status)) {
            return slotFailureBlocksFallback(roots[0].status)
                ? roots[0].status : roots[1].status;
        }
        return MigrationAuthorityStatus::CommitJournalMismatch;
    }
    if (status != MigrationAuthorityStatus::Ok) {
        quarantined_ = true;
        return status;
    }
    journal_loaded_ = true;
    journal_active_slot_ = commit_slot;
    journal_generation_ = commit_record.journal_generation;

    MigrationAuthorityRecord &intended = frame.intended;
    status = decodeMigrationAuthority(
        commit_record.next_authority_image,
        sizeof(commit_record.next_authority_image), intended);
    if (status != MigrationAuthorityStatus::Ok) {
        quarantined_ = true;
        return MigrationAuthorityStatus::CommitJournalMismatch;
    }

    AuthoritySlotInspection &previous = frame.previous;
    if (commit_record.previous_present) {
        status = readExactAuthorityRoot(
            store, commit_record.previous_slot,
            commit_record.previous_record_generation,
            commit_record.previous_image_sha256, workspace,
            workspace_capacity, previous);
        if (status != MigrationAuthorityStatus::Ok ||
            validateMigrationTransition(previous.record, intended) !=
                MigrationAuthorityStatus::Ok) {
            quarantined_ = true;
            return status == MigrationAuthorityStatus::ResourceLimit ||
                    status == MigrationAuthorityStatus::HashFailure ||
                    status == MigrationAuthorityStatus::IoFailure
                ? status : MigrationAuthorityStatus::CommitJournalMismatch;
        }
    } else {
        const uint8_t peer = static_cast<uint8_t>(
            commit_record.target_slot ^ 1U);
        AuthoritySlotInspection &peer_inspection = frame.alternative.peer;
        inspectAuthoritySlot(store, peer, workspace, workspace_capacity,
                             peer_inspection);
        if (peer_inspection.status != MigrationAuthorityStatus::Empty) {
            quarantined_ = true;
            return slotFailureBlocksFallback(peer_inspection.status)
                ? peer_inspection.status
                : MigrationAuthorityStatus::CommitJournalMismatch;
        }
    }

    AuthoritySlotInspection &target = frame.target;
    status = inspectAuthoritySlot(
        store, commit_record.target_slot, workspace, workspace_capacity,
        target);
    bool target_matches = status == MigrationAuthorityStatus::Ok &&
        authorityInspectionMatches(
            target, commit_record.next_record_generation,
            commit_record.next_image_sha256);
    if (commit_record.state == MigrationAuthorityCommitState::Completed &&
        !target_matches) {
        quarantined_ = true;
        return slotFailureBlocksFallback(status)
            ? status : MigrationAuthorityStatus::CommitJournalMismatch;
    }

    if (commit_record.state == MigrationAuthorityCommitState::Prepared) {
        if (!target_matches) {
            if (target.valid && !commit_record.previous_present) {
                // A bootstrap PREPARED record may repair an absent or
                // physically torn target.  It must never overwrite a
                // different CRC-valid root: that is post-operation
                // corruption, not evidence of an interrupted bootstrap.
                quarantined_ = true;
                return MigrationAuthorityStatus::CommitJournalMismatch;
            }
            if (target.valid && commit_record.previous_present) {
                const bool prior_lineage =
                    metadataSameImage(target.metadata, previous.metadata) ||
                    validateMigrationTransition(
                        target.record, previous.record) ==
                        MigrationAuthorityStatus::Ok;
                if (!prior_lineage) {
                    quarantined_ = true;
                    return MigrationAuthorityStatus::CommitJournalMismatch;
                }
            } else if (slotFailureBlocksFallback(status)) {
                quarantined_ = true;
                return status;
            }
            const bool write_reported = store.writeAuthoritySlot(
                commit_record.target_slot,
                commit_record.next_authority_image,
                sizeof(commit_record.next_authority_image));
            (void)write_reported;
            status = readExactAuthorityRoot(
                store, commit_record.target_slot,
                commit_record.next_record_generation,
                commit_record.next_image_sha256, workspace,
                workspace_capacity, target);
            if (status != MigrationAuthorityStatus::Ok) {
                observed_ = false;
                loaded_ = false;
                quarantined_ = false;
                return status == MigrationAuthorityStatus::ResourceLimit ||
                        status == MigrationAuthorityStatus::HashFailure
                    ? status : MigrationAuthorityStatus::RecoveryPending;
            }
            target_matches = true;
        }
        if (commit_record.journal_generation == UINT64_MAX) {
            quarantined_ = true;
            return MigrationAuthorityStatus::GenerationExhausted;
        }
        MigrationAuthorityCommitRecord &completed = frame.completed;
        completed = commit_record;
        completed.journal_generation =
            commit_record.journal_generation + 1U;
        completed.state = MigrationAuthorityCommitState::Completed;
        const uint8_t completed_slot =
            static_cast<uint8_t>(commit_slot ^ 1U);
        status = persistCommitRecord(
            journal, completed_slot, completed, workspace,
            workspace_capacity);
        if (status != MigrationAuthorityStatus::Ok) {
            observed_ = false;
            loaded_ = false;
            quarantined_ = false;
            return status;
        }
        commit_record = completed;
        commit_slot = completed_slot;
        journal_generation_ = completed.journal_generation;
    }

    status = ensureCompletedCommitReplication(
        journal, commit_slot, commit_record, workspace,
        workspace_capacity, *working);
    if (status != MigrationAuthorityStatus::Ok) {
        observed_ = false;
        loaded_ = false;
        if (slotFailureBlocksFallback(status)) {
            quarantined_ = true;
            return status;
        }
        quarantined_ = false;
        return MigrationAuthorityStatus::RecoveryPending;
    }
    commit_slot = 0;
    journal_active_slot_ = 0;

    if (!target_matches) {
        quarantined_ = true;
        return MigrationAuthorityStatus::CommitJournalMismatch;
    }
    record = target.record;
    metadata = target.metadata;
    metadata.slot = commit_record.target_slot;
    current_ = target.record;
    memcpy(current_image_sha256_, target.metadata.image_sha256,
           sizeof(current_image_sha256_));
    active_slot_ = commit_record.target_slot;
    slot_valid_[active_slot_] = true;
    slot_phase_[active_slot_] = current_.phase;
    if (commit_record.previous_present) {
        slot_valid_[commit_record.previous_slot] = true;
        slot_phase_[commit_record.previous_slot] = previous.record.phase;
    }
    observed_ = true;
    loaded_ = true;
    quarantined_ = false;
    return MigrationAuthorityStatus::Ok;
}

namespace {

MigrationAuthorityStatus storageMatchesCompletedJournal(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    bool expected_loaded,
    uint8_t expected_active_slot,
    uint64_t expected_record_generation,
    const uint8_t expected_root_sha[kV5DigestBytes],
    bool expected_journal_loaded,
    uint8_t expected_journal_slot,
    uint64_t expected_journal_generation,
    uint8_t *workspace,
    size_t workspace_capacity,
    AuthorityPrivateWorkingSet &working
) {
    ScopedPrivateWorkingFrame<AuthorityStorageMatchWorkingFrame, 3328>
        scoped_frame(working.secondary, working.secondary_in_use,
                     working.secondary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityStorageMatchWorkingFrame &frame = scoped_frame.get();
    MigrationAuthorityCommitRecord &marker = frame.marker;
    uint8_t marker_slot = 0;
    MigrationAuthorityStatus status = selectCommitRecord(
        journal, workspace, workspace_capacity, marker, marker_slot, working);
    if (!expected_loaded) {
        if (status != MigrationAuthorityStatus::Empty ||
            expected_journal_loaded) {
            return MigrationAuthorityStatus::CommitJournalMismatch;
        }
        AuthoritySlotInspection (&roots)[2] = frame.roots;
        inspectAuthoritySlot(store, 0, workspace, workspace_capacity,
                             roots[0]);
        inspectAuthoritySlot(store, 1, workspace, workspace_capacity,
                             roots[1]);
        return roots[0].status == MigrationAuthorityStatus::Empty &&
                roots[1].status == MigrationAuthorityStatus::Empty
            ? MigrationAuthorityStatus::Ok
            : MigrationAuthorityStatus::CommitJournalMismatch;
    }
    if (status != MigrationAuthorityStatus::Ok) return status;
    if (!expected_journal_loaded ||
        marker.state != MigrationAuthorityCommitState::Completed ||
        marker_slot != expected_journal_slot ||
        marker.journal_generation != expected_journal_generation ||
        marker.target_slot != expected_active_slot ||
        marker.next_record_generation != expected_record_generation ||
        !bytesEqual(marker.next_image_sha256, expected_root_sha,
                    kV5DigestBytes)) {
        return MigrationAuthorityStatus::CommitJournalMismatch;
    }
    AuthoritySlotInspection &active = frame.active;
    status = readExactAuthorityRoot(
        store, expected_active_slot, expected_record_generation,
        expected_root_sha, workspace, workspace_capacity, active);
    if (status != MigrationAuthorityStatus::Ok) return status;
    if (marker.previous_present) {
        AuthoritySlotInspection &previous = frame.previous;
        status = readExactAuthorityRoot(
            store, marker.previous_slot,
            marker.previous_record_generation,
            marker.previous_image_sha256, workspace,
            workspace_capacity, previous);
        if (status != MigrationAuthorityStatus::Ok) return status;
        if (validateMigrationTransition(previous.record, active.record) !=
            MigrationAuthorityStatus::Ok) {
            return MigrationAuthorityStatus::CommitJournalMismatch;
        }
    }
    return MigrationAuthorityStatus::Ok;
}

} // namespace

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueRescueValidationBeginPermit(
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    const OtaJournalRecord &current_journal,
    const OtaTerminalReceipt &compatibility_receipt,
    uint8_t *workspace,
    size_t workspace_capacity,
    RescueValidationBeginPermit &permit
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    rescue_validation_begin_outstanding_ = false;
    permit.clear();
    if (quarantined_) return MigrationAuthorityStatus::Quarantined;
    if (!observed_ || !loaded_ || bound_store_ == nullptr ||
        bound_journal_ == nullptr) {
        return MigrationAuthorityStatus::NotLoaded;
    }
    if (mutation_reservation_ != MutationReservation::None ||
        workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes ||
        rescue_validation_begin_serial_ == UINT64_MAX ||
        !compatibilityReceiptAnchorsRescueValidation(
            current_, compatibility_receipt)) {
        if (workspace == nullptr ||
            workspace_capacity < kMigrationAuthorityCommitRecordBytes) {
            return MigrationAuthorityStatus::ResourceLimit;
        }
        if (rescue_validation_begin_serial_ == UINT64_MAX) {
            return MigrationAuthorityStatus::GenerationExhausted;
        }
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (!journal_store.loaded_ || journal_store.quarantined_ ||
        journal_store.recovered_from_corrupt_peer_ ||
        !journal_store.has_active_slot_ ||
        journal_store.bound_store_ != &journal_blobs ||
        journal_store.observation_serial_ == 0 ||
        journal_store.currentMatchesLoaded(current_journal) !=
            OtaJournalStatus::Ok ||
        current_journal.phase != OtaJournalPhase::None ||
        compatibility_receipt.journal_generation == UINT64_MAX ||
        current_journal.generation !=
            compatibility_receipt.journal_generation + 1U) {
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    const OtaJournalStatus physical =
        journal_store.verifyActiveSlotUnchanged(journal_blobs);
    if (physical != OtaJournalStatus::Ok) {
        return physical == OtaJournalStatus::ResourceLimit
            ? MigrationAuthorityStatus::ResourceLimit
            : physical == OtaJournalStatus::HashFailure
                ? MigrationAuthorityStatus::HashFailure
                : physical == OtaJournalStatus::IoFailure
                    ? MigrationAuthorityStatus::IoFailure
                    : MigrationAuthorityStatus::ReadbackFailure;
    }
    MigrationAuthorityStatus authority_physical =
        storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    if (authority_physical != MigrationAuthorityStatus::Ok) {
        return authority_physical;
    }
    const size_t journal_slot =
        static_cast<size_t>(journal_store.active_slot_);
    if (journal_slot > 1U ||
        journal_store.slot_lengths_[journal_slot] !=
            kOtaJournalEncodedBytes) {
        return MigrationAuthorityStatus::ReadbackFailure;
    }
    uint8_t journal_sha256[kV5DigestBytes] = {};
    const MigrationAuthorityStatus journal_hashed = hashImage(
        journal_store.slot_images_[journal_slot],
        journal_store.slot_lengths_[journal_slot], journal_sha256);
    if (journal_hashed != MigrationAuthorityStatus::Ok) {
        CryptoProvider::secureZero(
            journal_sha256, sizeof(journal_sha256));
        return journal_hashed;
    }
    ++rescue_validation_begin_serial_;
    rescue_validation_begin_outstanding_ = true;
    permit.valid_ = true;
    permit.issuer_ = this;
    permit.issuer_serial_ = rescue_validation_begin_serial_;
    permit.authority_observation_serial_ = observation_serial_;
    permit.authority_generation_ = current_.record_generation;
    memcpy(permit.authority_image_sha256_, current_image_sha256_,
           sizeof(permit.authority_image_sha256_));
    permit.journal_issuer_ = &journal_store;
    permit.journal_store_ = &journal_blobs;
    permit.journal_observation_serial_ =
        journal_store.observation_serial_;
    permit.journal_active_slot_ = journal_store.active_slot_;
    permit.none_generation_ = current_journal.generation;
    memcpy(permit.none_image_sha256_, journal_sha256,
           sizeof(permit.none_image_sha256_));
    permit.compatibility_receipt_ = compatibility_receipt;
    CryptoProvider::secureZero(journal_sha256, sizeof(journal_sha256));
    return MigrationAuthorityStatus::Ok;
}

bool AtomicMigrationAuthorityStore::
consumeRescueValidationBeginPermitBinding(
    RescueValidationBeginPermit &permit,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    const OtaJournalRecord &current_journal,
    OtaTerminalReceipt &compatibility_receipt
) {
    CryptoProvider::secureZero(
        &compatibility_receipt, sizeof(compatibility_receipt));
    const bool owns_current = permit.valid_ && permit.issuer_ == this &&
        permit.issuer_serial_ != 0 &&
        permit.issuer_serial_ == rescue_validation_begin_serial_ &&
        rescue_validation_begin_outstanding_;
    if (owns_current) rescue_validation_begin_outstanding_ = false;
    bool exact = owns_current && observed_ && loaded_ && !quarantined_ &&
        mutation_reservation_ == MutationReservation::None &&
        permit.authority_observation_serial_ == observation_serial_ &&
        permit.authority_generation_ == current_.record_generation &&
        bytesEqual(permit.authority_image_sha256_, current_image_sha256_,
                   sizeof(current_image_sha256_)) &&
        permit.journal_issuer_ == &journal_store &&
        permit.journal_store_ == &journal_blobs &&
        permit.journal_observation_serial_ ==
            journal_store.observation_serial_ &&
        permit.journal_active_slot_ == journal_store.active_slot_ &&
        permit.none_generation_ == current_journal.generation &&
        current_journal.phase == OtaJournalPhase::None &&
        compatibilityReceiptAnchorsRescueValidation(
            current_, permit.compatibility_receipt_);
    if (exact) {
        exact = journal_store.loaded_ && !journal_store.quarantined_ &&
            !journal_store.recovered_from_corrupt_peer_ &&
            journal_store.has_active_slot_ &&
            journal_store.bound_store_ == &journal_blobs &&
            journal_store.currentMatchesLoaded(current_journal) ==
                OtaJournalStatus::Ok &&
            journal_store.verifyActiveSlotUnchanged(journal_blobs) ==
                OtaJournalStatus::Ok;
    }
    if (exact) {
        const size_t slot = static_cast<size_t>(journal_store.active_slot_);
        uint8_t journal_sha256[kV5DigestBytes] = {};
        exact = slot <= 1U &&
            journal_store.slot_lengths_[slot] ==
                kOtaJournalEncodedBytes &&
            hashImage(journal_store.slot_images_[slot],
                      journal_store.slot_lengths_[slot],
                      journal_sha256) == MigrationAuthorityStatus::Ok &&
            bytesEqual(journal_sha256, permit.none_image_sha256_,
                       sizeof(journal_sha256));
        CryptoProvider::secureZero(
            journal_sha256, sizeof(journal_sha256));
    }
    if (exact) {
        compatibility_receipt = permit.compatibility_receipt_;
        mutation_reservation_ = MutationReservation::SideEffectConsumed;
    }
    permit.clear();
    return exact;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::commitFirstCutoverArmed(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    const MigrationAuthorityRecord &next,
    V5LoadedCapsuleEvidence *bound_capsule,
    const uint8_t *cutover_legacy_image,
    size_t cutover_legacy_length,
    MigrationRuntimeEvidence &runtime_evidence,
    AtomicMigrationOperationalIntentStore &intent_authority,
    MigrationOperationalIntentBlobStore &intent_store,
    MigrationOperationalIntentStagePermit &intent_permit,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityMetadata &metadata
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityCutoverReplicationOuterFrame, 1792>
        scoped_frame(working->outer, working->outer_in_use,
                     working->outer_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityCutoverReplicationOuterFrame &frame = scoped_frame.get();
    AtomicMigrationOperationalIntentStore *const permit_issuer =
        intent_permit.issuer_;
    const uint64_t permit_serial = intent_permit.issuer_serial_;
    uint64_t (&permit_slot_generations)[2] = frame.permit_slot_generations;
    uint8_t (&permit_slot_sha256)[2][kV5DigestBytes] =
        frame.permit_slot_sha256;
    memcpy(permit_slot_generations, intent_permit.intent_slot_generation_,
           sizeof(permit_slot_generations));
    memcpy(permit_slot_sha256, intent_permit.intent_slot_image_sha256_,
           sizeof(permit_slot_sha256));
    const uint64_t permit_next_generation =
        intent_permit.next_authority_generation_;
    uint8_t (&permit_next_sha256)[kV5DigestBytes] =
        frame.permit_next_sha256;
    memcpy(permit_next_sha256, intent_permit.next_authority_image_sha256_,
           sizeof(permit_next_sha256));
    const MigrationOperationalIntentStatus intent_status =
        intent_authority.consumeStagePermitBinding(
            intent_permit, intent_store, current_, next,
            workspace, workspace_capacity);
    if (intent_status != MigrationOperationalIntentStatus::Ok) {
        runtime_evidence.clear();
        CryptoProvider::secureZero(
            permit_slot_generations, sizeof(permit_slot_generations));
        CryptoProvider::secureZero(
            permit_slot_sha256, sizeof(permit_slot_sha256));
        CryptoProvider::secureZero(
            permit_next_sha256, sizeof(permit_next_sha256));
        if (bound_capsule != nullptr) bound_capsule->clear();
        switch (intent_status) {
        case MigrationOperationalIntentStatus::ResourceLimit:
            return MigrationAuthorityStatus::ResourceLimit;
        case MigrationOperationalIntentStatus::HashFailure:
            return MigrationAuthorityStatus::HashFailure;
        case MigrationOperationalIntentStatus::IoFailure:
            return MigrationAuthorityStatus::IoFailure;
        case MigrationOperationalIntentStatus::ReadbackFailure:
            return MigrationAuthorityStatus::ReadbackFailure;
        case MigrationOperationalIntentStatus::GenerationExhausted:
            return MigrationAuthorityStatus::GenerationExhausted;
        case MigrationOperationalIntentStatus::Quarantined:
        case MigrationOperationalIntentStatus::DivergentSlots:
        case MigrationOperationalIntentStatus::GenerationGap:
            return MigrationAuthorityStatus::Quarantined;
        default:
            return MigrationAuthorityStatus::EvidenceMismatch;
        }
    }
    MigrationEvidenceVerifier *const runtime_verifier =
        runtime_evidence.verifier_;
    const bool runtime_binding_matches = runtime_evidence.valid_ &&
        runtime_evidence.issuer_ == this &&
        runtime_evidence.observation_serial_ == observation_serial_ &&
        runtime_evidence.record_generation_ == current_.record_generation &&
        bytesEqual(runtime_evidence.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes) &&
        capsuleReferenceEqual(runtime_evidence.capsule_, current_.capsule) &&
        rescueEqual(runtime_evidence.rescue_, current_.rescue) &&
        runtime_verifier != nullptr;
    if (!observed_ || !loaded_ || bound_store_ != &store ||
        bound_journal_ != &journal ||
        mutation_reservation_ != MutationReservation::None ||
        current_.phase != MigrationPhase::RescueVerified ||
        next.phase != MigrationPhase::CutoverArmed ||
        !runtime_binding_matches) {
        runtime_evidence.clear();
        if (bound_capsule != nullptr) bound_capsule->clear();
        CryptoProvider::secureZero(
            permit_next_sha256, sizeof(permit_next_sha256));
        CryptoProvider::secureZero(
            permit_slot_generations, sizeof(permit_slot_generations));
        CryptoProvider::secureZero(
            permit_slot_sha256, sizeof(permit_slot_sha256));
        return MigrationAuthorityStatus::IllegalTransition;
    }
    mutation_reservation_ = MutationReservation::OperationalIntentArmPending;
    operational_intent_arm_issuer_ = permit_issuer;
    operational_intent_arm_store_ = &intent_store;
    operational_intent_arm_issuer_serial_ = permit_serial;
    memcpy(operational_intent_arm_slot_generation_, permit_slot_generations,
           sizeof(operational_intent_arm_slot_generation_));
    memcpy(operational_intent_arm_slot_sha256_, permit_slot_sha256,
           sizeof(operational_intent_arm_slot_sha256_));
    operational_intent_arm_next_generation_ = permit_next_generation;
    memcpy(operational_intent_arm_next_sha256_, permit_next_sha256,
           sizeof(operational_intent_arm_next_sha256_));
    operational_intent_arm_runtime_verified_ = false;
    operational_intent_peer_observation_serial_ = 0;
    operational_intent_peer_stage_serial_ = 0;
    // Reserve the exact first-arm family before invoking the platform evidence
    // verifier.  A reentrant callback can only burn this attempt; it cannot
    // publish any authority or consume a second mutation family.
    const bool runtime_attested = runtime_verifier->verifyMigrationEvidence(
        MigrationEvidencePurpose::CurrentRescueImage,
        MigrationReceiptKind::ParkedRescue, current_);
    runtime_evidence.clear();
    const bool reservation_intact =
        mutation_reservation_ ==
            MutationReservation::OperationalIntentArmPending &&
        operational_intent_arm_issuer_ == permit_issuer &&
        operational_intent_arm_store_ == &intent_store &&
        operational_intent_arm_issuer_serial_ == permit_serial &&
        operational_intent_arm_next_generation_ == permit_next_generation;
    if (!runtime_attested || !reservation_intact) {
        mutation_reservation_ = MutationReservation::None;
        operational_intent_arm_issuer_ = nullptr;
        operational_intent_arm_store_ = nullptr;
        operational_intent_arm_issuer_serial_ = 0;
        CryptoProvider::secureZero(
            operational_intent_arm_slot_generation_,
            sizeof(operational_intent_arm_slot_generation_));
        CryptoProvider::secureZero(
            operational_intent_arm_slot_sha256_,
            sizeof(operational_intent_arm_slot_sha256_));
        operational_intent_arm_next_generation_ = 0;
        CryptoProvider::secureZero(
            operational_intent_arm_next_sha256_,
            sizeof(operational_intent_arm_next_sha256_));
        operational_intent_arm_runtime_verified_ = false;
        if (bound_capsule != nullptr) bound_capsule->clear();
        CryptoProvider::secureZero(
            permit_next_sha256, sizeof(permit_next_sha256));
        CryptoProvider::secureZero(
            permit_slot_generations, sizeof(permit_slot_generations));
        CryptoProvider::secureZero(
            permit_slot_sha256, sizeof(permit_slot_sha256));
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    operational_intent_arm_runtime_verified_ = true;
    CryptoProvider::secureZero(
        permit_next_sha256, sizeof(permit_next_sha256));
    CryptoProvider::secureZero(
        permit_slot_generations, sizeof(permit_slot_generations));
    CryptoProvider::secureZero(
        permit_slot_sha256, sizeof(permit_slot_sha256));
    return commitWithWorkingSet(
        store, journal, next, bound_capsule, cutover_legacy_image,
        cutover_legacy_length, nullptr, workspace,
        workspace_capacity, metadata, working);
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::commitCutoverArmedPeerReplication(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    V5LoadedCapsuleEvidence &bound_capsule,
    const uint8_t *cutover_legacy_image,
    size_t cutover_legacy_length,
    MigrationRuntimeEvidence &runtime_evidence,
    AtomicMigrationOperationalIntentStore &intent_authority,
    MigrationOperationalIntentBlobStore &intent_store,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityMetadata &metadata
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityCutoverReplicationOuterFrame, 1792>
        scoped_frame(working->outer, working->outer_in_use,
                     working->outer_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityCutoverReplicationOuterFrame &frame = scoped_frame.get();
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    const auto clear_binding = [this]() {
        mutation_reservation_ = MutationReservation::None;
        operational_intent_arm_issuer_ = nullptr;
        operational_intent_arm_store_ = nullptr;
        operational_intent_arm_issuer_serial_ = 0;
        CryptoProvider::secureZero(
            operational_intent_arm_slot_generation_,
            sizeof(operational_intent_arm_slot_generation_));
        CryptoProvider::secureZero(
            operational_intent_arm_slot_sha256_,
            sizeof(operational_intent_arm_slot_sha256_));
        operational_intent_arm_next_generation_ = 0;
        CryptoProvider::secureZero(
            operational_intent_arm_next_sha256_,
            sizeof(operational_intent_arm_next_sha256_));
        operational_intent_arm_runtime_verified_ = false;
        operational_intent_peer_observation_serial_ = 0;
        operational_intent_peer_stage_serial_ = 0;
    };
    if (quarantined_ || !observed_ || !loaded_ ||
        bound_store_ != &store || bound_journal_ != &journal ||
        current_.phase != MigrationPhase::CutoverArmed ||
        mutation_reservation_ != MutationReservation::None) {
        runtime_evidence.clear();
        bound_capsule.clear();
        return quarantined_ ? MigrationAuthorityStatus::Quarantined
                            : MigrationAuthorityStatus::IllegalTransition;
    }
    if (workspace == nullptr ||
        workspace_capacity < kMigrationOperationalIntentWorkspaceBytes) {
        runtime_evidence.clear();
        bound_capsule.clear();
        return MigrationAuthorityStatus::ResourceLimit;
    }
    if (bothSlotsAtLeastArmed()) {
        runtime_evidence.clear();
        bound_capsule.clear();
        const MigrationAuthorityStatus exact = storageMatchesCompletedJournal(
            store, journal, true, active_slot_, current_.record_generation,
            current_image_sha256_, journal_loaded_, journal_active_slot_,
            journal_generation_, workspace, workspace_capacity, *working);
        if (exact != MigrationAuthorityStatus::Ok) return exact;
        metadata.slot = active_slot_;
        metadata.record_generation = current_.record_generation;
        metadata.phase = current_.phase;
        memcpy(metadata.image_sha256, current_image_sha256_,
               sizeof(metadata.image_sha256));
        return MigrationAuthorityStatus::Ok;
    }
    const bool exactly_one_peer_below_armed = slot_valid_[0] && slot_valid_[1] &&
        ((static_cast<uint8_t>(slot_phase_[0]) <
              static_cast<uint8_t>(MigrationPhase::CutoverArmed)) !=
         (static_cast<uint8_t>(slot_phase_[1]) <
              static_cast<uint8_t>(MigrationPhase::CutoverArmed)));
    if (!exactly_one_peer_below_armed ||
        current_.record_generation == UINT64_MAX) {
        runtime_evidence.clear();
        bound_capsule.clear();
        return current_.record_generation == UINT64_MAX
            ? MigrationAuthorityStatus::GenerationExhausted
            : MigrationAuthorityStatus::IllegalTransition;
    }

    MigrationEvidenceVerifier *const runtime_verifier =
        runtime_evidence.verifier_;
    const bool runtime_matches = runtime_evidence.valid_ &&
        runtime_evidence.issuer_ == this &&
        runtime_evidence.capsule_issuer_ != nullptr &&
        runtime_evidence.capsule_store_ != nullptr &&
        runtime_evidence.observation_serial_ == observation_serial_ &&
        runtime_evidence.record_generation_ == current_.record_generation &&
        bytesEqual(runtime_evidence.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes) &&
        capsuleReferenceEqual(runtime_evidence.capsule_, current_.capsule) &&
        rescueEqual(runtime_evidence.rescue_, current_.rescue) &&
        runtime_verifier != nullptr;
    if (!runtime_matches) {
        runtime_evidence.clear();
        bound_capsule.clear();
        return MigrationAuthorityStatus::EvidenceMismatch;
    }

    MigrationAuthorityRecord &next = frame.next;
    next = current_;
    ++next.record_generation;
    size_t next_length = 0;
    MigrationAuthorityStatus status = encodeMigrationAuthority(
        next, workspace, workspace_capacity, next_length);
    if (status == MigrationAuthorityStatus::Ok) {
        status = hashImage(
            workspace, next_length,
            operational_intent_arm_next_sha256_);
    }
    if (status != MigrationAuthorityStatus::Ok) {
        runtime_evidence.clear();
        bound_capsule.clear();
        CryptoProvider::secureZero(&next, sizeof(next));
        clear_binding();
        return status;
    }

    mutation_reservation_ =
        MutationReservation::OperationalIntentPeerReplicationPending;
    operational_intent_arm_issuer_ = &intent_authority;
    operational_intent_arm_store_ = &intent_store;
    operational_intent_arm_next_generation_ = next.record_generation;
    MigrationAuthorityMetadata &current_metadata = frame.current_metadata;
    current_metadata.slot = active_slot_;
    current_metadata.record_generation = current_.record_generation;
    current_metadata.phase = current_.phase;
    memcpy(current_metadata.image_sha256, current_image_sha256_,
           sizeof(current_metadata.image_sha256));
    MigrationOperationalIntentEvidence &intent_evidence =
        frame.intent_evidence;
    MigrationOperationalIntentStatus intent_status =
        intent_authority.loadForAuthority(
            intent_store, current_.board_id, current_.board_epoch,
            current_, current_metadata, intent_evidence);
    const bool reservation_after_intent_load =
        mutation_reservation_ ==
            MutationReservation::OperationalIntentPeerReplicationPending &&
        operational_intent_arm_issuer_ == &intent_authority &&
        operational_intent_arm_store_ == &intent_store &&
        operational_intent_arm_next_generation_ == next.record_generation;
    if (intent_status == MigrationOperationalIntentStatus::Ok &&
        intent_evidence.valid() && reservation_after_intent_load) {
        intent_status = intent_authority.captureMirroredSlotBinding(
            intent_store, operational_intent_arm_slot_generation_,
            operational_intent_arm_slot_sha256_);
    } else if (intent_status == MigrationOperationalIntentStatus::Ok) {
        intent_status = MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    const bool reservation_after_slot_capture =
        mutation_reservation_ ==
            MutationReservation::OperationalIntentPeerReplicationPending &&
        operational_intent_arm_issuer_ == &intent_authority &&
        operational_intent_arm_store_ == &intent_store &&
        operational_intent_arm_next_generation_ == next.record_generation;
    if (intent_status == MigrationOperationalIntentStatus::Ok &&
        reservation_after_slot_capture) {
        operational_intent_peer_observation_serial_ =
            intent_authority.observation_serial_;
        operational_intent_peer_stage_serial_ =
            intent_authority.stage_permit_serial_;
        operational_intent_arm_issuer_serial_ =
            operational_intent_peer_stage_serial_;
    } else if (intent_status == MigrationOperationalIntentStatus::Ok) {
        intent_status = MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    const bool runtime_attested =
        intent_status == MigrationOperationalIntentStatus::Ok &&
        runtime_verifier->verifyMigrationEvidence(
            MigrationEvidencePurpose::CurrentRescueImage,
            MigrationReceiptKind::ParkedRescue, current_);
    runtime_evidence.clear();
    const bool reservation_intact =
        mutation_reservation_ ==
            MutationReservation::OperationalIntentPeerReplicationPending &&
        operational_intent_arm_issuer_ == &intent_authority &&
        operational_intent_arm_store_ == &intent_store &&
        operational_intent_peer_observation_serial_ != 0 &&
        operational_intent_arm_next_generation_ == next.record_generation;
    if (!runtime_attested || !reservation_intact) {
        bound_capsule.clear();
        CryptoProvider::secureZero(&next, sizeof(next));
        clear_binding();
        if (intent_status == MigrationOperationalIntentStatus::ResourceLimit) {
            return MigrationAuthorityStatus::ResourceLimit;
        }
        if (intent_status == MigrationOperationalIntentStatus::HashFailure) {
            return MigrationAuthorityStatus::HashFailure;
        }
        if (intent_status == MigrationOperationalIntentStatus::IoFailure) {
            return MigrationAuthorityStatus::IoFailure;
        }
        if (intent_status == MigrationOperationalIntentStatus::Quarantined ||
            intent_status ==
                MigrationOperationalIntentStatus::DivergentSlots ||
            intent_status == MigrationOperationalIntentStatus::GenerationGap) {
            return MigrationAuthorityStatus::Quarantined;
        }
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    operational_intent_arm_runtime_verified_ = true;
    status = commitWithWorkingSet(
        store, journal, next, &bound_capsule, cutover_legacy_image,
        cutover_legacy_length, nullptr, workspace, workspace_capacity,
        metadata, working);
    CryptoProvider::secureZero(&next, sizeof(next));
    return status;
}

MigrationAuthorityStatus AtomicMigrationAuthorityStore::commit(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    const MigrationAuthorityRecord &next,
    V5LoadedCapsuleEvidence *bound_capsule,
    const uint8_t *cutover_legacy_image,
    size_t cutover_legacy_length,
    MigrationEvidenceVerifier *evidence_verifier,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityMetadata &metadata
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    void *const working = operation.get();
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    return commitWithWorkingSet(
        store, journal, next, bound_capsule, cutover_legacy_image,
        cutover_legacy_length, evidence_verifier, workspace,
        workspace_capacity, metadata, working);
}

MigrationAuthorityStatus AtomicMigrationAuthorityStore::commitWithWorkingSet(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    const MigrationAuthorityRecord &next,
    V5LoadedCapsuleEvidence *bound_capsule,
    const uint8_t *cutover_legacy_image,
    size_t cutover_legacy_length,
    MigrationEvidenceVerifier *evidence_verifier,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityMetadata &metadata,
    void *private_working_set
) {
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        private_working_set);
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityCommitWorkingFrame, 4608> scoped_frame(
        working->primary, working->primary_in_use,
        working->primary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityCommitWorkingFrame &frame = scoped_frame.get();
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    rescue_validation_begin_outstanding_ = false;
    const bool entered_with_operational_arm =
        mutation_reservation_ ==
            MutationReservation::OperationalIntentArmPending;
    const bool entered_with_peer_replication =
        mutation_reservation_ ==
            MutationReservation::OperationalIntentPeerReplicationPending;
    const bool entered_with_operational_binding =
        entered_with_operational_arm || entered_with_peer_replication;
    struct ScopedOperationalArmClear final {
        MutationReservation &reservation;
        AtomicMigrationOperationalIntentStore *&issuer;
        MigrationOperationalIntentBlobStore *&intent_store;
        uint64_t &issuer_serial;
        uint64_t (&slot_generations)[2];
        uint8_t (&slot_sha256)[2][kV5DigestBytes];
        uint64_t &next_generation;
        uint8_t (&next_sha256)[kV5DigestBytes];
        bool &runtime_verified;
        uint64_t &peer_observation_serial;
        uint64_t &peer_stage_serial;
        bool active;
        ~ScopedOperationalArmClear() {
            if (!active) return;
            reservation = MutationReservation::None;
            issuer = nullptr;
            intent_store = nullptr;
            issuer_serial = 0;
            CryptoProvider::secureZero(
                slot_generations, sizeof(slot_generations));
            CryptoProvider::secureZero(
                slot_sha256, sizeof(slot_sha256));
            next_generation = 0;
            CryptoProvider::secureZero(next_sha256, sizeof(next_sha256));
            runtime_verified = false;
            peer_observation_serial = 0;
            peer_stage_serial = 0;
        }
    } clear_operational_arm{
        mutation_reservation_, operational_intent_arm_issuer_,
        operational_intent_arm_store_,
        operational_intent_arm_issuer_serial_,
        operational_intent_arm_slot_generation_,
        operational_intent_arm_slot_sha256_,
        operational_intent_arm_next_generation_,
        operational_intent_arm_next_sha256_,
        operational_intent_arm_runtime_verified_,
        operational_intent_peer_observation_serial_,
        operational_intent_peer_stage_serial_,
        entered_with_operational_binding};
    // Any authority publication attempt invalidates volatile capabilities
    // minted from the previously observed root, including failed attempts.
    shadow_permit_outstanding_ = false;
    active_permit_outstanding_ = false;
    receipt_ack_outstanding_ = false;
    rescue_maintenance_permit_outstanding_ = false;
    operational_install_permit_outstanding_ = false;
    operational_admission_outstanding_ = false;
    rescue_pre_tls_admission_outstanding_ = false;
    CryptoProvider::secureZero(&rescue_pre_tls_binding_,
                               sizeof(rescue_pre_tls_binding_));
    rescue_pre_tls_consumed_serial_ = 0;
    rescue_pre_tls_consumed_record_generation_ = 0;
    CryptoProvider::secureZero(
        rescue_pre_tls_consumed_authority_sha256_,
        sizeof(rescue_pre_tls_consumed_authority_sha256_));
    legacy_mutation_permit_outstanding_ = false;
    lifecycle_forbid_permit_outstanding_ = false;
    pristine_bootstrap_permit_outstanding_ = false;
    ota_acceptance_outstanding_ = false;
    CryptoProvider::secureZero(&ota_acceptance_receipt_,
                               sizeof(ota_acceptance_receipt_));
    if (quarantined_) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::Quarantined;
    }
    if (!observed_ || bound_store_ != &store ||
        bound_journal_ != &journal) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::NotLoaded;
    }
    if (observation_serial_ == UINT64_MAX) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::GenerationExhausted;
    }
    if (workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::ResourceLimit;
    }
    if (mutation_reservation_ == MutationReservation::SideEffectConsumed ||
        mutation_reservation_ == MutationReservation::AuthorityPublication ||
        mutation_reservation_ ==
            MutationReservation::RescueOtaAdmissionPending) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::IllegalTransition;
    }
    const bool first_operational_arm = loaded_ &&
        current_.phase == MigrationPhase::RescueVerified &&
        next.phase == MigrationPhase::CutoverArmed;
    const bool needs_cutover_armed_peer = loaded_ &&
        current_.phase == MigrationPhase::CutoverArmed &&
        !bothSlotsAtLeastArmed();
    const bool cutover_armed_peer_replication = needs_cutover_armed_peer &&
        next.phase == MigrationPhase::CutoverArmed;
    if (first_operational_arm && mutation_reservation_ !=
            MutationReservation::OperationalIntentArmPending) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (!first_operational_arm && mutation_reservation_ ==
            MutationReservation::OperationalIntentArmPending) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (cutover_armed_peer_replication && mutation_reservation_ !=
            MutationReservation::OperationalIntentPeerReplicationPending) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (!cutover_armed_peer_replication && mutation_reservation_ ==
            MutationReservation::OperationalIntentPeerReplicationPending) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (entered_with_operational_binding) {
        // Close the public re-entry window before the first external
        // capsule/source/storage callback.  The scoped guard restores None
        // on every exit, so a failed call still requires a fresh permit.
        mutation_reservation_ = MutationReservation::AuthorityPublication;
    }
    if (mutation_reservation_ ==
            MutationReservation::PristineBootstrapPromotion &&
        !bootstrap_commit_authorized_) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if ((mutation_reservation_ ==
             MutationReservation::ShadowCapsulePublication ||
         mutation_reservation_ ==
             MutationReservation::ActiveCapsulePublication) &&
        !loaded_) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::IllegalTransition;
    }
    // An ACTIVE same-phase capsule publication cannot change the frozen legacy
    // source.  Its private reservation is established only after the adjacent
    // capsule has been freshly selected/read back by the typed capsule store.
    // Requiring the retired raw v4 image again here would force Role-3 to retain
    // a second credential-bearing legacy buffer forever and adds no authority:
    // validateMigrationTransition plus the reservation-specific checks below
    // already require exact source equality and generation+1 adjacency.
    const bool active_capsule_publication = loaded_ &&
        mutation_reservation_ == MutationReservation::ActiveCapsulePublication &&
        current_.phase == MigrationPhase::Active &&
        next.phase == MigrationPhase::Active &&
        sourceEqual(current_.source, next.source);
    const bool needs_source_proof = !active_capsule_publication &&
        (next.phase == MigrationPhase::CutoverArmed ||
         next.phase == MigrationPhase::Active);
    if (needs_source_proof) {
        if (cutover_legacy_image == nullptr ||
            cutover_legacy_length == 0) {
            if (bound_capsule != nullptr) bound_capsule->clear();
            return MigrationAuthorityStatus::SourceMismatch;
        }
        const V5CapsuleStatus verified = verifyLegacySourceImageForV5(
            cutover_legacy_image, cutover_legacy_length, next.source);
        if (verified != V5CapsuleStatus::Ok) {
            if (verified == V5CapsuleStatus::ResourceLimit) {
                if (bound_capsule != nullptr) bound_capsule->clear();
                return MigrationAuthorityStatus::ResourceLimit;
            }
            if (verified == V5CapsuleStatus::HashFailure) {
                if (bound_capsule != nullptr) bound_capsule->clear();
                return MigrationAuthorityStatus::HashFailure;
            }
            if (bound_capsule != nullptr) bound_capsule->clear();
            return MigrationAuthorityStatus::SourceMismatch;
        }
    } else if (cutover_legacy_image != nullptr ||
               cutover_legacy_length != 0) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        return MigrationAuthorityStatus::InvalidArgument;
    }

    V5CapsuleMetadata &capsule_metadata = frame.capsule_metadata;
    uint8_t capsule_slot = kMigrationNoCapsuleSlot;
    if (next.phase == MigrationPhase::Legacy) {
        if (bound_capsule != nullptr) {
            bound_capsule->clear();
            return MigrationAuthorityStatus::CapsuleMismatch;
        }
    } else {
        if (bound_capsule == nullptr || !bound_capsule->valid_ ||
            bound_capsule->issuer_ == nullptr ||
            workspace_capacity < kV5CapsuleMaximumBytes) {
            if (bound_capsule != nullptr) bound_capsule->clear();
            return bound_capsule != nullptr &&
                    workspace_capacity < kV5CapsuleMaximumBytes
                ? MigrationAuthorityStatus::ResourceLimit
                : MigrationAuthorityStatus::CapsuleMismatch;
        }
        capsule_metadata = bound_capsule->metadata_;
        capsule_slot = bound_capsule->slot_;
        if (validateAuthorityCapsuleBinding(
                next, capsule_metadata, capsule_slot) !=
                MigrationAuthorityStatus::Ok) {
            bound_capsule->clear();
            return MigrationAuthorityStatus::CapsuleMismatch;
        }
        AtomicV5CapsuleStore *const capsule_issuer =
            bound_capsule->issuer_;
        const V5CapsuleStatus capsule_status =
            capsule_issuer->consumeLoadedEvidence(
                *bound_capsule, capsule_metadata, capsule_slot,
                workspace, workspace_capacity);
        if (capsule_status != V5CapsuleStatus::Ok) {
            if (capsule_status == V5CapsuleStatus::ResourceLimit) {
                return MigrationAuthorityStatus::ResourceLimit;
            }
            if (capsule_status == V5CapsuleStatus::HashFailure) {
                return MigrationAuthorityStatus::HashFailure;
            }
            if (capsule_status == V5CapsuleStatus::IoFailure) {
                return MigrationAuthorityStatus::IoFailure;
            }
            return MigrationAuthorityStatus::CapsuleMismatch;
        }
    }
    if (!loaded_) {
        if (!bootstrap_commit_authorized_ || next.record_generation != 1U ||
            next.phase != MigrationPhase::Legacy ||
            !recordFieldsValid(next)) {
            return MigrationAuthorityStatus::IllegalTransition;
        }
    } else {
        const MigrationAuthorityStatus transition =
            validateMigrationTransition(current_, next);
        if (transition != MigrationAuthorityStatus::Ok) return transition;
        if (mutation_reservation_ ==
                MutationReservation::ShadowCapsulePublication) {
            const uint64_t expected_capsule_generation =
                current_.phase == MigrationPhase::Legacy
                    ? 1U : current_.capsule.capsule_generation + 1U;
            if ((current_.phase != MigrationPhase::Legacy &&
                 current_.phase != MigrationPhase::ShadowValidated) ||
                next.phase != MigrationPhase::ShadowValidated ||
                next.capsule.capsule_generation !=
                    expected_capsule_generation ||
                next.capsule.payload_storage_generation !=
                    next.source.storage_generation) {
                return MigrationAuthorityStatus::IllegalTransition;
            }
        } else if (mutation_reservation_ ==
                       MutationReservation::ActiveCapsulePublication) {
            if (current_.phase != MigrationPhase::Active ||
                next.phase != MigrationPhase::Active ||
                !sourceEqual(current_.source, next.source) ||
                next.capsule.capsule_generation !=
                    current_.capsule.capsule_generation + 1U ||
                next.capsule.payload_storage_generation !=
                    current_.capsule.payload_storage_generation + 1U) {
                return MigrationAuthorityStatus::IllegalTransition;
            }
        } else if (mutation_reservation_ ==
                       MutationReservation::PristineBootstrapPromotion) {
            return MigrationAuthorityStatus::IllegalTransition;
        }
        if (receiptIdentityChanged(current_, next) &&
            !ota_receipt_commit_authorized_) {
            return MigrationAuthorityStatus::IllegalTransition;
        }
        if (current_.phase == MigrationPhase::CutoverArmed &&
            next.phase == MigrationPhase::Active &&
            !bothSlotsAtLeastArmed()) {
            return MigrationAuthorityStatus::IllegalTransition;
        }
    }
    if (!ota_receipt_commit_authorized_ &&
        !bootstrap_commit_authorized_ &&
        !((first_operational_arm || cutover_armed_peer_replication) &&
          operational_intent_arm_runtime_verified_) &&
        !commitEvidenceVerified(
            loaded_ ? &current_ : nullptr, next, evidence_verifier)) {
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (journal_loaded_ && journal_generation_ == UINT64_MAX) {
        return MigrationAuthorityStatus::GenerationExhausted;
    }

    size_t next_length = 0;
    MigrationAuthorityStatus status = encodeMigrationAuthority(
        next, workspace, workspace_capacity, next_length);
    if (status != MigrationAuthorityStatus::Ok) return status;
    uint8_t (&next_digest)[kV5DigestBytes] = frame.next_digest;
    status = hashImage(workspace, next_length, next_digest);
    if (status != MigrationAuthorityStatus::Ok) return status;

    MigrationAuthorityCommitRecord &prepared = frame.prepared;
    prepared.journal_generation = journal_loaded_
        ? journal_generation_ + 1U : 1U;
    prepared.state = MigrationAuthorityCommitState::Prepared;
    prepared.target_slot = loaded_
        ? static_cast<uint8_t>(active_slot_ ^ 1U) : 0U;
    prepared.previous_present = loaded_;
    prepared.previous_slot = loaded_
        ? active_slot_ : kMigrationNoCapsuleSlot;
    prepared.previous_phase = loaded_
        ? current_.phase : MigrationPhase::Legacy;
    prepared.next_phase = next.phase;
    prepared.previous_record_generation = loaded_
        ? current_.record_generation : 0U;
    prepared.next_record_generation = next.record_generation;
    if (loaded_) {
        memcpy(prepared.previous_image_sha256, current_image_sha256_,
               sizeof(prepared.previous_image_sha256));
    }
    memcpy(prepared.next_image_sha256, next_digest,
           sizeof(prepared.next_image_sha256));
    memcpy(prepared.next_authority_image, workspace,
           sizeof(prepared.next_authority_image));
    CryptoProvider::secureZero(next_digest, sizeof(next_digest));

    status = storageMatchesCompletedJournal(
        store, journal, loaded_, active_slot_,
        loaded_ ? current_.record_generation : 0U,
        current_image_sha256_, journal_loaded_, journal_active_slot_,
        journal_generation_, workspace, workspace_capacity, *working);
    if (status != MigrationAuthorityStatus::Ok) {
        quarantined_ = true;
        observed_ = false;
        loaded_ = false;
        return status;
    }

    // This is the last read-only point before publishing PREPARED.  Recheck
    // both the exact authority image sealed by the intent permit and the
    // issuing serial; a failed attempt never leaves an enum-only reservation
    // that could authorize a substituted successor.
    MigrationOperationalIntentStatus final_intent_status =
        MigrationOperationalIntentStatus::Ok;
    if (first_operational_arm &&
        operational_intent_arm_issuer_ != nullptr &&
        operational_intent_arm_store_ != nullptr) {
        final_intent_status = operational_intent_arm_issuer_->
            revalidateConsumedStageBinding(
                *operational_intent_arm_store_,
                operational_intent_arm_issuer_serial_,
                operational_intent_arm_slot_generation_,
                operational_intent_arm_slot_sha256_);
    }
    if (cutover_armed_peer_replication &&
        operational_intent_arm_issuer_ != nullptr &&
        operational_intent_arm_store_ != nullptr) {
        AtomicMigrationOperationalIntentStore &issuer =
            *operational_intent_arm_issuer_;
        const bool serials_exact_before =
            operational_intent_peer_observation_serial_ != 0 &&
            issuer.observation_serial_ ==
                operational_intent_peer_observation_serial_ &&
            issuer.stage_permit_serial_ ==
                operational_intent_peer_stage_serial_ &&
            !issuer.stage_permit_outstanding_;
        MigrationAuthorityMetadata current_metadata = {};
        current_metadata.slot = active_slot_;
        current_metadata.record_generation = current_.record_generation;
        current_metadata.phase = current_.phase;
        memcpy(current_metadata.image_sha256, current_image_sha256_,
               sizeof(current_metadata.image_sha256));
        MigrationOperationalIntentEvidence &final_evidence =
            frame.final_intent_evidence;
        final_intent_status = serials_exact_before
            ? issuer.loadForAuthority(
                  *operational_intent_arm_store_, current_.board_id,
                  current_.board_epoch, current_, current_metadata,
                  final_evidence)
            : MigrationOperationalIntentStatus::AuthorityMismatch;
        const uint64_t expected_stage_serial =
            operational_intent_peer_stage_serial_ == UINT64_MAX
                ? UINT64_MAX
                : operational_intent_peer_stage_serial_ + 1U;
        if (final_intent_status == MigrationOperationalIntentStatus::Ok &&
            (!final_evidence.valid() ||
             issuer.observation_serial_ !=
                 operational_intent_peer_observation_serial_ + 1U ||
             issuer.stage_permit_serial_ != expected_stage_serial ||
             issuer.stage_permit_outstanding_)) {
            final_intent_status =
                MigrationOperationalIntentStatus::AuthorityMismatch;
        }
        if (final_intent_status == MigrationOperationalIntentStatus::Ok) {
            final_intent_status = issuer.revalidateMirroredSlotBinding(
                *operational_intent_arm_store_,
                operational_intent_arm_slot_generation_,
                operational_intent_arm_slot_sha256_);
        }
    }
    if (first_operational_arm &&
        (operational_intent_arm_issuer_ == nullptr ||
         operational_intent_arm_store_ == nullptr ||
         operational_intent_arm_issuer_serial_ == 0 ||
         operational_intent_arm_issuer_->stage_permit_serial_ !=
             operational_intent_arm_issuer_serial_ ||
         operational_intent_arm_issuer_->stage_permit_outstanding_ ||
         !operational_intent_arm_runtime_verified_ ||
         final_intent_status != MigrationOperationalIntentStatus::Ok ||
         prepared.next_record_generation !=
             operational_intent_arm_next_generation_ ||
         !bytesEqual(prepared.next_image_sha256,
                     operational_intent_arm_next_sha256_,
                     sizeof(prepared.next_image_sha256)))) {
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (cutover_armed_peer_replication &&
        (operational_intent_arm_issuer_ == nullptr ||
         operational_intent_arm_store_ == nullptr ||
         operational_intent_peer_observation_serial_ == 0 ||
         !operational_intent_arm_runtime_verified_ ||
         final_intent_status != MigrationOperationalIntentStatus::Ok ||
         prepared.next_record_generation !=
             operational_intent_arm_next_generation_ ||
         !bytesEqual(prepared.next_image_sha256,
                     operational_intent_arm_next_sha256_,
                     sizeof(prepared.next_image_sha256)))) {
        return MigrationAuthorityStatus::EvidenceMismatch;
    }

    if (mutation_reservation_ == MutationReservation::None) {
        mutation_reservation_ = MutationReservation::AuthorityPublication;
    }

    const uint8_t prepared_slot = journal_loaded_
        ? static_cast<uint8_t>(journal_active_slot_ ^ 1U) : 0U;
    status = persistCommitRecord(
        journal, prepared_slot, prepared, workspace, workspace_capacity);
    if (status != MigrationAuthorityStatus::Ok) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = false;
        return status;
    }
    journal_loaded_ = true;
    journal_active_slot_ = prepared_slot;
    journal_generation_ = prepared.journal_generation;

    const bool authority_write_reported = store.writeAuthoritySlot(
        prepared.target_slot, prepared.next_authority_image,
        sizeof(prepared.next_authority_image));
    (void)authority_write_reported;
    AuthoritySlotInspection &target = frame.target;
    status = readExactAuthorityRoot(
        store, prepared.target_slot, prepared.next_record_generation,
        prepared.next_image_sha256, workspace, workspace_capacity, target);
    if (status != MigrationAuthorityStatus::Ok) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = false;
        return status == MigrationAuthorityStatus::ResourceLimit ||
                status == MigrationAuthorityStatus::HashFailure
            ? status : MigrationAuthorityStatus::RecoveryPending;
    }
    if (prepared.journal_generation == UINT64_MAX) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = true;
        return MigrationAuthorityStatus::GenerationExhausted;
    }
    MigrationAuthorityCommitRecord &completed = frame.completed;
    completed = prepared;
    completed.journal_generation = prepared.journal_generation + 1U;
    completed.state = MigrationAuthorityCommitState::Completed;
    const uint8_t completed_slot =
        static_cast<uint8_t>(prepared_slot ^ 1U);
    status = persistCommitRecord(
        journal, completed_slot, completed, workspace,
        workspace_capacity);
    if (status != MigrationAuthorityStatus::Ok) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = false;
        return status;
    }
    status = ensureCompletedCommitReplication(
        journal, completed_slot, completed, workspace,
        workspace_capacity, *working);
    if (status != MigrationAuthorityStatus::Ok) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = slotFailureBlocksFallback(status);
        return quarantined_ ? status
                            : MigrationAuthorityStatus::RecoveryPending;
    }

    // Re-read the predecessor after the new root and mirrored COMPLETED
    // marker are durable.  A malicious/failing flash adapter can return the
    // exact predecessor during preflight and mutate it immediately after that
    // read.  Exposing the successor from memory without this final check would
    // temporarily claim a coherent two-root lineage that cannot survive the
    // next boot.  Completed storage is now authoritative, so any mismatch is
    // corruption (not an interrupted operation) and must quarantine.
    if (prepared.previous_present) {
        AuthoritySlotInspection &predecessor_readback =
            frame.predecessor_readback;
        status = readExactAuthorityRoot(
            store, prepared.previous_slot,
            prepared.previous_record_generation,
            prepared.previous_image_sha256, workspace,
            workspace_capacity, predecessor_readback);
        if (status != MigrationAuthorityStatus::Ok) {
            observed_ = false;
            loaded_ = false;
            quarantined_ = true;
            return status == MigrationAuthorityStatus::ResourceLimit ||
                    status == MigrationAuthorityStatus::HashFailure ||
                    status == MigrationAuthorityStatus::IoFailure
                ? status : MigrationAuthorityStatus::ReadbackFailure;
        }
    }

    slot_valid_[prepared.target_slot] = true;
    slot_phase_[prepared.target_slot] = target.record.phase;
    current_ = target.record;
    memcpy(current_image_sha256_, target.metadata.image_sha256,
           sizeof(current_image_sha256_));
    active_slot_ = prepared.target_slot;
    journal_active_slot_ = 0;
    journal_generation_ = completed.journal_generation;
    observed_ = true;
    loaded_ = true;
    quarantined_ = false;
    ++observation_serial_;
    mutation_reservation_ = MutationReservation::None;
    shadow_permit_outstanding_ = false;
    active_permit_outstanding_ = false;
    receipt_ack_outstanding_ = false;
    rescue_maintenance_permit_outstanding_ = false;
    operational_install_permit_outstanding_ = false;
    metadata = target.metadata;
    metadata.slot = active_slot_;
    return MigrationAuthorityStatus::Ok;
}

namespace {

bool migrationImageMatchesLegacyContract(
    const MigrationRescueIdentity &migration,
    const OtaImageContract &legacy
) {
    const uint8_t expected_subtype =
        legacy.partition.slot == OtaImageSlot::Ota0
            ? kMigrationOta0PartitionSubtype
            : kMigrationOta1PartitionSubtype;
    return migration.partition_type == kMigrationAppPartitionType &&
        migration.partition_subtype == expected_subtype &&
        migration.reader_abi == legacy.reader_abi &&
        migration.partition_address == legacy.partition.address &&
        migration.partition_size == legacy.partition.size &&
        migration.image_length == legacy.image_size &&
        migration.secure_version == legacy.secure_version &&
        migration.software_version == legacy.software_version &&
        bytesEqual(migration.image_sha256, legacy.image_digest,
                   sizeof(migration.image_sha256));
}

bool bootstrapMatchesPristineBridge(
    const MigrationBootstrapIdentity &bootstrap,
    const LegacyOtaBridgeIdentity &bridge
) {
    uint8_t canonical[kMigrationLegacyBridgeCanonicalBytes] = {};
    const bool bridge_valid = pristineBridgeIdentityExactValid(
        bridge, canonical);
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (!bridge_valid || bootstrap.board_epoch != bridge.board_epoch ||
        !bytesEqual(bootstrap.board_id, bridge.board_id,
                    sizeof(bootstrap.board_id)) ||
        bootstrap.legacy_source.schema != kPersistentSchemaVersionV4 ||
        bootstrap.legacy_source.board_epoch != bridge.board_epoch ||
        bootstrap.legacy_source.encoded_length !=
            kLegacyPersistentV4EncodedBytes ||
        bootstrap.compatibility_ota.generation !=
            bridge.receipt_generation ||
        !bytesEqual(bootstrap.compatibility_ota.transaction_digest,
                    bridge.receipt_digest,
                    sizeof(bootstrap.compatibility_ota.
                        transaction_digest)) ||
        bootstrap.secure_floor.source_image_secure_version !=
            bridge.observed_hardware_secure_floor ||
        bootstrap.secure_floor.observed_hardware_secure_floor !=
            bridge.observed_hardware_secure_floor) {
        return false;
    }
    if (bootstrap.proof_kind == MigrationBootstrapProofKind::
            LegacyConfirmedCompatibilityBridge) {
        return bootstrap.compatibility_ota.phase ==
                MigrationBoundOtaPhase::CompatibilityBridgeConfirmed &&
            bootstrap.legacy_source.storage_generation ==
                bridge.target_state_generation &&
            bytesEqual(bootstrap.legacy_source.image_sha256,
                       bridge.target_state_digest,
                       sizeof(bootstrap.legacy_source.image_sha256)) &&
            migrationImageMatchesLegacyContract(
                bootstrap.compatibility_image, bridge.target_image) &&
            rescueEmpty(bootstrap.failed_compatibility_image);
    }
    return bootstrap.proof_kind == MigrationBootstrapProofKind::
                LegacyRollbackCompatibilityBridge &&
        bootstrap.compatibility_ota.phase == MigrationBoundOtaPhase::
            CompatibilityRollbackBridgeCompleted &&
        bootstrap.legacy_source.storage_generation ==
            bridge.rollback_state_generation &&
        bytesEqual(bootstrap.legacy_source.image_sha256,
                   bridge.rollback_state_digest,
                   sizeof(bootstrap.legacy_source.image_sha256)) &&
        migrationImageMatchesLegacyContract(
            bootstrap.compatibility_image, bridge.source_image) &&
        migrationImageMatchesLegacyContract(
            bootstrap.failed_compatibility_image, bridge.target_image);
}

} // namespace

MigrationAuthorityStatus AtomicMigrationAuthorityStore::bootstrapLegacy(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    const MigrationAuthorityRecord &legacy_root,
    const MigrationBootstrapIdentity &bootstrap_identity,
    MigrationBootstrapCoordinator &coordinator,
    MigrationPristineCompatibilityBootstrapPermit &permit,
    const LegacyOtaBridgeIdentity &bridge_identity,
    uint64_t boot_session_nonce,
    uint64_t observation_sequence,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityMetadata &metadata
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    const LegacyOtaBridgeAction final_action =
        bootstrap_identity.proof_kind == MigrationBootstrapProofKind::
                LegacyConfirmedCompatibilityBridge
            ? LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap
            : LegacyOtaBridgeAction::FinalizeRolledBackBootstrap;
    const bool bridge_kind = bootstrap_identity.proof_kind ==
            MigrationBootstrapProofKind::
                LegacyConfirmedCompatibilityBridge ||
        bootstrap_identity.proof_kind == MigrationBootstrapProofKind::
            LegacyRollbackCompatibilityBridge;
    const bool permit_consumed = bridge_kind &&
        consumePristineCompatibilityBootstrapPermitWithWorkingSet(
            permit, final_action, MigrationPristineMutationPurpose::Normal,
            bridge_identity, boot_session_nonce, observation_sequence,
            LegacyOtaBridgeDurableStageStatus::Absent, UINT8_MAX, 0,
            workspace, workspace_capacity, working);
    if (!permit_consumed) return MigrationAuthorityStatus::EvidenceMismatch;
    if (quarantined_) return MigrationAuthorityStatus::Quarantined;
    if (!observed_ || bound_store_ != &store || bound_journal_ != &journal) {
        return MigrationAuthorityStatus::NotLoaded;
    }
    if (workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes) {
        return MigrationAuthorityStatus::ResourceLimit;
    }
    if (!bootstrapIdentityValid(bootstrap_identity) ||
        !bootstrapMatchesPristineBridge(
            bootstrap_identity, bridge_identity) ||
        legacy_root.record_generation != 1U ||
        legacy_root.phase != MigrationPhase::Legacy ||
        !recordFieldsValid(legacy_root) ||
        legacy_root.board_epoch != bootstrap_identity.board_epoch ||
        !bytesEqual(legacy_root.board_id, bootstrap_identity.board_id,
                    sizeof(legacy_root.board_id)) ||
        !sourceEqual(legacy_root.source,
                     bootstrap_identity.legacy_source) ||
        !rescueEqual(legacy_root.primary_image,
                     bootstrap_identity.compatibility_image) ||
        !rescueEqual(legacy_root.rescue,
                     bootstrap_identity.failed_compatibility_image) ||
        !otaIdentityEqual(legacy_root.ota_journal,
                          bootstrap_identity.compatibility_ota) ||
        !otaIdentityEqual(legacy_root.primary_ota,
                          bootstrap_identity.compatibility_ota) ||
        !secureFloorEqual(legacy_root.secure_floor,
                          bootstrap_identity.secure_floor)) {
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (!loaded_) {
        if (!coordinator.stagePristineCompatibilityBootstrap(
                bootstrap_identity)) {
            return MigrationAuthorityStatus::EvidenceMismatch;
        }
        bootstrap_commit_authorized_ = true;
        const MigrationAuthorityStatus committed = commitWithWorkingSet(
            store, journal, legacy_root, nullptr, nullptr, 0,
            nullptr,
            workspace, workspace_capacity, metadata, working);
        bootstrap_commit_authorized_ = false;
        if (committed != MigrationAuthorityStatus::Ok) return committed;
    } else {
        size_t encoded_length = 0;
        MigrationAuthorityStatus status = encodeMigrationAuthority(
            legacy_root, workspace, workspace_capacity, encoded_length);
        uint8_t digest[kV5DigestBytes] = {};
        if (status == MigrationAuthorityStatus::Ok) {
            status = hashImage(workspace, encoded_length, digest);
        }
        const bool exact = status == MigrationAuthorityStatus::Ok &&
            current_.phase == MigrationPhase::Legacy &&
            current_.record_generation == 1U && active_slot_ <= 1U &&
            bytesEqual(digest, current_image_sha256_, sizeof(digest));
        CryptoProvider::secureZero(digest, sizeof(digest));
        if (!exact) return status == MigrationAuthorityStatus::Ok
            ? MigrationAuthorityStatus::IllegalTransition : status;
        metadata.slot = active_slot_;
        metadata.record_generation = current_.record_generation;
        metadata.phase = current_.phase;
        memcpy(metadata.image_sha256, current_image_sha256_,
               sizeof(metadata.image_sha256));
    }

    MigrationLifecycleRootIdentity root_identity = {};
    root_identity.authority = current_;
    memcpy(root_identity.authority_image_sha256, current_image_sha256_,
           sizeof(root_identity.authority_image_sha256));
    // Root publication advances the in-memory observation.  Keep the
    // coordinator transaction reserved across lifecycle promotion and bridge
    // consumption so no unrelated mutation can interleave before the entire
    // WAL->root->lifecycle handoff is durable.
    mutation_reservation_ = MutationReservation::PristineBootstrapPromotion;
    const bool completed = coordinator.completeCompatibilityBootstrap(
        bootstrap_identity, root_identity);
    const bool consumed = completed &&
        coordinator.consumeCompletedCompatibilityBootstrap(
            bootstrap_identity, root_identity);
    CryptoProvider::secureZero(&root_identity, sizeof(root_identity));
    mutation_reservation_ = MutationReservation::SideEffectConsumed;
    return consumed ? MigrationAuthorityStatus::Ok
                    : MigrationAuthorityStatus::LifecycleFailure;
}

bool AtomicMigrationAuthorityStore::loaded() const { return loaded_; }
bool AtomicMigrationAuthorityStore::quarantined() const {
    return quarantined_;
}
bool AtomicMigrationAuthorityStore::bothSlotsAtLeastArmed() const {
    return slot_valid_[0] && slot_valid_[1] &&
        static_cast<uint8_t>(slot_phase_[0]) >=
            static_cast<uint8_t>(MigrationPhase::CutoverArmed) &&
        static_cast<uint8_t>(slot_phase_[1]) >=
            static_cast<uint8_t>(MigrationPhase::CutoverArmed);
}
uint8_t AtomicMigrationAuthorityStore::activeSlot() const {
    return active_slot_;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueLifecycleAttestation(
    MigrationLifecycleVerifier &verifier,
    MigrationLifecycleAttestation &attestation
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    if (operation.get() == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    attestation.clear();
    if (quarantined_) return MigrationAuthorityStatus::Quarantined;
    if (!observed_ || !loaded_) return MigrationAuthorityStatus::NotLoaded;
    MigrationLifecycleRootIdentity expected = {};
    expected.authority = current_;
    memcpy(expected.authority_image_sha256, current_image_sha256_,
           sizeof(expected.authority_image_sha256));
    MigrationLifecycleState state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    if (!verifier.attestMigrationLifecycle(expected, state)) {
        CryptoProvider::secureZero(&expected, sizeof(expected));
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    CryptoProvider::secureZero(&expected, sizeof(expected));
    const MigrationLifecycleState required =
        migrationAuthorityForbidsLegacyFallback(current_)
            ? MigrationLifecycleState::LegacyForbidden
            : MigrationLifecycleState::LegacyPermitted;
    if (state != required) {
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    attestation.valid_ = true;
    attestation.issuer_ = this;
    attestation.verifier_ = &verifier;
    attestation.observation_serial_ = observation_serial_;
    attestation.record_generation_ = current_.record_generation;
    memcpy(attestation.authority_image_sha256_, current_image_sha256_,
           sizeof(attestation.authority_image_sha256_));
    attestation.state_ = state;
    return MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::verifyRuntimeEvidence(
    MigrationEvidenceVerifier &verifier,
    V5LoadedCapsuleEvidence &bound_capsule,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationRuntimeEvidence &evidence
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    evidence.clear();
    if (quarantined_) {
        bound_capsule.clear();
        return MigrationAuthorityStatus::Quarantined;
    }
    if (!observed_ || !loaded_) {
        bound_capsule.clear();
        return MigrationAuthorityStatus::NotLoaded;
    }
    if (static_cast<uint8_t>(current_.phase) <
        static_cast<uint8_t>(MigrationPhase::RescueVerified)) {
        bound_capsule.clear();
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (!bound_capsule.valid_ || bound_capsule.issuer_ == nullptr ||
        workspace == nullptr ||
        workspace_capacity < kV5CapsuleMaximumBytes) {
        bound_capsule.clear();
        return workspace == nullptr ||
                workspace_capacity < kV5CapsuleMaximumBytes
            ? MigrationAuthorityStatus::ResourceLimit
            : MigrationAuthorityStatus::CapsuleMismatch;
    }
    const V5CapsuleMetadata capsule_metadata = bound_capsule.metadata_;
    const uint8_t capsule_slot = bound_capsule.slot_;
    const MigrationAuthorityStatus binding =
        validateAuthorityCapsuleBinding(
            current_, capsule_metadata, capsule_slot);
    if (binding != MigrationAuthorityStatus::Ok) {
        bound_capsule.clear();
        return binding;
    }
    AtomicV5CapsuleStore *const capsule_issuer = bound_capsule.issuer_;
    V5CapsuleBlobStore *const capsule_store = bound_capsule.store_;
    const V5CapsuleStatus capsule_status =
        capsule_issuer->consumeLoadedEvidence(
            bound_capsule, capsule_metadata, capsule_slot,
            workspace, workspace_capacity);
    if (capsule_status != V5CapsuleStatus::Ok) {
        if (capsule_status == V5CapsuleStatus::ResourceLimit) {
            return MigrationAuthorityStatus::ResourceLimit;
        }
        if (capsule_status == V5CapsuleStatus::HashFailure) {
            return MigrationAuthorityStatus::HashFailure;
        }
        if (capsule_status == V5CapsuleStatus::IoFailure) {
            return MigrationAuthorityStatus::IoFailure;
        }
        return MigrationAuthorityStatus::CapsuleMismatch;
    }
    if (bound_store_ == nullptr || bound_journal_ == nullptr) {
        return MigrationAuthorityStatus::NotLoaded;
    }
    MigrationAuthorityStatus status = storageMatchesCompletedJournal(
        *bound_store_, *bound_journal_, true, active_slot_,
        current_.record_generation, current_image_sha256_,
        journal_loaded_, journal_active_slot_, journal_generation_,
        workspace, workspace_capacity, *working);
    if (status != MigrationAuthorityStatus::Ok) return status;
    if (!verifier.verifyMigrationEvidence(
            MigrationEvidencePurpose::CurrentRescueImage,
            MigrationReceiptKind::ParkedRescue, current_)) {
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    evidence.valid_ = true;
    evidence.issuer_ = this;
    evidence.verifier_ = &verifier;
    evidence.observation_serial_ = observation_serial_;
    evidence.record_generation_ = current_.record_generation;
    memcpy(evidence.authority_image_sha256_, current_image_sha256_,
           sizeof(evidence.authority_image_sha256_));
    evidence.capsule_issuer_ = capsule_issuer;
    evidence.capsule_store_ = capsule_store;
    evidence.capsule_ = current_.capsule;
    evidence.rescue_ = current_.rescue;
    return MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueLifecycleForbidPermit(
    MigrationRuntimeEvidence &runtime_evidence,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationLifecycleForbidPermit &permit
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    // A dropped permit cannot notify its issuer safely.  Every fresh issue
    // attempt invalidates the prior serial before examining new evidence.
    lifecycle_forbid_permit_outstanding_ = false;
    permit.clear();
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    MigrationEvidenceVerifier *const verifier = runtime_evidence.verifier_;
    const bool runtime_matches = runtime_evidence.valid_ &&
        runtime_evidence.issuer_ == this &&
        runtime_evidence.observation_serial_ == observation_serial_ &&
        runtime_evidence.record_generation_ == current_.record_generation &&
        bytesEqual(runtime_evidence.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes) &&
        capsuleReferenceEqual(runtime_evidence.capsule_, current_.capsule) &&
        rescueEqual(runtime_evidence.rescue_, current_.rescue);
    if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::CutoverArmed &&
               current_.phase != MigrationPhase::Active) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (!runtime_matches || verifier == nullptr ||
               !verifier->verifyMigrationEvidence(
                   MigrationEvidencePurpose::CurrentRescueImage,
                   MigrationReceiptKind::ParkedRescue, current_)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    if (status == MigrationAuthorityStatus::Ok &&
        lifecycle_forbid_permit_serial_ == UINT64_MAX) {
        status = MigrationAuthorityStatus::GenerationExhausted;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++lifecycle_forbid_permit_serial_;
        permit.valid_ = true;
        permit.issuer_ = this;
        permit.issuer_serial_ = lifecycle_forbid_permit_serial_;
        permit.observation_serial_ = observation_serial_;
        permit.root_.authority = current_;
        memcpy(permit.root_.authority_image_sha256,
               current_image_sha256_,
               sizeof(permit.root_.authority_image_sha256));
        lifecycle_forbid_permit_outstanding_ = true;
    }
    // The runtime proof is single-use even when issuance fails.
    runtime_evidence.clear();
    return status;
}

bool AtomicMigrationAuthorityStore::consumeLifecycleForbidPermitBinding(
    MigrationLifecycleForbidPermit &permit
) {
    uint8_t encoded[kMigrationAuthorityRecordBytes] = {};
    size_t encoded_length = 0;
    uint8_t digest[kV5DigestBytes] = {};
    const MigrationAuthorityStatus encoded_status = encodeMigrationAuthority(
        permit.root_.authority, encoded, sizeof(encoded), encoded_length);
    const MigrationAuthorityStatus hash_status =
        encoded_status == MigrationAuthorityStatus::Ok
            ? hashImage(encoded, encoded_length, digest)
            : encoded_status;
    const bool current_serial = lifecycle_forbid_permit_outstanding_ &&
        permit.valid_ && permit.issuer_ == this &&
        permit.issuer_serial_ == lifecycle_forbid_permit_serial_;
    const bool ok = current_serial &&
        mutation_reservation_ == MutationReservation::None &&
        permit.observation_serial_ == observation_serial_ && observed_ &&
        loaded_ && !quarantined_ &&
        (current_.phase == MigrationPhase::CutoverArmed ||
         current_.phase == MigrationPhase::Active) &&
        hash_status == MigrationAuthorityStatus::Ok &&
        bytesEqual(digest, current_image_sha256_, sizeof(digest)) &&
        bytesEqual(digest, permit.root_.authority_image_sha256,
                   sizeof(digest));
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    CryptoProvider::secureZero(digest, sizeof(digest));
    if (ok) mutation_reservation_ = MutationReservation::SideEffectConsumed;
    if (current_serial) lifecycle_forbid_permit_outstanding_ = false;
    permit.clear();
    return ok;
}

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
bool AtomicMigrationAuthorityStore::
consumeLifecycleForbidPermitForTesting(
    MigrationLifecycleForbidPermit &permit
) {
    return consumeLifecycleForbidPermitBinding(permit);
}
#endif

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::observeLegacyLogicalNoneJournal(
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &journal_store,
    const OtaJournalRecord &current_journal,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationLegacyJournalIdentity &identity
) {
    CryptoProvider::secureZero(&identity, sizeof(identity));
    if (workspace == nullptr ||
        workspace_capacity < kOtaJournalEncodedBytes) {
        return MigrationAuthorityStatus::ResourceLimit;
    }
    if (!ota_journal.loaded_ || ota_journal.quarantined_ ||
        ota_journal.bound_store_ != &journal_store) {
        return ota_journal.quarantined_
            ? MigrationAuthorityStatus::Quarantined
            : MigrationAuthorityStatus::NotLoaded;
    }
    const OtaJournalStatus matches =
        ota_journal.currentMatchesLoaded(current_journal);
    if (matches != OtaJournalStatus::Ok) {
        if (matches == OtaJournalStatus::ResourceLimit) {
            return MigrationAuthorityStatus::ResourceLimit;
        }
        if (matches == OtaJournalStatus::HashFailure) {
            return MigrationAuthorityStatus::HashFailure;
        }
        if (matches == OtaJournalStatus::IoFailure) {
            return MigrationAuthorityStatus::IoFailure;
        }
        if (matches == OtaJournalStatus::Quarantined) {
            return MigrationAuthorityStatus::Quarantined;
        }
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (ota_journal.recovered_from_corrupt_peer_ ||
        current_journal.schema_version != kOtaJournalSchemaVersion ||
        current_journal.phase != OtaJournalPhase::None ||
        (ota_journal.has_active_slot_ && current_journal.generation == 0U) ||
        (!ota_journal.has_active_slot_ && current_journal.generation != 0U)) {
        return MigrationAuthorityStatus::EvidenceMismatch;
    }

    // Bind the complete physical observation, not only the caller's decoded
    // value.  In particular an Empty logical journal is accepted only when
    // both slots are freshly absent; a torn first write is not Empty evidence.
    for (uint8_t index = 0; index < 2U; ++index) {
        const OtaJournalStorageSlot slot = index == 0U
            ? OtaJournalStorageSlot::A : OtaJournalStorageSlot::B;
        size_t read_length = 0;
        const OtaJournalStorageStatus read_status =
            journal_store.readJournalSlot(
                slot, workspace, workspace_capacity, read_length);
        const size_t expected_length = ota_journal.slot_lengths_[index];
        const bool exact_absence = expected_length == 0U &&
            read_status == OtaJournalStorageStatus::NotFound;
        const bool exact_image = expected_length != 0U &&
            read_status == OtaJournalStorageStatus::Ok &&
            read_length == expected_length &&
            bytesEqual(workspace, ota_journal.slot_images_[index],
                       expected_length);
        if (!exact_absence && !exact_image) {
            ota_journal.enterQuarantine();
            if (read_status == OtaJournalStorageStatus::ResourceLimit) {
                return MigrationAuthorityStatus::ResourceLimit;
            }
            if (read_status == OtaJournalStorageStatus::IoFailure) {
                return MigrationAuthorityStatus::IoFailure;
            }
            return MigrationAuthorityStatus::ReadbackFailure;
        }
    }

    size_t encoded_length = 0;
    MigrationAuthorityStatus hashed = MigrationAuthorityStatus::Ok;
    if (ota_journal.has_active_slot_) {
        const OtaJournalStatus encoded = encodeOtaJournal(
            current_journal, workspace, workspace_capacity, encoded_length);
        if (encoded != OtaJournalStatus::Ok ||
            encoded_length != kOtaJournalEncodedBytes) {
            return encoded == OtaJournalStatus::ResourceLimit
                ? MigrationAuthorityStatus::ResourceLimit
                : MigrationAuthorityStatus::EvidenceMismatch;
        }
        const size_t active_index =
            ota_journal.active_slot_ == OtaJournalStorageSlot::A ? 0U : 1U;
        if (ota_journal.slot_lengths_[active_index] != encoded_length ||
            !bytesEqual(workspace, ota_journal.slot_images_[active_index],
                        encoded_length)) {
            ota_journal.enterQuarantine();
            return MigrationAuthorityStatus::ReadbackFailure;
        }
        hashed = hashImage(
            workspace, encoded_length, identity.image_sha256);
    } else {
        hashed = hashImage(
            kLegacyEmptyJournalIdentityDomain,
            sizeof(kLegacyEmptyJournalIdentityDomain) - 1U,
            identity.image_sha256);
    }
    if (hashed != MigrationAuthorityStatus::Ok) {
        CryptoProvider::secureZero(&identity, sizeof(identity));
        return hashed;
    }
    identity.schema_version = current_journal.schema_version;
    identity.generation = current_journal.generation;
    identity.phase = current_journal.phase;
    identity.persisted = ota_journal.has_active_slot_;
    identity.active_slot = ota_journal.has_active_slot_
        ? ota_journal.active_slot_ : OtaJournalStorageSlot::A;
    identity.encoded_length = static_cast<uint16_t>(encoded_length);
    return MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueLegacyMutationPermit(
    MigrationLifecycleAttestation &lifecycle_attestation,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &journal_store,
    const OtaJournalRecord &current_journal,
    MigrationLegacyMutationAction action,
    uint64_t boot_session_nonce,
    uint64_t journal_observation_sequence,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationLegacyMutationPermit &permit
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    // A fresh issue supersedes any dropped token.  A stale token therefore
    // cannot wedge the issuer and cannot clear the newer serial on consume.
    legacy_mutation_permit_outstanding_ = false;
    permit.clear();
    MigrationLifecycleVerifier *const verifier =
        lifecycle_attestation.verifier_;
    const bool attestation_matches = lifecycle_attestation.valid_ &&
        lifecycle_attestation.issuer_ == this &&
        lifecycle_attestation.observation_serial_ == observation_serial_ &&
        lifecycle_attestation.record_generation_ ==
            current_.record_generation &&
        lifecycle_attestation.state_ ==
            MigrationLifecycleState::LegacyPermitted &&
        bytesEqual(lifecycle_attestation.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes);
    MigrationLifecycleRootIdentity expected = {};
    if (loaded_) {
        expected.authority = current_;
        memcpy(expected.authority_image_sha256, current_image_sha256_,
               sizeof(expected.authority_image_sha256));
    }
    MigrationLegacyJournalIdentity journal_identity = {};
    MigrationLifecycleState live_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::Legacy ||
               !legacyMutationActionValid(action)) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (boot_session_nonce == 0U ||
               journal_observation_sequence == 0U) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (!attestation_matches || verifier == nullptr ||
               !verifier->attestMigrationLifecycle(expected, live_state) ||
               live_state != MigrationLifecycleState::LegacyPermitted) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (legacy_mutation_permit_serial_ == UINT64_MAX) {
        status = MigrationAuthorityStatus::GenerationExhausted;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = observeLegacyLogicalNoneJournal(
            ota_journal, journal_store, current_journal, workspace,
            workspace_capacity, journal_identity);
    }
    if (status == MigrationAuthorityStatus::Ok &&
        !verifier->attestLegacyMutationAdmission(
            expected, action, boot_session_nonce,
            journal_observation_sequence, journal_identity)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++legacy_mutation_permit_serial_;
        permit.valid_ = true;
        permit.issuer_ = this;
        permit.issuer_serial_ = legacy_mutation_permit_serial_;
        permit.observation_serial_ = observation_serial_;
        permit.lifecycle_verifier_ = verifier;
        permit.journal_issuer_ = &ota_journal;
        permit.journal_store_ = &journal_store;
        permit.action_ = action;
        permit.boot_session_nonce_ = boot_session_nonce;
        permit.journal_observation_sequence_ = journal_observation_sequence;
        permit.journal_identity_ = journal_identity;
        permit.root_ = expected;
        legacy_mutation_permit_outstanding_ = true;
    }
    CryptoProvider::secureZero(&journal_identity, sizeof(journal_identity));
    CryptoProvider::secureZero(&expected, sizeof(expected));
    lifecycle_attestation.clear();
    return status;
}

bool AtomicMigrationAuthorityStore::consumeLegacyMutationPermitBinding(
    MigrationLegacyMutationPermit &permit,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &journal_store,
    const OtaJournalRecord &current_journal,
    MigrationLegacyMutationAction expected_action,
    uint64_t expected_boot_session_nonce,
    uint64_t expected_journal_observation_sequence,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return false;
    const bool current_serial = legacy_mutation_permit_outstanding_ &&
        permit.valid_ && permit.issuer_ == this &&
        permit.issuer_serial_ == legacy_mutation_permit_serial_;
    if (!current_serial) {
        // Burn only the presented stale token.  A newer outstanding serial is
        // deliberately preserved.
        permit.clear();
        return false;
    }

    MigrationLegacyJournalIdentity observed_journal = {};
    MigrationLifecycleState live_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    MigrationAuthorityStatus storage_status = MigrationAuthorityStatus::Ok;
    if (bound_store_ == nullptr || bound_journal_ == nullptr) {
        storage_status = MigrationAuthorityStatus::NotLoaded;
    } else {
        storage_status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    MigrationAuthorityStatus journal_status = storage_status ==
            MigrationAuthorityStatus::Ok
        ? observeLegacyLogicalNoneJournal(
              ota_journal, journal_store, current_journal, workspace,
              workspace_capacity, observed_journal)
        : storage_status;
    const bool fixed_binding = permit.observation_serial_ ==
            observation_serial_ &&
        permit.lifecycle_verifier_ != nullptr &&
        permit.journal_issuer_ == &ota_journal &&
        permit.journal_store_ == &journal_store &&
        permit.action_ == expected_action &&
        permit.boot_session_nonce_ == expected_boot_session_nonce &&
        permit.journal_observation_sequence_ ==
            expected_journal_observation_sequence &&
        legacyMutationActionValid(expected_action) &&
        expected_boot_session_nonce != 0U &&
        expected_journal_observation_sequence != 0U &&
        permit.root_.authority.record_generation ==
            current_.record_generation &&
        bytesEqual(permit.root_.authority_image_sha256,
                   current_image_sha256_, kV5DigestBytes) &&
        journal_status == MigrationAuthorityStatus::Ok &&
        legacyJournalIdentityEqual(permit.journal_identity_,
                                   observed_journal);
    const bool live_lifecycle = fixed_binding &&
        permit.lifecycle_verifier_->attestMigrationLifecycle(
            permit.root_, live_state) &&
        live_state == MigrationLifecycleState::LegacyPermitted &&
        permit.lifecycle_verifier_->attestLegacyMutationAdmission(
            permit.root_, expected_action, expected_boot_session_nonce,
            expected_journal_observation_sequence, observed_journal);
    const bool ok = fixed_binding && live_lifecycle && observed_ && loaded_ &&
        !quarantined_ && current_.phase == MigrationPhase::Legacy &&
        mutation_reservation_ == MutationReservation::None;
    CryptoProvider::secureZero(&observed_journal,
                               sizeof(observed_journal));
    if (ok) mutation_reservation_ = MutationReservation::SideEffectConsumed;
    // `current_serial` was established before any verifier callback; only the
    // presented current token can clear the current outstanding serial.
    legacy_mutation_permit_outstanding_ = false;
    permit.clear();
    return ok;
}

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
bool AtomicMigrationAuthorityStore::consumeLegacyMutationPermitForTesting(
    MigrationLegacyMutationPermit &permit,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &journal_store,
    const OtaJournalRecord &current_journal,
    MigrationLegacyMutationAction expected_action,
    uint64_t expected_boot_session_nonce,
    uint64_t expected_journal_observation_sequence,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return consumeLegacyMutationPermitBinding(
        permit, ota_journal, journal_store, current_journal,
        expected_action, expected_boot_session_nonce,
        expected_journal_observation_sequence, workspace,
        workspace_capacity);
}
#endif

namespace {

bool pristineBridgeActionAllowed(LegacyOtaBridgeAction action) {
    return action == LegacyOtaBridgeAction::StageCompatibilityBootstrap ||
        action == LegacyOtaBridgeAction::StageRollback ||
        action == LegacyOtaBridgeAction::MarkRunningImageValid ||
        action == LegacyOtaBridgeAction::CommitConfirmedProtectedState ||
        action == LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap ||
        action == LegacyOtaBridgeAction::ClearRolledBackPendingState ||
        action == LegacyOtaBridgeAction::FinalizeRolledBackBootstrap ||
        action == LegacyOtaBridgeAction::RollbackRunningImage;
}

bool finalPristineBridgeAction(LegacyOtaBridgeAction action) {
    return action == LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap ||
        action == LegacyOtaBridgeAction::FinalizeRolledBackBootstrap;
}

bool legacyBridgePurpose(
    MigrationPristineMutationPurpose purpose,
    LegacyOtaBridgeActionPurpose &output
) {
    if (purpose == MigrationPristineMutationPurpose::Normal) {
        output = LegacyOtaBridgeActionPurpose::NormalMutation;
        return true;
    }
    if (purpose == MigrationPristineMutationPurpose::
            RecoverFirstCompatibilityWrite) {
        output = LegacyOtaBridgeActionPurpose::
            RecoverFirstCompatibilityWrite;
        return true;
    }
    if (purpose == MigrationPristineMutationPurpose::
            RecoverFirstRollbackWrite) {
        output = LegacyOtaBridgeActionPurpose::RecoverFirstRollbackWrite;
        return true;
    }
    return false;
}

bool pristinePurposeFieldsValid(
    MigrationPristineMutationPurpose purpose,
    LegacyOtaBridgeAction action,
    LegacyOtaBridgeDurableStageStatus first_status,
    uint8_t torn_slot,
    uint64_t store_observation_serial
) {
    if (purpose == MigrationPristineMutationPurpose::Normal) {
        return first_status == LegacyOtaBridgeDurableStageStatus::Absent &&
            torn_slot == UINT8_MAX && store_observation_serial == 0;
    }
    if (purpose == MigrationPristineMutationPurpose::
            RecoverFirstCompatibilityWrite) {
        return action ==
                LegacyOtaBridgeAction::StageCompatibilityBootstrap &&
            first_status ==
                LegacyOtaBridgeDurableStageStatus::StagedExact &&
            torn_slot <= 1U && store_observation_serial != 0;
    }
    return purpose == MigrationPristineMutationPurpose::
                RecoverFirstRollbackWrite &&
        action == LegacyOtaBridgeAction::StageRollback &&
        first_status ==
            LegacyOtaBridgeDurableStageStatus::RollbackStagedExact &&
        torn_slot <= 1U && store_observation_serial != 0;
}

constexpr uint8_t kPristineBridgeReceiptDomain[] =
    "RangeLink-v2/legacy-compatibility-ota-bridge-v1";

bool pristineBridgeImageValid(const OtaImageContract &image) {
    return image.role == OtaImageRole::CompatibilityOperational &&
        memcmp(image.product_id, kRangeLinkOtaProductId,
               sizeof(image.product_id)) == 0 &&
        otaImageRoleContractValid(
            image.role, image.reader_abi, image.writer_schema,
            image.readable_schema_mask, image.journal_abi,
            image.authority_abi, image.feature_mask) &&
        isCanonicalOtaPartition(image.partition) && image.image_size != 0 &&
        image.image_size <= image.partition.size &&
        image.verified_image_length == image.image_size &&
        image.software_version != 0 && image.secure_version != 0 &&
        !bytesAreZero(image.image_digest, sizeof(image.image_digest));
}

bool writePristineBridgeImage(
    uint8_t *output,
    size_t capacity,
    size_t &offset,
    const OtaImageContract &image
) {
    constexpr size_t kImageBytes = 96;
    if (output == nullptr || offset > capacity ||
        capacity - offset < kImageBytes) {
        return false;
    }
    uint8_t *const cursor = output + offset;
    memcpy(cursor, image.product_id, sizeof(image.product_id));
    cursor[16] = static_cast<uint8_t>(image.role);
    cursor[17] = static_cast<uint8_t>(image.partition.slot);
    writeBe16(cursor + 18, image.reader_abi);
    writeBe16(cursor + 20, image.writer_schema);
    writeBe32(cursor + 22, image.readable_schema_mask);
    writeBe16(cursor + 26, image.journal_abi);
    writeBe16(cursor + 28, image.authority_abi);
    writeBe32(cursor + 30, image.feature_mask);
    writeBe32(cursor + 34, image.partition.address);
    writeBe32(cursor + 38, image.partition.size);
    writeBe32(cursor + 42, image.image_size);
    writeBe32(cursor + 46, image.verified_image_length);
    writeBe64(cursor + 50, image.software_version);
    writeBe32(cursor + 58, image.secure_version);
    memcpy(cursor + 62, image.image_digest, sizeof(image.image_digest));
    cursor[94] = 0;
    cursor[95] = 0;
    offset += kImageBytes;
    return true;
}

bool canonicalPristineBridgeIdentity(
    const LegacyOtaBridgeIdentity &identity,
    uint8_t output[kMigrationLegacyBridgeCanonicalBytes]
) {
    if (output == nullptr) return false;
    memset(output, 0, kMigrationLegacyBridgeCanonicalBytes);
    memcpy(output, "RLLB", 4);
    writeBe16(output + 4, identity.schema_version);
    writeBe16(output + 6,
              static_cast<uint16_t>(
                  kMigrationLegacyBridgeCanonicalBytes));
    writeBe64(output + 8, identity.receipt_generation);
    writeBe64(output + 16, identity.board_epoch);
    memcpy(output + 24, identity.board_id, sizeof(identity.board_id));
    writeBe64(output + 40, identity.source_state_generation);
    memcpy(output + 48, identity.source_state_digest,
           sizeof(identity.source_state_digest));
    writeBe64(output + 80, identity.target_state_generation);
    memcpy(output + 88, identity.target_state_digest,
           sizeof(identity.target_state_digest));
    writeBe32(output + 120, identity.source_minimum_secure_version);
    writeBe32(output + 124, identity.observed_hardware_secure_floor);
    writeBe64(output + 128, identity.rollback_state_generation);
    memcpy(output + 136, identity.rollback_state_digest,
           sizeof(identity.rollback_state_digest));
    size_t offset = 176;
    return writePristineBridgeImage(
            output, kMigrationLegacyBridgeCanonicalBytes, offset,
            identity.source_image) &&
        writePristineBridgeImage(
            output, kMigrationLegacyBridgeCanonicalBytes, offset,
            identity.target_image) &&
        offset == kMigrationLegacyBridgeCanonicalBytes;
}

bool pristineBridgeIdentityExactValid(
    const LegacyOtaBridgeIdentity &identity,
    uint8_t canonical[kMigrationLegacyBridgeCanonicalBytes]
) {
    if (identity.schema_version != kLegacyOtaBridgeIdentitySchemaVersion) {
        return false;
    }
    if (identity.receipt_generation != kLegacyOtaBridgeReceiptGeneration ||
        identity.board_epoch == 0 ||
        bytesAreZero(identity.board_id, sizeof(identity.board_id)) ||
        identity.source_state_generation == 0 ||
        identity.source_state_generation == UINT64_MAX ||
        identity.target_state_generation !=
            identity.source_state_generation + 1U ||
        identity.rollback_state_generation !=
            identity.source_state_generation + 1U ||
        bytesAreZero(identity.source_state_digest,
                     sizeof(identity.source_state_digest)) ||
        bytesAreZero(identity.target_state_digest,
                     sizeof(identity.target_state_digest)) ||
        bytesAreZero(identity.rollback_state_digest,
                     sizeof(identity.rollback_state_digest)) ||
        identity.source_minimum_secure_version == 0 ||
        identity.source_minimum_secure_version !=
            identity.observed_hardware_secure_floor ||
        !pristineBridgeImageValid(identity.source_image) ||
        !pristineBridgeImageValid(identity.target_image) ||
        identity.source_image.partition.slot ==
            identity.target_image.partition.slot ||
        identity.target_image.software_version <=
            identity.source_image.software_version ||
        identity.source_image.secure_version !=
            identity.observed_hardware_secure_floor ||
        identity.target_image.secure_version !=
            identity.observed_hardware_secure_floor ||
        !canonicalPristineBridgeIdentity(identity, canonical)) {
        return false;
    }
    uint8_t digest[kV5DigestBytes] = {};
    const ByteSpan spans[] = {
        {kPristineBridgeReceiptDomain,
         sizeof(kPristineBridgeReceiptDomain) - 1U},
        {canonical, kMigrationLegacyBridgeCanonicalBytes},
    };
    const bool valid = CryptoProvider::sha256(spans, 2, digest) ==
            CryptoStatus::Ok &&
        bytesEqual(digest, identity.receipt_digest, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    return valid;
}

} // namespace

MigrationAuthorityStatus AtomicMigrationAuthorityStore::
issuePristineCompatibilityBootstrapPermit(
    MigrationBootstrapCoordinator &coordinator,
    VerifiedLegacyOtaBridgeAction &verified_action,
    LegacyOtaBridgeAction expected_action,
    MigrationPristineMutationPurpose purpose,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationPristineCompatibilityBootstrapPermit &permit
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityPristineIssueWorkingFrame, 4608>
        scoped_frame(working->primary, working->primary_in_use,
                     working->primary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityPristineIssueWorkingFrame &frame = scoped_frame.get();
    pristine_bootstrap_permit_outstanding_ = false;
    permit.clear();
    LegacyOtaBridgeIdentity &identity = frame.identity;
    LegacyOtaBridgeActionPurpose bridge_purpose =
        LegacyOtaBridgeActionPurpose::NormalMutation;
    LegacyOtaBridgeDurableStageStatus first_write_status =
        LegacyOtaBridgeDurableStageStatus::Absent;
    uint8_t torn_slot = UINT8_MAX;
    uint64_t store_observation_serial = 0;
    uint64_t boot_session_nonce = 0;
    uint64_t observation_sequence = 0;
    uint64_t bridge_action_issuer_serial = 0;
    uint8_t (&bridge_canonical)[kMigrationLegacyBridgeCanonicalBytes] =
        frame.bridge_canonical;
    const bool mapped_purpose = legacyBridgePurpose(
        purpose, bridge_purpose);
    const bool action_taken = mapped_purpose &&
        verified_action.takeForPristineAuthority(
            expected_action, bridge_purpose, identity,
            first_write_status, torn_slot, store_observation_serial,
            boot_session_nonce, observation_sequence,
            bridge_action_issuer_serial);
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    if (!action_taken || !pristineBridgeActionAllowed(expected_action) ||
        !pristinePurposeFieldsValid(
            purpose, expected_action, first_write_status, torn_slot,
            store_observation_serial) ||
        boot_session_nonce == 0 || observation_sequence == 0 ||
        bridge_action_issuer_serial == 0 ||
        !pristineBridgeIdentityExactValid(identity, bridge_canonical)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (loaded_ &&
               (!finalPristineBridgeAction(expected_action) ||
                current_.phase != MigrationPhase::Legacy ||
                current_.record_generation != 1U ||
                current_.board_epoch != identity.board_epoch ||
                !bytesEqual(current_.board_id, identity.board_id,
                            sizeof(current_.board_id)))) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, loaded_, active_slot_,
            loaded_ ? current_.record_generation : 0U,
            current_image_sha256_, journal_loaded_, journal_active_slot_,
            journal_generation_, workspace, workspace_capacity, *working);
    }
    if (status == MigrationAuthorityStatus::Ok &&
        pristine_bootstrap_permit_serial_ == UINT64_MAX) {
        status = MigrationAuthorityStatus::GenerationExhausted;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++pristine_bootstrap_permit_serial_;
        permit.valid_ = true;
        permit.issuer_ = this;
        permit.issuer_serial_ = pristine_bootstrap_permit_serial_;
        permit.coordinator_ = &coordinator;
        permit.authority_observation_serial_ = observation_serial_;
        permit.authority_root_present_ = loaded_;
        permit.authority_record_generation_ = loaded_
            ? current_.record_generation : 0U;
        if (loaded_) {
            memcpy(permit.authority_image_sha256_, current_image_sha256_,
                   sizeof(permit.authority_image_sha256_));
        }
        permit.purpose_ = purpose;
        permit.action_ = expected_action;
        permit.bridge_action_issuer_serial_ =
            bridge_action_issuer_serial;
        permit.first_write_status_ = first_write_status;
        permit.torn_slot_ = torn_slot;
        permit.store_observation_serial_ = store_observation_serial;
        permit.boot_session_nonce_ = boot_session_nonce;
        permit.observation_sequence_ = observation_sequence;
        permit.board_epoch_ = identity.board_epoch;
        memcpy(permit.board_id_, identity.board_id,
               sizeof(permit.board_id_));
        permit.source_state_generation_ =
            identity.source_state_generation;
        memcpy(permit.source_state_digest_, identity.source_state_digest,
               sizeof(permit.source_state_digest_));
        permit.target_state_generation_ =
            identity.target_state_generation;
        memcpy(permit.target_state_digest_, identity.target_state_digest,
               sizeof(permit.target_state_digest_));
        permit.rollback_state_generation_ =
            identity.rollback_state_generation;
        memcpy(permit.rollback_state_digest_,
               identity.rollback_state_digest,
               sizeof(permit.rollback_state_digest_));
        permit.observed_hardware_secure_floor_ =
            identity.observed_hardware_secure_floor;
        memcpy(permit.bridge_identity_canonical_, bridge_canonical,
               sizeof(permit.bridge_identity_canonical_));
        memcpy(permit.bridge_receipt_digest_, identity.receipt_digest,
               sizeof(permit.bridge_receipt_digest_));
        pristine_bootstrap_permit_outstanding_ = true;
    }
    CryptoProvider::secureZero(bridge_canonical,
                               sizeof(bridge_canonical));
    CryptoProvider::secureZero(&identity, sizeof(identity));
    return status;
}

bool AtomicMigrationAuthorityStore::
consumePristineCompatibilityBootstrapPermitBinding(
    MigrationPristineCompatibilityBootstrapPermit &permit,
    LegacyOtaBridgeAction expected_action,
    MigrationPristineMutationPurpose expected_purpose,
    const LegacyOtaBridgeIdentity &expected_identity,
    uint64_t expected_boot_session_nonce,
    uint64_t expected_observation_sequence,
    LegacyOtaBridgeDurableStageStatus expected_first_write_status,
    uint8_t expected_torn_slot,
    uint64_t expected_store_observation_serial,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    void *const working = operation.get();
    if (working == nullptr) return false;
    return consumePristineCompatibilityBootstrapPermitWithWorkingSet(
        permit, expected_action, expected_purpose, expected_identity,
        expected_boot_session_nonce, expected_observation_sequence,
        expected_first_write_status, expected_torn_slot,
        expected_store_observation_serial, workspace, workspace_capacity,
        working);
}

bool AtomicMigrationAuthorityStore::
consumePristineCompatibilityBootstrapPermitWithWorkingSet(
    MigrationPristineCompatibilityBootstrapPermit &permit,
    LegacyOtaBridgeAction expected_action,
    MigrationPristineMutationPurpose expected_purpose,
    const LegacyOtaBridgeIdentity &expected_identity,
    uint64_t expected_boot_session_nonce,
    uint64_t expected_observation_sequence,
    LegacyOtaBridgeDurableStageStatus expected_first_write_status,
    uint8_t expected_torn_slot,
    uint64_t expected_store_observation_serial,
    uint8_t *workspace,
    size_t workspace_capacity,
    void *private_working_set
) {
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        private_working_set);
    if (working == nullptr) return false;
    ScopedPrivateWorkingFrame<AuthorityPristineConsumeWorkingFrame, 4608>
        scoped_frame(working->primary, working->primary_in_use,
                     working->primary_known_zero);
    if (!scoped_frame.valid()) return false;
    AuthorityPristineConsumeWorkingFrame &frame = scoped_frame.get();
    uint8_t (&expected_canonical)[kMigrationLegacyBridgeCanonicalBytes] =
        frame.expected_canonical;
    const bool expected_identity_valid = pristineBridgeIdentityExactValid(
        expected_identity, expected_canonical);
    const bool current_serial = pristine_bootstrap_permit_outstanding_ &&
        permit.valid_ && permit.issuer_ == this &&
        permit.issuer_serial_ == pristine_bootstrap_permit_serial_;
    MigrationAuthorityStatus storage_status =
        MigrationAuthorityStatus::EvidenceMismatch;
    if (current_serial && bound_store_ != nullptr &&
        bound_journal_ != nullptr) {
        storage_status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, loaded_, active_slot_,
            loaded_ ? current_.record_generation : 0U,
            current_image_sha256_, journal_loaded_, journal_active_slot_,
            journal_generation_, workspace, workspace_capacity, *working);
    }
    const bool preflight_ok = current_serial && observed_ && !quarantined_ &&
        mutation_reservation_ == MutationReservation::None &&
        permit.authority_observation_serial_ == observation_serial_ &&
        permit.authority_root_present_ == loaded_ &&
        permit.authority_record_generation_ ==
            (loaded_ ? current_.record_generation : 0U) &&
        (!loaded_ || bytesEqual(permit.authority_image_sha256_,
                                current_image_sha256_, kV5DigestBytes)) &&
        permit.action_ == expected_action &&
        permit.purpose_ == expected_purpose &&
        permit.boot_session_nonce_ == expected_boot_session_nonce &&
        permit.observation_sequence_ == expected_observation_sequence &&
        permit.first_write_status_ == expected_first_write_status &&
        permit.torn_slot_ == expected_torn_slot &&
        permit.store_observation_serial_ ==
            expected_store_observation_serial &&
        pristinePurposeFieldsValid(
            expected_purpose, expected_action,
            expected_first_write_status, expected_torn_slot,
            expected_store_observation_serial) &&
        expected_identity_valid &&
        bytesEqual(permit.bridge_identity_canonical_, expected_canonical,
                   sizeof(expected_canonical)) &&
        permit.board_epoch_ == expected_identity.board_epoch &&
        bytesEqual(permit.board_id_, expected_identity.board_id,
                   sizeof(permit.board_id_)) &&
        permit.source_state_generation_ ==
            expected_identity.source_state_generation &&
        bytesEqual(permit.source_state_digest_,
                   expected_identity.source_state_digest,
                   sizeof(permit.source_state_digest_)) &&
        permit.target_state_generation_ ==
            expected_identity.target_state_generation &&
        bytesEqual(permit.target_state_digest_,
                   expected_identity.target_state_digest,
                   sizeof(permit.target_state_digest_)) &&
        permit.rollback_state_generation_ ==
            expected_identity.rollback_state_generation &&
        bytesEqual(permit.rollback_state_digest_,
                   expected_identity.rollback_state_digest,
                   sizeof(permit.rollback_state_digest_)) &&
        permit.observed_hardware_secure_floor_ ==
            expected_identity.observed_hardware_secure_floor &&
        permit.bridge_action_issuer_serial_ != 0 &&
        bytesEqual(permit.bridge_receipt_digest_,
                   expected_identity.receipt_digest,
                   sizeof(permit.bridge_receipt_digest_)) &&
        permit.coordinator_ != nullptr &&
        storage_status == MigrationAuthorityStatus::Ok;

    MigrationLifecycleRootIdentity &existing_root = frame.existing_root;
    const MigrationLifecycleRootIdentity *existing_root_ptr = nullptr;
    if (preflight_ok && loaded_) {
        existing_root.authority = current_;
        memcpy(existing_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(existing_root.authority_image_sha256));
        existing_root_ptr = &existing_root;
    }
    const bool coordinator_consumed = preflight_ok &&
        permit.coordinator_->consumePristineCompatibilityMutationAdmission(
            expected_identity, expected_action, expected_purpose,
            expected_first_write_status, expected_torn_slot,
            expected_store_observation_serial,
            expected_boot_session_nonce, expected_observation_sequence,
            permit.bridge_action_issuer_serial_, observation_serial_,
            existing_root_ptr);
    const bool ok = preflight_ok && coordinator_consumed;
    if (ok) {
        mutation_reservation_ = finalPristineBridgeAction(expected_action)
            ? MutationReservation::PristineBootstrapPromotion
            : MutationReservation::SideEffectConsumed;
    }
    if (current_serial) pristine_bootstrap_permit_outstanding_ = false;
    permit.clear();
    CryptoProvider::secureZero(&existing_root, sizeof(existing_root));
    CryptoProvider::secureZero(expected_canonical,
                               sizeof(expected_canonical));
    return ok;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueShadowWritePermit(
    MigrationLifecycleAttestation &lifecycle_attestation,
    V5LoadedCapsuleEvidence *bound_capsule,
    const V5ActivationId &activation_id,
    uint8_t *workspace,
    size_t workspace_capacity,
    V5ShadowWritePermit &permit
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityLifecycleCapsuleWorkingFrame, 4608>
        scoped_frame(working->primary, working->primary_in_use,
                     working->primary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityLifecycleCapsuleWorkingFrame &frame = scoped_frame.get();
    shadow_permit_outstanding_ = false;
    permit.clear();
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    MigrationLifecycleVerifier *const lifecycle_verifier =
        lifecycle_attestation.verifier_;
    const bool lifecycle_matches = lifecycle_attestation.valid_ &&
        lifecycle_attestation.issuer_ == this &&
        lifecycle_attestation.observation_serial_ == observation_serial_ &&
        lifecycle_attestation.record_generation_ ==
            (loaded_ ? current_.record_generation : 0U) &&
        lifecycle_attestation.state_ ==
            MigrationLifecycleState::LegacyPermitted &&
        (!loaded_ || bytesEqual(
            lifecycle_attestation.authority_image_sha256_,
            current_image_sha256_, kV5DigestBytes));
    MigrationLifecycleState live_lifecycle =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    MigrationLifecycleRootIdentity &expected_lifecycle =
        frame.expected_lifecycle;
    if (loaded_) {
        expected_lifecycle.authority = current_;
        memcpy(expected_lifecycle.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_lifecycle.authority_image_sha256));
    }
    const bool lifecycle_live = lifecycle_verifier != nullptr &&
        lifecycle_verifier->attestMigrationLifecycle(
            expected_lifecycle, live_lifecycle) &&
        live_lifecycle == MigrationLifecycleState::LegacyPermitted;
    if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::Legacy &&
               current_.phase != MigrationPhase::ShadowValidated) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (!lifecycle_matches || !lifecycle_live) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (v5ActivationIdIsZero(activation_id)) {
        status = MigrationAuthorityStatus::InvalidArgument;
    } else if (current_.phase == MigrationPhase::Legacy) {
        if (bound_capsule != nullptr) {
            status = MigrationAuthorityStatus::CapsuleMismatch;
        }
    } else if (bound_capsule == nullptr || !bound_capsule->valid_ ||
               bound_capsule->issuer_ == nullptr) {
        status = MigrationAuthorityStatus::CapsuleMismatch;
    } else {
        V5CapsuleMetadata &capsule_metadata = frame.capsule_metadata;
        capsule_metadata = bound_capsule->metadata_;
        const uint8_t capsule_slot = bound_capsule->slot_;
        status = validateAuthorityCapsuleBinding(
            current_, capsule_metadata, capsule_slot);
        if (status == MigrationAuthorityStatus::Ok &&
            !v5ActivationIdEqual(current_.activation_id, activation_id)) {
            status = MigrationAuthorityStatus::IllegalTransition;
        }
        if (status == MigrationAuthorityStatus::Ok &&
            (workspace == nullptr ||
             workspace_capacity < kV5CapsuleMaximumBytes)) {
            status = MigrationAuthorityStatus::ResourceLimit;
        }
        if (status == MigrationAuthorityStatus::Ok) {
            AtomicV5CapsuleStore *const capsule_issuer =
                bound_capsule->issuer_;
            const V5CapsuleStatus capsule_status =
                capsule_issuer->consumeLoadedEvidence(
                    *bound_capsule, capsule_metadata, capsule_slot,
                    workspace, workspace_capacity);
            if (capsule_status != V5CapsuleStatus::Ok) {
                status = capsule_status == V5CapsuleStatus::ResourceLimit
                    ? MigrationAuthorityStatus::ResourceLimit
                    : capsule_status == V5CapsuleStatus::HashFailure
                        ? MigrationAuthorityStatus::HashFailure
                        : capsule_status == V5CapsuleStatus::IoFailure
                            ? MigrationAuthorityStatus::IoFailure
                            : MigrationAuthorityStatus::CapsuleMismatch;
            }
        }
    }
    if (bound_capsule != nullptr && bound_capsule->valid_) {
        bound_capsule->clear();
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    if (status == MigrationAuthorityStatus::Ok) {
        if (shadow_permit_serial_ == UINT64_MAX) {
            status = MigrationAuthorityStatus::GenerationExhausted;
        }
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++shadow_permit_serial_;
        permit.valid_ = true;
        permit.issuer_ = this;
        permit.issuer_serial_ = shadow_permit_serial_;
        permit.lifecycle_verifier_ = lifecycle_verifier;
        permit.authority_observation_serial_ = observation_serial_;
        permit.authority_record_generation_ =
            current_.record_generation;
        memcpy(permit.authority_image_sha256_, current_image_sha256_,
               sizeof(permit.authority_image_sha256_));
        permit.board_epoch_ = current_.board_epoch;
        memcpy(permit.board_id_, current_.board_id,
               sizeof(permit.board_id_));
        permit.activation_id_ = activation_id;
        permit.source_ = current_.source;
        if (current_.phase == MigrationPhase::Legacy) {
            permit.capsule_.slot = kMigrationNoCapsuleSlot;
        } else {
            permit.capsule_ = current_.capsule;
        }
        shadow_permit_outstanding_ = true;
    }
    CryptoProvider::secureZero(&expected_lifecycle,
                               sizeof(expected_lifecycle));
    lifecycle_attestation.clear();
    return status;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::consumeShadowWritePermit(
    V5ShadowWritePermit &permit,
    const V5CapsuleReference *current_capsule,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    const bool current_serial = shadow_permit_outstanding_ &&
        permit.valid_ && permit.issuer_ == this &&
        permit.issuer_serial_ == shadow_permit_serial_;
    if (!current_serial) {
        status = MigrationAuthorityStatus::CapsuleMismatch;
    } else if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ ||
               bound_store_ == nullptr || bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (permit.authority_observation_serial_ !=
                   observation_serial_ ||
               permit.authority_record_generation_ !=
                   current_.record_generation ||
               !bytesEqual(permit.authority_image_sha256_,
                           current_image_sha256_, kV5DigestBytes) ||
               (current_.phase != MigrationPhase::Legacy &&
                current_.phase != MigrationPhase::ShadowValidated)) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase == MigrationPhase::Legacy) {
        if (current_capsule != nullptr ||
            permit.capsule_.slot != kMigrationNoCapsuleSlot) {
            status = MigrationAuthorityStatus::CapsuleMismatch;
        }
    } else if (current_capsule == nullptr ||
               !capsuleReferenceEqual(
                   current_.capsule, *current_capsule) ||
               !capsuleReferenceEqual(
                   permit.capsule_, *current_capsule)) {
        status = MigrationAuthorityStatus::CapsuleMismatch;
    }
    MigrationLifecycleState live_lifecycle =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    MigrationLifecycleRootIdentity expected_lifecycle = {};
    if (loaded_) {
        expected_lifecycle.authority = current_;
        memcpy(expected_lifecycle.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_lifecycle.authority_image_sha256));
    }
    if (status == MigrationAuthorityStatus::Ok &&
        (permit.lifecycle_verifier_ == nullptr ||
         !permit.lifecycle_verifier_->attestMigrationLifecycle(
             expected_lifecycle, live_lifecycle) ||
         live_lifecycle != MigrationLifecycleState::LegacyPermitted)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    if (status == MigrationAuthorityStatus::Ok) {
        mutation_reservation_ =
            MutationReservation::ShadowCapsulePublication;
    }
    CryptoProvider::secureZero(&expected_lifecycle,
                               sizeof(expected_lifecycle));
    permit.clear();
    if (current_serial) shadow_permit_outstanding_ = false;
    return status;
}

MigrationBootPolicy AtomicMigrationAuthorityStore::currentBootPolicy(
    V5LoadedCapsuleEvidence *bound_capsule,
    MigrationRuntimeEvidence *runtime_evidence,
    MigrationLifecycleAttestation *lifecycle_attestation,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    const MigrationBootPolicy quarantined = {
        MigrationBootMode::Quarantined, false, false};
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return quarantined;
    ScopedPrivateWorkingFrame<AuthorityLifecycleCapsuleWorkingFrame, 4608>
        scoped_frame(working->primary, working->primary_in_use,
                     working->primary_known_zero);
    if (!scoped_frame.valid()) return quarantined;
    AuthorityLifecycleCapsuleWorkingFrame &frame = scoped_frame.get();
    if (lifecycle_attestation == nullptr) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        if (runtime_evidence != nullptr) runtime_evidence->clear();
        return quarantined;
    }
    const bool lifecycle_identity_matches =
        lifecycle_attestation->valid_ &&
        lifecycle_attestation->issuer_ == this &&
        lifecycle_attestation->observation_serial_ == observation_serial_ &&
        loaded_ && lifecycle_attestation->record_generation_ ==
            current_.record_generation &&
        bytesEqual(lifecycle_attestation->authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes);
    MigrationLifecycleState live_lifecycle =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    MigrationLifecycleRootIdentity &expected_lifecycle =
        frame.expected_lifecycle;
    if (loaded_) {
        expected_lifecycle.authority = current_;
        memcpy(expected_lifecycle.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_lifecycle.authority_image_sha256));
    }
    const bool lifecycle_live = lifecycle_identity_matches &&
        lifecycle_attestation->verifier_ != nullptr &&
        lifecycle_attestation->verifier_->attestMigrationLifecycle(
            expected_lifecycle, live_lifecycle) &&
        live_lifecycle == lifecycle_attestation->state_;

    MigrationAuthorityStatus capsule_status =
        MigrationAuthorityStatus::CapsuleMismatch;
    if (loaded_ && current_.phase == MigrationPhase::Legacy) {
        capsule_status = bound_capsule == nullptr
            ? MigrationAuthorityStatus::Ok
            : MigrationAuthorityStatus::CapsuleMismatch;
    } else if (loaded_ && current_.phase ==
                   MigrationPhase::ShadowValidated &&
               bound_capsule != nullptr && bound_capsule->valid_ &&
               bound_capsule->issuer_ != nullptr) {
        V5CapsuleMetadata &capsule_metadata = frame.capsule_metadata;
        capsule_metadata = bound_capsule->metadata_;
        const uint8_t capsule_slot = bound_capsule->slot_;
        capsule_status = validateAuthorityCapsuleBinding(
            current_, capsule_metadata, capsule_slot);
        if (capsule_status == MigrationAuthorityStatus::Ok &&
            workspace != nullptr &&
            workspace_capacity >= kV5CapsuleMaximumBytes) {
            AtomicV5CapsuleStore *const capsule_issuer =
                bound_capsule->issuer_;
            const V5CapsuleStatus consumed =
                capsule_issuer->consumeLoadedEvidence(
                    *bound_capsule, capsule_metadata, capsule_slot,
                    workspace, workspace_capacity);
            capsule_status = consumed == V5CapsuleStatus::Ok
                ? MigrationAuthorityStatus::Ok
                : consumed == V5CapsuleStatus::ResourceLimit
                    ? MigrationAuthorityStatus::ResourceLimit
                    : consumed == V5CapsuleStatus::HashFailure
                        ? MigrationAuthorityStatus::HashFailure
                        : MigrationAuthorityStatus::CapsuleMismatch;
        } else if (capsule_status == MigrationAuthorityStatus::Ok) {
            capsule_status = MigrationAuthorityStatus::ResourceLimit;
        }
    } else if (loaded_ && static_cast<uint8_t>(current_.phase) >=
                   static_cast<uint8_t>(MigrationPhase::RescueVerified) &&
               bound_capsule == nullptr) {
        // Runtime evidence already consumed the exact capsule-store proof.
        capsule_status = MigrationAuthorityStatus::Ok;
    }
    if (bound_capsule != nullptr && bound_capsule->valid_) {
        bound_capsule->clear();
    }

    bool runtime_matches = false;
    if (runtime_evidence != nullptr && runtime_evidence->valid_ && loaded_) {
        runtime_matches = runtime_evidence->issuer_ == this &&
            runtime_evidence->observation_serial_ == observation_serial_ &&
            runtime_evidence->record_generation_ ==
                current_.record_generation &&
            bytesEqual(runtime_evidence->authority_image_sha256_,
                       current_image_sha256_, kV5DigestBytes) &&
            capsuleReferenceEqual(
                runtime_evidence->capsule_, current_.capsule) &&
            rescueEqual(runtime_evidence->rescue_, current_.rescue) &&
            runtime_evidence->verifier_ != nullptr &&
            runtime_evidence->verifier_->verifyMigrationEvidence(
                MigrationEvidencePurpose::CurrentRescueImage,
                MigrationReceiptKind::ParkedRescue, current_);
    }

    bool root_storage_exact = false;
    if (loaded_ && bound_store_ != nullptr && bound_journal_ != nullptr) {
        root_storage_exact = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working) ==
            MigrationAuthorityStatus::Ok;
    }

    MigrationBootPolicy policy = quarantined;
    if (lifecycle_live && root_storage_exact && !quarantined_ && observed_) {
        if (loaded_) {
            const bool forbidden =
                lifecycle_attestation->state_ ==
                    MigrationLifecycleState::LegacyForbidden;
            const bool lifecycle_matches_phase =
                migrationAuthorityForbidsLegacyFallback(current_) ==
                    forbidden &&
                (forbidden || lifecycle_attestation->state_ ==
                    MigrationLifecycleState::LegacyPermitted);
            if (lifecycle_matches_phase &&
                current_.phase == MigrationPhase::Legacy) {
                policy.mode = MigrationBootMode::LegacyV4;
                policy.legacy_fallback_allowed = true;
            } else if (lifecycle_matches_phase &&
                       capsule_status == MigrationAuthorityStatus::Ok &&
                       current_.phase == MigrationPhase::ShadowValidated) {
                policy.mode = MigrationBootMode::LegacyV4;
                policy.legacy_fallback_allowed = true;
            } else if (lifecycle_matches_phase && runtime_matches &&
                       capsule_status == MigrationAuthorityStatus::Ok &&
                       current_.phase == MigrationPhase::RescueVerified) {
                if (current_.ota_journal.phase == MigrationBoundOtaPhase::
                        RescueReturnRecoveryMaintenanceConfirmed) {
                    policy.mode = MigrationBootMode::V5Maintenance;
                } else {
                    policy.mode = MigrationBootMode::LegacyV4;
                    policy.legacy_fallback_allowed = true;
                }
            } else if (lifecycle_matches_phase && runtime_matches &&
                       capsule_status == MigrationAuthorityStatus::Ok &&
                       current_.phase == MigrationPhase::CutoverArmed) {
                policy.mode = MigrationBootMode::V5Maintenance;
            } else if (lifecycle_matches_phase && runtime_matches &&
                       capsule_status == MigrationAuthorityStatus::Ok &&
                       current_.phase == MigrationPhase::Active) {
                policy.mode = MigrationBootMode::V5Active;
                policy.feature_activation_allowed = true;
            }
        }
    }
    if (runtime_evidence != nullptr) runtime_evidence->clear();
    lifecycle_attestation->clear();
    CryptoProvider::secureZero(&expected_lifecycle,
                               sizeof(expected_lifecycle));
    return policy;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueActiveWritePermit(
    MigrationRuntimeEvidence &runtime_evidence,
    MigrationLifecycleAttestation &lifecycle_attestation,
    V5ActiveWritePermit &permit
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    if (operation.get() == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    active_permit_outstanding_ = false;
    permit.clear();
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    MigrationEvidenceVerifier *const evidence_verifier =
        runtime_evidence.verifier_;
    MigrationLifecycleVerifier *const lifecycle_verifier =
        lifecycle_attestation.verifier_;
    const bool runtime_matches = runtime_evidence.valid_ &&
        runtime_evidence.issuer_ == this &&
        runtime_evidence.capsule_issuer_ != nullptr &&
        runtime_evidence.capsule_store_ != nullptr &&
        runtime_evidence.observation_serial_ == observation_serial_ &&
        runtime_evidence.record_generation_ == current_.record_generation &&
        bytesEqual(runtime_evidence.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes) &&
        capsuleReferenceEqual(runtime_evidence.capsule_, current_.capsule) &&
        rescueEqual(runtime_evidence.rescue_, current_.rescue);
    const bool lifecycle_matches = lifecycle_attestation.valid_ &&
        lifecycle_attestation.issuer_ == this &&
        lifecycle_attestation.observation_serial_ == observation_serial_ &&
        lifecycle_attestation.record_generation_ ==
            current_.record_generation &&
        lifecycle_attestation.state_ ==
            MigrationLifecycleState::LegacyForbidden &&
        bytesEqual(lifecycle_attestation.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes);
    MigrationLifecycleState live_lifecycle =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    MigrationLifecycleRootIdentity expected_lifecycle = {};
    if (loaded_) {
        expected_lifecycle.authority = current_;
        memcpy(expected_lifecycle.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_lifecycle.authority_image_sha256));
    }
    if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::Active) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (!runtime_matches || evidence_verifier == nullptr ||
               !evidence_verifier->verifyMigrationEvidence(
                   MigrationEvidencePurpose::CurrentRescueImage,
                   MigrationReceiptKind::ParkedRescue, current_) ||
               !lifecycle_matches ||
               lifecycle_verifier == nullptr ||
               !lifecycle_verifier->attestMigrationLifecycle(
                   expected_lifecycle, live_lifecycle) ||
               live_lifecycle != MigrationLifecycleState::LegacyForbidden) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (bound_store_ == nullptr || bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        if (active_permit_serial_ == UINT64_MAX) {
            status = MigrationAuthorityStatus::GenerationExhausted;
        }
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++active_permit_serial_;
        permit.valid_ = true;
        permit.issuer_ = const_cast<AtomicMigrationAuthorityStore *>(this);
        permit.issuer_serial_ = active_permit_serial_;
        permit.evidence_verifier_ = evidence_verifier;
        permit.lifecycle_verifier_ = lifecycle_verifier;
        permit.capsule_issuer_ = runtime_evidence.capsule_issuer_;
        permit.capsule_store_ = runtime_evidence.capsule_store_;
        permit.authority_observation_serial_ = observation_serial_;
        permit.authority_record_generation_ = current_.record_generation;
        memcpy(permit.authority_image_sha256_, current_image_sha256_,
               sizeof(permit.authority_image_sha256_));
        permit.board_epoch_ = current_.board_epoch;
        memcpy(permit.board_id_, current_.board_id,
               sizeof(permit.board_id_));
        permit.activation_id_ = current_.activation_id;
        permit.source_ = current_.source;
        permit.capsule_ = current_.capsule;
        active_permit_outstanding_ = true;
    }
    CryptoProvider::secureZero(&expected_lifecycle,
                               sizeof(expected_lifecycle));
    runtime_evidence.clear();
    lifecycle_attestation.clear();
    return status;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::consumeActiveWritePermit(
    V5ActiveWritePermit &permit,
    const V5CapsuleReference &current_capsule,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    const bool current_serial = active_permit_outstanding_ &&
        permit.valid_ && permit.issuer_ == this &&
        permit.issuer_serial_ == active_permit_serial_;
    if (!current_serial) {
        status = MigrationAuthorityStatus::CapsuleMismatch;
    } else if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::Active ||
               permit.authority_observation_serial_ !=
                   observation_serial_ ||
               permit.authority_record_generation_ !=
                   current_.record_generation ||
               !bytesEqual(permit.authority_image_sha256_,
                           current_image_sha256_, kV5DigestBytes) ||
               !capsuleReferenceEqual(current_.capsule, current_capsule) ||
               !capsuleReferenceEqual(permit.capsule_, current_capsule)) {
        status = MigrationAuthorityStatus::IllegalTransition;
    }
    MigrationLifecycleState live_lifecycle =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    MigrationLifecycleRootIdentity expected_lifecycle = {};
    if (loaded_) {
        expected_lifecycle.authority = current_;
        memcpy(expected_lifecycle.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_lifecycle.authority_image_sha256));
    }
    if (status == MigrationAuthorityStatus::Ok &&
        (permit.lifecycle_verifier_ == nullptr ||
         !permit.lifecycle_verifier_->attestMigrationLifecycle(
             expected_lifecycle, live_lifecycle) ||
         live_lifecycle != MigrationLifecycleState::LegacyForbidden ||
         permit.evidence_verifier_ == nullptr ||
         !permit.evidence_verifier_->verifyMigrationEvidence(
             MigrationEvidencePurpose::CurrentRescueImage,
             MigrationReceiptKind::ParkedRescue, current_))) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    if (status == MigrationAuthorityStatus::Ok) {
        mutation_reservation_ =
            MutationReservation::ActiveCapsulePublication;
    }
    CryptoProvider::secureZero(&expected_lifecycle,
                               sizeof(expected_lifecycle));
    permit.clear();
    if (current_serial) active_permit_outstanding_ = false;
    return status;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::publishActiveCapsuleSuccessor(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    V5LoadedCapsuleEvidence &successor_capsule,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityMetadata &metadata
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    void *const working = operation.get();
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    return publishActiveCapsuleSuccessorWithWorkingSet(
        store, journal, successor_capsule, workspace, workspace_capacity,
        metadata, working);
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::publishActiveCapsuleSuccessorWithWorkingSet(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    V5LoadedCapsuleEvidence &successor_capsule,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityMetadata &metadata,
    void *private_working_set
) {
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        private_working_set);
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityPublishActiveOuterFrame, 1792>
        scoped_frame(working->outer, working->outer_in_use,
                     working->outer_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityPublishActiveOuterFrame &frame = scoped_frame.get();
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    const bool evidence_present = successor_capsule.valid_ &&
        successor_capsule.issuer_ != nullptr &&
        successor_capsule.store_ != nullptr;
    if (!evidence_present) {
        successor_capsule.clear();
        return MigrationAuthorityStatus::CapsuleMismatch;
    }
    if (workspace == nullptr ||
        workspace_capacity < kV5CapsuleMaximumBytes) {
        successor_capsule.clear();
        return MigrationAuthorityStatus::ResourceLimit;
    }
    if (quarantined_) {
        successor_capsule.clear();
        return MigrationAuthorityStatus::Quarantined;
    }
    if (!observed_ || !loaded_ || bound_store_ != &store ||
        bound_journal_ != &journal) {
        successor_capsule.clear();
        return MigrationAuthorityStatus::NotLoaded;
    }
    // Generic loaded evidence is accepted only in the same call frame in
    // which commitActive consumed the one-shot permit.  Reboot recovery must
    // use recoverActiveCapsuleSuccessor's stronger promotion-only proof.
    if (mutation_reservation_ !=
            MutationReservation::ActiveCapsulePublication) {
        successor_capsule.clear();
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (current_.phase != MigrationPhase::Active ||
        current_.record_generation == UINT64_MAX ||
        current_.capsule.capsule_generation == UINT64_MAX ||
        current_.capsule.payload_storage_generation == UINT64_MAX) {
        successor_capsule.clear();
        return current_.record_generation == UINT64_MAX ||
                current_.capsule.capsule_generation == UINT64_MAX ||
                current_.capsule.payload_storage_generation == UINT64_MAX
            ? MigrationAuthorityStatus::GenerationExhausted
            : MigrationAuthorityStatus::IllegalTransition;
    }

    V5CapsuleMetadata &candidate = frame.candidate;
    candidate = successor_capsule.metadata_;
    const uint8_t candidate_slot = successor_capsule.slot_;
    const bool exact_adjacent =
        successor_capsule.store_ == successor_capsule.issuer_->bound_store_ &&
        candidate_slot == static_cast<uint8_t>(current_.capsule.slot ^ 1U) &&
        candidate.capsule_generation ==
            current_.capsule.capsule_generation + 1U &&
        candidate.payload_storage_generation ==
            current_.capsule.payload_storage_generation + 1U &&
        candidate.board_epoch == current_.board_epoch &&
        candidate.feature_mask == current_.feature_mask &&
        v5ActivationIdEqual(candidate.activation_id,
                            current_.activation_id) &&
        sourceEqual(candidate.source, current_.source) &&
        bytesEqual(candidate.board_id, current_.board_id,
                   sizeof(current_.board_id));
    if (!exact_adjacent) {
        successor_capsule.clear();
        return MigrationAuthorityStatus::CapsuleMismatch;
    }

    MigrationAuthorityRecord &next = frame.next;
    next = current_;
    ++next.record_generation;
    next.capsule.slot = candidate_slot;
    next.capsule.capsule_generation = candidate.capsule_generation;
    next.capsule.payload_storage_generation =
        candidate.payload_storage_generation;
    next.capsule.encoded_length = candidate.encoded_length;
    next.capsule.activation_id = candidate.activation_id;
    memcpy(next.capsule.image_sha256, candidate.image_sha256,
           sizeof(next.capsule.image_sha256));
    if (validateAuthorityCapsuleBinding(next, candidate, candidate_slot) !=
            MigrationAuthorityStatus::Ok ||
        validateMigrationTransition(current_, next) !=
            MigrationAuthorityStatus::Ok) {
        successor_capsule.clear();
        CryptoProvider::secureZero(&next, sizeof(next));
        return MigrationAuthorityStatus::CapsuleMismatch;
    }

    // The complete adjacent capsule is the recovery-stable predecessor of the
    // authority WAL.  Reserve this exact mutation family before commit consumes
    // its opaque loaded evidence.  Every return clears the volatile reservation;
    // interrupted storage is recovered only by a fresh authority/capsule load.
    mutation_reservation_ = MutationReservation::ActiveCapsulePublication;
    const MigrationAuthorityStatus status = commitWithWorkingSet(
        store, journal, next, &successor_capsule, nullptr, 0, nullptr,
        workspace, workspace_capacity, metadata, working);
    mutation_reservation_ = MutationReservation::None;
    CryptoProvider::secureZero(&next, sizeof(next));
    return status;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::recoverActiveCapsuleSuccessor(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    V5PromotionRequiredEvidence &successor,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityMetadata &metadata
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    void *const working = operation.get();
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    if (!successor.valid_ || successor.issuer_ == nullptr ||
        successor.store_ == nullptr) {
        successor.clear();
        return MigrationAuthorityStatus::CapsuleMismatch;
    }
    if (workspace == nullptr ||
        workspace_capacity < kV5CapsuleMaximumBytes) {
        successor.clear();
        return MigrationAuthorityStatus::ResourceLimit;
    }
    if (quarantined_) {
        successor.clear();
        return MigrationAuthorityStatus::Quarantined;
    }
    if (!observed_ || !loaded_ || bound_store_ != &store ||
        bound_journal_ != &journal) {
        successor.clear();
        return MigrationAuthorityStatus::NotLoaded;
    }
    if (mutation_reservation_ != MutationReservation::None ||
        current_.phase != MigrationPhase::Active) {
        successor.clear();
        return MigrationAuthorityStatus::IllegalTransition;
    }

    AtomicV5CapsuleStore *const capsule_issuer = successor.issuer_;
    V5CapsuleBlobStore *const capsule_blobs = successor.store_;
    const V5CapsuleMetadata candidate = successor.successor_;
    const uint8_t candidate_slot = successor.successor_slot_;
    const bool exact_predecessor = capsuleReferenceEqual(
        successor.predecessor_, current_.capsule);
    const bool exact_adjacent = exact_predecessor &&
        successor.store_ == capsule_issuer->bound_store_ &&
        candidate_slot == static_cast<uint8_t>(current_.capsule.slot ^ 1U) &&
        current_.record_generation != UINT64_MAX &&
        current_.capsule.capsule_generation != UINT64_MAX &&
        current_.capsule.payload_storage_generation != UINT64_MAX &&
        candidate.capsule_generation ==
            current_.capsule.capsule_generation + 1U &&
        candidate.payload_storage_generation ==
            current_.capsule.payload_storage_generation + 1U &&
        candidate.board_epoch == current_.board_epoch &&
        candidate.feature_mask == current_.feature_mask &&
        v5ActivationIdEqual(candidate.activation_id,
                            current_.activation_id) &&
        sourceEqual(candidate.source, current_.source) &&
        bytesEqual(candidate.board_id, current_.board_id,
                   sizeof(current_.board_id));
    if (!exact_adjacent) {
        successor.clear();
        return MigrationAuthorityStatus::CapsuleMismatch;
    }

    const V5CapsuleStatus consumed =
        capsule_issuer->consumePromotionRequiredEvidence(
            successor, current_.capsule, workspace, workspace_capacity);
    if (consumed != V5CapsuleStatus::Ok) {
        if (consumed == V5CapsuleStatus::ResourceLimit) {
            return MigrationAuthorityStatus::ResourceLimit;
        }
        if (consumed == V5CapsuleStatus::IoFailure) {
            return MigrationAuthorityStatus::IoFailure;
        }
        if (consumed == V5CapsuleStatus::HashFailure) {
            return MigrationAuthorityStatus::HashFailure;
        }
        return MigrationAuthorityStatus::CapsuleMismatch;
    }

    // Rebind the already consumed promotion observation to the ordinary
    // commit primitive.  This second exact successor read is intentional: the
    // WAL must never be prepared from bytes that changed after proof consume.
    V5LoadedCapsuleEvidence loaded;
    const V5CapsuleStatus loaded_status = capsule_issuer->issueLoadedEvidence(
        *capsule_blobs, workspace, workspace_capacity, loaded);
    if (loaded_status != V5CapsuleStatus::Ok) {
        if (loaded_status == V5CapsuleStatus::ResourceLimit) {
            return MigrationAuthorityStatus::ResourceLimit;
        }
        if (loaded_status == V5CapsuleStatus::IoFailure) {
            return MigrationAuthorityStatus::IoFailure;
        }
        if (loaded_status == V5CapsuleStatus::HashFailure) {
            return MigrationAuthorityStatus::HashFailure;
        }
        return MigrationAuthorityStatus::CapsuleMismatch;
    }
    mutation_reservation_ = MutationReservation::ActiveCapsulePublication;
    const MigrationAuthorityStatus status =
        publishActiveCapsuleSuccessorWithWorkingSet(
            store, journal, loaded, workspace, workspace_capacity, metadata,
            working);
    mutation_reservation_ = MutationReservation::None;
    return status;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueReceiptResetAcknowledgement(
    MigrationReceiptKind receipt_kind,
    MigrationEvidenceVerifier &verifier,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationReceiptResetAcknowledgement &acknowledgement
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    receipt_ack_outstanding_ = false;
    acknowledgement.clear();
    if (quarantined_) return MigrationAuthorityStatus::Quarantined;
    if (!observed_ || !loaded_ || bound_store_ == nullptr ||
        bound_journal_ == nullptr) {
        return MigrationAuthorityStatus::NotLoaded;
    }
    if (mutation_reservation_ != MutationReservation::None) {
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (receipt_ack_serial_ == UINT64_MAX) {
        return MigrationAuthorityStatus::GenerationExhausted;
    }
    MigrationOtaJournalIdentity receipt = {};
    if (!receiptForKind(current_, receipt_kind, receipt)) {
        return MigrationAuthorityStatus::InvalidArgument;
    }
    if (!verifier.verifyMigrationEvidence(
            MigrationEvidencePurpose::ReceiptReset, receipt_kind,
            current_)) {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    const MigrationAuthorityStatus status =
        storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    if (status != MigrationAuthorityStatus::Ok) {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return status;
    }
    ++receipt_ack_serial_;
    acknowledgement.valid_ = true;
    acknowledgement.issuer_ = this;
    acknowledgement.issuer_serial_ = receipt_ack_serial_;
    acknowledgement.verifier_ = &verifier;
    acknowledgement.observation_serial_ = observation_serial_;
    acknowledgement.record_generation_ = current_.record_generation;
    memcpy(acknowledgement.authority_image_sha256_,
           current_image_sha256_,
           sizeof(acknowledgement.authority_image_sha256_));
    acknowledgement.receipt_kind_ = receipt_kind;
    acknowledgement.receipt_ = receipt;
    receipt_ack_outstanding_ = true;
    CryptoProvider::secureZero(&receipt, sizeof(receipt));
    return MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::consumeReceiptResetAcknowledgement(
    MigrationReceiptResetAcknowledgement &acknowledgement,
    MigrationReceiptKind expected_kind,
    const MigrationOtaJournalIdentity &expected_receipt,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    const bool current_serial = receipt_ack_outstanding_ &&
        acknowledgement.valid_ && acknowledgement.issuer_ == this &&
        acknowledgement.issuer_serial_ == receipt_ack_serial_;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    MigrationOtaJournalIdentity current_receipt = {};
    if (!current_serial) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (acknowledgement.observation_serial_ !=
                   observation_serial_ ||
               acknowledgement.record_generation_ !=
                   current_.record_generation ||
               !bytesEqual(acknowledgement.authority_image_sha256_,
                           current_image_sha256_, kV5DigestBytes) ||
               acknowledgement.receipt_kind_ != expected_kind ||
               !otaIdentityEqual(acknowledgement.receipt_,
                                 expected_receipt) ||
               !receiptForKind(current_, expected_kind,
                               current_receipt) ||
               !otaIdentityEqual(current_receipt, expected_receipt)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (acknowledgement.verifier_ == nullptr ||
               !acknowledgement.verifier_->verifyMigrationEvidence(
                   MigrationEvidencePurpose::ReceiptReset,
                   expected_kind, current_)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    if (status == MigrationAuthorityStatus::Ok) {
        mutation_reservation_ = MutationReservation::SideEffectConsumed;
    }
    acknowledgement.clear();
    if (current_serial) receipt_ack_outstanding_ = false;
    CryptoProvider::secureZero(&current_receipt,
                               sizeof(current_receipt));
    return status;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::
verifyAcceptedParkedRescueOperationalPredecessor(
    MigrationRuntimeEvidence &runtime_evidence,
    MigrationLifecycleAttestation &lifecycle_attestation,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    const OtaJournalRecord &current_none,
    uint8_t *workspace,
    size_t workspace_capacity,
    OtaReceiptLink &verified_maintenance_predecessor
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityAcceptedContinuationWorkingFrame, 4608>
        scoped_frame(working->primary, working->primary_in_use,
                     working->primary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityAcceptedContinuationWorkingFrame &frame = scoped_frame.get();
    CryptoProvider::secureZero(&verified_maintenance_predecessor,
                               sizeof(verified_maintenance_predecessor));
    MigrationEvidenceVerifier *const evidence_verifier =
        runtime_evidence.verifier_;
    MigrationLifecycleVerifier *const lifecycle_verifier =
        lifecycle_attestation.verifier_;
    const bool runtime_matches = runtime_evidence.valid_ &&
        runtime_evidence.issuer_ == this &&
        runtime_evidence.observation_serial_ == observation_serial_ &&
        runtime_evidence.record_generation_ == current_.record_generation &&
        bytesEqual(runtime_evidence.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes) &&
        capsuleReferenceEqual(runtime_evidence.capsule_, current_.capsule) &&
        rescueEqual(runtime_evidence.rescue_, current_.rescue);
    const bool lifecycle_matches = lifecycle_attestation.valid_ &&
        lifecycle_attestation.issuer_ == this &&
        lifecycle_attestation.observation_serial_ == observation_serial_ &&
        lifecycle_attestation.record_generation_ ==
            current_.record_generation &&
        lifecycle_attestation.state_ ==
            MigrationLifecycleState::LegacyPermitted &&
        bytesEqual(lifecycle_attestation.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes);

    MigrationLifecycleRootIdentity &expected_root = frame.expected_root;
    if (loaded_) {
        expected_root.authority = current_;
        memcpy(expected_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_root.authority_image_sha256));
    }
    MigrationLifecycleState live_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    OtaTerminalReceipt &fresh_receipt = frame.fresh_receipt;
    OtaReceiptLink &calculated_predecessor = frame.calculated_predecessor;
    MigrationReceiptKind receipt_kind = MigrationReceiptKind::Primary;
    MigrationEvidencePurpose receipt_purpose =
        MigrationEvidencePurpose::CompatibilityReceipt;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    const bool none_shape = current_.ota_journal.generation != UINT64_MAX &&
        current_none.schema_version == kOtaJournalSchemaVersion &&
        current_none.phase == OtaJournalPhase::None &&
        current_none.generation == current_.ota_journal.generation + 1U;
    if (quarantined_ || ota_journal.quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr || !ota_journal.loaded_ ||
               ota_journal.bound_store_ != &ota_blobs) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (workspace == nullptr ||
               workspace_capacity < kMigrationAuthorityCommitRecordBytes) {
        status = MigrationAuthorityStatus::ResourceLimit;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::RescueVerified ||
               current_.ota_journal.phase !=
                   MigrationBoundOtaPhase::ParkedRescueConfirmed ||
               current_.maintenance_ota.phase !=
                   MigrationBoundOtaPhase::None ||
               !none_shape ||
               !ota_journal.has_active_slot_ ||
               ota_journal.recovered_from_corrupt_peer_) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (!runtime_matches || !lifecycle_matches ||
               evidence_verifier == nullptr || lifecycle_verifier == nullptr ||
               !evidence_verifier->verifyMigrationEvidence(
                   MigrationEvidencePurpose::CurrentRescueImage,
                   MigrationReceiptKind::ParkedRescue, current_) ||
               !lifecycle_verifier->attestMigrationLifecycle(
                   expected_root, live_state) ||
               live_state != MigrationLifecycleState::LegacyPermitted ||
               !evidence_verifier->attestAcceptedParkedRescueContinuation(
                   current_, fresh_receipt) ||
               !authorityReceiptBinding(
                   current_, fresh_receipt, receipt_kind,
                   receipt_purpose) ||
               receipt_kind != MigrationReceiptKind::ParkedRescue ||
               receipt_purpose !=
                   MigrationEvidencePurpose::ParkedRescueReceipt) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        const OtaJournalStatus current_status =
            ota_journal.currentMatchesLoaded(current_none);
        const OtaJournalStatus physical_status =
            current_status == OtaJournalStatus::Ok
                ? ota_journal.verifyActiveSlotUnchanged(ota_blobs)
                : current_status;
        if (physical_status != OtaJournalStatus::Ok) {
            status = physical_status == OtaJournalStatus::Quarantined
                ? MigrationAuthorityStatus::Quarantined
                : physical_status == OtaJournalStatus::ResourceLimit
                    ? MigrationAuthorityStatus::ResourceLimit
                    : MigrationAuthorityStatus::ReadbackFailure;
        }
    }
    if (status == MigrationAuthorityStatus::Ok &&
        calculateEnterParkedRescueReceiptLink(
            fresh_receipt, current_none.generation,
            calculated_predecessor) !=
            OtaTransactionContractStatus::Ok) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    if (status == MigrationAuthorityStatus::Ok) {
        verified_maintenance_predecessor = calculated_predecessor;
    }
    runtime_evidence.clear();
    lifecycle_attestation.clear();
    CryptoProvider::secureZero(&expected_root, sizeof(expected_root));
    CryptoProvider::secureZero(&fresh_receipt, sizeof(fresh_receipt));
    CryptoProvider::secureZero(&calculated_predecessor,
                               sizeof(calculated_predecessor));
    return status;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueAcceptedParkedRescueContinuation(
    MigrationRuntimeEvidence &runtime_evidence,
    MigrationLifecycleAttestation &lifecycle_attestation,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    const OtaJournalRecord &current_none,
    uint8_t *workspace,
    size_t workspace_capacity,
    AcceptedParkedRescueContinuationPermit &permit,
    OtaDurableAuthorityAcceptance &acceptance
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityAcceptedContinuationWorkingFrame, 4608>
        scoped_frame(working->primary, working->primary_in_use,
                     working->primary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityAcceptedContinuationWorkingFrame &frame = scoped_frame.get();
    accepted_parked_continuation_outstanding_ = false;
    ota_acceptance_outstanding_ = false;
    CryptoProvider::secureZero(&ota_acceptance_receipt_,
                               sizeof(ota_acceptance_receipt_));
    permit.clear();
    acceptance.clear();

    MigrationEvidenceVerifier *const evidence_verifier =
        runtime_evidence.verifier_;
    MigrationLifecycleVerifier *const lifecycle_verifier =
        lifecycle_attestation.verifier_;
    const bool runtime_matches = runtime_evidence.valid_ &&
        runtime_evidence.issuer_ == this &&
        runtime_evidence.observation_serial_ == observation_serial_ &&
        runtime_evidence.record_generation_ == current_.record_generation &&
        bytesEqual(runtime_evidence.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes) &&
        capsuleReferenceEqual(runtime_evidence.capsule_, current_.capsule) &&
        rescueEqual(runtime_evidence.rescue_, current_.rescue);
    const bool lifecycle_matches = lifecycle_attestation.valid_ &&
        lifecycle_attestation.issuer_ == this &&
        lifecycle_attestation.observation_serial_ == observation_serial_ &&
        lifecycle_attestation.record_generation_ ==
            current_.record_generation &&
        lifecycle_attestation.state_ ==
            MigrationLifecycleState::LegacyForbidden &&
        bytesEqual(lifecycle_attestation.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes);

    MigrationLifecycleRootIdentity &expected_root = frame.expected_root;
    if (loaded_) {
        expected_root.authority = current_;
        memcpy(expected_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_root.authority_image_sha256));
    }
    MigrationLifecycleState live_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    OtaTerminalReceipt &fresh_receipt = frame.fresh_receipt;
    MigrationReceiptKind receipt_kind = MigrationReceiptKind::Primary;
    MigrationEvidencePurpose receipt_purpose =
        MigrationEvidencePurpose::CompatibilityReceipt;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    const bool none_shape = current_.ota_journal.generation != UINT64_MAX &&
        current_none.schema_version == kOtaJournalSchemaVersion &&
        current_none.phase == OtaJournalPhase::None &&
        current_none.generation == current_.ota_journal.generation + 1U;

    if (quarantined_ || ota_journal.quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr || !ota_journal.loaded_ ||
               ota_journal.bound_store_ != &ota_blobs) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (workspace == nullptr ||
               workspace_capacity < kMigrationAuthorityCommitRecordBytes) {
        status = MigrationAuthorityStatus::ResourceLimit;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::CutoverArmed ||
               !bothSlotsAtLeastArmed() ||
               current_.ota_journal.phase !=
                   MigrationBoundOtaPhase::ParkedRescueConfirmed ||
               current_.maintenance_ota.phase !=
                   MigrationBoundOtaPhase::None ||
               !none_shape || !ota_journal.has_active_slot_ ||
               ota_journal.recovered_from_corrupt_peer_) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (!runtime_matches || !lifecycle_matches ||
               evidence_verifier == nullptr || lifecycle_verifier == nullptr ||
               !evidence_verifier->verifyMigrationEvidence(
                   MigrationEvidencePurpose::EnterRescueMaintenance,
                   MigrationReceiptKind::ParkedRescue, current_) ||
               !lifecycle_verifier->attestMigrationLifecycle(
                   expected_root, live_state) ||
               live_state != MigrationLifecycleState::LegacyForbidden ||
               !evidence_verifier->attestAcceptedParkedRescueContinuation(
                   current_, fresh_receipt) ||
               !authorityReceiptBinding(
                   current_, fresh_receipt, receipt_kind,
                   receipt_purpose) ||
               receipt_kind != MigrationReceiptKind::ParkedRescue ||
               !receiptPurposeAllowed(
                   current_, receipt_kind,
                   OtaAuthorityAcceptancePurpose::
                       BeginParkedRescueMaintenance,
                   fresh_receipt)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        const OtaJournalStatus current_status =
            ota_journal.currentMatchesLoaded(current_none);
        const OtaJournalStatus physical_status =
            current_status == OtaJournalStatus::Ok
                ? ota_journal.verifyActiveSlotUnchanged(ota_blobs)
                : current_status;
        if (physical_status != OtaJournalStatus::Ok) {
            status = physical_status == OtaJournalStatus::Quarantined
                ? MigrationAuthorityStatus::Quarantined
                : physical_status == OtaJournalStatus::ResourceLimit
                    ? MigrationAuthorityStatus::ResourceLimit
                    : MigrationAuthorityStatus::ReadbackFailure;
        }
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    if (status == MigrationAuthorityStatus::Ok &&
        (accepted_parked_continuation_serial_ == UINT64_MAX ||
         ota_acceptance_serial_ == UINT64_MAX)) {
        status = MigrationAuthorityStatus::GenerationExhausted;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++accepted_parked_continuation_serial_;
        ++ota_acceptance_serial_;
        permit.valid_ = true;
        permit.issuer_ = this;
        permit.issuer_serial_ = accepted_parked_continuation_serial_;
        permit.authority_observation_serial_ = observation_serial_;
        permit.evidence_verifier_ = evidence_verifier;
        permit.lifecycle_verifier_ = lifecycle_verifier;
        permit.journal_issuer_ = &ota_journal;
        permit.journal_store_ = &ota_blobs;
        permit.journal_observation_serial_ =
            ota_journal.observation_serial_;
        permit.none_generation_ = current_none.generation;
        permit.workspace_ = workspace;
        permit.workspace_capacity_ = workspace_capacity;
        permit.parked_receipt_ = fresh_receipt;
        accepted_parked_continuation_outstanding_ = true;

        ota_acceptance_outstanding_ = true;
        ota_acceptance_purpose_ = OtaAuthorityAcceptancePurpose::
            BeginParkedRescueMaintenance;
        ota_acceptance_receipt_ = fresh_receipt;
        acceptance.seal(
            this, ota_acceptance_serial_, ota_acceptance_purpose_,
            fresh_receipt);
        if (!acceptance.valid_) {
            status = MigrationAuthorityStatus::EvidenceMismatch;
            permit.clear();
            accepted_parked_continuation_outstanding_ = false;
            ota_acceptance_outstanding_ = false;
            CryptoProvider::secureZero(&ota_acceptance_receipt_,
                                       sizeof(ota_acceptance_receipt_));
        }
    }
    runtime_evidence.clear();
    lifecycle_attestation.clear();
    CryptoProvider::secureZero(&expected_root, sizeof(expected_root));
    CryptoProvider::secureZero(&fresh_receipt, sizeof(fresh_receipt));
    return status;
}

MigrationAuthorityStatus AtomicMigrationAuthorityStore::
consumeAcceptedParkedRescueContinuationBinding(
    AcceptedParkedRescueContinuationPermit &permit,
    OtaTerminalReceipt &parked_receipt,
    uint64_t &none_generation
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityAcceptedContinuationWorkingFrame, 4608>
        scoped_frame(working->primary, working->primary_in_use,
                     working->primary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityAcceptedContinuationWorkingFrame &frame = scoped_frame.get();
    CryptoProvider::secureZero(&parked_receipt, sizeof(parked_receipt));
    none_generation = 0;
    const bool current_serial =
        accepted_parked_continuation_outstanding_ && permit.valid_ &&
        permit.issuer_ == this &&
        permit.issuer_serial_ == accepted_parked_continuation_serial_;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    MigrationLifecycleRootIdentity &expected_root = frame.expected_root;
    if (loaded_) {
        expected_root.authority = current_;
        memcpy(expected_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_root.authority_image_sha256));
    }
    MigrationLifecycleState live_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    OtaTerminalReceipt &fresh_receipt = frame.fresh_receipt;
    OtaJournalRecord &selected_none = frame.selected_none;
    const size_t journal_slot = permit.journal_issuer_ != nullptr
        ? static_cast<size_t>(permit.journal_issuer_->active_slot_) : 2U;

    if (!current_serial) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (quarantined_ ||
               permit.journal_issuer_ == nullptr ||
               permit.journal_issuer_->quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr ||
               permit.authority_observation_serial_ != observation_serial_ ||
               permit.journal_issuer_->observation_serial_ !=
                   permit.journal_observation_serial_ ||
               permit.journal_issuer_->bound_store_ !=
                   permit.journal_store_) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None ||
               !ota_acceptance_outstanding_ ||
               ota_acceptance_purpose_ !=
                   OtaAuthorityAcceptancePurpose::
                       BeginParkedRescueMaintenance ||
               current_.phase != MigrationPhase::CutoverArmed ||
               !bothSlotsAtLeastArmed() ||
               journal_slot > 1U ||
               permit.none_generation_ == 0 ||
               permit.none_generation_ != current_.ota_journal.generation + 1U) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (permit.evidence_verifier_ == nullptr ||
               permit.lifecycle_verifier_ == nullptr ||
               !permit.evidence_verifier_->verifyMigrationEvidence(
                   MigrationEvidencePurpose::EnterRescueMaintenance,
                   MigrationReceiptKind::ParkedRescue, current_) ||
               !permit.lifecycle_verifier_->attestMigrationLifecycle(
                   expected_root, live_state) ||
               live_state != MigrationLifecycleState::LegacyForbidden ||
               !permit.evidence_verifier_->
                   attestAcceptedParkedRescueContinuation(
                       current_, fresh_receipt) ||
               !terminalReceiptEqual(
                   permit.parked_receipt_, fresh_receipt) ||
               !terminalReceiptEqual(
                   ota_acceptance_receipt_, fresh_receipt)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        const OtaJournalStatus decoded = decodeOtaJournal(
            permit.journal_issuer_->slot_images_[journal_slot],
            permit.journal_issuer_->slot_lengths_[journal_slot],
            selected_none);
        const OtaJournalStatus physical =
            decoded == OtaJournalStatus::Ok &&
                    selected_none.phase == OtaJournalPhase::None &&
                    selected_none.generation == permit.none_generation_
                ? permit.journal_issuer_->verifyActiveSlotUnchanged(
                      *permit.journal_store_)
                : OtaJournalStatus::InvalidField;
        if (physical != OtaJournalStatus::Ok) {
            status = physical == OtaJournalStatus::Quarantined
                ? MigrationAuthorityStatus::Quarantined
                : MigrationAuthorityStatus::ReadbackFailure;
        }
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            permit.workspace_, permit.workspace_capacity_, *working);
    }
    if (status == MigrationAuthorityStatus::Ok) {
        parked_receipt = fresh_receipt;
        none_generation = permit.none_generation_;
    }
    permit.clear();
    if (current_serial) {
        accepted_parked_continuation_outstanding_ = false;
    }
    CryptoProvider::secureZero(&expected_root, sizeof(expected_root));
    CryptoProvider::secureZero(&fresh_receipt, sizeof(fresh_receipt));
    CryptoProvider::secureZero(&selected_none, sizeof(selected_none));
    return status;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueRescueMaintenancePermit(
    MigrationRuntimeEvidence &runtime_evidence,
    MigrationLifecycleAttestation &lifecycle_attestation,
    MigrationRescueMaintenancePermit &permit
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    if (operation.get() == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    rescue_maintenance_permit_outstanding_ = false;
    permit.clear();
    MigrationEvidenceVerifier *const evidence_verifier =
        runtime_evidence.verifier_;
    MigrationLifecycleVerifier *const lifecycle_verifier =
        lifecycle_attestation.verifier_;
    const bool runtime_matches = runtime_evidence.valid_ &&
        runtime_evidence.issuer_ == this &&
        runtime_evidence.observation_serial_ == observation_serial_ &&
        runtime_evidence.record_generation_ == current_.record_generation &&
        bytesEqual(runtime_evidence.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes) &&
        capsuleReferenceEqual(runtime_evidence.capsule_, current_.capsule) &&
        rescueEqual(runtime_evidence.rescue_, current_.rescue);
    const bool lifecycle_matches = lifecycle_attestation.valid_ &&
        lifecycle_attestation.issuer_ == this &&
        lifecycle_attestation.observation_serial_ == observation_serial_ &&
        lifecycle_attestation.record_generation_ ==
            current_.record_generation &&
        lifecycle_attestation.state_ ==
            MigrationLifecycleState::LegacyForbidden &&
        bytesEqual(lifecycle_attestation.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes);
    MigrationLifecycleRootIdentity expected_root = {};
    if (loaded_) {
        expected_root.authority = current_;
        memcpy(expected_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_root.authority_image_sha256));
    }
    MigrationLifecycleState live_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::CutoverArmed ||
               current_.ota_journal.phase !=
                   MigrationBoundOtaPhase::ParkedRescueConfirmed ||
               current_.maintenance_ota.phase !=
                   MigrationBoundOtaPhase::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (!runtime_matches || !lifecycle_matches ||
               evidence_verifier == nullptr ||
               lifecycle_verifier == nullptr ||
               !evidence_verifier->verifyMigrationEvidence(
                   MigrationEvidencePurpose::EnterRescueMaintenance,
                   MigrationReceiptKind::ParkedRescue, current_) ||
               !lifecycle_verifier->attestMigrationLifecycle(
                   expected_root, live_state) ||
               live_state != MigrationLifecycleState::LegacyForbidden) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        if (rescue_maintenance_permit_serial_ == UINT64_MAX) {
            status = MigrationAuthorityStatus::GenerationExhausted;
        }
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++rescue_maintenance_permit_serial_;
        permit.valid_ = true;
        permit.issuer_ = this;
        permit.issuer_serial_ = rescue_maintenance_permit_serial_;
        permit.evidence_verifier_ = evidence_verifier;
        permit.lifecycle_verifier_ = lifecycle_verifier;
        permit.observation_serial_ = observation_serial_;
        permit.record_generation_ = current_.record_generation;
        memcpy(permit.authority_image_sha256_, current_image_sha256_,
               sizeof(permit.authority_image_sha256_));
        permit.parked_receipt_ = current_.ota_journal;
        permit.rescue_ = current_.rescue;
        permit.intent_ = current_.maintenance_intent;
        rescue_maintenance_permit_outstanding_ = true;
    }
    CryptoProvider::secureZero(&expected_root, sizeof(expected_root));
    runtime_evidence.clear();
    lifecycle_attestation.clear();
    return status;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::consumeRescueMaintenancePermit(
    MigrationRescueMaintenancePermit &permit,
    const MigrationOtaJournalIdentity &expected_parked_receipt,
    const MigrationMaintenanceIntentIdentity &expected_intent,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    void *const working = operation.get();
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    return consumeRescueMaintenancePermitWithWorkingSet(
        permit, expected_parked_receipt, expected_intent, workspace,
        workspace_capacity, working);
}

MigrationAuthorityStatus AtomicMigrationAuthorityStore::
consumeRescueMaintenancePermitWithWorkingSet(
    MigrationRescueMaintenancePermit &permit,
    const MigrationOtaJournalIdentity &expected_parked_receipt,
    const MigrationMaintenanceIntentIdentity &expected_intent,
    uint8_t *workspace,
    size_t workspace_capacity,
    void *private_working_set
) {
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        private_working_set);
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    const bool current_serial = rescue_maintenance_permit_outstanding_ &&
        permit.valid_ && permit.issuer_ == this &&
        permit.issuer_serial_ == rescue_maintenance_permit_serial_;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    if (!current_serial) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::CutoverArmed ||
               current_.ota_journal.phase !=
                   MigrationBoundOtaPhase::ParkedRescueConfirmed ||
               current_.maintenance_ota.phase !=
                   MigrationBoundOtaPhase::None ||
               permit.observation_serial_ != observation_serial_ ||
               permit.record_generation_ != current_.record_generation ||
               !bytesEqual(permit.authority_image_sha256_,
                           current_image_sha256_, kV5DigestBytes) ||
               !otaIdentityEqual(permit.parked_receipt_,
                                 expected_parked_receipt) ||
               !otaIdentityEqual(current_.ota_journal,
                                 expected_parked_receipt) ||
               !maintenanceIntentEqual(permit.intent_, expected_intent) ||
               !maintenanceIntentEqual(current_.maintenance_intent,
                                       expected_intent) ||
               !rescueEqual(permit.rescue_, current_.rescue)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    MigrationLifecycleRootIdentity expected_root = {};
    MigrationLifecycleState live_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    if (loaded_) {
        expected_root.authority = current_;
        memcpy(expected_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_root.authority_image_sha256));
    }
    if (status == MigrationAuthorityStatus::Ok &&
        (permit.evidence_verifier_ == nullptr ||
         permit.lifecycle_verifier_ == nullptr ||
         !permit.evidence_verifier_->verifyMigrationEvidence(
             MigrationEvidencePurpose::EnterRescueMaintenance,
             MigrationReceiptKind::ParkedRescue, current_) ||
         !permit.lifecycle_verifier_->attestMigrationLifecycle(
             expected_root, live_state) ||
         live_state != MigrationLifecycleState::LegacyForbidden)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    if (status == MigrationAuthorityStatus::Ok) {
        mutation_reservation_ = MutationReservation::SideEffectConsumed;
    }
    CryptoProvider::secureZero(&expected_root, sizeof(expected_root));
    permit.clear();
    if (current_serial) rescue_maintenance_permit_outstanding_ = false;
    return status;
}

MigrationAuthorityStatus AtomicMigrationAuthorityStore::
consumeRescueMaintenancePermitForBootSelection(
    MigrationRescueMaintenancePermit &permit,
    const MigrationOtaJournalIdentity &expected_parked_receipt,
    const MigrationMaintenanceIntentIdentity &expected_intent,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    const OtaJournalRecord &image_verified,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationRescueMaintenanceBootSelectionCapability &capability
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    void *const working = operation.get();
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    rescue_maintenance_boot_selection_outstanding_ = false;
    capability.clear();
    MigrationEvidenceVerifier *const evidence_verifier =
        permit.evidence_verifier_;
    MigrationLifecycleVerifier *const lifecycle_verifier =
        permit.lifecycle_verifier_;
    const bool generation_available =
        rescue_maintenance_boot_selection_serial_ != UINT64_MAX;
    const bool parked_generation_available =
        current_.ota_journal.generation <= UINT64_MAX - 2U;
    const bool boot_selection_phase =
        image_verified.phase == OtaJournalPhase::ImageVerified ||
        image_verified.phase == OtaJournalPhase::BootSelected;
    const uint64_t expected_generation_delta =
        image_verified.phase == OtaJournalPhase::ImageVerified ? 2U : 3U;
    const bool expected_generation_available =
        current_.ota_journal.generation <=
            UINT64_MAX - expected_generation_delta;
    OtaTerminalReceipt fresh_parked_receipt = {};
    OtaReceiptLink expected_maintenance_receipt = {};
    MigrationReceiptKind fresh_receipt_kind = MigrationReceiptKind::Primary;
    MigrationEvidencePurpose fresh_receipt_purpose =
        MigrationEvidencePurpose::CompatibilityReceipt;
    const bool exact_transaction_identity =
        evidence_verifier != nullptr &&
        evidence_verifier->attestAcceptedParkedRescueContinuation(
            current_, fresh_parked_receipt) &&
        authorityReceiptBinding(
            current_, fresh_parked_receipt, fresh_receipt_kind,
            fresh_receipt_purpose) &&
        fresh_receipt_kind == MigrationReceiptKind::ParkedRescue &&
        fresh_receipt_purpose ==
            MigrationEvidencePurpose::ParkedRescueReceipt &&
        current_.ota_journal.generation != UINT64_MAX &&
        calculateEnterParkedRescueReceiptLink(
            fresh_parked_receipt, current_.ota_journal.generation + 1U,
            expected_maintenance_receipt) ==
                OtaTransactionContractStatus::Ok;
    const bool exact_shape = parked_generation_available &&
        boot_selection_phase && expected_generation_available &&
        exact_transaction_identity &&
        validateOtaJournalRecord(image_verified) == OtaJournalStatus::Ok &&
        image_verified.schema_version == kOtaJournalSchemaVersion &&
        image_verified.generation == current_.ota_journal.generation +
            expected_generation_delta &&
        image_verified.transaction.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance &&
        bytesEqual(image_verified.transaction.board_id, current_.board_id,
                   sizeof(current_.board_id)) &&
        image_verified.transaction.predecessor_receipt.journal_generation ==
            current_.ota_journal.generation &&
        image_verified.transaction.predecessor_receipt.phase ==
            OtaJournalPhase::RescueParked &&
        image_verified.transaction.predecessor_receipt.transaction_kind ==
            OtaTransactionKind::RescueValidation &&
        bytesEqual(
            image_verified.transaction.predecessor_receipt.transaction_digest,
            current_.ota_journal.transaction_digest,
            sizeof(current_.ota_journal.transaction_digest)) &&
        image_verified.transaction.source_partition.address ==
            current_.primary_image.partition_address &&
        image_verified.transaction.source_partition.size ==
            current_.primary_image.partition_size &&
        image_verified.transaction.source_image_size ==
            current_.primary_image.image_length &&
        image_verified.transaction.source_software_version ==
            current_.primary_image.software_version &&
        image_verified.transaction.source_secure_version ==
            current_.primary_image.secure_version &&
        bytesEqual(image_verified.transaction.source_image_digest,
                   current_.primary_image.image_sha256,
                   sizeof(current_.primary_image.image_sha256)) &&
        image_verified.transaction.source_capability.role ==
            OtaImageRole::CompatibilityOperational &&
        image_verified.transaction.source_capability.reader_abi ==
            current_.primary_image.reader_abi &&
        image_verified.transaction.target_partition.address ==
            current_.rescue.partition_address &&
        image_verified.transaction.target_partition.size ==
            current_.rescue.partition_size &&
        image_verified.transaction.target_image_size ==
            current_.rescue.image_length &&
        image_verified.transaction.target_software_version ==
            current_.rescue.software_version &&
        image_verified.transaction.target_secure_version ==
            current_.rescue.secure_version &&
        bytesEqual(image_verified.transaction.target_image_digest,
                   current_.rescue.image_sha256,
                   sizeof(current_.rescue.image_sha256)) &&
        image_verified.transaction.target_capability.role ==
            OtaImageRole::V5RescueMigrator &&
        image_verified.transaction.target_capability.reader_abi ==
            current_.rescue.reader_abi &&
        image_verified.transaction.persistent_state_generation ==
            current_.source.storage_generation &&
        image_verified.transaction.
            persistent_state_installed_software_version ==
            current_.primary_image.software_version &&
        bytesEqual(image_verified.transaction.persistent_state_digest,
                   current_.source.image_sha256,
                   sizeof(current_.source.image_sha256)) &&
        bytesEqual(
            image_verified.transaction.target_persistent_state_digest,
            current_.source.image_sha256,
            sizeof(current_.source.image_sha256)) &&
        expected_maintenance_receipt.journal_generation ==
            current_.ota_journal.generation + 2U &&
        expected_maintenance_receipt.phase ==
            OtaJournalPhase::RescueMaintenance &&
        expected_maintenance_receipt.transaction_kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance &&
        bytesEqual(image_verified.transaction.transaction_digest,
                   expected_maintenance_receipt.transaction_digest,
                   sizeof(expected_maintenance_receipt.
                              transaction_digest));

    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    if (!generation_available) {
        status = MigrationAuthorityStatus::GenerationExhausted;
    } else if (quarantined_ || ota_journal.quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!ota_journal.loaded_ ||
               ota_journal.bound_store_ != &ota_blobs) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (!exact_shape || ota_journal.recovered_from_corrupt_peer_) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        const OtaJournalStatus current_status =
            ota_journal.currentMatchesLoaded(image_verified);
        const OtaJournalStatus physical =
            current_status == OtaJournalStatus::Ok
                ? ota_journal.verifyActiveSlotUnchanged(ota_blobs)
                : current_status;
        if (physical != OtaJournalStatus::Ok) {
            status = physical == OtaJournalStatus::Quarantined
                ? MigrationAuthorityStatus::Quarantined
                : MigrationAuthorityStatus::ReadbackFailure;
        }
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = consumeRescueMaintenancePermitWithWorkingSet(
            permit, expected_parked_receipt, expected_intent,
            workspace, workspace_capacity, working);
    } else {
        permit.clear();
        rescue_maintenance_permit_outstanding_ = false;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++rescue_maintenance_boot_selection_serial_;
        capability.valid_ = true;
        capability.issuer_ = this;
        capability.issuer_serial_ =
            rescue_maintenance_boot_selection_serial_;
        capability.authority_observation_serial_ = observation_serial_;
        capability.authority_record_generation_ =
            current_.record_generation;
        memcpy(capability.authority_image_sha256_, current_image_sha256_,
               sizeof(capability.authority_image_sha256_));
        capability.evidence_verifier_ = evidence_verifier;
        capability.lifecycle_verifier_ = lifecycle_verifier;
        capability.board_epoch_ = current_.board_epoch;
        memcpy(capability.board_id_, current_.board_id,
               sizeof(capability.board_id_));
        capability.rescue_partition_.slot =
            current_.rescue.partition_subtype ==
                    kMigrationOta0PartitionSubtype
                ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
        capability.rescue_partition_.address =
            current_.rescue.partition_address;
        capability.rescue_partition_.size = current_.rescue.partition_size;
        capability.rescue_image_length_ = current_.rescue.image_length;
        memcpy(capability.rescue_image_sha256_,
               current_.rescue.image_sha256,
               sizeof(capability.rescue_image_sha256_));
        capability.journal_issuer_ = &ota_journal;
        capability.journal_store_ = &ota_blobs;
        capability.journal_observation_serial_ =
            ota_journal.observation_serial_;
        capability.ota_journal_phase_ = image_verified.phase;
        capability.ota_journal_generation_ = image_verified.generation;
        memcpy(capability.ota_transaction_digest_,
               image_verified.transaction.transaction_digest,
               sizeof(capability.ota_transaction_digest_));
        capability.maintenance_intent_generation_ =
            current_.maintenance_intent.generation;
        memcpy(capability.maintenance_intent_digest_,
               current_.maintenance_intent.transaction_digest,
               sizeof(capability.maintenance_intent_digest_));
        capability.workspace_ = workspace;
        capability.workspace_capacity_ = workspace_capacity;
        rescue_maintenance_boot_selection_outstanding_ = true;
    }
    CryptoProvider::secureZero(
        &fresh_parked_receipt, sizeof(fresh_parked_receipt));
    CryptoProvider::secureZero(
        &expected_maintenance_receipt,
        sizeof(expected_maintenance_receipt));
    return status;
}

bool AtomicMigrationAuthorityStore::
consumeRescueMaintenanceBootSelectionBinding(
    MigrationRescueMaintenanceBootSelectionCapability &capability
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return false;
    ScopedPrivateWorkingFrame<AuthorityBootSelectionWorkingFrame, 4608>
        scoped_frame(working->primary, working->primary_in_use,
                     working->primary_known_zero);
    if (!scoped_frame.valid()) return false;
    AuthorityBootSelectionWorkingFrame &frame = scoped_frame.get();
    const bool current_serial =
        rescue_maintenance_boot_selection_outstanding_ &&
        capability.valid_ && capability.issuer_ == this &&
        capability.issuer_serial_ ==
            rescue_maintenance_boot_selection_serial_;
    bool accepted = current_serial && observed_ && loaded_ && !quarantined_ &&
        mutation_reservation_ == MutationReservation::SideEffectConsumed &&
        capability.authority_observation_serial_ == observation_serial_ &&
        capability.authority_record_generation_ ==
            current_.record_generation &&
        bytesEqual(capability.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes) &&
        capability.board_epoch_ == current_.board_epoch &&
        bytesEqual(capability.board_id_, current_.board_id,
                   sizeof(current_.board_id)) &&
        capability.maintenance_intent_generation_ ==
            current_.maintenance_intent.generation &&
        bytesEqual(capability.maintenance_intent_digest_,
                   current_.maintenance_intent.transaction_digest,
                   sizeof(current_.maintenance_intent.transaction_digest)) &&
        capability.journal_issuer_ != nullptr &&
        capability.journal_store_ != nullptr &&
        capability.journal_issuer_->loaded_ &&
        !capability.journal_issuer_->quarantined_ &&
        !capability.journal_issuer_->recovered_from_corrupt_peer_ &&
        capability.journal_issuer_->bound_store_ ==
            capability.journal_store_ &&
        capability.journal_issuer_->observation_serial_ ==
            capability.journal_observation_serial_;

    MigrationLifecycleRootIdentity &expected_root = frame.expected_root;
    MigrationLifecycleState live_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    if (accepted) {
        expected_root.authority = current_;
        memcpy(expected_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_root.authority_image_sha256));
        accepted = capability.evidence_verifier_ != nullptr &&
            capability.lifecycle_verifier_ != nullptr &&
            capability.evidence_verifier_->verifyMigrationEvidence(
                MigrationEvidencePurpose::EnterRescueMaintenance,
                MigrationReceiptKind::ParkedRescue, current_) &&
            capability.lifecycle_verifier_->attestMigrationLifecycle(
                expected_root, live_state) &&
            live_state == MigrationLifecycleState::LegacyForbidden;
    }

    OtaJournalRecord &selected = frame.selected;
    if (accepted) {
        const size_t slot = static_cast<size_t>(
            capability.journal_issuer_->active_slot_);
        accepted = slot <= 1U &&
            decodeOtaJournal(
                capability.journal_issuer_->slot_images_[slot],
                capability.journal_issuer_->slot_lengths_[slot],
                selected) == OtaJournalStatus::Ok &&
            selected.phase == capability.ota_journal_phase_ &&
            selected.transaction.kind ==
                OtaTransactionKind::EnterParkedRescueForMaintenance &&
            selected.generation == capability.ota_journal_generation_ &&
            bytesEqual(selected.transaction.transaction_digest,
                       capability.ota_transaction_digest_,
                       sizeof(capability.ota_transaction_digest_)) &&
            capability.journal_issuer_->verifyActiveSlotUnchanged(
                *capability.journal_store_) == OtaJournalStatus::Ok;
    }
    if (accepted) {
        accepted = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            capability.workspace_, capability.workspace_capacity_, *working) ==
            MigrationAuthorityStatus::Ok;
    }
    capability.clear();
    if (current_serial) {
        rescue_maintenance_boot_selection_outstanding_ = false;
    }
    CryptoProvider::secureZero(&expected_root, sizeof(expected_root));
    CryptoProvider::secureZero(&selected, sizeof(selected));
    return accepted;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueOperationalInstallPermit(
    MigrationRuntimeEvidence &runtime_evidence,
    MigrationLifecycleAttestation &lifecycle_attestation,
    MigrationOperationalInstallPermit &permit
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    if (operation.get() == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    operational_install_permit_outstanding_ = false;
    permit.clear();
    MigrationEvidenceVerifier *const evidence_verifier =
        runtime_evidence.verifier_;
    MigrationLifecycleVerifier *const lifecycle_verifier =
        lifecycle_attestation.verifier_;
    const bool runtime_matches = runtime_evidence.valid_ &&
        runtime_evidence.issuer_ == this &&
        runtime_evidence.observation_serial_ == observation_serial_ &&
        runtime_evidence.record_generation_ == current_.record_generation &&
        bytesEqual(runtime_evidence.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes) &&
        capsuleReferenceEqual(runtime_evidence.capsule_, current_.capsule) &&
        rescueEqual(runtime_evidence.rescue_, current_.rescue);
    const bool lifecycle_matches = lifecycle_attestation.valid_ &&
        lifecycle_attestation.issuer_ == this &&
        lifecycle_attestation.observation_serial_ == observation_serial_ &&
        lifecycle_attestation.record_generation_ ==
            current_.record_generation &&
        lifecycle_attestation.state_ ==
            MigrationLifecycleState::LegacyForbidden &&
        bytesEqual(lifecycle_attestation.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes);
    const bool pre_tls_session_consumed =
        rescue_pre_tls_consumed_serial_ != 0 &&
        rescue_pre_tls_consumed_record_generation_ ==
            current_.record_generation &&
        bytesEqual(rescue_pre_tls_consumed_authority_sha256_,
                   current_image_sha256_,
                   sizeof(rescue_pre_tls_consumed_authority_sha256_)) &&
        rescue_pre_tls_binding_.authority_serial ==
            rescue_pre_tls_consumed_serial_;
    MigrationLifecycleRootIdentity expected_root = {};
    if (loaded_) {
        expected_root.authority = current_;
        memcpy(expected_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_root.authority_image_sha256));
    }
    MigrationLifecycleState live_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    const bool return_recovery = current_.ota_journal.phase ==
        MigrationBoundOtaPhase::
            RescueReturnRecoveryMaintenanceConfirmed;
    const bool maintenance_predecessor =
        rescueMaintenanceReceiptPhase(current_.maintenance_ota.phase);
    const MigrationReceiptKind predecessor_kind = return_recovery
        ? MigrationReceiptKind::Recovery
        : current_.maintenance_ota.phase == MigrationBoundOtaPhase::
                RescueRecoveryMaintenanceConfirmed
            ? MigrationReceiptKind::Recovery
            : MigrationReceiptKind::Maintenance;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::CutoverArmed ||
               (!maintenance_predecessor && !return_recovery)) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (!pre_tls_session_consumed) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (!runtime_matches || !lifecycle_matches ||
               evidence_verifier == nullptr ||
               lifecycle_verifier == nullptr ||
               !evidence_verifier->verifyMigrationEvidence(
                   MigrationEvidencePurpose::OperationalInstall,
                   predecessor_kind, current_) ||
               !lifecycle_verifier->attestMigrationLifecycle(
                   expected_root, live_state) ||
               live_state != MigrationLifecycleState::LegacyForbidden) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        if (operational_install_permit_serial_ == UINT64_MAX) {
            status = MigrationAuthorityStatus::GenerationExhausted;
        }
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++operational_install_permit_serial_;
        permit.valid_ = true;
        permit.issuer_ = this;
        permit.issuer_serial_ = operational_install_permit_serial_;
        permit.evidence_verifier_ = evidence_verifier;
        permit.lifecycle_verifier_ = lifecycle_verifier;
        permit.observation_serial_ = observation_serial_;
        permit.record_generation_ = current_.record_generation;
        memcpy(permit.authority_image_sha256_, current_image_sha256_,
               sizeof(permit.authority_image_sha256_));
        permit.predecessor_kind_ = predecessor_kind;
        permit.maintenance_receipt_ = return_recovery
            ? current_.ota_journal : current_.maintenance_ota;
        permit.rescue_ = current_.rescue;
        permit.target_primary_partition_ = current_.primary_image;
        permit.intent_ = current_.maintenance_intent;
        operational_install_permit_outstanding_ = true;
    }
    CryptoProvider::secureZero(&expected_root, sizeof(expected_root));
    runtime_evidence.clear();
    lifecycle_attestation.clear();
    return status;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueRescueOtaPreTlsSessionAdmission(
    MigrationRuntimeEvidence &runtime_evidence,
    MigrationLifecycleAttestation &lifecycle_attestation,
    uint8_t *workspace,
    size_t workspace_capacity,
    RescueOtaSessionBinding &binding,
    RescueOtaSessionAdmission &admission
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityPreTlsWorkingFrame, 4608> scoped_frame(
        working->primary, working->primary_in_use,
        working->primary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityPreTlsWorkingFrame &frame = scoped_frame.get();
    CryptoProvider::secureZero(&binding, sizeof(binding));
    admission.valid_ = false;
    admission.issuer_ = nullptr;
    admission.issuer_serial_ = 0;
    admission.authority_consumer_ = nullptr;
    CryptoProvider::secureZero(&admission.binding_,
                               sizeof(admission.binding_));

    // A new attempt supersedes any dropped token from this family.  Keep the
    // family reservation fail-closed when a replacement attempt fails; only a
    // new complete authority observation may then authorize another family.
    const bool replacing = mutation_reservation_ ==
        MutationReservation::RescueOtaPreTlsAdmissionPending;
    rescue_pre_tls_admission_outstanding_ = false;
    rescue_pre_tls_consumed_serial_ = 0;
    rescue_pre_tls_consumed_record_generation_ = 0;
    CryptoProvider::secureZero(
        rescue_pre_tls_consumed_authority_sha256_,
        sizeof(rescue_pre_tls_consumed_authority_sha256_));
    CryptoProvider::secureZero(&rescue_pre_tls_binding_,
                               sizeof(rescue_pre_tls_binding_));

    MigrationEvidenceVerifier *const evidence_verifier =
        runtime_evidence.verifier_;
    MigrationLifecycleVerifier *const lifecycle_verifier =
        lifecycle_attestation.verifier_;
    const bool runtime_matches = runtime_evidence.valid_ &&
        runtime_evidence.issuer_ == this &&
        runtime_evidence.observation_serial_ == observation_serial_ &&
        runtime_evidence.record_generation_ == current_.record_generation &&
        bytesEqual(runtime_evidence.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes) &&
        capsuleReferenceEqual(runtime_evidence.capsule_, current_.capsule) &&
        rescueEqual(runtime_evidence.rescue_, current_.rescue);
    const bool lifecycle_matches = lifecycle_attestation.valid_ &&
        lifecycle_attestation.issuer_ == this &&
        lifecycle_attestation.observation_serial_ == observation_serial_ &&
        lifecycle_attestation.record_generation_ ==
            current_.record_generation &&
        lifecycle_attestation.state_ ==
            MigrationLifecycleState::LegacyForbidden &&
        bytesEqual(lifecycle_attestation.authority_image_sha256_,
                   current_image_sha256_, kV5DigestBytes);

    MigrationLifecycleRootIdentity &expected_root = frame.expected_root;
    if (loaded_) {
        expected_root.authority = current_;
        memcpy(expected_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_root.authority_image_sha256));
    }
    MigrationLifecycleState live_lifecycle =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    const bool return_recovery = current_.ota_journal.phase ==
        MigrationBoundOtaPhase::RescueReturnRecoveryMaintenanceConfirmed;
    const bool maintenance_terminal =
        rescueMaintenanceReceiptPhase(current_.maintenance_ota.phase);

    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None &&
               !replacing) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::CutoverArmed ||
               (!maintenance_terminal && !return_recovery)) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (!runtime_matches || !lifecycle_matches ||
               evidence_verifier == nullptr ||
               lifecycle_verifier == nullptr ||
               !evidence_verifier->verifyMigrationEvidence(
                   MigrationEvidencePurpose::CurrentRescueImage,
                   MigrationReceiptKind::ParkedRescue, current_) ||
               !lifecycle_verifier->attestMigrationLifecycle(
                   expected_root, live_lifecycle) ||
               live_lifecycle != MigrationLifecycleState::LegacyForbidden) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }

    MigrationEvidenceVerifier::RescueOtaPreTlsFreshness &freshness =
        frame.freshness;
    uint8_t (&target_authorization)[kV5DigestBytes] =
        frame.target_authorization;
    OtaPartition rescue_partition = OtaPartition::Ota0;
    OtaPartition target_partition = OtaPartition::Ota0;
    if (status == MigrationAuthorityStatus::Ok) {
        const bool attested =
            evidence_verifier->attestRescueOtaPreTlsFreshness(
                current_, freshness);
        const bool fresh_for_boot = attested &&
            (rescue_pre_tls_boot_session_nonce_ == 0
                ? rescue_pre_tls_observation_sequence_ == 0
                : freshness.boot_session_nonce ==
                      rescue_pre_tls_boot_session_nonce_ &&
                  freshness.observation_sequence >
                      rescue_pre_tls_observation_sequence_);
        const bool exact = fresh_for_boot &&
            freshness.boot_session_nonce != 0 &&
            freshness.observation_sequence != 0 &&
            freshness.credential_epoch != 0 &&
            freshness.credential_generation != 0 &&
            freshness.credential_key_id != 0 &&
            freshness.hardware_observation_sequence != 0 &&
            freshness.board_epoch == current_.board_epoch &&
            freshness.maintenance_intent_generation ==
                current_.maintenance_intent.generation &&
            freshness.hardware_hardening_flags ==
                kMigrationRequiredHardwareHardeningFlags &&
            freshness.running_from_rescue &&
            freshness.compiled_role2_descriptor_verified &&
            freshness.hardware_security_production_authorization_allowed &&
            freshness.product_ca_path_verified_against_compiled_anchor &&
            freshness.single_board_uri_san_verified &&
            freshness.stored_sta_profile_present &&
            freshness.stored_sta_associated &&
            freshness.active_normal_services == 0 &&
            !bytesAreZero(freshness.hardware_identity_sha256,
                          sizeof(freshness.hardware_identity_sha256)) &&
            !bytesAreZero(freshness.discovery_scope_hash,
                          sizeof(freshness.discovery_scope_hash)) &&
            !bytesAreZero(freshness.product_ca_spki_digest,
                          sizeof(freshness.product_ca_spki_digest)) &&
            !bytesAreZero(freshness.tls_uri_san_digest,
                          sizeof(freshness.tls_uri_san_digest)) &&
            !bytesAreZero(freshness.controller_credential_id,
                          sizeof(freshness.controller_credential_id)) &&
            !bytesAreZero(freshness.controller_token_verifier,
                          sizeof(freshness.controller_token_verifier)) &&
            !bytesAreZero(freshness.ota_public_key_digest,
                          sizeof(freshness.ota_public_key_digest)) &&
            bytesEqual(freshness.board_id, current_.board_id,
                       sizeof(freshness.board_id)) &&
            rescueEqual(freshness.running_rescue, current_.rescue) &&
            rescueEqual(freshness.primary_partition,
                        current_.primary_image) &&
            runningCapabilityMatchesRescue(
                freshness.running_rescue_capability, current_.rescue) &&
            rescueOtaPartition(current_.rescue, rescue_partition) &&
            rescueOtaTargetPartition(
                freshness.authorized_target, target_partition) &&
            rescue_partition != target_partition &&
            current_.rescue.secure_version ==
                current_.secure_floor.observed_hardware_secure_floor &&
            current_.secure_floor.source_image_secure_version ==
                current_.secure_floor.observed_hardware_secure_floor;
        if (!exact) status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        const MigrationAuthorityStatus authorization_status =
            calculateMigrationOperationalTargetAuthorization(
                freshness.authorized_target, target_authorization);
        if (authorization_status != MigrationAuthorityStatus::Ok) {
            status = authorization_status;
        } else if (!bytesEqual(
                       target_authorization,
                       current_.maintenance_intent.transaction_digest,
                       sizeof(target_authorization)) ||
                   !operationalTargetMatchesPrimaryPartition(
                       freshness.authorized_target,
                       current_.primary_image) ||
                   freshness.authorized_target.secure_version !=
                       current_.secure_floor.
                           observed_hardware_secure_floor ||
                   freshness.authorized_target.software_version <=
                       current_.primary_image.software_version ||
                   freshness.authorized_target.software_version <=
                       current_.rescue.software_version) {
            status = MigrationAuthorityStatus::EvidenceMismatch;
        }
    }
    if (status == MigrationAuthorityStatus::Ok &&
        rescue_pre_tls_admission_serial_ == UINT64_MAX) {
        status = MigrationAuthorityStatus::GenerationExhausted;
    }

    RescueOtaSessionBinding candidate = {};
    if (status == MigrationAuthorityStatus::Ok) {
        candidate.authority_serial = rescue_pre_tls_admission_serial_ + 1U;
        candidate.board_epoch = current_.board_epoch;
        candidate.boot_session_nonce = freshness.boot_session_nonce;
        candidate.credential_epoch = freshness.credential_epoch;
        candidate.credential_generation = freshness.credential_generation;
        candidate.credential_key_id = freshness.credential_key_id;
        candidate.maintenance_intent_generation =
            current_.maintenance_intent.generation;
        candidate.rescue_software_version = current_.rescue.software_version;
        candidate.intended_target_software_version =
            freshness.authorized_target.software_version;
        candidate.frozen_state_generation =
            current_.source.storage_generation;
        candidate.exact_secure_version =
            current_.secure_floor.observed_hardware_secure_floor;
        candidate.running_rescue_partition = rescue_partition;
        candidate.running_rescue_partition_address =
            current_.rescue.partition_address;
        candidate.running_rescue_partition_size =
            current_.rescue.partition_size;
        candidate.target_partition = target_partition;
        candidate.target_partition_address =
            freshness.authorized_target.partition_address;
        candidate.target_partition_size =
            freshness.authorized_target.partition_size;
        candidate.intended_target_image_size =
            freshness.authorized_target.image_length;
        candidate.intended_target_role = freshness.authorized_target.role;
        candidate.intended_reader_abi =
            freshness.authorized_target.reader_abi;
        candidate.intended_writer_schema =
            freshness.authorized_target.writer_schema;
        candidate.intended_readable_schema_mask =
            freshness.authorized_target.readable_schema_mask;
        candidate.intended_journal_abi =
            freshness.authorized_target.journal_abi;
        candidate.intended_authority_abi =
            freshness.authorized_target.authority_abi;
        candidate.intended_feature_mask =
            freshness.authorized_target.feature_mask;
        memcpy(candidate.board_id, current_.board_id,
               sizeof(candidate.board_id));
        memcpy(candidate.product_id, kRangeLinkOtaProductId,
               sizeof(candidate.product_id));
        memcpy(candidate.rescue_image_digest, current_.rescue.image_sha256,
               sizeof(candidate.rescue_image_digest));
        memcpy(candidate.frozen_state_root, current_.source.image_sha256,
               sizeof(candidate.frozen_state_root));
        memcpy(candidate.discovery_scope_hash,
               freshness.discovery_scope_hash,
               sizeof(candidate.discovery_scope_hash));
        memcpy(candidate.product_ca_spki_digest,
               freshness.product_ca_spki_digest,
               sizeof(candidate.product_ca_spki_digest));
        memcpy(candidate.tls_uri_san_digest,
               freshness.tls_uri_san_digest,
               sizeof(candidate.tls_uri_san_digest));
        memcpy(candidate.controller_credential_id,
               freshness.controller_credential_id,
               sizeof(candidate.controller_credential_id));
        memcpy(candidate.controller_token_verifier,
               freshness.controller_token_verifier,
               sizeof(candidate.controller_token_verifier));
        memcpy(candidate.ota_public_key_digest,
               freshness.ota_public_key_digest,
               sizeof(candidate.ota_public_key_digest));
        memcpy(candidate.intended_target_image_digest,
               freshness.authorized_target.image_sha256,
               sizeof(candidate.intended_target_image_digest));
        memcpy(candidate.intended_verified_manifest_digest,
               freshness.authorized_target.verified_manifest_sha256,
               sizeof(candidate.intended_verified_manifest_digest));
        candidate.production_hardware_lockdown_complete = true;
        admission.binding_ = candidate;
        admission.valid_ = true;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++rescue_pre_tls_admission_serial_;
        admission.issuer_ = this;
        admission.issuer_serial_ = rescue_pre_tls_admission_serial_;
        admission.authority_consumer_ =
            &AtomicMigrationAuthorityStore::
                consumeRescueOtaPreTlsSessionAdmissionThunk;
        binding = candidate;
        rescue_pre_tls_binding_ = candidate;
        rescue_pre_tls_admission_outstanding_ = true;
        rescue_pre_tls_boot_session_nonce_ = freshness.boot_session_nonce;
        rescue_pre_tls_observation_sequence_ =
            freshness.observation_sequence;
        mutation_reservation_ =
            MutationReservation::RescueOtaPreTlsAdmissionPending;
    } else if (replacing) {
        mutation_reservation_ =
            MutationReservation::RescueOtaPreTlsAdmissionPending;
    }

    runtime_evidence.clear();
    lifecycle_attestation.clear();
    CryptoProvider::secureZero(&expected_root, sizeof(expected_root));
    CryptoProvider::secureZero(&freshness, sizeof(freshness));
    CryptoProvider::secureZero(target_authorization,
                               sizeof(target_authorization));
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    return status;
}

bool AtomicMigrationAuthorityStore::
consumeRescueOtaPreTlsSessionAdmissionThunk(
    RescueOtaSessionAdmission &admission,
    RescueOtaSessionBinding &binding
) {
    AtomicMigrationAuthorityStore *const issuer = admission.issuer_;
    if (issuer == nullptr) {
        CryptoProvider::secureZero(&binding, sizeof(binding));
        admission.valid_ = false;
        admission.issuer_ = nullptr;
        admission.issuer_serial_ = 0;
        admission.authority_consumer_ = nullptr;
        CryptoProvider::secureZero(&admission.binding_,
                                   sizeof(admission.binding_));
        return false;
    }
    return issuer->consumeRescueOtaPreTlsSessionAdmissionBinding(
        admission, binding);
}

bool AtomicMigrationAuthorityStore::
consumeRescueOtaPreTlsSessionAdmissionBinding(
    RescueOtaSessionAdmission &admission,
    RescueOtaSessionBinding &binding
) {
    CryptoProvider::secureZero(&binding, sizeof(binding));
    const bool current_serial = rescue_pre_tls_admission_outstanding_ &&
        admission.valid_ && admission.issuer_ == this &&
        admission.issuer_serial_ == rescue_pre_tls_admission_serial_ &&
        admission.authority_consumer_ ==
            &AtomicMigrationAuthorityStore::
                consumeRescueOtaPreTlsSessionAdmissionThunk;
    const bool return_recovery = current_.ota_journal.phase ==
        MigrationBoundOtaPhase::RescueReturnRecoveryMaintenanceConfirmed;
    const bool accepted = current_serial && observed_ && loaded_ &&
        !quarantined_ &&
        mutation_reservation_ ==
            MutationReservation::RescueOtaPreTlsAdmissionPending &&
        current_.phase == MigrationPhase::CutoverArmed &&
        (rescueMaintenanceReceiptPhase(current_.maintenance_ota.phase) ||
         return_recovery) &&
        admission.issuer_serial_ == admission.binding_.authority_serial &&
        rescue_pre_tls_boot_session_nonce_ ==
            admission.binding_.boot_session_nonce &&
        rescue_pre_tls_observation_sequence_ != 0 &&
        admission.binding_.maintenance_intent_generation ==
            current_.maintenance_intent.generation &&
        admission.binding_.frozen_state_generation ==
            current_.source.storage_generation &&
        admission.binding_.board_epoch == current_.board_epoch &&
        bytesEqual(admission.binding_.board_id, current_.board_id,
                   sizeof(admission.binding_.board_id)) &&
        bytesEqual(admission.binding_.rescue_image_digest,
                   current_.rescue.image_sha256,
                   sizeof(admission.binding_.rescue_image_digest)) &&
        bytesEqual(admission.binding_.frozen_state_root,
                   current_.source.image_sha256,
                   sizeof(admission.binding_.frozen_state_root)) &&
        rescueOtaBindingEqual(admission.binding_,
                              rescue_pre_tls_binding_);

    if (accepted) binding = admission.binding_;
    if (current_serial) {
        rescue_pre_tls_admission_outstanding_ = false;
        if (!accepted) {
            CryptoProvider::secureZero(&rescue_pre_tls_binding_,
                                       sizeof(rescue_pre_tls_binding_));
        }
    }
    admission.valid_ = false;
    admission.issuer_ = nullptr;
    admission.issuer_serial_ = 0;
    admission.authority_consumer_ = nullptr;
    CryptoProvider::secureZero(&admission.binding_,
                               sizeof(admission.binding_));
    if (accepted) {
        rescue_pre_tls_consumed_serial_ =
            rescue_pre_tls_admission_serial_;
        rescue_pre_tls_consumed_record_generation_ =
            current_.record_generation;
        memcpy(rescue_pre_tls_consumed_authority_sha256_,
               current_image_sha256_,
               sizeof(rescue_pre_tls_consumed_authority_sha256_));
        mutation_reservation_ = MutationReservation::SideEffectConsumed;
    }
    return accepted;
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::consumeOperationalInstallPermit(
    MigrationOperationalInstallPermit &permit,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationRescueOtaSessionAdmission &admission
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityOperationalInstallWorkingFrame, 4608>
        scoped_frame(working->primary, working->primary_in_use,
                     working->primary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityOperationalInstallWorkingFrame &frame = scoped_frame.get();
    admission.clear();
    const bool current_serial = operational_install_permit_outstanding_ &&
        permit.valid_ && permit.issuer_ == this &&
        permit.issuer_serial_ == operational_install_permit_serial_;
    MigrationAuthorityStatus status = MigrationAuthorityStatus::Ok;
    const bool return_recovery = current_.ota_journal.phase ==
        MigrationBoundOtaPhase::
            RescueReturnRecoveryMaintenanceConfirmed;
    const MigrationOtaJournalIdentity &current_predecessor = return_recovery
        ? current_.ota_journal : current_.maintenance_ota;
    const MigrationReceiptKind current_predecessor_kind = return_recovery
        ? MigrationReceiptKind::Recovery
        : current_.maintenance_ota.phase == MigrationBoundOtaPhase::
                RescueRecoveryMaintenanceConfirmed
            ? MigrationReceiptKind::Recovery
            : MigrationReceiptKind::Maintenance;
    if (!current_serial) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    } else if (quarantined_) {
        status = MigrationAuthorityStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr ||
               bound_journal_ == nullptr) {
        status = MigrationAuthorityStatus::NotLoaded;
    } else if (mutation_reservation_ != MutationReservation::None) {
        status = MigrationAuthorityStatus::IllegalTransition;
    } else if (current_.phase != MigrationPhase::CutoverArmed ||
               permit.observation_serial_ != observation_serial_ ||
               permit.record_generation_ != current_.record_generation ||
               !bytesEqual(permit.authority_image_sha256_,
                           current_image_sha256_, kV5DigestBytes) ||
               permit.predecessor_kind_ != current_predecessor_kind ||
               !otaIdentityEqual(permit.maintenance_receipt_,
                                 current_predecessor) ||
               !rescueEqual(permit.rescue_, current_.rescue) ||
               !rescueEqual(permit.target_primary_partition_,
                            current_.primary_image) ||
               !maintenanceIntentEqual(permit.intent_,
                                       current_.maintenance_intent)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    MigrationLifecycleRootIdentity &expected_root = frame.expected_root;
    MigrationLifecycleState live_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    if (loaded_) {
        expected_root.authority = current_;
        memcpy(expected_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_root.authority_image_sha256));
    }
    if (status == MigrationAuthorityStatus::Ok &&
        (permit.evidence_verifier_ == nullptr ||
         permit.lifecycle_verifier_ == nullptr ||
         !permit.evidence_verifier_->verifyMigrationEvidence(
             MigrationEvidencePurpose::OperationalInstall,
             current_predecessor_kind, current_) ||
         !permit.lifecycle_verifier_->attestMigrationLifecycle(
             expected_root, live_state) ||
         live_state != MigrationLifecycleState::LegacyForbidden)) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }
    MigrationEvidenceVerifier::OperationalInstallFreshness &freshness =
        frame.freshness;
    uint8_t (&target_authorization)[kV5DigestBytes] =
        frame.target_authorization;
    if (status == MigrationAuthorityStatus::Ok) {
        const bool freshness_valid =
            permit.evidence_verifier_->attestOperationalInstallFreshness(
                current_, freshness) &&
            freshness.pre_tls_admission_serial ==
                rescue_pre_tls_consumed_serial_ &&
            freshness.boot_session_nonce != 0 &&
            freshness.boot_session_nonce ==
                rescue_pre_tls_binding_.boot_session_nonce &&
            freshness.observation_sequence != 0 &&
            freshness.observation_sequence >
                rescue_pre_tls_observation_sequence_ &&
            freshness.credential_epoch != 0 &&
            freshness.credential_epoch ==
                rescue_pre_tls_binding_.credential_epoch &&
            freshness.credential_generation != 0 &&
            freshness.credential_generation ==
                rescue_pre_tls_binding_.credential_generation &&
            freshness.credential_key_id != 0 &&
            freshness.credential_key_id ==
                rescue_pre_tls_binding_.credential_key_id &&
            freshness.hardware_observation_sequence != 0 &&
            freshness.hardware_hardening_flags ==
                kMigrationRequiredHardwareHardeningFlags &&
            !bytesAreZero(freshness.session_nonce,
                          sizeof(freshness.session_nonce)) &&
            !bytesAreZero(freshness.tls_transcript_sha256,
                          sizeof(freshness.tls_transcript_sha256)) &&
            !bytesAreZero(freshness.challenge_sha256,
                          sizeof(freshness.challenge_sha256)) &&
            !bytesAreZero(freshness.controller_credential_id,
                          sizeof(freshness.controller_credential_id)) &&
            !bytesAreZero(freshness.controller_token_verifier,
                          sizeof(freshness.controller_token_verifier)) &&
            bytesEqual(freshness.controller_credential_id,
                       rescue_pre_tls_binding_.controller_credential_id,
                       sizeof(freshness.controller_credential_id)) &&
            bytesEqual(freshness.controller_token_verifier,
                       rescue_pre_tls_binding_.controller_token_verifier,
                       sizeof(freshness.controller_token_verifier)) &&
            !bytesAreZero(freshness.hardware_identity_sha256,
                          sizeof(freshness.hardware_identity_sha256)) &&
            bytesEqual(freshness.running_rescue_sha256,
                       current_.rescue.image_sha256,
                       sizeof(freshness.running_rescue_sha256)) &&
            runningCapabilityMatchesRescue(
                freshness.running_rescue_capability, current_.rescue);
        if (!freshness_valid) {
            status = MigrationAuthorityStatus::EvidenceMismatch;
        }
    }
    if (status == MigrationAuthorityStatus::Ok) {
        const MigrationAuthorityStatus authorization_status =
            calculateMigrationOperationalTargetAuthorization(
                freshness.authorized_target, target_authorization);
        if (authorization_status != MigrationAuthorityStatus::Ok) {
            status = authorization_status;
        } else if (!bytesEqual(
                       target_authorization,
                       current_.maintenance_intent.transaction_digest,
                       sizeof(target_authorization)) ||
                   !operationalTargetMatchesPrimaryPartition(
                       freshness.authorized_target,
                       current_.primary_image) ||
                   freshness.authorized_target.secure_version !=
                       current_.secure_floor.
                           observed_hardware_secure_floor ||
                   freshness.authorized_target.software_version <=
                       current_.primary_image.software_version) {
            status = MigrationAuthorityStatus::EvidenceMismatch;
        }
    }
    if (status == MigrationAuthorityStatus::Ok &&
        operational_admission_serial_ == UINT64_MAX) {
        status = MigrationAuthorityStatus::GenerationExhausted;
    }
    if (status == MigrationAuthorityStatus::Ok) {
        ++operational_admission_serial_;
        admission.valid_ = true;
        admission.issuer_ = this;
        admission.issuer_serial_ = operational_admission_serial_;
        MigrationRescueOtaSessionClaims &claims = admission.claims_;
        claims.authority_observation_serial = observation_serial_;
        claims.authority_record_generation = current_.record_generation;
        memcpy(claims.authority_image_sha256, current_image_sha256_,
               sizeof(claims.authority_image_sha256));
        claims.board_epoch = current_.board_epoch;
        memcpy(claims.board_id, current_.board_id,
               sizeof(claims.board_id));
        memcpy(claims.product_id, kRangeLinkOtaProductId,
               sizeof(claims.product_id));
        claims.predecessor_kind = current_predecessor_kind;
        claims.predecessor_receipt = current_predecessor;
        claims.maintenance_intent = current_.maintenance_intent;
        claims.frozen_legacy_source = current_.source;
        claims.running_rescue = current_.rescue;
        claims.primary_partition = current_.primary_image;
        claims.authorized_target = freshness.authorized_target;
        claims.secure_floor = current_.secure_floor;
        claims.lifecycle_state = MigrationLifecycleState::LegacyForbidden;
        claims.freshness = freshness;
        admission.evidence_verifier_ = permit.evidence_verifier_;
        admission.lifecycle_verifier_ = permit.lifecycle_verifier_;
        operational_admission_outstanding_ = true;
        mutation_reservation_ = MutationReservation::RescueOtaAdmissionPending;
    }
    CryptoProvider::secureZero(&expected_root, sizeof(expected_root));
    CryptoProvider::secureZero(&freshness, sizeof(freshness));
    CryptoProvider::secureZero(target_authorization,
                               sizeof(target_authorization));
    permit.clear();
    if (current_serial) operational_install_permit_outstanding_ = false;
    return status;
}

bool AtomicMigrationAuthorityStore::
consumeRescueOtaSessionAdmissionBinding(
    MigrationRescueOtaSessionAdmission &admission,
    const MigrationRescueOtaSessionClaims &expected_claims,
    VerifiedOtaTransaction &verified_transaction,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return false;
    return consumeRescueOtaSessionAdmissionWithWorkingSet(
        admission, expected_claims, verified_transaction,
        workspace, workspace_capacity, working);
}

bool AtomicMigrationAuthorityStore::
consumeRescueOtaSessionAdmissionWithWorkingSet(
    MigrationRescueOtaSessionAdmission &admission,
    const MigrationRescueOtaSessionClaims &expected_claims,
    VerifiedOtaTransaction &verified_transaction,
    uint8_t *workspace,
    size_t workspace_capacity,
    void *private_working_set
) {
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        private_working_set);
    if (working == nullptr) return false;
    ScopedPrivateWorkingFrame<AuthorityConsumeAdmissionWorkingFrame, 4608>
        scoped_frame(working->primary, working->primary_in_use,
                     working->primary_known_zero);
    if (!scoped_frame.valid()) return false;
    AuthorityConsumeAdmissionWorkingFrame &frame = scoped_frame.get();
    OtaJournalTransaction &transaction = frame.transaction;
    const bool transaction_present = verified_transaction.take(transaction);
    const bool current_serial = operational_admission_outstanding_ &&
        admission.valid_ && admission.issuer_ == this &&
        admission.issuer_serial_ == operational_admission_serial_;

    MigrationLifecycleRootIdentity &expected_root = frame.expected_root;
    if (loaded_) {
        expected_root.authority = current_;
        memcpy(expected_root.authority_image_sha256,
               current_image_sha256_,
               sizeof(expected_root.authority_image_sha256));
    }
    MigrationLifecycleState lifecycle_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    MigrationEvidenceVerifier::OperationalInstallFreshness &freshness =
        frame.freshness;
    MigrationRescueOtaSessionClaims &live_claims = frame.live_claims;
    if (loaded_) {
        live_claims.authority_observation_serial = observation_serial_;
        live_claims.authority_record_generation =
            current_.record_generation;
        memcpy(live_claims.authority_image_sha256,
               current_image_sha256_,
               sizeof(live_claims.authority_image_sha256));
        live_claims.board_epoch = current_.board_epoch;
        memcpy(live_claims.board_id, current_.board_id,
               sizeof(live_claims.board_id));
        memcpy(live_claims.product_id, kRangeLinkOtaProductId,
               sizeof(live_claims.product_id));
        const bool return_recovery = current_.ota_journal.phase ==
            MigrationBoundOtaPhase::
                RescueReturnRecoveryMaintenanceConfirmed;
        live_claims.predecessor_kind = return_recovery
            ? MigrationReceiptKind::Recovery
            : current_.maintenance_ota.phase == MigrationBoundOtaPhase::
                    RescueRecoveryMaintenanceConfirmed
                ? MigrationReceiptKind::Recovery
                : MigrationReceiptKind::Maintenance;
        live_claims.predecessor_receipt = return_recovery
            ? current_.ota_journal : current_.maintenance_ota;
        live_claims.maintenance_intent = current_.maintenance_intent;
        live_claims.frozen_legacy_source = current_.source;
        live_claims.running_rescue = current_.rescue;
        live_claims.primary_partition = current_.primary_image;
        live_claims.secure_floor = current_.secure_floor;
        live_claims.lifecycle_state =
            MigrationLifecycleState::LegacyForbidden;
    }

    bool live_evidence = current_serial &&
        admission.evidence_verifier_ != nullptr &&
        admission.lifecycle_verifier_ != nullptr &&
        admission.evidence_verifier_->attestOperationalInstallFreshness(
            current_, freshness) &&
        admission.lifecycle_verifier_->attestMigrationLifecycle(
            expected_root, lifecycle_state) &&
        lifecycle_state == MigrationLifecycleState::LegacyForbidden;
    if (live_evidence) {
        live_claims.authorized_target = freshness.authorized_target;
        live_claims.freshness = freshness;
    }

    MigrationAuthorityStatus storage_status =
        MigrationAuthorityStatus::EvidenceMismatch;
    if (current_serial && observed_ && loaded_ && !quarantined_ &&
        bound_store_ != nullptr && bound_journal_ != nullptr &&
        workspace != nullptr &&
        workspace_capacity >= kMigrationAuthorityCommitRecordBytes) {
        storage_status = storageMatchesCompletedJournal(
            *bound_store_, *bound_journal_, true, active_slot_,
            current_.record_generation, current_image_sha256_,
            journal_loaded_, journal_active_slot_, journal_generation_,
            workspace, workspace_capacity, *working);
    }

    const bool accepted = transaction_present && current_serial &&
        mutation_reservation_ == MutationReservation::RescueOtaAdmissionPending &&
        current_.phase == MigrationPhase::CutoverArmed && live_evidence &&
        storage_status == MigrationAuthorityStatus::Ok &&
        rescueSessionClaimsEqual(admission.claims_, expected_claims) &&
        rescueSessionClaimsEqual(admission.claims_, live_claims) &&
        rescueToOperationalTransactionMatchesClaims(
            transaction, admission.claims_);

    if (current_serial) operational_admission_outstanding_ = false;
    admission.clear();
    if (accepted) {
        // Re-seal the exact authority-vetted transaction for immediate
        // consumption by C2a beginTransactionAfterRescueMaintenance.  The
        // enclosing ProductionRescueOtaInstaller::begin does not return a
        // caller-visible authorization bit between these operations.
        verified_transaction.seal(transaction);
        mutation_reservation_ = MutationReservation::SideEffectConsumed;
        rescue_pre_tls_consumed_serial_ = 0;
        rescue_pre_tls_consumed_record_generation_ = 0;
        CryptoProvider::secureZero(
            rescue_pre_tls_consumed_authority_sha256_,
            sizeof(rescue_pre_tls_consumed_authority_sha256_));
        CryptoProvider::secureZero(&rescue_pre_tls_binding_,
                                   sizeof(rescue_pre_tls_binding_));
    }
    CryptoProvider::secureZero(&transaction, sizeof(transaction));
    CryptoProvider::secureZero(&expected_root, sizeof(expected_root));
    CryptoProvider::secureZero(&freshness, sizeof(freshness));
    CryptoProvider::secureZero(&live_claims, sizeof(live_claims));
    return accepted;
}

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
MigrationAuthorityStatus AtomicMigrationAuthorityStore::
issueRescueValidationBeginPermitForTesting(
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    const OtaJournalRecord &current_journal,
    const OtaTerminalReceipt &compatibility_receipt,
    uint8_t *workspace,
    size_t workspace_capacity,
    RescueValidationBeginPermit &permit
) {
    return issueRescueValidationBeginPermit(
        journal_store, journal_blobs, current_journal,
        compatibility_receipt, workspace, workspace_capacity, permit);
}

bool AtomicMigrationAuthorityStore::
consumeRescueOtaSessionAdmissionForTesting(
    MigrationRescueOtaSessionAdmission &admission,
    const MigrationRescueOtaSessionClaims &expected_claims,
    VerifiedOtaTransaction &verified_transaction,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return consumeRescueOtaSessionAdmissionBinding(
        admission, expected_claims, verified_transaction,
        workspace, workspace_capacity);
}

OtaJournalStatus AtomicMigrationAuthorityStore::
beginRescueToOperationalJournalForTesting(
    MigrationRescueOtaSessionAdmission &admission,
    const MigrationRescueOtaSessionClaims &expected_claims,
    VerifiedOtaTransaction &verified_transaction,
    OtaDurableAuthorityAcceptance &acceptance,
    const OtaTerminalReceipt &maintenance_receipt,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    OtaJournalRecord &journal,
    uint8_t *workspace,
    size_t workspace_capacity,
    OtaTargetWriteIntentPermit &permit
) {
    return beginRescueToOperationalJournal(
        admission, expected_claims, verified_transaction, acceptance,
        maintenance_receipt, journal_store, journal_blobs, journal,
        workspace, workspace_capacity, permit);
}

OtaJournalStatus AtomicMigrationAuthorityStore::
resumeRescueToOperationalJournalForTesting(
    MigrationRescueOtaSessionAdmission &admission,
    const MigrationRescueOtaSessionClaims &expected_claims,
    VerifiedOtaTransaction &verified_transaction,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    OtaJournalRecord &journal,
    uint8_t *workspace,
    size_t workspace_capacity,
    OtaTargetWriteIntentPermit &permit
) {
    return resumeRescueToOperationalJournal(
        admission, expected_claims, verified_transaction, journal_store,
        journal_blobs, journal, workspace, workspace_capacity, permit);
}
#endif

OtaJournalStatus AtomicMigrationAuthorityStore::
beginRescueToOperationalJournal(
    MigrationRescueOtaSessionAdmission &admission,
    const MigrationRescueOtaSessionClaims &expected_claims,
    VerifiedOtaTransaction &verified_transaction,
    OtaDurableAuthorityAcceptance &acceptance,
    const OtaTerminalReceipt &maintenance_receipt,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    OtaJournalRecord &journal,
    uint8_t *workspace,
    size_t workspace_capacity,
    OtaTargetWriteIntentPermit &permit
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return OtaJournalStatus::ResourceLimit;
    permit.clear();
    MigrationReceiptKind receipt_kind = MigrationReceiptKind::Primary;
    MigrationEvidencePurpose evidence_purpose =
        MigrationEvidencePurpose::CompatibilityReceipt;
    const bool acceptance_current = ota_acceptance_outstanding_ &&
        acceptance.valid_ && acceptance.issuer_ == this &&
        acceptance.issuer_serial_ == ota_acceptance_serial_;
    const bool acceptance_exact = acceptance_current && observed_ && loaded_ &&
        !quarantined_ &&
        mutation_reservation_ == MutationReservation::RescueOtaAdmissionPending &&
        acceptance.matches(
            OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
            maintenance_receipt) &&
        ota_acceptance_purpose_ ==
            OtaAuthorityAcceptancePurpose::BeginRescueToOperational &&
        terminalReceiptEqual(ota_acceptance_receipt_, maintenance_receipt) &&
        authorityReceiptBinding(
            current_, maintenance_receipt, receipt_kind, evidence_purpose) &&
        receiptPurposeAllowed(
            current_, receipt_kind,
            OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
            maintenance_receipt);

    if (!acceptance_exact) {
        OtaJournalTransaction discarded = {};
        (void)verified_transaction.take(discarded);
        CryptoProvider::secureZero(&discarded, sizeof(discarded));
        const bool admission_current = operational_admission_outstanding_ &&
            admission.valid_ && admission.issuer_ == this &&
            admission.issuer_serial_ == operational_admission_serial_;
        if (admission_current) operational_admission_outstanding_ = false;
        admission.clear();
        if (acceptance_current) {
            ota_acceptance_outstanding_ = false;
            CryptoProvider::secureZero(
                &ota_acceptance_receipt_, sizeof(ota_acceptance_receipt_));
        }
        acceptance.clear();
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }

    const bool admission_consumed =
        consumeRescueOtaSessionAdmissionWithWorkingSet(
            admission, expected_claims, verified_transaction,
            workspace, workspace_capacity, working);
    if (!admission_consumed) {
        if (acceptance_current) {
            ota_acceptance_outstanding_ = false;
            CryptoProvider::secureZero(
                &ota_acceptance_receipt_, sizeof(ota_acceptance_receipt_));
        }
        acceptance.clear();
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }

    // The admission validator deliberately reserves all mutation after it
    // re-seals the exact transaction.  Convert that reservation only inside
    // this call frame, then let C2a consume the already-cross-checked durable
    // acceptance and publish the first journal mutation immediately.
    mutation_reservation_ = MutationReservation::RescueOtaJournalContinuation;
    const OtaJournalStatus status =
        journal_store.beginTransactionAfterRescueMaintenance(
            journal_blobs, journal, maintenance_receipt, acceptance,
            verified_transaction, permit);
    if (mutation_reservation_ ==
            MutationReservation::RescueOtaJournalContinuation) {
        // Even an unexpected C2a early return remains fail-closed and forces
        // a fresh authority observation before any retry.
        mutation_reservation_ = MutationReservation::SideEffectConsumed;
    }
    return status;
}

OtaJournalStatus AtomicMigrationAuthorityStore::
resumeRescueToOperationalJournal(
    MigrationRescueOtaSessionAdmission &admission,
    const MigrationRescueOtaSessionClaims &expected_claims,
    VerifiedOtaTransaction &verified_transaction,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    OtaJournalRecord &journal,
    uint8_t *workspace,
    size_t workspace_capacity,
    OtaTargetWriteIntentPermit &permit
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return OtaJournalStatus::ResourceLimit;
    permit.clear();
    OtaTargetWriteRetryPermit retry;
    const bool workspace_available = workspace != nullptr &&
        workspace_capacity >= kMigrationAuthorityCommitRecordBytes;
    const bool admission_consumed =
        consumeRescueOtaSessionAdmissionWithWorkingSet(
            admission, expected_claims, verified_transaction,
            workspace, workspace_capacity, working);
    OtaJournalTransaction transaction = {};
    const bool transaction_present = verified_transaction.take(transaction);
    struct TransactionClear final {
        OtaJournalTransaction &transaction;
        ~TransactionClear() {
            CryptoProvider::secureZero(&transaction, sizeof(transaction));
        }
    } clear_transaction{transaction};
    if (!workspace_available) return OtaJournalStatus::ResourceLimit;
    if (!admission_consumed || !transaction_present) {
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    if (!journal_store.loaded_ || journal_store.quarantined_ ||
        journal_store.recovered_from_corrupt_peer_ ||
        journal_store.bound_store_ != &journal_blobs ||
        journal_store.currentMatchesLoaded(journal) != OtaJournalStatus::Ok ||
        journal.phase != OtaJournalPhase::TargetWriteIntent ||
        journal.schema_version != kOtaJournalSchemaVersion ||
        !rescueToOperationalTransactionMatchesClaims(
            journal.transaction, expected_claims) ||
        !rescueToOperationalTransactionMatchesClaims(
            transaction, expected_claims)) {
        return journal_store.recovered_from_corrupt_peer_
            ? OtaJournalStatus::RepairRequired
            : OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    const OtaJournalStatus physical =
        journal_store.verifyActiveSlotUnchanged(journal_blobs);
    if (physical != OtaJournalStatus::Ok) return physical;

    retry.valid_ = true;
    retry.authority_issuer_ = this;
    retry.journal_issuer_ = &journal_store;
    retry.store_ = &journal_blobs;
    retry.journal_observation_serial_ = journal_store.observation_serial_;
    retry.journal_generation_ = journal.generation;
    retry.predecessor_receipt_ = journal.transaction.predecessor_receipt;
    memcpy(retry.transaction_digest_,
           journal.transaction.transaction_digest,
           sizeof(retry.transaction_digest_));
    return journal_store.resumeTargetWriteIntent(
        journal_blobs, journal, retry, permit);
}

MigrationAuthorityStatus
AtomicMigrationAuthorityStore::issueOtaDurableAuthorityAcceptance(
    MigrationAuthorityBlobStore &store,
    MigrationAuthorityCommitJournal &journal,
    MigrationReceiptKind receipt_kind,
    OtaAuthorityAcceptancePurpose purpose,
    VerifiedOtaTerminalReceipt &verified_receipt,
    V5LoadedCapsuleEvidence *bound_capsule,
    const uint8_t *cutover_legacy_image,
    size_t cutover_legacy_length,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityMetadata &metadata,
    OtaDurableAuthorityAcceptance &acceptance
) {
    PrivateWorkingSetOwner::Lease operation(private_working_set_);
    auto *const working = static_cast<AuthorityPrivateWorkingSet *>(
        operation.get());
    if (working == nullptr) return MigrationAuthorityStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<AuthorityOtaAcceptanceOuterFrame, 1792>
        scoped_frame(working->outer, working->outer_in_use,
                     working->outer_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityOtaAcceptanceOuterFrame &frame = scoped_frame.get();
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    // Token destruction is deliberately storage-free and cannot callback
    // into a possibly dead issuer.  A fresh proof therefore supersedes any
    // dropped volatile binding by serial.
    ota_acceptance_outstanding_ = false;
    CryptoProvider::secureZero(&ota_acceptance_receipt_,
                               sizeof(ota_acceptance_receipt_));
    acceptance.clear();
    OtaTerminalReceipt &receipt = frame.receipt;
    uint64_t boot_session_nonce = 0;
    uint64_t observation_sequence = 0;
    const bool proof_taken = verified_receipt.take(
        receipt, boot_session_nonce, observation_sequence);
    if (!proof_taken || boot_session_nonce == 0 ||
        observation_sequence == 0) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    if (quarantined_ || !observed_ || !loaded_ ||
        bound_store_ != &store || bound_journal_ != &journal) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        if (quarantined_) return MigrationAuthorityStatus::Quarantined;
        if (!observed_ || !loaded_ || bound_store_ != &store ||
            bound_journal_ != &journal) {
            return MigrationAuthorityStatus::NotLoaded;
        }
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (mutation_reservation_ != MutationReservation::None) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (ota_acceptance_serial_ == UINT64_MAX) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return MigrationAuthorityStatus::GenerationExhausted;
    }

    MigrationAuthorityRecord &successor = frame.successor;
    MigrationAuthorityStatus status =
        buildMigrationAuthorityReceiptSuccessor(
            current_, receipt, successor);
    MigrationReceiptKind derived_kind = MigrationReceiptKind::Primary;
    MigrationEvidencePurpose derived_purpose =
        MigrationEvidencePurpose::CompatibilityReceipt;
    if (status == MigrationAuthorityStatus::Ok &&
        (!authorityReceiptBinding(
             successor, receipt, derived_kind, derived_purpose) ||
         derived_kind != receipt_kind ||
         !receiptPurposeAllowed(
             successor, receipt_kind, purpose, receipt))) {
        status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    (void)derived_purpose;
    if (status != MigrationAuthorityStatus::Ok) {
        if (bound_capsule != nullptr) bound_capsule->clear();
        CryptoProvider::secureZero(&successor, sizeof(successor));
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return status;
    }

    if (successor.record_generation != current_.record_generation) {
        ota_receipt_commit_authorized_ = true;
        status = commitWithWorkingSet(
            store, journal, successor, bound_capsule,
            cutover_legacy_image, cutover_legacy_length, nullptr,
            workspace, workspace_capacity, metadata, working);
        ota_receipt_commit_authorized_ = false;
    } else {
        if (current_.phase == MigrationPhase::Legacy) {
            if (bound_capsule != nullptr || cutover_legacy_image != nullptr ||
                cutover_legacy_length != 0) {
                if (bound_capsule != nullptr) bound_capsule->clear();
                status = MigrationAuthorityStatus::InvalidArgument;
            }
        } else if (bound_capsule == nullptr ||
                   !bound_capsule->valid_ ||
                   bound_capsule->issuer_ == nullptr ||
                   workspace == nullptr ||
                   workspace_capacity < kV5CapsuleMaximumBytes) {
            if (bound_capsule != nullptr) bound_capsule->clear();
            status = workspace == nullptr ||
                    workspace_capacity < kV5CapsuleMaximumBytes
                ? MigrationAuthorityStatus::ResourceLimit
                : MigrationAuthorityStatus::CapsuleMismatch;
        } else {
            V5CapsuleMetadata &capsule = frame.capsule;
            capsule = bound_capsule->metadata_;
            const uint8_t capsule_slot = bound_capsule->slot_;
            if (validateAuthorityCapsuleBinding(
                    current_, capsule, capsule_slot) !=
                    MigrationAuthorityStatus::Ok) {
                bound_capsule->clear();
                status = MigrationAuthorityStatus::CapsuleMismatch;
            } else {
                AtomicV5CapsuleStore *const capsule_issuer =
                    bound_capsule->issuer_;
                const V5CapsuleStatus capsule_status =
                    capsule_issuer->consumeLoadedEvidence(
                        *bound_capsule, capsule, capsule_slot,
                        workspace, workspace_capacity);
                status = capsule_status == V5CapsuleStatus::Ok
                    ? MigrationAuthorityStatus::Ok
                    : capsule_status == V5CapsuleStatus::ResourceLimit
                        ? MigrationAuthorityStatus::ResourceLimit
                        : capsule_status == V5CapsuleStatus::IoFailure
                            ? MigrationAuthorityStatus::IoFailure
                            : MigrationAuthorityStatus::CapsuleMismatch;
            }
            if (status == MigrationAuthorityStatus::Ok &&
                current_.phase == MigrationPhase::Active) {
                const V5CapsuleStatus source_status =
                    verifyLegacySourceImageForV5(
                        cutover_legacy_image, cutover_legacy_length,
                        current_.source);
                if (source_status != V5CapsuleStatus::Ok) {
                    status = source_status == V5CapsuleStatus::ResourceLimit
                        ? MigrationAuthorityStatus::ResourceLimit
                        : source_status == V5CapsuleStatus::HashFailure
                            ? MigrationAuthorityStatus::HashFailure
                            : MigrationAuthorityStatus::SourceMismatch;
                }
            } else if (status == MigrationAuthorityStatus::Ok &&
                       (cutover_legacy_image != nullptr ||
                        cutover_legacy_length != 0)) {
                status = MigrationAuthorityStatus::InvalidArgument;
            }
        }
        if (status == MigrationAuthorityStatus::Ok) {
            status = storageMatchesCompletedJournal(
                store, journal, true, active_slot_,
                current_.record_generation, current_image_sha256_,
                journal_loaded_, journal_active_slot_, journal_generation_,
                workspace, workspace_capacity, *working);
        }
        if (status == MigrationAuthorityStatus::Ok) {
            metadata.slot = active_slot_;
            metadata.record_generation = current_.record_generation;
            metadata.phase = current_.phase;
            memcpy(metadata.image_sha256, current_image_sha256_,
                   sizeof(metadata.image_sha256));
        }
    }
    CryptoProvider::secureZero(&successor, sizeof(successor));
    if (status != MigrationAuthorityStatus::Ok) {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return status;
    }

    derived_kind = MigrationReceiptKind::Primary;
    derived_purpose = MigrationEvidencePurpose::CompatibilityReceipt;
    if (!authorityReceiptBinding(
            current_, receipt, derived_kind, derived_purpose) ||
        derived_kind != receipt_kind ||
        !receiptPurposeAllowed(
            current_, receipt_kind, purpose, receipt)) {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    status = storageMatchesCompletedJournal(
        store, journal, true, active_slot_, current_.record_generation,
        current_image_sha256_, journal_loaded_, journal_active_slot_,
        journal_generation_, workspace, workspace_capacity, *working);
    if (status != MigrationAuthorityStatus::Ok) {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return status;
    }

    ++ota_acceptance_serial_;
    ota_acceptance_outstanding_ = true;
    ota_acceptance_purpose_ = purpose;
    ota_acceptance_receipt_ = receipt;
    acceptance.seal(this, ota_acceptance_serial_, purpose, receipt);
    const bool sealed = acceptance.valid_;
    CryptoProvider::secureZero(&receipt, sizeof(receipt));
    if (!sealed) {
        ota_acceptance_outstanding_ = false;
        CryptoProvider::secureZero(&ota_acceptance_receipt_,
                                   sizeof(ota_acceptance_receipt_));
        return MigrationAuthorityStatus::EvidenceMismatch;
    }
    return MigrationAuthorityStatus::Ok;
}

bool AtomicMigrationAuthorityStore::
consumeOtaDurableAuthorityAcceptanceBinding(
    OtaDurableAuthorityAcceptance &acceptance,
    OtaAuthorityAcceptancePurpose expected_purpose,
    const OtaTerminalReceipt &expected_receipt
) {
    MigrationReceiptKind kind = MigrationReceiptKind::Primary;
    MigrationEvidencePurpose evidence_purpose =
        MigrationEvidencePurpose::CompatibilityReceipt;
    const bool current_serial = ota_acceptance_outstanding_ &&
        acceptance.valid_ && acceptance.issuer_ == this &&
        acceptance.issuer_serial_ == ota_acceptance_serial_;
    const bool reservation_allowed =
        mutation_reservation_ == MutationReservation::None ||
        (mutation_reservation_ ==
             MutationReservation::RescueOtaJournalContinuation &&
         expected_purpose ==
             OtaAuthorityAcceptancePurpose::BeginRescueToOperational);
    const bool ok = current_serial &&
        reservation_allowed &&
        acceptance.matches(expected_purpose, expected_receipt) &&
        ota_acceptance_purpose_ == expected_purpose &&
        terminalReceiptEqual(ota_acceptance_receipt_, expected_receipt) &&
        observed_ && loaded_ && !quarantined_ &&
        authorityReceiptBinding(
            current_, expected_receipt, kind, evidence_purpose) &&
        receiptPurposeAllowed(
            current_, kind, expected_purpose, expected_receipt);
    if (ok) mutation_reservation_ = MutationReservation::SideEffectConsumed;
    if (current_serial) {
        ota_acceptance_outstanding_ = false;
        CryptoProvider::secureZero(&ota_acceptance_receipt_,
                                   sizeof(ota_acceptance_receipt_));
    }
    acceptance.clear();
    return ok;
}

MigrationAuthorityStatus encodeMigrationAuthority(
    const MigrationAuthorityRecord &record,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
) {
    output_length = 0;
    if (output == nullptr) return MigrationAuthorityStatus::InvalidArgument;
    if (capacity < kMigrationAuthorityRecordBytes) {
        return MigrationAuthorityStatus::ResourceLimit;
    }
    if (!recordFieldsValid(record)) {
        return MigrationAuthorityStatus::InvalidField;
    }
    memset(output, 0, kMigrationAuthorityRecordBytes);
    memcpy(output, kAuthorityMagic, sizeof(kAuthorityMagic));
    writeLe16(output + 4, kMigrationAuthoritySchemaVersion);
    writeLe16(output + 6,
              static_cast<uint16_t>(kMigrationAuthorityRecordBytes));
    writeLe32(output + 8,
              static_cast<uint32_t>(kMigrationAuthorityRecordBytes));
    output[12] = static_cast<uint8_t>(record.ota_journal.phase);
    writeLe64(output + 16, record.record_generation);
    output[24] = static_cast<uint8_t>(record.phase);
    output[25] = record.capsule.slot;
    writeLe16(output + 26, record.required_reader_abi);
    writeLe32(output + 28, record.feature_mask);
    writeLe64(output + 32, record.board_epoch);
    memcpy(output + 40, record.board_id, sizeof(record.board_id));
    memcpy(output + 56, record.activation_id.bytes,
           sizeof(record.activation_id.bytes));
    writeLe64(output + 72, record.capsule.capsule_generation);
    writeLe32(output + 80, record.capsule.encoded_length);
    writeLe16(output + 84, record.source.schema);
    writeLe64(output + 88, record.source.storage_generation);
    writeLe32(output + 96, record.source.encoded_length);
    output[100] = record.rescue.partition_type;
    output[101] = record.rescue.partition_subtype;
    writeLe16(output + 102, record.rescue.reader_abi);
    writeLe32(output + 104, record.rescue.partition_address);
    writeLe32(output + 108, record.rescue.partition_size);
    writeLe32(output + 112, record.rescue.image_length);
    writeLe32(output + 116, record.rescue.secure_version);
    writeLe64(output + 120, record.rescue.software_version);
    writeLe64(output + 128, record.ota_journal.generation);
    memcpy(output + 136, record.capsule.image_sha256,
           sizeof(record.capsule.image_sha256));
    memcpy(output + 168, record.source.image_sha256,
           sizeof(record.source.image_sha256));
    memcpy(output + 200, record.rescue.image_sha256,
           sizeof(record.rescue.image_sha256));
    memcpy(output + 232, record.ota_journal.transaction_digest,
           sizeof(record.ota_journal.transaction_digest));
    writeLe64(output + kAuthorityPayloadGenerationOffset,
              record.capsule.payload_storage_generation);
    output[kAuthorityPrimaryOffset] = record.primary_image.partition_type;
    output[kAuthorityPrimaryOffset + 1U] =
        record.primary_image.partition_subtype;
    writeLe16(output + kAuthorityPrimaryOffset + 2U,
              record.primary_image.reader_abi);
    writeLe32(output + kAuthorityPrimaryOffset + 4U,
              record.primary_image.partition_address);
    writeLe32(output + kAuthorityPrimaryOffset + 8U,
              record.primary_image.partition_size);
    writeLe32(output + kAuthorityPrimaryOffset + 12U,
              record.primary_image.image_length);
    writeLe32(output + kAuthorityPrimaryOffset + 16U,
              record.primary_image.secure_version);
    writeLe64(output + kAuthorityPrimaryOffset + 20U,
              record.primary_image.software_version);
    memcpy(output + kAuthorityPrimaryOffset + 28U,
           record.primary_image.image_sha256,
           sizeof(record.primary_image.image_sha256));
    output[kAuthorityPrimaryOtaPhaseOffset] =
        static_cast<uint8_t>(record.primary_ota.phase);
    writeLe64(output + kAuthorityPrimaryOtaGenerationOffset,
              record.primary_ota.generation);
    memcpy(output + kAuthorityPrimaryOtaDigestOffset,
           record.primary_ota.transaction_digest,
           sizeof(record.primary_ota.transaction_digest));
    writeLe64(output + kAuthorityIntentOffset,
              record.maintenance_intent.generation);
    output[kAuthorityIntentOffset + 8U] =
        record.maintenance_intent.source_partition_type;
    output[kAuthorityIntentOffset + 9U] =
        record.maintenance_intent.source_partition_subtype;
    output[kAuthorityIntentOffset + 10U] =
        record.maintenance_intent.rescue_partition_type;
    output[kAuthorityIntentOffset + 11U] =
        record.maintenance_intent.rescue_partition_subtype;
    writeLe32(output + kAuthorityIntentOffset + 12U,
              record.maintenance_intent.source_partition_address);
    writeLe32(output + kAuthorityIntentOffset + 16U,
              record.maintenance_intent.source_partition_size);
    writeLe32(output + kAuthorityIntentOffset + 20U,
              record.maintenance_intent.rescue_partition_address);
    writeLe32(output + kAuthorityIntentOffset + 24U,
              record.maintenance_intent.rescue_partition_size);
    memcpy(output + kAuthorityIntentDigestOffset,
           record.maintenance_intent.transaction_digest,
           sizeof(record.maintenance_intent.transaction_digest));
    writeLe32(output + kAuthoritySecureFloorOffset,
              record.secure_floor.source_image_secure_version);
    writeLe32(output + kAuthoritySecureFloorOffset + 4U,
              record.secure_floor.observed_hardware_secure_floor);
    output[kAuthorityMaintenanceOtaPhaseOffset] =
        static_cast<uint8_t>(record.maintenance_ota.phase);
    writeLe64(output + kAuthorityMaintenanceOtaGenerationOffset,
              record.maintenance_ota.generation);
    memcpy(output + kAuthorityMaintenanceOtaDigestOffset,
           record.maintenance_ota.transaction_digest,
           sizeof(record.maintenance_ota.transaction_digest));
    writeLe32(output + kAuthorityCrcOffset,
              authorityCrc(output, kMigrationAuthorityRecordBytes));
    output_length = kMigrationAuthorityRecordBytes;
    return MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus decodeMigrationAuthority(
    const uint8_t *input,
    size_t length,
    MigrationAuthorityRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (input == nullptr) return MigrationAuthorityStatus::InvalidArgument;
    if (length > kMigrationAuthorityRecordBytes) {
        return MigrationAuthorityStatus::LengthMismatch;
    }
    // Before the CRC field exists, the record is physically torn.  Once it is
    // present, authenticate the actual byte sequence before interpreting any
    // claimed magic, lengths, schema, or semantic fields.
    if (length < kAuthorityCrcEnd) {
        return MigrationAuthorityStatus::TooShort;
    }
    if (readLe32(input + kAuthorityCrcOffset) !=
        authorityCrc(input, length)) {
        return MigrationAuthorityStatus::CrcMismatch;
    }
    if (length != kMigrationAuthorityRecordBytes) {
        return MigrationAuthorityStatus::LengthMismatch;
    }
    if (memcmp(input, kAuthorityMagic, sizeof(kAuthorityMagic)) != 0) {
        return MigrationAuthorityStatus::BadMagic;
    }
    if (readLe16(input + 6) != kMigrationAuthorityRecordBytes ||
        readLe32(input + 8) != kMigrationAuthorityRecordBytes) {
        return MigrationAuthorityStatus::LengthMismatch;
    }
    // Stable actual length and CRC precede the schema decision so a complete
    // future root is authoritative-but-unsupported, not ordinary corruption.
    if (readLe16(input + 4) != kMigrationAuthoritySchemaVersion) {
        return MigrationAuthorityStatus::UnsupportedSchema;
    }
    if (!bytesAreZero(input + kAuthorityReservedHeaderOffset,
                      kAuthorityReservedHeaderBytes) ||
        !bytesAreZero(input + kAuthorityReservedSourceOffset,
                      kAuthorityReservedSourceBytes) ||
        !bytesAreZero(input + kAuthorityReservedOldCrcOffset,
                      kAuthorityReservedOldCrcBytes) ||
        !bytesAreZero(input + kAuthorityReservedPrimaryOtaOffset,
                      kAuthorityReservedPrimaryOtaBytes) ||
        !bytesAreZero(input + kAuthorityReservedMaintenanceOtaOffset,
                      kAuthorityReservedMaintenanceOtaBytes) ||
        !bytesAreZero(input + kAuthorityReservedTailOffset,
                      kAuthorityReservedTailBytes) ||
        !bytesAreZero(input + kAuthorityReservedAfterCrcOffset,
                      kAuthorityReservedAfterCrcBytes)) {
        return MigrationAuthorityStatus::InvalidField;
    }

    record.ota_journal.phase =
        static_cast<MigrationBoundOtaPhase>(input[12]);
    record.record_generation = readLe64(input + 16);
    record.phase = static_cast<MigrationPhase>(input[24]);
    record.capsule.slot = input[25];
    record.required_reader_abi = readLe16(input + 26);
    record.feature_mask = readLe32(input + 28);
    record.board_epoch = readLe64(input + 32);
    memcpy(record.board_id, input + 40, sizeof(record.board_id));
    memcpy(record.activation_id.bytes, input + 56,
           sizeof(record.activation_id.bytes));
    record.capsule.activation_id = record.activation_id;
    record.capsule.capsule_generation = readLe64(input + 72);
    record.capsule.encoded_length = readLe32(input + 80);
    record.capsule.payload_storage_generation =
        readLe64(input + kAuthorityPayloadGenerationOffset);
    record.source.schema = readLe16(input + 84);
    record.source.storage_generation = readLe64(input + 88);
    record.source.board_epoch = record.board_epoch;
    record.source.encoded_length = readLe32(input + 96);
    record.rescue.partition_type = input[100];
    record.rescue.partition_subtype = input[101];
    record.rescue.reader_abi = readLe16(input + 102);
    record.rescue.partition_address = readLe32(input + 104);
    record.rescue.partition_size = readLe32(input + 108);
    record.rescue.image_length = readLe32(input + 112);
    record.rescue.secure_version = readLe32(input + 116);
    record.rescue.software_version = readLe64(input + 120);
    record.ota_journal.generation = readLe64(input + 128);
    memcpy(record.capsule.image_sha256, input + 136,
           sizeof(record.capsule.image_sha256));
    memcpy(record.source.image_sha256, input + 168,
           sizeof(record.source.image_sha256));
    memcpy(record.rescue.image_sha256, input + 200,
           sizeof(record.rescue.image_sha256));
    memcpy(record.ota_journal.transaction_digest, input + 232,
           sizeof(record.ota_journal.transaction_digest));
    record.primary_image.partition_type = input[kAuthorityPrimaryOffset];
    record.primary_image.partition_subtype =
        input[kAuthorityPrimaryOffset + 1U];
    record.primary_image.reader_abi =
        readLe16(input + kAuthorityPrimaryOffset + 2U);
    record.primary_image.partition_address =
        readLe32(input + kAuthorityPrimaryOffset + 4U);
    record.primary_image.partition_size =
        readLe32(input + kAuthorityPrimaryOffset + 8U);
    record.primary_image.image_length =
        readLe32(input + kAuthorityPrimaryOffset + 12U);
    record.primary_image.secure_version =
        readLe32(input + kAuthorityPrimaryOffset + 16U);
    record.primary_image.software_version =
        readLe64(input + kAuthorityPrimaryOffset + 20U);
    memcpy(record.primary_image.image_sha256,
           input + kAuthorityPrimaryOffset + 28U,
           sizeof(record.primary_image.image_sha256));
    record.primary_ota.phase = static_cast<MigrationBoundOtaPhase>(
        input[kAuthorityPrimaryOtaPhaseOffset]);
    record.primary_ota.generation =
        readLe64(input + kAuthorityPrimaryOtaGenerationOffset);
    memcpy(record.primary_ota.transaction_digest,
           input + kAuthorityPrimaryOtaDigestOffset,
           sizeof(record.primary_ota.transaction_digest));
    record.maintenance_intent.generation =
        readLe64(input + kAuthorityIntentOffset);
    record.maintenance_intent.source_partition_type =
        input[kAuthorityIntentOffset + 8U];
    record.maintenance_intent.source_partition_subtype =
        input[kAuthorityIntentOffset + 9U];
    record.maintenance_intent.rescue_partition_type =
        input[kAuthorityIntentOffset + 10U];
    record.maintenance_intent.rescue_partition_subtype =
        input[kAuthorityIntentOffset + 11U];
    record.maintenance_intent.source_partition_address =
        readLe32(input + kAuthorityIntentOffset + 12U);
    record.maintenance_intent.source_partition_size =
        readLe32(input + kAuthorityIntentOffset + 16U);
    record.maintenance_intent.rescue_partition_address =
        readLe32(input + kAuthorityIntentOffset + 20U);
    record.maintenance_intent.rescue_partition_size =
        readLe32(input + kAuthorityIntentOffset + 24U);
    memcpy(record.maintenance_intent.transaction_digest,
           input + kAuthorityIntentDigestOffset,
           sizeof(record.maintenance_intent.transaction_digest));
    record.secure_floor.source_image_secure_version =
        readLe32(input + kAuthoritySecureFloorOffset);
    record.secure_floor.observed_hardware_secure_floor =
        readLe32(input + kAuthoritySecureFloorOffset + 4U);
    record.maintenance_ota.phase =
        static_cast<MigrationBoundOtaPhase>(
            input[kAuthorityMaintenanceOtaPhaseOffset]);
    record.maintenance_ota.generation =
        readLe64(input + kAuthorityMaintenanceOtaGenerationOffset);
    memcpy(record.maintenance_ota.transaction_digest,
           input + kAuthorityMaintenanceOtaDigestOffset,
           sizeof(record.maintenance_ota.transaction_digest));
    if (!recordFieldsValid(record)) {
        CryptoProvider::secureZero(&record, sizeof(record));
        return MigrationAuthorityStatus::InvalidField;
    }
    return MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus encodeMigrationAuthorityCommit(
    const MigrationAuthorityCommitRecord &record,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
) {
    output_length = 0;
    if (output == nullptr) return MigrationAuthorityStatus::InvalidArgument;
    if (capacity < kMigrationAuthorityCommitRecordBytes) {
        return MigrationAuthorityStatus::ResourceLimit;
    }
    if (!commitRecordFieldsValid(record)) {
        return MigrationAuthorityStatus::InvalidField;
    }
    memset(output, 0, kMigrationAuthorityCommitRecordBytes);
    memcpy(output, kCommitMagic, sizeof(kCommitMagic));
    writeLe16(output + 4, kMigrationAuthorityCommitSchemaVersion);
    writeLe16(output + 6, kMigrationAuthorityCommitHeaderBytes);
    writeLe32(output + 8,
              static_cast<uint32_t>(kMigrationAuthorityCommitRecordBytes));
    writeLe32(output + 12,
              static_cast<uint32_t>(kMigrationAuthorityRecordBytes));
    writeLe64(output + 16, record.journal_generation);
    output[24] = static_cast<uint8_t>(record.state);
    output[25] = record.target_slot;
    output[26] = record.previous_slot;
    output[27] = record.previous_present ? 1U : 0U;
    output[28] = static_cast<uint8_t>(record.previous_phase);
    output[29] = static_cast<uint8_t>(record.next_phase);
    writeLe64(output + 32, record.previous_record_generation);
    writeLe64(output + 40, record.next_record_generation);
    memcpy(output + 48, record.previous_image_sha256,
           sizeof(record.previous_image_sha256));
    memcpy(output + 80, record.next_image_sha256,
           sizeof(record.next_image_sha256));
    memcpy(output + kMigrationAuthorityCommitHeaderBytes,
           record.next_authority_image,
           sizeof(record.next_authority_image));
    writeLe32(output + kCommitCrcOffset,
              commitCrc(output, kMigrationAuthorityCommitRecordBytes));
    output_length = kMigrationAuthorityCommitRecordBytes;
    return MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus decodeMigrationAuthorityCommit(
    const uint8_t *input,
    size_t length,
    MigrationAuthorityCommitRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (input == nullptr) return MigrationAuthorityStatus::InvalidArgument;
    if (length > kMigrationAuthorityCommitRecordBytes) {
        return MigrationAuthorityStatus::LengthMismatch;
    }
    if (length < kCommitCrcEnd) {
        return MigrationAuthorityStatus::TooShort;
    }
    if (readLe32(input + kCommitCrcOffset) != commitCrc(input, length)) {
        return MigrationAuthorityStatus::CrcMismatch;
    }
    if (length != kMigrationAuthorityCommitRecordBytes) {
        return MigrationAuthorityStatus::LengthMismatch;
    }
    if (memcmp(input, kCommitMagic, sizeof(kCommitMagic)) != 0) {
        return MigrationAuthorityStatus::BadMagic;
    }
    if (readLe16(input + 6) != kMigrationAuthorityCommitHeaderBytes ||
        readLe32(input + 8) != kMigrationAuthorityCommitRecordBytes ||
        readLe32(input + 12) != kMigrationAuthorityRecordBytes) {
        return MigrationAuthorityStatus::LengthMismatch;
    }
    if (readLe16(input + 4) !=
        kMigrationAuthorityCommitSchemaVersion) {
        return MigrationAuthorityStatus::UnsupportedSchema;
    }
    if (!bytesAreZero(input + kCommitReservedTwoOffset,
                      kCommitReservedTwoBytes) ||
        !bytesAreZero(input + kCommitReservedThreeOffset,
                      kCommitReservedThreeBytes) ||
        !bytesAreZero(input + kCommitReservedFourOffset,
                      kCommitReservedFourBytes)) {
        return MigrationAuthorityStatus::InvalidField;
    }
    if (input[27] > 1U) return MigrationAuthorityStatus::InvalidField;
    record.journal_generation = readLe64(input + 16);
    record.state = static_cast<MigrationAuthorityCommitState>(input[24]);
    record.target_slot = input[25];
    record.previous_slot = input[26];
    record.previous_present = input[27] != 0;
    record.previous_phase = static_cast<MigrationPhase>(input[28]);
    record.next_phase = static_cast<MigrationPhase>(input[29]);
    record.previous_record_generation = readLe64(input + 32);
    record.next_record_generation = readLe64(input + 40);
    memcpy(record.previous_image_sha256, input + 48,
           sizeof(record.previous_image_sha256));
    memcpy(record.next_image_sha256, input + 80,
           sizeof(record.next_image_sha256));
    memcpy(record.next_authority_image,
           input + kMigrationAuthorityCommitHeaderBytes,
           sizeof(record.next_authority_image));
    if (!commitRecordFieldsValid(record)) {
        CryptoProvider::secureZero(&record, sizeof(record));
        return MigrationAuthorityStatus::InvalidField;
    }
    return MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus calculateMigrationOperationalTargetAuthorization(
    const MigrationOperationalTargetIdentity &target,
    uint8_t output[kV5DigestBytes]
) {
    if (output == nullptr) return MigrationAuthorityStatus::InvalidArgument;
    CryptoProvider::secureZero(output, kV5DigestBytes);
    if (!operationalTargetIdentityValid(target)) {
        return MigrationAuthorityStatus::InvalidField;
    }
    uint8_t canonical[kOperationalTargetCanonicalBytes] = {};
    encodeOperationalTargetCanonical(target, canonical);
    const ByteSpan spans[] = {
        {kOperationalTargetAuthorizationDomain,
         sizeof(kOperationalTargetAuthorizationDomain) - 1U},
        {canonical, sizeof(canonical)},
    };
    const CryptoStatus status = CryptoProvider::sha256(spans, 2, output);
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (status == CryptoStatus::Ok) return MigrationAuthorityStatus::Ok;
    CryptoProvider::secureZero(output, kV5DigestBytes);
    return status == CryptoStatus::ResourceLimit
        ? MigrationAuthorityStatus::ResourceLimit
        : MigrationAuthorityStatus::HashFailure;
}

MigrationAuthorityStatus validateMigrationTransition(
    const MigrationAuthorityRecord &current,
    const MigrationAuthorityRecord &next
) {
    if (!recordFieldsValid(current) || !recordFieldsValid(next)) {
        return MigrationAuthorityStatus::InvalidField;
    }
    if (current.record_generation == UINT64_MAX) {
        return MigrationAuthorityStatus::GenerationExhausted;
    }
    if (next.record_generation != current.record_generation + 1U ||
        !recordIdentityStable(current, next)) {
        return MigrationAuthorityStatus::IllegalTransition;
    }
    const uint8_t current_phase = static_cast<uint8_t>(current.phase);
    const uint8_t next_phase = static_cast<uint8_t>(next.phase);
    if (next_phase < current_phase || next_phase > current_phase + 1U ||
        !otaMovesForward(current.ota_journal, next.ota_journal) ||
        !otaMovesForward(current.primary_ota, next.primary_ota) ||
        !otaMovesForward(current.maintenance_ota,
                         next.maintenance_ota)) {
        return MigrationAuthorityStatus::IllegalTransition;
    }

    if (current.phase == MigrationPhase::Legacy) {
        if (next.phase == MigrationPhase::Legacy) {
            const bool primary_retained =
                rescueEmpty(current.primary_image) &&
                rescueEmpty(next.primary_image) &&
                secureFloorEqual(current.secure_floor,
                                 next.secure_floor);
            const bool primary_added =
                rescueEmpty(current.primary_image) &&
                rescueValid(next.primary_image, kMigrationV5ReaderAbi) &&
                current.primary_ota.phase == MigrationBoundOtaPhase::None &&
                (next.primary_ota.phase ==
                     MigrationBoundOtaPhase::CompatibilityBridgeConfirmed ||
                 next.primary_ota.phase ==
                     MigrationBoundOtaPhase::Confirmed) &&
                secureFloorValid(next.secure_floor,
                                 next.primary_image);
            const bool primary_updated =
                !rescueEmpty(current.primary_image) &&
                rescueEmpty(current.rescue) &&
                imageReplacesInSameSlot(current.primary_image,
                                        next.primary_image) &&
                secureFloorEqual(current.secure_floor,
                                 next.secure_floor);
            const bool rollback_retry_completed =
                current.ota_journal.phase == MigrationBoundOtaPhase::
                    CompatibilityRollbackBridgeCompleted &&
                next.ota_journal.phase ==
                    MigrationBoundOtaPhase::Confirmed &&
                rescueValid(current.rescue, kMigrationV5ReaderAbi) &&
                rescueEmpty(next.rescue) &&
                imageReplacesInSameSlot(current.rescue,
                                        next.primary_image) &&
                secureFloorEqual(current.secure_floor,
                                 next.secure_floor);
            return sourceMovesForward(current.source, next.source) &&
                    (primary_retained || primary_added || primary_updated ||
                     rollback_retry_completed)
                ? MigrationAuthorityStatus::Ok
                : MigrationAuthorityStatus::IllegalTransition;
        }
        return next.phase == MigrationPhase::ShadowValidated &&
            sourceEqual(current.source, next.source) &&
            rescueEqual(current.primary_image, next.primary_image) &&
            otaIdentityEqual(current.primary_ota, next.primary_ota) &&
            otaIdentityEqual(current.maintenance_ota,
                             next.maintenance_ota) &&
            secureFloorEqual(current.secure_floor, next.secure_floor) &&
            (current.primary_ota.phase ==
                 MigrationBoundOtaPhase::CompatibilityBridgeConfirmed ||
             current.primary_ota.phase ==
                 MigrationBoundOtaPhase::Confirmed)
            ? MigrationAuthorityStatus::Ok
            : MigrationAuthorityStatus::IllegalTransition;
    }

    if (!v5ActivationIdEqual(current.activation_id, next.activation_id) ||
        current.required_reader_abi != next.required_reader_abi ||
        current.feature_mask != next.feature_mask ||
        !secureFloorEqual(current.secure_floor, next.secure_floor)) {
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (current.phase == MigrationPhase::ShadowValidated) {
        if (next.phase == MigrationPhase::ShadowValidated) {
            return sourceMovesForward(current.source, next.source) &&
                    capsuleMovesForward(current.capsule, next.capsule) &&
                    rescueEqual(current.primary_image,
                                next.primary_image) &&
                    otaIdentityEqual(current.primary_ota,
                                     next.primary_ota) &&
                    otaIdentityEqual(current.maintenance_ota,
                                     next.maintenance_ota)
                ? MigrationAuthorityStatus::Ok
                : MigrationAuthorityStatus::IllegalTransition;
        }
        return next.phase == MigrationPhase::RescueVerified &&
            sourceEqual(current.source, next.source) &&
            capsuleReferenceEqual(current.capsule, next.capsule) &&
            rescueEqual(current.primary_image, next.primary_image) &&
            otaIdentityEqual(current.primary_ota, next.primary_ota)
            && otaIdentityEqual(current.maintenance_ota,
                                next.maintenance_ota)
            ? MigrationAuthorityStatus::Ok
            : MigrationAuthorityStatus::IllegalTransition;
    }

    if (current.phase == MigrationPhase::RescueVerified) {
        if (next.phase == MigrationPhase::RescueVerified) {
            return rescueEqual(current.rescue, next.rescue) &&
                    sourceMovesForward(current.source, next.source) &&
                    capsuleMovesForward(current.capsule, next.capsule) &&
                    rescueEqual(current.primary_image,
                                next.primary_image) &&
                    otaIdentityEqual(current.ota_journal,
                                     next.ota_journal) &&
                    otaIdentityEqual(current.primary_ota,
                                     next.primary_ota) &&
                    otaIdentityEqual(current.maintenance_ota,
                                     next.maintenance_ota)
                ? MigrationAuthorityStatus::Ok
                : MigrationAuthorityStatus::IllegalTransition;
        }
        return next.phase == MigrationPhase::CutoverArmed &&
                rescueEqual(current.rescue, next.rescue) &&
                sourceEqual(current.source, next.source) &&
                capsuleReferenceEqual(current.capsule, next.capsule) &&
                rescueEqual(current.primary_image, next.primary_image) &&
                otaIdentityEqual(current.ota_journal,
                                 next.ota_journal) &&
                otaIdentityEqual(current.primary_ota,
                                 next.primary_ota) &&
                otaIdentityEqual(current.maintenance_ota,
                                 next.maintenance_ota) &&
                maintenanceIntentEmpty(current.maintenance_intent) &&
                maintenanceIntentValid(next.maintenance_intent,
                                       next.primary_image, next.rescue)
            ? MigrationAuthorityStatus::Ok
            : MigrationAuthorityStatus::IllegalTransition;
    }
    if (!sourceEqual(current.source, next.source)) {
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (current.phase == MigrationPhase::CutoverArmed) {
        if (next.phase == MigrationPhase::CutoverArmed) {
            const bool maintenance_advances =
                otaIdentityEqual(current.maintenance_ota,
                                 next.maintenance_ota) ||
                (rescueMaintenanceReceiptPhase(
                     next.maintenance_ota.phase) &&
                 otaMovesForward(current.maintenance_ota,
                                 next.maintenance_ota));
            return rescueEqual(current.rescue, next.rescue) &&
                    rescueEqual(current.primary_image,
                                next.primary_image) &&
                    otaIdentityEqual(current.ota_journal,
                                     next.ota_journal) &&
                    otaIdentityEqual(current.primary_ota,
                                     next.primary_ota) &&
                    capsuleReferenceEqual(current.capsule,
                                          next.capsule) &&
                    maintenanceIntentEqual(current.maintenance_intent,
                                           next.maintenance_intent) &&
                    maintenance_advances
                ? MigrationAuthorityStatus::Ok
                : MigrationAuthorityStatus::IllegalTransition;
        }
        const bool operational_predecessor =
            rescueMaintenanceReceiptPhase(current.maintenance_ota.phase) ||
            current.ota_journal.phase == MigrationBoundOtaPhase::
                RescueReturnRecoveryMaintenanceConfirmed;
        return next.phase == MigrationPhase::Active &&
                rescueEqual(current.rescue, next.rescue) &&
                otaIdentityEqual(current.ota_journal,
                                 next.ota_journal) &&
                operational_predecessor &&
                otaIdentityEqual(current.maintenance_ota,
                                 next.maintenance_ota) &&
                capsuleReferenceEqual(current.capsule, next.capsule) &&
                maintenanceIntentEqual(current.maintenance_intent,
                                       next.maintenance_intent) &&
                imageReplacesInSameSlot(current.primary_image,
                                        next.primary_image) &&
                next.primary_ota.phase ==
                    MigrationBoundOtaPhase::OperationalConfirmed &&
                next.primary_ota.generation >
                    current.primary_ota.generation &&
                !bytesEqual(next.primary_ota.transaction_digest,
                            current.primary_ota.transaction_digest,
                            sizeof(next.primary_ota.transaction_digest))
            ? MigrationAuthorityStatus::Ok
            : MigrationAuthorityStatus::IllegalTransition;
    }
    if (current.phase == MigrationPhase::Active &&
        next.phase == MigrationPhase::Active) {
        const bool state_publication =
            next.capsule.capsule_generation ==
                current.capsule.capsule_generation + 1U &&
            next.capsule.payload_storage_generation ==
                current.capsule.payload_storage_generation + 1U &&
            capsuleMovesForward(current.capsule, next.capsule) &&
            rescueEqual(current.rescue, next.rescue) &&
            rescueEqual(current.primary_image, next.primary_image) &&
            otaIdentityEqual(current.ota_journal, next.ota_journal) &&
            otaIdentityEqual(current.primary_ota, next.primary_ota) &&
            otaIdentityEqual(current.maintenance_ota,
                             next.maintenance_ota) &&
            maintenanceIntentEqual(current.maintenance_intent,
                                   next.maintenance_intent);
        const bool role_rotation =
            capsuleReferenceEqual(current.capsule, next.capsule) &&
            activeRoleSwapMovesForward(current, next);
        if (state_publication || role_rotation) {
            return MigrationAuthorityStatus::Ok;
        }
    }
    return MigrationAuthorityStatus::IllegalTransition;
}

MigrationAuthorityStatus buildMigrationAuthorityReceiptSuccessor(
    const MigrationAuthorityRecord &current,
    const OtaTerminalReceipt &receipt,
    MigrationAuthorityRecord &next
) {
    CryptoProvider::secureZero(&next, sizeof(next));
    if (!recordFieldsValid(current)) {
        return MigrationAuthorityStatus::InvalidField;
    }
    if (!receiptEnvelopeValid(current, receipt)) {
        return MigrationAuthorityStatus::EvidenceMismatch;
    }

    MigrationReceiptKind stored_kind = MigrationReceiptKind::Primary;
    MigrationEvidencePurpose stored_purpose =
        MigrationEvidencePurpose::CompatibilityReceipt;
    if (authorityReceiptBinding(
            current, receipt, stored_kind, stored_purpose)) {
        (void)stored_kind;
        (void)stored_purpose;
        next = current;
        return MigrationAuthorityStatus::Ok;
    }
    if (current.record_generation == UINT64_MAX) {
        return MigrationAuthorityStatus::GenerationExhausted;
    }
    if (secureFloorEmpty(current.secure_floor) ||
        receipt.hardware_secure_floor !=
            current.secure_floor.observed_hardware_secure_floor ||
        receipt.source.secure_version !=
            current.secure_floor.source_image_secure_version ||
        receipt.target.secure_version !=
            current.secure_floor.source_image_secure_version) {
        return MigrationAuthorityStatus::EvidenceMismatch;
    }

    next = current;
    next.record_generation = current.record_generation + 1U;

    if (receipt.phase == OtaJournalPhase::RescueParked &&
        receipt.transaction_kind == OtaTransactionKind::RescueValidation &&
        current.phase == MigrationPhase::ShadowValidated &&
        terminalImageMatchesMigrationIdentity(
            receipt.source, current.primary_image,
            OtaImageRole::CompatibilityOperational,
            OtaTerminalImageState::Valid) &&
        receipt.target.capability.role == OtaImageRole::V5RescueMigrator &&
        receipt.target.state == OtaTerminalImageState::Valid &&
        receiptFrozenRootMatches(current, receipt) &&
        receiptRunningAndBootAre(receipt, receipt.source.partition) &&
        terminalImageToMigrationIdentity(receipt.target, next.rescue)) {
        next.phase = MigrationPhase::RescueVerified;
        next.ota_journal = otaIdentityFromReceipt(
            receipt, MigrationBoundOtaPhase::ParkedRescueConfirmed);
    } else if (receipt.phase ==
                   OtaJournalPhase::RescueReturnRecoveryMaintenance &&
               receipt.transaction_kind ==
                   OtaTransactionKind::RescueValidation &&
               current.phase == MigrationPhase::ShadowValidated &&
               terminalImageMatchesMigrationWithRollbackState(
                   receipt.source, current.primary_image,
                   OtaImageRole::CompatibilityOperational) &&
               receipt.target.capability.role ==
                   OtaImageRole::V5RescueMigrator &&
               receipt.target.state == OtaTerminalImageState::Valid &&
               receiptFrozenRootMatches(current, receipt) &&
               receiptRunningAndBootAre(
                   receipt, receipt.target.partition) &&
               terminalImageToMigrationIdentity(
                   receipt.target, next.rescue)) {
        next.phase = MigrationPhase::RescueVerified;
        next.ota_journal = otaIdentityFromReceipt(
            receipt, MigrationBoundOtaPhase::
                RescueReturnRecoveryMaintenanceConfirmed);
    } else if (receipt.phase == OtaJournalPhase::RescueMaintenance &&
               receipt.transaction_kind == OtaTransactionKind::
                   EnterParkedRescueForMaintenance &&
               current.phase == MigrationPhase::CutoverArmed &&
               receiptSourceAndTargetMatchPreActiveRoot(current, receipt) &&
               receiptRunningAndBootAre(
                   receipt, receipt.target.partition) &&
               receiptContinuesAcceptedParkedRescue(current, receipt)) {
        next.maintenance_ota = otaIdentityFromReceipt(
            receipt, MigrationBoundOtaPhase::RescueMaintenanceConfirmed);
    } else if (receipt.phase ==
                   OtaJournalPhase::RescueRecoveryMaintenance &&
               receipt.transaction_kind ==
                   OtaTransactionKind::RescueToOperational &&
               current.phase == MigrationPhase::CutoverArmed &&
               terminalImageMatchesMigrationIdentity(
                   receipt.source, current.rescue,
                   OtaImageRole::V5RescueMigrator,
                   OtaTerminalImageState::Valid) &&
               terminalImagePartitionMatchesMigration(
                   receipt.target, current.primary_image,
                   OtaImageRole::V5Operational) &&
               (receipt.target.state == OtaTerminalImageState::Invalid ||
                receipt.target.state == OtaTerminalImageState::Aborted) &&
               receiptFrozenRootMatches(current, receipt) &&
               receiptRunningAndBootAre(
                   receipt, receipt.source.partition)) {
        next.maintenance_ota = otaIdentityFromReceipt(
            receipt, MigrationBoundOtaPhase::
                RescueRecoveryMaintenanceConfirmed);
    } else if (receipt.phase == OtaJournalPhase::Confirmed &&
               receipt.transaction_kind ==
                   OtaTransactionKind::RescueToOperational &&
               current.phase == MigrationPhase::CutoverArmed &&
               terminalImageMatchesMigrationIdentity(
                   receipt.source, current.rescue,
                   OtaImageRole::V5RescueMigrator,
                   OtaTerminalImageState::Valid) &&
               receipt.target.capability.role ==
                   OtaImageRole::V5Operational &&
               receipt.target.state == OtaTerminalImageState::Valid &&
               receiptFrozenRootMatches(current, receipt) &&
               receiptRunningAndBootAre(
                   receipt, receipt.target.partition) &&
               terminalImageToMigrationIdentity(
                   receipt.target, next.primary_image) &&
               imageReplacesInSameSlot(
                   current.primary_image, next.primary_image)) {
        next.phase = MigrationPhase::Active;
        next.primary_ota = otaIdentityFromReceipt(
            receipt, MigrationBoundOtaPhase::OperationalConfirmed);
    } else if (receipt.phase == OtaJournalPhase::Confirmed &&
               receipt.transaction_kind ==
                   OtaTransactionKind::CompatibilityUpdate &&
               current.phase == MigrationPhase::Legacy &&
               current.ota_journal.phase == MigrationBoundOtaPhase::
                   CompatibilityRollbackBridgeCompleted &&
               terminalImageMatchesMigrationIdentity(
                   receipt.source, current.primary_image,
                   OtaImageRole::CompatibilityOperational,
                   OtaTerminalImageState::Valid) &&
               receipt.target.capability.role ==
                   OtaImageRole::CompatibilityOperational &&
               receipt.target.state == OtaTerminalImageState::Valid &&
               receiptRunningAndBootAre(
                   receipt, receipt.target.partition) &&
               receipt.persistent_state_generation >
                   current.source.storage_generation &&
               receipt.persistent_installed_software_version ==
                   receipt.target.software_version &&
               receipt.persistent_minimum_secure_version ==
                   current.secure_floor.source_image_secure_version &&
               terminalImageToMigrationIdentity(
                   receipt.target, next.primary_image) &&
               imageReplacesInSameSlot(
                   current.rescue, next.primary_image)) {
        next.source.storage_generation =
            receipt.persistent_state_generation;
        memcpy(next.source.image_sha256,
               receipt.persistent_state_digest,
               sizeof(next.source.image_sha256));
        CryptoProvider::secureZero(&next.rescue, sizeof(next.rescue));
        next.ota_journal = otaIdentityFromReceipt(
            receipt, MigrationBoundOtaPhase::Confirmed);
        next.primary_ota = next.ota_journal;
    } else {
        CryptoProvider::secureZero(&next, sizeof(next));
        return MigrationAuthorityStatus::IllegalTransition;
    }

    const MigrationAuthorityStatus transition =
        validateMigrationTransition(current, next);
    if (transition != MigrationAuthorityStatus::Ok) {
        CryptoProvider::secureZero(&next, sizeof(next));
    }
    return transition;
}

MigrationAuthorityStatus validateAuthorityCapsuleBinding(
    const MigrationAuthorityRecord &authority,
    const V5CapsuleMetadata &capsule,
    uint8_t capsule_slot
) {
    if (!recordFieldsValid(authority)) {
        return MigrationAuthorityStatus::InvalidField;
    }
    if (authority.phase == MigrationPhase::Legacy) {
        return MigrationAuthorityStatus::InvalidArgument;
    }
    if (!capsuleMetadataValid(capsule) ||
        capsule_slot != authority.capsule.slot ||
        capsule.capsule_generation !=
            authority.capsule.capsule_generation ||
        capsule.payload_storage_generation !=
            authority.capsule.payload_storage_generation ||
        capsule.encoded_length != authority.capsule.encoded_length ||
        capsule.board_epoch != authority.board_epoch ||
        capsule.feature_mask != authority.feature_mask ||
        !v5ActivationIdEqual(capsule.activation_id,
                             authority.activation_id) ||
        !bytesEqual(capsule.board_id, authority.board_id,
                    sizeof(authority.board_id)) ||
        !sourceEqual(capsule.source, authority.source) ||
        !bytesEqual(capsule.image_sha256,
                    authority.capsule.image_sha256,
                    sizeof(authority.capsule.image_sha256))) {
        return MigrationAuthorityStatus::CapsuleMismatch;
    }
    return MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus validatePhase2V5MaintenanceRoot(
    const MigrationAuthorityRecord &authority,
    MigrationLifecycleState lifecycle_state,
    const V5CapsuleMetadata &capsule,
    uint8_t capsule_slot,
    const PersistentState &decoded_state
) {
    if (authority.phase != MigrationPhase::CutoverArmed) {
        return MigrationAuthorityStatus::IllegalTransition;
    }
    if (lifecycle_state != MigrationLifecycleState::LegacyForbidden) {
        return MigrationAuthorityStatus::LifecycleFailure;
    }
    const MigrationAuthorityStatus binding =
        validateAuthorityCapsuleBinding(authority, capsule, capsule_slot);
    if (binding != MigrationAuthorityStatus::Ok) return binding;
    if (capsule.source.schema != kPersistentSchemaVersionV4 ||
        capsule.payload_schema != kV5CapsulePayloadSchemaVersion ||
        capsule.payload_storage_generation !=
            capsule.source.storage_generation ||
        decoded_state.storage_generation !=
            capsule.payload_storage_generation ||
        decoded_state.board_epoch != authority.board_epoch ||
        !decoded_state.provisioning.board_identity_provisioned ||
        !bytesEqual(decoded_state.provisioning.board_id.bytes,
                    authority.board_id, sizeof(authority.board_id))) {
        return MigrationAuthorityStatus::SourceMismatch;
    }
    if (!bytesEqual(capsule.payload_sha256,
                    capsule.source.image_sha256,
                    sizeof(capsule.payload_sha256))) {
        return MigrationAuthorityStatus::CapsuleMismatch;
    }
    return MigrationAuthorityStatus::Ok;
}

bool migrationPhaseForbidsLegacyFallback(MigrationPhase phase) {
    return phase == MigrationPhase::CutoverArmed ||
        phase == MigrationPhase::Active;
}

bool migrationAuthorityForbidsLegacyFallback(
    const MigrationAuthorityRecord &authority
) {
    return migrationPhaseForbidsLegacyFallback(authority.phase) ||
        (authority.phase == MigrationPhase::RescueVerified &&
         authority.ota_journal.phase == MigrationBoundOtaPhase::
            RescueReturnRecoveryMaintenanceConfirmed);
}

Phase2Role2ProtectedRoot selectPhase2Role2ProtectedRoot(
    const MigrationAuthorityRecord &authority,
    MigrationLifecycleState lifecycle_state,
    const MigrationBootPolicy &policy,
    bool legacy_root_available
) {
    if (policy.feature_activation_allowed) {
        return Phase2Role2ProtectedRoot::Unavailable;
    }
    if (policy.mode == MigrationBootMode::V5Maintenance &&
        !policy.legacy_fallback_allowed) {
        if (authority.phase == MigrationPhase::CutoverArmed &&
            lifecycle_state == MigrationLifecycleState::LegacyForbidden) {
            return Phase2Role2ProtectedRoot::V5CapsuleReadOnly;
        }
        // This is a bounded pre-cutover return-recovery observation, not
        // permission to boot a legacy runtime.  The exact v4 root remains
        // required so the role-2 image can finish deterministic OTA return.
        if (authority.phase == MigrationPhase::RescueVerified &&
            authority.ota_journal.phase == MigrationBoundOtaPhase::
                RescueReturnRecoveryMaintenanceConfirmed &&
            lifecycle_state == MigrationLifecycleState::LegacyForbidden &&
            legacy_root_available) {
            return Phase2Role2ProtectedRoot::LegacyV4;
        }
        return Phase2Role2ProtectedRoot::Unavailable;
    }
    if (policy.mode != MigrationBootMode::LegacyV4 ||
        !policy.legacy_fallback_allowed ||
        lifecycle_state != MigrationLifecycleState::LegacyPermitted ||
        !legacy_root_available ||
        migrationAuthorityForbidsLegacyFallback(authority)) {
        return Phase2Role2ProtectedRoot::Unavailable;
    }
    if (authority.phase == MigrationPhase::Legacy ||
        authority.phase == MigrationPhase::ShadowValidated ||
        authority.phase == MigrationPhase::RescueVerified) {
        return Phase2Role2ProtectedRoot::LegacyV4;
    }
    return Phase2Role2ProtectedRoot::Unavailable;
}

bool phase2Role2MayStartRescueService(
    Phase2Role2ProtectedRoot protected_root
) {
    return protected_root == Phase2Role2ProtectedRoot::V5CapsuleReadOnly;
}

MigrationLifecycleAttestation::MigrationLifecycleAttestation()
    : valid_(false), issuer_(nullptr), verifier_(nullptr),
      observation_serial_(0), record_generation_(0),
      authority_image_sha256_{},
      state_(MigrationLifecycleState::PristineCompatibilityBootstrap) {}

MigrationLifecycleAttestation::~MigrationLifecycleAttestation() { clear(); }

void MigrationLifecycleAttestation::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool MigrationLifecycleAttestation::valid() const { return valid_; }
MigrationLifecycleState MigrationLifecycleAttestation::state() const {
    return state_;
}

MigrationLegacyMutationPermit::MigrationLegacyMutationPermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      observation_serial_(0), lifecycle_verifier_(nullptr),
      journal_issuer_(nullptr), journal_store_(nullptr),
      action_(MigrationLegacyMutationAction::BeginFlash),
      boot_session_nonce_(0), journal_observation_sequence_(0),
      journal_identity_{}, root_{} {}

MigrationLegacyMutationPermit::~MigrationLegacyMutationPermit() { clear(); }

void MigrationLegacyMutationPermit::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool MigrationLegacyMutationPermit::valid() const { return valid_; }

MigrationLifecycleForbidPermit::MigrationLifecycleForbidPermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      observation_serial_(0), root_{} {}

MigrationLifecycleForbidPermit::~MigrationLifecycleForbidPermit() { clear(); }

void MigrationLifecycleForbidPermit::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool MigrationLifecycleForbidPermit::valid() const { return valid_; }

MigrationPristineCompatibilityBootstrapPermit::
MigrationPristineCompatibilityBootstrapPermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      coordinator_(nullptr), authority_observation_serial_(0),
      authority_root_present_(false), authority_record_generation_(0),
      authority_image_sha256_{},
      purpose_(MigrationPristineMutationPurpose::Normal),
      action_(LegacyOtaBridgeAction::NotApplicable),
      bridge_action_issuer_serial_(0), boot_session_nonce_(0),
      observation_sequence_(0), board_epoch_(0), board_id_{},
      source_state_generation_(0), source_state_digest_{},
      target_state_generation_(0), target_state_digest_{},
      rollback_state_generation_(0), rollback_state_digest_{},
      observed_hardware_secure_floor_(0), bridge_identity_canonical_{},
      bridge_receipt_digest_{} {}

MigrationPristineCompatibilityBootstrapPermit::
~MigrationPristineCompatibilityBootstrapPermit() {
    clear();
}

void MigrationPristineCompatibilityBootstrapPermit::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool MigrationPristineCompatibilityBootstrapPermit::valid() const {
    return valid_;
}

MigrationRuntimeEvidence::MigrationRuntimeEvidence()
    : valid_(false), issuer_(nullptr), verifier_(nullptr),
      observation_serial_(0), record_generation_(0),
      authority_image_sha256_{}, capsule_issuer_(nullptr),
      capsule_store_(nullptr), capsule_{}, rescue_{} {}

MigrationRuntimeEvidence::~MigrationRuntimeEvidence() { clear(); }

void MigrationRuntimeEvidence::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool MigrationRuntimeEvidence::valid() const { return valid_; }

MigrationReceiptResetAcknowledgement::
MigrationReceiptResetAcknowledgement()
    : valid_(false), issuer_(nullptr), issuer_serial_(0), verifier_(nullptr),
      observation_serial_(0), record_generation_(0),
      authority_image_sha256_{},
      receipt_kind_(MigrationReceiptKind::Primary), receipt_{} {}

MigrationReceiptResetAcknowledgement::
~MigrationReceiptResetAcknowledgement() {
    clear();
}

void MigrationReceiptResetAcknowledgement::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool MigrationReceiptResetAcknowledgement::valid() const {
    return valid_;
}

MigrationRescueMaintenancePermit::MigrationRescueMaintenancePermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      evidence_verifier_(nullptr),
      lifecycle_verifier_(nullptr), observation_serial_(0),
      record_generation_(0), authority_image_sha256_{},
      parked_receipt_{}, rescue_{}, intent_{} {}

MigrationRescueMaintenancePermit::~MigrationRescueMaintenancePermit() {
    clear();
}

void MigrationRescueMaintenancePermit::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool MigrationRescueMaintenancePermit::valid() const { return valid_; }

MigrationRescueMaintenanceBootSelectionCapability::
MigrationRescueMaintenanceBootSelectionCapability()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      authority_observation_serial_(0), authority_record_generation_(0),
      authority_image_sha256_{}, evidence_verifier_(nullptr),
      lifecycle_verifier_(nullptr), board_epoch_(0), board_id_{},
      rescue_partition_{}, rescue_image_length_(0),
      rescue_image_sha256_{}, journal_issuer_(nullptr),
      journal_store_(nullptr), journal_observation_serial_(0),
      ota_journal_phase_(OtaJournalPhase::None),
      ota_journal_generation_(0),
      ota_transaction_digest_{}, maintenance_intent_generation_(0),
      maintenance_intent_digest_{}, workspace_(nullptr),
      workspace_capacity_(0) {}

MigrationRescueMaintenanceBootSelectionCapability::
~MigrationRescueMaintenanceBootSelectionCapability() {
    clear();
}

void MigrationRescueMaintenanceBootSelectionCapability::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool MigrationRescueMaintenanceBootSelectionCapability::valid() const {
    return valid_;
}

MigrationOperationalInstallPermit::MigrationOperationalInstallPermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      evidence_verifier_(nullptr),
      lifecycle_verifier_(nullptr), observation_serial_(0),
      record_generation_(0), authority_image_sha256_{},
      predecessor_kind_(MigrationReceiptKind::Maintenance),
      maintenance_receipt_{}, rescue_{}, target_primary_partition_{},
      intent_{} {}

MigrationOperationalInstallPermit::~MigrationOperationalInstallPermit() {
    clear();
}

void MigrationOperationalInstallPermit::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool MigrationOperationalInstallPermit::valid() const { return valid_; }

MigrationRescueOtaSessionAdmission::
MigrationRescueOtaSessionAdmission()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      evidence_verifier_(nullptr), lifecycle_verifier_(nullptr), claims_{} {}

MigrationRescueOtaSessionAdmission::
~MigrationRescueOtaSessionAdmission() {
    clear();
}

void MigrationRescueOtaSessionAdmission::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool MigrationRescueOtaSessionAdmission::valid() const { return valid_; }

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
const MigrationRescueOtaSessionClaims &
MigrationRescueOtaSessionAdmission::claimsForTesting() const {
    return claims_;
}
#endif


namespace {

MigrationAuthorityStatus inspectCommitSlot(
    MigrationAuthorityCommitJournal &journal,
    uint8_t slot,
    uint8_t *workspace,
    size_t workspace_capacity,
    CommitSlotInspection &inspection
) {
    CryptoProvider::secureZero(&inspection, sizeof(inspection));
    inspection.status = MigrationAuthorityStatus::Empty;
    size_t length = 0;
    if (!journal.readCommitSlot(
            slot, workspace, workspace_capacity, length)) {
        inspection.status = MigrationAuthorityStatus::IoFailure;
        return inspection.status;
    }
    if (length == 0) return inspection.status;
    inspection.status = decodeMigrationAuthorityCommit(
        workspace, length, inspection.record);
    if (inspection.status != MigrationAuthorityStatus::Ok) {
        return inspection.status;
    }
    inspection.status = hashImage(
        workspace, length, inspection.image_sha256);
    if (inspection.status != MigrationAuthorityStatus::Ok) {
        return inspection.status;
    }
    inspection.valid = true;
    return inspection.status;
}

bool commitImagesEqual(
    const CommitSlotInspection &left,
    const CommitSlotInspection &right
) {
    return left.record.journal_generation ==
            right.record.journal_generation &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256));
}

bool commitTransitionValid(
    const MigrationAuthorityCommitRecord &older,
    const MigrationAuthorityCommitRecord &newer
) {
    if (older.journal_generation == UINT64_MAX ||
        newer.journal_generation != older.journal_generation + 1U) {
        return false;
    }
    if (older.state == MigrationAuthorityCommitState::Prepared) {
        return newer.state == MigrationAuthorityCommitState::Completed &&
            commitOperationEqual(older, newer);
    }
    return older.state == MigrationAuthorityCommitState::Completed &&
        newer.state == MigrationAuthorityCommitState::Prepared &&
        newer.previous_present &&
        newer.previous_slot == older.target_slot &&
        newer.previous_phase == older.next_phase &&
        newer.previous_record_generation == older.next_record_generation &&
        bytesEqual(newer.previous_image_sha256,
                   older.next_image_sha256,
                   sizeof(newer.previous_image_sha256));
}

MigrationAuthorityStatus selectCommitRecord(
    MigrationAuthorityCommitJournal &journal,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityCommitRecord &selected_record,
    uint8_t &selected_slot,
    AuthorityPrivateWorkingSet &working
) {
    CryptoProvider::secureZero(&selected_record, sizeof(selected_record));
    selected_slot = 0;
    if (workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes) {
        return MigrationAuthorityStatus::ResourceLimit;
    }
    ScopedPrivateWorkingFrame<AuthoritySelectCommitWorkingFrame, 2304>
        scoped_frame(working.tertiary, working.tertiary_in_use,
                     working.tertiary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthoritySelectCommitWorkingFrame &frame = scoped_frame.get();
    CommitSlotInspection (&slots)[2] = frame.slots;
    inspectCommitSlot(journal, 0, workspace, workspace_capacity, slots[0]);
    inspectCommitSlot(journal, 1, workspace, workspace_capacity, slots[1]);
    if (slotFailureBlocksFallback(slots[0].status) ||
        slotFailureBlocksFallback(slots[1].status)) {
        return slotFailureBlocksFallback(slots[0].status)
            ? slots[0].status : slots[1].status;
    }
    if (!slots[0].valid && !slots[1].valid) {
        if (!slotFailureBlocksFallback(slots[0].status) &&
            !slotFailureBlocksFallback(slots[1].status)) {
            // With no valid journal record, an empty/torn/CRC-stale pair is
            // indistinguishable from a power cut before the first PREPARED
            // marker became durable.  Authority roots and the external
            // one-shot lifecycle attestation decide whether bootstrap is
            // actually permitted; valid roots or a consumed lifecycle still
            // make this fail closed.
            return MigrationAuthorityStatus::Empty;
        }
        return MigrationAuthorityStatus::CommitJournalMismatch;
    }
    if (slots[0].valid && slots[1].valid) {
        if (slots[0].record.journal_generation ==
                slots[1].record.journal_generation) {
            if (!commitImagesEqual(slots[0], slots[1])) {
                return MigrationAuthorityStatus::DivergentSlots;
            }
        } else {
            const uint8_t older = slots[0].record.journal_generation <
                    slots[1].record.journal_generation ? 0U : 1U;
            const uint8_t newer = static_cast<uint8_t>(older ^ 1U);
            if (!commitTransitionValid(
                    slots[older].record, slots[newer].record)) {
                return MigrationAuthorityStatus::CommitJournalMismatch;
            }
        }
    } else {
        const uint8_t valid = slots[0].valid ? 0U : 1U;
        const uint8_t peer = static_cast<uint8_t>(valid ^ 1U);
        if (slots[peer].status == MigrationAuthorityStatus::Empty &&
            slots[valid].record.journal_generation != 1U) {
            return MigrationAuthorityStatus::DivergentSlots;
        }
    }
    selected_slot = slots[1].valid &&
        (!slots[0].valid || slots[1].record.journal_generation >
            slots[0].record.journal_generation) ? 1U : 0U;
    size_t readback_length = 0;
    if (!journal.readCommitSlot(
            selected_slot, workspace, workspace_capacity,
            readback_length)) {
        return MigrationAuthorityStatus::IoFailure;
    }
    MigrationAuthorityCommitRecord &readback = frame.readback;
    MigrationAuthorityStatus status = decodeMigrationAuthorityCommit(
        workspace, readback_length, readback);
    uint8_t (&digest)[kV5DigestBytes] = frame.digest;
    if (status == MigrationAuthorityStatus::Ok) {
        status = hashImage(workspace, readback_length, digest);
    }
    const bool matches = status == MigrationAuthorityStatus::Ok &&
        readback.journal_generation ==
            slots[selected_slot].record.journal_generation &&
        bytesEqual(digest, slots[selected_slot].image_sha256,
                   sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    if (!matches) {
        return status == MigrationAuthorityStatus::HashFailure ||
                status == MigrationAuthorityStatus::ResourceLimit
            ? status : MigrationAuthorityStatus::ReadbackFailure;
    }
    selected_record = readback;
    return MigrationAuthorityStatus::Ok;
}

bool authorityInspectionMatches(
    const AuthoritySlotInspection &inspection,
    uint64_t generation,
    const uint8_t expected_sha[kV5DigestBytes]
) {
    return inspection.valid &&
        inspection.record.record_generation == generation &&
        bytesEqual(inspection.metadata.image_sha256, expected_sha,
                   kV5DigestBytes);
}

MigrationAuthorityStatus readExactAuthorityRoot(
    MigrationAuthorityBlobStore &store,
    uint8_t slot,
    uint64_t generation,
    const uint8_t expected_sha[kV5DigestBytes],
    uint8_t *workspace,
    size_t workspace_capacity,
    AuthoritySlotInspection &inspection
) {
    if (slot > 1U) return MigrationAuthorityStatus::InvalidArgument;
    const MigrationAuthorityStatus status = inspectAuthoritySlot(
        store, slot, workspace, workspace_capacity, inspection);
    if (status != MigrationAuthorityStatus::Ok) return status;
    return authorityInspectionMatches(inspection, generation, expected_sha)
        ? MigrationAuthorityStatus::Ok
        : MigrationAuthorityStatus::ReadbackFailure;
}

MigrationAuthorityStatus ensureCompletedCommitReplication(
    MigrationAuthorityCommitJournal &journal,
    uint8_t selected_slot,
    const MigrationAuthorityCommitRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity,
    AuthorityPrivateWorkingSet &working
) {
    if (selected_slot > 1U ||
        record.state != MigrationAuthorityCommitState::Completed) {
        return MigrationAuthorityStatus::CommitJournalMismatch;
    }
    ScopedPrivateWorkingFrame<AuthorityEnsureReplicationWorkingFrame, 3328>
        scoped_frame(working.secondary, working.secondary_in_use,
                     working.secondary_known_zero);
    if (!scoped_frame.valid()) return MigrationAuthorityStatus::ResourceLimit;
    AuthorityEnsureReplicationWorkingFrame &frame = scoped_frame.get();
    const uint8_t peer_slot = static_cast<uint8_t>(selected_slot ^ 1U);
    CommitSlotInspection &peer = frame.peer;
    MigrationAuthorityStatus status = inspectCommitSlot(
        journal, peer_slot, workspace, workspace_capacity, peer);
    const bool exact = status == MigrationAuthorityStatus::Ok &&
        peer.record.journal_generation == record.journal_generation &&
        peer.record.state == MigrationAuthorityCommitState::Completed &&
        commitOperationEqual(peer.record, record);
    if (!exact) {
        if (slotFailureBlocksFallback(status)) return status;
        status = persistCommitRecord(
            journal, peer_slot, record, workspace, workspace_capacity);
        if (status != MigrationAuthorityStatus::Ok) return status;
    }

    MigrationAuthorityCommitRecord &selected = frame.selected;
    uint8_t canonical_slot = 0;
    status = selectCommitRecord(
        journal, workspace, workspace_capacity, selected, canonical_slot,
        working);
    if (status != MigrationAuthorityStatus::Ok) return status;
    return canonical_slot == 0U &&
            selected.state == MigrationAuthorityCommitState::Completed &&
            selected.journal_generation == record.journal_generation &&
            commitOperationEqual(selected, record)
        ? MigrationAuthorityStatus::Ok
        : MigrationAuthorityStatus::CommitJournalMismatch;
}

MigrationAuthorityStatus persistCommitRecord(
    MigrationAuthorityCommitJournal &journal,
    uint8_t slot,
    const MigrationAuthorityCommitRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    size_t encoded_length = 0;
    MigrationAuthorityStatus status = encodeMigrationAuthorityCommit(
        record, workspace, workspace_capacity, encoded_length);
    if (status != MigrationAuthorityStatus::Ok) return status;
    uint8_t expected_digest[kV5DigestBytes] = {};
    status = hashImage(workspace, encoded_length, expected_digest);
    if (status != MigrationAuthorityStatus::Ok) return status;
    const bool write_reported = journal.writeCommitSlot(
        slot, workspace, encoded_length);
    size_t readback_length = 0;
    const bool read_reported = journal.readCommitSlot(
        slot, workspace, workspace_capacity, readback_length);
    MigrationAuthorityCommitRecord readback = {};
    status = read_reported
        ? decodeMigrationAuthorityCommit(
              workspace, readback_length, readback)
        : MigrationAuthorityStatus::IoFailure;
    uint8_t readback_digest[kV5DigestBytes] = {};
    if (status == MigrationAuthorityStatus::Ok) {
        status = hashImage(workspace, readback_length, readback_digest);
    }
    const bool matches = status == MigrationAuthorityStatus::Ok &&
        readback_length == encoded_length &&
        readback.journal_generation == record.journal_generation &&
        bytesEqual(expected_digest, readback_digest,
                   sizeof(expected_digest));
    CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
    CryptoProvider::secureZero(readback_digest, sizeof(readback_digest));
    if (matches) return MigrationAuthorityStatus::Ok;
    if (status == MigrationAuthorityStatus::HashFailure ||
        status == MigrationAuthorityStatus::ResourceLimit) {
        return status;
    }
    (void)write_reported;
    return MigrationAuthorityStatus::RecoveryPending;
}

} // namespace

} // namespace production
} // namespace rangelink
