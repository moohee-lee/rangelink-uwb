#define RANGELINK_PHASE2_C2B_STANDALONE 1
#include "test_support.h"

#include <atomic>
#include <limits.h>
#include <string.h>
#include <thread>
#include <type_traits>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/legacy_ota_bridge.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/migration_operational_intent.h"
#include "rangelink_production/ota_reconciliation.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/private_working_frame.h"
#include "rangelink_production/v5_active_publication.h"

using namespace rangelink::production;

namespace {

constexpr size_t kAuthorityCrcOffset = 504;
constexpr size_t kCommitCrcOffset = 120;

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 17U);
    }
}

void refreshAuthorityCrc(uint8_t *image, size_t length) {
    if (length < kAuthorityCrcOffset + sizeof(uint32_t)) return;
    memset(image + kAuthorityCrcOffset, 0, sizeof(uint32_t));
    writeLe32(image + kAuthorityCrcOffset, crc32(image, length));
}

void refreshCommitCrc(uint8_t *image, size_t length) {
    if (length < kCommitCrcOffset + sizeof(uint32_t)) return;
    memset(image + kCommitCrcOffset, 0, sizeof(uint32_t));
    writeLe32(image + kCommitCrcOffset, crc32(image, length));
}

V5LegacySourceIdentity sampleSource(
    uint16_t schema = kPersistentSchemaVersionV4,
    uint64_t generation = 17,
    uint8_t hash_seed = 0x31
) {
    V5LegacySourceIdentity source = {};
    source.schema = schema;
    source.storage_generation = generation;
    source.board_epoch = UINT64_C(0x1122334455667788);
    source.encoded_length = schema == kPersistentSchemaVersionV3
        ? kLegacyPersistentV3EncodedBytes
        : kLegacyPersistentV4EncodedBytes;
    fillBytes(source.image_sha256, sizeof(source.image_sha256), hash_seed);
    return source;
}

bool makeLegacyFixture(
    uint8_t *image,
    size_t capacity,
    size_t &length,
    V5LegacySourceIdentity &source
) {
    PersistentState state = {};
    initializeEmptyState(state, UINT64_C(0x1122334455667788));
    state.storage_generation = 17;
    state.provisioning.board_identity_provisioned = true;
    fillBytes(state.provisioning.board_id.bytes,
              sizeof(state.provisioning.board_id.bytes), 0x41);
    fillBytes(state.provisioning.board_identity_private_key,
              sizeof(state.provisioning.board_identity_private_key), 0x42);
    state.provisioning.board_identity_public_key[0] = 0x04;
    fillBytes(state.provisioning.board_identity_public_key + 1,
              sizeof(state.provisioning.board_identity_public_key) - 1U,
              0x43);
    if (encodePersistentState(state, image, capacity, length) !=
        StateCodecStatus::Ok) {
        clearPersistentState(state);
        return false;
    }
    const V5CapsuleStatus inspected = inspectLegacySourceForV5(
        image, length, state, source);
    clearPersistentState(state);
    return inspected == V5CapsuleStatus::Ok;
}

V5CapsuleMetadata sampleCapsule(
    const V5LegacySourceIdentity &source,
    uint64_t capsule_generation = 1,
    uint64_t payload_generation = 17,
    uint8_t image_seed = 0x81
) {
    V5CapsuleMetadata capsule = {};
    capsule.capsule_generation = capsule_generation;
    capsule.board_epoch = source.board_epoch;
    fillBytes(capsule.board_id, sizeof(capsule.board_id), 0x41);
    fillBytes(capsule.activation_id.bytes,
              sizeof(capsule.activation_id.bytes), 0x51);
    capsule.source = source;
    capsule.payload_schema = kV5CapsulePayloadSchemaVersion;
    capsule.payload_length = kLegacyPersistentV4EncodedBytes;
    capsule.payload_storage_generation = payload_generation;
    capsule.feature_mask = kV5Phase2FeatureMask;
    fillBytes(capsule.payload_sha256, sizeof(capsule.payload_sha256), 0x61);
    capsule.encoded_length = kV5Phase2CapsuleEncodedBytes;
    fillBytes(capsule.image_sha256, sizeof(capsule.image_sha256), image_seed);
    return capsule;
}

V5CapsuleReference referenceFor(
    const V5CapsuleMetadata &capsule,
    uint8_t slot
) {
    V5CapsuleReference reference = {};
    reference.slot = slot;
    reference.capsule_generation = capsule.capsule_generation;
    reference.payload_storage_generation =
        capsule.payload_storage_generation;
    reference.encoded_length = capsule.encoded_length;
    reference.activation_id = capsule.activation_id;
    memcpy(reference.image_sha256, capsule.image_sha256,
           sizeof(reference.image_sha256));
    return reference;
}

MigrationRescueIdentity sampleRescue(
    uint8_t slot = 1,
    uint8_t digest_seed = 0x91,
    uint64_t software_version = 29
) {
    MigrationRescueIdentity rescue = {};
    rescue.partition_type = kMigrationAppPartitionType;
    rescue.partition_subtype = slot == 0
        ? kMigrationOta0PartitionSubtype
        : kMigrationOta1PartitionSubtype;
    rescue.reader_abi = kMigrationV5ReaderAbi;
    rescue.partition_address = slot == 0
        ? kMigrationOta0PartitionAddress
        : kMigrationOta1PartitionAddress;
    rescue.partition_size = kMigrationOperationalPartitionBytes;
    rescue.image_length = UINT32_C(0x00190000);
    rescue.secure_version = 7;
    rescue.software_version = software_version;
    fillBytes(rescue.image_sha256, sizeof(rescue.image_sha256), digest_seed);
    return rescue;
}

MigrationOtaJournalIdentity confirmedOta(uint64_t generation = 11) {
    MigrationOtaJournalIdentity ota = {};
    ota.generation = generation;
    ota.phase = MigrationBoundOtaPhase::Confirmed;
    fillBytes(ota.transaction_digest, sizeof(ota.transaction_digest), 0xA1);
    return ota;
}

MigrationOtaJournalIdentity parkedRescueOta(uint64_t generation = 12) {
    MigrationOtaJournalIdentity ota = confirmedOta(generation);
    ota.phase = MigrationBoundOtaPhase::ParkedRescueConfirmed;
    ota.transaction_digest[0] ^= 0x5AU;
    return ota;
}

MigrationOtaJournalIdentity operationalOta(uint64_t generation = 13) {
    MigrationOtaJournalIdentity ota = confirmedOta(generation);
    ota.phase = MigrationBoundOtaPhase::OperationalConfirmed;
    ota.transaction_digest[0] ^= 0xA5U;
    return ota;
}

MigrationOtaJournalIdentity rescueMaintenanceOta(
    uint64_t generation = 13
) {
    MigrationOtaJournalIdentity ota = confirmedOta(generation);
    ota.phase = MigrationBoundOtaPhase::RescueMaintenanceConfirmed;
    ota.transaction_digest[0] ^= 0x3CU;
    return ota;
}

MigrationOtaJournalIdentity rescueRecoveryOta(
    uint64_t generation = 14
) {
    MigrationOtaJournalIdentity ota = confirmedOta(generation);
    ota.phase = MigrationBoundOtaPhase::RescueRecoveryMaintenanceConfirmed;
    ota.transaction_digest[0] ^= 0x6CU;
    return ota;
}

MigrationOtaJournalIdentity rescueReturnRecoveryOta(
    uint64_t generation = 12
) {
    MigrationOtaJournalIdentity ota = confirmedOta(generation);
    ota.phase = MigrationBoundOtaPhase::
        RescueReturnRecoveryMaintenanceConfirmed;
    ota.transaction_digest[0] ^= 0xC6U;
    return ota;
}

MigrationMaintenanceIntentIdentity sampleIntent(
    const MigrationRescueIdentity &primary,
    const MigrationRescueIdentity &rescue,
    uint64_t generation = 1,
    uint8_t seed = 0xB1
) {
    MigrationMaintenanceIntentIdentity intent = {};
    intent.generation = generation;
    intent.source_partition_type = primary.partition_type;
    intent.source_partition_subtype = primary.partition_subtype;
    intent.rescue_partition_type = rescue.partition_type;
    intent.rescue_partition_subtype = rescue.partition_subtype;
    intent.source_partition_address = primary.partition_address;
    intent.source_partition_size = primary.partition_size;
    intent.rescue_partition_address = rescue.partition_address;
    intent.rescue_partition_size = rescue.partition_size;
    fillBytes(intent.transaction_digest,
              sizeof(intent.transaction_digest), seed);
    return intent;
}

MigrationOperationalTargetIdentity operationalTarget(
    const MigrationRescueIdentity &image,
    uint8_t manifest_seed = 0xE7
) {
    MigrationOperationalTargetIdentity target = {};
    memcpy(target.product_id, kRangeLinkOtaProductId,
           sizeof(target.product_id));
    target.role = OtaImageRole::V5Operational;
    target.reader_abi = kRangeLinkOtaReaderAbi;
    target.writer_schema = kOtaV5StateSchemaVersion;
    target.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    target.journal_abi = kRangeLinkOtaJournalAbi;
    target.authority_abi = kRangeLinkMigrationAuthorityAbi;
    target.feature_mask = 0;
    target.partition_type = image.partition_type;
    target.partition_subtype = image.partition_subtype;
    target.partition_address = image.partition_address;
    target.partition_size = image.partition_size;
    target.image_length = image.image_length;
    target.verified_image_length = image.image_length;
    target.secure_version = image.secure_version;
    target.software_version = image.software_version;
    memcpy(target.image_sha256, image.image_sha256,
           sizeof(target.image_sha256));
    fillBytes(target.verified_manifest_sha256,
              sizeof(target.verified_manifest_sha256), manifest_seed);
    fillBytes(target.manifest_tbs_sha256,
              sizeof(target.manifest_tbs_sha256),
              static_cast<uint8_t>(manifest_seed + 1U));
    fillBytes(target.ota_transaction_digest,
              sizeof(target.ota_transaction_digest),
              static_cast<uint8_t>(manifest_seed + 2U));
    return target;
}

bool bindOperationalTarget(
    MigrationAuthorityRecord &record,
    const MigrationOperationalTargetIdentity &target
) {
    return calculateMigrationOperationalTargetAuthorization(
               target, record.maintenance_intent.transaction_digest) ==
        MigrationAuthorityStatus::Ok;
}

MigrationEvidenceVerifier::OperationalInstallFreshness
operationalFreshness(
    const MigrationAuthorityRecord &record,
    const MigrationOperationalTargetIdentity &target
) {
    MigrationEvidenceVerifier::OperationalInstallFreshness freshness = {};
    freshness.boot_session_nonce = UINT64_C(0x1029384756ABCDEF);
    freshness.observation_sequence = 41;
    freshness.credential_epoch = 9;
    freshness.credential_generation = 10;
    freshness.credential_key_id = 11;
    fillBytes(freshness.controller_credential_id,
              sizeof(freshness.controller_credential_id), 0x91);
    fillBytes(freshness.controller_token_verifier,
              sizeof(freshness.controller_token_verifier), 0x92);
    fillBytes(freshness.session_nonce, sizeof(freshness.session_nonce), 0xA2);
    fillBytes(freshness.tls_transcript_sha256,
              sizeof(freshness.tls_transcript_sha256), 0xA3);
    fillBytes(freshness.challenge_sha256,
              sizeof(freshness.challenge_sha256), 0xA4);
    memcpy(freshness.running_rescue_sha256, record.rescue.image_sha256,
           sizeof(freshness.running_rescue_sha256));
    memcpy(freshness.running_rescue_capability.product_id,
           kRangeLinkOtaProductId,
           sizeof(freshness.running_rescue_capability.product_id));
    freshness.running_rescue_capability.role =
        OtaImageRole::V5RescueMigrator;
    freshness.running_rescue_capability.reader_abi = record.rescue.reader_abi;
    freshness.running_rescue_capability.writer_schema =
        kPersistentSchemaVersionV4;
    freshness.running_rescue_capability.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    freshness.running_rescue_capability.journal_abi =
        kRangeLinkOtaJournalAbi;
    freshness.running_rescue_capability.authority_abi =
        kRangeLinkMigrationAuthorityAbi;
    freshness.running_rescue_capability.feature_mask = 0;
    freshness.running_rescue_capability.verified_image_length =
        record.rescue.image_length;
    freshness.authorized_target = target;
    freshness.hardware_observation_sequence = 51;
    freshness.hardware_hardening_flags =
        kMigrationRequiredHardwareHardeningFlags;
    fillBytes(freshness.hardware_identity_sha256,
              sizeof(freshness.hardware_identity_sha256), 0xA5);
    return freshness;
}

MigrationEvidenceVerifier::RescueOtaPreTlsFreshness preTlsFreshness(
    const MigrationAuthorityRecord &record,
    const MigrationOperationalTargetIdentity &target,
    uint64_t boot_session_nonce,
    uint64_t observation_sequence
) {
    MigrationEvidenceVerifier::RescueOtaPreTlsFreshness freshness = {};
    const MigrationEvidenceVerifier::OperationalInstallFreshness install =
        operationalFreshness(record, target);
    freshness.boot_session_nonce = boot_session_nonce;
    freshness.observation_sequence = observation_sequence;
    freshness.credential_epoch = install.credential_epoch;
    freshness.credential_generation = install.credential_generation;
    freshness.credential_key_id = install.credential_key_id;
    memcpy(freshness.controller_credential_id,
           install.controller_credential_id,
           sizeof(freshness.controller_credential_id));
    memcpy(freshness.controller_token_verifier,
           install.controller_token_verifier,
           sizeof(freshness.controller_token_verifier));
    freshness.hardware_observation_sequence = 61;
    freshness.board_epoch = record.board_epoch;
    memcpy(freshness.board_id, record.board_id,
           sizeof(freshness.board_id));
    freshness.running_rescue = record.rescue;
    freshness.running_rescue_capability =
        install.running_rescue_capability;
    freshness.primary_partition = record.primary_image;
    freshness.authorized_target = target;
    freshness.maintenance_intent_generation =
        record.maintenance_intent.generation;
    freshness.hardware_hardening_flags =
        kMigrationRequiredHardwareHardeningFlags;
    fillBytes(freshness.hardware_identity_sha256,
              sizeof(freshness.hardware_identity_sha256), 0xB1);
    freshness.running_from_rescue = true;
    freshness.compiled_role2_descriptor_verified = true;
    freshness.hardware_security_production_authorization_allowed = true;
    freshness.product_ca_path_verified_against_compiled_anchor = true;
    freshness.single_board_uri_san_verified = true;
    freshness.stored_sta_profile_present = true;
    freshness.stored_sta_associated = true;
    freshness.active_normal_services = 0;
    fillBytes(freshness.discovery_scope_hash,
              sizeof(freshness.discovery_scope_hash), 0xB2);
    fillBytes(freshness.product_ca_spki_digest,
              sizeof(freshness.product_ca_spki_digest), 0xB3);
    fillBytes(freshness.tls_uri_san_digest,
              sizeof(freshness.tls_uri_san_digest), 0xB4);
    fillBytes(freshness.ota_public_key_digest,
              sizeof(freshness.ota_public_key_digest), 0xB5);
    return freshness;
}

OtaImageCapabilityBinding receiptCapability(
    OtaImageRole role,
    uint32_t image_size
) {
    OtaImageCapabilityBinding capability = {};
    memcpy(capability.product_id, kRangeLinkOtaProductId,
           sizeof(capability.product_id));
    capability.role = role;
    capability.reader_abi = kRangeLinkOtaReaderAbi;
    capability.writer_schema = role == OtaImageRole::V5Operational
        ? kOtaV5StateSchemaVersion : kPersistentSchemaVersionV4;
    capability.readable_schema_mask = role == OtaImageRole::V5Operational
        ? otaReadableSchemaBit(kPersistentSchemaVersionV4) |
              otaReadableSchemaBit(kOtaV5StateSchemaVersion)
        : otaReadableSchemaBit(kPersistentSchemaVersionV3) |
              otaReadableSchemaBit(kPersistentSchemaVersionV4);
    if (role == OtaImageRole::V5RescueMigrator) {
        capability.readable_schema_mask |=
            otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    }
    capability.journal_abi = kRangeLinkOtaJournalAbi;
    capability.authority_abi = kRangeLinkMigrationAuthorityAbi;
    capability.feature_mask = 0;
    capability.verified_image_length = image_size;
    return capability;
}

OtaPartitionIdentity receiptPartition(
    const MigrationRescueIdentity &image
) {
    OtaPartitionIdentity partition = {};
    partition.slot = image.partition_subtype == kMigrationOta0PartitionSubtype
        ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
    partition.address = image.partition_address;
    partition.size = image.partition_size;
    return partition;
}

OtaJournalTransaction rescueToOperationalTransactionForTest(
    const MigrationRescueOtaSessionClaims &claims
) {
    OtaJournalTransaction transaction = {};
    transaction.kind = OtaTransactionKind::RescueToOperational;
    memcpy(transaction.transaction_digest,
           claims.authorized_target.ota_transaction_digest,
           sizeof(transaction.transaction_digest));
    memcpy(transaction.board_id, claims.board_id,
           sizeof(transaction.board_id));
    transaction.source_partition = receiptPartition(claims.running_rescue);
    transaction.target_partition.slot =
        claims.authorized_target.partition_subtype ==
                kMigrationOta0PartitionSubtype
            ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
    transaction.target_partition.address =
        claims.authorized_target.partition_address;
    transaction.target_partition.size =
        claims.authorized_target.partition_size;
    transaction.source_image_size = claims.running_rescue.image_length;
    transaction.target_image_size = claims.authorized_target.image_length;
    transaction.source_software_version =
        claims.running_rescue.software_version;
    transaction.target_software_version =
        claims.authorized_target.software_version;
    transaction.source_secure_version =
        claims.secure_floor.observed_hardware_secure_floor;
    transaction.source_minimum_secure_version =
        claims.secure_floor.source_image_secure_version;
    transaction.target_secure_version =
        claims.authorized_target.secure_version;
    memcpy(transaction.source_image_digest,
           claims.running_rescue.image_sha256,
           sizeof(transaction.source_image_digest));
    memcpy(transaction.target_image_digest,
           claims.authorized_target.image_sha256,
           sizeof(transaction.target_image_digest));
    transaction.source_capability =
        claims.freshness.running_rescue_capability;
    transaction.target_capability = receiptCapability(
        OtaImageRole::V5Operational,
        claims.authorized_target.verified_image_length);
    transaction.persistent_state_generation =
        claims.frozen_legacy_source.storage_generation;
    transaction.persistent_state_installed_software_version =
        claims.primary_partition.software_version;
    memcpy(transaction.persistent_state_digest,
           claims.frozen_legacy_source.image_sha256,
           sizeof(transaction.persistent_state_digest));
    memcpy(transaction.target_persistent_state_digest,
           transaction.persistent_state_digest,
           sizeof(transaction.target_persistent_state_digest));
    transaction.predecessor_receipt.journal_generation =
        claims.predecessor_receipt.generation;
    memcpy(transaction.predecessor_receipt.transaction_digest,
           claims.predecessor_receipt.transaction_digest,
           sizeof(transaction.predecessor_receipt.transaction_digest));
    if (claims.predecessor_receipt.phase ==
            MigrationBoundOtaPhase::RescueMaintenanceConfirmed) {
        transaction.predecessor_receipt.phase =
            OtaJournalPhase::RescueMaintenance;
        transaction.predecessor_receipt.transaction_kind =
            OtaTransactionKind::EnterParkedRescueForMaintenance;
    } else if (claims.predecessor_receipt.phase ==
                   MigrationBoundOtaPhase::
                       RescueRecoveryMaintenanceConfirmed) {
        transaction.predecessor_receipt.phase =
            OtaJournalPhase::RescueRecoveryMaintenance;
        transaction.predecessor_receipt.transaction_kind =
            OtaTransactionKind::RescueToOperational;
    } else {
        transaction.predecessor_receipt.phase =
            OtaJournalPhase::RescueReturnRecoveryMaintenance;
        transaction.predecessor_receipt.transaction_kind =
            OtaTransactionKind::RescueValidation;
    }
    return transaction;
}

OtaJournalRecord parkedReceiptRecord(
    const MigrationAuthorityRecord &shadow,
    const MigrationRescueIdentity &rescue
) {
    OtaJournalRecord record = {};
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = shadow.ota_journal.generation < 7U
        ? 7U : shadow.ota_journal.generation + 1U;
    record.phase = OtaJournalPhase::RescueParked;
    record.transaction.kind = OtaTransactionKind::RescueValidation;
    memcpy(record.transaction.transaction_digest,
           parkedRescueOta(record.generation).transaction_digest,
           sizeof(record.transaction.transaction_digest));
    memcpy(record.transaction.board_id, shadow.board_id,
           sizeof(record.transaction.board_id));
    record.transaction.source_partition = receiptPartition(
        shadow.primary_image);
    record.transaction.target_partition = receiptPartition(rescue);
    record.transaction.source_image_size = shadow.primary_image.image_length;
    record.transaction.target_image_size = rescue.image_length;
    record.transaction.source_software_version =
        shadow.primary_image.software_version;
    record.transaction.target_software_version = rescue.software_version;
    record.transaction.source_secure_version =
        shadow.primary_image.secure_version;
    record.transaction.source_minimum_secure_version =
        shadow.secure_floor.source_image_secure_version;
    record.transaction.target_secure_version = rescue.secure_version;
    memcpy(record.transaction.source_image_digest,
           shadow.primary_image.image_sha256,
           sizeof(record.transaction.source_image_digest));
    memcpy(record.transaction.target_image_digest, rescue.image_sha256,
           sizeof(record.transaction.target_image_digest));
    record.transaction.source_capability = receiptCapability(
        OtaImageRole::CompatibilityOperational,
        shadow.primary_image.image_length);
    record.transaction.target_capability = receiptCapability(
        OtaImageRole::V5RescueMigrator, rescue.image_length);
    record.transaction.persistent_state_generation =
        shadow.source.storage_generation;
    record.transaction.persistent_state_installed_software_version =
        shadow.primary_image.software_version;
    memcpy(record.transaction.persistent_state_digest,
           shadow.source.image_sha256,
           sizeof(record.transaction.persistent_state_digest));
    memcpy(record.transaction.target_persistent_state_digest,
           shadow.source.image_sha256,
           sizeof(record.transaction.target_persistent_state_digest));
    return record;
}

OtaJournalRecord maintenanceReceiptRecord(
    const MigrationAuthorityRecord &armed
) {
    OtaJournalRecord record = {};
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = armed.maintenance_ota.generation;
    record.phase = OtaJournalPhase::RescueMaintenance;
    record.transaction.kind =
        OtaTransactionKind::EnterParkedRescueForMaintenance;
    memcpy(record.transaction.transaction_digest,
           armed.maintenance_ota.transaction_digest,
           sizeof(record.transaction.transaction_digest));
    memcpy(record.transaction.board_id, armed.board_id,
           sizeof(record.transaction.board_id));
    record.transaction.source_partition = receiptPartition(
        armed.primary_image);
    record.transaction.target_partition = receiptPartition(armed.rescue);
    record.transaction.source_image_size = armed.primary_image.image_length;
    record.transaction.target_image_size = armed.rescue.image_length;
    record.transaction.source_software_version =
        armed.primary_image.software_version;
    record.transaction.target_software_version = armed.rescue.software_version;
    record.transaction.source_secure_version =
        armed.primary_image.secure_version;
    record.transaction.source_minimum_secure_version =
        armed.secure_floor.source_image_secure_version;
    record.transaction.target_secure_version = armed.rescue.secure_version;
    memcpy(record.transaction.source_image_digest,
           armed.primary_image.image_sha256,
           sizeof(record.transaction.source_image_digest));
    memcpy(record.transaction.target_image_digest,
           armed.rescue.image_sha256,
           sizeof(record.transaction.target_image_digest));
    record.transaction.source_capability = receiptCapability(
        OtaImageRole::CompatibilityOperational,
        armed.primary_image.image_length);
    record.transaction.target_capability = receiptCapability(
        OtaImageRole::V5RescueMigrator, armed.rescue.image_length);
    record.transaction.persistent_state_generation =
        armed.source.storage_generation;
    record.transaction.persistent_state_installed_software_version =
        armed.primary_image.software_version;
    memcpy(record.transaction.persistent_state_digest,
           armed.source.image_sha256,
           sizeof(record.transaction.persistent_state_digest));
    memcpy(record.transaction.target_persistent_state_digest,
           armed.source.image_sha256,
           sizeof(record.transaction.target_persistent_state_digest));
    record.transaction.predecessor_receipt.journal_generation =
        armed.ota_journal.generation;
    record.transaction.predecessor_receipt.phase =
        OtaJournalPhase::RescueParked;
    record.transaction.predecessor_receipt.transaction_kind =
        OtaTransactionKind::RescueValidation;
    memcpy(record.transaction.predecessor_receipt.transaction_digest,
           armed.ota_journal.transaction_digest,
           sizeof(record.transaction.predecessor_receipt.
                      transaction_digest));
    return record;
}

OtaTerminalReceipt terminalReceiptForTest(const OtaJournalRecord &record) {
    OtaTerminalReceipt receipt = {};
    receipt.journal_generation = record.generation;
    receipt.phase = record.phase;
    receipt.transaction_kind = record.transaction.kind;
    memcpy(receipt.transaction_digest,
           record.transaction.transaction_digest,
           sizeof(receipt.transaction_digest));
    receipt.predecessor_receipt =
        record.transaction.predecessor_receipt;
    memcpy(receipt.board_id, record.transaction.board_id,
           sizeof(receipt.board_id));
    receipt.running_partition = record.transaction.source_partition;
    receipt.boot_partition = record.transaction.source_partition;
    receipt.hardware_secure_floor_observed = true;
    receipt.hardware_secure_floor = record.transaction.source_secure_version;
    receipt.source.partition = record.transaction.source_partition;
    receipt.source.image_size = record.transaction.source_image_size;
    memcpy(receipt.source.image_digest,
           record.transaction.source_image_digest,
           sizeof(receipt.source.image_digest));
    receipt.source.software_version =
        record.transaction.source_software_version;
    receipt.source.secure_version = record.transaction.source_secure_version;
    receipt.source.state = OtaTerminalImageState::Valid;
    receipt.source.capability = record.transaction.source_capability;
    receipt.target.partition = record.transaction.target_partition;
    receipt.target.image_size = record.transaction.target_image_size;
    memcpy(receipt.target.image_digest,
           record.transaction.target_image_digest,
           sizeof(receipt.target.image_digest));
    receipt.target.software_version =
        record.transaction.target_software_version;
    receipt.target.secure_version = record.transaction.target_secure_version;
    receipt.target.state = OtaTerminalImageState::Valid;
    receipt.target.capability = record.transaction.target_capability;
    receipt.protected_state = OtaObservedProtectedRootState::Loaded;
    receipt.board_identity_provisioned = true;
    receipt.persistent_state_generation =
        record.transaction.persistent_state_generation;
    memcpy(receipt.persistent_state_digest,
           record.transaction.persistent_state_digest,
           sizeof(receipt.persistent_state_digest));
    receipt.persistent_installed_software_version =
        record.transaction.persistent_state_installed_software_version;
    receipt.persistent_minimum_secure_version =
        record.transaction.source_minimum_secure_version;
    return receipt;
}

OtaTerminalReceipt compatibilityReceiptForAuthority(
    const MigrationAuthorityRecord &authority
) {
    OtaTerminalReceipt receipt = {};
    const uint8_t source_slot = authority.primary_image.partition_subtype ==
            kMigrationOta0PartitionSubtype
        ? 1U : 0U;
    MigrationRescueIdentity source = sampleRescue(
        source_slot, 0x44,
        authority.primary_image.software_version - 1U);
    source.secure_version = authority.primary_image.secure_version;
    receipt.journal_generation = authority.primary_ota.generation;
    receipt.phase = OtaJournalPhase::Confirmed;
    receipt.transaction_kind = OtaTransactionKind::CompatibilityUpdate;
    memcpy(receipt.transaction_digest,
           authority.primary_ota.transaction_digest,
           sizeof(receipt.transaction_digest));
    memcpy(receipt.board_id, authority.board_id,
           sizeof(receipt.board_id));
    receipt.running_partition = receiptPartition(authority.primary_image);
    receipt.boot_partition = receipt.running_partition;
    receipt.hardware_secure_floor_observed = true;
    receipt.hardware_secure_floor =
        authority.secure_floor.observed_hardware_secure_floor;
    receipt.source.partition = receiptPartition(source);
    receipt.source.image_size = source.image_length;
    memcpy(receipt.source.image_digest, source.image_sha256,
           sizeof(receipt.source.image_digest));
    receipt.source.software_version = source.software_version;
    receipt.source.secure_version = source.secure_version;
    receipt.source.state = OtaTerminalImageState::Valid;
    receipt.source.capability = receiptCapability(
        OtaImageRole::CompatibilityOperational, source.image_length);
    receipt.target.partition = receiptPartition(authority.primary_image);
    receipt.target.image_size = authority.primary_image.image_length;
    memcpy(receipt.target.image_digest,
           authority.primary_image.image_sha256,
           sizeof(receipt.target.image_digest));
    receipt.target.software_version =
        authority.primary_image.software_version;
    receipt.target.secure_version = authority.primary_image.secure_version;
    receipt.target.state = OtaTerminalImageState::Valid;
    receipt.target.capability = receiptCapability(
        OtaImageRole::CompatibilityOperational,
        authority.primary_image.image_length);
    receipt.protected_state = OtaObservedProtectedRootState::Loaded;
    receipt.board_identity_provisioned = true;
    receipt.persistent_state_generation =
        authority.source.storage_generation;
    memcpy(receipt.persistent_state_digest, authority.source.image_sha256,
           sizeof(receipt.persistent_state_digest));
    receipt.persistent_installed_software_version =
        authority.primary_image.software_version;
    receipt.persistent_minimum_secure_version =
        authority.secure_floor.source_image_secure_version;
    CryptoProvider::secureZero(&source, sizeof(source));
    return receipt;
}

OtaBootObservation terminalObservationForTest(
    const OtaJournalRecord &record,
    uint64_t boot_session_nonce
) {
    const OtaTerminalReceipt receipt = terminalReceiptForTest(record);
    OtaBootObservation observation = {};
    observation.status = OtaObservationStatus::Complete;
    observation.journal_quality = OtaJournalQuality::Clean;
    observation.current_boot_session_nonce = boot_session_nonce;
    canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota0, observation.canonical_ota0);
    canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota1, observation.canonical_ota1);
    observation.running_partition = receipt.running_partition;
    observation.boot_partition = receipt.boot_partition;
    observation.source.evidence_status = OtaImageEvidenceStatus::Verified;
    observation.source.partition = receipt.source.partition;
    observation.source.image_size = receipt.source.image_size;
    memcpy(observation.source.image_digest, receipt.source.image_digest,
           sizeof(observation.source.image_digest));
    observation.source.software_version = receipt.source.software_version;
    observation.source.secure_version = receipt.source.secure_version;
    observation.source.capability = receipt.source.capability;
    observation.source.state = OtaPlatformImageState::Valid;
    observation.target.evidence_status = OtaImageEvidenceStatus::Verified;
    observation.target.partition = receipt.target.partition;
    observation.target.image_size = receipt.target.image_size;
    memcpy(observation.target.image_digest, receipt.target.image_digest,
           sizeof(observation.target.image_digest));
    observation.target.software_version = receipt.target.software_version;
    observation.target.secure_version = receipt.target.secure_version;
    observation.target.capability = receipt.target.capability;
    observation.target.state = OtaPlatformImageState::Valid;
    observation.running_image = observation.source;
    observation.running_state = OtaPlatformImageState::Valid;
    observation.protected_state.status = OtaProtectedStateStatus::Loaded;
    observation.protected_state.board_identity_provisioned = true;
    memcpy(observation.protected_state.board_id, receipt.board_id,
           sizeof(observation.protected_state.board_id));
    observation.protected_state.active_generation =
        receipt.persistent_state_generation;
    memcpy(observation.protected_state.active_digest,
           receipt.persistent_state_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        receipt.persistent_installed_software_version;
    observation.protected_state.minimum_secure_version =
        receipt.persistent_minimum_secure_version;
    observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    observation.hardware_secure_floor = receipt.hardware_secure_floor;
    observation.local_health = OtaLocalHealth::Passed;
    return observation;
}

MigrationAuthorityRecord legacyRecord(
    uint64_t record_generation,
    const V5LegacySourceIdentity &source
) {
    MigrationAuthorityRecord record = {};
    record.record_generation = record_generation;
    record.phase = MigrationPhase::Legacy;
    record.required_reader_abi = 0;
    record.feature_mask = kV5Phase2FeatureMask;
    record.board_epoch = source.board_epoch;
    fillBytes(record.board_id, sizeof(record.board_id), 0x41);
    record.capsule.slot = kMigrationNoCapsuleSlot;
    record.source = source;
    // The factory-seeded Legacy root is never identity-free: it binds the
    // exact signed application already running at the pre-burned floor.
    record.primary_image = sampleRescue(0, 0x6F, 18);
    record.secure_floor.source_image_secure_version =
        record.primary_image.secure_version;
    record.secure_floor.observed_hardware_secure_floor =
        record.primary_image.secure_version;
    return record;
}

MigrationAuthorityRecord shadowRecord(
    uint64_t record_generation,
    const V5CapsuleMetadata &capsule,
    uint8_t capsule_slot
) {
    MigrationAuthorityRecord record = {};
    record.record_generation = record_generation;
    record.phase = MigrationPhase::ShadowValidated;
    record.required_reader_abi = kMigrationV5ReaderAbi;
    record.feature_mask = kV5Phase2FeatureMask;
    record.board_epoch = capsule.board_epoch;
    memcpy(record.board_id, capsule.board_id, sizeof(record.board_id));
    record.activation_id = capsule.activation_id;
    record.capsule = referenceFor(capsule, capsule_slot);
    record.source = capsule.source;
    record.ota_journal = confirmedOta();
    record.primary_image = sampleRescue(0, 0x71, 20);
    record.primary_ota = record.ota_journal;
    record.secure_floor.source_image_secure_version =
        record.primary_image.secure_version;
    record.secure_floor.observed_hardware_secure_floor =
        record.primary_image.secure_version;
    return record;
}

MigrationAuthorityRecord withPhase(
    const MigrationAuthorityRecord &source,
    uint64_t record_generation,
    MigrationPhase phase
) {
    MigrationAuthorityRecord record = source;
    record.record_generation = record_generation;
    record.phase = phase;
    if (phase == MigrationPhase::RescueVerified ||
        phase == MigrationPhase::CutoverArmed ||
        phase == MigrationPhase::Active) {
        record.rescue = sampleRescue();
        if (record.ota_journal.phase !=
            MigrationBoundOtaPhase::ParkedRescueConfirmed) {
            record.ota_journal = parkedRescueOta();
        }
    }
    if (phase == MigrationPhase::CutoverArmed ||
        phase == MigrationPhase::Active) {
        record.maintenance_intent = sampleIntent(
            record.primary_image, record.rescue);
    }
    if (phase == MigrationPhase::Active) {
        record.primary_image = sampleRescue(0, 0x72, 31);
        record.primary_ota = operationalOta();
        // The intent binds partition identity, so it remains exact when the
        // compatibility image is replaced in the same primary slot.
        record.maintenance_intent = sampleIntent(
            record.primary_image, record.rescue);
        record.maintenance_ota = rescueMaintenanceOta();
    }
    return record;
}

MigrationAuthorityRecord activeUpdate(
    const MigrationAuthorityRecord &current,
    uint64_t record_generation,
    const V5CapsuleMetadata &capsule,
    uint8_t capsule_slot
) {
    MigrationAuthorityRecord record = current;
    record.record_generation = record_generation;
    record.phase = MigrationPhase::Active;
    record.capsule = referenceFor(capsule, capsule_slot);
    return record;
}

bool recordEncodesEqual(
    const MigrationAuthorityRecord &left,
    const MigrationAuthorityRecord &right
) {
    uint8_t left_image[kMigrationAuthorityRecordBytes] = {};
    uint8_t right_image[kMigrationAuthorityRecordBytes] = {};
    size_t left_length = 0;
    size_t right_length = 0;
    return encodeMigrationAuthority(
                left, left_image, sizeof(left_image), left_length) ==
            MigrationAuthorityStatus::Ok &&
        encodeMigrationAuthority(
                right, right_image, sizeof(right_image), right_length) ==
            MigrationAuthorityStatus::Ok &&
        left_length == right_length &&
        memcmp(left_image, right_image, left_length) == 0;
}

class AuthorityMemoryStore final : public MigrationAuthorityBlobStore {
public:
    AuthorityMemoryStore()
        : fail_reads(false), fail_writes(false), tear_next_write(false),
          commit_then_fail(false), read_calls(0), fail_on_read_call(0),
          write_calls(0),
          substitute_on_read_call(0), substitute_slot(0),
          substitute_image(nullptr), substitute_length(0),
          mutate_storage_on_read_call(0), mutate_storage_slot(0),
          mutate_storage_offset(0) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readAuthoritySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        ++read_calls;
        if (fail_reads || read_calls == fail_on_read_call || slot > 1U) {
            return false;
        }
        if (read_calls == substitute_on_read_call && slot == substitute_slot) {
            if (substitute_image == nullptr || substitute_length > capacity) {
                return false;
            }
            memcpy(output, substitute_image, substitute_length);
            length = substitute_length;
            return true;
        }
        if (lengths[slot] > capacity) return false;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        if (read_calls == mutate_storage_on_read_call &&
            slot == mutate_storage_slot && lengths[slot] != 0) {
            images[slot][mutate_storage_offset % lengths[slot]] ^= 1U;
        }
        return true;
    }

    bool writeAuthoritySlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (fail_writes || slot > 1U || input == nullptr ||
            length > sizeof(images[slot])) {
            return false;
        }
        const size_t stored_length = tear_next_write ? length / 2U : length;
        tear_next_write = false;
        memcpy(images[slot], input, stored_length);
        lengths[slot] = stored_length;
        if (commit_then_fail) {
            commit_then_fail = false;
            return false;
        }
        return true;
    }

    bool put(uint8_t slot, const MigrationAuthorityRecord &record) {
        size_t length = 0;
        if (slot > 1U || encodeMigrationAuthority(
                record, images[slot], sizeof(images[slot]), length) !=
                MigrationAuthorityStatus::Ok) {
            return false;
        }
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kMigrationAuthorityRecordBytes];
    size_t lengths[2];
    bool fail_reads;
    bool fail_writes;
    bool tear_next_write;
    bool commit_then_fail;
    size_t read_calls;
    size_t fail_on_read_call;
    size_t write_calls;
    size_t substitute_on_read_call;
    uint8_t substitute_slot;
    const uint8_t *substitute_image;
    size_t substitute_length;
    size_t mutate_storage_on_read_call;
    uint8_t mutate_storage_slot;
    size_t mutate_storage_offset;
};

class CommitJournalMemoryStore final : public MigrationAuthorityCommitJournal {
public:
    CommitJournalMemoryStore()
        : read_calls(0), write_calls(0), fail_reads(false),
          fail_on_read_call(0), tear_on_write_call(0),
          commit_then_fail_on_write_call(0), drop_on_write_call(0) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readCommitSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        ++read_calls;
        if (fail_reads || read_calls == fail_on_read_call || slot > 1U ||
            output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeCommitSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot]) ||
            write_calls == drop_on_write_call) {
            return false;
        }
        const size_t stored_length = write_calls == tear_on_write_call
            ? length / 2U : length;
        memcpy(images[slot], input, stored_length);
        lengths[slot] = stored_length;
        return write_calls != commit_then_fail_on_write_call;
    }

    bool put(uint8_t slot, const MigrationAuthorityCommitRecord &record) {
        if (slot > 1U) return false;
        return encodeMigrationAuthorityCommit(
                   record, images[slot], sizeof(images[slot]),
                   lengths[slot]) == MigrationAuthorityStatus::Ok;
    }

    uint8_t images[2][kMigrationAuthorityCommitRecordBytes];
    size_t lengths[2];
    size_t read_calls;
    size_t write_calls;
    bool fail_reads;
    size_t fail_on_read_call;
    size_t tear_on_write_call;
    size_t commit_then_fail_on_write_call;
    size_t drop_on_write_call;
};

class OtaJournalMemoryStore final : public OtaJournalBlobStore {
public:
    OtaJournalMemoryStore()
        : fail_reads(false), fail_writes(false), tear_next_write(false),
          commit_then_fail(false), write_calls(0) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    OtaJournalStorageStatus readJournalSlot(
        OtaJournalStorageSlot slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        const size_t index = slot == OtaJournalStorageSlot::A ? 0U : 1U;
        if (fail_reads) return OtaJournalStorageStatus::IoFailure;
        if (lengths[index] == 0U) return OtaJournalStorageStatus::NotFound;
        if (output == nullptr || lengths[index] > capacity) {
            return OtaJournalStorageStatus::ResourceLimit;
        }
        memcpy(output, images[index], lengths[index]);
        length = lengths[index];
        return OtaJournalStorageStatus::Ok;
    }

    OtaJournalStorageStatus writeJournalSlot(
        OtaJournalStorageSlot slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        const size_t index = slot == OtaJournalStorageSlot::A ? 0U : 1U;
        if (fail_writes) return OtaJournalStorageStatus::IoFailure;
        if (input == nullptr || length > sizeof(images[index])) {
            return OtaJournalStorageStatus::ResourceLimit;
        }
        const size_t stored = tear_next_write ? length / 2U : length;
        tear_next_write = false;
        memcpy(images[index], input, stored);
        lengths[index] = stored;
        if (commit_then_fail) {
            commit_then_fail = false;
            return OtaJournalStorageStatus::IoFailure;
        }
        return OtaJournalStorageStatus::Ok;
    }

    bool put(OtaJournalStorageSlot slot, const OtaJournalRecord &record) {
        const size_t index = slot == OtaJournalStorageSlot::A ? 0U : 1U;
        return encodeOtaJournal(
                   record, images[index], sizeof(images[index]),
                   lengths[index]) == OtaJournalStatus::Ok;
    }

    uint8_t images[2][kOtaJournalEncodedBytes];
    size_t lengths[2];
    bool fail_reads;
    bool fail_writes;
    bool tear_next_write;
    bool commit_then_fail;
    size_t write_calls;
};

class AuthorityCapsuleMemoryStore final : public V5CapsuleBlobStore {
public:
    AuthorityCapsuleMemoryStore() {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readCapsuleSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeCapsuleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kV5CapsuleMaximumBytes];
    size_t lengths[2];
};

bool imageSha256(
    const uint8_t *image,
    size_t length,
    uint8_t output[kV5DigestBytes]
) {
    const ByteSpan span = {image, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

bool makeCommitRecord(
    const MigrationAuthorityRecord *previous,
    uint8_t previous_slot,
    const MigrationAuthorityRecord &next,
    uint8_t target_slot,
    uint64_t journal_generation,
    MigrationAuthorityCommitState state,
    MigrationAuthorityCommitRecord &record
) {
    record = {};
    record.journal_generation = journal_generation;
    record.state = state;
    record.target_slot = target_slot;
    record.previous_present = previous != nullptr;
    record.previous_slot = previous != nullptr
        ? previous_slot : kMigrationNoCapsuleSlot;
    record.previous_phase = previous != nullptr
        ? previous->phase : MigrationPhase::Legacy;
    record.next_phase = next.phase;
    record.previous_record_generation = previous != nullptr
        ? previous->record_generation : 0U;
    record.next_record_generation = next.record_generation;
    size_t next_length = 0;
    if (encodeMigrationAuthority(
            next, record.next_authority_image,
            sizeof(record.next_authority_image), next_length) !=
            MigrationAuthorityStatus::Ok ||
        !imageSha256(record.next_authority_image, next_length,
                     record.next_image_sha256)) {
        return false;
    }
    if (previous != nullptr) {
        uint8_t image[kMigrationAuthorityRecordBytes] = {};
        size_t length = 0;
        if (encodeMigrationAuthority(
                *previous, image, sizeof(image), length) !=
                MigrationAuthorityStatus::Ok ||
            !imageSha256(image, length, record.previous_image_sha256)) {
            return false;
        }
    }
    return true;
}

bool seedAuthorityPairForTest(
    AuthorityMemoryStore &roots,
    CommitJournalMemoryStore &journal,
    const MigrationAuthorityRecord &previous,
    const MigrationAuthorityRecord &current,
    uint64_t journal_generation = 2
) {
    if (!roots.put(0, previous) || !roots.put(1, current)) return false;
    MigrationAuthorityCommitRecord marker = {};
    if (!makeCommitRecord(
            &previous, 0, current, 1, journal_generation,
            MigrationAuthorityCommitState::Completed, marker)) {
        return false;
    }
    return journal.put(0, marker) && journal.put(1, marker);
}

bool sourceIdentityEqualForTest(
    const V5LegacySourceIdentity &left,
    const V5LegacySourceIdentity &right
) {
    return left.schema == right.schema &&
        left.storage_generation == right.storage_generation &&
        left.board_epoch == right.board_epoch &&
        left.encoded_length == right.encoded_length &&
        memcmp(left.image_sha256, right.image_sha256,
               sizeof(left.image_sha256)) == 0;
}

bool bootstrapIdentityEqualForTest(
    const MigrationBootstrapIdentity &left,
    const MigrationBootstrapIdentity &right
) {
    return left.proof_kind == right.proof_kind &&
        left.board_epoch == right.board_epoch &&
        memcmp(left.board_id, right.board_id, sizeof(left.board_id)) == 0 &&
        sourceIdentityEqualForTest(left.legacy_source,
                                   right.legacy_source) &&
        memcmp(&left.compatibility_image, &right.compatibility_image,
               sizeof(left.compatibility_image)) == 0 &&
        memcmp(&left.failed_compatibility_image,
               &right.failed_compatibility_image,
               sizeof(left.failed_compatibility_image)) == 0 &&
        memcmp(&left.compatibility_ota, &right.compatibility_ota,
               sizeof(left.compatibility_ota)) == 0 &&
        memcmp(&left.secure_floor, &right.secure_floor,
               sizeof(left.secure_floor)) == 0;
}

class TestBootstrapCoordinator final : public MigrationBootstrapCoordinator {
public:
    TestBootstrapCoordinator()
        : accept(true), consume_accept(true), staged(false), completed(false),
          consumed(false),
          mutation_admission_calls(0), stage_calls(0), complete_calls(0),
          consume_calls(0),
          expected(nullptr), completed_root{} {}

    bool consumePristineCompatibilityMutationAdmission(
        const LegacyOtaBridgeIdentity &,
        LegacyOtaBridgeAction,
        MigrationPristineMutationPurpose,
        LegacyOtaBridgeDurableStageStatus,
        uint8_t,
        uint64_t,
        uint64_t,
        uint64_t,
        uint64_t,
        uint64_t,
        const MigrationLifecycleRootIdentity *
    ) override {
        ++mutation_admission_calls;
        return accept;
    }

    bool stagePristineCompatibilityBootstrap(
        const MigrationBootstrapIdentity &identity
    ) override {
        ++stage_calls;
        if (!accept || expected == nullptr ||
            !bootstrapIdentityEqualForTest(identity, *expected) ||
            completed) {
            return false;
        }
        if (staged && !bootstrapIdentityEqualForTest(identity, staged_id)) {
            return false;
        }
        staged_id = identity;
        staged = true;
        return true;
    }

    bool completeCompatibilityBootstrap(
        const MigrationBootstrapIdentity &identity,
        const MigrationLifecycleRootIdentity &root
    ) override {
        ++complete_calls;
        if (!accept || !staged || expected == nullptr ||
            !bootstrapIdentityEqualForTest(identity, *expected)) {
            return false;
        }
        if (completed) {
            return memcmp(root.authority_image_sha256,
                          completed_root.authority_image_sha256,
                          sizeof(root.authority_image_sha256)) == 0;
        }
        completed_root = root;
        completed = true;
        return true;
    }

    bool consumeCompletedCompatibilityBootstrap(
        const MigrationBootstrapIdentity &identity,
        const MigrationLifecycleRootIdentity &root
    ) override {
        ++consume_calls;
        if (!accept || !consume_accept || !completed || expected == nullptr ||
            !bootstrapIdentityEqualForTest(identity, *expected) ||
            memcmp(root.authority_image_sha256,
                   completed_root.authority_image_sha256,
                   sizeof(root.authority_image_sha256)) != 0) {
            return false;
        }
        consumed = true;
        return true;
    }

    bool accept;
    bool consume_accept;
    bool staged;
    bool completed;
    bool consumed;
    size_t mutation_admission_calls;
    size_t stage_calls;
    size_t complete_calls;
    size_t consume_calls;
    const MigrationBootstrapIdentity *expected;
    MigrationBootstrapIdentity staged_id;
    MigrationLifecycleRootIdentity completed_root;
};

class TestLifecycleVerifier final : public MigrationLifecycleVerifier {
public:
    TestLifecycleVerifier()
        : state(MigrationLifecycleState::LegacyPermitted),
          attest_available(true), enforce_expected(false),
          expected_generation(0), expected_board_first(0),
          legacy_mutation_accept(true), attest_calls(0) {}

    bool attestMigrationLifecycle(
        const MigrationLifecycleRootIdentity &expected,
        MigrationLifecycleState &output
    ) override {
        ++attest_calls;
        if (!attest_available ||
            (enforce_expected &&
             (expected.authority.record_generation != expected_generation ||
              expected.authority.board_id[0] != expected_board_first))) {
            return false;
        }
        output = state;
        return true;
    }

    bool attestPristineCompatibilityLifecycle(
        const uint8_t expected_board_id[16]
    ) override {
        return expected_board_id != nullptr && attest_available;
    }

    bool attestLegacyMutationAdmission(
        const MigrationLifecycleRootIdentity &expected,
        MigrationLegacyMutationAction action,
        uint64_t boot_session_nonce,
        uint64_t observation_sequence,
        const MigrationLegacyJournalIdentity &journal
    ) override {
        return legacy_mutation_accept && attest_available &&
            expected.authority.record_generation != 0U &&
            (action == MigrationLegacyMutationAction::BeginFlash ||
             action == MigrationLegacyMutationAction::PublishJournal) &&
            boot_session_nonce != 0U && observation_sequence != 0U &&
            journal.schema_version == kOtaJournalSchemaVersion &&
            journal.phase == OtaJournalPhase::None &&
            ((!journal.persisted && journal.generation == 0U &&
              journal.encoded_length == 0U) ||
             (journal.persisted && journal.generation != 0U &&
              journal.encoded_length == kOtaJournalEncodedBytes));
    }

    MigrationLifecycleState state;
    bool attest_available;
    bool enforce_expected;
    uint64_t expected_generation;
    uint8_t expected_board_first;
    bool legacy_mutation_accept;
    size_t attest_calls;
};

class TestEvidenceVerifier final : public MigrationEvidenceVerifier {
public:
    TestEvidenceVerifier()
        : accept(true), receipt_accept(true), runtime_accept(true),
          intent_accept(true), operational_accept(true),
          active_accept(true), reset_accept(true), pre_tls_accept(true),
          calls(0),
          last_purpose(MigrationEvidencePurpose::CompatibilityReceipt),
          last_kind(MigrationReceiptKind::Primary), last_record{} {}

    bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind kind,
        const MigrationAuthorityRecord &expected
    ) override {
        ++calls;
        last_purpose = purpose;
        last_kind = kind;
        last_record = expected;
        bool purpose_accept = true;
        if (purpose == MigrationEvidencePurpose::CurrentRescueImage) {
            purpose_accept = runtime_accept;
        } else if (purpose ==
                   MigrationEvidencePurpose::EnterRescueMaintenance) {
            purpose_accept = intent_accept;
        } else if (purpose ==
                   MigrationEvidencePurpose::ActiveOperationalCutover) {
            purpose_accept = active_accept;
        } else if (purpose ==
                   MigrationEvidencePurpose::OperationalInstall) {
            purpose_accept = operational_accept;
        } else if (purpose == MigrationEvidencePurpose::ReceiptReset) {
            purpose_accept = reset_accept;
        } else {
            purpose_accept = receipt_accept;
        }
        return accept && purpose_accept && expected.record_generation != 0;
    }

    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &expected,
        OperationalInstallFreshness &freshness
    ) override {
        memset(&freshness, 0, sizeof(freshness));
        if (!accept || !operational_accept) return false;
        freshness = operational_freshness;
        memcpy(freshness.running_rescue_sha256,
               expected.rescue.image_sha256,
               sizeof(freshness.running_rescue_sha256));
        return true;
    }

    bool attestRescueOtaPreTlsFreshness(
        const MigrationAuthorityRecord &expected,
        RescueOtaPreTlsFreshness &freshness
    ) override {
        memset(&freshness, 0, sizeof(freshness));
        if (!accept || !runtime_accept || !pre_tls_accept ||
            expected.record_generation == 0) {
            return false;
        }
        freshness = pre_tls_freshness;
        return true;
    }

    bool accept;
    bool receipt_accept;
    bool runtime_accept;
    bool intent_accept;
    bool operational_accept;
    bool active_accept;
    bool reset_accept;
    bool pre_tls_accept;
    size_t calls;
    MigrationEvidencePurpose last_purpose;
    MigrationReceiptKind last_kind;
    MigrationAuthorityRecord last_record;
    OperationalInstallFreshness operational_freshness = {};
    RescueOtaPreTlsFreshness pre_tls_freshness = {};
};

class NoopRescueOtaInstaller final : public RescueOtaSessionInstaller {
public:
    RescueOtaInstallerStatus beginInstall(
        const OtaManifestV2 &,
        const RescueOtaSessionBinding &,
        const OtaV2VerificationContext &,
        const uint8_t[32]
    ) override { return RescueOtaInstallerStatus::Rejected; }
    RescueOtaInstallerStatus writeImage(
        uint32_t, const uint8_t *, size_t
    ) override { return RescueOtaInstallerStatus::Rejected; }
    RescueOtaInstallerStatus endImageStream() override {
        return RescueOtaInstallerStatus::Rejected;
    }
    RescueOtaInstallerStatus commitVerifiedInstall() override {
        return RescueOtaInstallerStatus::Rejected;
    }
    void abortInstall() override {}
    void zeroizeInstallerSession() override {}
};

OtaImageContract bridgeImageContract(
    uint8_t slot,
    uint8_t digest_seed,
    uint64_t software_version
) {
    OtaImageContract image = {};
    memcpy(image.product_id, kRangeLinkOtaProductId,
           sizeof(image.product_id));
    image.role = OtaImageRole::CompatibilityOperational;
    image.reader_abi = kRangeLinkOtaReaderAbi;
    image.writer_schema = kPersistentSchemaVersionV4;
    image.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    image.journal_abi = kRangeLinkOtaJournalAbi;
    image.authority_abi = kRangeLinkMigrationAuthorityAbi;
    image.partition.slot = slot == 0 ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
    image.partition.address = slot == 0
        ? kMigrationOta0PartitionAddress : kMigrationOta1PartitionAddress;
    image.partition.size = kMigrationOperationalPartitionBytes;
    image.image_size = UINT32_C(0x00190000);
    image.verified_image_length = image.image_size;
    image.software_version = software_version;
    image.secure_version = 7;
    fillBytes(image.image_digest, sizeof(image.image_digest), digest_seed);
    return image;
}

bool encodeBridgeImageForTest(
    uint8_t output[96],
    const OtaImageContract &image
) {
    memset(output, 0, 96);
    memcpy(output, image.product_id, sizeof(image.product_id));
    output[16] = static_cast<uint8_t>(image.role);
    output[17] = static_cast<uint8_t>(image.partition.slot);
    writeBe16(output + 18, image.reader_abi);
    writeBe16(output + 20, image.writer_schema);
    writeBe32(output + 22, image.readable_schema_mask);
    writeBe16(output + 26, image.journal_abi);
    writeBe16(output + 28, image.authority_abi);
    writeBe32(output + 30, image.feature_mask);
    writeBe32(output + 34, image.partition.address);
    writeBe32(output + 38, image.partition.size);
    writeBe32(output + 42, image.image_size);
    writeBe32(output + 46, image.verified_image_length);
    writeBe64(output + 50, image.software_version);
    writeBe32(output + 58, image.secure_version);
    memcpy(output + 62, image.image_digest, sizeof(image.image_digest));
    return true;
}

bool finalizeBridgeIdentityForTest(LegacyOtaBridgeIdentity &identity) {
    uint8_t canonical[kMigrationLegacyBridgeCanonicalBytes] = {};
    memcpy(canonical, "RLLB", 4);
    writeBe16(canonical + 4, identity.schema_version);
    writeBe16(canonical + 6,
              static_cast<uint16_t>(sizeof(canonical)));
    writeBe64(canonical + 8, identity.receipt_generation);
    writeBe64(canonical + 16, identity.board_epoch);
    memcpy(canonical + 24, identity.board_id, sizeof(identity.board_id));
    writeBe64(canonical + 40, identity.source_state_generation);
    memcpy(canonical + 48, identity.source_state_digest,
           sizeof(identity.source_state_digest));
    writeBe64(canonical + 80, identity.target_state_generation);
    memcpy(canonical + 88, identity.target_state_digest,
           sizeof(identity.target_state_digest));
    writeBe32(canonical + 120, identity.source_minimum_secure_version);
    writeBe32(canonical + 124, identity.observed_hardware_secure_floor);
    writeBe64(canonical + 128, identity.rollback_state_generation);
    memcpy(canonical + 136, identity.rollback_state_digest,
           sizeof(identity.rollback_state_digest));
    encodeBridgeImageForTest(canonical + 176, identity.source_image);
    encodeBridgeImageForTest(canonical + 272, identity.target_image);
    constexpr uint8_t domain[] =
        "RangeLink-v2/legacy-compatibility-ota-bridge-v1";
    const ByteSpan spans[] = {
        {domain, sizeof(domain) - 1U},
        {canonical, sizeof(canonical)},
    };
    const bool ok = CryptoProvider::sha256(
        spans, 2, identity.receipt_digest) == CryptoStatus::Ok;
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    return ok;
}

LegacyOtaBridgeIdentity bridgeIdentity(
    const V5LegacySourceIdentity &source
) {
    LegacyOtaBridgeIdentity identity = {};
    identity.schema_version = kLegacyOtaBridgeIdentitySchemaVersion;
    identity.receipt_generation = kLegacyOtaBridgeReceiptGeneration;
    identity.board_epoch = source.board_epoch;
    fillBytes(identity.board_id, sizeof(identity.board_id), 0x41);
    identity.source_image = bridgeImageContract(1, 0x90, 19);
    identity.target_image = bridgeImageContract(0, 0x91, 29);
    identity.source_state_generation = source.storage_generation - 1U;
    fillBytes(identity.source_state_digest,
              sizeof(identity.source_state_digest), 0xD1);
    identity.target_state_generation = source.storage_generation;
    memcpy(identity.target_state_digest, source.image_sha256,
           sizeof(identity.target_state_digest));
    identity.rollback_state_generation = source.storage_generation;
    memcpy(identity.rollback_state_digest, source.image_sha256,
           sizeof(identity.rollback_state_digest));
    identity.source_minimum_secure_version = 7;
    identity.observed_hardware_secure_floor = 7;
    (void)finalizeBridgeIdentityForTest(identity);
    return identity;
}

bool issueFinalBootstrapPermit(
    AtomicMigrationAuthorityStore &store,
    MigrationBootstrapCoordinator &coordinator,
    const LegacyOtaBridgeIdentity &identity,
    LegacyOtaBridgeAction action,
    uint64_t boot_session_nonce,
    uint64_t observation_sequence,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationPristineCompatibilityBootstrapPermit &permit
) {
    LegacyOtaBridgeActionIssuer issuer;
    VerifiedLegacyOtaBridgeAction proof;
    return issuer.sealForTesting(
               action, LegacyOtaBridgeActionPurpose::NormalMutation,
               identity, LegacyOtaBridgeDurableStageStatus::Absent,
               UINT8_MAX, 0, boot_session_nonce, observation_sequence,
               proof) &&
        store.issuePristineCompatibilityBootstrapPermit(
            coordinator, proof, action,
            MigrationPristineMutationPurpose::Normal, workspace,
            workspace_capacity, permit) == MigrationAuthorityStatus::Ok;
}

MigrationBootstrapIdentity confirmedBootstrap(
    const V5LegacySourceIdentity &source,
    const LegacyOtaBridgeIdentity &bridge
) {
    MigrationBootstrapIdentity bootstrap = {};
    bootstrap.proof_kind =
        MigrationBootstrapProofKind::LegacyConfirmedCompatibilityBridge;
    bootstrap.board_epoch = source.board_epoch;
    fillBytes(bootstrap.board_id, sizeof(bootstrap.board_id), 0x41);
    bootstrap.legacy_source = source;
    bootstrap.compatibility_image = sampleRescue(0, 0x91, 29);
    bootstrap.compatibility_ota.generation = bridge.receipt_generation;
    bootstrap.compatibility_ota.phase =
        MigrationBoundOtaPhase::CompatibilityBridgeConfirmed;
    memcpy(bootstrap.compatibility_ota.transaction_digest,
           bridge.receipt_digest,
           sizeof(bootstrap.compatibility_ota.transaction_digest));
    bootstrap.secure_floor.source_image_secure_version =
        bootstrap.compatibility_image.secure_version;
    bootstrap.secure_floor.observed_hardware_secure_floor =
        bootstrap.compatibility_image.secure_version;
    return bootstrap;
}

MigrationBootstrapIdentity factoryBootstrap(
    const V5LegacySourceIdentity &source
) {
    MigrationBootstrapIdentity bootstrap = {};
    bootstrap.proof_kind =
        MigrationBootstrapProofKind::FactoryProvisionedAllowedLatch;
    bootstrap.board_epoch = source.board_epoch;
    fillBytes(bootstrap.board_id, sizeof(bootstrap.board_id), 0x41);
    bootstrap.legacy_source = source;
    bootstrap.compatibility_image = sampleRescue(0, 0x8F, 18);
    bootstrap.secure_floor.source_image_secure_version =
        bootstrap.compatibility_image.secure_version;
    bootstrap.secure_floor.observed_hardware_secure_floor =
        bootstrap.compatibility_image.secure_version;
    return bootstrap;
}

MigrationBootstrapIdentity rollbackBootstrap(
    const V5LegacySourceIdentity &source,
    const LegacyOtaBridgeIdentity &bridge
) {
    MigrationBootstrapIdentity bootstrap = confirmedBootstrap(source, bridge);
    bootstrap.proof_kind =
        MigrationBootstrapProofKind::LegacyRollbackCompatibilityBridge;
    bootstrap.compatibility_image = sampleRescue(1, 0x90, 19);
    bootstrap.failed_compatibility_image = sampleRescue(0, 0x91, 29);
    bootstrap.compatibility_ota.generation = bridge.receipt_generation;
    bootstrap.compatibility_ota.phase = MigrationBoundOtaPhase::
        CompatibilityRollbackBridgeCompleted;
    memcpy(bootstrap.compatibility_ota.transaction_digest,
           bridge.receipt_digest,
           sizeof(bootstrap.compatibility_ota.transaction_digest));
    return bootstrap;
}

} // namespace

bool testMigrationAuthorityCodecAndPolicy() {
    const V5LegacySourceIdentity source = sampleSource();
    const V5CapsuleMetadata capsule = sampleCapsule(source);
    const MigrationAuthorityRecord shadow = shadowRecord(2, capsule, 0);
    uint8_t encoded[kMigrationAuthorityRecordBytes] = {};
    size_t encoded_length = 0;
    RL_CHECK_EQ(encodeMigrationAuthority(
                    shadow, encoded, sizeof(encoded), encoded_length),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(encoded_length, kMigrationAuthorityRecordBytes);
    RL_CHECK(memcmp(encoded, "RLA5", 4) == 0);
    RL_CHECK_EQ(readLe16(encoded + 4),
                kMigrationAuthoritySchemaVersion);
    RL_CHECK_EQ(readLe64(encoded + 264),
                source.storage_generation);

    MigrationAuthorityRecord decoded = {};
    RL_CHECK_EQ(decodeMigrationAuthority(
                    encoded, encoded_length, decoded),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(recordEncodesEqual(shadow, decoded));

    uint8_t mutated[kMigrationAuthorityRecordBytes] = {};
    memcpy(mutated, encoded, sizeof(mutated));
    mutated[4] ^= 1U;
    RL_CHECK_EQ(decodeMigrationAuthority(
                    mutated, sizeof(mutated), decoded),
                MigrationAuthorityStatus::CrcMismatch);
    refreshAuthorityCrc(mutated, sizeof(mutated));
    RL_CHECK_EQ(decodeMigrationAuthority(
                    mutated, sizeof(mutated), decoded),
                MigrationAuthorityStatus::UnsupportedSchema);

    memcpy(mutated, encoded, sizeof(mutated));
    mutated[0] ^= 1U;
    RL_CHECK_EQ(decodeMigrationAuthority(
                    mutated, sizeof(mutated), decoded),
                MigrationAuthorityStatus::CrcMismatch);
    refreshAuthorityCrc(mutated, sizeof(mutated));
    RL_CHECK_EQ(decodeMigrationAuthority(
                    mutated, sizeof(mutated), decoded),
                MigrationAuthorityStatus::BadMagic);

    memcpy(mutated, encoded, sizeof(mutated));
    writeLe32(mutated + 8, kMigrationAuthorityRecordBytes - 1U);
    RL_CHECK_EQ(decodeMigrationAuthority(
                    mutated, sizeof(mutated), decoded),
                MigrationAuthorityStatus::CrcMismatch);
    refreshAuthorityCrc(mutated, sizeof(mutated));
    RL_CHECK_EQ(decodeMigrationAuthority(
                    mutated, sizeof(mutated), decoded),
                MigrationAuthorityStatus::LengthMismatch);

    memcpy(mutated, encoded, sizeof(mutated));
    mutated[500] = 1;
    refreshAuthorityCrc(mutated, sizeof(mutated));
    RL_CHECK_EQ(decodeMigrationAuthority(
                    mutated, sizeof(mutated), decoded),
                MigrationAuthorityStatus::InvalidField);

    RL_CHECK_EQ(decodeMigrationAuthority(encoded, 100, decoded),
                MigrationAuthorityStatus::TooShort);
    RL_CHECK_EQ(decodeMigrationAuthority(encoded, 300, decoded),
                MigrationAuthorityStatus::TooShort);
    memcpy(mutated, encoded, 508);
    refreshAuthorityCrc(mutated, 508);
    RL_CHECK_EQ(decodeMigrationAuthority(mutated, 508, decoded),
                MigrationAuthorityStatus::LengthMismatch);

    MigrationAuthorityRecord invalid = shadow;
    invalid.ota_journal = {};
    RL_CHECK_EQ(encodeMigrationAuthority(
                    invalid, mutated, sizeof(mutated), encoded_length),
                MigrationAuthorityStatus::InvalidField);

    const size_t zero_field_offsets[] = {
        16, 26, 32, 40, 56, 72, 80, 84, 88, 96, 128, 136, 168, 232, 264};
    const size_t zero_field_lengths[] = {
        8, 2, 8, 16, 16, 8, 4, 2, 8, 4, 8, 32, 32, 32, 8};
    for (size_t index = 0;
         index < sizeof(zero_field_offsets) / sizeof(zero_field_offsets[0]);
         ++index) {
        memcpy(mutated, encoded, sizeof(mutated));
        memset(mutated + zero_field_offsets[index], 0,
               zero_field_lengths[index]);
        refreshAuthorityCrc(mutated, sizeof(mutated));
        RL_CHECK_EQ(decodeMigrationAuthority(
                        mutated, sizeof(mutated), decoded),
                    MigrationAuthorityStatus::InvalidField);
    }
    memcpy(mutated, encoded, sizeof(mutated));
    mutated[25] = 2;
    refreshAuthorityCrc(mutated, sizeof(mutated));
    RL_CHECK_EQ(decodeMigrationAuthority(
                    mutated, sizeof(mutated), decoded),
                MigrationAuthorityStatus::InvalidField);
    invalid = shadow;
    invalid.feature_mask = 1;
    RL_CHECK_EQ(encodeMigrationAuthority(
                    invalid, mutated, sizeof(mutated), encoded_length),
                MigrationAuthorityStatus::InvalidField);

    const MigrationRescueIdentity valid_rescue = sampleRescue(1);
    MigrationAuthorityRecord rescue = withPhase(
        shadow, 3, MigrationPhase::RescueVerified);
    rescue.rescue = valid_rescue;
    RL_CHECK_EQ(encodeMigrationAuthority(
                    rescue, mutated, sizeof(mutated), encoded_length),
                MigrationAuthorityStatus::Ok);
    const uint8_t invalid_subtypes[] = {0x00, 0x12, 0x20};
    for (size_t index = 0;
         index < sizeof(invalid_subtypes) / sizeof(invalid_subtypes[0]);
         ++index) {
        invalid = rescue;
        invalid.rescue.partition_subtype = invalid_subtypes[index];
        RL_CHECK_EQ(encodeMigrationAuthority(
                        invalid, mutated, sizeof(mutated), encoded_length),
                    MigrationAuthorityStatus::InvalidField);
    }
    invalid = rescue;
    invalid.rescue.partition_type = 1;
    RL_CHECK_EQ(encodeMigrationAuthority(
                    invalid, mutated, sizeof(mutated), encoded_length),
                MigrationAuthorityStatus::InvalidField);
    invalid = rescue;
    invalid.rescue.partition_address += UINT32_C(0x10000);
    RL_CHECK_EQ(encodeMigrationAuthority(
                    invalid, mutated, sizeof(mutated), encoded_length),
                MigrationAuthorityStatus::InvalidField);
    invalid = rescue;
    invalid.rescue.partition_size -= UINT32_C(0x10000);
    RL_CHECK_EQ(encodeMigrationAuthority(
                    invalid, mutated, sizeof(mutated), encoded_length),
                MigrationAuthorityStatus::InvalidField);
    invalid = shadow;
    --invalid.secure_floor.observed_hardware_secure_floor;
    RL_CHECK_EQ(encodeMigrationAuthority(
                    invalid, mutated, sizeof(mutated), encoded_length),
                MigrationAuthorityStatus::InvalidField);
    invalid = shadow;
    invalid.secure_floor = {};
    invalid.primary_image.secure_version = 0;
    RL_CHECK_EQ(encodeMigrationAuthority(
                    invalid, mutated, sizeof(mutated), encoded_length),
                MigrationAuthorityStatus::InvalidField);

    // The typed commit journal has its own fixed framing, full CRC, reserved
    // zeroes and embedded exact next-authority image identity.
    MigrationAuthorityRecord legacy = legacyRecord(1, source);
    legacy.primary_image = shadow.primary_image;
    legacy.ota_journal = shadow.ota_journal;
    legacy.primary_ota = shadow.primary_ota;
    legacy.secure_floor = shadow.secure_floor;
    MigrationAuthorityCommitRecord prepared = {};
    RL_CHECK(makeCommitRecord(
        &legacy, 0, shadow, 1, 2,
        MigrationAuthorityCommitState::Prepared, prepared));
    uint8_t commit_image[kMigrationAuthorityCommitRecordBytes] = {};
    size_t commit_length = 0;
    RL_CHECK_EQ(encodeMigrationAuthorityCommit(
                    prepared, commit_image, sizeof(commit_image),
                    commit_length),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(commit_length, kMigrationAuthorityCommitRecordBytes);
    RL_CHECK(memcmp(commit_image, "RLCJ", 4) == 0);
    MigrationAuthorityCommitRecord decoded_commit = {};
    RL_CHECK_EQ(decodeMigrationAuthorityCommit(
                    commit_image, commit_length, decoded_commit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(decoded_commit.journal_generation, 2U);
    RL_CHECK_EQ(decoded_commit.next_record_generation,
                shadow.record_generation);
    RL_CHECK(memcmp(decoded_commit.next_authority_image,
                    prepared.next_authority_image,
                    sizeof(prepared.next_authority_image)) == 0);

    uint8_t commit_mutated[kMigrationAuthorityCommitRecordBytes] = {};
    memcpy(commit_mutated, commit_image, sizeof(commit_mutated));
    commit_mutated[4] ^= 1U;
    RL_CHECK_EQ(decodeMigrationAuthorityCommit(
                    commit_mutated, sizeof(commit_mutated), decoded_commit),
                MigrationAuthorityStatus::CrcMismatch);
    refreshCommitCrc(commit_mutated, sizeof(commit_mutated));
    RL_CHECK_EQ(decodeMigrationAuthorityCommit(
                    commit_mutated, sizeof(commit_mutated), decoded_commit),
                MigrationAuthorityStatus::UnsupportedSchema);
    memcpy(commit_mutated, commit_image, sizeof(commit_mutated));
    commit_mutated[112] = 1;
    refreshCommitCrc(commit_mutated, sizeof(commit_mutated));
    RL_CHECK_EQ(decodeMigrationAuthorityCommit(
                    commit_mutated, sizeof(commit_mutated), decoded_commit),
                MigrationAuthorityStatus::InvalidField);
    memcpy(commit_mutated, commit_image, sizeof(commit_mutated));
    commit_mutated[kMigrationAuthorityCommitHeaderBytes + 20] ^= 1U;
    refreshCommitCrc(commit_mutated, sizeof(commit_mutated));
    RL_CHECK_EQ(decodeMigrationAuthorityCommit(
                    commit_mutated, sizeof(commit_mutated), decoded_commit),
                MigrationAuthorityStatus::InvalidField);
    RL_CHECK_EQ(decodeMigrationAuthorityCommit(
                    commit_image, 100, decoded_commit),
                MigrationAuthorityStatus::TooShort);
    memcpy(commit_mutated, commit_image, 124);
    refreshCommitCrc(commit_mutated, 124);
    RL_CHECK_EQ(decodeMigrationAuthorityCommit(
                    commit_mutated, 124, decoded_commit),
                MigrationAuthorityStatus::LengthMismatch);
    return true;
}

bool testMigrationAuthorityTransitionsAndBinding() {
    const V5LegacySourceIdentity source = sampleSource();
    const LegacyOtaBridgeIdentity bridge = bridgeIdentity(source);
    const V5CapsuleMetadata capsule = sampleCapsule(source);
    MigrationAuthorityRecord legacy = legacyRecord(1, source);
    const MigrationAuthorityRecord shadow = shadowRecord(2, capsule, 0);
    legacy.primary_image = shadow.primary_image;
    legacy.ota_journal = shadow.ota_journal;
    legacy.primary_ota = shadow.primary_ota;
    legacy.secure_floor = shadow.secure_floor;
    const MigrationAuthorityRecord rescue = withPhase(
        shadow, 3, MigrationPhase::RescueVerified);
    MigrationAuthorityRecord armed = withPhase(
        rescue, 4, MigrationPhase::CutoverArmed);
    MigrationAuthorityRecord armed_replica = withPhase(
        armed, 5, MigrationPhase::CutoverArmed);
    const MigrationOperationalTargetIdentity operational_target =
        operationalTarget(sampleRescue(0, 0x72, 31));
    RL_CHECK(bindOperationalTarget(armed, operational_target));
    RL_CHECK(bindOperationalTarget(armed_replica, operational_target));
    MigrationAuthorityRecord armed_receipted = armed_replica;
    armed_receipted.record_generation = 6;
    armed_receipted.maintenance_ota = rescueMaintenanceOta();
    memcpy(armed_receipted.maintenance_ota.transaction_digest,
           armed_receipted.maintenance_intent.transaction_digest,
           sizeof(armed_receipted.maintenance_ota.transaction_digest));
    MigrationAuthorityRecord active = withPhase(
        armed_receipted, 7, MigrationPhase::Active);
    active.maintenance_intent = armed_receipted.maintenance_intent;
    active.maintenance_ota = armed_receipted.maintenance_ota;
    RL_CHECK_EQ(validateMigrationTransition(legacy, shadow),
                MigrationAuthorityStatus::Ok);

    const MigrationBootstrapIdentity rollback_identity =
        rollbackBootstrap(source, bridge);
    MigrationAuthorityRecord rollback_root = legacyRecord(1, source);
    rollback_root.primary_image = rollback_identity.compatibility_image;
    rollback_root.rescue = rollback_identity.failed_compatibility_image;
    rollback_root.ota_journal = rollback_identity.compatibility_ota;
    rollback_root.primary_ota = rollback_identity.compatibility_ota;
    rollback_root.secure_floor = rollback_identity.secure_floor;
    MigrationAuthorityRecord direct_shadow = shadow;
    direct_shadow.record_generation = 2;
    direct_shadow.primary_image = rollback_root.primary_image;
    direct_shadow.ota_journal = rollback_root.ota_journal;
    direct_shadow.primary_ota = rollback_root.primary_ota;
    direct_shadow.secure_floor = rollback_root.secure_floor;
    RL_CHECK_EQ(validateMigrationTransition(rollback_root, direct_shadow),
                MigrationAuthorityStatus::InvalidField);

    const V5LegacySourceIdentity retried_source = sampleSource(
        kPersistentSchemaVersionV4, source.storage_generation + 1U, 0xD8);
    MigrationAuthorityRecord retry_confirmed = rollback_root;
    retry_confirmed.record_generation = 2;
    retry_confirmed.source = retried_source;
    retry_confirmed.primary_image = rollback_root.rescue;
    retry_confirmed.primary_image.image_sha256[1] ^= 0x5AU;
    ++retry_confirmed.primary_image.software_version;
    memset(&retry_confirmed.rescue, 0, sizeof(retry_confirmed.rescue));
    retry_confirmed.ota_journal = confirmedOta(10);
    retry_confirmed.ota_journal.transaction_digest[2] ^= 0x33U;
    retry_confirmed.primary_ota = retry_confirmed.ota_journal;
    RL_CHECK_EQ(validateMigrationTransition(
                    rollback_root, retry_confirmed),
                MigrationAuthorityStatus::Ok);
    const V5CapsuleMetadata retry_capsule = sampleCapsule(
        retried_source, 1, retried_source.storage_generation, 0xD9);
    MigrationAuthorityRecord retry_shadow = shadowRecord(
        3, retry_capsule, 0);
    retry_shadow.primary_image = retry_confirmed.primary_image;
    retry_shadow.ota_journal = retry_confirmed.ota_journal;
    retry_shadow.primary_ota = retry_confirmed.primary_ota;
    retry_shadow.secure_floor = retry_confirmed.secure_floor;
    RL_CHECK_EQ(validateMigrationTransition(
                    retry_confirmed, retry_shadow),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(validateMigrationTransition(shadow, rescue),
                MigrationAuthorityStatus::Ok);
    const V5LegacySourceIdentity refreshed_source = sampleSource(
        kPersistentSchemaVersionV4, source.storage_generation + 1U, 0x72);
    const V5CapsuleMetadata refreshed_capsule = sampleCapsule(
        refreshed_source, 2, refreshed_source.storage_generation, 0x73);
    MigrationAuthorityRecord refreshed_rescue = rescue;
    refreshed_rescue.record_generation = 4;
    refreshed_rescue.source = refreshed_source;
    refreshed_rescue.capsule = referenceFor(refreshed_capsule, 1);
    RL_CHECK_EQ(validateMigrationTransition(rescue, refreshed_rescue),
                MigrationAuthorityStatus::Ok);
    MigrationAuthorityRecord armed_after_refresh = withPhase(
        refreshed_rescue, 5, MigrationPhase::CutoverArmed);
    RL_CHECK_EQ(validateMigrationTransition(
                    refreshed_rescue, armed_after_refresh),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(validateMigrationTransition(rescue, armed),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(validateMigrationTransition(armed, armed_replica),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(validateMigrationTransition(
                    armed_replica, armed_receipted),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(validateMigrationTransition(armed_receipted, active),
                MigrationAuthorityStatus::Ok);

    MigrationAuthorityRecord armed_recovery = armed_receipted;
    armed_recovery.record_generation = 7;
    armed_recovery.maintenance_ota = rescueRecoveryOta();
    RL_CHECK_EQ(validateMigrationTransition(
                    armed_receipted, armed_recovery),
                MigrationAuthorityStatus::Ok);
    MigrationAuthorityRecord active_after_recovery = active;
    active_after_recovery.record_generation = 8;
    active_after_recovery.maintenance_ota = armed_recovery.maintenance_ota;
    RL_CHECK_EQ(validateMigrationTransition(
                    armed_recovery, active_after_recovery),
                MigrationAuthorityStatus::Ok);

    MigrationAuthorityRecord return_recovery = rescue;
    return_recovery.ota_journal = rescueReturnRecoveryOta();
    RL_CHECK_EQ(validateMigrationTransition(shadow, return_recovery),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(migrationAuthorityForbidsLegacyFallback(return_recovery));
    RL_CHECK(!migrationPhaseForbidsLegacyFallback(return_recovery.phase));

    const MigrationBootPolicy legacy_policy = {
        MigrationBootMode::LegacyV4, true, false};
    const MigrationBootPolicy maintenance_policy = {
        MigrationBootMode::V5Maintenance, false, false};
    const MigrationBootPolicy active_policy = {
        MigrationBootMode::V5Active, false, true};
    RL_CHECK_EQ(selectPhase2Role2ProtectedRoot(
                    legacy, MigrationLifecycleState::LegacyPermitted,
                    legacy_policy, true),
                Phase2Role2ProtectedRoot::LegacyV4);
    RL_CHECK_EQ(selectPhase2Role2ProtectedRoot(
                    shadow, MigrationLifecycleState::LegacyPermitted,
                    legacy_policy, true),
                Phase2Role2ProtectedRoot::LegacyV4);
    RL_CHECK_EQ(selectPhase2Role2ProtectedRoot(
                    rescue, MigrationLifecycleState::LegacyPermitted,
                    legacy_policy, true),
                Phase2Role2ProtectedRoot::LegacyV4);
    RL_CHECK_EQ(selectPhase2Role2ProtectedRoot(
                    return_recovery,
                    MigrationLifecycleState::LegacyForbidden,
                    maintenance_policy, true),
                Phase2Role2ProtectedRoot::LegacyV4);
    RL_CHECK_EQ(selectPhase2Role2ProtectedRoot(
                    armed, MigrationLifecycleState::LegacyForbidden,
                    maintenance_policy, false),
                Phase2Role2ProtectedRoot::V5CapsuleReadOnly);
    // Missing/corrupt/future/divergent v4 media is represented by false.  It
    // blocks every fallback/pre-cutover reader but cannot block an exact
    // irreversible CutoverArmed v5 root.
    RL_CHECK_EQ(selectPhase2Role2ProtectedRoot(
                    shadow, MigrationLifecycleState::LegacyPermitted,
                    legacy_policy, false),
                Phase2Role2ProtectedRoot::Unavailable);
    RL_CHECK_EQ(selectPhase2Role2ProtectedRoot(
                    return_recovery,
                    MigrationLifecycleState::LegacyForbidden,
                    maintenance_policy, false),
                Phase2Role2ProtectedRoot::Unavailable);
    RL_CHECK_EQ(selectPhase2Role2ProtectedRoot(
                    armed, MigrationLifecycleState::LegacyPermitted,
                    maintenance_policy, false),
                Phase2Role2ProtectedRoot::Unavailable);
    RL_CHECK_EQ(selectPhase2Role2ProtectedRoot(
                    return_recovery,
                    MigrationLifecycleState::LegacyForbidden,
                    legacy_policy, true),
                Phase2Role2ProtectedRoot::Unavailable);
    RL_CHECK_EQ(selectPhase2Role2ProtectedRoot(
                    active, MigrationLifecycleState::LegacyForbidden,
                    active_policy, false),
                Phase2Role2ProtectedRoot::Unavailable);
    RL_CHECK(!phase2Role2MayStartRescueService(
        Phase2Role2ProtectedRoot::Unavailable));
    RL_CHECK(!phase2Role2MayStartRescueService(
        Phase2Role2ProtectedRoot::LegacyV4));
    RL_CHECK(phase2Role2MayStartRescueService(
        Phase2Role2ProtectedRoot::V5CapsuleReadOnly));
    MigrationAuthorityRecord return_recovery_armed = return_recovery;
    return_recovery_armed.record_generation = 4;
    return_recovery_armed.phase = MigrationPhase::CutoverArmed;
    return_recovery_armed.maintenance_intent = sampleIntent(
        return_recovery_armed.primary_image,
        return_recovery_armed.rescue);
    RL_CHECK_EQ(validateMigrationTransition(
                    return_recovery, return_recovery_armed),
                MigrationAuthorityStatus::Ok);

    V5CapsuleMetadata active_capsule = sampleCapsule(
        source, 2, source.storage_generation + 1U, 0xB1);
    MigrationAuthorityRecord active_next = activeUpdate(
        active, 8, active_capsule, 1);
    RL_CHECK_EQ(validateMigrationTransition(active, active_next),
                MigrationAuthorityStatus::Ok);
    MigrationAuthorityRecord rotated_rescue = active;
    rotated_rescue.record_generation = 8;
    rotated_rescue.rescue = sampleRescue(0, 0xD1, 32);
    rotated_rescue.primary_image = sampleRescue(1, 0xD2, 33);
    rotated_rescue.ota_journal = parkedRescueOta(20);
    rotated_rescue.primary_ota = operationalOta(21);
    rotated_rescue.ota_journal.transaction_digest[1] ^= 0x11U;
    rotated_rescue.primary_ota.transaction_digest[1] ^= 0x22U;
    rotated_rescue.maintenance_intent = sampleIntent(
        rotated_rescue.primary_image, rotated_rescue.rescue, 2, 0xD3);
    rotated_rescue.maintenance_ota = rescueMaintenanceOta(22);
    rotated_rescue.maintenance_ota.transaction_digest[1] ^= 0x33U;
    RL_CHECK_EQ(validateMigrationTransition(active, rotated_rescue),
                MigrationAuthorityStatus::Ok);
    MigrationAuthorityRecord unproven_rotation = rotated_rescue;
    unproven_rotation.ota_journal = active.ota_journal;
    RL_CHECK_EQ(validateMigrationTransition(active, unproven_rotation),
                MigrationAuthorityStatus::IllegalTransition);
    V5CapsuleMetadata active_capsule_two = sampleCapsule(
        source, 3, source.storage_generation + 2U, 0xC1);
    const MigrationAuthorityRecord active_next_two = activeUpdate(
        active_next, 9, active_capsule_two, 0);
    RL_CHECK_EQ(validateMigrationTransition(active_next, active_next_two),
                MigrationAuthorityStatus::Ok);
    MigrationAuthorityRecord exhausted = active_next_two;
    exhausted.record_generation = UINT64_MAX;
    RL_CHECK_EQ(validateMigrationTransition(exhausted, active_next_two),
                MigrationAuthorityStatus::GenerationExhausted);

    MigrationAuthorityRecord invalid = rescue;
    invalid.record_generation = legacy.record_generation + 1U;
    RL_CHECK_EQ(validateMigrationTransition(legacy, invalid),
                MigrationAuthorityStatus::IllegalTransition);
    invalid = rescue;
    invalid.record_generation = shadow.record_generation + 2U;
    RL_CHECK_EQ(validateMigrationTransition(shadow, invalid),
                MigrationAuthorityStatus::IllegalTransition);
    invalid = rescue;
    invalid.record_generation = armed_receipted.record_generation + 1U;
    RL_CHECK_EQ(validateMigrationTransition(armed_replica, invalid),
                MigrationAuthorityStatus::IllegalTransition);
    invalid = shadow;
    invalid.record_generation = legacy.record_generation + 1U;
    invalid.board_id[0] ^= 1U;
    RL_CHECK_EQ(validateMigrationTransition(legacy, invalid),
                MigrationAuthorityStatus::IllegalTransition);
    invalid = rescue;
    invalid.activation_id.bytes[0] ^= 1U;
    invalid.capsule.activation_id = invalid.activation_id;
    RL_CHECK_EQ(validateMigrationTransition(shadow, invalid),
                MigrationAuthorityStatus::IllegalTransition);

    V5LegacySourceIdentity v4_source = sampleSource(
        kPersistentSchemaVersionV4, 19, 0xD1);
    V5LegacySourceIdentity v3_source = sampleSource(
        kPersistentSchemaVersionV3, 20, 0xE1);
    MigrationAuthorityRecord legacy_v4 = legacyRecord(9, v4_source);
    MigrationAuthorityRecord legacy_v3 = legacyRecord(10, v3_source);
    RL_CHECK_EQ(validateMigrationTransition(legacy_v4, legacy_v3),
                MigrationAuthorityStatus::IllegalTransition);

    invalid = active_next;
    invalid.record_generation = active.record_generation + 1U;
    invalid.capsule.capsule_generation += 1U;
    RL_CHECK_EQ(validateMigrationTransition(active, invalid),
                MigrationAuthorityStatus::IllegalTransition);
    invalid = active_next;
    invalid.capsule.payload_storage_generation += 1U;
    RL_CHECK_EQ(validateMigrationTransition(active, invalid),
                MigrationAuthorityStatus::IllegalTransition);
    invalid = active_next;
    ++invalid.source.storage_generation;
    invalid.source.image_sha256[0] ^= 1U;
    RL_CHECK_EQ(validateMigrationTransition(active, invalid),
                MigrationAuthorityStatus::IllegalTransition);
    invalid = active_next;
    invalid.ota_journal = {};
    RL_CHECK_EQ(validateMigrationTransition(active, invalid),
                MigrationAuthorityStatus::InvalidField);

    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, capsule, 0),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, capsule, 1),
                MigrationAuthorityStatus::CapsuleMismatch);
    V5CapsuleMetadata wrong = capsule;
    wrong.capsule_generation++;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    wrong.payload_storage_generation++;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    wrong.board_epoch++;
    wrong.source.board_epoch++;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    wrong.board_id[0] ^= 1U;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    wrong.activation_id.bytes[0] ^= 1U;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    wrong.source.image_sha256[0] ^= 1U;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    wrong.encoded_length--;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    wrong.image_sha256[0] ^= 1U;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    wrong.feature_mask = 1;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    wrong.payload_schema = 6;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    wrong.payload_length--;
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong = capsule;
    memset(wrong.payload_sha256, 0, sizeof(wrong.payload_sha256));
    RL_CHECK_EQ(validateAuthorityCapsuleBinding(shadow, wrong, 0),
                MigrationAuthorityStatus::CapsuleMismatch);

    V5CapsuleMetadata exact_phase2_capsule = capsule;
    memcpy(exact_phase2_capsule.payload_sha256,
           exact_phase2_capsule.source.image_sha256,
           sizeof(exact_phase2_capsule.payload_sha256));
    PersistentState exact_phase2_state = {};
    initializeEmptyState(exact_phase2_state, armed.board_epoch);
    exact_phase2_state.storage_generation =
        exact_phase2_capsule.payload_storage_generation;
    exact_phase2_state.provisioning.board_identity_provisioned = true;
    memcpy(exact_phase2_state.provisioning.board_id.bytes,
           armed.board_id, sizeof(armed.board_id));
    RL_CHECK_EQ(validatePhase2V5MaintenanceRoot(
                    armed, MigrationLifecycleState::LegacyForbidden,
                    exact_phase2_capsule, armed.capsule.slot,
                    exact_phase2_state),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(validatePhase2V5MaintenanceRoot(
                    shadow, MigrationLifecycleState::LegacyForbidden,
                    exact_phase2_capsule, shadow.capsule.slot,
                    exact_phase2_state),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK_EQ(validatePhase2V5MaintenanceRoot(
                    armed, MigrationLifecycleState::LegacyPermitted,
                    exact_phase2_capsule, armed.capsule.slot,
                    exact_phase2_state),
                MigrationAuthorityStatus::LifecycleFailure);
    PersistentState wrong_phase2_state = exact_phase2_state;
    wrong_phase2_state.provisioning.board_id.bytes[0] ^= 1U;
    RL_CHECK_EQ(validatePhase2V5MaintenanceRoot(
                    armed, MigrationLifecycleState::LegacyForbidden,
                    exact_phase2_capsule, armed.capsule.slot,
                    wrong_phase2_state),
                MigrationAuthorityStatus::SourceMismatch);
    wrong_phase2_state = exact_phase2_state;
    ++wrong_phase2_state.storage_generation;
    RL_CHECK_EQ(validatePhase2V5MaintenanceRoot(
                    armed, MigrationLifecycleState::LegacyForbidden,
                    exact_phase2_capsule, armed.capsule.slot,
                    wrong_phase2_state),
                MigrationAuthorityStatus::SourceMismatch);
    V5CapsuleMetadata wrong_phase2_capsule = exact_phase2_capsule;
    wrong_phase2_capsule.image_sha256[0] ^= 1U;
    RL_CHECK_EQ(validatePhase2V5MaintenanceRoot(
                    armed, MigrationLifecycleState::LegacyForbidden,
                    wrong_phase2_capsule, armed.capsule.slot,
                    exact_phase2_state),
                MigrationAuthorityStatus::CapsuleMismatch);
    wrong_phase2_capsule = exact_phase2_capsule;
    wrong_phase2_capsule.payload_sha256[0] ^= 1U;
    RL_CHECK_EQ(validatePhase2V5MaintenanceRoot(
                    armed, MigrationLifecycleState::LegacyForbidden,
                    wrong_phase2_capsule, armed.capsule.slot,
                    exact_phase2_state),
                MigrationAuthorityStatus::CapsuleMismatch);
    clearPersistentState(exact_phase2_state);
    clearPersistentState(wrong_phase2_state);
    return true;
}


bool testMigrationAuthorityAtomicRecovery() {
    static_assert(sizeof(AtomicMigrationAuthorityStore) <= 8192,
                  "authority issuer must fit every frozen placement arena");
    static_assert(!std::is_copy_constructible<
                      AtomicMigrationAuthorityStore>::value,
                  "authority issuer state must never alias by copy");
    static_assert(!std::is_copy_assignable<
                      AtomicMigrationAuthorityStore>::value,
                  "authority issuer state must never alias by assignment");
    static_assert(!std::is_move_constructible<
                      AtomicMigrationAuthorityStore>::value,
                  "authority issuer state must never alias by move");
    static_assert(!std::is_move_assignable<
                      AtomicMigrationAuthorityStore>::value,
                  "authority issuer state must never alias by move assignment");
    static_assert(
        !std::is_copy_constructible<AtomicMigrationLifecycleLatch>::value &&
        !std::is_copy_assignable<AtomicMigrationLifecycleLatch>::value &&
        !std::is_move_constructible<AtomicMigrationLifecycleLatch>::value &&
        !std::is_move_assignable<AtomicMigrationLifecycleLatch>::value,
        "lifecycle issuer state must never alias");
    static_assert(
        !std::is_copy_constructible<
            AtomicMigrationOperationalIntentStore>::value &&
        !std::is_copy_assignable<
            AtomicMigrationOperationalIntentStore>::value &&
        !std::is_move_constructible<
            AtomicMigrationOperationalIntentStore>::value &&
        !std::is_move_assignable<
            AtomicMigrationOperationalIntentStore>::value,
        "operational-intent issuer state must never alias");
    static_assert(
        !std::is_copy_constructible<AtomicLegacyOtaBridgeStageStore>::value &&
        !std::is_copy_assignable<AtomicLegacyOtaBridgeStageStore>::value &&
        !std::is_move_constructible<AtomicLegacyOtaBridgeStageStore>::value &&
        !std::is_move_assignable<AtomicLegacyOtaBridgeStageStore>::value,
        "legacy-stage issuer state must never alias");
    static_assert(
        !std::is_copy_constructible<AtomicOtaJournalStore>::value &&
        !std::is_copy_assignable<AtomicOtaJournalStore>::value &&
        !std::is_move_constructible<AtomicOtaJournalStore>::value &&
        !std::is_move_assignable<AtomicOtaJournalStore>::value,
        "OTA journal issuer state must never alias");
    static_assert(
        !std::is_copy_constructible<MigrationReceiptResetAcknowledgement>::
            value,
        "receipt acknowledgement must be non-copyable");
    static_assert(
        !std::is_move_constructible<MigrationRescueMaintenancePermit>::value,
        "maintenance permit must be non-movable");
    static_assert(!std::is_copy_constructible<V5LoadedCapsuleEvidence>::value,
                  "capsule evidence must be opaque and non-copyable");
    static_assert(
        !std::is_copy_constructible<MigrationLegacyMutationPermit>::value,
        "legacy mutation permit must be non-copyable");
    static_assert(
        !std::is_copy_constructible<MigrationLifecycleForbidPermit>::value,
        "lifecycle forbid permit must be non-copyable");

    // Construction is allocation-free. The first lease transactionally
    // reserves both INTERNAL banks, subsequent/nested leases allocate
    // nothing, and the final release wipes and frees the complete pair. Keep
    // one lease active before racing the other contenders so the test measures
    // ready-pool capacity rather than treating fail-closed initialization
    // contention as a missing slot.
    AtomicMigrationAuthorityStore::resetWorkingSetAllocationTesting();
    RL_CHECK_EQ(AtomicMigrationAuthorityStore::
                    workingSetPoolCapacityForTesting(),
                static_cast<size_t>(2));
    RL_CHECK_EQ(AtomicMigrationAuthorityStore::
                    workingSetPoolLeasedForTesting(),
                static_cast<size_t>(0));
    RL_CHECK(AtomicMigrationAuthorityStore::
                 workingSetPoolScrubbedForTesting());
    RL_CHECK(AtomicMigrationAuthorityStore::workingSetBytesForTesting() <=
             static_cast<size_t>(12 * 1024));
    RL_CHECK(AtomicMigrationAuthorityStore::
                 workingSetAlignmentForTesting() >= alignof(max_align_t));

    {
        AtomicMigrationAuthorityStore contenders[3];
        RL_CHECK(contenders[0].acquireWorkingSetForTesting());
        const int first_slot = contenders[0].workingSetSlotForTesting();
        RL_CHECK(first_slot >= 0);
        MigrationAuthorityWorkingSetAllocationTestSnapshot allocation =
            AtomicMigrationAuthorityStore::
                workingSetAllocationSnapshotForTesting();
        RL_CHECK_EQ(allocation.allocation_attempts,
                    static_cast<size_t>(2));
        RL_CHECK_EQ(allocation.successful_allocations,
                    static_cast<size_t>(2));
        RL_CHECK_EQ(allocation.releases, static_cast<size_t>(0));
        RL_CHECK_EQ(allocation.live_allocations, static_cast<size_t>(2));
        RL_CHECK_EQ(allocation.last_allocation_size,
                    AtomicMigrationAuthorityStore::
                        workingSetBytesForTesting());
        RL_CHECK_EQ(allocation.last_allocation_alignment,
                    AtomicMigrationAuthorityStore::
                        workingSetAlignmentForTesting());

        std::atomic<size_t> ready{0};
        std::atomic<size_t> attempted{0};
        std::atomic<size_t> acquired{0};
        std::atomic<bool> start{false};
        std::atomic<bool> release{false};
        int slots[2] = {-1, -1};
        std::thread threads[2];
        for (size_t index = 0; index < 2; ++index) {
            threads[index] = std::thread([&, index] {
                ready.fetch_add(1, std::memory_order_release);
                while (!start.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                const bool success =
                    contenders[index + 1U].acquireWorkingSetForTesting();
                if (success) {
                    slots[index] =
                        contenders[index + 1U].workingSetSlotForTesting();
                    contenders[index + 1U].dirtyWorkingSetForTesting(
                        static_cast<uint8_t>(0x31U + index));
                    acquired.fetch_add(1, std::memory_order_release);
                }
                attempted.fetch_add(1, std::memory_order_release);
                if (success) {
                    while (!release.load(std::memory_order_acquire)) {
                        std::this_thread::yield();
                    }
                    contenders[index + 1U].releaseWorkingSetForTesting();
                }
            });
        }
        while (ready.load(std::memory_order_acquire) != 2) {
            std::this_thread::yield();
        }
        start.store(true, std::memory_order_release);
        while (attempted.load(std::memory_order_acquire) != 2) {
            std::this_thread::yield();
        }
        RL_CHECK_EQ(acquired.load(std::memory_order_acquire),
                    static_cast<size_t>(1));
        RL_CHECK_EQ(AtomicMigrationAuthorityStore::
                        workingSetPoolLeasedForTesting(),
                    static_cast<size_t>(2));
        int second_slot = -1;
        for (int slot : slots) {
            if (slot < 0) continue;
            second_slot = slot;
        }
        RL_CHECK(second_slot >= 0);
        RL_CHECK(first_slot != second_slot);
        allocation = AtomicMigrationAuthorityStore::
            workingSetAllocationSnapshotForTesting();
        RL_CHECK_EQ(allocation.allocation_attempts,
                    static_cast<size_t>(2));
        RL_CHECK_EQ(allocation.successful_allocations,
                    static_cast<size_t>(2));
        RL_CHECK_EQ(allocation.live_allocations, static_cast<size_t>(2));
        release.store(true, std::memory_order_release);
        contenders[0].dirtyWorkingSetForTesting(0xA7);
        contenders[0].releaseWorkingSetForTesting();
        for (std::thread &thread : threads) thread.join();
        RL_CHECK_EQ(AtomicMigrationAuthorityStore::
                        workingSetPoolLeasedForTesting(),
                    static_cast<size_t>(0));
        RL_CHECK(AtomicMigrationAuthorityStore::
                     workingSetPoolScrubbedForTesting());
        allocation = AtomicMigrationAuthorityStore::
            workingSetAllocationSnapshotForTesting();
        RL_CHECK_EQ(allocation.releases, static_cast<size_t>(2));
        RL_CHECK_EQ(allocation.live_allocations, static_cast<size_t>(0));
        RL_CHECK(allocation.all_releases_zeroized);
    }

    // A torn arena reservation is all-or-nothing. If the second INTERNAL
    // allocation fails, the first allocation is wiped/freed, no lease is
    // published, and an identical retry can reserve the complete pair.
    {
        AtomicMigrationAuthorityStore::resetWorkingSetAllocationTesting();
        AtomicMigrationAuthorityStore partial_failure;
        AtomicMigrationAuthorityStore::
            setWorkingSetSecondAllocationFailureForTesting(true);
        RL_CHECK(!partial_failure.acquireWorkingSetForTesting());
        AtomicMigrationAuthorityStore::
            setWorkingSetSecondAllocationFailureForTesting(false);
        MigrationAuthorityWorkingSetAllocationTestSnapshot allocation =
            AtomicMigrationAuthorityStore::
                workingSetAllocationSnapshotForTesting();
        RL_CHECK_EQ(allocation.allocation_attempts,
                    static_cast<size_t>(2));
        RL_CHECK_EQ(allocation.successful_allocations,
                    static_cast<size_t>(1));
        RL_CHECK_EQ(allocation.releases, static_cast<size_t>(1));
        RL_CHECK_EQ(allocation.live_allocations, static_cast<size_t>(0));
        RL_CHECK(allocation.all_releases_zeroized);
        RL_CHECK_EQ(AtomicMigrationAuthorityStore::
                        workingSetPoolLeasedForTesting(),
                    static_cast<size_t>(0));
        RL_CHECK(AtomicMigrationAuthorityStore::
                     workingSetPoolScrubbedForTesting());

        RL_CHECK(partial_failure.acquireWorkingSetForTesting());
        partial_failure.dirtyWorkingSetForTesting(0xD3);
        partial_failure.releaseWorkingSetForTesting();
        allocation = AtomicMigrationAuthorityStore::
            workingSetAllocationSnapshotForTesting();
        RL_CHECK_EQ(allocation.allocation_attempts,
                    static_cast<size_t>(4));
        RL_CHECK_EQ(allocation.successful_allocations,
                    static_cast<size_t>(3));
        RL_CHECK_EQ(allocation.releases, static_cast<size_t>(3));
        RL_CHECK_EQ(allocation.live_allocations, static_cast<size_t>(0));
        RL_CHECK(allocation.all_releases_zeroized);
        RL_CHECK(AtomicMigrationAuthorityStore::
                     workingSetPoolScrubbedForTesting());
    }

    {
        AtomicMigrationAuthorityStore single_owner;
        std::atomic<size_t> ready{0};
        std::atomic<size_t> attempted{0};
        std::atomic<size_t> acquired{0};
        std::atomic<bool> start{false};
        std::atomic<bool> release{false};
        std::thread threads[2];
        for (size_t index = 0; index < 2; ++index) {
            threads[index] = std::thread([&] {
                ready.fetch_add(1, std::memory_order_release);
                while (!start.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                const bool success =
                    single_owner.acquireWorkingSetForTesting();
                if (success) {
                    acquired.fetch_add(1, std::memory_order_release);
                }
                attempted.fetch_add(1, std::memory_order_release);
                if (success) {
                    while (!release.load(std::memory_order_acquire)) {
                        std::this_thread::yield();
                    }
                    single_owner.releaseWorkingSetForTesting();
                }
            });
        }
        while (ready.load(std::memory_order_acquire) != 2) {
            std::this_thread::yield();
        }
        start.store(true, std::memory_order_release);
        while (attempted.load(std::memory_order_acquire) != 2) {
            std::this_thread::yield();
        }
        RL_CHECK_EQ(acquired.load(std::memory_order_acquire),
                    static_cast<size_t>(1));
        RL_CHECK_EQ(AtomicMigrationAuthorityStore::
                        workingSetPoolLeasedForTesting(),
                    static_cast<size_t>(1));
        release.store(true, std::memory_order_release);
        for (std::thread &thread : threads) thread.join();
        RL_CHECK_EQ(AtomicMigrationAuthorityStore::
                        workingSetPoolLeasedForTesting(),
                    static_cast<size_t>(0));
        RL_CHECK(AtomicMigrationAuthorityStore::
                     workingSetPoolScrubbedForTesting());
    }

    // Repeated initialization, two-slot leasing and last-release teardown
    // must not publish the same slot twice or free an arena under an active
    // owner. ASan/UBSan make this a concrete use-after-free race regression.
    {
        AtomicMigrationAuthorityStore::resetWorkingSetAllocationTesting();
        constexpr size_t kContenderCount = 8;
        constexpr size_t kAttemptsPerContender = 200;
        AtomicMigrationAuthorityStore contenders[kContenderCount];
        std::atomic<uint32_t> active_slots{0};
        std::atomic<size_t> successes{0};
        std::atomic<bool> duplicate_slot{false};
        std::thread threads[kContenderCount];
        for (size_t contender = 0; contender < kContenderCount;
             ++contender) {
            threads[contender] = std::thread([&, contender] {
                for (size_t attempt = 0; attempt < kAttemptsPerContender;
                     ++attempt) {
                    if (!contenders[contender].
                            acquireWorkingSetForTesting()) {
                        std::this_thread::yield();
                        continue;
                    }
                    const int slot =
                        contenders[contender].workingSetSlotForTesting();
                    if (slot < 0 || slot >= 2) {
                        duplicate_slot.store(true, std::memory_order_release);
                    } else {
                        const uint32_t mask = UINT32_C(1) << slot;
                        const uint32_t prior = active_slots.fetch_or(
                            mask, std::memory_order_acq_rel);
                        if ((prior & mask) != 0U) {
                            duplicate_slot.store(
                                true, std::memory_order_release);
                        }
                        contenders[contender].dirtyWorkingSetForTesting(
                            static_cast<uint8_t>(0x40U + contender));
                        active_slots.fetch_and(
                            ~mask, std::memory_order_acq_rel);
                    }
                    contenders[contender].releaseWorkingSetForTesting();
                    successes.fetch_add(1, std::memory_order_release);
                }
            });
        }
        for (std::thread &thread : threads) thread.join();
        RL_CHECK(!duplicate_slot.load(std::memory_order_acquire));
        RL_CHECK(successes.load(std::memory_order_acquire) > 0U);
        RL_CHECK_EQ(active_slots.load(std::memory_order_acquire),
                    UINT32_C(0));
        RL_CHECK_EQ(AtomicMigrationAuthorityStore::
                        workingSetPoolLeasedForTesting(),
                    static_cast<size_t>(0));
        RL_CHECK(AtomicMigrationAuthorityStore::
                     workingSetPoolScrubbedForTesting());
        const MigrationAuthorityWorkingSetAllocationTestSnapshot allocation =
            AtomicMigrationAuthorityStore::
                workingSetAllocationSnapshotForTesting();
        RL_CHECK_EQ(allocation.live_allocations, static_cast<size_t>(0));
        RL_CHECK(allocation.all_releases_zeroized);
    }

    // Object-owned journal/platform banks use the same aligned 32-bit,
    // no-spin gate.  A cross-task contender cannot alias the active frame;
    // release scrubs the whole bank before publishing it available again.
    {
        struct AtomicBankFrame final {
            uint8_t secret[96];
        };
        alignas(max_align_t) uint8_t bank[128] = {};
        alignas(uint32_t) uint32_t gate = 0;
        std::atomic<bool> contender_acquired{true};
        {
            ScopedAtomicPrivateWorkingFrame<AtomicBankFrame, 128> owner(
                bank, gate);
            RL_CHECK(owner.valid());
            memset(owner.get().secret, 0xA5,
                   sizeof(owner.get().secret));
            std::thread contender([&] {
                ScopedAtomicPrivateWorkingFrame<AtomicBankFrame, 128>
                    collision(bank, gate);
                contender_acquired.store(
                    collision.valid(), std::memory_order_release);
            });
            contender.join();
            RL_CHECK(!contender_acquired.load(
                std::memory_order_acquire));
            RL_CHECK_EQ(__atomic_load_n(&gate, __ATOMIC_ACQUIRE),
                        UINT32_C(1));
        }
        RL_CHECK_EQ(__atomic_load_n(&gate, __ATOMIC_ACQUIRE),
                    UINT32_C(0));
        for (uint8_t byte : bank) RL_CHECK_EQ(byte, static_cast<uint8_t>(0));
        ScopedAtomicPrivateWorkingFrame<AtomicBankFrame, 128> retry(
            bank, gate);
        RL_CHECK(retry.valid());
    }

    uint8_t legacy_image[kPersistentImageMaximumBytes] = {};
    size_t legacy_length = 0;
    V5LegacySourceIdentity source = {};
    RL_CHECK(makeLegacyFixture(
        legacy_image, sizeof(legacy_image), legacy_length, source));
    PersistentState state_scratch = {};
    V5LegacySourceIdentity inspected_source = {};
    RL_CHECK_EQ(inspectLegacySourceForV5(
                    legacy_image, legacy_length, state_scratch,
                    inspected_source),
                V5CapsuleStatus::Ok);

    V5ActivationId activation = {};
    fillBytes(activation.bytes, sizeof(activation.bytes), 0x51);
    AuthorityCapsuleMemoryStore capsule_blobs;
    V5CapsuleMetadata capsule = {};
    RL_CHECK_EQ(encodeV5CapsuleFromLegacy(
                    legacy_image, legacy_length, state_scratch, activation,
                    1, kV5Phase2FeatureMask, capsule_blobs.images[0],
                    sizeof(capsule_blobs.images[0]),
                    capsule_blobs.lengths[0], capsule),
                V5CapsuleStatus::Ok);
    uint8_t workspace[kV5CapsuleMaximumBytes] = {};
    AtomicV5CapsuleStore capsule_store;
    RL_CHECK_EQ(capsule_store.loadLatest(
                    capsule_blobs, workspace, sizeof(workspace),
                    state_scratch, capsule),
                V5CapsuleStatus::Ok);

    const LegacyOtaBridgeIdentity bridge = bridgeIdentity(source);
    MigrationBootstrapIdentity bootstrap = confirmedBootstrap(source, bridge);
    MigrationAuthorityRecord legacy = legacyRecord(1, source);
    legacy.primary_image = bootstrap.compatibility_image;
    legacy.ota_journal = bootstrap.compatibility_ota;
    legacy.primary_ota = bootstrap.compatibility_ota;
    legacy.secure_floor = bootstrap.secure_floor;
    MigrationAuthorityRecord shadow = shadowRecord(
        2, capsule, capsule_store.activeSlot());
    shadow.primary_image = legacy.primary_image;
    shadow.ota_journal = legacy.ota_journal;
    shadow.primary_ota = legacy.primary_ota;
    shadow.secure_floor = legacy.secure_floor;
    MigrationAuthorityRecord rescue = withPhase(
        shadow, 3, MigrationPhase::RescueVerified);
    // The bridged compatibility target is version 29 in this fixture.  A
    // maintenance receipt is valid only when the parked role-2 rescue is
    // strictly newer, while the selected operational target remains newer
    // again.
    rescue.rescue = sampleRescue(1, 0x91, 30);
    MigrationAuthorityRecord armed = withPhase(
        rescue, 4, MigrationPhase::CutoverArmed);
    armed.rescue = rescue.rescue;
    armed.maintenance_intent = sampleIntent(
        armed.primary_image, armed.rescue);
    MigrationAuthorityRecord armed_replica = withPhase(
        armed, 5, MigrationPhase::CutoverArmed);
    armed_replica.rescue = armed.rescue;
    armed_replica.maintenance_intent = armed.maintenance_intent;
    const MigrationOperationalTargetIdentity operational_target =
        operationalTarget(sampleRescue(0, 0x72, 31));
    RL_CHECK(bindOperationalTarget(armed, operational_target));
    RL_CHECK(bindOperationalTarget(armed_replica, operational_target));
    MigrationAuthorityRecord armed_receipted = armed_replica;
    armed_receipted.record_generation = 6;
    armed_receipted.maintenance_ota = rescueMaintenanceOta();
    memcpy(armed_receipted.maintenance_ota.transaction_digest,
           armed_receipted.maintenance_intent.transaction_digest,
           sizeof(armed_receipted.maintenance_ota.transaction_digest));
    MigrationAuthorityRecord active = withPhase(
        armed_receipted, 7, MigrationPhase::Active);
    active.rescue = armed_receipted.rescue;
    active.maintenance_intent = armed_receipted.maintenance_intent;
    active.maintenance_ota = armed_receipted.maintenance_ota;

    MigrationAuthorityMetadata metadata = {};
    MigrationAuthorityRecord loaded = {};
    TestEvidenceVerifier evidence;
    evidence.operational_freshness = operationalFreshness(
        armed_receipted, operational_target);
    AuthorityMemoryStore roots;
    CommitJournalMemoryStore journal;
    TestBootstrapCoordinator bootstrap_coordinator;
    bootstrap_coordinator.expected = &bootstrap;

    AtomicMigrationAuthorityStore writer;
    RL_CHECK_EQ(writer.commit(
                    roots, journal, legacy, nullptr, nullptr, 0,
                    &evidence, workspace, sizeof(workspace), metadata),
                MigrationAuthorityStatus::NotLoaded);
    RL_CHECK_EQ(writer.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Empty);

    // A fresh post-reboot FirstWriteTorn bridge observation is represented by
    // the issuer-only RecoverFirst* purpose.  The resulting permit carries
    // the exact torn slot/store observation and is consumed in the same call
    // frame as the concrete coordinator's repair sink.  Reissue supersedes a
    // dropped permit, while stale/mismatched attempts perform no callback.
    LegacyOtaBridgeActionIssuer recovery_action_issuer;
    VerifiedLegacyOtaBridgeAction unsealed_recovery_action;
    MigrationPristineCompatibilityBootstrapPermit unsealed_recovery_permit;
    RL_CHECK_EQ(writer.issuePristineCompatibilityBootstrapPermit(
                    bootstrap_coordinator, unsealed_recovery_action,
                    LegacyOtaBridgeAction::StageCompatibilityBootstrap,
                    MigrationPristineMutationPurpose::
                        RecoverFirstCompatibilityWrite,
                    workspace, sizeof(workspace),
                    unsealed_recovery_permit),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK(!unsealed_recovery_permit.valid());
    RL_CHECK_EQ(bootstrap_coordinator.mutation_admission_calls, 0U);
    VerifiedLegacyOtaBridgeAction stale_recovery_action;
    VerifiedLegacyOtaBridgeAction current_recovery_action;
    constexpr uint64_t kRecoveryBootNonce =
        UINT64_C(0xABCDEF0011223344);
    constexpr uint64_t kRecoveryStoreObservation = 37U;
    RL_CHECK(recovery_action_issuer.sealForTesting(
        LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        LegacyOtaBridgeActionPurpose::RecoverFirstCompatibilityWrite,
        bridge, LegacyOtaBridgeDurableStageStatus::StagedExact, 1,
        kRecoveryStoreObservation, kRecoveryBootNonce, 1,
        stale_recovery_action));
    MigrationPristineCompatibilityBootstrapPermit stale_recovery_permit;
    RL_CHECK_EQ(writer.issuePristineCompatibilityBootstrapPermit(
                    bootstrap_coordinator, stale_recovery_action,
                    LegacyOtaBridgeAction::StageCompatibilityBootstrap,
                    MigrationPristineMutationPurpose::
                        RecoverFirstCompatibilityWrite,
                    workspace, sizeof(workspace), stale_recovery_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(recovery_action_issuer.sealForTesting(
        LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        LegacyOtaBridgeActionPurpose::RecoverFirstCompatibilityWrite,
        bridge, LegacyOtaBridgeDurableStageStatus::StagedExact, 1,
        kRecoveryStoreObservation, kRecoveryBootNonce, 2,
        current_recovery_action));
    MigrationPristineCompatibilityBootstrapPermit recovery_permit;
    RL_CHECK_EQ(writer.issuePristineCompatibilityBootstrapPermit(
                    bootstrap_coordinator, current_recovery_action,
                    LegacyOtaBridgeAction::StageCompatibilityBootstrap,
                    MigrationPristineMutationPurpose::
                        RecoverFirstCompatibilityWrite,
                    workspace, sizeof(workspace), recovery_permit),
                MigrationAuthorityStatus::Ok);
    const size_t recovery_calls_before =
        bootstrap_coordinator.mutation_admission_calls;
    RL_CHECK(!writer.consumePristineCompatibilityBootstrapPermitBinding(
        stale_recovery_permit,
        LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        MigrationPristineMutationPurpose::RecoverFirstCompatibilityWrite,
        bridge, kRecoveryBootNonce, 1,
        LegacyOtaBridgeDurableStageStatus::StagedExact, 1,
        kRecoveryStoreObservation, workspace, sizeof(workspace)));
    RL_CHECK_EQ(bootstrap_coordinator.mutation_admission_calls,
                recovery_calls_before);
    RL_CHECK(recovery_permit.valid());
    RL_CHECK(!writer.consumePristineCompatibilityBootstrapPermitBinding(
        recovery_permit,
        LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        MigrationPristineMutationPurpose::RecoverFirstCompatibilityWrite,
        bridge, kRecoveryBootNonce ^ 1U, 2,
        LegacyOtaBridgeDurableStageStatus::StagedExact, 1,
        kRecoveryStoreObservation, workspace, sizeof(workspace)));
    RL_CHECK_EQ(bootstrap_coordinator.mutation_admission_calls,
                recovery_calls_before);

    VerifiedLegacyOtaBridgeAction valid_recovery_action;
    RL_CHECK(recovery_action_issuer.sealForTesting(
        LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        LegacyOtaBridgeActionPurpose::RecoverFirstCompatibilityWrite,
        bridge, LegacyOtaBridgeDurableStageStatus::StagedExact, 1,
        kRecoveryStoreObservation, kRecoveryBootNonce, 3,
        valid_recovery_action));
    RL_CHECK_EQ(writer.issuePristineCompatibilityBootstrapPermit(
                    bootstrap_coordinator, valid_recovery_action,
                    LegacyOtaBridgeAction::StageCompatibilityBootstrap,
                    MigrationPristineMutationPurpose::
                        RecoverFirstCompatibilityWrite,
                    workspace, sizeof(workspace), recovery_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(writer.consumePristineCompatibilityBootstrapPermitBinding(
        recovery_permit,
        LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        MigrationPristineMutationPurpose::RecoverFirstCompatibilityWrite,
        bridge, kRecoveryBootNonce, 3,
        LegacyOtaBridgeDurableStageStatus::StagedExact, 1,
        kRecoveryStoreObservation, workspace, sizeof(workspace)));
    RL_CHECK_EQ(bootstrap_coordinator.mutation_admission_calls,
                recovery_calls_before + 1U);
    RL_CHECK(!writer.consumePristineCompatibilityBootstrapPermitBinding(
        recovery_permit,
        LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        MigrationPristineMutationPurpose::RecoverFirstCompatibilityWrite,
        bridge, kRecoveryBootNonce, 3,
        LegacyOtaBridgeDurableStageStatus::StagedExact, 1,
        kRecoveryStoreObservation, workspace, sizeof(workspace)));
    RL_CHECK_EQ(bootstrap_coordinator.mutation_admission_calls,
                recovery_calls_before + 1U);
    RL_CHECK_EQ(writer.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Empty);

    MigrationBootstrapIdentity wrong_bootstrap = bootstrap;
    wrong_bootstrap.board_id[0] ^= 1U;
    constexpr uint64_t kBootstrapBootNonce = UINT64_C(0x1020304050607080);
    uint64_t bootstrap_observation_sequence = 1;
    MigrationPristineCompatibilityBootstrapPermit bootstrap_permit;
    RL_CHECK(issueFinalBootstrapPermit(
        writer, bootstrap_coordinator, bridge,
        LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap,
        kBootstrapBootNonce, bootstrap_observation_sequence++, workspace,
        sizeof(workspace), bootstrap_permit));
    RL_CHECK_EQ(writer.bootstrapLegacy(
                    roots, journal, legacy, wrong_bootstrap,
                    bootstrap_coordinator, bootstrap_permit, bridge,
                    kBootstrapBootNonce,
                    bootstrap_observation_sequence - 1U, workspace,
                    sizeof(workspace), metadata),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK_EQ(writer.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Empty);

    // Both working-set slots must be reserved before bootstrap can stage or
    // write anything. In particular, a failure of the second allocation must
    // not surface only after the authority root is durable and the nested
    // lifecycle freshness check begins.
    RL_CHECK(issueFinalBootstrapPermit(
        writer, bootstrap_coordinator, bridge,
        LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap,
        kBootstrapBootNonce, bootstrap_observation_sequence++, workspace,
        sizeof(workspace), bootstrap_permit));
    AtomicMigrationAuthorityStore::resetWorkingSetAllocationTesting();
    const size_t allocation_root_reads = roots.read_calls;
    const size_t allocation_root_writes = roots.write_calls;
    const size_t allocation_journal_reads = journal.read_calls;
    const size_t allocation_journal_writes = journal.write_calls;
    const size_t allocation_stage_calls = bootstrap_coordinator.stage_calls;
    const size_t allocation_complete_calls =
        bootstrap_coordinator.complete_calls;
    const size_t allocation_consume_calls =
        bootstrap_coordinator.consume_calls;
    AtomicMigrationAuthorityStore::
        setWorkingSetSecondAllocationFailureForTesting(true);
    RL_CHECK_EQ(writer.bootstrapLegacy(
                    roots, journal, legacy, bootstrap,
                    bootstrap_coordinator, bootstrap_permit, bridge,
                    kBootstrapBootNonce,
                    bootstrap_observation_sequence - 1U, workspace,
                    sizeof(workspace), metadata),
                MigrationAuthorityStatus::ResourceLimit);
    AtomicMigrationAuthorityStore::
        setWorkingSetSecondAllocationFailureForTesting(false);
    const MigrationAuthorityWorkingSetAllocationTestSnapshot
        bootstrap_allocation = AtomicMigrationAuthorityStore::
            workingSetAllocationSnapshotForTesting();
    RL_CHECK_EQ(bootstrap_allocation.allocation_attempts,
                static_cast<size_t>(2));
    RL_CHECK_EQ(bootstrap_allocation.successful_allocations,
                static_cast<size_t>(1));
    RL_CHECK_EQ(bootstrap_allocation.releases, static_cast<size_t>(1));
    RL_CHECK_EQ(bootstrap_allocation.live_allocations,
                static_cast<size_t>(0));
    RL_CHECK(bootstrap_allocation.all_releases_zeroized);
    RL_CHECK_EQ(roots.read_calls, allocation_root_reads);
    RL_CHECK_EQ(roots.write_calls, allocation_root_writes);
    RL_CHECK_EQ(journal.read_calls, allocation_journal_reads);
    RL_CHECK_EQ(journal.write_calls, allocation_journal_writes);
    RL_CHECK_EQ(bootstrap_coordinator.stage_calls, allocation_stage_calls);
    RL_CHECK_EQ(bootstrap_coordinator.complete_calls,
                allocation_complete_calls);
    RL_CHECK_EQ(bootstrap_coordinator.consume_calls,
                allocation_consume_calls);
    RL_CHECK(AtomicMigrationAuthorityStore::
                 workingSetPoolScrubbedForTesting());

    // Cut every bootstrap operation before the first complete root.  The
    // staged compatibility identity is retryable only byte-for-byte.
    journal.tear_on_write_call = journal.write_calls + 1U;
    RL_CHECK(issueFinalBootstrapPermit(
        writer, bootstrap_coordinator, bridge,
        LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap,
        kBootstrapBootNonce, bootstrap_observation_sequence++, workspace,
        sizeof(workspace), bootstrap_permit));
    RL_CHECK_EQ(writer.bootstrapLegacy(
                    roots, journal, legacy, bootstrap,
                    bootstrap_coordinator, bootstrap_permit, bridge,
                    kBootstrapBootNonce,
                    bootstrap_observation_sequence - 1U, workspace,
                    sizeof(workspace), metadata),
                MigrationAuthorityStatus::RecoveryPending);
    RL_CHECK(!writer.quarantined());
    AtomicMigrationAuthorityStore bootstrap_retry;
    RL_CHECK_EQ(bootstrap_retry.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Empty);
    bootstrap_coordinator.consume_accept = false;
    RL_CHECK(issueFinalBootstrapPermit(
        bootstrap_retry, bootstrap_coordinator, bridge,
        LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap,
        kBootstrapBootNonce, bootstrap_observation_sequence++, workspace,
        sizeof(workspace), bootstrap_permit));
    RL_CHECK_EQ(bootstrap_retry.bootstrapLegacy(
                    roots, journal, legacy, bootstrap,
                    bootstrap_coordinator, bootstrap_permit, bridge,
                    kBootstrapBootNonce,
                    bootstrap_observation_sequence - 1U, workspace,
                    sizeof(workspace), metadata),
                MigrationAuthorityStatus::LifecycleFailure);
    RL_CHECK(bootstrap_coordinator.completed);
    RL_CHECK(!bootstrap_coordinator.consumed);
    bootstrap_coordinator.consume_accept = true;
    RL_CHECK_EQ(bootstrap_retry.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(issueFinalBootstrapPermit(
        bootstrap_retry, bootstrap_coordinator, bridge,
        LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap,
        kBootstrapBootNonce, bootstrap_observation_sequence++, workspace,
        sizeof(workspace), bootstrap_permit));
    RL_CHECK_EQ(bootstrap_retry.bootstrapLegacy(
                    roots, journal, legacy, bootstrap,
                    bootstrap_coordinator, bootstrap_permit, bridge,
                    kBootstrapBootNonce,
                    bootstrap_observation_sequence - 1U, workspace,
                    sizeof(workspace), metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(bootstrap_coordinator.completed);
    RL_CHECK(bootstrap_coordinator.consumed);
    const size_t bootstrap_stage_calls = bootstrap_coordinator.stage_calls;
    const size_t bootstrap_complete_calls =
        bootstrap_coordinator.complete_calls;
    const size_t bootstrap_consume_calls =
        bootstrap_coordinator.consume_calls;
    RL_CHECK_EQ(bootstrap_retry.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);

    // The pre-offline classifier is strictly observational.  A clean,
    // mirrored COMPLETED journal selects the exact root without loading the
    // inspector or writing either store.  Repairable journal states remain
    // RecoveryPending and are never promoted by inspection.
    {
        AtomicMigrationAuthorityStore inspector;
        MigrationAuthorityRecord inspected = {};
        MigrationAuthorityMetadata inspected_metadata = {};
        const size_t authority_writes = roots.write_calls;
        const size_t commit_writes = journal.write_calls;
        RL_CHECK_EQ(inspector.inspectReadOnly(
                        roots, journal, workspace, sizeof(workspace),
                        inspected, inspected_metadata),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK(recordEncodesEqual(inspected, legacy));
        RL_CHECK_EQ(inspected_metadata.record_generation,
                    legacy.record_generation);
        RL_CHECK(!inspector.loaded());
        RL_CHECK(!inspector.quarantined());
        RL_CHECK_EQ(roots.write_calls, authority_writes);
        RL_CHECK_EQ(journal.write_calls, commit_writes);

        CommitJournalMemoryStore torn_peer = journal;
        torn_peer.lengths[1] /= 2U;
        const size_t torn_writes = torn_peer.write_calls;
        RL_CHECK_EQ(inspector.inspectReadOnly(
                        roots, torn_peer, workspace, sizeof(workspace),
                        inspected, inspected_metadata),
                    MigrationAuthorityStatus::RecoveryPending);
        RL_CHECK_EQ(torn_peer.write_calls, torn_writes);
        RL_CHECK(!inspector.loaded());

        MigrationAuthorityCommitRecord prepared = {};
        RL_CHECK_EQ(decodeMigrationAuthorityCommit(
                        journal.images[0], journal.lengths[0], prepared),
                    MigrationAuthorityStatus::Ok);
        prepared.state = MigrationAuthorityCommitState::Prepared;
        CommitJournalMemoryStore prepared_pair;
        RL_CHECK(prepared_pair.put(0, prepared));
        RL_CHECK(prepared_pair.put(1, prepared));
        RL_CHECK_EQ(inspector.inspectReadOnly(
                        roots, prepared_pair, workspace, sizeof(workspace),
                        inspected, inspected_metadata),
                    MigrationAuthorityStatus::RecoveryPending);
        RL_CHECK_EQ(prepared_pair.write_calls, static_cast<size_t>(0));
        RL_CHECK(!inspector.loaded());

        MigrationAuthorityRecord unchanged = shadow;
        MigrationAuthorityMetadata unchanged_metadata = {};
        unchanged_metadata.slot = 1;
        unchanged_metadata.record_generation = 99;
        fillBytes(unchanged_metadata.image_sha256,
                  sizeof(unchanged_metadata.image_sha256), 0xD4);
        const MigrationAuthorityMetadata expected_unchanged_metadata =
            unchanged_metadata;
        AtomicMigrationAuthorityStore::
            setWorkingSetAllocationFailureForTesting(true);
        RL_CHECK_EQ(inspector.inspectReadOnly(
                        roots, journal, workspace, sizeof(workspace),
                        unchanged, unchanged_metadata),
                    MigrationAuthorityStatus::ResourceLimit);
        AtomicMigrationAuthorityStore::
            setWorkingSetAllocationFailureForTesting(false);
        RL_CHECK(recordEncodesEqual(unchanged, shadow));
        RL_CHECK(memcmp(&unchanged_metadata,
                        &expected_unchanged_metadata,
                        sizeof(unchanged_metadata)) == 0);
    }

    // Phase 12 is a write-ahead authorization, never installed-image
    // evidence.  The authority receipt, logical-NONE successor and exact
    // signed rescue-validation transaction are consumed together before the
    // first target write.  A reboot keeps phase 12 durable without promoting
    // it, and only full exact readback may advance it to ImageVerified.
    {
        // The production capability deliberately accepts only a terminal
        // CompatibilityUpdate whose durable authority root is already bound
        // to Confirmed (not the earlier compatibility-bridge marker used by
        // the bootstrap fixture above).  Seed that exact, legal Legacy ->
        // Legacy replacement transition rather than weakening the anchor.
        MigrationAuthorityRecord phase12_authority = legacy;
        phase12_authority.record_generation =
            legacy.record_generation + 1U;
        phase12_authority.primary_image = sampleRescue(
            legacy.primary_image.partition_subtype ==
                    kMigrationOta0PartitionSubtype
                ? 0U : 1U,
            0x92, legacy.primary_image.software_version + 1U);
        phase12_authority.primary_image.secure_version =
            legacy.primary_image.secure_version;
        phase12_authority.ota_journal = confirmedOta(
            legacy.ota_journal.generation + 1U);
        phase12_authority.primary_ota = phase12_authority.ota_journal;
        const MigrationRescueIdentity phase12_rescue = sampleRescue(
            phase12_authority.primary_image.partition_subtype ==
                    kMigrationOta0PartitionSubtype
                ? 1U : 0U,
            0x93, phase12_authority.primary_image.software_version + 1U);
        RL_CHECK_EQ(validateMigrationTransition(
                        legacy, phase12_authority),
                    MigrationAuthorityStatus::Ok);
        AuthorityMemoryStore phase12_authority_roots;
        CommitJournalMemoryStore phase12_authority_journal;
        RL_CHECK(seedAuthorityPairForTest(
            phase12_authority_roots, phase12_authority_journal,
            legacy, phase12_authority));
        AtomicMigrationAuthorityStore phase12_authority_store;

        const OtaTerminalReceipt compatibility_receipt =
            compatibilityReceiptForAuthority(phase12_authority);
        OtaJournalRecord phase12_none = {};
        initializeOtaJournalNone(phase12_none);
        phase12_none.generation =
            compatibility_receipt.journal_generation + 1U;
        RL_CHECK_EQ(validateOtaJournalRecord(phase12_none),
                    OtaJournalStatus::Ok);
        const OtaJournalTransaction phase12_transaction =
            parkedReceiptRecord(
                phase12_authority, phase12_rescue).transaction;
        OtaJournalRecord phase12_shape = {};
        phase12_shape.schema_version = kOtaJournalSchemaVersion;
        phase12_shape.generation = phase12_none.generation + 1U;
        phase12_shape.phase =
            OtaJournalPhase::RescueValidationTargetWriteIntent;
        phase12_shape.transaction = phase12_transaction;
        RL_CHECK_EQ(validateOtaJournalRecord(phase12_shape),
                    OtaJournalStatus::Ok);

        OtaJournalMemoryStore phase12_baseline;
        RL_CHECK(phase12_baseline.put(
            OtaJournalStorageSlot::A, phase12_none));
        RL_CHECK(phase12_baseline.put(
            OtaJournalStorageSlot::B, phase12_none));

        auto load_and_issue_phase12 = [&] (
            AtomicOtaJournalStore &ota_store,
            OtaJournalMemoryStore &ota_blobs,
            OtaJournalRecord &current,
            RescueValidationBeginPermit &permit
        ) -> bool {
            const OtaJournalStatus journal_status =
                ota_store.load(ota_blobs, current);
            const MigrationAuthorityStatus load_status =
                phase12_authority_store.load(
                    phase12_authority_roots,
                    phase12_authority_journal, workspace,
                    sizeof(workspace), loaded, metadata);
            const MigrationAuthorityStatus permit_status =
                journal_status == OtaJournalStatus::Ok &&
                    load_status == MigrationAuthorityStatus::Ok
                ? phase12_authority_store.
                    issueRescueValidationBeginPermitForTesting(
                        ota_store, ota_blobs, current,
                        compatibility_receipt, workspace,
                        sizeof(workspace), permit)
                : MigrationAuthorityStatus::EvidenceMismatch;
            return journal_status == OtaJournalStatus::Ok &&
                load_status == MigrationAuthorityStatus::Ok &&
                permit_status == MigrationAuthorityStatus::Ok;
        };

        // Wrong backend consumes the receipt-bound permit and cannot be
        // retried; neither backend receives a write.
        {
            OtaJournalMemoryStore blobs = phase12_baseline;
            AtomicOtaJournalStore store;
            OtaJournalRecord current = {};
            RescueValidationBeginPermit permit;
            RL_CHECK(load_and_issue_phase12(
                store, blobs, current, permit));
            OtaJournalMemoryStore wrong_blobs = blobs;
            const size_t writes = blobs.write_calls;
            VerifiedOtaTransaction transaction;
            VerifiedOtaTransaction::sealForTesting(
                transaction, phase12_transaction);
            OtaTargetWriteIntentPermit write_permit;
            RL_CHECK_EQ(store.beginRescueValidationTargetWriteIntent(
                            wrong_blobs, current, permit, transaction,
                            write_permit),
                        OtaJournalStatus::ReceiptAcknowledgementMismatch);
            RL_CHECK(!permit.valid());
            RL_CHECK(!transaction.valid());
            RL_CHECK(!write_permit.valid());
            RL_CHECK_EQ(blobs.write_calls, writes);
            RL_CHECK_EQ(wrong_blobs.write_calls, writes);
            VerifiedOtaTransaction replay;
            VerifiedOtaTransaction::sealForTesting(
                replay, phase12_transaction);
            RL_CHECK_EQ(store.beginRescueValidationTargetWriteIntent(
                            blobs, current, permit, replay, write_permit),
                        OtaJournalStatus::ReceiptAcknowledgementMismatch);
            RL_CHECK_EQ(blobs.write_calls, writes);
        }

        // A substituted generation/phase or source/root transaction cannot
        // cross the same capability boundary.
        for (uint8_t mismatch = 0; mismatch < 3U; ++mismatch) {
            OtaJournalMemoryStore blobs = phase12_baseline;
            AtomicOtaJournalStore store;
            OtaJournalRecord current = {};
            RescueValidationBeginPermit permit;
            RL_CHECK(load_and_issue_phase12(
                store, blobs, current, permit));
            OtaJournalRecord presented = current;
            OtaJournalTransaction presented_transaction =
                phase12_transaction;
            if (mismatch == 0U) {
                ++presented.generation;
            } else if (mismatch == 1U) {
                presented.phase = OtaJournalPhase::ImageVerified;
            } else {
                presented_transaction.source_image_digest[0] ^= 1U;
            }
            const size_t writes = blobs.write_calls;
            VerifiedOtaTransaction verified;
            VerifiedOtaTransaction::sealForTesting(
                verified, presented_transaction);
            OtaTargetWriteIntentPermit write_permit;
            const OtaJournalStatus status =
                store.beginRescueValidationTargetWriteIntent(
                    blobs, presented, permit, verified, write_permit);
            RL_CHECK(status ==
                         OtaJournalStatus::ReceiptAcknowledgementMismatch ||
                     status == OtaJournalStatus::InvalidField);
            RL_CHECK(!permit.valid());
            RL_CHECK(!verified.valid());
            RL_CHECK(!write_permit.valid());
            RL_CHECK_EQ(blobs.write_calls, writes);
        }

        // Abandonment is non-authorizing cleanup: it changes no durable
        // bytes or phase, zeroizes on wrong issuer as well, and cannot be
        // replayed to release or complete another reservation.
        for (uint8_t wrong_issuer_index = 0;
             wrong_issuer_index < 2U; ++wrong_issuer_index) {
            const bool wrong_issuer = wrong_issuer_index != 0U;
            OtaJournalMemoryStore blobs = phase12_baseline;
            AtomicOtaJournalStore store;
            OtaJournalRecord current = {};
            RescueValidationBeginPermit permit;
            RL_CHECK(load_and_issue_phase12(
                store, blobs, current, permit));
            VerifiedOtaTransaction verified;
            VerifiedOtaTransaction::sealForTesting(
                verified, phase12_transaction);
            OtaTargetWriteIntentPermit write_permit;
            RL_CHECK_EQ(store.beginRescueValidationTargetWriteIntent(
                            blobs, current, permit, verified,
                            write_permit),
                        OtaJournalStatus::Ok);
            const size_t writes = blobs.write_calls;
            AtomicOtaJournalStore unrelated;
            const OtaJournalStatus revoked = wrong_issuer
                ? unrelated.revokeTargetWriteIntentPermit(write_permit)
                : store.revokeTargetWriteIntentPermit(write_permit);
            RL_CHECK_EQ(revoked, wrong_issuer
                ? OtaJournalStatus::ReceiptAcknowledgementMismatch
                : OtaJournalStatus::Ok);
            RL_CHECK(!write_permit.valid());
            RL_CHECK_EQ(current.phase,
                        OtaJournalPhase::
                            RescueValidationTargetWriteIntent);
            RL_CHECK_EQ(blobs.write_calls, writes);
            RL_CHECK_EQ(store.revokeTargetWriteIntentPermit(write_permit),
                        OtaJournalStatus::ReceiptAcknowledgementMismatch);
            RL_CHECK_EQ(blobs.write_calls, writes);
        }

        // Tear the first phase-12 write.  Reboot selects NONE with an
        // explicitly corrupt peer, performs no promotion/write, and requires
        // journal repair plus a fresh authority permit before retry.
        OtaJournalMemoryStore torn_blobs = phase12_baseline;
        AtomicOtaJournalStore torn_store;
        OtaJournalRecord torn_current = {};
        RescueValidationBeginPermit torn_permit;
        RL_CHECK(load_and_issue_phase12(
            torn_store, torn_blobs, torn_current, torn_permit));
        torn_blobs.tear_next_write = true;
        VerifiedOtaTransaction torn_transaction;
        VerifiedOtaTransaction::sealForTesting(
            torn_transaction, phase12_transaction);
        OtaTargetWriteIntentPermit torn_write_permit;
        RL_CHECK_EQ(torn_store.beginRescueValidationTargetWriteIntent(
                        torn_blobs, torn_current, torn_permit,
                        torn_transaction, torn_write_permit),
                    OtaJournalStatus::ReadbackFailure);
        RL_CHECK(!torn_write_permit.valid());

        AtomicOtaJournalStore repair_store;
        OtaJournalRecord repair_current = {};
        const size_t reboot_writes = torn_blobs.write_calls;
        RL_CHECK_EQ(repair_store.load(torn_blobs, repair_current),
                    OtaJournalStatus::Ok);
        RL_CHECK_EQ(torn_blobs.write_calls, reboot_writes);
        RL_CHECK(repair_store.recoveredFromCorruptPeer());
        RL_CHECK_EQ(repair_current.phase, OtaJournalPhase::None);
        RL_CHECK_EQ(repair_store.repairRedundancy(
                        torn_blobs, repair_current),
                    OtaJournalStatus::Ok);

        AtomicOtaJournalStore retry_store;
        OtaJournalRecord retry_current = {};
        RescueValidationBeginPermit retry_permit;
        RL_CHECK(load_and_issue_phase12(
            retry_store, torn_blobs, retry_current, retry_permit));
        VerifiedOtaTransaction retry_transaction;
        VerifiedOtaTransaction::sealForTesting(
            retry_transaction, phase12_transaction);
        OtaTargetWriteIntentPermit retry_write_permit;
        RL_CHECK_EQ(retry_store.beginRescueValidationTargetWriteIntent(
                        torn_blobs, retry_current, retry_permit,
                        retry_transaction, retry_write_permit),
                    OtaJournalStatus::Ok);
        RL_CHECK_EQ(retry_current.phase,
                    OtaJournalPhase::RescueValidationTargetWriteIntent);
        RL_CHECK(retry_write_permit.valid());

        AtomicOtaJournalStore reboot_store;
        OtaJournalRecord reboot_current = {};
        const size_t intent_writes = torn_blobs.write_calls;
        RL_CHECK_EQ(reboot_store.load(torn_blobs, reboot_current),
                    OtaJournalStatus::Ok);
        RL_CHECK_EQ(torn_blobs.write_calls, intent_writes);
        RL_CHECK_EQ(reboot_current.phase,
                    OtaJournalPhase::RescueValidationTargetWriteIntent);

        OtaTargetWriteReadbackEvidence readback = {};
        readback.partition = retry_current.transaction.target_partition;
        readback.image_length =
            retry_current.transaction.target_image_size;
        memcpy(readback.image_sha256,
               retry_current.transaction.target_image_digest,
               sizeof(readback.image_sha256));
        readback.software_version =
            retry_current.transaction.target_software_version;
        readback.secure_version =
            retry_current.transaction.target_secure_version;
        readback.capability =
            retry_current.transaction.target_capability;
        RL_CHECK_EQ(retry_store.completeTargetWriteIntent(
                        torn_blobs, retry_current, retry_write_permit,
                        readback),
                    OtaJournalStatus::Ok);
        RL_CHECK_EQ(retry_current.phase,
                    OtaJournalPhase::ImageVerified);
        RL_CHECK(!retry_write_permit.valid());
        RL_CHECK_EQ(retry_store.completeTargetWriteIntent(
                        torn_blobs, retry_current, retry_write_permit,
                        readback),
                    OtaJournalStatus::ReceiptAcknowledgementMismatch);
    }

    TestLifecycleVerifier lifecycle;
    lifecycle.state = MigrationLifecycleState::LegacyPermitted;
    lifecycle.enforce_expected = true;
    lifecycle.expected_generation = 1;
    lifecycle.expected_board_first = legacy.board_id[0];
    MigrationLifecycleAttestation lifecycle_attestation;
    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    lifecycle.expected_generation = 2;
    MigrationLifecycleAttestation wrong_root_attestation;
    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, wrong_root_attestation),
                MigrationAuthorityStatus::EvidenceMismatch);
    lifecycle.expected_generation = 1;

    OtaJournalMemoryStore legacy_ota_blobs;
    AtomicOtaJournalStore legacy_ota_store;
    OtaJournalRecord legacy_ota_record = {};
    RL_CHECK_EQ(legacy_ota_store.load(
                    legacy_ota_blobs, legacy_ota_record),
                OtaJournalStatus::Ok);
    constexpr uint64_t kLegacyBootNonce = UINT64_C(0x778899AABBCCDDEE);
    uint64_t legacy_journal_observation = 1;
    MigrationLegacyMutationPermit legacy_mutation_permit_a;
    const MigrationAuthorityStatus first_legacy_permit_status =
        bootstrap_retry.issueLegacyMutationPermit(
            lifecycle_attestation, legacy_ota_store, legacy_ota_blobs,
            legacy_ota_record, MigrationLegacyMutationAction::BeginFlash,
            kLegacyBootNonce, legacy_journal_observation++, workspace,
            sizeof(workspace), legacy_mutation_permit_a);
    RL_CHECK_EQ(first_legacy_permit_status, MigrationAuthorityStatus::Ok);
    // Fresh issuance supersedes a dropped token.  Consuming stale A burns A
    // only and must not clear the newer B serial.
    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    MigrationLegacyMutationPermit legacy_mutation_permit_b;
    RL_CHECK_EQ(bootstrap_retry.issueLegacyMutationPermit(
                    lifecycle_attestation, legacy_ota_store, legacy_ota_blobs,
                    legacy_ota_record,
                    MigrationLegacyMutationAction::BeginFlash,
                    kLegacyBootNonce, legacy_journal_observation++, workspace,
                    sizeof(workspace), legacy_mutation_permit_b),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(!bootstrap_retry.consumeLegacyMutationPermitForTesting(
        legacy_mutation_permit_a, legacy_ota_store, legacy_ota_blobs,
        legacy_ota_record, MigrationLegacyMutationAction::BeginFlash,
        kLegacyBootNonce, legacy_journal_observation - 2U, workspace,
        sizeof(workspace)));
    RL_CHECK(legacy_mutation_permit_b.valid());
    // Wrong action consumes B but performs no reservation/mutation.
    RL_CHECK(!bootstrap_retry.consumeLegacyMutationPermitForTesting(
        legacy_mutation_permit_b, legacy_ota_store, legacy_ota_blobs,
        legacy_ota_record, MigrationLegacyMutationAction::PublishJournal,
        kLegacyBootNonce, legacy_journal_observation - 1U, workspace,
        sizeof(workspace)));
    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    MigrationLegacyMutationPermit legacy_mutation_permit;
    RL_CHECK_EQ(bootstrap_retry.issueLegacyMutationPermit(
                    lifecycle_attestation, legacy_ota_store, legacy_ota_blobs,
                    legacy_ota_record,
                    MigrationLegacyMutationAction::BeginFlash,
                    kLegacyBootNonce, legacy_journal_observation++, workspace,
                    sizeof(workspace), legacy_mutation_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(!bootstrap_retry.consumeLegacyMutationPermitForTesting(
        legacy_mutation_permit, legacy_ota_store, legacy_ota_blobs,
        legacy_ota_record, MigrationLegacyMutationAction::BeginFlash,
        kLegacyBootNonce ^ 1U, legacy_journal_observation - 1U, workspace,
        sizeof(workspace)));

    // A lifecycle change after issuance burns the presented token and must
    // not reserve the authority observation.
    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.issueLegacyMutationPermit(
                    lifecycle_attestation, legacy_ota_store, legacy_ota_blobs,
                    legacy_ota_record,
                    MigrationLegacyMutationAction::BeginFlash,
                    kLegacyBootNonce, legacy_journal_observation++, workspace,
                    sizeof(workspace), legacy_mutation_permit),
                MigrationAuthorityStatus::Ok);
    lifecycle.legacy_mutation_accept = false;
    RL_CHECK(!bootstrap_retry.consumeLegacyMutationPermitForTesting(
        legacy_mutation_permit, legacy_ota_store, legacy_ota_blobs,
        legacy_ota_record, MigrationLegacyMutationAction::BeginFlash,
        kLegacyBootNonce, legacy_journal_observation - 1U, workspace,
        sizeof(workspace)));
    lifecycle.legacy_mutation_accept = true;

    // The journal object/store pair is part of the opaque admission.  A
    // caller cannot substitute another equally empty journal at consume.
    OtaJournalMemoryStore substituted_ota_blobs;
    AtomicOtaJournalStore substituted_ota_store;
    OtaJournalRecord substituted_ota_record = {};
    RL_CHECK_EQ(substituted_ota_store.load(
                    substituted_ota_blobs, substituted_ota_record),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.issueLegacyMutationPermit(
                    lifecycle_attestation, legacy_ota_store, legacy_ota_blobs,
                    legacy_ota_record,
                    MigrationLegacyMutationAction::BeginFlash,
                    kLegacyBootNonce, legacy_journal_observation++, workspace,
                    sizeof(workspace), legacy_mutation_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(!bootstrap_retry.consumeLegacyMutationPermitForTesting(
        legacy_mutation_permit, substituted_ota_store,
        substituted_ota_blobs, substituted_ota_record,
        MigrationLegacyMutationAction::BeginFlash, kLegacyBootNonce,
        legacy_journal_observation - 1U, workspace, sizeof(workspace)));

    // Physical journal drift between issue and consume is detected by an
    // exact slot reread.  No legacy mutation admission survives the mismatch.
    OtaJournalMemoryStore drifted_ota_blobs;
    AtomicOtaJournalStore drifted_ota_store;
    OtaJournalRecord drifted_ota_record = {};
    RL_CHECK_EQ(drifted_ota_store.load(
                    drifted_ota_blobs, drifted_ota_record),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.issueLegacyMutationPermit(
                    lifecycle_attestation, drifted_ota_store,
                    drifted_ota_blobs, drifted_ota_record,
                    MigrationLegacyMutationAction::BeginFlash,
                    kLegacyBootNonce, legacy_journal_observation++, workspace,
                    sizeof(workspace), legacy_mutation_permit),
                MigrationAuthorityStatus::Ok);
    OtaJournalRecord inserted_none = drifted_ota_record;
    inserted_none.generation = 1U;
    RL_CHECK(drifted_ota_blobs.put(
        OtaJournalStorageSlot::A, inserted_none));
    RL_CHECK(!bootstrap_retry.consumeLegacyMutationPermitForTesting(
        legacy_mutation_permit, drifted_ota_store, drifted_ota_blobs,
        drifted_ota_record, MigrationLegacyMutationAction::BeginFlash,
        kLegacyBootNonce, legacy_journal_observation - 1U, workspace,
        sizeof(workspace)));
    RL_CHECK(drifted_ota_store.quarantined());

    // Reloading the authority invalidates permits from the previous
    // observation even when the durable root bytes are unchanged.
    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.issueLegacyMutationPermit(
                    lifecycle_attestation, legacy_ota_store, legacy_ota_blobs,
                    legacy_ota_record,
                    MigrationLegacyMutationAction::BeginFlash,
                    kLegacyBootNonce, legacy_journal_observation++, workspace,
                    sizeof(workspace), legacy_mutation_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(!bootstrap_retry.consumeLegacyMutationPermitForTesting(
        legacy_mutation_permit, legacy_ota_store, legacy_ota_blobs,
        legacy_ota_record, MigrationLegacyMutationAction::BeginFlash,
        kLegacyBootNonce, legacy_journal_observation - 1U, workspace,
        sizeof(workspace)));

    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.issueLegacyMutationPermit(
                    lifecycle_attestation, legacy_ota_store, legacy_ota_blobs,
                    legacy_ota_record,
                    MigrationLegacyMutationAction::BeginFlash,
                    kLegacyBootNonce, legacy_journal_observation++, workspace,
                    sizeof(workspace), legacy_mutation_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(bootstrap_retry.consumeLegacyMutationPermitForTesting(
        legacy_mutation_permit, legacy_ota_store, legacy_ota_blobs,
        legacy_ota_record, MigrationLegacyMutationAction::BeginFlash,
        kLegacyBootNonce, legacy_journal_observation - 1U, workspace,
        sizeof(workspace)));
    RL_CHECK(!bootstrap_retry.consumeLegacyMutationPermitForTesting(
        legacy_mutation_permit, legacy_ota_store, legacy_ota_blobs,
        legacy_ota_record, MigrationLegacyMutationAction::BeginFlash,
        kLegacyBootNonce, legacy_journal_observation - 1U, workspace,
        sizeof(workspace)));
    // A second action from the same authority observation is forbidden.  The
    // PublishJournal admission requires a fresh authority+lifecycle+journal
    // observation after BeginFlash.
    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.issueLegacyMutationPermit(
                    lifecycle_attestation, legacy_ota_store, legacy_ota_blobs,
                    legacy_ota_record,
                    MigrationLegacyMutationAction::PublishJournal,
                    kLegacyBootNonce, legacy_journal_observation++, workspace,
                    sizeof(workspace), legacy_mutation_permit),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK_EQ(bootstrap_retry.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(legacy_ota_store.load(
                    legacy_ota_blobs, legacy_ota_record),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.issueLegacyMutationPermit(
                    lifecycle_attestation, legacy_ota_store, legacy_ota_blobs,
                    legacy_ota_record,
                    MigrationLegacyMutationAction::PublishJournal,
                    kLegacyBootNonce, legacy_journal_observation++, workspace,
                    sizeof(workspace), legacy_mutation_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(bootstrap_retry.consumeLegacyMutationPermitForTesting(
        legacy_mutation_permit, legacy_ota_store, legacy_ota_blobs,
        legacy_ota_record, MigrationLegacyMutationAction::PublishJournal,
        kLegacyBootNonce, legacy_journal_observation - 1U, workspace,
        sizeof(workspace)));

    // Shadow: a torn authority write rolls forward from PREPARED.  A raw
    // caller-forged metadata object cannot be passed to the authority API;
    // only a freshly read capsule-store proof is accepted.
    RL_CHECK_EQ(bootstrap_retry.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    roots.tear_next_write = true;
    V5LoadedCapsuleEvidence capsule_evidence;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(bootstrap_retry.commit(
                    roots, journal, shadow, &capsule_evidence, nullptr, 0,
                    nullptr, workspace, sizeof(workspace), metadata),
                MigrationAuthorityStatus::RecoveryPending);
    RL_CHECK(!capsule_evidence.valid());
    AtomicMigrationAuthorityStore after_shadow_cut;
    RL_CHECK_EQ(after_shadow_cut.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(loaded.phase, MigrationPhase::ShadowValidated);
    // Consumed bridge provenance is historical.  A later authority/root
    // advance is governed only by the exact current lifecycle root and must
    // never reopen or re-check the old compatibility bridge.
    RL_CHECK_EQ(bootstrap_coordinator.stage_calls, bootstrap_stage_calls);
    RL_CHECK_EQ(bootstrap_coordinator.complete_calls,
                bootstrap_complete_calls);
    RL_CHECK_EQ(bootstrap_coordinator.consume_calls,
                bootstrap_consume_calls);
    lifecycle.expected_generation = 2;
    MigrationLifecycleAttestation advanced_lifecycle_attestation;
    RL_CHECK_EQ(after_shadow_cut.issueLifecycleAttestation(
                    lifecycle, advanced_lifecycle_attestation),
                MigrationAuthorityStatus::Ok);

    // The receipt-authority path owns Shadow->Rescue publication.  Seed its
    // exact completed predecessor/successor here; dedicated receipt tests
    // below exercise the opaque C2a proof and power-cut handshake itself.
    roots = AuthorityMemoryStore();
    journal = CommitJournalMemoryStore();
    RL_CHECK(seedAuthorityPairForTest(roots, journal, shadow, rescue));
    AtomicMigrationAuthorityStore after_rescue_cut;
    RL_CHECK_EQ(after_rescue_cut.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(loaded.phase, MigrationPhase::RescueVerified);

    // RescueVerified may require recovery-mode execution, but it is not the
    // irreversible legacy-forbid boundary.  Only exact ARMED/ACTIVE roots can
    // mint the lifecycle latch capability.
    MigrationRuntimeEvidence rescue_runtime;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(after_rescue_cut.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), rescue_runtime),
                MigrationAuthorityStatus::Ok);
    MigrationLifecycleForbidPermit rescue_forbid;
    RL_CHECK_EQ(after_rescue_cut.issueLifecycleForbidPermit(
                    rescue_runtime, workspace, sizeof(workspace),
                    rescue_forbid),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK(!rescue_forbid.valid());

    // The parked receipt may be reset only through a single-use exact
    // acknowledgement after mirrored COMPLETED and a fresh verifier read.
    MigrationReceiptResetAcknowledgement stale_reset_ack;
    MigrationReceiptResetAcknowledgement reset_ack;
    RL_CHECK_EQ(after_rescue_cut.issueReceiptResetAcknowledgement(
                    MigrationReceiptKind::ParkedRescue, evidence, workspace,
                    sizeof(workspace), stale_reset_ack),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(after_rescue_cut.issueReceiptResetAcknowledgement(
                    MigrationReceiptKind::ParkedRescue, evidence, workspace,
                    sizeof(workspace), reset_ack),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(after_rescue_cut.consumeReceiptResetAcknowledgement(
                    stale_reset_ack, MigrationReceiptKind::ParkedRescue,
                    rescue.ota_journal, workspace, sizeof(workspace)),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK(!stale_reset_ack.valid());
    RL_CHECK(reset_ack.valid());
    MigrationOtaJournalIdentity wrong_receipt = rescue.ota_journal;
    ++wrong_receipt.generation;
    RL_CHECK_EQ(after_rescue_cut.consumeReceiptResetAcknowledgement(
                    reset_ack, MigrationReceiptKind::ParkedRescue,
                    wrong_receipt, workspace, sizeof(workspace)),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK(!reset_ack.valid());
    evidence.reset_accept = false;
    RL_CHECK_EQ(after_rescue_cut.issueReceiptResetAcknowledgement(
                    MigrationReceiptKind::ParkedRescue, evidence,
                    workspace, sizeof(workspace), reset_ack),
                MigrationAuthorityStatus::EvidenceMismatch);
    evidence.reset_accept = true;
    RL_CHECK_EQ(after_rescue_cut.issueReceiptResetAcknowledgement(
                    MigrationReceiptKind::ParkedRescue, evidence,
                    workspace, sizeof(workspace), reset_ack),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(after_rescue_cut.consumeReceiptResetAcknowledgement(
                    reset_ack, MigrationReceiptKind::ParkedRescue,
                    rescue.ota_journal, workspace, sizeof(workspace)),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(after_rescue_cut.consumeReceiptResetAcknowledgement(
                    reset_ack, MigrationReceiptKind::ParkedRescue,
                    rescue.ota_journal, workspace, sizeof(workspace)),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK_EQ(after_rescue_cut.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);

    // Raw first-arm publication is always rejected before any write.  The
    // dedicated coordinator suite exercises the exact staged-intent/runtime
    // path and all of its PREPARED power cuts.
    PersistentState changed_cutover_state = {};
    RL_CHECK_EQ(decodePersistentState(
                    legacy_image, legacy_length, changed_cutover_state),
                StateCodecStatus::Ok);
    ++changed_cutover_state.storage_generation;
    uint8_t changed_legacy_image[kPersistentImageMaximumBytes] = {};
    size_t changed_legacy_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    changed_cutover_state, changed_legacy_image,
                    sizeof(changed_legacy_image), changed_legacy_length),
                StateCodecStatus::Ok);
    clearPersistentState(changed_cutover_state);
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    const size_t raw_first_arm_root_writes = roots.write_calls;
    const size_t raw_first_arm_journal_writes = journal.write_calls;
    RL_CHECK_EQ(after_rescue_cut.commit(
                    roots, journal, armed, &capsule_evidence,
                    changed_legacy_image, changed_legacy_length, &evidence,
                    workspace, sizeof(workspace), metadata),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK_EQ(roots.write_calls, raw_first_arm_root_writes);
    RL_CHECK_EQ(journal.write_calls, raw_first_arm_journal_writes);
    RL_CHECK(!after_rescue_cut.quarantined());

    roots = AuthorityMemoryStore();
    journal = CommitJournalMemoryStore();
    RL_CHECK(seedAuthorityPairForTest(roots, journal, rescue, armed));
    AtomicMigrationAuthorityStore armed_retry;
    RL_CHECK_EQ(armed_retry.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(loaded.phase, MigrationPhase::CutoverArmed);
    RL_CHECK(!armed_retry.bothSlotsAtLeastArmed());
    MigrationAuthorityRecord premature_active = active;
    premature_active.record_generation = armed.record_generation + 1U;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_retry.commit(
                    roots, journal, premature_active, &capsule_evidence,
                    legacy_image, legacy_length, &evidence, workspace,
                    sizeof(workspace), metadata),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK(!armed_retry.bothSlotsAtLeastArmed());

    // Raw same-phase replication cannot bypass the coordinator-only typed
    // runtime+intent gate, even before the first target write.  The dedicated
    // trusted role-1 suite owns every WAL/readback cut for that typed path.
    roots.tear_next_write = true;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    const size_t raw_peer_root_writes = roots.write_calls;
    const size_t raw_peer_journal_writes = journal.write_calls;
    RL_CHECK_EQ(armed_retry.commit(
                    roots, journal, armed_replica, &capsule_evidence,
                    legacy_image, legacy_length, nullptr, workspace,
                    sizeof(workspace), metadata),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK_EQ(roots.write_calls, raw_peer_root_writes);
    RL_CHECK_EQ(journal.write_calls, raw_peer_journal_writes);

    roots = AuthorityMemoryStore();
    journal = CommitJournalMemoryStore();
    RL_CHECK(seedAuthorityPairForTest(
        roots, journal, armed, armed_replica));
    AtomicMigrationAuthorityStore armed_store;
    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(armed_store.bothSlotsAtLeastArmed());

    // The dedicated maintenance permit is exact, move-only, and consumed on
    // all attempts.  Its verifier represents the typed platform intent store;
    // once that store consumes the intent, replay issuance is rejected.
    lifecycle.state = MigrationLifecycleState::LegacyForbidden;
    lifecycle.expected_generation = 5;
    MigrationReceiptResetAcknowledgement cross_family_reset;
    RL_CHECK_EQ(armed_store.issueReceiptResetAcknowledgement(
                    MigrationReceiptKind::ParkedRescue, evidence, workspace,
                    sizeof(workspace), cross_family_reset),
                MigrationAuthorityStatus::Ok);
    MigrationRuntimeEvidence armed_runtime;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    MigrationRescueMaintenancePermit stale_maintenance_permit;
    MigrationRescueMaintenancePermit maintenance_permit;
    RL_CHECK_EQ(armed_store.issueRescueMaintenancePermit(
                    armed_runtime, lifecycle_attestation,
                    stale_maintenance_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueRescueMaintenancePermit(
                    armed_runtime, lifecycle_attestation,
                    maintenance_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.consumeRescueMaintenancePermit(
                    stale_maintenance_permit, armed.ota_journal,
                    armed.maintenance_intent, workspace,
                    sizeof(workspace)),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK(!stale_maintenance_permit.valid());
    RL_CHECK(maintenance_permit.valid());
    MigrationMaintenanceIntentIdentity wrong_intent =
        armed.maintenance_intent;
    ++wrong_intent.generation;
    RL_CHECK_EQ(armed_store.consumeRescueMaintenancePermit(
                    maintenance_permit, armed.ota_journal, wrong_intent,
                    workspace, sizeof(workspace)),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK(!maintenance_permit.valid());
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueRescueMaintenancePermit(
                    armed_runtime, lifecycle_attestation,
                    maintenance_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.consumeRescueMaintenancePermit(
                    maintenance_permit, armed.ota_journal,
                    armed.maintenance_intent, workspace,
                    sizeof(workspace)),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.consumeReceiptResetAcknowledgement(
                    cross_family_reset,
                    MigrationReceiptKind::ParkedRescue,
                    armed.ota_journal, workspace, sizeof(workspace)),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK(!cross_family_reset.valid());
    evidence.intent_accept = false;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueRescueMaintenancePermit(
                    armed_runtime, lifecycle_attestation,
                    maintenance_permit),
                MigrationAuthorityStatus::IllegalTransition);
    evidence.intent_accept = true;

    // RescueMaintenance is a distinct terminal receipt.  Capture it in a
    // new Armed root, acknowledge/reset it, then authorize only the dedicated
    // rescue-running operational installer.
    roots = AuthorityMemoryStore();
    journal = CommitJournalMemoryStore();
    RL_CHECK(seedAuthorityPairForTest(
        roots, journal, armed_replica, armed_receipted));
    armed_store.resetForTesting();
    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    lifecycle.expected_generation = 6;
    RL_CHECK_EQ(armed_store.issueReceiptResetAcknowledgement(
                    MigrationReceiptKind::Maintenance, evidence,
                    workspace, sizeof(workspace), reset_ack),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.consumeReceiptResetAcknowledgement(
                    reset_ack, MigrationReceiptKind::Maintenance,
                    armed_receipted.maintenance_ota, workspace,
                    sizeof(workspace)),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);

    // Pre-TLS admission is authority/lifecycle/runtime-first, has its own
    // serial family, and consumes the authority observation before any
    // listener is armed. Invalid observations mint nothing.
    constexpr uint64_t kRescueBootNonce =
        UINT64_C(0x1029384756ABCDEF);
    evidence.pre_tls_freshness = preTlsFreshness(
        armed_receipted, operational_target, kRescueBootNonce, 39);
    evidence.pre_tls_freshness.board_id[0] ^= 1U;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RescueOtaSessionBinding pre_tls_binding = {};
    RescueOtaSessionAdmission invalid_pre_tls;
    RL_CHECK_EQ(armed_store.issueRescueOtaPreTlsSessionAdmission(
                    armed_runtime, lifecycle_attestation, workspace,
                    sizeof(workspace), pre_tls_binding, invalid_pre_tls),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK(!invalid_pre_tls.validForTesting());
    evidence.pre_tls_freshness.board_id[0] ^= 1U;

    evidence.pre_tls_freshness.observation_sequence = 40;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RescueOtaSessionAdmission superseded_pre_tls;
    RL_CHECK_EQ(armed_store.issueRescueOtaPreTlsSessionAdmission(
                    armed_runtime, lifecycle_attestation, workspace,
                    sizeof(workspace), pre_tls_binding,
                    superseded_pre_tls),
                MigrationAuthorityStatus::Ok);
    const uint64_t superseded_serial = pre_tls_binding.authority_serial;

    // A boot change on the same authority object is never treated as fresh;
    // the attempt supersedes A and requires a reload before retry.
    ++evidence.pre_tls_freshness.boot_session_nonce;
    ++evidence.pre_tls_freshness.observation_sequence;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueRescueOtaPreTlsSessionAdmission(
                    armed_runtime, lifecycle_attestation, workspace,
                    sizeof(workspace), pre_tls_binding, invalid_pre_tls),
                MigrationAuthorityStatus::EvidenceMismatch);
    NoopRescueOtaInstaller noop_installer;
    RescueOtaSession stale_session(noop_installer);
    RL_CHECK_EQ(stale_session.arm(
                    superseded_pre_tls,
                    RescueOtaSessionConfig::secureDefaults(), 1),
                RescueOtaSessionStatus::AdmissionRejected);

    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    evidence.pre_tls_freshness.boot_session_nonce = kRescueBootNonce;
    evidence.pre_tls_freshness.observation_sequence = 41;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RescueOtaSessionAdmission stale_a;
    RescueOtaSessionBinding binding_a = {};
    RL_CHECK_EQ(armed_store.issueRescueOtaPreTlsSessionAdmission(
                    armed_runtime, lifecycle_attestation, workspace,
                    sizeof(workspace), binding_a, stale_a),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(binding_a.board_epoch, armed_receipted.board_epoch);
    RL_CHECK(binding_a.authority_serial > superseded_serial);

    ++evidence.pre_tls_freshness.observation_sequence;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RescueOtaSessionAdmission current_b;
    RescueOtaSessionBinding binding_b = {};
    RL_CHECK_EQ(armed_store.issueRescueOtaPreTlsSessionAdmission(
                    armed_runtime, lifecycle_attestation, workspace,
                    sizeof(workspace), binding_b, current_b),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(binding_b.authority_serial != binding_a.authority_serial);
    RescueOtaSession stale_a_session(noop_installer);
    RL_CHECK_EQ(stale_a_session.arm(
                    stale_a, RescueOtaSessionConfig::secureDefaults(), 2),
                RescueOtaSessionStatus::AdmissionRejected);
    RescueOtaSession current_b_session(noop_installer);
    RL_CHECK_EQ(current_b_session.arm(
                    current_b, RescueOtaSessionConfig::secureDefaults(), 3),
                RescueOtaSessionStatus::Ok);
    RescueOtaSession reuse_b_session(noop_installer);
    RL_CHECK_EQ(reuse_b_session.arm(
                    current_b, RescueOtaSessionConfig::secureDefaults(), 4),
                RescueOtaSessionStatus::AdmissionRejected);

    // Successful pre-TLS consumption owns this authority-store instance.
    // Direct installer issuance is rejected until that same instance freshly
    // re-reads the exact unchanged root.  A corrupted physical reread cannot
    // be hidden by the volatile consumed lineage and performs no write.
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    MigrationOperationalInstallPermit direct_operational;
    RL_CHECK_EQ(armed_store.issueOperationalInstallPermit(
                    armed_runtime, lifecycle_attestation,
                    direct_operational),
                MigrationAuthorityStatus::IllegalTransition);
    AuthorityMemoryStore mutated_pre_tls_roots = roots;
    CommitJournalMemoryStore mutated_pre_tls_journal = journal;
    mutated_pre_tls_roots.images[metadata.slot]
        [mutated_pre_tls_roots.lengths[metadata.slot] - 1U] ^= 1U;
    const size_t mutated_root_writes = mutated_pre_tls_roots.write_calls;
    const size_t mutated_journal_writes =
        mutated_pre_tls_journal.write_calls;
    RL_CHECK_EQ(armed_store.load(
                    mutated_pre_tls_roots, mutated_pre_tls_journal,
                    workspace, sizeof(workspace), loaded, metadata),
                MigrationAuthorityStatus::CommitJournalMismatch);
    RL_CHECK(armed_store.quarantined());
    RL_CHECK_EQ(mutated_pre_tls_roots.write_calls, mutated_root_writes);
    RL_CHECK_EQ(mutated_pre_tls_journal.write_calls,
                mutated_journal_writes);
    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    evidence.operational_freshness.pre_tls_admission_serial =
        binding_b.authority_serial;
    evidence.operational_freshness.boot_session_nonce = kRescueBootNonce;
    evidence.operational_freshness.observation_sequence = 43;

    // Identical durable bytes loaded by another authority-store instance do
    // not carry the consumed pre-TLS serial.  Fresh runtime/lifecycle proofs
    // from that instance still cannot mint an operational-install permit.
    AtomicMigrationAuthorityStore separately_loaded_store;
    MigrationAuthorityRecord separately_loaded_record = {};
    MigrationAuthorityMetadata separately_loaded_metadata = {};
    RL_CHECK_EQ(separately_loaded_store.load(
                    roots, journal, workspace, sizeof(workspace),
                    separately_loaded_record, separately_loaded_metadata),
                MigrationAuthorityStatus::Ok);
    MigrationRuntimeEvidence separate_runtime;
    MigrationLifecycleAttestation separate_lifecycle_attestation;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(separately_loaded_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), separate_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(separately_loaded_store.issueLifecycleAttestation(
                    lifecycle, separate_lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    MigrationOperationalInstallPermit separate_store_permit;
    const size_t separate_root_writes = roots.write_calls;
    const size_t separate_journal_writes = journal.write_calls;
    RL_CHECK_EQ(separately_loaded_store.issueOperationalInstallPermit(
                    separate_runtime, separate_lifecycle_attestation,
                    separate_store_permit),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK(!separate_store_permit.valid());
    RL_CHECK_EQ(roots.write_calls, separate_root_writes);
    RL_CHECK_EQ(journal.write_calls, separate_journal_writes);

    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    MigrationOperationalInstallPermit stale_operational_permit;
    MigrationOperationalInstallPermit operational_permit;
    MigrationRescueOtaSessionAdmission operational_admission;
    RL_CHECK_EQ(armed_store.issueOperationalInstallPermit(
                    armed_runtime, lifecycle_attestation,
                    stale_operational_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueOperationalInstallPermit(
                    armed_runtime, lifecycle_attestation,
                    operational_permit),
                MigrationAuthorityStatus::Ok);
    MigrationRescueOtaSessionAdmission stale_operational_admission;
    RL_CHECK_EQ(armed_store.consumeOperationalInstallPermit(
                    stale_operational_permit, workspace, sizeof(workspace),
                    stale_operational_admission),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK(!stale_operational_permit.valid());
    RL_CHECK(operational_permit.valid());
    RL_CHECK(!stale_operational_admission.valid());

    // Installer-time evidence must carry the exact credential tuple sealed
    // before TLS.  Rotation of any element burns only the presented permit;
    // it cannot be substituted by a coincident boot/session nonce.
    const MigrationEvidenceVerifier::OperationalInstallFreshness
        exact_operational_freshness = evidence.operational_freshness;
    for (uint8_t mismatch = 0; mismatch < 5U; ++mismatch) {
        evidence.operational_freshness = exact_operational_freshness;
        switch (mismatch) {
            case 0:
                ++evidence.operational_freshness.credential_epoch;
                break;
            case 1:
                ++evidence.operational_freshness.credential_generation;
                break;
            case 2:
                ++evidence.operational_freshness.credential_key_id;
                break;
            case 3:
                evidence.operational_freshness.
                    controller_credential_id[0] ^= 1U;
                break;
            default:
                evidence.operational_freshness.
                    controller_token_verifier[0] ^= 1U;
                break;
        }
        RL_CHECK_EQ(armed_store.consumeOperationalInstallPermit(
                        operational_permit, workspace, sizeof(workspace),
                        operational_admission),
                    MigrationAuthorityStatus::EvidenceMismatch);
        RL_CHECK(!operational_permit.valid());
        RL_CHECK(!operational_admission.valid());
        evidence.operational_freshness = exact_operational_freshness;
        RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                        capsule_blobs, workspace, sizeof(workspace),
                        capsule_evidence),
                    V5CapsuleStatus::Ok);
        RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                        evidence, capsule_evidence, workspace,
                        sizeof(workspace), armed_runtime),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                        lifecycle, lifecycle_attestation),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK_EQ(armed_store.issueOperationalInstallPermit(
                        armed_runtime, lifecycle_attestation,
                        operational_permit),
                    MigrationAuthorityStatus::Ok);
    }
    evidence.operational_freshness = exact_operational_freshness;
    evidence.operational_freshness.authorized_target.image_sha256[0] ^= 1U;
    RL_CHECK_EQ(armed_store.consumeOperationalInstallPermit(
                    operational_permit, workspace, sizeof(workspace),
                    operational_admission),
                MigrationAuthorityStatus::EvidenceMismatch);
    evidence.operational_freshness.authorized_target.image_sha256[0] ^= 1U;
    RL_CHECK(!operational_permit.valid());
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueOperationalInstallPermit(
                    armed_runtime, lifecycle_attestation,
                    operational_permit),
                MigrationAuthorityStatus::Ok);
    evidence.operational_freshness.authorized_target.
        verified_manifest_sha256[0] ^= 1U;
    RL_CHECK_EQ(armed_store.consumeOperationalInstallPermit(
                    operational_permit, workspace, sizeof(workspace),
                    operational_admission),
                MigrationAuthorityStatus::EvidenceMismatch);
    evidence.operational_freshness.authorized_target.
        verified_manifest_sha256[0] ^= 1U;
    RL_CHECK(!operational_permit.valid());
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueOperationalInstallPermit(
                    armed_runtime, lifecycle_attestation,
                    operational_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.consumeOperationalInstallPermit(
                    operational_permit, workspace, sizeof(workspace),
                    operational_admission),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(operational_admission.valid());
    evidence.operational_accept = false;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), armed_runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(armed_store.issueOperationalInstallPermit(
                    armed_runtime, lifecycle_attestation,
                    operational_permit),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK(operational_admission.valid());
    evidence.operational_accept = true;

    const MigrationRescueOtaSessionClaims wrong_session_claims =
        operational_admission.claimsForTesting();
    OtaJournalTransaction wrong_session_transaction =
        rescueToOperationalTransactionForTest(wrong_session_claims);
    wrong_session_transaction.transaction_digest[0] ^= 1U;
    VerifiedOtaTransaction wrong_verified_transaction;
    VerifiedOtaTransaction::sealForTesting(
        wrong_verified_transaction, wrong_session_transaction);
    RL_CHECK(!armed_store.consumeRescueOtaSessionAdmissionForTesting(
        operational_admission, wrong_session_claims,
        wrong_verified_transaction, workspace, sizeof(workspace)));
    RL_CHECK(!operational_admission.valid());
    RL_CHECK(!wrong_verified_transaction.valid());

    // A failed or abandoned opaque session keeps this authority observation
    // reserved.  Reload, re-observe all evidence, and prove the exact C2a
    // transaction digest before the installer/session boundary may consume it.
    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);

    // Reconstruct the exact still-selected RescueMaintenance terminal from
    // the physical C2a A/B journal and mint the real durable authority token.
    // This token is deliberately obtained before the operational permit and
    // then consumed in the same authority-owned call frame as admission and
    // the first RescueToOperational journal mutation.
    const OtaJournalRecord maintenance_record =
        maintenanceReceiptRecord(armed_receipted);
    RL_CHECK_EQ(validateOtaJournalRecord(maintenance_record),
                OtaJournalStatus::Ok);
    OtaJournalMemoryStore maintenance_journal_blobs;
    RL_CHECK(maintenance_journal_blobs.put(
        OtaJournalStorageSlot::A, maintenance_record));
    RL_CHECK(maintenance_journal_blobs.put(
        OtaJournalStorageSlot::B, maintenance_record));
    AtomicOtaJournalStore maintenance_journal_store;
    OtaJournalRecord maintenance_current = {};
    RL_CHECK_EQ(maintenance_journal_store.load(
                    maintenance_journal_blobs, maintenance_current),
                OtaJournalStatus::Ok);
    OtaBootObservation maintenance_observation =
        terminalObservationForTest(
            maintenance_record, kRescueBootNonce);
    maintenance_observation.running_partition =
        maintenance_observation.target.partition;
    maintenance_observation.boot_partition =
        maintenance_observation.target.partition;
    maintenance_observation.running_image =
        maintenance_observation.target;
    maintenance_observation.running_state = OtaPlatformImageState::Valid;
    const OtaTerminalReceipt maintenance_receipt =
        terminalReceiptForTest(maintenance_record);
    OtaTerminalReceipt exact_maintenance_receipt = maintenance_receipt;
    exact_maintenance_receipt.running_partition =
        exact_maintenance_receipt.target.partition;
    exact_maintenance_receipt.boot_partition =
        exact_maintenance_receipt.target.partition;
    uint64_t terminal_observation_sequence = 44;
    auto issue_acceptance = [&] (
        OtaAuthorityAcceptancePurpose purpose,
        OtaDurableAuthorityAcceptance &acceptance
    ) -> bool {
        VerifiedOtaTerminalReceipt terminal;
        if (maintenance_journal_store.makeVerifiedTerminalReceipt(
                maintenance_journal_blobs, maintenance_current,
                maintenance_observation,
                terminal_observation_sequence++, terminal) !=
                OtaJournalStatus::Ok) {
            return false;
        }
        if (capsule_store.issueLoadedEvidence(
                capsule_blobs, workspace, sizeof(workspace),
                capsule_evidence) != V5CapsuleStatus::Ok) {
            return false;
        }
        const size_t root_writes = roots.write_calls;
        const size_t commit_writes = journal.write_calls;
        const MigrationAuthorityMetadata before = metadata;
        const MigrationAuthorityStatus status =
            armed_store.issueOtaDurableAuthorityAcceptance(
                roots, journal, MigrationReceiptKind::Maintenance,
                purpose, terminal, &capsule_evidence, nullptr, 0,
                workspace, sizeof(workspace), metadata, acceptance);
        return status == MigrationAuthorityStatus::Ok &&
            acceptance.valid() && roots.write_calls == root_writes &&
            journal.write_calls == commit_writes &&
            metadata.record_generation == before.record_generation &&
            memcmp(metadata.image_sha256, before.image_sha256,
                   sizeof(metadata.image_sha256)) == 0;
    };
    auto prepare_operational_admission = [&] (
        MigrationRescueOtaSessionAdmission &admission,
        MigrationRescueOtaSessionClaims &claims,
        VerifiedOtaTransaction &transaction
    ) -> bool {
        if (capsule_store.issueLoadedEvidence(
                capsule_blobs, workspace, sizeof(workspace),
                capsule_evidence) != V5CapsuleStatus::Ok ||
            armed_store.verifyRuntimeEvidence(
                evidence, capsule_evidence, workspace,
                sizeof(workspace), armed_runtime) !=
                MigrationAuthorityStatus::Ok ||
            armed_store.issueLifecycleAttestation(
                lifecycle, lifecycle_attestation) !=
                MigrationAuthorityStatus::Ok ||
            armed_store.issueOperationalInstallPermit(
                armed_runtime, lifecycle_attestation,
                operational_permit) != MigrationAuthorityStatus::Ok ||
            armed_store.consumeOperationalInstallPermit(
                operational_permit, workspace, sizeof(workspace),
                admission) != MigrationAuthorityStatus::Ok) {
            return false;
        }
        claims = admission.claimsForTesting();
        VerifiedOtaTransaction::sealForTesting(
            transaction, rescueToOperationalTransactionForTest(claims));
        return admission.valid() && transaction.valid();
    };

    // A purpose-confused acceptance, wrong receipt, stale serial, missing
    // acceptance, or cross-authority token burns every presented token before
    // the first journal write.  None can invalidate a newer outstanding
    // acceptance or turn a failed ordering into a caller-visible approval.
    const size_t no_mutation_writes = maintenance_journal_blobs.write_calls;
    OtaTargetWriteIntentPermit write_intent_permit;
    {
        OtaDurableAuthorityAcceptance wrong_purpose;
        RL_CHECK(issue_acceptance(
            OtaAuthorityAcceptancePurpose::AcquireRescueMaintenanceLease,
            wrong_purpose));
        MigrationRescueOtaSessionAdmission admission;
        MigrationRescueOtaSessionClaims claims = {};
        VerifiedOtaTransaction transaction;
        RL_CHECK(prepare_operational_admission(
            admission, claims, transaction));
        RL_CHECK_EQ(armed_store.beginRescueToOperationalJournalForTesting(
                        admission, claims, transaction, wrong_purpose,
                        exact_maintenance_receipt,
                        maintenance_journal_store,
                        maintenance_journal_blobs, maintenance_current,
                        workspace, sizeof(workspace), write_intent_permit),
                    OtaJournalStatus::ReceiptAcknowledgementMismatch);
        RL_CHECK(!admission.valid());
        RL_CHECK(!transaction.valid());
        RL_CHECK(!wrong_purpose.valid());
        RL_CHECK_EQ(maintenance_journal_blobs.write_calls,
                    no_mutation_writes);
    }
    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    {
        OtaDurableAuthorityAcceptance wrong_receipt_acceptance;
        RL_CHECK(issue_acceptance(
            OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
            wrong_receipt_acceptance));
        MigrationRescueOtaSessionAdmission admission;
        MigrationRescueOtaSessionClaims claims = {};
        VerifiedOtaTransaction transaction;
        RL_CHECK(prepare_operational_admission(
            admission, claims, transaction));
        OtaTerminalReceipt wrong_receipt = exact_maintenance_receipt;
        ++wrong_receipt.journal_generation;
        RL_CHECK_EQ(armed_store.beginRescueToOperationalJournalForTesting(
                        admission, claims, transaction,
                        wrong_receipt_acceptance, wrong_receipt,
                        maintenance_journal_store,
                        maintenance_journal_blobs, maintenance_current,
                        workspace, sizeof(workspace), write_intent_permit),
                    OtaJournalStatus::ReceiptAcknowledgementMismatch);
        RL_CHECK_EQ(maintenance_journal_blobs.write_calls,
                    no_mutation_writes);
    }
    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    {
        OtaDurableAuthorityAcceptance stale_a;
        OtaDurableAuthorityAcceptance current_b;
        RL_CHECK(issue_acceptance(
            OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
            stale_a));
        RL_CHECK(issue_acceptance(
            OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
            current_b));
        MigrationRescueOtaSessionAdmission admission;
        MigrationRescueOtaSessionClaims claims = {};
        VerifiedOtaTransaction transaction;
        RL_CHECK(prepare_operational_admission(
            admission, claims, transaction));
        RL_CHECK_EQ(armed_store.beginRescueToOperationalJournalForTesting(
                        admission, claims, transaction, stale_a,
                        exact_maintenance_receipt,
                        maintenance_journal_store,
                        maintenance_journal_blobs, maintenance_current,
                        workspace, sizeof(workspace), write_intent_permit),
                    OtaJournalStatus::ReceiptAcknowledgementMismatch);
        RL_CHECK(current_b.valid());
        RL_CHECK_EQ(maintenance_journal_blobs.write_calls,
                    no_mutation_writes);
        // Replaying stale A cannot clear the newer B family reservation.
        VerifiedOtaTransaction replay_transaction;
        VerifiedOtaTransaction::sealForTesting(
            replay_transaction,
            rescueToOperationalTransactionForTest(claims));
        RL_CHECK_EQ(armed_store.beginRescueToOperationalJournalForTesting(
                        admission, claims, replay_transaction, stale_a,
                        exact_maintenance_receipt,
                        maintenance_journal_store,
                        maintenance_journal_blobs, maintenance_current,
                        workspace, sizeof(workspace), write_intent_permit),
                    OtaJournalStatus::ReceiptAcknowledgementMismatch);
        RL_CHECK(current_b.valid());
        RL_CHECK_EQ(maintenance_journal_blobs.write_calls,
                    no_mutation_writes);
    }
    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    {
        MigrationRescueOtaSessionAdmission admission;
        MigrationRescueOtaSessionClaims claims = {};
        VerifiedOtaTransaction transaction;
        RL_CHECK(prepare_operational_admission(
            admission, claims, transaction));
        OtaDurableAuthorityAcceptance missing_acceptance;
        RL_CHECK_EQ(armed_store.beginRescueToOperationalJournalForTesting(
                        admission, claims, transaction, missing_acceptance,
                        exact_maintenance_receipt,
                        maintenance_journal_store,
                        maintenance_journal_blobs, maintenance_current,
                        workspace, sizeof(workspace), write_intent_permit),
                    OtaJournalStatus::ReceiptAcknowledgementMismatch);
        RL_CHECK_EQ(maintenance_journal_blobs.write_calls,
                    no_mutation_writes);
    }
    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    {
        OtaDurableAuthorityAcceptance cross_acceptance;
        RL_CHECK(issue_acceptance(
            OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
            cross_acceptance));
        MigrationRescueOtaSessionAdmission cross_admission;
        MigrationRescueOtaSessionClaims cross_claims = {};
        VerifiedOtaTransaction cross_transaction;
        RL_CHECK(prepare_operational_admission(
            cross_admission, cross_claims, cross_transaction));
        AtomicMigrationAuthorityStore other_authority;
        MigrationAuthorityRecord other_loaded = {};
        MigrationAuthorityMetadata other_metadata = {};
        RL_CHECK_EQ(other_authority.load(
                        roots, journal, workspace, sizeof(workspace),
                        other_loaded, other_metadata),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK_EQ(other_authority.
                        beginRescueToOperationalJournalForTesting(
                            cross_admission, cross_claims,
                            cross_transaction, cross_acceptance,
                            exact_maintenance_receipt,
                            maintenance_journal_store,
                            maintenance_journal_blobs,
                            maintenance_current, workspace,
                            sizeof(workspace), write_intent_permit),
                    OtaJournalStatus::ReceiptAcknowledgementMismatch);
        RL_CHECK_EQ(maintenance_journal_blobs.write_calls,
                    no_mutation_writes);
    }

    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    OtaDurableAuthorityAcceptance operational_acceptance;
    RL_CHECK(issue_acceptance(
        OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
        operational_acceptance));
    MigrationRescueOtaSessionClaims exact_session_claims = {};
    VerifiedOtaTransaction exact_verified_transaction;
    RL_CHECK(prepare_operational_admission(
        operational_admission, exact_session_claims,
        exact_verified_transaction));
    RL_CHECK_EQ(armed_store.beginRescueToOperationalJournalForTesting(
                    operational_admission, exact_session_claims,
                    exact_verified_transaction, operational_acceptance,
                    exact_maintenance_receipt, maintenance_journal_store,
                    maintenance_journal_blobs, maintenance_current,
                    workspace, sizeof(workspace), write_intent_permit),
                OtaJournalStatus::Ok);
    RL_CHECK(!operational_admission.valid());
    RL_CHECK(!operational_acceptance.valid());
    RL_CHECK(!exact_verified_transaction.valid());
    RL_CHECK(write_intent_permit.valid());
    RL_CHECK(maintenance_journal_blobs.write_calls > no_mutation_writes);
    RL_CHECK_EQ(maintenance_current.phase,
                OtaJournalPhase::TargetWriteIntent);

    // Reboot at the write-intent cut revokes the volatile permit.  The
    // original begin path cannot be replayed from phase 11; only a fresh
    // authority admission for the same anchored transaction may mint a new
    // retry-only write permit, and doing so performs no durable write.
    OtaJournalMemoryStore retry_journal_blobs = maintenance_journal_blobs;
    AtomicOtaJournalStore retry_journal_store;
    OtaJournalRecord retry_current = {};
    RL_CHECK_EQ(retry_journal_store.load(
                    retry_journal_blobs, retry_current),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(retry_current.phase, OtaJournalPhase::TargetWriteIntent);
    const size_t retry_baseline_writes = retry_journal_blobs.write_calls;
    {
        OtaDurableAuthorityAcceptance replay_acceptance;
        OtaDurableAuthorityAcceptance::sealForTesting(
            replay_acceptance,
            OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
            1, exact_maintenance_receipt);
        VerifiedOtaTransaction replay_transaction;
        VerifiedOtaTransaction::sealForTesting(
            replay_transaction,
            rescueToOperationalTransactionForTest(exact_session_claims));
        OtaTargetWriteIntentPermit rejected_initial_permit;
        RL_CHECK_EQ(retry_journal_store.
                        beginTransactionAfterRescueMaintenance(
                            retry_journal_blobs, retry_current,
                            exact_maintenance_receipt, replay_acceptance,
                            replay_transaction,
                            rejected_initial_permit),
                    OtaJournalStatus::ReceiptProofMismatch);
        RL_CHECK(!replay_acceptance.valid());
        RL_CHECK(!replay_transaction.valid());
        RL_CHECK(!rejected_initial_permit.valid());
        RL_CHECK_EQ(retry_journal_blobs.write_calls,
                    retry_baseline_writes);
    }

    uint64_t retry_pre_tls_sequence = 100;
    uint64_t retry_session_id = 1000;
    auto prepare_retry_admission = [&] (
        MigrationRescueOtaSessionAdmission &admission,
        MigrationRescueOtaSessionClaims &claims,
        VerifiedOtaTransaction &transaction
    ) -> bool {
        if (armed_store.load(
                roots, journal, workspace, sizeof(workspace), loaded,
                metadata) != MigrationAuthorityStatus::Ok) {
            return false;
        }

        // A phase-11 reboot cannot inherit the pre-TLS or operational
        // capability used for the initial write.  Re-observe the exact
        // rescue source and consume a fresh authenticated listener admission
        // before deriving the retry-only operational admission.
        evidence.pre_tls_freshness.observation_sequence =
            retry_pre_tls_sequence++;
        if (capsule_store.issueLoadedEvidence(
                capsule_blobs, workspace, sizeof(workspace),
                capsule_evidence) != V5CapsuleStatus::Ok ||
            armed_store.verifyRuntimeEvidence(
                evidence, capsule_evidence, workspace, sizeof(workspace),
                armed_runtime) != MigrationAuthorityStatus::Ok ||
            armed_store.issueLifecycleAttestation(
                lifecycle, lifecycle_attestation) !=
                    MigrationAuthorityStatus::Ok) {
            return false;
        }
        RescueOtaSessionBinding retry_pre_tls_binding = {};
        RescueOtaSessionAdmission retry_pre_tls_admission;
        if (armed_store.issueRescueOtaPreTlsSessionAdmission(
                armed_runtime, lifecycle_attestation, workspace,
                sizeof(workspace), retry_pre_tls_binding,
                retry_pre_tls_admission) != MigrationAuthorityStatus::Ok) {
            return false;
        }
        RescueOtaSession retry_pre_tls_session(noop_installer);
        if (retry_pre_tls_session.arm(
                retry_pre_tls_admission,
                RescueOtaSessionConfig::secureDefaults(),
                retry_session_id++) != RescueOtaSessionStatus::Ok) {
            return false;
        }

        // The pre-TLS capability is deliberately usable only by this same
        // store instance after a fresh physical authority read.
        if (armed_store.load(
                roots, journal, workspace, sizeof(workspace), loaded,
                metadata) != MigrationAuthorityStatus::Ok) {
            return false;
        }
        evidence.operational_freshness.pre_tls_admission_serial =
            retry_pre_tls_binding.authority_serial;
        evidence.operational_freshness.boot_session_nonce =
            retry_pre_tls_binding.boot_session_nonce;
        evidence.operational_freshness.observation_sequence =
            retry_pre_tls_sequence++;
        return prepare_operational_admission(
            admission, claims, transaction);
    };

    // Board, protected authority root, frozen source, predecessor and signed
    // transaction are independent exact bindings.  Any mismatch burns the
    // fresh volatile admission but leaves the phase-11 journal untouched.
    for (uint8_t mismatch = 0; mismatch < 5; ++mismatch) {
        MigrationRescueOtaSessionAdmission retry_admission;
        MigrationRescueOtaSessionClaims retry_claims = {};
        VerifiedOtaTransaction retry_transaction;
        RL_CHECK(prepare_retry_admission(
            retry_admission, retry_claims, retry_transaction));
        MigrationRescueOtaSessionClaims expected_retry = retry_claims;
        if (mismatch == 0) {
            expected_retry.board_id[0] ^= 1U;
        } else if (mismatch == 1) {
            expected_retry.authority_image_sha256[0] ^= 1U;
        } else if (mismatch == 2) {
            expected_retry.frozen_legacy_source.image_sha256[0] ^= 1U;
        } else if (mismatch == 3) {
            expected_retry.predecessor_receipt.transaction_digest[0] ^= 1U;
        } else {
            OtaJournalTransaction wrong_transaction =
                rescueToOperationalTransactionForTest(retry_claims);
            wrong_transaction.transaction_digest[0] ^= 1U;
            VerifiedOtaTransaction::sealForTesting(
                retry_transaction, wrong_transaction);
            CryptoProvider::secureZero(
                &wrong_transaction, sizeof(wrong_transaction));
        }
        OtaTargetWriteIntentPermit rejected_retry_permit;
        RL_CHECK_EQ(armed_store.
                        resumeRescueToOperationalJournalForTesting(
                            retry_admission, expected_retry,
                            retry_transaction, retry_journal_store,
                            retry_journal_blobs, retry_current, workspace,
                            sizeof(workspace), rejected_retry_permit),
                    OtaJournalStatus::ReceiptAcknowledgementMismatch);
        RL_CHECK(!retry_admission.valid());
        RL_CHECK(!retry_transaction.valid());
        RL_CHECK(!rejected_retry_permit.valid());
        RL_CHECK_EQ(retry_journal_blobs.write_calls,
                    retry_baseline_writes);
        RL_CHECK_EQ(retry_current.phase,
                    OtaJournalPhase::TargetWriteIntent);
    }

    {
        MigrationRescueOtaSessionAdmission retry_admission;
        MigrationRescueOtaSessionClaims retry_claims = {};
        VerifiedOtaTransaction retry_transaction;
        RL_CHECK(prepare_retry_admission(
            retry_admission, retry_claims, retry_transaction));
        OtaJournalMemoryStore wrong_store = retry_journal_blobs;
        OtaTargetWriteIntentPermit wrong_store_permit;
        RL_CHECK_EQ(armed_store.
                        resumeRescueToOperationalJournalForTesting(
                            retry_admission, retry_claims,
                            retry_transaction, retry_journal_store,
                            wrong_store, retry_current, workspace,
                            sizeof(workspace), wrong_store_permit),
                    OtaJournalStatus::ReceiptAcknowledgementMismatch);
        RL_CHECK(!wrong_store_permit.valid());
        RL_CHECK_EQ(retry_journal_blobs.write_calls,
                    retry_baseline_writes);
        RL_CHECK_EQ(wrong_store.write_calls, retry_baseline_writes);
    }

    {
        MigrationRescueOtaSessionAdmission retry_admission;
        MigrationRescueOtaSessionClaims retry_claims = {};
        VerifiedOtaTransaction retry_transaction;
        RL_CHECK(prepare_retry_admission(
            retry_admission, retry_claims, retry_transaction));
        OtaJournalRecord wrong_generation = retry_current;
        ++wrong_generation.generation;
        OtaTargetWriteIntentPermit wrong_generation_permit;
        RL_CHECK_EQ(armed_store.
                        resumeRescueToOperationalJournalForTesting(
                            retry_admission, retry_claims,
                            retry_transaction, retry_journal_store,
                            retry_journal_blobs, wrong_generation, workspace,
                            sizeof(workspace), wrong_generation_permit),
                    OtaJournalStatus::ReceiptAcknowledgementMismatch);
        RL_CHECK(!wrong_generation_permit.valid());
        RL_CHECK_EQ(retry_journal_blobs.write_calls,
                    retry_baseline_writes);
    }

    OtaTargetWriteIntentPermit retry_write_permit;
    {
        MigrationRescueOtaSessionAdmission retry_admission;
        MigrationRescueOtaSessionClaims retry_claims = {};
        VerifiedOtaTransaction retry_transaction;
        RL_CHECK(prepare_retry_admission(
            retry_admission, retry_claims, retry_transaction));
        RL_CHECK_EQ(armed_store.
                        resumeRescueToOperationalJournalForTesting(
                            retry_admission, retry_claims,
                            retry_transaction, retry_journal_store,
                            retry_journal_blobs, retry_current, workspace,
                            sizeof(workspace), retry_write_permit),
                    OtaJournalStatus::Ok);
        RL_CHECK(!retry_admission.valid());
        RL_CHECK(!retry_transaction.valid());
        RL_CHECK(retry_write_permit.valid());
        RL_CHECK_EQ(retry_journal_blobs.write_calls,
                    retry_baseline_writes);
        RL_CHECK(retry_journal_store.targetWriteIntentPermitMatches(
            retry_write_permit, retry_journal_blobs, retry_current));
        OtaJournalMemoryStore unrelated_store = retry_journal_blobs;
        RL_CHECK(!retry_journal_store.targetWriteIntentPermitMatches(
            retry_write_permit, unrelated_store, retry_current));
    }

    OtaTargetWriteReadbackEvidence exact_readback = {};
    exact_readback.partition = maintenance_current.transaction.target_partition;
    exact_readback.image_length =
        maintenance_current.transaction.target_image_size;
    memcpy(exact_readback.image_sha256,
           maintenance_current.transaction.target_image_digest,
           sizeof(exact_readback.image_sha256));
    exact_readback.software_version =
        maintenance_current.transaction.target_software_version;
    exact_readback.secure_version =
        maintenance_current.transaction.target_secure_version;
    exact_readback.capability =
        maintenance_current.transaction.target_capability;
    OtaTargetWriteReadbackEvidence wrong_retry_readback = exact_readback;
    wrong_retry_readback.image_sha256[0] ^= 1U;
    RL_CHECK_EQ(retry_journal_store.completeTargetWriteIntent(
                    retry_journal_blobs, retry_current,
                    retry_write_permit, wrong_retry_readback),
                OtaJournalStatus::ReadbackFailure);
    RL_CHECK(!retry_write_permit.valid());
    RL_CHECK_EQ(retry_journal_blobs.write_calls, retry_baseline_writes);
    RL_CHECK_EQ(retry_journal_store.completeTargetWriteIntent(
                    retry_journal_blobs, retry_current,
                    retry_write_permit, exact_readback),
                OtaJournalStatus::ReceiptAcknowledgementMismatch);
    RL_CHECK_EQ(retry_current.phase, OtaJournalPhase::TargetWriteIntent);
    RL_CHECK_EQ(maintenance_journal_store.completeTargetWriteIntent(
                    maintenance_journal_blobs, maintenance_current,
                    write_intent_permit, exact_readback),
                OtaJournalStatus::Ok);
    RL_CHECK(!write_intent_permit.valid());
    RL_CHECK_EQ(maintenance_current.phase,
                OtaJournalPhase::ImageVerified);
    const size_t published_writes = maintenance_journal_blobs.write_calls;
    RL_CHECK_EQ(armed_store.beginRescueToOperationalJournalForTesting(
                    operational_admission, exact_session_claims,
                    exact_verified_transaction, operational_acceptance,
                    exact_maintenance_receipt, maintenance_journal_store,
                    maintenance_journal_blobs, maintenance_current,
                    workspace, sizeof(workspace), write_intent_permit),
                OtaJournalStatus::ReceiptAcknowledgementMismatch);
    RL_CHECK_EQ(maintenance_journal_blobs.write_calls, published_writes);
    RL_CHECK_EQ(maintenance_current.phase, OtaJournalPhase::ImageVerified);
    RL_CHECK_EQ(maintenance_current.transaction.kind,
                OtaTransactionKind::RescueToOperational);
    RL_CHECK_EQ(armed_store.issueReceiptResetAcknowledgement(
                    MigrationReceiptKind::Maintenance, evidence, workspace,
                    sizeof(workspace), cross_family_reset),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK_EQ(armed_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);

    // ACTIVE must re-read the exact legacy source after the second Armed
    // publication.  Cut COMPLETED, reload, and accept the exact root.
    uint8_t changed_legacy[kPersistentImageMaximumBytes] = {};
    memcpy(changed_legacy, legacy_image, legacy_length);
    changed_legacy[legacy_length - 1U] ^= 1U;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(armed_store.commit(
                    roots, journal, active, &capsule_evidence,
                    changed_legacy, legacy_length, &evidence, workspace,
                    sizeof(workspace), metadata),
                MigrationAuthorityStatus::SourceMismatch);
    roots = AuthorityMemoryStore();
    journal = CommitJournalMemoryStore();
    RL_CHECK(seedAuthorityPairForTest(
        roots, journal, armed_receipted, active));
    AtomicMigrationAuthorityStore active_store;
    RL_CHECK_EQ(active_store.load(
                    roots, journal, workspace, sizeof(workspace), loaded,
                    metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(loaded.phase, MigrationPhase::Active);

    // Runtime/feature policy consumes exact capsule, rescue, lifecycle and
    // authority evidence.  Old live CONFIRMED receipt availability is not
    // required after its typed reset acknowledgement.
    lifecycle.expected_generation = 7;
    MigrationRuntimeEvidence runtime;
    evidence.runtime_accept = false;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(active_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), runtime),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK(!runtime.valid());
    evidence.runtime_accept = true;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(active_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(active_store.issueLifecycleAttestation(
                    lifecycle, lifecycle_attestation),
                MigrationAuthorityStatus::Ok);
    MigrationBootPolicy policy = active_store.currentBootPolicy(
        nullptr, &runtime, &lifecycle_attestation, workspace,
        sizeof(workspace));
    RL_CHECK_EQ(policy.mode, MigrationBootMode::V5Active);
    RL_CHECK(policy.feature_activation_allowed);
    RL_CHECK(!policy.legacy_fallback_allowed);
    RL_CHECK(!runtime.valid());
    RL_CHECK(!lifecycle_attestation.valid());
    policy = active_store.currentBootPolicy(
        nullptr, &runtime, &lifecycle_attestation, workspace,
        sizeof(workspace));
    RL_CHECK_EQ(policy.mode, MigrationBootMode::Quarantined);

    VerifiedLegacyOtaBridgeAction active_recovery_action;
    RL_CHECK(recovery_action_issuer.sealForTesting(
        LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        LegacyOtaBridgeActionPurpose::RecoverFirstCompatibilityWrite,
        bridge, LegacyOtaBridgeDurableStageStatus::StagedExact, 1,
        kRecoveryStoreObservation, kRecoveryBootNonce, 4,
        active_recovery_action));
    MigrationPristineCompatibilityBootstrapPermit active_recovery_permit;
    RL_CHECK_EQ(active_store.issuePristineCompatibilityBootstrapPermit(
                    bootstrap_coordinator, active_recovery_action,
                    LegacyOtaBridgeAction::StageCompatibilityBootstrap,
                    MigrationPristineMutationPurpose::
                        RecoverFirstCompatibilityWrite,
                    workspace, sizeof(workspace), active_recovery_permit),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK(!active_recovery_permit.valid());

    MigrationLifecycleForbidPermit forbid_permit;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(active_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(active_store.issueLifecycleForbidPermit(
                    runtime, workspace, sizeof(workspace), forbid_permit),
                MigrationAuthorityStatus::Ok);
    MigrationLifecycleForbidPermit current_forbid_permit;
    RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                    capsule_blobs, workspace, sizeof(workspace),
                    capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(active_store.verifyRuntimeEvidence(
                    evidence, capsule_evidence, workspace,
                    sizeof(workspace), runtime),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(active_store.issueLifecycleForbidPermit(
                    runtime, workspace, sizeof(workspace),
                    current_forbid_permit),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(!active_store.consumeLifecycleForbidPermitForTesting(
        forbid_permit));
    RL_CHECK(!forbid_permit.valid());
    RL_CHECK(current_forbid_permit.valid());
    RL_CHECK(active_store.consumeLifecycleForbidPermitForTesting(
        current_forbid_permit));
    RL_CHECK(!active_store.consumeLifecycleForbidPermitForTesting(
        current_forbid_permit));

    // Receipt replay and downgrade/role-confusion are rejected.  A complete
    // two-slot role swap is forward-only and cannot raise the secure floor in
    // this phase-2 protocol.
    MigrationAuthorityRecord rotated = active;
    rotated.record_generation = 8;
    rotated.rescue = sampleRescue(0, 0xC1, 32);
    rotated.primary_image = sampleRescue(1, 0xC2, 33);
    rotated.ota_journal = parkedRescueOta(20);
    rotated.primary_ota = operationalOta(21);
    rotated.ota_journal.transaction_digest[1] ^= 0x11U;
    rotated.primary_ota.transaction_digest[1] ^= 0x22U;
    rotated.maintenance_intent = sampleIntent(
        rotated.primary_image, rotated.rescue, 2, 0xC3);
    rotated.maintenance_ota = rescueMaintenanceOta(22);
    rotated.maintenance_ota.transaction_digest[1] ^= 0x33U;
    RL_CHECK_EQ(validateMigrationTransition(active, rotated),
                MigrationAuthorityStatus::Ok);
    MigrationAuthorityRecord replay = rotated;
    replay.ota_journal = active.ota_journal;
    RL_CHECK_EQ(validateMigrationTransition(active, replay),
                MigrationAuthorityStatus::IllegalTransition);
    MigrationAuthorityRecord downgrade = rotated;
    downgrade.rescue.software_version =
        active.rescue.software_version - 1U;
    RL_CHECK_EQ(validateMigrationTransition(active, downgrade),
                MigrationAuthorityStatus::IllegalTransition);
    MigrationAuthorityRecord floor_raise = rotated;
    ++floor_raise.rescue.secure_version;
    RL_CHECK_EQ(validateMigrationTransition(active, floor_raise),
                MigrationAuthorityStatus::InvalidField);

    // Empty authority+lifecycle cannot recreate Legacy after erasure.
    AuthorityMemoryStore erased_roots;
    CommitJournalMemoryStore erased_journal;
    AtomicMigrationAuthorityStore erased;
    RL_CHECK_EQ(erased.load(
                    erased_roots, erased_journal, workspace,
                    sizeof(workspace), loaded, metadata),
                MigrationAuthorityStatus::Empty);
    MigrationLifecycleAttestation erased_attestation;
    RL_CHECK_EQ(erased.issueLifecycleAttestation(
                    lifecycle, erased_attestation),
                MigrationAuthorityStatus::NotLoaded);
    policy = erased.currentBootPolicy(
        nullptr, nullptr, nullptr, workspace, sizeof(workspace));
    RL_CHECK_EQ(policy.mode, MigrationBootMode::Quarantined);

    // Mirrored COMPLETED makes later root corruption authoritative, never an
    // interrupted-operation repair opportunity.
    AuthorityMemoryStore corrupt_roots = roots;
    CommitJournalMemoryStore corrupt_journal = journal;
    corrupt_roots.images[metadata.slot][
        corrupt_roots.lengths[metadata.slot] - 1U] ^= 1U;
    AtomicMigrationAuthorityStore corrupt_reader;
    RL_CHECK_EQ(corrupt_reader.load(
                    corrupt_roots, corrupt_journal, workspace,
                    sizeof(workspace), loaded, metadata),
                MigrationAuthorityStatus::CommitJournalMismatch);
    RL_CHECK(corrupt_reader.quarantined());

    const MigrationBootstrapIdentity factory = factoryBootstrap(source);
    RL_CHECK(factory.proof_kind ==
             MigrationBootstrapProofKind::FactoryProvisionedAllowedLatch);

    // A journal-less health-failure rollback has its own durable provenance:
    // restored source and failed target are both bound, completion is consumed
    // only after root/lifecycle readback, and the failed target cannot enter
    // shadow migration.  A later authenticated Confirmed retry clears the
    // failed-target field and restores the ordinary migration path.
    const MigrationBootstrapIdentity rollback_bootstrap =
        rollbackBootstrap(source, bridge);
    MigrationAuthorityRecord rollback_root = legacyRecord(1, source);
    rollback_root.primary_image = rollback_bootstrap.compatibility_image;
    rollback_root.rescue = rollback_bootstrap.failed_compatibility_image;
    rollback_root.ota_journal = rollback_bootstrap.compatibility_ota;
    rollback_root.primary_ota = rollback_bootstrap.compatibility_ota;
    rollback_root.secure_floor = rollback_bootstrap.secure_floor;
    AuthorityMemoryStore rollback_roots;
    CommitJournalMemoryStore rollback_journal;
    AtomicMigrationAuthorityStore rollback_store;
    TestBootstrapCoordinator rollback_coordinator;
    rollback_coordinator.expected = &rollback_bootstrap;
    RL_CHECK_EQ(rollback_store.load(
                    rollback_roots, rollback_journal, workspace,
                    sizeof(workspace), loaded, metadata),
                MigrationAuthorityStatus::Empty);
    MigrationPristineCompatibilityBootstrapPermit rollback_permit;
    constexpr uint64_t kRollbackBootNonce = UINT64_C(0x8172635445362718);
    RL_CHECK(issueFinalBootstrapPermit(
        rollback_store, rollback_coordinator, bridge,
        LegacyOtaBridgeAction::FinalizeRolledBackBootstrap,
        kRollbackBootNonce, 1, workspace, sizeof(workspace),
        rollback_permit));
    RL_CHECK_EQ(rollback_store.bootstrapLegacy(
                    rollback_roots, rollback_journal, rollback_root,
                    rollback_bootstrap, rollback_coordinator,
                    rollback_permit, bridge, kRollbackBootNonce, 1,
                    workspace, sizeof(workspace), metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(rollback_coordinator.completed);
    RL_CHECK(rollback_coordinator.consumed);
    MigrationAuthorityRecord forbidden_shadow = shadow;
    forbidden_shadow.record_generation = 2;
    forbidden_shadow.primary_image = rollback_root.primary_image;
    forbidden_shadow.ota_journal = rollback_root.ota_journal;
    forbidden_shadow.primary_ota = rollback_root.primary_ota;
    forbidden_shadow.secure_floor = rollback_root.secure_floor;
    RL_CHECK_EQ(validateMigrationTransition(
                    rollback_root, forbidden_shadow),
                MigrationAuthorityStatus::InvalidField);

    // Real C2a terminal capability -> authority WAL/root/COMPLETED -> opaque
    // C2a acceptance handshake.  The physical journal proof is consumed on
    // every attempt; PREPARED rolls a torn authority write forward, and a
    // dropped/stale acceptance cannot clear a newer outstanding serial.
    {
        const MigrationRescueIdentity receipt_rescue =
            sampleRescue(1, 0x91, 31);
        const OtaJournalRecord parked_record = parkedReceiptRecord(
            shadow, receipt_rescue);
        const OtaTerminalReceipt parked_receipt =
            terminalReceiptForTest(parked_record);
        OtaJournalMemoryStore receipt_journal_blobs;
        RL_CHECK(receipt_journal_blobs.put(
            OtaJournalStorageSlot::A, parked_record));
        RL_CHECK(receipt_journal_blobs.put(
            OtaJournalStorageSlot::B, parked_record));
        AtomicOtaJournalStore receipt_journal_store;
        OtaJournalRecord receipt_current = {};
        RL_CHECK_EQ(receipt_journal_store.load(
                        receipt_journal_blobs, receipt_current),
                    OtaJournalStatus::Ok);
        const OtaBootObservation receipt_observation =
            terminalObservationForTest(
                parked_record, UINT64_C(0xA55A112233445566));

        AuthorityMemoryStore receipt_roots;
        CommitJournalMemoryStore receipt_commit_journal;
        RL_CHECK(seedAuthorityPairForTest(
            receipt_roots, receipt_commit_journal, legacy, shadow));
        AtomicMigrationAuthorityStore receipt_authority;
        RL_CHECK_EQ(receipt_authority.load(
                        receipt_roots, receipt_commit_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::Ok);

        VerifiedOtaTerminalReceipt stale_terminal;
        VerifiedOtaTerminalReceipt current_terminal;
        RL_CHECK_EQ(receipt_journal_store.makeVerifiedTerminalReceipt(
                        receipt_journal_blobs, receipt_current,
                        receipt_observation, 1, stale_terminal),
                    OtaJournalStatus::Ok);
        RL_CHECK_EQ(receipt_journal_store.makeVerifiedTerminalReceipt(
                        receipt_journal_blobs, receipt_current,
                        receipt_observation, 2, current_terminal),
                    OtaJournalStatus::Ok);
        OtaDurableAuthorityAcceptance acceptance_a;
        RL_CHECK_EQ(receipt_authority.issueOtaDurableAuthorityAcceptance(
                        receipt_roots, receipt_commit_journal,
                        MigrationReceiptKind::ParkedRescue,
                        OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
                        stale_terminal, nullptr, nullptr, 0, workspace,
                        sizeof(workspace), metadata, acceptance_a),
                    MigrationAuthorityStatus::EvidenceMismatch);
        RL_CHECK(!stale_terminal.valid());
        RL_CHECK(current_terminal.valid());

        V5LoadedCapsuleEvidence receipt_capsule_evidence;
        RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                        capsule_blobs, workspace, sizeof(workspace),
                        receipt_capsule_evidence),
                    V5CapsuleStatus::Ok);
        receipt_roots.tear_next_write = true;
        RL_CHECK_EQ(receipt_authority.issueOtaDurableAuthorityAcceptance(
                        receipt_roots, receipt_commit_journal,
                        MigrationReceiptKind::ParkedRescue,
                        OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
                        current_terminal, &receipt_capsule_evidence, nullptr, 0,
                        workspace, sizeof(workspace), metadata, acceptance_a),
                    MigrationAuthorityStatus::RecoveryPending);
        RL_CHECK(!acceptance_a.valid());
        RL_CHECK(!current_terminal.valid());

        AtomicMigrationAuthorityStore receipt_recovery;
        RL_CHECK_EQ(receipt_recovery.load(
                        receipt_roots, receipt_commit_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK_EQ(loaded.phase, MigrationPhase::RescueVerified);
        RL_CHECK_EQ(loaded.ota_journal.phase,
                    MigrationBoundOtaPhase::ParkedRescueConfirmed);

        RL_CHECK_EQ(receipt_journal_store.makeVerifiedTerminalReceipt(
                        receipt_journal_blobs, receipt_current,
                        receipt_observation, 3, current_terminal),
                    OtaJournalStatus::Ok);
        RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                        capsule_blobs, workspace, sizeof(workspace),
                        receipt_capsule_evidence),
                    V5CapsuleStatus::Ok);
        RL_CHECK_EQ(receipt_recovery.issueOtaDurableAuthorityAcceptance(
                        receipt_roots, receipt_commit_journal,
                        MigrationReceiptKind::ParkedRescue,
                        OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
                        current_terminal, &receipt_capsule_evidence, nullptr, 0,
                        workspace, sizeof(workspace), metadata, acceptance_a),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK(acceptance_a.valid());

        VerifiedOtaTerminalReceipt replacement_terminal;
        OtaDurableAuthorityAcceptance acceptance_b;
        RL_CHECK_EQ(receipt_journal_store.makeVerifiedTerminalReceipt(
                        receipt_journal_blobs, receipt_current,
                        receipt_observation, 4, replacement_terminal),
                    OtaJournalStatus::Ok);
        RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                        capsule_blobs, workspace, sizeof(workspace),
                        receipt_capsule_evidence),
                    V5CapsuleStatus::Ok);
        RL_CHECK_EQ(receipt_recovery.issueOtaDurableAuthorityAcceptance(
                        receipt_roots, receipt_commit_journal,
                        MigrationReceiptKind::ParkedRescue,
                        OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
                        replacement_terminal, &receipt_capsule_evidence,
                        nullptr, 0, workspace, sizeof(workspace), metadata,
                        acceptance_b),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK(!receipt_recovery.
            consumeOtaDurableAuthorityAcceptanceBinding(
                acceptance_a,
                OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
                parked_receipt));
        RL_CHECK(acceptance_b.valid());
        RL_CHECK(receipt_recovery.
            consumeOtaDurableAuthorityAcceptanceBinding(
                acceptance_b,
                OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
                parked_receipt));
        RL_CHECK(!receipt_recovery.
            consumeOtaDurableAuthorityAcceptanceBinding(
                acceptance_b,
                OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
                parked_receipt));
    }

    // The typed COMPLETED journal is authoritative for both physical roots.
    // CRC-stale journal peers are repaired, but a CRC-valid future schema,
    // equal-generation divergence, impossible generation gap, selected-peer
    // reread failure, or any root mismatch fails closed.
    {
        // A power cut while publishing the terminal COMPLETED marker never
        // exposes a fallback root. Reboot rolls the exact already-read-back
        // ARMED or ACTIVE target forward from PREPARED. A root adapter that
        // reports failure after a complete write is accepted only after the
        // same exact readback and terminal marker become durable.
        // Typed first-arm peer replication, including PREPARED/root/COMPLETED
        // cuts and predecessor-reread tamper, is exercised through the only
        // production-capable coordinator in test_trusted_role1_migration_plan.
        // Seed that exact completed result here to keep the remaining cases
        // scoped to generic authority recovery after both peers are ARMED.
        AuthorityMemoryStore armed_cut_roots;
        CommitJournalMemoryStore armed_cut_journal;
        RL_CHECK(seedAuthorityPairForTest(
            armed_cut_roots, armed_cut_journal, armed, armed_replica));
        AtomicMigrationAuthorityStore armed_cut_reboot;
        RL_CHECK_EQ(armed_cut_reboot.load(
                        armed_cut_roots, armed_cut_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK_EQ(loaded.phase, MigrationPhase::CutoverArmed);
        RL_CHECK_EQ(loaded.record_generation,
                    armed_replica.record_generation);

        AuthorityMemoryStore active_cut_roots;
        CommitJournalMemoryStore active_cut_journal;
        RL_CHECK(seedAuthorityPairForTest(
            active_cut_roots, active_cut_journal, armed_receipted, active));
        AtomicMigrationAuthorityStore active_cut_writer;
        RL_CHECK_EQ(active_cut_writer.load(
                        active_cut_roots, active_cut_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::Ok);
        AuthorityCapsuleMemoryStore active_cut_capsule_blobs = capsule_blobs;
        AtomicV5CapsuleStore active_cut_capsule_store;
        PersistentState active_cut_state = {};
        V5CapsuleMetadata next_active_capsule = {};
        RL_CHECK_EQ(active_cut_capsule_store.loadLatest(
                        active_cut_capsule_blobs, workspace,
                        sizeof(workspace), active_cut_state,
                        next_active_capsule),
                    V5CapsuleStatus::Ok);
        V5LoadedCapsuleEvidence active_cut_capsule_evidence;
        RL_CHECK_EQ(active_cut_capsule_store.issueLoadedEvidence(
                        active_cut_capsule_blobs, workspace,
                        sizeof(workspace), active_cut_capsule_evidence),
                    V5CapsuleStatus::Ok);
        MigrationRuntimeEvidence active_cut_runtime;
        RL_CHECK_EQ(active_cut_writer.verifyRuntimeEvidence(
                        evidence, active_cut_capsule_evidence, workspace,
                        sizeof(workspace), active_cut_runtime),
                    MigrationAuthorityStatus::Ok);
        MigrationLifecycleAttestation active_cut_lifecycle;
        RL_CHECK_EQ(active_cut_writer.issueLifecycleAttestation(
                        lifecycle, active_cut_lifecycle),
                    MigrationAuthorityStatus::Ok);
        V5ActiveWritePermit active_cut_permit;
        RL_CHECK_EQ(active_cut_writer.issueActiveWritePermit(
                        active_cut_runtime, active_cut_lifecycle,
                        active_cut_permit),
                    MigrationAuthorityStatus::Ok);
        ++active_cut_state.storage_generation;
        ++active_cut_state.board_revision;
        active_cut_journal.tear_on_write_call = 2U;
        V5ActivePublicationCoordinator active_cut_publisher(
            active_cut_writer, active_cut_roots, active_cut_journal,
            active_cut_capsule_store, active_cut_capsule_blobs);
        const V5ActivePublicationResult active_cut_result =
            active_cut_publisher.publish(
                active_cut_permit, active_cut_state, workspace,
                sizeof(workspace));
        RL_CHECK_EQ(active_cut_result.status,
                    V5ActivePublicationStatus::RecoveryRequired);
        RL_CHECK_EQ(active_cut_result.authority_status,
                    MigrationAuthorityStatus::RecoveryPending);
        clearPersistentState(active_cut_state);
        RL_CHECK(!active_cut_writer.quarantined());
        AtomicMigrationAuthorityStore active_cut_reboot;
        RL_CHECK_EQ(active_cut_reboot.load(
                        active_cut_roots, active_cut_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK_EQ(loaded.phase, MigrationPhase::Active);
        RL_CHECK_EQ(loaded.record_generation,
                    active.record_generation + 1U);

        AuthorityMemoryStore uncertain_roots;
        CommitJournalMemoryStore uncertain_journal;
        RL_CHECK(seedAuthorityPairForTest(
            uncertain_roots, uncertain_journal, armed_receipted, active));
        AtomicMigrationAuthorityStore uncertain_writer;
        RL_CHECK_EQ(uncertain_writer.load(
                        uncertain_roots, uncertain_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::Ok);
        AuthorityCapsuleMemoryStore uncertain_capsule_blobs = capsule_blobs;
        AtomicV5CapsuleStore uncertain_capsule_store;
        PersistentState uncertain_state = {};
        V5CapsuleMetadata uncertain_capsule = {};
        RL_CHECK_EQ(uncertain_capsule_store.loadLatest(
                        uncertain_capsule_blobs, workspace,
                        sizeof(workspace), uncertain_state,
                        uncertain_capsule),
                    V5CapsuleStatus::Ok);
        V5LoadedCapsuleEvidence uncertain_capsule_evidence;
        RL_CHECK_EQ(uncertain_capsule_store.issueLoadedEvidence(
                        uncertain_capsule_blobs, workspace,
                        sizeof(workspace), uncertain_capsule_evidence),
                    V5CapsuleStatus::Ok);
        MigrationRuntimeEvidence uncertain_runtime;
        RL_CHECK_EQ(uncertain_writer.verifyRuntimeEvidence(
                        evidence, uncertain_capsule_evidence, workspace,
                        sizeof(workspace), uncertain_runtime),
                    MigrationAuthorityStatus::Ok);
        MigrationLifecycleAttestation uncertain_lifecycle;
        RL_CHECK_EQ(uncertain_writer.issueLifecycleAttestation(
                        lifecycle, uncertain_lifecycle),
                    MigrationAuthorityStatus::Ok);
        V5ActiveWritePermit uncertain_permit;
        RL_CHECK_EQ(uncertain_writer.issueActiveWritePermit(
                        uncertain_runtime, uncertain_lifecycle,
                        uncertain_permit),
                    MigrationAuthorityStatus::Ok);
        ++uncertain_state.storage_generation;
        ++uncertain_state.board_revision;
        uncertain_roots.commit_then_fail = true;
        V5ActivePublicationCoordinator uncertain_publisher(
            uncertain_writer, uncertain_roots, uncertain_journal,
            uncertain_capsule_store, uncertain_capsule_blobs);
        const V5ActivePublicationResult uncertain_result =
            uncertain_publisher.publish(
                uncertain_permit, uncertain_state, workspace,
                sizeof(workspace));
        RL_CHECK_EQ(uncertain_result.status,
                    V5ActivePublicationStatus::Published);
        clearPersistentState(uncertain_state);
        RL_CHECK(!uncertain_writer.quarantined());
        RL_CHECK_EQ(uncertain_writer.load(
                        uncertain_roots, uncertain_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK_EQ(metadata.record_generation,
                    active.record_generation + 1U);
    }

    {
        AuthorityMemoryStore matrix_roots;
        CommitJournalMemoryStore matrix_journal;
        RL_CHECK(seedAuthorityPairForTest(
            matrix_roots, matrix_journal, legacy, shadow));

        CommitJournalMemoryStore stale_journal = matrix_journal;
        stale_journal.images[1][stale_journal.lengths[1] - 1U] ^= 1U;
        AtomicMigrationAuthorityStore stale_reader;
        RL_CHECK_EQ(stale_reader.load(
                        matrix_roots, stale_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::Ok);
        RL_CHECK(!stale_reader.quarantined());

        CommitJournalMemoryStore future_journal = matrix_journal;
        writeLe16(future_journal.images[1] + 4,
                  kMigrationAuthorityCommitSchemaVersion + 1U);
        refreshCommitCrc(future_journal.images[1],
                         future_journal.lengths[1]);
        AtomicMigrationAuthorityStore future_reader;
        RL_CHECK_EQ(future_reader.load(
                        matrix_roots, future_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::UnsupportedSchema);
        RL_CHECK(future_reader.quarantined());

        MigrationAuthorityRecord alternate_shadow = shadow;
        alternate_shadow.primary_image.image_sha256[0] ^= 1U;
        MigrationAuthorityCommitRecord alternate_commit = {};
        RL_CHECK(makeCommitRecord(
            &legacy, 0, alternate_shadow, 1, 2,
            MigrationAuthorityCommitState::Completed,
            alternate_commit));
        CommitJournalMemoryStore divergent_journal = matrix_journal;
        RL_CHECK(divergent_journal.put(1, alternate_commit));
        AtomicMigrationAuthorityStore divergent_journal_reader;
        RL_CHECK_EQ(divergent_journal_reader.load(
                        matrix_roots, divergent_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::DivergentSlots);
        RL_CHECK(divergent_journal_reader.quarantined());

        AuthorityMemoryStore gap_roots;
        CommitJournalMemoryStore gap_journal;
        MigrationAuthorityCommitRecord gap_record = {};
        RL_CHECK(makeCommitRecord(
            &legacy, 0, shadow, 1, 2,
            MigrationAuthorityCommitState::Prepared, gap_record));
        RL_CHECK(gap_journal.put(0, gap_record));
        AtomicMigrationAuthorityStore gap_reader;
        RL_CHECK_EQ(gap_reader.load(
                        gap_roots, gap_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::DivergentSlots);
        RL_CHECK(gap_reader.quarantined());

        CommitJournalMemoryStore reread_journal = matrix_journal;
        reread_journal.fail_on_read_call = 3;
        AtomicMigrationAuthorityStore reread_reader;
        RL_CHECK_EQ(reread_reader.load(
                        matrix_roots, reread_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::IoFailure);
        RL_CHECK(reread_reader.quarantined());

        AuthorityMemoryStore stale_target = matrix_roots;
        stale_target.images[1][stale_target.lengths[1] - 1U] ^= 1U;
        AtomicMigrationAuthorityStore stale_target_reader;
        RL_CHECK_EQ(stale_target_reader.load(
                        stale_target, matrix_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::CommitJournalMismatch);
        RL_CHECK(stale_target_reader.quarantined());

        AuthorityMemoryStore future_target = matrix_roots;
        writeLe16(future_target.images[1] + 4,
                  kMigrationAuthoritySchemaVersion + 1U);
        refreshAuthorityCrc(future_target.images[1],
                            future_target.lengths[1]);
        AtomicMigrationAuthorityStore future_target_reader;
        RL_CHECK_EQ(future_target_reader.load(
                        future_target, matrix_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::UnsupportedSchema);
        RL_CHECK(future_target_reader.quarantined());

        AuthorityMemoryStore invalid_target = matrix_roots;
        invalid_target.images[1][500] = 1U;
        refreshAuthorityCrc(invalid_target.images[1],
                            invalid_target.lengths[1]);
        AtomicMigrationAuthorityStore invalid_target_reader;
        RL_CHECK_EQ(invalid_target_reader.load(
                        invalid_target, matrix_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::InvalidField);
        RL_CHECK(invalid_target_reader.quarantined());

        AuthorityMemoryStore distinct_target = matrix_roots;
        RL_CHECK(distinct_target.put(1, alternate_shadow));
        AtomicMigrationAuthorityStore distinct_target_reader;
        RL_CHECK_EQ(distinct_target_reader.load(
                        distinct_target, matrix_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::CommitJournalMismatch);
        RL_CHECK(distinct_target_reader.quarantined());

        CommitJournalMemoryStore absent_journal;
        AtomicMigrationAuthorityStore journal_less_reader;
        RL_CHECK_EQ(journal_less_reader.load(
                        matrix_roots, absent_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::CommitJournalMismatch);
        RL_CHECK(journal_less_reader.quarantined());

        AuthorityMemoryStore io_roots = matrix_roots;
        io_roots.fail_reads = true;
        AtomicMigrationAuthorityStore io_reader;
        RL_CHECK_EQ(io_reader.load(
                        io_roots, matrix_journal, workspace,
                        sizeof(workspace), loaded, metadata),
                    MigrationAuthorityStatus::IoFailure);
        RL_CHECK(io_reader.quarantined());

        AtomicMigrationAuthorityStore resource_reader;
        RL_CHECK_EQ(resource_reader.load(
                        matrix_roots, matrix_journal, workspace,
                        kMigrationAuthorityCommitRecordBytes - 1U,
                        loaded, metadata),
                    MigrationAuthorityStatus::ResourceLimit);
        RL_CHECK(resource_reader.quarantined());

        // Pool exhaustion is different from a caller-supplied short buffer:
        // it is detected before object/output/storage observation or mutation
        // and remains retryable once the bounded pool is available again.
        AtomicMigrationAuthorityStore exhausted_reader;
        MigrationAuthorityRecord untouched_record;
        MigrationAuthorityMetadata untouched_metadata;
        memset(&untouched_record, 0xA5, sizeof(untouched_record));
        memset(&untouched_metadata, 0x5A, sizeof(untouched_metadata));
        const MigrationAuthorityRecord expected_untouched_record =
            untouched_record;
        const MigrationAuthorityMetadata expected_untouched_metadata =
            untouched_metadata;
        const size_t before_root_reads = matrix_roots.read_calls;
        const size_t before_root_writes = matrix_roots.write_calls;
        const size_t before_journal_reads = matrix_journal.read_calls;
        const size_t before_journal_writes = matrix_journal.write_calls;
        AtomicMigrationAuthorityStore::
            setWorkingSetAllocationFailureForTesting(true);
        const MigrationAuthorityStatus exhausted_status =
            exhausted_reader.load(
                matrix_roots, matrix_journal, workspace,
                sizeof(workspace), untouched_record, untouched_metadata);
        AtomicMigrationAuthorityStore::
            setWorkingSetAllocationFailureForTesting(false);
        RL_CHECK_EQ(exhausted_status,
                    MigrationAuthorityStatus::ResourceLimit);
        RL_CHECK(!exhausted_reader.loaded());
        RL_CHECK(!exhausted_reader.quarantined());
        RL_CHECK(memcmp(&untouched_record, &expected_untouched_record,
                        sizeof(untouched_record)) == 0);
        RL_CHECK(memcmp(&untouched_metadata, &expected_untouched_metadata,
                        sizeof(untouched_metadata)) == 0);
        RL_CHECK_EQ(matrix_roots.read_calls, before_root_reads);
        RL_CHECK_EQ(matrix_roots.write_calls, before_root_writes);
        RL_CHECK_EQ(matrix_journal.read_calls, before_journal_reads);
        RL_CHECK_EQ(matrix_journal.write_calls, before_journal_writes);
        RL_CHECK_EQ(exhausted_reader.load(
                        matrix_roots, matrix_journal, workspace,
                        sizeof(workspace), untouched_record,
                        untouched_metadata),
                    MigrationAuthorityStatus::Ok);
    }

    clearPersistentState(state_scratch);
    return true;
}
