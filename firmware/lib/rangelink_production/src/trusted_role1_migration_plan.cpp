#include "rangelink_production/trusted_role1_migration_plan.h"

#include <new>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/ota_reconciliation.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kCheckpointMagic[4] = {'R', 'L', 'R', 'C'};
constexpr size_t kCheckpointReceiptOffset = 192;
constexpr size_t kCheckpointReceiptShaOffset = 608;
constexpr size_t kCheckpointHashOffset = 640;
constexpr size_t kCheckpointCrcOffset = 672;
static_assert(
    kCheckpointReceiptOffset +
        kRole1CompatibilityReceiptCanonicalBytes ==
        kCheckpointReceiptShaOffset,
    "checkpoint receipt must not overlap its digest");
static_assert(kCheckpointReceiptShaOffset + 32 == kCheckpointHashOffset,
              "checkpoint receipt digest must not overlap record hash");
static_assert(kCheckpointHashOffset + 32 == kCheckpointCrcOffset,
              "checkpoint record hash must not overlap CRC");
static_assert(kCheckpointCrcOffset + 4 <=
                  kRole1CompatibilityCheckpointBytes,
              "checkpoint CRC must fit the canonical image");
constexpr uint8_t kCheckpointHashDomain[] =
    "RangeLink-v2/role1-compatibility-receipt-checkpoint-v1";
constexpr uint8_t kCheckpointReceiptHashDomain[] =
    "RangeLink-v2/role1-compatibility-terminal-receipt-v1";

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

bool capabilityEqual(
    const OtaImageCapabilityBinding &left,
    const OtaImageCapabilityBinding &right
) {
    return bytesEqual(left.product_id, right.product_id,
                      sizeof(left.product_id)) &&
        left.role == right.role &&
        left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.verified_image_length == right.verified_image_length;
}

bool canonicalManifestDigest(
    const OtaManifestV2 &manifest,
    uint8_t *workspace,
    size_t workspace_capacity,
    uint8_t output[32]
) {
    if (output != nullptr) CryptoProvider::secureZero(output, 32);
    if (workspace == nullptr ||
        workspace_capacity < kOtaManifestV2Bytes || output == nullptr) {
        return false;
    }
    const bool encoded = encodeOtaManifestV2(manifest, workspace) ==
        OtaStatus::Ok;
    const ByteSpan span = {workspace, kOtaManifestV2Bytes};
    const bool hashed = encoded && CryptoProvider::sha256(
        &span, 1, output) == CryptoStatus::Ok;
    CryptoProvider::secureZero(workspace, kOtaManifestV2Bytes);
    if (!hashed) CryptoProvider::secureZero(output, 32);
    return hashed;
}

bool partitionEqual(
    const OtaPartitionIdentity &left,
    const OtaPartitionIdentity &right
) {
    return left.slot == right.slot && left.address == right.address &&
        left.size == right.size;
}

void encodePartition(
    const OtaPartitionIdentity &partition,
    uint8_t output[12]
) {
    memset(output, 0, 12);
    output[0] = static_cast<uint8_t>(partition.slot);
    writeBe32(output + 4, partition.address);
    writeBe32(output + 8, partition.size);
}

bool decodePartition(
    const uint8_t input[12],
    OtaPartitionIdentity &partition
) {
    if (!bytesZero(input + 1, 3)) return false;
    partition.slot = static_cast<OtaImageSlot>(input[0]);
    partition.address = readBe32(input + 4);
    partition.size = readBe32(input + 8);
    return isCanonicalOtaPartition(partition);
}

void encodeCapability(
    const OtaImageCapabilityBinding &capability,
    uint8_t output[40]
) {
    memset(output, 0, 40);
    memcpy(output, capability.product_id, 16);
    output[16] = static_cast<uint8_t>(capability.role);
    writeBe16(output + 18, capability.reader_abi);
    writeBe16(output + 20, capability.writer_schema);
    writeBe32(output + 22, capability.readable_schema_mask);
    writeBe16(output + 26, capability.journal_abi);
    writeBe16(output + 28, capability.authority_abi);
    writeBe32(output + 30, capability.feature_mask);
    writeBe32(output + 34, capability.verified_image_length);
}

bool decodeCapability(
    const uint8_t input[40],
    OtaImageCapabilityBinding &capability
) {
    if (input[17] != 0 || !bytesZero(input + 38, 2)) return false;
    memcpy(capability.product_id, input, 16);
    capability.role = static_cast<OtaImageRole>(input[16]);
    capability.reader_abi = readBe16(input + 18);
    capability.writer_schema = readBe16(input + 20);
    capability.readable_schema_mask = readBe32(input + 22);
    capability.journal_abi = readBe16(input + 26);
    capability.authority_abi = readBe16(input + 28);
    capability.feature_mask = readBe32(input + 30);
    capability.verified_image_length = readBe32(input + 34);
    return otaImageCapabilityBindingValid(capability);
}

void encodeTerminalImage(
    const OtaTerminalImageIdentity &image,
    uint8_t output[104]
) {
    memset(output, 0, 104);
    encodeCapability(image.capability, output);
    encodePartition(image.partition, output + 40);
    writeBe32(output + 52, image.image_size);
    memcpy(output + 56, image.image_digest, 32);
    writeBe64(output + 88, image.software_version);
    writeBe32(output + 96, image.secure_version);
    output[100] = static_cast<uint8_t>(image.state);
}

bool decodeTerminalImage(
    const uint8_t input[104],
    OtaTerminalImageIdentity &image
) {
    if (!decodeCapability(input, image.capability) ||
        !decodePartition(input + 40, image.partition) ||
        !bytesZero(input + 101, 3)) {
        return false;
    }
    image.image_size = readBe32(input + 52);
    memcpy(image.image_digest, input + 56, 32);
    image.software_version = readBe64(input + 88);
    image.secure_version = readBe32(input + 96);
    image.state = static_cast<OtaTerminalImageState>(input[100]);
    return image.image_size != 0 &&
        image.image_size <= image.partition.size &&
        image.capability.verified_image_length == image.image_size &&
        image.software_version != 0 && image.secure_version != 0 &&
        !bytesZero(image.image_digest, sizeof(image.image_digest)) &&
        (image.state == OtaTerminalImageState::Valid ||
         image.state == OtaTerminalImageState::Invalid ||
         image.state == OtaTerminalImageState::Aborted);
}

bool compatibilityReceiptSane(const OtaTerminalReceipt &receipt) {
    return receipt.journal_generation != 0 &&
        receipt.journal_generation != UINT64_MAX &&
        receipt.phase == OtaJournalPhase::Confirmed &&
        receipt.transaction_kind == OtaTransactionKind::CompatibilityUpdate &&
        !bytesZero(receipt.transaction_digest,
                   sizeof(receipt.transaction_digest)) &&
        !bytesZero(receipt.board_id, sizeof(receipt.board_id)) &&
        isCanonicalOtaPartition(receipt.running_partition) &&
        isCanonicalOtaPartition(receipt.boot_partition) &&
        partitionEqual(receipt.running_partition, receipt.target.partition) &&
        partitionEqual(receipt.boot_partition, receipt.target.partition) &&
        receipt.source.partition.slot != receipt.target.partition.slot &&
        receipt.hardware_secure_floor_observed &&
        receipt.hardware_secure_floor != 0 &&
        receipt.source.capability.role ==
            OtaImageRole::CompatibilityOperational &&
        receipt.target.capability.role ==
            OtaImageRole::CompatibilityOperational &&
        receipt.source.state == OtaTerminalImageState::Valid &&
        receipt.target.state == OtaTerminalImageState::Valid &&
        receipt.source.secure_version == receipt.hardware_secure_floor &&
        receipt.target.secure_version == receipt.hardware_secure_floor &&
        receipt.protected_state == OtaObservedProtectedRootState::Loaded &&
        receipt.board_identity_provisioned &&
        receipt.persistent_state_generation != 0 &&
        !bytesZero(receipt.persistent_state_digest,
                   sizeof(receipt.persistent_state_digest)) &&
        receipt.persistent_installed_software_version ==
            receipt.target.software_version &&
        receipt.persistent_minimum_secure_version ==
            receipt.hardware_secure_floor &&
        !receipt.ota_pending_confirmation &&
        receipt.ota_pending_software_version == 0 &&
        receipt.ota_pending_secure_version == 0 &&
        bytesZero(receipt.ota_pending_image_digest,
                  sizeof(receipt.ota_pending_image_digest));
}

bool encodeReceipt(
    const OtaTerminalReceipt &receipt,
    uint8_t output[kRole1CompatibilityReceiptCanonicalBytes]
) {
    if (!compatibilityReceiptSane(receipt)) return false;
    memset(output, 0, kRole1CompatibilityReceiptCanonicalBytes);
    writeBe64(output, receipt.journal_generation);
    output[8] = static_cast<uint8_t>(receipt.phase);
    output[9] = static_cast<uint8_t>(receipt.transaction_kind);
    memcpy(output + 16, receipt.transaction_digest, 32);
    memcpy(output + 48, receipt.board_id, 16);
    encodePartition(receipt.running_partition, output + 64);
    encodePartition(receipt.boot_partition, output + 76);
    output[88] = receipt.hardware_secure_floor_observed ? 1U : 0U;
    output[89] = static_cast<uint8_t>(receipt.protected_state);
    output[90] = receipt.board_identity_provisioned ? 1U : 0U;
    output[91] = receipt.ota_pending_confirmation ? 1U : 0U;
    writeBe32(output + 92, receipt.hardware_secure_floor);
    encodeTerminalImage(receipt.source, output + 96);
    encodeTerminalImage(receipt.target, output + 200);
    writeBe64(output + 304, receipt.persistent_state_generation);
    memcpy(output + 312, receipt.persistent_state_digest, 32);
    writeBe64(output + 344,
              receipt.persistent_installed_software_version);
    writeBe32(output + 352,
              receipt.persistent_minimum_secure_version);
    output[356] = static_cast<uint8_t>(receipt.ota_pending_partition);
    writeBe64(output + 360, receipt.ota_pending_software_version);
    writeBe32(output + 368, receipt.ota_pending_secure_version);
    memcpy(output + 376, receipt.ota_pending_image_digest, 32);
    return true;
}

bool decodeReceipt(
    const uint8_t input[kRole1CompatibilityReceiptCanonicalBytes],
    OtaTerminalReceipt &receipt
) {
    CryptoProvider::secureZero(&receipt, sizeof(receipt));
    if (!bytesZero(input + 10, 6) || !bytesZero(input + 357, 3) ||
        !bytesZero(input + 372, 4) || !bytesZero(input + 408, 8)) {
        return false;
    }
    receipt.journal_generation = readBe64(input);
    receipt.phase = static_cast<OtaJournalPhase>(input[8]);
    receipt.transaction_kind =
        static_cast<OtaTransactionKind>(input[9]);
    memcpy(receipt.transaction_digest, input + 16, 32);
    memcpy(receipt.board_id, input + 48, 16);
    if (!decodePartition(input + 64, receipt.running_partition) ||
        !decodePartition(input + 76, receipt.boot_partition) ||
        input[88] > 1U || input[90] > 1U || input[91] > 1U ||
        !decodeTerminalImage(input + 96, receipt.source) ||
        !decodeTerminalImage(input + 200, receipt.target)) {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return false;
    }
    receipt.hardware_secure_floor_observed = input[88] != 0;
    receipt.protected_state =
        static_cast<OtaObservedProtectedRootState>(input[89]);
    receipt.board_identity_provisioned = input[90] != 0;
    receipt.ota_pending_confirmation = input[91] != 0;
    receipt.hardware_secure_floor = readBe32(input + 92);
    receipt.persistent_state_generation = readBe64(input + 304);
    memcpy(receipt.persistent_state_digest, input + 312, 32);
    receipt.persistent_installed_software_version = readBe64(input + 344);
    receipt.persistent_minimum_secure_version = readBe32(input + 352);
    receipt.ota_pending_partition =
        static_cast<OtaImageSlot>(input[356]);
    receipt.ota_pending_software_version = readBe64(input + 360);
    receipt.ota_pending_secure_version = readBe32(input + 368);
    memcpy(receipt.ota_pending_image_digest, input + 376, 32);
    if (!compatibilityReceiptSane(receipt)) {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return false;
    }
    return true;
}

Role1CompatibilityCheckpointStatus hashSpans(
    const ByteSpan *spans,
    size_t count,
    uint8_t output[32]
) {
    const CryptoStatus status = CryptoProvider::sha256(
        spans, count, output);
    return status == CryptoStatus::Ok
        ? Role1CompatibilityCheckpointStatus::Ok
        : status == CryptoStatus::ResourceLimit
            ? Role1CompatibilityCheckpointStatus::ResourceLimit
            : Role1CompatibilityCheckpointStatus::HashFailure;
}

Role1CompatibilityCheckpointStatus hashReceipt(
    const OtaTerminalReceipt &receipt,
    uint8_t output[32]
) {
    uint8_t encoded[kRole1CompatibilityReceiptCanonicalBytes] = {};
    if (!encodeReceipt(receipt, encoded)) {
        return Role1CompatibilityCheckpointStatus::InvalidArgument;
    }
    const ByteSpan spans[] = {
        {kCheckpointReceiptHashDomain,
         sizeof(kCheckpointReceiptHashDomain) - 1U},
        {encoded, sizeof(encoded)},
    };
    const Role1CompatibilityCheckpointStatus status =
        hashSpans(spans, 2, output);
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    return status;
}

bool otaIdentityEqual(
    const MigrationOtaJournalIdentity &left,
    const MigrationOtaJournalIdentity &right
) {
    return left.generation == right.generation && left.phase == right.phase &&
        bytesEqual(left.transaction_digest, right.transaction_digest,
                   sizeof(left.transaction_digest));
}

bool checkpointBindingEqual(
    const Role1CompatibilityCheckpointRecord &left,
    const Role1CompatibilityCheckpointRecord &right
) {
    return left.expected_none_generation == right.expected_none_generation &&
        left.authority_record_generation ==
            right.authority_record_generation &&
        left.authority_phase == right.authority_phase &&
        bytesEqual(left.authority_image_sha256,
                   right.authority_image_sha256, 32) &&
        left.board_epoch == right.board_epoch &&
        bytesEqual(left.board_id, right.board_id, 16) &&
        otaIdentityEqual(left.primary_ota, right.primary_ota) &&
        left.source_storage_generation == right.source_storage_generation &&
        bytesEqual(left.source_image_sha256,
                   right.source_image_sha256, 32) &&
        bytesEqual(left.receipt_sha256, right.receipt_sha256, 32);
}

bool allowedInterruptedSuccessor(
    const Role1CompatibilityCheckpointRecord &older,
    const Role1CompatibilityCheckpointRecord &newer
) {
    if (newer.generation != older.generation + 1U ||
        !checkpointBindingEqual(older, newer)) {
        return false;
    }
    return (older.state == Role1CompatibilityCheckpointState::Present &&
            newer.state == Role1CompatibilityCheckpointState::Consumed) ||
        (older.state == Role1CompatibilityCheckpointState::Consumed &&
         newer.state == Role1CompatibilityCheckpointState::Present);
}

bool authorityMatchesCheckpoint(
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &metadata,
    const Role1CompatibilityCheckpointRecord &checkpoint
) {
    return authority.record_generation ==
            checkpoint.authority_record_generation &&
        authority.phase == checkpoint.authority_phase &&
        metadata.record_generation == authority.record_generation &&
        metadata.phase == authority.phase &&
        bytesEqual(metadata.image_sha256,
                   checkpoint.authority_image_sha256, 32) &&
        authority.board_epoch == checkpoint.board_epoch &&
        bytesEqual(authority.board_id, checkpoint.board_id, 16) &&
        otaIdentityEqual(authority.primary_ota, checkpoint.primary_ota) &&
        authority.source.storage_generation ==
            checkpoint.source_storage_generation &&
        bytesEqual(authority.source.image_sha256,
                   checkpoint.source_image_sha256, 32) &&
        checkpoint.state == Role1CompatibilityCheckpointState::Present &&
        checkpoint.expected_none_generation ==
            checkpoint.receipt.journal_generation + 1U &&
        bytesEqual(checkpoint.receipt.board_id, authority.board_id, 16) &&
        checkpoint.receipt.persistent_state_generation ==
            authority.source.storage_generation &&
        bytesEqual(checkpoint.receipt.persistent_state_digest,
                   authority.source.image_sha256, 32) &&
        checkpoint.receipt.persistent_installed_software_version ==
            authority.primary_image.software_version &&
        checkpoint.receipt.journal_generation ==
            authority.primary_ota.generation &&
        bytesEqual(checkpoint.receipt.transaction_digest,
                   authority.primary_ota.transaction_digest, 32);
}

bool journalHasExactRescueTransaction(
    const OtaJournalRecord &journal,
    const uint8_t digest[32]
) {
    return journal.phase == OtaJournalPhase::ImageVerified &&
        journal.transaction.kind == OtaTransactionKind::RescueValidation &&
        bytesEqual(journal.transaction.transaction_digest, digest, 32);
}

bool journalHasExactRescueWriteIntent(
    const OtaJournalRecord &journal,
    const uint8_t digest[32]
) {
    return journal.phase ==
            OtaJournalPhase::RescueValidationTargetWriteIntent &&
        journal.transaction.kind == OtaTransactionKind::RescueValidation &&
        bytesEqual(journal.transaction.transaction_digest, digest, 32);
}

bool checkpointMatchesRescueJournal(
    const Role1CompatibilityCheckpointRecord &checkpoint,
    const OtaJournalRecord &journal,
    const uint8_t digest[32]
) {
    const OtaJournalTransaction &transaction = journal.transaction;
    const OtaTerminalReceipt &receipt = checkpoint.receipt;
    return checkpoint.state ==
            Role1CompatibilityCheckpointState::Present &&
        ((journalHasExactRescueWriteIntent(journal, digest) &&
          journal.generation == checkpoint.expected_none_generation + 1U) ||
         (journalHasExactRescueTransaction(journal, digest) &&
          checkpoint.expected_none_generation <= UINT64_MAX - 2U &&
          journal.generation == checkpoint.expected_none_generation + 2U)) &&
        bytesEqual(transaction.board_id, checkpoint.board_id, 16) &&
        partitionEqual(transaction.source_partition,
                       receipt.target.partition) &&
        transaction.source_image_size == receipt.target.image_size &&
        transaction.source_software_version ==
            receipt.target.software_version &&
        transaction.source_secure_version == receipt.target.secure_version &&
        transaction.source_minimum_secure_version ==
            receipt.persistent_minimum_secure_version &&
        bytesEqual(transaction.source_image_digest,
                   receipt.target.image_digest, 32) &&
        transaction.source_capability.role ==
            OtaImageRole::CompatibilityOperational &&
        transaction.target_capability.role ==
            OtaImageRole::V5RescueMigrator &&
        transaction.persistent_state_generation ==
            receipt.persistent_state_generation &&
        transaction.persistent_state_installed_software_version ==
            receipt.persistent_installed_software_version &&
        bytesEqual(transaction.persistent_state_digest,
                   receipt.persistent_state_digest, 32) &&
        bytesEqual(transaction.target_persistent_state_digest,
                   receipt.persistent_state_digest, 32);
}

bool buildOperationalTarget(
    const OtaManifestV2 &manifest,
    const OtaTransactionContractInput &input,
    MigrationOperationalTargetIdentity &target
) {
    CryptoProvider::secureZero(&target, sizeof(target));
    if (manifest.image_role != OtaImageRole::V5Operational ||
        input.kind != OtaTransactionKind::RescueToOperational ||
        input.target.role != OtaImageRole::V5Operational ||
        !input.verified_manifest.valid()) {
        return false;
    }
    memcpy(target.product_id, manifest.product_id.bytes, 16);
    target.role = manifest.image_role;
    target.reader_abi = manifest.reader_abi;
    target.writer_schema = manifest.writer_schema;
    target.readable_schema_mask = manifest.readable_schema_mask;
    target.journal_abi = manifest.journal_abi;
    target.authority_abi = manifest.authority_abi;
    target.feature_mask = manifest.feature_mask;
    target.partition_type = kMigrationAppPartitionType;
    target.partition_subtype = manifest.target_partition == OtaPartition::Ota0
        ? kMigrationOta0PartitionSubtype : kMigrationOta1PartitionSubtype;
    target.partition_address = manifest.target_partition_address;
    target.partition_size = manifest.target_partition_size;
    target.image_length = manifest.image_size;
    target.verified_image_length = manifest.verified_image_length;
    target.secure_version = manifest.secure_version;
    target.software_version = manifest.software_version;
    memcpy(target.image_sha256, manifest.image_digest, 32);
    memcpy(target.verified_manifest_sha256,
           input.verified_manifest.digest(), 32);
    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    if (encodeOtaManifestV2Tbs(manifest, tbs) != OtaStatus::Ok) {
        return false;
    }
    const ByteSpan tbs_span = {tbs, sizeof(tbs)};
    const bool hashed = CryptoProvider::sha256(
            &tbs_span, 1, target.manifest_tbs_sha256) == CryptoStatus::Ok &&
        calculateOtaTransactionDigest(
            input, target.ota_transaction_digest) ==
            OtaTransactionContractStatus::Ok;
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    if (!hashed) CryptoProvider::secureZero(&target, sizeof(target));
    return hashed;
}

bool authorityRecordEqual(
    const MigrationAuthorityRecord &left,
    const MigrationAuthorityRecord &right
) {
    // One encoding buffer plus two digests. GCC inlines this helper into
    // stageAndArmCutover(), where two resident 512-byte authority encodings put
    // that reachable frame over the production frame bound. Comparing the exact
    // encoded length together with the full SHA-256 of the canonical encoding is
    // the same byte-for-byte equality test.
    uint8_t image[kMigrationAuthorityRecordBytes] = {};
    uint8_t left_digest[32] = {};
    uint8_t right_digest[32] = {};
    size_t left_length = 0;
    size_t right_length = 0;
    bool equal = encodeMigrationAuthority(
                     left, image, sizeof(image), left_length) ==
        MigrationAuthorityStatus::Ok;
    if (equal) {
        const ByteSpan span = {image, left_length};
        equal = CryptoProvider::sha256(&span, 1, left_digest) ==
            CryptoStatus::Ok;
    }
    if (equal) {
        CryptoProvider::secureZero(image, sizeof(image));
        equal = encodeMigrationAuthority(
                    right, image, sizeof(image), right_length) ==
            MigrationAuthorityStatus::Ok;
    }
    if (equal) {
        const ByteSpan span = {image, right_length};
        equal = CryptoProvider::sha256(&span, 1, right_digest) ==
            CryptoStatus::Ok;
    }
    equal = equal && left_length == sizeof(image) &&
        right_length == left_length &&
        bytesEqual(left_digest, right_digest, sizeof(left_digest));
    CryptoProvider::secureZero(image, sizeof(image));
    CryptoProvider::secureZero(left_digest, sizeof(left_digest));
    CryptoProvider::secureZero(right_digest, sizeof(right_digest));
    return equal;
}

TrustedRole1MigrationPlanStatus mapAuthority(
    MigrationAuthorityStatus status
) {
    if (status == MigrationAuthorityStatus::ResourceLimit) {
        return TrustedRole1MigrationPlanStatus::ResourceLimit;
    }
    if (status == MigrationAuthorityStatus::Quarantined ||
        status == MigrationAuthorityStatus::DivergentSlots) {
        return TrustedRole1MigrationPlanStatus::Quarantined;
    }
    if (status == MigrationAuthorityStatus::RecoveryPending) {
        return TrustedRole1MigrationPlanStatus::RecoveryRequired;
    }
    return TrustedRole1MigrationPlanStatus::AuthorityFailure;
}

TrustedRole1MigrationPlanStatus mapJournal(OtaJournalStatus status) {
    if (status == OtaJournalStatus::ResourceLimit) {
        return TrustedRole1MigrationPlanStatus::ResourceLimit;
    }
    if (status == OtaJournalStatus::Quarantined ||
        status == OtaJournalStatus::DivergentSlots ||
        status == OtaJournalStatus::GenerationGap) {
        return TrustedRole1MigrationPlanStatus::Quarantined;
    }
    if (status == OtaJournalStatus::RepairRequired) {
        return TrustedRole1MigrationPlanStatus::RecoveryRequired;
    }
    return TrustedRole1MigrationPlanStatus::JournalFailure;
}

bool parkedReceiptIdentityMatches(
    const MigrationAuthorityRecord &authority,
    const OtaTerminalReceipt &receipt
) {
    return authority.phase == MigrationPhase::RescueVerified &&
        authority.ota_journal.phase ==
            MigrationBoundOtaPhase::ParkedRescueConfirmed &&
        authority.ota_journal.generation == receipt.journal_generation &&
        receipt.phase == OtaJournalPhase::RescueParked &&
        receipt.transaction_kind == OtaTransactionKind::RescueValidation &&
        bytesEqual(authority.ota_journal.transaction_digest,
                   receipt.transaction_digest,
                   sizeof(receipt.transaction_digest));
}

bool parkedRecordIdentityMatches(
    const OtaJournalRecord &record,
    const OtaTerminalReceipt &receipt
) {
    return validateOtaJournalRecord(record) == OtaJournalStatus::Ok &&
        record.phase == OtaJournalPhase::RescueParked &&
        record.transaction.kind == OtaTransactionKind::RescueValidation &&
        record.generation == receipt.journal_generation &&
        bytesEqual(record.transaction.transaction_digest,
                   receipt.transaction_digest,
                   sizeof(receipt.transaction_digest));
}

bool exactConsumedParkedJournal(
    const AtomicOtaJournalStore &journal,
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &record
) {
    return journal.loaded() && !journal.quarantined() &&
        !journal.recoveredFromCorruptPeer() &&
        authority.phase == MigrationPhase::RescueVerified &&
        authority.ota_journal.phase ==
            MigrationBoundOtaPhase::ParkedRescueConfirmed &&
        authority.ota_journal.generation != 0 &&
        authority.ota_journal.generation != UINT64_MAX &&
        !bytesZero(authority.ota_journal.transaction_digest,
                   sizeof(authority.ota_journal.transaction_digest)) &&
        validateOtaJournalRecord(record) == OtaJournalStatus::Ok &&
        record.phase == OtaJournalPhase::None &&
        record.generation == authority.ota_journal.generation + 1U;
}

class ScopedCoordinatorCall final {
public:
    explicit ScopedCoordinatorCall(bool &active)
        : active_(active), entered_(!active) {
        if (entered_) active_ = true;
    }
    ~ScopedCoordinatorCall() {
        if (entered_) active_ = false;
    }
    bool entered() const { return entered_; }
private:
    bool &active_;
    bool entered_;
};

// Zeroizes the coordinator's call-scoped checkpoint pair on entry and on every
// exit path, including the many early returns of beginOrResumeRescueValidation.
class ScopedCheckpointWorkingSet final {
public:
    ScopedCheckpointWorkingSet(
        Role1CompatibilityCheckpointRecord &record,
        Role1CompatibilityCheckpointMetadata &metadata
    ) : record_(record), metadata_(metadata) {
        scrub();
    }
    ~ScopedCheckpointWorkingSet() { scrub(); }
    ScopedCheckpointWorkingSet(const ScopedCheckpointWorkingSet &) = delete;
    ScopedCheckpointWorkingSet &operator=(
        const ScopedCheckpointWorkingSet &) = delete;

private:
    void scrub() {
        CryptoProvider::secureZero(&record_, sizeof(record_));
        CryptoProvider::secureZero(&metadata_, sizeof(metadata_));
    }

    Role1CompatibilityCheckpointRecord &record_;
    Role1CompatibilityCheckpointMetadata &metadata_;
};

// Destroys and default-reconstructs an opaque member in place.  Assigning a
// fresh instance would put the whole object back on the stack, which is exactly
// what the working-set members exist to avoid.
template <typename T>
void reconstructOpaqueMember(T &value) {
    value.~T();
    new (&value) T();
}

class ScopedCheckpointMutation final {
public:
    explicit ScopedCheckpointMutation(bool &active)
        : active_(active), entered_(!active) {
        if (entered_) active_ = true;
    }
    ~ScopedCheckpointMutation() {
        if (entered_) active_ = false;
    }
    bool entered() const { return entered_; }
private:
    bool &active_;
    bool entered_;
};

} // namespace

Role1RescueValidationBootBindingStatus
classifyRole1RescueValidationBootBinding(
    Role1MigrationTransportStatus transport_status,
    const Role1MigrationTransportRecord &transport,
    OtaJournalStatus ota_status,
    const OtaJournalRecord &ota,
    Role1CompatibilityCheckpointStatus checkpoint_status,
    const Role1CompatibilityCheckpointRecord &checkpoint,
    const Role1CompatibilityCheckpointMetadata &checkpoint_metadata,
    MigrationAuthorityStatus authority_status,
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &authority_metadata,
    const V5LegacySourceIdentity &live_source
) {
    const bool ota_selected = ota_status == OtaJournalStatus::Ok ||
        ota_status == OtaJournalStatus::RepairRequired;
    if (!ota_selected || ota.phase !=
            OtaJournalPhase::RescueValidationTargetWriteIntent) {
        if (ota_status == OtaJournalStatus::ResourceLimit) {
            return Role1RescueValidationBootBindingStatus::ResourceLimit;
        }
        if (ota_status == OtaJournalStatus::Quarantined ||
            ota_status == OtaJournalStatus::DivergentSlots ||
            ota_status == OtaJournalStatus::GenerationGap) {
            return Role1RescueValidationBootBindingStatus::Quarantined;
        }
        return ota_selected
            ? Role1RescueValidationBootBindingStatus::NotApplicable
            : Role1RescueValidationBootBindingStatus::RecoveryRequired;
    }

    if (transport_status == Role1MigrationTransportStatus::Empty) {
        // Phase 12 is written only after the migration campaign is durable.
        // An empty transport store is a recoverability gap, never a normal
        // boot or a reason to trust inactive target bytes.
        return Role1RescueValidationBootBindingStatus::RecoveryRequired;
    }
    if (transport_status == Role1MigrationTransportStatus::ResourceLimit ||
        checkpoint_status ==
            Role1CompatibilityCheckpointStatus::ResourceLimit ||
        authority_status == MigrationAuthorityStatus::ResourceLimit) {
        return Role1RescueValidationBootBindingStatus::ResourceLimit;
    }
    if (transport_status == Role1MigrationTransportStatus::Quarantined ||
        transport_status ==
            Role1MigrationTransportStatus::DivergentSlots ||
        transport_status == Role1MigrationTransportStatus::GenerationGap ||
        checkpoint_status ==
            Role1CompatibilityCheckpointStatus::Quarantined ||
        checkpoint_status ==
            Role1CompatibilityCheckpointStatus::DivergentSlots ||
        checkpoint_status ==
            Role1CompatibilityCheckpointStatus::GenerationGap ||
        authority_status == MigrationAuthorityStatus::Quarantined ||
        authority_status == MigrationAuthorityStatus::DivergentSlots) {
        return Role1RescueValidationBootBindingStatus::Quarantined;
    }
    if (transport_status != Role1MigrationTransportStatus::Ok ||
        (checkpoint_status != Role1CompatibilityCheckpointStatus::Ok &&
         checkpoint_status !=
             Role1CompatibilityCheckpointStatus::RepairRequired) ||
        authority_status != MigrationAuthorityStatus::Ok) {
        return Role1RescueValidationBootBindingStatus::RecoveryRequired;
    }

    const bool stage_can_precede_image_verified =
        transport.stage == Role1MigrationTransportStage::Prepared ||
        transport.stage == Role1MigrationTransportStage::Accepted ||
        transport.stage == Role1MigrationTransportStage::Frozen;
    if (!stage_can_precede_image_verified ||
        validateOtaJournalRecord(ota) != OtaJournalStatus::Ok ||
        ota.transaction.kind != OtaTransactionKind::RescueValidation ||
        checkpoint.state !=
            Role1CompatibilityCheckpointState::Present ||
        checkpoint_metadata.generation != checkpoint.generation ||
        checkpoint_metadata.state != checkpoint.state ||
        bytesZero(checkpoint_metadata.image_sha256,
                  sizeof(checkpoint_metadata.image_sha256)) ||
        !authorityMatchesCheckpoint(
            authority, authority_metadata, checkpoint) ||
        !checkpointMatchesRescueJournal(
            checkpoint, ota, ota.transaction.transaction_digest)) {
        return Role1RescueValidationBootBindingStatus::Quarantined;
    }

    const Role1MigrationTransportCampaignBinding &campaign =
        transport.campaign;
    const OtaJournalTransaction &transaction = ota.transaction;
    const bool exact =
        !core::fixedBytesAreZero(campaign.board_id) &&
        campaign.board_epoch != 0 &&
        !core::fixedBytesAreZero(campaign.pairing_credential_id) &&
        campaign.credential_key_id != 0 &&
        campaign.credential_generation != 0 &&
        campaign.credential_epoch != 0 &&
        campaign.frozen_v4_generation != 0 &&
        !bytesZero(campaign.frozen_v4_digest,
                   sizeof(campaign.frozen_v4_digest)) &&
        !bytesZero(campaign.signed_manifest_digest,
                   sizeof(campaign.signed_manifest_digest)) &&
        !core::fixedBytesAreZero(
            campaign.root_campaign_operation_id) &&
        bytesEqual(campaign.board_id.bytes, checkpoint.board_id,
                   sizeof(checkpoint.board_id)) &&
        bytesEqual(campaign.board_id.bytes, transaction.board_id,
                   sizeof(transaction.board_id)) &&
        campaign.board_epoch == checkpoint.board_epoch &&
        campaign.frozen_v4_generation ==
            checkpoint.source_storage_generation &&
        bytesEqual(campaign.frozen_v4_digest,
                   checkpoint.source_image_sha256, 32) &&
        campaign.frozen_v4_generation ==
            transaction.persistent_state_generation &&
        bytesEqual(campaign.frozen_v4_digest,
                   transaction.persistent_state_digest, 32) &&
        bytesEqual(campaign.frozen_v4_digest,
                   transaction.target_persistent_state_digest, 32) &&
        live_source.schema == kPersistentSchemaVersionV4 &&
        live_source.encoded_length == kLegacyPersistentV4EncodedBytes &&
        live_source.storage_generation ==
            campaign.frozen_v4_generation &&
        live_source.board_epoch == campaign.board_epoch &&
        bytesEqual(live_source.image_sha256,
                   campaign.frozen_v4_digest, 32);
    return exact
        ? Role1RescueValidationBootBindingStatus::StickyRetry
        : Role1RescueValidationBootBindingStatus::Quarantined;
}

bool role1MigrationTransportSnapshotsExact(
    const Role1MigrationTransportRecord &left,
    const Role1MigrationTransportRecord &right,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity <
            kRole1MigrationTransportSnapshotComparisonBytes) {
        if (workspace != nullptr && workspace_capacity != 0U) {
            CryptoProvider::secureZero(workspace, workspace_capacity);
        }
        return false;
    }
    uint8_t *const left_image = workspace;
    uint8_t *const right_image =
        workspace + kRole1MigrationTransportJournalEncodedBytes;
    const bool encoded = encodeRole1MigrationTransportRecord(
            left, left_image) == Role1MigrationTransportStatus::Ok &&
        encodeRole1MigrationTransportRecord(
            right, right_image) == Role1MigrationTransportStatus::Ok;
    const bool exact = encoded && CryptoProvider::constantTimeEqual(
        left_image, right_image,
        kRole1MigrationTransportJournalEncodedBytes);
    CryptoProvider::secureZero(
        workspace, kRole1MigrationTransportSnapshotComparisonBytes);
    return exact;
}

bool role1MigrationFreshAttemptTransitionExact(
    const Role1MigrationTransportRecord &predecessor,
    const Role1MigrationTransportRecord &observed,
    const core::RequestId &attempt_operation_id,
    uint64_t session_serial,
    uint64_t authenticated_hello_sequence,
    Role1MigrationTransportRecord &expected_scratch,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    CryptoProvider::secureZero(
        &expected_scratch, sizeof(expected_scratch));
    bool operation_replayed = false;
    const uint8_t bounded_history = predecessor.attempt_history_count <=
            kRole1MigrationTransportMaximumAttempts
        ? predecessor.attempt_history_count
        : kRole1MigrationTransportMaximumAttempts;
    for (uint8_t index = 0; index < bounded_history; ++index) {
        operation_replayed = operation_replayed || core::fixedBytesEqual(
            predecessor.attempt_operation_history[index],
            attempt_operation_id);
    }
    const bool predecessor_state_allows_attempt =
        predecessor.stage != Role1MigrationTransportStage::PreFreezeIntent &&
        predecessor.stage != Role1MigrationTransportStage::Consumed &&
        predecessor.stage != Role1MigrationTransportStage::Quarantined &&
        (predecessor.attempt_state ==
             Role1MigrationTransportAttemptState::Abandoned ||
         (predecessor.stage == Role1MigrationTransportStage::Completed &&
          predecessor.attempt_state ==
              Role1MigrationTransportAttemptState::Completed)) &&
        predecessor.transport_progress !=
            Role1MigrationTransportProgress::TerminalDelivered &&
        predecessor.exact_write_state !=
            Role1MigrationExactWriteState::Pending;
    if (core::fixedBytesAreZero(attempt_operation_id) ||
        operation_replayed || !predecessor_state_allows_attempt ||
        predecessor.journal_generation == UINT64_MAX ||
        predecessor.attempt_serial >=
            kRole1MigrationTransportMaximumAttempts ||
        predecessor.attempt_history_count >=
            kRole1MigrationTransportMaximumAttempts ||
        session_serial <= predecessor.session_serial ||
        session_serial == UINT64_MAX ||
        authenticated_hello_sequence < predecessor.rx_cursor ||
        authenticated_hello_sequence >= UINT64_MAX - 1U) {
        if (workspace != nullptr && workspace_capacity != 0U) {
            CryptoProvider::secureZero(workspace, workspace_capacity);
        }
        return false;
    }

    expected_scratch = predecessor;
    ++expected_scratch.journal_generation;
    expected_scratch.last_mutation =
        Role1MigrationTransportMutation::FreshAttempt;
    expected_scratch.attempt_state =
        Role1MigrationTransportAttemptState::Active;
    expected_scratch.transport_progress =
        Role1MigrationTransportProgress::AwaitingHelloResult;
    expected_scratch.attempt_operation_id = attempt_operation_id;
    expected_scratch.session_serial = session_serial;
    ++expected_scratch.attempt_serial;
    expected_scratch.attempt_operation_history[
        expected_scratch.attempt_history_count] = attempt_operation_id;
    ++expected_scratch.attempt_history_count;
    expected_scratch.rx_cursor = authenticated_hello_sequence + 1U;
    expected_scratch.rx_high_watermark = expected_scratch.rx_cursor;

    const bool exact = role1MigrationTransportSnapshotsExact(
        observed, expected_scratch, workspace, workspace_capacity);
    if (!exact) {
        CryptoProvider::secureZero(
            &expected_scratch, sizeof(expected_scratch));
    }
    return exact;
}

bool role1OtaJournalSnapshotsExact(
    const OtaJournalRecord &left,
    const OtaJournalRecord &right,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kRole1OtaJournalSnapshotComparisonBytes) {
        if (workspace != nullptr && workspace_capacity != 0U) {
            CryptoProvider::secureZero(workspace, workspace_capacity);
        }
        return false;
    }
    uint8_t *const left_image = workspace;
    uint8_t *const right_image = workspace + kOtaJournalEncodedBytes;
    size_t left_length = 0;
    size_t right_length = 0;
    const bool encoded = encodeOtaJournal(
            left, left_image, kOtaJournalEncodedBytes, left_length) ==
                OtaJournalStatus::Ok &&
        encodeOtaJournal(
            right, right_image, kOtaJournalEncodedBytes, right_length) ==
                OtaJournalStatus::Ok &&
        left_length == kOtaJournalEncodedBytes &&
        right_length == left_length;
    const bool exact = encoded && CryptoProvider::constantTimeEqual(
        left_image, right_image, kOtaJournalEncodedBytes);
    CryptoProvider::secureZero(
        workspace, kRole1OtaJournalSnapshotComparisonBytes);
    return exact;
}

Role1RescueValidationBootRetryAuthorization::
Role1RescueValidationBootRetryAuthorization()
    : valid_(false), issuer_(nullptr), guard_identity_(nullptr),
      owner_(nullptr), consumer_(nullptr),
      journal_issuer_(nullptr), journal_store_(nullptr),
      authorization_serial_(0), journal_observation_serial_(0),
      boot_session_nonce_(0), journal_generation_(0),
      ota_snapshot_{}, transaction_digest_{}, board_id_{},
      persistent_state_generation_(0), persistent_state_digest_{},
      source_partition_{}, target_partition_{},
      signed_manifest_digest_{} {}

Role1RescueValidationBootRetryAuthorization::
~Role1RescueValidationBootRetryAuthorization() { clear(); }

bool Role1RescueValidationBootRetryAuthorization::valid() const {
    return valid_;
}

void Role1RescueValidationBootRetryAuthorization::clear() {
    valid_ = false;
    issuer_ = nullptr;
    guard_identity_ = nullptr;
    owner_ = nullptr;
    consumer_ = nullptr;
    journal_issuer_ = nullptr;
    journal_store_ = nullptr;
    authorization_serial_ = 0;
    journal_observation_serial_ = 0;
    boot_session_nonce_ = 0;
    journal_generation_ = 0;
    CryptoProvider::secureZero(&ota_snapshot_, sizeof(ota_snapshot_));
    CryptoProvider::secureZero(
        transaction_digest_, sizeof(transaction_digest_));
    CryptoProvider::secureZero(board_id_, sizeof(board_id_));
    persistent_state_generation_ = 0;
    CryptoProvider::secureZero(
        persistent_state_digest_, sizeof(persistent_state_digest_));
    CryptoProvider::secureZero(
        &source_partition_, sizeof(source_partition_));
    CryptoProvider::secureZero(
        &target_partition_, sizeof(target_partition_));
    CryptoProvider::secureZero(
        signed_manifest_digest_, sizeof(signed_manifest_digest_));
}

bool Role1RescueValidationBootRetryAuthorization::seal(
    Role1RescueValidationBootRetryIssuer &issuer,
    const ProductionOtaBootGuard &guard,
    ProductionRole1MigrationPlanOwner &owner,
    TrustedRole1MigrationPlanCoordinator &consumer,
    AtomicOtaJournalStore &journal_issuer,
    OtaJournalBlobStore &journal_store,
    uint64_t authorization_serial,
    uint64_t journal_observation_serial,
    const Role1MigrationTransportRecord &transport,
    const OtaJournalRecord &ota,
    const OtaBootObservation &observation
) {
    if (valid_) return false;
    const OtaJournalTransaction &transaction = ota.transaction;
    const Role1MigrationTransportCampaignBinding &campaign =
        transport.campaign;
    const bool exact = authorization_serial != 0 &&
        journal_observation_serial != 0 &&
        validateOtaJournalRecord(ota) == OtaJournalStatus::Ok &&
        ota.phase ==
            OtaJournalPhase::RescueValidationTargetWriteIntent &&
        transaction.kind == OtaTransactionKind::RescueValidation &&
        (transport.stage == Role1MigrationTransportStage::Prepared ||
         transport.stage == Role1MigrationTransportStage::Accepted ||
         transport.stage == Role1MigrationTransportStage::Frozen) &&
        observation.status == OtaObservationStatus::Complete &&
        observation.journal_quality == OtaJournalQuality::Clean &&
        observation.current_boot_session_nonce != 0 &&
        observation.protected_state.status ==
            OtaProtectedStateStatus::Loaded &&
        observation.protected_state.board_identity_provisioned &&
        bytesEqual(observation.protected_state.board_id,
                   transaction.board_id, 16) &&
        observation.protected_state.active_generation ==
            transaction.persistent_state_generation &&
        bytesEqual(observation.protected_state.active_digest,
                   transaction.persistent_state_digest, 32) &&
        partitionEqual(observation.running_partition,
                       transaction.source_partition) &&
        partitionEqual(observation.boot_partition,
                       transaction.source_partition) &&
        observation.running_state == OtaPlatformImageState::Valid &&
        observation.source.evidence_status ==
            OtaImageEvidenceStatus::Verified &&
        partitionEqual(observation.source.partition,
                       transaction.source_partition) &&
        observation.source.image_size == transaction.source_image_size &&
        bytesEqual(observation.source.image_digest,
                   transaction.source_image_digest, 32) &&
        observation.source.software_version ==
            transaction.source_software_version &&
        observation.source.secure_version ==
            transaction.source_secure_version &&
        observation.source.state == OtaPlatformImageState::Valid &&
        capabilityEqual(observation.source.capability,
                        transaction.source_capability) &&
        observation.hardware_secure_floor_status ==
            OtaHardwareSecureFloorStatus::Complete &&
        observation.hardware_secure_floor >=
            transaction.source_minimum_secure_version &&
        bytesEqual(campaign.board_id.bytes, transaction.board_id, 16) &&
        campaign.frozen_v4_generation ==
            transaction.persistent_state_generation &&
        bytesEqual(campaign.frozen_v4_digest,
                   transaction.persistent_state_digest, 32) &&
        !bytesZero(campaign.signed_manifest_digest,
                   sizeof(campaign.signed_manifest_digest));
    if (!exact) {
        clear();
        return false;
    }
    valid_ = true;
    issuer_ = &issuer;
    guard_identity_ = static_cast<const void *>(&guard);
    owner_ = &owner;
    consumer_ = &consumer;
    journal_issuer_ = &journal_issuer;
    journal_store_ = &journal_store;
    authorization_serial_ = authorization_serial;
    journal_observation_serial_ = journal_observation_serial;
    boot_session_nonce_ = observation.current_boot_session_nonce;
    journal_generation_ = ota.generation;
    ota_snapshot_ = ota;
    memcpy(transaction_digest_, transaction.transaction_digest, 32);
    memcpy(board_id_, transaction.board_id, 16);
    persistent_state_generation_ =
        transaction.persistent_state_generation;
    memcpy(persistent_state_digest_,
           transaction.persistent_state_digest, 32);
    source_partition_ = transaction.source_partition;
    target_partition_ = transaction.target_partition;
    memcpy(signed_manifest_digest_,
           campaign.signed_manifest_digest, 32);
    return true;
}

bool Role1RescueValidationBootRetryAuthorization::consume(
    TrustedRole1MigrationPlanCoordinator &consumer,
    AtomicOtaJournalStore &journal_issuer,
    OtaJournalBlobStore &journal_store,
    uint64_t current_journal_observation_serial,
    const OtaJournalRecord &ota,
    const uint8_t expected_transaction_digest[32],
    const uint8_t canonical_signed_manifest_digest[32],
    uint8_t *workspace,
    size_t workspace_capacity
) {
    // Ask the exact platform issuer to consume its outstanding serial before
    // evaluating caller-controlled plan inputs.  Thus a forged owner,
    // cross-instance coordinator or stale journal attempt burns the volatile
    // authorization and can never be retried in this boot.
    const bool issuer_exact = valid_ && issuer_ != nullptr &&
        guard_identity_ != nullptr &&
        issuer_->consumeRescueValidationBootRetryAuthorization(
            guard_identity_, authorization_serial_, boot_session_nonce_,
            journal_observation_serial_, journal_generation_,
            transaction_digest_);
    const bool exact = valid_ && issuer_ != nullptr &&
        guard_identity_ != nullptr &&
        owner_ != nullptr && consumer_ == &consumer &&
        journal_issuer_ == &journal_issuer &&
        journal_store_ == &journal_store &&
        authorization_serial_ != 0 && boot_session_nonce_ != 0 &&
        journal_observation_serial_ != 0 &&
        current_journal_observation_serial >
            journal_observation_serial_ &&
        role1OtaJournalSnapshotsExact(
            ota, ota_snapshot_, workspace, workspace_capacity) &&
        bytesEqual(ota.transaction.transaction_digest,
                   transaction_digest_, 32) &&
        bytesEqual(expected_transaction_digest,
                   transaction_digest_, 32) &&
        bytesEqual(ota.transaction.board_id, board_id_, 16) &&
        ota.transaction.persistent_state_generation ==
            persistent_state_generation_ &&
        bytesEqual(ota.transaction.persistent_state_digest,
                   persistent_state_digest_, 32) &&
        partitionEqual(ota.transaction.source_partition,
                       source_partition_) &&
        partitionEqual(ota.transaction.target_partition,
                       target_partition_) &&
        bytesEqual(canonical_signed_manifest_digest,
                   signed_manifest_digest_, 32) && issuer_exact;
    // Consume on every call.  A later journal-seal or readback failure is a
    // reboot-only recovery boundary; this same boot cannot mint again.
    clear();
    return exact;
}

Role1CompatibilityCheckpointStatus encodeRole1CompatibilityCheckpoint(
    const Role1CompatibilityCheckpointRecord &record,
    uint8_t output[kRole1CompatibilityCheckpointBytes]
) {
    if (output == nullptr || record.generation == 0 ||
        record.expected_none_generation == 0 ||
        record.authority_record_generation == 0 ||
        (record.authority_phase != MigrationPhase::Legacy &&
         record.authority_phase != MigrationPhase::ShadowValidated) ||
        bytesZero(record.authority_image_sha256, 32) ||
        record.board_epoch == 0 || bytesZero(record.board_id, 16) ||
        record.primary_ota.generation == 0 ||
        record.primary_ota.phase != MigrationBoundOtaPhase::Confirmed ||
        bytesZero(record.primary_ota.transaction_digest, 32) ||
        record.source_storage_generation == 0 ||
        bytesZero(record.source_image_sha256, 32) ||
        bytesZero(record.receipt_sha256, 32) ||
        (record.state != Role1CompatibilityCheckpointState::Present &&
         record.state != Role1CompatibilityCheckpointState::Consumed)) {
        return Role1CompatibilityCheckpointStatus::InvalidArgument;
    }
    uint8_t receipt[kRole1CompatibilityReceiptCanonicalBytes] = {};
    if (record.state == Role1CompatibilityCheckpointState::Present) {
        if (!encodeReceipt(record.receipt, receipt)) {
            return Role1CompatibilityCheckpointStatus::InvalidArgument;
        }
        uint8_t receipt_sha[32] = {};
        const Role1CompatibilityCheckpointStatus receipt_status =
            hashReceipt(record.receipt, receipt_sha);
        const bool exact = receipt_status ==
                Role1CompatibilityCheckpointStatus::Ok &&
            bytesEqual(receipt_sha, record.receipt_sha256, 32) &&
            record.expected_none_generation ==
                record.receipt.journal_generation + 1U &&
            bytesEqual(record.board_id, record.receipt.board_id, 16) &&
            record.primary_ota.generation ==
                record.receipt.journal_generation &&
            bytesEqual(record.primary_ota.transaction_digest,
                       record.receipt.transaction_digest, 32) &&
            record.source_storage_generation ==
                record.receipt.persistent_state_generation &&
            bytesEqual(record.source_image_sha256,
                       record.receipt.persistent_state_digest, 32);
        CryptoProvider::secureZero(receipt_sha, sizeof(receipt_sha));
        if (!exact) {
            CryptoProvider::secureZero(receipt, sizeof(receipt));
            return receipt_status ==
                    Role1CompatibilityCheckpointStatus::ResourceLimit
                ? receipt_status
                : Role1CompatibilityCheckpointStatus::InvalidArgument;
        }
    } else if (!bytesZero(
                   reinterpret_cast<const uint8_t *>(&record.receipt),
                   sizeof(record.receipt))) {
        return Role1CompatibilityCheckpointStatus::InvalidArgument;
    }

    memset(output, 0, kRole1CompatibilityCheckpointBytes);
    memcpy(output, kCheckpointMagic, sizeof(kCheckpointMagic));
    writeBe16(output + 4, kRole1CompatibilityCheckpointSchemaVersion);
    writeBe16(output + 6,
              static_cast<uint16_t>(kRole1CompatibilityCheckpointBytes));
    writeBe64(output + 8, record.generation);
    output[16] = static_cast<uint8_t>(record.state);
    writeBe64(output + 24, record.expected_none_generation);
    writeBe64(output + 32, record.authority_record_generation);
    output[40] = static_cast<uint8_t>(record.authority_phase);
    memcpy(output + 48, record.authority_image_sha256, 32);
    writeBe64(output + 80, record.board_epoch);
    memcpy(output + 88, record.board_id, 16);
    writeBe64(output + 104, record.primary_ota.generation);
    output[112] = static_cast<uint8_t>(record.primary_ota.phase);
    memcpy(output + 120, record.primary_ota.transaction_digest, 32);
    writeBe64(output + 152, record.source_storage_generation);
    memcpy(output + 160, record.source_image_sha256, 32);
    memcpy(output + kCheckpointReceiptOffset, receipt, sizeof(receipt));
    memcpy(output + kCheckpointReceiptShaOffset,
           record.receipt_sha256, 32);
    const ByteSpan spans[] = {
        {kCheckpointHashDomain, sizeof(kCheckpointHashDomain) - 1U},
        {output, kCheckpointHashOffset},
    };
    const Role1CompatibilityCheckpointStatus hash_status = hashSpans(
        spans, 2, output + kCheckpointHashOffset);
    CryptoProvider::secureZero(receipt, sizeof(receipt));
    if (hash_status != Role1CompatibilityCheckpointStatus::Ok) {
        CryptoProvider::secureZero(
            output, kRole1CompatibilityCheckpointBytes);
        return hash_status;
    }
    writeBe32(output + kCheckpointCrcOffset,
              otaJournalCrc32(output, kCheckpointCrcOffset));
    return Role1CompatibilityCheckpointStatus::Ok;
}

Role1CompatibilityCheckpointStatus decodeRole1CompatibilityCheckpoint(
    const uint8_t *input,
    size_t length,
    Role1CompatibilityCheckpointRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (input == nullptr) {
        return Role1CompatibilityCheckpointStatus::InvalidArgument;
    }
    if (length != kRole1CompatibilityCheckpointBytes ||
        memcmp(input, kCheckpointMagic, sizeof(kCheckpointMagic)) != 0 ||
        readBe16(input + 4) !=
            kRole1CompatibilityCheckpointSchemaVersion ||
        readBe16(input + 6) != kRole1CompatibilityCheckpointBytes ||
        readBe32(input + kCheckpointCrcOffset) !=
            otaJournalCrc32(input, kCheckpointCrcOffset) ||
        !bytesZero(input + 17, 7) || !bytesZero(input + 41, 7) ||
        !bytesZero(input + 113, 7) || !bytesZero(input + 676, 28)) {
        return Role1CompatibilityCheckpointStatus::InvalidEncoding;
    }
    uint8_t expected_hash[32] = {};
    const ByteSpan spans[] = {
        {kCheckpointHashDomain, sizeof(kCheckpointHashDomain) - 1U},
        {input, kCheckpointHashOffset},
    };
    const Role1CompatibilityCheckpointStatus hash_status = hashSpans(
        spans, 2, expected_hash);
    const bool hash_matches = hash_status ==
            Role1CompatibilityCheckpointStatus::Ok &&
        bytesEqual(expected_hash, input + kCheckpointHashOffset, 32);
    CryptoProvider::secureZero(expected_hash, sizeof(expected_hash));
    if (!hash_matches) {
        return hash_status == Role1CompatibilityCheckpointStatus::Ok
            ? Role1CompatibilityCheckpointStatus::InvalidEncoding
            : hash_status;
    }
    record.generation = readBe64(input + 8);
    record.state =
        static_cast<Role1CompatibilityCheckpointState>(input[16]);
    record.expected_none_generation = readBe64(input + 24);
    record.authority_record_generation = readBe64(input + 32);
    record.authority_phase = static_cast<MigrationPhase>(input[40]);
    memcpy(record.authority_image_sha256, input + 48, 32);
    record.board_epoch = readBe64(input + 80);
    memcpy(record.board_id, input + 88, 16);
    record.primary_ota.generation = readBe64(input + 104);
    record.primary_ota.phase =
        static_cast<MigrationBoundOtaPhase>(input[112]);
    memcpy(record.primary_ota.transaction_digest, input + 120, 32);
    record.source_storage_generation = readBe64(input + 152);
    memcpy(record.source_image_sha256, input + 160, 32);
    memcpy(record.receipt_sha256,
           input + kCheckpointReceiptShaOffset, 32);
    if (record.state == Role1CompatibilityCheckpointState::Present) {
        if (!decodeReceipt(input + kCheckpointReceiptOffset,
                           record.receipt)) {
            CryptoProvider::secureZero(&record, sizeof(record));
            return Role1CompatibilityCheckpointStatus::InvalidEncoding;
        }
    } else if (record.state ==
                   Role1CompatibilityCheckpointState::Consumed) {
        if (!bytesZero(input + kCheckpointReceiptOffset,
                       kRole1CompatibilityReceiptCanonicalBytes)) {
            CryptoProvider::secureZero(&record, sizeof(record));
            return Role1CompatibilityCheckpointStatus::InvalidEncoding;
        }
    } else {
        CryptoProvider::secureZero(&record, sizeof(record));
        return Role1CompatibilityCheckpointStatus::InvalidEncoding;
    }
    uint8_t canonical[kRole1CompatibilityCheckpointBytes] = {};
    const Role1CompatibilityCheckpointStatus canonical_status =
        encodeRole1CompatibilityCheckpoint(record, canonical);
    const bool canonical_exact = canonical_status ==
            Role1CompatibilityCheckpointStatus::Ok &&
        bytesEqual(canonical, input, sizeof(canonical));
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (!canonical_exact) {
        CryptoProvider::secureZero(&record, sizeof(record));
        return canonical_status ==
                Role1CompatibilityCheckpointStatus::ResourceLimit ||
                canonical_status ==
                Role1CompatibilityCheckpointStatus::HashFailure
            ? canonical_status
            : Role1CompatibilityCheckpointStatus::InvalidEncoding;
    }
    return Role1CompatibilityCheckpointStatus::Ok;
}

AtomicRole1CompatibilityCheckpointStore::
AtomicRole1CompatibilityCheckpointStore()
    : loaded_(false), quarantined_(false), degraded_(false),
      mutating_(false), repair_slot_(0), bound_store_(nullptr), selected_{},
      peer_{}, selected_image_{}, selected_image_sha256_{} {}

AtomicRole1CompatibilityCheckpointStore::
~AtomicRole1CompatibilityCheckpointStore() { clear(); }

void AtomicRole1CompatibilityCheckpointStore::clear() {
    loaded_ = false;
    quarantined_ = false;
    degraded_ = false;
    mutating_ = false;
    repair_slot_ = 0;
    bound_store_ = nullptr;
    CryptoProvider::secureZero(&selected_, sizeof(selected_));
    CryptoProvider::secureZero(&peer_, sizeof(peer_));
    CryptoProvider::secureZero(selected_image_, sizeof(selected_image_));
    CryptoProvider::secureZero(
        selected_image_sha256_, sizeof(selected_image_sha256_));
}

Role1CompatibilityCheckpointStatus
AtomicRole1CompatibilityCheckpointStore::load(
    Role1CompatibilityCheckpointBlobStore &store,
    Role1CompatibilityCheckpointRecord &record,
    Role1CompatibilityCheckpointMetadata &metadata
) {
    if (mutating_) {
        CryptoProvider::secureZero(&record, sizeof(record));
        CryptoProvider::secureZero(&metadata, sizeof(metadata));
        return Role1CompatibilityCheckpointStatus::InvalidArgument;
    }
    clear();
    CryptoProvider::secureZero(&record, sizeof(record));
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    // Both slot images and both decoded records used to be locals, which made
    // this a 2,864-byte reachable frame.  The slots are now inspected one at a
    // time through the existing `selected_image_` member, each slot is
    // identified by its exact length plus full SHA-256 exactly as the legacy
    // A/B root store does, and the two decoded records live in `selected_` and
    // `peer_`.  Divergence at an equal generation is therefore decided on the
    // full-image digests instead of a second resident copy, and the selected
    // slot is re-read and re-identified before it is used, which also closes
    // the inspect/use race explicitly.
    struct SlotSummary {
        bool present;
        bool valid;
        uint64_t generation;
        uint8_t digest[32];
    };
    SlotSummary summary[2] = {};
    for (uint8_t slot = 0; slot < 2; ++slot) {
        CryptoProvider::secureZero(selected_image_, sizeof(selected_image_));
        size_t length = 0;
        const Role1CompatibilityCheckpointStorageStatus read =
            store.readCheckpointSlot(
                slot, selected_image_, sizeof(selected_image_), length);
        if (read == Role1CompatibilityCheckpointStorageStatus::NotFound) {
            continue;
        }
        if (read == Role1CompatibilityCheckpointStorageStatus::ResourceLimit) {
            CryptoProvider::secureZero(
                selected_image_, sizeof(selected_image_));
            return Role1CompatibilityCheckpointStatus::ResourceLimit;
        }
        if (read != Role1CompatibilityCheckpointStorageStatus::Ok) {
            CryptoProvider::secureZero(
                selected_image_, sizeof(selected_image_));
            return Role1CompatibilityCheckpointStatus::IoFailure;
        }
        summary[slot].present = true;
        Role1CompatibilityCheckpointRecord &decoded =
            slot == 0 ? selected_ : peer_;
        summary[slot].valid = decodeRole1CompatibilityCheckpoint(
                selected_image_, length, decoded) ==
            Role1CompatibilityCheckpointStatus::Ok;
        if (summary[slot].valid) summary[slot].generation = decoded.generation;
        const ByteSpan slot_span = {selected_image_, sizeof(selected_image_)};
        if (CryptoProvider::sha256(
                &slot_span, 1, summary[slot].digest) != CryptoStatus::Ok) {
            CryptoProvider::secureZero(
                selected_image_, sizeof(selected_image_));
            CryptoProvider::secureZero(summary, sizeof(summary));
            clear();
            quarantined_ = true;
            bound_store_ = &store;
            loaded_ = true;
            return Role1CompatibilityCheckpointStatus::HashFailure;
        }
    }
    CryptoProvider::secureZero(selected_image_, sizeof(selected_image_));
    bound_store_ = &store;
    loaded_ = true;
    if (!summary[0].present && !summary[1].present) {
        CryptoProvider::secureZero(&selected_, sizeof(selected_));
        CryptoProvider::secureZero(&peer_, sizeof(peer_));
        CryptoProvider::secureZero(summary, sizeof(summary));
        return Role1CompatibilityCheckpointStatus::Empty;
    }
    if (!summary[0].valid && !summary[1].valid) {
        quarantined_ = true;
        CryptoProvider::secureZero(&selected_, sizeof(selected_));
        CryptoProvider::secureZero(&peer_, sizeof(peer_));
        CryptoProvider::secureZero(summary, sizeof(summary));
        return Role1CompatibilityCheckpointStatus::Quarantined;
    }
    uint8_t selected_slot = summary[0].valid ? 0U : 1U;
    bool repair = summary[0].valid != summary[1].valid;
    if (summary[0].valid && summary[1].valid) {
        if (summary[0].generation == summary[1].generation) {
            if (!bytesEqual(
                    summary[0].digest, summary[1].digest,
                    sizeof(summary[0].digest))) {
                quarantined_ = true;
                CryptoProvider::secureZero(&selected_, sizeof(selected_));
                CryptoProvider::secureZero(&peer_, sizeof(peer_));
                CryptoProvider::secureZero(summary, sizeof(summary));
                return Role1CompatibilityCheckpointStatus::DivergentSlots;
            }
            selected_slot = 0;
        } else {
            const uint8_t newer = summary[0].generation >
                    summary[1].generation ? 0U : 1U;
            const uint8_t older = static_cast<uint8_t>(1U - newer);
            const Role1CompatibilityCheckpointRecord &older_record =
                older == 0 ? selected_ : peer_;
            const Role1CompatibilityCheckpointRecord &newer_record =
                newer == 0 ? selected_ : peer_;
            if (!allowedInterruptedSuccessor(older_record, newer_record)) {
                quarantined_ = true;
                CryptoProvider::secureZero(&selected_, sizeof(selected_));
                CryptoProvider::secureZero(&peer_, sizeof(peer_));
                CryptoProvider::secureZero(summary, sizeof(summary));
                return Role1CompatibilityCheckpointStatus::GenerationGap;
            }
            selected_slot = newer;
            repair = true;
        }
    }
    if (selected_slot == 1) selected_ = peer_;
    CryptoProvider::secureZero(&peer_, sizeof(peer_));

    // Second read of the selected slot.  The image must still present the exact
    // identity observed above, otherwise the slot changed between inspection
    // and use and nothing may be derived from it.
    size_t selected_length = 0;
    CryptoProvider::secureZero(selected_image_, sizeof(selected_image_));
    const Role1CompatibilityCheckpointStorageStatus reread =
        store.readCheckpointSlot(
            selected_slot, selected_image_, sizeof(selected_image_),
            selected_length);
    const ByteSpan image_span = {selected_image_, sizeof(selected_image_)};
    if (reread != Role1CompatibilityCheckpointStorageStatus::Ok ||
        selected_length != sizeof(selected_image_) ||
        CryptoProvider::sha256(
            &image_span, 1, selected_image_sha256_) != CryptoStatus::Ok ||
        !bytesEqual(
            selected_image_sha256_, summary[selected_slot].digest,
            sizeof(selected_image_sha256_))) {
        quarantined_ = true;
        CryptoProvider::secureZero(&selected_, sizeof(selected_));
        CryptoProvider::secureZero(selected_image_, sizeof(selected_image_));
        CryptoProvider::secureZero(
            selected_image_sha256_, sizeof(selected_image_sha256_));
        CryptoProvider::secureZero(summary, sizeof(summary));
        return reread == Role1CompatibilityCheckpointStorageStatus::Ok
            ? Role1CompatibilityCheckpointStatus::HashFailure
            : Role1CompatibilityCheckpointStatus::IoFailure;
    }
    degraded_ = repair;
    repair_slot_ = static_cast<uint8_t>(1U - selected_slot);
    record = selected_;
    metadata.generation = selected_.generation;
    metadata.state = selected_.state;
    memcpy(metadata.image_sha256, selected_image_sha256_, 32);
    metadata.redundancy_degraded = repair;
    CryptoProvider::secureZero(summary, sizeof(summary));
    if (repair) return Role1CompatibilityCheckpointStatus::RepairRequired;
    return selected_.state == Role1CompatibilityCheckpointState::Consumed
        ? Role1CompatibilityCheckpointStatus::Empty
        : Role1CompatibilityCheckpointStatus::Ok;
}

Role1CompatibilityCheckpointStatus
AtomicRole1CompatibilityCheckpointStore::repairRedundancy(
    Role1CompatibilityCheckpointBlobStore &store
) {
    if (quarantined_) return Role1CompatibilityCheckpointStatus::Quarantined;
    if (!loaded_ || bound_store_ != &store) {
        return Role1CompatibilityCheckpointStatus::NotLoaded;
    }
    if (!degraded_) return Role1CompatibilityCheckpointStatus::Ok;
    ScopedCheckpointMutation mutation(mutating_);
    if (!mutation.entered()) {
        return Role1CompatibilityCheckpointStatus::InvalidArgument;
    }
    if (store.writeCheckpointSlot(
            repair_slot_, selected_image_, sizeof(selected_image_)) !=
            Role1CompatibilityCheckpointStorageStatus::Ok) {
        return Role1CompatibilityCheckpointStatus::IoFailure;
    }
    uint8_t readback[kRole1CompatibilityCheckpointBytes] = {};
    size_t length = 0;
    const Role1CompatibilityCheckpointStorageStatus read =
        store.readCheckpointSlot(
            repair_slot_, readback, sizeof(readback), length);
    const bool exact = read ==
            Role1CompatibilityCheckpointStorageStatus::Ok &&
        length == sizeof(readback) &&
        bytesEqual(readback, selected_image_, sizeof(readback));
    CryptoProvider::secureZero(readback, sizeof(readback));
    if (!exact) return Role1CompatibilityCheckpointStatus::ReadbackFailure;
    degraded_ = false;
    return Role1CompatibilityCheckpointStatus::Ok;
}

Role1CompatibilityCheckpointStatus
AtomicRole1CompatibilityCheckpointStore::writeMirrored(
    Role1CompatibilityCheckpointBlobStore &store,
    const Role1CompatibilityCheckpointRecord &record,
    Role1CompatibilityCheckpointMetadata &metadata
) {
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    if (!loaded_ || quarantined_ || bound_store_ != &store || degraded_) {
        return quarantined_ ? Role1CompatibilityCheckpointStatus::Quarantined
            : degraded_ ? Role1CompatibilityCheckpointStatus::RepairRequired
            : Role1CompatibilityCheckpointStatus::NotLoaded;
    }
    ScopedCheckpointMutation mutation(mutating_);
    if (!mutation.entered()) {
        return Role1CompatibilityCheckpointStatus::InvalidArgument;
    }
    // One image buffer only.  The canonical encoding is deterministic, so each
    // slot re-encodes before its write and the readback verifies the same buffer
    // against the encoding's full SHA-256 instead of holding a second image.
    // Two resident 704-byte images would put this frame over the reachable
    // frame bound.
    uint8_t image[kRole1CompatibilityCheckpointBytes] = {};
    uint8_t expected_sha256[32] = {};
    Role1CompatibilityCheckpointStatus status =
        encodeRole1CompatibilityCheckpoint(record, image);
    if (status != Role1CompatibilityCheckpointStatus::Ok) return status;
    const ByteSpan image_span = {image, sizeof(image)};
    CryptoStatus hashed = CryptoProvider::sha256(
        &image_span, 1, expected_sha256);
    if (hashed != CryptoStatus::Ok) {
        CryptoProvider::secureZero(image, sizeof(image));
        CryptoProvider::secureZero(expected_sha256, sizeof(expected_sha256));
        return hashed == CryptoStatus::ResourceLimit
            ? Role1CompatibilityCheckpointStatus::ResourceLimit
            : Role1CompatibilityCheckpointStatus::HashFailure;
    }
    for (uint8_t slot = 0; slot < 2; ++slot) {
        if (slot != 0) {
            status = encodeRole1CompatibilityCheckpoint(record, image);
            if (status != Role1CompatibilityCheckpointStatus::Ok) {
                CryptoProvider::secureZero(image, sizeof(image));
                CryptoProvider::secureZero(
                    expected_sha256, sizeof(expected_sha256));
                return status;
            }
        }
        const Role1CompatibilityCheckpointStorageStatus written =
            store.writeCheckpointSlot(slot, image, sizeof(image));
        if (written != Role1CompatibilityCheckpointStorageStatus::Ok) {
            CryptoProvider::secureZero(image, sizeof(image));
            CryptoProvider::secureZero(
                expected_sha256, sizeof(expected_sha256));
            return written ==
                    Role1CompatibilityCheckpointStorageStatus::ResourceLimit
                ? Role1CompatibilityCheckpointStatus::ResourceLimit
                : Role1CompatibilityCheckpointStatus::IoFailure;
        }
        size_t length = 0;
        const Role1CompatibilityCheckpointStorageStatus read =
            store.readCheckpointSlot(slot, image, sizeof(image), length);
        uint8_t observed_sha256[32] = {};
        const bool exact = read ==
                Role1CompatibilityCheckpointStorageStatus::Ok &&
            length == sizeof(image) &&
            CryptoProvider::sha256(&image_span, 1, observed_sha256) ==
                CryptoStatus::Ok &&
            bytesEqual(observed_sha256, expected_sha256,
                       sizeof(observed_sha256));
        CryptoProvider::secureZero(observed_sha256, sizeof(observed_sha256));
        if (!exact) {
            CryptoProvider::secureZero(image, sizeof(image));
            CryptoProvider::secureZero(
                expected_sha256, sizeof(expected_sha256));
            return Role1CompatibilityCheckpointStatus::ReadbackFailure;
        }
    }
    // `image` now holds the last slot's readback. Re-encode so the retained
    // selected image is the canonical encoding itself, exactly as before.
    status = encodeRole1CompatibilityCheckpoint(record, image);
    if (status != Role1CompatibilityCheckpointStatus::Ok) {
        CryptoProvider::secureZero(image, sizeof(image));
        CryptoProvider::secureZero(expected_sha256, sizeof(expected_sha256));
        return status;
    }
    selected_ = record;
    memcpy(selected_image_, image, sizeof(selected_image_));
    memcpy(selected_image_sha256_, expected_sha256,
           sizeof(selected_image_sha256_));
    CryptoProvider::secureZero(image, sizeof(image));
    CryptoProvider::secureZero(expected_sha256, sizeof(expected_sha256));
    degraded_ = false;
    metadata.generation = selected_.generation;
    metadata.state = selected_.state;
    memcpy(metadata.image_sha256, selected_image_sha256_, 32);
    metadata.redundancy_degraded = false;
    return Role1CompatibilityCheckpointStatus::Ok;
}

Role1CompatibilityCheckpointStatus
AtomicRole1CompatibilityCheckpointStore::persistCompatibilityReceipt(
    Role1CompatibilityCheckpointBlobStore &store,
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &authority_metadata,
    const OtaTerminalReceipt &receipt,
    Role1CompatibilityCheckpointRecord &record,
    Role1CompatibilityCheckpointMetadata &metadata
) {
    if (!loaded_ || bound_store_ != &store || quarantined_ || degraded_ ||
        !compatibilityReceiptSane(receipt) ||
        authority.record_generation != authority_metadata.record_generation ||
        authority.phase != authority_metadata.phase ||
        (authority.phase != MigrationPhase::Legacy &&
         authority.phase != MigrationPhase::ShadowValidated) ||
        !bytesEqual(authority.board_id, receipt.board_id, 16) ||
        authority.primary_ota.generation != receipt.journal_generation ||
        authority.primary_ota.phase != MigrationBoundOtaPhase::Confirmed ||
        !bytesEqual(authority.primary_ota.transaction_digest,
                    receipt.transaction_digest, 32) ||
        authority.source.storage_generation !=
            receipt.persistent_state_generation ||
        !bytesEqual(authority.source.image_sha256,
                    receipt.persistent_state_digest, 32)) {
        return Role1CompatibilityCheckpointStatus::InvalidArgument;
    }
    uint8_t receipt_sha[32] = {};
    const Role1CompatibilityCheckpointStatus receipt_status =
        hashReceipt(receipt, receipt_sha);
    if (receipt_status != Role1CompatibilityCheckpointStatus::Ok) {
        return receipt_status;
    }
    if (selected_.generation != 0 &&
        selected_.state == Role1CompatibilityCheckpointState::Present) {
        const bool same = bytesEqual(
                selected_.receipt_sha256, receipt_sha, 32) &&
            authorityMatchesCheckpoint(
                authority, authority_metadata, selected_);
        CryptoProvider::secureZero(receipt_sha, sizeof(receipt_sha));
        if (!same) {
            return Role1CompatibilityCheckpointStatus::DivergentSlots;
        }
        record = selected_;
        metadata.generation = selected_.generation;
        metadata.state = selected_.state;
        memcpy(metadata.image_sha256, selected_image_sha256_, 32);
        metadata.redundancy_degraded = false;
        return Role1CompatibilityCheckpointStatus::Ok;
    }
    if (selected_.generation == UINT64_MAX) {
        CryptoProvider::secureZero(receipt_sha, sizeof(receipt_sha));
        return Role1CompatibilityCheckpointStatus::GenerationExhausted;
    }
    Role1CompatibilityCheckpointRecord next = {};
    next.generation = selected_.generation + 1U;
    next.state = Role1CompatibilityCheckpointState::Present;
    next.expected_none_generation = receipt.journal_generation + 1U;
    next.authority_record_generation = authority.record_generation;
    next.authority_phase = authority.phase;
    memcpy(next.authority_image_sha256,
           authority_metadata.image_sha256, 32);
    next.board_epoch = authority.board_epoch;
    memcpy(next.board_id, authority.board_id, 16);
    next.primary_ota = authority.primary_ota;
    next.source_storage_generation = authority.source.storage_generation;
    memcpy(next.source_image_sha256, authority.source.image_sha256, 32);
    memcpy(next.receipt_sha256, receipt_sha, 32);
    next.receipt = receipt;
    CryptoProvider::secureZero(receipt_sha, sizeof(receipt_sha));
    const Role1CompatibilityCheckpointStatus status =
        writeMirrored(store, next, metadata);
    if (status == Role1CompatibilityCheckpointStatus::Ok) record = next;
    CryptoProvider::secureZero(&next, sizeof(next));
    return status;
}

Role1CompatibilityCheckpointStatus
AtomicRole1CompatibilityCheckpointStore::consumeAfterImageVerified(
    Role1CompatibilityCheckpointBlobStore &store,
    const OtaJournalRecord &journal,
    const uint8_t expected_transaction_digest[32],
    Role1CompatibilityCheckpointRecord &record,
    Role1CompatibilityCheckpointMetadata &metadata
) {
    if (!loaded_ || bound_store_ != &store || quarantined_ || degraded_ ||
        selected_.state != Role1CompatibilityCheckpointState::Present ||
        !checkpointMatchesRescueJournal(
            selected_, journal, expected_transaction_digest) ||
        selected_.generation == UINT64_MAX) {
        return Role1CompatibilityCheckpointStatus::InvalidArgument;
    }
    Role1CompatibilityCheckpointRecord tombstone = selected_;
    tombstone.generation = selected_.generation + 1U;
    tombstone.state = Role1CompatibilityCheckpointState::Consumed;
    CryptoProvider::secureZero(
        &tombstone.receipt, sizeof(tombstone.receipt));
    const Role1CompatibilityCheckpointStatus status =
        writeMirrored(store, tombstone, metadata);
    if (status == Role1CompatibilityCheckpointStatus::Ok) {
        record = tombstone;
    }
    CryptoProvider::secureZero(&tombstone, sizeof(tombstone));
    return status;
}

bool AtomicRole1CompatibilityCheckpointStore::loaded() const {
    return loaded_;
}

bool AtomicRole1CompatibilityCheckpointStore::quarantined() const {
    return quarantined_;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
Role1CompatibilityCheckpointStatus
AtomicRole1CompatibilityCheckpointStore::
persistCompatibilityReceiptForTesting(
    Role1CompatibilityCheckpointBlobStore &store,
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &authority_metadata,
    const OtaTerminalReceipt &receipt,
    Role1CompatibilityCheckpointRecord &record,
    Role1CompatibilityCheckpointMetadata &metadata
) {
    return persistCompatibilityReceipt(
        store, authority, authority_metadata, receipt, record, metadata);
}

Role1CompatibilityCheckpointStatus
AtomicRole1CompatibilityCheckpointStore::
consumeAfterImageVerifiedForTesting(
    Role1CompatibilityCheckpointBlobStore &store,
    const OtaJournalRecord &journal,
    const uint8_t expected_transaction_digest[32],
    Role1CompatibilityCheckpointRecord &record,
    Role1CompatibilityCheckpointMetadata &metadata
) {
    return consumeAfterImageVerified(
        store, journal, expected_transaction_digest, record, metadata);
}
#endif

TrustedRole1MigrationPlanCoordinator::
TrustedRole1MigrationPlanCoordinator() : active_(false) {
    CryptoProvider::secureZero(
        &staged_checkpoint_, sizeof(staged_checkpoint_));
    CryptoProvider::secureZero(
        &staged_checkpoint_metadata_, sizeof(staged_checkpoint_metadata_));
}

TrustedRole1MigrationPlanCoordinator::~TrustedRole1MigrationPlanCoordinator() {
    active_ = false;
    CryptoProvider::secureZero(
        &staged_checkpoint_, sizeof(staged_checkpoint_));
    CryptoProvider::secureZero(
        &staged_checkpoint_metadata_, sizeof(staged_checkpoint_metadata_));
}

TrustedRole1MigrationPlanStatus
TrustedRole1MigrationPlanCoordinator::beginOrResumeRescueValidation(
    AtomicRole1CompatibilityCheckpointStore &checkpoint,
    Role1CompatibilityCheckpointBlobStore &checkpoint_blobs,
    ProductionRole1RescueInstaller &installer,
    VerifiedRole1RescueInstall *installed_rescue,
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    OtaJournalRecord &ota_record,
    const OtaTerminalReceipt *initial_compatibility_receipt,
    VerifiedOtaTerminalReceipt *fresh_compatibility_proof,
    V5LoadedCapsuleEvidence *fresh_capsule,
    uint8_t *workspace,
    size_t workspace_capacity,
    Role1RescueValidationBootRetryAuthorization *boot_retry
) {
    ScopedCoordinatorCall call(active_);
    if (!call.entered() || workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes ||
        !authority.loaded() || !ota_journal.loaded()) {
        return workspace == nullptr ||
                workspace_capacity < kMigrationAuthorityCommitRecordBytes
            ? TrustedRole1MigrationPlanStatus::ResourceLimit
            : TrustedRole1MigrationPlanStatus::InvalidState;
    }
    // Call-scoped working set instead of locals: the checkpoint record embeds a
    // full terminal receipt, and two resident copies put this reachable frame
    // over the production frame bound.
    ScopedCheckpointWorkingSet checkpoint_working(
        staged_checkpoint_, staged_checkpoint_metadata_);
    Role1CompatibilityCheckpointRecord &saved = staged_checkpoint_;
    Role1CompatibilityCheckpointMetadata &saved_metadata =
        staged_checkpoint_metadata_;
    Role1CompatibilityCheckpointStatus checkpoint_status = checkpoint.load(
        checkpoint_blobs, saved, saved_metadata);
    if (checkpoint_status ==
            Role1CompatibilityCheckpointStatus::RepairRequired) {
        checkpoint_status = checkpoint.repairRedundancy(checkpoint_blobs);
        if (checkpoint_status == Role1CompatibilityCheckpointStatus::Ok) {
            checkpoint_status = checkpoint.load(
                checkpoint_blobs, saved, saved_metadata);
        }
    }
    if (checkpoint_status == Role1CompatibilityCheckpointStatus::Quarantined ||
        checkpoint_status ==
            Role1CompatibilityCheckpointStatus::DivergentSlots ||
        checkpoint_status ==
            Role1CompatibilityCheckpointStatus::GenerationGap) {
        return TrustedRole1MigrationPlanStatus::Quarantined;
    }
    if (checkpoint_status != Role1CompatibilityCheckpointStatus::Ok &&
        checkpoint_status != Role1CompatibilityCheckpointStatus::Empty) {
        return checkpoint_status ==
                Role1CompatibilityCheckpointStatus::ResourceLimit
            ? TrustedRole1MigrationPlanStatus::ResourceLimit
            : TrustedRole1MigrationPlanStatus::CheckpointFailure;
    }

    const bool checkpoint_present =
        checkpoint_status == Role1CompatibilityCheckpointStatus::Ok &&
        saved.state == Role1CompatibilityCheckpointState::Present;
    if (!checkpoint_present &&
        journalHasExactRescueTransaction(
            ota_record,
            installed_rescue != nullptr
                ? installed_rescue->transaction_digest_ :
                ota_record.transaction.transaction_digest)) {
        if (installed_rescue != nullptr && installed_rescue->valid_ &&
            installed_rescue->issuer_ == &installer) {
            installer.completeJournalConsumption(*installed_rescue, true);
        }
        return TrustedRole1MigrationPlanStatus::AlreadyComplete;
    }
    if (!checkpoint_present) {
        if (ota_record.phase != OtaJournalPhase::Confirmed ||
            initial_compatibility_receipt == nullptr) {
            return TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof;
        }
        checkpoint_status = checkpoint.persistCompatibilityReceipt(
            checkpoint_blobs, authority_record, authority_metadata,
            *initial_compatibility_receipt, saved, saved_metadata);
        if (checkpoint_status != Role1CompatibilityCheckpointStatus::Ok) {
            return checkpoint_status ==
                    Role1CompatibilityCheckpointStatus::ResourceLimit
                ? TrustedRole1MigrationPlanStatus::ResourceLimit
                : TrustedRole1MigrationPlanStatus::CheckpointFailure;
        }
    }
    if (!authorityMatchesCheckpoint(
            authority_record, authority_metadata, saved)) {
        return TrustedRole1MigrationPlanStatus::CheckpointFailure;
    }

    if (journalHasExactRescueTransaction(
            ota_record,
            installed_rescue != nullptr
                ? installed_rescue->transaction_digest_ :
                ota_record.transaction.transaction_digest)) {
        const uint8_t *const digest = ota_record.transaction.transaction_digest;
        checkpoint_status = checkpoint.consumeAfterImageVerified(
            checkpoint_blobs, ota_record, digest, saved, saved_metadata);
        if (installed_rescue != nullptr && installed_rescue->valid_ &&
            installed_rescue->issuer_ == &installer) {
            installer.completeJournalConsumption(*installed_rescue, true);
        }
        return checkpoint_status == Role1CompatibilityCheckpointStatus::Ok
            ? TrustedRole1MigrationPlanStatus::AlreadyComplete
            : TrustedRole1MigrationPlanStatus::CheckpointFailure;
    }

    if (ota_record.phase == OtaJournalPhase::Confirmed) {
        if (fresh_compatibility_proof == nullptr ||
            !fresh_compatibility_proof->valid()) {
            return TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof;
        }
        OtaDurableAuthorityAcceptance acceptance;
        V5LoadedCapsuleEvidence *const capsule =
            authority_record.phase == MigrationPhase::Legacy
            ? nullptr : fresh_capsule;
        if (authority_record.phase != MigrationPhase::Legacy &&
            capsule == nullptr) {
            return TrustedRole1MigrationPlanStatus::CapsuleFailure;
        }
        MigrationAuthorityStatus authority_status =
            authority.issueOtaDurableAuthorityAcceptance(
                authority_blobs, authority_journal,
                MigrationReceiptKind::Primary,
                OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
                *fresh_compatibility_proof, capsule, nullptr, 0,
                workspace, workspace_capacity, authority_metadata,
                acceptance);
        if (authority_status != MigrationAuthorityStatus::Ok) {
            return mapAuthority(authority_status);
        }
        const OtaJournalStatus consumed = ota_journal.consumeTerminalReceipt(
            ota_blobs, ota_record, saved.receipt, acceptance);
        if (consumed != OtaJournalStatus::Ok) {
            return consumed == OtaJournalStatus::ResourceLimit
                ? TrustedRole1MigrationPlanStatus::ResourceLimit
                : TrustedRole1MigrationPlanStatus::JournalFailure;
        }
        authority_status = authority.load(
            authority_blobs, authority_journal, workspace,
            workspace_capacity, authority_record, authority_metadata);
        if (authority_status != MigrationAuthorityStatus::Ok) {
            return mapAuthority(authority_status);
        }
    }

    uint8_t expected_digest[32] = {};
    const bool prepared_transaction_exact = installer.plan_ready_ &&
        installer.pending_transaction_.valid() &&
        calculateOtaTransactionDigest(
            installer.transaction_input_, expected_digest) ==
            OtaTransactionContractStatus::Ok;
    if (!prepared_transaction_exact || installed_rescue != nullptr) {
        CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
        return installed_rescue != nullptr
            ? TrustedRole1MigrationPlanStatus::InvalidState
            : TrustedRole1MigrationPlanStatus::NeedsInstalledRescueEvidence;
    }
    OtaJournalStatus intent_status = OtaJournalStatus::InvalidField;
    bool rebound_after_boot = false;
    if (ota_record.phase == OtaJournalPhase::None &&
        ota_record.generation == saved.expected_none_generation) {
        RescueValidationBeginPermit permit;
        const MigrationAuthorityStatus permit_status =
            authority.issueRescueValidationBeginPermit(
                ota_journal, ota_blobs, ota_record, saved.receipt,
                workspace, workspace_capacity, permit);
        if (permit_status != MigrationAuthorityStatus::Ok) {
            CryptoProvider::secureZero(
                expected_digest, sizeof(expected_digest));
            return mapAuthority(permit_status);
        }
        intent_status = ota_journal.beginRescueValidationTargetWriteIntent(
            ota_blobs, ota_record, permit, installer.pending_transaction_,
            installer.target_write_permit_);
    } else if (journalHasExactRescueWriteIntent(
                   ota_record, expected_digest) &&
               checkpointMatchesRescueJournal(
                   saved, ota_record, expected_digest)) {
        uint8_t manifest_digest[32] = {};
        const bool retry_authorized = boot_retry != nullptr &&
            canonicalManifestDigest(
                installer.plan_.signed_manifest, workspace,
                workspace_capacity, manifest_digest) &&
            boot_retry->consume(
                *this, ota_journal, ota_blobs,
                ota_journal.observationSerial(), ota_record,
                expected_digest, manifest_digest,
                workspace, workspace_capacity);
        CryptoProvider::secureZero(
            manifest_digest, sizeof(manifest_digest));
        if (!retry_authorized) {
            installer.requireRecoveryRestart(true);
            CryptoProvider::secureZero(
                expected_digest, sizeof(expected_digest));
            return TrustedRole1MigrationPlanStatus::RecoveryRequired;
        }
        RescueValidationWriteRetryPermit retry;
        intent_status = ota_journal.sealRescueValidationWriteRetryPermit(
            *this, ota_blobs, ota_record, expected_digest, retry);
        if (intent_status == OtaJournalStatus::Ok) {
            intent_status =
                ota_journal.resumeRescueValidationTargetWriteIntent(
                    ota_blobs, ota_record, retry,
                    installer.target_write_permit_);
        }
        rebound_after_boot = intent_status == OtaJournalStatus::Ok;
    }
    const bool exact = intent_status == OtaJournalStatus::Ok &&
        journalHasExactRescueWriteIntent(ota_record, expected_digest) &&
        installer.bindTargetWriteIntent(
            ota_journal, ota_blobs, ota_record, rebound_after_boot);
    if (!exact) {
        // If journal publication succeeded but an exact in-memory/physical
        // binding check failed before the installer retained the issuer,
        // revoke the volatile phase-12 lease here.  Durable intent remains
        // for authenticated reboot recovery; no same-boot mutation survives.
        if (installer.target_write_permit_.valid()) {
            (void)ota_journal.revokeTargetWriteIntentPermit(
                installer.target_write_permit_);
        }
        installer.requireRecoveryRestart(true);
        CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
        return intent_status == OtaJournalStatus::ResourceLimit
            ? TrustedRole1MigrationPlanStatus::ResourceLimit
            : TrustedRole1MigrationPlanStatus::JournalFailure;
    }
    CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
    return TrustedRole1MigrationPlanStatus::NeedsInstalledRescueEvidence;
}

TrustedRole1MigrationPlanStatus
TrustedRole1MigrationPlanCoordinator::acceptRescueValidationTerminal(
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    OtaJournalRecord &ota_record,
    const OtaTerminalReceipt *fresh_terminal_receipt,
    VerifiedOtaTerminalReceipt *fresh_terminal_proof,
    V5LoadedCapsuleEvidence *fresh_capsule,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedCoordinatorCall call(active_);
    if (!call.entered() || workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes) {
        return TrustedRole1MigrationPlanStatus::InvalidArgument;
    }

    MigrationAuthorityStatus authority_status = authority.load(
        authority_blobs, authority_journal, workspace, workspace_capacity,
        authority_record, authority_metadata);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        return mapAuthority(authority_status);
    }
    if (authority_record.phase != MigrationPhase::ShadowValidated &&
        authority_record.phase != MigrationPhase::RescueVerified) {
        return TrustedRole1MigrationPlanStatus::InvalidState;
    }

    // A missing/consumed proof is the expected reboot shape after the OTA
    // write. Reloading here is safe only because no outstanding proof can be
    // invalidated. It also prevents a stale caller copy of RescueParked from
    // hiding an already durable NONE successor.
    const bool fresh_proof_available = fresh_terminal_proof != nullptr &&
        fresh_terminal_proof->valid();
    if (!fresh_proof_available || ota_record.phase == OtaJournalPhase::None) {
        const OtaJournalStatus journal_status = ota_journal.load(
            ota_blobs, ota_record);
        if (journal_status != OtaJournalStatus::Ok) {
            return mapJournal(journal_status);
        }
        if (exactConsumedParkedJournal(
                ota_journal, authority_record, ota_record)) {
            return TrustedRole1MigrationPlanStatus::AlreadyComplete;
        }
        if (ota_record.phase == OtaJournalPhase::None) {
            return TrustedRole1MigrationPlanStatus::InvalidState;
        }
    }

    if (!ota_journal.loaded() || ota_journal.quarantined() ||
        ota_journal.recoveredFromCorruptPeer()) {
        return ota_journal.recoveredFromCorruptPeer()
            ? TrustedRole1MigrationPlanStatus::RecoveryRequired
            : TrustedRole1MigrationPlanStatus::JournalFailure;
    }
    if (fresh_terminal_receipt == nullptr ||
        fresh_terminal_proof == nullptr || fresh_capsule == nullptr ||
        !fresh_terminal_proof->valid() || !fresh_capsule->valid()) {
        return TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof;
    }
    if (!parkedRecordIdentityMatches(
            ota_record, *fresh_terminal_receipt) ||
        (authority_record.phase == MigrationPhase::RescueVerified &&
         !parkedReceiptIdentityMatches(
             authority_record, *fresh_terminal_receipt))) {
        return TrustedRole1MigrationPlanStatus::InvalidState;
    }
    if (!fresh_terminal_proof->currentForJournal(ota_journal)) {
        return TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof;
    }
    if (!fresh_terminal_proof->bindsExactReceipt(
            ota_journal, *fresh_terminal_receipt)) {
        return TrustedRole1MigrationPlanStatus::InvalidState;
    }

    OtaDurableAuthorityAcceptance acceptance;
    authority_status = authority.issueOtaDurableAuthorityAcceptance(
        authority_blobs, authority_journal,
        MigrationReceiptKind::ParkedRescue,
        OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
        *fresh_terminal_proof, fresh_capsule, nullptr, 0, workspace,
        workspace_capacity, authority_metadata, acceptance);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        const MigrationAuthorityStatus reloaded_authority = authority.load(
            authority_blobs, authority_journal, workspace, workspace_capacity,
            authority_record, authority_metadata);
        const OtaJournalStatus reloaded_journal = ota_journal.load(
            ota_blobs, ota_record);
        if (reloaded_authority == MigrationAuthorityStatus::Ok &&
            reloaded_journal == OtaJournalStatus::Ok &&
            exactConsumedParkedJournal(
                ota_journal, authority_record, ota_record)) {
            return TrustedRole1MigrationPlanStatus::AlreadyComplete;
        }
        if (reloaded_authority == MigrationAuthorityStatus::Ok &&
            reloaded_journal == OtaJournalStatus::Ok &&
            parkedRecordIdentityMatches(
                ota_record, *fresh_terminal_receipt) &&
            parkedReceiptIdentityMatches(
                authority_record, *fresh_terminal_receipt)) {
            return TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof;
        }
        if (reloaded_authority != MigrationAuthorityStatus::Ok) {
            return mapAuthority(reloaded_authority);
        }
        if (reloaded_journal != OtaJournalStatus::Ok) {
            return mapJournal(reloaded_journal);
        }
        return mapAuthority(authority_status);
    }

    // The acceptance is a volatile one-shot binding to this exact authority
    // observation.  issueOtaDurableAuthorityAcceptance() has already
    // completed and exact-readback verified the authority commit.  Do not
    // reload either store between issue and consume: authority.load() clears
    // the outstanding acceptance and journal.load() invalidates fresh
    // terminal proofs.
    const OtaJournalStatus consumed = ota_journal.consumeTerminalReceipt(
        ota_blobs, ota_record, *fresh_terminal_receipt, acceptance);
    authority_status = authority.load(
        authority_blobs, authority_journal, workspace,
        workspace_capacity, authority_record, authority_metadata);
    const OtaJournalStatus reloaded_journal = ota_journal.load(
        ota_blobs, ota_record);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        return mapAuthority(authority_status);
    }
    if (reloaded_journal != OtaJournalStatus::Ok) {
        return mapJournal(reloaded_journal);
    }
    if (exactConsumedParkedJournal(
            ota_journal, authority_record, ota_record)) {
        return TrustedRole1MigrationPlanStatus::Ok;
    }
    if (parkedRecordIdentityMatches(
            ota_record, *fresh_terminal_receipt) &&
        parkedReceiptIdentityMatches(
            authority_record, *fresh_terminal_receipt)) {
        return TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof;
    }
    return consumed == OtaJournalStatus::Ok
        ? TrustedRole1MigrationPlanStatus::JournalFailure
        : mapJournal(consumed);
}

void TrustedRole1MigrationPlanCoordinator::reconstructStagedEvidence() {
    reconstructOpaqueMember(staged_evidence_);
}

void TrustedRole1MigrationPlanCoordinator::reconstructStagedPermit() {
    reconstructOpaqueMember(staged_permit_);
}

TrustedRole1MigrationPlanStatus
TrustedRole1MigrationPlanCoordinator::stageAndArmCutover(
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    AtomicMigrationOperationalIntentStore &intent,
    MigrationOperationalIntentBlobStore &intent_blobs,
    const OtaManifestV2 &signed_operational_manifest,
    const OtaV2VerificationContext &verification_context,
    const OtaTransactionContractInput &transaction_input,
    MigrationRuntimeEvidence &fresh_rescue_runtime,
    V5LoadedCapsuleEvidence &fresh_capsule,
    const uint8_t *cutover_legacy_image,
    size_t cutover_legacy_length,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedCoordinatorCall call(active_);
    if (!call.entered() || workspace == nullptr ||
        workspace_capacity < kMigrationOperationalIntentWorkspaceBytes ||
        !authority.loaded()) {
        return TrustedRole1MigrationPlanStatus::InvalidArgument;
    }
    if (authority_record.phase == MigrationPhase::CutoverArmed) {
        const MigrationOperationalIntentStatus loaded = intent.loadForAuthority(
            intent_blobs, authority_record.board_id,
            authority_record.board_epoch, authority_record,
            authority_metadata, staged_evidence_);
        reconstructStagedEvidence();
        if (loaded != MigrationOperationalIntentStatus::Ok) {
            return TrustedRole1MigrationPlanStatus::IntentFailure;
        }
        return authority.bothSlotsAtLeastArmed()
            ? TrustedRole1MigrationPlanStatus::AlreadyComplete
            : TrustedRole1MigrationPlanStatus::PeerReplicationRequired;
    }
    if (authority_record.phase != MigrationPhase::RescueVerified ||
        authority_record.record_generation == UINT64_MAX ||
        authority_record.maintenance_intent.generation != 0 ||
        !fresh_rescue_runtime.valid() || !fresh_capsule.valid()) {
        return TrustedRole1MigrationPlanStatus::InvalidState;
    }
    MigrationOperationalTargetIdentity &target = staged_target_;
    CryptoProvider::secureZero(&target, sizeof(target));
    if (!buildOperationalTarget(
            signed_operational_manifest, transaction_input, target)) {
        CryptoProvider::secureZero(&target, sizeof(target));
        return TrustedRole1MigrationPlanStatus::EvidenceFailure;
    }
    MigrationAuthorityRecord &next = staged_next_;
    next = authority_record;
    next.record_generation = authority_record.record_generation + 1U;
    next.phase = MigrationPhase::CutoverArmed;
    next.maintenance_intent.generation = 1;
    next.maintenance_intent.source_partition_type =
        authority_record.primary_image.partition_type;
    next.maintenance_intent.source_partition_subtype =
        authority_record.primary_image.partition_subtype;
    next.maintenance_intent.rescue_partition_type =
        authority_record.rescue.partition_type;
    next.maintenance_intent.rescue_partition_subtype =
        authority_record.rescue.partition_subtype;
    next.maintenance_intent.source_partition_address =
        authority_record.primary_image.partition_address;
    next.maintenance_intent.source_partition_size =
        authority_record.primary_image.partition_size;
    next.maintenance_intent.rescue_partition_address =
        authority_record.rescue.partition_address;
    next.maintenance_intent.rescue_partition_size =
        authority_record.rescue.partition_size;
    MigrationAuthorityStatus authority_status =
        calculateMigrationOperationalTargetAuthorization(
            target, next.maintenance_intent.transaction_digest);
    CryptoProvider::secureZero(&target, sizeof(target));
    if (authority_status != MigrationAuthorityStatus::Ok ||
        validateMigrationTransition(authority_record, next) !=
            MigrationAuthorityStatus::Ok) {
        CryptoProvider::secureZero(&next, sizeof(next));
        return authority_status == MigrationAuthorityStatus::ResourceLimit
            ? TrustedRole1MigrationPlanStatus::ResourceLimit
            : TrustedRole1MigrationPlanStatus::EvidenceFailure;
    }
    // Call-scoped working set instead of a local one-shot permit; it is
    // destroyed and default-reconstructed as soon as authority has consumed it.
    MigrationOperationalIntentStagePermit &permit = staged_permit_;
    const MigrationOperationalIntentStatus staged = intent.stageVerifiedPlan(
        intent_blobs, signed_operational_manifest, verification_context,
        transaction_input, authority_record, next, workspace,
        workspace_capacity, permit);
    if (staged != MigrationOperationalIntentStatus::Ok) {
        reconstructStagedPermit();
        CryptoProvider::secureZero(&next, sizeof(next));
        return staged == MigrationOperationalIntentStatus::ResourceLimit
            ? TrustedRole1MigrationPlanStatus::ResourceLimit
            : staged == MigrationOperationalIntentStatus::Quarantined ||
                    staged ==
                        MigrationOperationalIntentStatus::DivergentSlots ||
                    staged ==
                        MigrationOperationalIntentStatus::GenerationGap
                ? TrustedRole1MigrationPlanStatus::Quarantined
                : TrustedRole1MigrationPlanStatus::IntentFailure;
    }
    authority_status = authority.commitFirstCutoverArmed(
        authority_blobs, authority_journal, next, &fresh_capsule,
        cutover_legacy_image, cutover_legacy_length,
        fresh_rescue_runtime, intent, intent_blobs, permit,
        workspace, workspace_capacity, authority_metadata);
    reconstructStagedPermit();
    const MigrationAuthorityStatus reloaded = authority.load(
        authority_blobs, authority_journal, workspace, workspace_capacity,
        authority_record, authority_metadata);
    const bool exact_first_arm = reloaded == MigrationAuthorityStatus::Ok &&
        authorityRecordEqual(authority_record, next);
    CryptoProvider::secureZero(&next, sizeof(next));
    if (exact_first_arm) {
        if (!authority.bothSlotsAtLeastArmed()) {
            return TrustedRole1MigrationPlanStatus::PeerReplicationRequired;
        }
        return authority_status == MigrationAuthorityStatus::Ok
            ? TrustedRole1MigrationPlanStatus::Ok
            : TrustedRole1MigrationPlanStatus::AlreadyComplete;
    }
    return reloaded != MigrationAuthorityStatus::Ok
        ? mapAuthority(reloaded) : mapAuthority(authority_status);
}

TrustedRole1MigrationPlanStatus
TrustedRole1MigrationPlanCoordinator::replicateCutoverArmedPeer(
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    AtomicMigrationOperationalIntentStore &intent,
    MigrationOperationalIntentBlobStore &intent_blobs,
    MigrationRuntimeEvidence &fresh_rescue_runtime,
    V5LoadedCapsuleEvidence &fresh_capsule,
    const uint8_t *cutover_legacy_image,
    size_t cutover_legacy_length,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedCoordinatorCall call(active_);
    if (!call.entered() || workspace == nullptr ||
        workspace_capacity < kMigrationOperationalIntentWorkspaceBytes ||
        !authority.loaded() ||
        authority_record.phase != MigrationPhase::CutoverArmed) {
        return TrustedRole1MigrationPlanStatus::InvalidState;
    }
    MigrationOperationalIntentEvidence before;
    if (intent.loadForAuthority(
            intent_blobs, authority_record.board_id,
            authority_record.board_epoch, authority_record,
            authority_metadata, before) !=
            MigrationOperationalIntentStatus::Ok) {
        return TrustedRole1MigrationPlanStatus::IntentFailure;
    }
    if (authority.bothSlotsAtLeastArmed()) {
        return TrustedRole1MigrationPlanStatus::AlreadyComplete;
    }
    if (!fresh_rescue_runtime.valid() || !fresh_capsule.valid()) {
        return TrustedRole1MigrationPlanStatus::EvidenceFailure;
    }
    const uint64_t previous_generation = authority_record.record_generation;
    MigrationAuthorityStatus committed =
        authority.commitCutoverArmedPeerReplication(
            authority_blobs, authority_journal, fresh_capsule,
            cutover_legacy_image, cutover_legacy_length,
            fresh_rescue_runtime, intent, intent_blobs,
            workspace, workspace_capacity, authority_metadata);
    const MigrationAuthorityStatus reloaded = authority.load(
        authority_blobs, authority_journal, workspace, workspace_capacity,
        authority_record, authority_metadata);
    if (reloaded != MigrationAuthorityStatus::Ok) return mapAuthority(reloaded);
    MigrationOperationalIntentEvidence after;
    const bool exact = authority_record.phase == MigrationPhase::CutoverArmed &&
        previous_generation != UINT64_MAX &&
        authority_record.record_generation == previous_generation + 1U &&
        authority.bothSlotsAtLeastArmed() &&
        intent.loadForAuthority(
            intent_blobs, authority_record.board_id,
            authority_record.board_epoch, authority_record,
            authority_metadata, after) ==
            MigrationOperationalIntentStatus::Ok;
    if (exact) {
        return committed == MigrationAuthorityStatus::Ok
            ? TrustedRole1MigrationPlanStatus::Ok
            : TrustedRole1MigrationPlanStatus::AlreadyComplete;
    }
    return committed == MigrationAuthorityStatus::Ok
        ? TrustedRole1MigrationPlanStatus::AuthorityFailure
        : mapAuthority(committed);
}

TrustedRole1MigrationPlanStatus
TrustedRole1MigrationPlanCoordinator::
forbidLegacyAfterBothAuthorityPeersArmed(
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    const MigrationAuthorityRecord &authority_record,
    AtomicMigrationLifecycleLatch &lifecycle,
    MigrationLifecycleBlobStore &lifecycle_blobs,
    MigrationRuntimeEvidence *fresh_rescue_runtime,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedCoordinatorCall call(active_);
    if (!call.entered() || workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes ||
        authority_record.phase != MigrationPhase::CutoverArmed ||
        !authority.loaded() || !authority.bothSlotsAtLeastArmed()) {
        return TrustedRole1MigrationPlanStatus::InvalidState;
    }
    MigrationLifecycleStatus lifecycle_status = lifecycle.load(
        lifecycle_blobs, authority_record.board_id);
    if (lifecycle_status ==
            MigrationLifecycleStatus::ForbiddenRepairRequired) {
        lifecycle_status = lifecycle.repairRedundancy(lifecycle_blobs);
        if (lifecycle_status == MigrationLifecycleStatus::Ok) {
            lifecycle_status = lifecycle.load(
                lifecycle_blobs, authority_record.board_id);
        }
    }
    if (lifecycle_status == MigrationLifecycleStatus::Ok &&
        lifecycle.legacyPermanentlyForbidden()) {
        return TrustedRole1MigrationPlanStatus::AlreadyComplete;
    }
    if (lifecycle_status != MigrationLifecycleStatus::Ok ||
        lifecycle.state() != MigrationLifecycleState::LegacyPermitted ||
        fresh_rescue_runtime == nullptr ||
        !fresh_rescue_runtime->valid()) {
        return lifecycle_status == MigrationLifecycleStatus::Quarantined ||
                lifecycle_status ==
                    MigrationLifecycleStatus::DivergentSlots
            ? TrustedRole1MigrationPlanStatus::Quarantined
            : TrustedRole1MigrationPlanStatus::LifecycleFailure;
    }
    if (!lifecycle.bindAuthorityStorage(
            authority_blobs, authority_journal, workspace,
            workspace_capacity)) {
        return TrustedRole1MigrationPlanStatus::LifecycleFailure;
    }
    MigrationLifecycleForbidPermit permit;
    const MigrationAuthorityStatus permit_status =
        authority.issueLifecycleForbidPermit(
            *fresh_rescue_runtime, workspace, workspace_capacity, permit);
    if (permit_status != MigrationAuthorityStatus::Ok) {
        lifecycle.clearTransientBindings();
        return mapAuthority(permit_status);
    }
    lifecycle_status = lifecycle.permanentlyForbidLegacy(
        lifecycle_blobs, authority, permit);
    lifecycle.clearTransientBindings();
    if (lifecycle_status ==
            MigrationLifecycleStatus::ForbiddenRepairRequired) {
        lifecycle_status = lifecycle.repairRedundancy(lifecycle_blobs);
    }
    if (lifecycle_status == MigrationLifecycleStatus::Ok) {
        lifecycle_status = lifecycle.load(
            lifecycle_blobs, authority_record.board_id);
    }
    return lifecycle_status == MigrationLifecycleStatus::Ok &&
            lifecycle.legacyPermanentlyForbidden()
        ? TrustedRole1MigrationPlanStatus::Ok
        : lifecycle_status == MigrationLifecycleStatus::Quarantined ||
                lifecycle_status ==
                    MigrationLifecycleStatus::DivergentSlots
            ? TrustedRole1MigrationPlanStatus::Quarantined
            : TrustedRole1MigrationPlanStatus::LifecycleFailure;
}

ProductionRole1MigrationPlanOwner::ProductionRole1MigrationPlanOwner(
    Role1RescueInstallerPlatformOps &platform
) : installer_(platform), installed_rescue_(), coordinator_(),
    boot_retry_authorization_(nullptr) {}

ProductionRole1MigrationPlanOwner::~ProductionRole1MigrationPlanOwner() {
    abortArtifactDelivery();
    boot_retry_authorization_ = nullptr;
}

PlatformRole1RescueInstallerStatus
ProductionRole1MigrationPlanOwner::prepareSignedRescueArtifact(
    const Role1RescueInstallPlan &plan
) {
    if (installed_rescue_.valid()) {
        return PlatformRole1RescueInstallerStatus::InvalidState;
    }
    return installer_.prepare(plan);
}

PlatformRole1RescueInstallerStatus
ProductionRole1MigrationPlanOwner::beginSignedRescueArtifact() {
    if (installed_rescue_.valid()) {
        return PlatformRole1RescueInstallerStatus::InvalidState;
    }
    return installer_.beginPreparedFlash();
}

PlatformRole1RescueInstallerStatus
ProductionRole1MigrationPlanOwner::writeSignedRescueArtifact(
    uint32_t offset,
    const uint8_t *bytes,
    size_t length
) {
    return installer_.write(offset, bytes, length);
}

PlatformRole1RescueInstallerStatus
ProductionRole1MigrationPlanOwner::finishSignedRescueArtifact() {
    if (installed_rescue_.valid()) {
        return PlatformRole1RescueInstallerStatus::InvalidState;
    }
    return installer_.finishAndReadback(installed_rescue_);
}

PlatformRole1RescueInstallerStatus
ProductionRole1MigrationPlanOwner::recoverSignedRescueArtifact(
) {
    if (installed_rescue_.valid()) {
        return PlatformRole1RescueInstallerStatus::InvalidState;
    }
    return installer_.recoverPreparedFromFullReadback(installed_rescue_);
}

void ProductionRole1MigrationPlanOwner::abortArtifactDelivery() {
    installed_rescue_.clear();
    installer_.abort();
}

bool ProductionRole1MigrationPlanOwner::hasVerifiedInstalledRescue() const {
    return installed_rescue_.valid();
}

bool ProductionRole1MigrationPlanOwner::
rescueArtifactTargetWriteIntentReady() const {
    return installer_.targetWriteIntentReady();
}

bool ProductionRole1MigrationPlanOwner::
rescueArtifactRequiresOffsetZeroRewrite() const {
    return installer_.requiresOffsetZeroRewrite();
}

bool ProductionRole1MigrationPlanOwner::
rescueArtifactRecoveryRestartRequired() const {
    return installer_.recoveryRestartRequired();
}

bool ProductionRole1MigrationPlanOwner::
attachRescueValidationBootRetryAuthorization(
    Role1RescueValidationBootRetryAuthorization &authorization
) {
    if (boot_retry_authorization_ != nullptr || !authorization.valid() ||
        authorization.owner_ != this ||
        authorization.consumer_ != &coordinator_) {
        return false;
    }
    boot_retry_authorization_ = &authorization;
    return true;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
bool ProductionRole1MigrationPlanOwner::bindRescueTargetWriteIntentForTesting(
    bool reboot_retry
) {
    return installer_.bindTargetWriteIntentForTesting(reboot_retry);
}
#endif

TrustedRole1MigrationPlanStatus
ProductionRole1MigrationPlanOwner::beginOrResumeRescueValidation(
    AtomicRole1CompatibilityCheckpointStore &checkpoint,
    Role1CompatibilityCheckpointBlobStore &checkpoint_blobs,
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    OtaJournalRecord &ota_record,
    const OtaTerminalReceipt *initial_compatibility_receipt,
    VerifiedOtaTerminalReceipt *fresh_compatibility_proof,
    V5LoadedCapsuleEvidence *fresh_capsule,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return coordinator_.beginOrResumeRescueValidation(
        checkpoint, checkpoint_blobs, installer_,
        installed_rescue_.valid() ? &installed_rescue_ : nullptr,
        authority, authority_blobs, authority_journal, authority_record,
        authority_metadata, ota_journal, ota_blobs, ota_record,
        initial_compatibility_receipt, fresh_compatibility_proof,
        fresh_capsule, workspace, workspace_capacity,
        boot_retry_authorization_);
}

TrustedRole1MigrationPlanStatus
ProductionRole1MigrationPlanOwner::acceptRescueValidationTerminal(
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    AtomicOtaJournalStore &ota_journal,
    OtaJournalBlobStore &ota_blobs,
    OtaJournalRecord &ota_record,
    const OtaTerminalReceipt *fresh_terminal_receipt,
    VerifiedOtaTerminalReceipt *fresh_terminal_proof,
    V5LoadedCapsuleEvidence *fresh_capsule,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return coordinator_.acceptRescueValidationTerminal(
        authority, authority_blobs, authority_journal, authority_record,
        authority_metadata, ota_journal, ota_blobs, ota_record,
        fresh_terminal_receipt, fresh_terminal_proof, fresh_capsule,
        workspace, workspace_capacity);
}

TrustedRole1MigrationPlanStatus
ProductionRole1MigrationPlanOwner::stageAndArmCutover(
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    AtomicMigrationOperationalIntentStore &intent,
    MigrationOperationalIntentBlobStore &intent_blobs,
    const OtaManifestV2 &signed_operational_manifest,
    const OtaV2VerificationContext &verification_context,
    const OtaTransactionContractInput &transaction_input,
    MigrationRuntimeEvidence &fresh_rescue_runtime,
    V5LoadedCapsuleEvidence &fresh_capsule,
    const uint8_t *cutover_legacy_image,
    size_t cutover_legacy_length,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return coordinator_.stageAndArmCutover(
        authority, authority_blobs, authority_journal, authority_record,
        authority_metadata, intent, intent_blobs,
        signed_operational_manifest, verification_context,
        transaction_input, fresh_rescue_runtime, fresh_capsule,
        cutover_legacy_image, cutover_legacy_length,
        workspace, workspace_capacity);
}

TrustedRole1MigrationPlanStatus
ProductionRole1MigrationPlanOwner::replicateCutoverArmedPeer(
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationAuthorityRecord &authority_record,
    MigrationAuthorityMetadata &authority_metadata,
    AtomicMigrationOperationalIntentStore &intent,
    MigrationOperationalIntentBlobStore &intent_blobs,
    MigrationRuntimeEvidence &fresh_rescue_runtime,
    V5LoadedCapsuleEvidence &fresh_capsule,
    const uint8_t *cutover_legacy_image,
    size_t cutover_legacy_length,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return coordinator_.replicateCutoverArmedPeer(
        authority, authority_blobs, authority_journal, authority_record,
        authority_metadata, intent, intent_blobs, fresh_rescue_runtime,
        fresh_capsule, cutover_legacy_image, cutover_legacy_length,
        workspace, workspace_capacity);
}

TrustedRole1MigrationPlanStatus ProductionRole1MigrationPlanOwner::
forbidLegacyAfterBothAuthorityPeersArmed(
    AtomicMigrationAuthorityStore &authority,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    const MigrationAuthorityRecord &authority_record,
    AtomicMigrationLifecycleLatch &lifecycle,
    MigrationLifecycleBlobStore &lifecycle_blobs,
    MigrationRuntimeEvidence *fresh_rescue_runtime,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return coordinator_.forbidLegacyAfterBothAuthorityPeersArmed(
        authority, authority_blobs, authority_journal, authority_record,
        lifecycle, lifecycle_blobs, fresh_rescue_runtime,
        workspace, workspace_capacity);
}

} // namespace production
} // namespace rangelink

#if defined(ARDUINO_ARCH_ESP32)

#include <nvs.h>

#include "rangelink_production/platform_security.h"

namespace rangelink {
namespace production {
namespace {

constexpr char kRole1ProtectedPartition[] = "rangelink";
constexpr char kRole1ProtectedNamespace[] = "state5";
constexpr char kRole1CheckpointKeys[2][8] = {"r1cp_a", "r1cp_b"};

} // namespace

EspRole1CompatibilityCheckpointBlobStore::
EspRole1CompatibilityCheckpointBlobStore(
    EspProtectedNvsStore &protected_store
) : protected_store_(protected_store), handle_(0) {}

EspRole1CompatibilityCheckpointBlobStore::
~EspRole1CompatibilityCheckpointBlobStore() {
    if (handle_ != 0) {
        nvs_close(static_cast<nvs_handle_t>(handle_));
        handle_ = 0;
    }
}

bool EspRole1CompatibilityCheckpointBlobStore::begin() {
    if (handle_ != 0) {
        nvs_close(static_cast<nvs_handle_t>(handle_));
        handle_ = 0;
    }
    if (!protected_store_.ready()) return false;
    nvs_handle_t opened = 0;
    if (nvs_open_from_partition(
            kRole1ProtectedPartition, kRole1ProtectedNamespace,
            NVS_READWRITE, &opened) != ESP_OK || opened == 0) {
        if (opened != 0) nvs_close(opened);
        return false;
    }
    handle_ = static_cast<uint32_t>(opened);
    return true;
}

bool EspRole1CompatibilityCheckpointBlobStore::ready() const {
    return handle_ != 0 && protected_store_.ready();
}

Role1CompatibilityCheckpointStorageStatus
EspRole1CompatibilityCheckpointBlobStore::readCheckpointSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || slot > 1U || output == nullptr) {
        return Role1CompatibilityCheckpointStorageStatus::IoFailure;
    }
    size_t required = 0;
    const nvs_handle_t handle = static_cast<nvs_handle_t>(handle_);
    esp_err_t status = nvs_get_blob(
        handle, kRole1CheckpointKeys[slot], nullptr, &required);
    if (status == ESP_ERR_NVS_NOT_FOUND) {
        return Role1CompatibilityCheckpointStorageStatus::NotFound;
    }
    if (status != ESP_OK) {
        return Role1CompatibilityCheckpointStorageStatus::IoFailure;
    }
    if (required > capacity) {
        return Role1CompatibilityCheckpointStorageStatus::ResourceLimit;
    }
    status = nvs_get_blob(
        handle, kRole1CheckpointKeys[slot], output, &required);
    if (status != ESP_OK) {
        CryptoProvider::secureZero(output, capacity);
        return Role1CompatibilityCheckpointStorageStatus::IoFailure;
    }
    length = required;
    return Role1CompatibilityCheckpointStorageStatus::Ok;
}

Role1CompatibilityCheckpointStorageStatus
EspRole1CompatibilityCheckpointBlobStore::writeCheckpointSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1U || input == nullptr ||
        length != kRole1CompatibilityCheckpointBytes) {
        return length > kRole1CompatibilityCheckpointBytes
            ? Role1CompatibilityCheckpointStorageStatus::ResourceLimit
            : Role1CompatibilityCheckpointStorageStatus::IoFailure;
    }
    const nvs_handle_t handle = static_cast<nvs_handle_t>(handle_);
    return nvs_set_blob(
               handle, kRole1CheckpointKeys[slot], input, length) == ESP_OK &&
            nvs_commit(handle) == ESP_OK
        ? Role1CompatibilityCheckpointStorageStatus::Ok
        : Role1CompatibilityCheckpointStorageStatus::IoFailure;
}

} // namespace production
} // namespace rangelink

#endif
