#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <memory>
#include <new>
#include <vector>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/migration_operational_intent.h"
#include "rangelink_production/ota_journal.h"

using namespace rangelink::production;

#define CHECK(expression)                                                        \
    do {                                                                         \
        if (!(expression)) {                                                     \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,          \
                    __LINE__, #expression);                                      \
            return false;                                                        \
        }                                                                        \
    } while (false)

#define CHECK_EQ(left, right) CHECK((left) == (right))

namespace {

constexpr size_t kIntentReservedOffset = 343;
constexpr size_t kIntentDigestOffset = 348;
constexpr size_t kIntentCrcOffset = 380;

void fill(uint8_t *bytes, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        bytes[index] = static_cast<uint8_t>(seed + index * 13U);
    }
}

bool allZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

bool hashBytes(const uint8_t *bytes, size_t length, uint8_t output[32]) {
    const ByteSpan span = {bytes, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

void refreshIntentCrc(uint8_t image[kMigrationOperationalIntentEncodedBytes]) {
    writeBe32(image + kIntentCrcOffset, crc32(image, kIntentCrcOffset));
}

MigrationRescueIdentity imageIdentity(
    uint8_t slot,
    uint8_t digest_seed,
    uint64_t software_version
) {
    MigrationRescueIdentity image = {};
    image.partition_type = kMigrationAppPartitionType;
    image.partition_subtype = slot == 0
        ? kMigrationOta0PartitionSubtype : kMigrationOta1PartitionSubtype;
    image.reader_abi = kMigrationV5ReaderAbi;
    image.partition_address = slot == 0
        ? kMigrationOta0PartitionAddress : kMigrationOta1PartitionAddress;
    image.partition_size = kMigrationOperationalPartitionBytes;
    image.image_length = 4096;
    image.secure_version = 5;
    image.software_version = software_version;
    fill(image.image_sha256, sizeof(image.image_sha256), digest_seed);
    return image;
}

MigrationOtaJournalIdentity otaIdentity(
    uint64_t generation,
    MigrationBoundOtaPhase phase,
    uint8_t seed
) {
    MigrationOtaJournalIdentity ota = {};
    ota.generation = generation;
    ota.phase = phase;
    fill(ota.transaction_digest, sizeof(ota.transaction_digest), seed);
    return ota;
}

V5LegacySourceIdentity sourceIdentity() {
    V5LegacySourceIdentity source = {};
    source.schema = kPersistentSchemaVersionV4;
    source.storage_generation = 17;
    source.board_epoch = UINT64_C(0x1122334455667788);
    source.encoded_length = kLegacyPersistentV4EncodedBytes;
    fill(source.image_sha256, sizeof(source.image_sha256), 0x31);
    return source;
}

OtaImageContract contractForImage(
    const MigrationRescueIdentity &image,
    OtaImageRole role
) {
    OtaImageContract contract = {};
    memcpy(contract.product_id, kRangeLinkOtaProductId,
           sizeof(contract.product_id));
    contract.role = role;
    contract.reader_abi = kRangeLinkOtaReaderAbi;
    contract.writer_schema = role == OtaImageRole::V5Operational
        ? kOtaV5StateSchemaVersion : kPersistentSchemaVersionV4;
    contract.readable_schema_mask = role == OtaImageRole::V5Operational
        ? otaReadableSchemaBit(kPersistentSchemaVersionV4) |
              otaReadableSchemaBit(kOtaV5StateSchemaVersion)
        : role == OtaImageRole::V5RescueMigrator
            ? otaReadableSchemaBit(kPersistentSchemaVersionV3) |
                  otaReadableSchemaBit(kPersistentSchemaVersionV4) |
                  otaReadableSchemaBit(kOtaV5StateSchemaVersion)
            : otaReadableSchemaBit(kPersistentSchemaVersionV3) |
                  otaReadableSchemaBit(kPersistentSchemaVersionV4);
    contract.journal_abi = kRangeLinkOtaJournalAbi;
    contract.authority_abi = kRangeLinkMigrationAuthorityAbi;
    contract.partition.slot = image.partition_subtype ==
            kMigrationOta0PartitionSubtype
        ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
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

OtaImageCapabilityBinding capabilityFor(
    const OtaImageContract &contract
) {
    OtaImageCapabilityBinding binding = {};
    memcpy(binding.product_id, contract.product_id,
           sizeof(binding.product_id));
    binding.role = contract.role;
    binding.reader_abi = contract.reader_abi;
    binding.writer_schema = contract.writer_schema;
    binding.readable_schema_mask = contract.readable_schema_mask;
    binding.journal_abi = contract.journal_abi;
    binding.authority_abi = contract.authority_abi;
    binding.feature_mask = contract.feature_mask;
    binding.verified_image_length = contract.verified_image_length;
    return binding;
}

bool signManifest(OtaManifestV2 &manifest, const uint8_t private_key[32]) {
    static const uint8_t domain[] =
        "RangeLink-v2/ota-manifest-v2-signature";
    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    if (encodeOtaManifestV2Tbs(manifest, tbs) != OtaStatus::Ok) return false;
    const ByteSpan parts[] = {
        {domain, sizeof(domain) - 1U}, {tbs, sizeof(tbs)}};
    const bool signed_ok = CryptoProvider::p256SignRawLowS(
        private_key, parts, 2, manifest.signature) == CryptoStatus::Ok;
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    return signed_ok;
}

MigrationOperationalTargetIdentity targetFor(
    const OtaManifestV2 &manifest,
    const OtaTransactionContractInput &input
) {
    MigrationOperationalTargetIdentity target = {};
    memcpy(target.product_id, manifest.product_id.bytes,
           sizeof(target.product_id));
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
    memcpy(target.image_sha256, manifest.image_digest,
           sizeof(target.image_sha256));
    memcpy(target.verified_manifest_sha256, input.verified_manifest.digest(),
           sizeof(target.verified_manifest_sha256));
    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    if (encodeOtaManifestV2Tbs(manifest, tbs) == OtaStatus::Ok) {
        (void)hashBytes(tbs, sizeof(tbs), target.manifest_tbs_sha256);
    }
    (void)calculateOtaTransactionDigest(
        input, target.ota_transaction_digest);
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    return target;
}

struct Fixture {
    uint8_t private_key[32] = {};
    uint8_t public_key[65] = {};
    OtaManifestV2 manifest = {};
    OtaV2VerificationContext context = {};
    OtaTransactionContractInput input = {};
    MigrationAuthorityRecord current = {};
    MigrationAuthorityRecord next = {};
    MigrationOperationalTargetIdentity target = {};
};

struct SnapshotMutationContext {
    Fixture *fixture;
    size_t calls;
};

void mutateStageInputsAfterSnapshot(void *opaque) {
    SnapshotMutationContext *const context =
        static_cast<SnapshotMutationContext *>(opaque);
    if (context == nullptr || context->fixture == nullptr) return;
    ++context->calls;
    Fixture &fixture = *context->fixture;
    fixture.manifest.signature[0] ^= 1U;
    fixture.manifest.image_digest[0] ^= 1U;
    fixture.context.base.ota_public_key[1] ^= 1U;
    fixture.context.base.board_id.bytes[0] ^= 1U;
    fixture.input.kind = OtaTransactionKind::OperationalUpdate;
    fixture.input.board_id[0] ^= 1U;
    fixture.input.persistent_state_digest[0] ^= 1U;
    fixture.current.phase = MigrationPhase::Active;
    fixture.current.board_id[0] ^= 1U;
    fixture.next.phase = MigrationPhase::Active;
    fixture.next.maintenance_intent.transaction_digest[0] ^= 1U;
}

bool makeFixture(Fixture &fixture) {
    fixture = Fixture{};
    const V5LegacySourceIdentity source = sourceIdentity();
    const MigrationRescueIdentity primary = imageIdentity(0, 0x41, 10);
    const MigrationRescueIdentity rescue = imageIdentity(1, 0x51, 11);

    MigrationAuthorityRecord &current = fixture.current;
    current.record_generation = 3;
    current.phase = MigrationPhase::RescueVerified;
    current.required_reader_abi = kMigrationV5ReaderAbi;
    current.feature_mask = kV5Phase2FeatureMask;
    current.board_epoch = source.board_epoch;
    fill(current.board_id, sizeof(current.board_id), 0x61);
    fill(current.activation_id.bytes, sizeof(current.activation_id.bytes), 0x71);
    current.capsule.slot = 0;
    current.capsule.capsule_generation = 1;
    current.capsule.payload_storage_generation = source.storage_generation;
    current.capsule.encoded_length = kV5Phase2CapsuleEncodedBytes;
    current.capsule.activation_id = current.activation_id;
    fill(current.capsule.image_sha256,
         sizeof(current.capsule.image_sha256), 0x81);
    current.source = source;
    current.rescue = rescue;
    current.ota_journal = otaIdentity(
        12, MigrationBoundOtaPhase::ParkedRescueConfirmed, 0x91);
    current.primary_image = primary;
    current.primary_ota = otaIdentity(
        11, MigrationBoundOtaPhase::Confirmed, 0xA1);
    current.secure_floor.source_image_secure_version = primary.secure_version;
    current.secure_floor.observed_hardware_secure_floor =
        primary.secure_version;

    fixture.next = current;
    fixture.next.record_generation = current.record_generation + 1U;
    fixture.next.phase = MigrationPhase::CutoverArmed;
    fixture.next.maintenance_intent.generation = 1;
    fixture.next.maintenance_intent.source_partition_type =
        primary.partition_type;
    fixture.next.maintenance_intent.source_partition_subtype =
        primary.partition_subtype;
    fixture.next.maintenance_intent.rescue_partition_type =
        rescue.partition_type;
    fixture.next.maintenance_intent.rescue_partition_subtype =
        rescue.partition_subtype;
    fixture.next.maintenance_intent.source_partition_address =
        primary.partition_address;
    fixture.next.maintenance_intent.source_partition_size =
        primary.partition_size;
    fixture.next.maintenance_intent.rescue_partition_address =
        rescue.partition_address;
    fixture.next.maintenance_intent.rescue_partition_size =
        rescue.partition_size;

    if (CryptoProvider::generateP256KeyPair(
            fixture.private_key, fixture.public_key) != CryptoStatus::Ok) {
        return false;
    }
    memcpy(fixture.manifest.product_id.bytes, kRangeLinkOtaProductId,
           sizeof(fixture.manifest.product_id.bytes));
    fixture.manifest.software_version = 12;
    fixture.manifest.secure_version = primary.secure_version;
    fixture.manifest.target_partition = OtaPartition::Ota0;
    fixture.manifest.production_profile = true;
    fixture.manifest.image_role = OtaImageRole::V5Operational;
    fixture.manifest.target_partition_address = kCanonicalOta0Address;
    fixture.manifest.target_partition_size = kCanonicalOtaPartitionBytes;
    fixture.manifest.image_size = 512;
    fixture.manifest.verified_image_length = fixture.manifest.image_size;
    fill(fixture.manifest.image_digest,
         sizeof(fixture.manifest.image_digest), 0xB1);
    fixture.manifest.reader_abi = kRangeLinkOtaReaderAbi;
    fixture.manifest.writer_schema = kOtaV5StateSchemaVersion;
    fixture.manifest.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    fixture.manifest.journal_abi = kRangeLinkOtaJournalAbi;
    fixture.manifest.authority_abi = kRangeLinkMigrationAuthorityAbi;
    if (!signManifest(fixture.manifest, fixture.private_key)) return false;

    memcpy(fixture.context.base.board_id.bytes, current.board_id,
           sizeof(fixture.context.base.board_id.bytes));
    memcpy(fixture.context.base.product_id.bytes, kRangeLinkOtaProductId,
           sizeof(fixture.context.base.product_id.bytes));
    memcpy(fixture.context.base.ota_public_key, fixture.public_key,
           sizeof(fixture.public_key));
    fixture.context.base.installed_software_version = rescue.software_version;
    fixture.context.base.minimum_secure_version = rescue.secure_version;
    fixture.context.base.inactive_partition = OtaPartition::Ota0;
    fixture.context.base.ota_key_provisioned = true;
    fixture.context.inactive_partition_address = kCanonicalOta0Address;
    fixture.context.inactive_partition_size = kCanonicalOtaPartitionBytes;
    fixture.context.allowed_image_role_mask =
        otaImageRoleMask(OtaImageRole::V5Operational);
    fixture.context.minimum_reader_abi = kRangeLinkOtaReaderAbi;
    fixture.context.required_journal_abi = kRangeLinkOtaJournalAbi;
    fixture.context.required_authority_abi = kRangeLinkMigrationAuthorityAbi;

    OtaTransactionContractInput &input = fixture.input;
    input.kind = OtaTransactionKind::RescueToOperational;
    memcpy(input.board_id, current.board_id, sizeof(input.board_id));
    if (makeVerifiedOtaManifestV2Evidence(
            fixture.manifest, fixture.context,
            input.verified_manifest) != OtaStatus::Ok) {
        return false;
    }
    input.source = contractForImage(rescue, OtaImageRole::V5RescueMigrator);
    if (makeOtaImageContract(fixture.manifest, input.target) !=
            OtaTransactionContractStatus::Ok) {
        return false;
    }
    input.source_minimum_secure_version = rescue.secure_version;
    input.persistent_state_generation = source.storage_generation;
    input.persistent_state_installed_software_version =
        primary.software_version;
    memcpy(input.persistent_state_digest, source.image_sha256,
           sizeof(input.persistent_state_digest));
    memcpy(input.target_persistent_state_digest, source.image_sha256,
           sizeof(input.target_persistent_state_digest));
    input.predecessor_receipt.journal_generation = 13;
    input.predecessor_receipt.phase = OtaJournalPhase::RescueMaintenance;
    input.predecessor_receipt.transaction_kind =
        OtaTransactionKind::EnterParkedRescueForMaintenance;
    fill(input.predecessor_receipt.transaction_digest,
         sizeof(input.predecessor_receipt.transaction_digest), 0xC1);

    fixture.target = targetFor(fixture.manifest, input);
    if (calculateMigrationOperationalTargetAuthorization(
            fixture.target,
            fixture.next.maintenance_intent.transaction_digest) !=
            MigrationAuthorityStatus::Ok) {
        return false;
    }
    return validateMigrationTransition(fixture.current, fixture.next) ==
        MigrationAuthorityStatus::Ok;
}

class IntentMemoryStore final : public MigrationOperationalIntentBlobStore {
public:
    IntentMemoryStore()
        : images{}, lengths{}, read_calls(0), write_calls(0),
          fail_read_call(0), corrupt_read_call(0), fail_write_call(0),
          commit_then_fail_write_call(0) {}

    bool readOperationalIntentSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        ++read_calls;
        if (slot > 1U || output == nullptr ||
            read_calls == fail_read_call || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        if (read_calls == corrupt_read_call && length != 0) {
            output[16] ^= 1U;
        }
        return true;
    }

    bool writeOperationalIntentSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr ||
            length != kMigrationOperationalIntentEncodedBytes) {
            return false;
        }
        if (write_calls == fail_write_call) return false;
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return write_calls != commit_then_fail_write_call;
    }

    bool put(uint8_t slot, const MigrationOperationalIntentRecord &record) {
        if (slot > 1U) return false;
        const MigrationOperationalIntentStatus status =
            encodeMigrationOperationalIntent(record, images[slot]);
        lengths[slot] = status == MigrationOperationalIntentStatus::Ok
            ? kMigrationOperationalIntentEncodedBytes : 0U;
        return status == MigrationOperationalIntentStatus::Ok;
    }

    void resetFaults() {
        read_calls = 0;
        write_calls = 0;
        fail_read_call = 0;
        corrupt_read_call = 0;
        fail_write_call = 0;
        commit_then_fail_write_call = 0;
    }

    bool mirrored() const {
        return lengths[0] == kMigrationOperationalIntentEncodedBytes &&
            lengths[1] == kMigrationOperationalIntentEncodedBytes &&
            memcmp(images[0], images[1],
                   kMigrationOperationalIntentEncodedBytes) == 0;
    }

    uint8_t images[2][kMigrationOperationalIntentEncodedBytes];
    size_t lengths[2];
    size_t read_calls;
    size_t write_calls;
    size_t fail_read_call;
    size_t corrupt_read_call;
    size_t fail_write_call;
    size_t commit_then_fail_write_call;
};

class MemoryJournal final : public OtaJournalBlobStore {
public:
    MemoryJournal() : images{}, lengths{}, present{} {}

    bool put(
        OtaJournalStorageSlot slot,
        const OtaJournalRecord &record
    ) {
        const size_t index = static_cast<size_t>(slot);
        if (index > 1U) return false;
        size_t length = 0;
        if (encodeOtaJournal(
                record, images[index], sizeof(images[index]), length) !=
                OtaJournalStatus::Ok ||
            length != kOtaJournalEncodedBytes) {
            CryptoProvider::secureZero(images[index], sizeof(images[index]));
            lengths[index] = 0;
            present[index] = false;
            return false;
        }
        lengths[index] = length;
        present[index] = true;
        return true;
    }

    OtaJournalStorageStatus readJournalSlot(
        OtaJournalStorageSlot slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        const size_t index = static_cast<size_t>(slot);
        if (index > 1U || output == nullptr) {
            return OtaJournalStorageStatus::IoFailure;
        }
        if (!present[index]) return OtaJournalStorageStatus::NotFound;
        if (lengths[index] > capacity) {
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
        const size_t index = static_cast<size_t>(slot);
        if (index > 1U || input == nullptr ||
            length != kOtaJournalEncodedBytes) {
            return OtaJournalStorageStatus::IoFailure;
        }
        memcpy(images[index], input, length);
        lengths[index] = length;
        present[index] = true;
        return OtaJournalStorageStatus::Ok;
    }

    uint8_t images[2][kOtaJournalEncodedBytes];
    size_t lengths[2];
    bool present[2];
};

OtaJournalRecord maintenanceJournalFor(const Fixture &fixture) {
    OtaJournalRecord record = {};
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = fixture.input.predecessor_receipt.journal_generation;
    record.phase = OtaJournalPhase::RescueMaintenance;
    OtaJournalTransaction &transaction = record.transaction;
    transaction.kind =
        OtaTransactionKind::EnterParkedRescueForMaintenance;
    memcpy(transaction.transaction_digest,
           fixture.input.predecessor_receipt.transaction_digest,
           sizeof(transaction.transaction_digest));
    memcpy(transaction.board_id, fixture.input.board_id,
           sizeof(transaction.board_id));
    const MigrationRescueIdentity &primary = fixture.current.primary_image;
    const MigrationRescueIdentity &rescue = fixture.current.rescue;
    transaction.source_partition = fixture.input.target.partition;
    transaction.target_partition = fixture.input.source.partition;
    transaction.source_image_size = primary.image_length;
    transaction.target_image_size = rescue.image_length;
    transaction.source_software_version = primary.software_version;
    transaction.target_software_version = rescue.software_version;
    transaction.source_secure_version = primary.secure_version;
    transaction.source_minimum_secure_version =
        fixture.input.source_minimum_secure_version;
    transaction.target_secure_version = rescue.secure_version;
    memcpy(transaction.source_image_digest, primary.image_sha256,
           sizeof(transaction.source_image_digest));
    memcpy(transaction.target_image_digest, rescue.image_sha256,
           sizeof(transaction.target_image_digest));
    transaction.source_capability = capabilityFor(contractForImage(
        primary, OtaImageRole::CompatibilityOperational));
    transaction.target_capability = capabilityFor(fixture.input.source);
    transaction.persistent_state_generation =
        fixture.input.persistent_state_generation;
    transaction.persistent_state_installed_software_version =
        fixture.input.persistent_state_installed_software_version;
    memcpy(transaction.persistent_state_digest,
           fixture.input.persistent_state_digest,
           sizeof(transaction.persistent_state_digest));
    memcpy(transaction.target_persistent_state_digest,
           fixture.input.target_persistent_state_digest,
           sizeof(transaction.target_persistent_state_digest));
    transaction.predecessor_receipt.journal_generation =
        fixture.current.ota_journal.generation;
    transaction.predecessor_receipt.phase = OtaJournalPhase::RescueParked;
    transaction.predecessor_receipt.transaction_kind =
        OtaTransactionKind::RescueValidation;
    memcpy(transaction.predecessor_receipt.transaction_digest,
           fixture.current.ota_journal.transaction_digest,
           sizeof(transaction.predecessor_receipt.transaction_digest));
    return record;
}

OtaTerminalReceipt terminalReceiptFor(const OtaJournalRecord &record) {
    OtaTerminalReceipt receipt = {};
    const OtaJournalTransaction &transaction = record.transaction;
    receipt.journal_generation = record.generation;
    receipt.phase = record.phase;
    receipt.transaction_kind = transaction.kind;
    memcpy(receipt.transaction_digest, transaction.transaction_digest,
           sizeof(receipt.transaction_digest));
    memcpy(receipt.board_id, transaction.board_id,
           sizeof(receipt.board_id));
    receipt.running_partition = transaction.target_partition;
    receipt.boot_partition = transaction.target_partition;
    receipt.hardware_secure_floor_observed = true;
    receipt.hardware_secure_floor = transaction.source_secure_version;
    receipt.source.capability = transaction.source_capability;
    receipt.source.partition = transaction.source_partition;
    receipt.source.image_size = transaction.source_image_size;
    memcpy(receipt.source.image_digest, transaction.source_image_digest,
           sizeof(receipt.source.image_digest));
    receipt.source.software_version = transaction.source_software_version;
    receipt.source.secure_version = transaction.source_secure_version;
    receipt.source.state = OtaTerminalImageState::Valid;
    receipt.target.capability = transaction.target_capability;
    receipt.target.partition = transaction.target_partition;
    receipt.target.image_size = transaction.target_image_size;
    memcpy(receipt.target.image_digest, transaction.target_image_digest,
           sizeof(receipt.target.image_digest));
    receipt.target.software_version = transaction.target_software_version;
    receipt.target.secure_version = transaction.target_secure_version;
    receipt.target.state = OtaTerminalImageState::Valid;
    receipt.protected_state = OtaObservedProtectedRootState::Loaded;
    receipt.board_identity_provisioned = true;
    receipt.persistent_state_generation =
        transaction.persistent_state_generation;
    memcpy(receipt.persistent_state_digest,
           transaction.persistent_state_digest,
           sizeof(receipt.persistent_state_digest));
    receipt.persistent_installed_software_version =
        transaction.persistent_state_installed_software_version;
    receipt.persistent_minimum_secure_version =
        transaction.source_minimum_secure_version;
    return receipt;
}

MigrationAuthorityRecord maintenanceReceiptSuccessor(
    const Fixture &fixture
) {
    MigrationAuthorityRecord successor = fixture.next;
    ++successor.record_generation;
    successor.maintenance_ota = otaIdentity(
        fixture.input.predecessor_receipt.journal_generation,
        MigrationBoundOtaPhase::RescueMaintenanceConfirmed, 0xD1);
    return successor;
}

bool authorityMetadata(
    const MigrationAuthorityRecord &authority,
    MigrationAuthorityMetadata &metadata
) {
    metadata = {};
    uint8_t image[kMigrationAuthorityRecordBytes] = {};
    size_t length = 0;
    if (encodeMigrationAuthority(
            authority, image, sizeof(image), length) !=
            MigrationAuthorityStatus::Ok ||
        length != kMigrationAuthorityRecordBytes ||
        !hashBytes(image, length, metadata.image_sha256)) {
        return false;
    }
    metadata.slot = 1;
    metadata.record_generation = authority.record_generation;
    metadata.phase = authority.phase;
    CryptoProvider::secureZero(image, sizeof(image));
    return true;
}

bool stage(
    AtomicMigrationOperationalIntentStore &intent,
    IntentMemoryStore &store,
    Fixture &fixture,
    MigrationOperationalIntentStatus expected
) {
    std::vector<uint8_t> workspace(
        kMigrationOperationalIntentWorkspaceBytes, 0xA5);
    MigrationOperationalIntentStagePermit permit;
    const MigrationOperationalIntentStatus status = intent.stageVerifiedPlan(
        store, fixture.manifest, fixture.context, fixture.input,
        fixture.current, fixture.next, workspace.data(), workspace.size(),
        permit);
    CHECK_EQ(status, expected);
    CHECK_EQ(permit.valid(),
             expected == MigrationOperationalIntentStatus::Ok);
    CHECK(allZero(workspace.data(), workspace.size()));
    return true;
}

bool fakeAuthorityCommit(
    IntentMemoryStore &store,
    const MigrationAuthorityRecord &next,
    const MigrationAuthorityMetadata &metadata,
    size_t &commit_count
) {
    if (!store.mirrored()) return false;
    MigrationOperationalIntentRecord record = {};
        if (decodeMigrationOperationalIntent(
            store.images[0], store.lengths[0], record) !=
            MigrationOperationalIntentStatus::Ok ||
        record.first_arm_authority_generation != next.record_generation ||
        allZero(record.release_plan_sha256,
                sizeof(record.release_plan_sha256)) ||
        record.maintenance_intent_generation !=
            next.maintenance_intent.generation ||
        memcmp(record.maintenance_intent_digest,
               next.maintenance_intent.transaction_digest,
               sizeof(record.maintenance_intent_digest)) != 0 ||
        metadata.record_generation != next.record_generation) {
        CryptoProvider::secureZero(&record, sizeof(record));
        return false;
    }
    CryptoProvider::secureZero(&record, sizeof(record));
    AtomicMigrationOperationalIntentStore gate;
    MigrationOperationalIntentEvidence staged;
    if (gate.loadForAuthority(
            store, next.board_id, next.board_epoch, next, metadata,
            staged) != MigrationOperationalIntentStatus::Ok ||
        !staged.valid()) {
        return false;
    }
    ++commit_count;
    return true;
}

bool testSignedHappyPathAndTransactionDigest() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    IntentMemoryStore store;
    AtomicMigrationOperationalIntentStore intent;
    CHECK(stage(intent, store, fixture,
                MigrationOperationalIntentStatus::Ok));
    CHECK(store.mirrored());

    MigrationOperationalIntentRecord record = {};
    CHECK_EQ(decodeMigrationOperationalIntent(
                 store.images[0], store.lengths[0], record),
             MigrationOperationalIntentStatus::Ok);
    CHECK_EQ(record.generation, 1U);
    CHECK_EQ(record.first_arm_authority_generation,
             fixture.next.record_generation);
    CHECK(memcmp(record.target.ota_transaction_digest,
                 fixture.target.ota_transaction_digest,
                 sizeof(record.target.ota_transaction_digest)) == 0);
    uint8_t expected_key_digest[32] = {};
    CHECK(hashBytes(fixture.public_key, sizeof(fixture.public_key),
                    expected_key_digest));
    CHECK(memcmp(record.ota_public_key_sha256, expected_key_digest,
                 sizeof(expected_key_digest)) == 0);

    uint8_t calculated_digest[32] = {};
    CHECK_EQ(calculateOtaTransactionDigest(
                 fixture.input, calculated_digest),
             OtaTransactionContractStatus::Ok);
    CHECK(memcmp(calculated_digest, record.target.ota_transaction_digest,
                 sizeof(calculated_digest)) == 0);
    VerifiedOtaTransaction verified;
    CHECK_EQ(makeVerifiedSignedV2OtaTransaction(
                 fixture.manifest, fixture.input, verified),
             OtaTransactionContractStatus::Ok);
    MemoryJournal journal_blobs;
    const OtaJournalRecord maintenance = maintenanceJournalFor(fixture);
    CHECK_EQ(validateOtaJournalRecord(maintenance), OtaJournalStatus::Ok);
    CHECK(journal_blobs.put(OtaJournalStorageSlot::A, maintenance));
    CHECK(journal_blobs.put(OtaJournalStorageSlot::B, maintenance));
    AtomicOtaJournalStore journal_store;
    OtaJournalRecord journal = {};
    CHECK_EQ(journal_store.load(journal_blobs, journal), OtaJournalStatus::Ok);
    const OtaTerminalReceipt receipt = terminalReceiptFor(journal);
    OtaDurableAuthorityAcceptance acceptance;
    OtaDurableAuthorityAcceptance::sealForTesting(
        acceptance, OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
        1, receipt);
    OtaTargetWriteIntentPermit write_permit;
    CHECK_EQ(journal_store.beginTransactionAfterRescueMaintenance(
                 journal_blobs, journal, receipt, acceptance, verified,
                 write_permit),
             OtaJournalStatus::Ok);
    // The durable begin step must publish the write-ahead TargetWriteIntent
    // phase together with exactly one volatile target-write capability.
    CHECK_EQ(journal.phase, OtaJournalPhase::TargetWriteIntent);
    CHECK(write_permit.valid());
    CHECK(memcmp(calculated_digest, journal.transaction.transaction_digest,
                 sizeof(calculated_digest)) == 0);
    // This fixture never writes the target image, so the one-shot capability
    // is surrendered instead of being left outstanding.
    CHECK_EQ(journal_store.revokeTargetWriteIntentPermit(write_permit),
             OtaJournalStatus::Ok);
    CHECK(!write_permit.valid());

    OtaTransactionContractInput drift = fixture.input;
    drift.persistent_state_digest[0] ^= 1U;
    drift.target_persistent_state_digest[0] ^= 1U;
    uint8_t drift_digest[32] = {};
    CHECK_EQ(calculateOtaTransactionDigest(drift, drift_digest),
             OtaTransactionContractStatus::Ok);
    CHECK(memcmp(drift_digest, calculated_digest,
                 sizeof(drift_digest)) != 0);

    MigrationAuthorityMetadata metadata = {};
    CHECK(authorityMetadata(fixture.next, metadata));
    size_t commits = 0;
    CHECK(fakeAuthorityCommit(store, fixture.next, metadata, commits));
    CHECK_EQ(commits, 1U);

    AtomicMigrationOperationalIntentStore reboot;
    MigrationOperationalIntentEvidence evidence;
    CHECK_EQ(reboot.loadForAuthority(
                 store, fixture.next.board_id, fixture.next.board_epoch,
                 fixture.next, metadata, evidence),
             MigrationOperationalIntentStatus::Ok);
    CHECK(evidence.valid());
    CryptoProvider::secureZero(&record, sizeof(record));
    CryptoProvider::secureZero(expected_key_digest,
                               sizeof(expected_key_digest));
    CryptoProvider::secureZero(calculated_digest, sizeof(calculated_digest));
    CryptoProvider::secureZero(drift_digest, sizeof(drift_digest));
    return true;
}

bool testSignatureBoardRolePartitionAndKindRejections() {
    for (uint8_t mutation = 0; mutation < 6U; ++mutation) {
        Fixture fixture;
        CHECK(makeFixture(fixture));
        if (mutation == 0) {
            fixture.context.base.ota_public_key[10] ^= 1U;
        } else if (mutation == 1) {
            fixture.context.base.board_id.bytes[0] ^= 1U;
        } else if (mutation == 2) {
            fixture.manifest.image_role = OtaImageRole::V5RescueMigrator;
            fixture.manifest.writer_schema = kPersistentSchemaVersionV4;
            fixture.manifest.readable_schema_mask =
                otaReadableSchemaBit(kPersistentSchemaVersionV3) |
                otaReadableSchemaBit(kPersistentSchemaVersionV4) |
                otaReadableSchemaBit(kOtaV5StateSchemaVersion);
            fixture.context.allowed_image_role_mask |=
                otaImageRoleMask(OtaImageRole::V5RescueMigrator);
            CHECK(signManifest(fixture.manifest, fixture.private_key));
            CHECK_EQ(makeOtaImageContract(
                         fixture.manifest, fixture.input.target),
                     OtaTransactionContractStatus::Ok);
        } else if (mutation == 3) {
            fixture.manifest.target_partition = OtaPartition::Ota1;
            fixture.manifest.target_partition_address = kCanonicalOta1Address;
            fixture.context.base.inactive_partition = OtaPartition::Ota1;
            fixture.context.inactive_partition_address = kCanonicalOta1Address;
            CHECK(signManifest(fixture.manifest, fixture.private_key));
            CHECK_EQ(makeOtaImageContract(
                         fixture.manifest, fixture.input.target),
                     OtaTransactionContractStatus::Ok);
        } else if (mutation == 4) {
            fixture.input.kind = OtaTransactionKind::OperationalUpdate;
        } else {
            fixture.next.maintenance_intent.transaction_digest[0] ^= 1U;
        }
        IntentMemoryStore store;
        AtomicMigrationOperationalIntentStore intent;
        const MigrationOperationalIntentStatus expected = mutation == 5
            ? MigrationOperationalIntentStatus::AuthorityMismatch
            : MigrationOperationalIntentStatus::InvalidField;
        CHECK(stage(intent, store, fixture, expected));
        CHECK_EQ(store.write_calls, 0U);
    }
    return true;
}

bool testEntrySnapshotsResistPostVerificationMutation() {
    Fixture fixture;
    CHECK(makeFixture(fixture));

    IntentMemoryStore baseline_store;
    AtomicMigrationOperationalIntentStore baseline;
    CHECK(stage(baseline, baseline_store, fixture,
                MigrationOperationalIntentStatus::Ok));
    CHECK(baseline_store.mirrored());

    IntentMemoryStore snapshot_store;
    AtomicMigrationOperationalIntentStore snapshot_writer;
    SnapshotMutationContext mutation = {&fixture, 0};
    snapshot_writer.setPostSnapshotMutationHookForTesting(
        mutateStageInputsAfterSnapshot, &mutation);
    std::vector<uint8_t> workspace(
        kMigrationOperationalIntentWorkspaceBytes, 0xA5);
    MigrationOperationalIntentStagePermit snapshot_permit;
    CHECK_EQ(snapshot_writer.stageVerifiedPlan(
                 snapshot_store, fixture.manifest, fixture.context,
                 fixture.input, fixture.current, fixture.next,
                 workspace.data(), workspace.size(), snapshot_permit),
             MigrationOperationalIntentStatus::Ok);
    CHECK(snapshot_permit.valid());
    CHECK_EQ(mutation.calls, 1U);
    CHECK(snapshot_store.mirrored());
    CHECK(memcmp(snapshot_store.images[0], baseline_store.images[0],
                 kMigrationOperationalIntentEncodedBytes) == 0);
    CHECK(allZero(workspace.data(), workspace.size()));

    // The hook changed every caller-owned input family after the entry copy.
    // A second call sees those mutations and therefore fails; the successful
    // first call can only have consumed its local snapshots.
    CHECK_EQ(snapshot_writer.stageVerifiedPlan(
                 snapshot_store, fixture.manifest, fixture.context,
                 fixture.input, fixture.current, fixture.next,
                 workspace.data(), workspace.size(), snapshot_permit),
             MigrationOperationalIntentStatus::InvalidArgument);
    CHECK(!snapshot_permit.valid());
    CHECK_EQ(mutation.calls, 1U);
    CHECK(allZero(workspace.data(), workspace.size()));
    return true;
}

bool testCodecReservedTamperAndZeroization() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    IntentMemoryStore store;
    AtomicMigrationOperationalIntentStore intent;
    CHECK(stage(intent, store, fixture,
                MigrationOperationalIntentStatus::Ok));
    MigrationOperationalIntentRecord record = {};
    CHECK_EQ(decodeMigrationOperationalIntent(
                 store.images[0], store.lengths[0], record),
             MigrationOperationalIntentStatus::Ok);
    uint8_t encoded[kMigrationOperationalIntentEncodedBytes] = {};
    CHECK_EQ(encodeMigrationOperationalIntent(record, encoded),
             MigrationOperationalIntentStatus::Ok);
    CHECK(memcmp(encoded, store.images[0], sizeof(encoded)) == 0);

    MigrationOperationalIntentRecord decoded = {};
    uint8_t changed[kMigrationOperationalIntentEncodedBytes] = {};
    memcpy(changed, encoded, sizeof(changed));
    changed[kIntentReservedOffset] = 1;
    CHECK_EQ(decodeMigrationOperationalIntent(
                 changed, sizeof(changed), decoded),
             MigrationOperationalIntentStatus::InvalidField);
    CHECK(allZero(reinterpret_cast<const uint8_t *>(&decoded),
                  sizeof(decoded)));

    memcpy(changed, encoded, sizeof(changed));
    changed[16] ^= 1U;
    CHECK_EQ(decodeMigrationOperationalIntent(
                 changed, sizeof(changed), decoded),
             MigrationOperationalIntentStatus::CrcMismatch);
    refreshIntentCrc(changed);
    CHECK_EQ(decodeMigrationOperationalIntent(
                 changed, sizeof(changed), decoded),
             MigrationOperationalIntentStatus::DigestMismatch);

    memcpy(changed, encoded, sizeof(changed));
    changed[kIntentDigestOffset] ^= 1U;
    refreshIntentCrc(changed);
    CHECK_EQ(decodeMigrationOperationalIntent(
                 changed, sizeof(changed), decoded),
             MigrationOperationalIntentStatus::DigestMismatch);
    memcpy(changed, encoded, sizeof(changed));
    changed[0] ^= 1U;
    CHECK_EQ(decodeMigrationOperationalIntent(
                 changed, sizeof(changed), decoded),
             MigrationOperationalIntentStatus::BadMagic);
    memcpy(changed, encoded, sizeof(changed));
    writeBe16(changed + 4, kMigrationOperationalIntentSchemaVersion + 1U);
    CHECK_EQ(decodeMigrationOperationalIntent(
                 changed, sizeof(changed), decoded),
             MigrationOperationalIntentStatus::UnsupportedSchema);
    CHECK_EQ(decodeMigrationOperationalIntent(
                 encoded, sizeof(encoded) - 1U, decoded),
             MigrationOperationalIntentStatus::LengthMismatch);

    MigrationOperationalIntentRecord invalid = record;
    invalid.generation = 0;
    memset(changed, 0xA5, sizeof(changed));
    CHECK_EQ(encodeMigrationOperationalIntent(invalid, changed),
             MigrationOperationalIntentStatus::InvalidField);
    CHECK(allZero(changed, sizeof(changed)));
    return true;
}

bool testEmptyMixedCorruptDivergentAndGap() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    MigrationAuthorityMetadata metadata = {};
    CHECK(authorityMetadata(fixture.next, metadata));

    {
        IntentMemoryStore empty;
        AtomicMigrationOperationalIntentStore reader;
        MigrationOperationalIntentEvidence evidence;
        CHECK_EQ(reader.loadForAuthority(
                     empty, fixture.next.board_id, fixture.next.board_epoch,
                     fixture.next, metadata, evidence),
                 MigrationOperationalIntentStatus::Empty);
        CHECK(!reader.quarantined());
        CHECK(!evidence.valid());
    }

    IntentMemoryStore canonical;
    AtomicMigrationOperationalIntentStore writer;
    CHECK(stage(writer, canonical, fixture,
                MigrationOperationalIntentStatus::Ok));
    MigrationOperationalIntentRecord record = {};
    CHECK_EQ(decodeMigrationOperationalIntent(
                 canonical.images[0], canonical.lengths[0], record),
             MigrationOperationalIntentStatus::Ok);

    {
        IntentMemoryStore mixed = canonical;
        mixed.lengths[1] = 0;
        AtomicMigrationOperationalIntentStore reader;
        MigrationOperationalIntentEvidence evidence;
        CHECK_EQ(reader.loadForAuthority(
                     mixed, fixture.next.board_id, fixture.next.board_epoch,
                     fixture.next, metadata, evidence),
                 MigrationOperationalIntentStatus::DivergentSlots);
        CHECK(reader.quarantined());
    }
    {
        IntentMemoryStore corrupt = canonical;
        corrupt.images[1][20] ^= 1U;
        AtomicMigrationOperationalIntentStore reader;
        MigrationOperationalIntentEvidence evidence;
        CHECK_EQ(reader.loadForAuthority(
                     corrupt, fixture.next.board_id, fixture.next.board_epoch,
                     fixture.next, metadata, evidence),
                 MigrationOperationalIntentStatus::DivergentSlots);
        CHECK(reader.quarantined());
    }
    {
        IntentMemoryStore repair = canonical;
        repair.lengths[1] = 0;
        AtomicMigrationOperationalIntentStore repairer;
        CHECK(stage(repairer, repair, fixture,
                    MigrationOperationalIntentStatus::Ok));
        CHECK(repair.mirrored());
    }
    {
        IntentMemoryStore corrupt;
        memcpy(corrupt.images[0], canonical.images[0],
               kMigrationOperationalIntentEncodedBytes);
        corrupt.lengths[0] = kMigrationOperationalIntentEncodedBytes;
        corrupt.images[0][20] ^= 1U;
        AtomicMigrationOperationalIntentStore rejecter;
        CHECK(stage(rejecter, corrupt, fixture,
                    MigrationOperationalIntentStatus::CrcMismatch));
        CHECK(rejecter.quarantined());
        CHECK_EQ(corrupt.write_calls, 0U);
    }
    {
        IntentMemoryStore divergent;
        MigrationOperationalIntentRecord other = record;
        other.ota_public_key_sha256[0] ^= 1U;
        CHECK(divergent.put(0, record));
        CHECK(divergent.put(1, other));
        AtomicMigrationOperationalIntentStore rejecter;
        CHECK(stage(rejecter, divergent, fixture,
                    MigrationOperationalIntentStatus::DivergentSlots));
        CHECK(rejecter.quarantined());
    }
    {
        IntentMemoryStore gap;
        MigrationOperationalIntentRecord old = record;
        MigrationOperationalIntentRecord future = record;
        old.generation = 1;
        future.generation = 3;
        CHECK(gap.put(0, old));
        CHECK(gap.put(1, future));
        AtomicMigrationOperationalIntentStore rejecter;
        CHECK(stage(rejecter, gap, fixture,
                    MigrationOperationalIntentStatus::GenerationGap));
        CHECK(rejecter.quarantined());
    }
    {
        IntentMemoryStore exhausted;
        MigrationOperationalIntentRecord last = record;
        last.generation = UINT64_MAX - 1U;
        ++last.target.software_version;
        CHECK_EQ(calculateMigrationOperationalTargetAuthorization(
                     last.target, last.maintenance_intent_digest),
                 MigrationAuthorityStatus::Ok);
        CHECK(exhausted.put(0, last));
        AtomicMigrationOperationalIntentStore rejecter;
        CHECK(stage(rejecter, exhausted, fixture,
                    MigrationOperationalIntentStatus::GenerationExhausted));
        CHECK(!rejecter.quarantined());
    }
    return true;
}

bool testCrossBoardAndStaleAuthority() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    IntentMemoryStore store;
    AtomicMigrationOperationalIntentStore writer;
    CHECK(stage(writer, store, fixture,
                MigrationOperationalIntentStatus::Ok));
    MigrationAuthorityMetadata metadata = {};
    CHECK(authorityMetadata(fixture.next, metadata));

    uint8_t wrong_board[16] = {};
    memcpy(wrong_board, fixture.next.board_id, sizeof(wrong_board));
    wrong_board[0] ^= 1U;
    AtomicMigrationOperationalIntentStore cross_board;
    MigrationOperationalIntentEvidence evidence;
    CHECK_EQ(cross_board.loadForAuthority(
                 store, wrong_board, fixture.next.board_epoch,
                 fixture.next, metadata, evidence),
             MigrationOperationalIntentStatus::AuthorityMismatch);
    CHECK(cross_board.quarantined());

    MigrationOperationalIntentRecord stale = {};
    CHECK_EQ(decodeMigrationOperationalIntent(
                 store.images[0], store.lengths[0], stale),
             MigrationOperationalIntentStatus::Ok);
    stale.first_arm_authority_generation =
        fixture.next.record_generation + 1U;
    IntentMemoryStore stale_store;
    CHECK(stale_store.put(0, stale));
    CHECK(stale_store.put(1, stale));
    AtomicMigrationOperationalIntentStore stale_reader;
    CHECK_EQ(stale_reader.loadForAuthority(
                 stale_store, fixture.next.board_id,
                 fixture.next.board_epoch, fixture.next,
                 metadata, evidence),
             MigrationOperationalIntentStatus::AuthorityMismatch);
    CHECK(stale_reader.quarantined());

    MigrationAuthorityMetadata wrong_digest = metadata;
    wrong_digest.image_sha256[0] ^= 1U;
    AtomicMigrationOperationalIntentStore digest_reader;
    CHECK_EQ(digest_reader.loadForAuthority(
                 store, fixture.next.board_id, fixture.next.board_epoch,
                 fixture.next, wrong_digest, evidence),
             MigrationOperationalIntentStatus::AuthorityMismatch);
    CHECK(digest_reader.quarantined());

    MigrationOperationalIntentRecord alien = {};
    CHECK_EQ(decodeMigrationOperationalIntent(
                 store.images[0], store.lengths[0], alien),
             MigrationOperationalIntentStatus::Ok);
    alien.board_id[0] ^= 1U;
    IntentMemoryStore alien_store;
    CHECK(alien_store.put(0, alien));
    AtomicMigrationOperationalIntentStore stage_reader;
    CHECK(stage(stage_reader, alien_store, fixture,
                MigrationOperationalIntentStatus::Quarantined));
    CHECK(stage_reader.quarantined());
    return true;
}

bool testFirstArmOnlyAndOldRootPowerCut() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    IntentMemoryStore store;
    AtomicMigrationOperationalIntentStore writer;
    CHECK(stage(writer, store, fixture,
                MigrationOperationalIntentStatus::Ok));
    CHECK(store.mirrored());

    // Power loss after intent mirroring but before the authority commit leaves
    // the old RescueVerified root authoritative.  It cannot mint evidence for
    // the staged future plan and is not itself treated as media corruption.
    MigrationAuthorityMetadata old_metadata = {};
    CHECK(authorityMetadata(fixture.current, old_metadata));
    AtomicMigrationOperationalIntentStore old_root_boot;
    MigrationOperationalIntentEvidence evidence;
    CHECK_EQ(old_root_boot.loadForAuthority(
                 store, fixture.current.board_id,
                 fixture.current.board_epoch, fixture.current,
                 old_metadata, evidence),
             MigrationOperationalIntentStatus::InvalidArgument);
    CHECK(!evidence.valid());
    CHECK(!old_root_boot.quarantined());

    // Authority allows CUTOVER_ARMED self-transitions for receipt progress,
    // but the release intent itself is immutable after the first arm.
    MigrationAuthorityRecord armed_current = fixture.next;
    MigrationAuthorityRecord armed_next = armed_current;
    ++armed_next.record_generation;
    CHECK_EQ(validateMigrationTransition(armed_current, armed_next),
             MigrationAuthorityStatus::Ok);
    IntentMemoryStore replacement_store;
    AtomicMigrationOperationalIntentStore replacement;
    MigrationOperationalIntentStagePermit replacement_permit;
    std::vector<uint8_t> workspace(
        kMigrationOperationalIntentWorkspaceBytes, 0xA5);
    CHECK_EQ(replacement.stageVerifiedPlan(
                 replacement_store, fixture.manifest, fixture.context,
                 fixture.input, armed_current, armed_next,
                 workspace.data(), workspace.size(), replacement_permit),
             MigrationOperationalIntentStatus::InvalidArgument);
    CHECK_EQ(replacement_store.write_calls, 0U);
    CHECK(allZero(workspace.data(), workspace.size()));
    return true;
}

bool testReceiptSuccessorAndStablePlanMutations() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    IntentMemoryStore store;
    AtomicMigrationOperationalIntentStore writer;
    CHECK(stage(writer, store, fixture,
                MigrationOperationalIntentStatus::Ok));

    const MigrationAuthorityRecord successor =
        maintenanceReceiptSuccessor(fixture);
    CHECK_EQ(validateMigrationTransition(fixture.next, successor),
             MigrationAuthorityStatus::Ok);
    MigrationAuthorityMetadata successor_metadata = {};
    CHECK(authorityMetadata(successor, successor_metadata));
    AtomicMigrationOperationalIntentStore successor_boot;
    MigrationOperationalIntentEvidence evidence;
    CHECK_EQ(successor_boot.loadForAuthority(
                 store, successor.board_id, successor.board_epoch,
                 successor, successor_metadata, evidence),
             MigrationOperationalIntentStatus::Ok);
    CHECK(evidence.valid());

    // Each category below is part of the canonical release-plan projection.
    // Receipt identities are intentionally absent: they are the only fields
    // allowed to advance while this same staged plan remains authoritative.
    for (uint8_t mutation = 0; mutation < 9U; ++mutation) {
        MigrationAuthorityRecord changed = successor;
        if (mutation == 0) {
            changed.board_id[0] ^= 1U;
        } else if (mutation == 1) {
            ++changed.board_epoch;
            ++changed.source.board_epoch;
        } else if (mutation == 2) {
            changed.activation_id.bytes[0] ^= 1U;
            changed.capsule.activation_id.bytes[0] ^= 1U;
        } else if (mutation == 3) {
            changed.capsule.image_sha256[0] ^= 1U;
        } else if (mutation == 4) {
            changed.source.image_sha256[0] ^= 1U;
        } else if (mutation == 5) {
            changed.rescue.image_sha256[0] ^= 1U;
        } else if (mutation == 6) {
            changed.primary_image.image_sha256[0] ^= 1U;
        } else if (mutation == 7) {
            ++changed.rescue.secure_version;
            ++changed.primary_image.secure_version;
            ++changed.secure_floor.source_image_secure_version;
            ++changed.secure_floor.observed_hardware_secure_floor;
        } else {
            changed.maintenance_intent.transaction_digest[0] ^= 1U;
        }
        MigrationAuthorityMetadata changed_metadata = {};
        CHECK(authorityMetadata(changed, changed_metadata));
        AtomicMigrationOperationalIntentStore rejecter;
        MigrationOperationalIntentEvidence rejected;
        CHECK_EQ(rejecter.loadForAuthority(
                     store, changed.board_id, changed.board_epoch,
                     changed, changed_metadata, rejected),
                 MigrationOperationalIntentStatus::AuthorityMismatch);
        CHECK(rejecter.quarantined());
        CHECK(!rejected.valid());
    }
    return true;
}

bool testAllWriteAndReadbackCuts() {
    enum class Fault : uint8_t {
        RejectWriteA,
        CommitFailA,
        FailReadbackA,
        CorruptReadbackA,
        RejectWriteB,
        CommitFailB,
        FailReadbackB,
        CorruptReadbackB,
        FailFinalReadA,
        CorruptFinalReadA,
        FailFinalReadB,
        CorruptFinalReadB,
    };
    const Fault faults[] = {
        Fault::RejectWriteA, Fault::CommitFailA,
        Fault::FailReadbackA, Fault::CorruptReadbackA,
        Fault::RejectWriteB, Fault::CommitFailB,
        Fault::FailReadbackB, Fault::CorruptReadbackB,
        Fault::FailFinalReadA, Fault::CorruptFinalReadA,
        Fault::FailFinalReadB, Fault::CorruptFinalReadB,
    };
    for (Fault fault : faults) {
        Fixture fixture;
        CHECK(makeFixture(fixture));
        IntentMemoryStore store;
        switch (fault) {
            case Fault::RejectWriteA: store.fail_write_call = 1; break;
            case Fault::CommitFailA:
                store.commit_then_fail_write_call = 1; break;
            case Fault::FailReadbackA: store.fail_read_call = 3; break;
            case Fault::CorruptReadbackA:
                store.corrupt_read_call = 3; break;
            case Fault::RejectWriteB: store.fail_write_call = 2; break;
            case Fault::CommitFailB:
                store.commit_then_fail_write_call = 2; break;
            case Fault::FailReadbackB: store.fail_read_call = 4; break;
            case Fault::CorruptReadbackB:
                store.corrupt_read_call = 4; break;
            case Fault::FailFinalReadA: store.fail_read_call = 5; break;
            case Fault::CorruptFinalReadA:
                store.corrupt_read_call = 5; break;
            case Fault::FailFinalReadB: store.fail_read_call = 6; break;
            case Fault::CorruptFinalReadB:
                store.corrupt_read_call = 6; break;
        }
        const bool write_failure =
            fault == Fault::RejectWriteA || fault == Fault::CommitFailA ||
            fault == Fault::RejectWriteB || fault == Fault::CommitFailB;
        AtomicMigrationOperationalIntentStore interrupted;
        CHECK(stage(interrupted, store, fixture,
                    write_failure
                        ? MigrationOperationalIntentStatus::IoFailure
                        : MigrationOperationalIntentStatus::ReadbackFailure));
        size_t commits = 0;
        CHECK_EQ(commits, 0U);

        store.resetFaults();
        AtomicMigrationOperationalIntentStore reboot;
        CHECK(stage(reboot, store, fixture,
                    MigrationOperationalIntentStatus::Ok));
        CHECK(store.mirrored());
        MigrationAuthorityMetadata metadata = {};
        CHECK(authorityMetadata(fixture.next, metadata));
        CHECK(fakeAuthorityCommit(store, fixture.next, metadata, commits));
        CHECK_EQ(commits, 1U);
    }
    return true;
}

bool testScratchPlacementCapacityAlignmentAndZeroization() {
    constexpr size_t kSnapshotAlignmentProbe = alignof(uint64_t);
    for (size_t alignment_offset = 0;
         alignment_offset < kSnapshotAlignmentProbe;
         ++alignment_offset) {
        Fixture unaligned_fixture;
        CHECK(makeFixture(unaligned_fixture));
        IntentMemoryStore unaligned_store;
        AtomicMigrationOperationalIntentStore unaligned_intent;
        MigrationOperationalIntentStagePermit unaligned_permit;
        std::vector<uint8_t> guarded_workspace(
            kMigrationOperationalIntentWorkspaceBytes +
                3U * kSnapshotAlignmentProbe,
            0xA5);
        const uintptr_t raw_address = reinterpret_cast<uintptr_t>(
            guarded_workspace.data());
        const size_t base_alignment_adjustment =
            (kSnapshotAlignmentProbe -
             raw_address % kSnapshotAlignmentProbe) %
            kSnapshotAlignmentProbe;
        const size_t workspace_offset = kSnapshotAlignmentProbe +
            base_alignment_adjustment + alignment_offset;
        uint8_t *const unaligned_workspace =
            guarded_workspace.data() + workspace_offset;
        CHECK_EQ(reinterpret_cast<uintptr_t>(unaligned_workspace) %
                     kSnapshotAlignmentProbe,
                 alignment_offset);
        CHECK_EQ(unaligned_intent.stageVerifiedPlan(
                     unaligned_store, unaligned_fixture.manifest,
                     unaligned_fixture.context, unaligned_fixture.input,
                     unaligned_fixture.current, unaligned_fixture.next,
                     unaligned_workspace,
                     kMigrationOperationalIntentWorkspaceBytes,
                     unaligned_permit),
                 MigrationOperationalIntentStatus::Ok);
        CHECK(unaligned_permit.valid());
        CHECK(unaligned_store.mirrored());
        for (size_t index = 0; index < workspace_offset; ++index) {
            CHECK_EQ(guarded_workspace[index], 0xA5U);
        }
        CHECK(allZero(unaligned_workspace,
                      kMigrationOperationalIntentWorkspaceBytes));
        for (size_t index = workspace_offset +
                 kMigrationOperationalIntentWorkspaceBytes;
             index < guarded_workspace.size(); ++index) {
            CHECK_EQ(guarded_workspace[index], 0xA5U);
        }
    }

    {
        Fixture oversized_fixture;
        CHECK(makeFixture(oversized_fixture));
        IntentMemoryStore oversized_store;
        AtomicMigrationOperationalIntentStore oversized_intent;
        MigrationOperationalIntentStagePermit oversized_permit;
        constexpr size_t kExtraCapacity = 64;
        std::vector<uint8_t> oversized_workspace(
            kMigrationOperationalIntentWorkspaceBytes + kExtraCapacity,
            0xA5);
        CHECK_EQ(oversized_intent.stageVerifiedPlan(
                     oversized_store, oversized_fixture.manifest,
                     oversized_fixture.context, oversized_fixture.input,
                     oversized_fixture.current, oversized_fixture.next,
                     oversized_workspace.data(),
                     oversized_workspace.size(), oversized_permit),
                 MigrationOperationalIntentStatus::Ok);
        CHECK(oversized_permit.valid());
        CHECK(allZero(oversized_workspace.data(),
                      kMigrationOperationalIntentWorkspaceBytes));
        for (size_t index = kMigrationOperationalIntentWorkspaceBytes;
             index < oversized_workspace.size(); ++index) {
            CHECK_EQ(oversized_workspace[index], 0xA5U);
        }
    }

    {
        Fixture alias_fixture;
        CHECK(makeFixture(alias_fixture));
        IntentMemoryStore alias_store;
        AtomicMigrationOperationalIntentStore alias_intent;
        MigrationOperationalIntentStagePermit alias_permit;
        std::vector<uint8_t> aliased_workspace(
            kMigrationOperationalIntentWorkspaceBytes, 0xA5);
        constexpr size_t kAliasTailWindow =
            sizeof(MigrationAuthorityRecord) +
            alignof(MigrationAuthorityRecord) - 1U;
        void *candidate = aliased_workspace.data() +
            aliased_workspace.size() - kAliasTailWindow;
        size_t available = kAliasTailWindow;
        void *const storage = std::align(
            alignof(MigrationAuthorityRecord),
            sizeof(MigrationAuthorityRecord), candidate, available);
        CHECK(storage != nullptr);
        MigrationAuthorityRecord *const aliased_next =
            ::new (storage) MigrationAuthorityRecord(alias_fixture.next);
        CHECK_EQ(alias_intent.stageVerifiedPlan(
                     alias_store, alias_fixture.manifest,
                     alias_fixture.context, alias_fixture.input,
                     alias_fixture.current, *aliased_next,
                     aliased_workspace.data(), aliased_workspace.size(),
                     alias_permit),
                 MigrationOperationalIntentStatus::InvalidArgument);
        CHECK_EQ(alias_store.write_calls, 0U);
        CHECK(memcmp(aliased_next, &alias_fixture.next,
                     sizeof(*aliased_next)) == 0);
        aliased_next->~MigrationAuthorityRecord();
    }

    Fixture fixture;
    CHECK(makeFixture(fixture));
    IntentMemoryStore store;
    AtomicMigrationOperationalIntentStore intent;
    MigrationOperationalIntentStagePermit permit;
    std::vector<uint8_t> workspace(
        kMigrationOperationalIntentWorkspaceBytes - 1U, 0xA5);
    CHECK_EQ(intent.stageVerifiedPlan(
                 store, fixture.manifest, fixture.context, fixture.input,
                 fixture.current, fixture.next, workspace.data(),
                 workspace.size(), permit),
             MigrationOperationalIntentStatus::ResourceLimit);
    CHECK(allZero(workspace.data(), workspace.size()));

    uint8_t digest[32];
    memset(digest, 0xA5, sizeof(digest));
    OtaTransactionContractInput invalid = fixture.input;
    invalid.flags = 1;
    CHECK_EQ(calculateOtaTransactionDigest(invalid, digest),
             OtaTransactionContractStatus::InvalidArgument);
    CHECK(allZero(digest, sizeof(digest)));
    return true;
}

} // namespace

int main() {
    struct Test {
        const char *name;
        bool (*run)();
    } tests[] = {
        {"signed V5 happy path and exact transaction digest",
         testSignedHappyPathAndTransactionDigest},
        {"signature board role partition and kind rejection",
         testSignatureBoardRolePartitionAndKindRejections},
        {"entry snapshots resist post-verification mutation",
         testEntrySnapshotsResistPostVerificationMutation},
        {"codec reserved tamper and zeroization",
         testCodecReservedTamperAndZeroization},
        {"empty mixed corrupt divergent and generation gap",
         testEmptyMixedCorruptDivergentAndGap},
        {"cross-board and stale authority rejection",
         testCrossBoardAndStaleAuthority},
        {"first arm only and old-root power-cut boot",
         testFirstArmOnlyAndOldRootPowerCut},
        {"receipt successor and stable plan mutation binding",
         testReceiptSuccessorAndStablePlanMutations},
        {"all A/B write and readback cuts", testAllWriteAndReadbackCuts},
        {"scratch placement capacity alignment and zeroization",
         testScratchPlacementCapacityAlignmentAndZeroization},
    };
    size_t passed = 0;
    for (const Test &test : tests) {
        if (!test.run()) {
            fprintf(stderr, "FAIL: %s\n", test.name);
            return 1;
        }
        ++passed;
    }
    printf("migration operational intent: PASS (%zu tests, 12 cut cases)\n",
           passed);
    return 0;
}
