#include "rangelink_production/legacy_ota_bridge.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/private_working_frame.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kReceiptDomain[] =
    "RangeLink-v2/legacy-compatibility-ota-bridge-v1";
constexpr size_t kCanonicalIdentityBytes = 368;
constexpr size_t kStoredIdentityBytes = kCanonicalIdentityBytes + 32U;
constexpr size_t kStageHeaderBytes = 24;
constexpr size_t kStageIdentityOffset = kStageHeaderBytes;
constexpr size_t kStageAuthorityOffset =
    kStageIdentityOffset + kStoredIdentityBytes;
constexpr size_t kStageAuthorityDigestOffset =
    kStageAuthorityOffset + kMigrationAuthorityRecordBytes;
constexpr size_t kStageCrcOffset = kLegacyOtaBridgeStoreRecordBytes - 4U;
constexpr uint8_t kStageMagic[4] = {'R', 'L', 'B', 'S'};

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

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    return CryptoProvider::constantTimeEqual(left, right, length);
}

bool imageContractEqual(
    const OtaImageContract &left,
    const OtaImageContract &right
) {
    return memcmp(left.product_id, right.product_id,
                  sizeof(left.product_id)) == 0 &&
        left.role == right.role && left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        otaPartitionIdentityEqual(left.partition, right.partition) &&
        left.image_size == right.image_size &&
        left.verified_image_length == right.verified_image_length &&
        left.software_version == right.software_version &&
        left.secure_version == right.secure_version &&
        bytesEqual(left.image_digest, right.image_digest,
                   sizeof(left.image_digest));
}

bool identityEqual(
    const LegacyOtaBridgeIdentity &left,
    const LegacyOtaBridgeIdentity &right
) {
    return left.schema_version == right.schema_version &&
        left.receipt_generation == right.receipt_generation &&
        left.board_epoch == right.board_epoch &&
        bytesEqual(left.board_id, right.board_id, sizeof(left.board_id)) &&
        imageContractEqual(left.source_image, right.source_image) &&
        imageContractEqual(left.target_image, right.target_image) &&
        left.source_state_generation == right.source_state_generation &&
        bytesEqual(left.source_state_digest, right.source_state_digest,
                   sizeof(left.source_state_digest)) &&
        left.target_state_generation == right.target_state_generation &&
        bytesEqual(left.target_state_digest, right.target_state_digest,
                   sizeof(left.target_state_digest)) &&
        left.rollback_state_generation == right.rollback_state_generation &&
        bytesEqual(left.rollback_state_digest, right.rollback_state_digest,
                   sizeof(left.rollback_state_digest)) &&
        left.source_minimum_secure_version ==
            right.source_minimum_secure_version &&
        left.observed_hardware_secure_floor ==
            right.observed_hardware_secure_floor &&
        bytesEqual(left.receipt_digest, right.receipt_digest,
                   sizeof(left.receipt_digest));
}

bool pendingFieldsEmpty(const OtaObservedProtectedState &state) {
    return !state.ota_pending_confirmation &&
        state.ota_pending_partition == OtaImageSlot::Ota0 &&
        state.ota_pending_software_version == 0 &&
        state.ota_pending_secure_version == 0 &&
        !bytesNonzero(state.ota_pending_image_digest,
                      sizeof(state.ota_pending_image_digest));
}

bool canonicalPair(const OtaBootObservation &observation) {
    OtaPartitionIdentity ota0 = {};
    OtaPartitionIdentity ota1 = {};
    return canonicalOtaPartitionIdentity(OtaImageSlot::Ota0, ota0) &&
        canonicalOtaPartitionIdentity(OtaImageSlot::Ota1, ota1) &&
        otaPartitionIdentityEqual(observation.canonical_ota0, ota0) &&
        otaPartitionIdentityEqual(observation.canonical_ota1, ota1);
}

OtaImageContract contractFromObserved(const OtaObservedImage &observed) {
    OtaImageContract contract = {};
    memcpy(contract.product_id, observed.capability.product_id,
           sizeof(contract.product_id));
    contract.role = observed.capability.role;
    contract.reader_abi = observed.capability.reader_abi;
    contract.writer_schema = observed.capability.writer_schema;
    contract.readable_schema_mask =
        observed.capability.readable_schema_mask;
    contract.journal_abi = observed.capability.journal_abi;
    contract.authority_abi = observed.capability.authority_abi;
    contract.feature_mask = observed.capability.feature_mask;
    contract.partition = observed.partition;
    contract.image_size = observed.image_size;
    contract.verified_image_length =
        observed.capability.verified_image_length;
    contract.software_version = observed.software_version;
    contract.secure_version = observed.secure_version;
    memcpy(contract.image_digest, observed.image_digest,
           sizeof(contract.image_digest));
    return contract;
}

bool compatibilityImageValid(const OtaImageContract &image) {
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
        bytesNonzero(image.image_digest, sizeof(image.image_digest));
}

bool observedImageMatchesContract(
    const OtaObservedImage &observed,
    const OtaImageContract &contract
) {
    return observed.evidence_status == OtaImageEvidenceStatus::Verified &&
        imageContractEqual(contractFromObserved(observed), contract);
}

bool writeImage(
    uint8_t *output,
    size_t capacity,
    size_t &offset,
    const OtaImageContract &image
) {
    constexpr size_t kImageBytes = 96;
    if (output == nullptr || offset > capacity ||
        capacity - offset < kImageBytes) return false;
    uint8_t *cursor = output + offset;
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

bool readImage(
    const uint8_t *input,
    size_t capacity,
    size_t &offset,
    OtaImageContract &image
) {
    constexpr size_t kImageBytes = 96;
    memset(&image, 0, sizeof(image));
    if (input == nullptr || offset > capacity ||
        capacity - offset < kImageBytes) return false;
    const uint8_t *cursor = input + offset;
    memcpy(image.product_id, cursor, sizeof(image.product_id));
    image.role = static_cast<OtaImageRole>(cursor[16]);
    image.partition.slot = static_cast<OtaImageSlot>(cursor[17]);
    image.reader_abi = readBe16(cursor + 18);
    image.writer_schema = readBe16(cursor + 20);
    image.readable_schema_mask = readBe32(cursor + 22);
    image.journal_abi = readBe16(cursor + 26);
    image.authority_abi = readBe16(cursor + 28);
    image.feature_mask = readBe32(cursor + 30);
    image.partition.address = readBe32(cursor + 34);
    image.partition.size = readBe32(cursor + 38);
    image.image_size = readBe32(cursor + 42);
    image.verified_image_length = readBe32(cursor + 46);
    image.software_version = readBe64(cursor + 50);
    image.secure_version = readBe32(cursor + 58);
    memcpy(image.image_digest, cursor + 62, sizeof(image.image_digest));
    if (cursor[94] != 0 || cursor[95] != 0) {
        CryptoProvider::secureZero(&image, sizeof(image));
        return false;
    }
    offset += kImageBytes;
    return true;
}

bool writeIdentityCanonical(
    const LegacyOtaBridgeIdentity &identity,
    uint8_t output[kCanonicalIdentityBytes]
) {
    if (output == nullptr) return false;
    memset(output, 0, kCanonicalIdentityBytes);
    memcpy(output, "RLLB", 4);
    writeBe16(output + 4, identity.schema_version);
    writeBe16(output + 6,
              static_cast<uint16_t>(kCanonicalIdentityBytes));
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
    // Eight explicitly reserved bytes keep the image contracts naturally
    // aligned with the canonical transaction encoding. Each image contract
    // is exactly 96 bytes, including its two reserved bytes.
    size_t offset = 176;
    return writeImage(output, kCanonicalIdentityBytes, offset,
                      identity.source_image) &&
        writeImage(output, kCanonicalIdentityBytes, offset,
                   identity.target_image) && offset == kCanonicalIdentityBytes;
}

bool calculateReceiptDigest(
    const LegacyOtaBridgeIdentity &identity,
    uint8_t output[32]
) {
    if (output == nullptr) return false;
    CryptoProvider::secureZero(output, 32);
    uint8_t canonical[kCanonicalIdentityBytes] = {};
    const bool encoded = writeIdentityCanonical(identity, canonical);
    const ByteSpan spans[] = {
        {kReceiptDomain, sizeof(kReceiptDomain) - 1U},
        {canonical, sizeof(canonical)},
    };
    const CryptoStatus hashed = encoded
        ? CryptoProvider::sha256(spans, 2, output)
        : CryptoStatus::InvalidArgument;
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (hashed == CryptoStatus::Ok) return true;
    CryptoProvider::secureZero(output, 32);
    return false;
}

bool calculateReceiptDigest(LegacyOtaBridgeIdentity &identity) {
    // receipt_digest is intentionally outside the canonical identity image,
    // so hashing the const identity directly is equivalent to hashing a full
    // copy with that field cleared and avoids stacking that large copy.
    return calculateReceiptDigest(
        static_cast<const LegacyOtaBridgeIdentity &>(identity),
        identity.receipt_digest);
}

bool identityDigestValid(const LegacyOtaBridgeIdentity &identity) {
    uint8_t calculated_digest[32] = {};
    const bool calculated = calculateReceiptDigest(
        identity, calculated_digest);
    const bool matches = calculated && bytesEqual(
        identity.receipt_digest, calculated_digest,
        sizeof(calculated_digest));
    CryptoProvider::secureZero(
        calculated_digest, sizeof(calculated_digest));
    return matches;
}

bool legacyIdentityValid(const LegacyOtaBridgeIdentity &identity) {
    return identity.schema_version ==
            kLegacyOtaBridgeIdentitySchemaVersion &&
        identity.receipt_generation == kLegacyOtaBridgeReceiptGeneration &&
        identity.board_epoch != 0 &&
        bytesNonzero(identity.board_id, sizeof(identity.board_id)) &&
        identity.source_state_generation != 0 &&
        identity.source_state_generation != UINT64_MAX &&
        identity.target_state_generation ==
            identity.source_state_generation + 1U &&
        identity.rollback_state_generation ==
            identity.source_state_generation + 1U &&
        bytesNonzero(identity.source_state_digest,
                     sizeof(identity.source_state_digest)) &&
        bytesNonzero(identity.target_state_digest,
                     sizeof(identity.target_state_digest)) &&
        bytesNonzero(identity.rollback_state_digest,
                     sizeof(identity.rollback_state_digest)) &&
        identity.source_minimum_secure_version != 0 &&
        identity.source_minimum_secure_version <=
            identity.observed_hardware_secure_floor &&
        compatibilityImageValid(identity.source_image) &&
        compatibilityImageValid(identity.target_image) &&
        identity.source_image.partition.slot !=
            identity.target_image.partition.slot &&
        identity.target_image.software_version >
            identity.source_image.software_version &&
        identity.source_image.secure_version ==
            identity.observed_hardware_secure_floor &&
        identity.target_image.secure_version ==
            identity.observed_hardware_secure_floor &&
        identityDigestValid(identity);
}

bool decodeIdentityCanonical(
    const uint8_t input[kCanonicalIdentityBytes],
    const uint8_t receipt_digest[32],
    LegacyOtaBridgeIdentity &identity
) {
    CryptoProvider::secureZero(&identity, sizeof(identity));
    if (input == nullptr || receipt_digest == nullptr ||
        memcmp(input, "RLLB", 4) != 0 ||
        readBe16(input + 4) != kLegacyOtaBridgeIdentitySchemaVersion ||
        readBe16(input + 6) != kCanonicalIdentityBytes) {
        return false;
    }
    for (size_t index = 168; index < 176; ++index) {
        if (input[index] != 0) return false;
    }
    identity.schema_version = readBe16(input + 4);
    identity.receipt_generation = readBe64(input + 8);
    identity.board_epoch = readBe64(input + 16);
    memcpy(identity.board_id, input + 24, sizeof(identity.board_id));
    identity.source_state_generation = readBe64(input + 40);
    memcpy(identity.source_state_digest, input + 48,
           sizeof(identity.source_state_digest));
    identity.target_state_generation = readBe64(input + 80);
    memcpy(identity.target_state_digest, input + 88,
           sizeof(identity.target_state_digest));
    identity.source_minimum_secure_version = readBe32(input + 120);
    identity.observed_hardware_secure_floor = readBe32(input + 124);
    identity.rollback_state_generation = readBe64(input + 128);
    memcpy(identity.rollback_state_digest, input + 136,
           sizeof(identity.rollback_state_digest));
    size_t offset = 176;
    if (!readImage(input, kCanonicalIdentityBytes, offset,
                   identity.source_image) ||
        !readImage(input, kCanonicalIdentityBytes, offset,
                   identity.target_image) ||
        offset != kCanonicalIdentityBytes) {
        CryptoProvider::secureZero(&identity, sizeof(identity));
        return false;
    }
    memcpy(identity.receipt_digest, receipt_digest,
           sizeof(identity.receipt_digest));
    if (!legacyIdentityValid(identity)) {
        CryptoProvider::secureZero(&identity, sizeof(identity));
        return false;
    }
    return true;
}

bool authorityRootEqual(
    const MigrationLifecycleRootIdentity &left,
    const MigrationLifecycleRootIdentity &right
) {
    uint8_t image[kMigrationAuthorityRecordBytes] = {};
    uint8_t digest[kV5DigestBytes] = {};
    size_t left_length = 0;
    size_t right_length = 0;
    const bool left_encoded = encodeMigrationAuthority(
            left.authority, image, sizeof(image), left_length) ==
            MigrationAuthorityStatus::Ok &&
        left_length == kMigrationAuthorityRecordBytes;
    const ByteSpan left_image = {image, left_length};
    const bool left_exact = left_encoded &&
        CryptoProvider::sha256(&left_image, 1, digest) == CryptoStatus::Ok &&
        bytesEqual(digest, left.authority_image_sha256, sizeof(digest));
    CryptoProvider::secureZero(image, sizeof(image));
    CryptoProvider::secureZero(digest, sizeof(digest));
    const bool right_encoded = encodeMigrationAuthority(
            right.authority, image, sizeof(image), right_length) ==
            MigrationAuthorityStatus::Ok &&
        right_length == kMigrationAuthorityRecordBytes;
    const ByteSpan right_image = {image, right_length};
    const bool right_exact = right_encoded &&
        CryptoProvider::sha256(&right_image, 1, digest) == CryptoStatus::Ok &&
        bytesEqual(digest, right.authority_image_sha256, sizeof(digest));
    const bool equal = left_exact && right_exact &&
        left_length == right_length &&
        bytesEqual(left.authority_image_sha256,
                   right.authority_image_sha256,
                   sizeof(left.authority_image_sha256));
    CryptoProvider::secureZero(image, sizeof(image));
    CryptoProvider::secureZero(digest, sizeof(digest));
    return equal;
}

struct DecodedBridgeStage {
    uint64_t generation;
    LegacyOtaBridgeDurableStageObservation observation;
    MigrationLifecycleRootIdentity authority_root;
    bool authority_root_present;
};

struct BridgeStageSlotInspection final {
    bool absent;
    bool valid;
    DecodedBridgeStage record;
    uint8_t digest[kV5DigestBytes];
};

struct BridgeStageLoadWorkingFrame final {
    BridgeStageSlotInspection slots[2];
    DecodedBridgeStage selected_record;
    uint8_t selected_digest[kV5DigestBytes];
};

struct BridgeStageMutationWorkingFrame final {
    DecodedBridgeStage candidate;
    DecodedBridgeStage readback;
    uint8_t expected_digest[kV5DigestBytes];
    uint8_t readback_digest[kV5DigestBytes];
};

static_assert(sizeof(BridgeStageLoadWorkingFrame) <= 4096,
              "legacy bridge load frame exceeds reserved storage");
static_assert(sizeof(BridgeStageMutationWorkingFrame) <= 4096,
              "legacy bridge mutation frame exceeds reserved storage");

bool durableStatusOnDisk(LegacyOtaBridgeDurableStageStatus status) {
    return status == LegacyOtaBridgeDurableStageStatus::StagedExact ||
        status ==
            LegacyOtaBridgeDurableStageStatus::BootstrapCompletedExact ||
        status ==
            LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact ||
        status ==
            LegacyOtaBridgeDurableStageStatus::RollbackStagedExact ||
        status ==
            LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact;
}

bool durableStageHasAuthorityRoot(
    LegacyOtaBridgeDurableStageStatus status
) {
    return status ==
            LegacyOtaBridgeDurableStageStatus::BootstrapCompletedExact ||
        status ==
            LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact ||
        status ==
            LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact;
}

bool encodeBridgeStage(
    const DecodedBridgeStage &record,
    uint8_t *output,
    size_t capacity
) {
    if (output == nullptr || capacity < kLegacyOtaBridgeStoreRecordBytes ||
        record.generation == 0 ||
        !durableStatusOnDisk(record.observation.status) ||
        !legacyIdentityValid(record.observation.identity)) {
        return false;
    }
    const bool authority_bound = durableStageHasAuthorityRoot(
        record.observation.status);
    if (authority_bound != record.authority_root_present) return false;
    memset(output, 0, kLegacyOtaBridgeStoreRecordBytes);
    memcpy(output, kStageMagic, sizeof(kStageMagic));
    writeBe16(output + 4, kLegacyOtaBridgeStoreSchemaVersion);
    writeBe16(output + 6,
              static_cast<uint16_t>(kLegacyOtaBridgeStoreRecordBytes));
    writeBe64(output + 8, record.generation);
    output[16] = static_cast<uint8_t>(record.observation.status);
    if (!writeIdentityCanonical(
            record.observation.identity, output + kStageIdentityOffset)) {
        return false;
    }
    memcpy(output + kStageIdentityOffset + kCanonicalIdentityBytes,
           record.observation.identity.receipt_digest, 32);
    if (authority_bound) {
        size_t authority_length = 0;
        if (encodeMigrationAuthority(
                record.authority_root.authority,
                output + kStageAuthorityOffset,
                kMigrationAuthorityRecordBytes, authority_length) !=
                MigrationAuthorityStatus::Ok ||
            authority_length != kMigrationAuthorityRecordBytes) {
            return false;
        }
        const ByteSpan authority_image = {
            output + kStageAuthorityOffset, authority_length};
        uint8_t digest[32] = {};
        const bool hashed = CryptoProvider::sha256(
                &authority_image, 1, digest) == CryptoStatus::Ok &&
            bytesEqual(digest,
                       record.authority_root.authority_image_sha256,
                       sizeof(digest));
        CryptoProvider::secureZero(digest, sizeof(digest));
        if (!hashed) return false;
        memcpy(output + kStageAuthorityDigestOffset,
               record.authority_root.authority_image_sha256, 32);
    }
    writeBe32(output + kStageCrcOffset,
              otaJournalCrc32(output, kStageCrcOffset));
    return true;
}

bool decodeBridgeStage(
    const uint8_t *input,
    size_t length,
    DecodedBridgeStage &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (input == nullptr || length != kLegacyOtaBridgeStoreRecordBytes ||
        memcmp(input, kStageMagic, sizeof(kStageMagic)) != 0 ||
        readBe16(input + 4) != kLegacyOtaBridgeStoreSchemaVersion ||
        readBe16(input + 6) != kLegacyOtaBridgeStoreRecordBytes ||
        readBe32(input + kStageCrcOffset) !=
            otaJournalCrc32(input, kStageCrcOffset)) {
        return false;
    }
    for (size_t index = 17; index < kStageHeaderBytes; ++index) {
        if (input[index] != 0) return false;
    }
    record.generation = readBe64(input + 8);
    record.observation.status =
        static_cast<LegacyOtaBridgeDurableStageStatus>(input[16]);
    if (record.generation == 0 ||
        !durableStatusOnDisk(record.observation.status) ||
        !decodeIdentityCanonical(
            input + kStageIdentityOffset,
            input + kStageIdentityOffset + kCanonicalIdentityBytes,
            record.observation.identity)) {
        CryptoProvider::secureZero(&record, sizeof(record));
        return false;
    }
    record.authority_root_present = durableStageHasAuthorityRoot(
        record.observation.status);
    if (record.authority_root_present) {
        if (decodeMigrationAuthority(
                input + kStageAuthorityOffset,
                kMigrationAuthorityRecordBytes,
                record.authority_root.authority) !=
                MigrationAuthorityStatus::Ok) {
            CryptoProvider::secureZero(&record, sizeof(record));
            return false;
        }
        const ByteSpan authority_image = {
            input + kStageAuthorityOffset,
            kMigrationAuthorityRecordBytes};
        uint8_t digest[32] = {};
        const bool hashed = CryptoProvider::sha256(
                &authority_image, 1, digest) == CryptoStatus::Ok &&
            bytesEqual(digest, input + kStageAuthorityDigestOffset,
                       sizeof(digest));
        if (hashed) {
            memcpy(record.authority_root.authority_image_sha256,
                   digest, sizeof(digest));
        }
        CryptoProvider::secureZero(digest, sizeof(digest));
        if (!hashed) {
            CryptoProvider::secureZero(&record, sizeof(record));
            return false;
        }
    } else {
        for (size_t index = kStageAuthorityOffset;
             index < kStageAuthorityDigestOffset + 32U; ++index) {
            if (input[index] != 0) {
                CryptoProvider::secureZero(&record, sizeof(record));
                return false;
            }
        }
    }
    for (size_t index = kStageAuthorityDigestOffset + 32U;
         index < kStageCrcOffset; ++index) {
        if (input[index] != 0) {
            CryptoProvider::secureZero(&record, sizeof(record));
            return false;
        }
    }
    return true;
}

bool allowedStageTransition(
    const DecodedBridgeStage &older,
    const DecodedBridgeStage &newer
) {
    if (older.generation == UINT64_MAX ||
        newer.generation != older.generation + 1U ||
        !identityEqual(older.observation.identity,
                       newer.observation.identity)) {
        return false;
    }
    const LegacyOtaBridgeDurableStageStatus old_status =
        older.observation.status;
    const LegacyOtaBridgeDurableStageStatus new_status =
        newer.observation.status;
    if (old_status == LegacyOtaBridgeDurableStageStatus::StagedExact) {
        return new_status ==
                LegacyOtaBridgeDurableStageStatus::BootstrapCompletedExact ||
            new_status ==
                LegacyOtaBridgeDurableStageStatus::RollbackStagedExact;
    }
    if (old_status ==
            LegacyOtaBridgeDurableStageStatus::BootstrapCompletedExact) {
        return new_status ==
                LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact &&
            older.authority_root_present && newer.authority_root_present &&
            authorityRootEqual(older.authority_root, newer.authority_root);
    }
    if (old_status ==
            LegacyOtaBridgeDurableStageStatus::RollbackStagedExact) {
        return new_status ==
                LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact &&
            newer.authority_root_present;
    }
    return old_status ==
                LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact &&
        new_status ==
                LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact &&
        older.authority_root_present && newer.authority_root_present &&
        authorityRootEqual(older.authority_root, newer.authority_root);
}

bool precommitObservationValid(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    if (journal.schema_version != kOtaJournalSchemaVersion ||
        journal.phase != OtaJournalPhase::None ||
        journal.generation == UINT64_MAX ||
        validateOtaJournalRecord(journal) != OtaJournalStatus::Ok ||
        observation.status != OtaObservationStatus::Complete ||
        observation.journal_quality != OtaJournalQuality::Clean ||
        observation.current_boot_session_nonce == 0 ||
        observation.selection_lease.status !=
            OtaSelectionLeaseStatus::Absent ||
        observation.protected_state.status !=
            OtaProtectedStateStatus::Loaded ||
        !observation.protected_state.board_identity_provisioned ||
        !observation.protected_state.ota_pending_confirmation ||
        observation.protected_state.active_generation == 0 ||
        observation.protected_state.active_generation == UINT64_MAX ||
        !bytesNonzero(observation.protected_state.active_digest,
                      sizeof(observation.protected_state.active_digest)) ||
        observation.hardware_secure_floor_status !=
            OtaHardwareSecureFloorStatus::Complete ||
        observation.hardware_secure_floor == 0 || !canonicalPair(observation) ||
        !otaPartitionIdentityEqual(observation.running_partition,
                                   observation.boot_partition) ||
        observation.running_image.evidence_status !=
            OtaImageEvidenceStatus::Verified ||
        observation.source.evidence_status !=
            OtaImageEvidenceStatus::Verified ||
        observation.target.evidence_status !=
            OtaImageEvidenceStatus::Verified) {
        return false;
    }
    const OtaImageContract source = contractFromObserved(observation.source);
    const OtaImageContract target = contractFromObserved(observation.target);
    return compatibilityImageValid(source) && compatibilityImageValid(target) &&
        source.partition.slot != target.partition.slot &&
        otaPartitionIdentityEqual(target.partition,
                                   observation.running_partition) &&
        observedImageMatchesContract(observation.running_image, target) &&
        observation.running_image.state == observation.running_state &&
        observation.running_state == observation.target.state &&
        observation.source.state == OtaPlatformImageState::Valid &&
        (observation.target.state == OtaPlatformImageState::PendingVerify ||
         observation.target.state == OtaPlatformImageState::Valid) &&
        source.software_version ==
            observation.protected_state.installed_software_version &&
        target.software_version ==
            observation.protected_state.ota_pending_software_version &&
        target.software_version > source.software_version &&
        observation.protected_state.ota_pending_partition ==
            target.partition.slot &&
        target.secure_version ==
            observation.protected_state.ota_pending_secure_version &&
        source.secure_version == observation.hardware_secure_floor &&
        target.secure_version == observation.hardware_secure_floor &&
        observation.protected_state.minimum_secure_version <=
            observation.hardware_secure_floor &&
        bytesEqual(target.image_digest,
                   observation.protected_state.ota_pending_image_digest,
                   sizeof(target.image_digest));
}

bool stateMatchesObservation(
    const PersistentState &state,
    const OtaObservedProtectedState &observed,
    uint64_t board_epoch
) {
    return board_epoch != 0 && state.board_epoch == board_epoch &&
        state.storage_generation == observed.active_generation &&
        state.provisioning.board_identity_provisioned &&
        memcmp(state.provisioning.board_id.bytes, observed.board_id,
               sizeof(observed.board_id)) == 0 &&
        state.provisioning.installed_software_version ==
            observed.installed_software_version &&
        state.provisioning.minimum_secure_version ==
            observed.minimum_secure_version &&
        state.provisioning.ota_pending_confirmation ==
            observed.ota_pending_confirmation &&
        state.provisioning.ota_pending_partition ==
            static_cast<uint8_t>(observed.ota_pending_partition) &&
        state.provisioning.ota_pending_software_version ==
            observed.ota_pending_software_version &&
        state.provisioning.ota_pending_secure_version ==
            observed.ota_pending_secure_version &&
        bytesEqual(state.provisioning.ota_pending_image_digest,
                   observed.ota_pending_image_digest,
                   sizeof(observed.ota_pending_image_digest));
}

bool precommitObservationMatchesIdentity(
    const OtaBootObservation &observation,
    const LegacyOtaBridgeIdentity &identity
) {
    return identity.schema_version ==
            kLegacyOtaBridgeIdentitySchemaVersion &&
        identity.receipt_generation == kLegacyOtaBridgeReceiptGeneration &&
        identity.board_epoch != 0 &&
        bytesEqual(observation.protected_state.board_id, identity.board_id,
                   sizeof(identity.board_id)) &&
        imageContractEqual(
            contractFromObserved(observation.source), identity.source_image) &&
        imageContractEqual(
            contractFromObserved(observation.target), identity.target_image) &&
        observedImageMatchesContract(observation.running_image,
                                     identity.target_image) &&
        observation.protected_state.active_generation ==
            identity.source_state_generation &&
        bytesEqual(observation.protected_state.active_digest,
                   identity.source_state_digest,
                   sizeof(identity.source_state_digest)) &&
        identity.target_state_generation ==
            identity.source_state_generation + 1U &&
        bytesNonzero(identity.target_state_digest,
                     sizeof(identity.target_state_digest)) &&
        identity.rollback_state_generation ==
            identity.source_state_generation + 1U &&
        bytesNonzero(identity.rollback_state_digest,
                     sizeof(identity.rollback_state_digest)) &&
        observation.protected_state.minimum_secure_version ==
            identity.source_minimum_secure_version &&
        observation.hardware_secure_floor ==
            identity.observed_hardware_secure_floor &&
        legacyIdentityValid(identity);
}

bool completedStateMatches(
    const OtaBootObservation &observation,
    const LegacyOtaBridgeIdentity &identity
) {
    return legacyIdentityValid(identity) &&
        observation.status == OtaObservationStatus::Complete &&
        observation.journal_quality == OtaJournalQuality::Clean &&
        observation.current_boot_session_nonce != 0 &&
        observation.selection_lease.status ==
            OtaSelectionLeaseStatus::Absent &&
        observation.hardware_secure_floor_status ==
            OtaHardwareSecureFloorStatus::Complete &&
        observation.hardware_secure_floor ==
            identity.observed_hardware_secure_floor &&
        observation.local_health == OtaLocalHealth::Passed &&
        canonicalPair(observation) &&
        otaPartitionIdentityEqual(observation.running_partition,
                                  identity.target_image.partition) &&
        otaPartitionIdentityEqual(observation.boot_partition,
                                  identity.target_image.partition) &&
        observation.running_state == OtaPlatformImageState::Valid &&
        observation.running_image.state == OtaPlatformImageState::Valid &&
        observedImageMatchesContract(observation.running_image,
                                     identity.target_image) &&
        observedImageMatchesContract(observation.target,
                                     identity.target_image) &&
        observation.target.state == OtaPlatformImageState::Valid &&
        observedImageMatchesContract(observation.source,
                                     identity.source_image) &&
        observation.source.state == OtaPlatformImageState::Valid &&
        observation.protected_state.status ==
            OtaProtectedStateStatus::Loaded &&
        observation.protected_state.board_identity_provisioned &&
        bytesEqual(observation.protected_state.board_id, identity.board_id,
                   sizeof(identity.board_id)) &&
        observation.protected_state.active_generation ==
            identity.target_state_generation &&
        bytesEqual(observation.protected_state.active_digest,
                   identity.target_state_digest,
                   sizeof(identity.target_state_digest)) &&
        observation.protected_state.installed_software_version ==
            identity.target_image.software_version &&
        observation.protected_state.minimum_secure_version ==
            identity.target_image.secure_version &&
        pendingFieldsEmpty(observation.protected_state);
}

bool rollbackImageObservationMatches(
    const OtaBootObservation &observation,
    const LegacyOtaBridgeIdentity &identity
) {
    return legacyIdentityValid(identity) &&
        observation.status == OtaObservationStatus::Complete &&
        observation.journal_quality == OtaJournalQuality::Clean &&
        observation.current_boot_session_nonce != 0 &&
        observation.selection_lease.status ==
            OtaSelectionLeaseStatus::Absent &&
        observation.hardware_secure_floor_status ==
            OtaHardwareSecureFloorStatus::Complete &&
        observation.hardware_secure_floor ==
            identity.observed_hardware_secure_floor &&
        observation.local_health == OtaLocalHealth::Passed &&
        canonicalPair(observation) &&
        otaPartitionIdentityEqual(observation.running_partition,
                                  identity.source_image.partition) &&
        otaPartitionIdentityEqual(observation.boot_partition,
                                  identity.source_image.partition) &&
        observation.running_state == OtaPlatformImageState::Valid &&
        observation.running_image.state == OtaPlatformImageState::Valid &&
        observedImageMatchesContract(observation.running_image,
                                     identity.source_image) &&
        observedImageMatchesContract(observation.source,
                                     identity.source_image) &&
        observation.source.state == OtaPlatformImageState::Valid &&
        observedImageMatchesContract(observation.target,
                                     identity.target_image) &&
        (observation.target.state == OtaPlatformImageState::Invalid ||
         observation.target.state == OtaPlatformImageState::Aborted) &&
        observation.protected_state.status ==
            OtaProtectedStateStatus::Loaded &&
        observation.protected_state.board_identity_provisioned &&
        bytesEqual(observation.protected_state.board_id, identity.board_id,
                   sizeof(identity.board_id)) &&
        observation.protected_state.installed_software_version ==
            identity.source_image.software_version &&
        observation.protected_state.minimum_secure_version ==
            identity.source_minimum_secure_version;
}

bool rolledBackPendingStateMatches(
    const OtaBootObservation &observation,
    const LegacyOtaBridgeIdentity &identity
) {
    return rollbackImageObservationMatches(observation, identity) &&
        observation.protected_state.active_generation ==
            identity.source_state_generation &&
        bytesEqual(observation.protected_state.active_digest,
                   identity.source_state_digest,
                   sizeof(identity.source_state_digest)) &&
        observation.protected_state.ota_pending_confirmation &&
        observation.protected_state.ota_pending_partition ==
            identity.target_image.partition.slot &&
        observation.protected_state.ota_pending_software_version ==
            identity.target_image.software_version &&
        observation.protected_state.ota_pending_secure_version ==
            identity.target_image.secure_version &&
        bytesEqual(observation.protected_state.ota_pending_image_digest,
                   identity.target_image.image_digest,
                   sizeof(identity.target_image.image_digest));
}

bool rolledBackClearedStateMatches(
    const OtaBootObservation &observation,
    const LegacyOtaBridgeIdentity &identity
) {
    return rollbackImageObservationMatches(observation, identity) &&
        observation.protected_state.active_generation ==
            identity.rollback_state_generation &&
        bytesEqual(observation.protected_state.active_digest,
                   identity.rollback_state_digest,
                   sizeof(identity.rollback_state_digest)) &&
        pendingFieldsEmpty(observation.protected_state);
}

LegacyOtaBridgeDecision decision(
    LegacyOtaBridgeAction action,
    LegacyOtaBridgeReason reason = LegacyOtaBridgeReason::Consistent
) {
    return {action, reason};
}

bool pristineMutationAction(LegacyOtaBridgeAction action) {
    return action == LegacyOtaBridgeAction::StageCompatibilityBootstrap ||
        action == LegacyOtaBridgeAction::StageRollback ||
        action == LegacyOtaBridgeAction::MarkRunningImageValid ||
        action == LegacyOtaBridgeAction::CommitConfirmedProtectedState ||
        action == LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap ||
        action == LegacyOtaBridgeAction::ClearRolledBackPendingState ||
        action == LegacyOtaBridgeAction::FinalizeRolledBackBootstrap ||
        action == LegacyOtaBridgeAction::RollbackRunningImage;
}

bool actionUsesPreparedEvidence(LegacyOtaBridgeAction action) {
    return action == LegacyOtaBridgeAction::StageCompatibilityBootstrap ||
        action == LegacyOtaBridgeAction::StageRollback ||
        action == LegacyOtaBridgeAction::MarkRunningImageValid ||
        action == LegacyOtaBridgeAction::CommitConfirmedProtectedState ||
        action == LegacyOtaBridgeAction::RollbackRunningImage;
}

bool recoveryPurposeValid(
    LegacyOtaBridgeActionPurpose purpose,
    LegacyOtaBridgeAction action,
    LegacyOtaBridgeDurableStageStatus first_status,
    uint8_t torn_slot,
    uint64_t store_observation_serial
) {
    if (purpose == LegacyOtaBridgeActionPurpose::NormalMutation) {
        return first_status == LegacyOtaBridgeDurableStageStatus::Absent &&
            torn_slot == 0xff && store_observation_serial == 0;
    }
    if (torn_slot > 1 || store_observation_serial == 0) return false;
    return purpose ==
                LegacyOtaBridgeActionPurpose::RecoverFirstCompatibilityWrite
            ? action ==
                    LegacyOtaBridgeAction::StageCompatibilityBootstrap &&
                first_status ==
                    LegacyOtaBridgeDurableStageStatus::StagedExact
            : purpose ==
                    LegacyOtaBridgeActionPurpose::RecoverFirstRollbackWrite &&
                action == LegacyOtaBridgeAction::StageRollback &&
                first_status ==
                    LegacyOtaBridgeDurableStageStatus::RollbackStagedExact;
}

} // namespace

VerifiedLegacyOtaBridgeEvidence::VerifiedLegacyOtaBridgeEvidence()
    : valid_(false), identity_{} {}

VerifiedLegacyOtaBridgeEvidence::~VerifiedLegacyOtaBridgeEvidence() {
    clear();
}

void VerifiedLegacyOtaBridgeEvidence::clear() {
    valid_ = false;
    CryptoProvider::secureZero(&identity_, sizeof(identity_));
}

bool VerifiedLegacyOtaBridgeEvidence::valid() const { return valid_; }

const LegacyOtaBridgeIdentity &
VerifiedLegacyOtaBridgeEvidence::identity() const { return identity_; }

LegacyOtaBridgePrepareStatus prepareLegacyOtaBridgeEvidence(
    PersistentState &state,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    uint8_t *workspace,
    size_t workspace_capacity,
    VerifiedLegacyOtaBridgeEvidence &evidence
) {
    ScopedWorkspaceWipe wipe(workspace, workspace_capacity);
    evidence.clear();
    if (journal.phase != OtaJournalPhase::None ||
        !observation.protected_state.ota_pending_confirmation) {
        return LegacyOtaBridgePrepareStatus::NotApplicable;
    }
    if (workspace == nullptr) {
        return LegacyOtaBridgePrepareStatus::InvalidArgument;
    }
    if (workspace_capacity < kPersistentImageMaximumBytes) {
        return LegacyOtaBridgePrepareStatus::ResourceLimit;
    }
    if (!precommitObservationValid(journal, observation)) {
        return LegacyOtaBridgePrepareStatus::InvalidObservation;
    }
    if (!stateMatchesObservation(
            state, observation.protected_state, state.board_epoch)) {
        return LegacyOtaBridgePrepareStatus::StateMismatch;
    }
    // This bridge is deliberately limited to the released v4 pending format.
    // Re-encoding the live state must reproduce the platform-selected root;
    // a v3 root or a caller-supplied digest cannot be promoted by inference.
    size_t current_encoded_length = 0;
    if (encodePersistentState(
            state, workspace, workspace_capacity, current_encoded_length) !=
            StateCodecStatus::Ok) {
        return LegacyOtaBridgePrepareStatus::StateMismatch;
    }
    const ByteSpan current_image = {workspace, current_encoded_length};
    uint8_t current_digest[32] = {};
    const CryptoStatus current_hashed = CryptoProvider::sha256(
        &current_image, 1, current_digest);
    const bool current_exact = current_hashed == CryptoStatus::Ok &&
        bytesEqual(current_digest, observation.protected_state.active_digest,
                   sizeof(current_digest));
    CryptoProvider::secureZero(current_digest, sizeof(current_digest));
    if (!current_exact) {
        return current_hashed == CryptoStatus::ResourceLimit
            ? LegacyOtaBridgePrepareStatus::ResourceLimit
            : current_hashed == CryptoStatus::Ok
                ? LegacyOtaBridgePrepareStatus::StateMismatch
                : LegacyOtaBridgePrepareStatus::HashFailure;
    }

    LegacyOtaBridgeIdentity &identity = evidence.identity_;
    identity.schema_version = kLegacyOtaBridgeIdentitySchemaVersion;
    identity.receipt_generation = kLegacyOtaBridgeReceiptGeneration;
    identity.board_epoch = state.board_epoch;
    memcpy(identity.board_id, observation.protected_state.board_id,
           sizeof(identity.board_id));
    identity.source_image = contractFromObserved(observation.source);
    identity.target_image = contractFromObserved(observation.target);
    identity.source_state_generation =
        observation.protected_state.active_generation;
    memcpy(identity.source_state_digest,
           observation.protected_state.active_digest,
           sizeof(identity.source_state_digest));
    identity.target_state_generation = identity.source_state_generation + 1U;
    identity.rollback_state_generation =
        identity.source_state_generation + 1U;
    identity.source_minimum_secure_version =
        observation.protected_state.minimum_secure_version;
    identity.observed_hardware_secure_floor =
        observation.hardware_secure_floor;

    const uint64_t saved_generation = state.storage_generation;
    const uint64_t saved_software =
        state.provisioning.installed_software_version;
    const uint32_t saved_minimum =
        state.provisioning.minimum_secure_version;
    const bool saved_pending =
        state.provisioning.ota_pending_confirmation;
    const uint8_t saved_partition =
        state.provisioning.ota_pending_partition;
    const uint64_t saved_pending_software =
        state.provisioning.ota_pending_software_version;
    const uint32_t saved_pending_secure =
        state.provisioning.ota_pending_secure_version;
    uint8_t saved_pending_digest[32] = {};
    memcpy(saved_pending_digest,
           state.provisioning.ota_pending_image_digest,
           sizeof(saved_pending_digest));

    const auto restore_source_state = [&]() {
        state.storage_generation = saved_generation;
        state.provisioning.installed_software_version = saved_software;
        state.provisioning.minimum_secure_version = saved_minimum;
        state.provisioning.ota_pending_confirmation = saved_pending;
        state.provisioning.ota_pending_partition = saved_partition;
        state.provisioning.ota_pending_software_version =
            saved_pending_software;
        state.provisioning.ota_pending_secure_version = saved_pending_secure;
        memcpy(state.provisioning.ota_pending_image_digest,
               saved_pending_digest, sizeof(saved_pending_digest));
    };

    // Precompute the only legal rollback cleanup: retain installed/minimum
    // versions, clear exactly the matching pending tuple, and advance the
    // protected root once.  This prevents source-boot recovery from inventing
    // a successful compatibility update.
    state.storage_generation = saved_generation + 1U;
    state.provisioning.ota_pending_confirmation = false;
    state.provisioning.ota_pending_partition = 0;
    state.provisioning.ota_pending_software_version = 0;
    state.provisioning.ota_pending_secure_version = 0;
    CryptoProvider::secureZero(
        state.provisioning.ota_pending_image_digest,
        sizeof(state.provisioning.ota_pending_image_digest));
    size_t rollback_encoded_length = 0;
    const StateCodecStatus rollback_encoded = encodePersistentState(
        state, workspace, workspace_capacity, rollback_encoded_length);
    CryptoStatus rollback_hashed = CryptoStatus::InvalidArgument;
    if (rollback_encoded == StateCodecStatus::Ok) {
        const ByteSpan rollback_image = {
            workspace, rollback_encoded_length};
        rollback_hashed = CryptoProvider::sha256(
            &rollback_image, 1, identity.rollback_state_digest);
    }
    restore_source_state();

    const OtaStatus confirmed = confirmOtaBoot(
        state, static_cast<OtaPartition>(saved_partition),
        saved_pending_software, saved_pending_secure,
        saved_pending_digest, true, true);
    if (confirmed == OtaStatus::Ok) {
        state.storage_generation = saved_generation + 1U;
    }
    size_t encoded_length = 0;
    const StateCodecStatus encoded = confirmed == OtaStatus::Ok
        ? encodePersistentState(
            state, workspace, workspace_capacity, encoded_length)
        : StateCodecStatus::InvalidField;
    CryptoStatus hashed = CryptoStatus::InvalidArgument;
    if (encoded == StateCodecStatus::Ok) {
        const ByteSpan image = {workspace, encoded_length};
        hashed = CryptoProvider::sha256(
            &image, 1, identity.target_state_digest);
    }

    restore_source_state();
    CryptoProvider::secureZero(saved_pending_digest,
                               sizeof(saved_pending_digest));

    if (rollback_encoded != StateCodecStatus::Ok ||
        encoded != StateCodecStatus::Ok) {
        evidence.clear();
        return rollback_encoded == StateCodecStatus::ResourceLimit ||
                encoded == StateCodecStatus::ResourceLimit
            ? LegacyOtaBridgePrepareStatus::ResourceLimit
            : LegacyOtaBridgePrepareStatus::StateMismatch;
    }
    if (rollback_hashed != CryptoStatus::Ok ||
        hashed != CryptoStatus::Ok || !calculateReceiptDigest(identity)) {
        evidence.clear();
        return rollback_hashed == CryptoStatus::ResourceLimit ||
                hashed == CryptoStatus::ResourceLimit
            ? LegacyOtaBridgePrepareStatus::ResourceLimit
            : LegacyOtaBridgePrepareStatus::HashFailure;
    }
    evidence.valid_ = true;
    return LegacyOtaBridgePrepareStatus::Ok;
}

AtomicLegacyOtaBridgeStageStore::AtomicLegacyOtaBridgeStageStore()
    : loaded_(false), degraded_(false), quarantined_(false),
      active_slot_(0), repair_slot_(0xff), generation_(0), observation_{},
      authority_root_{}, authority_root_present_(false),
      first_write_torn_(false), torn_slot_(0xff), observation_serial_(0),
      private_working_storage_{}, private_working_in_use_(false) {
    observation_.status = LegacyOtaBridgeDurableStageStatus::Absent;
    observation_.torn_slot = 0xff;
}

LegacyOtaBridgeStoreStatus AtomicLegacyOtaBridgeStageStore::load(
    LegacyOtaBridgeStageBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity,
    LegacyOtaBridgeDurableStageObservation &observation
) {
    ScopedPrivateWorkingFrame<BridgeStageLoadWorkingFrame, 4096>
        private_frame(private_working_storage_, private_working_in_use_);
    if (!private_frame.valid()) {
        return LegacyOtaBridgeStoreStatus::ResourceLimit;
    }
    BridgeStageLoadWorkingFrame &frame = private_frame.get();
    BridgeStageSlotInspection (&slots)[2] = frame.slots;
    ScopedWorkspaceWipe wipe(workspace, workspace_capacity);
    loaded_ = false;
    degraded_ = false;
    quarantined_ = false;
    active_slot_ = 0;
    repair_slot_ = 0xff;
    generation_ = 0;
    CryptoProvider::secureZero(&observation_, sizeof(observation_));
    observation_.status = LegacyOtaBridgeDurableStageStatus::Absent;
    CryptoProvider::secureZero(&authority_root_, sizeof(authority_root_));
    authority_root_present_ = false;
    first_write_torn_ = false;
    torn_slot_ = 0xff;
    if (observation_serial_ == UINT64_MAX) {
        observation.status = LegacyOtaBridgeDurableStageStatus::ReadFailure;
        quarantined_ = true;
        return LegacyOtaBridgeStoreStatus::GenerationExhausted;
    }
    ++observation_serial_;
    observation_.store_observation_serial = observation_serial_;
    observation_.torn_slot = 0xff;
    observation = observation_;
    if (workspace == nullptr ||
        workspace_capacity < kLegacyOtaBridgeStoreRecordBytes) {
        quarantined_ = true;
        return workspace == nullptr
            ? LegacyOtaBridgeStoreStatus::InvalidArgument
            : LegacyOtaBridgeStoreStatus::ResourceLimit;
    }
    for (uint8_t slot = 0; slot < 2; ++slot) {
        size_t length = 0;
        if (!store.readLegacyBridgeSlot(
                slot, workspace, workspace_capacity, length)) {
            quarantined_ = true;
            observation_.status =
                LegacyOtaBridgeDurableStageStatus::ReadFailure;
            observation = observation_;
            CryptoProvider::secureZero(slots, sizeof(slots));
            return LegacyOtaBridgeStoreStatus::IoFailure;
        }
        slots[slot].absent = length == 0;
        if (!slots[slot].absent &&
            decodeBridgeStage(workspace, length, slots[slot].record)) {
            const ByteSpan image = {workspace, length};
            const CryptoStatus hashed = CryptoProvider::sha256(
                &image, 1, slots[slot].digest);
            if (hashed == CryptoStatus::ResourceLimit) {
                quarantined_ = true;
                CryptoProvider::secureZero(slots, sizeof(slots));
                return LegacyOtaBridgeStoreStatus::ResourceLimit;
            }
            slots[slot].valid = hashed == CryptoStatus::Ok;
        }
    }
    if (slots[0].absent && slots[1].absent) {
        loaded_ = true;
        observation = observation_;
        CryptoProvider::secureZero(slots, sizeof(slots));
        return LegacyOtaBridgeStoreStatus::Empty;
    }
    if (!slots[0].valid && !slots[1].valid) {
        if (slots[0].absent != slots[1].absent) {
            // No dangerous action can follow the first write until a valid
            // record has been mirrored. A fresh opaque pre-mutation proof may
            // therefore reconstruct only this first stage; raw bytes cannot.
            loaded_ = true;
            first_write_torn_ = true;
            torn_slot_ = slots[0].absent ? 1U : 0U;
            observation_.status =
                LegacyOtaBridgeDurableStageStatus::FirstWriteTorn;
            observation_.torn_slot = torn_slot_;
            observation = observation_;
            CryptoProvider::secureZero(slots, sizeof(slots));
            return LegacyOtaBridgeStoreStatus::FirstWriteTorn;
        }
        quarantined_ = true;
        CryptoProvider::secureZero(slots, sizeof(slots));
        return LegacyOtaBridgeStoreStatus::InvalidEncoding;
    }
    uint8_t selected = slots[1].valid &&
            (!slots[0].valid || slots[1].record.generation >
                slots[0].record.generation)
        ? 1U : 0U;
    if (slots[0].valid && slots[1].valid) {
        if (slots[0].record.generation == slots[1].record.generation) {
            if (!bytesEqual(slots[0].digest, slots[1].digest,
                            sizeof(slots[0].digest))) {
                quarantined_ = true;
                CryptoProvider::secureZero(slots, sizeof(slots));
                return LegacyOtaBridgeStoreStatus::IdentityMismatch;
            }
        } else {
            const uint8_t older = static_cast<uint8_t>(selected ^ 1U);
            if (!allowedStageTransition(
                    slots[older].record, slots[selected].record)) {
                quarantined_ = true;
                CryptoProvider::secureZero(slots, sizeof(slots));
                return LegacyOtaBridgeStoreStatus::IllegalTransition;
            }
        }
    }
    size_t selected_length = 0;
    if (!store.readLegacyBridgeSlot(
            selected, workspace, workspace_capacity, selected_length)) {
        quarantined_ = true;
        CryptoProvider::secureZero(slots, sizeof(slots));
        return LegacyOtaBridgeStoreStatus::IoFailure;
    }
    DecodedBridgeStage &selected_record = frame.selected_record;
    uint8_t (&selected_digest)[kV5DigestBytes] = frame.selected_digest;
    const ByteSpan selected_image = {workspace, selected_length};
    const CryptoStatus selected_hashed = CryptoProvider::sha256(
        &selected_image, 1, selected_digest);
    const bool selected_exact =
        selected_length == kLegacyOtaBridgeStoreRecordBytes &&
        selected_hashed == CryptoStatus::Ok &&
        bytesEqual(selected_digest, slots[selected].digest,
                   sizeof(selected_digest)) &&
        decodeBridgeStage(workspace, selected_length, selected_record) &&
        selected_record.generation == slots[selected].record.generation &&
        identityEqual(selected_record.observation.identity,
                      slots[selected].record.observation.identity);
    CryptoProvider::secureZero(selected_digest, sizeof(selected_digest));
    if (!selected_exact) {
        quarantined_ = true;
        CryptoProvider::secureZero(&selected_record,
                                   sizeof(selected_record));
        CryptoProvider::secureZero(slots, sizeof(slots));
        return selected_hashed == CryptoStatus::ResourceLimit
            ? LegacyOtaBridgeStoreStatus::ResourceLimit
            : LegacyOtaBridgeStoreStatus::ReadbackFailure;
    }
    active_slot_ = selected;
    generation_ = selected_record.generation;
    observation_ = selected_record.observation;
    observation_.store_observation_serial = observation_serial_;
    observation_.torn_slot = 0xff;
    authority_root_ = selected_record.authority_root;
    authority_root_present_ = selected_record.authority_root_present;
    loaded_ = true;
    degraded_ = slots[0].valid != slots[1].valid;
    repair_slot_ = degraded_ ? static_cast<uint8_t>(selected ^ 1U) : 0xff;
    observation = observation_;
    CryptoProvider::secureZero(&selected_record, sizeof(selected_record));
    CryptoProvider::secureZero(slots, sizeof(slots));
    return degraded_ ? LegacyOtaBridgeStoreStatus::Degraded
                     : LegacyOtaBridgeStoreStatus::Ok;
}

LegacyOtaBridgeStoreStatus
AtomicLegacyOtaBridgeStageStore::recoverFirstWriteAuthorized(
    LegacyOtaBridgeStageBlobStore &store,
    LegacyOtaBridgeDurableStageStatus first_status,
    const VerifiedLegacyOtaBridgeEvidence &evidence,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedPrivateWorkingFrame<BridgeStageMutationWorkingFrame, 4096>
        private_frame(private_working_storage_, private_working_in_use_);
    if (!private_frame.valid()) {
        return LegacyOtaBridgeStoreStatus::ResourceLimit;
    }
    BridgeStageMutationWorkingFrame &frame = private_frame.get();
    DecodedBridgeStage &candidate = frame.candidate;
    DecodedBridgeStage &readback = frame.readback;
    uint8_t (&expected_digest)[kV5DigestBytes] = frame.expected_digest;
    uint8_t (&readback_digest)[kV5DigestBytes] = frame.readback_digest;
    ScopedWorkspaceWipe wipe(workspace, workspace_capacity);
    if (quarantined_) return LegacyOtaBridgeStoreStatus::Quarantined;
    if (!loaded_ || !first_write_torn_ || torn_slot_ > 1) {
        return LegacyOtaBridgeStoreStatus::NotLoaded;
    }
    if (!evidence.valid() ||
        (first_status != LegacyOtaBridgeDurableStageStatus::StagedExact &&
         first_status !=
            LegacyOtaBridgeDurableStageStatus::RollbackStagedExact)) {
        return LegacyOtaBridgeStoreStatus::InvalidArgument;
    }
    if (workspace == nullptr ||
        workspace_capacity < kLegacyOtaBridgeStoreRecordBytes) {
        return workspace == nullptr
            ? LegacyOtaBridgeStoreStatus::InvalidArgument
            : LegacyOtaBridgeStoreStatus::ResourceLimit;
    }
    candidate.generation = 1;
    candidate.observation.status = first_status;
    candidate.observation.identity = evidence.identity();
    if (!encodeBridgeStage(candidate, workspace, workspace_capacity)) {
        CryptoProvider::secureZero(&candidate, sizeof(candidate));
        return LegacyOtaBridgeStoreStatus::InvalidEncoding;
    }
    const ByteSpan expected_image = {
        workspace, kLegacyOtaBridgeStoreRecordBytes};
    const CryptoStatus hashed = CryptoProvider::sha256(
        &expected_image, 1, expected_digest);
    if (hashed != CryptoStatus::Ok) {
        CryptoProvider::secureZero(&candidate, sizeof(candidate));
        CryptoProvider::secureZero(expected_digest,
                                   sizeof(expected_digest));
        return hashed == CryptoStatus::ResourceLimit
            ? LegacyOtaBridgeStoreStatus::ResourceLimit
            : LegacyOtaBridgeStoreStatus::HashFailure;
    }
    const uint8_t order[2] = {torn_slot_,
                              static_cast<uint8_t>(torn_slot_ ^ 1U)};
    for (uint8_t index = 0; index < 2; ++index) {
        // Re-encode because the preceding readback destroyed workspace.
        if (!encodeBridgeStage(candidate, workspace, workspace_capacity) ||
            !store.writeLegacyBridgeSlot(
                order[index], workspace,
                kLegacyOtaBridgeStoreRecordBytes)) {
            loaded_ = false;
            quarantined_ = true;
            CryptoProvider::secureZero(&candidate, sizeof(candidate));
            CryptoProvider::secureZero(expected_digest,
                                       sizeof(expected_digest));
            return LegacyOtaBridgeStoreStatus::IoFailure;
        }
        size_t length = 0;
        if (!store.readLegacyBridgeSlot(
                order[index], workspace, workspace_capacity, length)) {
            loaded_ = false;
            quarantined_ = true;
            CryptoProvider::secureZero(&candidate, sizeof(candidate));
            CryptoProvider::secureZero(expected_digest,
                                       sizeof(expected_digest));
            return LegacyOtaBridgeStoreStatus::IoFailure;
        }
        const ByteSpan readback_image = {workspace, length};
        const bool exact = length == kLegacyOtaBridgeStoreRecordBytes &&
            CryptoProvider::sha256(
                &readback_image, 1, readback_digest) == CryptoStatus::Ok &&
            bytesEqual(expected_digest, readback_digest,
                       sizeof(expected_digest)) &&
            decodeBridgeStage(workspace, length, readback) &&
            readback.generation == 1 &&
            readback.observation.status == first_status &&
            identityEqual(readback.observation.identity,
                          candidate.observation.identity);
        CryptoProvider::secureZero(readback_digest,
                                   sizeof(readback_digest));
        CryptoProvider::secureZero(&readback, sizeof(readback));
        if (!exact) {
            loaded_ = false;
            quarantined_ = true;
            CryptoProvider::secureZero(&candidate, sizeof(candidate));
            CryptoProvider::secureZero(expected_digest,
                                       sizeof(expected_digest));
            return LegacyOtaBridgeStoreStatus::ReadbackFailure;
        }
    }
    generation_ = 1;
    active_slot_ = order[1];
    observation_ = candidate.observation;
    observation_.store_observation_serial = observation_serial_;
    observation_.torn_slot = 0xff;
    authority_root_present_ = false;
    CryptoProvider::secureZero(&authority_root_, sizeof(authority_root_));
    loaded_ = true;
    degraded_ = false;
    repair_slot_ = 0xff;
    first_write_torn_ = false;
    torn_slot_ = 0xff;
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
    return LegacyOtaBridgeStoreStatus::Ok;
}

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
LegacyOtaBridgeStoreStatus
AtomicLegacyOtaBridgeStageStore::recoverFirstWrite(
    LegacyOtaBridgeStageBlobStore &store,
    LegacyOtaBridgeDurableStageStatus first_status,
    const VerifiedLegacyOtaBridgeEvidence &evidence,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return recoverFirstWriteAuthorized(
        store, first_status, evidence, workspace, workspace_capacity);
}
#endif

LegacyOtaBridgeStoreStatus
AtomicLegacyOtaBridgeStageStore::repairRedundancy(
    LegacyOtaBridgeStageBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedPrivateWorkingFrame<BridgeStageMutationWorkingFrame, 4096>
        private_frame(private_working_storage_, private_working_in_use_);
    if (!private_frame.valid()) {
        return LegacyOtaBridgeStoreStatus::ResourceLimit;
    }
    BridgeStageMutationWorkingFrame &frame = private_frame.get();
    DecodedBridgeStage &current = frame.candidate;
    DecodedBridgeStage &readback_record = frame.readback;
    uint8_t (&expected_digest)[kV5DigestBytes] = frame.expected_digest;
    uint8_t (&readback_digest)[kV5DigestBytes] = frame.readback_digest;
    ScopedWorkspaceWipe wipe(workspace, workspace_capacity);
    if (quarantined_) return LegacyOtaBridgeStoreStatus::Quarantined;
    if (!loaded_) return LegacyOtaBridgeStoreStatus::NotLoaded;
    if (!degraded_ || repair_slot_ > 1) {
        return LegacyOtaBridgeStoreStatus::InvalidArgument;
    }
    if (workspace == nullptr ||
        workspace_capacity < kLegacyOtaBridgeStoreRecordBytes) {
        return workspace == nullptr
            ? LegacyOtaBridgeStoreStatus::InvalidArgument
            : LegacyOtaBridgeStoreStatus::ResourceLimit;
    }
    current.generation = generation_;
    current.observation = observation_;
    current.authority_root = authority_root_;
    current.authority_root_present = authority_root_present_;
    if (!encodeBridgeStage(current, workspace, workspace_capacity)) {
        CryptoProvider::secureZero(&current, sizeof(current));
        return LegacyOtaBridgeStoreStatus::InvalidEncoding;
    }
    const ByteSpan expected_image = {
        workspace, kLegacyOtaBridgeStoreRecordBytes};
    const CryptoStatus expected_hashed = CryptoProvider::sha256(
        &expected_image, 1, expected_digest);
    const bool wrote = expected_hashed == CryptoStatus::Ok &&
        store.writeLegacyBridgeSlot(
            repair_slot_, workspace, kLegacyOtaBridgeStoreRecordBytes);
    size_t readback_length = 0;
    const bool read = wrote && store.readLegacyBridgeSlot(
        repair_slot_, workspace, workspace_capacity, readback_length);
    const ByteSpan readback_image = {workspace, readback_length};
    const CryptoStatus readback_hashed = read &&
            readback_length == kLegacyOtaBridgeStoreRecordBytes
        ? CryptoProvider::sha256(&readback_image, 1, readback_digest)
        : CryptoStatus::InvalidArgument;
    const bool exact = readback_hashed == CryptoStatus::Ok &&
        bytesEqual(expected_digest, readback_digest,
                   sizeof(expected_digest)) &&
        decodeBridgeStage(workspace, readback_length, readback_record) &&
        readback_record.generation == generation_ &&
        identityEqual(readback_record.observation.identity,
                      observation_.identity);
    CryptoProvider::secureZero(&current, sizeof(current));
    CryptoProvider::secureZero(&readback_record, sizeof(readback_record));
    CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
    CryptoProvider::secureZero(readback_digest, sizeof(readback_digest));
    if (!exact) {
        quarantined_ = true;
        loaded_ = false;
        return !wrote || !read ? LegacyOtaBridgeStoreStatus::IoFailure
            : expected_hashed == CryptoStatus::ResourceLimit ||
                    readback_hashed == CryptoStatus::ResourceLimit
                ? LegacyOtaBridgeStoreStatus::ResourceLimit
                : LegacyOtaBridgeStoreStatus::ReadbackFailure;
    }
    degraded_ = false;
    repair_slot_ = 0xff;
    return LegacyOtaBridgeStoreStatus::Ok;
}

LegacyOtaBridgeStoreStatus AtomicLegacyOtaBridgeStageStore::commit(
    LegacyOtaBridgeStageBlobStore &store,
    LegacyOtaBridgeDurableStageStatus next_status,
    const LegacyOtaBridgeIdentity &identity,
    const MigrationLifecycleRootIdentity *authority_root,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedPrivateWorkingFrame<BridgeStageMutationWorkingFrame, 4096>
        private_frame(private_working_storage_, private_working_in_use_);
    if (!private_frame.valid()) {
        return LegacyOtaBridgeStoreStatus::ResourceLimit;
    }
    BridgeStageMutationWorkingFrame &frame = private_frame.get();
    DecodedBridgeStage &candidate = frame.candidate;
    DecodedBridgeStage &readback_record = frame.readback;
    uint8_t (&expected_digest)[kV5DigestBytes] = frame.expected_digest;
    uint8_t (&readback_digest)[kV5DigestBytes] = frame.readback_digest;
    ScopedWorkspaceWipe wipe(workspace, workspace_capacity);
    if (quarantined_) return LegacyOtaBridgeStoreStatus::Quarantined;
    if (!loaded_) return LegacyOtaBridgeStoreStatus::NotLoaded;
    if (first_write_torn_) {
        return LegacyOtaBridgeStoreStatus::RepairRequired;
    }
    if (degraded_) return LegacyOtaBridgeStoreStatus::RepairRequired;
    if (workspace == nullptr ||
        workspace_capacity < kLegacyOtaBridgeStoreRecordBytes) {
        return workspace == nullptr
            ? LegacyOtaBridgeStoreStatus::InvalidArgument
            : LegacyOtaBridgeStoreStatus::ResourceLimit;
    }
    if (!legacyIdentityValid(identity) || !durableStatusOnDisk(next_status)) {
        return LegacyOtaBridgeStoreStatus::InvalidArgument;
    }
    if (observation_.status != LegacyOtaBridgeDurableStageStatus::Absent &&
        !identityEqual(observation_.identity, identity)) {
        return LegacyOtaBridgeStoreStatus::IdentityMismatch;
    }
    if (observation_.status == next_status) {
        if (durableStageHasAuthorityRoot(next_status) !=
                (authority_root != nullptr) ||
            (authority_root != nullptr &&
             (!authority_root_present_ ||
              !authorityRootEqual(authority_root_, *authority_root)))) {
            return LegacyOtaBridgeStoreStatus::IdentityMismatch;
        }
        return LegacyOtaBridgeStoreStatus::Ok;
    }
    const LegacyOtaBridgeDurableStageStatus current_status =
        observation_.status;
    const bool first_record = current_status ==
        LegacyOtaBridgeDurableStageStatus::Absent;
    const bool allowed =
        (current_status == LegacyOtaBridgeDurableStageStatus::Absent &&
         (next_status == LegacyOtaBridgeDurableStageStatus::StagedExact ||
          next_status ==
            LegacyOtaBridgeDurableStageStatus::RollbackStagedExact)) ||
        (current_status == LegacyOtaBridgeDurableStageStatus::StagedExact &&
         (next_status ==
                LegacyOtaBridgeDurableStageStatus::BootstrapCompletedExact ||
          next_status ==
                LegacyOtaBridgeDurableStageStatus::RollbackStagedExact)) ||
        (current_status ==
                LegacyOtaBridgeDurableStageStatus::RollbackStagedExact &&
         next_status ==
                LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact) ||
        (current_status ==
                LegacyOtaBridgeDurableStageStatus::BootstrapCompletedExact &&
         next_status ==
                LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact) ||
        (current_status ==
                LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact &&
         next_status ==
                LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact);
    if (!allowed ||
        (durableStageHasAuthorityRoot(next_status) !=
         (authority_root != nullptr)) ||
        ((current_status ==
                LegacyOtaBridgeDurableStageStatus::BootstrapCompletedExact ||
          current_status ==
                LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact) &&
         (!authority_root_present_ || authority_root == nullptr ||
          !authorityRootEqual(authority_root_, *authority_root)))) {
        return LegacyOtaBridgeStoreStatus::IllegalTransition;
    }
    if (generation_ == UINT64_MAX) {
        return LegacyOtaBridgeStoreStatus::GenerationExhausted;
    }
    candidate.generation = generation_ + 1U;
    candidate.observation.status = next_status;
    candidate.observation.identity = identity;
    candidate.authority_root_present = authority_root != nullptr;
    if (authority_root != nullptr) candidate.authority_root = *authority_root;
    if (!encodeBridgeStage(candidate, workspace, workspace_capacity)) {
        CryptoProvider::secureZero(&candidate, sizeof(candidate));
        return LegacyOtaBridgeStoreStatus::InvalidEncoding;
    }
    const ByteSpan expected_image = {
        workspace, kLegacyOtaBridgeStoreRecordBytes};
    const CryptoStatus expected_hashed = CryptoProvider::sha256(
        &expected_image, 1, expected_digest);
    const uint8_t target_slot = observation_.status ==
            LegacyOtaBridgeDurableStageStatus::Absent
        ? 0U : static_cast<uint8_t>(active_slot_ ^ 1U);
    const bool wrote = expected_hashed == CryptoStatus::Ok &&
        store.writeLegacyBridgeSlot(
            target_slot, workspace, kLegacyOtaBridgeStoreRecordBytes);
    size_t readback_length = 0;
    const bool read = wrote && store.readLegacyBridgeSlot(
        target_slot, workspace, workspace_capacity, readback_length);
    const ByteSpan readback_image = {workspace, readback_length};
    const CryptoStatus readback_hashed = read &&
            readback_length == kLegacyOtaBridgeStoreRecordBytes
        ? CryptoProvider::sha256(&readback_image, 1, readback_digest)
        : CryptoStatus::InvalidArgument;
    const bool exact = readback_hashed == CryptoStatus::Ok &&
        bytesEqual(expected_digest, readback_digest,
                   sizeof(expected_digest)) &&
        decodeBridgeStage(workspace, readback_length, readback_record) &&
        readback_record.generation == candidate.generation &&
        readback_record.observation.status == next_status &&
        identityEqual(readback_record.observation.identity, identity) &&
        (authority_root == nullptr ||
         (readback_record.authority_root_present &&
          authorityRootEqual(readback_record.authority_root,
                             *authority_root)));
    CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
    CryptoProvider::secureZero(readback_digest, sizeof(readback_digest));
    if (!exact) {
        CryptoProvider::secureZero(&candidate, sizeof(candidate));
        CryptoProvider::secureZero(&readback_record,
                                   sizeof(readback_record));
        quarantined_ = true;
        loaded_ = false;
        return !wrote || !read ? LegacyOtaBridgeStoreStatus::IoFailure
            : expected_hashed == CryptoStatus::ResourceLimit ||
                    readback_hashed == CryptoStatus::ResourceLimit
                ? LegacyOtaBridgeStoreStatus::ResourceLimit
                : LegacyOtaBridgeStoreStatus::ReadbackFailure;
    }
    active_slot_ = target_slot;
    generation_ = candidate.generation;
    observation_ = candidate.observation;
    authority_root_ = candidate.authority_root;
    authority_root_present_ = candidate.authority_root_present;
    degraded_ = first_record;
    repair_slot_ = first_record
        ? static_cast<uint8_t>(target_slot ^ 1U) : 0xff;
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    CryptoProvider::secureZero(&readback_record, sizeof(readback_record));
    return LegacyOtaBridgeStoreStatus::Ok;
}

LegacyOtaBridgeStoreStatus
AtomicLegacyOtaBridgeStageStore::stageCompatibility(
    LegacyOtaBridgeStageBlobStore &store,
    const VerifiedLegacyOtaBridgeEvidence &evidence,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (!evidence.valid()) return LegacyOtaBridgeStoreStatus::InvalidArgument;
    return commit(store, LegacyOtaBridgeDurableStageStatus::StagedExact,
                  evidence.identity(), nullptr, workspace,
                  workspace_capacity);
}

LegacyOtaBridgeStoreStatus AtomicLegacyOtaBridgeStageStore::stageRollback(
    LegacyOtaBridgeStageBlobStore &store,
    const VerifiedLegacyOtaBridgeEvidence &evidence,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (!evidence.valid()) return LegacyOtaBridgeStoreStatus::InvalidArgument;
    return commit(store,
                  LegacyOtaBridgeDurableStageStatus::RollbackStagedExact,
                  evidence.identity(), nullptr, workspace,
                  workspace_capacity);
}

LegacyOtaBridgeStoreStatus
AtomicLegacyOtaBridgeStageStore::completeCompatibility(
    LegacyOtaBridgeStageBlobStore &store,
    const LegacyOtaBridgeIdentity &identity,
    const MigrationLifecycleRootIdentity &authority_root,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return commit(
        store,
        LegacyOtaBridgeDurableStageStatus::BootstrapCompletedExact,
        identity, &authority_root, workspace, workspace_capacity);
}

LegacyOtaBridgeStoreStatus
AtomicLegacyOtaBridgeStageStore::consumeCompatibility(
    LegacyOtaBridgeStageBlobStore &store,
    const LegacyOtaBridgeIdentity &identity,
    const MigrationLifecycleRootIdentity &authority_root,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return commit(
        store,
        LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact,
        identity, &authority_root, workspace, workspace_capacity);
}

LegacyOtaBridgeStoreStatus
AtomicLegacyOtaBridgeStageStore::completeRollback(
    LegacyOtaBridgeStageBlobStore &store,
    const LegacyOtaBridgeIdentity &identity,
    const MigrationLifecycleRootIdentity &authority_root,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return commit(store,
                  LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact,
                  identity, &authority_root, workspace, workspace_capacity);
}

LegacyOtaBridgeStoreStatus
AtomicLegacyOtaBridgeStageStore::consumeRollback(
    LegacyOtaBridgeStageBlobStore &store,
    const LegacyOtaBridgeIdentity &identity,
    const MigrationLifecycleRootIdentity &authority_root,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return commit(
        store,
        LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact,
        identity, &authority_root, workspace, workspace_capacity);
}

bool AtomicLegacyOtaBridgeStageStore::loaded() const { return loaded_; }
bool AtomicLegacyOtaBridgeStageStore::degraded() const { return degraded_; }
bool AtomicLegacyOtaBridgeStageStore::quarantined() const {
    return quarantined_;
}

VerifiedLegacyOtaBridgeAction::VerifiedLegacyOtaBridgeAction()
    : valid_(false), action_(LegacyOtaBridgeAction::Quarantine),
      purpose_(LegacyOtaBridgeActionPurpose::NormalMutation), identity_{},
      first_status_(LegacyOtaBridgeDurableStageStatus::Absent),
      torn_slot_(0xff), store_observation_serial_(0), boot_session_nonce_(0),
      observation_sequence_(0), issuer_serial_(0), issuer_(nullptr) {}

VerifiedLegacyOtaBridgeAction::~VerifiedLegacyOtaBridgeAction() { clear(); }

void VerifiedLegacyOtaBridgeAction::clear() {
    valid_ = false;
    action_ = LegacyOtaBridgeAction::Quarantine;
    purpose_ = LegacyOtaBridgeActionPurpose::NormalMutation;
    CryptoProvider::secureZero(&identity_, sizeof(identity_));
    first_status_ = LegacyOtaBridgeDurableStageStatus::Absent;
    torn_slot_ = 0xff;
    store_observation_serial_ = 0;
    boot_session_nonce_ = 0;
    observation_sequence_ = 0;
    issuer_serial_ = 0;
    issuer_ = nullptr;
}

bool VerifiedLegacyOtaBridgeAction::valid() const { return valid_; }

bool VerifiedLegacyOtaBridgeAction::takeForPristineAuthority(
    LegacyOtaBridgeAction expected_action,
    LegacyOtaBridgeActionPurpose expected_purpose,
    LegacyOtaBridgeIdentity &identity,
    LegacyOtaBridgeDurableStageStatus &first_status,
    uint8_t &torn_slot,
    uint64_t &store_observation_serial,
    uint64_t &boot_session_nonce,
    uint64_t &observation_sequence,
    uint64_t &issuer_serial
) {
    CryptoProvider::secureZero(&identity, sizeof(identity));
    first_status = LegacyOtaBridgeDurableStageStatus::Absent;
    torn_slot = 0xff;
    store_observation_serial = 0;
    boot_session_nonce = 0;
    observation_sequence = 0;
    issuer_serial = 0;
    LegacyOtaBridgeActionIssuer *const issuer = issuer_;
    return issuer != nullptr && issuer->consume(
        *this, expected_action, expected_purpose, identity, first_status,
        torn_slot, store_observation_serial, boot_session_nonce,
        observation_sequence, issuer_serial);
}

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
LegacyOtaBridgeAction
VerifiedLegacyOtaBridgeAction::actionForTesting() const { return action_; }
LegacyOtaBridgeActionPurpose
VerifiedLegacyOtaBridgeAction::purposeForTesting() const { return purpose_; }
uint64_t VerifiedLegacyOtaBridgeAction::bootSessionNonceForTesting() const {
    return boot_session_nonce_;
}
uint64_t VerifiedLegacyOtaBridgeAction::observationSequenceForTesting() const {
    return observation_sequence_;
}
bool VerifiedLegacyOtaBridgeAction::takeForTesting(
    VerifiedLegacyOtaBridgeAction &proof,
    LegacyOtaBridgeAction expected_action,
    LegacyOtaBridgeActionPurpose expected_purpose,
    LegacyOtaBridgeIdentity &identity,
    LegacyOtaBridgeDurableStageStatus &first_status,
    uint8_t &torn_slot,
    uint64_t &store_observation_serial,
    uint64_t &boot_session_nonce,
    uint64_t &observation_sequence,
    uint64_t &issuer_serial
) {
    return proof.takeForPristineAuthority(
        expected_action, expected_purpose, identity, first_status, torn_slot,
        store_observation_serial, boot_session_nonce, observation_sequence,
        issuer_serial);
}
#endif

LegacyOtaBridgeActionIssuer::LegacyOtaBridgeActionIssuer()
    : boot_session_nonce_(0), last_observation_sequence_(0),
      next_issuer_serial_(0), outstanding_issuer_serial_(0), started_(false),
      quarantined_(false) {}

LegacyOtaBridgeActionIssuer::~LegacyOtaBridgeActionIssuer() {
    boot_session_nonce_ = 0;
    last_observation_sequence_ = 0;
    next_issuer_serial_ = 0;
    outstanding_issuer_serial_ = 0;
    started_ = false;
    quarantined_ = true;
}

bool LegacyOtaBridgeActionIssuer::beginBootSession(
    uint64_t nonzero_boot_session_nonce
) {
    if (nonzero_boot_session_nonce == 0 || started_ || quarantined_) {
        quarantined_ = true;
        return false;
    }
    boot_session_nonce_ = nonzero_boot_session_nonce;
    last_observation_sequence_ = 0;
    next_issuer_serial_ = 0;
    outstanding_issuer_serial_ = 0;
    started_ = true;
    quarantined_ = false;
    return true;
}

bool LegacyOtaBridgeActionIssuer::issue(
    uint64_t observation_sequence,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    const VerifiedLegacyOtaBridgeEvidence *prepared_evidence,
    const LegacyOtaBridgeDurableStageObservation &durable_stage,
    VerifiedLegacyOtaBridgeAction &output,
    LegacyOtaBridgeDecision &selected_decision
) {
    output.clear();
    selected_decision = decision(
        LegacyOtaBridgeAction::Quarantine,
        LegacyOtaBridgeReason::ObservationIncomplete);
    if (quarantined_ || !started_ || observation.status !=
            OtaObservationStatus::Complete ||
        observation.current_boot_session_nonce != boot_session_nonce_) {
        quarantined_ = true;
        return false;
    }
    if (observation_sequence == 0 ||
        observation_sequence <= last_observation_sequence_) {
        return false;
    }
    last_observation_sequence_ = observation_sequence;
    LegacyOtaBridgeDurableStageObservation reconciled_stage = durable_stage;
    LegacyOtaBridgeActionPurpose purpose =
        LegacyOtaBridgeActionPurpose::NormalMutation;
    if (durable_stage.status ==
            LegacyOtaBridgeDurableStageStatus::FirstWriteTorn) {
        if (durable_stage.torn_slot > 1 ||
            durable_stage.store_observation_serial == 0) {
            quarantined_ = true;
            return false;
        }
        reconciled_stage.status = LegacyOtaBridgeDurableStageStatus::Absent;
        CryptoProvider::secureZero(
            &reconciled_stage.identity, sizeof(reconciled_stage.identity));
    }
    selected_decision = reconcileLegacyOtaBridge(
        journal, observation, prepared_evidence, reconciled_stage);
    if (durable_stage.status ==
            LegacyOtaBridgeDurableStageStatus::FirstWriteTorn) {
        if (selected_decision.action ==
                LegacyOtaBridgeAction::StageCompatibilityBootstrap) {
            purpose = LegacyOtaBridgeActionPurpose::
                RecoverFirstCompatibilityWrite;
        } else if (selected_decision.action ==
                       LegacyOtaBridgeAction::StageRollback) {
            purpose =
                LegacyOtaBridgeActionPurpose::RecoverFirstRollbackWrite;
        } else {
            quarantined_ = true;
            return false;
        }
    }
    if (!pristineMutationAction(selected_decision.action) ||
        next_issuer_serial_ == UINT64_MAX) {
        if (next_issuer_serial_ == UINT64_MAX ||
            selected_decision.action == LegacyOtaBridgeAction::Quarantine) {
            quarantined_ = true;
        }
        return false;
    }

    const LegacyOtaBridgeIdentity *identity = nullptr;
    if (actionUsesPreparedEvidence(selected_decision.action)) {
        if (prepared_evidence == nullptr || !prepared_evidence->valid()) {
            quarantined_ = true;
            return false;
        }
        identity = &prepared_evidence->identity();
    } else {
        if (!durableStatusOnDisk(durable_stage.status) ||
            !legacyIdentityValid(durable_stage.identity)) {
            quarantined_ = true;
            return false;
        }
        identity = &durable_stage.identity;
    }
    if (durableStatusOnDisk(durable_stage.status) &&
        !identityEqual(*identity, durable_stage.identity)) {
        quarantined_ = true;
        return false;
    }

    ++next_issuer_serial_;
    outstanding_issuer_serial_ = next_issuer_serial_;
    output.valid_ = true;
    output.action_ = selected_decision.action;
    output.purpose_ = purpose;
    output.identity_ = *identity;
    output.first_status_ = purpose ==
            LegacyOtaBridgeActionPurpose::RecoverFirstCompatibilityWrite
        ? LegacyOtaBridgeDurableStageStatus::StagedExact
        : purpose ==
                LegacyOtaBridgeActionPurpose::RecoverFirstRollbackWrite
            ? LegacyOtaBridgeDurableStageStatus::RollbackStagedExact
            : LegacyOtaBridgeDurableStageStatus::Absent;
    output.torn_slot_ = purpose ==
            LegacyOtaBridgeActionPurpose::NormalMutation
        ? 0xff : durable_stage.torn_slot;
    output.store_observation_serial_ = purpose ==
            LegacyOtaBridgeActionPurpose::NormalMutation
        ? 0 : durable_stage.store_observation_serial;
    output.boot_session_nonce_ = boot_session_nonce_;
    output.observation_sequence_ = observation_sequence;
    output.issuer_serial_ = next_issuer_serial_;
    output.issuer_ = this;
    return true;
}

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
bool LegacyOtaBridgeActionIssuer::sealForTesting(
    LegacyOtaBridgeAction action,
    LegacyOtaBridgeActionPurpose purpose,
    const LegacyOtaBridgeIdentity &identity,
    LegacyOtaBridgeDurableStageStatus first_status,
    uint8_t torn_slot,
    uint64_t store_observation_serial,
    uint64_t boot_session_nonce,
    uint64_t observation_sequence,
    VerifiedLegacyOtaBridgeAction &output
) {
    output.clear();
    if (quarantined_ || boot_session_nonce == 0 || observation_sequence == 0 ||
        !pristineMutationAction(action) || !legacyIdentityValid(identity) ||
        !recoveryPurposeValid(
            purpose, action, first_status, torn_slot,
            store_observation_serial)) {
        return false;
    }
    if (!started_) {
        if (!beginBootSession(boot_session_nonce)) return false;
    } else if (boot_session_nonce_ != boot_session_nonce) {
        return false;
    }
    if (observation_sequence <= last_observation_sequence_ ||
        next_issuer_serial_ == UINT64_MAX) {
        return false;
    }
    last_observation_sequence_ = observation_sequence;
    ++next_issuer_serial_;
    outstanding_issuer_serial_ = next_issuer_serial_;
    output.valid_ = true;
    output.action_ = action;
    output.purpose_ = purpose;
    output.identity_ = identity;
    output.first_status_ = first_status;
    output.torn_slot_ = torn_slot;
    output.store_observation_serial_ = store_observation_serial;
    output.boot_session_nonce_ = boot_session_nonce;
    output.observation_sequence_ = observation_sequence;
    output.issuer_serial_ = next_issuer_serial_;
    output.issuer_ = this;
    return true;
}
#endif

bool LegacyOtaBridgeActionIssuer::consume(
    VerifiedLegacyOtaBridgeAction &proof,
    LegacyOtaBridgeAction expected_action,
    LegacyOtaBridgeActionPurpose expected_purpose,
    LegacyOtaBridgeIdentity &identity,
    LegacyOtaBridgeDurableStageStatus &first_status,
    uint8_t &torn_slot,
    uint64_t &store_observation_serial,
    uint64_t &boot_session_nonce,
    uint64_t &observation_sequence,
    uint64_t &issuer_serial
) {
    const uint64_t proof_serial = proof.issuer_serial_;
    const bool current = proof.valid_ && proof.issuer_ == this && started_ &&
        !quarantined_ && proof_serial != 0 &&
        proof_serial == outstanding_issuer_serial_ &&
        proof_serial == next_issuer_serial_ &&
        proof.action_ == expected_action &&
        proof.purpose_ == expected_purpose &&
        proof.boot_session_nonce_ == boot_session_nonce_ &&
        proof.observation_sequence_ == last_observation_sequence_ &&
        legacyIdentityValid(proof.identity_) && recoveryPurposeValid(
            proof.purpose_, proof.action_, proof.first_status_,
            proof.torn_slot_, proof.store_observation_serial_);
    if (current) {
        identity = proof.identity_;
        first_status = proof.first_status_;
        torn_slot = proof.torn_slot_;
        store_observation_serial = proof.store_observation_serial_;
        boot_session_nonce = proof.boot_session_nonce_;
        observation_sequence = proof.observation_sequence_;
        issuer_serial = proof_serial;
        outstanding_issuer_serial_ = 0;
    }
    // A stale proof never clears a newer outstanding serial.
    proof.clear();
    return current;
}

bool LegacyOtaBridgeActionIssuer::quarantined() const {
    return quarantined_;
}
uint64_t AtomicLegacyOtaBridgeStageStore::generation() const {
    return generation_;
}
const LegacyOtaBridgeDurableStageObservation &
AtomicLegacyOtaBridgeStageStore::observation() const {
    return observation_;
}
const MigrationLifecycleRootIdentity *
AtomicLegacyOtaBridgeStageStore::completedAuthorityRoot() const {
    return authority_root_present_ ? &authority_root_ : nullptr;
}

LegacyOtaBridgeDecision reconcileLegacyOtaBridge(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    const VerifiedLegacyOtaBridgeEvidence *prepared_evidence,
    const LegacyOtaBridgeDurableStageObservation &durable_stage
) {
    if (journal.phase != OtaJournalPhase::None) {
        return durable_stage.status ==
                    LegacyOtaBridgeDurableStageStatus::Absent ||
                durable_stage.status ==
                    LegacyOtaBridgeDurableStageStatus::
                        BootstrapConsumedExact
            ? decision(LegacyOtaBridgeAction::NotApplicable,
                       LegacyOtaBridgeReason::NotLegacyPending)
            : decision(LegacyOtaBridgeAction::Quarantine,
                       LegacyOtaBridgeReason::DurableStageMismatch);
    }
    if (journal.schema_version != kOtaJournalSchemaVersion ||
        journal.generation == UINT64_MAX ||
        validateOtaJournalRecord(journal) != OtaJournalStatus::Ok) {
        return decision(LegacyOtaBridgeAction::Quarantine,
                        LegacyOtaBridgeReason::ObservationIncomplete);
    }
    if (durable_stage.status ==
            LegacyOtaBridgeDurableStageStatus::ReadFailure ||
        durable_stage.status ==
            LegacyOtaBridgeDurableStageStatus::Mismatched) {
        return decision(LegacyOtaBridgeAction::Quarantine,
                        LegacyOtaBridgeReason::DurableStageMismatch);
    }
    if (durable_stage.status !=
            LegacyOtaBridgeDurableStageStatus::Absent &&
        !durableStatusOnDisk(durable_stage.status)) {
        return decision(LegacyOtaBridgeAction::Quarantine,
                        LegacyOtaBridgeReason::DurableStageMismatch);
    }
    if (durable_stage.status ==
            LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact) {
        return decision(LegacyOtaBridgeAction::NotApplicable,
                        LegacyOtaBridgeReason::NotLegacyPending);
    }

    const bool pending = observation.protected_state.status ==
            OtaProtectedStateStatus::Loaded &&
        observation.protected_state.ota_pending_confirmation;
    if (pending) {
        if (durable_stage.status ==
                LegacyOtaBridgeDurableStageStatus::RollbackStagedExact &&
            rolledBackPendingStateMatches(
                observation, durable_stage.identity)) {
            return decision(
                LegacyOtaBridgeAction::ClearRolledBackPendingState);
        }
        if (prepared_evidence == nullptr || !prepared_evidence->valid() ||
            !precommitObservationValid(journal, observation) ||
            !precommitObservationMatchesIdentity(
                observation, prepared_evidence->identity())) {
            return decision(LegacyOtaBridgeAction::Quarantine,
                            LegacyOtaBridgeReason::ObservationIncomplete);
        }
        const LegacyOtaBridgeIdentity &identity =
            prepared_evidence->identity();
        if (durable_stage.status ==
                LegacyOtaBridgeDurableStageStatus::Absent) {
            return observation.local_health == OtaLocalHealth::Failed &&
                    observation.running_state ==
                        OtaPlatformImageState::PendingVerify
                ? decision(LegacyOtaBridgeAction::StageRollback,
                           LegacyOtaBridgeReason::LocalHealthFailed)
                : observation.local_health == OtaLocalHealth::Passed
                    ? decision(
                        LegacyOtaBridgeAction::StageCompatibilityBootstrap)
                    : decision(LegacyOtaBridgeAction::Quarantine,
                               LegacyOtaBridgeReason::ObservationIncomplete);
        }
        if (!identityEqual(identity, durable_stage.identity)) {
            return decision(LegacyOtaBridgeAction::Quarantine,
                            LegacyOtaBridgeReason::DurableStageMismatch);
        }
        if (durable_stage.status ==
                LegacyOtaBridgeDurableStageStatus::RollbackStagedExact) {
            return observation.running_state ==
                    OtaPlatformImageState::PendingVerify
                ? decision(LegacyOtaBridgeAction::RollbackRunningImage,
                           LegacyOtaBridgeReason::LocalHealthFailed)
                : decision(LegacyOtaBridgeAction::Quarantine,
                           LegacyOtaBridgeReason::ImageMismatch);
        }
        if (durable_stage.status !=
                LegacyOtaBridgeDurableStageStatus::StagedExact) {
            return decision(LegacyOtaBridgeAction::Quarantine,
                            LegacyOtaBridgeReason::DurableStageMismatch);
        }
        if (observation.local_health == OtaLocalHealth::Failed) {
            return observation.running_state ==
                    OtaPlatformImageState::PendingVerify
                ? decision(LegacyOtaBridgeAction::StageRollback,
                           LegacyOtaBridgeReason::LocalHealthFailed)
                : decision(LegacyOtaBridgeAction::Quarantine,
                           LegacyOtaBridgeReason::LocalHealthFailed);
        }
        if (observation.local_health != OtaLocalHealth::Passed) {
            return decision(LegacyOtaBridgeAction::Quarantine,
                            LegacyOtaBridgeReason::ObservationIncomplete);
        }
        return observation.running_state ==
                OtaPlatformImageState::PendingVerify
            ? decision(LegacyOtaBridgeAction::MarkRunningImageValid)
            : observation.running_state == OtaPlatformImageState::Valid
                ? decision(
                    LegacyOtaBridgeAction::CommitConfirmedProtectedState)
                : decision(LegacyOtaBridgeAction::Quarantine,
                           LegacyOtaBridgeReason::ImageMismatch);
    }

    if (durable_stage.status ==
            LegacyOtaBridgeDurableStageStatus::Absent) {
        return decision(LegacyOtaBridgeAction::NotApplicable,
                        LegacyOtaBridgeReason::NotLegacyPending);
    }
    if (durable_stage.status ==
            LegacyOtaBridgeDurableStageStatus::RollbackStagedExact) {
        return rolledBackClearedStateMatches(
                observation, durable_stage.identity)
            ? decision(LegacyOtaBridgeAction::FinalizeRolledBackBootstrap)
            : decision(LegacyOtaBridgeAction::Quarantine,
                       LegacyOtaBridgeReason::ProtectedStateMismatch);
    }
    if (durable_stage.status ==
            LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact) {
        return rolledBackClearedStateMatches(
                observation, durable_stage.identity)
            ? decision(LegacyOtaBridgeAction::FinalizeRolledBackBootstrap)
            : decision(LegacyOtaBridgeAction::Quarantine,
                       LegacyOtaBridgeReason::ProtectedStateMismatch);
    }
    if (!completedStateMatches(observation, durable_stage.identity)) {
        return decision(LegacyOtaBridgeAction::Quarantine,
                        LegacyOtaBridgeReason::ProtectedStateMismatch);
    }
    return decision(LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap);
}

LegacyOtaBridgeCoordinator::LegacyOtaBridgeCoordinator()
    : boot_session_nonce_(0), last_observation_sequence_(0),
      started_(false), quarantined_(false) {}

bool LegacyOtaBridgeCoordinator::beginBootSession(
    uint64_t nonzero_boot_session_nonce
) {
    if (nonzero_boot_session_nonce == 0 || started_ || quarantined_) {
        quarantined_ = true;
        return false;
    }
    boot_session_nonce_ = nonzero_boot_session_nonce;
    last_observation_sequence_ = 0;
    started_ = true;
    quarantined_ = false;
    return true;
}

LegacyOtaBridgeCoordinatorResult LegacyOtaBridgeCoordinator::step(
    uint64_t observation_sequence,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    const VerifiedLegacyOtaBridgeEvidence *prepared_evidence,
    const LegacyOtaBridgeDurableStageObservation &durable_stage,
    LegacyOtaBridgePlatformOps &platform
) {
    const LegacyOtaBridgeDecision fallback = decision(
        LegacyOtaBridgeAction::Quarantine,
        LegacyOtaBridgeReason::ObservationIncomplete);
    if (quarantined_) {
        return {LegacyOtaBridgeCoordinatorStatus::Quarantined,
                fallback, false, false};
    }
    if (!started_ || observation.current_boot_session_nonce !=
            boot_session_nonce_) {
        quarantined_ = true;
        return {LegacyOtaBridgeCoordinatorStatus::InvalidBootSession,
                fallback, false, false};
    }
    if (observation_sequence == 0 || observation_sequence <=
            last_observation_sequence_) {
        return {LegacyOtaBridgeCoordinatorStatus::AwaitingFreshObservation,
                fallback, false, false};
    }
    last_observation_sequence_ = observation_sequence;
    const LegacyOtaBridgeDecision reconciled = reconcileLegacyOtaBridge(
        journal, observation, prepared_evidence, durable_stage);
    bool attempted = false;
    bool succeeded = false;
    switch (reconciled.action) {
        case LegacyOtaBridgeAction::NotApplicable:
        case LegacyOtaBridgeAction::ContinueNormalBoot:
            return {LegacyOtaBridgeCoordinatorStatus::Ok, reconciled,
                    false, false};
        case LegacyOtaBridgeAction::StageCompatibilityBootstrap:
            attempted = true;
            succeeded = prepared_evidence != nullptr &&
                prepared_evidence->valid() &&
                platform.stageCompatibilityBootstrap(*prepared_evidence);
            break;
        case LegacyOtaBridgeAction::StageRollback:
            attempted = true;
            succeeded = prepared_evidence != nullptr &&
                prepared_evidence->valid() &&
                platform.stageLegacyRollback(*prepared_evidence);
            break;
        case LegacyOtaBridgeAction::MarkRunningImageValid:
            attempted = true;
            succeeded = prepared_evidence != nullptr &&
                prepared_evidence->valid() &&
                platform.markLegacyRunningImageValid(*prepared_evidence);
            break;
        case LegacyOtaBridgeAction::CommitConfirmedProtectedState:
            attempted = true;
            succeeded = prepared_evidence != nullptr &&
                prepared_evidence->valid() &&
                platform.commitLegacyConfirmedProtectedState(
                    *prepared_evidence);
            break;
        case LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap:
            attempted = true;
            succeeded = platform.finalizeCompatibilityBootstrap(
                durable_stage.identity);
            break;
        case LegacyOtaBridgeAction::ClearRolledBackPendingState:
            attempted = true;
            succeeded = platform.clearRolledBackLegacyPendingState(
                durable_stage.identity);
            break;
        case LegacyOtaBridgeAction::FinalizeRolledBackBootstrap:
            attempted = true;
            succeeded = platform.finalizeRolledBackBootstrap(
                durable_stage.identity);
            break;
        case LegacyOtaBridgeAction::RollbackRunningImage:
            attempted = true;
            succeeded = prepared_evidence != nullptr &&
                prepared_evidence->valid() &&
                platform.rollbackLegacyRunningImageAndReboot(
                    *prepared_evidence);
            break;
        case LegacyOtaBridgeAction::Quarantine:
            quarantined_ = true;
            return {LegacyOtaBridgeCoordinatorStatus::Quarantined,
                    reconciled, false, false};
    }
    if (!succeeded) quarantined_ = true;
    return {succeeded ? LegacyOtaBridgeCoordinatorStatus::Ok
                      : LegacyOtaBridgeCoordinatorStatus::PlatformFailure,
            reconciled, attempted, succeeded};
}

bool LegacyOtaBridgeCoordinator::quarantined() const { return quarantined_; }

} // namespace production
} // namespace rangelink
