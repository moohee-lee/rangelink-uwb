#include "rangelink_production/migration_operational_intent.h"

#include <memory>
#include <new>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/private_working_frame.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kMagic[4] = {'R', 'L', 'O', 'I'};
constexpr size_t kTargetOffset = 120;
constexpr size_t kTargetBytes = 191;
constexpr size_t kOtaPublicKeyDigestOffset = kTargetOffset + kTargetBytes;
constexpr size_t kRecordDigestOffset = 348;
constexpr size_t kRecordCrcOffset = 380;
constexpr uint16_t kReleasePlanProjectionSchemaVersion = 1;
constexpr uint8_t kReleasePlanDigestDomain[] =
    "RangeLink-v2/migration-operational-release-plan-v1";
constexpr size_t kReleasePlanCanonicalBytes = 359;

class ScopedWorkspaceWipe final {
public:
    ScopedWorkspaceWipe(uint8_t *workspace, size_t capacity)
        : workspace_(workspace), length_(workspace == nullptr ? 0U
              : (capacity < kMigrationOperationalIntentWorkspaceBytes
                    ? capacity
                    : kMigrationOperationalIntentWorkspaceBytes)) {}
    ~ScopedWorkspaceWipe() {
        if (workspace_ != nullptr && length_ != 0) {
            CryptoProvider::secureZero(workspace_, length_);
        }
    }
    ScopedWorkspaceWipe(const ScopedWorkspaceWipe &) = delete;
    ScopedWorkspaceWipe &operator=(const ScopedWorkspaceWipe &) = delete;

private:
    uint8_t *workspace_;
    size_t length_;
};

class ScopedStageInputSnapshots final {
public:
    ScopedStageInputSnapshots(
        const OtaManifestV2 &manifest_value,
        const OtaV2VerificationContext &context_value,
        const OtaTransactionContractInput &transaction_value,
        const MigrationAuthorityRecord &current_value,
        const MigrationAuthorityRecord &next_value
    ) : manifest(manifest_value), context(context_value),
        transaction(transaction_value), current(current_value),
        next(next_value) {}

    ~ScopedStageInputSnapshots() {
        CryptoProvider::secureZero(&manifest, sizeof(manifest));
        CryptoProvider::secureZero(&context, sizeof(context));
        CryptoProvider::secureZero(&transaction, sizeof(transaction));
        CryptoProvider::secureZero(&current, sizeof(current));
        CryptoProvider::secureZero(&next, sizeof(next));
    }

    ScopedStageInputSnapshots(const ScopedStageInputSnapshots &) = delete;
    ScopedStageInputSnapshots &operator=(
        const ScopedStageInputSnapshots &
    ) = delete;

    OtaManifestV2 manifest;
    OtaV2VerificationContext context;
    OtaTransactionContractInput transaction;
    MigrationAuthorityRecord current;
    MigrationAuthorityRecord next;
};

// stageVerifiedPlan is called during the boot/migration path, where placing
// all five immutable inputs on the task stack would consume almost half of a
// typical ESP task stack.  The caller already lends an exact V5 capsule-sized
// scratch buffer.  Only its first kReleasePlanCanonicalBytes are used by the
// release-plan codec, so reserve an aligned window at the opposite end for
// the immutable entry snapshots.  The placed object is explicitly destroyed
// before ScopedWorkspaceWipe clears the entire contractual scratch region.
constexpr size_t kStageSnapshotTailWindowBytes =
    sizeof(ScopedStageInputSnapshots) +
    alignof(ScopedStageInputSnapshots) - 1U;
static_assert(
    kMigrationOperationalIntentWorkspaceBytes >=
        kReleasePlanCanonicalBytes + kStageSnapshotTailWindowBytes,
    "V5 scratch must keep release-plan and input-snapshot regions disjoint"
);

class ScopedPlacedStageInputSnapshots final {
public:
    ScopedPlacedStageInputSnapshots()
        : snapshots_(nullptr), front_capacity_(0) {}

    ~ScopedPlacedStageInputSnapshots() {
        if (snapshots_ != nullptr) {
            snapshots_->~ScopedStageInputSnapshots();
            snapshots_ = nullptr;
        }
        front_capacity_ = 0;
    }

    ScopedPlacedStageInputSnapshots(
        const ScopedPlacedStageInputSnapshots &) = delete;
    ScopedPlacedStageInputSnapshots &operator=(
        const ScopedPlacedStageInputSnapshots &) = delete;

    MigrationOperationalIntentStatus construct(
        uint8_t *workspace,
        size_t workspace_capacity,
        const OtaManifestV2 &manifest_value,
        const OtaV2VerificationContext &context_value,
        const OtaTransactionContractInput &transaction_value,
        const MigrationAuthorityRecord &current_value,
        const MigrationAuthorityRecord &next_value
    ) {
        if (snapshots_ != nullptr || workspace == nullptr ||
            workspace_capacity <
                kMigrationOperationalIntentWorkspaceBytes) {
            return MigrationOperationalIntentStatus::ResourceLimit;
        }

        uint8_t *const release_plan_end =
            workspace + kReleasePlanCanonicalBytes;
        uint8_t *const scratch_end =
            workspace + kMigrationOperationalIntentWorkspaceBytes;
        void *candidate = scratch_end - kStageSnapshotTailWindowBytes;
        size_t available = kStageSnapshotTailWindowBytes;
        void *const storage = std::align(
            alignof(ScopedStageInputSnapshots),
            sizeof(ScopedStageInputSnapshots), candidate, available);
        uint8_t *const storage_bytes =
            static_cast<uint8_t *>(storage);
        if (storage_bytes == nullptr || storage_bytes < release_plan_end ||
            available < sizeof(ScopedStageInputSnapshots) ||
            static_cast<size_t>(scratch_end - storage_bytes) <
                sizeof(ScopedStageInputSnapshots)) {
            return MigrationOperationalIntentStatus::ResourceLimit;
        }
        snapshots_ = ::new (storage) ScopedStageInputSnapshots(
            manifest_value, context_value, transaction_value,
            current_value, next_value);
        front_capacity_ = static_cast<size_t>(storage_bytes - workspace);
        return MigrationOperationalIntentStatus::Ok;
    }

    ScopedStageInputSnapshots &get() { return *snapshots_; }
    size_t frontCapacity() const { return front_capacity_; }

private:
    ScopedStageInputSnapshots *snapshots_;
    size_t front_capacity_;
};

bool rangesOverlap(
    const void *left,
    size_t left_length,
    const void *right,
    size_t right_length
) {
    if (left == nullptr || right == nullptr || left_length == 0U ||
        right_length == 0U) {
        return false;
    }
    const uintptr_t left_begin = reinterpret_cast<uintptr_t>(left);
    const uintptr_t right_begin = reinterpret_cast<uintptr_t>(right);
    if (left_begin > UINTPTR_MAX - left_length ||
        right_begin > UINTPTR_MAX - right_length) {
        return true;
    }
    const uintptr_t left_end = left_begin + left_length;
    const uintptr_t right_end = right_begin + right_length;
    return left_begin < right_end && right_begin < left_end;
}

bool workspaceOverlapsStageInputs(
    uint8_t *workspace,
    size_t workspace_capacity,
    const OtaManifestV2 &manifest,
    const OtaV2VerificationContext &context,
    const OtaTransactionContractInput &transaction,
    const MigrationAuthorityRecord &current,
    const MigrationAuthorityRecord &next
) {
    const size_t owned_length =
        workspace_capacity < kMigrationOperationalIntentWorkspaceBytes
        ? workspace_capacity
        : kMigrationOperationalIntentWorkspaceBytes;
    return rangesOverlap(workspace, owned_length,
                         &manifest, sizeof(manifest)) ||
        rangesOverlap(workspace, owned_length,
                      &context, sizeof(context)) ||
        rangesOverlap(workspace, owned_length,
                      &transaction, sizeof(transaction)) ||
        rangesOverlap(workspace, owned_length,
                      &current, sizeof(current)) ||
        rangesOverlap(workspace, owned_length,
                      &next, sizeof(next));
}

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

MigrationOperationalIntentStatus hashBytes(
    const uint8_t *bytes,
    size_t length,
    uint8_t output[kV5DigestBytes]
) {
    if (bytes == nullptr || output == nullptr) {
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(output, kV5DigestBytes);
    const ByteSpan span = {bytes, length};
    const CryptoStatus status = CryptoProvider::sha256(&span, 1, output);
    if (status == CryptoStatus::Ok) {
        return MigrationOperationalIntentStatus::Ok;
    }
    CryptoProvider::secureZero(output, kV5DigestBytes);
    return status == CryptoStatus::ResourceLimit
        ? MigrationOperationalIntentStatus::ResourceLimit
        : MigrationOperationalIntentStatus::HashFailure;
}

MigrationOperationalIntentStatus calculateAuthorityImageDigest(
    const MigrationAuthorityRecord &authority,
    uint8_t *workspace,
    size_t workspace_capacity,
    uint8_t output[kV5DigestBytes]
) {
    if (output == nullptr) {
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(output, kV5DigestBytes);
    if (workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityRecordBytes) {
        return MigrationOperationalIntentStatus::ResourceLimit;
    }
    size_t length = 0;
    const MigrationAuthorityStatus encoded = encodeMigrationAuthority(
        authority, workspace, workspace_capacity, length);
    if (encoded != MigrationAuthorityStatus::Ok ||
        length != kMigrationAuthorityRecordBytes) {
        CryptoProvider::secureZero(
            workspace, kMigrationAuthorityRecordBytes);
        return encoded == MigrationAuthorityStatus::ResourceLimit
            ? MigrationOperationalIntentStatus::ResourceLimit
            : MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    const MigrationOperationalIntentStatus hashed = hashBytes(
        workspace, length, output);
    CryptoProvider::secureZero(workspace, length);
    return hashed;
}

void encodeTarget(
    const MigrationOperationalTargetIdentity &target,
    uint8_t output[kTargetBytes]
) {
    memset(output, 0, kTargetBytes);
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
    memcpy(output + 95, target.verified_manifest_sha256,
           sizeof(target.verified_manifest_sha256));
    memcpy(output + 127, target.manifest_tbs_sha256,
           sizeof(target.manifest_tbs_sha256));
    memcpy(output + 159, target.ota_transaction_digest,
           sizeof(target.ota_transaction_digest));
}

void decodeTarget(
    const uint8_t input[kTargetBytes],
    MigrationOperationalTargetIdentity &target
) {
    memset(&target, 0, sizeof(target));
    memcpy(target.product_id, input, sizeof(target.product_id));
    target.role = static_cast<OtaImageRole>(input[16]);
    target.reader_abi = readBe16(input + 17);
    target.writer_schema = readBe16(input + 19);
    target.readable_schema_mask = readBe32(input + 21);
    target.journal_abi = readBe16(input + 25);
    target.authority_abi = readBe16(input + 27);
    target.feature_mask = readBe32(input + 29);
    target.partition_type = input[33];
    target.partition_subtype = input[34];
    target.partition_address = readBe32(input + 35);
    target.partition_size = readBe32(input + 39);
    target.image_length = readBe32(input + 43);
    target.verified_image_length = readBe32(input + 47);
    target.secure_version = readBe32(input + 51);
    target.software_version = readBe64(input + 55);
    memcpy(target.image_sha256, input + 63,
           sizeof(target.image_sha256));
    memcpy(target.verified_manifest_sha256, input + 95,
           sizeof(target.verified_manifest_sha256));
    memcpy(target.manifest_tbs_sha256, input + 127,
           sizeof(target.manifest_tbs_sha256));
    memcpy(target.ota_transaction_digest, input + 159,
           sizeof(target.ota_transaction_digest));
}

bool authorityPartitionMatchesTarget(
    const MigrationAuthorityRecord &authority,
    const MigrationOperationalTargetIdentity &target
) {
    return target.partition_type == authority.primary_image.partition_type &&
        target.partition_subtype ==
            authority.primary_image.partition_subtype &&
        target.partition_address ==
            authority.primary_image.partition_address &&
        target.partition_size == authority.primary_image.partition_size;
}

void encodeRescuePlanIdentity(
    const MigrationRescueIdentity &identity,
    uint8_t output[kReleasePlanCanonicalBytes],
    size_t &offset
) {
    output[offset++] = identity.partition_type;
    output[offset++] = identity.partition_subtype;
    writeBe16(output + offset, identity.reader_abi);
    offset += 2;
    writeBe32(output + offset, identity.partition_address);
    offset += 4;
    writeBe32(output + offset, identity.partition_size);
    offset += 4;
    writeBe32(output + offset, identity.image_length);
    offset += 4;
    writeBe32(output + offset, identity.secure_version);
    offset += 4;
    writeBe64(output + offset, identity.software_version);
    offset += 8;
    memcpy(output + offset, identity.image_sha256,
           sizeof(identity.image_sha256));
    offset += sizeof(identity.image_sha256);
}

bool encodeReleasePlan(
    const MigrationAuthorityRecord &authority,
    uint8_t output[kReleasePlanCanonicalBytes]
) {
    memset(output, 0, kReleasePlanCanonicalBytes);
    size_t offset = 0;
    writeBe16(output + offset, kReleasePlanProjectionSchemaVersion);
    offset += 2;
    writeBe16(output + offset, authority.required_reader_abi);
    offset += 2;
    writeBe32(output + offset, authority.feature_mask);
    offset += 4;
    writeBe64(output + offset, authority.board_epoch);
    offset += 8;
    memcpy(output + offset, authority.board_id, sizeof(authority.board_id));
    offset += sizeof(authority.board_id);
    memcpy(output + offset, authority.activation_id.bytes,
           sizeof(authority.activation_id.bytes));
    offset += sizeof(authority.activation_id.bytes);

    output[offset++] = authority.capsule.slot;
    writeBe64(output + offset, authority.capsule.capsule_generation);
    offset += 8;
    writeBe64(output + offset,
              authority.capsule.payload_storage_generation);
    offset += 8;
    writeBe32(output + offset, authority.capsule.encoded_length);
    offset += 4;
    memcpy(output + offset, authority.capsule.activation_id.bytes,
           sizeof(authority.capsule.activation_id.bytes));
    offset += sizeof(authority.capsule.activation_id.bytes);
    memcpy(output + offset, authority.capsule.image_sha256,
           sizeof(authority.capsule.image_sha256));
    offset += sizeof(authority.capsule.image_sha256);

    writeBe16(output + offset, authority.source.schema);
    offset += 2;
    writeBe64(output + offset, authority.source.storage_generation);
    offset += 8;
    writeBe64(output + offset, authority.source.board_epoch);
    offset += 8;
    writeBe32(output + offset, authority.source.encoded_length);
    offset += 4;
    memcpy(output + offset, authority.source.image_sha256,
           sizeof(authority.source.image_sha256));
    offset += sizeof(authority.source.image_sha256);

    encodeRescuePlanIdentity(authority.rescue, output, offset);
    encodeRescuePlanIdentity(authority.primary_image, output, offset);
    writeBe32(output + offset,
              authority.secure_floor.source_image_secure_version);
    offset += 4;
    writeBe32(output + offset,
              authority.secure_floor.observed_hardware_secure_floor);
    offset += 4;

    writeBe64(output + offset, authority.maintenance_intent.generation);
    offset += 8;
    output[offset++] = authority.maintenance_intent.source_partition_type;
    output[offset++] = authority.maintenance_intent.source_partition_subtype;
    output[offset++] = authority.maintenance_intent.rescue_partition_type;
    output[offset++] = authority.maintenance_intent.rescue_partition_subtype;
    writeBe32(output + offset,
              authority.maintenance_intent.source_partition_address);
    offset += 4;
    writeBe32(output + offset,
              authority.maintenance_intent.source_partition_size);
    offset += 4;
    writeBe32(output + offset,
              authority.maintenance_intent.rescue_partition_address);
    offset += 4;
    writeBe32(output + offset,
              authority.maintenance_intent.rescue_partition_size);
    offset += 4;
    memcpy(output + offset,
           authority.maintenance_intent.transaction_digest,
           sizeof(authority.maintenance_intent.transaction_digest));
    offset += sizeof(authority.maintenance_intent.transaction_digest);
    return offset == kReleasePlanCanonicalBytes;
}

MigrationOperationalIntentStatus calculateReleasePlanDigest(
    const MigrationAuthorityRecord &authority,
    uint8_t *workspace,
    size_t workspace_capacity,
    uint8_t output[kV5DigestBytes]
) {
    if (output == nullptr) {
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(output, kV5DigestBytes);
    if (workspace == nullptr ||
        workspace_capacity < kReleasePlanCanonicalBytes) {
        return MigrationOperationalIntentStatus::ResourceLimit;
    }
    if (!encodeReleasePlan(authority, workspace)) {
        CryptoProvider::secureZero(
            workspace, kReleasePlanCanonicalBytes);
        return MigrationOperationalIntentStatus::InvalidField;
    }
    const ByteSpan parts[] = {
        {kReleasePlanDigestDomain, sizeof(kReleasePlanDigestDomain) - 1U},
        {workspace, kReleasePlanCanonicalBytes},
    };
    const CryptoStatus hashed = CryptoProvider::sha256(
        parts, sizeof(parts) / sizeof(parts[0]), output);
    CryptoProvider::secureZero(workspace, kReleasePlanCanonicalBytes);
    if (hashed == CryptoStatus::Ok) {
        return MigrationOperationalIntentStatus::Ok;
    }
    CryptoProvider::secureZero(output, kV5DigestBytes);
    return hashed == CryptoStatus::ResourceLimit
        ? MigrationOperationalIntentStatus::ResourceLimit
        : MigrationOperationalIntentStatus::HashFailure;
}

MigrationOperationalIntentStatus validateAuthorityMetadata(
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &metadata
) {
    uint8_t image[kMigrationAuthorityRecordBytes] = {};
    size_t length = 0;
    const MigrationAuthorityStatus encoded = encodeMigrationAuthority(
        authority, image, sizeof(image), length);
    if (encoded != MigrationAuthorityStatus::Ok ||
        length != sizeof(image)) {
        CryptoProvider::secureZero(image, sizeof(image));
        return encoded == MigrationAuthorityStatus::ResourceLimit
            ? MigrationOperationalIntentStatus::ResourceLimit
            : MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    uint8_t digest[kV5DigestBytes] = {};
    const ByteSpan span = {image, length};
    const CryptoStatus hashed = CryptoProvider::sha256(&span, 1, digest);
    const bool exact = hashed == CryptoStatus::Ok &&
        bytesEqual(digest, metadata.image_sha256, sizeof(digest));
    CryptoProvider::secureZero(image, sizeof(image));
    CryptoProvider::secureZero(digest, sizeof(digest));
    if (hashed == CryptoStatus::ResourceLimit) {
        return MigrationOperationalIntentStatus::ResourceLimit;
    }
    if (hashed != CryptoStatus::Ok) {
        return MigrationOperationalIntentStatus::HashFailure;
    }
    return exact ? MigrationOperationalIntentStatus::Ok
                 : MigrationOperationalIntentStatus::AuthorityMismatch;
}

MigrationOperationalIntentStatus recordValid(
    const MigrationOperationalIntentRecord &record
) {
    if (record.generation == 0 || record.generation == UINT64_MAX ||
        bytesZero(record.board_id, sizeof(record.board_id)) ||
        record.board_epoch == 0 ||
        record.first_arm_authority_generation == 0 ||
        bytesZero(record.release_plan_sha256,
                  sizeof(record.release_plan_sha256)) ||
        record.maintenance_intent_generation == 0 ||
        bytesZero(record.maintenance_intent_digest,
                  sizeof(record.maintenance_intent_digest)) ||
        bytesZero(record.ota_public_key_sha256,
                  sizeof(record.ota_public_key_sha256))) {
        return MigrationOperationalIntentStatus::InvalidField;
    }
    uint8_t authorization[kV5DigestBytes] = {};
    const MigrationAuthorityStatus status =
        calculateMigrationOperationalTargetAuthorization(
            record.target, authorization);
    const bool exact = status == MigrationAuthorityStatus::Ok &&
        record.target.role == OtaImageRole::V5Operational &&
        bytesEqual(record.target.product_id, kRangeLinkOtaProductId,
                   sizeof(record.target.product_id)) &&
        bytesEqual(authorization, record.maintenance_intent_digest,
                   sizeof(authorization));
    CryptoProvider::secureZero(authorization, sizeof(authorization));
    if (status == MigrationAuthorityStatus::ResourceLimit) {
        return MigrationOperationalIntentStatus::ResourceLimit;
    }
    if (status == MigrationAuthorityStatus::HashFailure) {
        return MigrationOperationalIntentStatus::HashFailure;
    }
    return exact ? MigrationOperationalIntentStatus::Ok
                 : MigrationOperationalIntentStatus::InvalidField;
}

bool recordEqual(
    const MigrationOperationalIntentRecord &left,
    const MigrationOperationalIntentRecord &right
) {
    uint8_t left_bytes[kMigrationOperationalIntentEncodedBytes] = {};
    uint8_t right_bytes[kMigrationOperationalIntentEncodedBytes] = {};
    const bool encoded = encodeMigrationOperationalIntent(
            left, left_bytes) == MigrationOperationalIntentStatus::Ok &&
        encodeMigrationOperationalIntent(
            right, right_bytes) == MigrationOperationalIntentStatus::Ok;
    const bool equal = encoded && bytesEqual(
        left_bytes, right_bytes, sizeof(left_bytes));
    CryptoProvider::secureZero(left_bytes, sizeof(left_bytes));
    CryptoProvider::secureZero(right_bytes, sizeof(right_bytes));
    return equal;
}

struct SlotObservation {
    bool present;
    bool valid;
    MigrationOperationalIntentRecord record;
    uint8_t encoded[kMigrationOperationalIntentEncodedBytes];
};

struct OperationalIntentStageFrame {
    MigrationOperationalTargetIdentity target;
    uint8_t ota_public_key_sha256[kV5DigestBytes];
    uint8_t target_authorization[kV5DigestBytes];
    MigrationOperationalIntentRecord desired;
    MigrationOperationalIntentRecord comparison;
    SlotObservation slots[2];
    uint8_t encoded[kMigrationOperationalIntentEncodedBytes];
    uint8_t current_authority_sha256[kV5DigestBytes];
    uint8_t next_authority_sha256[kV5DigestBytes];
    uint8_t slot_sha256[2][kV5DigestBytes];
};

struct OperationalIntentConsumeFrame {
    uint8_t current_authority_sha256[kV5DigestBytes];
    uint8_t next_authority_sha256[kV5DigestBytes];
    SlotObservation slots[2];
    uint8_t slot_sha256[kV5DigestBytes];
};

struct OperationalIntentLoadFrame {
    SlotObservation slots[2];
    uint8_t authorization[kV5DigestBytes];
    uint8_t plan_workspace[kReleasePlanCanonicalBytes];
    uint8_t release_plan_sha256[kV5DigestBytes];
};

MigrationOperationalIntentStatus readSlot(
    MigrationOperationalIntentBlobStore &store,
    uint8_t slot,
    SlotObservation &output
) {
    memset(&output, 0, sizeof(output));
    size_t length = 0;
    if (!store.readOperationalIntentSlot(
            slot, output.encoded, sizeof(output.encoded), length)) {
        return MigrationOperationalIntentStatus::IoFailure;
    }
    if (length == 0) return MigrationOperationalIntentStatus::Empty;
    output.present = true;
    const MigrationOperationalIntentStatus decoded =
        decodeMigrationOperationalIntent(
            output.encoded, length, output.record);
    output.valid = decoded == MigrationOperationalIntentStatus::Ok;
    return decoded;
}

MigrationOperationalIntentStatus writeAndReadback(
    MigrationOperationalIntentBlobStore &store,
    uint8_t slot,
    const uint8_t expected[kMigrationOperationalIntentEncodedBytes]
) {
    if (!store.writeOperationalIntentSlot(
            slot, expected, kMigrationOperationalIntentEncodedBytes)) {
        return MigrationOperationalIntentStatus::IoFailure;
    }
    uint8_t readback[kMigrationOperationalIntentEncodedBytes] = {};
    size_t length = 0;
    const bool read = store.readOperationalIntentSlot(
        slot, readback, sizeof(readback), length);
    const bool exact = read &&
        length == kMigrationOperationalIntentEncodedBytes &&
        bytesEqual(readback, expected, sizeof(readback));
    CryptoProvider::secureZero(readback, sizeof(readback));
    return exact ? MigrationOperationalIntentStatus::Ok
                 : MigrationOperationalIntentStatus::ReadbackFailure;
}

MigrationOperationalIntentStatus buildTarget(
    const OtaManifestV2 &manifest,
    const OtaV2VerificationContext &context,
    OtaTransactionContractInput &transaction_input,
    MigrationOperationalTargetIdentity &target,
    uint8_t ota_public_key_sha256[kV5DigestBytes]
) {
    memset(&target, 0, sizeof(target));
    CryptoProvider::secureZero(ota_public_key_sha256, kV5DigestBytes);
    VerifiedOtaManifestEvidence evidence;
    if (makeVerifiedOtaManifestV2Evidence(manifest, context, evidence) !=
            OtaStatus::Ok) {
        return MigrationOperationalIntentStatus::InvalidField;
    }
    transaction_input.verified_manifest = evidence;
    OtaImageContract manifest_target = {};
    if (makeOtaImageContract(manifest, manifest_target) !=
            OtaTransactionContractStatus::Ok ||
        transaction_input.kind != OtaTransactionKind::RescueToOperational) {
        return MigrationOperationalIntentStatus::InvalidField;
    }
    VerifiedOtaTransaction verified;
    if (makeVerifiedSignedV2OtaTransaction(
            manifest, transaction_input, verified) !=
            OtaTransactionContractStatus::Ok || !verified.valid()) {
        return MigrationOperationalIntentStatus::InvalidField;
    }

    uint8_t transaction_digest[kV5DigestBytes] = {};
    const OtaTransactionContractStatus transaction_status =
        calculateOtaTransactionDigest(
            transaction_input, transaction_digest);
    if (transaction_status != OtaTransactionContractStatus::Ok) {
        CryptoProvider::secureZero(
            transaction_digest, sizeof(transaction_digest));
        return transaction_status ==
                OtaTransactionContractStatus::ResourceLimit
            ? MigrationOperationalIntentStatus::ResourceLimit
            : MigrationOperationalIntentStatus::HashFailure;
    }

    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    if (encodeOtaManifestV2Tbs(manifest, tbs) != OtaStatus::Ok) {
        CryptoProvider::secureZero(tbs, sizeof(tbs));
        CryptoProvider::secureZero(
            transaction_digest, sizeof(transaction_digest));
        return MigrationOperationalIntentStatus::InvalidField;
    }
    const ByteSpan tbs_span = {tbs, sizeof(tbs)};
    uint8_t tbs_digest[kV5DigestBytes] = {};
    CryptoStatus hashed = CryptoProvider::sha256(
        &tbs_span, 1, tbs_digest);
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    if (hashed != CryptoStatus::Ok) {
        CryptoProvider::secureZero(tbs_digest, sizeof(tbs_digest));
        CryptoProvider::secureZero(
            transaction_digest, sizeof(transaction_digest));
        return hashed == CryptoStatus::ResourceLimit
            ? MigrationOperationalIntentStatus::ResourceLimit
            : MigrationOperationalIntentStatus::HashFailure;
    }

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
    CryptoProvider::secureZero(tbs_digest, sizeof(tbs_digest));
    CryptoProvider::secureZero(
        transaction_digest, sizeof(transaction_digest));
    uint8_t authorization[kV5DigestBytes] = {};
    const MigrationAuthorityStatus target_status =
        calculateMigrationOperationalTargetAuthorization(
            target, authorization);
    CryptoProvider::secureZero(authorization, sizeof(authorization));
    if (target_status != MigrationAuthorityStatus::Ok) {
        CryptoProvider::secureZero(&target, sizeof(target));
        return target_status == MigrationAuthorityStatus::ResourceLimit
            ? MigrationOperationalIntentStatus::ResourceLimit
            : target_status == MigrationAuthorityStatus::HashFailure
                ? MigrationOperationalIntentStatus::HashFailure
                : MigrationOperationalIntentStatus::InvalidField;
    }
    const ByteSpan key_span = {
        context.base.ota_public_key,
        sizeof(context.base.ota_public_key),
    };
    hashed = CryptoProvider::sha256(
        &key_span, 1, ota_public_key_sha256);
    if (hashed != CryptoStatus::Ok) {
        CryptoProvider::secureZero(&target, sizeof(target));
        CryptoProvider::secureZero(
            ota_public_key_sha256, kV5DigestBytes);
        return hashed == CryptoStatus::ResourceLimit
            ? MigrationOperationalIntentStatus::ResourceLimit
            : MigrationOperationalIntentStatus::HashFailure;
    }
    return MigrationOperationalIntentStatus::Ok;
}

} // namespace

MigrationOperationalIntentEvidence::MigrationOperationalIntentEvidence()
    : valid_(false), observation_serial_(0), record_{} {}

MigrationOperationalIntentEvidence::~MigrationOperationalIntentEvidence() {
    clear();
}

bool MigrationOperationalIntentEvidence::valid() const { return valid_; }

void MigrationOperationalIntentEvidence::clear() {
    valid_ = false;
    observation_serial_ = 0;
    CryptoProvider::secureZero(&record_, sizeof(record_));
}

MigrationOperationalIntentStagePermit::
MigrationOperationalIntentStagePermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      intent_slot_generation_{}, intent_slot_image_sha256_{},
      current_authority_generation_(0),
      current_authority_image_sha256_{},
      next_authority_generation_(0), next_authority_image_sha256_{},
      board_epoch_(0), board_id_{}, maintenance_intent_{}, record_{} {}

MigrationOperationalIntentStagePermit::
~MigrationOperationalIntentStagePermit() {
    clear();
}

bool MigrationOperationalIntentStagePermit::valid() const {
    return valid_;
}

void MigrationOperationalIntentStagePermit::clear() {
    valid_ = false;
    issuer_ = nullptr;
    issuer_serial_ = 0;
    CryptoProvider::secureZero(
        intent_slot_generation_, sizeof(intent_slot_generation_));
    CryptoProvider::secureZero(
        intent_slot_image_sha256_, sizeof(intent_slot_image_sha256_));
    current_authority_generation_ = 0;
    CryptoProvider::secureZero(
        current_authority_image_sha256_,
        sizeof(current_authority_image_sha256_));
    next_authority_generation_ = 0;
    CryptoProvider::secureZero(
        next_authority_image_sha256_,
        sizeof(next_authority_image_sha256_));
    board_epoch_ = 0;
    CryptoProvider::secureZero(board_id_, sizeof(board_id_));
    CryptoProvider::secureZero(
        &maintenance_intent_, sizeof(maintenance_intent_));
    CryptoProvider::secureZero(&record_, sizeof(record_));
}

MigrationOperationalIntentStatus encodeMigrationOperationalIntent(
    const MigrationOperationalIntentRecord &record,
    uint8_t output[kMigrationOperationalIntentEncodedBytes]
) {
    if (output == nullptr) {
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(
        output, kMigrationOperationalIntentEncodedBytes);
    const MigrationOperationalIntentStatus valid = recordValid(record);
    if (valid != MigrationOperationalIntentStatus::Ok) return valid;
    memcpy(output, kMagic, sizeof(kMagic));
    writeBe16(output + 4, kMigrationOperationalIntentSchemaVersion);
    writeBe16(output + 6,
              static_cast<uint16_t>(kMigrationOperationalIntentEncodedBytes));
    writeBe64(output + 8, record.generation);
    memcpy(output + 16, record.board_id, sizeof(record.board_id));
    writeBe64(output + 32, record.board_epoch);
    writeBe64(output + 40, record.first_arm_authority_generation);
    memcpy(output + 48, record.release_plan_sha256,
           sizeof(record.release_plan_sha256));
    writeBe64(output + 80, record.maintenance_intent_generation);
    memcpy(output + 88, record.maintenance_intent_digest,
           sizeof(record.maintenance_intent_digest));
    encodeTarget(record.target, output + kTargetOffset);
    memcpy(output + kOtaPublicKeyDigestOffset,
           record.ota_public_key_sha256,
           sizeof(record.ota_public_key_sha256));
    const ByteSpan span = {output, kRecordDigestOffset};
    const CryptoStatus hashed = CryptoProvider::sha256(
        &span, 1, output + kRecordDigestOffset);
    if (hashed != CryptoStatus::Ok) {
        CryptoProvider::secureZero(
            output, kMigrationOperationalIntentEncodedBytes);
        return hashed == CryptoStatus::ResourceLimit
            ? MigrationOperationalIntentStatus::ResourceLimit
            : MigrationOperationalIntentStatus::HashFailure;
    }
    writeBe32(output + kRecordCrcOffset,
              crc32(output, kRecordCrcOffset));
    return MigrationOperationalIntentStatus::Ok;
}

MigrationOperationalIntentStatus decodeMigrationOperationalIntent(
    const uint8_t *input,
    size_t length,
    MigrationOperationalIntentRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (input == nullptr) {
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    if (length != kMigrationOperationalIntentEncodedBytes ||
        readBe16(input + 6) != kMigrationOperationalIntentEncodedBytes) {
        return MigrationOperationalIntentStatus::LengthMismatch;
    }
    if (!bytesEqual(input, kMagic, sizeof(kMagic))) {
        return MigrationOperationalIntentStatus::BadMagic;
    }
    if (readBe16(input + 4) !=
            kMigrationOperationalIntentSchemaVersion) {
        return MigrationOperationalIntentStatus::UnsupportedSchema;
    }
    for (size_t index = kOtaPublicKeyDigestOffset + kV5DigestBytes;
         index < kRecordDigestOffset; ++index) {
        if (input[index] != 0) {
            return MigrationOperationalIntentStatus::InvalidField;
        }
    }
    if (readBe32(input + kRecordCrcOffset) !=
            crc32(input, kRecordCrcOffset)) {
        return MigrationOperationalIntentStatus::CrcMismatch;
    }
    uint8_t digest[kV5DigestBytes] = {};
    const ByteSpan span = {input, kRecordDigestOffset};
    const CryptoStatus hashed = CryptoProvider::sha256(&span, 1, digest);
    const bool digest_matches = hashed == CryptoStatus::Ok &&
        bytesEqual(digest, input + kRecordDigestOffset, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    if (hashed != CryptoStatus::Ok) {
        return hashed == CryptoStatus::ResourceLimit
            ? MigrationOperationalIntentStatus::ResourceLimit
            : MigrationOperationalIntentStatus::HashFailure;
    }
    if (!digest_matches) {
        return MigrationOperationalIntentStatus::DigestMismatch;
    }
    record.generation = readBe64(input + 8);
    memcpy(record.board_id, input + 16, sizeof(record.board_id));
    record.board_epoch = readBe64(input + 32);
    record.first_arm_authority_generation = readBe64(input + 40);
    memcpy(record.release_plan_sha256, input + 48,
           sizeof(record.release_plan_sha256));
    record.maintenance_intent_generation = readBe64(input + 80);
    memcpy(record.maintenance_intent_digest, input + 88,
           sizeof(record.maintenance_intent_digest));
    decodeTarget(input + kTargetOffset, record.target);
    memcpy(record.ota_public_key_sha256,
           input + kOtaPublicKeyDigestOffset,
           sizeof(record.ota_public_key_sha256));
    const MigrationOperationalIntentStatus valid = recordValid(record);
    if (valid != MigrationOperationalIntentStatus::Ok) {
        CryptoProvider::secureZero(&record, sizeof(record));
    }
    return valid;
}

AtomicMigrationOperationalIntentStore::
AtomicMigrationOperationalIntentStore()
    : private_working_frame_{}, private_working_frame_in_use_(false),
      observation_serial_(0), stage_permit_serial_(0),
      stage_permit_outstanding_(false), quarantined_(false)
#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
      , post_snapshot_mutation_hook_(nullptr),
        post_snapshot_mutation_context_(nullptr)
#endif
{}

AtomicMigrationOperationalIntentStore::
~AtomicMigrationOperationalIntentStore() {
    scrubPrivateWorkingStorage(
        private_working_frame_, private_working_frame_in_use_);
    observation_serial_ = 0;
    stage_permit_serial_ = 0;
    stage_permit_outstanding_ = false;
    quarantined_ = true;
#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    post_snapshot_mutation_hook_ = nullptr;
    post_snapshot_mutation_context_ = nullptr;
#endif
}

MigrationOperationalIntentStatus
AtomicMigrationOperationalIntentStore::stageVerifiedPlan(
    MigrationOperationalIntentBlobStore &store,
    const OtaManifestV2 &signed_manifest,
    const OtaV2VerificationContext &verification_context,
    const OtaTransactionContractInput &transaction_input,
    const MigrationAuthorityRecord &current_authority,
    const MigrationAuthorityRecord &next_authority,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationOperationalIntentStagePermit &permit
) {
    ScopedPrivateWorkingFrame<OperationalIntentStageFrame,
        sizeof(private_working_frame_)> scoped_frame(
            private_working_frame_, private_working_frame_in_use_);
    if (!scoped_frame.valid()) {
        return MigrationOperationalIntentStatus::ResourceLimit;
    }
    OperationalIntentStageFrame &frame = scoped_frame.get();
    permit.clear();
    // Every issuance attempt supersedes the previous token from this family.
    // A stale token can therefore never clear a later successful issuance.
    stage_permit_outstanding_ = false;
    if (stage_permit_serial_ == UINT64_MAX) {
        return MigrationOperationalIntentStatus::GenerationExhausted;
    }
    ++stage_permit_serial_;
    // UINT64_MAX is a terminal exhaustion marker, never an issuable serial.
    if (stage_permit_serial_ == UINT64_MAX) {
        return MigrationOperationalIntentStatus::GenerationExhausted;
    }
    const size_t owned_workspace_length =
        workspace_capacity < kMigrationOperationalIntentWorkspaceBytes
        ? workspace_capacity : kMigrationOperationalIntentWorkspaceBytes;
    if (workspaceOverlapsStageInputs(
            workspace, workspace_capacity, signed_manifest,
            verification_context, transaction_input, current_authority,
            next_authority) ||
        rangesOverlap(workspace, owned_workspace_length,
                      &permit, sizeof(permit))) {
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    ScopedWorkspaceWipe wipe(workspace, workspace_capacity);
    if (quarantined_) {
        return MigrationOperationalIntentStatus::Quarantined;
    }
    if (workspace == nullptr) {
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    if (workspace_capacity <
            kMigrationOperationalIntentWorkspaceBytes) {
        return MigrationOperationalIntentStatus::ResourceLimit;
    }
    ScopedPlacedStageInputSnapshots placed_snapshots;
    const MigrationOperationalIntentStatus snapshot_status =
        placed_snapshots.construct(
            workspace, workspace_capacity, signed_manifest,
            verification_context, transaction_input, current_authority,
            next_authority);
    if (snapshot_status != MigrationOperationalIntentStatus::Ok) {
        return snapshot_status;
    }
    ScopedStageInputSnapshots &snapshots = placed_snapshots.get();
#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    if (post_snapshot_mutation_hook_ != nullptr) {
        PostSnapshotMutationHookForTesting hook =
            post_snapshot_mutation_hook_;
        void *const context = post_snapshot_mutation_context_;
        post_snapshot_mutation_hook_ = nullptr;
        post_snapshot_mutation_context_ = nullptr;
        hook(context);
    }
#endif
    // Staging is a one-time prerequisite for the first authority arm.  Later
    // CUTOVER_ARMED self-transitions may advance maintenance receipts, but
    // they must never replace the release plan that was sealed before arm.
    if (snapshots.current.phase != MigrationPhase::RescueVerified ||
        validateMigrationTransition(snapshots.current, snapshots.next) !=
            MigrationAuthorityStatus::Ok ||
        snapshots.next.phase != MigrationPhase::CutoverArmed ||
        snapshots.next.maintenance_intent.generation == 0) {
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    MigrationOperationalTargetIdentity &target = frame.target;
    uint8_t (&ota_public_key_sha256)[kV5DigestBytes] =
        frame.ota_public_key_sha256;
    MigrationOperationalIntentStatus status = buildTarget(
        snapshots.manifest, snapshots.context, snapshots.transaction, target,
        ota_public_key_sha256);
    if (status != MigrationOperationalIntentStatus::Ok) {
        CryptoProvider::secureZero(
            ota_public_key_sha256, sizeof(ota_public_key_sha256));
        return status;
    }
    uint8_t (&target_authorization)[kV5DigestBytes] =
        frame.target_authorization;
    const MigrationAuthorityStatus authorized =
        calculateMigrationOperationalTargetAuthorization(
            target, target_authorization);
    if (authorized != MigrationAuthorityStatus::Ok ||
        !bytesEqual(target_authorization,
                    snapshots.next.maintenance_intent.transaction_digest,
                    sizeof(target_authorization)) ||
        !authorityPartitionMatchesTarget(snapshots.next, target)) {
        CryptoProvider::secureZero(&target, sizeof(target));
        CryptoProvider::secureZero(
            ota_public_key_sha256, sizeof(ota_public_key_sha256));
        CryptoProvider::secureZero(
            target_authorization, sizeof(target_authorization));
        return authorized == MigrationAuthorityStatus::ResourceLimit
            ? MigrationOperationalIntentStatus::ResourceLimit
            : MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    MigrationOperationalIntentRecord &desired = frame.desired;
    memcpy(desired.board_id, snapshots.next.board_id,
           sizeof(desired.board_id));
    desired.board_epoch = snapshots.next.board_epoch;
    desired.first_arm_authority_generation =
        snapshots.next.record_generation;
    desired.maintenance_intent_generation =
        snapshots.next.maintenance_intent.generation;
    memcpy(desired.maintenance_intent_digest,
           snapshots.next.maintenance_intent.transaction_digest,
           sizeof(desired.maintenance_intent_digest));
    desired.target = target;
    memcpy(desired.ota_public_key_sha256,
           ota_public_key_sha256,
           sizeof(desired.ota_public_key_sha256));
    status = calculateReleasePlanDigest(
        snapshots.next, workspace, placed_snapshots.frontCapacity(),
        desired.release_plan_sha256);
    CryptoProvider::secureZero(&target, sizeof(target));
    CryptoProvider::secureZero(
        ota_public_key_sha256, sizeof(ota_public_key_sha256));
    CryptoProvider::secureZero(
        target_authorization, sizeof(target_authorization));
    if (status != MigrationOperationalIntentStatus::Ok) {
        CryptoProvider::secureZero(&desired, sizeof(desired));
        return status;
    }

    SlotObservation (&slots)[2] = frame.slots;
    const MigrationOperationalIntentStatus read0 = readSlot(store, 0, slots[0]);
    const MigrationOperationalIntentStatus read1 = readSlot(store, 1, slots[1]);
    if (read0 == MigrationOperationalIntentStatus::IoFailure ||
        read1 == MigrationOperationalIntentStatus::IoFailure) {
        CryptoProvider::secureZero(&desired, sizeof(desired));
        CryptoProvider::secureZero(slots, sizeof(slots));
        return MigrationOperationalIntentStatus::IoFailure;
    }
    if (read0 == MigrationOperationalIntentStatus::ResourceLimit ||
        read1 == MigrationOperationalIntentStatus::ResourceLimit) {
        CryptoProvider::secureZero(&desired, sizeof(desired));
        CryptoProvider::secureZero(slots, sizeof(slots));
        return MigrationOperationalIntentStatus::ResourceLimit;
    }
    if (read0 == MigrationOperationalIntentStatus::HashFailure ||
        read1 == MigrationOperationalIntentStatus::HashFailure) {
        CryptoProvider::secureZero(&desired, sizeof(desired));
        CryptoProvider::secureZero(slots, sizeof(slots));
        return MigrationOperationalIntentStatus::HashFailure;
    }
    const bool left_classified =
        read0 == MigrationOperationalIntentStatus::Ok ||
        read0 == MigrationOperationalIntentStatus::Empty;
    const bool right_classified =
        read1 == MigrationOperationalIntentStatus::Ok ||
        read1 == MigrationOperationalIntentStatus::Empty;
    if (!left_classified || !right_classified) {
        quarantined_ = true;
        const MigrationOperationalIntentStatus corrupt = !left_classified
            ? read0 : read1;
        CryptoProvider::secureZero(&desired, sizeof(desired));
        CryptoProvider::secureZero(slots, sizeof(slots));
        return corrupt;
    }
    const int valid_count = static_cast<int>(slots[0].valid) +
        static_cast<int>(slots[1].valid);
    uint64_t highest_generation = 0;
    int highest_slot = -1;
    for (int index = 0; index < 2; ++index) {
        if (!slots[index].valid) continue;
        if (!bytesEqual(slots[index].record.board_id,
                        desired.board_id, sizeof(desired.board_id)) ||
            slots[index].record.board_epoch != desired.board_epoch) {
            quarantined_ = true;
            CryptoProvider::secureZero(&desired, sizeof(desired));
            CryptoProvider::secureZero(slots, sizeof(slots));
            return MigrationOperationalIntentStatus::Quarantined;
        }
        if (highest_slot < 0 ||
            slots[index].record.generation > highest_generation) {
            highest_generation = slots[index].record.generation;
            highest_slot = index;
        }
    }
    if (valid_count == 2) {
        const uint64_t left = slots[0].record.generation;
        const uint64_t right = slots[1].record.generation;
        const uint64_t difference = left > right ? left - right : right - left;
        if ((difference == 0 && !recordEqual(
                 slots[0].record, slots[1].record)) || difference > 1) {
            quarantined_ = true;
            CryptoProvider::secureZero(&desired, sizeof(desired));
            CryptoProvider::secureZero(slots, sizeof(slots));
            return difference > 1
                ? MigrationOperationalIntentStatus::GenerationGap
                : MigrationOperationalIntentStatus::DivergentSlots;
        }
    }

    bool desired_already_selected = highest_slot >= 0;
    if (desired_already_selected) {
        MigrationOperationalIntentRecord &comparison = frame.comparison;
        comparison = desired;
        comparison.generation = highest_generation;
        desired_already_selected = recordEqual(
            comparison, slots[highest_slot].record);
        CryptoProvider::secureZero(&comparison, sizeof(comparison));
    }
    if (desired_already_selected) {
        desired.generation = highest_generation;
    } else {
        // UINT64_MAX is intentionally not a persistable generation, so the
        // last valid value cannot be advanced to a new distinct plan.
        if (highest_generation >= UINT64_MAX - 1U) {
            CryptoProvider::secureZero(&desired, sizeof(desired));
            CryptoProvider::secureZero(slots, sizeof(slots));
            return MigrationOperationalIntentStatus::GenerationExhausted;
        }
        desired.generation = highest_generation + 1U;
    }
    uint8_t (&encoded)[kMigrationOperationalIntentEncodedBytes] =
        frame.encoded;
    status = encodeMigrationOperationalIntent(desired, encoded);
    if (status != MigrationOperationalIntentStatus::Ok) {
        CryptoProvider::secureZero(&desired, sizeof(desired));
        CryptoProvider::secureZero(slots, sizeof(slots));
        CryptoProvider::secureZero(encoded, sizeof(encoded));
        return status;
    }
    const uint8_t first_slot = desired_already_selected
        ? static_cast<uint8_t>(1 - highest_slot)
        : highest_slot < 0 ? 0U : static_cast<uint8_t>(1 - highest_slot);
    const uint8_t second_slot = static_cast<uint8_t>(1U - first_slot);
    status = writeAndReadback(store, first_slot, encoded);
    if (status == MigrationOperationalIntentStatus::Ok) {
        status = writeAndReadback(store, second_slot, encoded);
    }
    CryptoProvider::secureZero(slots, sizeof(slots));
    if (status == MigrationOperationalIntentStatus::Ok) {
        const MigrationOperationalIntentStatus final0 =
            readSlot(store, 0, slots[0]);
        const MigrationOperationalIntentStatus final1 =
            readSlot(store, 1, slots[1]);
        if (final0 != MigrationOperationalIntentStatus::Ok ||
            final1 != MigrationOperationalIntentStatus::Ok ||
            !slots[0].valid || !slots[1].valid ||
            !recordEqual(slots[0].record, desired) ||
            !recordEqual(slots[1].record, desired) ||
            !bytesEqual(slots[0].encoded, encoded,
                        sizeof(encoded)) ||
            !bytesEqual(slots[1].encoded, encoded,
                        sizeof(encoded))) {
            status = MigrationOperationalIntentStatus::ReadbackFailure;
        }
    }
    uint8_t (&current_authority_sha256)[kV5DigestBytes] =
        frame.current_authority_sha256;
    uint8_t (&next_authority_sha256)[kV5DigestBytes] =
        frame.next_authority_sha256;
    uint8_t (&slot_sha256)[2][kV5DigestBytes] = frame.slot_sha256;
    if (status == MigrationOperationalIntentStatus::Ok) {
        status = calculateAuthorityImageDigest(
            snapshots.current, workspace, placed_snapshots.frontCapacity(),
            current_authority_sha256);
    }
    if (status == MigrationOperationalIntentStatus::Ok) {
        status = calculateAuthorityImageDigest(
            snapshots.next, workspace, placed_snapshots.frontCapacity(),
            next_authority_sha256);
    }
    if (status == MigrationOperationalIntentStatus::Ok) {
        status = hashBytes(
            slots[0].encoded, sizeof(slots[0].encoded),
            slot_sha256[0]);
    }
    if (status == MigrationOperationalIntentStatus::Ok) {
        status = hashBytes(
            slots[1].encoded, sizeof(slots[1].encoded),
            slot_sha256[1]);
    }
    if (status == MigrationOperationalIntentStatus::Ok) {
        stage_permit_outstanding_ = true;
        permit.issuer_ = this;
        permit.issuer_serial_ = stage_permit_serial_;
        for (size_t slot = 0; slot < 2; ++slot) {
            permit.intent_slot_generation_[slot] =
                slots[slot].record.generation;
            memcpy(permit.intent_slot_image_sha256_[slot],
                   slot_sha256[slot], kV5DigestBytes);
        }
        permit.current_authority_generation_ =
            snapshots.current.record_generation;
        memcpy(permit.current_authority_image_sha256_,
               current_authority_sha256, kV5DigestBytes);
        permit.next_authority_generation_ =
            snapshots.next.record_generation;
        memcpy(permit.next_authority_image_sha256_,
               next_authority_sha256, kV5DigestBytes);
        permit.board_epoch_ = snapshots.next.board_epoch;
        memcpy(permit.board_id_, snapshots.next.board_id,
               sizeof(permit.board_id_));
        permit.maintenance_intent_ = snapshots.next.maintenance_intent;
        permit.record_ = desired;
        permit.valid_ = true;
    }
    CryptoProvider::secureZero(
        current_authority_sha256, sizeof(current_authority_sha256));
    CryptoProvider::secureZero(
        next_authority_sha256, sizeof(next_authority_sha256));
    CryptoProvider::secureZero(slot_sha256, sizeof(slot_sha256));
    CryptoProvider::secureZero(&desired, sizeof(desired));
    CryptoProvider::secureZero(slots, sizeof(slots));
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    return status;
}

MigrationOperationalIntentStatus
AtomicMigrationOperationalIntentStore::consumeStagePermitBinding(
    MigrationOperationalIntentStagePermit &permit,
    MigrationOperationalIntentBlobStore &store,
    const MigrationAuthorityRecord &current_authority,
    const MigrationAuthorityRecord &next_authority,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedPrivateWorkingFrame<OperationalIntentConsumeFrame,
        sizeof(private_working_frame_)> scoped_frame(
            private_working_frame_, private_working_frame_in_use_);
    if (!scoped_frame.valid()) {
        return MigrationOperationalIntentStatus::ResourceLimit;
    }
    OperationalIntentConsumeFrame &frame = scoped_frame.get();
    const bool owns_current = permit.valid_ && permit.issuer_ == this &&
        stage_permit_outstanding_ &&
        permit.issuer_serial_ == stage_permit_serial_;
    if (owns_current) {
        stage_permit_outstanding_ = false;
    }
    if (!owns_current) {
        permit.clear();
        return MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    if (workspace == nullptr) {
        permit.clear();
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    if (workspace_capacity < kMigrationOperationalIntentWorkspaceBytes) {
        permit.clear();
        return MigrationOperationalIntentStatus::ResourceLimit;
    }
    if (rangesOverlap(
            workspace, kMigrationOperationalIntentWorkspaceBytes,
            &permit, sizeof(permit)) ||
        rangesOverlap(
            workspace, kMigrationOperationalIntentWorkspaceBytes,
            &current_authority, sizeof(current_authority)) ||
        rangesOverlap(
            workspace, kMigrationOperationalIntentWorkspaceBytes,
            &next_authority, sizeof(next_authority))) {
        permit.clear();
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    ScopedWorkspaceWipe wipe(workspace, workspace_capacity);
    MigrationOperationalIntentStatus status =
        MigrationOperationalIntentStatus::Ok;
    uint8_t (&current_authority_sha256)[kV5DigestBytes] =
        frame.current_authority_sha256;
    uint8_t (&next_authority_sha256)[kV5DigestBytes] =
        frame.next_authority_sha256;
    SlotObservation (&slots)[2] = frame.slots;
    if (current_authority.phase != MigrationPhase::RescueVerified ||
        next_authority.phase != MigrationPhase::CutoverArmed ||
        validateMigrationTransition(current_authority, next_authority) !=
            MigrationAuthorityStatus::Ok ||
        current_authority.record_generation !=
            permit.current_authority_generation_ ||
        next_authority.record_generation !=
            permit.next_authority_generation_ ||
        next_authority.board_epoch != permit.board_epoch_ ||
        !bytesEqual(next_authority.board_id, permit.board_id_,
                    sizeof(permit.board_id_)) ||
        !maintenanceIntentEqual(next_authority.maintenance_intent,
                                permit.maintenance_intent_)) {
        status = MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    if (status == MigrationOperationalIntentStatus::Ok) {
        status = calculateAuthorityImageDigest(
            current_authority, workspace, workspace_capacity,
            current_authority_sha256);
    }
    if (status == MigrationOperationalIntentStatus::Ok) {
        status = calculateAuthorityImageDigest(
            next_authority, workspace, workspace_capacity,
            next_authority_sha256);
    }
    if (status == MigrationOperationalIntentStatus::Ok &&
        (!bytesEqual(current_authority_sha256,
                     permit.current_authority_image_sha256_,
                     kV5DigestBytes) ||
         !bytesEqual(next_authority_sha256,
                     permit.next_authority_image_sha256_,
                     kV5DigestBytes))) {
        status = MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    if (status == MigrationOperationalIntentStatus::Ok) {
        const MigrationOperationalIntentStatus left =
            readSlot(store, 0, slots[0]);
        const MigrationOperationalIntentStatus right =
            readSlot(store, 1, slots[1]);
        if (left != MigrationOperationalIntentStatus::Ok ||
            right != MigrationOperationalIntentStatus::Ok ||
            !slots[0].valid || !slots[1].valid ||
            !recordEqual(slots[0].record, permit.record_) ||
            !recordEqual(slots[1].record, permit.record_)) {
            status = MigrationOperationalIntentStatus::ReadbackFailure;
        }
    }
    for (size_t slot = 0;
         status == MigrationOperationalIntentStatus::Ok && slot < 2;
         ++slot) {
        uint8_t (&slot_sha256)[kV5DigestBytes] = frame.slot_sha256;
        CryptoProvider::secureZero(slot_sha256, sizeof(slot_sha256));
        status = hashBytes(
            slots[slot].encoded, sizeof(slots[slot].encoded), slot_sha256);
        if (status == MigrationOperationalIntentStatus::Ok &&
            (slots[slot].record.generation !=
                 permit.intent_slot_generation_[slot] ||
             !bytesEqual(slot_sha256,
                         permit.intent_slot_image_sha256_[slot],
                         sizeof(slot_sha256)))) {
            status = MigrationOperationalIntentStatus::ReadbackFailure;
        }
        CryptoProvider::secureZero(slot_sha256, sizeof(slot_sha256));
    }
    CryptoProvider::secureZero(
        current_authority_sha256, sizeof(current_authority_sha256));
    CryptoProvider::secureZero(
        next_authority_sha256, sizeof(next_authority_sha256));
    CryptoProvider::secureZero(slots, sizeof(slots));
    permit.clear();
    return status;
}

MigrationOperationalIntentStatus
AtomicMigrationOperationalIntentStore::revalidateConsumedStageBinding(
    MigrationOperationalIntentBlobStore &store,
    uint64_t issuer_serial,
    const uint64_t slot_generations[2],
    const uint8_t slot_image_sha256[2][kV5DigestBytes]
) {
    if (issuer_serial == 0 || issuer_serial != stage_permit_serial_ ||
        stage_permit_outstanding_ || slot_generations == nullptr ||
        slot_image_sha256 == nullptr) {
        return MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    return revalidateMirroredSlotBinding(
        store, slot_generations, slot_image_sha256);
}

MigrationOperationalIntentStatus
AtomicMigrationOperationalIntentStore::captureMirroredSlotBinding(
    MigrationOperationalIntentBlobStore &store,
    uint64_t slot_generations[2],
    uint8_t slot_image_sha256[2][kV5DigestBytes]
) {
    if (slot_generations == nullptr || slot_image_sha256 == nullptr ||
        quarantined_) {
        return quarantined_
            ? MigrationOperationalIntentStatus::Quarantined
            : MigrationOperationalIntentStatus::InvalidArgument;
    }
    memset(slot_generations, 0, sizeof(uint64_t) * 2U);
    memset(slot_image_sha256, 0, kV5DigestBytes * 2U);
    SlotObservation slot = {};
    uint8_t first_digest[kV5DigestBytes] = {};
    MigrationOperationalIntentStatus status =
        MigrationOperationalIntentStatus::Ok;
    for (size_t index = 0; index < 2; ++index) {
        CryptoProvider::secureZero(&slot, sizeof(slot));
        const MigrationOperationalIntentStatus read =
            readSlot(store, static_cast<uint8_t>(index), slot);
        if (read != MigrationOperationalIntentStatus::Ok ||
            !slot.valid) {
            status = MigrationOperationalIntentStatus::ReadbackFailure;
            break;
        }
        uint8_t digest[kV5DigestBytes] = {};
        const MigrationOperationalIntentStatus hashed = hashBytes(
            slot.encoded, sizeof(slot.encoded), digest);
        if (hashed != MigrationOperationalIntentStatus::Ok) {
            status = hashed;
        } else if (index == 1U &&
                   (!bytesEqual(digest, first_digest, sizeof(digest)) ||
                    slot.record.generation != slot_generations[0])) {
            status = MigrationOperationalIntentStatus::DivergentSlots;
        } else {
            slot_generations[index] = slot.record.generation;
            memcpy(slot_image_sha256[index], digest, sizeof(digest));
            if (index == 0U) memcpy(first_digest, digest, sizeof(digest));
        }
        CryptoProvider::secureZero(digest, sizeof(digest));
        if (status != MigrationOperationalIntentStatus::Ok) break;
    }
    CryptoProvider::secureZero(first_digest, sizeof(first_digest));
    CryptoProvider::secureZero(&slot, sizeof(slot));
    if (status != MigrationOperationalIntentStatus::Ok) {
        CryptoProvider::secureZero(
            slot_generations, sizeof(uint64_t) * 2U);
        CryptoProvider::secureZero(
            slot_image_sha256, kV5DigestBytes * 2U);
    }
    return status;
}

MigrationOperationalIntentStatus
AtomicMigrationOperationalIntentStore::revalidateMirroredSlotBinding(
    MigrationOperationalIntentBlobStore &store,
    const uint64_t slot_generations[2],
    const uint8_t slot_image_sha256[2][kV5DigestBytes]
) {
    if (slot_generations == nullptr || slot_image_sha256 == nullptr ||
        quarantined_) {
        return quarantined_
            ? MigrationOperationalIntentStatus::Quarantined
            : MigrationOperationalIntentStatus::InvalidArgument;
    }
    SlotObservation slot = {};
    MigrationOperationalIntentStatus status =
        MigrationOperationalIntentStatus::Ok;
    for (size_t index = 0; index < 2; ++index) {
        CryptoProvider::secureZero(&slot, sizeof(slot));
        const MigrationOperationalIntentStatus read =
            readSlot(store, static_cast<uint8_t>(index), slot);
        if (read != MigrationOperationalIntentStatus::Ok ||
            !slot.valid ||
            slot.record.generation != slot_generations[index]) {
            status = MigrationOperationalIntentStatus::ReadbackFailure;
            break;
        }
        uint8_t digest[kV5DigestBytes] = {};
        const MigrationOperationalIntentStatus hashed = hashBytes(
            slot.encoded, sizeof(slot.encoded), digest);
        if (hashed != MigrationOperationalIntentStatus::Ok) {
            status = hashed;
        } else if (!bytesEqual(
                       digest, slot_image_sha256[index], sizeof(digest))) {
            status = MigrationOperationalIntentStatus::ReadbackFailure;
        }
        CryptoProvider::secureZero(digest, sizeof(digest));
        if (status != MigrationOperationalIntentStatus::Ok) break;
    }
    CryptoProvider::secureZero(&slot, sizeof(slot));
    return status;
}

MigrationOperationalIntentStatus
AtomicMigrationOperationalIntentStore::loadForAuthority(
    MigrationOperationalIntentBlobStore &store,
    const uint8_t expected_board_id[16],
    uint64_t expected_board_epoch,
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &metadata,
    MigrationOperationalIntentEvidence &evidence
) {
    ScopedPrivateWorkingFrame<OperationalIntentLoadFrame,
        sizeof(private_working_frame_)> scoped_frame(
            private_working_frame_, private_working_frame_in_use_);
    if (!scoped_frame.valid()) {
        return MigrationOperationalIntentStatus::ResourceLimit;
    }
    OperationalIntentLoadFrame &frame = scoped_frame.get();
    evidence.clear();
    stage_permit_outstanding_ = false;
    if (stage_permit_serial_ != UINT64_MAX) {
        ++stage_permit_serial_;
    }
    if (quarantined_) return MigrationOperationalIntentStatus::Quarantined;
    if (expected_board_id == nullptr || expected_board_epoch == 0 ||
        authority.phase != MigrationPhase::CutoverArmed ||
        metadata.record_generation != authority.record_generation ||
        metadata.phase != authority.phase ||
        metadata.slot > 1U ||
        metadata.record_generation == 0 ||
        bytesZero(metadata.image_sha256, sizeof(metadata.image_sha256))) {
        return MigrationOperationalIntentStatus::InvalidArgument;
    }
    if (!bytesEqual(expected_board_id, authority.board_id,
                    sizeof(authority.board_id)) ||
        expected_board_epoch != authority.board_epoch) {
        quarantined_ = true;
        return MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    const MigrationOperationalIntentStatus metadata_status =
        validateAuthorityMetadata(authority, metadata);
    if (metadata_status != MigrationOperationalIntentStatus::Ok) {
        if (metadata_status ==
                MigrationOperationalIntentStatus::AuthorityMismatch) {
            quarantined_ = true;
        }
        return metadata_status;
    }
    SlotObservation (&slots)[2] = frame.slots;
    const MigrationOperationalIntentStatus left = readSlot(store, 0, slots[0]);
    const MigrationOperationalIntentStatus right = readSlot(store, 1, slots[1]);
    if (left == MigrationOperationalIntentStatus::Empty &&
        right == MigrationOperationalIntentStatus::Empty) {
        CryptoProvider::secureZero(slots, sizeof(slots));
        return MigrationOperationalIntentStatus::Empty;
    }
    if (left != MigrationOperationalIntentStatus::Ok ||
        right != MigrationOperationalIntentStatus::Ok ||
        !slots[0].valid || !slots[1].valid ||
        !recordEqual(slots[0].record, slots[1].record)) {
        quarantined_ = true;
        CryptoProvider::secureZero(slots, sizeof(slots));
        return MigrationOperationalIntentStatus::DivergentSlots;
    }
    const MigrationOperationalIntentRecord &record = slots[0].record;
    uint8_t (&authorization)[kV5DigestBytes] = frame.authorization;
    const MigrationAuthorityStatus calculated =
        calculateMigrationOperationalTargetAuthorization(
            record.target, authorization);
    uint8_t (&plan_workspace)[kReleasePlanCanonicalBytes] =
        frame.plan_workspace;
    uint8_t (&release_plan_sha256)[kV5DigestBytes] =
        frame.release_plan_sha256;
    const MigrationOperationalIntentStatus plan_status =
        calculateReleasePlanDigest(
            authority, plan_workspace, sizeof(plan_workspace),
            release_plan_sha256);
    if (calculated == MigrationAuthorityStatus::ResourceLimit ||
        calculated == MigrationAuthorityStatus::HashFailure ||
        plan_status != MigrationOperationalIntentStatus::Ok) {
        CryptoProvider::secureZero(authorization, sizeof(authorization));
        CryptoProvider::secureZero(
            release_plan_sha256, sizeof(release_plan_sha256));
        CryptoProvider::secureZero(slots, sizeof(slots));
        if (calculated == MigrationAuthorityStatus::ResourceLimit ||
            plan_status == MigrationOperationalIntentStatus::ResourceLimit) {
            return MigrationOperationalIntentStatus::ResourceLimit;
        }
        return MigrationOperationalIntentStatus::HashFailure;
    }
    const bool exact = calculated == MigrationAuthorityStatus::Ok &&
        record.generation != 0 &&
        bytesEqual(record.board_id, expected_board_id,
                   sizeof(record.board_id)) &&
        record.board_epoch == expected_board_epoch &&
        record.first_arm_authority_generation != 0 &&
        record.first_arm_authority_generation <=
            authority.record_generation &&
        bytesEqual(record.release_plan_sha256,
                   release_plan_sha256,
                   sizeof(record.release_plan_sha256)) &&
        record.maintenance_intent_generation ==
            authority.maintenance_intent.generation &&
        bytesEqual(record.maintenance_intent_digest,
                   authority.maintenance_intent.transaction_digest,
                   sizeof(record.maintenance_intent_digest)) &&
        bytesEqual(authorization,
                   authority.maintenance_intent.transaction_digest,
                   sizeof(authorization)) &&
        authorityPartitionMatchesTarget(authority, record.target);
    CryptoProvider::secureZero(authorization, sizeof(authorization));
    CryptoProvider::secureZero(
        release_plan_sha256, sizeof(release_plan_sha256));
    if (!exact) {
        quarantined_ = true;
        CryptoProvider::secureZero(slots, sizeof(slots));
        return MigrationOperationalIntentStatus::AuthorityMismatch;
    }
    if (observation_serial_ == UINT64_MAX) {
        quarantined_ = true;
        CryptoProvider::secureZero(slots, sizeof(slots));
        return MigrationOperationalIntentStatus::GenerationExhausted;
    }
    ++observation_serial_;
    evidence.record_ = record;
    evidence.observation_serial_ = observation_serial_;
    evidence.valid_ = true;
    CryptoProvider::secureZero(slots, sizeof(slots));
    return MigrationOperationalIntentStatus::Ok;
}

bool AtomicMigrationOperationalIntentStore::quarantined() const {
    return quarantined_;
}

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
void AtomicMigrationOperationalIntentStore::
setPostSnapshotMutationHookForTesting(
    PostSnapshotMutationHookForTesting hook,
    void *context
) {
    post_snapshot_mutation_hook_ = hook;
    post_snapshot_mutation_context_ = context;
}
#endif

} // namespace production
} // namespace rangelink
