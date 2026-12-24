#include "rangelink_production/state_capsule_v5.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/role1_replay_floor_catchup.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kCapsuleMagic[4] = {'R', 'L', 'C', '5'};
constexpr size_t kCapsuleCrcOffset = 160;
constexpr size_t kCapsuleCrcEnd = kCapsuleCrcOffset + sizeof(uint32_t);
constexpr size_t kCapsuleReservedOneOffset = 92;
constexpr size_t kCapsuleReservedOneBytes = 4;
constexpr size_t kCapsuleReservedTwoOffset = 164;
constexpr size_t kCapsuleReservedTwoBytes = 4;

class ScopedCapsuleWorkspaceWipe {
public:
    ScopedCapsuleWorkspaceWipe(uint8_t *workspace, size_t capacity)
        : workspace_(workspace), length_(capacity < kV5CapsuleMaximumBytes
              ? capacity : kV5CapsuleMaximumBytes) {}
    ~ScopedCapsuleWorkspaceWipe() {
        if (workspace_ != nullptr && length_ != 0) {
            CryptoProvider::secureZero(workspace_, length_);
        }
    }
    ScopedCapsuleWorkspaceWipe(const ScopedCapsuleWorkspaceWipe &) = delete;
    ScopedCapsuleWorkspaceWipe &operator=(
        const ScopedCapsuleWorkspaceWipe &
    ) = delete;

private:
    uint8_t *workspace_;
    size_t length_;
};

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return length == 0;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate |= bytes[index];
    }
    return aggregate == 0;
}

bool sourceIdentityValid(const V5LegacySourceIdentity &source) {
    const size_t expected_length =
        source.schema == kPersistentSchemaVersionV3
            ? kLegacyPersistentV3EncodedBytes
            : source.schema == kPersistentSchemaVersionV4
                ? kLegacyPersistentV4EncodedBytes
                : 0;
    return expected_length != 0 && source.storage_generation != 0 &&
        source.board_epoch != 0 &&
        source.encoded_length == expected_length &&
        !bytesAreZero(source.image_sha256, sizeof(source.image_sha256));
}

uint32_t capsuleCrc(const uint8_t *image, size_t length) {
    uint32_t value = UINT32_C(0xFFFFFFFF);
    for (size_t index = 0; index < length; ++index) {
        const uint8_t byte =
            index >= kCapsuleCrcOffset && index < kCapsuleCrcOffset + 4U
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

V5CapsuleStatus hashImage(
    const uint8_t *image,
    size_t length,
    uint8_t digest[kV5DigestBytes]
) {
    if (image == nullptr || digest == nullptr || length == 0) {
        return V5CapsuleStatus::InvalidArgument;
    }
    const ByteSpan span = {image, length};
    const CryptoStatus status = CryptoProvider::sha256(&span, 1, digest);
    if (status == CryptoStatus::Ok) return V5CapsuleStatus::Ok;
    return status == CryptoStatus::ResourceLimit
        ? V5CapsuleStatus::ResourceLimit
        : V5CapsuleStatus::HashFailure;
}

V5CapsuleStatus mapLegacyStatus(StateCodecStatus status) {
    switch (status) {
        case StateCodecStatus::Ok:
            return V5CapsuleStatus::Ok;
        case StateCodecStatus::Empty:
            return V5CapsuleStatus::Empty;
        case StateCodecStatus::InvalidArgument:
            return V5CapsuleStatus::InvalidArgument;
        case StateCodecStatus::TooShort:
            return V5CapsuleStatus::TooShort;
        case StateCodecStatus::BadMagic:
            return V5CapsuleStatus::BadMagic;
        case StateCodecStatus::UnsupportedSchema:
            return V5CapsuleStatus::UnsupportedSchema;
        case StateCodecStatus::LengthMismatch:
            return V5CapsuleStatus::LengthMismatch;
        case StateCodecStatus::CrcMismatch:
            return V5CapsuleStatus::CrcMismatch;
        case StateCodecStatus::InvalidField:
            return V5CapsuleStatus::InvalidField;
        case StateCodecStatus::ResourceLimit:
            return V5CapsuleStatus::ResourceLimit;
        case StateCodecStatus::GenerationExhausted:
            return V5CapsuleStatus::GenerationExhausted;
        case StateCodecStatus::IoFailure:
            return V5CapsuleStatus::IoFailure;
        case StateCodecStatus::ReadbackFailure:
            return V5CapsuleStatus::ReadbackFailure;
        case StateCodecStatus::HashFailure:
            return V5CapsuleStatus::HashFailure;
        case StateCodecStatus::DivergentSlots:
            return V5CapsuleStatus::DivergentSlots;
        case StateCodecStatus::Quarantined:
            return V5CapsuleStatus::Quarantined;
    }
    return V5CapsuleStatus::InvalidField;
}

bool slotFailureBlocksFallback(V5CapsuleStatus status) {
    switch (status) {
        case V5CapsuleStatus::Ok:
        case V5CapsuleStatus::Empty:
        case V5CapsuleStatus::TooShort:
        case V5CapsuleStatus::CrcMismatch:
            return false;
        default:
            return true;
    }
}

bool metadataSameImage(
    const V5CapsuleMetadata &left,
    const V5CapsuleMetadata &right
) {
    return left.encoded_length == right.encoded_length &&
        left.capsule_generation == right.capsule_generation &&
        CryptoProvider::constantTimeEqual(
            left.image_sha256, right.image_sha256,
            sizeof(left.image_sha256));
}

bool metadataMatchesReference(
    const V5CapsuleMetadata &metadata,
    const V5CapsuleReference &reference
) {
    return reference.slot <= 1U &&
        metadata.capsule_generation == reference.capsule_generation &&
        metadata.payload_storage_generation ==
            reference.payload_storage_generation &&
        metadata.encoded_length == reference.encoded_length &&
        v5ActivationIdEqual(metadata.activation_id, reference.activation_id) &&
        CryptoProvider::constantTimeEqual(
            metadata.image_sha256, reference.image_sha256,
            sizeof(reference.image_sha256));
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
        CryptoProvider::constantTimeEqual(
            left.image_sha256, right.image_sha256,
            sizeof(left.image_sha256));
}

V5CapsuleStatus mapAuthorityPermitStatus(
    MigrationAuthorityStatus status
) {
    switch (status) {
        case MigrationAuthorityStatus::Ok:
            return V5CapsuleStatus::Ok;
        case MigrationAuthorityStatus::ResourceLimit:
            return V5CapsuleStatus::ResourceLimit;
        case MigrationAuthorityStatus::IoFailure:
            return V5CapsuleStatus::IoFailure;
        case MigrationAuthorityStatus::ReadbackFailure:
        case MigrationAuthorityStatus::RecoveryPending:
            return V5CapsuleStatus::ReadbackFailure;
        case MigrationAuthorityStatus::Quarantined:
            return V5CapsuleStatus::Quarantined;
        default:
            return V5CapsuleStatus::RootMismatch;
    }
}

struct SlotInspection {
    V5CapsuleStatus status;
    bool valid;
    size_t length;
    V5CapsuleMetadata metadata;
};

bool sourceDoesNotRegress(
    const V5LegacySourceIdentity &older,
    const V5LegacySourceIdentity &newer
) {
    if (newer.storage_generation < older.storage_generation) return false;
    if (older.schema == kPersistentSchemaVersionV4 &&
        newer.schema == kPersistentSchemaVersionV3) {
        return false;
    }
    if (newer.storage_generation == older.storage_generation) {
        return newer.schema == older.schema &&
            newer.board_epoch == older.board_epoch &&
            newer.encoded_length == older.encoded_length &&
            CryptoProvider::constantTimeEqual(
                newer.image_sha256, older.image_sha256,
                sizeof(newer.image_sha256));
    }
    return newer.board_epoch == older.board_epoch;
}

bool sourceIdentityEqual(
    const V5LegacySourceIdentity &left,
    const V5LegacySourceIdentity &right
) {
    return left.schema == right.schema &&
        left.storage_generation == right.storage_generation &&
        left.board_epoch == right.board_epoch &&
        left.encoded_length == right.encoded_length &&
        CryptoProvider::constantTimeEqual(
            left.image_sha256, right.image_sha256,
            sizeof(left.image_sha256));
}

bool validSlotPair(
    const SlotInspection &left,
    const SlotInspection &right
) {
    if (!v5ActivationIdEqual(left.metadata.activation_id,
                             right.metadata.activation_id) ||
        left.metadata.board_epoch != right.metadata.board_epoch ||
        !CryptoProvider::constantTimeEqual(
            left.metadata.board_id, right.metadata.board_id,
            sizeof(left.metadata.board_id))) {
        return false;
    }
    if (left.metadata.capsule_generation ==
        right.metadata.capsule_generation) {
        return metadataSameImage(left.metadata, right.metadata);
    }
    const V5CapsuleMetadata &older =
        left.metadata.capsule_generation < right.metadata.capsule_generation
            ? left.metadata : right.metadata;
    const V5CapsuleMetadata &newer =
        left.metadata.capsule_generation < right.metadata.capsule_generation
            ? right.metadata : left.metadata;
    return newer.capsule_generation == older.capsule_generation + 1U &&
        newer.payload_storage_generation >=
            older.payload_storage_generation &&
        sourceDoesNotRegress(older.source, newer.source);
}

V5CapsuleStatus inspectSlot(
    V5CapsuleBlobStore &store,
    uint8_t slot,
    uint8_t *workspace,
    size_t workspace_capacity,
    PersistentState &decoded,
    SlotInspection &inspection
) {
    memset(&inspection, 0, sizeof(inspection));
    inspection.status = V5CapsuleStatus::Empty;
    size_t length = 0;
    if (!store.readCapsuleSlot(
            slot, workspace, workspace_capacity, length)) {
        inspection.status = V5CapsuleStatus::IoFailure;
        return inspection.status;
    }
    if (length == 0) return inspection.status;
    inspection.length = length;
    inspection.status = decodeV5Capsule(
        workspace, length, decoded, inspection.metadata);
    inspection.valid = inspection.status == V5CapsuleStatus::Ok;
    return inspection.status;
}

void clearMetadata(V5CapsuleMetadata &metadata) {
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
}

} // namespace

V5LoadedCapsuleEvidence::V5LoadedCapsuleEvidence()
    : valid_(false), issuer_(nullptr), store_(nullptr),
      observation_serial_(0), slot_(0), metadata_{} {}

V5LoadedCapsuleEvidence::~V5LoadedCapsuleEvidence() { clear(); }

void V5LoadedCapsuleEvidence::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool V5LoadedCapsuleEvidence::valid() const { return valid_; }

V5PromotionRequiredEvidence::V5PromotionRequiredEvidence()
    : valid_(false), issuer_(nullptr), store_(nullptr),
      issuer_serial_(0), observation_serial_(0), predecessor_{}, successor_slot_(0),
      successor_{} {}

V5PromotionRequiredEvidence::~V5PromotionRequiredEvidence() { clear(); }

void V5PromotionRequiredEvidence::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool V5PromotionRequiredEvidence::valid() const { return valid_; }

V5ShadowWritePermit::V5ShadowWritePermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      lifecycle_verifier_(nullptr),
      authority_observation_serial_(0), authority_record_generation_(0),
      authority_image_sha256_{}, board_epoch_(0), board_id_{},
      activation_id_{}, source_{}, capsule_{} {}

V5ShadowWritePermit::~V5ShadowWritePermit() { clear(); }

void V5ShadowWritePermit::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool V5ShadowWritePermit::valid() const { return valid_; }

V5ActiveWritePermit::V5ActiveWritePermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      evidence_verifier_(nullptr),
      lifecycle_verifier_(nullptr), capsule_issuer_(nullptr),
      capsule_store_(nullptr), authority_observation_serial_(0),
      authority_record_generation_(0), authority_image_sha256_{},
      board_epoch_(0), board_id_{}, activation_id_{}, source_{},
      capsule_{} {}

V5ActiveWritePermit::~V5ActiveWritePermit() { clear(); }

void V5ActiveWritePermit::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool V5ActiveWritePermit::valid() const { return valid_; }

bool v5ActivationIdEqual(
    const V5ActivationId &left,
    const V5ActivationId &right
) {
    return CryptoProvider::constantTimeEqual(
        left.bytes, right.bytes, sizeof(left.bytes));
}

bool v5ActivationIdIsZero(const V5ActivationId &value) {
    return bytesAreZero(value.bytes, sizeof(value.bytes));
}

V5CapsuleStatus inspectLegacySourceForV5(
    const uint8_t *input,
    size_t length,
    PersistentState &decoded,
    V5LegacySourceIdentity &identity
) {
    clearPersistentState(decoded);
    CryptoProvider::secureZero(&identity, sizeof(identity));
    if (input == nullptr) return V5CapsuleStatus::InvalidArgument;
    if (length < 40U) return V5CapsuleStatus::TooShort;
    if (length > kPersistentImageMaximumBytes || length > UINT32_MAX) {
        return V5CapsuleStatus::ResourceLimit;
    }
    const StateCodecStatus legacy = decodePersistentState(
        input, length, decoded);
    if (legacy != StateCodecStatus::Ok) return mapLegacyStatus(legacy);
    const uint16_t schema = readLe16(input + 4);
    const size_t expected = schema == kPersistentSchemaVersionV3
        ? kLegacyPersistentV3EncodedBytes
        : schema == kPersistentSchemaVersionV4
            ? kLegacyPersistentV4EncodedBytes
            : 0;
    if (expected == 0) {
        clearPersistentState(decoded);
        return V5CapsuleStatus::UnsupportedSchema;
    }
    if (length != expected) {
        clearPersistentState(decoded);
        return V5CapsuleStatus::LengthMismatch;
    }
    const V5CapsuleStatus hashed = hashImage(
        input, length, identity.image_sha256);
    if (hashed != V5CapsuleStatus::Ok) {
        clearPersistentState(decoded);
        CryptoProvider::secureZero(&identity, sizeof(identity));
        return hashed;
    }
    identity.schema = schema;
    identity.storage_generation = decoded.storage_generation;
    identity.board_epoch = decoded.board_epoch;
    identity.encoded_length = static_cast<uint32_t>(length);
    return V5CapsuleStatus::Ok;
}

V5CapsuleStatus verifyLegacySourceImageForV5(
    const uint8_t *input,
    size_t length,
    const V5LegacySourceIdentity &expected
) {
    if (input == nullptr || !sourceIdentityValid(expected)) {
        return V5CapsuleStatus::InvalidArgument;
    }
    if (length > kPersistentImageMaximumBytes || length > UINT32_MAX) {
        return V5CapsuleStatus::ResourceLimit;
    }
    if (length != expected.encoded_length) {
        return V5CapsuleStatus::RootMismatch;
    }
    uint8_t digest[kV5DigestBytes] = {};
    const V5CapsuleStatus status = hashImage(input, length, digest);
    if (status != V5CapsuleStatus::Ok) return status;
    const bool matches = CryptoProvider::constantTimeEqual(
        digest, expected.image_sha256, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    return matches ? V5CapsuleStatus::Ok : V5CapsuleStatus::RootMismatch;
}

static V5CapsuleStatus encodeDecodedV5Capsule(
    const PersistentState &state,
    const V5LegacySourceIdentity &source,
    const V5ActivationId &activation_id,
    uint64_t capsule_generation,
    uint32_t feature_mask,
    uint8_t *output,
    size_t capacity,
    size_t &output_length,
    V5CapsuleMetadata &metadata
) {
    output_length = 0;
    clearMetadata(metadata);
    if (output == nullptr || !sourceIdentityValid(source) ||
        v5ActivationIdIsZero(activation_id) || capsule_generation == 0 ||
        state.board_epoch == 0 || state.storage_generation <
            source.storage_generation || state.board_epoch !=
            source.board_epoch ||
        !state.provisioning.board_identity_provisioned ||
        bytesAreZero(state.provisioning.board_id.bytes,
                     sizeof(state.provisioning.board_id.bytes)) ||
        feature_mask != kV5Phase2FeatureMask) {
        return V5CapsuleStatus::InvalidArgument;
    }
    if (capacity < kV5Phase2CapsuleEncodedBytes ||
        capacity > UINT32_MAX) {
        return V5CapsuleStatus::ResourceLimit;
    }

    memset(output, 0, kV5CapsuleHeaderBytes);
    size_t payload_length = 0;
    const StateCodecStatus payload_status = encodePersistentState(
        state, output + kV5CapsuleHeaderBytes,
        capacity - kV5CapsuleHeaderBytes, payload_length);
    if (payload_status != StateCodecStatus::Ok) {
        return mapLegacyStatus(payload_status);
    }
    if (payload_length != kLegacyPersistentV4EncodedBytes ||
        readLe16(output + kV5CapsuleHeaderBytes + 4) !=
            kV5CapsulePayloadSchemaVersion) {
        return V5CapsuleStatus::LengthMismatch;
    }
    const size_t total_length = kV5CapsuleHeaderBytes + payload_length;
    if (total_length > kV5CapsuleMaximumBytes || total_length > UINT32_MAX) {
        return V5CapsuleStatus::ResourceLimit;
    }

    memcpy(output, kCapsuleMagic, sizeof(kCapsuleMagic));
    writeLe16(output + 4, kV5CapsuleSchemaVersion);
    writeLe16(output + 6, kV5CapsuleHeaderBytes);
    writeLe32(output + 8, static_cast<uint32_t>(total_length));
    writeLe32(output + 12, static_cast<uint32_t>(payload_length));
    writeLe64(output + 16, capsule_generation);
    writeLe64(output + 24, state.board_epoch);
    memcpy(output + 32, state.provisioning.board_id.bytes, 16);
    memcpy(output + 48, activation_id.bytes, sizeof(activation_id.bytes));
    writeLe16(output + 64, source.schema);
    writeLe16(output + 66, kV5CapsulePayloadSchemaVersion);
    writeLe32(output + 68, feature_mask);
    writeLe64(output + 72, source.storage_generation);
    writeLe32(output + 80, source.encoded_length);
    writeLe64(output + 84, state.storage_generation);
    memcpy(output + 96, source.image_sha256, sizeof(source.image_sha256));

    V5CapsuleStatus status = hashImage(
        output + kV5CapsuleHeaderBytes, payload_length, output + 128);
    if (status != V5CapsuleStatus::Ok) return status;
    writeLe32(output + kCapsuleCrcOffset,
              capsuleCrc(output, total_length));

    metadata.capsule_generation = capsule_generation;
    metadata.board_epoch = state.board_epoch;
    memcpy(metadata.board_id, state.provisioning.board_id.bytes,
           sizeof(metadata.board_id));
    metadata.activation_id = activation_id;
    metadata.source = source;
    metadata.payload_schema = kV5CapsulePayloadSchemaVersion;
    metadata.payload_length = static_cast<uint32_t>(payload_length);
    metadata.payload_storage_generation = state.storage_generation;
    metadata.feature_mask = feature_mask;
    memcpy(metadata.payload_sha256, output + 128,
           sizeof(metadata.payload_sha256));
    metadata.encoded_length = static_cast<uint32_t>(total_length);
    status = hashImage(output, total_length, metadata.image_sha256);
    if (status != V5CapsuleStatus::Ok) {
        clearMetadata(metadata);
        return status;
    }
    output_length = total_length;
    return V5CapsuleStatus::Ok;
}

V5CapsuleStatus encodeV5CapsuleFromLegacy(
    const uint8_t *legacy_input,
    size_t legacy_length,
    PersistentState &state_scratch,
    const V5ActivationId &activation_id,
    uint64_t capsule_generation,
    uint32_t feature_mask,
    uint8_t *output,
    size_t capacity,
    size_t &output_length,
    V5CapsuleMetadata &metadata
) {
    output_length = 0;
    clearMetadata(metadata);
    V5LegacySourceIdentity source = {};
    const V5CapsuleStatus inspected = inspectLegacySourceForV5(
        legacy_input, legacy_length, state_scratch, source);
    if (inspected != V5CapsuleStatus::Ok) return inspected;
    if (state_scratch.storage_generation != source.storage_generation ||
        state_scratch.board_epoch != source.board_epoch) {
        return V5CapsuleStatus::InvalidField;
    }
    return encodeDecodedV5Capsule(
        state_scratch, source, activation_id, capsule_generation,
        feature_mask, output, capacity, output_length, metadata);
}

V5CapsuleStatus decodeV5Capsule(
    const uint8_t *input,
    size_t length,
    PersistentState &decoded,
    V5CapsuleMetadata &metadata
) {
    clearPersistentState(decoded);
    clearMetadata(metadata);
    if (input == nullptr) return V5CapsuleStatus::InvalidArgument;
    if (length > kV5CapsuleMaximumBytes || length > UINT32_MAX) {
        return V5CapsuleStatus::ResourceLimit;
    }
    // A blob without a complete CRC field is physically torn.  Once that
    // field is present, validate the CRC across the actual bytes before
    // trusting any purported magic, lengths, schema, or semantic fields.
    if (length < kCapsuleCrcEnd) return V5CapsuleStatus::TooShort;
    if (readLe32(input + kCapsuleCrcOffset) != capsuleCrc(input, length)) {
        return V5CapsuleStatus::CrcMismatch;
    }
    if (length != kV5Phase2CapsuleEncodedBytes) {
        return V5CapsuleStatus::LengthMismatch;
    }
    if (memcmp(input, kCapsuleMagic, sizeof(kCapsuleMagic)) != 0) {
        return V5CapsuleStatus::BadMagic;
    }
    const uint16_t header_length = readLe16(input + 6);
    const uint32_t total_length = readLe32(input + 8);
    const uint32_t payload_length = readLe32(input + 12);
    if (header_length != kV5CapsuleHeaderBytes || total_length != length ||
        payload_length != length - kV5CapsuleHeaderBytes ||
        payload_length != kLegacyPersistentV4EncodedBytes) {
        return V5CapsuleStatus::LengthMismatch;
    }
    // Whole-image CRC and actual length precede the schema decision so a
    // complete future image cannot be mistaken for ordinary corruption.
    if (readLe16(input + 4) != kV5CapsuleSchemaVersion) {
        return V5CapsuleStatus::UnsupportedSchema;
    }
    if (!bytesAreZero(input + kCapsuleReservedOneOffset,
                      kCapsuleReservedOneBytes) ||
        !bytesAreZero(input + kCapsuleReservedTwoOffset,
                      kCapsuleReservedTwoBytes)) {
        return V5CapsuleStatus::InvalidField;
    }

    metadata.capsule_generation = readLe64(input + 16);
    metadata.board_epoch = readLe64(input + 24);
    memcpy(metadata.board_id, input + 32, sizeof(metadata.board_id));
    memcpy(metadata.activation_id.bytes, input + 48,
           sizeof(metadata.activation_id.bytes));
    metadata.source.schema = readLe16(input + 64);
    metadata.payload_schema = readLe16(input + 66);
    metadata.feature_mask = readLe32(input + 68);
    metadata.source.storage_generation = readLe64(input + 72);
    metadata.source.board_epoch = metadata.board_epoch;
    metadata.source.encoded_length = readLe32(input + 80);
    metadata.payload_storage_generation = readLe64(input + 84);
    memcpy(metadata.source.image_sha256, input + 96,
           sizeof(metadata.source.image_sha256));
    memcpy(metadata.payload_sha256, input + 128,
           sizeof(metadata.payload_sha256));
    metadata.payload_length = payload_length;
    metadata.encoded_length = total_length;

    if (metadata.capsule_generation == 0 || metadata.board_epoch == 0 ||
        bytesAreZero(metadata.board_id, sizeof(metadata.board_id)) ||
        v5ActivationIdIsZero(metadata.activation_id) ||
        !sourceIdentityValid(metadata.source) ||
        metadata.payload_schema != kV5CapsulePayloadSchemaVersion ||
        metadata.feature_mask != kV5Phase2FeatureMask ||
        metadata.payload_storage_generation <
            metadata.source.storage_generation) {
        clearMetadata(metadata);
        return V5CapsuleStatus::InvalidField;
    }

    uint8_t payload_digest[kV5DigestBytes] = {};
    V5CapsuleStatus status = hashImage(
        input + kV5CapsuleHeaderBytes, payload_length, payload_digest);
    if (status != V5CapsuleStatus::Ok) return status;
    const bool payload_matches = CryptoProvider::constantTimeEqual(
        payload_digest, metadata.payload_sha256, sizeof(payload_digest));
    CryptoProvider::secureZero(payload_digest, sizeof(payload_digest));
    if (!payload_matches) {
        clearMetadata(metadata);
        return V5CapsuleStatus::HashFailure;
    }

    const StateCodecStatus payload_status = decodePersistentState(
        input + kV5CapsuleHeaderBytes, payload_length, decoded);
    if (payload_status != StateCodecStatus::Ok) {
        clearMetadata(metadata);
        // The outer capsule's exact length and CRC have already validated.
        // Do not surface a nested legacy CRC/length error as recoverable
        // top-level tearing: a CRC-valid capsule with an invalid canonical
        // payload is authoritative and must block peer fallback.
        if (payload_status == StateCodecStatus::ResourceLimit) {
            return V5CapsuleStatus::ResourceLimit;
        }
        if (payload_status == StateCodecStatus::HashFailure) {
            return V5CapsuleStatus::HashFailure;
        }
        return V5CapsuleStatus::InvalidField;
    }
    if (decoded.board_epoch != metadata.board_epoch ||
        decoded.storage_generation != metadata.payload_storage_generation ||
        decoded.board_epoch != metadata.source.board_epoch ||
        !decoded.provisioning.board_identity_provisioned ||
        !CryptoProvider::constantTimeEqual(
            decoded.provisioning.board_id.bytes, metadata.board_id,
            sizeof(metadata.board_id))) {
        clearPersistentState(decoded);
        clearMetadata(metadata);
        return V5CapsuleStatus::InvalidField;
    }
    status = hashImage(input, length, metadata.image_sha256);
    if (status != V5CapsuleStatus::Ok) {
        clearPersistentState(decoded);
        clearMetadata(metadata);
        return status;
    }
    return V5CapsuleStatus::Ok;
}

AtomicV5CapsuleStore::AtomicV5CapsuleStore()
    : observed_(false), loaded_(false), quarantined_(false), active_slot_(0),
      active_generation_(0), active_payload_generation_(0),
      active_encoded_length_(0), active_board_epoch_(0), active_board_id_{},
      active_image_sha256_{}, active_activation_id_{}, active_source_{},
      bound_store_(nullptr), observation_serial_(0), current_metadata_{},
      promotion_required_(false), promotion_predecessor_{},
      promotion_evidence_outstanding_(false),
      promotion_evidence_serial_(0) {}

V5CapsuleStatus AtomicV5CapsuleStore::loadLatest(
    V5CapsuleBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity,
    PersistentState &decoded,
    V5CapsuleMetadata &metadata
) {
    ScopedCapsuleWorkspaceWipe wipe(workspace, workspace_capacity);
    clearPersistentState(decoded);
    clearMetadata(metadata);
    observed_ = false;
    loaded_ = false;
    promotion_evidence_outstanding_ = false;
    promotion_required_ = false;
    CryptoProvider::secureZero(&promotion_predecessor_,
                               sizeof(promotion_predecessor_));
    bound_store_ = &store;
    CryptoProvider::secureZero(&current_metadata_,
                               sizeof(current_metadata_));
    if (observation_serial_ == UINT64_MAX) {
        quarantined_ = true;
        return V5CapsuleStatus::GenerationExhausted;
    }
    ++observation_serial_;
    if (workspace == nullptr || workspace_capacity < kV5CapsuleMaximumBytes) {
        quarantined_ = true;
        return V5CapsuleStatus::ResourceLimit;
    }
    SlotInspection slots[2] = {};
    inspectSlot(store, 0, workspace, workspace_capacity, decoded, slots[0]);
    inspectSlot(store, 1, workspace, workspace_capacity, decoded, slots[1]);
    clearPersistentState(decoded);

    if (slotFailureBlocksFallback(slots[0].status) ||
        slotFailureBlocksFallback(slots[1].status)) {
        quarantined_ = true;
        return slotFailureBlocksFallback(slots[0].status)
            ? slots[0].status : slots[1].status;
    }
    if (!slots[0].valid && !slots[1].valid) {
        if (slots[0].status == V5CapsuleStatus::Empty &&
            slots[1].status == V5CapsuleStatus::Empty) {
            observed_ = true;
            quarantined_ = false;
            return V5CapsuleStatus::Empty;
        }
        quarantined_ = true;
        return slots[0].status != V5CapsuleStatus::Empty
            ? slots[0].status : slots[1].status;
    }
    if (slots[0].valid && slots[1].valid) {
        if (!validSlotPair(slots[0], slots[1])) {
            quarantined_ = true;
            return V5CapsuleStatus::DivergentSlots;
        }
    }
    if (slots[0].valid != slots[1].valid) {
        const uint8_t valid = slots[0].valid ? 0U : 1U;
        const uint8_t peer = static_cast<uint8_t>(valid ^ 1U);
        if (slots[peer].status == V5CapsuleStatus::Empty &&
            slots[valid].metadata.capsule_generation != 1U) {
            quarantined_ = true;
            return V5CapsuleStatus::DivergentSlots;
        }
    }
    const uint8_t selected = slots[1].valid &&
        (!slots[0].valid || slots[1].metadata.capsule_generation >
            slots[0].metadata.capsule_generation) ? 1U : 0U;
    size_t selected_length = 0;
    if (!store.readCapsuleSlot(selected, workspace, workspace_capacity,
                               selected_length)) {
        quarantined_ = true;
        return V5CapsuleStatus::IoFailure;
    }
    V5CapsuleMetadata selected_metadata = {};
    const V5CapsuleStatus decoded_status = decodeV5Capsule(
        workspace, selected_length, decoded, selected_metadata);
    if (decoded_status != V5CapsuleStatus::Ok ||
        !metadataSameImage(selected_metadata, slots[selected].metadata)) {
        clearPersistentState(decoded);
        quarantined_ = true;
        return decoded_status == V5CapsuleStatus::HashFailure ||
                decoded_status == V5CapsuleStatus::ResourceLimit
            ? decoded_status : V5CapsuleStatus::ReadbackFailure;
    }
    metadata = selected_metadata;
    current_metadata_ = selected_metadata;
    active_slot_ = selected;
    active_generation_ = metadata.capsule_generation;
    active_payload_generation_ = metadata.payload_storage_generation;
    active_encoded_length_ = metadata.encoded_length;
    active_board_epoch_ = metadata.board_epoch;
    memcpy(active_board_id_, metadata.board_id, sizeof(active_board_id_));
    memcpy(active_image_sha256_, metadata.image_sha256,
           sizeof(active_image_sha256_));
    active_activation_id_ = metadata.activation_id;
    active_source_ = metadata.source;
    observed_ = true;
    loaded_ = true;
    quarantined_ = false;
    return V5CapsuleStatus::Ok;
}

V5CapsuleStatus AtomicV5CapsuleStore::loadReferenced(
    V5CapsuleBlobStore &store,
    const V5CapsuleReference &reference,
    uint8_t *workspace,
    size_t workspace_capacity,
    PersistentState &decoded,
    V5CapsuleMetadata &metadata
) {
    ScopedCapsuleWorkspaceWipe wipe(workspace, workspace_capacity);
    clearPersistentState(decoded);
    clearMetadata(metadata);
    observed_ = false;
    loaded_ = false;
    promotion_evidence_outstanding_ = false;
    promotion_required_ = false;
    CryptoProvider::secureZero(&promotion_predecessor_,
                               sizeof(promotion_predecessor_));
    bound_store_ = &store;
    CryptoProvider::secureZero(&current_metadata_,
                               sizeof(current_metadata_));
    if (observation_serial_ == UINT64_MAX) {
        quarantined_ = true;
        return V5CapsuleStatus::GenerationExhausted;
    }
    ++observation_serial_;
    if (reference.slot > 1U || workspace == nullptr ||
        workspace_capacity < kV5CapsuleMaximumBytes) {
        quarantined_ = true;
        return workspace == nullptr ||
                workspace_capacity < kV5CapsuleMaximumBytes
            ? V5CapsuleStatus::ResourceLimit
            : V5CapsuleStatus::InvalidArgument;
    }
    SlotInspection slots[2] = {};
    inspectSlot(store, 0, workspace, workspace_capacity, decoded, slots[0]);
    inspectSlot(store, 1, workspace, workspace_capacity, decoded, slots[1]);
    clearPersistentState(decoded);
    if (slotFailureBlocksFallback(slots[0].status) ||
        slotFailureBlocksFallback(slots[1].status)) {
        quarantined_ = true;
        return slotFailureBlocksFallback(slots[0].status)
            ? slots[0].status : slots[1].status;
    }
    if (slots[0].valid && slots[1].valid &&
        !validSlotPair(slots[0], slots[1])) {
        quarantined_ = true;
        return V5CapsuleStatus::DivergentSlots;
    }
    if (slots[0].valid != slots[1].valid) {
        const uint8_t valid = slots[0].valid ? 0U : 1U;
        const uint8_t peer = static_cast<uint8_t>(valid ^ 1U);
        if (slots[peer].status == V5CapsuleStatus::Empty &&
            slots[valid].metadata.capsule_generation != 1U) {
            quarantined_ = true;
            return V5CapsuleStatus::DivergentSlots;
        }
    }
    if (!slots[reference.slot].valid ||
        !metadataMatchesReference(slots[reference.slot].metadata, reference)) {
        quarantined_ = true;
        return V5CapsuleStatus::RootMismatch;
    }
    uint8_t selected = reference.slot;
    V5CapsuleStatus result = V5CapsuleStatus::Ok;
    const uint8_t peer = static_cast<uint8_t>(reference.slot ^ 1U);
    if (slots[peer].valid &&
        slots[peer].metadata.capsule_generation >
            slots[reference.slot].metadata.capsule_generation) {
        // A complete adjacent successor is an unpublished publication, not an
        // inactive scratch blob.  Load it for authority promotion and refuse
        // to expose the referenced predecessor as writable.
        selected = peer;
        result = V5CapsuleStatus::PromotionRequired;
    }
    size_t selected_length = 0;
    if (!store.readCapsuleSlot(selected, workspace, workspace_capacity,
                               selected_length)) {
        quarantined_ = true;
        return V5CapsuleStatus::IoFailure;
    }
    V5CapsuleMetadata selected_metadata = {};
    const V5CapsuleStatus decoded_status = decodeV5Capsule(
        workspace, selected_length, decoded, selected_metadata);
    if (decoded_status != V5CapsuleStatus::Ok ||
        !metadataSameImage(selected_metadata, slots[selected].metadata) ||
        (result == V5CapsuleStatus::Ok &&
         !metadataMatchesReference(selected_metadata, reference))) {
        clearPersistentState(decoded);
        quarantined_ = true;
        return decoded_status == V5CapsuleStatus::HashFailure ||
                decoded_status == V5CapsuleStatus::ResourceLimit
            ? decoded_status : V5CapsuleStatus::ReadbackFailure;
    }
    metadata = selected_metadata;
    current_metadata_ = selected_metadata;
    active_slot_ = selected;
    active_generation_ = metadata.capsule_generation;
    active_payload_generation_ = metadata.payload_storage_generation;
    active_encoded_length_ = metadata.encoded_length;
    active_board_epoch_ = metadata.board_epoch;
    memcpy(active_board_id_, metadata.board_id, sizeof(active_board_id_));
    memcpy(active_image_sha256_, metadata.image_sha256,
           sizeof(active_image_sha256_));
    active_activation_id_ = metadata.activation_id;
    active_source_ = metadata.source;
    observed_ = true;
    loaded_ = true;
    quarantined_ = false;
    promotion_required_ = result == V5CapsuleStatus::PromotionRequired;
    if (promotion_required_) {
        promotion_predecessor_ = reference;
    }
    return result;
}

V5CapsuleStatus AtomicV5CapsuleStore::issueLoadedEvidence(
    V5CapsuleBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity,
    V5LoadedCapsuleEvidence &evidence
) {
    ScopedCapsuleWorkspaceWipe wipe(workspace, workspace_capacity);
    evidence.clear();
    if (quarantined_) return V5CapsuleStatus::Quarantined;
    if (!observed_ || !loaded_ || bound_store_ != &store) {
        return V5CapsuleStatus::NotLoaded;
    }
    if (workspace == nullptr || workspace_capacity < kV5CapsuleMaximumBytes) {
        return V5CapsuleStatus::ResourceLimit;
    }
    size_t length = 0;
    if (!store.readCapsuleSlot(
            active_slot_, workspace, workspace_capacity, length)) {
        return V5CapsuleStatus::IoFailure;
    }
    uint8_t digest[kV5DigestBytes] = {};
    V5CapsuleStatus status = length == active_encoded_length_
        ? hashImage(workspace, length, digest)
        : V5CapsuleStatus::ReadbackFailure;
    const bool exact = status == V5CapsuleStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            digest, active_image_sha256_, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    if (!exact) {
        return status == V5CapsuleStatus::HashFailure ||
                status == V5CapsuleStatus::ResourceLimit
            ? status : V5CapsuleStatus::ReadbackFailure;
    }
    evidence.valid_ = true;
    evidence.issuer_ = this;
    evidence.store_ = &store;
    evidence.observation_serial_ = observation_serial_;
    evidence.slot_ = active_slot_;
    evidence.metadata_ = current_metadata_;
    return V5CapsuleStatus::Ok;
}

V5CapsuleStatus AtomicV5CapsuleStore::issuePromotionRequiredEvidence(
    V5CapsuleBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity,
    V5PromotionRequiredEvidence &evidence
) {
    ScopedCapsuleWorkspaceWipe wipe(workspace, workspace_capacity);
    evidence.clear();
    if (quarantined_) return V5CapsuleStatus::Quarantined;
    if (!promotion_required_ || !observed_ || !loaded_ ||
        bound_store_ != &store ||
        active_slot_ !=
            static_cast<uint8_t>(promotion_predecessor_.slot ^ 1U) ||
        current_metadata_.capsule_generation !=
            promotion_predecessor_.capsule_generation + 1U ||
        current_metadata_.payload_storage_generation !=
            promotion_predecessor_.payload_storage_generation + 1U ||
        !v5ActivationIdEqual(current_metadata_.activation_id,
                             promotion_predecessor_.activation_id)) {
        return V5CapsuleStatus::NotLoaded;
    }
    if (workspace == nullptr || workspace_capacity < kV5CapsuleMaximumBytes) {
        return V5CapsuleStatus::ResourceLimit;
    }
    if (promotion_evidence_serial_ == UINT64_MAX) {
        promotion_evidence_outstanding_ = false;
        return V5CapsuleStatus::GenerationExhausted;
    }

    const auto readExact = [&](uint8_t slot, uint32_t expected_length,
                               const uint8_t expected_digest[kV5DigestBytes]) {
        size_t length = 0;
        if (!store.readCapsuleSlot(
                slot, workspace, workspace_capacity, length)) {
            return V5CapsuleStatus::IoFailure;
        }
        uint8_t digest[kV5DigestBytes] = {};
        V5CapsuleStatus status = length == expected_length
            ? hashImage(workspace, length, digest)
            : V5CapsuleStatus::ReadbackFailure;
        const bool exact = status == V5CapsuleStatus::Ok &&
            CryptoProvider::constantTimeEqual(
                digest, expected_digest, sizeof(digest));
        CryptoProvider::secureZero(digest, sizeof(digest));
        return exact ? V5CapsuleStatus::Ok
                     : (status == V5CapsuleStatus::HashFailure ||
                        status == V5CapsuleStatus::ResourceLimit
                            ? status : V5CapsuleStatus::ReadbackFailure);
    };
    V5CapsuleStatus status = readExact(
        promotion_predecessor_.slot,
        promotion_predecessor_.encoded_length,
        promotion_predecessor_.image_sha256);
    if (status == V5CapsuleStatus::Ok) {
        status = readExact(active_slot_, current_metadata_.encoded_length,
                           current_metadata_.image_sha256);
    }
    if (status != V5CapsuleStatus::Ok) return status;

    evidence.valid_ = true;
    evidence.issuer_ = this;
    evidence.store_ = &store;
    ++promotion_evidence_serial_;
    evidence.issuer_serial_ = promotion_evidence_serial_;
    evidence.observation_serial_ = observation_serial_;
    evidence.predecessor_ = promotion_predecessor_;
    evidence.successor_slot_ = active_slot_;
    evidence.successor_ = current_metadata_;
    promotion_evidence_outstanding_ = true;
    return V5CapsuleStatus::Ok;
}

V5CapsuleStatus AtomicV5CapsuleStore::consumePromotionRequiredEvidence(
    V5PromotionRequiredEvidence &evidence,
    const V5CapsuleReference &expected_predecessor,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedCapsuleWorkspaceWipe wipe(workspace, workspace_capacity);
    const bool identity_matches = evidence.valid_ &&
        evidence.issuer_ == this && evidence.store_ == bound_store_ &&
        promotion_evidence_outstanding_ &&
        evidence.issuer_serial_ == promotion_evidence_serial_ &&
        evidence.observation_serial_ == observation_serial_ &&
        promotion_required_ && observed_ && loaded_ &&
        capsuleReferenceEqual(evidence.predecessor_,
                              promotion_predecessor_) &&
        capsuleReferenceEqual(expected_predecessor,
                              promotion_predecessor_) &&
        evidence.successor_slot_ == active_slot_ &&
        metadataSameImage(evidence.successor_, current_metadata_);
    const V5CapsuleReference predecessor = evidence.predecessor_;
    const V5CapsuleMetadata successor = evidence.successor_;
    const uint8_t successor_slot = evidence.successor_slot_;
    evidence.clear();
    promotion_evidence_outstanding_ = false;
    promotion_required_ = false;
    CryptoProvider::secureZero(&promotion_predecessor_,
                               sizeof(promotion_predecessor_));
    if (!identity_matches || workspace == nullptr ||
        workspace_capacity < kV5CapsuleMaximumBytes) {
        return workspace == nullptr ||
                workspace_capacity < kV5CapsuleMaximumBytes
            ? V5CapsuleStatus::ResourceLimit
            : V5CapsuleStatus::RootMismatch;
    }

    const auto readExact = [&](uint8_t slot, uint32_t expected_length,
                               const uint8_t expected_digest[kV5DigestBytes]) {
        size_t length = 0;
        if (!bound_store_->readCapsuleSlot(
                slot, workspace, workspace_capacity, length)) {
            return V5CapsuleStatus::IoFailure;
        }
        uint8_t digest[kV5DigestBytes] = {};
        V5CapsuleStatus status = length == expected_length
            ? hashImage(workspace, length, digest)
            : V5CapsuleStatus::ReadbackFailure;
        const bool exact = status == V5CapsuleStatus::Ok &&
            CryptoProvider::constantTimeEqual(
                digest, expected_digest, sizeof(digest));
        CryptoProvider::secureZero(digest, sizeof(digest));
        return exact ? V5CapsuleStatus::Ok
                     : (status == V5CapsuleStatus::HashFailure ||
                        status == V5CapsuleStatus::ResourceLimit
                            ? status : V5CapsuleStatus::ReadbackFailure);
    };
    V5CapsuleStatus status = readExact(
        predecessor.slot, predecessor.encoded_length,
        predecessor.image_sha256);
    if (status == V5CapsuleStatus::Ok) {
        status = readExact(successor_slot, successor.encoded_length,
                           successor.image_sha256);
    }
    return status;
}

V5CapsuleStatus AtomicV5CapsuleStore::consumeLoadedEvidence(
    V5LoadedCapsuleEvidence &evidence,
    const V5CapsuleMetadata &expected,
    uint8_t expected_slot,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ScopedCapsuleWorkspaceWipe wipe(workspace, workspace_capacity);
    V5CapsuleStatus status = V5CapsuleStatus::Ok;
    const bool identity_matches = evidence.valid_ &&
        evidence.issuer_ == this && evidence.store_ == bound_store_ &&
        evidence.observation_serial_ == observation_serial_ &&
        evidence.slot_ == expected_slot && active_slot_ == expected_slot &&
        metadataSameImage(evidence.metadata_, current_metadata_) &&
        metadataSameImage(expected, current_metadata_) &&
        expected.payload_storage_generation ==
            current_metadata_.payload_storage_generation &&
        sourceIdentityEqual(expected.source, current_metadata_.source) &&
        v5ActivationIdEqual(expected.activation_id,
                            current_metadata_.activation_id);
    if (quarantined_) {
        status = V5CapsuleStatus::Quarantined;
    } else if (!observed_ || !loaded_ || bound_store_ == nullptr) {
        status = V5CapsuleStatus::NotLoaded;
    } else if (!identity_matches) {
        status = V5CapsuleStatus::RootMismatch;
    } else if (workspace == nullptr ||
               workspace_capacity < kV5CapsuleMaximumBytes) {
        status = V5CapsuleStatus::ResourceLimit;
    } else {
        size_t length = 0;
        if (!bound_store_->readCapsuleSlot(
                active_slot_, workspace, workspace_capacity, length)) {
            status = V5CapsuleStatus::IoFailure;
        } else {
            uint8_t digest[kV5DigestBytes] = {};
            status = length == active_encoded_length_
                ? hashImage(workspace, length, digest)
                : V5CapsuleStatus::ReadbackFailure;
            const bool exact = status == V5CapsuleStatus::Ok &&
                CryptoProvider::constantTimeEqual(
                    digest, active_image_sha256_, sizeof(digest));
            CryptoProvider::secureZero(digest, sizeof(digest));
            if (!exact && status == V5CapsuleStatus::Ok) {
                status = V5CapsuleStatus::ReadbackFailure;
            }
        }
    }
    evidence.clear();
    return status;
}

V5CapsuleStatus AtomicV5CapsuleStore::commitShadow(
    V5CapsuleBlobStore &store,
    V5ShadowWritePermit &permit,
    const uint8_t *legacy_input,
    size_t legacy_length,
    PersistentState &state_scratch,
    uint8_t *workspace,
    size_t workspace_capacity,
    V5CapsuleMetadata &metadata
) {
    ScopedCapsuleWorkspaceWipe wipe(workspace, workspace_capacity);
    clearMetadata(metadata);
    promotion_evidence_outstanding_ = false;
    promotion_required_ = false;
    CryptoProvider::secureZero(&promotion_predecessor_,
                               sizeof(promotion_predecessor_));
    AtomicMigrationAuthorityStore *const issuer = permit.issuer_;
    const bool observation_exhausted = observation_serial_ == UINT64_MAX;
    if (!observation_exhausted) ++observation_serial_;
    V5CapsuleReference current_reference = {};
    const V5CapsuleReference *current_reference_ptr = nullptr;
    if (loaded_) {
        current_reference.slot = active_slot_;
        current_reference.capsule_generation = active_generation_;
        current_reference.payload_storage_generation =
            active_payload_generation_;
        current_reference.encoded_length = active_encoded_length_;
        current_reference.activation_id = active_activation_id_;
        memcpy(current_reference.image_sha256, active_image_sha256_,
               sizeof(current_reference.image_sha256));
        current_reference_ptr = &current_reference;
    }
    if (workspace == nullptr || workspace_capacity < kV5CapsuleMaximumBytes) {
        if (issuer != nullptr) {
            issuer->consumeShadowWritePermit(
                permit, current_reference_ptr, nullptr, 0);
        } else {
            permit.clear();
        }
        return V5CapsuleStatus::ResourceLimit;
    }

    V5CapsuleStatus local_status = V5CapsuleStatus::Ok;
    if (observation_exhausted) {
        local_status = V5CapsuleStatus::GenerationExhausted;
    } else if (quarantined_) {
        local_status = V5CapsuleStatus::Quarantined;
    } else if (!observed_) {
        local_status = V5CapsuleStatus::NotLoaded;
    } else if (!permit.valid_ || issuer == nullptr) {
        local_status = V5CapsuleStatus::RootMismatch;
    } else if (loaded_ && active_generation_ == UINT64_MAX) {
        local_status = V5CapsuleStatus::GenerationExhausted;
    } else {
        const bool legacy_root = permit.capsule_.slot ==
            kMigrationNoCapsuleSlot;
        const bool capsule_matches = loaded_ && !legacy_root &&
            permit.capsule_.slot == active_slot_ &&
            permit.capsule_.capsule_generation == active_generation_ &&
            permit.capsule_.payload_storage_generation ==
                active_payload_generation_ &&
            permit.capsule_.encoded_length == active_encoded_length_ &&
            v5ActivationIdEqual(permit.capsule_.activation_id,
                                active_activation_id_) &&
            CryptoProvider::constantTimeEqual(
                permit.capsule_.image_sha256, active_image_sha256_,
                sizeof(active_image_sha256_));
        if ((legacy_root && loaded_) || (!legacy_root && !capsule_matches)) {
            local_status = V5CapsuleStatus::RootMismatch;
        }
    }

    size_t encoded_length = 0;
    V5CapsuleMetadata expected = {};
    V5CapsuleStatus encode_status = local_status;
    if (encode_status == V5CapsuleStatus::Ok) {
        const uint64_t next_generation = loaded_
            ? active_generation_ + 1U : 1U;
        encode_status = encodeV5CapsuleFromLegacy(
            legacy_input, legacy_length, state_scratch,
            permit.activation_id_, next_generation,
            kV5Phase2FeatureMask, workspace, workspace_capacity,
            encoded_length, expected);
        const bool legacy_root = permit.capsule_.slot ==
            kMigrationNoCapsuleSlot;
        if (encode_status == V5CapsuleStatus::Ok &&
            (expected.board_epoch != permit.board_epoch_ ||
             !CryptoProvider::constantTimeEqual(
                 expected.board_id, permit.board_id_,
                 sizeof(expected.board_id)) ||
             (legacy_root
                  ? !sourceIdentityEqual(expected.source, permit.source_)
                  : !sourceDoesNotRegress(
                        permit.source_, expected.source)) ||
             (loaded_ && expected.payload_storage_generation <
                  active_payload_generation_))) {
            encode_status = V5CapsuleStatus::InvalidArgument;
        }
    }

    MigrationAuthorityStatus permit_status =
        MigrationAuthorityStatus::CapsuleMismatch;
    if (issuer != nullptr) {
        uint8_t *const authority_workspace =
            workspace + kV5Phase2CapsuleEncodedBytes;
        const size_t authority_workspace_capacity =
            workspace_capacity - kV5Phase2CapsuleEncodedBytes;
        permit_status = issuer->consumeShadowWritePermit(
            permit, current_reference_ptr, authority_workspace,
            authority_workspace_capacity);
    } else {
        permit.clear();
    }
    if (permit_status != MigrationAuthorityStatus::Ok) {
        return mapAuthorityPermitStatus(permit_status);
    }
    if (encode_status != V5CapsuleStatus::Ok) return encode_status;

    const uint8_t target = loaded_ ? static_cast<uint8_t>(active_slot_ ^ 1U) : 0U;
    if (!store.writeCapsuleSlot(target, workspace, encoded_length)) {
        loaded_ = false;
        observed_ = false;
        quarantined_ = true;
        return V5CapsuleStatus::IoFailure;
    }
    size_t readback_length = 0;
    if (!store.readCapsuleSlot(target, workspace, workspace_capacity,
                               readback_length)) {
        loaded_ = false;
        observed_ = false;
        quarantined_ = true;
        return V5CapsuleStatus::IoFailure;
    }
    uint8_t readback_digest[kV5DigestBytes] = {};
    V5CapsuleStatus status = readback_length == encoded_length
        ? hashImage(workspace, readback_length, readback_digest)
        : V5CapsuleStatus::ReadbackFailure;
    const bool matches = status == V5CapsuleStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            expected.image_sha256, readback_digest,
            sizeof(readback_digest));
    CryptoProvider::secureZero(readback_digest, sizeof(readback_digest));
    if (!matches) {
        loaded_ = false;
        observed_ = false;
        quarantined_ = true;
        return status == V5CapsuleStatus::HashFailure ||
                status == V5CapsuleStatus::ResourceLimit
            ? status : V5CapsuleStatus::ReadbackFailure;
    }
    metadata = expected;
    current_metadata_ = expected;
    bound_store_ = &store;
    active_slot_ = target;
    active_generation_ = metadata.capsule_generation;
    active_payload_generation_ = metadata.payload_storage_generation;
    active_encoded_length_ = metadata.encoded_length;
    active_board_epoch_ = metadata.board_epoch;
    memcpy(active_board_id_, metadata.board_id, sizeof(active_board_id_));
    memcpy(active_image_sha256_, metadata.image_sha256,
           sizeof(active_image_sha256_));
    active_activation_id_ = metadata.activation_id;
    active_source_ = metadata.source;
    observed_ = true;
    loaded_ = true;
    quarantined_ = false;
    return V5CapsuleStatus::Ok;
}

V5CapsuleStatus AtomicV5CapsuleStore::recoverOrCommitFirstShadow(
    V5CapsuleBlobStore &store,
    V5ShadowWritePermit &permit,
    StateBlobStore &legacy_store,
    uint8_t legacy_slot,
    PersistentState &state_scratch,
    uint8_t *workspace,
    size_t workspace_capacity,
    V5CapsuleMetadata &metadata
) {
    ScopedCapsuleWorkspaceWipe wipe(workspace, workspace_capacity);
    clearMetadata(metadata);
    AtomicMigrationAuthorityStore *const issuer = permit.issuer_;
    const bool observation_exhausted = observation_serial_ == UINT64_MAX;
    if (!observation_exhausted) ++observation_serial_;

    if (workspace == nullptr || workspace_capacity < kV5CapsuleMaximumBytes) {
        if (issuer != nullptr) {
            issuer->consumeShadowWritePermit(permit, nullptr, nullptr, 0);
        } else {
            permit.clear();
        }
        return V5CapsuleStatus::ResourceLimit;
    }

    SlotInspection slots[2] = {};
    inspectSlot(store, 0, workspace, workspace_capacity,
                state_scratch, slots[0]);
    clearPersistentState(state_scratch);
    inspectSlot(store, 1, workspace, workspace_capacity,
                state_scratch, slots[1]);
    clearPersistentState(state_scratch);

    size_t encoded_length = 0;
    V5CapsuleMetadata expected = {};
    V5CapsuleStatus local_status = V5CapsuleStatus::Ok;
    if (observation_exhausted) {
        local_status = V5CapsuleStatus::GenerationExhausted;
    } else if (!permit.valid_ || issuer == nullptr ||
               permit.capsule_.slot != kMigrationNoCapsuleSlot) {
        local_status = V5CapsuleStatus::RootMismatch;
    } else if (slots[1].status != V5CapsuleStatus::Empty ||
               slots[1].length != 0 || slots[1].valid) {
        local_status = V5CapsuleStatus::DivergentSlots;
    } else if (slots[0].status == V5CapsuleStatus::IoFailure ||
               slots[0].status == V5CapsuleStatus::ResourceLimit ||
               slots[0].status == V5CapsuleStatus::HashFailure) {
        // A failed read is not evidence of an empty or torn first slot.  In
        // particular, do not turn an I/O failure with a zero reported length
        // into authority to overwrite an image that may still be present.
        local_status = slots[0].status;
    } else if (slots[0].valid &&
               slots[0].metadata.capsule_generation != 1U) {
        local_status = V5CapsuleStatus::DivergentSlots;
    } else if (!slots[0].valid && slots[0].length >
                   kV5Phase2CapsuleEncodedBytes) {
        local_status = V5CapsuleStatus::DivergentSlots;
    } else if (!slots[0].valid &&
               slots[0].length == kV5Phase2CapsuleEncodedBytes &&
               slots[0].status != V5CapsuleStatus::CrcMismatch) {
        local_status = slots[0].status;
    }

    size_t legacy_length = 0;
    if (local_status == V5CapsuleStatus::Ok &&
        (!legacy_store.readSlot(
             legacy_slot, workspace, workspace_capacity, legacy_length) ||
         verifyLegacySourceImageForV5(
             workspace, legacy_length, permit.source_) !=
             V5CapsuleStatus::Ok)) {
        local_status = V5CapsuleStatus::RootMismatch;
    }
    if (local_status == V5CapsuleStatus::Ok) {
        local_status = encodeV5CapsuleFromLegacy(
            workspace, legacy_length, state_scratch,
            permit.activation_id_, 1U, kV5Phase2FeatureMask,
            workspace, workspace_capacity, encoded_length, expected);
        if (local_status == V5CapsuleStatus::Ok &&
            (expected.board_epoch != permit.board_epoch_ ||
             !CryptoProvider::constantTimeEqual(
                 expected.board_id, permit.board_id_,
                 sizeof(expected.board_id)) ||
             !sourceIdentityEqual(expected.source, permit.source_))) {
            local_status = V5CapsuleStatus::RootMismatch;
        }
        if (local_status == V5CapsuleStatus::Ok && slots[0].valid &&
            !metadataSameImage(expected, slots[0].metadata)) {
            local_status = V5CapsuleStatus::DivergentSlots;
        }
    }

    MigrationAuthorityStatus permit_status =
        MigrationAuthorityStatus::CapsuleMismatch;
    if (issuer != nullptr) {
        uint8_t *const authority_workspace =
            workspace + kV5Phase2CapsuleEncodedBytes;
        const size_t authority_workspace_capacity =
            workspace_capacity - kV5Phase2CapsuleEncodedBytes;
        permit_status = issuer->consumeShadowWritePermit(
            permit, nullptr, authority_workspace,
            authority_workspace_capacity);
    } else {
        permit.clear();
    }
    if (permit_status != MigrationAuthorityStatus::Ok) {
        return mapAuthorityPermitStatus(permit_status);
    }
    if (local_status != V5CapsuleStatus::Ok) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = true;
        return local_status;
    }

    if (!slots[0].valid &&
        !store.writeCapsuleSlot(0, workspace, encoded_length)) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = true;
        return V5CapsuleStatus::IoFailure;
    }
    size_t readback_length = 0;
    if (!store.readCapsuleSlot(
            0, workspace, workspace_capacity, readback_length)) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = true;
        return V5CapsuleStatus::IoFailure;
    }
    uint8_t readback_digest[kV5DigestBytes] = {};
    V5CapsuleStatus readback_status =
        readback_length == encoded_length
        ? hashImage(workspace, readback_length, readback_digest)
        : V5CapsuleStatus::ReadbackFailure;
    const bool exact = readback_status == V5CapsuleStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            expected.image_sha256, readback_digest,
            sizeof(readback_digest));
    CryptoProvider::secureZero(readback_digest, sizeof(readback_digest));
    if (!exact) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = true;
        return readback_status == V5CapsuleStatus::HashFailure ||
                readback_status == V5CapsuleStatus::ResourceLimit
            ? readback_status : V5CapsuleStatus::ReadbackFailure;
    }

    metadata = expected;
    current_metadata_ = expected;
    bound_store_ = &store;
    active_slot_ = 0;
    active_generation_ = expected.capsule_generation;
    active_payload_generation_ = expected.payload_storage_generation;
    active_encoded_length_ = expected.encoded_length;
    active_board_epoch_ = expected.board_epoch;
    memcpy(active_board_id_, expected.board_id, sizeof(active_board_id_));
    memcpy(active_image_sha256_, expected.image_sha256,
           sizeof(active_image_sha256_));
    active_activation_id_ = expected.activation_id;
    active_source_ = expected.source;
    observed_ = true;
    loaded_ = true;
    quarantined_ = false;
    return V5CapsuleStatus::Ok;
}

V5CapsuleStatus
AtomicV5CapsuleStore::recoverOrCommitRescueVerifiedCatchUp(
    V5CapsuleBlobStore &store,
    Role1ReplayFloorCatchUpPermit &permit,
    StateBlobStore &legacy_store,
    uint8_t merged_legacy_slot,
    PersistentState &state_scratch,
    uint8_t *workspace,
    size_t workspace_capacity,
    V5CapsuleMetadata &metadata
) {
    ScopedCapsuleWorkspaceWipe wipe(workspace, workspace_capacity);
    clearMetadata(metadata);

    const bool permit_valid = permit.valid_;
    const V5CapsuleReference predecessor = permit.predecessor_capsule_;
    const V5CapsuleMetadata authorized_successor =
        permit.successor_capsule_;
    const V5LegacySourceIdentity frozen_source = permit.frozen_source_;
    const V5LegacySourceIdentity merged_source = permit.merged_source_;
    const uint64_t source_journal_generation =
        permit.source_journal_generation_;
    const uint64_t merged_rx_next_sequence =
        permit.merged_rx_next_sequence_;
    const uint64_t merged_tx_next_sequence =
        permit.merged_tx_next_sequence_;
    const uint64_t board_epoch = permit.board_epoch_;
    // The export digest and board id are only ever used for a zero check and one
    // identity comparison. Taking those verdicts here, still before the
    // capability is consumed, is the same read the copies performed, and it
    // keeps two fixed-size arrays off a reachable frame that the production
    // stack budget measured over its bound.
    const bool export_digest_present =
        !bytesAreZero(permit.export_digest_, kV5DigestBytes);
    const bool board_id_present = !bytesAreZero(permit.board_id_, 16);
    const bool board_id_matches_successor = CryptoProvider::constantTimeEqual(
        authorized_successor.board_id, permit.board_id_, 16);
    // Every call consumes the capability before the first untrusted storage
    // callback. A retry must obtain a fresh permit from freshly read roots.
    permit.clear();

    const uint8_t target = predecessor.slot <= 1U
        ? static_cast<uint8_t>(predecessor.slot ^ 1U) : UINT8_MAX;
    const bool authorization_shape = permit_valid &&
        workspace != nullptr &&
        workspace_capacity >= kV5CapsuleMaximumBytes &&
        source_journal_generation != 0 &&
        export_digest_present && board_id_present &&
        sourceIdentityValid(frozen_source) &&
        sourceIdentityValid(merged_source) &&
        frozen_source.schema == kPersistentSchemaVersionV4 &&
        merged_source.schema == kPersistentSchemaVersionV4 &&
        frozen_source.storage_generation != UINT64_MAX &&
        merged_source.storage_generation ==
            frozen_source.storage_generation + 1U &&
        frozen_source.board_epoch == board_epoch &&
        merged_source.board_epoch == board_epoch &&
        predecessor.payload_storage_generation ==
            frozen_source.storage_generation &&
        predecessor.capsule_generation != 0 &&
        predecessor.capsule_generation != UINT64_MAX &&
        predecessor.encoded_length == kV5Phase2CapsuleEncodedBytes &&
        !bytesAreZero(predecessor.image_sha256,
                      sizeof(predecessor.image_sha256)) &&
        merged_rx_next_sequence != 0 &&
        merged_tx_next_sequence != 0 &&
        merged_legacy_slot <= 1U && predecessor.slot <= 1U &&
        target <= 1U && authorized_successor.capsule_generation ==
            predecessor.capsule_generation + 1U &&
        authorized_successor.payload_storage_generation ==
            merged_source.storage_generation &&
        authorized_successor.source.storage_generation ==
            merged_source.storage_generation &&
        sourceIdentityEqual(authorized_successor.source, merged_source) &&
        authorized_successor.board_epoch == board_epoch &&
        board_id_matches_successor &&
        v5ActivationIdEqual(authorized_successor.activation_id,
                            predecessor.activation_id) &&
        authorized_successor.payload_schema ==
            kV5CapsulePayloadSchemaVersion &&
        authorized_successor.feature_mask == kV5Phase2FeatureMask &&
        authorized_successor.encoded_length ==
            kV5Phase2CapsuleEncodedBytes;
    if (!authorization_shape) {
        return workspace == nullptr ||
                workspace_capacity < kV5CapsuleMaximumBytes
            ? V5CapsuleStatus::ResourceLimit
            : V5CapsuleStatus::RootMismatch;
    }

    size_t legacy_length = 0;
    if (!legacy_store.readSlot(
            merged_legacy_slot, workspace, workspace_capacity,
            legacy_length) ||
        verifyLegacySourceImageForV5(
            workspace, legacy_length, merged_source) !=
            V5CapsuleStatus::Ok) {
        return V5CapsuleStatus::RootMismatch;
    }
    size_t encoded_length = 0;
    V5CapsuleMetadata recomputed = {};
    V5CapsuleStatus status = encodeV5CapsuleFromLegacy(
        workspace, legacy_length, state_scratch,
        predecessor.activation_id,
        authorized_successor.capsule_generation,
        kV5Phase2FeatureMask, workspace, workspace_capacity,
        encoded_length, recomputed);
    if (status != V5CapsuleStatus::Ok) {
        clearPersistentState(state_scratch);
        return status;
    }
    if (!metadataSameImage(recomputed, authorized_successor) ||
        !sourceIdentityEqual(recomputed.source, merged_source) ||
        recomputed.payload_storage_generation !=
            authorized_successor.payload_storage_generation ||
        state_scratch.pairing.next_receive_sequence !=
            merged_rx_next_sequence ||
        state_scratch.pairing.next_transmit_sequence !=
            merged_tx_next_sequence ||
        !CryptoProvider::constantTimeEqual(
            recomputed.payload_sha256,
            authorized_successor.payload_sha256,
            sizeof(recomputed.payload_sha256))) {
        clearPersistentState(state_scratch);
        return V5CapsuleStatus::RootMismatch;
    }
    clearPersistentState(state_scratch);

    // One inspection at a time. The predecessor decision is complete before the
    // target slot is read, so a second resident SlotInspection only served to
    // hold data nothing looks at any more, and two of them put this reachable
    // frame over the production frame bound.
    SlotInspection inspection = {};
    inspectSlot(store, predecessor.slot, workspace, workspace_capacity,
                state_scratch, inspection);
    clearPersistentState(state_scratch);
    if (!inspection.valid ||
        !metadataMatchesReference(inspection.metadata, predecessor)) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = true;
        return V5CapsuleStatus::RootMismatch;
    }
    inspection = {};
    inspectSlot(store, target, workspace, workspace_capacity,
                state_scratch, inspection);
    clearPersistentState(state_scratch);
    const bool successor_present = inspection.valid;
    if (successor_present &&
        !metadataSameImage(inspection.metadata, authorized_successor)) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = true;
        return V5CapsuleStatus::DivergentSlots;
    }
    if (!successor_present &&
        slotFailureBlocksFallback(inspection.status)) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = true;
        return inspection.status;
    }

    // Inspection destroys the encoded candidate. Re-read and re-encode it
    // immediately before the optional write, closing the TOCTOU window on
    // the merged v4 slot.
    legacy_length = 0;
    if (!legacy_store.readSlot(
            merged_legacy_slot, workspace, workspace_capacity,
            legacy_length) ||
        verifyLegacySourceImageForV5(
            workspace, legacy_length, merged_source) !=
            V5CapsuleStatus::Ok) {
        observed_ = false;
        loaded_ = false;
        return V5CapsuleStatus::RootMismatch;
    }
    // The pre-write re-encode reuses the earlier verification metadata: the
    // first `recomputed` decision is complete, and a third resident
    // V5CapsuleMetadata only widened this reachable frame.
    V5CapsuleMetadata &write_image = recomputed;
    write_image = V5CapsuleMetadata{};
    status = encodeV5CapsuleFromLegacy(
        workspace, legacy_length, state_scratch,
        predecessor.activation_id,
        authorized_successor.capsule_generation,
        kV5Phase2FeatureMask, workspace, workspace_capacity,
        encoded_length, write_image);
    if (status != V5CapsuleStatus::Ok ||
        !metadataSameImage(write_image, authorized_successor) ||
        state_scratch.pairing.next_receive_sequence !=
            merged_rx_next_sequence ||
        state_scratch.pairing.next_transmit_sequence !=
            merged_tx_next_sequence) {
        clearPersistentState(state_scratch);
        observed_ = false;
        loaded_ = false;
        return status == V5CapsuleStatus::Ok
            ? V5CapsuleStatus::RootMismatch : status;
    }
    clearPersistentState(state_scratch);
    if (!successor_present &&
        !store.writeCapsuleSlot(target, workspace, encoded_length)) {
        observed_ = false;
        loaded_ = false;
        return V5CapsuleStatus::IoFailure;
    }

    size_t readback_length = 0;
    if (!store.readCapsuleSlot(
            target, workspace, workspace_capacity, readback_length)) {
        observed_ = false;
        loaded_ = false;
        return V5CapsuleStatus::IoFailure;
    }
    uint8_t readback_digest[kV5DigestBytes] = {};
    status = readback_length == encoded_length
        ? hashImage(workspace, readback_length, readback_digest)
        : V5CapsuleStatus::ReadbackFailure;
    const bool exact = status == V5CapsuleStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            readback_digest, authorized_successor.image_sha256,
            sizeof(readback_digest));
    CryptoProvider::secureZero(readback_digest,
                               sizeof(readback_digest));
    if (!exact) {
        observed_ = false;
        loaded_ = false;
        quarantined_ = true;
        return status == V5CapsuleStatus::ResourceLimit ||
                status == V5CapsuleStatus::HashFailure
            ? status : V5CapsuleStatus::ReadbackFailure;
    }

    metadata = authorized_successor;
    current_metadata_ = authorized_successor;
    bound_store_ = &store;
    active_slot_ = target;
    active_generation_ = authorized_successor.capsule_generation;
    active_payload_generation_ =
        authorized_successor.payload_storage_generation;
    active_encoded_length_ = authorized_successor.encoded_length;
    active_board_epoch_ = authorized_successor.board_epoch;
    memcpy(active_board_id_, authorized_successor.board_id,
           sizeof(active_board_id_));
    memcpy(active_image_sha256_, authorized_successor.image_sha256,
           sizeof(active_image_sha256_));
    active_activation_id_ = authorized_successor.activation_id;
    active_source_ = authorized_successor.source;
    observed_ = true;
    loaded_ = true;
    quarantined_ = false;
    if (observation_serial_ != UINT64_MAX) ++observation_serial_;
    return V5CapsuleStatus::Ok;
}

V5CapsuleStatus AtomicV5CapsuleStore::commitActive(
    V5CapsuleBlobStore &store,
    V5ActiveWritePermit &permit,
    PersistentState &state_in_out,
    uint8_t *workspace,
    size_t workspace_capacity,
    V5CapsuleMetadata &metadata
) {
    ScopedCapsuleWorkspaceWipe wipe(workspace, workspace_capacity);
    clearMetadata(metadata);
    promotion_evidence_outstanding_ = false;
    promotion_required_ = false;
    CryptoProvider::secureZero(&promotion_predecessor_,
                               sizeof(promotion_predecessor_));
    AtomicMigrationAuthorityStore *const issuer = permit.issuer_;
    const bool observation_exhausted = observation_serial_ == UINT64_MAX;
    if (!observation_exhausted) ++observation_serial_;
    V5CapsuleReference current_reference = {};
    if (loaded_) {
        current_reference.slot = active_slot_;
        current_reference.capsule_generation = active_generation_;
        current_reference.payload_storage_generation =
            active_payload_generation_;
        current_reference.encoded_length = active_encoded_length_;
        current_reference.activation_id = active_activation_id_;
        memcpy(current_reference.image_sha256, active_image_sha256_,
               sizeof(current_reference.image_sha256));
    }
    if (workspace == nullptr || workspace_capacity < kV5CapsuleMaximumBytes) {
        if (issuer != nullptr) {
            issuer->consumeActiveWritePermit(
                permit, current_reference, nullptr, 0);
        } else {
            permit.clear();
        }
        return V5CapsuleStatus::ResourceLimit;
    }

    V5CapsuleStatus local_status = V5CapsuleStatus::Ok;
    if (observation_exhausted) {
        local_status = V5CapsuleStatus::GenerationExhausted;
    } else if (quarantined_) {
        local_status = V5CapsuleStatus::Quarantined;
    } else if (!observed_ || !loaded_) {
        local_status = V5CapsuleStatus::NotLoaded;
    } else if (!permit.valid_ || issuer == nullptr ||
        permit.capsule_issuer_ != this || permit.capsule_store_ != &store ||
        permit.capsule_.slot != active_slot_ ||
        permit.capsule_.capsule_generation != active_generation_ ||
        permit.capsule_.payload_storage_generation !=
            active_payload_generation_ ||
        permit.capsule_.encoded_length != active_encoded_length_ ||
        permit.board_epoch_ != active_board_epoch_ ||
        !v5ActivationIdEqual(permit.activation_id_,
                             active_activation_id_) ||
        !sourceIdentityEqual(permit.source_, active_source_) ||
        !CryptoProvider::constantTimeEqual(
            permit.board_id_, active_board_id_, sizeof(active_board_id_)) ||
        !CryptoProvider::constantTimeEqual(
            permit.capsule_.image_sha256, active_image_sha256_,
            sizeof(active_image_sha256_))) {
        local_status = V5CapsuleStatus::RootMismatch;
    } else if (active_generation_ == UINT64_MAX ||
               active_payload_generation_ == UINT64_MAX) {
        local_status = V5CapsuleStatus::GenerationExhausted;
    } else if (state_in_out.storage_generation !=
                   active_payload_generation_ + 1U ||
               state_in_out.board_epoch != active_board_epoch_ ||
               !state_in_out.provisioning.board_identity_provisioned ||
               !CryptoProvider::constantTimeEqual(
                   state_in_out.provisioning.board_id.bytes,
                   active_board_id_, sizeof(active_board_id_))) {
        local_status = V5CapsuleStatus::InvalidArgument;
    }

    MigrationAuthorityStatus permit_status =
        MigrationAuthorityStatus::CapsuleMismatch;
    if (issuer != nullptr) {
        uint8_t *const authority_workspace =
            workspace + kV5Phase2CapsuleEncodedBytes;
        const size_t authority_workspace_capacity =
            workspace_capacity - kV5Phase2CapsuleEncodedBytes;
        permit_status = issuer->consumeActiveWritePermit(
            permit, current_reference, authority_workspace,
            authority_workspace_capacity);
    } else {
        permit.clear();
    }
    if (permit_status != MigrationAuthorityStatus::Ok) {
        return mapAuthorityPermitStatus(permit_status);
    }
    if (local_status != V5CapsuleStatus::Ok) return local_status;

    // Permit consumption performs fresh lifecycle/evidence attestation.  Those
    // verifiers may securely scrub the shared workspace, so encode the
    // successor only after the one-shot permit has been consumed.
    size_t encoded_length = 0;
    V5CapsuleMetadata expected = {};
    const V5CapsuleStatus encode_status = encodeDecodedV5Capsule(
        state_in_out, active_source_, active_activation_id_,
        active_generation_ + 1U, kV5Phase2FeatureMask, workspace,
        workspace_capacity, encoded_length, expected);
    if (encode_status != V5CapsuleStatus::Ok) return encode_status;

    const uint8_t target = static_cast<uint8_t>(active_slot_ ^ 1U);
    if (!store.writeCapsuleSlot(target, workspace, encoded_length)) {
        loaded_ = false;
        observed_ = false;
        quarantined_ = true;
        return V5CapsuleStatus::IoFailure;
    }
    size_t readback_length = 0;
    if (!store.readCapsuleSlot(target, workspace, workspace_capacity,
                               readback_length)) {
        loaded_ = false;
        observed_ = false;
        quarantined_ = true;
        return V5CapsuleStatus::IoFailure;
    }
    uint8_t readback_digest[kV5DigestBytes] = {};
    V5CapsuleStatus status = readback_length == encoded_length
        ? hashImage(workspace, readback_length, readback_digest)
        : V5CapsuleStatus::ReadbackFailure;
    const bool matches = status == V5CapsuleStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            expected.image_sha256, readback_digest,
            sizeof(readback_digest));
    CryptoProvider::secureZero(readback_digest, sizeof(readback_digest));
    if (!matches) {
        loaded_ = false;
        observed_ = false;
        quarantined_ = true;
        return status == V5CapsuleStatus::HashFailure ||
                status == V5CapsuleStatus::ResourceLimit
            ? status : V5CapsuleStatus::ReadbackFailure;
    }
    metadata = expected;
    current_metadata_ = expected;
    bound_store_ = &store;
    active_slot_ = target;
    active_generation_ = metadata.capsule_generation;
    active_payload_generation_ = metadata.payload_storage_generation;
    active_encoded_length_ = metadata.encoded_length;
    memcpy(active_image_sha256_, metadata.image_sha256,
           sizeof(active_image_sha256_));
    loaded_ = true;
    observed_ = true;
    quarantined_ = false;
    return V5CapsuleStatus::Ok;
}

bool AtomicV5CapsuleStore::loaded() const { return loaded_; }
bool AtomicV5CapsuleStore::quarantined() const { return quarantined_; }
uint8_t AtomicV5CapsuleStore::activeSlot() const { return active_slot_; }

#if defined(RANGELINK_NATIVE_TESTING)
V5CapsuleStatus
AtomicV5CapsuleStore::consumePromotionRequiredEvidenceForTesting(
    V5PromotionRequiredEvidence &evidence,
    const V5CapsuleReference &expected_predecessor,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return consumePromotionRequiredEvidence(
        evidence, expected_predecessor, workspace, workspace_capacity);
}
#endif

} // namespace production
} // namespace rangelink
