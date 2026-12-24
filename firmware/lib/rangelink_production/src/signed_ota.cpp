#include "rangelink_production/signed_ota.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kManifestMagic[4] = {'R', 'L', 'O', '2'};
constexpr uint8_t kProductionProfile = 1;
constexpr uint8_t kReservedBytes[2] = {0, 0};
constexpr uint8_t kSignatureDomain[] = "RangeLink-v2/ota-manifest-signature";
constexpr uint8_t kSignatureDomainV2[] =
    "RangeLink-v2/ota-manifest-v2-signature";
constexpr uint32_t kPartitionAlignment = UINT32_C(0x1000);

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

bool validManifestFields(const OtaManifest &manifest) {
    return !core::fixedBytesAreZero(manifest.board_id) &&
        !core::fixedBytesAreZero(manifest.product_id) &&
        manifest.software_version != 0 && manifest.secure_version != 0 &&
        static_cast<uint8_t>(manifest.target_partition) <= 1U &&
        manifest.production_profile && manifest.image_size != 0;
}

bool validImageRole(OtaImageRole role) {
    return role == OtaImageRole::CompatibilityOperational ||
        role == OtaImageRole::V5RescueMigrator ||
        role == OtaImageRole::V5Operational;
}

bool validManifestV2Fields(const OtaManifestV2 &manifest) {
    if (!core::fixedBytesAreZero(manifest.artifact_scope) ||
        core::fixedBytesAreZero(manifest.product_id) ||
        manifest.software_version == 0 || manifest.secure_version == 0 ||
        static_cast<uint8_t>(manifest.target_partition) > 1U ||
        !manifest.production_profile || !validImageRole(manifest.image_role) ||
        manifest.target_partition_address == 0 ||
        manifest.target_partition_size == 0 ||
        manifest.target_partition_address % kPartitionAlignment != 0 ||
        manifest.target_partition_size % kPartitionAlignment != 0 ||
        manifest.target_partition_address >
            UINT32_MAX - manifest.target_partition_size ||
        manifest.image_size == 0 ||
        manifest.image_size > manifest.target_partition_size ||
        manifest.verified_image_length != manifest.image_size ||
        manifest.reader_abi == 0 || manifest.writer_schema == 0 ||
        manifest.journal_abi == 0 || manifest.authority_abi == 0) {
        return false;
    }
    const uint32_t writer_bit = otaReadableSchemaBit(manifest.writer_schema);
    return writer_bit != 0 &&
        (manifest.readable_schema_mask & writer_bit) == writer_bit;
}

OtaStatus verifyArtifactAuthorization(
    const core::FixedBytes<16> &product_id,
    uint64_t software_version,
    uint32_t secure_version,
    OtaPartition target_partition,
    const OtaVerificationContext &context
) {
    if (!context.ota_key_provisioned || context.ota_public_key[0] != 0x04U) {
        return OtaStatus::NotProvisioned;
    }
    if (!core::fixedBytesEqual(product_id, context.product_id)) {
        return OtaStatus::WrongProduct;
    }
    if (target_partition != context.inactive_partition) {
        return OtaStatus::WrongPartition;
    }
    if (software_version <= context.installed_software_version) {
        return OtaStatus::DowngradeDenied;
    }
    return secure_version < context.minimum_secure_version
        ? OtaStatus::SecureVersionDenied : OtaStatus::Ok;
}

OtaStatus verifyCommonAuthorization(
    const core::FixedBytes<16> &board_id,
    const core::FixedBytes<16> &product_id,
    uint64_t software_version,
    uint32_t secure_version,
    OtaPartition target_partition,
    const OtaVerificationContext &context
) {
    const OtaStatus artifact = verifyArtifactAuthorization(
        product_id, software_version, secure_version, target_partition,
        context);
    if (artifact != OtaStatus::Ok) return artifact;
    return core::fixedBytesEqual(board_id, context.board_id)
        ? OtaStatus::Ok : OtaStatus::WrongBoard;
}

} // namespace

bool otaImageRoleContractValid(
    OtaImageRole role,
    uint16_t reader_abi,
    uint16_t writer_schema,
    uint32_t readable_schema_mask,
    uint16_t journal_abi,
    uint16_t authority_abi,
    uint32_t feature_mask
) {
    if (reader_abi != kRangeLinkOtaReaderAbi ||
        journal_abi != kRangeLinkOtaJournalAbi ||
        authority_abi != kRangeLinkMigrationAuthorityAbi ||
        feature_mask != 0) {
        return false;
    }
    const uint32_t v3 = otaReadableSchemaBit(kPersistentSchemaVersionV3);
    const uint32_t v4 = otaReadableSchemaBit(kPersistentSchemaVersionV4);
    const uint32_t v5 = otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    if (role == OtaImageRole::CompatibilityOperational) {
        return writer_schema == kPersistentSchemaVersionV4 &&
            readable_schema_mask == (v3 | v4);
    }
    if (role == OtaImageRole::V5RescueMigrator) {
        return writer_schema == kPersistentSchemaVersionV4 &&
            readable_schema_mask == (v3 | v4 | v5);
    }
    return role == OtaImageRole::V5Operational &&
        writer_schema == kOtaV5StateSchemaVersion &&
        readable_schema_mask == (v4 | v5);
}

OtaStatus classifyOtaCryptoStatus(
    CryptoStatus status,
    OtaCryptoOperation operation
) {
    if (status == CryptoStatus::Ok) return OtaStatus::Ok;
    if (status == CryptoStatus::ResourceLimit) return OtaStatus::ResourceLimit;
    return operation == OtaCryptoOperation::SignatureVerification
        ? OtaStatus::SignatureInvalid : OtaStatus::DigestMismatch;
}

OtaStatus encodeOtaManifestTbs(
    const OtaManifest &manifest,
    uint8_t output[kOtaManifestTbsBytes]
) {
    if (output == nullptr || !validManifestFields(manifest)) return OtaStatus::InvalidArgument;
    memset(output, 0, kOtaManifestTbsBytes);
    memcpy(output, kManifestMagic, sizeof(kManifestMagic));
    writeBe16(output + 4, kOtaManifestSchemaVersion);
    writeBe16(output + 6, static_cast<uint16_t>(kOtaManifestBytes));
    memcpy(output + 8, manifest.board_id.bytes, sizeof(manifest.board_id.bytes));
    memcpy(output + 24, manifest.product_id.bytes, sizeof(manifest.product_id.bytes));
    writeBe64(output + 40, manifest.software_version);
    writeBe32(output + 48, manifest.secure_version);
    output[52] = static_cast<uint8_t>(manifest.target_partition);
    output[53] = kProductionProfile;
    memcpy(output + 54, kReservedBytes, sizeof(kReservedBytes));
    writeBe32(output + 56, manifest.image_size);
    memcpy(output + 60, manifest.image_digest, sizeof(manifest.image_digest));
    return OtaStatus::Ok;
}

OtaStatus encodeOtaManifest(const OtaManifest &manifest, uint8_t output[kOtaManifestBytes]) {
    if (output == nullptr) return OtaStatus::InvalidArgument;
    OtaStatus status = encodeOtaManifestTbs(manifest, output);
    if (status != OtaStatus::Ok) return status;
    memcpy(output + kOtaManifestTbsBytes, manifest.signature, sizeof(manifest.signature));
    return OtaStatus::Ok;
}

OtaStatus decodeOtaManifest(const uint8_t *input, size_t length, OtaManifest &output) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (input == nullptr) return OtaStatus::InvalidArgument;
    if (length != kOtaManifestBytes || memcmp(input, kManifestMagic, 4) != 0) {
        return OtaStatus::InvalidEncoding;
    }
    if (readBe16(input + 4) != kOtaManifestSchemaVersion) {
        return OtaStatus::UnsupportedSchema;
    }
    if (readBe16(input + 6) != kOtaManifestBytes || input[54] != 0 || input[55] != 0) {
        return OtaStatus::InvalidEncoding;
    }
    memcpy(output.board_id.bytes, input + 8, sizeof(output.board_id.bytes));
    memcpy(output.product_id.bytes, input + 24, sizeof(output.product_id.bytes));
    output.software_version = readBe64(input + 40);
    output.secure_version = readBe32(input + 48);
    output.target_partition = static_cast<OtaPartition>(input[52]);
    output.production_profile = input[53] == kProductionProfile;
    output.image_size = readBe32(input + 56);
    memcpy(output.image_digest, input + 60, sizeof(output.image_digest));
    memcpy(output.signature, input + kOtaManifestTbsBytes, sizeof(output.signature));
    if (input[53] != kProductionProfile) return OtaStatus::DiagnosticImageForbidden;
    return validManifestFields(output) ? OtaStatus::Ok : OtaStatus::InvalidEncoding;
}

OtaStatus verifyOtaManifestAuthorization(
    const OtaManifest &manifest,
    const OtaVerificationContext &context
) {
    if (!validManifestFields(manifest)) return OtaStatus::InvalidArgument;
    if (!manifest.production_profile) return OtaStatus::DiagnosticImageForbidden;
    const OtaStatus common = verifyCommonAuthorization(
        manifest.board_id, manifest.product_id, manifest.software_version,
        manifest.secure_version, manifest.target_partition, context);
    if (common != OtaStatus::Ok) return common;

    uint8_t tbs[kOtaManifestTbsBytes] = {};
    if (encodeOtaManifestTbs(manifest, tbs) != OtaStatus::Ok) return OtaStatus::InvalidEncoding;
    const ByteSpan signature_parts[] = {
        {kSignatureDomain, sizeof(kSignatureDomain) - 1U},
        {tbs, sizeof(tbs)},
    };
    const CryptoStatus verified = CryptoProvider::p256VerifyRawLowS(
        context.ota_public_key,
        signature_parts,
        sizeof(signature_parts) / sizeof(signature_parts[0]),
        manifest.signature
    );
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    return classifyOtaCryptoStatus(
        verified, OtaCryptoOperation::SignatureVerification);
}

OtaStatus verifyOtaManifest(
    const OtaManifest &manifest,
    const uint8_t *image,
    size_t image_length,
    const OtaVerificationContext &context
) {
    if (image == nullptr) return OtaStatus::InvalidArgument;
    const OtaStatus authorized = verifyOtaManifestAuthorization(manifest, context);
    if (authorized != OtaStatus::Ok) return authorized;
    if (image_length != manifest.image_size) return OtaStatus::SizeMismatch;

    const ByteSpan image_span = {image, image_length};
    uint8_t digest[32] = {};
    const CryptoStatus hashed = CryptoProvider::sha256(
        &image_span, 1, digest);
    if (hashed != CryptoStatus::Ok) {
        CryptoProvider::secureZero(digest, sizeof(digest));
        return classifyOtaCryptoStatus(hashed, OtaCryptoOperation::Digest);
    }
    const bool digest_matches = CryptoProvider::constantTimeEqual(
        digest, manifest.image_digest, sizeof(digest)
    );
    CryptoProvider::secureZero(digest, sizeof(digest));
    return digest_matches ? OtaStatus::Ok : OtaStatus::DigestMismatch;
}

OtaStatus encodeOtaManifestV2Tbs(
    const OtaManifestV2 &manifest,
    uint8_t output[kOtaManifestV2TbsBytes]
) {
    if (output == nullptr || !validManifestV2Fields(manifest)) {
        return OtaStatus::InvalidArgument;
    }
    memset(output, 0, kOtaManifestV2TbsBytes);
    memcpy(output, kManifestMagic, sizeof(kManifestMagic));
    writeBe16(output + 4, kOtaManifestSchemaVersionV2);
    writeBe16(output + 6, static_cast<uint16_t>(kOtaManifestV2Bytes));
    memcpy(output + 8, manifest.artifact_scope.bytes,
           sizeof(manifest.artifact_scope.bytes));
    memcpy(output + 24, manifest.product_id.bytes,
           sizeof(manifest.product_id.bytes));
    writeBe64(output + 40, manifest.software_version);
    writeBe32(output + 48, manifest.secure_version);
    output[52] = static_cast<uint8_t>(manifest.target_partition);
    output[53] = kProductionProfile;
    output[54] = static_cast<uint8_t>(manifest.image_role);
    writeBe32(output + 56, manifest.target_partition_address);
    writeBe32(output + 60, manifest.target_partition_size);
    writeBe32(output + 64, manifest.image_size);
    writeBe32(output + 68, manifest.verified_image_length);
    memcpy(output + 72, manifest.image_digest, sizeof(manifest.image_digest));
    writeBe16(output + 104, manifest.reader_abi);
    writeBe16(output + 106, manifest.writer_schema);
    writeBe32(output + 108, manifest.readable_schema_mask);
    writeBe16(output + 112, manifest.journal_abi);
    writeBe16(output + 114, manifest.authority_abi);
    writeBe32(output + 116, manifest.feature_mask);
    return OtaStatus::Ok;
}

OtaStatus encodeOtaManifestV2(
    const OtaManifestV2 &manifest,
    uint8_t output[kOtaManifestV2Bytes]
) {
    if (output == nullptr) return OtaStatus::InvalidArgument;
    const OtaStatus status = encodeOtaManifestV2Tbs(manifest, output);
    if (status != OtaStatus::Ok) return status;
    memcpy(output + kOtaManifestV2TbsBytes, manifest.signature,
           sizeof(manifest.signature));
    return OtaStatus::Ok;
}

OtaStatus decodeOtaManifestV2(
    const uint8_t *input,
    size_t length,
    OtaManifestV2 &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (input == nullptr) return OtaStatus::InvalidArgument;
    if (length != kOtaManifestV2Bytes ||
        memcmp(input, kManifestMagic, sizeof(kManifestMagic)) != 0) {
        return OtaStatus::InvalidEncoding;
    }
    if (readBe16(input + 4) != kOtaManifestSchemaVersionV2) {
        return OtaStatus::UnsupportedSchema;
    }
    if (readBe16(input + 6) != kOtaManifestV2Bytes || input[53] !=
            kProductionProfile || input[55] != 0 ||
        input[120] != 0 || input[121] != 0 || input[122] != 0 ||
        input[123] != 0 || input[124] != 0 || input[125] != 0 ||
        input[126] != 0 || input[127] != 0) {
        return input[53] != kProductionProfile
            ? OtaStatus::DiagnosticImageForbidden
            : OtaStatus::InvalidEncoding;
    }
    memcpy(output.artifact_scope.bytes, input + 8,
           sizeof(output.artifact_scope.bytes));
    memcpy(output.product_id.bytes, input + 24, sizeof(output.product_id.bytes));
    output.software_version = readBe64(input + 40);
    output.secure_version = readBe32(input + 48);
    output.target_partition = static_cast<OtaPartition>(input[52]);
    output.production_profile = true;
    output.image_role = static_cast<OtaImageRole>(input[54]);
    output.target_partition_address = readBe32(input + 56);
    output.target_partition_size = readBe32(input + 60);
    output.image_size = readBe32(input + 64);
    output.verified_image_length = readBe32(input + 68);
    memcpy(output.image_digest, input + 72, sizeof(output.image_digest));
    output.reader_abi = readBe16(input + 104);
    output.writer_schema = readBe16(input + 106);
    output.readable_schema_mask = readBe32(input + 108);
    output.journal_abi = readBe16(input + 112);
    output.authority_abi = readBe16(input + 114);
    output.feature_mask = readBe32(input + 116);
    memcpy(output.signature, input + kOtaManifestV2TbsBytes,
           sizeof(output.signature));
    return validManifestV2Fields(output)
        ? OtaStatus::Ok : OtaStatus::InvalidEncoding;
}

OtaStatus verifyOtaManifestV2Authorization(
    const OtaManifestV2 &manifest,
    const OtaV2VerificationContext &context
) {
    if (!validManifestV2Fields(manifest)) return OtaStatus::InvalidArgument;
    if (core::fixedBytesAreZero(context.base.board_id)) {
        return OtaStatus::WrongBoard;
    }
    const OtaStatus common = verifyArtifactAuthorization(
        manifest.product_id, manifest.software_version,
        manifest.secure_version, manifest.target_partition, context.base);
    if (common != OtaStatus::Ok) return common;
    if (manifest.target_partition_address !=
            context.inactive_partition_address ||
        manifest.target_partition_size != context.inactive_partition_size) {
        return OtaStatus::PartitionContractMismatch;
    }
    if ((context.allowed_image_role_mask &
            otaImageRoleMask(manifest.image_role)) == 0) {
        return OtaStatus::UnsupportedRole;
    }
    if (manifest.reader_abi < context.minimum_reader_abi ||
        manifest.journal_abi != context.required_journal_abi ||
        manifest.authority_abi != context.required_authority_abi ||
        (manifest.feature_mask & ~context.allowed_feature_mask) != 0) {
        return OtaStatus::CapabilityMismatch;
    }
    if (!otaImageRoleContractValid(
            manifest.image_role, manifest.reader_abi,
            manifest.writer_schema, manifest.readable_schema_mask,
            manifest.journal_abi, manifest.authority_abi,
            manifest.feature_mask)) {
        return OtaStatus::CapabilityMismatch;
    }

    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    if (encodeOtaManifestV2Tbs(manifest, tbs) != OtaStatus::Ok) {
        return OtaStatus::InvalidEncoding;
    }
    const ByteSpan signature_parts[] = {
        {kSignatureDomainV2, sizeof(kSignatureDomainV2) - 1U},
        {tbs, sizeof(tbs)},
    };
    const CryptoStatus verified = CryptoProvider::p256VerifyRawLowS(
        context.base.ota_public_key, signature_parts,
        sizeof(signature_parts) / sizeof(signature_parts[0]),
        manifest.signature);
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    return classifyOtaCryptoStatus(
        verified, OtaCryptoOperation::SignatureVerification);
}

OtaStatus verifyOtaManifestV2(
    const OtaManifestV2 &manifest,
    const uint8_t *image,
    size_t image_length,
    const OtaV2VerificationContext &context
) {
    if (image == nullptr) return OtaStatus::InvalidArgument;
    const OtaStatus authorized = verifyOtaManifestV2Authorization(
        manifest, context);
    if (authorized != OtaStatus::Ok) return authorized;
    if (image_length != manifest.image_size) return OtaStatus::SizeMismatch;
    const ByteSpan span = {image, image_length};
    uint8_t digest[32] = {};
    const CryptoStatus hashed = CryptoProvider::sha256(&span, 1, digest);
    if (hashed != CryptoStatus::Ok) {
        CryptoProvider::secureZero(digest, sizeof(digest));
        return classifyOtaCryptoStatus(hashed, OtaCryptoOperation::Digest);
    }
    const bool matches = CryptoProvider::constantTimeEqual(
        digest, manifest.image_digest, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    return matches ? OtaStatus::Ok : OtaStatus::DigestMismatch;
}

VerifiedOtaManifestEvidence::VerifiedOtaManifestEvidence()
    : schema_(0), board_id_{}, digest_{} {}

bool VerifiedOtaManifestEvidence::valid() const {
    return (schema_ == kOtaManifestSchemaVersionV1 ||
            schema_ == kOtaManifestSchemaVersionV2) &&
        !bytesAreZero(board_id_, sizeof(board_id_)) &&
        !bytesAreZero(digest_, sizeof(digest_));
}

uint16_t VerifiedOtaManifestEvidence::schema() const { return schema_; }

const uint8_t *VerifiedOtaManifestEvidence::digest() const { return digest_; }

bool VerifiedOtaManifestEvidence::matchesBoard(
    const uint8_t board_id[16]
) const {
    return board_id != nullptr && valid() &&
        CryptoProvider::constantTimeEqual(board_id_, board_id,
                                           sizeof(board_id_));
}

OtaStatus makeVerifiedOtaManifestEvidence(
    const OtaManifest &manifest,
    const OtaVerificationContext &context,
    VerifiedOtaManifestEvidence &output
) {
    output = VerifiedOtaManifestEvidence();
    const OtaStatus verified = verifyOtaManifestAuthorization(
        manifest, context);
    if (verified != OtaStatus::Ok) return verified;
    uint8_t encoded[kOtaManifestV1Bytes] = {};
    if (encodeOtaManifest(manifest, encoded) != OtaStatus::Ok) {
        return OtaStatus::InvalidEncoding;
    }
    const ByteSpan span = {encoded, sizeof(encoded)};
    const CryptoStatus hashed = CryptoProvider::sha256(
        &span, 1, output.digest_);
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    if (hashed != CryptoStatus::Ok) {
        output = VerifiedOtaManifestEvidence();
        return classifyOtaCryptoStatus(hashed, OtaCryptoOperation::Digest);
    }
    memcpy(output.board_id_, manifest.board_id.bytes, sizeof(output.board_id_));
    output.schema_ = kOtaManifestSchemaVersionV1;
    return OtaStatus::Ok;
}

OtaStatus makeVerifiedOtaManifestV2Evidence(
    const OtaManifestV2 &manifest,
    const OtaV2VerificationContext &context,
    VerifiedOtaManifestEvidence &output
) {
    output = VerifiedOtaManifestEvidence();
    const OtaStatus verified = verifyOtaManifestV2Authorization(
        manifest, context);
    if (verified != OtaStatus::Ok) return verified;
    uint8_t encoded[kOtaManifestV2Bytes] = {};
    if (encodeOtaManifestV2(manifest, encoded) != OtaStatus::Ok) {
        return OtaStatus::InvalidEncoding;
    }
    const ByteSpan span = {encoded, sizeof(encoded)};
    const CryptoStatus hashed = CryptoProvider::sha256(
        &span, 1, output.digest_);
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    if (hashed != CryptoStatus::Ok) {
        output = VerifiedOtaManifestEvidence();
        return classifyOtaCryptoStatus(hashed, OtaCryptoOperation::Digest);
    }
    memcpy(output.board_id_, context.base.board_id.bytes,
           sizeof(output.board_id_));
    output.schema_ = kOtaManifestSchemaVersionV2;
    return OtaStatus::Ok;
}

OtaStatus inspectOtaManifestSchema(
    const uint8_t *input,
    size_t length,
    uint16_t &schema
) {
    schema = 0;
    if (input == nullptr) return OtaStatus::InvalidArgument;
    if (length < 8 || memcmp(input, kManifestMagic, sizeof(kManifestMagic)) != 0) {
        return OtaStatus::InvalidEncoding;
    }
    schema = readBe16(input + 4);
    const size_t expected = schema == kOtaManifestSchemaVersionV1
        ? kOtaManifestV1Bytes
        : schema == kOtaManifestSchemaVersionV2
            ? kOtaManifestV2Bytes : 0;
    if (expected == 0) return OtaStatus::UnsupportedSchema;
    return length == expected && readBe16(input + 6) == expected
        ? OtaStatus::Ok : OtaStatus::InvalidEncoding;
}

OtaStatus stageOtaPending(PersistentState &state, const OtaManifest &manifest) {
    if (!state.provisioning.ota_key_provisioned || !manifest.production_profile ||
        manifest.software_version <= state.provisioning.installed_software_version ||
        manifest.secure_version < state.provisioning.minimum_secure_version ||
        static_cast<uint8_t>(manifest.target_partition) > 1U) {
        return OtaStatus::InvalidArgument;
    }
    state.provisioning.ota_pending_confirmation = true;
    state.provisioning.ota_pending_partition =
        static_cast<uint8_t>(manifest.target_partition);
    state.provisioning.ota_pending_secure_version = manifest.secure_version;
    state.provisioning.ota_pending_software_version = manifest.software_version;
    memcpy(state.provisioning.ota_pending_image_digest,
           manifest.image_digest,
           sizeof(state.provisioning.ota_pending_image_digest));
    return OtaStatus::Ok;
}

OtaStatus confirmOtaBoot(
    PersistentState &state,
    OtaPartition running_partition,
    uint64_t running_software_version,
    uint32_t running_secure_version,
    const uint8_t running_image_digest[32],
    bool application_health_passed,
    bool hardware_security_ready
) {
    if (!application_health_passed || !hardware_security_ready) {
        return OtaStatus::HealthGateFailed;
    }
    const PersistentProvisioning &provisioning = state.provisioning;
    if (!provisioning.ota_pending_confirmation || running_image_digest == nullptr ||
        provisioning.ota_pending_partition != static_cast<uint8_t>(running_partition) ||
        provisioning.ota_pending_software_version != running_software_version ||
        provisioning.ota_pending_secure_version != running_secure_version ||
        !CryptoProvider::constantTimeEqual(provisioning.ota_pending_image_digest,
                                           running_image_digest, 32)) {
        return OtaStatus::PendingMismatch;
    }
    state.provisioning.installed_software_version = running_software_version;
    if (running_secure_version > state.provisioning.minimum_secure_version) {
        state.provisioning.minimum_secure_version = running_secure_version;
    }
    state.provisioning.ota_pending_confirmation = false;
    state.provisioning.ota_pending_partition = 0;
    state.provisioning.ota_pending_secure_version = 0;
    state.provisioning.ota_pending_software_version = 0;
    CryptoProvider::secureZero(state.provisioning.ota_pending_image_digest,
                               sizeof(state.provisioning.ota_pending_image_digest));
    return OtaStatus::Ok;
}

} // namespace production
} // namespace rangelink
