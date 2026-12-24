#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/persistent_state.h"

namespace rangelink {
namespace production {

constexpr uint16_t kOtaManifestSchemaVersionV1 = 1;
constexpr uint16_t kOtaManifestSchemaVersionV2 = 2;
constexpr size_t kOtaManifestV1Bytes = 156;
constexpr size_t kOtaManifestV1TbsBytes = 92;
constexpr size_t kOtaManifestV2Bytes = 192;
constexpr size_t kOtaManifestV2TbsBytes = 128;
constexpr size_t kOtaManifestSignatureBytes = 64;
constexpr uint16_t kOtaV5StateSchemaVersion = 5;
constexpr uint16_t kRangeLinkOtaReaderAbi = 5;
constexpr uint16_t kRangeLinkOtaJournalAbi = 1;
constexpr uint16_t kRangeLinkMigrationAuthorityAbi = 1;

// Compatibility aliases retained for the already-released v1 codec API.
constexpr uint16_t kOtaManifestSchemaVersion = kOtaManifestSchemaVersionV1;
constexpr size_t kOtaManifestBytes = kOtaManifestV1Bytes;
constexpr size_t kOtaManifestTbsBytes = kOtaManifestV1TbsBytes;
// Public, stable product-family identifier for the ESP32-WROVER + DW3000
// production image. This is an identifier, not key material.
constexpr uint8_t kRangeLinkOtaProductId[16] = {
    0x52, 0x4c, 0x32, 0x00, 0x45, 0x53, 0x50, 0x33,
    0x32, 0x57, 0x52, 0x56, 0x44, 0x57, 0x33, 0x4b,
};

enum class OtaPartition : uint8_t {
    Ota0 = 0,
    Ota1 = 1,
};

enum class OtaImageRole : uint8_t {
    LegacyOperational = 0,
    CompatibilityOperational = 1,
    V5RescueMigrator = 2,
    V5Operational = 3,
};

constexpr uint32_t otaReadableSchemaBit(uint16_t schema) {
    return schema < 32U ? (UINT32_C(1) << schema) : 0U;
}

constexpr uint32_t otaImageRoleMask(OtaImageRole role) {
    return static_cast<uint8_t>(role) < 32U
        ? (UINT32_C(1) << static_cast<uint8_t>(role)) : 0U;
}

// Canonical current release contract. Capability fields are security claims,
// not descriptive metadata: extra schema bits or an unrecognized feature set
// are rejected until a coordinated ABI/profile revision explicitly allows them.
bool otaImageRoleContractValid(
    OtaImageRole role,
    uint16_t reader_abi,
    uint16_t writer_schema,
    uint32_t readable_schema_mask,
    uint16_t journal_abi,
    uint16_t authority_abi,
    uint32_t feature_mask
);

enum class OtaStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    InvalidEncoding,
    UnsupportedSchema,
    WrongProduct,
    WrongBoard,
    WrongPartition,
    DiagnosticImageForbidden,
    DowngradeDenied,
    SecureVersionDenied,
    SizeMismatch,
    DigestMismatch,
    SignatureInvalid,
    NotProvisioned,
    PendingMismatch,
    HealthGateFailed,
    UnsupportedRole,
    PartitionContractMismatch,
    CapabilityMismatch,
    TransactionContractInvalid,
    ResourceLimit,
};

enum class OtaCryptoOperation : uint8_t {
    SignatureVerification = 0,
    Digest,
};

// Resource exhaustion is operationally distinct from an invalid signature or
// digest and must never be reported as hostile artifact evidence.
OtaStatus classifyOtaCryptoStatus(
    CryptoStatus status,
    OtaCryptoOperation operation
);

struct OtaManifest {
    core::FixedBytes<16> board_id;
    core::FixedBytes<16> product_id;
    uint64_t software_version;
    uint32_t secure_version;
    OtaPartition target_partition;
    bool production_profile;
    uint32_t image_size;
    uint8_t image_digest[32];
    uint8_t signature[64];
};

// Schema v2 deliberately has a separate type and separate exact-length codec.
// This prevents a zero-initialized legacy OtaManifest from silently opting into
// a stronger contract that its caller did not populate.
struct OtaManifestV2 {
    // V2 is a reusable offline-signed product artifact. This fixed-width scope
    // is currently required to be all-zero; per-board binding belongs only in
    // the locally derived transaction contract after verification.
    core::FixedBytes<16> artifact_scope;
    core::FixedBytes<16> product_id;
    uint64_t software_version;
    uint32_t secure_version;
    OtaPartition target_partition;
    bool production_profile;
    OtaImageRole image_role;
    uint32_t target_partition_address;
    uint32_t target_partition_size;
    uint32_t image_size;
    uint32_t verified_image_length;
    uint8_t image_digest[32];
    uint16_t reader_abi;
    uint16_t writer_schema;
    uint32_t readable_schema_mask;
    uint16_t journal_abi;
    uint16_t authority_abi;
    uint32_t feature_mask;
    uint8_t signature[kOtaManifestSignatureBytes];
};

struct OtaVerificationContext;
struct OtaV2VerificationContext;

class VerifiedOtaManifestEvidence {
public:
    VerifiedOtaManifestEvidence();
    bool valid() const;
    uint16_t schema() const;
    const uint8_t *digest() const;
    bool matchesBoard(const uint8_t board_id[16]) const;

private:
    uint16_t schema_;
    uint8_t board_id_[16];
    uint8_t digest_[32];

    friend OtaStatus makeVerifiedOtaManifestEvidence(
        const OtaManifest &manifest,
        const OtaVerificationContext &context,
        VerifiedOtaManifestEvidence &output
    );
    friend OtaStatus makeVerifiedOtaManifestV2Evidence(
        const OtaManifestV2 &manifest,
        const OtaV2VerificationContext &context,
        VerifiedOtaManifestEvidence &output
    );
};

struct OtaVerificationContext {
    core::FixedBytes<16> board_id;
    core::FixedBytes<16> product_id;
    uint8_t ota_public_key[65];
    uint64_t installed_software_version;
    uint32_t minimum_secure_version;
    OtaPartition inactive_partition;
    bool ota_key_provisioned;
};

struct OtaV2VerificationContext {
    OtaVerificationContext base;
    uint32_t inactive_partition_address;
    uint32_t inactive_partition_size;
    uint32_t allowed_image_role_mask;
    uint16_t minimum_reader_abi;
    uint16_t required_journal_abi;
    uint16_t required_authority_abi;
    uint32_t allowed_feature_mask;
};

OtaStatus encodeOtaManifest(const OtaManifest &manifest, uint8_t output[kOtaManifestBytes]);
OtaStatus decodeOtaManifest(const uint8_t *input, size_t length, OtaManifest &output);
OtaStatus encodeOtaManifestTbs(
    const OtaManifest &manifest,
    uint8_t output[kOtaManifestTbsBytes]
);
// Verifies manifest identity, target, monotonic versions, and signature without
// requiring the complete firmware image in RAM. A streaming platform adapter
// must separately verify image_size and image_digest before changing boot state.
OtaStatus verifyOtaManifestAuthorization(
    const OtaManifest &manifest,
    const OtaVerificationContext &context
);
OtaStatus verifyOtaManifest(
    const OtaManifest &manifest,
    const uint8_t *image,
    size_t image_length,
    const OtaVerificationContext &context
);

OtaStatus encodeOtaManifestV2Tbs(
    const OtaManifestV2 &manifest,
    uint8_t output[kOtaManifestV2TbsBytes]
);
OtaStatus encodeOtaManifestV2(
    const OtaManifestV2 &manifest,
    uint8_t output[kOtaManifestV2Bytes]
);
OtaStatus decodeOtaManifestV2(
    const uint8_t *input,
    size_t length,
    OtaManifestV2 &output
);
OtaStatus verifyOtaManifestV2Authorization(
    const OtaManifestV2 &manifest,
    const OtaV2VerificationContext &context
);
OtaStatus verifyOtaManifestV2(
    const OtaManifestV2 &manifest,
    const uint8_t *image,
    size_t image_length,
    const OtaV2VerificationContext &context
);
OtaStatus makeVerifiedOtaManifestEvidence(
    const OtaManifest &manifest,
    const OtaVerificationContext &context,
    VerifiedOtaManifestEvidence &output
);
OtaStatus makeVerifiedOtaManifestV2Evidence(
    const OtaManifestV2 &manifest,
    const OtaV2VerificationContext &context,
    VerifiedOtaManifestEvidence &output
);

// Peeks only the authenticated envelope discriminator. The version-specific
// decoder must still verify exact length, reserved bytes, signature, and policy.
OtaStatus inspectOtaManifestSchema(
    const uint8_t *input,
    size_t length,
    uint16_t &schema
);

OtaStatus stageOtaPending(PersistentState &state, const OtaManifest &manifest);
OtaStatus confirmOtaBoot(
    PersistentState &state,
    OtaPartition running_partition,
    uint64_t running_software_version,
    uint32_t running_secure_version,
    const uint8_t running_image_digest[32],
    bool application_health_passed,
    bool hardware_security_ready
);

} // namespace production
} // namespace rangelink
