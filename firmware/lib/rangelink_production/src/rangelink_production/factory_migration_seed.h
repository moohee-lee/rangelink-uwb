#pragma once

#include <stddef.h>
#include <stdint.h>

#if defined(RANGELINK_FACTORY_PROVISIONING_TOOL)

#include "rangelink_production/migration_authority.h"
#include "rangelink_production/migration_lifecycle.h"

namespace rangelink {
namespace production {

// This interface is compiled only into the offline factory tool. Runtime
// firmware can load and verify these records but has no API that can mint
// them. root_b_length is deliberately zero: the generation-1 COMPLETED
// authority journal requires previous_present=false and the peer root absent.
struct FactoryMigrationSeedInput {
    const uint8_t *persistent_v4_image;
    size_t persistent_v4_length;
    // Exact externally Secure-Boot-v2-signed compatibility application
    // bytes that the factory installs into canonical ota_0.  The builder
    // hashes these bytes itself; a caller-supplied digest is not trusted.
    const uint8_t *signed_compatibility_image;
    size_t signed_compatibility_image_length;
    uint8_t expected_board_id[16];
    uint64_t expected_board_epoch;
    uint64_t expected_installed_software_version;
    uint32_t source_image_secure_version;
    uint32_t observed_hardware_secure_floor;
    uint8_t factory_release_binding_sha256[kV5DigestBytes];
};

struct FactoryMigrationSeedOutput {
    uint8_t authority_root_a[kMigrationAuthorityRecordBytes];
    size_t authority_root_a_length;
    size_t authority_root_b_length;
    uint8_t authority_commit_a[kMigrationAuthorityCommitRecordBytes];
    size_t authority_commit_a_length;
    uint8_t authority_commit_b[kMigrationAuthorityCommitRecordBytes];
    size_t authority_commit_b_length;
    uint8_t lifecycle_a[kMigrationLifecycleRecordBytes];
    size_t lifecycle_a_length;
    uint8_t lifecycle_b[kMigrationLifecycleRecordBytes];
    size_t lifecycle_b_length;
    uint8_t persistent_v4_sha256[kV5DigestBytes];
    uint8_t signed_compatibility_image_sha256[kV5DigestBytes];
    uint8_t authority_root_sha256[kV5DigestBytes];
};

enum class FactoryMigrationSeedStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    InvalidPersistentState,
    IdentityMismatch,
    VersionMismatch,
    HashFailure,
    AuthorityEncodingFailure,
    CommitEncodingFailure,
    LifecycleEncodingFailure,
};

FactoryMigrationSeedStatus buildFactoryMigrationSeed(
    const FactoryMigrationSeedInput &input,
    FactoryMigrationSeedOutput &output
);

void clearFactoryMigrationSeedOutput(FactoryMigrationSeedOutput &output);

} // namespace production
} // namespace rangelink

#endif
