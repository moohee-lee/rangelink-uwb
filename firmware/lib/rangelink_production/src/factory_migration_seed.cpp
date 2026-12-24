#include "rangelink_production/factory_migration_seed.h"

#if defined(RANGELINK_FACTORY_PROVISIONING_TOOL)

#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/persistent_state.h"

namespace rangelink {
namespace production {
namespace {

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

bool hashImage(
    const uint8_t *image,
    size_t length,
    uint8_t output[kV5DigestBytes]
) {
    if (image == nullptr || length == 0 || output == nullptr) return false;
    const ByteSpan span = {image, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

} // namespace

void clearFactoryMigrationSeedOutput(FactoryMigrationSeedOutput &output) {
    CryptoProvider::secureZero(&output, sizeof(output));
}

FactoryMigrationSeedStatus buildFactoryMigrationSeed(
    const FactoryMigrationSeedInput &input,
    FactoryMigrationSeedOutput &output
) {
    clearFactoryMigrationSeedOutput(output);
    if (input.persistent_v4_image == nullptr ||
        input.persistent_v4_length != kLegacyPersistentV4EncodedBytes ||
        input.signed_compatibility_image == nullptr ||
        input.signed_compatibility_image_length == 0U ||
        input.signed_compatibility_image_length >
            kMigrationOperationalPartitionBytes ||
        input.expected_board_epoch == 0U ||
        input.expected_installed_software_version == 0U ||
        input.source_image_secure_version == 0U ||
        input.observed_hardware_secure_floor == 0U ||
        bytesZero(input.expected_board_id, sizeof(input.expected_board_id)) ||
        bytesZero(input.factory_release_binding_sha256,
                  sizeof(input.factory_release_binding_sha256))) {
        return FactoryMigrationSeedStatus::InvalidArgument;
    }
    if (input.source_image_secure_version !=
        input.observed_hardware_secure_floor) {
        return FactoryMigrationSeedStatus::VersionMismatch;
    }

    PersistentState state = {};
    const StateCodecStatus decoded = decodePersistentState(
        input.persistent_v4_image, input.persistent_v4_length, state);
    if (decoded != StateCodecStatus::Ok || state.storage_generation == 0U ||
        state.board_epoch == 0U ||
        !state.provisioning.board_identity_provisioned ||
        !state.provisioning.tls_identity_provisioned ||
        !state.provisioning.ota_key_provisioned ||
        state.provisioning.ota_pending_confirmation) {
        clearPersistentState(state);
        return FactoryMigrationSeedStatus::InvalidPersistentState;
    }
    const bool identity_exact =
        state.board_epoch == input.expected_board_epoch &&
        bytesEqual(state.provisioning.board_id.bytes,
                   input.expected_board_id,
                   sizeof(input.expected_board_id));
    if (!identity_exact) {
        clearPersistentState(state);
        return FactoryMigrationSeedStatus::IdentityMismatch;
    }
    const bool version_exact =
        state.provisioning.installed_software_version ==
            input.expected_installed_software_version &&
        state.provisioning.minimum_secure_version ==
            input.source_image_secure_version;
    if (!version_exact) {
        clearPersistentState(state);
        return FactoryMigrationSeedStatus::VersionMismatch;
    }
    const uint64_t storage_generation = state.storage_generation;
    clearPersistentState(state);

    if (!hashImage(input.persistent_v4_image, input.persistent_v4_length,
                   output.persistent_v4_sha256) ||
        !hashImage(input.signed_compatibility_image,
                   input.signed_compatibility_image_length,
                   output.signed_compatibility_image_sha256)) {
        clearFactoryMigrationSeedOutput(output);
        return FactoryMigrationSeedStatus::HashFailure;
    }

    MigrationAuthorityRecord authority = {};
    authority.record_generation = 1U;
    authority.phase = MigrationPhase::Legacy;
    authority.required_reader_abi = 0U;
    authority.feature_mask = kV5Phase2FeatureMask;
    authority.capsule.slot = kMigrationNoCapsuleSlot;
    authority.board_epoch = input.expected_board_epoch;
    memcpy(authority.board_id, input.expected_board_id,
           sizeof(authority.board_id));
    authority.source.schema = kPersistentSchemaVersionV4;
    authority.source.storage_generation = storage_generation;
    authority.source.board_epoch = input.expected_board_epoch;
    authority.source.encoded_length = kLegacyPersistentV4EncodedBytes;
    memcpy(authority.source.image_sha256, output.persistent_v4_sha256,
           sizeof(authority.source.image_sha256));
    authority.primary_image.partition_type = kMigrationAppPartitionType;
    authority.primary_image.partition_subtype =
        kMigrationOta0PartitionSubtype;
    authority.primary_image.reader_abi = kMigrationV5ReaderAbi;
    authority.primary_image.partition_address =
        kMigrationOta0PartitionAddress;
    authority.primary_image.partition_size =
        kMigrationOperationalPartitionBytes;
    authority.primary_image.image_length =
        static_cast<uint32_t>(input.signed_compatibility_image_length);
    authority.primary_image.secure_version =
        input.source_image_secure_version;
    authority.primary_image.software_version =
        input.expected_installed_software_version;
    memcpy(authority.primary_image.image_sha256,
           output.signed_compatibility_image_sha256,
           sizeof(authority.primary_image.image_sha256));
    authority.secure_floor.source_image_secure_version =
        input.source_image_secure_version;
    authority.secure_floor.observed_hardware_secure_floor =
        input.observed_hardware_secure_floor;

    size_t root_length = 0;
    if (encodeMigrationAuthority(
            authority, output.authority_root_a,
            sizeof(output.authority_root_a), root_length) !=
            MigrationAuthorityStatus::Ok ||
        root_length != sizeof(output.authority_root_a) ||
        !hashImage(output.authority_root_a, root_length,
                   output.authority_root_sha256)) {
        CryptoProvider::secureZero(&authority, sizeof(authority));
        clearFactoryMigrationSeedOutput(output);
        return FactoryMigrationSeedStatus::AuthorityEncodingFailure;
    }
    output.authority_root_a_length = root_length;
    output.authority_root_b_length = 0U;

    MigrationAuthorityCommitRecord commit = {};
    commit.journal_generation = 2U;
    commit.state = MigrationAuthorityCommitState::Completed;
    commit.target_slot = 0U;
    commit.previous_present = false;
    commit.previous_slot = kMigrationNoCapsuleSlot;
    commit.previous_phase = MigrationPhase::Legacy;
    commit.next_phase = MigrationPhase::Legacy;
    commit.previous_record_generation = 0U;
    commit.next_record_generation = 1U;
    memcpy(commit.next_image_sha256, output.authority_root_sha256,
           sizeof(commit.next_image_sha256));
    memcpy(commit.next_authority_image, output.authority_root_a,
           sizeof(commit.next_authority_image));
    size_t commit_length = 0;
    if (encodeMigrationAuthorityCommit(
            commit, output.authority_commit_a,
            sizeof(output.authority_commit_a), commit_length) !=
            MigrationAuthorityStatus::Ok ||
        commit_length != sizeof(output.authority_commit_a)) {
        CryptoProvider::secureZero(&commit, sizeof(commit));
        CryptoProvider::secureZero(&authority, sizeof(authority));
        clearFactoryMigrationSeedOutput(output);
        return FactoryMigrationSeedStatus::CommitEncodingFailure;
    }
    output.authority_commit_a_length = commit_length;
    memcpy(output.authority_commit_b, output.authority_commit_a,
           commit_length);
    output.authority_commit_b_length = commit_length;

    MigrationLifecycleRootIdentity root = {};
    root.authority = authority;
    memcpy(root.authority_image_sha256, output.authority_root_sha256,
           sizeof(root.authority_image_sha256));
    size_t lifecycle_length = 0;
    if (!encodeFactoryProvisionedLegacyPermittedLifecycle(
            root, input.factory_release_binding_sha256,
            output.lifecycle_a, sizeof(output.lifecycle_a),
            lifecycle_length) ||
        lifecycle_length != sizeof(output.lifecycle_a)) {
        CryptoProvider::secureZero(&root, sizeof(root));
        CryptoProvider::secureZero(&commit, sizeof(commit));
        CryptoProvider::secureZero(&authority, sizeof(authority));
        clearFactoryMigrationSeedOutput(output);
        return FactoryMigrationSeedStatus::LifecycleEncodingFailure;
    }
    output.lifecycle_a_length = lifecycle_length;
    memcpy(output.lifecycle_b, output.lifecycle_a, lifecycle_length);
    output.lifecycle_b_length = lifecycle_length;

    CryptoProvider::secureZero(&root, sizeof(root));
    CryptoProvider::secureZero(&commit, sizeof(commit));
    CryptoProvider::secureZero(&authority, sizeof(authority));
    return FactoryMigrationSeedStatus::Ok;
}

} // namespace production
} // namespace rangelink

#endif
