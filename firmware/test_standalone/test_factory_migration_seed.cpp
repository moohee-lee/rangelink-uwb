#include <cstdio>
#include <cstring>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/factory_migration_seed.h"
#include "rangelink_production/persistent_state.h"

namespace {

using namespace rangelink::production;

#define CHECK_TRUE(value) do { \
    if (!(value)) { \
        std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", \
                     __FILE__, __LINE__, #value); \
        return false; \
    } \
} while (0)

class AuthorityMemory final : public MigrationAuthorityBlobStore {
public:
    AuthorityMemory() : images_{}, lengths_{} {}

    bool readAuthoritySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths_[slot] > capacity) {
            return false;
        }
        memcpy(output, images_[slot], lengths_[slot]);
        length = lengths_[slot];
        return true;
    }

    bool writeAuthoritySlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        return put(slot, input, length);
    }

    bool put(uint8_t slot, const uint8_t *input, size_t length) {
        if (slot > 1U || input == nullptr || length > sizeof(images_[slot])) {
            return false;
        }
        memset(images_[slot], 0, sizeof(images_[slot]));
        memcpy(images_[slot], input, length);
        lengths_[slot] = length;
        return true;
    }

private:
    uint8_t images_[2][kMigrationAuthorityRecordBytes];
    size_t lengths_[2];
};

class CommitMemory final : public MigrationAuthorityCommitJournal {
public:
    CommitMemory() : images_{}, lengths_{} {}

    bool readCommitSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths_[slot] > capacity) {
            return false;
        }
        memcpy(output, images_[slot], lengths_[slot]);
        length = lengths_[slot];
        return true;
    }

    bool writeCommitSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        return put(slot, input, length);
    }

    bool put(uint8_t slot, const uint8_t *input, size_t length) {
        if (slot > 1U || input == nullptr || length > sizeof(images_[slot])) {
            return false;
        }
        memset(images_[slot], 0, sizeof(images_[slot]));
        memcpy(images_[slot], input, length);
        lengths_[slot] = length;
        return true;
    }

private:
    uint8_t images_[2][kMigrationAuthorityCommitRecordBytes];
    size_t lengths_[2];
};

class LifecycleMemory final : public MigrationLifecycleBlobStore {
public:
    LifecycleMemory() : images_{}, lengths_{} {}

    bool readLifecycleSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths_[slot] > capacity) {
            return false;
        }
        memcpy(output, images_[slot], lengths_[slot]);
        length = lengths_[slot];
        return true;
    }

    bool writeLifecycleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        return put(slot, input, length);
    }

    bool put(uint8_t slot, const uint8_t *input, size_t length) {
        if (slot > 1U || input == nullptr || length > sizeof(images_[slot])) {
            return false;
        }
        memset(images_[slot], 0, sizeof(images_[slot]));
        memcpy(images_[slot], input, length);
        lengths_[slot] = length;
        return true;
    }

private:
    uint8_t images_[2][kMigrationLifecycleRecordBytes];
    size_t lengths_[2];
};

bool makePersistentImage(
    uint8_t output[kLegacyPersistentV4EncodedBytes],
    size_t &length,
    uint8_t board_id[16]
) {
    PersistentState state = {};
    initializeEmptyState(state, UINT64_C(0x1020304050607080));
    state.board_revision = 1U;
    for (size_t index = 0; index < 16; ++index) {
        board_id[index] = static_cast<uint8_t>(0x31U + index);
    }
    state.provisioning.board_identity_provisioned = true;
    memcpy(state.provisioning.board_id.bytes, board_id, 16);
    memset(state.provisioning.board_identity_private_key, 0x41,
           sizeof(state.provisioning.board_identity_private_key));
    state.provisioning.board_identity_public_key[0] = 0x04U;
    memset(state.provisioning.board_identity_public_key + 1, 0x42,
           sizeof(state.provisioning.board_identity_public_key) - 1U);
    state.provisioning.tls_identity_provisioned = true;
    state.provisioning.tls_certificate_length = 1U;
    state.provisioning.tls_private_key_length = 1U;
    state.provisioning.tls_certificate_der[0] = 0x30U;
    state.provisioning.tls_private_key_der[0] = 0x30U;
    state.provisioning.ota_key_provisioned = true;
    state.provisioning.ota_public_key[0] = 0x04U;
    memset(state.provisioning.ota_public_key + 1, 0x43,
           sizeof(state.provisioning.ota_public_key) - 1U);
    state.provisioning.minimum_secure_version = 7U;
    state.provisioning.installed_software_version = 29U;
    const StateCodecStatus status = encodePersistentState(
        state, output, kLegacyPersistentV4EncodedBytes, length);
    clearPersistentState(state);
    return status == StateCodecStatus::Ok &&
        length == kLegacyPersistentV4EncodedBytes;
}

FactoryMigrationSeedInput makeInput(
    const uint8_t *image,
    size_t length,
    const uint8_t board_id[16],
    const uint8_t *signed_app,
    size_t signed_app_length
) {
    FactoryMigrationSeedInput input = {};
    input.persistent_v4_image = image;
    input.persistent_v4_length = length;
    input.signed_compatibility_image = signed_app;
    input.signed_compatibility_image_length = signed_app_length;
    memcpy(input.expected_board_id, board_id, 16);
    input.expected_board_epoch = UINT64_C(0x1020304050607080);
    input.expected_installed_software_version = 29U;
    input.source_image_secure_version = 7U;
    input.observed_hardware_secure_floor = 7U;
    memset(input.factory_release_binding_sha256, 0xA5,
           sizeof(input.factory_release_binding_sha256));
    return input;
}

bool testExactFactorySeedLoads() {
    uint8_t state_image[kLegacyPersistentV4EncodedBytes] = {};
    uint8_t board_id[16] = {};
    size_t state_length = 0;
    CHECK_TRUE(makePersistentImage(state_image, state_length, board_id));
    uint8_t signed_app[1024] = {};
    for (size_t index = 0; index < sizeof(signed_app); ++index) {
        signed_app[index] = static_cast<uint8_t>(index ^ 0xA7U);
    }
    FactoryMigrationSeedInput input = makeInput(
        state_image, state_length, board_id, signed_app, sizeof(signed_app));
    FactoryMigrationSeedOutput seed = {};
    CHECK_TRUE(buildFactoryMigrationSeed(input, seed) ==
               FactoryMigrationSeedStatus::Ok);
    CHECK_TRUE(seed.authority_root_a_length ==
               kMigrationAuthorityRecordBytes);
    CHECK_TRUE(seed.authority_root_b_length == 0U);
    CHECK_TRUE(seed.authority_commit_a_length ==
               kMigrationAuthorityCommitRecordBytes);
    CHECK_TRUE(seed.authority_commit_b_length ==
               kMigrationAuthorityCommitRecordBytes);
    CHECK_TRUE(memcmp(seed.authority_commit_a,
                      seed.authority_commit_b,
                      kMigrationAuthorityCommitRecordBytes) == 0);
    CHECK_TRUE(memcmp(seed.lifecycle_a, seed.lifecycle_b,
                      kMigrationLifecycleRecordBytes) == 0);

    AuthorityMemory roots;
    CommitMemory journal;
    LifecycleMemory lifecycle_bytes;
    CHECK_TRUE(roots.put(0, seed.authority_root_a,
                         seed.authority_root_a_length));
    CHECK_TRUE(journal.put(0, seed.authority_commit_a,
                           seed.authority_commit_a_length));
    CHECK_TRUE(journal.put(1, seed.authority_commit_b,
                           seed.authority_commit_b_length));
    CHECK_TRUE(lifecycle_bytes.put(0, seed.lifecycle_a,
                                   seed.lifecycle_a_length));
    CHECK_TRUE(lifecycle_bytes.put(1, seed.lifecycle_b,
                                   seed.lifecycle_b_length));

    uint8_t workspace[kPersistentImageMaximumBytes] = {};
    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord record = {};
    MigrationAuthorityMetadata metadata = {};
    CHECK_TRUE(authority.load(
        roots, journal, workspace, sizeof(workspace), record, metadata) ==
        MigrationAuthorityStatus::Ok);
    CHECK_TRUE(record.record_generation == 1U);
    CHECK_TRUE(record.phase == MigrationPhase::Legacy);
    CHECK_TRUE(record.secure_floor.source_image_secure_version == 7U);
    CHECK_TRUE(record.secure_floor.observed_hardware_secure_floor == 7U);

    AtomicMigrationLifecycleLatch lifecycle;
    CHECK_TRUE(lifecycle.load(lifecycle_bytes, board_id) ==
               MigrationLifecycleStatus::Ok);
    CHECK_TRUE(lifecycle.bindAuthorityStorage(
        roots, journal, workspace, sizeof(workspace)));
    MigrationLifecycleRootIdentity root = {};
    root.authority = record;
    memcpy(root.authority_image_sha256, metadata.image_sha256,
           sizeof(root.authority_image_sha256));
    MigrationLifecycleState observed =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    CHECK_TRUE(lifecycle.attestMigrationLifecycle(root, observed));
    CHECK_TRUE(observed == MigrationLifecycleState::LegacyPermitted);

    // A peer root is forbidden for previous_present=false generation-1.
    CHECK_TRUE(roots.put(1, seed.authority_root_a,
                         seed.authority_root_a_length));
    AtomicMigrationAuthorityStore divergent;
    CHECK_TRUE(divergent.load(
        roots, journal, workspace, sizeof(workspace), record, metadata) ==
        MigrationAuthorityStatus::CommitJournalMismatch);

    CryptoProvider::secureZero(workspace, sizeof(workspace));
    CryptoProvider::secureZero(state_image, sizeof(state_image));
    clearFactoryMigrationSeedOutput(seed);
    return true;
}

bool testFactorySeedRejectsDrift() {
    uint8_t state_image[kLegacyPersistentV4EncodedBytes] = {};
    uint8_t board_id[16] = {};
    size_t state_length = 0;
    CHECK_TRUE(makePersistentImage(state_image, state_length, board_id));
    uint8_t signed_app[1024] = {};
    memset(signed_app, 0x5CU, sizeof(signed_app));
    FactoryMigrationSeedInput input = makeInput(
        state_image, state_length, board_id, signed_app, sizeof(signed_app));
    FactoryMigrationSeedOutput seed = {};

    input.observed_hardware_secure_floor = 6U;
    CHECK_TRUE(buildFactoryMigrationSeed(input, seed) ==
               FactoryMigrationSeedStatus::VersionMismatch);
    input.observed_hardware_secure_floor = 7U;
    input.expected_board_id[0] ^= 0x80U;
    CHECK_TRUE(buildFactoryMigrationSeed(input, seed) ==
               FactoryMigrationSeedStatus::IdentityMismatch);
    input.expected_board_id[0] ^= 0x80U;
    memset(input.factory_release_binding_sha256, 0,
           sizeof(input.factory_release_binding_sha256));
    CHECK_TRUE(buildFactoryMigrationSeed(input, seed) ==
               FactoryMigrationSeedStatus::InvalidArgument);
    memset(input.factory_release_binding_sha256, 0xA5,
           sizeof(input.factory_release_binding_sha256));
    state_image[100] ^= 0x40U;
    CHECK_TRUE(buildFactoryMigrationSeed(input, seed) ==
               FactoryMigrationSeedStatus::InvalidPersistentState);

    CryptoProvider::secureZero(state_image, sizeof(state_image));
    clearFactoryMigrationSeedOutput(seed);
    return true;
}

bool testLifecyclePeerCutsRepair() {
    uint8_t state_image[kLegacyPersistentV4EncodedBytes] = {};
    uint8_t board_id[16] = {};
    size_t state_length = 0;
    CHECK_TRUE(makePersistentImage(state_image, state_length, board_id));
    uint8_t signed_app[1024] = {};
    memset(signed_app, 0xD3U, sizeof(signed_app));
    const FactoryMigrationSeedInput input = makeInput(
        state_image, state_length, board_id, signed_app, sizeof(signed_app));
    FactoryMigrationSeedOutput seed = {};
    CHECK_TRUE(buildFactoryMigrationSeed(input, seed) ==
               FactoryMigrationSeedStatus::Ok);

    for (size_t cut = 0; cut < kMigrationLifecycleRecordBytes; ++cut) {
        LifecycleMemory media;
        CHECK_TRUE(media.put(0, seed.lifecycle_a, cut));
        CHECK_TRUE(media.put(1, seed.lifecycle_b,
                             seed.lifecycle_b_length));
        AtomicMigrationLifecycleLatch latch;
        CHECK_TRUE(latch.load(media, board_id) ==
                   MigrationLifecycleStatus::Degraded);
        CHECK_TRUE(latch.repairRedundancy(media) ==
                   MigrationLifecycleStatus::Ok);
        AtomicMigrationLifecycleLatch readback;
        CHECK_TRUE(readback.load(media, board_id) ==
                   MigrationLifecycleStatus::Ok);
        CHECK_TRUE(readback.state() ==
                   MigrationLifecycleState::LegacyPermitted);
    }

    CryptoProvider::secureZero(state_image, sizeof(state_image));
    clearFactoryMigrationSeedOutput(seed);
    return true;
}

} // namespace

int main() {
    if (!testExactFactorySeedLoads() ||
        !testFactorySeedRejectsDrift() ||
        !testLifecyclePeerCutsRepair()) {
        return 1;
    }
    std::puts("Factory migration seed: PASS (3 tests, 192 cut points)");
    return 0;
}
