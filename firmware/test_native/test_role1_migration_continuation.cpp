#include "test_support.h"

#include <string.h>

#include "rangelink_production/platform_role1_migration_continuation.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

class FakeContinuationPlatform final
    : public Role1MigrationContinuationPlatformOps {
public:
    bool begin_result = true;
    size_t begin_calls = 0;
    size_t revalidate_calls = 0;
    size_t observe_calls = 0;
    size_t end_calls = 0;
    Role1NormalWriterDisposition last_disposition =
        Role1NormalWriterDisposition::KeepFrozen;

    bool beginAuthenticatedFreeze(
        const Role1MigrationAuthenticatedSessionBinding &,
        const RequestId &
    ) override {
        ++begin_calls;
        return begin_result;
    }

    bool revalidateFrozenAuthority(const RequestId &) override {
        ++revalidate_calls;
        return true;
    }

    bool observeFrozenCompatibility(
        PersistentState &,
        AtomicPersistentStore &,
        StateBlobStore &,
        AtomicPersistentStore::ScratchLease &,
        const OtaJournalRecord &,
        OtaBootObservation &,
        OtaImageContract &
    ) override {
        ++observe_calls;
        return false;
    }

    void endAuthenticatedFreeze(
        const RequestId &,
        Role1NormalWriterDisposition disposition
    ) override {
        ++end_calls;
        last_disposition = disposition;
    }
};

class MemoryStateBlobs final : public StateBlobStore {
public:
    uint8_t images[2][kPersistentImageMaximumBytes] = {};
    size_t lengths[2] = {};

    bool readSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }
};

class EmptyAuthorityBlobs final : public MigrationAuthorityBlobStore {
public:
    size_t read_calls = 0;
    bool readAuthoritySlot(
        uint8_t,
        uint8_t *,
        size_t,
        size_t &length
    ) override {
        ++read_calls;
        length = 0;
        return true;
    }
    bool writeAuthoritySlot(
        uint8_t,
        const uint8_t *,
        size_t
    ) override { return true; }
};

class EmptyAuthorityJournal final : public MigrationAuthorityCommitJournal {
public:
    size_t read_calls = 0;
    bool readCommitSlot(
        uint8_t,
        uint8_t *,
        size_t,
        size_t &length
    ) override {
        ++read_calls;
        length = 0;
        return true;
    }
    bool writeCommitSlot(
        uint8_t,
        const uint8_t *,
        size_t
    ) override { return true; }
};

class EmptyLifecycleBlobs final : public MigrationLifecycleBlobStore {
public:
    bool readLifecycleSlot(
        uint8_t,
        uint8_t *,
        size_t,
        size_t &length
    ) override {
        length = 0;
        return true;
    }
    bool writeLifecycleSlot(
        uint8_t,
        const uint8_t *,
        size_t
    ) override { return true; }
};

class EmptyCapsuleBlobs final : public V5CapsuleBlobStore {
public:
    bool readCapsuleSlot(
        uint8_t,
        uint8_t *,
        size_t,
        size_t &length
    ) override {
        length = 0;
        return true;
    }
    bool writeCapsuleSlot(
        uint8_t,
        const uint8_t *,
        size_t
    ) override { return true; }
};

class EmptyOtaBlobs final : public OtaJournalBlobStore {
public:
    OtaJournalStorageStatus readJournalSlot(
        OtaJournalStorageSlot,
        uint8_t *,
        size_t,
        size_t &length
    ) override {
        length = 0;
        return OtaJournalStorageStatus::NotFound;
    }
    OtaJournalStorageStatus writeJournalSlot(
        OtaJournalStorageSlot,
        const uint8_t *,
        size_t
    ) override { return OtaJournalStorageStatus::Ok; }
};

class EmptyCheckpointBlobs final
    : public Role1CompatibilityCheckpointBlobStore {
public:
    Role1CompatibilityCheckpointStorageStatus readCheckpointSlot(
        uint8_t,
        uint8_t *,
        size_t,
        size_t &length
    ) override {
        length = 0;
        return Role1CompatibilityCheckpointStorageStatus::NotFound;
    }
    Role1CompatibilityCheckpointStorageStatus writeCheckpointSlot(
        uint8_t,
        const uint8_t *,
        size_t
    ) override {
        return Role1CompatibilityCheckpointStorageStatus::Ok;
    }
};

struct ContinuationFixture {
    FakeContinuationPlatform platform;
    MemoryStateBlobs legacy_blobs;
    AtomicPersistentStore legacy_store;
    EmptyLifecycleBlobs lifecycle_blobs;
    AtomicMigrationLifecycleLatch lifecycle;
    EmptyAuthorityBlobs authority_blobs;
    EmptyAuthorityJournal authority_journal;
    AtomicMigrationAuthorityStore authority;
    EmptyCapsuleBlobs capsule_blobs;
    AtomicV5CapsuleStore capsules;
    EmptyOtaBlobs ota_blobs;
    AtomicOtaJournalStore ota_journal;
    EmptyCheckpointBlobs checkpoint_blobs;
    AtomicRole1CompatibilityCheckpointStore checkpoint;

    ProductionRole1MigrationLocalContinuation makeContinuation() {
        return ProductionRole1MigrationLocalContinuation(
            platform, legacy_store, legacy_blobs, lifecycle,
            lifecycle_blobs, authority, authority_blobs, authority_journal,
            capsules, capsule_blobs, ota_journal, ota_blobs, checkpoint,
            checkpoint_blobs);
    }
};

Role1MigrationAuthenticatedSessionBinding binding(uint8_t seed) {
    Role1MigrationAuthenticatedSessionBinding value = {};
    for (size_t index = 0; index < sizeof(value.board_id.bytes); ++index) {
        value.board_id.bytes[index] = static_cast<uint8_t>(seed + index);
        value.pairing_credential_id.bytes[index] =
            static_cast<uint8_t>(seed + 0x20U + index);
        value.session_nonce.bytes[index] =
            static_cast<uint8_t>(seed + 0x40U + index);
    }
    value.credential_key_id = 3;
    value.credential_epoch = 4;
    value.session_serial = 5;
    return value;
}

RequestId operation(uint8_t seed) {
    RequestId value = {};
    for (size_t index = 0; index < sizeof(value.bytes); ++index) {
        value.bytes[index] = static_cast<uint8_t>(seed + index);
    }
    return value;
}

void populateState(PersistentState &state, uint8_t board_seed) {
    initializeEmptyState(state, UINT64_C(0x1020304050607080));
    state.storage_generation = 7;
    state.provisioning.board_identity_provisioned = true;
    state.provisioning.ota_key_provisioned = true;
    state.provisioning.installed_software_version = 10;
    state.provisioning.minimum_secure_version = 4;
    for (size_t index = 0;
         index < sizeof(state.provisioning.board_id.bytes); ++index) {
        state.provisioning.board_id.bytes[index] =
            static_cast<uint8_t>(board_seed + index);
    }
    memset(state.provisioning.board_identity_private_key, 0x31,
           sizeof(state.provisioning.board_identity_private_key));
    state.provisioning.board_identity_public_key[0] = 0x04;
    memset(state.provisioning.board_identity_public_key + 1, 0x32,
           sizeof(state.provisioning.board_identity_public_key) - 1U);
    memset(state.provisioning.board_identity_fingerprint, 0x33,
           sizeof(state.provisioning.board_identity_fingerprint));
    state.provisioning.ota_public_key[0] = 0x04;
    memset(state.provisioning.ota_public_key + 1, 0x34,
           sizeof(state.provisioning.ota_public_key) - 1U);
}

} // namespace

bool testRole1MigrationLocalContinuationBoundary() {
    OtaManifestV2 manifest = {};
    Role1RescueInstallPlan plan = {};
    const RequestId op = operation(0x51);

    // A copied session binding is not authorization; the live controller
    // rejection acquires no scratch lease and needs no release callback.
    {
        ContinuationFixture fixture;
        fixture.platform.begin_result = false;
        auto continuation = fixture.makeContinuation();
        const auto session = binding(0x11);
        RL_CHECK_EQ(continuation.deriveSignedRescueInstallPlan(
                        session, op, manifest, plan),
                    Role1MigrationContinuationStatus::
                        AuthenticationRejected);
        RL_CHECK_EQ(fixture.platform.begin_calls, 1U);
        RL_CHECK_EQ(fixture.platform.end_calls, 0U);
        RL_CHECK(!continuation.scratchLeaseHeldForTesting());
    }

    // Resource exhaustion before any durable mutation releases normal writers
    // exactly once and is not upgraded into sticky maintenance.
    {
        ContinuationFixture fixture;
        fixture.legacy_store.forceScratchAllocationFailureForTesting(true);
        auto continuation = fixture.makeContinuation();
        const auto session = binding(0x11);
        RL_CHECK_EQ(continuation.deriveSignedRescueInstallPlan(
                        session, op, manifest, plan),
                    Role1MigrationContinuationStatus::ResourceLimit);
        RL_CHECK_EQ(fixture.platform.end_calls, 1U);
        RL_CHECK_EQ(fixture.platform.last_disposition,
                    Role1NormalWriterDisposition::ReopenAllowed);
        RL_CHECK(!continuation.scratchLeaseHeldForTesting());
    }

    // An authenticated peer cannot use an invalid manifest to trigger the
    // authority store's PREPARED-commit recovery path.  Signature/policy
    // preflight fails before even reading that potentially mutating owner.
    {
        ContinuationFixture fixture;
        PersistentState state = {};
        populateState(state, 0x11);
        size_t length = 0;
        RL_CHECK_EQ(encodePersistentState(
                        state, fixture.legacy_blobs.images[0],
                        sizeof(fixture.legacy_blobs.images[0]), length),
                    StateCodecStatus::Ok);
        fixture.legacy_blobs.lengths[0] = length;
        fixture.legacy_blobs.lengths[1] = length;
        memcpy(fixture.legacy_blobs.images[1],
               fixture.legacy_blobs.images[0], length);
        clearPersistentState(state);
        auto continuation = fixture.makeContinuation();
        const auto session = binding(0x11);
        RL_CHECK_EQ(continuation.deriveSignedRescueInstallPlan(
                        session, op, manifest, plan),
                    Role1MigrationContinuationStatus::ManifestRejected);
        RL_CHECK_EQ(fixture.platform.end_calls, 1U);
        RL_CHECK_EQ(fixture.platform.last_disposition,
                    Role1NormalWriterDisposition::ReopenAllowed);
        RL_CHECK(!continuation.scratchLeaseHeldForTesting());
        RL_CHECK_EQ(fixture.authority_blobs.read_calls, 0U);
        RL_CHECK_EQ(fixture.authority_journal.read_calls, 0U);
        RL_CHECK_EQ(fixture.platform.observe_calls, 0U);
    }
    return true;
}
