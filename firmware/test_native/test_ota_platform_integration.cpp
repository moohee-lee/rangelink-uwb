#include "test_support.h"

#include <cstdlib>
#include <new>
#include <string.h>
#include <type_traits>
#include <utility>
#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
#include <condition_variable>
#include <mutex>
#include <thread>
#endif

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/legacy_ota_bridge.h"
#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/migration_operational_intent.h"
#include "rangelink_production/ota_coordinator.h"
#include "rangelink_production/ota_image_descriptor.h"
#include "rangelink_production/ota_installer_contract.h"
#include "rangelink_production/ota_factory_normalization.h"
#include "rangelink_production/ota_transaction_contract.h"
#include "rangelink_production/platform_security.h"
#include "rangelink_production/platform_wifi.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

#if defined(RANGELINK_PHASE2_C3_STANDALONE)
namespace {
bool track_cpp_allocations = false;
size_t tracked_cpp_allocations = 0;

void *trackedAllocate(size_t size) {
    if (track_cpp_allocations) ++tracked_cpp_allocations;
    return std::malloc(size == 0 ? 1U : size);
}
} // namespace

void *operator new(size_t size) {
    void *allocation = trackedAllocate(size);
    if (allocation == nullptr) throw std::bad_alloc();
    return allocation;
}
void *operator new[](size_t size) {
    void *allocation = trackedAllocate(size);
    if (allocation == nullptr) throw std::bad_alloc();
    return allocation;
}
void *operator new(size_t size, const std::nothrow_t &) noexcept {
    return trackedAllocate(size);
}
void *operator new[](size_t size, const std::nothrow_t &) noexcept {
    return trackedAllocate(size);
}
void operator delete(void *allocation) noexcept { std::free(allocation); }
void operator delete[](void *allocation) noexcept { std::free(allocation); }
void operator delete(void *allocation, size_t) noexcept {
    std::free(allocation);
}
void operator delete[](void *allocation, size_t) noexcept {
    std::free(allocation);
}
void operator delete(void *allocation, const std::nothrow_t &) noexcept {
    std::free(allocation);
}
void operator delete[](void *allocation, const std::nothrow_t &) noexcept {
    std::free(allocation);
}
#endif

static_assert(!std::is_constructible<
                  VerifiedOtaSourceImageEvidence,
                  OtaImageContract>::value,
              "raw source capabilities must not mint verified evidence");
static_assert(!std::is_convertible<
                  OtaImageContract,
                  VerifiedOtaSourceImageEvidence>::value,
              "raw source capabilities must not be implicitly trusted");

namespace {

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 17U);
    }
}

bool signManifestV2(
    OtaManifestV2 &manifest,
    const uint8_t private_key[32]
) {
    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    if (encodeOtaManifestV2Tbs(manifest, tbs) != OtaStatus::Ok) return false;
    static const uint8_t domain[] =
        "RangeLink-v2/ota-manifest-v2-signature";
    const ByteSpan parts[] = {
        {domain, sizeof(domain) - 1U},
        {tbs, sizeof(tbs)},
    };
    const bool ok = CryptoProvider::p256SignRawLowS(
        private_key, parts, 2, manifest.signature) == CryptoStatus::Ok;
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    return ok;
}

bool signManifestV1(
    OtaManifest &manifest,
    const uint8_t private_key[32]
) {
    uint8_t tbs[kOtaManifestV1TbsBytes] = {};
    if (encodeOtaManifestTbs(manifest, tbs) != OtaStatus::Ok) return false;
    static const uint8_t domain[] =
        "RangeLink-v2/ota-manifest-signature";
    const ByteSpan parts[] = {
        {domain, sizeof(domain) - 1U},
        {tbs, sizeof(tbs)},
    };
    const bool ok = CryptoProvider::p256SignRawLowS(
        private_key, parts, 2, manifest.signature) == CryptoStatus::Ok;
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    return ok;
}

OtaImageContract sourceContract() {
    OtaImageContract source = {};
    memcpy(source.product_id, kRangeLinkOtaProductId,
           sizeof(source.product_id));
    source.role = OtaImageRole::CompatibilityOperational;
    source.reader_abi = kRangeLinkOtaReaderAbi;
    source.writer_schema = kPersistentSchemaVersionV4;
    source.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    source.journal_abi = kRangeLinkOtaJournalAbi;
    source.authority_abi = kRangeLinkMigrationAuthorityAbi;
    source.partition = {
        OtaImageSlot::Ota0, kCanonicalOta0Address,
        kCanonicalOtaPartitionBytes,
    };
    source.image_size = UINT32_C(0x00100000);
    source.verified_image_length = source.image_size;
    source.software_version = 10;
    source.secure_version = 3;
    fillBytes(source.image_digest, sizeof(source.image_digest), 0x31);
    return source;
}

class MemoryJournal final : public OtaJournalBlobStore {
public:
    MemoryJournal()
        : images{}, lengths{}, present{}, write_count(0),
          next_read_status(OtaJournalStorageStatus::Ok),
          next_write_status(OtaJournalStorageStatus::Ok),
          cut_write_slot(-1), cut_write_length(0) {}

    OtaJournalStorageStatus readJournalSlot(
        OtaJournalStorageSlot slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (next_read_status != OtaJournalStorageStatus::Ok) {
            const OtaJournalStorageStatus status = next_read_status;
            next_read_status = OtaJournalStorageStatus::Ok;
            return status;
        }
        const size_t index = static_cast<size_t>(slot);
        if (index > 1 || output == nullptr) {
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
        if (next_write_status != OtaJournalStorageStatus::Ok) {
            const OtaJournalStorageStatus status = next_write_status;
            next_write_status = OtaJournalStorageStatus::Ok;
            return status;
        }
        const size_t index = static_cast<size_t>(slot);
        if (index > 1 || input == nullptr ||
            length != kOtaJournalEncodedBytes) {
            return OtaJournalStorageStatus::IoFailure;
        }
        if (static_cast<int>(index) == cut_write_slot) {
            const size_t committed = cut_write_length > length
                ? length : cut_write_length;
            // A zero-byte cut leaves the prior peer image untouched.  A
            // nonzero prefix models a torn replacement blob; a full prefix
            // plus error models the backend's ambiguous-success result.
            if (committed != 0) {
                memcpy(images[index], input, committed);
                lengths[index] = committed;
                present[index] = true;
            }
            ++write_count;
            return OtaJournalStorageStatus::IoFailure;
        }
        memcpy(images[index], input, length);
        lengths[index] = length;
        present[index] = true;
        ++write_count;
        return OtaJournalStorageStatus::Ok;
    }

    uint8_t images[2][kOtaJournalEncodedBytes];
    size_t lengths[2];
    bool present[2];
    size_t write_count;
    OtaJournalStorageStatus next_read_status;
    OtaJournalStorageStatus next_write_status;
    int cut_write_slot;
    size_t cut_write_length;
};

class FakePlatform final : public OtaCoordinatorPlatformOps {
public:
    FakePlatform()
        : select_count(0), restart_count(0), rollback_count(0),
          valid_count(0), apply_count(0), succeed(true) {}

    bool selectBootPartition(const OtaPartitionIdentity &) override {
        ++select_count;
        return succeed;
    }
    bool restart() override {
        ++restart_count;
        return succeed;
    }
    bool rollbackRunningImageAndReboot() override {
        ++rollback_count;
        return succeed;
    }
    bool markRunningImageValid() override {
        ++valid_count;
        return succeed;
    }
    bool applyTargetPersistentState(
        const OtaJournalTransaction &
    ) override {
        ++apply_count;
        return succeed;
    }

    size_t select_count;
    size_t restart_count;
    size_t rollback_count;
    size_t valid_count;
    size_t apply_count;
    bool succeed;
};

class FakeLegacyBridgePlatform final : public LegacyOtaBridgePlatformOps {
public:
    FakeLegacyBridgePlatform()
        : stage_count(0), valid_count(0), commit_count(0),
          finalize_count(0), rollback_stage_count(0), rollback_count(0),
          rollback_clear_count(0), rollback_finalize_count(0),
          succeed(true) {}

    bool stageCompatibilityBootstrap(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) override {
        ++stage_count;
        return succeed && evidence.valid();
    }
    bool markLegacyRunningImageValid(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) override {
        ++valid_count;
        return succeed && evidence.valid();
    }
    bool commitLegacyConfirmedProtectedState(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) override {
        ++commit_count;
        return succeed && evidence.valid();
    }
    bool finalizeCompatibilityBootstrap(
        const LegacyOtaBridgeIdentity &identity
    ) override {
        ++finalize_count;
        uint8_t aggregate = 0;
        for (uint8_t byte : identity.receipt_digest) aggregate |= byte;
        return succeed && aggregate != 0;
    }
    bool stageLegacyRollback(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) override {
        ++rollback_stage_count;
        return succeed && evidence.valid();
    }
    bool rollbackLegacyRunningImageAndReboot(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) override {
        ++rollback_count;
        return succeed && evidence.valid();
    }
    bool clearRolledBackLegacyPendingState(
        const LegacyOtaBridgeIdentity &identity
    ) override {
        ++rollback_clear_count;
        uint8_t aggregate = 0;
        for (uint8_t byte : identity.rollback_state_digest) aggregate |= byte;
        return succeed && aggregate != 0;
    }
    bool finalizeRolledBackBootstrap(
        const LegacyOtaBridgeIdentity &identity
    ) override {
        ++rollback_finalize_count;
        return succeed && identity.rollback_state_generation != 0;
    }

    size_t stage_count;
    size_t valid_count;
    size_t commit_count;
    size_t finalize_count;
    size_t rollback_stage_count;
    size_t rollback_count;
    size_t rollback_clear_count;
    size_t rollback_finalize_count;
    bool succeed;
};

OtaJournalTransaction sampleTransaction() {
    OtaJournalTransaction transaction = {};
    transaction.kind = OtaTransactionKind::CompatibilityUpdate;
    fillBytes(transaction.transaction_digest,
              sizeof(transaction.transaction_digest), 0x11);
    fillBytes(transaction.board_id, sizeof(transaction.board_id), 0x21);
    transaction.source_partition = {
        OtaImageSlot::Ota0, kCanonicalOta0Address,
        kCanonicalOtaPartitionBytes,
    };
    transaction.target_partition = {
        OtaImageSlot::Ota1, kCanonicalOta1Address,
        kCanonicalOtaPartitionBytes,
    };
    transaction.source_image_size = UINT32_C(0x00100000);
    transaction.target_image_size = UINT32_C(0x00110000);
    transaction.source_software_version = 10;
    transaction.target_software_version = 11;
    transaction.source_secure_version = 3;
    transaction.source_minimum_secure_version = 3;
    transaction.target_secure_version = 3;
    fillBytes(transaction.source_image_digest,
              sizeof(transaction.source_image_digest), 0x31);
    fillBytes(transaction.target_image_digest,
              sizeof(transaction.target_image_digest), 0x41);
    memcpy(transaction.source_capability.product_id,
           kRangeLinkOtaProductId,
           sizeof(transaction.source_capability.product_id));
    transaction.source_capability.role =
        OtaImageRole::CompatibilityOperational;
    transaction.source_capability.reader_abi = kRangeLinkOtaReaderAbi;
    transaction.source_capability.writer_schema =
        kPersistentSchemaVersionV4;
    transaction.source_capability.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    transaction.source_capability.journal_abi = kRangeLinkOtaJournalAbi;
    transaction.source_capability.authority_abi =
        kRangeLinkMigrationAuthorityAbi;
    transaction.source_capability.verified_image_length =
        transaction.source_image_size;
    transaction.target_capability = transaction.source_capability;
    transaction.target_capability.verified_image_length =
        transaction.target_image_size;
    transaction.persistent_state_generation = 7;
    transaction.persistent_state_installed_software_version = 10;
    fillBytes(transaction.persistent_state_digest,
              sizeof(transaction.persistent_state_digest), 0x51);
    fillBytes(transaction.target_persistent_state_digest,
              sizeof(transaction.target_persistent_state_digest), 0x61);
    return transaction;
}

void populateObservedContract(
    const OtaImageContract &contract,
    OtaPlatformImageState state,
    OtaObservedImage &observed
) {
    memset(&observed, 0, sizeof(observed));
    observed.evidence_status = OtaImageEvidenceStatus::Verified;
    observed.partition = contract.partition;
    observed.image_size = contract.image_size;
    memcpy(observed.image_digest, contract.image_digest,
           sizeof(observed.image_digest));
    observed.software_version = contract.software_version;
    observed.secure_version = contract.secure_version;
    observed.state = state;
    memcpy(observed.capability.product_id, contract.product_id,
           sizeof(observed.capability.product_id));
    observed.capability.role = contract.role;
    observed.capability.reader_abi = contract.reader_abi;
    observed.capability.writer_schema = contract.writer_schema;
    observed.capability.readable_schema_mask =
        contract.readable_schema_mask;
    observed.capability.journal_abi = contract.journal_abi;
    observed.capability.authority_abi = contract.authority_abi;
    observed.capability.feature_mask = contract.feature_mask;
    observed.capability.verified_image_length =
        contract.verified_image_length;
}

bool makeLegacyBridgeFixture(
    PersistentState &state,
    OtaJournalRecord &journal,
    OtaBootObservation &observation,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    initializeEmptyState(state, 37);
    state.storage_generation = 7;
    state.provisioning.board_identity_provisioned = true;
    fillBytes(state.provisioning.board_id.bytes,
              sizeof(state.provisioning.board_id.bytes), 0x21);
    state.provisioning.board_identity_private_key[0] = 1;
    state.provisioning.board_identity_public_key[0] = 0x04;
    state.provisioning.ota_key_provisioned = true;
    state.provisioning.ota_public_key[0] = 0x04;
    state.provisioning.installed_software_version = 10;
    state.provisioning.minimum_secure_version = 3;

    const OtaImageContract source = sourceContract();
    OtaImageContract target = source;
    canonicalOtaPartitionIdentity(OtaImageSlot::Ota1, target.partition);
    target.software_version = 11;
    target.image_size += 4096;
    target.verified_image_length = target.image_size;
    fillBytes(target.image_digest, sizeof(target.image_digest), 0x41);
    state.provisioning.ota_pending_confirmation = true;
    state.provisioning.ota_pending_partition =
        static_cast<uint8_t>(target.partition.slot);
    state.provisioning.ota_pending_software_version =
        target.software_version;
    state.provisioning.ota_pending_secure_version = target.secure_version;
    memcpy(state.provisioning.ota_pending_image_digest,
           target.image_digest,
           sizeof(state.provisioning.ota_pending_image_digest));

    size_t encoded_length = 0;
    if (encodePersistentState(
            state, workspace, workspace_capacity, encoded_length) !=
            StateCodecStatus::Ok) return false;
    const ByteSpan root_image = {workspace, encoded_length};
    uint8_t root_digest[32] = {};
    if (CryptoProvider::sha256(&root_image, 1, root_digest) !=
            CryptoStatus::Ok) return false;

    // Match the actual result of loading an entirely absent typed journal.
    // The bridge also accepts a well-formed persisted schema-2 NONE record,
    // but it must not require a fabricated generation-1 genesis.
    initializeOtaJournalNone(journal);
    memset(&observation, 0, sizeof(observation));
    observation.status = OtaObservationStatus::Complete;
    observation.journal_quality = OtaJournalQuality::Clean;
    observation.current_boot_session_nonce =
        UINT64_C(0x9a8b7c6d5e4f3210);
    canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota0, observation.canonical_ota0);
    canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota1, observation.canonical_ota1);
    observation.running_partition = target.partition;
    observation.boot_partition = target.partition;
    observation.running_state = OtaPlatformImageState::PendingVerify;
    populateObservedContract(
        source, OtaPlatformImageState::Valid, observation.source);
    populateObservedContract(
        target, OtaPlatformImageState::PendingVerify, observation.target);
    observation.running_image = observation.target;
    observation.protected_state.status = OtaProtectedStateStatus::Loaded;
    observation.protected_state.board_identity_provisioned = true;
    memcpy(observation.protected_state.board_id,
           state.provisioning.board_id.bytes,
           sizeof(observation.protected_state.board_id));
    observation.protected_state.active_generation = state.storage_generation;
    memcpy(observation.protected_state.active_digest, root_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        state.provisioning.installed_software_version;
    observation.protected_state.minimum_secure_version =
        state.provisioning.minimum_secure_version;
    observation.protected_state.ota_pending_confirmation = true;
    observation.protected_state.ota_pending_partition = target.partition.slot;
    observation.protected_state.ota_pending_software_version =
        target.software_version;
    observation.protected_state.ota_pending_secure_version =
        target.secure_version;
    memcpy(observation.protected_state.ota_pending_image_digest,
           target.image_digest,
           sizeof(observation.protected_state.ota_pending_image_digest));
    observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    observation.hardware_secure_floor = source.secure_version;
    observation.selection_lease.status = OtaSelectionLeaseStatus::Absent;
    observation.selection_lease.purpose = OtaSelectionLeasePurpose::None;
    observation.local_health = OtaLocalHealth::Passed;
    CryptoProvider::secureZero(root_digest, sizeof(root_digest));
    CryptoProvider::secureZero(workspace, workspace_capacity);
    return true;
}

bool makeRollbackAuthorityRoot(
    const LegacyOtaBridgeIdentity &identity,
    MigrationLifecycleRootIdentity &root
) {
    CryptoProvider::secureZero(&root, sizeof(root));
    MigrationAuthorityRecord &record = root.authority;
    record.record_generation = 1;
    record.phase = MigrationPhase::Legacy;
    record.required_reader_abi = 0;
    record.feature_mask = kV5Phase2FeatureMask;
    record.board_epoch = identity.board_epoch;
    memcpy(record.board_id, identity.board_id, sizeof(record.board_id));
    record.capsule.slot = kMigrationNoCapsuleSlot;
    record.source.schema = kPersistentSchemaVersionV4;
    record.source.storage_generation = identity.rollback_state_generation;
    record.source.board_epoch = identity.board_epoch;
    record.source.encoded_length = kLegacyPersistentV4EncodedBytes;
    memcpy(record.source.image_sha256, identity.rollback_state_digest,
           sizeof(record.source.image_sha256));

    const auto copy_image = [](
        const OtaImageContract &input,
        MigrationRescueIdentity &output
    ) {
        output.partition_type = kMigrationAppPartitionType;
        output.partition_subtype = input.partition.slot == OtaImageSlot::Ota0
            ? kMigrationOta0PartitionSubtype
            : kMigrationOta1PartitionSubtype;
        output.reader_abi = input.reader_abi;
        output.partition_address = input.partition.address;
        output.partition_size = input.partition.size;
        output.image_length = input.image_size;
        output.secure_version = input.secure_version;
        output.software_version = input.software_version;
        memcpy(output.image_sha256, input.image_digest,
               sizeof(output.image_sha256));
    };
    copy_image(identity.source_image, record.primary_image);
    copy_image(identity.target_image, record.rescue);
    record.ota_journal.generation = identity.receipt_generation;
    record.ota_journal.phase = MigrationBoundOtaPhase::
        CompatibilityRollbackBridgeCompleted;
    memcpy(record.ota_journal.transaction_digest, identity.receipt_digest,
           sizeof(record.ota_journal.transaction_digest));
    record.primary_ota = record.ota_journal;
    record.secure_floor.source_image_secure_version =
        identity.source_image.secure_version;
    record.secure_floor.observed_hardware_secure_floor =
        identity.observed_hardware_secure_floor;

    uint8_t image[kMigrationAuthorityRecordBytes] = {};
    size_t image_length = 0;
    const bool encoded = encodeMigrationAuthority(
            record, image, sizeof(image), image_length) ==
            MigrationAuthorityStatus::Ok &&
        image_length == sizeof(image);
    const ByteSpan image_span = {image, image_length};
    const bool hashed = encoded && CryptoProvider::sha256(
            &image_span, 1, root.authority_image_sha256) == CryptoStatus::Ok;
    CryptoProvider::secureZero(image, sizeof(image));
    if (!hashed) CryptoProvider::secureZero(&root, sizeof(root));
    return hashed;
}

bool seedJournalPhase(
    MemoryJournal &blobs,
    AtomicOtaJournalStore &store,
    OtaJournalRecord &journal,
    OtaJournalPhase phase
) {
    if (store.load(blobs, journal) != OtaJournalStatus::Ok) return false;
    if (phase == OtaJournalPhase::None) return true;
    VerifiedOtaTransaction verified;
    VerifiedOtaTransaction::sealForTesting(verified, sampleTransaction());
    if (store.beginVerifiedTransaction(blobs, journal, verified) !=
            OtaJournalStatus::Ok) return false;
    if (phase == OtaJournalPhase::ImageVerified) return true;
    const OtaJournalPhase path[] = {
        OtaJournalPhase::BootSelected,
        OtaJournalPhase::RunningPending,
        OtaJournalPhase::HealthPassed,
        OtaJournalPhase::Confirmed,
    };
    OtaJournalPhase current = OtaJournalPhase::ImageVerified;
    for (OtaJournalPhase next : path) {
        if (store.advance(blobs, journal, current, next) !=
                OtaJournalStatus::Ok) return false;
        if (next == phase) return true;
        current = next;
    }
    return false;
}

OtaBootObservation sourceObservation(
    const OtaJournalRecord &journal,
    OtaPlatformImageState target_state,
    uint64_t nonce
) {
    OtaBootObservation observation = {};
    observation.status = OtaObservationStatus::Complete;
    observation.journal_quality = OtaJournalQuality::Clean;
    observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    observation.current_boot_session_nonce = nonce;
    canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota0, observation.canonical_ota0);
    canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota1, observation.canonical_ota1);
    observation.running_partition = journal.transaction.source_partition;
    observation.boot_partition = journal.transaction.source_partition;
    observation.running_state = OtaPlatformImageState::Valid;
    observation.source.evidence_status = OtaImageEvidenceStatus::Verified;
    observation.source.partition = journal.transaction.source_partition;
    observation.source.image_size = journal.transaction.source_image_size;
    observation.source.software_version =
        journal.transaction.source_software_version;
    observation.source.secure_version =
        journal.transaction.source_secure_version;
    observation.hardware_secure_floor =
        journal.transaction.source_secure_version;
    observation.source.state = OtaPlatformImageState::Valid;
    observation.source.capability = journal.transaction.source_capability;
    memcpy(observation.source.image_digest,
           journal.transaction.source_image_digest,
           sizeof(observation.source.image_digest));
    observation.running_image = observation.source;
    observation.target.evidence_status = OtaImageEvidenceStatus::Verified;
    observation.target.partition = journal.transaction.target_partition;
    observation.target.image_size = journal.transaction.target_image_size;
    observation.target.software_version =
        journal.transaction.target_software_version;
    observation.target.secure_version = journal.transaction.target_secure_version;
    observation.target.state = target_state;
    observation.target.capability = journal.transaction.target_capability;
    memcpy(observation.target.image_digest,
           journal.transaction.target_image_digest,
           sizeof(observation.target.image_digest));
    observation.protected_state.status = OtaProtectedStateStatus::Loaded;
    observation.protected_state.board_identity_provisioned = true;
    memcpy(observation.protected_state.board_id,
           journal.transaction.board_id,
           sizeof(observation.protected_state.board_id));
    observation.protected_state.active_generation =
        journal.transaction.persistent_state_generation;
    memcpy(observation.protected_state.active_digest,
           journal.transaction.persistent_state_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        journal.transaction.persistent_state_installed_software_version;
    observation.protected_state.minimum_secure_version =
        journal.transaction.source_minimum_secure_version;
    observation.local_health = OtaLocalHealth::Passed;
    return observation;
}

OtaBootObservation targetObservation(
    const OtaJournalRecord &journal,
    OtaPlatformImageState target_state,
    uint64_t nonce,
    bool finalized_root
) {
    OtaBootObservation observation = sourceObservation(
        journal, target_state, nonce);
    observation.running_partition = journal.transaction.target_partition;
    observation.boot_partition = journal.transaction.target_partition;
    observation.running_image = observation.target;
    observation.running_state = target_state;
    if (finalized_root) {
        observation.protected_state.active_generation =
            journal.transaction.persistent_state_generation + 1U;
        memcpy(observation.protected_state.active_digest,
               journal.transaction.target_persistent_state_digest,
               sizeof(observation.protected_state.active_digest));
        observation.protected_state.installed_software_version =
            journal.transaction.target_software_version;
        observation.protected_state.minimum_secure_version =
            journal.transaction.target_secure_version;
    }
    return observation;
}

class MemoryLifecycle final : public MigrationLifecycleBlobStore {
public:
    MemoryLifecycle()
        : images{}, lengths{}, present{}, fail_write_slot(-1),
          cut_write_slot(-1), cut_write_length(0),
          commit_then_error_slot(-1), fail_read_slot(-1) {}

    bool readLifecycleSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1 || output == nullptr ||
            static_cast<int>(slot) == fail_read_slot) return false;
        if (!present[slot]) return true;
        if (lengths[slot] > capacity) return false;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeLifecycleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1 || input == nullptr ||
            length != kMigrationLifecycleRecordBytes) return false;
        if (static_cast<int>(slot) == fail_write_slot) return false;
        if (static_cast<int>(slot) == cut_write_slot) {
            const size_t committed = cut_write_length > length
                ? length : cut_write_length;
            if (committed != 0) memcpy(images[slot], input, committed);
            lengths[slot] = committed;
            present[slot] = committed != 0;
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        present[slot] = true;
        return static_cast<int>(slot) != commit_then_error_slot;
    }

    uint8_t images[2][kMigrationLifecycleRecordBytes];
    size_t lengths[2];
    bool present[2];
    int fail_write_slot;
    int cut_write_slot;
    size_t cut_write_length;
    int commit_then_error_slot;
    int fail_read_slot;
};

class MemoryLegacyBridgeStage final : public LegacyOtaBridgeStageBlobStore {
public:
    MemoryLegacyBridgeStage()
        : images{}, lengths{}, present{}, cut_write_slot(-1),
          cut_write_length(0), fail_read_slot(-1), write_count(0) {}

    bool readLegacyBridgeSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1 || output == nullptr ||
            static_cast<int>(slot) == fail_read_slot) return false;
        if (!present[slot]) return true;
        if (lengths[slot] > capacity) return false;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeLegacyBridgeSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1 || input == nullptr ||
            length != kLegacyOtaBridgeStoreRecordBytes) return false;
        ++write_count;
        if (static_cast<int>(slot) == cut_write_slot) {
            const size_t committed = cut_write_length > length
                ? length : cut_write_length;
            if (committed != 0) memcpy(images[slot], input, committed);
            if (committed < sizeof(images[slot])) {
                memset(images[slot] + committed, 0,
                       sizeof(images[slot]) - committed);
            }
            lengths[slot] = committed;
            present[slot] = committed != 0;
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        present[slot] = true;
        return true;
    }

    uint8_t images[2][kLegacyOtaBridgeStoreRecordBytes];
    size_t lengths[2];
    bool present[2];
    int cut_write_slot;
    size_t cut_write_length;
    int fail_read_slot;
    size_t write_count;
};

class EmptyStateBlobs final : public StateBlobStore {
public:
    bool readSlot(
        uint8_t slot,
        uint8_t *output,
        size_t,
        size_t &length
    ) override {
        length = 0;
        return slot <= 1 && output != nullptr;
    }

    bool writeSlot(uint8_t, const uint8_t *, size_t) override {
        return false;
    }
};

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
class BlockingEmptyStateBlobs final : public StateBlobStore {
public:
    BlockingEmptyStateBlobs()
        : mutex{}, condition{}, entered(false), resume(false) {}

    bool readSlot(
        uint8_t slot,
        uint8_t *output,
        size_t,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1 || output == nullptr) return false;
        if (slot == 0) {
            std::unique_lock<std::mutex> lock(mutex);
            entered = true;
            condition.notify_all();
            condition.wait(lock, [&] { return resume; });
        }
        return true;
    }

    bool writeSlot(uint8_t, const uint8_t *, size_t) override {
        return false;
    }

    void awaitEntry() {
        std::unique_lock<std::mutex> lock(mutex);
        condition.wait(lock, [&] { return entered; });
    }

    void continueOperation() {
        std::lock_guard<std::mutex> lock(mutex);
        resume = true;
        condition.notify_all();
    }

    std::mutex mutex;
    std::condition_variable condition;
    bool entered;
    bool resume;
};
#endif

class EncodedStateBlobs final : public StateBlobStore {
public:
    enum class CommitFault : uint8_t {
        None = 0,
        RejectWrite,
        FailReadback,
        CorruptReadback,
    };

    EncodedStateBlobs()
        : image{}, length(0), commit_fault(CommitFault::RejectWrite),
          write_seen(false), fail_read_slot(-1) {}

    bool initialize(const PersistentState &state) {
        write_seen = false;
        return encodePersistentState(
            state, image, sizeof(image), length) == StateCodecStatus::Ok;
    }

    bool readSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &output_length
    ) override {
        output_length = 0;
        if (slot > 1 || output == nullptr || length > capacity ||
            static_cast<int>(slot) == fail_read_slot ||
            (write_seen && commit_fault == CommitFault::FailReadback)) {
            return false;
        }
        memcpy(output, image, length);
        if (write_seen && commit_fault == CommitFault::CorruptReadback &&
            length != 0) {
            output[length - 1U] ^= 1U;
        }
        output_length = length;
        return true;
    }

    bool writeSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t input_length
    ) override {
        if (slot > 1 || input == nullptr ||
            input_length > sizeof(image) ||
            commit_fault == CommitFault::RejectWrite) {
            return false;
        }
        memcpy(image, input, input_length);
        length = input_length;
        write_seen = true;
        return true;
    }

    uint8_t image[kPersistentImageMaximumBytes];
    size_t length;
    CommitFault commit_fault;
    bool write_seen;
    int fail_read_slot;
};

bool scratchWorkspaceIsZero(
    const AtomicPersistentStore::ScratchLease &lease
) {
    if (!lease.valid() || lease.data() == nullptr ||
        lease.capacity() != kPersistentImageMaximumBytes) {
        return false;
    }
    uint8_t aggregate = 0;
    for (size_t index = 0; index < lease.capacity(); ++index) {
        aggregate = static_cast<uint8_t>(aggregate | lease.data()[index]);
    }
    return aggregate == 0;
}

bool exercisePersistentCommitCleanup(
    EncodedStateBlobs::CommitFault fault,
    StateCodecStatus expected_status
) {
    AtomicPersistentStore store;
    EncodedStateBlobs blobs;
    PersistentState state = {};
    initializeEmptyState(state, 41);
    RL_CHECK(blobs.initialize(state));

    AtomicPersistentStore::ScratchLease lease = store.acquireScratchLease();
    RL_CHECK(lease.valid());
    RL_CHECK_EQ(store.load(blobs, state, lease), StateCodecStatus::Ok);
    RL_CHECK(scratchWorkspaceIsZero(lease));
    const uint64_t generation_before = state.storage_generation;

    memset(lease.data(), 0xa5, lease.capacity());
    blobs.commit_fault = fault;
    RL_CHECK_EQ(store.commit(blobs, state, lease), expected_status);
    RL_CHECK(scratchWorkspaceIsZero(lease));
    if (expected_status == StateCodecStatus::Ok) {
        RL_CHECK_EQ(state.storage_generation, generation_before + 1U);
    } else {
        RL_CHECK_EQ(state.storage_generation, generation_before);
    }

    uint8_t *const released_workspace = lease.data();
    lease.release();
    RL_CHECK(!lease.valid());
    RL_CHECK(lease.data() == nullptr);
    RL_CHECK_EQ(lease.capacity(), 0U);
    uint8_t released_aggregate = 0;
    for (size_t index = 0; index < kPersistentImageMaximumBytes; ++index) {
        released_aggregate = static_cast<uint8_t>(
            released_aggregate | released_workspace[index]);
    }
    RL_CHECK_EQ(released_aggregate, 0U);
    AtomicPersistentStore::ScratchLease reacquired =
        store.acquireScratchLease();
    RL_CHECK(reacquired.valid());
    RL_CHECK(scratchWorkspaceIsZero(reacquired));
    return true;
}

} // namespace

bool testOtaManifestV2TransactionContract() {
    HardwareSecurityStatus hardware = {};
    hardware.flash_encryption_enabled = true;
    hardware.flash_encryption_release_mode = true;
    hardware.secure_boot_enabled = true;
    hardware.flash_encryption_release_configuration_valid = true;
    hardware.secure_boot_release_configuration_valid = true;
    hardware.uart_rom_download_disabled = true;
    hardware.jtag_disabled = true;
    hardware.download_decrypt_disabled = true;
    hardware.download_encrypt_disabled = true;
    hardware.download_cache_disabled = true;
    hardware.nvs_keys_partition_present = true;
    hardware.protected_state_partition_present = true;
    hardware.nvs_keys_loaded = true;
    hardware.state_namespace_open = true;
    hardware.ota_namespace_open = true;
    hardware.state5_namespace_open = true;
    hardware.protected_state_initialized = true;
    RL_CHECK(hardware.irreversibleDebugLockdownComplete());
    RL_CHECK(hardware.productionAuthorizationAllowed());
    bool HardwareSecurityStatus::*const lockdown_fields[] = {
        &HardwareSecurityStatus::flash_encryption_release_configuration_valid,
        &HardwareSecurityStatus::secure_boot_release_configuration_valid,
        &HardwareSecurityStatus::uart_rom_download_disabled,
        &HardwareSecurityStatus::jtag_disabled,
        &HardwareSecurityStatus::download_decrypt_disabled,
        &HardwareSecurityStatus::download_encrypt_disabled,
        &HardwareSecurityStatus::download_cache_disabled,
    };
    for (bool HardwareSecurityStatus::*field : lockdown_fields) {
        hardware.*field = false;
        RL_CHECK(!hardware.irreversibleDebugLockdownComplete());
        RL_CHECK(!hardware.productionAuthorizationAllowed());
        hardware.*field = true;
    }

    OtaJournalRecord factory_none = {};
    initializeOtaJournalNone(factory_none);
    OtaBootObservation factory_observation = {};
    factory_observation.status = OtaObservationStatus::Complete;
    factory_observation.journal_quality = OtaJournalQuality::Clean;
    factory_observation.current_boot_session_nonce = 1;
    canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota0, factory_observation.canonical_ota0);
    canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota1, factory_observation.canonical_ota1);
    const OtaImageContract factory_image = sourceContract();
    factory_observation.running_partition = factory_image.partition;
    factory_observation.boot_partition = factory_image.partition;
    factory_observation.running_state = OtaPlatformImageState::Undefined;
    populateObservedContract(
        factory_image, OtaPlatformImageState::Undefined,
        factory_observation.running_image);
    factory_observation.protected_state.status =
        OtaProtectedStateStatus::Loaded;
    factory_observation.protected_state.board_identity_provisioned = true;
    fillBytes(factory_observation.protected_state.board_id,
              sizeof(factory_observation.protected_state.board_id), 0x22);
    factory_observation.protected_state.active_generation = 1;
    fillBytes(factory_observation.protected_state.active_digest,
              sizeof(factory_observation.protected_state.active_digest),
              0x23);
    factory_observation.protected_state.installed_software_version =
        factory_image.software_version;
    factory_observation.protected_state.minimum_secure_version =
        factory_image.secure_version;
    factory_observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    factory_observation.hardware_secure_floor =
        factory_image.secure_version;
    factory_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK_EQ(decideFactoryOtaNormalization(
                    hardware, factory_none, factory_observation),
                FactoryOtaNormalizationDecision::AuthorizeMarkValid);
    OtaBootObservation rejected_factory = factory_observation;
    rejected_factory.hardware_secure_floor = 0;
    RL_CHECK_EQ(decideFactoryOtaNormalization(
                    hardware, factory_none, rejected_factory),
                FactoryOtaNormalizationDecision::Reject);
    rejected_factory = factory_observation;
    ++rejected_factory.protected_state.minimum_secure_version;
    RL_CHECK_EQ(decideFactoryOtaNormalization(
                    hardware, factory_none, rejected_factory),
                FactoryOtaNormalizationDecision::Reject);
    rejected_factory = factory_observation;
    rejected_factory.protected_state.ota_pending_confirmation = true;
    RL_CHECK_EQ(decideFactoryOtaNormalization(
                    hardware, factory_none, rejected_factory),
                FactoryOtaNormalizationDecision::Reject);
    rejected_factory = factory_observation;
    rejected_factory.journal_quality =
        OtaJournalQuality::RecoveredCorruptPeer;
    RL_CHECK_EQ(decideFactoryOtaNormalization(
                    hardware, factory_none, rejected_factory),
                FactoryOtaNormalizationDecision::Reject);
    HardwareSecurityStatus unlocked_hardware = hardware;
    unlocked_hardware.uart_rom_download_disabled = false;
    RL_CHECK_EQ(decideFactoryOtaNormalization(
                    unlocked_hardware, factory_none, factory_observation),
                FactoryOtaNormalizationDecision::Reject);
    OtaBootObservation already_valid = factory_observation;
    already_valid.running_state = OtaPlatformImageState::Valid;
    already_valid.running_image.state = OtaPlatformImageState::Valid;
    RL_CHECK_EQ(decideFactoryOtaNormalization(
                    hardware, factory_none, already_valid),
                FactoryOtaNormalizationDecision::NotRequired);

    RL_CHECK_EQ(classifyOtaCryptoStatus(
                    CryptoStatus::ResourceLimit,
                    OtaCryptoOperation::SignatureVerification),
                OtaStatus::ResourceLimit);
    RL_CHECK_EQ(classifyOtaCryptoStatus(
                    CryptoStatus::ResourceLimit,
                    OtaCryptoOperation::Digest),
                OtaStatus::ResourceLimit);
    uint8_t private_key[32] = {};
    uint8_t public_key[65] = {};
    RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(
                    private_key, public_key), CryptoStatus::Ok);
    OtaManifestV2 manifest = {};
    manifest.artifact_scope = {};
    memcpy(manifest.product_id.bytes, kRangeLinkOtaProductId,
           sizeof(manifest.product_id.bytes));
    manifest.software_version = 11;
    // Phase 2 has no typed forward-only eFuse-floor transition. Reusable
    // signed artifacts may advance software version, but the target secure
    // version must remain exactly at the freshly observed source floor.
    manifest.secure_version = 3;
    manifest.target_partition = OtaPartition::Ota1;
    manifest.production_profile = true;
    manifest.image_role = OtaImageRole::CompatibilityOperational;
    manifest.target_partition_address = kCanonicalOta1Address;
    manifest.target_partition_size = kCanonicalOtaPartitionBytes;
    manifest.image_size = UINT32_C(0x00110000);
    manifest.verified_image_length = manifest.image_size;
    fillBytes(manifest.image_digest, sizeof(manifest.image_digest), 0x41);
    manifest.reader_abi = kRangeLinkOtaReaderAbi;
    manifest.writer_schema = kPersistentSchemaVersionV4;
    manifest.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    manifest.journal_abi = kRangeLinkOtaJournalAbi;
    manifest.authority_abi = kRangeLinkMigrationAuthorityAbi;
    RL_CHECK(signManifestV2(manifest, private_key));

    uint8_t encoded[kOtaManifestV2Bytes] = {};
    RL_CHECK_EQ(encodeOtaManifestV2(manifest, encoded), OtaStatus::Ok);
    uint16_t schema = 0;
    RL_CHECK_EQ(inspectOtaManifestSchema(encoded, sizeof(encoded), schema),
                OtaStatus::Ok);
    RL_CHECK_EQ(schema, kOtaManifestSchemaVersionV2);
    RL_CHECK_EQ(inspectOtaManifestSchema(encoded, sizeof(encoded) - 1U, schema),
                OtaStatus::InvalidEncoding);

    OtaVerificationContext base = {};
    base.board_id = fixedValue<FixedBytes<16>>(0x11);
    base.product_id = manifest.product_id;
    memcpy(base.ota_public_key, public_key, sizeof(public_key));
    base.installed_software_version = 10;
    base.minimum_secure_version = 3;
    base.inactive_partition = OtaPartition::Ota1;
    base.ota_key_provisioned = true;
    OtaV2VerificationContext context = {};
    context.base = base;
    context.inactive_partition_address = kCanonicalOta1Address;
    context.inactive_partition_size = kCanonicalOtaPartitionBytes;
    context.allowed_image_role_mask =
        otaImageRoleMask(OtaImageRole::CompatibilityOperational);
    context.minimum_reader_abi = kRangeLinkOtaReaderAbi;
    context.required_journal_abi = kRangeLinkOtaJournalAbi;
    context.required_authority_abi = kRangeLinkMigrationAuthorityAbi;
    VerifiedOtaManifestEvidence evidence;
    RL_CHECK_EQ(makeVerifiedOtaManifestV2Evidence(
                    manifest, context, evidence), OtaStatus::Ok);
    RL_CHECK(evidence.valid());

    // Exact v2 wire dispatch and every security-relevant field are covered by
    // either strict decoding or signature/policy verification. No mutable byte
    // in the 192-byte envelope can survive as trusted evidence.
    const auto v2_wire_rejected = [&](size_t offset) {
        uint8_t candidate[kOtaManifestV2Bytes] = {};
        memcpy(candidate, encoded, sizeof(candidate));
        candidate[offset] ^= 1U;
        OtaManifestV2 decoded_candidate = {};
        const OtaStatus decoded_status = decodeOtaManifestV2(
            candidate, sizeof(candidate), decoded_candidate);
        if (decoded_status != OtaStatus::Ok) return true;
        VerifiedOtaManifestEvidence candidate_evidence;
        return makeVerifiedOtaManifestV2Evidence(
            decoded_candidate, context, candidate_evidence) != OtaStatus::Ok;
    };
    const size_t signed_field_offsets[] = {
        8,   // artifact scope
        24,  // product
        40,  // software version
        48,  // secure version
        52,  // partition
        53,  // production profile
        54,  // role
        56,  // partition address
        60,  // partition size
        64,  // image size
        68,  // verified image length
        72,  // image digest
        104, // reader ABI
        106, // writer schema
        108, // readable-schema mask
        112, // journal ABI
        114, // authority ABI
        116, // feature mask
        128, // signature
    };
    for (size_t offset : signed_field_offsets) {
        RL_CHECK(v2_wire_rejected(offset));
    }
    RL_CHECK(v2_wire_rejected(55));
    for (size_t offset = 120; offset < 128; ++offset) {
        RL_CHECK(v2_wire_rejected(offset));
    }

    OtaManifest v1 = {};
    v1.board_id = base.board_id;
    v1.product_id = base.product_id;
    v1.software_version = manifest.software_version;
    v1.secure_version = manifest.secure_version;
    v1.target_partition = OtaPartition::Ota1;
    v1.production_profile = true;
    v1.image_size = manifest.image_size;
    memcpy(v1.image_digest, manifest.image_digest,
           sizeof(v1.image_digest));
    RL_CHECK(signManifestV1(v1, private_key));
    uint8_t encoded_v1[kOtaManifestV1Bytes] = {};
    RL_CHECK_EQ(encodeOtaManifest(v1, encoded_v1), OtaStatus::Ok);
    RL_CHECK_EQ(inspectOtaManifestSchema(
                    encoded_v1, sizeof(encoded_v1), schema), OtaStatus::Ok);
    RL_CHECK_EQ(schema, kOtaManifestSchemaVersionV1);
    OtaManifest decoded_v1 = {};
    RL_CHECK_EQ(decodeOtaManifest(
                    encoded_v1, sizeof(encoded_v1), decoded_v1),
                OtaStatus::Ok);
    VerifiedOtaManifestEvidence v1_evidence;
    RL_CHECK_EQ(makeVerifiedOtaManifestEvidence(
                    decoded_v1, base, v1_evidence), OtaStatus::Ok);
    OtaVerificationContext wrong_v1_board = base;
    wrong_v1_board.board_id.bytes[0] ^= 1U;
    VerifiedOtaManifestEvidence wrong_v1_evidence;
    RL_CHECK_EQ(makeVerifiedOtaManifestEvidence(
                    decoded_v1, wrong_v1_board, wrong_v1_evidence),
                OtaStatus::WrongBoard);
    encoded_v1[54] = 1;
    RL_CHECK_EQ(decodeOtaManifest(
                    encoded_v1, sizeof(encoded_v1), decoded_v1),
                OtaStatus::InvalidEncoding);
    OtaManifestV2 mismatched_role = manifest;
    mismatched_role.image_role = OtaImageRole::V5RescueMigrator;
    OtaV2VerificationContext rescue_context = context;
    rescue_context.allowed_image_role_mask |=
        otaImageRoleMask(OtaImageRole::V5RescueMigrator);
    VerifiedOtaManifestEvidence mismatched_role_evidence;
    RL_CHECK_EQ(makeVerifiedOtaManifestV2Evidence(
                    mismatched_role, rescue_context,
                    mismatched_role_evidence),
                OtaStatus::CapabilityMismatch);
    OtaV2VerificationContext zero_board_context = context;
    zero_board_context.base.board_id = {};
    VerifiedOtaManifestEvidence zero_board_evidence;
    RL_CHECK_EQ(makeVerifiedOtaManifestV2Evidence(
                    manifest, zero_board_context, zero_board_evidence),
                OtaStatus::WrongBoard);

    OtaTransactionContractInput input = {};
    input.kind = OtaTransactionKind::CompatibilityUpdate;
    memcpy(input.board_id, base.board_id.bytes, sizeof(input.board_id));
    input.verified_manifest = evidence;
    input.source = sourceContract();
    RL_CHECK_EQ(makeOtaImageContract(manifest, input.target),
                OtaTransactionContractStatus::Ok);
    input.source_minimum_secure_version = 3;
    input.persistent_state_generation = 7;
    input.persistent_state_installed_software_version = 10;
    fillBytes(input.persistent_state_digest,
              sizeof(input.persistent_state_digest), 0x51);
    fillBytes(input.target_persistent_state_digest,
              sizeof(input.target_persistent_state_digest), 0x61);
    VerifiedOtaTransaction verified_transaction;
    RL_CHECK_EQ(makeVerifiedSignedV2OtaTransaction(
                    manifest, input, verified_transaction),
                OtaTransactionContractStatus::Ok);
    MemoryJournal transaction_blobs;
    AtomicOtaJournalStore transaction_store;
    OtaJournalRecord transaction_record = {};
    RL_CHECK_EQ(transaction_store.load(
                    transaction_blobs, transaction_record),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(transaction_store.beginVerifiedTransaction(
                    transaction_blobs, transaction_record,
                    verified_transaction), OtaJournalStatus::Ok);
    const OtaJournalTransaction transaction = transaction_record.transaction;
    RL_CHECK_EQ(transaction.persistent_state_generation, 7U);
    RL_CHECK(memcmp(transaction.board_id, base.board_id.bytes, 16) == 0);

    // The exact same signed v2 artifact verifies on another provisioned board;
    // the locally derived transaction remains board-specific.
    OtaV2VerificationContext other_context = context;
    other_context.base.board_id = fixedValue<FixedBytes<16>>(0x91);
    VerifiedOtaManifestEvidence other_evidence;
    RL_CHECK_EQ(makeVerifiedOtaManifestV2Evidence(
                    manifest, other_context, other_evidence), OtaStatus::Ok);
    OtaTransactionContractInput other_input = input;
    memcpy(other_input.board_id, other_context.base.board_id.bytes,
           sizeof(other_input.board_id));
    other_input.verified_manifest = other_evidence;
    VerifiedOtaTransaction other_verified_transaction;
    RL_CHECK_EQ(makeVerifiedSignedV2OtaTransaction(
                    manifest, other_input, other_verified_transaction),
                OtaTransactionContractStatus::Ok);
    MemoryJournal other_transaction_blobs;
    AtomicOtaJournalStore other_transaction_store;
    OtaJournalRecord other_transaction_record = {};
    RL_CHECK_EQ(other_transaction_store.load(
                    other_transaction_blobs, other_transaction_record),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(other_transaction_store.beginVerifiedTransaction(
                    other_transaction_blobs, other_transaction_record,
                    other_verified_transaction), OtaJournalStatus::Ok);
    const OtaJournalTransaction other_transaction =
        other_transaction_record.transaction;
    RL_CHECK(memcmp(transaction.transaction_digest,
                    other_transaction.transaction_digest,
                    sizeof(transaction.transaction_digest)) != 0);

    OtaTransactionContractInput changed = input;
    changed.board_id[0] ^= 1U;
    VerifiedOtaTransaction rejected_transaction;
    RL_CHECK_EQ(makeVerifiedSignedV2OtaTransaction(
                    manifest, changed, rejected_transaction),
                OtaTransactionContractStatus::InvalidImage);
    RL_CHECK(!rejected_transaction.valid());
    changed = input;
    changed.persistent_state_generation = 0;
    RL_CHECK_EQ(makeVerifiedSignedV2OtaTransaction(
                    manifest, changed, rejected_transaction),
                OtaTransactionContractStatus::InvalidArgument);
    RL_CHECK(!rejected_transaction.valid());
    changed = input;
    changed.persistent_state_generation = UINT64_MAX;
    RL_CHECK_EQ(makeVerifiedSignedV2OtaTransaction(
                    manifest, changed, rejected_transaction),
                OtaTransactionContractStatus::InvalidArgument);
    RL_CHECK(!rejected_transaction.valid());

    PersistentState state = {};
    initializeEmptyState(state, 7);
    state.storage_generation = 7;
    state.provisioning.installed_software_version = 10;
    state.provisioning.minimum_secure_version = 3;
    uint8_t state_before[sizeof(PersistentState)] = {};
    memcpy(state_before, &state, sizeof(state));
    uint8_t tiny_workspace[1] = {0xa5};
    uint8_t target_root[32] = {};
    RL_CHECK_EQ(calculateTargetPersistentStateDigest(
                    state, 11, 4, tiny_workspace, sizeof(tiny_workspace),
                    target_root), OtaTransactionContractStatus::ResourceLimit);
    RL_CHECK_EQ(tiny_workspace[0], 0U);
    RL_CHECK(memcmp(state_before, &state, sizeof(state)) == 0);
    uint8_t root_workspace[kPersistentImageMaximumBytes] = {};
    memset(root_workspace, 0xa5, sizeof(root_workspace));
    RL_CHECK_EQ(calculateTargetPersistentStateDigest(
                    state, 10, 4, root_workspace, sizeof(root_workspace),
                    target_root), OtaTransactionContractStatus::InvalidArgument);
    uint8_t workspace_aggregate = 0;
    for (uint8_t byte : root_workspace) workspace_aggregate |= byte;
    RL_CHECK_EQ(workspace_aggregate, 0U);
    RL_CHECK(memcmp(state_before, &state, sizeof(state)) == 0);
    memset(root_workspace, 0x5a, sizeof(root_workspace));
    RL_CHECK_EQ(calculateTargetPersistentStateDigest(
                    state, 11, 4, root_workspace, sizeof(root_workspace),
                    target_root), OtaTransactionContractStatus::Ok);
    workspace_aggregate = 0;
    for (uint8_t byte : root_workspace) workspace_aggregate |= byte;
    RL_CHECK_EQ(workspace_aggregate, 0U);
    RL_CHECK(memcmp(state_before, &state, sizeof(state)) == 0);
    uint8_t root_aggregate = 0;
    for (uint8_t byte : target_root) root_aggregate |= byte;
    RL_CHECK(root_aggregate != 0);

    OtaImageDescriptor descriptor = {};
    descriptor.role = manifest.image_role;
    descriptor.reader_abi = manifest.reader_abi;
    descriptor.writer_schema = manifest.writer_schema;
    descriptor.readable_schema_mask = manifest.readable_schema_mask;
    descriptor.journal_abi = manifest.journal_abi;
    descriptor.authority_abi = manifest.authority_abi;
    descriptor.feature_mask = manifest.feature_mask;
    descriptor.software_version = manifest.software_version;
    descriptor.secure_version = manifest.secure_version;
    memcpy(descriptor.product_id, manifest.product_id.bytes,
           sizeof(descriptor.product_id));
    uint8_t descriptor_bytes[kOtaImageDescriptorBytes] = {};
    RL_CHECK_EQ(encodeOtaImageDescriptor(descriptor, descriptor_bytes),
                OtaImageDescriptorStatus::Ok);
    OtaImageDescriptor decoded = {};
    RL_CHECK_EQ(decodeOtaImageDescriptor(
                    descriptor_bytes, sizeof(descriptor_bytes), decoded),
                OtaImageDescriptorStatus::Ok);
    RL_CHECK(otaImageDescriptorMatchesManifest(decoded, manifest));
    RL_CHECK(otaImageRoleAllowsNormalRuntime(decoded.role));
    OtaImageDescriptor misbuilt = descriptor;
    ++misbuilt.reader_abi;
    RL_CHECK_EQ(encodeOtaImageDescriptor(misbuilt, descriptor_bytes),
                OtaImageDescriptorStatus::InvalidCapability);
    misbuilt = descriptor;
    misbuilt.readable_schema_mask |=
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    RL_CHECK_EQ(encodeOtaImageDescriptor(misbuilt, descriptor_bytes),
                OtaImageDescriptorStatus::InvalidCapability);
    OtaImageDescriptor rescue = descriptor;
    rescue.role = OtaImageRole::V5RescueMigrator;
    rescue.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    RL_CHECK_EQ(encodeOtaImageDescriptor(rescue, descriptor_bytes),
                OtaImageDescriptorStatus::Ok);
    RL_CHECK(!otaImageRoleAllowsNormalRuntime(rescue.role));
    OtaImageDescriptor v5 = descriptor;
    v5.role = OtaImageRole::V5Operational;
    v5.writer_schema = kOtaV5StateSchemaVersion;
    v5.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    RL_CHECK_EQ(encodeOtaImageDescriptor(v5, descriptor_bytes),
                OtaImageDescriptorStatus::Ok);
    RL_CHECK(otaImageRoleAllowsNormalRuntime(v5.role));
    RL_CHECK(!otaImageDescriptorsEqual(descriptor, rescue));
    RL_CHECK(otaImageDescriptorsEqual(descriptor, descriptor));
    RL_CHECK_EQ(encodeOtaImageDescriptor(descriptor, descriptor_bytes),
                OtaImageDescriptorStatus::Ok);
    descriptor_bytes[63] = 1;
    RL_CHECK_EQ(decodeOtaImageDescriptor(
                    descriptor_bytes, sizeof(descriptor_bytes), decoded),
                OtaImageDescriptorStatus::InvalidEncoding);

    manifest.signature[0] ^= 1U;
    VerifiedOtaManifestEvidence rejected;
    RL_CHECK_EQ(makeVerifiedOtaManifestV2Evidence(
                    manifest, context, rejected), OtaStatus::SignatureInvalid);
    CryptoProvider::secureZero(private_key, sizeof(private_key));
    return true;
}

bool testOtaCoordinatorCutPoints() {
    MemoryJournal blobs;
    AtomicOtaJournalStore journal_store;
    OtaJournalRecord journal = {};
    RL_CHECK_EQ(journal_store.load(blobs, journal), OtaJournalStatus::Ok);
    const OtaJournalTransaction transaction = sampleTransaction();
    VerifiedOtaTransaction verified_transaction;
    VerifiedOtaTransaction::sealForTesting(
        verified_transaction, transaction);
    RL_CHECK_EQ(journal_store.beginVerifiedTransaction(
                    blobs, journal, verified_transaction),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(journal.phase, OtaJournalPhase::ImageVerified);

    const uint64_t nonce = UINT64_C(0x1122334455667788);
    OtaBootCoordinator coordinator;
    RL_CHECK(coordinator.beginBootSession(nonce));
    FakePlatform platform;
    OtaBootObservation observation = sourceObservation(
        journal, OtaPlatformImageState::Invalid, nonce);
    coordinator.populateVolatileEvidence(observation);
    OtaCoordinatorResult result = coordinator.step(
        1, observation, journal_store, blobs, journal, platform);
    RL_CHECK_EQ(result.status, OtaCoordinatorStatus::Ok);
    RL_CHECK_EQ(result.mutation, OtaMutationKind::PersistBootSelected);
    RL_CHECK_EQ(journal.phase, OtaJournalPhase::BootSelected);
    RL_CHECK_EQ(coordinator.selectionLease().status,
                OtaSelectionLeaseStatus::ArmedForCurrentBoot);
    RL_CHECK_EQ(platform.select_count, 0U);

    observation = sourceObservation(
        journal, OtaPlatformImageState::Invalid, nonce);
    coordinator.populateVolatileEvidence(observation);
    result = coordinator.step(
        2, observation, journal_store, blobs, journal, platform);
    RL_CHECK_EQ(result.mutation, OtaMutationKind::SelectTargetBoot);
    RL_CHECK_EQ(platform.select_count, 1U);
    result = coordinator.step(
        2, observation, journal_store, blobs, journal, platform);
    RL_CHECK_EQ(result.status,
                OtaCoordinatorStatus::AwaitingFreshObservation);
    RL_CHECK_EQ(platform.select_count, 1U);

    // Power loss revokes the volatile lease. A terminal target is abandoned,
    // never re-armed or re-selected on the next boot.
    AtomicOtaJournalStore rebooted_store;
    OtaJournalRecord rebooted_journal = {};
    RL_CHECK_EQ(rebooted_store.load(blobs, rebooted_journal),
                OtaJournalStatus::Ok);
    OtaBootCoordinator rebooted;
    const uint64_t next_nonce = nonce + 1U;
    RL_CHECK(rebooted.beginBootSession(next_nonce));
    OtaBootObservation rebooted_observation = sourceObservation(
        rebooted_journal, OtaPlatformImageState::Invalid, next_nonce);
    rebooted.populateVolatileEvidence(rebooted_observation);
    result = rebooted.step(
        1, rebooted_observation, rebooted_store, blobs,
        rebooted_journal, platform);
    RL_CHECK_EQ(result.mutation,
                OtaMutationKind::ResetAfterObservedRollback);
    RL_CHECK_EQ(rebooted_journal.phase, OtaJournalPhase::None);
    RL_CHECK_EQ(platform.select_count, 1U);

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    // A raw capability struct is insufficient: lease acquisition requires an
    // opaque full-flash/embedded-descriptor evidence object and exact board
    // binding to the protected observation.
    MemoryJournal idle_blobs;
    AtomicOtaJournalStore idle_store;
    OtaJournalRecord idle_journal = {};
    RL_CHECK_EQ(idle_store.load(idle_blobs, idle_journal),
                OtaJournalStatus::Ok);
    const OtaImageContract source_contract = sourceContract();
    OtaBootObservation idle = {};
    idle.status = OtaObservationStatus::Complete;
    idle.journal_quality = OtaJournalQuality::Clean;
    idle.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    idle.hardware_secure_floor = source_contract.secure_version;
    idle.current_boot_session_nonce = nonce;
    canonicalOtaPartitionIdentity(OtaImageSlot::Ota0, idle.canonical_ota0);
    canonicalOtaPartitionIdentity(OtaImageSlot::Ota1, idle.canonical_ota1);
    idle.running_partition = source_contract.partition;
    idle.boot_partition = source_contract.partition;
    idle.running_state = OtaPlatformImageState::Valid;
    idle.running_image.evidence_status = OtaImageEvidenceStatus::Verified;
    idle.running_image.partition = source_contract.partition;
    idle.running_image.image_size = source_contract.image_size;
    idle.running_image.software_version = source_contract.software_version;
    idle.running_image.secure_version = source_contract.secure_version;
    idle.running_image.state = OtaPlatformImageState::Valid;
    memcpy(idle.running_image.capability.product_id,
           source_contract.product_id,
           sizeof(idle.running_image.capability.product_id));
    idle.running_image.capability.role = source_contract.role;
    idle.running_image.capability.reader_abi = source_contract.reader_abi;
    idle.running_image.capability.writer_schema =
        source_contract.writer_schema;
    idle.running_image.capability.readable_schema_mask =
        source_contract.readable_schema_mask;
    idle.running_image.capability.journal_abi = source_contract.journal_abi;
    idle.running_image.capability.authority_abi =
        source_contract.authority_abi;
    idle.running_image.capability.feature_mask = source_contract.feature_mask;
    idle.running_image.capability.verified_image_length =
        source_contract.verified_image_length;
    memcpy(idle.running_image.image_digest, source_contract.image_digest,
           sizeof(idle.running_image.image_digest));
    idle.source.evidence_status = OtaImageEvidenceStatus::Unavailable;
    idle.target.evidence_status = OtaImageEvidenceStatus::Unavailable;
    idle.protected_state.status = OtaProtectedStateStatus::Loaded;
    idle.protected_state.board_identity_provisioned = true;
    memcpy(idle.protected_state.board_id, transaction.board_id,
           sizeof(idle.protected_state.board_id));
    idle.protected_state.active_generation =
        transaction.persistent_state_generation;
    memcpy(idle.protected_state.active_digest,
           transaction.persistent_state_digest,
           sizeof(idle.protected_state.active_digest));
    idle.protected_state.installed_software_version =
        source_contract.software_version;
    idle.protected_state.minimum_secure_version =
        source_contract.secure_version;
    idle.local_health = OtaLocalHealth::Passed;

    OtaMaintenanceLeaseManager manager;
    VerifiedOtaSourceImageEvidence unverified;
    RL_CHECK(!manager.acquire(transaction.board_id, unverified,
                              idle_journal, idle));
    VerifiedOtaSourceImageEvidence sealed =
        VerifiedOtaSourceImageEvidence::sealForTesting(
            transaction.board_id, source_contract);
    uint8_t wrong_board[16] = {};
    memcpy(wrong_board, transaction.board_id, sizeof(wrong_board));
    wrong_board[0] ^= 1U;
    RL_CHECK(!manager.acquire(wrong_board, sealed, idle_journal, idle));
    OtaBootObservation wrong_floor = idle;
    ++wrong_floor.hardware_secure_floor;
    RL_CHECK(!manager.acquire(transaction.board_id, sealed,
                              idle_journal, wrong_floor));
    RL_CHECK(manager.acquire(transaction.board_id, sealed,
                             idle_journal, idle));
    RL_CHECK(manager.validate(idle_journal, idle));
    OtaBootObservation drift = idle;
    drift.current_boot_session_nonce ^= 1U;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    drift.protected_state.board_id[0] ^= 1U;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    ++drift.running_image.image_size;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    ++drift.running_image.software_version;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    ++drift.running_image.secure_version;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    drift.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::ReadFailure;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    ++drift.hardware_secure_floor;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    drift.running_image.image_digest[0] ^= 1U;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    drift.running_partition.slot = OtaImageSlot::Ota1;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    ++drift.protected_state.active_generation;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    drift.protected_state.active_digest[0] ^= 1U;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    drift.protected_state.installed_software_version++;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    drift.protected_state.minimum_secure_version++;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    drift.local_health = OtaLocalHealth::Failed;
    RL_CHECK(!manager.validate(idle_journal, drift));
    drift = idle;
    drift.journal_quality = OtaJournalQuality::RecoveredCorruptPeer;
    RL_CHECK(!manager.validate(idle_journal, drift));
    OtaJournalRecord journal_drift = idle_journal;
    ++journal_drift.generation;
    RL_CHECK(!manager.validate(journal_drift, idle));
    journal_drift = idle_journal;
    journal_drift.phase = OtaJournalPhase::ImageVerified;
    RL_CHECK(!manager.validate(journal_drift, idle));
    manager.release();
    RL_CHECK(!manager.lease().active);
    RL_CHECK(!manager.validate(idle_journal, idle));

    OtaImageContract forged_contract = source_contract;
    forged_contract.role = OtaImageRole::V5RescueMigrator;
    forged_contract.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    VerifiedOtaSourceImageEvidence forged =
        VerifiedOtaSourceImageEvidence::sealForTesting(
            transaction.board_id, forged_contract);
    RL_CHECK(!manager.acquire(transaction.board_id, forged,
                              idle_journal, idle));
#endif
    return true;
}

bool testMigrationLifecycleLatch() {
    static_assert(!std::is_copy_constructible<AtomicOtaJournalStore>::value,
                  "loaded journal issuers must not alias by copy");
    static_assert(!std::is_move_constructible<AtomicOtaJournalStore>::value,
                  "loaded journal issuers must not alias by move");
    static_assert(!std::is_copy_constructible<
                      AtomicLegacyOtaBridgeStageStore>::value,
                  "loaded legacy-stage stores must not alias by copy");
    static_assert(!std::is_move_constructible<
                      AtomicLegacyOtaBridgeStageStore>::value,
                  "loaded legacy-stage stores must not alias by move");
    static_assert(!std::is_copy_constructible<
                      AtomicMigrationLifecycleLatch>::value,
                  "lifecycle issuer state must not alias by copy");
    static_assert(!std::is_move_constructible<
                      AtomicMigrationLifecycleLatch>::value,
                  "lifecycle issuer state must not alias by move");
    static_assert(!std::is_copy_constructible<
                      AtomicMigrationOperationalIntentStore>::value,
                  "operational-intent issuer state must not alias by copy");
    static_assert(!std::is_move_constructible<
                      AtomicMigrationOperationalIntentStore>::value,
                  "operational-intent issuer state must not alias by move");
    uint8_t board_id[16] = {};
    PersistentState bridge_state = {};
    OtaJournalRecord bridge_journal = {};
    OtaBootObservation bridge_observation = {};
    uint8_t workspace[kPersistentImageMaximumBytes] = {};
    RL_CHECK(makeLegacyBridgeFixture(
        bridge_state, bridge_journal, bridge_observation,
        workspace, sizeof(workspace)));
    memcpy(board_id, bridge_state.provisioning.board_id.bytes,
           sizeof(board_id));
    VerifiedLegacyOtaBridgeEvidence bridge_evidence;
    RL_CHECK_EQ(prepareLegacyOtaBridgeEvidence(
                    bridge_state, bridge_journal, bridge_observation,
                    workspace, sizeof(workspace), bridge_evidence),
                LegacyOtaBridgePrepareStatus::Ok);
    const LegacyOtaBridgeIdentity &bridge_identity =
        bridge_evidence.identity();
    MigrationLifecycleRootIdentity forbidden_root = {};
    RL_CHECK(makeRollbackAuthorityRoot(bridge_identity, forbidden_root));
    forbidden_root.authority.phase = MigrationPhase::CutoverArmed;

    MemoryLifecycle storage;
    AtomicMigrationLifecycleLatch latch;
    RL_CHECK_EQ(latch.load(storage, board_id),
                MigrationLifecycleStatus::Empty);
    RL_CHECK(!latch.legacyPermanentlyForbidden());

    storage.fail_write_slot = 1;
    RL_CHECK_EQ(latch.permanentlyForbidForTesting(
                    storage, forbidden_root),
                MigrationLifecycleStatus::ReadbackFailure);
    RL_CHECK(latch.quarantined());
    RL_CHECK(storage.present[0]);

    // One exact Forbidden record dominates an absent peer. Forward service
    // remains blocked until the replica is repaired and read back.
    AtomicMigrationLifecycleLatch recovered;
    RL_CHECK_EQ(recovered.load(storage, board_id),
                MigrationLifecycleStatus::ForbiddenRepairRequired);
    RL_CHECK(recovered.legacyPermanentlyForbidden());
    RL_CHECK(recovered.degraded());
    storage.fail_write_slot = -1;
    RL_CHECK_EQ(recovered.repairRedundancy(storage),
                MigrationLifecycleStatus::Ok);
    RL_CHECK(!recovered.degraded());

    // Every byte-level power cut is either reconstructed from a freshly
    // sealed authority root (no complete record) or repaired from the exact
    // Forbidden peer. No corrupt/absent state is interpreted as Allowed.
    for (int slot = 0; slot < 2; ++slot) {
        for (size_t cut = 0; cut <= kMigrationLifecycleRecordBytes; ++cut) {
            MemoryLifecycle cut_storage;
            AtomicMigrationLifecycleLatch writer;
            RL_CHECK_EQ(writer.load(cut_storage, board_id),
                        MigrationLifecycleStatus::Empty);
            cut_storage.cut_write_slot = slot;
            cut_storage.cut_write_length = cut;
            RL_CHECK_EQ(writer.permanentlyForbidForTesting(
                            cut_storage, forbidden_root),
                        MigrationLifecycleStatus::ReadbackFailure);
            AtomicMigrationLifecycleLatch rebooted;
            MigrationLifecycleStatus loaded = rebooted.load(
                cut_storage, board_id);
            cut_storage.cut_write_slot = -1;
            if (loaded == MigrationLifecycleStatus::Empty ||
                loaded == MigrationLifecycleStatus::PristineRepairRequired) {
                RL_CHECK(!rebooted.legacyPermanentlyForbidden());
                RL_CHECK_EQ(rebooted.permanentlyForbidForTesting(
                                cut_storage, forbidden_root),
                            MigrationLifecycleStatus::Ok);
            } else if (loaded ==
                           MigrationLifecycleStatus::ForbiddenRepairRequired) {
                RL_CHECK(rebooted.legacyPermanentlyForbidden());
                RL_CHECK_EQ(rebooted.repairRedundancy(cut_storage),
                            MigrationLifecycleStatus::Ok);
            } else {
                RL_CHECK_EQ(loaded, MigrationLifecycleStatus::Ok);
                RL_CHECK(rebooted.legacyPermanentlyForbidden());
            }
            AtomicMigrationLifecycleLatch exact;
            RL_CHECK_EQ(exact.load(cut_storage, board_id),
                        MigrationLifecycleStatus::Ok);
            RL_CHECK(exact.legacyPermanentlyForbidden());
        }
    }

    for (int slot = 0; slot < 2; ++slot) {
        MemoryLifecycle uncertain;
        AtomicMigrationLifecycleLatch writer;
        RL_CHECK_EQ(writer.load(uncertain, board_id),
                    MigrationLifecycleStatus::Empty);
        uncertain.commit_then_error_slot = slot;
        RL_CHECK_EQ(writer.permanentlyForbidForTesting(
                        uncertain, forbidden_root),
                    MigrationLifecycleStatus::ReadbackFailure);
        AtomicMigrationLifecycleLatch rebooted;
        const MigrationLifecycleStatus loaded = rebooted.load(
            uncertain, board_id);
        RL_CHECK_EQ(loaded, slot == 0
            ? MigrationLifecycleStatus::ForbiddenRepairRequired
            : MigrationLifecycleStatus::Ok);
        RL_CHECK(rebooted.legacyPermanentlyForbidden());
    }

    uint8_t wrong_board[16] = {};
    fillBytes(wrong_board, sizeof(wrong_board), 0x72);
    AtomicMigrationLifecycleLatch wrong_identity;
    RL_CHECK_EQ(wrong_identity.load(storage, wrong_board),
                MigrationLifecycleStatus::DivergentSlots);
    RL_CHECK(wrong_identity.quarantined());

    MemoryLifecycle divergent;
    AtomicMigrationLifecycleLatch board_a_writer;
    RL_CHECK_EQ(board_a_writer.load(divergent, board_id),
                MigrationLifecycleStatus::Empty);
    RL_CHECK_EQ(board_a_writer.permanentlyForbidForTesting(
                    divergent, forbidden_root), MigrationLifecycleStatus::Ok);
    MemoryLifecycle board_b_storage;
    MigrationLifecycleRootIdentity board_b_root = forbidden_root;
    memcpy(board_b_root.authority.board_id, wrong_board,
           sizeof(board_b_root.authority.board_id));
    AtomicMigrationLifecycleLatch board_b_writer;
    RL_CHECK_EQ(board_b_writer.load(board_b_storage, wrong_board),
                MigrationLifecycleStatus::Empty);
    RL_CHECK_EQ(board_b_writer.permanentlyForbidForTesting(
                    board_b_storage, board_b_root),
                MigrationLifecycleStatus::Ok);
    memcpy(divergent.images[1], board_b_storage.images[0],
           kMigrationLifecycleRecordBytes);
    AtomicMigrationLifecycleLatch divergent_roots;
    RL_CHECK_EQ(divergent_roots.load(divergent, board_id),
                MigrationLifecycleStatus::DivergentSlots);
    RL_CHECK(divergent_roots.quarantined());

    storage.images[0][8] ^= 1U;
    AtomicMigrationLifecycleLatch one_corrupt_peer;
    RL_CHECK_EQ(one_corrupt_peer.load(storage, board_id),
                MigrationLifecycleStatus::ForbiddenRepairRequired);
    RL_CHECK(one_corrupt_peer.legacyPermanentlyForbidden());
    storage.images[1][8] ^= 1U;
    AtomicMigrationLifecycleLatch both_corrupt;
    RL_CHECK_EQ(both_corrupt.load(storage, board_id),
                MigrationLifecycleStatus::InvalidEncoding);
    RL_CHECK(both_corrupt.quarantined());
    CryptoProvider::secureZero(
        &forbidden_root, sizeof(forbidden_root));
    CryptoProvider::secureZero(workspace, sizeof(workspace));
    return true;
}

bool testOtaCoordinatorObservationBound() {
    // A legacy-forbidden v5 root is an observation source only.  The role-2
    // compatibility image must neither recreate/update v4 state nor invoke the
    // one-time legacy bridge after the opaque root proof is consumed.
    RL_CHECK(v5MaintenanceProtectedRootAccessAllowed(
        V5MaintenanceProtectedRootAccess::Observe));
    RL_CHECK(!v5MaintenanceProtectedRootAccessAllowed(
        V5MaintenanceProtectedRootAccess::ApplyTargetPersistentState));
    RL_CHECK(!v5MaintenanceProtectedRootAccessAllowed(
        V5MaintenanceProtectedRootAccess::
            LegacyCompatibilityBridgeMutation));

    MemoryJournal blobs;
    AtomicOtaJournalStore journal_store;
    OtaJournalRecord journal = {};
    RL_CHECK_EQ(journal_store.load(blobs, journal), OtaJournalStatus::Ok);
    const OtaJournalTransaction transaction = sampleTransaction();
    VerifiedOtaTransaction verified_transaction;
    VerifiedOtaTransaction::sealForTesting(
        verified_transaction, transaction);
    RL_CHECK_EQ(journal_store.beginVerifiedTransaction(
                    blobs, journal, verified_transaction),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(journal_store.advance(
                    blobs, journal, OtaJournalPhase::ImageVerified,
                    OtaJournalPhase::BootSelected), OtaJournalStatus::Ok);

    const uint64_t nonce = UINT64_C(0xaabbccddeeff0011);
    OtaBootCoordinator coordinator;
    RL_CHECK(coordinator.beginBootSession(nonce));
    FakePlatform platform;
    size_t observation_count = 0;
    OtaBootObservation observation = targetObservation(
        journal, OtaPlatformImageState::PendingVerify, nonce, false);
    coordinator.populateVolatileEvidence(observation);
    OtaCoordinatorResult result = coordinator.step(
        ++observation_count, observation, journal_store, blobs,
        journal, platform);
    RL_CHECK_EQ(result.mutation, OtaMutationKind::PersistRunningPending);

    observation = targetObservation(
        journal, OtaPlatformImageState::PendingVerify, nonce, false);
    coordinator.populateVolatileEvidence(observation);
    result = coordinator.step(
        ++observation_count, observation, journal_store, blobs,
        journal, platform);
    RL_CHECK_EQ(result.mutation, OtaMutationKind::PersistHealthPassed);

    observation = targetObservation(
        journal, OtaPlatformImageState::PendingVerify, nonce, false);
    coordinator.populateVolatileEvidence(observation);
    result = coordinator.step(
        ++observation_count, observation, journal_store, blobs,
        journal, platform);
    RL_CHECK_EQ(result.mutation, OtaMutationKind::MarkRunningValid);

    observation = targetObservation(
        journal, OtaPlatformImageState::Valid, nonce, false);
    coordinator.populateVolatileEvidence(observation);
    result = coordinator.step(
        ++observation_count, observation, journal_store, blobs,
        journal, platform);
    RL_CHECK_EQ(result.mutation,
                OtaMutationKind::ApplyTargetPersistentState);

    observation = targetObservation(
        journal, OtaPlatformImageState::Valid, nonce, true);
    coordinator.populateVolatileEvidence(observation);
    result = coordinator.step(
        ++observation_count, observation, journal_store, blobs,
        journal, platform);
    RL_CHECK_EQ(result.mutation, OtaMutationKind::PersistConfirmed);

    observation = targetObservation(
        journal, OtaPlatformImageState::Valid, nonce, true);
    coordinator.populateVolatileEvidence(observation);
    result = coordinator.step(
        ++observation_count, observation, journal_store, blobs,
        journal, platform);
    RL_CHECK_EQ(result.decision.action,
                OtaReconcileAction::ContinueNormalBoot);
    RL_CHECK_EQ(result.mutation, OtaMutationKind::None);
    RL_CHECK(observation_count <= kOtaBootMaximumFreshObservations);
    RL_CHECK_EQ(platform.valid_count, 1U);
    RL_CHECK_EQ(platform.apply_count, 1U);
    return true;
}

bool testOtaCoordinatorFailureMatrix() {
    const uint64_t nonce = UINT64_C(0x9182736455463728);

    // Every journal mutation reports failure without continuing to a platform
    // mutation or silently advancing the in-memory phase.
    {
        MemoryJournal blobs;
        AtomicOtaJournalStore store;
        OtaJournalRecord journal = {};
        RL_CHECK(seedJournalPhase(
            blobs, store, journal, OtaJournalPhase::ImageVerified));
        OtaBootCoordinator coordinator;
        RL_CHECK(coordinator.beginBootSession(nonce));
        FakePlatform platform;
        OtaBootObservation observation = sourceObservation(
            journal, OtaPlatformImageState::Invalid, nonce);
        coordinator.populateVolatileEvidence(observation);
        blobs.next_write_status = OtaJournalStorageStatus::IoFailure;
        const OtaCoordinatorResult result = coordinator.step(
            1, observation, store, blobs, journal, platform);
        RL_CHECK_EQ(result.status, OtaCoordinatorStatus::JournalFailure);
        RL_CHECK_EQ(result.mutation, OtaMutationKind::PersistBootSelected);
        RL_CHECK(!result.mutation_succeeded);
        RL_CHECK_EQ(journal.phase, OtaJournalPhase::ImageVerified);
        RL_CHECK(coordinator.quarantined());
    }

    // Platform setBoot and reboot failures are surfaced, and a stale or forged
    // volatile lease can never be replayed.
    {
        MemoryJournal blobs;
        AtomicOtaJournalStore store;
        OtaJournalRecord journal = {};
        RL_CHECK(seedJournalPhase(
            blobs, store, journal, OtaJournalPhase::ImageVerified));
        OtaBootCoordinator coordinator;
        RL_CHECK(coordinator.beginBootSession(nonce));
        FakePlatform platform;
        OtaBootObservation observation = sourceObservation(
            journal, OtaPlatformImageState::Invalid, nonce);
        coordinator.populateVolatileEvidence(observation);
        RL_CHECK_EQ(coordinator.step(
                        1, observation, store, blobs, journal, platform).mutation,
                    OtaMutationKind::PersistBootSelected);
        observation = sourceObservation(
            journal, OtaPlatformImageState::Invalid, nonce);
        coordinator.populateVolatileEvidence(observation);
        observation.selection_lease.transaction_digest[0] ^= 1U;
        RL_CHECK_EQ(coordinator.step(
                        2, observation, store, blobs, journal, platform).status,
                    OtaCoordinatorStatus::InvalidLeaseEvidence);
        RL_CHECK(coordinator.quarantined());
    }
    {
        MemoryJournal blobs;
        AtomicOtaJournalStore store;
        OtaJournalRecord journal = {};
        RL_CHECK(seedJournalPhase(
            blobs, store, journal, OtaJournalPhase::ImageVerified));
        OtaBootCoordinator coordinator;
        RL_CHECK(coordinator.beginBootSession(nonce));
        FakePlatform platform;
        OtaBootObservation observation = sourceObservation(
            journal, OtaPlatformImageState::Invalid, nonce);
        coordinator.populateVolatileEvidence(observation);
        RL_CHECK_EQ(coordinator.step(
                        1, observation, store, blobs, journal, platform).mutation,
                    OtaMutationKind::PersistBootSelected);
        observation = sourceObservation(
            journal, OtaPlatformImageState::Invalid, nonce);
        coordinator.populateVolatileEvidence(observation);
        platform.succeed = false;
        OtaCoordinatorResult result = coordinator.step(
            2, observation, store, blobs, journal, platform);
        RL_CHECK_EQ(result.status, OtaCoordinatorStatus::PlatformFailure);
        RL_CHECK_EQ(result.mutation, OtaMutationKind::SelectTargetBoot);
        RL_CHECK_EQ(platform.select_count, 1U);
    }
    {
        MemoryJournal blobs;
        AtomicOtaJournalStore store;
        OtaJournalRecord journal = {};
        RL_CHECK(seedJournalPhase(
            blobs, store, journal, OtaJournalPhase::ImageVerified));
        OtaBootCoordinator coordinator;
        RL_CHECK(coordinator.beginBootSession(nonce));
        FakePlatform platform;
        size_t sequence = 0;
        OtaBootObservation observation = sourceObservation(
            journal, OtaPlatformImageState::Valid, nonce);
        coordinator.populateVolatileEvidence(observation);
        RL_CHECK_EQ(coordinator.step(
                        ++sequence, observation, store, blobs, journal,
                        platform).mutation,
                    OtaMutationKind::PersistBootSelected);
        observation = sourceObservation(
            journal, OtaPlatformImageState::Valid, nonce);
        coordinator.populateVolatileEvidence(observation);
        RL_CHECK_EQ(coordinator.step(
                        ++sequence, observation, store, blobs, journal,
                        platform).mutation,
                    OtaMutationKind::SelectTargetBoot);
        observation = sourceObservation(
            journal, OtaPlatformImageState::New, nonce);
        observation.boot_partition = journal.transaction.target_partition;
        coordinator.populateVolatileEvidence(observation);
        platform.succeed = false;
        const OtaCoordinatorResult result = coordinator.step(
            ++sequence, observation, store, blobs, journal, platform);
        RL_CHECK_EQ(result.status, OtaCoordinatorStatus::PlatformFailure);
        RL_CHECK_EQ(result.mutation, OtaMutationKind::Restart);
        RL_CHECK_EQ(platform.restart_count, 1U);
        RL_CHECK(sequence <= kOtaBootMaximumFreshObservations);
    }

    struct JournalMutationCase {
        OtaJournalPhase phase;
        OtaPlatformImageState target_state;
        bool finalized_root;
        OtaMutationKind expected;
    };
    const JournalMutationCase journal_cases[] = {
        {OtaJournalPhase::BootSelected,
         OtaPlatformImageState::PendingVerify, false,
         OtaMutationKind::PersistRunningPending},
        {OtaJournalPhase::RunningPending,
         OtaPlatformImageState::PendingVerify, false,
         OtaMutationKind::PersistHealthPassed},
        {OtaJournalPhase::HealthPassed,
         OtaPlatformImageState::Valid, true,
         OtaMutationKind::PersistConfirmed},
    };
    for (const JournalMutationCase &candidate : journal_cases) {
        MemoryJournal blobs;
        AtomicOtaJournalStore store;
        OtaJournalRecord journal = {};
        RL_CHECK(seedJournalPhase(blobs, store, journal, candidate.phase));
        OtaBootCoordinator coordinator;
        RL_CHECK(coordinator.beginBootSession(nonce));
        FakePlatform platform;
        OtaBootObservation observation = targetObservation(
            journal, candidate.target_state, nonce, candidate.finalized_root);
        coordinator.populateVolatileEvidence(observation);
        blobs.next_write_status = OtaJournalStorageStatus::IoFailure;
        const OtaCoordinatorResult result = coordinator.step(
            1, observation, store, blobs, journal, platform);
        RL_CHECK_EQ(result.status, OtaCoordinatorStatus::JournalFailure);
        RL_CHECK_EQ(result.mutation, candidate.expected);
        RL_CHECK(!result.mutation_succeeded);
    }

    {
        MemoryJournal blobs;
        AtomicOtaJournalStore store;
        OtaJournalRecord journal = {};
        RL_CHECK(seedJournalPhase(
            blobs, store, journal, OtaJournalPhase::BootSelected));
        OtaBootCoordinator coordinator;
        RL_CHECK(coordinator.beginBootSession(nonce));
        FakePlatform platform;
        OtaBootObservation observation = sourceObservation(
            journal, OtaPlatformImageState::Aborted, nonce);
        coordinator.populateVolatileEvidence(observation);
        blobs.next_write_status = OtaJournalStorageStatus::IoFailure;
        const OtaCoordinatorResult result = coordinator.step(
            1, observation, store, blobs, journal, platform);
        RL_CHECK_EQ(result.status, OtaCoordinatorStatus::JournalFailure);
        RL_CHECK_EQ(result.mutation,
                    OtaMutationKind::ResetAfterObservedRollback);
        RL_CHECK(!result.mutation_succeeded);
    }

    struct PlatformMutationCase {
        OtaPlatformImageState target_state;
        bool finalized_root;
        OtaMutationKind expected;
    };
    const PlatformMutationCase platform_cases[] = {
        {OtaPlatformImageState::PendingVerify, false,
         OtaMutationKind::MarkRunningValid},
        {OtaPlatformImageState::Valid, false,
         OtaMutationKind::ApplyTargetPersistentState},
    };
    for (const PlatformMutationCase &candidate : platform_cases) {
        MemoryJournal blobs;
        AtomicOtaJournalStore store;
        OtaJournalRecord journal = {};
        RL_CHECK(seedJournalPhase(
            blobs, store, journal, OtaJournalPhase::HealthPassed));
        OtaBootCoordinator coordinator;
        RL_CHECK(coordinator.beginBootSession(nonce));
        FakePlatform platform;
        platform.succeed = false;
        OtaBootObservation observation = targetObservation(
            journal, candidate.target_state, nonce, candidate.finalized_root);
        coordinator.populateVolatileEvidence(observation);
        const OtaCoordinatorResult result = coordinator.step(
            1, observation, store, blobs, journal, platform);
        RL_CHECK_EQ(result.status, OtaCoordinatorStatus::PlatformFailure);
        RL_CHECK_EQ(result.mutation, candidate.expected);
        RL_CHECK(!result.mutation_succeeded);
    }

    // Local-health failure invokes only the narrowly authorized rollback op.
    {
        MemoryJournal blobs;
        AtomicOtaJournalStore store;
        OtaJournalRecord journal = {};
        RL_CHECK(seedJournalPhase(
            blobs, store, journal, OtaJournalPhase::RunningPending));
        OtaBootCoordinator coordinator;
        RL_CHECK(coordinator.beginBootSession(nonce));
        FakePlatform platform;
        platform.succeed = false;
        OtaBootObservation observation = targetObservation(
            journal, OtaPlatformImageState::PendingVerify, nonce, false);
        observation.local_health = OtaLocalHealth::Failed;
        coordinator.populateVolatileEvidence(observation);
        const OtaCoordinatorResult result = coordinator.step(
            1, observation, store, blobs, journal, platform);
        RL_CHECK_EQ(result.status, OtaCoordinatorStatus::PlatformFailure);
        RL_CHECK_EQ(result.mutation, OtaMutationKind::RollbackAndReboot);
        RL_CHECK_EQ(platform.rollback_count, 1U);
    }

    // Safety-first exception to the ordinary repair-before-forward-progress
    // rule: a bad image already running in PENDING_VERIFY is rolled back
    // immediately even when the peer journal copy is CRC-torn.  Repairing NVS
    // first would unnecessarily extend execution of the failed image.  This
    // iteration performs no journal write; the next boot's exact observed-
    // rollback proof owns the atomic terminal reset/peer repair.
    {
        MemoryJournal blobs;
        AtomicOtaJournalStore initial_store;
        OtaJournalRecord initial = {};
        RL_CHECK(seedJournalPhase(
            blobs, initial_store, initial, OtaJournalPhase::RunningPending));
        const size_t peer =
            static_cast<size_t>(initial_store.activeSlot()) ^ 1U;
        RL_CHECK(blobs.present[peer]);
        blobs.images[peer][kOtaJournalEncodedBytes - 1U] ^= 1U;
        AtomicOtaJournalStore recovered_store;
        OtaJournalRecord journal = {};
        RL_CHECK_EQ(recovered_store.load(blobs, journal),
                    OtaJournalStatus::Ok);
        RL_CHECK(recovered_store.recoveredFromCorruptPeer());
        const size_t writes_before = blobs.write_count;
        OtaBootCoordinator coordinator;
        RL_CHECK(coordinator.beginBootSession(nonce));
        FakePlatform platform;
        OtaBootObservation observation = targetObservation(
            journal, OtaPlatformImageState::PendingVerify, nonce, false);
        observation.journal_quality =
            OtaJournalQuality::RecoveredCorruptPeer;
        observation.local_health = OtaLocalHealth::Failed;
        coordinator.populateVolatileEvidence(observation);
        const OtaCoordinatorResult result = coordinator.step(
            1, observation, recovered_store, blobs, journal, platform);
        RL_CHECK_EQ(result.status, OtaCoordinatorStatus::Ok);
        RL_CHECK_EQ(result.mutation, OtaMutationKind::RollbackAndReboot);
        RL_CHECK(result.mutation_succeeded);
        RL_CHECK_EQ(platform.rollback_count, 1U);
        RL_CHECK_EQ(blobs.write_count, writes_before);
    }

    // The following-boot ResetAfterObservedRollback is itself safe with the
    // same corrupt peer.  At every possible write prefix the selected good
    // record (and therefore its exact transaction authority) remains intact;
    // only an exact full NONE readback is accepted as success.  A later fresh
    // observation then converges to an idle journal without another mutation.
    {
        MemoryJournal baseline;
        AtomicOtaJournalStore seeded_store;
        OtaJournalRecord seeded = {};
        RL_CHECK(seedJournalPhase(
            baseline, seeded_store, seeded, OtaJournalPhase::BootSelected));
        const size_t good_slot =
            static_cast<size_t>(seeded_store.activeSlot());
        const size_t corrupt_slot = good_slot ^ 1U;
        baseline.images[corrupt_slot][kOtaJournalEncodedBytes - 1U] ^= 1U;
        uint8_t selected_good[kOtaJournalEncodedBytes] = {};
        memcpy(selected_good, baseline.images[good_slot],
               sizeof(selected_good));
        const OtaJournalTransaction expected_transaction = seeded.transaction;

        for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
            MemoryJournal cut_blobs = baseline;
            cut_blobs.cut_write_slot = static_cast<int>(corrupt_slot);
            cut_blobs.cut_write_length = cut;
            AtomicOtaJournalStore recovered_store;
            OtaJournalRecord journal = {};
            RL_CHECK_EQ(recovered_store.load(cut_blobs, journal),
                        OtaJournalStatus::Ok);
            RL_CHECK(recovered_store.recoveredFromCorruptPeer());
            RL_CHECK_EQ(journal.phase, OtaJournalPhase::BootSelected);
            RL_CHECK_EQ(memcmp(&journal.transaction, &expected_transaction,
                               sizeof(expected_transaction)), 0);

            const uint64_t cut_nonce = nonce + 100U + cut;
            OtaBootCoordinator coordinator;
            RL_CHECK(coordinator.beginBootSession(cut_nonce));
            FakePlatform platform;
            OtaBootObservation observation = sourceObservation(
                journal, OtaPlatformImageState::Aborted, cut_nonce);
            observation.journal_quality =
                OtaJournalQuality::RecoveredCorruptPeer;
            coordinator.populateVolatileEvidence(observation);
            const OtaCoordinatorResult result = coordinator.step(
                1, observation, recovered_store, cut_blobs, journal,
                platform);
            RL_CHECK_EQ(result.mutation,
                        OtaMutationKind::ResetAfterObservedRollback);
            RL_CHECK_EQ(result.status,
                cut == kOtaJournalEncodedBytes
                    ? OtaCoordinatorStatus::Ok
                    : OtaCoordinatorStatus::JournalFailure);
            RL_CHECK_EQ(result.mutation_succeeded,
                        cut == kOtaJournalEncodedBytes);
            RL_CHECK_EQ(memcmp(cut_blobs.images[good_slot], selected_good,
                               sizeof(selected_good)), 0);
            RL_CHECK_EQ(platform.select_count, 0U);
            RL_CHECK_EQ(platform.restart_count, 0U);
            RL_CHECK_EQ(platform.rollback_count, 0U);
            RL_CHECK_EQ(platform.valid_count, 0U);
            RL_CHECK_EQ(platform.apply_count, 0U);

            // Reboot means a new store/coordinator instance and a new boot
            // nonce.  Partial writes retain the exact old authority and can
            // retry; a full ambiguous write is already the durable NONE.
            cut_blobs.cut_write_slot = -1;
            AtomicOtaJournalStore rebooted_store;
            OtaJournalRecord rebooted_journal = {};
            RL_CHECK_EQ(rebooted_store.load(
                            cut_blobs, rebooted_journal),
                        OtaJournalStatus::Ok);
            const uint64_t retry_nonce = cut_nonce + 1000U;
            if (cut < kOtaJournalEncodedBytes) {
                RL_CHECK_EQ(rebooted_journal.phase,
                            OtaJournalPhase::BootSelected);
                RL_CHECK(rebooted_store.recoveredFromCorruptPeer());
                RL_CHECK_EQ(memcmp(&rebooted_journal.transaction,
                                   &expected_transaction,
                                   sizeof(expected_transaction)), 0);
                OtaBootCoordinator retry;
                RL_CHECK(retry.beginBootSession(retry_nonce));
                OtaBootObservation retry_observation = sourceObservation(
                    rebooted_journal, OtaPlatformImageState::Aborted,
                    retry_nonce);
                retry_observation.journal_quality =
                    OtaJournalQuality::RecoveredCorruptPeer;
                retry.populateVolatileEvidence(retry_observation);
                const OtaCoordinatorResult retry_result = retry.step(
                    1, retry_observation, rebooted_store, cut_blobs,
                    rebooted_journal, platform);
                RL_CHECK_EQ(retry_result.status, OtaCoordinatorStatus::Ok);
                RL_CHECK_EQ(retry_result.mutation,
                            OtaMutationKind::ResetAfterObservedRollback);
                RL_CHECK(retry_result.mutation_succeeded);
            }

            AtomicOtaJournalStore idle_store;
            OtaJournalRecord idle = {};
            RL_CHECK_EQ(idle_store.load(cut_blobs, idle),
                        OtaJournalStatus::Ok);
            RL_CHECK_EQ(idle.phase, OtaJournalPhase::None);
            OtaBootCoordinator idle_coordinator;
            RL_CHECK(idle_coordinator.beginBootSession(retry_nonce + 1U));
            OtaBootObservation idle_observation = sourceObservation(
                seeded, OtaPlatformImageState::Aborted,
                retry_nonce + 1U);
            idle_observation.journal_quality = OtaJournalQuality::Clean;
            idle_coordinator.populateVolatileEvidence(idle_observation);
            const OtaCoordinatorResult idle_result = idle_coordinator.step(
                1, idle_observation, idle_store, cut_blobs, idle, platform);
            RL_CHECK_EQ(idle_result.status, OtaCoordinatorStatus::Ok);
            RL_CHECK_EQ(idle_result.decision.action,
                        OtaReconcileAction::ContinueNormalBoot);
            RL_CHECK_EQ(idle_result.mutation, OtaMutationKind::None);
        }
        CryptoProvider::secureZero(selected_good, sizeof(selected_good));
    }

    // A CRC-torn peer must be repaired before forward progress; repair failure
    // quarantines instead of consuming the next state-machine action.
    for (bool fail_repair : {false, true}) {
        MemoryJournal blobs;
        AtomicOtaJournalStore initial_store;
        OtaJournalRecord initial = {};
        RL_CHECK(seedJournalPhase(
            blobs, initial_store, initial, OtaJournalPhase::ImageVerified));
        const size_t peer = static_cast<size_t>(initial_store.activeSlot()) ^ 1U;
        RL_CHECK(blobs.present[peer]);
        blobs.images[peer][kOtaJournalEncodedBytes - 1U] ^= 1U;
        AtomicOtaJournalStore recovered_store;
        OtaJournalRecord journal = {};
        RL_CHECK_EQ(recovered_store.load(blobs, journal), OtaJournalStatus::Ok);
        RL_CHECK(recovered_store.recoveredFromCorruptPeer());
        OtaBootCoordinator coordinator;
        RL_CHECK(coordinator.beginBootSession(nonce));
        FakePlatform platform;
        OtaBootObservation observation = sourceObservation(
            journal, OtaPlatformImageState::Invalid, nonce);
        observation.journal_quality = OtaJournalQuality::RecoveredCorruptPeer;
        coordinator.populateVolatileEvidence(observation);
        if (fail_repair) {
            blobs.next_write_status = OtaJournalStorageStatus::IoFailure;
        }
        const OtaCoordinatorResult result = coordinator.step(
            1, observation, recovered_store, blobs, journal, platform);
        RL_CHECK_EQ(result.mutation, OtaMutationKind::RepairJournalRedundancy);
        RL_CHECK_EQ(result.status, fail_repair
            ? OtaCoordinatorStatus::JournalFailure
            : OtaCoordinatorStatus::AwaitingFreshObservation);
        RL_CHECK_EQ(result.mutation_succeeded, !fail_repair);
    }
    return true;
}

bool testOtaInstallerContractGate() {
    RL_CHECK(otaCompatibilityInstallerSourceRoleAllowed(
        OtaImageRole::CompatibilityOperational));
    RL_CHECK(!otaCompatibilityInstallerSourceRoleAllowed(
        OtaImageRole::V5Operational));
    RL_CHECK(!otaCompatibilityInstallerSourceRoleAllowed(
        OtaImageRole::V5RescueMigrator));

    constexpr uint32_t image_size = 4096;
    uint8_t digest[32] = {};
    fillBytes(digest, sizeof(digest), 0x42);
    uint8_t wrong_digest[32] = {};
    memcpy(wrong_digest, digest, sizeof(digest));
    wrong_digest[0] ^= 1U;

    OtaInstallerContractGate gate;
    RL_CHECK_EQ(gate.begin(image_size, digest),
                OtaInstallerContractStatus::Ok);
    RL_CHECK_EQ(gate.acceptChunk(image_size - 1U),
                OtaInstallerContractStatus::Ok);
    RL_CHECK_EQ(gate.finishStream(digest),
                OtaInstallerContractStatus::ShortImage);

    RL_CHECK_EQ(gate.begin(image_size, digest),
                OtaInstallerContractStatus::Ok);
    RL_CHECK_EQ(gate.acceptChunk(image_size + 1U),
                OtaInstallerContractStatus::ExtraBytes);

    RL_CHECK_EQ(gate.begin(image_size, digest),
                OtaInstallerContractStatus::Ok);
    RL_CHECK_EQ(gate.acceptChunk(image_size),
                OtaInstallerContractStatus::Ok);
    RL_CHECK_EQ(gate.finishStream(wrong_digest),
                OtaInstallerContractStatus::DigestMismatch);

    RL_CHECK_EQ(gate.begin(image_size, digest),
                OtaInstallerContractStatus::Ok);
    RL_CHECK_EQ(gate.acceptChunk(image_size),
                OtaInstallerContractStatus::Ok);
    RL_CHECK_EQ(gate.finishStream(digest),
                OtaInstallerContractStatus::Ok);
    RL_CHECK_EQ(gate.completeFlash(false),
                OtaInstallerContractStatus::FlashFailure);

    const auto ready_for_readback = [&]() {
        RL_CHECK_EQ(gate.begin(image_size, digest),
                    OtaInstallerContractStatus::Ok);
        RL_CHECK_EQ(gate.acceptChunk(image_size),
                    OtaInstallerContractStatus::Ok);
        RL_CHECK_EQ(gate.finishStream(digest),
                    OtaInstallerContractStatus::Ok);
        RL_CHECK_EQ(gate.completeFlash(true),
                    OtaInstallerContractStatus::Ok);
        return true;
    };
    RL_CHECK(ready_for_readback());
    RL_CHECK_EQ(gate.verifyReadback(
                    image_size - 1U, digest, 1, true),
                OtaInstallerContractStatus::ReadbackMismatch);
    RL_CHECK(ready_for_readback());
    RL_CHECK_EQ(gate.verifyReadback(
                    image_size, wrong_digest, 1, true),
                OtaInstallerContractStatus::ReadbackMismatch);
    for (size_t descriptor_count : {size_t{0}, size_t{2}}) {
        RL_CHECK(ready_for_readback());
        RL_CHECK_EQ(gate.verifyReadback(
                        image_size, digest, descriptor_count, true),
                    OtaInstallerContractStatus::DescriptorMismatch);
    }
    RL_CHECK(ready_for_readback());
    RL_CHECK_EQ(gate.verifyReadback(image_size, digest, 1, false),
                OtaInstallerContractStatus::DescriptorMismatch);

    RL_CHECK(ready_for_readback());
    RL_CHECK_EQ(gate.verifyReadback(image_size, digest, 1, true),
                OtaInstallerContractStatus::Ok);
    RL_CHECK_EQ(gate.completeJournal(false),
                OtaInstallerContractStatus::JournalFailure);

    RL_CHECK_EQ(gate.begin(image_size, digest),
                OtaInstallerContractStatus::Ok);
    gate.abort();
    RL_CHECK_EQ(gate.phase(), OtaInstallerContractPhase::Aborted);
    RL_CHECK_EQ(gate.status(), OtaInstallerContractStatus::Aborted);

    RL_CHECK(ready_for_readback());
    RL_CHECK_EQ(gate.verifyReadback(image_size, digest, 1, true),
                OtaInstallerContractStatus::Ok);
    RL_CHECK_EQ(gate.completeJournal(true),
                OtaInstallerContractStatus::Ok);
    RL_CHECK(gate.journalReady());
    // The transaction gate deliberately exposes no boot-selection operation;
    // successful installation can only end at durable journal readiness.
    const size_t forbidden_set_boot_calls = 0;
    RL_CHECK_EQ(forbidden_set_boot_calls, 0U);
    return true;
}

bool testLegacyOtaCompatibilityBridge() {
    uint8_t workspace[kPersistentImageMaximumBytes] = {};
    PersistentState state = {};
    OtaJournalRecord journal = {};
    OtaBootObservation observation = {};
    RL_CHECK(makeLegacyBridgeFixture(
        state, journal, observation, workspace, sizeof(workspace)));
    RL_CHECK_EQ(journal.generation, 0U);

    const PersistentState original_state = state;
    const uint64_t source_generation = state.storage_generation;
    const uint64_t source_software =
        state.provisioning.installed_software_version;
    const uint32_t source_minimum =
        state.provisioning.minimum_secure_version;
    VerifiedLegacyOtaBridgeEvidence evidence;
    memset(workspace, 0xa5, sizeof(workspace));
    RL_CHECK_EQ(prepareLegacyOtaBridgeEvidence(
                    state, journal, observation, workspace,
                    sizeof(workspace), evidence),
                LegacyOtaBridgePrepareStatus::Ok);
    RL_CHECK(evidence.valid());
    RL_CHECK_EQ(state.storage_generation, source_generation);
    RL_CHECK_EQ(state.provisioning.installed_software_version,
                source_software);
    RL_CHECK_EQ(state.provisioning.minimum_secure_version, source_minimum);
    RL_CHECK(state.provisioning.ota_pending_confirmation);
    RL_CHECK_EQ(memcmp(&state, &original_state, sizeof(state)), 0);
    uint8_t aggregate = 0;
    for (uint8_t byte : workspace) aggregate |= byte;
    RL_CHECK_EQ(aggregate, 0U);
    const LegacyOtaBridgeIdentity identity = evidence.identity();
    RL_CHECK_EQ(identity.target_state_generation, source_generation + 1U);
    aggregate = 0;
    for (uint8_t byte : identity.receipt_digest) aggregate |= byte;
    RL_CHECK(aggregate != 0);

    // Pristine bootstrap mutation authority is fresh, action-scoped, and
    // one-shot. Reissuing from a newer observation invalidates the older
    // serial; consuming that stale proof must not cancel the newer proof.
    LegacyOtaBridgeDurableStageObservation pristine_stage = {};
    pristine_stage.status = LegacyOtaBridgeDurableStageStatus::Absent;
    LegacyOtaBridgeActionIssuer action_issuer;
    RL_CHECK(action_issuer.beginBootSession(
        observation.current_boot_session_nonce));
    LegacyOtaBridgeDecision selected = {};
    VerifiedLegacyOtaBridgeAction action_a;
    RL_CHECK(action_issuer.issue(
        1, journal, observation, &evidence, pristine_stage, action_a,
        selected));
    RL_CHECK_EQ(selected.action,
                LegacyOtaBridgeAction::StageCompatibilityBootstrap);
    RL_CHECK(action_a.valid());
    RL_CHECK_EQ(action_a.actionForTesting(), selected.action);
    RL_CHECK_EQ(action_a.bootSessionNonceForTesting(),
                observation.current_boot_session_nonce);
    RL_CHECK_EQ(action_a.observationSequenceForTesting(), 1U);

    VerifiedLegacyOtaBridgeAction action_b;
    RL_CHECK(action_issuer.issue(
        2, journal, observation, &evidence, pristine_stage, action_b,
        selected));
    LegacyOtaBridgeIdentity taken_identity = {};
    LegacyOtaBridgeDurableStageStatus taken_first_status =
        LegacyOtaBridgeDurableStageStatus::ReadFailure;
    uint8_t taken_torn_slot = 0;
    uint64_t taken_store_observation_serial = 0;
    uint64_t taken_nonce = 0;
    uint64_t taken_sequence = 0;
    uint64_t taken_serial = 0;
    RL_CHECK(!VerifiedLegacyOtaBridgeAction::takeForTesting(
        action_a, LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        LegacyOtaBridgeActionPurpose::NormalMutation, taken_identity,
        taken_first_status, taken_torn_slot,
        taken_store_observation_serial, taken_nonce, taken_sequence,
        taken_serial));
    RL_CHECK(!action_a.valid());
    RL_CHECK(action_b.valid());
    RL_CHECK(VerifiedLegacyOtaBridgeAction::takeForTesting(
        action_b, LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        LegacyOtaBridgeActionPurpose::NormalMutation, taken_identity,
        taken_first_status, taken_torn_slot,
        taken_store_observation_serial, taken_nonce, taken_sequence,
        taken_serial));
    RL_CHECK(!action_b.valid());
    RL_CHECK_EQ(taken_nonce, observation.current_boot_session_nonce);
    RL_CHECK_EQ(taken_sequence, 2U);
    RL_CHECK(taken_serial != 0);
    RL_CHECK_EQ(taken_first_status,
                LegacyOtaBridgeDurableStageStatus::Absent);
    RL_CHECK_EQ(taken_torn_slot, 0xffU);
    RL_CHECK_EQ(taken_store_observation_serial, 0U);
    RL_CHECK_EQ(memcmp(taken_identity.receipt_digest,
                       identity.receipt_digest,
                       sizeof(identity.receipt_digest)), 0);
    CryptoProvider::secureZero(&taken_identity, sizeof(taken_identity));

    // Dropping a proof is fail-closed but does not wedge the issuer: a fresh
    // observation may issue a new serial. Wrong-action consumption clears only
    // that proof and another fresh observation remains recoverable.
    {
        VerifiedLegacyOtaBridgeAction dropped;
        RL_CHECK(action_issuer.issue(
            3, journal, observation, &evidence, pristine_stage, dropped,
            selected));
    }
    VerifiedLegacyOtaBridgeAction after_drop;
    RL_CHECK(action_issuer.issue(
        4, journal, observation, &evidence, pristine_stage, after_drop,
        selected));
    RL_CHECK(!VerifiedLegacyOtaBridgeAction::takeForTesting(
        after_drop, LegacyOtaBridgeAction::StageRollback,
        LegacyOtaBridgeActionPurpose::NormalMutation, taken_identity,
        taken_first_status,
        taken_torn_slot, taken_store_observation_serial, taken_nonce,
        taken_sequence, taken_serial));
    VerifiedLegacyOtaBridgeAction after_wrong_action;
    RL_CHECK(action_issuer.issue(
        5, journal, observation, &evidence, pristine_stage,
        after_wrong_action, selected));
    RL_CHECK(VerifiedLegacyOtaBridgeAction::takeForTesting(
        after_wrong_action,
        LegacyOtaBridgeAction::StageCompatibilityBootstrap,
        LegacyOtaBridgeActionPurpose::NormalMutation, taken_identity,
        taken_first_status, taken_torn_slot,
        taken_store_observation_serial, taken_nonce, taken_sequence,
        taken_serial));
    CryptoProvider::secureZero(&taken_identity, sizeof(taken_identity));

    LegacyOtaBridgeActionIssuer repeated_action_issuer;
    RL_CHECK(repeated_action_issuer.beginBootSession(
        observation.current_boot_session_nonce));
    RL_CHECK(!repeated_action_issuer.beginBootSession(
        observation.current_boot_session_nonce + 1U));
    RL_CHECK(repeated_action_issuer.quarantined());
    VerifiedLegacyOtaBridgeAction rejected_after_restart;
    RL_CHECK(!repeated_action_issuer.issue(
        1, journal, observation, &evidence, pristine_stage,
        rejected_after_restart, selected));

    LegacyOtaBridgeCoordinator repeated_coordinator;
    RL_CHECK(repeated_coordinator.beginBootSession(
        observation.current_boot_session_nonce));
    RL_CHECK(!repeated_coordinator.beginBootSession(
        observation.current_boot_session_nonce + 1U));
    RL_CHECK(repeated_coordinator.quarantined());

    // The first-ever durable stage has no older valid A/B record. Exercise
    // every possible byte cut: zero committed bytes safely retries from fresh
    // opaque evidence; a partial record is classified only as FirstWriteTorn
    // and reconstructed from that same fresh evidence; a complete-but-error
    // record is repaired as a degraded exact replica. No path can authorize a
    // mark-valid mutation before two exact records exist.
    for (size_t cut = 0;
         cut <= kLegacyOtaBridgeStoreRecordBytes; ++cut) {
        MemoryLegacyBridgeStage cut_store;
        AtomicLegacyOtaBridgeStageStore writer;
        LegacyOtaBridgeDurableStageObservation durable = {};
        memset(workspace, 0xa5, sizeof(workspace));
        RL_CHECK_EQ(writer.load(
                        cut_store, workspace, sizeof(workspace), durable),
                    LegacyOtaBridgeStoreStatus::Empty);
        cut_store.cut_write_slot = 0;
        cut_store.cut_write_length = cut;
        RL_CHECK_EQ(writer.stageCompatibility(
                        cut_store, evidence, workspace, sizeof(workspace)),
                    LegacyOtaBridgeStoreStatus::IoFailure);
        aggregate = 0;
        for (uint8_t byte : workspace) aggregate |= byte;
        RL_CHECK_EQ(aggregate, 0U);

        AtomicLegacyOtaBridgeStageStore rebooted;
        const LegacyOtaBridgeStoreStatus loaded = rebooted.load(
            cut_store, workspace, sizeof(workspace), durable);
        cut_store.cut_write_slot = -1;
        if (cut == 0) {
            RL_CHECK_EQ(loaded, LegacyOtaBridgeStoreStatus::Empty);
            RL_CHECK_EQ(rebooted.stageCompatibility(
                            cut_store, evidence, workspace,
                            sizeof(workspace)),
                        LegacyOtaBridgeStoreStatus::Ok);
            RL_CHECK(rebooted.degraded());
            RL_CHECK_EQ(rebooted.repairRedundancy(
                            cut_store, workspace, sizeof(workspace)),
                        LegacyOtaBridgeStoreStatus::Ok);
        } else if (cut < kLegacyOtaBridgeStoreRecordBytes) {
            RL_CHECK_EQ(loaded,
                        LegacyOtaBridgeStoreStatus::FirstWriteTorn);
            RL_CHECK_EQ(durable.status,
                        LegacyOtaBridgeDurableStageStatus::FirstWriteTorn);
            RL_CHECK_EQ(durable.torn_slot, 0U);
            RL_CHECK(durable.store_observation_serial != 0);

            // A pre-cut reusable evidence object is not a recovery
            // capability. Rebuild the complete observation under a new boot
            // nonce and mint an exact torn-slot/store-observation action.
            OtaBootObservation post_reboot_observation = observation;
            post_reboot_observation.current_boot_session_nonce =
                UINT64_C(0x9000000000000000) + cut;
            VerifiedLegacyOtaBridgeEvidence post_reboot_evidence;
            RL_CHECK_EQ(prepareLegacyOtaBridgeEvidence(
                            state, journal, post_reboot_observation,
                            workspace, sizeof(workspace),
                            post_reboot_evidence),
                        LegacyOtaBridgePrepareStatus::Ok);
            LegacyOtaBridgeActionIssuer recovery_issuer;
            RL_CHECK(recovery_issuer.beginBootSession(
                post_reboot_observation.current_boot_session_nonce));
            VerifiedLegacyOtaBridgeAction recovery_action;
            LegacyOtaBridgeDecision recovery_decision = {};
            RL_CHECK(recovery_issuer.issue(
                1, journal, post_reboot_observation,
                &post_reboot_evidence, durable, recovery_action,
                recovery_decision));
            RL_CHECK_EQ(recovery_decision.action,
                        LegacyOtaBridgeAction::StageCompatibilityBootstrap);
            RL_CHECK_EQ(
                recovery_action.purposeForTesting(),
                LegacyOtaBridgeActionPurpose::
                    RecoverFirstCompatibilityWrite);
            LegacyOtaBridgeIdentity recovery_identity = {};
            LegacyOtaBridgeDurableStageStatus recovery_first_status =
                LegacyOtaBridgeDurableStageStatus::ReadFailure;
            uint8_t recovery_torn_slot = 0xff;
            uint64_t recovery_store_serial = 0;
            uint64_t recovery_nonce = 0;
            uint64_t recovery_sequence = 0;
            uint64_t recovery_issuer_serial = 0;
            RL_CHECK(VerifiedLegacyOtaBridgeAction::takeForTesting(
                recovery_action,
                LegacyOtaBridgeAction::StageCompatibilityBootstrap,
                LegacyOtaBridgeActionPurpose::
                    RecoverFirstCompatibilityWrite,
                recovery_identity, recovery_first_status,
                recovery_torn_slot, recovery_store_serial,
                recovery_nonce, recovery_sequence, recovery_issuer_serial));
            RL_CHECK_EQ(recovery_first_status,
                        LegacyOtaBridgeDurableStageStatus::StagedExact);
            RL_CHECK_EQ(recovery_torn_slot, durable.torn_slot);
            RL_CHECK_EQ(recovery_store_serial,
                        durable.store_observation_serial);
            RL_CHECK_EQ(recovery_nonce,
                        post_reboot_observation.current_boot_session_nonce);
            RL_CHECK_EQ(recovery_sequence, 1U);
            RL_CHECK(recovery_issuer_serial != 0);
            RL_CHECK_EQ(memcmp(recovery_identity.receipt_digest,
                               post_reboot_evidence.identity().receipt_digest,
                               sizeof(recovery_identity.receipt_digest)), 0);
            CryptoProvider::secureZero(
                &recovery_identity, sizeof(recovery_identity));

            // Storage mechanics remain native-only until C2b consumes the
            // action above and mints the dedicated production admission.
            RL_CHECK_EQ(rebooted.recoverFirstWrite(
                            cut_store,
                            LegacyOtaBridgeDurableStageStatus::StagedExact,
                            post_reboot_evidence, workspace,
                            sizeof(workspace)),
                        LegacyOtaBridgeStoreStatus::Ok);
        } else {
            RL_CHECK_EQ(loaded, LegacyOtaBridgeStoreStatus::Degraded);
            RL_CHECK_EQ(rebooted.repairRedundancy(
                            cut_store, workspace, sizeof(workspace)),
                        LegacyOtaBridgeStoreStatus::Ok);
        }
        RL_CHECK(!rebooted.degraded());
        RL_CHECK_EQ(rebooted.observation().status,
                    LegacyOtaBridgeDurableStageStatus::StagedExact);
        AtomicLegacyOtaBridgeStageStore verified;
        RL_CHECK_EQ(verified.load(
                        cut_store, workspace, sizeof(workspace), durable),
                    LegacyOtaBridgeStoreStatus::Ok);
        RL_CHECK_EQ(durable.status,
                    LegacyOtaBridgeDurableStageStatus::StagedExact);
        aggregate = 0;
        for (uint8_t byte : workspace) aggregate |= byte;
        RL_CHECK_EQ(aggregate, 0U);
    }

    // Rollback provenance is not historical until it is bound to the exact
    // generation-1 Legacy authority root and then advanced to Consumed.  Each
    // byte-prefix cut of both writes preserves a complete older state; a full
    // but error-returned write is accepted only through exact reboot readback.
    MigrationLifecycleRootIdentity rollback_authority = {};
    RL_CHECK(makeRollbackAuthorityRoot(identity, rollback_authority));
    MemoryLegacyBridgeStage rollback_baseline_blobs;
    AtomicLegacyOtaBridgeStageStore rollback_baseline;
    LegacyOtaBridgeDurableStageObservation rollback_durable = {};
    RL_CHECK_EQ(rollback_baseline.load(
                    rollback_baseline_blobs, workspace, sizeof(workspace),
                    rollback_durable), LegacyOtaBridgeStoreStatus::Empty);
    RL_CHECK_EQ(rollback_baseline.stageRollback(
                    rollback_baseline_blobs, evidence, workspace,
                    sizeof(workspace)), LegacyOtaBridgeStoreStatus::Ok);
    RL_CHECK(rollback_baseline.degraded());
    RL_CHECK_EQ(rollback_baseline.repairRedundancy(
                    rollback_baseline_blobs, workspace, sizeof(workspace)),
                LegacyOtaBridgeStoreStatus::Ok);

    for (size_t cut = 0;
         cut <= kLegacyOtaBridgeStoreRecordBytes; ++cut) {
        MemoryLegacyBridgeStage cut_blobs = rollback_baseline_blobs;
        AtomicLegacyOtaBridgeStageStore writer;
        RL_CHECK_EQ(writer.load(
                        cut_blobs, workspace, sizeof(workspace),
                        rollback_durable), LegacyOtaBridgeStoreStatus::Ok);
        cut_blobs.cut_write_slot = 1;
        cut_blobs.cut_write_length = cut;
        RL_CHECK_EQ(writer.completeRollback(
                        cut_blobs, identity, rollback_authority, workspace,
                        sizeof(workspace)), LegacyOtaBridgeStoreStatus::IoFailure);

        cut_blobs.cut_write_slot = -1;
        AtomicLegacyOtaBridgeStageStore rebooted;
        LegacyOtaBridgeStoreStatus loaded = rebooted.load(
            cut_blobs, workspace, sizeof(workspace), rollback_durable);
        if (cut < kLegacyOtaBridgeStoreRecordBytes) {
            RL_CHECK_EQ(loaded, LegacyOtaBridgeStoreStatus::Degraded);
            RL_CHECK_EQ(rebooted.repairRedundancy(
                            cut_blobs, workspace, sizeof(workspace)),
                        LegacyOtaBridgeStoreStatus::Ok);
            loaded = rebooted.load(
                cut_blobs, workspace, sizeof(workspace), rollback_durable);
        }
        RL_CHECK_EQ(loaded, LegacyOtaBridgeStoreStatus::Ok);
        if (cut < kLegacyOtaBridgeStoreRecordBytes) {
            RL_CHECK_EQ(rollback_durable.status,
                        LegacyOtaBridgeDurableStageStatus::
                            RollbackStagedExact);
            RL_CHECK_EQ(rebooted.completeRollback(
                            cut_blobs, identity, rollback_authority,
                            workspace, sizeof(workspace)),
                        LegacyOtaBridgeStoreStatus::Ok);
        } else {
            RL_CHECK_EQ(rollback_durable.status,
                        LegacyOtaBridgeDurableStageStatus::
                            RollbackCompletedExact);
        }
        AtomicLegacyOtaBridgeStageStore exact;
        RL_CHECK_EQ(exact.load(
                        cut_blobs, workspace, sizeof(workspace),
                        rollback_durable), LegacyOtaBridgeStoreStatus::Ok);
        RL_CHECK_EQ(rollback_durable.status,
                    LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact);
        const MigrationLifecycleRootIdentity *bound =
            exact.completedAuthorityRoot();
        RL_CHECK(bound != nullptr);
        RL_CHECK_EQ(bound->authority.record_generation, 1U);
        RL_CHECK_EQ(memcmp(bound->authority_image_sha256,
                           rollback_authority.authority_image_sha256,
                           sizeof(bound->authority_image_sha256)), 0);
    }

    MemoryLegacyBridgeStage completed_baseline_blobs =
        rollback_baseline_blobs;
    AtomicLegacyOtaBridgeStageStore completed_baseline;
    RL_CHECK_EQ(completed_baseline.load(
                    completed_baseline_blobs, workspace, sizeof(workspace),
                    rollback_durable), LegacyOtaBridgeStoreStatus::Ok);
    RL_CHECK_EQ(completed_baseline.completeRollback(
                    completed_baseline_blobs, identity, rollback_authority,
                    workspace, sizeof(workspace)),
                LegacyOtaBridgeStoreStatus::Ok);
    for (size_t cut = 0;
         cut <= kLegacyOtaBridgeStoreRecordBytes; ++cut) {
        MemoryLegacyBridgeStage cut_blobs = completed_baseline_blobs;
        AtomicLegacyOtaBridgeStageStore writer;
        RL_CHECK_EQ(writer.load(
                        cut_blobs, workspace, sizeof(workspace),
                        rollback_durable), LegacyOtaBridgeStoreStatus::Ok);
        cut_blobs.cut_write_slot = 0;
        cut_blobs.cut_write_length = cut;
        RL_CHECK_EQ(writer.consumeRollback(
                        cut_blobs, identity, rollback_authority, workspace,
                        sizeof(workspace)), LegacyOtaBridgeStoreStatus::IoFailure);

        cut_blobs.cut_write_slot = -1;
        AtomicLegacyOtaBridgeStageStore rebooted;
        LegacyOtaBridgeStoreStatus loaded = rebooted.load(
            cut_blobs, workspace, sizeof(workspace), rollback_durable);
        if (cut < kLegacyOtaBridgeStoreRecordBytes) {
            RL_CHECK_EQ(loaded, LegacyOtaBridgeStoreStatus::Degraded);
            RL_CHECK_EQ(rebooted.repairRedundancy(
                            cut_blobs, workspace, sizeof(workspace)),
                        LegacyOtaBridgeStoreStatus::Ok);
            loaded = rebooted.load(
                cut_blobs, workspace, sizeof(workspace), rollback_durable);
        }
        RL_CHECK_EQ(loaded, LegacyOtaBridgeStoreStatus::Ok);
        if (cut < kLegacyOtaBridgeStoreRecordBytes) {
            RL_CHECK_EQ(rollback_durable.status,
                        LegacyOtaBridgeDurableStageStatus::
                            RollbackCompletedExact);
            RL_CHECK_EQ(rebooted.consumeRollback(
                            cut_blobs, identity, rollback_authority,
                            workspace, sizeof(workspace)),
                        LegacyOtaBridgeStoreStatus::Ok);
        } else {
            RL_CHECK_EQ(rollback_durable.status,
                        LegacyOtaBridgeDurableStageStatus::
                            BootstrapConsumedExact);
        }
        AtomicLegacyOtaBridgeStageStore exact;
        RL_CHECK_EQ(exact.load(
                        cut_blobs, workspace, sizeof(workspace),
                        rollback_durable), LegacyOtaBridgeStoreStatus::Ok);
        RL_CHECK_EQ(rollback_durable.status,
                    LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact);
        RL_CHECK(exact.completedAuthorityRoot() != nullptr);
    }
    CryptoProvider::secureZero(
        &rollback_authority, sizeof(rollback_authority));

    FakeLegacyBridgePlatform platform;
    LegacyOtaBridgeDurableStageObservation stage = {};
    stage.status = LegacyOtaBridgeDurableStageStatus::Absent;

    // Mutation 1: persist the exact compatibility-bootstrap stage before any
    // call that can mark the image VALID. A stale sequence cannot repeat it.
    LegacyOtaBridgeCoordinator stage_coordinator;
    RL_CHECK(stage_coordinator.beginBootSession(
        observation.current_boot_session_nonce));
    LegacyOtaBridgeCoordinatorResult result = stage_coordinator.step(
        1, journal, observation, &evidence, stage, platform);
    RL_CHECK_EQ(result.status, LegacyOtaBridgeCoordinatorStatus::Ok);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::StageCompatibilityBootstrap);
    RL_CHECK(result.mutation_attempted && result.mutation_succeeded);
    RL_CHECK_EQ(platform.stage_count, 1U);
    result = stage_coordinator.step(
        1, journal, observation, &evidence, stage, platform);
    RL_CHECK_EQ(result.status,
                LegacyOtaBridgeCoordinatorStatus::AwaitingFreshObservation);
    RL_CHECK_EQ(platform.stage_count, 1U);

    stage.status = LegacyOtaBridgeDurableStageStatus::StagedExact;
    stage.identity = identity;

    // Power cut after staging: a new coordinator uses only fresh observation
    // plus the exact durable stage and marks the pending target VALID once.
    LegacyOtaBridgeCoordinator mark_coordinator;
    RL_CHECK(mark_coordinator.beginBootSession(
        observation.current_boot_session_nonce));
    result = mark_coordinator.step(
        1, journal, observation, &evidence, stage, platform);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::MarkRunningImageValid);
    RL_CHECK_EQ(platform.valid_count, 1U);

    // Power cut after mark-valid: VALID+pending deterministically commits only
    // the precomputed protected v4 root; it never fabricates a forward journal.
    observation.running_state = OtaPlatformImageState::Valid;
    observation.target.state = OtaPlatformImageState::Valid;
    observation.running_image.state = OtaPlatformImageState::Valid;
    VerifiedLegacyOtaBridgeEvidence valid_evidence;
    RL_CHECK_EQ(prepareLegacyOtaBridgeEvidence(
                    state, journal, observation, workspace,
                    sizeof(workspace), valid_evidence),
                LegacyOtaBridgePrepareStatus::Ok);
    LegacyOtaBridgeCoordinator commit_coordinator;
    RL_CHECK(commit_coordinator.beginBootSession(
        observation.current_boot_session_nonce));
    result = commit_coordinator.step(
        1, journal, observation, &valid_evidence, stage, platform);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::CommitConfirmedProtectedState);
    RL_CHECK_EQ(platform.commit_count, 1U);

    const uint8_t pending_slot =
        state.provisioning.ota_pending_partition;
    const uint64_t pending_software =
        state.provisioning.ota_pending_software_version;
    const uint32_t pending_secure =
        state.provisioning.ota_pending_secure_version;
    uint8_t pending_digest[32] = {};
    memcpy(pending_digest, state.provisioning.ota_pending_image_digest,
           sizeof(pending_digest));
    RL_CHECK_EQ(confirmOtaBoot(
                    state, static_cast<OtaPartition>(pending_slot),
                    pending_software, pending_secure, pending_digest,
                    true, true), OtaStatus::Ok);
    state.storage_generation = identity.target_state_generation;
    CryptoProvider::secureZero(pending_digest, sizeof(pending_digest));
    observation.protected_state.active_generation =
        identity.target_state_generation;
    memcpy(observation.protected_state.active_digest,
           identity.target_state_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        identity.target_image.software_version;
    observation.protected_state.minimum_secure_version =
        identity.target_image.secure_version;
    observation.protected_state.ota_pending_confirmation = false;
    observation.protected_state.ota_pending_partition = OtaImageSlot::Ota0;
    observation.protected_state.ota_pending_software_version = 0;
    observation.protected_state.ota_pending_secure_version = 0;
    CryptoProvider::secureZero(
        observation.protected_state.ota_pending_image_digest,
        sizeof(observation.protected_state.ota_pending_image_digest));

    // Power cut after the state commit: the durable stage supplies the exact
    // receipt/root needed to finish authority+lifecycle bootstrap.
    LegacyOtaBridgeCoordinator finalize_coordinator;
    RL_CHECK(finalize_coordinator.beginBootSession(
        observation.current_boot_session_nonce));
    result = finalize_coordinator.step(
        1, journal, observation, nullptr, stage, platform);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap);
    RL_CHECK_EQ(platform.finalize_count, 1U);
    stage.status =
        LegacyOtaBridgeDurableStageStatus::BootstrapCompletedExact;
    LegacyOtaBridgeCoordinator complete_coordinator;
    RL_CHECK(complete_coordinator.beginBootSession(
        observation.current_boot_session_nonce));
    result = complete_coordinator.step(
        1, journal, observation, nullptr, stage, platform);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::FinalizeCompatibilityBootstrap);
    RL_CHECK(result.mutation_attempted && result.mutation_succeeded);
    RL_CHECK_EQ(platform.finalize_count, 2U);
    stage.status =
        LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact;
    LegacyOtaBridgeCoordinator consumed_coordinator;
    RL_CHECK(consumed_coordinator.beginBootSession(
        observation.current_boot_session_nonce));
    result = consumed_coordinator.step(
        1, journal, observation, nullptr, stage, platform);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::NotApplicable);
    RL_CHECK(!result.mutation_attempted);

    // An active typed OTA may coexist only with absent or permanently
    // consumed bridge provenance. Completed-but-not-consumed and rollback
    // stages still require their exact authority handoff and may never be
    // skipped by the generic OTA coordinator.
    OtaJournalRecord active_journal = journal;
    active_journal.phase = OtaJournalPhase::ImageVerified;
    active_journal.generation = 2;
    active_journal.transaction = sampleTransaction();
    const LegacyOtaBridgeDurableStageStatus blocked_with_active_journal[] = {
        LegacyOtaBridgeDurableStageStatus::StagedExact,
        LegacyOtaBridgeDurableStageStatus::BootstrapCompletedExact,
        LegacyOtaBridgeDurableStageStatus::RollbackStagedExact,
        LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact,
    };
    for (LegacyOtaBridgeDurableStageStatus blocked :
         blocked_with_active_journal) {
        LegacyOtaBridgeDurableStageObservation unresolved = {};
        unresolved.status = blocked;
        unresolved.identity = identity;
        RL_CHECK_EQ(reconcileLegacyOtaBridge(
                        active_journal, observation, nullptr,
                        unresolved).action,
                    LegacyOtaBridgeAction::Quarantine);
    }
    RL_CHECK_EQ(reconcileLegacyOtaBridge(
                    active_journal, observation, nullptr, stage).action,
                LegacyOtaBridgeAction::NotApplicable);

    // Every trust input is value-bearing. A wrong board/root/floor/image role,
    // an unavailable old source (the d22 field cohort), or a tampered durable
    // stage fails closed instead of being treated as historical evidence.
    PersistentState pending_state = {};
    OtaJournalRecord pending_journal = {};
    OtaBootObservation pending_observation = {};
    RL_CHECK(makeLegacyBridgeFixture(
        pending_state, pending_journal, pending_observation,
        workspace, sizeof(workspace)));
    struct PrepareTamper {
        enum Kind { Board, Floor, SourceRole, SourceUnavailable,
                    SourceVersion, TargetDigest, Root } kind;
    };
    const PrepareTamper tampers[] = {
        {PrepareTamper::Board}, {PrepareTamper::Floor},
        {PrepareTamper::SourceRole}, {PrepareTamper::SourceUnavailable},
        {PrepareTamper::SourceVersion}, {PrepareTamper::TargetDigest},
        {PrepareTamper::Root},
    };
    for (const PrepareTamper &tamper : tampers) {
        OtaBootObservation changed = pending_observation;
        switch (tamper.kind) {
            case PrepareTamper::Board:
                changed.protected_state.board_id[0] ^= 1U;
                break;
            case PrepareTamper::Floor:
                ++changed.hardware_secure_floor;
                break;
            case PrepareTamper::SourceRole:
                changed.source.capability.role = OtaImageRole::LegacyOperational;
                break;
            case PrepareTamper::SourceUnavailable:
                changed.source.evidence_status =
                    OtaImageEvidenceStatus::Unavailable;
                break;
            case PrepareTamper::SourceVersion:
                ++changed.source.software_version;
                break;
            case PrepareTamper::TargetDigest:
                changed.target.image_digest[0] ^= 1U;
                break;
            case PrepareTamper::Root:
                changed.protected_state.active_digest[0] ^= 1U;
                break;
        }
        VerifiedLegacyOtaBridgeEvidence rejected;
        RL_CHECK(prepareLegacyOtaBridgeEvidence(
                    pending_state, pending_journal, changed, workspace,
                    sizeof(workspace), rejected) !=
                 LegacyOtaBridgePrepareStatus::Ok);
        RL_CHECK(!rejected.valid());
    }

    VerifiedLegacyOtaBridgeEvidence pending_evidence;
    RL_CHECK_EQ(prepareLegacyOtaBridgeEvidence(
                    pending_state, pending_journal, pending_observation,
                    workspace, sizeof(workspace), pending_evidence),
                LegacyOtaBridgePrepareStatus::Ok);
    LegacyOtaBridgeDurableStageObservation absent = {};
    absent.status = LegacyOtaBridgeDurableStageStatus::Absent;
    OtaJournalRecord legacy_schema = pending_journal;
    legacy_schema.schema_version = kOtaJournalLegacySchemaVersion;
    VerifiedLegacyOtaBridgeEvidence legacy_rejected;
    RL_CHECK_EQ(prepareLegacyOtaBridgeEvidence(
                    pending_state, legacy_schema, pending_observation,
                    workspace, sizeof(workspace), legacy_rejected),
                LegacyOtaBridgePrepareStatus::InvalidObservation);
    RL_CHECK_EQ(reconcileLegacyOtaBridge(
                    legacy_schema, pending_observation, &pending_evidence,
                    absent).action, LegacyOtaBridgeAction::Quarantine);
    OtaJournalRecord exhausted_none = pending_journal;
    exhausted_none.generation = UINT64_MAX;
    VerifiedLegacyOtaBridgeEvidence generation_rejected;
    RL_CHECK_EQ(prepareLegacyOtaBridgeEvidence(
                    pending_state, exhausted_none, pending_observation,
                    workspace, sizeof(workspace), generation_rejected),
                LegacyOtaBridgePrepareStatus::InvalidObservation);
    LegacyOtaBridgeDurableStageObservation wrong_stage = {};
    wrong_stage.status = LegacyOtaBridgeDurableStageStatus::StagedExact;
    wrong_stage.identity = pending_evidence.identity();
    wrong_stage.identity.receipt_digest[0] ^= 1U;
    RL_CHECK_EQ(reconcileLegacyOtaBridge(
                    pending_journal, pending_observation,
                    &pending_evidence, wrong_stage).action,
                LegacyOtaBridgeAction::Quarantine);

    OtaBootObservation unhealthy = pending_observation;
    unhealthy.local_health = OtaLocalHealth::Failed;
    RL_CHECK_EQ(reconcileLegacyOtaBridge(
                    pending_journal, unhealthy, &pending_evidence,
                    absent).action,
                LegacyOtaBridgeAction::StageRollback);

    // Rollback is also write-ahead. A power cut after the IDF rollback leaves
    // the old source running with the exact target tuple still pending; the
    // durable rollback stage authorizes only that tuple's atomic cleanup.
    FakeLegacyBridgePlatform rollback_platform;
    LegacyOtaBridgeCoordinator rollback_stage_coordinator;
    RL_CHECK(rollback_stage_coordinator.beginBootSession(
        unhealthy.current_boot_session_nonce));
    result = rollback_stage_coordinator.step(
        1, pending_journal, unhealthy, &pending_evidence,
        absent, rollback_platform);
    RL_CHECK_EQ(result.decision.action, LegacyOtaBridgeAction::StageRollback);
    RL_CHECK_EQ(rollback_platform.rollback_stage_count, 1U);

    LegacyOtaBridgeDurableStageObservation rollback_stage = {};
    rollback_stage.status =
        LegacyOtaBridgeDurableStageStatus::RollbackStagedExact;
    rollback_stage.identity = pending_evidence.identity();
    LegacyOtaBridgeCoordinator rollback_call_coordinator;
    RL_CHECK(rollback_call_coordinator.beginBootSession(
        unhealthy.current_boot_session_nonce));
    result = rollback_call_coordinator.step(
        1, pending_journal, unhealthy, &pending_evidence,
        rollback_stage, rollback_platform);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::RollbackRunningImage);
    RL_CHECK_EQ(rollback_platform.rollback_count, 1U);

    OtaBootObservation rolled_back = pending_observation;
    rolled_back.running_partition =
        rollback_stage.identity.source_image.partition;
    rolled_back.boot_partition =
        rollback_stage.identity.source_image.partition;
    rolled_back.running_image = rolled_back.source;
    rolled_back.running_state = OtaPlatformImageState::Valid;
    rolled_back.source.state = OtaPlatformImageState::Valid;
    rolled_back.running_image.state = OtaPlatformImageState::Valid;
    rolled_back.target.state = OtaPlatformImageState::Aborted;
    rolled_back.local_health = OtaLocalHealth::Passed;

    // Power cut immediately after rollback: a fresh coordinator repeats only
    // the cleanup commit, never the failed target selection or confirmation.
    LegacyOtaBridgeCoordinator rollback_clear_coordinator;
    RL_CHECK(rollback_clear_coordinator.beginBootSession(
        rolled_back.current_boot_session_nonce));
    result = rollback_clear_coordinator.step(
        1, pending_journal, rolled_back, nullptr,
        rollback_stage, rollback_platform);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::ClearRolledBackPendingState);
    RL_CHECK_EQ(rollback_platform.rollback_clear_count, 1U);

    OtaBootObservation rollback_cleared = rolled_back;
    rollback_cleared.protected_state.active_generation =
        rollback_stage.identity.rollback_state_generation;
    memcpy(rollback_cleared.protected_state.active_digest,
           rollback_stage.identity.rollback_state_digest,
           sizeof(rollback_cleared.protected_state.active_digest));
    rollback_cleared.protected_state.ota_pending_confirmation = false;
    rollback_cleared.protected_state.ota_pending_partition =
        OtaImageSlot::Ota0;
    rollback_cleared.protected_state.ota_pending_software_version = 0;
    rollback_cleared.protected_state.ota_pending_secure_version = 0;
    CryptoProvider::secureZero(
        rollback_cleared.protected_state.ota_pending_image_digest,
        sizeof(rollback_cleared.protected_state.ota_pending_image_digest));
    LegacyOtaBridgeCoordinator rollback_finalize_coordinator;
    RL_CHECK(rollback_finalize_coordinator.beginBootSession(
        rollback_cleared.current_boot_session_nonce));
    result = rollback_finalize_coordinator.step(
        1, pending_journal, rollback_cleared, nullptr,
        rollback_stage, rollback_platform);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::FinalizeRolledBackBootstrap);
    RL_CHECK_EQ(rollback_platform.rollback_finalize_count, 1U);

    rollback_stage.status =
        LegacyOtaBridgeDurableStageStatus::RollbackCompletedExact;
    LegacyOtaBridgeCoordinator rollback_complete_coordinator;
    RL_CHECK(rollback_complete_coordinator.beginBootSession(
        rollback_cleared.current_boot_session_nonce));
    result = rollback_complete_coordinator.step(
        1, pending_journal, rollback_cleared, nullptr,
        rollback_stage, rollback_platform);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::FinalizeRolledBackBootstrap);
    RL_CHECK(result.mutation_attempted && result.mutation_succeeded);
    RL_CHECK_EQ(rollback_platform.rollback_finalize_count, 2U);

    rollback_stage.status =
        LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact;
    LegacyOtaBridgeCoordinator rollback_consumed_coordinator;
    RL_CHECK(rollback_consumed_coordinator.beginBootSession(
        rollback_cleared.current_boot_session_nonce));
    result = rollback_consumed_coordinator.step(
        1, pending_journal, rollback_cleared, nullptr,
        rollback_stage, rollback_platform);
    RL_CHECK_EQ(result.decision.action,
                LegacyOtaBridgeAction::NotApplicable);
    RL_CHECK(!result.mutation_attempted);

    for (size_t mutation = 0; mutation < 3; ++mutation) {
        OtaBootObservation corrupted = rolled_back;
        LegacyOtaBridgeDurableStageObservation exact_rollback = {};
        exact_rollback.status =
            LegacyOtaBridgeDurableStageStatus::RollbackStagedExact;
        exact_rollback.identity = pending_evidence.identity();
        if (mutation == 0) corrupted.running_image.image_digest[0] ^= 1U;
        if (mutation == 1) corrupted.target.image_digest[0] ^= 1U;
        if (mutation == 2) {
            exact_rollback.identity.rollback_state_digest[0] ^= 1U;
        }
        RL_CHECK_EQ(reconcileLegacyOtaBridge(
                        pending_journal, corrupted, nullptr,
                        exact_rollback).action,
                    LegacyOtaBridgeAction::Quarantine);
    }

    uint8_t tiny_workspace[7] = {};
    memset(tiny_workspace, 0xa5, sizeof(tiny_workspace));
    VerifiedLegacyOtaBridgeEvidence too_small;
    RL_CHECK_EQ(prepareLegacyOtaBridgeEvidence(
                    pending_state, pending_journal, pending_observation,
                    tiny_workspace, sizeof(tiny_workspace), too_small),
                LegacyOtaBridgePrepareStatus::ResourceLimit);
    aggregate = 0;
    for (uint8_t byte : tiny_workspace) aggregate |= byte;
    RL_CHECK_EQ(aggregate, 0U);
    return true;
}

bool testAtomicPersistentScratchLease() {
    static_assert(sizeof(AtomicPersistentStore) <= 64U,
                  "persistent store must not embed its 20 KiB arena");

    // The first internal-arena allocation is a hard authorization boundary:
    // no store I/O or stale decoded state may survive allocation failure, and
    // clearing the injected fault permits one clean lifetime allocation.
    {
        AtomicPersistentStore allocation_failure_store;
        EmptyStateBlobs allocation_failure_blobs;
        PersistentState allocation_failure_state;
        memset(&allocation_failure_state, 0x5a,
               sizeof(allocation_failure_state));
        allocation_failure_store.forceScratchAllocationFailureForTesting(
            true);
        RL_CHECK(!allocation_failure_store.acquireScratchLease().valid());
        RL_CHECK_EQ(allocation_failure_store.load(
                        allocation_failure_blobs,
                        allocation_failure_state),
                    StateCodecStatus::ResourceLimit);
        uint8_t state_aggregate = 0;
        const uint8_t *const state_bytes =
            reinterpret_cast<const uint8_t *>(
                &allocation_failure_state);
        for (size_t index = 0;
             index < sizeof(allocation_failure_state); ++index) {
            state_aggregate = static_cast<uint8_t>(
                state_aggregate | state_bytes[index]);
        }
        RL_CHECK_EQ(state_aggregate, 0U);
        initializeEmptyState(allocation_failure_state, 99);
        const uint64_t generation_before =
            allocation_failure_state.storage_generation;
        RL_CHECK_EQ(allocation_failure_store.commit(
                        allocation_failure_blobs,
                        allocation_failure_state),
                    StateCodecStatus::ResourceLimit);
        RL_CHECK_EQ(allocation_failure_state.storage_generation,
                    generation_before);
        allocation_failure_store.forceScratchAllocationFailureForTesting(
            false);
        AtomicPersistentStore::ScratchLease recovered =
            allocation_failure_store.acquireScratchLease();
        RL_CHECK(recovered.valid());
        RL_CHECK_EQ(recovered.capacity(),
                    kPersistentImageMaximumBytes);
        RL_CHECK(scratchWorkspaceIsZero(recovered));
    }

    // Role-1 ordinary boot may create one bounded offline-probe memory gap.
    // The backing release is a typed Idle-only transition: active leases are
    // refused, the full arena is wiped before the actual free, persistent-root
    // metadata is unchanged, and reacquisition remains INTERNAL-only and
    // allocation-failure-safe.
    {
        AtomicPersistentStore unbound_gap_store;
        AtomicPersistentStore::ScratchLease unbound_gap_lease =
            unbound_gap_store.acquireScratchLease();
        RL_CHECK(unbound_gap_lease.valid());
        unbound_gap_lease.release();
        RL_CHECK_EQ(
            unbound_gap_store.releaseIdleScratchBackingForOfflineProbe(),
            PersistentScratchBackingReleaseStatus::InvalidState);
        RL_CHECK(unbound_gap_store.scratchBackingAllocatedForTesting());
        RL_CHECK_EQ(unbound_gap_store.scratchFreeCountForTesting(), 0U);

        AtomicPersistentStore gap_store;
        EncodedStateBlobs gap_blobs;
        PersistentState gap_state = {};
        initializeEmptyState(gap_state, 123);
        gap_state.board_revision = 77;
        RL_CHECK(gap_blobs.initialize(gap_state));
        clearPersistentState(gap_state);
        RL_CHECK_EQ(gap_store.load(gap_blobs, gap_state),
                    StateCodecStatus::Ok);
        const uint8_t active_slot_before = gap_store.activeSlot();
        RL_CHECK(gap_store.loaded());
        RL_CHECK(!gap_store.quarantined());
        RL_CHECK(gap_store.scratchBackingAllocatedForTesting());
        RL_CHECK_EQ(gap_store.scratchAllocationCountForTesting(), 1U);
        RL_CHECK_EQ(gap_store.scratchFreeCountForTesting(), 0U);

        AtomicPersistentStore::ScratchLease live =
            gap_store.acquireScratchLease();
        RL_CHECK(live.valid());
        memset(live.data(), 0xa5, live.capacity());
        RL_CHECK_EQ(
            gap_store.releaseIdleScratchBackingForOfflineProbe(),
            PersistentScratchBackingReleaseStatus::Busy);
        RL_CHECK(gap_store.scratchBackingAllocatedForTesting());
        RL_CHECK_EQ(gap_store.scratchFreeCountForTesting(), 0U);
        live.release();
        RL_CHECK(gap_store.fillIdleScratchBackingForTesting(0xa5));
        RL_CHECK_EQ(
            gap_store.releaseIdleScratchBackingForOfflineProbe(),
            PersistentScratchBackingReleaseStatus::Released);
        RL_CHECK(!gap_store.scratchBackingAllocatedForTesting());
        RL_CHECK_EQ(gap_store.scratchFreeCountForTesting(), 1U);
        RL_CHECK(gap_store.lastScratchFreeWasZeroForTesting());
        RL_CHECK(gap_store.loaded());
        RL_CHECK(!gap_store.quarantined());
        RL_CHECK_EQ(gap_store.activeSlot(), active_slot_before);
        RL_CHECK_EQ(
            gap_store.releaseIdleScratchBackingForOfflineProbe(),
            PersistentScratchBackingReleaseStatus::AlreadyReleased);
        RL_CHECK_EQ(gap_store.scratchFreeCountForTesting(), 1U);

        gap_store.forceScratchAllocationFailureForTesting(true);
        RL_CHECK(!gap_store.acquireScratchLease().valid());
        RL_CHECK(!gap_store.scratchBackingAllocatedForTesting());
        RL_CHECK_EQ(gap_store.scratchAllocationCountForTesting(), 1U);
        RL_CHECK(gap_store.loaded());
        RL_CHECK_EQ(gap_store.activeSlot(), active_slot_before);
        gap_store.forceScratchAllocationFailureForTesting(false);
        AtomicPersistentStore::ScratchLease reacquired_gap =
            gap_store.acquireScratchLease();
        RL_CHECK(reacquired_gap.valid());
        RL_CHECK(scratchWorkspaceIsZero(reacquired_gap));
        RL_CHECK_EQ(gap_store.scratchAllocationCountForTesting(), 2U);
        clearPersistentState(gap_state);
        RL_CHECK_EQ(gap_store.load(
                        gap_blobs, gap_state, reacquired_gap),
                    StateCodecStatus::Ok);
        RL_CHECK_EQ(gap_state.board_revision, 77U);
        RL_CHECK_EQ(gap_store.activeSlot(), active_slot_before);
    }

    AtomicPersistentStore store;
    AtomicPersistentStore other_store;
    EmptyStateBlobs blobs;
    PersistentState state;
    memset(&state, 0x5a, sizeof(state));

    AtomicPersistentStore::ScratchLease invalid;
    RL_CHECK(!invalid.valid());
    RL_CHECK(invalid.data() == nullptr);
    RL_CHECK_EQ(invalid.capacity(), 0U);
    invalid.release();
    RL_CHECK(!invalid.valid());

    {
        AtomicPersistentStore::ScratchLease lease =
            store.acquireScratchLease();
        RL_CHECK(lease.valid());
        RL_CHECK_EQ(lease.capacity(), kPersistentImageMaximumBytes);
        memset(lease.data(), 0xa5, lease.capacity());
        AtomicPersistentStore::ScratchLease rejected =
            store.acquireScratchLease();
        RL_CHECK(!rejected.valid());
        // A store call that omits the exact active capability must neither use
        // nor scrub a caller-owned workspace, but rejected load must still
        // clear its output so stale authorization state cannot survive.
        RL_CHECK_EQ(store.load(blobs, state), StateCodecStatus::ResourceLimit);
        uint8_t aggregate = 0;
        for (size_t index = 0; index < lease.capacity(); ++index) {
            aggregate = static_cast<uint8_t>(aggregate | lease.data()[index]);
        }
        RL_CHECK_EQ(aggregate, 0xa5U);
        aggregate = 0;
        const uint8_t *state_bytes =
            reinterpret_cast<const uint8_t *>(&state);
        for (size_t index = 0; index < sizeof(state); ++index) {
            aggregate = static_cast<uint8_t>(aggregate | state_bytes[index]);
        }
        RL_CHECK_EQ(aggregate, 0U);

        initializeEmptyState(state, 7);
        const uint64_t generation_before = state.storage_generation;
        RL_CHECK_EQ(store.commit(blobs, state),
                    StateCodecStatus::ResourceLimit);
        RL_CHECK_EQ(state.storage_generation, generation_before);

        AtomicPersistentStore::ScratchLease default_lease;
        memset(&state, 0x5a, sizeof(state));
        RL_CHECK_EQ(store.load(blobs, state, default_lease),
                    StateCodecStatus::InvalidArgument);
        aggregate = 0;
        state_bytes = reinterpret_cast<const uint8_t *>(&state);
        for (size_t index = 0; index < sizeof(state); ++index) {
            aggregate = static_cast<uint8_t>(aggregate | state_bytes[index]);
        }
        RL_CHECK_EQ(aggregate, 0U);

        AtomicPersistentStore::ScratchLease wrong_owner =
            other_store.acquireScratchLease();
        RL_CHECK(wrong_owner.valid());
        initializeEmptyState(state, 8);
        const uint64_t wrong_generation = state.storage_generation;
        const uint64_t wrong_epoch = state.board_epoch;
        RL_CHECK_EQ(store.commit(blobs, state, wrong_owner),
                    StateCodecStatus::InvalidArgument);
        RL_CHECK_EQ(state.storage_generation, wrong_generation);
        RL_CHECK_EQ(state.board_epoch, wrong_epoch);

        AtomicPersistentStore::ScratchLease moved = std::move(wrong_owner);
        RL_CHECK(moved.valid());
        RL_CHECK(!wrong_owner.valid());
        RL_CHECK(wrong_owner.data() == nullptr);
        RL_CHECK_EQ(wrong_owner.capacity(), 0U);
        wrong_owner.release();
        memset(&state, 0x5a, sizeof(state));
        RL_CHECK_EQ(store.load(blobs, state, wrong_owner),
                    StateCodecStatus::InvalidArgument);
        aggregate = 0;
        state_bytes = reinterpret_cast<const uint8_t *>(&state);
        for (size_t index = 0; index < sizeof(state); ++index) {
            aggregate = static_cast<uint8_t>(aggregate | state_bytes[index]);
        }
        RL_CHECK_EQ(aggregate, 0U);

        RL_CHECK_EQ(store.load(blobs, state, lease), StateCodecStatus::Empty);
        aggregate = 0;
        for (size_t index = 0; index < lease.capacity(); ++index) {
            aggregate = static_cast<uint8_t>(aggregate | lease.data()[index]);
        }
        RL_CHECK_EQ(aggregate, 0U);
        memset(lease.data(), 0xa5, lease.capacity());
    }
    AtomicPersistentStore::ScratchLease reacquired =
        store.acquireScratchLease();
    RL_CHECK(reacquired.valid());
    uint8_t aggregate = 0;
    for (size_t index = 0; index < reacquired.capacity(); ++index) {
        aggregate = static_cast<uint8_t>(aggregate | reacquired.data()[index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    reacquired.release();
    RL_CHECK(!reacquired.valid());
    RL_CHECK(reacquired.data() == nullptr);
    RL_CHECK_EQ(reacquired.capacity(), 0U);
    AtomicPersistentStore::ScratchLease other_reacquired =
        other_store.acquireScratchLease();
    RL_CHECK(other_reacquired.valid());
    RL_CHECK(scratchWorkspaceIsZero(other_reacquired));
    other_reacquired.release();

    // Move assignment is a two-store ownership transfer: it must first wipe
    // and release the destination's old store, then exclusively adopt the
    // source store without leaving either owner stuck or exposing stale bytes.
    AtomicPersistentStore move_store_a;
    AtomicPersistentStore move_store_b;
    AtomicPersistentStore::ScratchLease move_a =
        move_store_a.acquireScratchLease();
    AtomicPersistentStore::ScratchLease move_b =
        move_store_b.acquireScratchLease();
    RL_CHECK(move_a.valid() && move_b.valid());
    memset(move_a.data(), 0xa5, move_a.capacity());
    memset(move_b.data(), 0x5a, move_b.capacity());
    uint8_t *const released_a_workspace = move_a.data();
    uint8_t *const adopted_b_workspace = move_b.data();
    move_a = std::move(move_b);
    RL_CHECK(move_a.valid());
    RL_CHECK(!move_b.valid());
    RL_CHECK(move_b.data() == nullptr);
    RL_CHECK_EQ(move_b.capacity(), 0U);
    aggregate = 0;
    for (size_t index = 0; index < kPersistentImageMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(
            aggregate | released_a_workspace[index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    RL_CHECK(move_a.data() == adopted_b_workspace);

    AtomicPersistentStore::ScratchLease released_a =
        move_store_a.acquireScratchLease();
    RL_CHECK(released_a.valid());
    RL_CHECK(scratchWorkspaceIsZero(released_a));
    RL_CHECK(!move_store_b.acquireScratchLease().valid());
    released_a.release();

    move_a.release();
    RL_CHECK(!move_a.valid());
    aggregate = 0;
    for (size_t index = 0; index < kPersistentImageMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(
            aggregate | adopted_b_workspace[index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    AtomicPersistentStore::ScratchLease released_b =
        move_store_b.acquireScratchLease();
    RL_CHECK(released_b.valid());
    RL_CHECK(scratchWorkspaceIsZero(released_b));
    released_b.release();

    AtomicPersistentStore::ScratchLease move_to_invalid =
        move_store_a.acquireScratchLease();
    RL_CHECK(move_to_invalid.valid());
    memset(move_to_invalid.data(), 0xa5, move_to_invalid.capacity());
    uint8_t *const invalidated_workspace = move_to_invalid.data();
    AtomicPersistentStore::ScratchLease empty_source;
    move_to_invalid = std::move(empty_source);
    RL_CHECK(!move_to_invalid.valid());
    aggregate = 0;
    for (size_t index = 0; index < kPersistentImageMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(
            aggregate | invalidated_workspace[index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    AtomicPersistentStore::ScratchLease after_invalid_move =
        move_store_a.acquireScratchLease();
    RL_CHECK(after_invalid_move.valid());
    RL_CHECK(scratchWorkspaceIsZero(after_invalid_move));
    after_invalid_move.release();

    // All store-operation exits wipe the borrowed buffer and leave the lease
    // releasable/reacquirable, including write rejection, failed readback,
    // mismatched readback, and a successful durable commit.
    RL_CHECK(exercisePersistentCommitCleanup(
        EncodedStateBlobs::CommitFault::RejectWrite,
        StateCodecStatus::IoFailure));
    RL_CHECK(exercisePersistentCommitCleanup(
        EncodedStateBlobs::CommitFault::FailReadback,
        StateCodecStatus::IoFailure));
    RL_CHECK(exercisePersistentCommitCleanup(
        EncodedStateBlobs::CommitFault::CorruptReadback,
        StateCodecStatus::ReadbackFailure));
    RL_CHECK(exercisePersistentCommitCleanup(
        EncodedStateBlobs::CommitFault::None,
        StateCodecStatus::Ok));

    // Early commit rejection before encoding and load I/O failure are also
    // terminal workspace exits. Failed load must additionally erase a prior
    // decoded output so authorization data cannot survive an error.
    {
        AtomicPersistentStore early_store;
        EncodedStateBlobs early_blobs;
        PersistentState early_state = {};
        initializeEmptyState(early_state, 42);
        RL_CHECK(early_blobs.initialize(early_state));
        AtomicPersistentStore::ScratchLease early_lease =
            early_store.acquireScratchLease();
        RL_CHECK_EQ(early_store.load(
                        early_blobs, early_state, early_lease),
                    StateCodecStatus::Ok);
        memset(early_lease.data(), 0xa5, early_lease.capacity());
        early_state.storage_generation = UINT64_MAX;
        RL_CHECK_EQ(early_store.commit(
                        early_blobs, early_state, early_lease),
                    StateCodecStatus::GenerationExhausted);
        RL_CHECK(scratchWorkspaceIsZero(early_lease));
        early_lease.release();
        AtomicPersistentStore::ScratchLease early_reacquired =
            early_store.acquireScratchLease();
        RL_CHECK(early_reacquired.valid());
        RL_CHECK(scratchWorkspaceIsZero(early_reacquired));
    }
    {
        AtomicPersistentStore read_fail_store;
        EncodedStateBlobs read_fail_blobs;
        PersistentState read_fail_state = {};
        initializeEmptyState(read_fail_state, 43);
        RL_CHECK(read_fail_blobs.initialize(read_fail_state));
        AtomicPersistentStore::ScratchLease read_fail_lease =
            read_fail_store.acquireScratchLease();
        memset(read_fail_lease.data(), 0xa5, read_fail_lease.capacity());
        memset(&read_fail_state, 0x5a, sizeof(read_fail_state));
        read_fail_blobs.fail_read_slot = 0;
        RL_CHECK_EQ(read_fail_store.load(
                        read_fail_blobs, read_fail_state, read_fail_lease),
                    StateCodecStatus::IoFailure);
        RL_CHECK(scratchWorkspaceIsZero(read_fail_lease));
        uint8_t state_aggregate = 0;
        const uint8_t *const state_bytes =
            reinterpret_cast<const uint8_t *>(&read_fail_state);
        for (size_t index = 0; index < sizeof(read_fail_state); ++index) {
            state_aggregate = static_cast<uint8_t>(
                state_aggregate | state_bytes[index]);
        }
        RL_CHECK_EQ(state_aggregate, 0U);
        read_fail_lease.release();
        AtomicPersistentStore::ScratchLease read_fail_reacquired =
            read_fail_store.acquireScratchLease();
        RL_CHECK(read_fail_reacquired.valid());
        RL_CHECK(scratchWorkspaceIsZero(read_fail_reacquired));
    }

    // A setup-return/reboot-shaped scope destroys the lease, releasing the
    // store before a fresh boot-local borrower is constructed.
    AtomicPersistentStore setup_return_store;
    uint8_t *setup_return_workspace = nullptr;
    {
        AtomicPersistentStore::ScratchLease setup_lease =
            setup_return_store.acquireScratchLease();
        RL_CHECK(setup_lease.valid());
        memset(setup_lease.data(), 0xa5, setup_lease.capacity());
        setup_return_workspace = setup_lease.data();
    }
    aggregate = 0;
    for (size_t index = 0; index < kPersistentImageMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(
            aggregate | setup_return_workspace[index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    AtomicPersistentStore::ScratchLease after_setup_return =
        setup_return_store.acquireScratchLease();
    RL_CHECK(after_setup_return.valid());
    RL_CHECK(scratchWorkspaceIsZero(after_setup_return));
    after_setup_return.release();
    AtomicPersistentStore rebooted_store;
    AtomicPersistentStore::ScratchLease after_reboot =
        rebooted_store.acquireScratchLease();
    RL_CHECK(after_reboot.valid());
    RL_CHECK(scratchWorkspaceIsZero(after_reboot));
    after_reboot.release();

    // This is the exact primitive pair used by ProductionOtaBootGuard's
    // failure-only scope guard. Verify that credential-bearing decoded state
    // and the lease capability are both revoked before reacquisition.
    AtomicPersistentStore terminal_store;
    PersistentState terminal_state;
    memset(&terminal_state, 0x5a, sizeof(terminal_state));
    AtomicPersistentStore::ScratchLease terminal_lease =
        terminal_store.acquireScratchLease();
    RL_CHECK(terminal_lease.valid());
    memset(terminal_lease.data(), 0xa5, terminal_lease.capacity());
    uint8_t *const terminal_workspace = terminal_lease.data();
    clearPersistentState(terminal_state);
    terminal_lease.release();
    uint8_t terminal_state_aggregate = 0;
    const uint8_t *const terminal_state_bytes =
        reinterpret_cast<const uint8_t *>(&terminal_state);
    for (size_t index = 0; index < sizeof(terminal_state); ++index) {
        terminal_state_aggregate = static_cast<uint8_t>(
            terminal_state_aggregate | terminal_state_bytes[index]);
    }
    RL_CHECK_EQ(terminal_state_aggregate, 0U);
    RL_CHECK(!terminal_lease.valid());
    RL_CHECK(terminal_lease.data() == nullptr);
    RL_CHECK_EQ(terminal_lease.capacity(), 0U);
    aggregate = 0;
    for (size_t index = 0; index < kPersistentImageMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(
            aggregate | terminal_workspace[index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    AtomicPersistentStore::ScratchLease terminal_reacquired =
        terminal_store.acquireScratchLease();
    RL_CHECK(terminal_reacquired.valid());
    RL_CHECK(scratchWorkspaceIsZero(terminal_reacquired));
    terminal_reacquired.release();

    // Role-2 stored-STA mode must retain only an owned, fixed-size credential
    // snapshot. The full decoded state can be scrubbed immediately while the
    // same exact SSID/PSK remains available for later reconnect attempts.
    // Explicit shutdown and destruction both wipe the snapshot, independently
    // of the codec scratch lease's release/reacquisition lifecycle.
    AtomicPersistentStore stored_sta_store;
    AtomicPersistentStore::ScratchLease stored_sta_scratch =
        stored_sta_store.acquireScratchLease();
    RL_CHECK(stored_sta_scratch.valid());
    memset(stored_sta_scratch.data(), 0xa5,
           stored_sta_scratch.capacity());
    uint8_t *const stored_sta_workspace = stored_sta_scratch.data();

    PersistentState stored_sta_state = {};
    static const uint8_t stored_sta_ssid[] = {
        'R', 'a', 'n', 'g', 'e', 'L', 'i', 'n', 'k', '-', 'R', '2'
    };
    static const uint8_t stored_sta_psk[] = {
        'r', 'o', 'l', 'e', '2', '-', 's', 'e', 'c', 'r', 'e', 't'
    };
    stored_sta_state.provisioning.wifi_provisioned = true;
    stored_sta_state.provisioning.wifi_ssid_length =
        static_cast<uint8_t>(sizeof(stored_sta_ssid));
    stored_sta_state.provisioning.wifi_psk_length =
        static_cast<uint8_t>(sizeof(stored_sta_psk));
    memcpy(stored_sta_state.provisioning.wifi_ssid, stored_sta_ssid,
           sizeof(stored_sta_ssid));
    memcpy(stored_sta_state.provisioning.wifi_psk, stored_sta_psk,
           sizeof(stored_sta_psk));

    using StoredStaCredentials = detail::StoredStaCredentials;
    alignas(StoredStaCredentials)
        uint8_t stored_sta_owner_storage[sizeof(StoredStaCredentials)] = {};
    StoredStaCredentials *stored_sta_owner =
        new (stored_sta_owner_storage) StoredStaCredentials();
    RL_CHECK(!stored_sta_owner->valid());
    PersistentState invalid_stored_sta_state = {};
    invalid_stored_sta_state.provisioning.wifi_provisioned = true;
    memset(invalid_stored_sta_state.provisioning.wifi_ssid, 0x5a,
           sizeof(invalid_stored_sta_state.provisioning.wifi_ssid));
    memset(invalid_stored_sta_state.provisioning.wifi_psk, 0x5a,
           sizeof(invalid_stored_sta_state.provisioning.wifi_psk));
    RL_CHECK(!stored_sta_owner->capture(invalid_stored_sta_state));
    aggregate = 0;
    for (size_t index = 0; index < kPersistentWifiSsidMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(aggregate |
            stored_sta_owner->testOnlySsidStorage()[index]);
    }
    for (size_t index = 0; index < kPersistentWifiPskMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(aggregate |
            stored_sta_owner->testOnlyPskStorage()[index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    RL_CHECK(stored_sta_owner->capture(stored_sta_state));
    RL_CHECK(stored_sta_owner->valid());
    const size_t stored_ssid_offset = static_cast<size_t>(
        stored_sta_owner->testOnlySsidStorage() - stored_sta_owner_storage);
    const size_t stored_psk_offset = static_cast<size_t>(
        stored_sta_owner->testOnlyPskStorage() - stored_sta_owner_storage);

    clearPersistentState(stored_sta_state);
    uint8_t stored_state_aggregate = 0;
    const uint8_t *const stored_state_bytes =
        reinterpret_cast<const uint8_t *>(&stored_sta_state);
    for (size_t index = 0; index < sizeof(stored_sta_state); ++index) {
        stored_state_aggregate = static_cast<uint8_t>(
            stored_state_aggregate | stored_state_bytes[index]);
    }
    RL_CHECK_EQ(stored_state_aggregate, 0U);

    uint8_t copied_ssid[kPersistentWifiSsidMaximumBytes];
    uint8_t copied_psk[kPersistentWifiPskMaximumBytes];
    uint8_t copied_ssid_length = 0;
    uint8_t copied_psk_length = 0;
    for (uint8_t attempt = 0; attempt < 2; ++attempt) {
        memset(copied_ssid, 0xa5, sizeof(copied_ssid));
        memset(copied_psk, 0xa5, sizeof(copied_psk));
        RL_CHECK(stored_sta_owner->copyTo(
            copied_ssid, sizeof(copied_ssid), copied_ssid_length,
            copied_psk, sizeof(copied_psk), copied_psk_length));
        RL_CHECK_EQ(copied_ssid_length, sizeof(stored_sta_ssid));
        RL_CHECK_EQ(copied_psk_length, sizeof(stored_sta_psk));
        RL_CHECK(memcmp(copied_ssid, stored_sta_ssid,
                        sizeof(stored_sta_ssid)) == 0);
        RL_CHECK(memcmp(copied_psk, stored_sta_psk,
                        sizeof(stored_sta_psk)) == 0);
        for (size_t index = sizeof(stored_sta_ssid);
             index < sizeof(copied_ssid); ++index) {
            RL_CHECK_EQ(copied_ssid[index], 0U);
        }
        for (size_t index = sizeof(stored_sta_psk);
             index < sizeof(copied_psk); ++index) {
            RL_CHECK_EQ(copied_psk[index], 0U);
        }
        if (attempt == 0) {
            // Model esp_wifi_set_config/start/connect rejecting the first
            // materialized config. Only the attempt-local copy is scrubbed;
            // the owner remains valid so a later loop() attempt can replay it
            // after the original PersistentState has already been cleared.
            CryptoProvider::secureZero(copied_ssid, sizeof(copied_ssid));
            CryptoProvider::secureZero(copied_psk, sizeof(copied_psk));
            RL_CHECK(stored_sta_owner->valid());
        }
    }

    stored_sta_owner->clear();
    RL_CHECK(!stored_sta_owner->valid());
    aggregate = 0;
    for (size_t index = 0; index < kPersistentWifiSsidMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(aggregate |
            stored_sta_owner_storage[stored_ssid_offset + index]);
    }
    for (size_t index = 0; index < kPersistentWifiPskMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(aggregate |
            stored_sta_owner_storage[stored_psk_offset + index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    copied_ssid_length = 0xa5;
    copied_psk_length = 0xa5;
    RL_CHECK(!stored_sta_owner->copyTo(
        copied_ssid, sizeof(copied_ssid), copied_ssid_length,
        copied_psk, sizeof(copied_psk), copied_psk_length));
    RL_CHECK_EQ(copied_ssid_length, 0U);
    RL_CHECK_EQ(copied_psk_length, 0U);
    aggregate = 0;
    for (uint8_t byte : copied_ssid) aggregate |= byte;
    for (uint8_t byte : copied_psk) aggregate |= byte;
    RL_CHECK_EQ(aggregate, 0U);

    stored_sta_state.provisioning.wifi_provisioned = true;
    stored_sta_state.provisioning.wifi_ssid_length =
        static_cast<uint8_t>(sizeof(stored_sta_ssid));
    stored_sta_state.provisioning.wifi_psk_length =
        static_cast<uint8_t>(sizeof(stored_sta_psk));
    memcpy(stored_sta_state.provisioning.wifi_ssid, stored_sta_ssid,
           sizeof(stored_sta_ssid));
    memcpy(stored_sta_state.provisioning.wifi_psk, stored_sta_psk,
           sizeof(stored_sta_psk));
    RL_CHECK(stored_sta_owner->capture(stored_sta_state));
    stored_sta_owner->~StoredStaCredentials();
    aggregate = 0;
    for (size_t index = 0; index < kPersistentWifiSsidMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(aggregate |
            stored_sta_owner_storage[stored_ssid_offset + index]);
    }
    for (size_t index = 0; index < kPersistentWifiPskMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(aggregate |
            stored_sta_owner_storage[stored_psk_offset + index]);
    }
    RL_CHECK_EQ(aggregate, 0U);

    stored_sta_scratch.release();
    RL_CHECK(!stored_sta_scratch.valid());
    aggregate = 0;
    for (size_t index = 0; index < kPersistentImageMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(
            aggregate | stored_sta_workspace[index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    AtomicPersistentStore::ScratchLease stored_sta_reacquired =
        stored_sta_store.acquireScratchLease();
    RL_CHECK(stored_sta_reacquired.valid());
    RL_CHECK(scratchWorkspaceIsZero(stored_sta_reacquired));
    stored_sta_reacquired.release();

    initializeEmptyState(state, 9);
    state.storage_generation = 1;
    EncodedStateBlobs encoded;
    RL_CHECK(encoded.initialize(state));
    clearPersistentState(state);
#if defined(RANGELINK_PHASE2_C3_STANDALONE)
    tracked_cpp_allocations = 0;
    track_cpp_allocations = true;
#endif
    const StateCodecStatus loaded = other_store.load(encoded, state);
#if defined(RANGELINK_PHASE2_C3_STANDALONE)
    track_cpp_allocations = false;
    RL_CHECK_EQ(tracked_cpp_allocations, 0U);
#endif
    RL_CHECK_EQ(loaded, StateCodecStatus::Ok);
    RL_CHECK_EQ(state.storage_generation, 1U);

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    // An ordinary store operation also owns the state transition. The gap
    // cannot race the read, free its live buffer, or convert the operation's
    // eventual Idle restore into an authorization bypass.
    {
        AtomicPersistentStore operation_store;
        BlockingEmptyStateBlobs operation_blobs;
        PersistentState operation_state = {};
        StateCodecStatus operation_status =
            StateCodecStatus::InvalidArgument;
        std::thread operation([&] {
            operation_status = operation_store.load(
                operation_blobs, operation_state);
        });
        operation_blobs.awaitEntry();
        RL_CHECK_EQ(
            operation_store.releaseIdleScratchBackingForOfflineProbe(),
            PersistentScratchBackingReleaseStatus::Busy);
        RL_CHECK(operation_store.scratchBackingAllocatedForTesting());
        operation_blobs.continueOperation();
        operation.join();
        RL_CHECK_EQ(operation_status, StateCodecStatus::Empty);
        RL_CHECK_EQ(
            operation_store.releaseIdleScratchBackingForOfflineProbe(),
            PersistentScratchBackingReleaseStatus::InvalidState);
        RL_CHECK(operation_store.scratchBackingAllocatedForTesting());
    }

    // Release racing a store operation becomes a release-pending state. The
    // operation owns the scratch until it exits, then performs the deferred
    // full wipe and returns the store to Idle without an orphaned lease.
    AtomicPersistentStore racing_store;
    BlockingEmptyStateBlobs blocking;
    AtomicPersistentStore::ScratchLease racing_lease =
        racing_store.acquireScratchLease();
    RL_CHECK(racing_lease.valid());
    memset(racing_lease.data(), 0xa5, racing_lease.capacity());
    uint8_t *const racing_workspace = racing_lease.data();
    PersistentState racing_state = {};
    StateCodecStatus racing_status = StateCodecStatus::InvalidArgument;
    std::thread operation([&] {
        racing_status = racing_store.load(
            blocking, racing_state, racing_lease);
    });
    blocking.awaitEntry();
    RL_CHECK_EQ(
        racing_store.releaseIdleScratchBackingForOfflineProbe(),
        PersistentScratchBackingReleaseStatus::Busy);
    racing_lease.release();
    RL_CHECK(!racing_lease.valid());
    blocking.continueOperation();
    operation.join();
    RL_CHECK_EQ(racing_status, StateCodecStatus::Empty);
    aggregate = 0;
    for (size_t index = 0; index < kPersistentImageMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(
            aggregate | racing_workspace[index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    AtomicPersistentStore::ScratchLease after_race =
        racing_store.acquireScratchLease();
    RL_CHECK(after_race.valid());
    aggregate = 0;
    for (size_t index = 0; index < after_race.capacity(); ++index) {
        aggregate = static_cast<uint8_t>(aggregate | after_race.data()[index]);
    }
    RL_CHECK_EQ(aggregate, 0U);
    after_race.release();

    // Stress the opposite edge: once the operation has acquired
    // LeaseStoreOperation, let completion and release run concurrently. This
    // catches an orphaned LeaseOwned state if release is implemented as two
    // non-retrying CAS operations around the operation's completion.
    for (size_t attempt = 0; attempt < 64; ++attempt) {
        AtomicPersistentStore contested_store;
        BlockingEmptyStateBlobs contested_blobs;
        AtomicPersistentStore::ScratchLease contested_lease =
            contested_store.acquireScratchLease();
        RL_CHECK(contested_lease.valid());
        memset(contested_lease.data(), 0xa5, contested_lease.capacity());
        uint8_t *const contested_workspace = contested_lease.data();
        PersistentState contested_state = {};
        StateCodecStatus contested_status = StateCodecStatus::InvalidArgument;
        std::thread contested_operation([&] {
            contested_status = contested_store.load(
                contested_blobs, contested_state, contested_lease);
        });
        contested_blobs.awaitEntry();
        std::thread contested_release([&] { contested_lease.release(); });
        contested_blobs.continueOperation();
        contested_release.join();
        contested_operation.join();
        RL_CHECK_EQ(contested_status, StateCodecStatus::Empty);
        aggregate = 0;
        for (size_t index = 0; index < kPersistentImageMaximumBytes; ++index) {
            aggregate = static_cast<uint8_t>(
                aggregate | contested_workspace[index]);
        }
        RL_CHECK_EQ(aggregate, 0U);
        AtomicPersistentStore::ScratchLease recovered =
            contested_store.acquireScratchLease();
        RL_CHECK(recovered.valid());
        aggregate = 0;
        for (size_t index = 0; index < recovered.capacity(); ++index) {
            aggregate = static_cast<uint8_t>(
                aggregate | recovered.data()[index]);
        }
        RL_CHECK_EQ(aggregate, 0U);
    }
#endif
    return true;
}

#if defined(RANGELINK_PHASE2_C3_STANDALONE)
int main() {
    if (!testOtaManifestV2TransactionContract()) return 1;
    if (!testOtaCoordinatorCutPoints()) return 1;
    if (!testMigrationLifecycleLatch()) return 1;
    if (!testOtaCoordinatorObservationBound()) return 1;
    if (!testOtaCoordinatorFailureMatrix()) return 1;
    if (!testOtaInstallerContractGate()) return 1;
    if (!testLegacyOtaCompatibilityBridge()) return 1;
    if (!testAtomicPersistentScratchLease()) return 1;
    return 0;
}
#endif
