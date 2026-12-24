#include "test_support.h"

#include <stdio.h>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/legacy_ota_bridge.h"
#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/ota_reconciliation.h"
#include "rangelink_production/platform_role1_migration_boot_reconciler.h"
#include "rangelink_production/role1_replay_floor_catchup.h"

using namespace rangelink::production;

namespace {

Role1MigrationTransportJournalWorkingSet &journalWorkingSet() {
    static Role1MigrationTransportJournalWorkingSet working;
    return working;
}

Role1MigrationBootWorkingSet &bootWorkingSet() {
    static Role1MigrationBootWorkingSet working;
    return working;
}

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 13U);
    }
}

bool imageDigest(
    const uint8_t *bytes,
    size_t length,
    uint8_t output[kV5DigestBytes]
) {
    const ByteSpan span = {bytes, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

bool convertPersistentV4ImageToV3(
    const uint8_t *v4,
    size_t v4_length,
    uint8_t *v3,
    size_t capacity,
    size_t &v3_length
) {
    constexpr size_t kHeaderBytes = 40;
    constexpr size_t kV4RegistrationBytes = 292;
    constexpr size_t kV3RegistrationBytes = 291;
    constexpr size_t kRequestResultBytes = 121;
    constexpr size_t kLanOperationResultBytes = 81;
    constexpr size_t kRemovedBytes = kPersistentRegistrationCapacity +
        kPersistentLanOperationCacheCapacity * kLanOperationResultBytes;
    v3_length = 0;
    if (v4 == nullptr || v3 == nullptr ||
        v4_length != kLegacyPersistentV4EncodedBytes ||
        capacity < kLegacyPersistentV3EncodedBytes ||
        v4_length <= kRemovedBytes) {
        return false;
    }

    memcpy(v3, v4, kHeaderBytes);
    size_t source = kHeaderBytes;
    size_t target = kHeaderBytes;
    memcpy(v3 + target, v4 + source, 8);
    source += 8;
    target += 8;
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        memcpy(v3 + target, v4 + source, 2);
        source += 3;
        target += 2;
        memcpy(v3 + target, v4 + source, kV3RegistrationBytes - 2U);
        source += kV4RegistrationBytes - 3U;
        target += kV3RegistrationBytes - 2U;
    }
    const size_t request_bytes =
        kPersistentRequestCacheCapacity * kRequestResultBytes;
    memcpy(v3 + target, v4 + source, request_bytes);
    source += request_bytes +
        kPersistentLanOperationCacheCapacity * kLanOperationResultBytes;
    target += request_bytes;
    memcpy(v3 + target, v4 + source, v4_length - source);
    target += v4_length - source;

    v3_length = target;
    writeLe16(v3 + 4, kPersistentSchemaVersionV3);
    writeLe32(v3 + 8, static_cast<uint32_t>(v3_length));
    writeLe32(v3 + 12, static_cast<uint32_t>(v3_length - kHeaderBytes));
    memset(v3 + 32, 0, 4);
    writeLe32(v3 + 32, crc32(v3, v3_length));
    return v3_length == kLegacyPersistentV3EncodedBytes;
}

class StateMemoryStore final : public StateBlobStore {
public:
    StateMemoryStore()
        : write_calls(0), fault_write(0), tear_fault(false),
          store_then_fail(false) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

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
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        if (write_calls == fault_write) {
            const size_t stored = tear_fault ? length / 2U : length;
            memcpy(images[slot], input, stored);
            lengths[slot] = stored;
            return !store_then_fail;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kPersistentImageMaximumBytes];
    size_t lengths[2];
    size_t write_calls;
    size_t fault_write;
    bool tear_fault;
    bool store_then_fail;
};

class CapsuleMemoryStore final : public V5CapsuleBlobStore {
public:
    CapsuleMemoryStore()
        : write_calls(0), fault_write(0), tear_fault(false),
          store_then_fail(false) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readCapsuleSlot(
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

    bool writeCapsuleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        if (write_calls == fault_write) {
            const size_t stored = tear_fault ? length / 2U : length;
            memcpy(images[slot], input, stored);
            lengths[slot] = stored;
            return !store_then_fail;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kV5CapsuleMaximumBytes];
    size_t lengths[2];
    size_t write_calls;
    size_t fault_write;
    bool tear_fault;
    bool store_then_fail;
};

class AuthorityMemoryStore final : public MigrationAuthorityBlobStore {
public:
    AuthorityMemoryStore()
        : write_calls(0), fault_write(0), tear_fault(false),
          store_then_fail(false) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readAuthoritySlot(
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

    bool writeAuthoritySlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        if (write_calls == fault_write) {
            const size_t stored = tear_fault ? length / 2U : length;
            memcpy(images[slot], input, stored);
            lengths[slot] = stored;
            return !store_then_fail;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    bool put(uint8_t slot, const MigrationAuthorityRecord &record) {
        return slot <= 1U && encodeMigrationAuthority(
            record, images[slot], sizeof(images[slot]), lengths[slot]) ==
            MigrationAuthorityStatus::Ok;
    }

    uint8_t images[2][kMigrationAuthorityRecordBytes];
    size_t lengths[2];
    size_t write_calls;
    size_t fault_write;
    bool tear_fault;
    bool store_then_fail;
};

class CommitJournalMemoryStore final
    : public MigrationAuthorityCommitJournal {
public:
    CommitJournalMemoryStore()
        : write_calls(0), fault_write(0), tear_fault(false),
          store_then_fail(false) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readCommitSlot(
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

    bool writeCommitSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        if (write_calls == fault_write) {
            const size_t stored = tear_fault ? length / 2U : length;
            memcpy(images[slot], input, stored);
            lengths[slot] = stored;
            return !store_then_fail;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    bool put(uint8_t slot, const MigrationAuthorityCommitRecord &record) {
        return slot <= 1U && encodeMigrationAuthorityCommit(
            record, images[slot], sizeof(images[slot]), lengths[slot]) ==
            MigrationAuthorityStatus::Ok;
    }

    uint8_t images[2][kMigrationAuthorityCommitRecordBytes];
    size_t lengths[2];
    size_t write_calls;
    size_t fault_write;
    bool tear_fault;
    bool store_then_fail;
};

class LifecycleMemoryStore final : public MigrationLifecycleBlobStore {
public:
    LifecycleMemoryStore()
        : write_calls(0), fault_write(0), fault_consumed(false) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readLifecycleSlot(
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

    bool writeLifecycleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        if (!fault_consumed && write_calls == fault_write) {
            fault_consumed = true;
            const size_t torn = length / 2U;
            memcpy(images[slot], input, torn);
            lengths[slot] = torn;
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kMigrationLifecycleRecordBytes];
    size_t lengths[2];
    size_t write_calls;
    size_t fault_write;
    bool fault_consumed;
};

class TransportJournalMemoryStore final
    : public Role1MigrationTransportJournalBlobStore {
public:
    TransportJournalMemoryStore()
        : write_calls(0), fault_write(0), fault_consumed(false) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readRole1MigrationTransportSlot(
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

    bool writeRole1MigrationTransportSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        if (!fault_consumed && write_calls == fault_write) {
            fault_consumed = true;
            const size_t torn = length / 2U;
            memcpy(images[slot], input, torn);
            lengths[slot] = torn;
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kRole1MigrationTransportJournalEncodedBytes];
    size_t lengths[2];
    size_t write_calls;
    size_t fault_write;
    bool fault_consumed;
};

class OtaJournalMemoryStore final : public OtaJournalBlobStore {
public:
    OtaJournalMemoryStore() {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
        memset(present, 0, sizeof(present));
    }

    OtaJournalStorageStatus readJournalSlot(
        OtaJournalStorageSlot slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        const size_t index = static_cast<size_t>(slot);
        if (index > 1U || output == nullptr) {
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
        const size_t index = static_cast<size_t>(slot);
        if (index > 1U || input == nullptr ||
            length != kOtaJournalEncodedBytes) {
            return OtaJournalStorageStatus::IoFailure;
        }
        memcpy(images[index], input, length);
        lengths[index] = length;
        present[index] = true;
        return OtaJournalStorageStatus::Ok;
    }

    bool putBoth(const OtaJournalRecord &record) {
        for (size_t index = 0; index < 2U; ++index) {
            if (encodeOtaJournal(
                    record, images[index], sizeof(images[index]),
                    lengths[index]) != OtaJournalStatus::Ok) {
                return false;
            }
            present[index] = true;
        }
        return true;
    }

    uint8_t images[2][kOtaJournalEncodedBytes];
    size_t lengths[2];
    bool present[2];
};

class NoopRole1InstallerPlatform final
    : public Role1RescueInstallerPlatformOps {
public:
    bool observeRunningPartition(OtaPartitionIdentity &) override {
        return false;
    }
    bool beginFlash(const OtaPartitionIdentity &, uint32_t) override {
        return false;
    }
    bool reserveFlash(const OtaPartitionIdentity &, uint32_t) override {
        return false;
    }
    bool armFlashMutation(const OtaPartitionIdentity &) override {
        return false;
    }
    bool writeFlash(uint32_t, const uint8_t *, size_t) override {
        return false;
    }
    bool finishFlash(uint8_t[32]) override { return false; }
    void abortFlash() override {}
    bool fullReadback(
        const OtaPartitionIdentity &,
        uint32_t,
        Role1RescueFullReadbackEvidence &
    ) override { return false; }
};

class RejectingFloorMerge final
    : public Role1MigrationReplayFloorMergeVerifier {
public:
    RejectingFloorMerge() : calls_(0) {}

    bool recoverOrConsumeReplayFloorMerge(
        const Role1MigrationReplayFloorExport &,
        Role1MigrationReplayFloorMergeObservation &
    ) override {
        ++calls_;
        return false;
    }

    size_t calls_;
};

class TestConsumedLiveRootVerifier final
    : public Role1MigrationConsumedLiveRootVerifier {
public:
    explicit TestConsumedLiveRootVerifier(bool accept)
        : accept_(accept), calls_(0),
          status_(accept
              ? Role1MigrationConsumedLiveRootStatus::Ok
              : Role1MigrationConsumedLiveRootStatus::AuthorityMismatch) {}

    bool verifyConsumedLiveRoots(
        const Role1MigrationTransportRecord &
    ) override {
        ++calls_;
        return accept_;
    }
    Role1MigrationConsumedLiveRootStatus lastStatus() const override {
        return status_;
    }

    bool accept_;
    size_t calls_;
    Role1MigrationConsumedLiveRootStatus status_;
};

class TestLifecycleVerifier final : public MigrationLifecycleVerifier {
public:
    TestLifecycleVerifier() : permit(true), calls(0) {}

    bool attestMigrationLifecycle(
        const MigrationLifecycleRootIdentity &expected,
        MigrationLifecycleState &state
    ) override {
        ++calls;
        if (!permit || expected.authority.phase !=
                MigrationPhase::RescueVerified) {
            return false;
        }
        state = MigrationLifecycleState::LegacyPermitted;
        return true;
    }

    bool attestPristineCompatibilityLifecycle(
        const uint8_t[16]
    ) override { return false; }

    bool recoverOrCommitRescueVerifiedReplayFloorCatchUp(
        Role1ReplayFloorLifecycleCatchUpPermit &permit_value,
        MigrationLifecycleState &state
    ) override {
        ++calls;
        if (!permit || !permit_value.valid()) return false;
        state = MigrationLifecycleState::LegacyPermitted;
        return true;
    }

    bool attestLegacyMutationAdmission(
        const MigrationLifecycleRootIdentity &,
        MigrationLegacyMutationAction,
        uint64_t,
        uint64_t,
        const MigrationLegacyJournalIdentity &
    ) override { return false; }

    bool permit;
    size_t calls;
};

class TestEvidenceVerifier final : public MigrationEvidenceVerifier {
public:
    TestEvidenceVerifier() : permit(true), calls(0) {}

    bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind kind,
        const MigrationAuthorityRecord &expected
    ) override {
        ++calls;
        return permit &&
            purpose == MigrationEvidencePurpose::CurrentRescueImage &&
            kind == MigrationReceiptKind::ParkedRescue &&
            expected.phase == MigrationPhase::RescueVerified &&
            expected.ota_journal.phase ==
                MigrationBoundOtaPhase::ParkedRescueConfirmed;
    }

    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &,
        OperationalInstallFreshness &freshness
    ) override {
        freshness = {};
        return false;
    }

    bool permit;
    size_t calls;
};

MigrationRescueIdentity imageIdentity(
    uint8_t slot,
    uint8_t digest_seed,
    uint64_t software_version
) {
    MigrationRescueIdentity image = {};
    image.partition_type = kMigrationAppPartitionType;
    image.partition_subtype = slot == 0U
        ? kMigrationOta0PartitionSubtype
        : kMigrationOta1PartitionSubtype;
    image.reader_abi = kMigrationV5ReaderAbi;
    image.partition_address = slot == 0U
        ? kMigrationOta0PartitionAddress
        : kMigrationOta1PartitionAddress;
    image.partition_size = kMigrationOperationalPartitionBytes;
    image.image_length = UINT32_C(0x00170000);
    image.secure_version = 7;
    image.software_version = software_version;
    fillBytes(image.image_sha256, sizeof(image.image_sha256), digest_seed);
    return image;
}

MigrationOtaJournalIdentity otaIdentity(
    uint64_t generation,
    MigrationBoundOtaPhase phase,
    uint8_t seed
) {
    MigrationOtaJournalIdentity identity = {};
    identity.generation = generation;
    identity.phase = phase;
    fillBytes(identity.transaction_digest,
              sizeof(identity.transaction_digest), seed);
    return identity;
}

OtaImageContract otaContractForMigrationImage(
    const MigrationRescueIdentity &image,
    OtaImageRole role
) {
    OtaImageContract contract = {};
    memcpy(contract.product_id, kRangeLinkOtaProductId,
           sizeof(contract.product_id));
    contract.role = role;
    contract.reader_abi = kRangeLinkOtaReaderAbi;
    contract.writer_schema = role == OtaImageRole::V5Operational
        ? kOtaV5StateSchemaVersion : kPersistentSchemaVersionV4;
    contract.readable_schema_mask = role == OtaImageRole::V5Operational
        ? otaReadableSchemaBit(kPersistentSchemaVersionV4) |
              otaReadableSchemaBit(kOtaV5StateSchemaVersion)
        : otaReadableSchemaBit(kPersistentSchemaVersionV3) |
              otaReadableSchemaBit(kPersistentSchemaVersionV4) |
              otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    contract.journal_abi = kRangeLinkOtaJournalAbi;
    contract.authority_abi = kRangeLinkMigrationAuthorityAbi;
    contract.partition.slot = image.partition_subtype ==
            kMigrationOta0PartitionSubtype
        ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
    contract.partition.address = image.partition_address;
    contract.partition.size = image.partition_size;
    contract.image_size = image.image_length;
    contract.verified_image_length = image.image_length;
    contract.software_version = image.software_version;
    contract.secure_version = image.secure_version;
    memcpy(contract.image_digest, image.image_sha256,
           sizeof(contract.image_digest));
    return contract;
}

OtaImageCapabilityBinding capabilityForContract(
    const OtaImageContract &contract
) {
    OtaImageCapabilityBinding capability = {};
    memcpy(capability.product_id, contract.product_id,
           sizeof(capability.product_id));
    capability.role = contract.role;
    capability.reader_abi = contract.reader_abi;
    capability.writer_schema = contract.writer_schema;
    capability.readable_schema_mask = contract.readable_schema_mask;
    capability.journal_abi = contract.journal_abi;
    capability.authority_abi = contract.authority_abi;
    capability.feature_mask = contract.feature_mask;
    capability.verified_image_length = contract.verified_image_length;
    return capability;
}

bool makeRescueParkedRecord(
    const MigrationAuthorityRecord &shadow,
    const MigrationAuthorityRecord &rescue_verified,
    OtaJournalRecord &record
) {
    if (shadow.phase != MigrationPhase::ShadowValidated ||
        rescue_verified.phase != MigrationPhase::RescueVerified) {
        return false;
    }
    const OtaImageContract source = otaContractForMigrationImage(
        shadow.primary_image, OtaImageRole::CompatibilityOperational);
    const OtaImageContract target = otaContractForMigrationImage(
        rescue_verified.rescue, OtaImageRole::V5RescueMigrator);
    initializeOtaJournalNone(record);
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = rescue_verified.ota_journal.generation;
    record.phase = OtaJournalPhase::RescueParked;
    OtaJournalTransaction &tx = record.transaction;
    tx.kind = OtaTransactionKind::RescueValidation;
    memcpy(tx.transaction_digest,
           rescue_verified.ota_journal.transaction_digest,
           sizeof(tx.transaction_digest));
    memcpy(tx.board_id, shadow.board_id, sizeof(tx.board_id));
    tx.source_partition = source.partition;
    tx.target_partition = target.partition;
    tx.source_image_size = source.image_size;
    tx.target_image_size = target.image_size;
    tx.source_software_version = source.software_version;
    tx.target_software_version = target.software_version;
    tx.source_secure_version = source.secure_version;
    tx.source_minimum_secure_version =
        shadow.secure_floor.source_image_secure_version;
    tx.target_secure_version = target.secure_version;
    memcpy(tx.source_image_digest, source.image_digest,
           sizeof(tx.source_image_digest));
    memcpy(tx.target_image_digest, target.image_digest,
           sizeof(tx.target_image_digest));
    tx.source_capability = capabilityForContract(source);
    tx.source_capability.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    tx.target_capability = capabilityForContract(target);
    tx.persistent_state_generation = shadow.source.storage_generation;
    tx.persistent_state_installed_software_version =
        shadow.primary_image.software_version;
    memcpy(tx.persistent_state_digest, shadow.source.image_sha256,
           sizeof(tx.persistent_state_digest));
    memcpy(tx.target_persistent_state_digest, shadow.source.image_sha256,
           sizeof(tx.target_persistent_state_digest));
    return validateOtaJournalRecord(record) == OtaJournalStatus::Ok;
}

OtaBootObservation parkedTerminalObservation(
    const OtaJournalRecord &record
) {
    OtaBootObservation observation = {};
    observation.status = OtaObservationStatus::Complete;
    observation.journal_quality = OtaJournalQuality::Clean;
    observation.current_boot_session_nonce = UINT64_C(0xB007B007);
    (void)canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota0, observation.canonical_ota0);
    (void)canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota1, observation.canonical_ota1);
    observation.running_partition = record.transaction.source_partition;
    observation.boot_partition = record.transaction.source_partition;
    observation.running_state = OtaPlatformImageState::Valid;

    observation.source.evidence_status = OtaImageEvidenceStatus::Verified;
    observation.source.partition = record.transaction.source_partition;
    observation.source.image_size = record.transaction.source_image_size;
    memcpy(observation.source.image_digest,
           record.transaction.source_image_digest,
           sizeof(observation.source.image_digest));
    observation.source.software_version =
        record.transaction.source_software_version;
    observation.source.secure_version =
        record.transaction.source_secure_version;
    observation.source.state = OtaPlatformImageState::Valid;
    observation.source.capability = record.transaction.source_capability;
    observation.running_image = observation.source;

    observation.target.evidence_status = OtaImageEvidenceStatus::Verified;
    observation.target.partition = record.transaction.target_partition;
    observation.target.image_size = record.transaction.target_image_size;
    memcpy(observation.target.image_digest,
           record.transaction.target_image_digest,
           sizeof(observation.target.image_digest));
    observation.target.software_version =
        record.transaction.target_software_version;
    observation.target.secure_version =
        record.transaction.target_secure_version;
    observation.target.state = OtaPlatformImageState::Valid;
    observation.target.capability = record.transaction.target_capability;

    observation.protected_state.status = OtaProtectedStateStatus::Loaded;
    observation.protected_state.board_identity_provisioned = true;
    memcpy(observation.protected_state.board_id,
           record.transaction.board_id,
           sizeof(observation.protected_state.board_id));
    observation.protected_state.active_generation =
        record.transaction.persistent_state_generation;
    memcpy(observation.protected_state.active_digest,
           record.transaction.persistent_state_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        record.transaction.persistent_state_installed_software_version;
    observation.protected_state.minimum_secure_version =
        record.transaction.source_minimum_secure_version;
    observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    observation.hardware_secure_floor =
        record.transaction.source_secure_version;
    observation.local_health = OtaLocalHealth::Passed;
    return observation;
}

V5CapsuleReference capsuleReference(
    const V5CapsuleMetadata &metadata,
    uint8_t slot
) {
    V5CapsuleReference reference = {};
    reference.slot = slot;
    reference.capsule_generation = metadata.capsule_generation;
    reference.payload_storage_generation =
        metadata.payload_storage_generation;
    reference.encoded_length = metadata.encoded_length;
    reference.activation_id = metadata.activation_id;
    memcpy(reference.image_sha256, metadata.image_sha256,
           sizeof(reference.image_sha256));
    return reference;
}

bool makeCommitRecord(
    const MigrationAuthorityRecord &previous,
    const MigrationAuthorityRecord &current,
    MigrationAuthorityCommitRecord &record
) {
    record = {};
    record.journal_generation = 2;
    record.state = MigrationAuthorityCommitState::Completed;
    record.target_slot = 1;
    record.previous_present = true;
    record.previous_slot = 0;
    record.previous_phase = previous.phase;
    record.next_phase = current.phase;
    record.previous_record_generation = previous.record_generation;
    record.next_record_generation = current.record_generation;
    size_t length = 0;
    uint8_t previous_image[kMigrationAuthorityRecordBytes] = {};
    if (encodeMigrationAuthority(
            previous, previous_image, sizeof(previous_image), length) !=
            MigrationAuthorityStatus::Ok ||
        !imageDigest(previous_image, length,
                     record.previous_image_sha256) ||
        encodeMigrationAuthority(
            current, record.next_authority_image,
            sizeof(record.next_authority_image), length) !=
            MigrationAuthorityStatus::Ok ||
        !imageDigest(record.next_authority_image, length,
                     record.next_image_sha256)) {
        return false;
    }
    return true;
}

enum class CutPoint : uint8_t {
    None = 0,
    V4Torn,
    CapsuleTorn,
    AuthorityTorn,
    JournalPreparedTorn,
    JournalCompletedTorn,
    JournalMirrorTorn,
};

bool prepareCompletedTransportJournal(
    TransportJournalMemoryStore &blobs,
    const Role1MigrationTransportCampaignBinding &campaign,
    Role1MigrationReplayFloorExport &export_record,
    Role1MaintenanceIngressPlane ingress_plane =
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
    uint64_t migration_open_sequence = 21U
) {
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    Role1MigrationTransportRecord record = {};
    Role1MigrationTransportBootDecision decision = {};
    if (journal.load(blobs, record, decision) !=
            Role1MigrationTransportStatus::Empty) {
        return false;
    }
    Role1MigrationTransportPreparation preparation = {};
    preparation.campaign = campaign;
    preparation.ingress_plane = ingress_plane;
    fillBytes(preparation.initial_attempt_operation_id.bytes,
              sizeof(preparation.initial_attempt_operation_id.bytes), 0x91);
    preparation.initial_session_serial = campaign.frozen_v4_generation;
    preparation.frozen_v4_receive_floor = 21;
    preparation.migration_open_sequence = migration_open_sequence;
    preparation.reserved_transmit_begin = 31;
    preparation.reserved_transmit_end =
        preparation.reserved_transmit_begin +
            kRole1MigrationTransportReservedTransmitSequences;
    Role1MigrationTransportPreFreezeIntent intent = {};
    intent.expected_frozen_campaign = campaign;
    intent.ingress_plane = ingress_plane;
    intent.expected_old_v4_generation =
        campaign.frozen_v4_generation - 1U;
    fillBytes(intent.expected_old_v4_digest,
              sizeof(intent.expected_old_v4_digest), 0x90);
    intent.initial_attempt_operation_id =
        preparation.initial_attempt_operation_id;
    intent.initial_session_serial = preparation.initial_session_serial;
    intent.frozen_v4_receive_floor =
        preparation.frozen_v4_receive_floor;
    intent.migration_open_sequence = preparation.migration_open_sequence;
    intent.reserved_transmit_begin = preparation.reserved_transmit_begin;
    intent.reserved_transmit_end = preparation.reserved_transmit_end;
    Role1MigrationTransportAttemptAdmission admission = {};
    if (journal.preparePreFreezeIntent(blobs, intent, record) !=
            Role1MigrationTransportStatus::Ok ||
        journal.finalizePreparedCampaign(
            blobs, intent, preparation, record, admission) !=
            Role1MigrationTransportStatus::Ok ||
        journal.advanceStage(
            blobs, Role1MigrationTransportStage::Prepared,
            Role1MigrationTransportStage::Accepted, record) !=
            Role1MigrationTransportStatus::Ok) {
        return false;
    }
    uint8_t digest[kV5DigestBytes] = {};
    fillBytes(digest, sizeof(digest), 0x92);
    Role1MigrationExactWritePermit write = {};
    if (journal.beginExactWrite(
            blobs, Role1MigrationExactWriteKind::Ready,
            record.attempt_operation_id, record.session_serial,
            digest, record, write) !=
            Role1MigrationTransportStatus::Ok ||
        journal.finishExactWrite(
            blobs, write,
            Role1MigrationExactWriteOutcome::ExactFullWrite, record) !=
            Role1MigrationTransportStatus::Ok ||
        journal.advanceStage(
            blobs, Role1MigrationTransportStage::Accepted,
            Role1MigrationTransportStage::Frozen, record) !=
            Role1MigrationTransportStatus::Ok ||
        journal.advanceStage(
            blobs, Role1MigrationTransportStage::Frozen,
            Role1MigrationTransportStage::CompatibilityTerminal,
            record) != Role1MigrationTransportStatus::Ok ||
        journal.advanceStage(
            blobs, Role1MigrationTransportStage::CompatibilityTerminal,
            Role1MigrationTransportStage::Completed, record) !=
            Role1MigrationTransportStatus::Ok) {
        return false;
    }
    fillBytes(digest, sizeof(digest), 0x93);
    write = {};
    return journal.beginExactWrite(
               blobs, Role1MigrationExactWriteKind::Terminal,
               record.attempt_operation_id, record.session_serial,
               digest, record, write) ==
            Role1MigrationTransportStatus::Ok &&
        journal.finishExactWrite(
            blobs, write,
            Role1MigrationExactWriteOutcome::ExactFullWrite, record) ==
            Role1MigrationTransportStatus::Ok &&
        journal.exportFinalReplayFloors(export_record) ==
            Role1MigrationTransportStatus::Ok;
}

struct Fixture {
    TransportJournalMemoryStore transport;
    StateMemoryStore v4;
    CapsuleMemoryStore capsule;
    AuthorityMemoryStore authority;
    CommitJournalMemoryStore commit_journal;
    TestLifecycleVerifier lifecycle;
    TestEvidenceVerifier evidence;
    Role1MigrationReplayFloorExport export_record;

    bool initialize(
        PersistentState &scratch,
        uint8_t *workspace,
        bool direct_maintenance = false
    ) {
        constexpr uint64_t board_epoch = UINT64_C(0x2233445566778899);
        PersistentState predecessor = {};
        initializeEmptyState(predecessor, board_epoch);
        predecessor.storage_generation = 8;
        predecessor.board_revision = 4;
        predecessor.provisioning.board_identity_provisioned = true;
        fillBytes(predecessor.provisioning.board_id.bytes,
                  sizeof(predecessor.provisioning.board_id.bytes), 0x31);
        fillBytes(predecessor.provisioning.board_identity_private_key,
                  sizeof(predecessor.provisioning.board_identity_private_key),
                  0x32);
        predecessor.provisioning.board_identity_public_key[0] = 0x04;
        fillBytes(predecessor.provisioning.board_identity_public_key + 1,
                  sizeof(predecessor.provisioning.board_identity_public_key) -
                      1U, 0x33);
        predecessor.pairing.pairing_provisioned = true;
        fillBytes(predecessor.pairing.credential_id.bytes,
                  sizeof(predecessor.pairing.credential_id.bytes), 0x41);
        fillBytes(predecessor.pairing.token_verifier,
                  sizeof(predecessor.pairing.token_verifier), 0x42);
        predecessor.pairing.key_id = 9;
        predecessor.pairing.epoch = 12;
        predecessor.pairing.credential_generation = 14;
        predecessor.pairing.next_receive_sequence = 20;
        predecessor.pairing.next_transmit_sequence = 30;
        PersistentState frozen = predecessor;
        frozen.storage_generation = 9;
        frozen.pairing.next_receive_sequence = 21;
        frozen.pairing.next_transmit_sequence = 31;
        frozen.lan_results[0].occupied = true;
        frozen.lan_results[0].epoch = frozen.pairing.epoch;
        frozen.lan_results[0].sequence = 20;
        fillBytes(frozen.lan_results[0].message_id.bytes,
                  sizeof(frozen.lan_results[0].message_id.bytes), 0x51);
        fillBytes(frozen.lan_results[0].canonical_payload_hash,
                  sizeof(frozen.lan_results[0].canonical_payload_hash), 0x52);
        frozen.lan_results[0].response_kind = 3;
        frozen.lan_results[0].result_generation = 1;
        frozen.request_results[0].occupied = true;
        fillBytes(frozen.request_results[0].request_id.bytes,
                  sizeof(frozen.request_results[0].request_id.bytes), 0x53);
        fillBytes(frozen.request_results[0].body_hash,
                  sizeof(frozen.request_results[0].body_hash), 0x54);
        frozen.request_results[0].result_code = 1;
        frozen.request_results[0].result_generation = 2;
        frozen.request_results[0].record_index = 0;
        fillBytes(frozen.request_results[0].device_id.bytes,
                  sizeof(frozen.request_results[0].device_id.bytes), 0x55);
        fillBytes(frozen.request_results[0].registration_id.bytes,
                  sizeof(frozen.request_results[0].registration_id.bytes),
                  0x56);
        frozen.request_results[0].state =
            PersistentRegistrationState::Pending;
        frozen.request_results[0].status_generation = 3;
        frozen.request_results[0].credential_generation = 0;
        frozen.request_results[0].updated_at_ms = 1000;
        frozen.request_results[0].expires_at_ms = 2000;
        frozen.lan_operation_results[0].occupied = true;
        frozen.lan_operation_results[0].kind =
            PersistentLanOperationKind::RegistrationDecision;
        fillBytes(frozen.lan_operation_results[0].operation_id.bytes,
                  sizeof(frozen.lan_operation_results[0].operation_id.bytes),
                  0x57);
        fillBytes(frozen.lan_operation_results[0].operation_hash,
                  sizeof(frozen.lan_operation_results[0].operation_hash),
                  0x58);
        frozen.lan_operation_results[0].record_index = 0;
        frozen.lan_operation_results[0].resulting_state =
            PersistentRegistrationState::Revoked;
        frozen.lan_operation_results[0].resulting_deleted = true;
        frozen.lan_operation_results[0].status_generation = 5;
        frozen.lan_operation_results[0].credential_generation = 6;
        frozen.lan_operation_results[0].board_revision =
            frozen.board_revision;
        frozen.lan_operation_results[0].policy_revision = 7;

        if (encodePersistentState(
                predecessor, v4.images[0], sizeof(v4.images[0]),
                v4.lengths[0]) != StateCodecStatus::Ok ||
            encodePersistentState(
                frozen, v4.images[1], sizeof(v4.images[1]),
                v4.lengths[1]) != StateCodecStatus::Ok) {
            return false;
        }
        V5LegacySourceIdentity frozen_source = {};
        if (inspectLegacySourceForV5(
                v4.images[1], v4.lengths[1], scratch,
                frozen_source) != V5CapsuleStatus::Ok) {
            return false;
        }
        V5ActivationId activation = {};
        fillBytes(activation.bytes, sizeof(activation.bytes), 0x61);
        V5CapsuleMetadata capsule_metadata = {};
        size_t capsule_length = 0;
        if (encodeV5CapsuleFromLegacy(
                v4.images[1], v4.lengths[1], scratch, activation, 1,
                kV5Phase2FeatureMask, capsule.images[0],
                sizeof(capsule.images[0]), capsule_length,
                capsule_metadata) != V5CapsuleStatus::Ok) {
            return false;
        }
        capsule.lengths[0] = capsule_length;

        MigrationAuthorityRecord shadow = {};
        shadow.record_generation = 2;
        shadow.phase = MigrationPhase::ShadowValidated;
        shadow.required_reader_abi = kMigrationV5ReaderAbi;
        shadow.feature_mask = kV5Phase2FeatureMask;
        shadow.board_epoch = board_epoch;
        memcpy(shadow.board_id, frozen.provisioning.board_id.bytes,
               sizeof(shadow.board_id));
        shadow.activation_id = activation;
        shadow.capsule = capsuleReference(capsule_metadata, 0);
        shadow.source = frozen_source;
        shadow.ota_journal = otaIdentity(
            11, MigrationBoundOtaPhase::Confirmed, 0x71);
        shadow.primary_image = imageIdentity(0, 0x72, 20);
        shadow.primary_ota = shadow.ota_journal;
        shadow.secure_floor.source_image_secure_version =
            shadow.primary_image.secure_version;
        shadow.secure_floor.observed_hardware_secure_floor =
            shadow.primary_image.secure_version;
        MigrationAuthorityRecord rescue = shadow;
        rescue.record_generation = 3;
        rescue.phase = MigrationPhase::RescueVerified;
        rescue.rescue = imageIdentity(1, 0x73, 21);
        rescue.ota_journal = otaIdentity(
            12, MigrationBoundOtaPhase::ParkedRescueConfirmed, 0x74);
        if (validateMigrationTransition(shadow, rescue) !=
                MigrationAuthorityStatus::Ok ||
            !authority.put(0, shadow) || !authority.put(1, rescue)) {
            return false;
        }
        MigrationAuthorityCommitRecord marker = {};
        if (!makeCommitRecord(shadow, rescue, marker) ||
            !commit_journal.put(0, marker) ||
            !commit_journal.put(1, marker)) {
            return false;
        }

        Role1MigrationTransportCampaignBinding campaign = {};
        campaign.board_id =
            frozen.provisioning.board_id;
        campaign.board_epoch = board_epoch;
        campaign.pairing_credential_id =
            frozen.pairing.credential_id;
        campaign.credential_key_id = frozen.pairing.key_id;
        campaign.credential_generation =
            frozen.pairing.credential_generation;
        campaign.credential_epoch = frozen.pairing.epoch;
        campaign.frozen_v4_generation =
            frozen_source.storage_generation;
        memcpy(campaign.frozen_v4_digest,
               frozen_source.image_sha256,
               sizeof(campaign.frozen_v4_digest));
        fillBytes(campaign.signed_manifest_digest,
                  sizeof(campaign.signed_manifest_digest),
                  0x81);
        fillBytes(campaign.root_campaign_operation_id.bytes,
                  sizeof(campaign.root_campaign_operation_id.bytes), 0x82);
        export_record = {};
        if (!prepareCompletedTransportJournal(
                transport, campaign, export_record,
                direct_maintenance
                    ? Role1MaintenanceIngressPlane::
                          DirectMaintenanceSession
                    : Role1MaintenanceIngressPlane::
                          LegacyApplicationSession,
                direct_maintenance ? 9001U : 21U)) {
            return false;
        }
        clearPersistentState(predecessor);
        clearPersistentState(frozen);
        clearPersistentState(scratch);
        CryptoProvider::secureZero(workspace,
                                   kPersistentImageMaximumBytes);
        return true;
    }

    void armCut(CutPoint point) {
        switch (point) {
            case CutPoint::V4Torn:
                v4.fault_write = 1;
                v4.tear_fault = true;
                v4.store_then_fail = true;
                break;
            case CutPoint::CapsuleTorn:
                capsule.fault_write = 1;
                capsule.tear_fault = true;
                capsule.store_then_fail = true;
                break;
            case CutPoint::AuthorityTorn:
                authority.fault_write = 1;
                authority.tear_fault = true;
                authority.store_then_fail = true;
                break;
            case CutPoint::JournalPreparedTorn:
                commit_journal.fault_write = 1;
                commit_journal.tear_fault = true;
                commit_journal.store_then_fail = true;
                break;
            case CutPoint::JournalCompletedTorn:
                commit_journal.fault_write = 2;
                commit_journal.tear_fault = true;
                commit_journal.store_then_fail = true;
                break;
            case CutPoint::JournalMirrorTorn:
                commit_journal.fault_write = 3;
                commit_journal.tear_fault = true;
                commit_journal.store_then_fail = true;
                break;
            case CutPoint::None:
                break;
        }
    }
};

bool rewindFixtureAuthorityToShadow(
    Fixture &fixture,
    MigrationAuthorityRecord &shadow,
    MigrationAuthorityRecord &rescue_verified
) {
    shadow = {};
    rescue_verified = {};
    if (decodeMigrationAuthority(
            fixture.authority.images[0], fixture.authority.lengths[0],
            shadow) != MigrationAuthorityStatus::Ok ||
        decodeMigrationAuthority(
            fixture.authority.images[1], fixture.authority.lengths[1],
            rescue_verified) != MigrationAuthorityStatus::Ok ||
        shadow.phase != MigrationPhase::ShadowValidated ||
        rescue_verified.phase != MigrationPhase::RescueVerified) {
        return false;
    }

    MigrationAuthorityRecord legacy = shadow;
    legacy.record_generation = shadow.record_generation - 1U;
    legacy.phase = MigrationPhase::Legacy;
    legacy.required_reader_abi = 0;
    CryptoProvider::secureZero(
        &legacy.activation_id, sizeof(legacy.activation_id));
    CryptoProvider::secureZero(&legacy.capsule, sizeof(legacy.capsule));
    legacy.capsule.slot = kMigrationNoCapsuleSlot;
    if (validateMigrationTransition(legacy, shadow) !=
            MigrationAuthorityStatus::Ok) {
        return false;
    }

    fixture.authority = AuthorityMemoryStore{};
    fixture.commit_journal = CommitJournalMemoryStore{};
    MigrationAuthorityCommitRecord marker = {};
    if (!makeCommitRecord(legacy, shadow, marker)) return false;
    marker.journal_generation = 1;
    return fixture.authority.put(0, legacy) &&
        fixture.authority.put(1, shadow) &&
        fixture.commit_journal.put(0, marker) &&
        fixture.commit_journal.put(1, marker);
}

bool loadAuthorityRoot(
    Fixture &fixture,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationLifecycleRootIdentity &root
) {
    root = {};
    AtomicMigrationAuthorityStore store;
    MigrationAuthorityMetadata metadata = {};
    const MigrationAuthorityStatus status = store.load(
        fixture.authority, fixture.commit_journal, workspace,
        workspace_capacity, root.authority, metadata);
    if (status != MigrationAuthorityStatus::Ok) return false;
    memcpy(root.authority_image_sha256, metadata.image_sha256,
           sizeof(root.authority_image_sha256));
    return true;
}

bool initializePermittedLifecycle(
    Fixture &fixture,
    LifecycleMemoryStore &storage,
    AtomicMigrationLifecycleLatch &latch,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    MigrationLifecycleRootIdentity root = {};
    if (!loadAuthorityRoot(
            fixture, workspace, workspace_capacity, root)) {
        return false;
    }
    if (latch.load(storage, root.authority.board_id) !=
            MigrationLifecycleStatus::Empty) {
        return false;
    }
    LegacyOtaBridgeIdentity bridge = {};
    bridge.schema_version = kLegacyOtaBridgeIdentitySchemaVersion;
    bridge.receipt_generation = kLegacyOtaBridgeReceiptGeneration;
    bridge.board_epoch = root.authority.board_epoch;
    memcpy(bridge.board_id, root.authority.board_id,
           sizeof(bridge.board_id));
    bridge.target_state_generation =
        root.authority.source.storage_generation;
    memcpy(bridge.target_state_digest,
           root.authority.source.image_sha256,
           sizeof(bridge.target_state_digest));
    bridge.source_minimum_secure_version =
        root.authority.secure_floor.source_image_secure_version;
    bridge.observed_hardware_secure_floor =
        root.authority.secure_floor.observed_hardware_secure_floor;
    memcpy(bridge.receipt_digest,
           root.authority.ota_journal.transaction_digest,
           sizeof(bridge.receipt_digest));
    if (latch.stagePristineForTesting(
            storage, bridge,
            LegacyOtaBridgeAction::StageCompatibilityBootstrap) !=
            MigrationLifecycleStatus::Ok ||
        !latch.bindAuthorityStorage(
            fixture.authority, fixture.commit_journal,
            workspace, workspace_capacity)) {
        return false;
    }
    MigrationBootstrapIdentity bootstrap = {};
    bootstrap.proof_kind =
        MigrationBootstrapProofKind::FactoryProvisionedAllowedLatch;
    bootstrap.board_epoch = root.authority.board_epoch;
    memcpy(bootstrap.board_id, root.authority.board_id,
           sizeof(bootstrap.board_id));
    bootstrap.legacy_source = root.authority.source;
    bootstrap.secure_floor = root.authority.secure_floor;
    const bool completed = latch.completeBootstrapForTesting(
        storage, bootstrap, root) == MigrationLifecycleStatus::Ok;
    CryptoProvider::secureZero(&root, sizeof(root));
    return completed;
}

bool runRealLifecycleCut(size_t lifecycle_write_offset) {
    Fixture fixture;
    PersistentState scratch = {};
    uint8_t workspace[kPersistentImageMaximumBytes] = {};
    RL_CHECK(fixture.initialize(scratch, workspace));
    LifecycleMemoryStore lifecycle_storage;
    AtomicMigrationLifecycleLatch lifecycle;
    RL_CHECK(initializePermittedLifecycle(
        fixture, lifecycle_storage, lifecycle, workspace,
        sizeof(workspace)));
    if (lifecycle_write_offset != 0) {
        lifecycle_storage.fault_write =
            lifecycle_storage.write_calls + lifecycle_write_offset;
    }

    Role1MigrationReplayFloorMergeObservation observation = {};
    Role1ReplayFloorCatchUpCoordinator coordinator(
        fixture.transport, fixture.v4, fixture.capsule, fixture.authority,
        fixture.commit_journal, lifecycle, fixture.evidence,
        scratch, workspace, sizeof(workspace), journalWorkingSet(), bootWorkingSet());
    bool completed = coordinator.recoverOrConsumeReplayFloorMerge(
        fixture.export_record, observation);
    if (lifecycle_write_offset == 0) {
        RL_CHECK(completed);
    } else {
        RL_CHECK(!completed);
        RL_CHECK_EQ(coordinator.lastStatus(),
                    Role1ReplayFloorCatchUpStatus::LifecycleMismatch);
        AtomicMigrationLifecycleLatch rebooted;
        RL_CHECK_EQ(rebooted.load(
                        lifecycle_storage,
                        fixture.export_record.campaign.board_id.bytes),
                    MigrationLifecycleStatus::Degraded);
        RL_CHECK(rebooted.bindAuthorityStorage(
            fixture.authority, fixture.commit_journal,
            workspace, sizeof(workspace)));
        Role1ReplayFloorCatchUpCoordinator recovered(
            fixture.transport, fixture.v4, fixture.capsule,
            fixture.authority, fixture.commit_journal, rebooted,
            fixture.evidence, scratch, workspace, sizeof(workspace), journalWorkingSet(), bootWorkingSet());
        completed = recovered.recoverOrConsumeReplayFloorMerge(
            fixture.export_record, observation);
        RL_CHECK(completed);
    }
    RL_CHECK_EQ(observation.merged_v4_generation, 10U);
    RL_CHECK_EQ(observation.catchup_capsule_generation, 2U);
    RL_CHECK_EQ(observation.catchup_authority_generation, 4U);

    // The normal boot-path attestation, which has no transport-journal
    // exception, must now accept the merged authority root.
    AtomicMigrationLifecycleLatch exact_lifecycle;
    RL_CHECK_EQ(exact_lifecycle.load(
                    lifecycle_storage,
                    fixture.export_record.campaign.board_id.bytes),
                MigrationLifecycleStatus::Ok);
    for (uint8_t slot = 0; slot < 2U; ++slot) {
        RL_CHECK_EQ(lifecycle_storage.lengths[slot],
                    kMigrationLifecycleRecordBytes);
        bool old_schema2_reader_accepts = true;
        for (size_t index =
                 kMigrationLifecycleRole1CatchUpMarkerOffset;
             index < kMigrationLifecycleRecordBytes - 4U; ++index) {
            old_schema2_reader_accepts = old_schema2_reader_accepts &&
                lifecycle_storage.images[slot][index] == 0;
        }
        // The pre-extension schema-2 decoder required this reserved range to
        // be all zero. It therefore fails closed after catch-up instead of
        // accepting a firmware rollback with the merged lifecycle root.
        RL_CHECK(!old_schema2_reader_accepts);
    }
    RL_CHECK(exact_lifecycle.bindAuthorityStorage(
        fixture.authority, fixture.commit_journal,
        workspace, sizeof(workspace)));
    MigrationLifecycleRootIdentity root = {};
    RL_CHECK(loadAuthorityRoot(
        fixture, workspace, sizeof(workspace), root));
    MigrationLifecycleState state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    RL_CHECK(exact_lifecycle.attestMigrationLifecycle(root, state));
    RL_CHECK_EQ(state, MigrationLifecycleState::LegacyPermitted);

    // An exact retry does not create another lifecycle generation or write.
    const size_t writes_before_retry = lifecycle_storage.write_calls;
    Role1ReplayFloorCatchUpCoordinator exact_retry(
        fixture.transport, fixture.v4, fixture.capsule, fixture.authority,
        fixture.commit_journal, exact_lifecycle, fixture.evidence,
        scratch, workspace, sizeof(workspace), journalWorkingSet(), bootWorkingSet());
    Role1MigrationReplayFloorMergeObservation retried = {};
    RL_CHECK(exact_retry.recoverOrConsumeReplayFloorMerge(
        fixture.export_record, retried));
    RL_CHECK_EQ(lifecycle_storage.write_calls, writes_before_retry);
    RL_CHECK(!memcmp(retried.merge_receipt_digest,
                     observation.merge_receipt_digest,
                     sizeof(retried.merge_receipt_digest)));
    CryptoProvider::secureZero(&root, sizeof(root));
    return true;
}

bool runCutPoint(CutPoint point) {
    Fixture fixture;
    PersistentState scratch = {};
    uint8_t workspace[kPersistentImageMaximumBytes] = {};
    RL_CHECK(fixture.initialize(scratch, workspace));
    fixture.armCut(point);

    Role1MigrationReplayFloorMergeObservation observation = {};
    bool completed = false;
    for (size_t attempt = 0; attempt < 8 && !completed; ++attempt) {
        Role1ReplayFloorCatchUpCoordinator coordinator(
            fixture.transport, fixture.v4, fixture.capsule, fixture.authority,
            fixture.commit_journal, fixture.lifecycle, fixture.evidence,
            scratch, workspace, sizeof(workspace), journalWorkingSet(), bootWorkingSet());
        completed = coordinator.recoverOrConsumeReplayFloorMerge(
            fixture.export_record, observation);
        if (!completed && attempt == 7U) {
            fprintf(stderr, "catch-up cut=%u final-status=%u\n",
                    static_cast<unsigned>(point),
                    static_cast<unsigned>(coordinator.lastStatus()));
        }
    }
    RL_CHECK(completed);
    RL_CHECK_EQ(observation.merged_v4_generation,
                fixture.export_record.campaign.frozen_v4_generation + 1U);
    RL_CHECK_EQ(observation.merged_rx_next_sequence, 22U);
    RL_CHECK_EQ(observation.merged_tx_next_sequence,
                fixture.export_record.tx_next_sequence);
    RL_CHECK_EQ(observation.catchup_capsule_generation, 2U);
    RL_CHECK_EQ(observation.catchup_authority_generation, 4U);
    RL_CHECK(!memcmp(observation.export_digest,
                     fixture.export_record.export_digest,
                     sizeof(observation.export_digest)));

    AtomicPersistentStore v4_reader;
    RL_CHECK_EQ(v4_reader.load(fixture.v4, scratch), StateCodecStatus::Ok);
    RL_CHECK_EQ(scratch.pairing.next_receive_sequence, 22U);
    RL_CHECK_EQ(scratch.pairing.next_transmit_sequence,
                fixture.export_record.tx_next_sequence);
    for (size_t index = 0;
         index < kPersistentLanReplayCacheCapacity; ++index) {
        RL_CHECK(!scratch.lan_results[index].occupied);
    }
    RL_CHECK(scratch.request_results[0].occupied);
    RL_CHECK_EQ(scratch.request_results[0].result_generation, 2U);
    RL_CHECK_EQ(scratch.request_results[0].status_generation, 3U);
    RL_CHECK(scratch.lan_operation_results[0].occupied);
    RL_CHECK_EQ(scratch.lan_operation_results[0].status_generation, 5U);
    RL_CHECK_EQ(scratch.lan_operation_results[0].board_revision, 4U);
    clearPersistentState(scratch);

    // A crash after every durable side effect but before journal Consumed is
    // indistinguishable from this exact retry. It must return the same final
    // observation without creating generation 11/3/5 successors.
    Role1MigrationReplayFloorMergeObservation retry = {};
    Role1ReplayFloorCatchUpCoordinator retry_coordinator(
        fixture.transport, fixture.v4, fixture.capsule, fixture.authority,
        fixture.commit_journal, fixture.lifecycle, fixture.evidence,
        scratch, workspace, sizeof(workspace), journalWorkingSet(), bootWorkingSet());
    RL_CHECK(retry_coordinator.recoverOrConsumeReplayFloorMerge(
        fixture.export_record, retry));
    RL_CHECK_EQ(retry.merged_v4_generation,
                observation.merged_v4_generation);
    RL_CHECK_EQ(retry.catchup_capsule_generation,
                observation.catchup_capsule_generation);
    RL_CHECK_EQ(retry.catchup_authority_generation,
                observation.catchup_authority_generation);
    RL_CHECK(!memcmp(retry.merge_receipt_digest,
                     observation.merge_receipt_digest,
                     sizeof(retry.merge_receipt_digest)));
    return true;
}

} // namespace

bool testRole1ReplayFloorCatchUpPowerCutRecovery() {
    // The process-lifetime INTERNAL arena is an exclusive phase lease.  A
    // nested verifier/catch-up cannot alias it, the wrong phase cannot release
    // it, and every successful release scrubs the complete arena before reuse.
    {
        Role1MigrationBootWorkingSet working;
        void *first = working.tryAcquire(
            Role1MigrationBootWorkingPhase::ReplayFloorCatchUp);
        RL_CHECK(first != nullptr);
        memset(first, 0xA5, kRole1MigrationBootWorkingSetBytes);
        RL_CHECK(working.overlaps(first, 1U));
        RL_CHECK(working.tryAcquire(
            Role1MigrationBootWorkingPhase::ConsumedLiveRoots) == nullptr);
        RL_CHECK(!working.release(
            Role1MigrationBootWorkingPhase::ConsumedLiveRoots));
        RL_CHECK(!working.idle());
        RL_CHECK(working.release(
            Role1MigrationBootWorkingPhase::ReplayFloorCatchUp));
        RL_CHECK(working.idle());
        const uint8_t *second = static_cast<const uint8_t *>(
            working.tryAcquire(
                Role1MigrationBootWorkingPhase::ConsumedLiveRoots));
        RL_CHECK(second != nullptr);
        uint8_t aggregate = 0;
        for (size_t index = 0;
             index < kRole1MigrationBootWorkingSetBytes; ++index) {
            aggregate = static_cast<uint8_t>(aggregate | second[index]);
        }
        RL_CHECK_EQ(aggregate, 0U);
        RL_CHECK(working.release(
            Role1MigrationBootWorkingPhase::ConsumedLiveRoots));
    }

    const CutPoint cuts[] = {
        CutPoint::None,
        CutPoint::V4Torn,
        CutPoint::CapsuleTorn,
        CutPoint::AuthorityTorn,
        CutPoint::JournalPreparedTorn,
        CutPoint::JournalCompletedTorn,
        CutPoint::JournalMirrorTorn,
    };
    for (const CutPoint cut : cuts) {
        RL_CHECK(runCutPoint(cut));
    }
    // Real lifecycle storage is part of the transaction, including both A/B
    // write boundaries after the authority successor is already durable.
    RL_CHECK(runRealLifecycleCut(0));
    RL_CHECK(runRealLifecycleCut(1));
    RL_CHECK(runRealLifecycleCut(2));

    // Boundary attestations are not advisory. A valid export and exact v4
    // pair still cannot publish a capsule while lifecycle or parked-rescue
    // evidence is unavailable.
    {
        Fixture fixture;
        PersistentState scratch = {};
        uint8_t workspace[kPersistentImageMaximumBytes] = {};
        RL_CHECK(fixture.initialize(scratch, workspace));
        fixture.lifecycle.permit = false;
        Role1MigrationReplayFloorMergeObservation observation = {};
        Role1ReplayFloorCatchUpCoordinator coordinator(
            fixture.transport, fixture.v4, fixture.capsule, fixture.authority,
            fixture.commit_journal, fixture.lifecycle, fixture.evidence,
            scratch, workspace, sizeof(workspace), journalWorkingSet(), bootWorkingSet());
        RL_CHECK(!coordinator.recoverOrConsumeReplayFloorMerge(
            fixture.export_record, observation));
        RL_CHECK_EQ(coordinator.lastStatus(),
                    Role1ReplayFloorCatchUpStatus::LifecycleMismatch);
        RL_CHECK_EQ(fixture.v4.write_calls, 0U);
        RL_CHECK_EQ(fixture.capsule.write_calls, 0U);
    }
    {
        Fixture fixture;
        PersistentState scratch = {};
        uint8_t workspace[kPersistentImageMaximumBytes] = {};
        RL_CHECK(fixture.initialize(scratch, workspace));
        fixture.evidence.permit = false;
        Role1MigrationReplayFloorMergeObservation observation = {};
        Role1ReplayFloorCatchUpCoordinator coordinator(
            fixture.transport, fixture.v4, fixture.capsule, fixture.authority,
            fixture.commit_journal, fixture.lifecycle, fixture.evidence,
            scratch, workspace, sizeof(workspace), journalWorkingSet(), bootWorkingSet());
        RL_CHECK(!coordinator.recoverOrConsumeReplayFloorMerge(
            fixture.export_record, observation));
        RL_CHECK_EQ(fixture.v4.write_calls, 0U);
        RL_CHECK_EQ(fixture.capsule.write_calls, 0U);
    }
    // The export is data, not authority. Any caller alteration must fail
    // against a fresh real-journal export before touching v4.
    {
        Fixture fixture;
        PersistentState scratch = {};
        uint8_t workspace[kPersistentImageMaximumBytes] = {};
        RL_CHECK(fixture.initialize(scratch, workspace));
        Role1MigrationReplayFloorExport tampered = fixture.export_record;
        tampered.export_digest[0] ^= 1U;
        Role1MigrationReplayFloorMergeObservation observation = {};
        Role1ReplayFloorCatchUpCoordinator coordinator(
            fixture.transport, fixture.v4, fixture.capsule, fixture.authority,
            fixture.commit_journal, fixture.lifecycle, fixture.evidence,
            scratch, workspace, sizeof(workspace), journalWorkingSet(), bootWorkingSet());
        RL_CHECK(!coordinator.recoverOrConsumeReplayFloorMerge(
            tampered, observation));
        RL_CHECK_EQ(coordinator.lastStatus(),
                    Role1ReplayFloorCatchUpStatus::ExportMismatch);
        RL_CHECK_EQ(fixture.v4.write_calls, 0U);
        RL_CHECK_EQ(fixture.capsule.write_calls, 0U);
    }

    // ShadowValidated with an impossible logical NONE must fail before any
    // authority or replay-floor mutation. A Completed transport record alone
    // never opens normal runtime or authorizes catch-up.
    {
        Fixture fixture;
        PersistentState scratch = {};
        uint8_t workspace[kPersistentImageMaximumBytes] = {};
        RL_CHECK(fixture.initialize(scratch, workspace));
        MigrationAuthorityRecord shadow = {};
        MigrationAuthorityRecord expected_rescue = {};
        RL_CHECK(rewindFixtureAuthorityToShadow(
            fixture, shadow, expected_rescue));

        OtaJournalMemoryStore ota_storage;
        OtaJournalRecord none = {};
        initializeOtaJournalNone(none);
        none.generation = expected_rescue.ota_journal.generation + 1U;
        RL_CHECK(ota_storage.putBoth(none));

        AtomicRole1MigrationTransportJournal transport(journalWorkingSet());
        AtomicMigrationAuthorityStore authority;
        AtomicOtaJournalStore ota;
        NoopRole1InstallerPlatform installer_platform;
        ProductionRole1MigrationPlanOwner plan_owner(installer_platform);
        RejectingFloorMerge floor_merge;
        TestConsumedLiveRootVerifier live_roots(false);
        ProductionRole1MigrationBootReconciler boot(
            transport, fixture.transport, plan_owner, authority,
            fixture.authority, fixture.commit_journal, ota, ota_storage,
            floor_merge, live_roots, workspace, sizeof(workspace));
        Role1MigrationTransportRecord transport_record = {};
        MigrationAuthorityRecord authority_record = {};
        MigrationAuthorityMetadata authority_metadata = {};
        OtaJournalRecord ota_record = {};
        const size_t authority_writes = fixture.authority.write_calls;
        const size_t authority_journal_writes =
            fixture.commit_journal.write_calls;
        const size_t v4_writes = fixture.v4.write_calls;
        const ProductionRole1MigrationBootResult rejected = boot.reconcile(
            transport_record, authority_record, authority_metadata,
            ota_record, nullptr, nullptr, nullptr);
        RL_CHECK_EQ(rejected.status,
                    ProductionRole1MigrationBootStatus::RecoveryRequired);
        RL_CHECK_EQ(rejected.plan_status,
                    TrustedRole1MigrationPlanStatus::InvalidState);
        RL_CHECK_EQ(transport_record.stage,
                    Role1MigrationTransportStage::Completed);
        RL_CHECK_EQ(authority_record.phase,
                    MigrationPhase::ShadowValidated);
        RL_CHECK_EQ(fixture.authority.write_calls, authority_writes);
        RL_CHECK_EQ(fixture.commit_journal.write_calls,
                    authority_journal_writes);
        RL_CHECK_EQ(fixture.v4.write_calls, v4_writes);
        RL_CHECK_EQ(floor_merge.calls_, 0U);
        RL_CHECK_EQ(live_roots.calls_, 0U);
        RL_CHECK(!rejected.normal_runtime_allowed);
        RL_CHECK(!boot.normalRuntimeAllowed());
        clearPersistentState(scratch);
    }

    // Full production seam in one reconcile frame: ShadowValidated plus a
    // fresh RescueParked receipt/proof/capsule must commit RescueVerified,
    // consume OTA to exact NONE, catch up every root, persist Consumed, verify
    // the physical live roots, and only then open normal runtime.
    {
        Fixture fixture;
        PersistentState scratch = {};
        uint8_t setup_workspace[kPersistentImageMaximumBytes] = {};
        RL_CHECK(fixture.initialize(scratch, setup_workspace));
        LifecycleMemoryStore lifecycle_storage;
        AtomicMigrationLifecycleLatch lifecycle;
        RL_CHECK(initializePermittedLifecycle(
            fixture, lifecycle_storage, lifecycle, setup_workspace,
            sizeof(setup_workspace)));
        MigrationAuthorityRecord shadow = {};
        MigrationAuthorityRecord expected_rescue = {};
        RL_CHECK(rewindFixtureAuthorityToShadow(
            fixture, shadow, expected_rescue));

        OtaJournalMemoryStore ota_storage;
        OtaJournalRecord parked = {};
        RL_CHECK(makeRescueParkedRecord(
            shadow, expected_rescue, parked));
        RL_CHECK(ota_storage.putBoth(parked));

        AtomicPersistentStore live_v4;
        AtomicPersistentStore::ScratchLease live_lease =
            live_v4.acquireScratchLease();
        RL_CHECK(live_lease.valid());
        PersistentState live_state = {};
        ProductionRole1MigrationConsumedLiveRootVerifier live_roots(
            live_v4, live_lease, fixture.v4, fixture.capsule,
            fixture.authority, fixture.commit_journal, lifecycle,
            lifecycle_storage, fixture.evidence, ota_storage, live_state,
            bootWorkingSet());
        Role1ReplayFloorCatchUpCoordinator catchup(
            fixture.transport, fixture.v4, fixture.capsule,
            fixture.authority, fixture.commit_journal, lifecycle,
            fixture.evidence, scratch, live_lease.data(),
            live_lease.capacity(), journalWorkingSet(), bootWorkingSet());
        NoopRole1InstallerPlatform installer_platform;
        ProductionRole1MigrationPlanOwner plan_owner(installer_platform);
        AtomicRole1MigrationTransportJournal transport(journalWorkingSet());
        AtomicMigrationAuthorityStore authority;
        AtomicOtaJournalStore ota;

        OtaJournalRecord ota_record = {};
        RL_CHECK_EQ(ota.load(ota_storage, ota_record),
                    OtaJournalStatus::Ok);
        OtaBootObservation observation = parkedTerminalObservation(ota_record);
        OtaTerminalReceipt receipt = {};
        RL_CHECK(makeOtaTerminalReceipt(ota_record, observation, receipt));
        VerifiedOtaTerminalReceipt proof;
        RL_CHECK_EQ(ota.makeVerifiedTerminalReceipt(
                        ota_storage, ota_record, observation, 1, proof),
                    OtaJournalStatus::Ok);

        AtomicV5CapsuleStore capsule_store;
        V5CapsuleMetadata capsule_metadata = {};
        PersistentState capsule_scratch = {};
        RL_CHECK_EQ(capsule_store.loadLatest(
                        fixture.capsule, live_lease.data(),
                        live_lease.capacity(), capsule_scratch,
                        capsule_metadata),
                    V5CapsuleStatus::Ok);
        clearPersistentState(capsule_scratch);
        V5LoadedCapsuleEvidence capsule_evidence;
        RL_CHECK_EQ(capsule_store.issueLoadedEvidence(
                        fixture.capsule, live_lease.data(),
                        live_lease.capacity(), capsule_evidence),
                    V5CapsuleStatus::Ok);

        ProductionRole1MigrationBootReconciler boot(
            transport, fixture.transport, plan_owner, authority,
            fixture.authority, fixture.commit_journal, ota, ota_storage,
            catchup, live_roots, live_lease.data(), live_lease.capacity());
        Role1MigrationTransportRecord transport_record = {};
        MigrationAuthorityRecord authority_record = {};
        MigrationAuthorityMetadata authority_metadata = {};
        const ProductionRole1MigrationBootResult accepted = boot.reconcile(
            transport_record, authority_record, authority_metadata,
            ota_record, &receipt, &proof, &capsule_evidence);
        RL_CHECK_EQ(accepted.status,
                    ProductionRole1MigrationBootStatus::NormalRuntimeAllowed);
        RL_CHECK_EQ(accepted.plan_status,
                    TrustedRole1MigrationPlanStatus::Ok);
        RL_CHECK(accepted.normal_runtime_allowed);
        RL_CHECK(boot.normalRuntimeAllowed());
        RL_CHECK_EQ(transport_record.stage,
                    Role1MigrationTransportStage::Consumed);
        RL_CHECK_EQ(authority_record.phase,
                    MigrationPhase::RescueVerified);
        RL_CHECK_EQ(ota_record.phase, OtaJournalPhase::None);
        RL_CHECK_EQ(ota_record.generation,
                    expected_rescue.ota_journal.generation + 1U);
        RL_CHECK_EQ(live_roots.lastStatus(),
                    Role1MigrationConsumedLiveRootStatus::Ok);
        RL_CHECK_EQ(live_state.storage_generation, 10U);
        clearPersistentState(live_state);
        clearPersistentState(scratch);
    }

    // Full production boot owner: Completed + already accepted RV/exact NONE
    // must run the real catch-up, persist Consumed, fresh-read every live root,
    // and only then expose normal runtime. All stages share one v4 lease.
    {
        Fixture fixture;
        PersistentState scratch = {};
        uint8_t setup_workspace[kPersistentImageMaximumBytes] = {};
        RL_CHECK(fixture.initialize(scratch, setup_workspace));
        LifecycleMemoryStore lifecycle_storage;
        AtomicMigrationLifecycleLatch lifecycle;
        RL_CHECK(initializePermittedLifecycle(
            fixture, lifecycle_storage, lifecycle, setup_workspace,
            sizeof(setup_workspace)));

        OtaJournalMemoryStore ota_storage;
        OtaJournalRecord none = {};
        initializeOtaJournalNone(none);
        none.generation = 13;
        RL_CHECK(ota_storage.putBoth(none));

        AtomicPersistentStore live_v4;
        AtomicPersistentStore::ScratchLease live_lease =
            live_v4.acquireScratchLease();
        RL_CHECK(live_lease.valid());
        PersistentState live_state = {};
        ProductionRole1MigrationConsumedLiveRootVerifier live_roots(
            live_v4, live_lease, fixture.v4, fixture.capsule,
            fixture.authority, fixture.commit_journal, lifecycle,
            lifecycle_storage, fixture.evidence, ota_storage, live_state,
            bootWorkingSet());
        Role1ReplayFloorCatchUpCoordinator catchup(
            fixture.transport, fixture.v4, fixture.capsule,
            fixture.authority, fixture.commit_journal, lifecycle,
            fixture.evidence, scratch, live_lease.data(),
            live_lease.capacity(), journalWorkingSet(), bootWorkingSet());
        NoopRole1InstallerPlatform installer_platform;
        ProductionRole1MigrationPlanOwner plan_owner(installer_platform);
        AtomicRole1MigrationTransportJournal transport(journalWorkingSet());
        AtomicMigrationAuthorityStore authority;
        AtomicOtaJournalStore ota;
        ProductionRole1MigrationBootReconciler boot(
            transport, fixture.transport, plan_owner, authority,
            fixture.authority, fixture.commit_journal, ota, ota_storage,
            catchup, live_roots, live_lease.data(), live_lease.capacity());
        RL_CHECK(!boot.normalRuntimeAllowed());
        Role1MigrationTransportRecord record = {};
        MigrationAuthorityRecord authority_record = {};
        MigrationAuthorityMetadata authority_metadata = {};
        OtaJournalRecord ota_record = {};
        fixture.transport.fault_write =
            fixture.transport.write_calls + 1U;
        const ProductionRole1MigrationBootResult interrupted = boot.reconcile(
            record, authority_record, authority_metadata, ota_record,
            nullptr, nullptr, nullptr);
        if (interrupted.status !=
                ProductionRole1MigrationBootStatus::RecoveryRequired) {
            fprintf(stderr,
                    "boot consumed-cut status=%u transport=%u plan=%u stage=%u\n",
                    static_cast<unsigned>(interrupted.status),
                    static_cast<unsigned>(interrupted.transport_status),
                    static_cast<unsigned>(interrupted.plan_status),
                    static_cast<unsigned>(interrupted.transport_stage));
        }
        RL_CHECK_EQ(interrupted.status,
                    ProductionRole1MigrationBootStatus::RecoveryRequired);
        RL_CHECK(!interrupted.normal_runtime_allowed);
        RL_CHECK(!boot.normalRuntimeAllowed());

        AtomicRole1MigrationTransportJournal rebooted_transport(journalWorkingSet());
        AtomicMigrationAuthorityStore rebooted_authority;
        AtomicOtaJournalStore rebooted_ota;
        Role1ReplayFloorCatchUpCoordinator rebooted_catchup(
            fixture.transport, fixture.v4, fixture.capsule,
            fixture.authority, fixture.commit_journal, lifecycle,
            fixture.evidence, scratch, live_lease.data(),
            live_lease.capacity(), journalWorkingSet(), bootWorkingSet());
        ProductionRole1MigrationBootReconciler rebooted_boot(
            rebooted_transport, fixture.transport, plan_owner,
            rebooted_authority, fixture.authority, fixture.commit_journal,
            rebooted_ota, ota_storage, rebooted_catchup, live_roots,
            live_lease.data(), live_lease.capacity());
        const ProductionRole1MigrationBootResult result =
            rebooted_boot.reconcile(
                record, authority_record, authority_metadata, ota_record,
                nullptr, nullptr, nullptr);
        RL_CHECK_EQ(result.status,
                    ProductionRole1MigrationBootStatus::NormalRuntimeAllowed);
        RL_CHECK(result.normal_runtime_allowed);
        RL_CHECK(rebooted_boot.normalRuntimeAllowed());
        RL_CHECK_EQ(result.plan_status,
                    TrustedRole1MigrationPlanStatus::AlreadyComplete);
        RL_CHECK_EQ(record.stage,
                    Role1MigrationTransportStage::Consumed);
        RL_CHECK_EQ(live_roots.lastStatus(),
                    Role1MigrationConsumedLiveRootStatus::Ok);
        RL_CHECK_EQ(live_state.storage_generation, 10U);
        RL_CHECK_EQ(ota_record.phase, OtaJournalPhase::None);
        RL_CHECK_EQ(ota_record.generation, 13U);
        clearPersistentState(live_state);
        clearPersistentState(scratch);
    }

    // Real journal -> real coordinator integration. The final journal write
    // is torn only after v4/capsule/authority are already durable. Rebooting
    // the journal must recover Completed, re-observe the exact same catch-up,
    // and persist Consumed without creating another v4/capsule/root generation.
    {
        Fixture fixture;
        PersistentState scratch = {};
        uint8_t workspace[kPersistentImageMaximumBytes] = {};
        RL_CHECK(fixture.initialize(scratch, workspace));
        LifecycleMemoryStore lifecycle_storage;
        AtomicMigrationLifecycleLatch lifecycle;
        RL_CHECK(initializePermittedLifecycle(
            fixture, lifecycle_storage, lifecycle, workspace,
            sizeof(workspace)));
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        Role1MigrationTransportRecord record = {};
        Role1MigrationTransportBootDecision decision = {};
        RL_CHECK_EQ(journal.load(
                        fixture.transport, record, decision),
                    Role1MigrationTransportStatus::Ok);
        RL_CHECK_EQ(record.stage,
                    Role1MigrationTransportStage::Completed);
        Role1MigrationReplayFloorExport real_export = {};
        RL_CHECK_EQ(journal.exportFinalReplayFloors(real_export),
                    Role1MigrationTransportStatus::Ok);
        RL_CHECK(!memcmp(real_export.export_digest,
                         fixture.export_record.export_digest,
                         sizeof(real_export.export_digest)));

        Role1ReplayFloorCatchUpCoordinator coordinator(
            fixture.transport, fixture.v4, fixture.capsule, fixture.authority,
            fixture.commit_journal, lifecycle, fixture.evidence,
            scratch, workspace, sizeof(workspace), journalWorkingSet(), bootWorkingSet());
        fixture.transport.fault_write =
            fixture.transport.write_calls + 1U;
        RL_CHECK_EQ(journal.consumeFinalReplayFloorMerge(
                        fixture.transport, coordinator, record),
                    Role1MigrationTransportStatus::IoFailure);

        AtomicRole1MigrationTransportJournal rebooted(journalWorkingSet());
        RL_CHECK_EQ(rebooted.load(
                        fixture.transport, record, decision),
                    Role1MigrationTransportStatus::Ok);
        RL_CHECK_EQ(record.stage,
                    Role1MigrationTransportStage::Completed);
        AtomicMigrationLifecycleLatch rebooted_lifecycle;
        RL_CHECK_EQ(rebooted_lifecycle.load(
                        lifecycle_storage,
                        fixture.export_record.campaign.board_id.bytes),
                    MigrationLifecycleStatus::Ok);
        RL_CHECK(rebooted_lifecycle.bindAuthorityStorage(
            fixture.authority, fixture.commit_journal,
            workspace, sizeof(workspace)));
        Role1ReplayFloorCatchUpCoordinator recovered_coordinator(
            fixture.transport, fixture.v4, fixture.capsule, fixture.authority,
            fixture.commit_journal, rebooted_lifecycle, fixture.evidence,
            scratch, workspace, sizeof(workspace), journalWorkingSet(), bootWorkingSet());
        RL_CHECK_EQ(rebooted.consumeFinalReplayFloorMerge(
                        fixture.transport, recovered_coordinator, record),
                    Role1MigrationTransportStatus::Ok);
        RL_CHECK_EQ(record.stage,
                    Role1MigrationTransportStage::Consumed);
        RL_CHECK_EQ(record.catchup_phase,
                    Role1MigrationReplayFloorCatchUpPhase::RescueVerified);
        RL_CHECK_EQ(record.parked_terminal_generation, 12U);
        uint8_t parked_digest_or = 0;
        for (const uint8_t byte : record.parked_terminal_digest) {
            parked_digest_or = static_cast<uint8_t>(
                parked_digest_or | byte);
        }
        RL_CHECK(parked_digest_or != 0);
        RL_CHECK_EQ(record.merged_v4_generation, 10U);
        RL_CHECK_EQ(record.catchup_capsule_generation, 2U);
        RL_CHECK_EQ(record.catchup_authority_generation, 4U);

        OtaJournalMemoryStore ota_storage;
        OtaJournalRecord none = {};
        initializeOtaJournalNone(none);
        none.generation = record.parked_terminal_generation + 1U;
        RL_CHECK(ota_storage.putBoth(none));

        // The production live-root verifier must use the caller's one and
        // only v4 scratch lease. Ordinary load is blocked while the lease is
        // owned, whereas the exact-lease verifier can fresh-read every root.
        AtomicPersistentStore live_v4;
        AtomicPersistentStore::ScratchLease live_lease =
            live_v4.acquireScratchLease();
        RL_CHECK(live_lease.valid());
        PersistentState live_state = {};
        PersistentState forbidden_second_path = {};
        RL_CHECK_EQ(live_v4.load(
                        fixture.v4, forbidden_second_path),
                    StateCodecStatus::ResourceLimit);
        ProductionRole1MigrationConsumedLiveRootVerifier live_roots(
            live_v4, live_lease, fixture.v4, fixture.capsule,
            fixture.authority, fixture.commit_journal, rebooted_lifecycle,
            lifecycle_storage, fixture.evidence, ota_storage, live_state,
            bootWorkingSet());
        RL_CHECK(live_roots.verifyConsumedLiveRoots(record));
        RL_CHECK_EQ(live_roots.lastStatus(),
                    Role1MigrationConsumedLiveRootStatus::Ok);
        RL_CHECK_EQ(live_state.storage_generation,
                    record.merged_v4_generation);

        Role1MigrationTransportRecord wrong_generation = record;
        ++wrong_generation.merged_v4_generation;
        RL_CHECK(!live_roots.verifyConsumedLiveRoots(wrong_generation));
        RL_CHECK_EQ(live_roots.lastStatus(),
                    Role1MigrationConsumedLiveRootStatus::StateMismatch);

        Role1MigrationTransportRecord tampered = record;
        tampered.catchup_authority_digest[0] ^= 1U;
        RL_CHECK(!live_roots.verifyConsumedLiveRoots(tampered));
        RL_CHECK_EQ(live_roots.lastStatus(),
                    Role1MigrationConsumedLiveRootStatus::AuthorityMismatch);

        none.generation = record.parked_terminal_generation + 2U;
        RL_CHECK(ota_storage.putBoth(none));
        RL_CHECK(!live_roots.verifyConsumedLiveRoots(record));
        RL_CHECK_EQ(live_roots.lastStatus(),
                    Role1MigrationConsumedLiveRootStatus::JournalMismatch);
        none.generation = record.parked_terminal_generation + 1U;
        RL_CHECK(ota_storage.putBoth(none));
        RL_CHECK(live_roots.verifyConsumedLiveRoots(record));

        // Consumed is not itself an open-runtime signal. The boot owner keeps
        // its permit closed until a verifier succeeds, and exposes no stale
        // permission from an earlier call.
        NoopRole1InstallerPlatform installer_platform;
        ProductionRole1MigrationPlanOwner plan_owner(installer_platform);
        AtomicMigrationAuthorityStore boot_authority;
        AtomicOtaJournalStore boot_ota;
        RejectingFloorMerge unused_floor_merge;
        TestConsumedLiveRootVerifier reject_live(false);
        ProductionRole1MigrationBootReconciler reject_boot(
            rebooted, fixture.transport, plan_owner, boot_authority,
            fixture.authority, fixture.commit_journal, boot_ota, ota_storage,
            unused_floor_merge, reject_live, workspace, sizeof(workspace));
        RL_CHECK(!reject_boot.normalRuntimeAllowed());
        MigrationAuthorityRecord boot_authority_record = {};
        MigrationAuthorityMetadata boot_authority_metadata = {};
        OtaJournalRecord boot_ota_record = {};
        const ProductionRole1MigrationBootResult rejected =
            reject_boot.reconcile(
                record, boot_authority_record, boot_authority_metadata,
                boot_ota_record, nullptr, nullptr, nullptr);
        RL_CHECK_EQ(rejected.status,
                    ProductionRole1MigrationBootStatus::RecoveryRequired);
        RL_CHECK(!rejected.normal_runtime_allowed);
        RL_CHECK(!reject_boot.normalRuntimeAllowed());
        RL_CHECK_EQ(reject_live.calls_, 1U);

        TestConsumedLiveRootVerifier accept_live(true);
        ProductionRole1MigrationBootReconciler accept_boot(
            rebooted, fixture.transport, plan_owner, boot_authority,
            fixture.authority, fixture.commit_journal, boot_ota, ota_storage,
            unused_floor_merge, accept_live, workspace, sizeof(workspace));
        const ProductionRole1MigrationBootResult accepted =
            accept_boot.reconcile(
                record, boot_authority_record, boot_authority_metadata,
                boot_ota_record, nullptr, nullptr, nullptr);
        RL_CHECK_EQ(accepted.status,
                    ProductionRole1MigrationBootStatus::NormalRuntimeAllowed);
        RL_CHECK(accepted.normal_runtime_allowed);
        RL_CHECK(accept_boot.normalRuntimeAllowed());
        RL_CHECK_EQ(accept_live.calls_, 1U);

        // A numerically newer physical root is not sufficient: normal runtime
        // is v4-only after catch-up. Build a fully valid v3 image at generation
        // merged+1 and prove that both the live-root verifier and the sole boot
        // owner reject it instead of treating "newer" as schema-agnostic.
        forbidden_second_path = live_state;
        forbidden_second_path.storage_generation =
            record.merged_v4_generation + 1U;
        size_t newer_v4_length = 0;
        RL_CHECK_EQ(encodePersistentState(
                        forbidden_second_path, workspace, sizeof(workspace),
                        newer_v4_length),
                    StateCodecStatus::Ok);
        size_t newer_v3_length = 0;
        RL_CHECK(convertPersistentV4ImageToV3(
            workspace, newer_v4_length, fixture.v4.images[0],
            sizeof(fixture.v4.images[0]), newer_v3_length));
        fixture.v4.lengths[0] = newer_v3_length;
        memcpy(fixture.v4.images[1], fixture.v4.images[0], newer_v3_length);
        fixture.v4.lengths[1] = newer_v3_length;
        V5LegacySourceIdentity newer_v3_source = {};
        RL_CHECK_EQ(inspectLegacySourceForV5(
                        fixture.v4.images[0], fixture.v4.lengths[0],
                        live_state, newer_v3_source),
                    V5CapsuleStatus::Ok);
        RL_CHECK_EQ(newer_v3_source.schema, kPersistentSchemaVersionV3);
        RL_CHECK_EQ(newer_v3_source.storage_generation,
                    record.merged_v4_generation + 1U);
        RL_CHECK(!live_roots.verifyConsumedLiveRoots(record));
        RL_CHECK_EQ(live_roots.lastStatus(),
                    Role1MigrationConsumedLiveRootStatus::StateMismatch);

        AtomicRole1MigrationTransportJournal v3_transport(journalWorkingSet());
        AtomicMigrationAuthorityStore v3_boot_authority;
        AtomicOtaJournalStore v3_boot_ota;
        ProductionRole1MigrationBootReconciler v3_boot(
            v3_transport, fixture.transport, plan_owner, v3_boot_authority,
            fixture.authority, fixture.commit_journal, v3_boot_ota,
            ota_storage, unused_floor_merge, live_roots, workspace,
            sizeof(workspace));
        const ProductionRole1MigrationBootResult newer_v3_rejected =
            v3_boot.reconcile(
                record, boot_authority_record, boot_authority_metadata,
                boot_ota_record, nullptr, nullptr, nullptr);
        RL_CHECK_EQ(newer_v3_rejected.status,
                    ProductionRole1MigrationBootStatus::RecoveryRequired);
        RL_CHECK(!newer_v3_rejected.normal_runtime_allowed);
        RL_CHECK(!v3_boot.normalRuntimeAllowed());
        RL_CHECK_EQ(live_roots.lastStatus(),
                    Role1MigrationConsumedLiveRootStatus::StateMismatch);
        clearPersistentState(live_state);
        clearPersistentState(forbidden_second_path);
    }
    // Direct maintenance may run at a sequence far above the frozen
    // application floor.  The complete transport export/catch-up path must
    // merge only the frozen application floor and leave every logical result
    // cache byte-identical; only the shared TX reservation may advance.
    {
        Fixture fixture;
        PersistentState scratch = {};
        uint8_t workspace[kPersistentImageMaximumBytes] = {};
        RL_CHECK(fixture.initialize(scratch, workspace, true));
        PersistentState before = {};
        RL_CHECK_EQ(decodePersistentState(
                        fixture.v4.images[1], fixture.v4.lengths[1],
                        before),
                    StateCodecStatus::Ok);
        PersistentRequestResult request_results_before[
            kPersistentRequestCacheCapacity] = {};
        PersistentLanOperationResult operation_results_before[
            kPersistentLanOperationCacheCapacity] = {};
        memcpy(request_results_before, before.request_results,
               sizeof(request_results_before));
        memcpy(operation_results_before, before.lan_operation_results,
               sizeof(operation_results_before));

        LifecycleMemoryStore lifecycle_storage;
        AtomicMigrationLifecycleLatch lifecycle;
        RL_CHECK(initializePermittedLifecycle(
            fixture, lifecycle_storage, lifecycle, workspace,
            sizeof(workspace)));
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        Role1MigrationTransportRecord record = {};
        Role1MigrationTransportBootDecision decision = {};
        RL_CHECK_EQ(journal.load(
                        fixture.transport, record, decision),
                    Role1MigrationTransportStatus::Ok);
        RL_CHECK_EQ(record.ingress_plane,
                    Role1MaintenanceIngressPlane::DirectMaintenanceSession);
        RL_CHECK(record.rx_high_watermark >
                 record.rx_replay_floor);
        Role1MigrationReplayFloorExport exported = {};
        RL_CHECK_EQ(journal.exportFinalReplayFloors(exported),
                    Role1MigrationTransportStatus::Ok);
        RL_CHECK_EQ(exported.rx_next_sequence,
                    before.pairing.next_receive_sequence);

        Role1ReplayFloorCatchUpCoordinator coordinator(
            fixture.transport, fixture.v4, fixture.capsule,
            fixture.authority, fixture.commit_journal, lifecycle,
            fixture.evidence, scratch, workspace, sizeof(workspace),
            journalWorkingSet(), bootWorkingSet());
        RL_CHECK_EQ(journal.consumeFinalReplayFloorMerge(
                        fixture.transport, coordinator, record),
                    Role1MigrationTransportStatus::Ok);
        AtomicPersistentStore after_store;
        PersistentState after = {};
        RL_CHECK_EQ(after_store.load(fixture.v4, after),
                    StateCodecStatus::Ok);
        RL_CHECK_EQ(after.pairing.next_receive_sequence,
                    before.pairing.next_receive_sequence);
        // The existing Phase-2 catch-up contract deliberately retires only
        // transport-sequence cache entries after the shared TX merge.  That
        // legacy behavior remains; logical request/operation caches do not.
        PersistentLanResult cleared_lan_results[
            kPersistentLanReplayCacheCapacity] = {};
        RL_CHECK(before.lan_results[0].occupied);
        RL_CHECK(memcmp(cleared_lan_results, after.lan_results,
                        sizeof(cleared_lan_results)) == 0);
        RL_CHECK(memcmp(request_results_before, after.request_results,
                        sizeof(request_results_before)) == 0);
        RL_CHECK(memcmp(operation_results_before,
                        after.lan_operation_results,
                        sizeof(operation_results_before)) == 0);
        clearPersistentState(before);
        clearPersistentState(after);
        clearPersistentState(scratch);
    }
    RL_CHECK(bootWorkingSet().idle());
    return true;
}
