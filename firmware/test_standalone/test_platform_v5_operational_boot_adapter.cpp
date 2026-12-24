#include <stdio.h>
#include <string.h>
#include <atomic>
#include <initializer_list>
#include <thread>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/ota_image_descriptor.h"
#include "rangelink_production/platform_ota.h"
#include "rangelink_production/platform_v5_operational_boot.h"
#include "rangelink_production/platform_v5_operational_owner.h"
#include "rangelink_production/v5_active_publication.h"

using namespace rangelink::production;

namespace {

#define CHECK_TRUE(expression)                                                 \
    do {                                                                       \
        if (!(expression)) {                                                   \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,         \
                    __LINE__, #expression);                                    \
            return false;                                                      \
        }                                                                      \
    } while (false)

struct SimulatedPowerCut {};

enum class WriteFault : uint8_t {
    None = 0,
    ReturnFailureAfterExactStore,
    PowerCutAfterExactStore,
};

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 13U);
    }
}

bool bytesZero(const uint8_t *bytes, size_t length) {
    uint8_t combined = 0;
    for (size_t index = 0; index < length; ++index) {
        combined = static_cast<uint8_t>(combined | bytes[index]);
    }
    return combined == 0;
}

class CountingLegacyStateStore final : public StateBlobStore {
public:
    CountingLegacyStateStore() : reads(0), writes(0), length(0) {
        memset(image, 0, sizeof(image));
    }

    bool readSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &output_length
    ) override {
        ++reads;
        output_length = 0;
        if (slot > 1U || output == nullptr || length > capacity) return false;
        if (slot != 0U || length == 0) return true;
        memcpy(output, image, length);
        output_length = length;
        return true;
    }

    bool writeSlot(
        uint8_t slot, const uint8_t *input, size_t input_length
    ) override {
        (void)slot;
        (void)input;
        (void)input_length;
        ++writes;
        return false;
    }

    void put(const uint8_t *input, size_t input_length) {
        if (input == nullptr || input_length > sizeof(image)) return;
        memcpy(image, input, input_length);
        length = input_length;
    }

    uint8_t image[kPersistentImageMaximumBytes];
    size_t reads;
    size_t writes;
    size_t length;
};

bool imageDigest(
    const uint8_t *bytes,
    size_t length,
    uint8_t output[kV5DigestBytes]
) {
    const ByteSpan span = {bytes, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

class AuthorityMemoryStore final : public MigrationAuthorityBlobStore {
public:
    AuthorityMemoryStore()
        : write_calls(0), fault_write(0), fault(WriteFault::None) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readAuthoritySlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length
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
        uint8_t slot, const uint8_t *input, size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        if (write_calls == fault_write) {
            if (fault == WriteFault::PowerCutAfterExactStore) {
                throw SimulatedPowerCut{};
            }
            if (fault == WriteFault::ReturnFailureAfterExactStore) {
                return false;
            }
        }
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
    WriteFault fault;
};

class CommitJournalMemoryStore final
    : public MigrationAuthorityCommitJournal {
public:
    CommitJournalMemoryStore()
        : write_calls(0), fault_write(0), fault(WriteFault::None) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readCommitSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length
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
        uint8_t slot, const uint8_t *input, size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        if (write_calls == fault_write) {
            if (fault == WriteFault::PowerCutAfterExactStore) {
                throw SimulatedPowerCut{};
            }
            if (fault == WriteFault::ReturnFailureAfterExactStore) {
                return false;
            }
        }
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
    WriteFault fault;
};

class OtaJournalMemoryStore final : public OtaJournalBlobStore {
public:
    OtaJournalMemoryStore()
        : write_calls(0), fault_write(0), fault(WriteFault::None) {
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
        ++write_calls;
        const size_t index = static_cast<size_t>(slot);
        if (index > 1U || input == nullptr ||
            length != kOtaJournalEncodedBytes) {
            return OtaJournalStorageStatus::IoFailure;
        }
        memcpy(images[index], input, length);
        lengths[index] = length;
        present[index] = true;
        if (write_calls == fault_write) {
            if (fault == WriteFault::PowerCutAfterExactStore) {
                throw SimulatedPowerCut{};
            }
            if (fault == WriteFault::ReturnFailureAfterExactStore) {
                return OtaJournalStorageStatus::IoFailure;
            }
        }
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
    size_t write_calls;
    size_t fault_write;
    WriteFault fault;
};

class CapsuleMemoryStore final : public V5CapsuleBlobStore {
public:
    CapsuleMemoryStore()
        : write_calls(0), fault_write(0), fault(WriteFault::None) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readCapsuleSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length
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
        uint8_t slot, const uint8_t *input, size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        if (write_calls == fault_write) {
            if (fault == WriteFault::PowerCutAfterExactStore) {
                throw SimulatedPowerCut{};
            }
            if (fault == WriteFault::ReturnFailureAfterExactStore) {
                return false;
            }
        }
        return true;
    }

    uint8_t images[2][kV5CapsuleMaximumBytes];
    size_t lengths[2];
    size_t write_calls;
    size_t fault_write;
    WriteFault fault;
};

class LifecycleMemoryStore final : public MigrationLifecycleBlobStore {
public:
    LifecycleMemoryStore() : write_calls(0) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readLifecycleSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length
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
        uint8_t slot, const uint8_t *input, size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kMigrationLifecycleRecordBytes];
    size_t lengths[2];
    size_t write_calls;
};

class FailingAuthorityBlobs final : public MigrationAuthorityBlobStore {
public:
    bool readAuthoritySlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length
    ) override {
        (void)slot;
        (void)output;
        (void)capacity;
        ++reads;
        length = 0;
        return false;
    }

    bool writeAuthoritySlot(
        uint8_t slot, const uint8_t *input, size_t length
    ) override {
        (void)slot;
        (void)input;
        (void)length;
        ++writes;
        return false;
    }

    size_t reads = 0;
    size_t writes = 0;
};

class FailingAuthorityJournal final
    : public MigrationAuthorityCommitJournal {
public:
    bool readCommitSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length
    ) override {
        (void)slot;
        (void)output;
        (void)capacity;
        ++reads;
        length = 0;
        return false;
    }

    bool writeCommitSlot(
        uint8_t slot, const uint8_t *input, size_t length
    ) override {
        (void)slot;
        (void)input;
        (void)length;
        ++writes;
        return false;
    }

    size_t reads = 0;
    size_t writes = 0;
};

class FailingOtaBlobs final : public OtaJournalBlobStore {
public:
    OtaJournalStorageStatus readJournalSlot(
        OtaJournalStorageSlot slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        (void)slot;
        (void)output;
        (void)capacity;
        ++reads;
        length = 0;
        return OtaJournalStorageStatus::IoFailure;
    }

    OtaJournalStorageStatus writeJournalSlot(
        OtaJournalStorageSlot slot,
        const uint8_t *input,
        size_t length
    ) override {
        (void)slot;
        (void)input;
        (void)length;
        ++writes;
        return OtaJournalStorageStatus::IoFailure;
    }

    size_t reads = 0;
    size_t writes = 0;
};

class FailingCapsuleBlobs final : public V5CapsuleBlobStore {
public:
    bool readCapsuleSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length
    ) override {
        (void)slot;
        (void)output;
        (void)capacity;
        ++reads;
        length = 0;
        return false;
    }

    bool writeCapsuleSlot(
        uint8_t slot, const uint8_t *input, size_t length
    ) override {
        (void)slot;
        (void)input;
        (void)length;
        ++writes;
        return false;
    }

    size_t reads = 0;
    size_t writes = 0;
};

class FailingLifecycleBlobs final : public MigrationLifecycleBlobStore {
public:
    bool readLifecycleSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length
    ) override {
        (void)slot;
        (void)output;
        (void)capacity;
        ++reads;
        length = 0;
        return false;
    }

    bool writeLifecycleSlot(
        uint8_t slot, const uint8_t *input, size_t length
    ) override {
        (void)slot;
        (void)input;
        (void)length;
        ++writes;
        return false;
    }

    size_t reads = 0;
    size_t writes = 0;
};

class RejectingEvidence final : public MigrationEvidenceVerifier {
public:
    bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind receipt_kind,
        const MigrationAuthorityRecord &expected
    ) override {
        (void)purpose;
        (void)receipt_kind;
        (void)expected;
        ++verify_calls;
        return false;
    }

    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &expected,
        OperationalInstallFreshness &freshness
    ) override {
        (void)expected;
        ++freshness_calls;
        freshness = {};
        return false;
    }

    size_t verify_calls = 0;
    size_t freshness_calls = 0;
};

class RejectingLiveRoots final : public V5OperationalLiveRootVerifier {
public:
    bool verifyActivationCandidate(
        const MigrationAuthorityRecord &cutover_root,
        const OtaJournalRecord &confirmed_journal,
        const OtaBootObservation &fresh_observation
    ) override {
        (void)cutover_root;
        (void)confirmed_journal;
        (void)fresh_observation;
        ++activation_calls;
        return false;
    }

    bool verifyActiveLiveRoots(
        const MigrationAuthorityRecord &active_root,
        const MigrationAuthorityMetadata &authority_metadata,
        const V5CapsuleMetadata &capsule_metadata,
        uint8_t capsule_slot,
        const PersistentState &decoded_state,
        const OtaJournalRecord &logical_none_journal,
        const OtaBootObservation &fresh_observation
    ) override {
        (void)active_root;
        (void)authority_metadata;
        (void)capsule_metadata;
        (void)capsule_slot;
        (void)decoded_state;
        (void)logical_none_journal;
        (void)fresh_observation;
        ++active_calls;
        return false;
    }

    size_t activation_calls = 0;
    size_t active_calls = 0;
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

MigrationMaintenanceIntentIdentity maintenanceIntent(
    const MigrationRescueIdentity &primary,
    const MigrationRescueIdentity &rescue
) {
    MigrationMaintenanceIntentIdentity intent = {};
    intent.generation = 1;
    intent.source_partition_type = primary.partition_type;
    intent.source_partition_subtype = primary.partition_subtype;
    intent.rescue_partition_type = rescue.partition_type;
    intent.rescue_partition_subtype = rescue.partition_subtype;
    intent.source_partition_address = primary.partition_address;
    intent.source_partition_size = primary.partition_size;
    intent.rescue_partition_address = rescue.partition_address;
    intent.rescue_partition_size = rescue.partition_size;
    fillBytes(intent.transaction_digest,
              sizeof(intent.transaction_digest), 0x81);
    return intent;
}

OtaPartitionIdentity otaPartition(const MigrationRescueIdentity &image) {
    OtaPartitionIdentity partition = {};
    partition.slot = image.partition_subtype ==
            kMigrationOta0PartitionSubtype
        ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
    partition.address = image.partition_address;
    partition.size = image.partition_size;
    return partition;
}

OtaImageCapabilityBinding capability(
    OtaImageRole role,
    uint32_t image_length
) {
    OtaImageCapabilityBinding value = {};
    memcpy(value.product_id, kRangeLinkOtaProductId,
           sizeof(value.product_id));
    value.role = role;
    value.reader_abi = kRangeLinkOtaReaderAbi;
    value.writer_schema = role == OtaImageRole::V5Operational
        ? kOtaV5StateSchemaVersion : kPersistentSchemaVersionV4;
    value.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    if (role != OtaImageRole::V5Operational) {
        value.readable_schema_mask |=
            otaReadableSchemaBit(kPersistentSchemaVersionV3);
    }
    if (role != OtaImageRole::CompatibilityOperational) {
        value.readable_schema_mask |=
            otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    }
    value.journal_abi = kRangeLinkOtaJournalAbi;
    value.authority_abi = kRangeLinkMigrationAuthorityAbi;
    value.feature_mask = 0;
    value.verified_image_length = image_length;
    return value;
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
    uint8_t previous_image[kMigrationAuthorityRecordBytes] = {};
    size_t previous_length = 0;
    size_t current_length = 0;
    return encodeMigrationAuthority(
               previous, previous_image, sizeof(previous_image),
               previous_length) == MigrationAuthorityStatus::Ok &&
        imageDigest(previous_image, previous_length,
                    record.previous_image_sha256) &&
        encodeMigrationAuthority(
               current, record.next_authority_image,
               sizeof(record.next_authority_image), current_length) ==
            MigrationAuthorityStatus::Ok &&
        imageDigest(record.next_authority_image, current_length,
                    record.next_image_sha256);
}

OtaJournalRecord operationalConfirmedRecord(
    const MigrationAuthorityRecord &armed,
    const MigrationRescueIdentity &operational
) {
    OtaJournalRecord record = {};
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = armed.maintenance_ota.generation + 5U;
    record.phase = OtaJournalPhase::Confirmed;
    OtaJournalTransaction &tx = record.transaction;
    tx.kind = OtaTransactionKind::RescueToOperational;
    fillBytes(tx.transaction_digest, sizeof(tx.transaction_digest), 0x91);
    memcpy(tx.board_id, armed.board_id, sizeof(tx.board_id));
    tx.source_partition = otaPartition(armed.rescue);
    tx.target_partition = otaPartition(operational);
    tx.source_image_size = armed.rescue.image_length;
    tx.target_image_size = operational.image_length;
    tx.source_software_version = armed.rescue.software_version;
    tx.target_software_version = operational.software_version;
    tx.source_secure_version = armed.rescue.secure_version;
    tx.source_minimum_secure_version =
        armed.secure_floor.source_image_secure_version;
    tx.target_secure_version = operational.secure_version;
    memcpy(tx.source_image_digest, armed.rescue.image_sha256,
           sizeof(tx.source_image_digest));
    memcpy(tx.target_image_digest, operational.image_sha256,
           sizeof(tx.target_image_digest));
    tx.source_capability = capability(
        OtaImageRole::V5RescueMigrator, armed.rescue.image_length);
    tx.target_capability = capability(
        OtaImageRole::V5Operational, operational.image_length);
    tx.persistent_state_generation = armed.source.storage_generation;
    tx.persistent_state_installed_software_version =
        armed.primary_image.software_version;
    memcpy(tx.persistent_state_digest, armed.source.image_sha256,
           sizeof(tx.persistent_state_digest));
    memcpy(tx.target_persistent_state_digest, armed.source.image_sha256,
           sizeof(tx.target_persistent_state_digest));
    tx.predecessor_receipt.journal_generation =
        armed.maintenance_ota.generation;
    tx.predecessor_receipt.phase = OtaJournalPhase::RescueMaintenance;
    tx.predecessor_receipt.transaction_kind =
        OtaTransactionKind::EnterParkedRescueForMaintenance;
    memcpy(tx.predecessor_receipt.transaction_digest,
           armed.maintenance_ota.transaction_digest,
           sizeof(tx.predecessor_receipt.transaction_digest));
    return record;
}

OtaBootObservation operationalObservation(
    const OtaJournalRecord &record,
    uint64_t boot_nonce
) {
    OtaBootObservation observation = {};
    observation.status = OtaObservationStatus::Complete;
    observation.journal_quality = OtaJournalQuality::Clean;
    observation.current_boot_session_nonce = boot_nonce;
    (void)canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota0, observation.canonical_ota0);
    (void)canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota1, observation.canonical_ota1);
    observation.running_partition = record.transaction.target_partition;
    observation.boot_partition = record.transaction.target_partition;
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
    observation.running_image = observation.target;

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

class AcceptingEvidence final : public MigrationEvidenceVerifier {
public:
    bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind receipt_kind,
        const MigrationAuthorityRecord &expected
    ) override {
        ++verify_calls;
        return purpose == MigrationEvidencePurpose::CurrentRescueImage &&
            receipt_kind == MigrationReceiptKind::ParkedRescue &&
            expected.phase == MigrationPhase::Active &&
            expected.ota_journal.phase ==
                MigrationBoundOtaPhase::ParkedRescueConfirmed;
    }

    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &,
        OperationalInstallFreshness &freshness
    ) override {
        ++freshness_calls;
        freshness = {};
        return false;
    }

    size_t verify_calls = 0;
    size_t freshness_calls = 0;
};

class AcceptingLiveRoots final : public V5OperationalLiveRootVerifier {
public:
    bool verifyActivationCandidate(
        const MigrationAuthorityRecord &root,
        const OtaJournalRecord &journal,
        const OtaBootObservation &observation
    ) override {
        ++activation_calls;
        return (root.phase == MigrationPhase::CutoverArmed ||
                root.phase == MigrationPhase::Active) &&
            journal.phase == OtaJournalPhase::Confirmed &&
            journal.transaction.kind ==
                OtaTransactionKind::RescueToOperational &&
            otaPartitionIdentityEqual(
                observation.running_partition,
                journal.transaction.target_partition) &&
            observation.running_image.evidence_status ==
                OtaImageEvidenceStatus::Verified &&
            observation.running_image.capability.role ==
                OtaImageRole::V5Operational;
    }

    bool verifyActiveLiveRoots(
        const MigrationAuthorityRecord &active,
        const MigrationAuthorityMetadata &authority_metadata,
        const V5CapsuleMetadata &capsule_metadata,
        uint8_t capsule_slot,
        const PersistentState &decoded_state,
        const OtaJournalRecord &logical_none,
        const OtaBootObservation &observation
    ) override {
        ++active_calls;
        return active.phase == MigrationPhase::Active &&
            authority_metadata.phase == MigrationPhase::Active &&
            authority_metadata.record_generation ==
                active.record_generation &&
            capsule_slot == active.capsule.slot &&
            capsule_metadata.capsule_generation ==
                active.capsule.capsule_generation &&
            decoded_state.storage_generation ==
                capsule_metadata.payload_storage_generation &&
            memcmp(decoded_state.provisioning.board_id.bytes,
                   active.board_id, sizeof(active.board_id)) == 0 &&
            logical_none.phase == OtaJournalPhase::None &&
            logical_none.transaction.kind == OtaTransactionKind::Unknown &&
            otaPartitionIdentityEqual(
                observation.running_partition,
                otaPartition(active.primary_image));
    }

    size_t activation_calls = 0;
    size_t active_calls = 0;
};

struct DurableFixture {
    AuthorityMemoryStore authority_blobs;
    CommitJournalMemoryStore authority_journal;
    OtaJournalMemoryStore ota_blobs;
    CapsuleMemoryStore capsule_blobs;
    LifecycleMemoryStore lifecycle_blobs;
    AcceptingEvidence evidence;
    AcceptingLiveRoots live_roots;
    uint8_t legacy_image[kPersistentImageMaximumBytes] = {};
    size_t legacy_length = 0;
    uint8_t workspace[kV5CapsuleMaximumBytes] = {};
    PersistentState decoded_state = {};
    OtaBootObservation observation = {};
    MigrationAuthorityRecord armed = {};
    MigrationAuthorityRecord current = {};

    bool initialize() {
        constexpr uint64_t kBoardEpoch = UINT64_C(0x2233445566778899);
        PersistentState state = {};
        initializeEmptyState(state, kBoardEpoch);
        state.storage_generation = 17;
        state.provisioning.board_identity_provisioned = true;
        state.provisioning.installed_software_version = 20;
        state.provisioning.minimum_secure_version = 7;
        fillBytes(state.provisioning.board_id.bytes,
                  sizeof(state.provisioning.board_id.bytes), 0x31);
        fillBytes(state.provisioning.board_identity_private_key,
                  sizeof(state.provisioning.board_identity_private_key),
                  0x32);
        state.provisioning.board_identity_public_key[0] = 0x04;
        fillBytes(state.provisioning.board_identity_public_key + 1,
                  sizeof(state.provisioning.board_identity_public_key) - 1U,
                  0x33);
        if (encodePersistentState(
                state, legacy_image, sizeof(legacy_image),
                legacy_length) != StateCodecStatus::Ok) {
            clearPersistentState(state);
            return false;
        }
        V5LegacySourceIdentity source = {};
        if (inspectLegacySourceForV5(
                legacy_image, legacy_length, decoded_state, source) !=
                V5CapsuleStatus::Ok) {
            clearPersistentState(state);
            return false;
        }
        V5ActivationId activation = {};
        fillBytes(activation.bytes, sizeof(activation.bytes), 0x41);
        V5CapsuleMetadata capsule = {};
        if (encodeV5CapsuleFromLegacy(
                legacy_image, legacy_length, decoded_state, activation, 1,
                kV5Phase2FeatureMask, capsule_blobs.images[0],
                sizeof(capsule_blobs.images[0]), capsule_blobs.lengths[0],
                capsule) != V5CapsuleStatus::Ok) {
            clearPersistentState(state);
            return false;
        }
        memcpy(capsule_blobs.images[1], capsule_blobs.images[0],
               capsule_blobs.lengths[0]);
        capsule_blobs.lengths[1] = capsule_blobs.lengths[0];

        MigrationAuthorityRecord shadow = {};
        shadow.record_generation = 2;
        shadow.phase = MigrationPhase::ShadowValidated;
        shadow.required_reader_abi = kMigrationV5ReaderAbi;
        shadow.feature_mask = kV5Phase2FeatureMask;
        shadow.board_epoch = kBoardEpoch;
        memcpy(shadow.board_id, state.provisioning.board_id.bytes,
               sizeof(shadow.board_id));
        shadow.activation_id = activation;
        shadow.capsule = capsuleReference(capsule, 0);
        shadow.source = source;
        shadow.ota_journal = otaIdentity(
            11, MigrationBoundOtaPhase::Confirmed, 0x51);
        shadow.primary_image = imageIdentity(0, 0x52, 20);
        shadow.primary_ota = shadow.ota_journal;
        shadow.secure_floor.source_image_secure_version = 7;
        shadow.secure_floor.observed_hardware_secure_floor = 7;

        MigrationAuthorityRecord rescue = shadow;
        rescue.record_generation = 3;
        rescue.phase = MigrationPhase::RescueVerified;
        rescue.rescue = imageIdentity(1, 0x53, 21);
        rescue.ota_journal = otaIdentity(
            12, MigrationBoundOtaPhase::ParkedRescueConfirmed, 0x54);
        armed = rescue;
        armed.record_generation = 4;
        armed.phase = MigrationPhase::CutoverArmed;
        armed.maintenance_intent = maintenanceIntent(
            armed.primary_image, armed.rescue);
        current = armed;
        current.record_generation = 5;
        current.maintenance_ota = otaIdentity(
            13, MigrationBoundOtaPhase::RescueMaintenanceConfirmed, 0x55);
        if (validateMigrationTransition(shadow, rescue) !=
                MigrationAuthorityStatus::Ok ||
            validateMigrationTransition(rescue, armed) !=
                MigrationAuthorityStatus::Ok ||
            validateMigrationTransition(armed, current) !=
                MigrationAuthorityStatus::Ok ||
            !authority_blobs.put(0, armed) ||
            !authority_blobs.put(1, current)) {
            clearPersistentState(state);
            return false;
        }
        MigrationAuthorityCommitRecord marker = {};
        if (!makeCommitRecord(armed, current, marker) ||
            !authority_journal.put(0, marker) ||
            !authority_journal.put(1, marker)) {
            clearPersistentState(state);
            return false;
        }

        AtomicMigrationAuthorityStore authority;
        MigrationAuthorityRecord loaded = {};
        MigrationAuthorityMetadata metadata = {};
        if (authority.load(
                authority_blobs, authority_journal, workspace,
                sizeof(workspace), loaded, metadata) !=
                MigrationAuthorityStatus::Ok ||
            loaded.phase != MigrationPhase::CutoverArmed) {
            clearPersistentState(state);
            return false;
        }
        AtomicMigrationLifecycleLatch lifecycle;
        if (lifecycle.load(lifecycle_blobs, current.board_id) !=
                MigrationLifecycleStatus::Empty) {
            clearPersistentState(state);
            return false;
        }
        MigrationLifecycleRootIdentity lifecycle_root = {};
        lifecycle_root.authority = loaded;
        memcpy(lifecycle_root.authority_image_sha256,
               metadata.image_sha256,
               sizeof(lifecycle_root.authority_image_sha256));
        if (lifecycle.permanentlyForbidForTesting(
                lifecycle_blobs, lifecycle_root) !=
                MigrationLifecycleStatus::Ok) {
            clearPersistentState(state);
            return false;
        }

        const MigrationRescueIdentity operational =
            imageIdentity(0, 0x61, 31);
        const OtaJournalRecord journal = operationalConfirmedRecord(
            current, operational);
        if (validateOtaJournalRecord(journal) != OtaJournalStatus::Ok ||
            !ota_blobs.putBoth(journal)) {
            clearPersistentState(state);
            return false;
        }
        observation = operationalObservation(
            journal, UINT64_C(0xA55A112233445566));
        OtaTerminalReceipt receipt = {};
        const bool valid_receipt = makeOtaTerminalReceipt(
            journal, observation, receipt);
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        clearPersistentState(state);
        clearPersistentState(decoded_state);
        return valid_receipt;
    }

    V5OperationalBootContext context(uint64_t sequence) const {
        const V5OperationalBootContext value = {
            &observation,
            sequence,
            {legacy_image, legacy_length},
        };
        return value;
    }
};

class DurableBootSession final {
public:
    explicit DurableBootSession(DurableFixture &fixture)
        : fixture_(fixture), authority_(), ota_(), capsules_(), lifecycle_(),
          roots_(
              authority_, fixture_.authority_blobs,
              fixture_.authority_journal, ota_, fixture_.ota_blobs,
              capsules_, fixture_.capsule_blobs, lifecycle_,
              fixture_.lifecycle_blobs, fixture_.evidence,
              fixture_.live_roots, fixture_.decoded_state,
              fixture_.workspace, sizeof(fixture_.workspace)),
          boot_(roots_), publisher_(
              authority_, fixture_.authority_blobs,
              fixture_.authority_journal, capsules_,
              fixture_.capsule_blobs) {}

    ProductionV5OperationalBootResult run(
        uint64_t sequence,
        V5ActiveWritePermit &permit
    ) {
        return boot_.reconcile(fixture_.context(sequence), permit);
    }

    bool pendingReceiptClearedForTesting() const {
        return roots_.pendingReceiptClearedForTesting();
    }

    V5OperationalBootStepStatus consumeConfirmedTerminalForTesting() {
        return roots_.consumeConfirmedTerminal();
    }

    bool consumePermitToUnpublishedCapsuleExactlyOnce(
        V5ActiveWritePermit &permit
    ) {
        PersistentState next = {};
        if (decodePersistentState(
                fixture_.legacy_image, fixture_.legacy_length, next) !=
                StateCodecStatus::Ok ||
            next.storage_generation == UINT64_MAX ||
            next.board_revision == UINT64_MAX) {
            clearPersistentState(next);
            return false;
        }
        ++next.storage_generation;
        ++next.board_revision;
        V5CapsuleMetadata committed = {};
        const V5CapsuleStatus first = capsules_.commitActive(
            fixture_.capsule_blobs, permit, next, fixture_.workspace,
            sizeof(fixture_.workspace), committed);
        const uint8_t committed_slot = capsules_.activeSlot();
        const size_t slot_zero_length = fixture_.capsule_blobs.lengths[0];
        const size_t slot_one_length = fixture_.capsule_blobs.lengths[1];
        V5CapsuleMetadata replayed = {};
        const V5CapsuleStatus replay = capsules_.commitActive(
            fixture_.capsule_blobs, permit, next, fixture_.workspace,
            sizeof(fixture_.workspace), replayed);
        const bool ok = first == V5CapsuleStatus::Ok &&
            !permit.valid() && replay == V5CapsuleStatus::RootMismatch &&
            capsules_.activeSlot() == committed_slot &&
            fixture_.capsule_blobs.lengths[0] == slot_zero_length &&
            fixture_.capsule_blobs.lengths[1] == slot_one_length &&
            committed.capsule_generation == 2 &&
            committed.payload_storage_generation == 18;
        if (!ok) {
            fprintf(stderr,
                    "permit consume diagnostics: first=%u replay=%u "
                    "valid=%u capsule_gen=%llu payload_gen=%llu\n",
                    static_cast<unsigned>(first),
                    static_cast<unsigned>(replay), permit.valid() ? 1U : 0U,
                    static_cast<unsigned long long>(
                        committed.capsule_generation),
                    static_cast<unsigned long long>(
                        committed.payload_storage_generation));
        }
        clearPersistentState(next);
        return ok;
    }

    V5ActivePublicationResult publishNext(
        V5ActiveWritePermit &permit
    ) {
        PersistentState next = {};
        if (decodePersistentState(
                fixture_.legacy_image, fixture_.legacy_length, next) !=
                StateCodecStatus::Ok ||
            next.storage_generation == UINT64_MAX ||
            next.board_revision == UINT64_MAX) {
            clearPersistentState(next);
            const V5ActivePublicationResult failed = {
                V5ActivePublicationStatus::EvidenceMismatch,
                V5CapsuleStatus::InvalidArgument,
                MigrationAuthorityStatus::InvalidArgument,
                false,
            };
            return failed;
        }
        ++next.storage_generation;
        ++next.board_revision;
        const V5ActivePublicationResult result = publisher_.publish(
            permit, next, fixture_.workspace, sizeof(fixture_.workspace));
        clearPersistentState(next);
        return result;
    }

    V5ActivePublicationResult recoverPublication() {
        PersistentState recovered = {};
        const V5ActivePublicationResult result = publisher_.recoverForTesting(
            recovered, fixture_.workspace, sizeof(fixture_.workspace));
        clearPersistentState(recovered);
        return result;
    }

private:
    DurableFixture &fixture_;
    AtomicMigrationAuthorityStore authority_;
    AtomicOtaJournalStore ota_;
    AtomicV5CapsuleStore capsules_;
    AtomicMigrationLifecycleLatch lifecycle_;
    AtomicV5OperationalBootRootOps roots_;
    ProductionV5OperationalBoot boot_;
    V5ActivePublicationCoordinator publisher_;
};

struct AdapterFixture {
    AtomicMigrationAuthorityStore authority;
    FailingAuthorityBlobs authority_blobs;
    FailingAuthorityJournal authority_journal;
    AtomicOtaJournalStore ota_journal;
    FailingOtaBlobs ota_blobs;
    AtomicV5CapsuleStore capsules;
    FailingCapsuleBlobs capsule_blobs;
    AtomicMigrationLifecycleLatch lifecycle;
    FailingLifecycleBlobs lifecycle_blobs;
    RejectingEvidence evidence;
    RejectingLiveRoots live_roots;
    PersistentState decoded_state = {};
    uint8_t workspace[kV5CapsuleMaximumBytes] = {};
    OtaBootObservation observation = {};

    V5OperationalBootContext context(
        const uint8_t *legacy = nullptr,
        size_t legacy_length = 0,
        uint64_t sequence = 1
    ) {
        V5OperationalBootContext value = {};
        value.fresh_observation = &observation;
        value.observation_sequence = sequence;
        value.frozen_legacy_source = {legacy, legacy_length};
        return value;
    }

};

bool testResourceAndArgumentGatesPrecedeStorage() {
    AdapterFixture fixture;
    AtomicV5OperationalBootRootOps roots(
        fixture.authority, fixture.authority_blobs,
        fixture.authority_journal, fixture.ota_journal,
        fixture.ota_blobs, fixture.capsules, fixture.capsule_blobs,
        fixture.lifecycle, fixture.lifecycle_blobs, fixture.evidence,
        fixture.live_roots, fixture.decoded_state, nullptr, 0);
    V5ActiveWritePermit permit;
    const V5OperationalBootInspection inspected = roots.inspect(
        fixture.context(), permit);
    CHECK_TRUE(inspected.status == V5OperationalBootStepStatus::ResourceLimit);
    CHECK_TRUE(inspected.authority_status ==
               MigrationAuthorityStatus::NotLoaded);
    CHECK_TRUE(inspected.journal_status == OtaJournalStatus::NotLoaded);
    CHECK_TRUE(!roots.activePermitReady(permit));
    CHECK_TRUE(fixture.authority_blobs.reads == 0);
    CHECK_TRUE(fixture.authority_journal.reads == 0);
    CHECK_TRUE(fixture.live_roots.activation_calls == 0);
    CHECK_TRUE(fixture.live_roots.active_calls == 0);
    return true;
}

bool testConcreteStorageFailureIsDiagnosticAndFailClosed() {
    AdapterFixture fixture;
    AtomicV5OperationalBootRootOps roots(
        fixture.authority, fixture.authority_blobs,
        fixture.authority_journal, fixture.ota_journal,
        fixture.ota_blobs, fixture.capsules, fixture.capsule_blobs,
        fixture.lifecycle, fixture.lifecycle_blobs, fixture.evidence,
        fixture.live_roots, fixture.decoded_state, fixture.workspace,
        sizeof(fixture.workspace));
    V5ActiveWritePermit permit;
    const V5OperationalBootInspection inspected = roots.inspect(
        fixture.context(), permit);
    CHECK_TRUE(inspected.checkpoint ==
               V5OperationalBootCheckpoint::RecoveryRequired);
    CHECK_TRUE(inspected.status ==
               V5OperationalBootStepStatus::StorageFailure);
    CHECK_TRUE(inspected.authority_status ==
               MigrationAuthorityStatus::IoFailure);
    CHECK_TRUE(inspected.journal_status == OtaJournalStatus::NotLoaded);
    CHECK_TRUE(inspected.capsule_status == V5CapsuleStatus::NotLoaded);
    CHECK_TRUE(inspected.lifecycle_status ==
               MigrationLifecycleStatus::NotLoaded);
    CHECK_TRUE(!roots.activePermitReady(permit));
    CHECK_TRUE(
        fixture.authority_blobs.reads + fixture.authority_journal.reads > 0
    );
    CHECK_TRUE(fixture.ota_blobs.reads == 0);
    CHECK_TRUE(fixture.capsule_blobs.reads == 0);
    CHECK_TRUE(fixture.lifecycle_blobs.reads == 0);
    CHECK_TRUE(fixture.live_roots.activation_calls == 0);
    CHECK_TRUE(fixture.live_roots.active_calls == 0);

    ProductionV5OperationalBoot coordinator(roots);
    const ProductionV5OperationalBootResult result = coordinator.reconcile(
        fixture.context(), permit);
    CHECK_TRUE(result.status ==
               ProductionV5OperationalBootStatus::StorageFailure);
    CHECK_TRUE(!result.active_runtime_allowed);
    CHECK_TRUE(!roots.activePermitReady(permit));
    return true;
}

bool testLegacySourceMayNotAliasBootWorkspace() {
    AdapterFixture fixture;
    AtomicV5OperationalBootRootOps roots(
        fixture.authority, fixture.authority_blobs,
        fixture.authority_journal, fixture.ota_journal,
        fixture.ota_blobs, fixture.capsules, fixture.capsule_blobs,
        fixture.lifecycle, fixture.lifecycle_blobs, fixture.evidence,
        fixture.live_roots, fixture.decoded_state, fixture.workspace,
        sizeof(fixture.workspace));
    const V5OperationalBootStepStatus status = roots.commitOrVerifyActive(
        fixture.context(fixture.workspace, 1));
    CHECK_TRUE(status == V5OperationalBootStepStatus::InvalidArgument);
    CHECK_TRUE(fixture.authority_blobs.reads == 0);
    CHECK_TRUE(fixture.authority_journal.reads == 0);
    CHECK_TRUE(fixture.live_roots.activation_calls == 0);
    return true;
}

bool finalDurableRootsAreExact(
    DurableFixture &fixture,
    uint64_t expected_authority_generation,
    uint64_t expected_journal_generation,
    uint64_t expected_payload_generation = 0
) {
    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord authority_record = {};
    MigrationAuthorityMetadata authority_metadata = {};
    if (authority.load(
            fixture.authority_blobs, fixture.authority_journal,
            fixture.workspace, sizeof(fixture.workspace), authority_record,
            authority_metadata) != MigrationAuthorityStatus::Ok ||
        authority_record.phase != MigrationPhase::Active ||
        authority_record.record_generation !=
            expected_authority_generation ||
        authority_metadata.phase != MigrationPhase::Active ||
        authority_record.primary_ota.phase !=
            MigrationBoundOtaPhase::OperationalConfirmed) {
        return false;
    }
    AtomicOtaJournalStore ota;
    OtaJournalRecord ota_record = {};
    if (ota.load(fixture.ota_blobs, ota_record) != OtaJournalStatus::Ok ||
        ota_record.phase != OtaJournalPhase::None ||
        ota_record.transaction.kind != OtaTransactionKind::Unknown ||
        ota_record.generation != expected_journal_generation) {
        return false;
    }
    AtomicMigrationLifecycleLatch lifecycle;
    if (lifecycle.load(
            fixture.lifecycle_blobs, authority_record.board_id) !=
            MigrationLifecycleStatus::Ok ||
        !lifecycle.legacyPermanentlyForbidden() ||
        !lifecycle.bindAuthorityStorage(
            fixture.authority_blobs, fixture.authority_journal,
            fixture.workspace, sizeof(fixture.workspace))) {
        return false;
    }
    MigrationLifecycleRootIdentity lifecycle_root = {};
    lifecycle_root.authority = authority_record;
    memcpy(lifecycle_root.authority_image_sha256,
           authority_metadata.image_sha256,
           sizeof(lifecycle_root.authority_image_sha256));
    MigrationLifecycleState lifecycle_state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    if (!lifecycle.attestMigrationLifecycle(
            lifecycle_root, lifecycle_state) ||
        lifecycle_state != MigrationLifecycleState::LegacyForbidden) {
        return false;
    }
    AtomicV5CapsuleStore capsules;
    V5CapsuleMetadata capsule_metadata = {};
    if (capsules.loadReferenced(
            fixture.capsule_blobs, authority_record.capsule,
            fixture.workspace, sizeof(fixture.workspace),
            fixture.decoded_state, capsule_metadata) !=
            V5CapsuleStatus::Ok ||
        capsule_metadata.capsule_generation !=
            authority_record.capsule.capsule_generation ||
        fixture.decoded_state.storage_generation !=
            (expected_payload_generation == 0
                 ? authority_record.source.storage_generation
                 : expected_payload_generation)) {
        clearPersistentState(fixture.decoded_state);
        return false;
    }
    clearPersistentState(fixture.decoded_state);
    return true;
}

bool unpublishedActiveSuccessorRequiresPromotion(DurableFixture &fixture) {
    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord authority_record = {};
    MigrationAuthorityMetadata authority_metadata = {};
    if (authority.load(
            fixture.authority_blobs, fixture.authority_journal,
            fixture.workspace, sizeof(fixture.workspace), authority_record,
            authority_metadata) != MigrationAuthorityStatus::Ok ||
        authority_record.phase != MigrationPhase::Active) {
        return false;
    }
    AtomicV5CapsuleStore capsules;
    V5CapsuleMetadata successor = {};
    const V5CapsuleStatus loaded = capsules.loadReferenced(
        fixture.capsule_blobs, authority_record.capsule,
        fixture.workspace, sizeof(fixture.workspace), fixture.decoded_state,
        successor);
    const bool exact_unpublished =
        loaded == V5CapsuleStatus::PromotionRequired &&
        successor.capsule_generation ==
            authority_record.capsule.capsule_generation + 1U &&
        successor.payload_storage_generation ==
            authority_record.capsule.payload_storage_generation + 1U;
    clearPersistentState(fixture.decoded_state);
    return exact_unpublished;
}

bool corruptInactiveOtaJournalPeer(DurableFixture &fixture) {
    AtomicOtaJournalStore observed;
    OtaJournalRecord journal = {};
    if (observed.load(fixture.ota_blobs, journal) != OtaJournalStatus::Ok ||
        !observed.hasActiveSlot() || observed.recoveredFromCorruptPeer()) {
        return false;
    }
    const size_t peer = observed.activeSlot() == OtaJournalStorageSlot::A
        ? 1U : 0U;
    if (!fixture.ota_blobs.present[peer] ||
        fixture.ota_blobs.lengths[peer] != kOtaJournalEncodedBytes) {
        return false;
    }
    fixture.ota_blobs.images[peer][kOtaJournalEncodedBytes - 1U] ^= 0x80U;
    return true;
}

bool testConcreteCutoverPublishesActiveThenNoneAndFreshPermit() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    DurableBootSession session(fixture);
    V5ActiveWritePermit permit;
    const ProductionV5OperationalBootResult result = session.run(1, permit);
    CHECK_TRUE(result.status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    CHECK_TRUE(result.active_runtime_allowed);
    CHECK_TRUE(result.checkpoint ==
               V5OperationalBootCheckpoint::ActiveLogicalNone);
    CHECK_TRUE(fixture.live_roots.activation_calls == 1);
    CHECK_TRUE(fixture.live_roots.active_calls == 1);
    CHECK_TRUE(fixture.evidence.verify_calls >= 2);
    CHECK_TRUE(
        session.consumePermitToUnpublishedCapsuleExactlyOnce(permit));
    CHECK_TRUE(unpublishedActiveSuccessorRequiresPromotion(fixture));

    // No production ACTIVE publication/recovery coordinator is wired yet.
    // A fresh boot must therefore fail closed on PromotionRequired instead of
    // exposing the predecessor or treating the capsule write as published.
    fixture.observation.current_boot_session_nonce =
        UINT64_C(0xA77A223344556677);
    DurableBootSession blocked_session(fixture);
    V5ActiveWritePermit blocked_permit;
    const ProductionV5OperationalBootResult blocked =
        blocked_session.run(2, blocked_permit);
    CHECK_TRUE(blocked.status ==
               ProductionV5OperationalBootStatus::EvidenceMismatch);
    CHECK_TRUE(!blocked.active_runtime_allowed);
    CHECK_TRUE(!blocked_permit.valid());
    return true;
}

bool testTypedActivePublicationAndFreshBoot() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    DurableBootSession session(fixture);
    V5ActiveWritePermit permit;
    const ProductionV5OperationalBootResult boot = session.run(1, permit);
    CHECK_TRUE(boot.status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    CHECK_TRUE(permit.valid());
    const V5ActivePublicationResult published = session.publishNext(permit);
    CHECK_TRUE(published.status == V5ActivePublicationStatus::Published);
    CHECK_TRUE(published.capsule_status == V5CapsuleStatus::Ok);
    CHECK_TRUE(published.authority_status == MigrationAuthorityStatus::Ok);
    CHECK_TRUE(published.authority_published);
    CHECK_TRUE(!permit.valid());
    CHECK_TRUE(finalDurableRootsAreExact(fixture, 7, 19, 18));

    fixture.observation.current_boot_session_nonce =
        UINT64_C(0xC77C223344556677);
    DurableBootSession reboot(fixture);
    V5ActiveWritePermit reboot_permit;
    const ProductionV5OperationalBootResult reopened =
        reboot.run(2, reboot_permit);
    CHECK_TRUE(reopened.status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    CHECK_TRUE(reopened.active_runtime_allowed);
    CHECK_TRUE(reboot_permit.valid());
    return true;
}

bool testPromotionRequiredRecoveryIsExactAndIdempotent() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    {
        DurableBootSession interrupted(fixture);
        V5ActiveWritePermit permit;
        CHECK_TRUE(interrupted.run(1, permit).status ==
                   ProductionV5OperationalBootStatus::ActiveRuntimeReady);
        CHECK_TRUE(interrupted.
            consumePermitToUnpublishedCapsuleExactlyOnce(permit));
    }
    CHECK_TRUE(unpublishedActiveSuccessorRequiresPromotion(fixture));

    DurableBootSession recovery(fixture);
    const V5ActivePublicationResult recovered =
        recovery.recoverPublication();
    CHECK_TRUE(recovered.status == V5ActivePublicationStatus::Published);
    CHECK_TRUE(recovered.authority_published);
    CHECK_TRUE(finalDurableRootsAreExact(fixture, 7, 19, 18));
    const size_t authority_writes = fixture.authority_blobs.write_calls;
    const size_t journal_writes = fixture.authority_journal.write_calls;

    DurableBootSession repeat(fixture);
    const V5ActivePublicationResult stable = repeat.recoverPublication();
    CHECK_TRUE(stable.status ==
               V5ActivePublicationStatus::NoPendingPublication);
    CHECK_TRUE(!stable.authority_published);
    CHECK_TRUE(fixture.authority_blobs.write_calls == authority_writes);
    CHECK_TRUE(fixture.authority_journal.write_calls == journal_writes);
    CHECK_TRUE(finalDurableRootsAreExact(fixture, 7, 19, 18));
    return true;
}

bool testPromotionProofRejectsLoadLatestStaleReplayAndWrongStore() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    {
        DurableBootSession writer(fixture);
        V5ActiveWritePermit permit;
        CHECK_TRUE(writer.run(1, permit).status ==
                   ProductionV5OperationalBootStatus::ActiveRuntimeReady);
        CHECK_TRUE(writer.
            consumePermitToUnpublishedCapsuleExactlyOnce(permit));
    }
    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord root = {};
    MigrationAuthorityMetadata metadata = {};
    CHECK_TRUE(authority.load(
        fixture.authority_blobs, fixture.authority_journal,
        fixture.workspace, sizeof(fixture.workspace), root, metadata) ==
        MigrationAuthorityStatus::Ok);

    AtomicV5CapsuleStore capsules;
    V5CapsuleMetadata latest = {};
    CHECK_TRUE(capsules.loadLatest(
        fixture.capsule_blobs, fixture.workspace, sizeof(fixture.workspace),
        fixture.decoded_state, latest) == V5CapsuleStatus::Ok);
    V5PromotionRequiredEvidence load_latest_bypass;
    CHECK_TRUE(capsules.issuePromotionRequiredEvidence(
        fixture.capsule_blobs, fixture.workspace, sizeof(fixture.workspace),
        load_latest_bypass) == V5CapsuleStatus::NotLoaded);
    CHECK_TRUE(!load_latest_bypass.valid());

    V5CapsuleMetadata successor = {};
    CHECK_TRUE(capsules.loadReferenced(
        fixture.capsule_blobs, root.capsule, fixture.workspace,
        sizeof(fixture.workspace), fixture.decoded_state, successor) ==
        V5CapsuleStatus::PromotionRequired);
    V5PromotionRequiredEvidence stale;
    V5PromotionRequiredEvidence current;
    CHECK_TRUE(capsules.issuePromotionRequiredEvidence(
        fixture.capsule_blobs, fixture.workspace, sizeof(fixture.workspace),
        stale) == V5CapsuleStatus::Ok);
    CHECK_TRUE(capsules.issuePromotionRequiredEvidence(
        fixture.capsule_blobs, fixture.workspace, sizeof(fixture.workspace),
        current) == V5CapsuleStatus::Ok);
    CHECK_TRUE(capsules.consumePromotionRequiredEvidenceForTesting(
        stale, root.capsule, fixture.workspace, sizeof(fixture.workspace)) ==
        V5CapsuleStatus::RootMismatch);
    CHECK_TRUE(!stale.valid());
    // The failed stale consumption invalidates every proof from that
    // observation; replay cannot fall through to the still-valid object.
    CHECK_TRUE(capsules.consumePromotionRequiredEvidenceForTesting(
        current, root.capsule, fixture.workspace,
        sizeof(fixture.workspace)) == V5CapsuleStatus::RootMismatch);
    CHECK_TRUE(!current.valid());

    CapsuleMemoryStore foreign;
    memcpy(foreign.images, fixture.capsule_blobs.images,
           sizeof(foreign.images));
    memcpy(foreign.lengths, fixture.capsule_blobs.lengths,
           sizeof(foreign.lengths));
    V5CapsuleMetadata foreign_successor = {};
    CHECK_TRUE(capsules.loadReferenced(
        foreign, root.capsule, fixture.workspace, sizeof(fixture.workspace),
        fixture.decoded_state, foreign_successor) ==
        V5CapsuleStatus::PromotionRequired);
    V5PromotionRequiredEvidence foreign_proof;
    CHECK_TRUE(capsules.issuePromotionRequiredEvidence(
        foreign, fixture.workspace, sizeof(fixture.workspace),
        foreign_proof) == V5CapsuleStatus::Ok);
    // Rebinding the issuer to the production store invalidates the foreign
    // store proof even when every byte was cloned.
    CHECK_TRUE(capsules.loadReferenced(
        fixture.capsule_blobs, root.capsule, fixture.workspace,
        sizeof(fixture.workspace), fixture.decoded_state, successor) ==
        V5CapsuleStatus::PromotionRequired);
    CHECK_TRUE(capsules.consumePromotionRequiredEvidenceForTesting(
        foreign_proof, root.capsule, fixture.workspace,
        sizeof(fixture.workspace)) == V5CapsuleStatus::RootMismatch);
    CHECK_TRUE(!foreign_proof.valid());
    clearPersistentState(fixture.decoded_state);
    return true;
}

bool testActiveWritePermitRejectsForeignCapsuleIssuerAndStore() {
    DurableFixture first;
    DurableFixture second;
    CHECK_TRUE(first.initialize());
    CHECK_TRUE(second.initialize());
    DurableBootSession first_session(first);
    DurableBootSession second_session(second);
    V5ActiveWritePermit first_permit;
    V5ActiveWritePermit second_permit;
    CHECK_TRUE(first_session.run(1, first_permit).status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    CHECK_TRUE(second_session.run(1, second_permit).status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    const size_t second_capsule_writes = second.capsule_blobs.write_calls;
    const size_t second_authority_writes = second.authority_blobs.write_calls;
    const V5ActivePublicationResult rejected =
        second_session.publishNext(first_permit);
    CHECK_TRUE(rejected.status ==
               V5ActivePublicationStatus::EvidenceMismatch);
    CHECK_TRUE(!first_permit.valid());
    CHECK_TRUE(second.capsule_blobs.write_calls == second_capsule_writes);
    CHECK_TRUE(second.authority_blobs.write_calls ==
               second_authority_writes);
    CHECK_TRUE(second_permit.valid());

    const V5ActivePublicationResult accepted =
        second_session.publishNext(second_permit);
    CHECK_TRUE(accepted.status == V5ActivePublicationStatus::Published);
    CHECK_TRUE(finalDurableRootsAreExact(second, 7, 19, 18));
    return true;
}

bool recoverPublicationAfterCut(DurableFixture &fixture) {
    fixture.capsule_blobs.fault = WriteFault::None;
    fixture.authority_blobs.fault = WriteFault::None;
    fixture.authority_journal.fault = WriteFault::None;
    DurableBootSession reboot(fixture);
    const V5ActivePublicationResult recovered =
        reboot.recoverPublication();
    return (recovered.status == V5ActivePublicationStatus::Published ||
            recovered.status ==
                V5ActivePublicationStatus::NoPendingPublication) &&
        finalDurableRootsAreExact(fixture, 7, 19, 18);
}

bool testActivePublicationCapsuleWritePowerCutAndStoreThenFailure() {
    for (const WriteFault fault : {
             WriteFault::PowerCutAfterExactStore,
             WriteFault::ReturnFailureAfterExactStore}) {
        DurableFixture fixture;
        CHECK_TRUE(fixture.initialize());
        DurableBootSession session(fixture);
        V5ActiveWritePermit permit;
        CHECK_TRUE(session.run(1, permit).status ==
                   ProductionV5OperationalBootStatus::ActiveRuntimeReady);
        fixture.capsule_blobs.fault_write =
            fixture.capsule_blobs.write_calls + 1U;
        fixture.capsule_blobs.fault = fault;
        bool cut = false;
        V5ActivePublicationResult result = {};
        try {
            result = session.publishNext(permit);
        } catch (const SimulatedPowerCut &) {
            cut = true;
        }
        if (fault == WriteFault::PowerCutAfterExactStore) {
            CHECK_TRUE(cut);
        } else {
            CHECK_TRUE(!cut);
            CHECK_TRUE(result.status ==
                       V5ActivePublicationStatus::StorageFailure);
        }
        CHECK_TRUE(!permit.valid());
        CHECK_TRUE(recoverPublicationAfterCut(fixture));
    }
    return true;
}

bool prepareUnpublishedSuccessor(
    DurableFixture &fixture,
    size_t &authority_writes,
    size_t &journal_writes
) {
    if (!fixture.initialize()) return false;
    DurableBootSession session(fixture);
    V5ActiveWritePermit permit;
    if (session.run(1, permit).status !=
            ProductionV5OperationalBootStatus::ActiveRuntimeReady ||
        !session.consumePermitToUnpublishedCapsuleExactlyOnce(permit)) {
        return false;
    }
    authority_writes = fixture.authority_blobs.write_calls;
    journal_writes = fixture.authority_journal.write_calls;
    return unpublishedActiveSuccessorRequiresPromotion(fixture);
}

bool testActivePublicationAuthorityWalPowerCutBoundaries() {
    for (size_t offset = 1; offset <= 3; ++offset) {
        DurableFixture fixture;
        size_t authority_writes = 0;
        size_t journal_writes = 0;
        CHECK_TRUE(prepareUnpublishedSuccessor(
            fixture, authority_writes, journal_writes));
        fixture.authority_journal.fault_write = journal_writes + offset;
        fixture.authority_journal.fault =
            WriteFault::PowerCutAfterExactStore;
        bool cut = false;
        try {
            DurableBootSession interrupted(fixture);
            (void)interrupted.recoverPublication();
        } catch (const SimulatedPowerCut &) {
            cut = true;
        }
        CHECK_TRUE(cut);
        CHECK_TRUE(recoverPublicationAfterCut(fixture));
    }

    DurableFixture authority_cut;
    size_t authority_writes = 0;
    size_t journal_writes = 0;
    CHECK_TRUE(prepareUnpublishedSuccessor(
        authority_cut, authority_writes, journal_writes));
    authority_cut.authority_blobs.fault_write = authority_writes + 1U;
    authority_cut.authority_blobs.fault =
        WriteFault::PowerCutAfterExactStore;
    bool cut = false;
    try {
        DurableBootSession interrupted(authority_cut);
        (void)interrupted.recoverPublication();
    } catch (const SimulatedPowerCut &) {
        cut = true;
    }
    CHECK_TRUE(cut);
    CHECK_TRUE(recoverPublicationAfterCut(authority_cut));
    return true;
}

bool installForeignCapsulePeer(
    DurableFixture &fixture,
    bool wrong_board,
    bool wrong_epoch,
    uint64_t capsule_generation
) {
    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord root = {};
    MigrationAuthorityMetadata root_metadata = {};
    if (authority.load(
            fixture.authority_blobs, fixture.authority_journal,
            fixture.workspace, sizeof(fixture.workspace), root,
            root_metadata) != MigrationAuthorityStatus::Ok) {
        return false;
    }
    PersistentState state = {};
    if (decodePersistentState(
            fixture.legacy_image, fixture.legacy_length, state) !=
            StateCodecStatus::Ok || state.storage_generation == UINT64_MAX) {
        clearPersistentState(state);
        return false;
    }
    ++state.storage_generation;
    ++state.board_revision;
    if (wrong_board) state.provisioning.board_id.bytes[0] ^= 0x5aU;
    if (wrong_epoch) {
        if (state.board_epoch == UINT64_MAX) {
            clearPersistentState(state);
            return false;
        }
        ++state.board_epoch;
    }
    size_t legacy_length = 0;
    if (encodePersistentState(
            state, fixture.workspace, sizeof(fixture.workspace),
            legacy_length) != StateCodecStatus::Ok) {
        clearPersistentState(state);
        return false;
    }
    V5CapsuleMetadata capsule = {};
    const V5CapsuleStatus encoded = encodeV5CapsuleFromLegacy(
        fixture.workspace, legacy_length, fixture.decoded_state,
        root.activation_id, capsule_generation, kV5Phase2FeatureMask,
        fixture.capsule_blobs.images[root.capsule.slot ^ 1U],
        sizeof(fixture.capsule_blobs.images[0]),
        fixture.capsule_blobs.lengths[root.capsule.slot ^ 1U], capsule);
    clearPersistentState(state);
    clearPersistentState(fixture.decoded_state);
    return encoded == V5CapsuleStatus::Ok;
}

bool testActivePublicationTornAndForeignPeersFailSafely() {
    DurableFixture torn;
    CHECK_TRUE(torn.initialize());
    DurableBootSession torn_boot(torn);
    V5ActiveWritePermit torn_permit;
    CHECK_TRUE(torn_boot.run(1, torn_permit).status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    torn.capsule_blobs.lengths[1] = 37;
    memset(torn.capsule_blobs.images[1], 0xa5,
           torn.capsule_blobs.lengths[1]);
    DurableBootSession torn_recovery(torn);
    CHECK_TRUE(torn_recovery.recoverPublication().status ==
               V5ActivePublicationStatus::NoPendingPublication);
    CHECK_TRUE(torn_boot.publishNext(torn_permit).status ==
               V5ActivePublicationStatus::Published);
    CHECK_TRUE(finalDurableRootsAreExact(torn, 7, 19, 18));

    for (size_t variant = 0; variant < 3; ++variant) {
        DurableFixture foreign;
        CHECK_TRUE(foreign.initialize());
        DurableBootSession boot(foreign);
        V5ActiveWritePermit permit;
        CHECK_TRUE(boot.run(1, permit).status ==
                   ProductionV5OperationalBootStatus::ActiveRuntimeReady);
        CHECK_TRUE(installForeignCapsulePeer(
            foreign, variant == 0, variant == 1,
            variant == 2 ? 3U : 2U));
        DurableBootSession recovery(foreign);
        const V5ActivePublicationResult rejected =
            recovery.recoverPublication();
        CHECK_TRUE(rejected.status ==
                       V5ActivePublicationStatus::Quarantined ||
                   rejected.status ==
                       V5ActivePublicationStatus::EvidenceMismatch);
    }
    return true;
}

bool testExactStoreThenFailureUsesReadbackWithoutDuplicateWrite() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    fixture.authority_blobs.fault_write = 1;
    fixture.authority_blobs.fault =
        WriteFault::ReturnFailureAfterExactStore;
    fixture.ota_blobs.fault_write = 1;
    fixture.ota_blobs.fault = WriteFault::ReturnFailureAfterExactStore;
    DurableBootSession session(fixture);
    V5ActiveWritePermit permit;
    const ProductionV5OperationalBootResult result = session.run(1, permit);
    CHECK_TRUE(result.status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    CHECK_TRUE(result.active_runtime_allowed);
    CHECK_TRUE(fixture.authority_blobs.write_calls == 1);
    CHECK_TRUE(fixture.ota_blobs.write_calls == 1);
    CHECK_TRUE(finalDurableRootsAreExact(fixture, 6, 19));
    return true;
}

bool testPendingReceiptIsOneShotAndClearedAcrossFailures() {
    DurableFixture completed;
    CHECK_TRUE(completed.initialize());
    DurableBootSession completed_session(completed);
    V5ActiveWritePermit completed_permit;
    const ProductionV5OperationalBootResult completed_result =
        completed_session.run(1, completed_permit);
    CHECK_TRUE(completed_result.status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    CHECK_TRUE(completed_session.pendingReceiptClearedForTesting());
    const size_t completed_ota_writes = completed.ota_blobs.write_calls;
    CHECK_TRUE(completed_session.consumeConfirmedTerminalForTesting() ==
               V5OperationalBootStepStatus::RecoveryRequired);
    CHECK_TRUE(completed_session.pendingReceiptClearedForTesting());
    CHECK_TRUE(completed.ota_blobs.write_calls == completed_ota_writes);

    DurableFixture mismatched;
    CHECK_TRUE(mismatched.initialize());
    CHECK_TRUE(mismatched.legacy_length > 1U);
    mismatched.legacy_image[mismatched.legacy_length / 2U] ^= UINT8_C(1);
    DurableBootSession mismatched_session(mismatched);
    V5ActiveWritePermit mismatched_permit;
    const ProductionV5OperationalBootResult mismatched_result =
        mismatched_session.run(1, mismatched_permit);
    CHECK_TRUE(mismatched_result.status ==
               ProductionV5OperationalBootStatus::RecoveryRequired);
    CHECK_TRUE(mismatched_result.step_status ==
               V5OperationalBootStepStatus::EvidenceMismatch);
    CHECK_TRUE(!mismatched_result.active_runtime_allowed);
    CHECK_TRUE(mismatched_session.pendingReceiptClearedForTesting());
    const size_t mismatched_ota_writes = mismatched.ota_blobs.write_calls;
    CHECK_TRUE(mismatched_session.consumeConfirmedTerminalForTesting() ==
               V5OperationalBootStepStatus::RecoveryRequired);
    CHECK_TRUE(mismatched_session.pendingReceiptClearedForTesting());
    CHECK_TRUE(mismatched.ota_blobs.write_calls == mismatched_ota_writes);
    return true;
}

bool testAuthorityExactStorePowerCutRecoversOnFreshBoot() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    fixture.authority_blobs.fault_write = 1;
    fixture.authority_blobs.fault = WriteFault::PowerCutAfterExactStore;
    bool cut = false;
    DurableBootSession interrupted(fixture);
    try {
        V5ActiveWritePermit interrupted_permit;
        (void)interrupted.run(1, interrupted_permit);
    } catch (const SimulatedPowerCut &) {
        cut = true;
    }
    CHECK_TRUE(cut);
    CHECK_TRUE(interrupted.pendingReceiptClearedForTesting());
    const size_t interrupted_ota_writes = fixture.ota_blobs.write_calls;
    CHECK_TRUE(interrupted.consumeConfirmedTerminalForTesting() ==
               V5OperationalBootStepStatus::RecoveryRequired);
    CHECK_TRUE(interrupted.pendingReceiptClearedForTesting());
    CHECK_TRUE(fixture.ota_blobs.write_calls == interrupted_ota_writes);
    CHECK_TRUE(fixture.authority_blobs.write_calls == 1);
    CHECK_TRUE(fixture.ota_blobs.write_calls == 0);
    fixture.authority_blobs.fault = WriteFault::None;

    DurableBootSession recovered_session(fixture);
    V5ActiveWritePermit recovered_permit;
    const ProductionV5OperationalBootResult recovered =
        recovered_session.run(2, recovered_permit);
    CHECK_TRUE(recovered.status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    CHECK_TRUE(recovered.active_runtime_allowed);
    CHECK_TRUE(finalDurableRootsAreExact(fixture, 6, 19));
    // Recovery completes the PREPARED authority WAL. It never commits a
    // second Active successor or writes a second physical authority root.
    CHECK_TRUE(fixture.authority_blobs.write_calls == 1);
    CHECK_TRUE(fixture.ota_blobs.write_calls == 1);
    return true;
}

bool testOtaNoneExactStorePowerCutRecoversWithoutAuthorityReplay() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    fixture.ota_blobs.fault_write = 1;
    fixture.ota_blobs.fault = WriteFault::PowerCutAfterExactStore;
    bool cut = false;
    try {
        DurableBootSession interrupted(fixture);
        V5ActiveWritePermit interrupted_permit;
        (void)interrupted.run(1, interrupted_permit);
    } catch (const SimulatedPowerCut &) {
        cut = true;
    }
    CHECK_TRUE(cut);
    CHECK_TRUE(fixture.authority_blobs.write_calls == 1);
    CHECK_TRUE(fixture.ota_blobs.write_calls == 1);
    fixture.ota_blobs.fault = WriteFault::None;
    const size_t authority_writes = fixture.authority_blobs.write_calls;
    const size_t authority_journal_writes =
        fixture.authority_journal.write_calls;
    const size_t ota_writes = fixture.ota_blobs.write_calls;

    DurableBootSession recovered_session(fixture);
    V5ActiveWritePermit recovered_permit;
    const ProductionV5OperationalBootResult recovered =
        recovered_session.run(2, recovered_permit);
    CHECK_TRUE(recovered.status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    CHECK_TRUE(recovered.active_runtime_allowed);
    CHECK_TRUE(finalDurableRootsAreExact(fixture, 6, 19));
    CHECK_TRUE(fixture.authority_blobs.write_calls == authority_writes);
    CHECK_TRUE(fixture.authority_journal.write_calls ==
               authority_journal_writes);
    CHECK_TRUE(fixture.ota_blobs.write_calls == ota_writes);
    return true;
}

bool testActiveExactNoneFreshBootIsWriteFreeAndIdempotent() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    {
        DurableBootSession first_session(fixture);
        V5ActiveWritePermit first_permit;
        const ProductionV5OperationalBootResult first =
            first_session.run(1, first_permit);
        CHECK_TRUE(first.status ==
                   ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    }
    const size_t authority_writes = fixture.authority_blobs.write_calls;
    const size_t authority_journal_writes =
        fixture.authority_journal.write_calls;
    const size_t ota_writes = fixture.ota_blobs.write_calls;
    const size_t lifecycle_writes = fixture.lifecycle_blobs.write_calls;

    fixture.observation.current_boot_session_nonce =
        UINT64_C(0xB66B223344556677);
    DurableBootSession reboot_session(fixture);
    V5ActiveWritePermit reboot_permit;
    const ProductionV5OperationalBootResult reboot =
        reboot_session.run(2, reboot_permit);
    CHECK_TRUE(reboot.status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    CHECK_TRUE(reboot.active_runtime_allowed);
    CHECK_TRUE(finalDurableRootsAreExact(fixture, 6, 19));
    CHECK_TRUE(fixture.authority_blobs.write_calls == authority_writes);
    CHECK_TRUE(fixture.authority_journal.write_calls ==
               authority_journal_writes);
    CHECK_TRUE(fixture.ota_blobs.write_calls == ota_writes);
    CHECK_TRUE(fixture.lifecycle_blobs.write_calls == lifecycle_writes);
    CHECK_TRUE(fixture.live_roots.activation_calls == 1);
    CHECK_TRUE(fixture.live_roots.active_calls == 2);
    CHECK_TRUE(reboot_session.
        consumePermitToUnpublishedCapsuleExactlyOnce(reboot_permit));
    return true;
}

bool testActiveJournalRootRequiresPersistedCleanExactSuccessor() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    {
        DurableBootSession first(fixture);
        V5ActiveWritePermit permit;
        CHECK_TRUE(first.run(1, permit).status ==
                   ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    }

    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord active = {};
    MigrationAuthorityMetadata authority_metadata = {};
    CHECK_TRUE(authority.load(
                   fixture.authority_blobs, fixture.authority_journal,
                   fixture.workspace, sizeof(fixture.workspace), active,
                   authority_metadata) == MigrationAuthorityStatus::Ok);
    CHECK_TRUE(active.phase == MigrationPhase::Active);
    AtomicOtaJournalStore ota;
    OtaJournalRecord none = {};
    CHECK_TRUE(ota.load(fixture.ota_blobs, none) == OtaJournalStatus::Ok);
    CHECK_TRUE(v5OperationalJournalRootExact(
        active, none, ota.hasActiveSlot(), ota.recoveredFromCorruptPeer()));
    CHECK_TRUE(!v5OperationalJournalRootExact(active, none, false, false));
    CHECK_TRUE(!v5OperationalJournalRootExact(active, none, true, true));

    OtaJournalRecord wrong_generation = none;
    ++wrong_generation.generation;
    CHECK_TRUE(validateOtaJournalRecord(wrong_generation) ==
               OtaJournalStatus::Ok);
    CHECK_TRUE(!v5OperationalJournalRootExact(
        active, wrong_generation, true, false));

    OtaJournalRecord confirmed = {};
    const size_t confirmed_slot = ota.activeSlot() == OtaJournalStorageSlot::A
        ? 1U : 0U;
    CHECK_TRUE(decodeOtaJournal(
                   fixture.ota_blobs.images[confirmed_slot],
                   fixture.ota_blobs.lengths[confirmed_slot], confirmed) ==
               OtaJournalStatus::Ok);
    CHECK_TRUE(confirmed.phase == OtaJournalPhase::Confirmed);
    CHECK_TRUE(v5OperationalJournalRootExact(
        active, confirmed, true, false));
    MigrationAuthorityRecord cutover = active;
    cutover.phase = MigrationPhase::CutoverArmed;
    CHECK_TRUE(v5OperationalJournalRootExact(
        cutover, confirmed, true, false));
    CHECK_TRUE(!v5OperationalJournalRootExact(
        cutover, none, true, false));
    confirmed.transaction.transaction_digest[0] ^= 1U;
    CHECK_TRUE(!v5OperationalJournalRootExact(
        active, confirmed, true, false));
    return true;
}

bool testCorruptJournalBlocksPromotionUntilRepairAndFreshReload() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    {
        DurableBootSession writer(fixture);
        V5ActiveWritePermit permit;
        CHECK_TRUE(writer.run(1, permit).status ==
                   ProductionV5OperationalBootStatus::ActiveRuntimeReady);
        CHECK_TRUE(writer.consumePermitToUnpublishedCapsuleExactlyOnce(permit));
    }
    CHECK_TRUE(unpublishedActiveSuccessorRequiresPromotion(fixture));
    CHECK_TRUE(corruptInactiveOtaJournalPeer(fixture));

    AtomicOtaJournalStore degraded;
    OtaJournalRecord journal = {};
    CHECK_TRUE(degraded.load(fixture.ota_blobs, journal) ==
               OtaJournalStatus::Ok);
    CHECK_TRUE(degraded.recoveredFromCorruptPeer());
    const size_t authority_writes = fixture.authority_blobs.write_calls;
    const size_t authority_journal_writes =
        fixture.authority_journal.write_calls;
    const size_t capsule_writes = fixture.capsule_blobs.write_calls;
    const size_t ota_writes = fixture.ota_blobs.write_calls;
    {
        DurableBootSession blocked(fixture);
        V5ActiveWritePermit permit;
        const ProductionV5OperationalBootResult result = blocked.run(2, permit);
        CHECK_TRUE(result.status ==
                   ProductionV5OperationalBootStatus::RecoveryRequired);
        CHECK_TRUE(!result.active_runtime_allowed);
        CHECK_TRUE(!permit.valid());
    }
    CHECK_TRUE(fixture.authority_blobs.write_calls == authority_writes);
    CHECK_TRUE(fixture.authority_journal.write_calls ==
               authority_journal_writes);
    CHECK_TRUE(fixture.capsule_blobs.write_calls == capsule_writes);
    CHECK_TRUE(fixture.ota_blobs.write_calls == ota_writes);

    CHECK_TRUE(degraded.repairRedundancy(fixture.ota_blobs, journal) ==
               OtaJournalStatus::Ok);
    AtomicOtaJournalStore repaired;
    OtaJournalRecord repaired_journal = {};
    CHECK_TRUE(repaired.load(fixture.ota_blobs, repaired_journal) ==
               OtaJournalStatus::Ok);
    CHECK_TRUE(repaired.hasActiveSlot());
    CHECK_TRUE(!repaired.recoveredFromCorruptPeer());
    CHECK_TRUE(fixture.ota_blobs.write_calls == ota_writes + 1U);

    {
        DurableBootSession recovery(fixture);
        CHECK_TRUE(recovery.recoverPublication().status ==
                   V5ActivePublicationStatus::Published);
    }
    fixture.observation.current_boot_session_nonce =
        UINT64_C(0xD88D223344556677);
    DurableBootSession fresh(fixture);
    V5ActiveWritePermit fresh_permit;
    const ProductionV5OperationalBootResult reopened = fresh.run(3, fresh_permit);
    CHECK_TRUE(reopened.status ==
               ProductionV5OperationalBootStatus::ActiveRuntimeReady);
    CHECK_TRUE(reopened.active_runtime_allowed);
    CHECK_TRUE(fresh_permit.valid());
    return true;
}

OtaJournalRecord ownerForwardJournal(
    const MigrationAuthorityRecord &active
) {
    OtaJournalRecord record = {};
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = 29;
    record.phase = OtaJournalPhase::RunningPending;
    OtaJournalTransaction &tx = record.transaction;
    tx.kind = OtaTransactionKind::OperationalUpdate;
    fillBytes(tx.transaction_digest, sizeof(tx.transaction_digest), 0xA1);
    memcpy(tx.board_id, active.board_id, sizeof(tx.board_id));
    tx.source_partition = otaPartition(active.primary_image);
    tx.target_partition = {
        tx.source_partition.slot == OtaImageSlot::Ota0
            ? OtaImageSlot::Ota1 : OtaImageSlot::Ota0,
        tx.source_partition.slot == OtaImageSlot::Ota0
            ? kMigrationOta1PartitionAddress
            : kMigrationOta0PartitionAddress,
        kMigrationOperationalPartitionBytes,
    };
    tx.source_image_size = active.primary_image.image_length;
    tx.target_image_size = active.primary_image.image_length + 4096U;
    tx.source_software_version = active.primary_image.software_version;
    tx.target_software_version = tx.source_software_version + 1U;
    tx.source_secure_version = active.primary_image.secure_version;
    tx.source_minimum_secure_version = tx.source_secure_version;
    tx.target_secure_version = tx.source_secure_version;
    memcpy(tx.source_image_digest, active.primary_image.image_sha256,
           sizeof(tx.source_image_digest));
    fillBytes(tx.target_image_digest, sizeof(tx.target_image_digest), 0xB1);
    tx.source_capability = capability(
        OtaImageRole::V5Operational, tx.source_image_size);
    tx.target_capability = capability(
        OtaImageRole::V5Operational, tx.target_image_size);
    tx.persistent_state_generation = active.source.storage_generation;
    tx.persistent_state_installed_software_version =
        tx.source_software_version;
    memcpy(tx.persistent_state_digest, active.source.image_sha256,
           sizeof(tx.persistent_state_digest));
    fillBytes(tx.target_persistent_state_digest,
              sizeof(tx.target_persistent_state_digest), 0xC1);
    return record;
}

bool testOperationalOwnerLegacyReadPolicyAndScrub() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    OtaJournalRecord confirmed = {};
    CHECK_TRUE(decodeOtaJournal(
        fixture.ota_blobs.images[0], fixture.ota_blobs.lengths[0],
        confirmed) == OtaJournalStatus::Ok);

    CountingLegacyStateStore legacy;
    legacy.put(fixture.legacy_image, fixture.legacy_length);
    uint8_t secret[kPersistentImageMaximumBytes];
    uint8_t scratch[kV5CapsuleMaximumBytes];
    memset(secret, 0xA5, sizeof(secret));
    memset(scratch, 0x5A, sizeof(scratch));
    {
        V5OperationalLegacySourceSession session(secret, sizeof(secret));
        CHECK_TRUE(bytesZero(secret, sizeof(secret)));
        CHECK_TRUE(v5OperationalOwnerRequiresFrozenLegacy(
            fixture.current, confirmed));
        CHECK_TRUE(session.prepare(
            fixture.current, confirmed, legacy, scratch, sizeof(scratch)));
        CHECK_TRUE(legacy.reads == 1U);
        CHECK_TRUE(session.loaded());
        CHECK_TRUE(session.view().length == fixture.legacy_length);
        CHECK_TRUE(memcmp(session.view().data, fixture.legacy_image,
                          fixture.legacy_length) == 0);
        CHECK_TRUE(bytesZero(scratch, sizeof(scratch)));
        session.clear();
        CHECK_TRUE(!session.loaded());
        CHECK_TRUE(bytesZero(secret, sizeof(secret)));

        MigrationAuthorityRecord active = fixture.current;
        active.phase = MigrationPhase::Active;
        OtaJournalRecord none = {};
        initializeOtaJournalNone(none);
        legacy.reads = 0;
        memset(secret, 0xA6, sizeof(secret));
        CHECK_TRUE(session.prepare(
            active, none, legacy, scratch, sizeof(scratch)));
        CHECK_TRUE(legacy.reads == 0U);
        CHECK_TRUE(!session.loaded());
        CHECK_TRUE(bytesZero(secret, sizeof(secret)));

        const OtaJournalRecord forward = ownerForwardJournal(active);
        CHECK_TRUE(validateOtaJournalRecord(forward) == OtaJournalStatus::Ok);
        legacy.reads = 0;
        memset(secret, 0xA7, sizeof(secret));
        CHECK_TRUE(session.prepare(
            active, forward, legacy, scratch, sizeof(scratch)));
        CHECK_TRUE(legacy.reads == 0U);
        CHECK_TRUE(!session.loaded());
        CHECK_TRUE(bytesZero(secret, sizeof(secret)));

        // Authority-commit/store-then-fail recovery still needs the exact
        // terminal source, but a malformed source can never survive failure.
        legacy.reads = 0;
        legacy.image[fixture.legacy_length / 2U] ^= 0x80U;
        CHECK_TRUE(!session.prepare(
            active, confirmed, legacy, scratch, sizeof(scratch)));
        CHECK_TRUE(legacy.reads == 2U);
        CHECK_TRUE(!session.loaded());
        CHECK_TRUE(bytesZero(secret, sizeof(secret)));
        CHECK_TRUE(bytesZero(scratch, sizeof(scratch)));
    }
    CHECK_TRUE(bytesZero(secret, sizeof(secret)));
    CHECK_TRUE(legacy.writes == 0U);
    return true;
}

bool testOperationalOwnerObservationExactComparison() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    const OtaBootObservation original = fixture.observation;
    OtaBootObservation changed = original;
    CHECK_TRUE(v5OperationalBootObservationsExact(original, changed));

    changed.journal_quality = OtaJournalQuality::RecoveredCorruptPeer;
    CHECK_TRUE(!v5OperationalBootObservationsExact(original, changed));
    changed = original;
    changed.running_image.image_digest[0] ^= 1U;
    CHECK_TRUE(!v5OperationalBootObservationsExact(original, changed));
    changed = original;
    changed.source.capability.reader_abi ^= 1U;
    CHECK_TRUE(!v5OperationalBootObservationsExact(original, changed));
    changed = original;
    changed.target.state = OtaPlatformImageState::PendingVerify;
    CHECK_TRUE(!v5OperationalBootObservationsExact(original, changed));
    changed = original;
    changed.protected_state.active_digest[0] ^= 1U;
    CHECK_TRUE(!v5OperationalBootObservationsExact(original, changed));
    changed = original;
    changed.hardware_secure_floor += 1U;
    CHECK_TRUE(!v5OperationalBootObservationsExact(original, changed));
    changed = original;
    changed.selection_lease.status =
        OtaSelectionLeaseStatus::ArmedForCurrentBoot;
    CHECK_TRUE(!v5OperationalBootObservationsExact(original, changed));
    changed = original;
    changed.local_health = OtaLocalHealth::Failed;
    CHECK_TRUE(!v5OperationalBootObservationsExact(original, changed));
    return true;
}

bool testOperationalOwnerPromotionRecoveryPreflightMatrix() {
    DurableFixture fixture;
    CHECK_TRUE(fixture.initialize());
    MigrationAuthorityRecord active = fixture.current;
    active.phase = MigrationPhase::Active;
    OtaJournalRecord none = {};
    initializeOtaJournalNone(none);
    V5OperationalPromotionRecoveryFacts facts = {
        V5CapsuleStatus::PromotionRequired,
        MigrationLifecycleStatus::Ok,
        MigrationLifecycleState::LegacyForbidden,
        true,
        true,
        true,
        true,
    };
    CHECK_TRUE(v5OperationalPromotionRecoveryEligible(active, none, facts));

    size_t simulated_mutations = 0;
    const auto attempt = [&simulated_mutations](
        const MigrationAuthorityRecord &root,
        const OtaJournalRecord &journal,
        const V5OperationalPromotionRecoveryFacts &observed
    ) {
        if (v5OperationalPromotionRecoveryEligible(root, journal, observed)) {
            ++simulated_mutations;
        }
    };
    OtaJournalRecord confirmed = {};
    CHECK_TRUE(decodeOtaJournal(
        fixture.ota_blobs.images[0], fixture.ota_blobs.lengths[0],
        confirmed) == OtaJournalStatus::Ok);
    attempt(active, confirmed, facts);
    const OtaJournalRecord forward = ownerForwardJournal(active);
    CHECK_TRUE(validateOtaJournalRecord(forward) == OtaJournalStatus::Ok);
    attempt(active, forward, facts);
    OtaJournalRecord foreign = none;
    foreign.transaction.board_id[0] = 1U;
    attempt(active, foreign, facts);
    MigrationAuthorityRecord armed = active;
    armed.phase = MigrationPhase::CutoverArmed;
    attempt(armed, none, facts);
    V5OperationalPromotionRecoveryFacts rejected = facts;
    rejected.journal_root_exact = false;
    attempt(active, none, rejected);
    rejected = facts;
    rejected.offline_security_passed = false;
    attempt(active, none, rejected);
    rejected = facts;
    rejected.lifecycle_state = MigrationLifecycleState::LegacyPermitted;
    attempt(active, none, rejected);
    rejected = facts;
    rejected.capsule_status = V5CapsuleStatus::Ok;
    attempt(active, none, rejected);
    rejected = facts;
    rejected.physical_observation_exact = false;
    attempt(active, none, rejected);
    rejected = facts;
    rejected.live_roots_exact = false;
    attempt(active, none, rejected);
    CHECK_TRUE(simulated_mutations == 0U);
    return true;
}

bool testRole2IncompleteTargetProjectionIsNarrowAndFailClosed() {
    PlatformV5IncompleteTargetFacts facts = {
        true,
        OtaJournalPhase::TargetWriteIntent,
        true,
        true,
        true,
        false,
        false,
        PlatformOtaTargetEvidenceClass::DisposablePreWriteTarget,
        OtaPlatformImageState::Undefined,
    };
    CHECK_TRUE(platformAllowsV5MaintenanceIncompleteTarget(facts));
    // Durable intent may predate metadata invalidation; an old signed VALID
    // image is content-free disposable evidence, never an exact target.
    facts.target_state = OtaPlatformImageState::Valid;
    CHECK_TRUE(platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.target_state = OtaPlatformImageState::Invalid;
    CHECK_TRUE(platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.target_state = OtaPlatformImageState::Aborted;
    CHECK_TRUE(platformAllowsV5MaintenanceIncompleteTarget(facts));

    // Recovery terminal re-entry is narrower: the target must have reached an
    // independently observed IDF rollback terminal, never merely Undefined.
    facts.phase = OtaJournalPhase::RescueRecoveryMaintenance;
    CHECK_TRUE(platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.target_state = OtaPlatformImageState::Invalid;
    CHECK_TRUE(platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.target_state = OtaPlatformImageState::Undefined;
    CHECK_TRUE(!platformAllowsV5MaintenanceIncompleteTarget(facts));

    // Source mismatch, target selection, pending/unknown state, Role-1 mode,
    // and every non-authorized phase must remain closed before reconciliation.
    facts.phase = OtaJournalPhase::TargetWriteIntent;
    facts.target_state = OtaPlatformImageState::Undefined;
    facts.source_full_exact = false;
    CHECK_TRUE(!platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.source_full_exact = true;
    facts.target_is_running = true;
    CHECK_TRUE(!platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.target_is_running = false;
    facts.target_is_boot = true;
    CHECK_TRUE(!platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.target_is_boot = false;
    facts.target_state = OtaPlatformImageState::PendingVerify;
    CHECK_TRUE(!platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.target_state = OtaPlatformImageState::Unknown;
    CHECK_TRUE(!platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.target_state = OtaPlatformImageState::Undefined;
    facts.v5_protected_root_mode = false;
    CHECK_TRUE(!platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.v5_protected_root_mode = true;
    for (const OtaJournalPhase rejected : {
             OtaJournalPhase::ImageVerified,
             OtaJournalPhase::BootSelected,
             OtaJournalPhase::RunningPending,
             OtaJournalPhase::Confirmed,
             OtaJournalPhase::RescueReturnRecoveryMaintenance}) {
        facts.phase = rejected;
        CHECK_TRUE(!platformAllowsV5MaintenanceIncompleteTarget(facts));
    }

    // Unknown IO, allocation exhaustion, and hash/read failures are distinct
    // and rejected. A full mismatch/descriptor confusion is accepted only
    // after the platform classifies all bytes as an IO-clean disposable target;
    // callers cannot relabel those untrusted classifications themselves.
    facts.phase = OtaJournalPhase::TargetWriteIntent;
    for (const PlatformOtaTargetEvidenceClass rejected : {
             PlatformOtaTargetEvidenceClass::IoFailure,
             PlatformOtaTargetEvidenceClass::ResourceFailure,
             PlatformOtaTargetEvidenceClass::HashFailure,
             PlatformOtaTargetEvidenceClass::FullImageMismatch,
             PlatformOtaTargetEvidenceClass::DescriptorMismatch}) {
        facts.target_evidence_class = rejected;
        CHECK_TRUE(!platformAllowsV5MaintenanceIncompleteTarget(facts));
    }
    facts.target_evidence_class =
        PlatformOtaTargetEvidenceClass::DisposablePreWriteTarget;
    CHECK_TRUE(platformAllowsV5MaintenanceIncompleteTarget(facts));
    facts.phase = OtaJournalPhase::RescueValidationTargetWriteIntent;
    CHECK_TRUE(!platformAllowsV5MaintenanceIncompleteTarget(facts));
    return true;
}

bool testRole1ValidationWriteProjectionIsSeparateAndFailClosed() {
    PlatformRole1RescueValidationIncompleteTargetFacts facts = {
        false,
        OtaJournalPhase::RescueValidationTargetWriteIntent,
        OtaTransactionKind::RescueValidation,
        true,
        true,
        true,
        false,
        false,
        PlatformOtaTargetEvidenceClass::DisposablePreWriteTarget,
        OtaPlatformImageState::Undefined,
    };
    for (const OtaPlatformImageState allowed : {
             OtaPlatformImageState::Valid,
             OtaPlatformImageState::Undefined,
             OtaPlatformImageState::Invalid,
             OtaPlatformImageState::Aborted}) {
        facts.target_state = allowed;
        CHECK_TRUE(
            platformAllowsRole1RescueValidationIncompleteTarget(facts));
    }

    facts.target_state = OtaPlatformImageState::PendingVerify;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.target_state = OtaPlatformImageState::New;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.target_state = OtaPlatformImageState::Unknown;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.target_state = OtaPlatformImageState::Undefined;

    facts.v5_protected_root_mode = true;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.v5_protected_root_mode = false;
    facts.phase = OtaJournalPhase::TargetWriteIntent;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.phase = OtaJournalPhase::RescueValidationTargetWriteIntent;
    facts.transaction_kind = OtaTransactionKind::RescueToOperational;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.transaction_kind = OtaTransactionKind::RescueValidation;
    facts.source_full_exact = false;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.source_full_exact = true;
    facts.running_is_source = false;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.running_is_source = true;
    facts.boot_is_source = false;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.boot_is_source = true;
    facts.target_is_running = true;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.target_is_running = false;
    facts.target_is_boot = true;
    CHECK_TRUE(!platformAllowsRole1RescueValidationIncompleteTarget(facts));
    facts.target_is_boot = false;
    for (const PlatformOtaTargetEvidenceClass rejected : {
             PlatformOtaTargetEvidenceClass::IoFailure,
             PlatformOtaTargetEvidenceClass::ResourceFailure,
             PlatformOtaTargetEvidenceClass::HashFailure,
             PlatformOtaTargetEvidenceClass::FullImageMismatch,
             PlatformOtaTargetEvidenceClass::DescriptorMismatch}) {
        facts.target_evidence_class = rejected;
        CHECK_TRUE(
            !platformAllowsRole1RescueValidationIncompleteTarget(facts));
    }
    facts.target_evidence_class =
        PlatformOtaTargetEvidenceClass::DisposablePreWriteTarget;
    CHECK_TRUE(platformAllowsRole1RescueValidationIncompleteTarget(facts));
    return true;
}

bool testRole1ValidationWriteTerminalIsTypedAndDisjoint() {
    CHECK_TRUE(platformOtaBootTerminalKind(
                   OtaReconcileAction::ContinueRescueValidationWrite,
                   true, false) ==
               PlatformOtaBootTerminalKind::RescueValidationWrite);
    CHECK_TRUE(platformOtaBootTerminalKind(
                   OtaReconcileAction::ContinueRescueValidationWrite,
                   false, false) == PlatformOtaBootTerminalKind::None);
    CHECK_TRUE(platformOtaBootTerminalKind(
                   OtaReconcileAction::ContinueRescueValidationWrite,
                   true, true) == PlatformOtaBootTerminalKind::None);

    CHECK_TRUE(platformOtaBootTerminalKind(
                   OtaReconcileAction::ContinueNormalBoot, true, false) ==
               PlatformOtaBootTerminalKind::NormalRuntime);
    CHECK_TRUE(platformOtaBootTerminalKind(
                   OtaReconcileAction::ContinueNormalBoot, true, true) ==
               PlatformOtaBootTerminalKind::None);
    CHECK_TRUE(platformOtaBootTerminalKind(
                   OtaReconcileAction::ContinueRescueMaintenance,
                   true, true) ==
               PlatformOtaBootTerminalKind::RescueMaintenance);
    CHECK_TRUE(platformOtaBootTerminalKind(
                   OtaReconcileAction::AwaitLocalHealth, true, false) ==
               PlatformOtaBootTerminalKind::None);
    CHECK_TRUE(platformOtaBootTerminalKind(
                   OtaReconcileAction::ArmSelectionLease, true, false) ==
               PlatformOtaBootTerminalKind::None);
    return true;
}

bool testOtaBootGuardReleasePolicyIsModeExactAndIdempotent() {
    ProductionOtaBootGuardReleaseFacts facts = {
        true,   // implementation_available
        false,  // operation_active
        false,  // image_read_workspace_borrowed
        true,   // runtime_healthy
        false,  // maintenance_ready
        false,  // rescue_validation_write_ready
        true,   // terminal_observation_valid
        false,  // runtime_faulted
    };
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff) ==
               ProductionOtaBootGuardReleaseStatus::Released);
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::
                       RescueValidationWriteAuthorizationConsumed) ==
               ProductionOtaBootGuardReleaseStatus::InvalidState);

    // A released or never-created pimpl is idempotent and cannot manufacture
    // a terminal capability on either route.
    facts.implementation_available = false;
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff) ==
               ProductionOtaBootGuardReleaseStatus::AlreadyReleased);
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::
                       RescueValidationWriteAuthorizationConsumed) ==
               ProductionOtaBootGuardReleaseStatus::AlreadyReleased);
    facts.implementation_available = true;

    facts.operation_active = true;
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff) ==
               ProductionOtaBootGuardReleaseStatus::Busy);
    facts.operation_active = false;
    facts.image_read_workspace_borrowed = true;
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff) ==
               ProductionOtaBootGuardReleaseStatus::Busy);
    facts.image_read_workspace_borrowed = false;

    facts.runtime_faulted = true;
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff) ==
               ProductionOtaBootGuardReleaseStatus::InvalidState);
    facts.runtime_faulted = false;
    facts.terminal_observation_valid = false;
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff) ==
               ProductionOtaBootGuardReleaseStatus::InvalidState);
    facts.terminal_observation_valid = true;

    // Maintenance remains owned for Role 2.  It is not a normal handoff and
    // it cannot impersonate the phase-12 consume seam.
    facts.runtime_healthy = false;
    facts.maintenance_ready = true;
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff) ==
               ProductionOtaBootGuardReleaseStatus::InvalidState);
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::
                       RescueValidationWriteAuthorizationConsumed) ==
               ProductionOtaBootGuardReleaseStatus::InvalidState);

    // The phase-12 terminal is disjoint: the public normal handoff rejects it,
    // while only the private consume-complete mode may release it.
    facts.maintenance_ready = false;
    facts.rescue_validation_write_ready = true;
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff) ==
               ProductionOtaBootGuardReleaseStatus::InvalidState);
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::
                       RescueValidationWriteAuthorizationConsumed) ==
               ProductionOtaBootGuardReleaseStatus::Released);

    // Any mixed terminal flags fail closed on both routes.
    facts.runtime_healthy = true;
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff) ==
               ProductionOtaBootGuardReleaseStatus::InvalidState);
    CHECK_TRUE(productionOtaBootGuardReleaseDecision(
                   facts,
                   ProductionOtaBootGuardReleaseMode::
                       RescueValidationWriteAuthorizationConsumed) ==
               ProductionOtaBootGuardReleaseStatus::InvalidState);
    return true;
}

bool testConcreteOtaBootGuardReleaseLifecycleScrubsAndFailsClosed() {
    constexpr size_t kProductionOwnerBytes = 20400U;

    // Construction and destruction before begin are allocation-free.  A
    // pre-begin release is an invalid ownership transition, not an already
    // released owner.
    productionOtaBootGuardResetAllocationTesting();
    {
        ProductionOtaBootGuard guard;
        ProductionOtaBootGuardAllocationTestSnapshot snapshot =
            productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.allocation_attempts == 0U);
        CHECK_TRUE(snapshot.successful_allocations == 0U);
        CHECK_TRUE(snapshot.live_allocations == 0U);
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::InvalidState);
    }
    ProductionOtaBootGuardAllocationTestSnapshot snapshot =
        productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.allocation_attempts == 0U);
    CHECK_TRUE(snapshot.releases == 0U);
    CHECK_TRUE(snapshot.live_allocations == 0U);

    // The sole retryable begin failure is owner allocation.  It cannot
    // publish an implementation or terminal, and the same object can retry.
    productionOtaBootGuardResetAllocationTesting();
    {
        ProductionOtaBootGuard guard;
        productionOtaBootGuardSetAllocationFailureForTesting(true);
        CHECK_TRUE(!guard.beginReleaseLifecycleForTesting(
            PlatformOtaBootTerminalKind::NormalRuntime, false, false));
        snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.allocation_attempts == 1U);
        CHECK_TRUE(snapshot.successful_allocations == 0U);
        CHECK_TRUE(snapshot.live_allocations == 0U);
        CHECK_TRUE(snapshot.releases == 0U);
        CHECK_TRUE(guard.faulted());
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::InvalidState);

        productionOtaBootGuardSetAllocationFailureForTesting(false);
        CHECK_TRUE(guard.beginReleaseLifecycleForTesting(
            PlatformOtaBootTerminalKind::NormalRuntime, false, false));
        snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.allocation_attempts == 2U);
        CHECK_TRUE(snapshot.successful_allocations == 1U);
        CHECK_TRUE(snapshot.live_allocations == 1U);
        CHECK_TRUE(snapshot.last_allocation_size == kProductionOwnerBytes);
        CHECK_TRUE(snapshot.last_allocation_alignment == alignof(uint64_t));

        // Once an owner exists, a second begin is terminally rejected and may
        // neither allocate nor mutate the published terminal.
        CHECK_TRUE(!guard.beginReleaseLifecycleForTesting(
            PlatformOtaBootTerminalKind::NormalRuntime, false, false));
        snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.allocation_attempts == 2U);
        CHECK_TRUE(snapshot.live_allocations == 1U);
        CHECK_TRUE(guard.healthy());
        CHECK_TRUE(!guard.maintenanceReady());
        CHECK_TRUE(!guard.rescueValidationWriteReady());
        CHECK_TRUE(!guard.faulted());
        CHECK_TRUE(guard.status() == PlatformOtaStatus::Ok);
        CHECK_TRUE(validateOtaJournalRecord(guard.journal()) ==
                   OtaJournalStatus::Ok);
        OtaBootObservation observation = {};
        CHECK_TRUE(guard.terminalObservation(observation));
        CHECK_TRUE(observation.current_boot_session_nonce == 1U);

        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::Released);
        snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.releases == 1U);
        CHECK_TRUE(snapshot.live_allocations == 0U);
        CHECK_TRUE(snapshot.last_release_zeroized);

        CHECK_TRUE(!guard.healthy());
        CHECK_TRUE(!guard.maintenanceReady());
        CHECK_TRUE(!guard.rescueValidationWriteReady());
        CHECK_TRUE(guard.faulted());
        CHECK_TRUE(guard.status() == PlatformOtaStatus::ResourceLimit);
        memset(&observation, 0xA5, sizeof(observation));
        CHECK_TRUE(!guard.terminalObservation(observation));
        const uint8_t *observation_bytes =
            reinterpret_cast<const uint8_t *>(&observation);
        for (size_t index = 0; index < sizeof(observation); ++index) {
            CHECK_TRUE(observation_bytes[index] == 0U);
        }
        CHECK_TRUE(validateOtaJournalRecord(guard.journal()) !=
                   OtaJournalStatus::Ok);

        // A second release is a write-free no-op and can never revive a
        // terminal getter or double-free the owner.
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::AlreadyReleased);
        snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.releases == 1U);
        CHECK_TRUE(snapshot.live_allocations == 0U);

        // Released is one-way: begin cannot allocate a replacement owner.
        CHECK_TRUE(!guard.beginReleaseLifecycleForTesting(
            PlatformOtaBootTerminalKind::NormalRuntime, false, false));
        snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.allocation_attempts == 2U);
        CHECK_TRUE(snapshot.releases == 1U);
    }
    snapshot =
        productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.releases == 1U);
    CHECK_TRUE(snapshot.live_allocations == 0U);

    // The aligned 32-bit lifecycle claim serializes begin and release before
    // allocation.  While the winner is paused immediately after its claim,
    // another begin loses without allocating and release reports Busy.  The
    // winner then creates exactly one owner.
    productionOtaBootGuardResetAllocationTesting();
    {
        ProductionOtaBootGuard guard;
        std::atomic<bool> winner_result{false};
        productionOtaBootGuardSetBeginClaimPauseForTesting(true);
        std::thread winner([&guard, &winner_result]() {
            winner_result.store(
                guard.beginReleaseLifecycleForTesting(
                    PlatformOtaBootTerminalKind::NormalRuntime,
                    false, false),
                std::memory_order_release);
        });
        bool claim_observed = false;
        for (size_t attempt = 0; attempt < 100000U; ++attempt) {
            if (productionOtaBootGuardBeginClaimObservedForTesting()) {
                claim_observed = true;
                break;
            }
            std::this_thread::yield();
        }
        if (!claim_observed) {
            productionOtaBootGuardSetBeginClaimPauseForTesting(false);
            winner.join();
            CHECK_TRUE(claim_observed);
        }
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::Busy);
        CHECK_TRUE(!guard.beginReleaseLifecycleForTesting(
            PlatformOtaBootTerminalKind::NormalRuntime, false, false));
        snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.allocation_attempts == 0U);
        CHECK_TRUE(snapshot.live_allocations == 0U);
        productionOtaBootGuardSetBeginClaimPauseForTesting(false);
        winner.join();
        CHECK_TRUE(winner_result.load(std::memory_order_acquire));
        snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.allocation_attempts == 1U);
        CHECK_TRUE(snapshot.successful_allocations == 1U);
        CHECK_TRUE(snapshot.live_allocations == 1U);
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::Released);
    }
    snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.allocation_attempts == 1U);
    CHECK_TRUE(snapshot.releases == 1U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.last_release_zeroized);

    // An active operation and a borrowed image-read workspace independently
    // block release without freeing or mutating the terminal.  Clearing the
    // exact blocker permits the same one-shot owner to be released.
    productionOtaBootGuardResetAllocationTesting();
    {
        ProductionOtaBootGuard guard;
        CHECK_TRUE(guard.beginReleaseLifecycleForTesting(
            PlatformOtaBootTerminalKind::NormalRuntime, true, false));
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::Busy);
        snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.releases == 0U);
        CHECK_TRUE(snapshot.live_allocations == 1U);
        CHECK_TRUE(guard.healthy());
        guard.clearReleaseBlockersForTesting();
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::Released);
    }
    snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.releases == 1U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.last_release_zeroized);

    productionOtaBootGuardResetAllocationTesting();
    {
        ProductionOtaBootGuard guard;
        CHECK_TRUE(guard.beginReleaseLifecycleForTesting(
            PlatformOtaBootTerminalKind::NormalRuntime, false, true));
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::Busy);
        snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.releases == 0U);
        CHECK_TRUE(snapshot.live_allocations == 1U);
        guard.clearReleaseBlockersForTesting();
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::Released);
    }
    snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.releases == 1U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.last_release_zeroized);

    // Maintenance is never eligible.  Phase-12 rejects the public route and
    // accepts only the native projection of the private consume-complete seam.
    productionOtaBootGuardResetAllocationTesting();
    {
        ProductionOtaBootGuard maintenance_guard;
        CHECK_TRUE(maintenance_guard.beginReleaseLifecycleForTesting(
            PlatformOtaBootTerminalKind::RescueMaintenance, false, false));
        CHECK_TRUE(maintenance_guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::InvalidState);
        CHECK_TRUE(maintenance_guard.maintenanceReady());
    }
    snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.releases == 1U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.last_release_zeroized);

    productionOtaBootGuardResetAllocationTesting();
    {
        ProductionOtaBootGuard phase12_guard;
        CHECK_TRUE(phase12_guard.beginReleaseLifecycleForTesting(
            PlatformOtaBootTerminalKind::RescueValidationWrite,
            false, false));
        CHECK_TRUE(phase12_guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionOtaBootGuardReleaseStatus::InvalidState);
        CHECK_TRUE(phase12_guard.rescueValidationWriteReady());
        CHECK_TRUE(
            phase12_guard.
                releaseRescueValidationWriteAfterConsumeForTesting() ==
            ProductionOtaBootGuardReleaseStatus::Released);
        CHECK_TRUE(
            phase12_guard.
                releaseRescueValidationWriteAfterConsumeForTesting() ==
            ProductionOtaBootGuardReleaseStatus::AlreadyReleased);
        CHECK_TRUE(!phase12_guard.rescueValidationWriteReady());
        CHECK_TRUE(phase12_guard.faulted());
    }
    snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.releases == 1U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.last_release_zeroized);
    productionOtaBootGuardResetAllocationTesting();
    return true;
}

bool testOtaBootGuardPrivateAllocationBackendFailsAndScrubs() {
    productionOtaBootGuardResetAllocationTesting();
    ProductionOtaBootGuardAllocationTestSnapshot snapshot =
        productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.allocation_attempts == 0U);
    CHECK_TRUE(snapshot.live_allocations == 0U);

    constexpr size_t kOwnedReadWorkspaceBytes = 2048U +
        kOtaImageDescriptorBytes - 1U;
    productionOtaBootGuardSetAllocationFailureForTesting(true);
    CHECK_TRUE(!productionOtaBootGuardExerciseAllocationForTesting(
        kOwnedReadWorkspaceBytes, alignof(uint32_t)));
    snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.allocation_attempts == 1U);
    CHECK_TRUE(snapshot.successful_allocations == 0U);
    CHECK_TRUE(snapshot.releases == 0U);
    CHECK_TRUE(snapshot.live_allocations == 0U);

    productionOtaBootGuardSetAllocationFailureForTesting(false);
    CHECK_TRUE(productionOtaBootGuardExerciseAllocationForTesting(
        kOwnedReadWorkspaceBytes, alignof(uint32_t)));
    snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.allocation_attempts == 2U);
    CHECK_TRUE(snapshot.successful_allocations == 1U);
    CHECK_TRUE(snapshot.releases == 1U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.last_allocation_size == kOwnedReadWorkspaceBytes);
    CHECK_TRUE(snapshot.last_allocation_alignment == alignof(uint32_t));
    CHECK_TRUE(snapshot.last_release_zeroized);

    CHECK_TRUE(productionOtaBootGuardExerciseAllocationForTesting(
        kOwnedReadWorkspaceBytes + 173U, alignof(uint64_t)));
    snapshot = productionOtaBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.successful_allocations == 2U);
    CHECK_TRUE(snapshot.releases == 2U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.last_release_zeroized);
    productionOtaBootGuardResetAllocationTesting();
    return true;
}

bool testOperationalOwnerPrivateAllocationFailureAndWholeScrub() {
    v5OperationalOwnerResetAllocationTesting();
    V5OperationalOwnerAllocationTestSnapshot snapshot =
        v5OperationalOwnerAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.allocation_attempts == 0U);
    CHECK_TRUE(snapshot.successful_allocations == 0U);
    CHECK_TRUE(snapshot.releases == 0U);
    CHECK_TRUE(snapshot.live_allocations == 0U);

    // Allocation exhaustion occurs before construction, so there is neither a
    // live secret owner nor a release/destructor path to consume a permit.
    v5OperationalOwnerSetAllocationFailureForTesting(true);
    CHECK_TRUE(!v5OperationalOwnerExerciseAllocationForTesting());
    snapshot = v5OperationalOwnerAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.allocation_attempts == 1U);
    CHECK_TRUE(snapshot.successful_allocations == 0U);
    CHECK_TRUE(snapshot.releases == 0U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.last_allocation_size ==
               v5OperationalOwnerAllocationProbeSizeForTesting());
    CHECK_TRUE(snapshot.last_allocation_alignment ==
               v5OperationalOwnerAllocationProbeAlignmentForTesting());

    v5OperationalOwnerSetAllocationFailureForTesting(false);
    CHECK_TRUE(v5OperationalOwnerExerciseAllocationForTesting());
    snapshot = v5OperationalOwnerAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.allocation_attempts == 2U);
    CHECK_TRUE(snapshot.successful_allocations == 1U);
    CHECK_TRUE(snapshot.releases == 1U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.last_release_zeroized);

    // Reuse cannot inherit prior bytes: every successful allocation is zeroed
    // before placement construction and fully scrubbed after destruction.
    CHECK_TRUE(v5OperationalOwnerExerciseAllocationForTesting());
    snapshot = v5OperationalOwnerAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.allocation_attempts == 3U);
    CHECK_TRUE(snapshot.successful_allocations == 2U);
    CHECK_TRUE(snapshot.releases == 2U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.last_release_zeroized);
    v5OperationalOwnerResetAllocationTesting();
    return true;
}

bool testOperationalOwnerReconcileRestartsAreBoundedAndUnique() {
    V5OperationalOwnerRestartState state = {};
    CHECK_TRUE(v5OperationalOwnerBeginReconcilePass(state));
    CHECK_TRUE(state.passes_started == 1U);
    CHECK_TRUE(v5OperationalOwnerRequestRestart(
        state, V5OperationalOwnerRestartCause::JournalRepair));
    CHECK_TRUE(!v5OperationalOwnerRequestRestart(
        state, V5OperationalOwnerRestartCause::JournalRepair));

    CHECK_TRUE(v5OperationalOwnerBeginReconcilePass(state));
    CHECK_TRUE(v5OperationalOwnerRequestRestart(
        state, V5OperationalOwnerRestartCause::PublicationRecovery));
    CHECK_TRUE(!v5OperationalOwnerRequestRestart(
        state, V5OperationalOwnerRestartCause::PublicationRecovery));

    CHECK_TRUE(v5OperationalOwnerBeginReconcilePass(state));
    CHECK_TRUE(v5OperationalOwnerRequestRestart(
        state, V5OperationalOwnerRestartCause::ActivationReload));
    CHECK_TRUE(!v5OperationalOwnerRequestRestart(
        state, V5OperationalOwnerRestartCause::ActivationReload));

    CHECK_TRUE(v5OperationalOwnerBeginReconcilePass(state));
    CHECK_TRUE(state.passes_started ==
               kV5OperationalOwnerMaximumReconcilePasses);
    CHECK_TRUE(!v5OperationalOwnerBeginReconcilePass(state));
    // The last pass cannot open another pass even for a cause not previously
    // consumed in a separately constructed state.
    V5OperationalOwnerRestartState exhausted = {};
    for (size_t index = 0;
         index < kV5OperationalOwnerMaximumReconcilePasses; ++index) {
        CHECK_TRUE(v5OperationalOwnerBeginReconcilePass(exhausted));
    }
    CHECK_TRUE(!v5OperationalOwnerRequestRestart(
        exhausted, V5OperationalOwnerRestartCause::JournalRepair));
    return true;
}

} // namespace

int main() {
    struct TestCase {
        const char *name;
        bool (*run)();
    };
    const TestCase tests[] = {
        {"resource/argument gates", testResourceAndArgumentGatesPrecedeStorage},
        {"storage failure diagnostics",
         testConcreteStorageFailureIsDiagnosticAndFailClosed},
        {"legacy/workspace alias", testLegacySourceMayNotAliasBootWorkspace},
        {"cutover to active/none/permit; unpublished writer blocked",
         testConcreteCutoverPublishesActiveThenNoneAndFreshPermit},
        {"typed ACTIVE publication and fresh boot",
         testTypedActivePublicationAndFreshBoot},
        {"PromotionRequired exact idempotent recovery",
         testPromotionRequiredRecoveryIsExactAndIdempotent},
        {"promotion proof loadLatest/stale/replay/wrong-store rejection",
         testPromotionProofRejectsLoadLatestStaleReplayAndWrongStore},
        {"ACTIVE write permit foreign issuer/store rejection",
         testActiveWritePermitRejectsForeignCapsuleIssuerAndStore},
        {"ACTIVE publication capsule power-cut/store-then-failure",
         testActivePublicationCapsuleWritePowerCutAndStoreThenFailure},
        {"ACTIVE publication authority WAL power-cut boundaries",
         testActivePublicationAuthorityWalPowerCutBoundaries},
        {"ACTIVE publication torn/foreign peer safety",
         testActivePublicationTornAndForeignPeersFailSafely},
        {"exact store-then-failure readback",
         testExactStoreThenFailureUsesReadbackWithoutDuplicateWrite},
        {"pending terminal receipt one-shot scrub",
         testPendingReceiptIsOneShotAndClearedAcrossFailures},
        {"authority exact-store power cut",
         testAuthorityExactStorePowerCutRecoversOnFreshBoot},
        {"OTA NONE exact-store power cut",
         testOtaNoneExactStorePowerCutRecoversWithoutAuthorityReplay},
        {"ACTIVE exact NONE reboot idempotence",
         testActiveExactNoneFreshBootIsWriteFreeAndIdempotent},
        {"owner activation-only legacy read and immediate scrub",
         testOperationalOwnerLegacyReadPolicyAndScrub},
        {"owner independently rebuilt observation exact comparison",
         testOperationalOwnerObservationExactComparison},
        {"owner PromotionRequired preflight blocks non-NONE mutation",
         testOperationalOwnerPromotionRecoveryPreflightMatrix},
        {"ACTIVE journal persisted/clean/exact successor gate",
         testActiveJournalRootRequiresPersistedCleanExactSuccessor},
        {"corrupt OTA peer blocks promotion until typed repair/fresh reload",
         testCorruptJournalBlocksPromotionUntilRepairAndFreshReload},
        {"Role-2 incomplete target projection is narrow/fail-closed",
         testRole2IncompleteTargetProjectionIsNarrowAndFailClosed},
        {"Role-1 validation write projection separate/fail-closed",
         testRole1ValidationWriteProjectionIsSeparateAndFailClosed},
        {"Role-1 validation write terminal typed/disjoint",
         testRole1ValidationWriteTerminalIsTypedAndDisjoint},
        {"OTA boot guard release mode exact/idempotent",
         testOtaBootGuardReleasePolicyIsModeExactAndIdempotent},
        {"OTA boot guard concrete release/scrub/fail-closed lifecycle",
         testConcreteOtaBootGuardReleaseLifecycleScrubsAndFailsClosed},
        {"OTA boot guard INTERNAL allocation backend failure/whole scrub",
         testOtaBootGuardPrivateAllocationBackendFailsAndScrubs},
        {"owner INTERNAL allocation failure/destructor/whole scrub",
         testOperationalOwnerPrivateAllocationFailureAndWholeScrub},
        {"owner reconcile restarts bounded/unique/non-recursive",
         testOperationalOwnerReconcileRestartsAreBoundedAndUnique},
    };
    for (const TestCase &test : tests) {
        if (!test.run()) return 1;
        printf("[PASS] concrete V5 boot adapter %s\n", test.name);
    }
    printf("Concrete V5 operational boot adapter: PASS (%zu tests)\n",
           sizeof(tests) / sizeof(tests[0]));
    return 0;
}
