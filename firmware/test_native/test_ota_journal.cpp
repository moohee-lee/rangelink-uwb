#include "test_support.h"

#include <limits.h>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/ota_coordinator.h"
#include "rangelink_production/ota_journal.h"
#include "rangelink_production/ota_reconciliation.h"
#include "rangelink_production/ota_transaction_contract.h"

using namespace rangelink::production;

namespace {

class MemoryOtaJournalStore final : public OtaJournalBlobStore {
public:
    MemoryOtaJournalStore()
        : read_calls(0), write_calls(0), fail_read_call(0), mutate_read_call(0),
          mutate_offset(0), read_failure(OtaJournalStorageStatus::IoFailure),
          write_result(OtaJournalStorageStatus::Ok),
          write_limit(SIZE_MAX), perform_write(true) {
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
        ++read_calls;
        if (read_calls == fail_read_call) return read_failure;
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
        if (read_calls == mutate_read_call && length != 0) {
            output[mutate_offset % length] ^= 0x01U;
        }
        return OtaJournalStorageStatus::Ok;
    }

    OtaJournalStorageStatus writeJournalSlot(
        OtaJournalStorageSlot slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        const size_t index = static_cast<size_t>(slot);
        if (index > 1 || input == nullptr ||
            length > kOtaJournalEncodedBytes) {
            return OtaJournalStorageStatus::IoFailure;
        }
        if (perform_write) {
            const size_t stored = write_limit < length ? write_limit : length;
            // A cut before the first byte leaves the prior key (or absence)
            // unchanged.  A 1..255-byte cut is a demonstrably torn value.
            if (stored != 0) {
                memset(images[index], 0, sizeof(images[index]));
                memcpy(images[index], input, stored);
                lengths[index] = stored;
                present[index] = true;
            }
        }
        return write_result;
    }

    void put(OtaJournalStorageSlot slot, const OtaJournalRecord &record) {
        const size_t index = static_cast<size_t>(slot);
        size_t length = 0;
        if (encodeOtaJournal(record, images[index], sizeof(images[index]),
                            length) != OtaJournalStatus::Ok) {
            fprintf(stderr, "invalid OTA journal fixture\n");
        }
        lengths[index] = length;
        present[index] = true;
    }

    uint8_t images[2][kOtaJournalEncodedBytes];
    size_t lengths[2];
    bool present[2];
    size_t read_calls;
    size_t write_calls;
    size_t fail_read_call;
    size_t mutate_read_call;
    size_t mutate_offset;
    OtaJournalStorageStatus read_failure;
    OtaJournalStorageStatus write_result;
    size_t write_limit;
    bool perform_write;
};

class NoopCoordinatorPlatform final : public OtaCoordinatorPlatformOps {
public:
    bool selectBootPartition(const OtaPartitionIdentity &) override {
        return false;
    }
    bool restart() override { return false; }
    bool rollbackRunningImageAndReboot() override { return false; }
    bool markRunningImageValid() override { return false; }
    bool applyTargetPersistentState(
        const OtaJournalTransaction &
    ) override {
        return false;
    }
};

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 17U);
    }
}

OtaImageCapabilityBinding v5Capability(uint32_t image_size) {
    OtaImageCapabilityBinding binding = {};
    memcpy(binding.product_id, kRangeLinkOtaProductId,
           sizeof(binding.product_id));
    binding.role = OtaImageRole::V5Operational;
    binding.reader_abi = kRangeLinkOtaReaderAbi;
    binding.writer_schema = kOtaV5StateSchemaVersion;
    binding.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    binding.journal_abi = kRangeLinkOtaJournalAbi;
    binding.authority_abi = kRangeLinkMigrationAuthorityAbi;
    binding.feature_mask = 0;
    binding.verified_image_length = image_size;
    return binding;
}

OtaImageCapabilityBinding capability(
    OtaImageRole role,
    uint32_t image_size
) {
    OtaImageCapabilityBinding binding = v5Capability(image_size);
    binding.role = role;
    if (role == OtaImageRole::CompatibilityOperational) {
        binding.writer_schema = kPersistentSchemaVersionV4;
        binding.readable_schema_mask =
            otaReadableSchemaBit(kPersistentSchemaVersionV3) |
            otaReadableSchemaBit(kPersistentSchemaVersionV4);
    } else if (role == OtaImageRole::V5RescueMigrator) {
        binding.writer_schema = kPersistentSchemaVersionV4;
        binding.readable_schema_mask =
            otaReadableSchemaBit(kPersistentSchemaVersionV3) |
            otaReadableSchemaBit(kPersistentSchemaVersionV4) |
            otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    }
    return binding;
}

OtaJournalTransaction sampleTransaction(bool reverse = false) {
    OtaJournalTransaction transaction = {};
    transaction.kind = OtaTransactionKind::OperationalUpdate;
    transaction.flags = 0;
    fillBytes(transaction.transaction_digest,
              sizeof(transaction.transaction_digest), reverse ? 0x81U : 0x11U);
    fillBytes(transaction.board_id, sizeof(transaction.board_id), 0x21U);
    transaction.source_partition = reverse
        ? OtaPartitionIdentity{OtaImageSlot::Ota1, UINT32_C(0x430000),
                               UINT32_C(0x400000)}
        : OtaPartitionIdentity{OtaImageSlot::Ota0, UINT32_C(0x030000),
                               UINT32_C(0x400000)};
    transaction.target_partition = reverse
        ? OtaPartitionIdentity{OtaImageSlot::Ota0, UINT32_C(0x030000),
                               UINT32_C(0x400000)}
        : OtaPartitionIdentity{OtaImageSlot::Ota1, UINT32_C(0x430000),
                               UINT32_C(0x400000)};
    transaction.source_image_size = UINT32_C(0x101000);
    transaction.target_image_size = UINT32_C(0x121000);
    transaction.source_software_version = reverse ? 11 : 10;
    transaction.target_software_version = reverse ? 12 : 11;
    transaction.source_secure_version = reverse ? 4 : 3;
    transaction.source_minimum_secure_version = reverse ? 4 : 3;
    transaction.target_secure_version = transaction.source_secure_version;
    fillBytes(transaction.source_image_digest,
              sizeof(transaction.source_image_digest), reverse ? 0x91U : 0x41U);
    fillBytes(transaction.target_image_digest,
              sizeof(transaction.target_image_digest), reverse ? 0xA1U : 0x51U);
    transaction.source_capability = v5Capability(
        transaction.source_image_size);
    transaction.target_capability = v5Capability(
        transaction.target_image_size);
    transaction.persistent_state_generation = reverse ? 18 : 17;
    transaction.persistent_state_installed_software_version =
        transaction.source_software_version;
    fillBytes(transaction.persistent_state_digest,
              sizeof(transaction.persistent_state_digest), reverse ? 0xB1U : 0x61U);
    fillBytes(transaction.target_persistent_state_digest,
              sizeof(transaction.target_persistent_state_digest),
              reverse ? 0xC1U : 0x71U);
    return transaction;
}

OtaJournalRecord sampleRecord(uint64_t generation, OtaJournalPhase phase) {
    OtaJournalRecord record = {};
    if (phase == OtaJournalPhase::None) {
        initializeOtaJournalNone(record);
    } else {
        record.schema_version = kOtaJournalSchemaVersion;
        record.transaction = sampleTransaction();
    }
    record.generation = generation;
    record.phase = phase;
    return record;
}

OtaJournalTransaction rescueValidationTransaction() {
    OtaJournalTransaction transaction = sampleTransaction();
    transaction.kind = OtaTransactionKind::RescueValidation;
    transaction.source_capability = capability(
        OtaImageRole::CompatibilityOperational,
        transaction.source_image_size);
    transaction.target_capability = capability(
        OtaImageRole::V5RescueMigrator,
        transaction.target_image_size);
    memcpy(transaction.target_persistent_state_digest,
           transaction.persistent_state_digest,
           sizeof(transaction.target_persistent_state_digest));
    return transaction;
}

OtaJournalTransaction compatibilityTransaction() {
    OtaJournalTransaction transaction = sampleTransaction();
    transaction.kind = OtaTransactionKind::CompatibilityUpdate;
    transaction.source_capability = capability(
        OtaImageRole::CompatibilityOperational,
        transaction.source_image_size);
    transaction.target_capability = capability(
        OtaImageRole::CompatibilityOperational,
        transaction.target_image_size);
    return transaction;
}

OtaJournalRecord compatibilityRecord(
    uint64_t generation,
    OtaJournalPhase phase
) {
    OtaJournalRecord record = {};
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = generation;
    record.phase = phase;
    record.transaction = compatibilityTransaction();
    return record;
}

OtaJournalTransaction rescueValidationAfter(
    const OtaTerminalReceipt &compatibility_receipt
) {
    OtaJournalTransaction transaction = sampleTransaction(true);
    transaction.kind = OtaTransactionKind::RescueValidation;
    transaction.source_partition = compatibility_receipt.target.partition;
    transaction.source_image_size = compatibility_receipt.target.image_size;
    transaction.source_software_version =
        compatibility_receipt.target.software_version;
    transaction.source_secure_version =
        compatibility_receipt.target.secure_version;
    memcpy(transaction.source_image_digest,
           compatibility_receipt.target.image_digest,
           sizeof(transaction.source_image_digest));
    transaction.source_capability = compatibility_receipt.target.capability;
    transaction.target_secure_version =
        compatibility_receipt.hardware_secure_floor;
    transaction.target_capability = capability(
        OtaImageRole::V5RescueMigrator,
        transaction.target_image_size);
    transaction.source_minimum_secure_version =
        compatibility_receipt.persistent_minimum_secure_version;
    transaction.persistent_state_generation =
        compatibility_receipt.persistent_state_generation;
    transaction.persistent_state_installed_software_version =
        compatibility_receipt.persistent_installed_software_version;
    memcpy(transaction.persistent_state_digest,
           compatibility_receipt.persistent_state_digest,
           sizeof(transaction.persistent_state_digest));
    memcpy(transaction.target_persistent_state_digest,
           compatibility_receipt.persistent_state_digest,
           sizeof(transaction.target_persistent_state_digest));
    return transaction;
}

OtaJournalRecord rescueRecord(
    uint64_t generation,
    OtaJournalPhase phase
) {
    OtaJournalRecord record = {};
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = generation;
    record.phase = phase;
    record.transaction = rescueValidationTransaction();
    return record;
}

OtaJournalTransaction enterRescueMaintenanceTransaction() {
    OtaJournalTransaction transaction = rescueValidationTransaction();
    transaction.kind = OtaTransactionKind::EnterParkedRescueForMaintenance;
    transaction.predecessor_receipt.journal_generation = 7;
    transaction.predecessor_receipt.phase = OtaJournalPhase::RescueParked;
    transaction.predecessor_receipt.transaction_kind =
        OtaTransactionKind::RescueValidation;
    memcpy(transaction.predecessor_receipt.transaction_digest,
           transaction.transaction_digest,
           sizeof(transaction.predecessor_receipt.transaction_digest));
    return transaction;
}

OtaJournalRecord enterRescueRecord(
    uint64_t generation,
    OtaJournalPhase phase
) {
    OtaJournalRecord record = {};
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = generation;
    record.phase = phase;
    record.transaction = enterRescueMaintenanceTransaction();
    return record;
}

OtaJournalTransaction rescueToOperationalTransaction() {
    OtaJournalTransaction transaction = sampleTransaction(true);
    transaction.kind = OtaTransactionKind::RescueToOperational;
    transaction.source_capability = capability(
        OtaImageRole::V5RescueMigrator,
        transaction.source_image_size);
    transaction.target_capability = capability(
        OtaImageRole::V5Operational,
        transaction.target_image_size);
    transaction.persistent_state_installed_software_version = 10;
    memcpy(transaction.target_persistent_state_digest,
           transaction.persistent_state_digest,
           sizeof(transaction.target_persistent_state_digest));
    transaction.predecessor_receipt.journal_generation = 8;
    transaction.predecessor_receipt.phase =
        OtaJournalPhase::RescueMaintenance;
    transaction.predecessor_receipt.transaction_kind =
        OtaTransactionKind::EnterParkedRescueForMaintenance;
    fillBytes(transaction.predecessor_receipt.transaction_digest,
              sizeof(transaction.predecessor_receipt.transaction_digest),
              0xD1U);
    return transaction;
}

OtaJournalRecord rescueToOperationalRecord(
    uint64_t generation,
    OtaJournalPhase phase
) {
    OtaJournalRecord record = {};
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = generation;
    record.phase = phase;
    record.transaction = rescueToOperationalTransaction();
    return record;
}

OtaJournalRecord legacyRecord(
    uint64_t generation,
    OtaJournalPhase phase
) {
    OtaJournalRecord record = {};
    if (phase == OtaJournalPhase::None) {
        initializeOtaJournalNone(record);
        record.schema_version = kOtaJournalLegacySchemaVersion;
    } else {
        record.schema_version = kOtaJournalLegacySchemaVersion;
        record.transaction = sampleTransaction();
    }
    record.generation = generation;
    record.phase = phase;
    return record;
}

void refreshImageCrc(uint8_t image[kOtaJournalEncodedBytes]) {
    writeLe32(image + kOtaJournalEncodedBytes - 4U, 0);
    writeLe32(image + kOtaJournalEncodedBytes - 4U,
              otaJournalImageCrc(image));
}

bool preWriteIntentReaderKnowsPhase(uint8_t raw_phase) {
    switch (static_cast<OtaJournalPhase>(raw_phase)) {
        case OtaJournalPhase::None:
        case OtaJournalPhase::ImageVerified:
        case OtaJournalPhase::BootSelected:
        case OtaJournalPhase::RunningPending:
        case OtaJournalPhase::HealthPassed:
        case OtaJournalPhase::Confirmed:
        case OtaJournalPhase::RescueReturnPrepared:
        case OtaJournalPhase::RescueParked:
        case OtaJournalPhase::RescueMaintenance:
        case OtaJournalPhase::RescueRecoveryMaintenance:
        case OtaJournalPhase::RescueReturnRecoveryMaintenance:
            return true;
        case OtaJournalPhase::TargetWriteIntent:
        case OtaJournalPhase::RescueValidationTargetWriteIntent:
            return false;
    }
    return false;
}

void sealRollbackProof(
    const OtaJournalRecord &record,
    OtaRollbackProof &proof
) {
    OtaRollbackProof::sealForTesting(proof, record, UINT64_C(0xA501));
}

void sealSourceReturnRecoveryProof(
    const OtaJournalRecord &record,
    OtaRescueReturnRecoveryProof &proof
) {
    OtaRescueReturnRecoveryProof::sealForTesting(
        proof, record, UINT64_C(0xA502));
}

OtaJournalStatus beginTestTransaction(
    AtomicOtaJournalStore &journal,
    OtaJournalBlobStore &storage,
    OtaJournalRecord &current,
    const OtaJournalTransaction &transaction
) {
    VerifiedOtaTransaction verified;
    VerifiedOtaTransaction::sealForTesting(verified, transaction);
    return journal.beginVerifiedTransaction(storage, current, verified);
}

void sealAcceptance(
    OtaDurableAuthorityAcceptance &acceptance,
    OtaAuthorityAcceptancePurpose purpose,
    const OtaTerminalReceipt &receipt,
    uint64_t serial = 1
) {
    OtaDurableAuthorityAcceptance::sealForTesting(
        acceptance, purpose, serial, receipt);
}

OtaTerminalReceipt terminalReceipt(const OtaJournalRecord &record) {
    OtaTerminalReceipt receipt = {};
    receipt.journal_generation = record.generation;
    receipt.phase = record.phase;
    receipt.transaction_kind = record.transaction.kind;
    memcpy(receipt.transaction_digest,
           record.transaction.transaction_digest,
           sizeof(receipt.transaction_digest));
    memcpy(receipt.board_id, record.transaction.board_id,
           sizeof(receipt.board_id));
    receipt.hardware_secure_floor_observed = true;
    receipt.hardware_secure_floor = record.transaction.source_secure_version;
    receipt.source.capability = record.transaction.source_capability;
    receipt.source.partition = record.transaction.source_partition;
    receipt.source.image_size = record.transaction.source_image_size;
    memcpy(receipt.source.image_digest,
           record.transaction.source_image_digest,
           sizeof(receipt.source.image_digest));
    receipt.source.software_version =
        record.transaction.source_software_version;
    receipt.source.secure_version = record.transaction.source_secure_version;
    receipt.source.state = record.phase ==
            OtaJournalPhase::RescueReturnRecoveryMaintenance
        ? OtaTerminalImageState::Aborted
        : OtaTerminalImageState::Valid;
    receipt.target.capability = record.transaction.target_capability;
    receipt.target.partition = record.transaction.target_partition;
    receipt.target.image_size = record.transaction.target_image_size;
    memcpy(receipt.target.image_digest,
           record.transaction.target_image_digest,
           sizeof(receipt.target.image_digest));
    receipt.target.software_version =
        record.transaction.target_software_version;
    receipt.target.secure_version = record.transaction.target_secure_version;
    receipt.target.state = record.phase ==
            OtaJournalPhase::RescueRecoveryMaintenance
        ? OtaTerminalImageState::Aborted
        : OtaTerminalImageState::Valid;
    const bool running_source =
        record.phase == OtaJournalPhase::RescueParked ||
        record.phase == OtaJournalPhase::RescueRecoveryMaintenance;
    const bool preserved_root = record.phase != OtaJournalPhase::Confirmed ||
        record.transaction.kind == OtaTransactionKind::RescueToOperational;
    receipt.running_partition = running_source
        ? record.transaction.source_partition
        : record.transaction.target_partition;
    receipt.boot_partition = receipt.running_partition;
    receipt.protected_state = OtaObservedProtectedRootState::Loaded;
    receipt.board_identity_provisioned = true;
    receipt.persistent_state_generation = preserved_root
        ? record.transaction.persistent_state_generation
        : record.transaction.persistent_state_generation + 1U;
    memcpy(receipt.persistent_state_digest,
           preserved_root ? record.transaction.persistent_state_digest
                  : record.transaction.target_persistent_state_digest,
           sizeof(receipt.persistent_state_digest));
    receipt.persistent_installed_software_version = preserved_root
        ? record.transaction.persistent_state_installed_software_version
        : record.transaction.target_software_version;
    receipt.persistent_minimum_secure_version = preserved_root
        ? record.transaction.source_minimum_secure_version
        : record.transaction.target_secure_version;
    return receipt;
}

OtaBootObservation terminalObservation(const OtaJournalRecord &record) {
    const OtaTerminalReceipt receipt = terminalReceipt(record);
    OtaBootObservation observation = {};
    observation.status = OtaObservationStatus::Complete;
    observation.journal_quality = OtaJournalQuality::Clean;
    observation.current_boot_session_nonce = UINT64_C(0xC2A0F001);
    canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota0, observation.canonical_ota0);
    canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota1, observation.canonical_ota1);
    observation.running_partition = receipt.running_partition;
    observation.boot_partition = receipt.boot_partition;
    observation.source.evidence_status = OtaImageEvidenceStatus::Verified;
    observation.source.partition = receipt.source.partition;
    observation.source.image_size = receipt.source.image_size;
    memcpy(observation.source.image_digest, receipt.source.image_digest,
           sizeof(observation.source.image_digest));
    observation.source.software_version = receipt.source.software_version;
    observation.source.secure_version = receipt.source.secure_version;
    observation.source.capability = receipt.source.capability;
    observation.source.state = receipt.source.state ==
            OtaTerminalImageState::Invalid
        ? OtaPlatformImageState::Invalid
        : receipt.source.state == OtaTerminalImageState::Aborted
            ? OtaPlatformImageState::Aborted
            : OtaPlatformImageState::Valid;
    observation.target.evidence_status = OtaImageEvidenceStatus::Verified;
    observation.target.partition = receipt.target.partition;
    observation.target.image_size = receipt.target.image_size;
    memcpy(observation.target.image_digest, receipt.target.image_digest,
           sizeof(observation.target.image_digest));
    observation.target.software_version = receipt.target.software_version;
    observation.target.secure_version = receipt.target.secure_version;
    observation.target.capability = receipt.target.capability;
    observation.target.state = receipt.target.state ==
            OtaTerminalImageState::Invalid
        ? OtaPlatformImageState::Invalid
        : receipt.target.state == OtaTerminalImageState::Aborted
            ? OtaPlatformImageState::Aborted
            : OtaPlatformImageState::Valid;
    const bool running_source = otaPartitionIdentityEqual(
        receipt.running_partition, receipt.source.partition);
    observation.running_image = running_source
        ? observation.source : observation.target;
    observation.running_state = observation.running_image.state;
    observation.protected_state.status = OtaProtectedStateStatus::Loaded;
    observation.protected_state.board_identity_provisioned = true;
    memcpy(observation.protected_state.board_id, receipt.board_id,
           sizeof(observation.protected_state.board_id));
    observation.protected_state.active_generation =
        receipt.persistent_state_generation;
    memcpy(observation.protected_state.active_digest,
           receipt.persistent_state_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        receipt.persistent_installed_software_version;
    observation.protected_state.minimum_secure_version =
        receipt.persistent_minimum_secure_version;
    observation.protected_state.ota_pending_confirmation =
        receipt.ota_pending_confirmation;
    observation.protected_state.ota_pending_partition =
        receipt.ota_pending_partition;
    observation.protected_state.ota_pending_software_version =
        receipt.ota_pending_software_version;
    observation.protected_state.ota_pending_secure_version =
        receipt.ota_pending_secure_version;
    memcpy(observation.protected_state.ota_pending_image_digest,
           receipt.ota_pending_image_digest,
           sizeof(observation.protected_state.ota_pending_image_digest));
    observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    observation.hardware_secure_floor = receipt.hardware_secure_floor;
    observation.local_health = OtaLocalHealth::Passed;
    return observation;
}

OtaBootObservation operationalRollbackObservation(
    const OtaJournalRecord &record
) {
    OtaJournalRecord terminal = record;
    terminal.phase = OtaJournalPhase::RescueRecoveryMaintenance;
    return terminalObservation(terminal);
}

OtaBootObservation sourceReturnRollbackObservation(
    const OtaJournalRecord &record
) {
    OtaJournalRecord terminal = record;
    terminal.phase = OtaJournalPhase::RescueReturnRecoveryMaintenance;
    return terminalObservation(terminal);
}

OtaConfirmedResetProof confirmedProof(const OtaJournalRecord &record) {
    OtaConfirmedResetProof proof = {};
    proof.running_partition = record.transaction.target_partition;
    proof.boot_partition = record.transaction.target_partition;
    proof.target_partition = record.transaction.target_partition;
    proof.running_image_size = record.transaction.target_image_size;
    memcpy(proof.running_image_digest,
           record.transaction.target_image_digest,
           sizeof(proof.running_image_digest));
    proof.running_software_version =
        record.transaction.target_software_version;
    proof.running_secure_version = record.transaction.target_secure_version;
    proof.hardware_secure_floor_observed = true;
    proof.hardware_secure_floor = record.transaction.target_secure_version;
    proof.persistent_installed_software_version =
        record.transaction.target_software_version;
    proof.persistent_minimum_secure_version =
        record.transaction.target_secure_version;
    proof.persistent_state_generation =
        record.transaction.persistent_state_generation + 1U;
    memcpy(proof.persistent_state_digest,
           record.transaction.target_persistent_state_digest,
           sizeof(proof.persistent_state_digest));
    proof.protected_state = OtaObservedProtectedRootState::Loaded;
    proof.board_identity_provisioned = true;
    memcpy(proof.board_id, record.transaction.board_id,
           sizeof(proof.board_id));
    proof.target_state = OtaObservedConfirmedState::Valid;
    return proof;
}

bool recordsEncodeEqual(
    const OtaJournalRecord &left,
    const OtaJournalRecord &right
) {
    uint8_t left_image[kOtaJournalEncodedBytes] = {};
    uint8_t right_image[kOtaJournalEncodedBytes] = {};
    size_t left_length = 0;
    size_t right_length = 0;
    return encodeOtaJournal(left, left_image, sizeof(left_image), left_length) ==
            OtaJournalStatus::Ok &&
        encodeOtaJournal(right, right_image, sizeof(right_image), right_length) ==
            OtaJournalStatus::Ok &&
        left_length == right_length &&
        memcmp(left_image, right_image, left_length) == 0;
}

} // namespace

bool testOtaJournalCodecAndValidation() {
    static_assert(static_cast<uint8_t>(OtaJournalPhase::None) == 0,
                  "journal phase wire values are immutable");
    static_assert(static_cast<uint8_t>(OtaJournalPhase::Confirmed) == 5,
                  "journal phase wire values are immutable");
    static_assert(static_cast<uint8_t>(
                      OtaJournalPhase::RescueReturnRecoveryMaintenance) == 10,
                  "existing journal phases must never be renumbered");
    static_assert(static_cast<uint8_t>(
                      OtaJournalPhase::TargetWriteIntent) == 11,
                  "write intent must remain append-only value 11");
    static_assert(static_cast<uint8_t>(
                      OtaJournalPhase::RescueValidationTargetWriteIntent) == 12,
                  "role-1 write intent must remain append-only value 12");
    static const uint8_t crc_known_answer[] = {
        '1', '2', '3', '4', '5', '6', '7', '8', '9',
    };
    RL_CHECK_EQ(otaJournalCrc32(crc_known_answer,
                               sizeof(crc_known_answer)),
                UINT32_C(0xCBF43926));
    const OtaJournalRecord record = sampleRecord(
        UINT64_C(0x0102030405060708), OtaJournalPhase::HealthPassed);
    uint8_t encoded[kOtaJournalEncodedBytes] = {};
    size_t encoded_length = 0;
    RL_CHECK_EQ(encodeOtaJournal(record, encoded, sizeof(encoded), encoded_length),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(encoded_length, kOtaJournalEncodedBytes);
    RL_CHECK(memcmp(encoded, "RLOJ", 4) == 0);
    RL_CHECK_EQ(readLe16(encoded + 4), kOtaJournalSchemaVersion);
    RL_CHECK_EQ(readLe16(encoded + 6), kOtaJournalEncodedBytes);
    RL_CHECK_EQ(readLe64(encoded + 8), record.generation);
    RL_CHECK_EQ(encoded[16],
                static_cast<uint8_t>(OtaJournalPhase::HealthPassed));
    RL_CHECK_EQ(encoded[17], static_cast<uint8_t>(
                                 OtaTransactionKind::OperationalUpdate));
    RL_CHECK_EQ(encoded[18], record.transaction.flags);
    RL_CHECK_EQ(encoded[20], static_cast<uint8_t>(OtaImageSlot::Ota0));
    RL_CHECK_EQ(encoded[21], static_cast<uint8_t>(OtaImageSlot::Ota1));
    RL_CHECK_EQ(readLe32(encoded + 24), UINT32_C(0x030000));
    RL_CHECK_EQ(readLe32(encoded + 28), UINT32_C(0x400000));
    RL_CHECK_EQ(readLe32(encoded + 32), UINT32_C(0x101000));
    RL_CHECK_EQ(readLe32(encoded + 36), UINT32_C(0x430000));
    RL_CHECK_EQ(readLe32(encoded + 40), UINT32_C(0x400000));
    RL_CHECK_EQ(readLe32(encoded + 44), UINT32_C(0x121000));
    RL_CHECK_EQ(readLe32(encoded + 48), 3U);
    RL_CHECK_EQ(readLe32(encoded + 52), 3U);
    RL_CHECK_EQ(readLe32(encoded + 56), 3U);
    RL_CHECK_EQ(readLe64(encoded + 60), 10U);
    RL_CHECK_EQ(readLe64(encoded + 68), 11U);
    RL_CHECK_EQ(readLe64(encoded + 76), 17U);
    RL_CHECK_EQ(readLe64(encoded + 84), 10U);
    RL_CHECK(memcmp(encoded + 92, record.transaction.transaction_digest,
                    sizeof(record.transaction.transaction_digest)) == 0);
    RL_CHECK(memcmp(encoded + 124, record.transaction.source_image_digest,
                    sizeof(record.transaction.source_image_digest)) == 0);
    RL_CHECK(memcmp(encoded + 156, record.transaction.target_image_digest,
                    sizeof(record.transaction.target_image_digest)) == 0);
    RL_CHECK(memcmp(encoded + 188,
                    record.transaction.persistent_state_digest,
                    sizeof(record.transaction.persistent_state_digest)) == 0);
    RL_CHECK(memcmp(encoded + 220, record.transaction.board_id,
                    sizeof(record.transaction.board_id)) == 0);
    RL_CHECK(memcmp(encoded + 236,
                    record.transaction.target_persistent_state_digest,
                    sizeof(record.transaction.target_persistent_state_digest)) == 0);
    RL_CHECK_EQ(readLe32(encoded + kOtaJournalEncodedBytes - 4U),
                otaJournalImageCrc(encoded));

    OtaJournalRecord decoded = {};
    RL_CHECK_EQ(decodeOtaJournal(encoded, encoded_length, decoded),
                OtaJournalStatus::Ok);
    RL_CHECK(recordsEncodeEqual(record, decoded));
    RL_CHECK_EQ(validateOtaJournalRecord(record), OtaJournalStatus::Ok);
    OtaJournalRecord logical_none = {};
    initializeOtaJournalNone(logical_none);
    RL_CHECK_EQ(validateOtaJournalRecord(logical_none), OtaJournalStatus::Ok);

    const OtaJournalRecord role1_write_intent = rescueRecord(
        2, OtaJournalPhase::RescueValidationTargetWriteIntent);
    uint8_t role1_intent_image[kOtaJournalEncodedBytes] = {};
    size_t role1_intent_length = 0;
    RL_CHECK_EQ(encodeOtaJournal(
                    role1_write_intent, role1_intent_image,
                    sizeof(role1_intent_image), role1_intent_length),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(role1_intent_image[16], static_cast<uint8_t>(12));
    OtaJournalRecord decoded_role1_intent = {};
    RL_CHECK_EQ(decodeOtaJournal(
                    role1_intent_image, role1_intent_length,
                    decoded_role1_intent),
                OtaJournalStatus::Ok);
    RL_CHECK(recordsEncodeEqual(
        role1_write_intent, decoded_role1_intent));
    RL_CHECK(!preWriteIntentReaderKnowsPhase(role1_intent_image[16]));
    RL_CHECK(!preWriteIntentReaderKnowsPhase(
        static_cast<uint8_t>(OtaJournalPhase::TargetWriteIntent)));

    uint8_t unknown_phase_image[kOtaJournalEncodedBytes] = {};
    memcpy(unknown_phase_image, role1_intent_image,
           sizeof(unknown_phase_image));
    unknown_phase_image[16] = 13;
    refreshImageCrc(unknown_phase_image);
    RL_CHECK_EQ(decodeOtaJournal(
                    unknown_phase_image, sizeof(unknown_phase_image),
                    decoded_role1_intent),
                OtaJournalStatus::InvalidField);

    uint8_t second[kOtaJournalEncodedBytes] = {};
    size_t second_length = 0;
    RL_CHECK_EQ(encodeOtaJournal(decoded, second, sizeof(second), second_length),
                OtaJournalStatus::Ok);
    RL_CHECK(memcmp(encoded, second, sizeof(encoded)) == 0);
    RL_CHECK_EQ(encodeOtaJournal(record, second, sizeof(second) - 1U,
                                second_length),
                OtaJournalStatus::LengthMismatch);
    RL_CHECK_EQ(decodeOtaJournal(nullptr, sizeof(encoded), decoded),
                OtaJournalStatus::InvalidArgument);
    RL_CHECK_EQ(decodeOtaJournal(encoded, sizeof(encoded) - 1U, decoded),
                OtaJournalStatus::LengthMismatch);

    for (size_t offset = 0; offset < sizeof(encoded); ++offset) {
        memcpy(second, encoded, sizeof(second));
        second[offset] ^= 0x01U;
        RL_CHECK(decodeOtaJournal(second, sizeof(second), decoded) !=
                 OtaJournalStatus::Ok);
    }

    memcpy(second, encoded, sizeof(second));
    second[0] ^= 0x01U;
    RL_CHECK_EQ(decodeOtaJournal(second, sizeof(second), decoded),
                OtaJournalStatus::CrcMismatch);
    refreshImageCrc(second);
    RL_CHECK_EQ(decodeOtaJournal(second, sizeof(second), decoded),
                OtaJournalStatus::BadMagic);
    memcpy(second, encoded, sizeof(second));
    writeLe16(second + 6, 255);
    RL_CHECK_EQ(decodeOtaJournal(second, sizeof(second), decoded),
                OtaJournalStatus::CrcMismatch);
    refreshImageCrc(second);
    RL_CHECK_EQ(decodeOtaJournal(second, sizeof(second), decoded),
                OtaJournalStatus::LengthMismatch);
    memcpy(second, encoded, sizeof(second));
    writeLe16(second + 4, 3);
    RL_CHECK_EQ(decodeOtaJournal(second, sizeof(second), decoded),
                OtaJournalStatus::CrcMismatch);
    refreshImageCrc(second);
    RL_CHECK_EQ(decodeOtaJournal(second, sizeof(second), decoded),
                OtaJournalStatus::UnsupportedSchema);
    memcpy(second, encoded, sizeof(second));
    second[21] = second[20];
    refreshImageCrc(second);
    RL_CHECK_EQ(decodeOtaJournal(second, sizeof(second), decoded),
                OtaJournalStatus::InvalidField);
    memcpy(second, encoded, sizeof(second));
    second[18] = kOtaJournalFlagLegacyImported;
    refreshImageCrc(second);
    RL_CHECK_EQ(decodeOtaJournal(second, sizeof(second), decoded),
                OtaJournalStatus::InvalidField);
    memcpy(second, encoded, sizeof(second));
    second[18] = 0x80U;
    refreshImageCrc(second);
    RL_CHECK_EQ(decodeOtaJournal(second, sizeof(second), decoded),
                OtaJournalStatus::InvalidField);

    OtaJournalRecord none = sampleRecord(9, OtaJournalPhase::None);
    RL_CHECK_EQ(encodeOtaJournal(none, second, sizeof(second), second_length),
                OtaJournalStatus::Ok);
    none.transaction = sampleTransaction();
    RL_CHECK_EQ(validateOtaJournalRecord(none),
                OtaJournalStatus::InvalidField);
    RL_CHECK_EQ(encodeOtaJournal(none, second, sizeof(second), second_length),
                OtaJournalStatus::InvalidField);
    OtaJournalRecord invalid = record;
    invalid.generation = 0;
    RL_CHECK_EQ(validateOtaJournalRecord(invalid),
                OtaJournalStatus::InvalidField);
    RL_CHECK_EQ(encodeOtaJournal(invalid, second, sizeof(second), second_length),
                OtaJournalStatus::InvalidField);
    invalid = record;
    invalid.generation =
        static_cast<uint64_t>(OtaJournalPhase::HealthPassed);
    RL_CHECK_EQ(encodeOtaJournal(invalid, second, sizeof(second), second_length),
                OtaJournalStatus::InvalidField);
    invalid = record;
    invalid.transaction.target_partition = invalid.transaction.source_partition;
    RL_CHECK_EQ(encodeOtaJournal(invalid, second, sizeof(second), second_length),
                OtaJournalStatus::InvalidField);
    invalid = record;
    invalid.transaction.target_image_size =
        invalid.transaction.target_partition.size + 1U;
    RL_CHECK_EQ(encodeOtaJournal(invalid, second, sizeof(second), second_length),
                OtaJournalStatus::InvalidField);
    invalid = record;
    invalid.transaction.persistent_state_generation = UINT64_MAX;
    RL_CHECK_EQ(encodeOtaJournal(invalid, second, sizeof(second), second_length),
                OtaJournalStatus::InvalidField);
    invalid = record;
    ++invalid.transaction.target_secure_version;
    RL_CHECK_EQ(encodeOtaJournal(invalid, second, sizeof(second), second_length),
                OtaJournalStatus::InvalidField);
    invalid = record;
    memcpy(invalid.transaction.target_persistent_state_digest,
           invalid.transaction.persistent_state_digest,
           sizeof(invalid.transaction.target_persistent_state_digest));
    RL_CHECK_EQ(encodeOtaJournal(invalid, second, sizeof(second), second_length),
                OtaJournalStatus::InvalidField);

    const OtaJournalRecord legacy = legacyRecord(
        5, OtaJournalPhase::HealthPassed);
    uint8_t legacy_image[kOtaJournalLegacyEncodedBytes] = {};
    size_t legacy_length = 0;
    RL_CHECK_EQ(encodeOtaJournal(
                    legacy, legacy_image, sizeof(legacy_image), legacy_length),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(legacy_length, kOtaJournalLegacyEncodedBytes);
    RL_CHECK_EQ(readLe16(legacy_image + 4),
                kOtaJournalLegacySchemaVersion);
    RL_CHECK_EQ(readLe16(legacy_image + 6),
                kOtaJournalLegacyEncodedBytes);
    const uint32_t legacy_stored_crc = readLe32(
        legacy_image + kOtaJournalLegacyEncodedBytes - 4U);
    writeLe32(legacy_image + kOtaJournalLegacyEncodedBytes - 4U, 0);
    RL_CHECK_EQ(legacy_stored_crc,
                otaJournalCrc32(legacy_image,
                                kOtaJournalLegacyEncodedBytes));
    writeLe32(legacy_image + kOtaJournalLegacyEncodedBytes - 4U,
              legacy_stored_crc);
    OtaJournalRecord legacy_decoded = {};
    RL_CHECK_EQ(decodeOtaJournal(
                    legacy_image, legacy_length, legacy_decoded),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(legacy_decoded.schema_version,
                kOtaJournalLegacySchemaVersion);
    RL_CHECK_EQ(legacy_decoded.phase, OtaJournalPhase::HealthPassed);
    RL_CHECK_EQ(legacy_decoded.transaction.kind,
                OtaTransactionKind::OperationalUpdate);
    RL_CHECK_EQ(legacy_decoded.transaction.source_secure_version, 0U);
    RL_CHECK_EQ(legacy_decoded.transaction.source_capability.reader_abi, 0U);

    MemoryOtaJournalStore legacy_pair;
    legacy_pair.put(OtaJournalStorageSlot::A,
                    legacyRecord(2, OtaJournalPhase::ImageVerified));
    legacy_pair.put(OtaJournalStorageSlot::B,
                    legacyRecord(3, OtaJournalPhase::BootSelected));
    AtomicOtaJournalStore legacy_pair_store;
    OtaJournalRecord legacy_loaded = {};
    RL_CHECK_EQ(legacy_pair_store.load(legacy_pair, legacy_loaded),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(legacy_loaded.schema_version,
                kOtaJournalLegacySchemaVersion);
    RL_CHECK_EQ(legacy_loaded.phase, OtaJournalPhase::BootSelected);
    OtaRollbackProof legacy_rollback_proof;
    sealRollbackProof(legacy_loaded, legacy_rollback_proof);
    RL_CHECK_EQ(legacy_pair_store.resetAfterObservedRollback(
                    legacy_pair, legacy_loaded, legacy_rollback_proof),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(legacy_loaded.schema_version, kOtaJournalSchemaVersion);
    RL_CHECK_EQ(legacy_loaded.phase, OtaJournalPhase::None);
    RL_CHECK(!legacy_rollback_proof.valid());

    MemoryOtaJournalStore legacy_none_to_v2;
    legacy_none_to_v2.put(OtaJournalStorageSlot::A,
                          legacyRecord(1, OtaJournalPhase::None));
    legacy_none_to_v2.put(OtaJournalStorageSlot::B,
                          sampleRecord(2, OtaJournalPhase::ImageVerified));
    AtomicOtaJournalStore legacy_none_store;
    RL_CHECK_EQ(legacy_none_store.load(legacy_none_to_v2, legacy_loaded),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(legacy_loaded.schema_version, kOtaJournalSchemaVersion);
    RL_CHECK_EQ(legacy_loaded.phase, OtaJournalPhase::ImageVerified);

    MemoryOtaJournalStore inferred_projection;
    inferred_projection.put(OtaJournalStorageSlot::A,
        legacyRecord(2, OtaJournalPhase::ImageVerified));
    inferred_projection.put(OtaJournalStorageSlot::B,
        sampleRecord(3, OtaJournalPhase::BootSelected));
    AtomicOtaJournalStore inferred_projection_store;
    RL_CHECK_EQ(inferred_projection_store.load(
                    inferred_projection, legacy_loaded),
                OtaJournalStatus::ImpossibleHistory);
    RL_CHECK(inferred_projection_store.quarantined());

    MemoryOtaJournalStore legacy_confirmed_reset;
    legacy_confirmed_reset.put(OtaJournalStorageSlot::A,
        legacyRecord(6, OtaJournalPhase::Confirmed));
    legacy_confirmed_reset.put(OtaJournalStorageSlot::B,
        sampleRecord(7, OtaJournalPhase::None));
    AtomicOtaJournalStore legacy_confirmed_store;
    RL_CHECK_EQ(legacy_confirmed_store.load(
                    legacy_confirmed_reset, legacy_loaded),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(legacy_loaded.schema_version, kOtaJournalSchemaVersion);
    RL_CHECK_EQ(legacy_loaded.phase, OtaJournalPhase::None);
    return true;
}

bool testOtaJournalAtomicRecovery() {
    MemoryOtaJournalStore storage;
    AtomicOtaJournalStore journal;
    OtaJournalRecord current = {};
    RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
    RL_CHECK(journal.loaded());
    RL_CHECK(!journal.hasActiveSlot());
    RL_CHECK_EQ(current.generation, 0U);
    RL_CHECK_EQ(current.phase, OtaJournalPhase::None);

    const OtaJournalTransaction transaction = sampleTransaction();
    RL_CHECK_EQ(beginTestTransaction(journal, storage, current, transaction),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(current.generation, 2U);
    RL_CHECK_EQ(current.phase, OtaJournalPhase::ImageVerified);
    RL_CHECK_EQ(journal.activeSlot(), OtaJournalStorageSlot::B);
    RL_CHECK_EQ(journal.advance(storage, current,
                               OtaJournalPhase::ImageVerified,
                               OtaJournalPhase::RunningPending),
                OtaJournalStatus::PhaseViolation);

    const OtaJournalPhase phases[] = {
        OtaJournalPhase::BootSelected,
        OtaJournalPhase::RunningPending,
        OtaJournalPhase::HealthPassed,
        OtaJournalPhase::Confirmed,
    };
    OtaJournalPhase expected = OtaJournalPhase::ImageVerified;
    for (OtaJournalPhase next : phases) {
        const uint64_t prior_generation = current.generation;
        RL_CHECK_EQ(journal.advance(storage, current, expected, next),
                    OtaJournalStatus::Ok);
        RL_CHECK_EQ(current.generation, prior_generation + 1U);
        RL_CHECK_EQ(current.phase, next);
        expected = next;
    }
    RL_CHECK_EQ(journal.advance(storage, current,
                               OtaJournalPhase::Confirmed,
                               OtaJournalPhase::Confirmed),
                OtaJournalStatus::PhaseViolation);

    OtaConfirmedResetProof proof = confirmedProof(current);
    OtaConfirmedResetProof invalid_proof = proof;
    ++invalid_proof.persistent_minimum_secure_version;
    RL_CHECK_EQ(journal.resetAfterConfirmed(storage, current, invalid_proof),
                OtaJournalStatus::ConfirmedProofMismatch);
    invalid_proof = proof;
    invalid_proof.board_id[0] ^= 1U;
    RL_CHECK_EQ(journal.resetAfterConfirmed(storage, current, invalid_proof),
                OtaJournalStatus::ConfirmedProofMismatch);
    RL_CHECK_EQ(current.phase, OtaJournalPhase::Confirmed);
    RL_CHECK_EQ(journal.resetAfterConfirmed(storage, current, proof),
                OtaJournalStatus::ReceiptAcknowledgementMismatch);
    OtaBootObservation terminal_observation = terminalObservation(current);
    VerifiedOtaTerminalReceipt stale_terminal;
    VerifiedOtaTerminalReceipt fresh_terminal;
    RL_CHECK_EQ(journal.makeVerifiedTerminalReceipt(
                    storage, current, terminal_observation, 1,
                    stale_terminal),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(journal.makeVerifiedTerminalReceipt(
                    storage, current, terminal_observation, 2,
                    fresh_terminal),
                OtaJournalStatus::Ok);
    OtaTerminalReceipt taken_receipt = {};
    uint64_t taken_nonce = 0;
    uint64_t taken_sequence = 0;
    RL_CHECK(!stale_terminal.takeForTesting(
        taken_receipt, taken_nonce, taken_sequence));
    RL_CHECK(!stale_terminal.valid());
    RL_CHECK(fresh_terminal.takeForTesting(
        taken_receipt, taken_nonce, taken_sequence));
    RL_CHECK_EQ(taken_receipt.journal_generation, current.generation);
    RL_CHECK(memcmp(taken_receipt.transaction_digest,
                    current.transaction.transaction_digest,
                    sizeof(taken_receipt.transaction_digest)) == 0);
    RL_CHECK_EQ(taken_nonce,
                terminal_observation.current_boot_session_nonce);
    RL_CHECK_EQ(taken_sequence, 2U);
    RL_CHECK(!fresh_terminal.takeForTesting(
        taken_receipt, taken_nonce, taken_sequence));

    VerifiedOtaTerminalReceipt rejected_terminal;
    RL_CHECK_EQ(journal.makeVerifiedTerminalReceipt(
                    storage, current, terminal_observation, 2,
                    rejected_terminal),
                OtaJournalStatus::ReceiptProofMismatch);
    terminal_observation.local_health = OtaLocalHealth::Failed;
    RL_CHECK_EQ(journal.makeVerifiedTerminalReceipt(
                    storage, current, terminal_observation, 3,
                    rejected_terminal),
                OtaJournalStatus::ReceiptProofMismatch);
    terminal_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK_EQ(journal.makeVerifiedTerminalReceipt(
                    storage, current, terminal_observation, 3,
                    rejected_terminal),
                OtaJournalStatus::Ok);
    OtaJournalRecord reloaded_current = {};
    RL_CHECK_EQ(journal.load(storage, reloaded_current),
                OtaJournalStatus::Ok);
    current = reloaded_current;
    RL_CHECK(!rejected_terminal.takeForTesting(
        taken_receipt, taken_nonce, taken_sequence));
    RL_CHECK_EQ(journal.makeVerifiedTerminalReceipt(
                    storage, current, terminal_observation, 4,
                    rejected_terminal),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(journal.repairRedundancy(storage, current),
                OtaJournalStatus::PhaseViolation);
    RL_CHECK(!rejected_terminal.takeForTesting(
        taken_receipt, taken_nonce, taken_sequence));

    // A terminal capability is bound to the physical blob store, not merely
    // the journal object's cached selected image.  Both mint and take re-read
    // the exact selected slot; any byte change or I/O failure burns the proof
    // and quarantines the store.  A different backend cannot be substituted.
    {
        MemoryOtaJournalStore changed_storage;
        changed_storage.put(OtaJournalStorageSlot::A,
            sampleRecord(5, OtaJournalPhase::HealthPassed));
        changed_storage.put(OtaJournalStorageSlot::B,
            sampleRecord(6, OtaJournalPhase::Confirmed));
        AtomicOtaJournalStore changed_journal;
        OtaJournalRecord changed_current = {};
        RL_CHECK_EQ(changed_journal.load(changed_storage, changed_current),
                    OtaJournalStatus::Ok);
        OtaBootObservation changed_observation =
            terminalObservation(changed_current);
        changed_storage.images[1][73] ^= 1U;
        VerifiedOtaTerminalReceipt changed_receipt;
        RL_CHECK_EQ(changed_journal.makeVerifiedTerminalReceipt(
                        changed_storage, changed_current,
                        changed_observation, 1, changed_receipt),
                    OtaJournalStatus::ReadbackFailure);
        RL_CHECK(!changed_receipt.valid());
        RL_CHECK(changed_journal.quarantined());
    }
    {
        MemoryOtaJournalStore changed_storage;
        changed_storage.put(OtaJournalStorageSlot::A,
            sampleRecord(5, OtaJournalPhase::HealthPassed));
        changed_storage.put(OtaJournalStorageSlot::B,
            sampleRecord(6, OtaJournalPhase::Confirmed));
        AtomicOtaJournalStore changed_journal;
        OtaJournalRecord changed_current = {};
        RL_CHECK_EQ(changed_journal.load(changed_storage, changed_current),
                    OtaJournalStatus::Ok);
        OtaBootObservation changed_observation =
            terminalObservation(changed_current);
        VerifiedOtaTerminalReceipt changed_receipt;
        RL_CHECK_EQ(changed_journal.makeVerifiedTerminalReceipt(
                        changed_storage, changed_current,
                        changed_observation, 1, changed_receipt),
                    OtaJournalStatus::Ok);
        changed_storage.images[1][73] ^= 1U;
        RL_CHECK(!changed_receipt.takeForTesting(
            taken_receipt, taken_nonce, taken_sequence));
        RL_CHECK(!changed_receipt.valid());
        RL_CHECK(changed_journal.quarantined());
    }
    {
        MemoryOtaJournalStore failing_storage;
        failing_storage.put(OtaJournalStorageSlot::A,
            sampleRecord(5, OtaJournalPhase::HealthPassed));
        failing_storage.put(OtaJournalStorageSlot::B,
            sampleRecord(6, OtaJournalPhase::Confirmed));
        AtomicOtaJournalStore failing_journal;
        OtaJournalRecord failing_current = {};
        RL_CHECK_EQ(failing_journal.load(failing_storage, failing_current),
                    OtaJournalStatus::Ok);
        OtaBootObservation failing_observation =
            terminalObservation(failing_current);
        VerifiedOtaTerminalReceipt failing_receipt;
        RL_CHECK_EQ(failing_journal.makeVerifiedTerminalReceipt(
                        failing_storage, failing_current,
                        failing_observation, 1, failing_receipt),
                    OtaJournalStatus::Ok);
        failing_storage.fail_read_call = failing_storage.read_calls + 1U;
        RL_CHECK(!failing_receipt.takeForTesting(
            taken_receipt, taken_nonce, taken_sequence));
        RL_CHECK(!failing_receipt.valid());
        RL_CHECK(failing_journal.quarantined());
    }
    {
        MemoryOtaJournalStore bound_storage;
        bound_storage.put(OtaJournalStorageSlot::A,
            sampleRecord(5, OtaJournalPhase::HealthPassed));
        bound_storage.put(OtaJournalStorageSlot::B,
            sampleRecord(6, OtaJournalPhase::Confirmed));
        MemoryOtaJournalStore substitute_storage = bound_storage;
        AtomicOtaJournalStore bound_journal;
        OtaJournalRecord bound_current = {};
        RL_CHECK_EQ(bound_journal.load(bound_storage, bound_current),
                    OtaJournalStatus::Ok);
        OtaBootObservation bound_observation =
            terminalObservation(bound_current);
        VerifiedOtaTerminalReceipt bound_receipt;
        RL_CHECK_EQ(bound_journal.makeVerifiedTerminalReceipt(
                        substitute_storage, bound_current,
                        bound_observation, 1, bound_receipt),
                    OtaJournalStatus::ReadbackFailure);
        RL_CHECK(!bound_receipt.valid());
        RL_CHECK(bound_journal.quarantined());
    }
    {
        // The operational clear performs another exact active-slot read after
        // consuming the fresh terminal capability and before writing its peer.
        // A physical-store change in that narrow interval burns the proof,
        // quarantines the journal, and writes nothing.
        MemoryOtaJournalStore changed_storage;
        changed_storage.put(OtaJournalStorageSlot::A,
            sampleRecord(5, OtaJournalPhase::HealthPassed));
        changed_storage.put(OtaJournalStorageSlot::B,
            sampleRecord(6, OtaJournalPhase::Confirmed));
        AtomicOtaJournalStore changed_journal;
        OtaJournalRecord changed_current = {};
        RL_CHECK_EQ(changed_journal.load(changed_storage, changed_current),
                    OtaJournalStatus::Ok);
        const OtaBootObservation changed_observation =
            terminalObservation(changed_current);
        VerifiedOtaTerminalReceipt changed_terminal;
        RL_CHECK_EQ(changed_journal.makeVerifiedTerminalReceipt(
                        changed_storage, changed_current,
                        changed_observation, 1, changed_terminal),
                    OtaJournalStatus::Ok);
        const size_t writes_before = changed_storage.write_calls;
        changed_storage.mutate_read_call = changed_storage.read_calls + 2U;
        RL_CHECK_EQ(changed_journal.consumeTerminalReceipt(
                        changed_storage, changed_current, changed_terminal),
                    OtaJournalStatus::ReadbackFailure);
        RL_CHECK(!changed_terminal.valid());
        RL_CHECK(changed_journal.quarantined());
        RL_CHECK_EQ(changed_storage.write_calls, writes_before);
    }
    {
        // Compatibility/migration terminals always require a durable
        // authority acceptance. A fresh journal receipt alone cannot clear
        // them through the deterministic operational path.
        MemoryOtaJournalStore compatibility_storage;
        compatibility_storage.put(OtaJournalStorageSlot::A,
            compatibilityRecord(5, OtaJournalPhase::HealthPassed));
        compatibility_storage.put(OtaJournalStorageSlot::B,
            compatibilityRecord(6, OtaJournalPhase::Confirmed));
        AtomicOtaJournalStore compatibility_journal;
        OtaJournalRecord compatibility_current = {};
        RL_CHECK_EQ(compatibility_journal.load(
                        compatibility_storage, compatibility_current),
                    OtaJournalStatus::Ok);
        const OtaBootObservation compatibility_observation =
            terminalObservation(compatibility_current);
        VerifiedOtaTerminalReceipt compatibility_terminal;
        RL_CHECK_EQ(compatibility_journal.makeVerifiedTerminalReceipt(
                        compatibility_storage, compatibility_current,
                        compatibility_observation, 1,
                        compatibility_terminal),
                    OtaJournalStatus::Ok);
        RL_CHECK_EQ(compatibility_journal.consumeTerminalReceipt(
                        compatibility_storage, compatibility_current,
                        compatibility_terminal),
                    OtaJournalStatus::ReceiptProofMismatch);
        RL_CHECK(!compatibility_terminal.valid());
        RL_CHECK_EQ(compatibility_current.phase,
                    OtaJournalPhase::Confirmed);
    }

    // Operational terminal clearing consumes the same store-issued, one-shot
    // capability as migration. A raw reconstructed receipt or mutable current
    // record is not an acknowledgement. Failure burns the capability.
    VerifiedOtaTerminalReceipt mismatched_operational;
    RL_CHECK_EQ(journal.makeVerifiedTerminalReceipt(
                    storage, current, terminal_observation, 5,
                    mismatched_operational),
                OtaJournalStatus::Ok);
    OtaJournalRecord mutated_current = current;
    ++mutated_current.transaction.target_software_version;
    RL_CHECK_EQ(journal.consumeTerminalReceipt(
                    storage, mutated_current, mismatched_operational),
                OtaJournalStatus::InvalidField);
    RL_CHECK(!mismatched_operational.valid());

    VerifiedOtaTerminalReceipt operational_terminal;
    RL_CHECK_EQ(journal.makeVerifiedTerminalReceipt(
                    storage, current, terminal_observation, 6,
                    operational_terminal),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(journal.consumeTerminalReceipt(
                    storage, current, operational_terminal),
                OtaJournalStatus::Ok);
    RL_CHECK(!operational_terminal.valid());
    RL_CHECK_EQ(current.phase, OtaJournalPhase::None);
    RL_CHECK_EQ(current.generation, 7U);
    VerifiedOtaTransaction rejected_start;
    VerifiedOtaTransaction::sealForTesting(
        rejected_start, rescueValidationTransaction());
    RL_CHECK_EQ(journal.beginVerifiedTransaction(
                    storage, current, rejected_start),
                OtaJournalStatus::ReceiptAcknowledgementMismatch);
    RL_CHECK(!rejected_start.valid());
    RL_CHECK_EQ(journal.beginVerifiedTransaction(
                    storage, current, rejected_start),
                OtaJournalStatus::InvalidField);
    RL_CHECK_EQ(beginTestTransaction(
                    journal, storage, current, sampleTransaction(true)),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(current.phase, OtaJournalPhase::ImageVerified);
    RL_CHECK_EQ(current.generation, 8U);

    MemoryOtaJournalStore parked_storage;
    parked_storage.put(OtaJournalStorageSlot::A,
                       rescueRecord(6, OtaJournalPhase::RescueReturnPrepared));
    parked_storage.put(OtaJournalStorageSlot::B,
                       rescueRecord(7, OtaJournalPhase::RescueParked));
    AtomicOtaJournalStore parked_store;
    OtaJournalRecord parked = {};
    RL_CHECK_EQ(parked_store.load(parked_storage, parked),
                OtaJournalStatus::Ok);
    const OtaTerminalReceipt parked_receipt = terminalReceipt(parked);
    OtaTerminalReceipt wrong_parked_receipt = parked_receipt;
    wrong_parked_receipt.target.image_digest[0] ^= 1U;
    OtaDurableAuthorityAcceptance wrong_parked_consume;
    sealAcceptance(
        wrong_parked_consume,
        OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
        parked_receipt);
    RL_CHECK_EQ(parked_store.consumeTerminalReceipt(
                    parked_storage, parked, wrong_parked_receipt,
                    wrong_parked_consume),
                OtaJournalStatus::ReceiptAcknowledgementMismatch);
    RL_CHECK(!wrong_parked_consume.valid());
    RL_CHECK_EQ(parked.phase, OtaJournalPhase::RescueParked);
    OtaDurableAuthorityAcceptance parked_consume;
    sealAcceptance(
        parked_consume,
        OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
        parked_receipt);
    RL_CHECK_EQ(parked_store.consumeTerminalReceipt(
                    parked_storage, parked, parked_receipt,
                    parked_consume),
                OtaJournalStatus::Ok);
    RL_CHECK(!parked_consume.valid());
    OtaJournalTransaction enter = rescueValidationTransaction();
    enter.kind = OtaTransactionKind::EnterParkedRescueForMaintenance;
    enter.predecessor_receipt.journal_generation =
        parked_receipt.journal_generation;
    enter.predecessor_receipt.phase = parked_receipt.phase;
    enter.predecessor_receipt.transaction_kind =
        parked_receipt.transaction_kind;
    memcpy(enter.predecessor_receipt.transaction_digest,
           parked_receipt.transaction_digest,
           sizeof(enter.predecessor_receipt.transaction_digest));
    RL_CHECK_EQ(beginTestTransaction(
                    parked_store, parked_storage, parked, enter),
                OtaJournalStatus::ReceiptAcknowledgementMismatch);
    VerifiedOtaTransaction wrong_verified_enter;
    VerifiedOtaTransaction::sealForTesting(wrong_verified_enter, enter);
    OtaDurableAuthorityAcceptance wrong_acceptance;
    sealAcceptance(
        wrong_acceptance,
        OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
        parked_receipt);
    RL_CHECK_EQ(parked_store.beginTransactionAfterParkedRescue(
                    parked_storage, parked, parked_receipt,
                    wrong_acceptance, wrong_verified_enter),
                OtaJournalStatus::ReceiptAcknowledgementMismatch);
    RL_CHECK(!wrong_acceptance.valid());
    RL_CHECK(!wrong_verified_enter.valid());
    VerifiedOtaTransaction verified_enter;
    VerifiedOtaTransaction::sealForTesting(verified_enter, enter);
    OtaDurableAuthorityAcceptance parked_begin;
    sealAcceptance(
        parked_begin,
        OtaAuthorityAcceptancePurpose::BeginParkedRescueMaintenance,
        parked_receipt, 2);
    RL_CHECK_EQ(parked_store.beginTransactionAfterParkedRescue(
                    parked_storage, parked, parked_receipt,
                    parked_begin, verified_enter),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(parked.phase, OtaJournalPhase::ImageVerified);
    RL_CHECK_EQ(parked.transaction.kind,
                OtaTransactionKind::EnterParkedRescueForMaintenance);

    MemoryOtaJournalStore compatibility_storage;
    compatibility_storage.put(OtaJournalStorageSlot::A,
        compatibilityRecord(5, OtaJournalPhase::HealthPassed));
    compatibility_storage.put(OtaJournalStorageSlot::B,
        compatibilityRecord(6, OtaJournalPhase::Confirmed));
    AtomicOtaJournalStore compatibility_store;
    OtaJournalRecord compatibility = {};
    RL_CHECK_EQ(compatibility_store.load(
                    compatibility_storage, compatibility),
                OtaJournalStatus::Ok);
    const OtaTerminalReceipt compatibility_receipt =
        terminalReceipt(compatibility);
    OtaDurableAuthorityAcceptance compatibility_consume;
    sealAcceptance(
        compatibility_consume,
        OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
        compatibility_receipt);
    RL_CHECK_EQ(compatibility_store.consumeTerminalReceipt(
                    compatibility_storage, compatibility,
                    compatibility_receipt,
                    compatibility_consume),
                OtaJournalStatus::Ok);
    const OtaJournalTransaction rescue_after_compatibility =
        rescueValidationAfter(compatibility_receipt);
    RL_CHECK_EQ(beginTestTransaction(
                    compatibility_store, compatibility_storage,
                    compatibility, rescue_after_compatibility),
                OtaJournalStatus::ReceiptAcknowledgementMismatch);
    VerifiedOtaTransaction verified_rescue;
    VerifiedOtaTransaction::sealForTesting(
        verified_rescue, rescue_after_compatibility);
    OtaDurableAuthorityAcceptance compatibility_begin;
    sealAcceptance(
        compatibility_begin,
        OtaAuthorityAcceptancePurpose::BeginRescueValidation,
        compatibility_receipt, 2);
    RL_CHECK_EQ(
        compatibility_store.beginRescueValidationAfterCompatibility(
            compatibility_storage, compatibility,
            compatibility_receipt, compatibility_begin,
            verified_rescue),
        OtaJournalStatus::Ok);
    RL_CHECK_EQ(compatibility.phase, OtaJournalPhase::ImageVerified);
    RL_CHECK_EQ(compatibility.transaction.kind,
                OtaTransactionKind::RescueValidation);

    MemoryOtaJournalStore rollback_storage;
    rollback_storage.put(OtaJournalStorageSlot::A,
        sampleRecord(20, OtaJournalPhase::RunningPending));
    rollback_storage.put(OtaJournalStorageSlot::B,
        sampleRecord(19, OtaJournalPhase::BootSelected));
    AtomicOtaJournalStore rollback_store;
    OtaJournalRecord rollback_record = {};
    RL_CHECK_EQ(rollback_store.load(rollback_storage, rollback_record),
                OtaJournalStatus::Ok);
    OtaJournalRecord wrong_rollback_record = rollback_record;
    ++wrong_rollback_record.generation;
    OtaRollbackProof rollback;
    sealRollbackProof(wrong_rollback_record, rollback);
    RL_CHECK_EQ(rollback_store.resetAfterObservedRollback(
                    rollback_storage, rollback_record, rollback),
                OtaJournalStatus::RollbackProofMismatch);
    RL_CHECK(!rollback.valid());
    RL_CHECK_EQ(rollback_store.resetAfterObservedRollback(
                    rollback_storage, rollback_record, rollback),
                OtaJournalStatus::RollbackProofMismatch);
    OtaRollbackProof::sealForTesting(rollback, rollback_record, 0);
    RL_CHECK(!rollback.valid());
    sealRollbackProof(rollback_record, rollback);
    RL_CHECK_EQ(rollback_store.resetAfterObservedRollback(
                    rollback_storage, rollback_record, rollback),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(rollback_record.phase, OtaJournalPhase::None);
    RL_CHECK_EQ(rollback_record.generation, 21U);

    MemoryOtaJournalStore equal_storage;
    const OtaJournalRecord equal = sampleRecord(
        8, OtaJournalPhase::RunningPending);
    equal_storage.put(OtaJournalStorageSlot::A, equal);
    equal_storage.put(OtaJournalStorageSlot::B, equal);
    AtomicOtaJournalStore equal_store;
    OtaJournalRecord loaded = {};
    RL_CHECK_EQ(equal_store.load(equal_storage, loaded), OtaJournalStatus::Ok);
    RL_CHECK_EQ(equal_store.activeSlot(), OtaJournalStorageSlot::A);

    OtaJournalRecord divergent = equal;
    ++divergent.transaction.target_software_version;
    equal_storage.put(OtaJournalStorageSlot::B, divergent);
    AtomicOtaJournalStore divergent_store;
    RL_CHECK_EQ(divergent_store.load(equal_storage, loaded),
                OtaJournalStatus::DivergentSlots);
    RL_CHECK(divergent_store.quarantined());

    MemoryOtaJournalStore gap_storage;
    gap_storage.put(OtaJournalStorageSlot::A,
                    sampleRecord(2, OtaJournalPhase::ImageVerified));
    gap_storage.put(OtaJournalStorageSlot::B,
                    sampleRecord(4, OtaJournalPhase::BootSelected));
    AtomicOtaJournalStore gap_store;
    RL_CHECK_EQ(gap_store.load(gap_storage, loaded),
                OtaJournalStatus::GenerationGap);

    MemoryOtaJournalStore absent_peer_storage;
    absent_peer_storage.put(OtaJournalStorageSlot::A,
        sampleRecord(3, OtaJournalPhase::BootSelected));
    AtomicOtaJournalStore absent_peer_store;
    RL_CHECK_EQ(absent_peer_store.load(absent_peer_storage, loaded),
                OtaJournalStatus::GenerationGap);

    MemoryOtaJournalStore lone_image_storage;
    lone_image_storage.put(OtaJournalStorageSlot::A,
        sampleRecord(2, OtaJournalPhase::ImageVerified));
    writeLe64(lone_image_storage.images[0] + 8, 1);
    refreshImageCrc(lone_image_storage.images[0]);
    AtomicOtaJournalStore lone_image_store;
    RL_CHECK_EQ(lone_image_store.load(lone_image_storage, loaded),
                OtaJournalStatus::InvalidField);

    MemoryOtaJournalStore equal_impossible_genesis;
    equal_impossible_genesis.put(OtaJournalStorageSlot::A,
        sampleRecord(2, OtaJournalPhase::ImageVerified));
    equal_impossible_genesis.put(OtaJournalStorageSlot::B,
        sampleRecord(2, OtaJournalPhase::ImageVerified));
    writeLe64(equal_impossible_genesis.images[0] + 8, 1);
    writeLe64(equal_impossible_genesis.images[1] + 8, 1);
    refreshImageCrc(equal_impossible_genesis.images[0]);
    refreshImageCrc(equal_impossible_genesis.images[1]);
    AtomicOtaJournalStore equal_impossible_store;
    RL_CHECK_EQ(equal_impossible_store.load(
                    equal_impossible_genesis, loaded),
                OtaJournalStatus::InvalidField);

    MemoryOtaJournalStore wrong_first_slot_storage;
    wrong_first_slot_storage.put(OtaJournalStorageSlot::B,
        sampleRecord(1, OtaJournalPhase::None));
    AtomicOtaJournalStore wrong_first_slot_store;
    RL_CHECK_EQ(wrong_first_slot_store.load(
                    wrong_first_slot_storage, loaded),
                OtaJournalStatus::GenerationGap);

    MemoryOtaJournalStore wrong_torn_first_slot_storage;
    wrong_torn_first_slot_storage.present[1] = true;
    wrong_torn_first_slot_storage.lengths[1] = 17;
    wrong_torn_first_slot_storage.images[1][0] = 'R';
    AtomicOtaJournalStore wrong_torn_first_slot_store;
    RL_CHECK_EQ(wrong_torn_first_slot_store.load(
                    wrong_torn_first_slot_storage, loaded),
                OtaJournalStatus::GenerationGap);

    MemoryOtaJournalStore history_storage;
    history_storage.put(OtaJournalStorageSlot::A,
        sampleRecord(30, OtaJournalPhase::ImageVerified));
    history_storage.put(OtaJournalStorageSlot::B,
        sampleRecord(31, OtaJournalPhase::RunningPending));
    AtomicOtaJournalStore history_store;
    RL_CHECK_EQ(history_store.load(history_storage, loaded),
                OtaJournalStatus::ImpossibleHistory);
    OtaJournalRecord swapped = sampleRecord(
        31, OtaJournalPhase::BootSelected);
    swapped.transaction = sampleTransaction(true);
    history_storage.put(OtaJournalStorageSlot::B, swapped);
    AtomicOtaJournalStore swapped_store;
    RL_CHECK_EQ(swapped_store.load(history_storage, loaded),
                OtaJournalStatus::ImpossibleHistory);

    MemoryOtaJournalStore reset_history;
    reset_history.put(OtaJournalStorageSlot::A,
        sampleRecord(40, OtaJournalPhase::HealthPassed));
    reset_history.put(OtaJournalStorageSlot::B,
        sampleRecord(41, OtaJournalPhase::None));
    AtomicOtaJournalStore reset_history_store;
    RL_CHECK_EQ(reset_history_store.load(reset_history, loaded),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(loaded.phase, OtaJournalPhase::None);

    MemoryOtaJournalStore corrupt_peer;
    corrupt_peer.put(OtaJournalStorageSlot::A,
        sampleRecord(50, OtaJournalPhase::BootSelected));
    corrupt_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    corrupt_peer.images[1][73] ^= 1U;
    AtomicOtaJournalStore recovery_store;
    RL_CHECK_EQ(recovery_store.load(corrupt_peer, loaded),
                OtaJournalStatus::Ok);
    RL_CHECK(recovery_store.recoveredFromCorruptPeer());
    RL_CHECK_EQ(loaded.generation, 50U);
    RL_CHECK_EQ(recovery_store.advance(
                    corrupt_peer, loaded,
                    OtaJournalPhase::BootSelected,
                    OtaJournalPhase::RunningPending),
                OtaJournalStatus::RepairRequired);
    corrupt_peer.write_result = OtaJournalStorageStatus::IoFailure;
    corrupt_peer.write_limit = kOtaJournalEncodedBytes;
    RL_CHECK_EQ(recovery_store.repairRedundancy(corrupt_peer, loaded),
                OtaJournalStatus::Ok);
    RL_CHECK(!recovery_store.recoveredFromCorruptPeer());
    RL_CHECK(memcmp(corrupt_peer.images[0], corrupt_peer.images[1],
                    kOtaJournalEncodedBytes) == 0);
    corrupt_peer.write_result = OtaJournalStorageStatus::Ok;
    RL_CHECK_EQ(recovery_store.advance(
                    corrupt_peer, loaded,
                    OtaJournalPhase::BootSelected,
                    OtaJournalPhase::RunningPending),
                OtaJournalStatus::Ok);

    MemoryOtaJournalStore terminal_recovery_storage;
    terminal_recovery_storage.put(
        OtaJournalStorageSlot::A,
        rescueToOperationalRecord(50, OtaJournalPhase::RunningPending));
    terminal_recovery_storage.put(
        OtaJournalStorageSlot::B,
        rescueToOperationalRecord(49, OtaJournalPhase::BootSelected));
    terminal_recovery_storage.images[1][73] ^= 1U;
    AtomicOtaJournalStore terminal_recovery_store;
    OtaJournalRecord terminal_recovery = {};
    RL_CHECK_EQ(terminal_recovery_store.load(
                    terminal_recovery_storage, terminal_recovery),
                OtaJournalStatus::Ok);
    RL_CHECK(terminal_recovery_store.recoveredFromCorruptPeer());
    OtaBootObservation degraded_terminal_observation =
        operationalRollbackObservation(terminal_recovery);
    degraded_terminal_observation.journal_quality =
        OtaJournalQuality::RecoveredCorruptPeer;
    OtaBootCoordinator coordinator;
    RL_CHECK(coordinator.beginBootSession(
        degraded_terminal_observation.current_boot_session_nonce));
    RL_CHECK(!coordinator.beginBootSession(UINT64_C(0xC2A0F002)));
    coordinator.populateVolatileEvidence(degraded_terminal_observation);
    NoopCoordinatorPlatform noop_platform;
    OtaCoordinatorResult coordinated = coordinator.step(
        1, degraded_terminal_observation, terminal_recovery_store,
        terminal_recovery_storage, terminal_recovery, noop_platform);
    RL_CHECK_EQ(coordinated.status,
                OtaCoordinatorStatus::AwaitingFreshObservation);
    RL_CHECK_EQ(coordinated.mutation,
                OtaMutationKind::RepairJournalRedundancy);
    RL_CHECK(coordinated.mutation_succeeded);
    RL_CHECK_EQ(terminal_recovery.phase,
                OtaJournalPhase::RunningPending);
    coordinated = coordinator.step(
        1, degraded_terminal_observation, terminal_recovery_store,
        terminal_recovery_storage, terminal_recovery, noop_platform);
    RL_CHECK_EQ(coordinated.status,
                OtaCoordinatorStatus::AwaitingFreshObservation);
    OtaBootObservation clean_terminal_observation =
        operationalRollbackObservation(terminal_recovery);
    coordinator.populateVolatileEvidence(clean_terminal_observation);
    coordinated = coordinator.step(
        2, clean_terminal_observation, terminal_recovery_store,
        terminal_recovery_storage, terminal_recovery, noop_platform);
    RL_CHECK_EQ(coordinated.status, OtaCoordinatorStatus::Ok);
    RL_CHECK_EQ(coordinated.mutation,
                OtaMutationKind::PersistRescueRecoveryMaintenance);
    RL_CHECK(coordinated.mutation_succeeded);
    RL_CHECK_EQ(terminal_recovery.phase,
                OtaJournalPhase::RescueRecoveryMaintenance);

    MemoryOtaJournalStore return_recovery_storage;
    return_recovery_storage.put(
        OtaJournalStorageSlot::A,
        rescueRecord(60, OtaJournalPhase::RescueReturnPrepared));
    return_recovery_storage.put(
        OtaJournalStorageSlot::B,
        rescueRecord(59, OtaJournalPhase::HealthPassed));
    return_recovery_storage.images[1][73] ^= 1U;
    AtomicOtaJournalStore return_recovery_store;
    OtaJournalRecord return_recovery = {};
    RL_CHECK_EQ(return_recovery_store.load(
                    return_recovery_storage, return_recovery),
                OtaJournalStatus::Ok);
    RL_CHECK(return_recovery_store.recoveredFromCorruptPeer());
    OtaBootObservation degraded_return_observation =
        sourceReturnRollbackObservation(return_recovery);
    degraded_return_observation.journal_quality =
        OtaJournalQuality::RecoveredCorruptPeer;
    OtaBootCoordinator return_coordinator;
    RL_CHECK(return_coordinator.beginBootSession(
        degraded_return_observation.current_boot_session_nonce));
    return_coordinator.populateVolatileEvidence(
        degraded_return_observation);
    coordinated = return_coordinator.step(
        1, degraded_return_observation, return_recovery_store,
        return_recovery_storage, return_recovery, noop_platform);
    RL_CHECK_EQ(coordinated.status,
                OtaCoordinatorStatus::AwaitingFreshObservation);
    RL_CHECK_EQ(coordinated.mutation,
                OtaMutationKind::RepairJournalRedundancy);
    RL_CHECK(coordinated.mutation_succeeded);
    RL_CHECK_EQ(return_recovery.phase,
                OtaJournalPhase::RescueReturnPrepared);
    coordinated = return_coordinator.step(
        1, degraded_return_observation, return_recovery_store,
        return_recovery_storage, return_recovery, noop_platform);
    RL_CHECK_EQ(coordinated.status,
                OtaCoordinatorStatus::AwaitingFreshObservation);
    OtaBootObservation clean_return_observation =
        sourceReturnRollbackObservation(return_recovery);
    return_coordinator.populateVolatileEvidence(clean_return_observation);
    coordinated = return_coordinator.step(
        2, clean_return_observation, return_recovery_store,
        return_recovery_storage, return_recovery, noop_platform);
    RL_CHECK_EQ(coordinated.status, OtaCoordinatorStatus::Ok);
    RL_CHECK_EQ(coordinated.mutation,
                OtaMutationKind::PersistRescueReturnRecoveryMaintenance);
    RL_CHECK(coordinated.mutation_succeeded);
    RL_CHECK_EQ(return_recovery.phase,
                OtaJournalPhase::RescueReturnRecoveryMaintenance);

    OtaBootCoordinator quarantined_coordinator;
    RL_CHECK(quarantined_coordinator.beginBootSession(
        UINT64_C(0xC2A0F100)));
    OtaBootObservation wrong_session = clean_terminal_observation;
    wrong_session.current_boot_session_nonce = UINT64_C(0xC2A0F101);
    coordinated = quarantined_coordinator.step(
        1, wrong_session, terminal_recovery_store,
        terminal_recovery_storage, terminal_recovery, noop_platform);
    RL_CHECK_EQ(coordinated.status,
                OtaCoordinatorStatus::InvalidBootSession);
    RL_CHECK(quarantined_coordinator.quarantined());
    RL_CHECK(!quarantined_coordinator.beginBootSession(
        UINT64_C(0xC2A0F101)));
    quarantined_coordinator.populateVolatileEvidence(wrong_session);
    coordinated = quarantined_coordinator.step(
        2, wrong_session, terminal_recovery_store,
        terminal_recovery_storage, terminal_recovery, noop_platform);
    RL_CHECK_EQ(coordinated.status, OtaCoordinatorStatus::Quarantined);

    MemoryOtaJournalStore changed_peer;
    changed_peer.put(OtaJournalStorageSlot::A,
        sampleRecord(50, OtaJournalPhase::BootSelected));
    changed_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    changed_peer.images[1][73] ^= 1U;
    AtomicOtaJournalStore changed_peer_store;
    OtaJournalRecord changed_record = {};
    RL_CHECK_EQ(changed_peer_store.load(changed_peer, changed_record),
                OtaJournalStatus::Ok);
    // A CRC-valid value appearing after load is new authority, not the peer
    // that was classified as repairable.  Preflight must not overwrite it.
    changed_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    uint8_t changed_peer_before[kOtaJournalEncodedBytes] = {};
    memcpy(changed_peer_before, changed_peer.images[1],
           sizeof(changed_peer_before));
    RL_CHECK_EQ(changed_peer_store.repairRedundancy(
                    changed_peer, changed_record),
                OtaJournalStatus::ReadbackFailure);
    RL_CHECK(changed_peer_store.quarantined());
    RL_CHECK(memcmp(changed_peer_before, changed_peer.images[1],
                    sizeof(changed_peer_before)) == 0);

    MemoryOtaJournalStore changed_reset_peer;
    changed_reset_peer.put(OtaJournalStorageSlot::A,
        sampleRecord(50, OtaJournalPhase::BootSelected));
    changed_reset_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    changed_reset_peer.images[1][73] ^= 1U;
    AtomicOtaJournalStore changed_reset_store;
    OtaJournalRecord changed_reset_record = {};
    RL_CHECK_EQ(changed_reset_store.load(
                    changed_reset_peer, changed_reset_record),
                OtaJournalStatus::Ok);
    RL_CHECK(changed_reset_store.recoveredFromCorruptPeer());
    changed_reset_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(51, OtaJournalPhase::RunningPending));
    uint8_t changed_reset_before[kOtaJournalEncodedBytes] = {};
    memcpy(changed_reset_before, changed_reset_peer.images[1],
           sizeof(changed_reset_before));
    OtaRollbackProof changed_reset_proof;
    sealRollbackProof(changed_reset_record, changed_reset_proof);
    RL_CHECK_EQ(changed_reset_store.resetAfterObservedRollback(
                    changed_reset_peer, changed_reset_record,
                    changed_reset_proof),
                OtaJournalStatus::ReadbackFailure);
    RL_CHECK(changed_reset_store.quarantined());
    RL_CHECK(memcmp(changed_reset_before, changed_reset_peer.images[1],
                    sizeof(changed_reset_before)) == 0);

    MemoryOtaJournalStore degraded_reset_peer;
    degraded_reset_peer.put(OtaJournalStorageSlot::A,
        sampleRecord(50, OtaJournalPhase::BootSelected));
    degraded_reset_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    degraded_reset_peer.images[1][73] ^= 1U;
    AtomicOtaJournalStore degraded_reset_store;
    OtaJournalRecord degraded_reset_record = {};
    RL_CHECK_EQ(degraded_reset_store.load(
                    degraded_reset_peer, degraded_reset_record),
                OtaJournalStatus::Ok);
    OtaRollbackProof degraded_reset_proof;
    sealRollbackProof(degraded_reset_record, degraded_reset_proof);
    RL_CHECK_EQ(degraded_reset_store.resetAfterObservedRollback(
                    degraded_reset_peer, degraded_reset_record,
                    degraded_reset_proof),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(degraded_reset_record.generation, 51U);
    RL_CHECK_EQ(degraded_reset_record.phase, OtaJournalPhase::None);

    MemoryOtaJournalStore torn_repair;
    torn_repair.put(OtaJournalStorageSlot::A,
        sampleRecord(50, OtaJournalPhase::BootSelected));
    torn_repair.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    torn_repair.images[1][73] ^= 1U;
    AtomicOtaJournalStore torn_repair_store;
    OtaJournalRecord torn_record = {};
    RL_CHECK_EQ(torn_repair_store.load(torn_repair, torn_record),
                OtaJournalStatus::Ok);
    torn_repair.write_limit = 127;
    torn_repair.write_result = OtaJournalStorageStatus::IoFailure;
    RL_CHECK_EQ(torn_repair_store.repairRedundancy(
                    torn_repair, torn_record),
                OtaJournalStatus::IoFailure);
    RL_CHECK(torn_repair_store.quarantined());

    corrupt_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    corrupt_peer.images[1][0] ^= 1U;
    AtomicOtaJournalStore stale_crc_magic;
    RL_CHECK_EQ(stale_crc_magic.load(corrupt_peer, loaded),
                OtaJournalStatus::Ok);
    RL_CHECK(stale_crc_magic.recoveredFromCorruptPeer());

    corrupt_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    memcpy(corrupt_peer.images[1], "XXXX", 4);
    refreshImageCrc(corrupt_peer.images[1]);
    AtomicOtaJournalStore crc_valid_unknown;
    RL_CHECK_EQ(crc_valid_unknown.load(corrupt_peer, loaded),
                OtaJournalStatus::BadMagic);
    RL_CHECK(crc_valid_unknown.quarantined());

    corrupt_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    writeLe16(corrupt_peer.images[1] + 4, 3);
    refreshImageCrc(corrupt_peer.images[1]);
    AtomicOtaJournalStore future_store;
    RL_CHECK_EQ(future_store.load(corrupt_peer, loaded),
                OtaJournalStatus::UnsupportedSchema);

    corrupt_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    corrupt_peer.images[1][21] = corrupt_peer.images[1][20];
    refreshImageCrc(corrupt_peer.images[1]);
    AtomicOtaJournalStore semantic_store;
    RL_CHECK_EQ(semantic_store.load(corrupt_peer, loaded),
                OtaJournalStatus::InvalidField);

    corrupt_peer.put(OtaJournalStorageSlot::B,
        sampleRecord(49, OtaJournalPhase::ImageVerified));
    writeLe16(corrupt_peer.images[1] + 6, 255);
    refreshImageCrc(corrupt_peer.images[1]);
    AtomicOtaJournalStore bad_length_store;
    RL_CHECK_EQ(bad_length_store.load(corrupt_peer, loaded),
                OtaJournalStatus::LengthMismatch);

    MemoryOtaJournalStore zero_length_peer;
    zero_length_peer.put(OtaJournalStorageSlot::A,
        sampleRecord(1, OtaJournalPhase::None));
    zero_length_peer.present[1] = true;
    zero_length_peer.lengths[1] = 0;
    AtomicOtaJournalStore zero_length_store;
    RL_CHECK_EQ(zero_length_store.load(zero_length_peer, loaded),
                OtaJournalStatus::LengthMismatch);

    MemoryOtaJournalStore io_storage;
    io_storage.put(OtaJournalStorageSlot::A,
                   sampleRecord(1, OtaJournalPhase::None));
    io_storage.fail_read_call = 2;
    AtomicOtaJournalStore io_store;
    RL_CHECK_EQ(io_store.load(io_storage, loaded), OtaJournalStatus::IoFailure);
    RL_CHECK(io_store.quarantined());

    MemoryOtaJournalStore resource_read_storage;
    resource_read_storage.put(OtaJournalStorageSlot::A,
                              sampleRecord(1, OtaJournalPhase::None));
    resource_read_storage.fail_read_call = 2;
    resource_read_storage.read_failure =
        OtaJournalStorageStatus::ResourceLimit;
    AtomicOtaJournalStore resource_read_store;
    RL_CHECK_EQ(resource_read_store.load(resource_read_storage, loaded),
                OtaJournalStatus::ResourceLimit);
    RL_CHECK(resource_read_store.quarantined());

    MemoryOtaJournalStore oversized_storage;
    oversized_storage.put(OtaJournalStorageSlot::A,
                          sampleRecord(1, OtaJournalPhase::None));
    oversized_storage.present[1] = true;
    oversized_storage.lengths[1] = kOtaJournalEncodedBytes + 1U;
    AtomicOtaJournalStore oversized_store;
    RL_CHECK_EQ(oversized_store.load(oversized_storage, loaded),
                OtaJournalStatus::ResourceLimit);
    RL_CHECK(oversized_store.quarantined());

    MemoryOtaJournalStore moving_storage;
    moving_storage.put(OtaJournalStorageSlot::A,
                       sampleRecord(1, OtaJournalPhase::None));
    moving_storage.mutate_read_call = 3;
    AtomicOtaJournalStore moving_store;
    RL_CHECK_EQ(moving_store.load(moving_storage, loaded),
                OtaJournalStatus::ReadbackFailure);
    RL_CHECK(moving_store.quarantined());

    MemoryOtaJournalStore max_storage;
    max_storage.put(OtaJournalStorageSlot::A,
        sampleRecord(UINT64_MAX, OtaJournalPhase::ImageVerified));
    max_storage.put(OtaJournalStorageSlot::B,
        sampleRecord(UINT64_MAX - 1U, OtaJournalPhase::None));
    AtomicOtaJournalStore max_store;
    RL_CHECK_EQ(max_store.load(max_storage, loaded), OtaJournalStatus::Ok);
    RL_CHECK_EQ(max_store.advance(max_storage, loaded,
                                 OtaJournalPhase::ImageVerified,
                                 OtaJournalPhase::BootSelected),
                OtaJournalStatus::GenerationExhausted);

    MemoryOtaJournalStore resource_write_storage;
    resource_write_storage.put(OtaJournalStorageSlot::A,
        sampleRecord(10, OtaJournalPhase::ImageVerified));
    resource_write_storage.put(OtaJournalStorageSlot::B,
        sampleRecord(9, OtaJournalPhase::None));
    AtomicOtaJournalStore resource_write_store;
    RL_CHECK_EQ(resource_write_store.load(resource_write_storage, loaded),
                OtaJournalStatus::Ok);
    resource_write_storage.write_result =
        OtaJournalStorageStatus::ResourceLimit;
    resource_write_storage.write_limit = kOtaJournalEncodedBytes;
    RL_CHECK_EQ(resource_write_store.advance(
                    resource_write_storage, loaded,
                    OtaJournalPhase::ImageVerified,
                    OtaJournalPhase::BootSelected),
                OtaJournalStatus::ResourceLimit);
    RL_CHECK(resource_write_store.quarantined());
    return true;
}

bool testOtaJournalPowerCutRecovery() {
    size_t tested_write_prefixes = 0;
    const OtaJournalPhase from_phases[] = {
        OtaJournalPhase::ImageVerified,
        OtaJournalPhase::BootSelected,
        OtaJournalPhase::RunningPending,
        OtaJournalPhase::HealthPassed,
    };
    const OtaJournalPhase to_phases[] = {
        OtaJournalPhase::BootSelected,
        OtaJournalPhase::RunningPending,
        OtaJournalPhase::HealthPassed,
        OtaJournalPhase::Confirmed,
    };
    for (size_t phase_index = 0;
         phase_index < sizeof(from_phases) / sizeof(from_phases[0]);
         ++phase_index) {
        for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
            ++tested_write_prefixes;
            MemoryOtaJournalStore storage;
            const OtaJournalRecord prior = sampleRecord(
                10, from_phases[phase_index]);
            storage.put(OtaJournalStorageSlot::A, prior);
            const OtaJournalPhase prior_phase = phase_index == 0
                ? OtaJournalPhase::None
                : from_phases[phase_index - 1U];
            storage.put(OtaJournalStorageSlot::B,
                        sampleRecord(9, prior_phase));
            AtomicOtaJournalStore journal;
            OtaJournalRecord current = {};
            RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
            storage.write_limit = cut;
            storage.write_result = OtaJournalStorageStatus::IoFailure;
            const OtaJournalStatus committed = journal.advance(
                storage, current, from_phases[phase_index],
                to_phases[phase_index]);
            if (cut == kOtaJournalEncodedBytes) {
                RL_CHECK_EQ(committed, OtaJournalStatus::Ok);
                RL_CHECK_EQ(current.phase, to_phases[phase_index]);
                RL_CHECK_EQ(current.generation, 11U);
            } else {
                RL_CHECK_EQ(committed, OtaJournalStatus::IoFailure);
                RL_CHECK(journal.quarantined());
                AtomicOtaJournalStore recovered;
                OtaJournalRecord recovered_record = {};
                RL_CHECK_EQ(recovered.load(storage, recovered_record),
                            OtaJournalStatus::Ok);
                RL_CHECK_EQ(recovered.recoveredFromCorruptPeer(), cut != 0);
                RL_CHECK(recordsEncodeEqual(recovered_record, prior));
            }
        }
    }

    for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
        ++tested_write_prefixes;
        MemoryOtaJournalStore storage;
        const OtaJournalRecord prior = rescueToOperationalRecord(
            20, OtaJournalPhase::RunningPending);
        storage.put(OtaJournalStorageSlot::A, prior);
        storage.put(OtaJournalStorageSlot::B,
                    rescueToOperationalRecord(
                        19, OtaJournalPhase::BootSelected));
        AtomicOtaJournalStore journal;
        OtaJournalRecord current = {};
        RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
        OtaRollbackProof proof;
        sealRollbackProof(current, proof);
        storage.write_limit = cut;
        storage.write_result = OtaJournalStorageStatus::IoFailure;
        const OtaJournalStatus parked =
            journal.parkRescueAfterOperationalRollback(
                storage, current, proof);
        if (cut == kOtaJournalEncodedBytes) {
            RL_CHECK_EQ(parked, OtaJournalStatus::Ok);
            RL_CHECK_EQ(current.phase,
                OtaJournalPhase::RescueRecoveryMaintenance);
        } else {
            RL_CHECK_EQ(parked, OtaJournalStatus::IoFailure);
            AtomicOtaJournalStore recovered;
            OtaJournalRecord recovered_record = {};
            RL_CHECK_EQ(recovered.load(storage, recovered_record),
                        OtaJournalStatus::Ok);
            RL_CHECK(recordsEncodeEqual(recovered_record, prior));
        }
    }

    for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
        ++tested_write_prefixes;
        MemoryOtaJournalStore storage;
        AtomicOtaJournalStore journal;
        OtaJournalRecord current = {};
        RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
        storage.write_limit = cut;
        storage.write_result = OtaJournalStorageStatus::IoFailure;
        const OtaJournalStatus started = beginTestTransaction(
            journal, storage, current, sampleTransaction());
        if (cut == kOtaJournalEncodedBytes) {
            RL_CHECK_EQ(started, OtaJournalStatus::Ok);
            RL_CHECK_EQ(current.generation, 2U);
            RL_CHECK_EQ(current.phase, OtaJournalPhase::ImageVerified);
        } else {
            RL_CHECK_EQ(started, OtaJournalStatus::IoFailure);
            AtomicOtaJournalStore recovered;
            OtaJournalRecord recovered_record = {};
            RL_CHECK_EQ(recovered.load(storage, recovered_record),
                        OtaJournalStatus::Ok);
            RL_CHECK_EQ(recovered_record.generation, 0U);
            RL_CHECK_EQ(recovered_record.phase, OtaJournalPhase::None);
            RL_CHECK(!recovered.hasActiveSlot());
            RL_CHECK(!recovered.recoveredFromCorruptPeer());
        }
    }

    // The second bootstrap write is separately exhaustive: generation-1 NONE
    // is the durable predecessor that makes every IMAGE_VERIFIED tear safe.
    for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
        ++tested_write_prefixes;
        MemoryOtaJournalStore storage;
        storage.put(OtaJournalStorageSlot::A,
                    sampleRecord(1, OtaJournalPhase::None));
        AtomicOtaJournalStore journal;
        OtaJournalRecord current = {};
        RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
        storage.write_limit = cut;
        storage.write_result = OtaJournalStorageStatus::IoFailure;
        const OtaJournalStatus started = beginTestTransaction(
            journal, storage, current, sampleTransaction());
        if (cut == kOtaJournalEncodedBytes) {
            RL_CHECK_EQ(started, OtaJournalStatus::Ok);
            RL_CHECK_EQ(current.generation, 2U);
            RL_CHECK_EQ(current.phase, OtaJournalPhase::ImageVerified);
        } else {
            RL_CHECK_EQ(started, OtaJournalStatus::IoFailure);
            AtomicOtaJournalStore recovered;
            OtaJournalRecord recovered_record = {};
            RL_CHECK_EQ(recovered.load(storage, recovered_record),
                        OtaJournalStatus::Ok);
            RL_CHECK_EQ(recovered_record.generation, 1U);
            RL_CHECK_EQ(recovered_record.phase, OtaJournalPhase::None);
            RL_CHECK_EQ(recovered.recoveredFromCorruptPeer(), cut != 0);
        }
    }

    // Explicit rollback reset is an authority-reducing write, but it has the
    // same all-prefix atomicity and ambiguous-success readback requirements.
    for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
        ++tested_write_prefixes;
        MemoryOtaJournalStore storage;
        const OtaJournalRecord prior = sampleRecord(
            20, OtaJournalPhase::RunningPending);
        storage.put(OtaJournalStorageSlot::A, prior);
        storage.put(OtaJournalStorageSlot::B,
                    sampleRecord(19, OtaJournalPhase::BootSelected));
        AtomicOtaJournalStore journal;
        OtaJournalRecord current = {};
        RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
        OtaRollbackProof proof;
        sealRollbackProof(current, proof);
        storage.write_limit = cut;
        storage.write_result = OtaJournalStorageStatus::IoFailure;
        const OtaJournalStatus reset = journal.resetAfterObservedRollback(
            storage, current, proof);
        if (cut == kOtaJournalEncodedBytes) {
            RL_CHECK_EQ(reset, OtaJournalStatus::Ok);
            RL_CHECK_EQ(current.generation, 21U);
            RL_CHECK_EQ(current.phase, OtaJournalPhase::None);
        } else {
            RL_CHECK_EQ(reset, OtaJournalStatus::IoFailure);
            AtomicOtaJournalStore recovered;
            OtaJournalRecord recovered_record = {};
            RL_CHECK_EQ(recovered.load(storage, recovered_record),
                        OtaJournalStatus::Ok);
            RL_CHECK(recordsEncodeEqual(recovered_record, prior));
            RL_CHECK_EQ(recovered.recoveredFromCorruptPeer(), cut != 0);
        }
    }

    for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
        ++tested_write_prefixes;
        MemoryOtaJournalStore storage;
        const OtaJournalRecord prior = sampleRecord(
            20, OtaJournalPhase::Confirmed);
        storage.put(OtaJournalStorageSlot::A, prior);
        storage.put(OtaJournalStorageSlot::B,
                    sampleRecord(19, OtaJournalPhase::HealthPassed));
        AtomicOtaJournalStore journal;
        OtaJournalRecord current = {};
        RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
        const OtaBootObservation observation = terminalObservation(current);
        VerifiedOtaTerminalReceipt verified_terminal;
        RL_CHECK_EQ(journal.makeVerifiedTerminalReceipt(
                        storage, current, observation, 1,
                        verified_terminal),
                    OtaJournalStatus::Ok);
        storage.write_limit = cut;
        storage.write_result = OtaJournalStorageStatus::IoFailure;
        const OtaJournalStatus reset = journal.consumeTerminalReceipt(
            storage, current, verified_terminal);
        RL_CHECK(!verified_terminal.valid());
        if (cut == kOtaJournalEncodedBytes) {
            RL_CHECK_EQ(reset, OtaJournalStatus::Ok);
            RL_CHECK_EQ(current.generation, 21U);
            RL_CHECK_EQ(current.phase, OtaJournalPhase::None);
        } else {
            RL_CHECK_EQ(reset, OtaJournalStatus::IoFailure);
            AtomicOtaJournalStore recovered;
            OtaJournalRecord recovered_record = {};
            RL_CHECK_EQ(recovered.load(storage, recovered_record),
                        OtaJournalStatus::Ok);
            RL_CHECK(recordsEncodeEqual(recovered_record, prior));
            RL_CHECK_EQ(recovered.recoveredFromCorruptPeer(), cut != 0);
        }
    }

    for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
        ++tested_write_prefixes;
        MemoryOtaJournalStore storage;
        const OtaJournalRecord selected = sampleRecord(
            50, OtaJournalPhase::BootSelected);
        storage.put(OtaJournalStorageSlot::A, selected);
        storage.put(OtaJournalStorageSlot::B,
                    sampleRecord(49, OtaJournalPhase::ImageVerified));
        storage.images[1][73] ^= 1U;
        AtomicOtaJournalStore journal;
        OtaJournalRecord current = {};
        RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
        RL_CHECK(journal.recoveredFromCorruptPeer());
        storage.write_limit = cut;
        storage.write_result = OtaJournalStorageStatus::IoFailure;
        const OtaJournalStatus repaired = journal.repairRedundancy(
            storage, current);
        if (cut == kOtaJournalEncodedBytes) {
            RL_CHECK_EQ(repaired, OtaJournalStatus::Ok);
            RL_CHECK(!journal.recoveredFromCorruptPeer());
            AtomicOtaJournalStore reloaded;
            OtaJournalRecord reloaded_record = {};
            RL_CHECK_EQ(reloaded.load(storage, reloaded_record),
                        OtaJournalStatus::Ok);
            RL_CHECK(!reloaded.recoveredFromCorruptPeer());
            RL_CHECK(recordsEncodeEqual(reloaded_record, selected));
        } else {
            RL_CHECK_EQ(repaired, OtaJournalStatus::IoFailure);
            AtomicOtaJournalStore recovered;
            OtaJournalRecord recovered_record = {};
            RL_CHECK_EQ(recovered.load(storage, recovered_record),
                        OtaJournalStatus::Ok);
            RL_CHECK(recovered.recoveredFromCorruptPeer());
            RL_CHECK(recordsEncodeEqual(recovered_record, selected));
        }
    }

    const OtaJournalPhase rescue_from[] = {
        OtaJournalPhase::HealthPassed,
        OtaJournalPhase::RescueReturnPrepared,
    };
    const OtaJournalPhase rescue_to[] = {
        OtaJournalPhase::RescueReturnPrepared,
        OtaJournalPhase::RescueParked,
    };
    for (size_t transition = 0; transition < 2; ++transition) {
        for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
            ++tested_write_prefixes;
            const uint64_t generation = transition == 0 ? 5U : 6U;
            MemoryOtaJournalStore storage;
            const OtaJournalRecord prior = rescueRecord(
                generation, rescue_from[transition]);
            storage.put(OtaJournalStorageSlot::A, prior);
            storage.put(OtaJournalStorageSlot::B,
                rescueRecord(generation - 1U,
                    transition == 0
                        ? OtaJournalPhase::RunningPending
                        : OtaJournalPhase::HealthPassed));
            AtomicOtaJournalStore journal;
            OtaJournalRecord current = {};
            RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
            storage.write_limit = cut;
            storage.write_result = OtaJournalStorageStatus::IoFailure;
            const OtaJournalStatus advanced = journal.advance(
                storage, current, rescue_from[transition],
                rescue_to[transition]);
            if (cut == kOtaJournalEncodedBytes) {
                RL_CHECK_EQ(advanced, OtaJournalStatus::Ok);
                RL_CHECK_EQ(current.phase, rescue_to[transition]);
            } else {
                RL_CHECK_EQ(advanced, OtaJournalStatus::IoFailure);
                AtomicOtaJournalStore recovered;
                OtaJournalRecord recovered_record = {};
                RL_CHECK_EQ(recovered.load(storage, recovered_record),
                            OtaJournalStatus::Ok);
                RL_CHECK(recordsEncodeEqual(recovered_record, prior));
            }
        }
    }

    for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
        ++tested_write_prefixes;
        MemoryOtaJournalStore storage;
        const OtaJournalRecord prior = rescueRecord(
            6, OtaJournalPhase::RescueReturnPrepared);
        storage.put(OtaJournalStorageSlot::A, prior);
        storage.put(OtaJournalStorageSlot::B,
                    rescueRecord(5, OtaJournalPhase::HealthPassed));
        AtomicOtaJournalStore journal;
        OtaJournalRecord current = {};
        RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
        OtaRescueReturnRecoveryProof proof;
        sealSourceReturnRecoveryProof(current, proof);
        storage.write_limit = cut;
        storage.write_result = OtaJournalStorageStatus::IoFailure;
        const OtaJournalStatus parked =
            journal.parkRescueAfterSourceReturnRollback(
                storage, current, proof);
        if (cut == kOtaJournalEncodedBytes) {
            RL_CHECK_EQ(parked, OtaJournalStatus::Ok);
            RL_CHECK_EQ(current.phase,
                OtaJournalPhase::RescueReturnRecoveryMaintenance);
        } else {
            RL_CHECK_EQ(parked, OtaJournalStatus::IoFailure);
            AtomicOtaJournalStore recovered;
            OtaJournalRecord recovered_record = {};
            RL_CHECK_EQ(recovered.load(storage, recovered_record),
                        OtaJournalStatus::Ok);
            RL_CHECK(recordsEncodeEqual(recovered_record, prior));
        }
    }

    const OtaJournalPhase enter_from[] = {
        OtaJournalPhase::ImageVerified,
        OtaJournalPhase::BootSelected,
        OtaJournalPhase::RunningPending,
        OtaJournalPhase::HealthPassed,
    };
    const OtaJournalPhase enter_to[] = {
        OtaJournalPhase::BootSelected,
        OtaJournalPhase::RunningPending,
        OtaJournalPhase::HealthPassed,
        OtaJournalPhase::RescueMaintenance,
    };
    for (size_t transition = 0; transition < 4; ++transition) {
        for (size_t cut = 0; cut <= kOtaJournalEncodedBytes; ++cut) {
            ++tested_write_prefixes;
            const uint64_t generation = 20U + transition;
            MemoryOtaJournalStore storage;
            const OtaJournalRecord prior = enterRescueRecord(
                generation, enter_from[transition]);
            storage.put(OtaJournalStorageSlot::A, prior);
            storage.put(OtaJournalStorageSlot::B,
                enterRescueRecord(
                    generation - 1U,
                    transition == 0
                        ? OtaJournalPhase::ImageVerified
                        : enter_from[transition - 1U]));
            // The duplicate IMAGE_VERIFIED predecessor for transition zero
            // is intentionally not adjacent history. Use a torn peer there;
            // load must select and repair the authoritative current record.
            if (transition == 0) storage.images[1][73] ^= 1U;
            AtomicOtaJournalStore journal;
            OtaJournalRecord current = {};
            RL_CHECK_EQ(journal.load(storage, current), OtaJournalStatus::Ok);
            if (journal.recoveredFromCorruptPeer()) {
                RL_CHECK_EQ(journal.repairRedundancy(storage, current),
                            OtaJournalStatus::Ok);
            }
            storage.write_limit = cut;
            storage.write_result = OtaJournalStorageStatus::IoFailure;
            const OtaJournalStatus advanced = journal.advance(
                storage, current, enter_from[transition],
                enter_to[transition]);
            if (cut == kOtaJournalEncodedBytes) {
                RL_CHECK_EQ(advanced, OtaJournalStatus::Ok);
                RL_CHECK_EQ(current.phase, enter_to[transition]);
            } else {
                RL_CHECK_EQ(advanced, OtaJournalStatus::IoFailure);
                AtomicOtaJournalStore recovered;
                OtaJournalRecord recovered_record = {};
                RL_CHECK_EQ(recovered.load(storage, recovered_record),
                            OtaJournalStatus::Ok);
                RL_CHECK(recordsEncodeEqual(recovered_record, prior));
            }
        }
    }
    RL_CHECK_EQ(tested_write_prefixes, 8721U);
    return true;
}

#if defined(RANGELINK_OTA_C2A_STANDALONE)
bool testOtaReconciliationTable();
bool testOtaLegacySchemaHardwareFloorEvidence();
bool testOtaReconciliationExhaustiveSafety();

int main() {
    if (!testOtaJournalCodecAndValidation()) return 1;
    if (!testOtaJournalAtomicRecovery()) return 1;
    if (!testOtaJournalPowerCutRecovery()) return 1;
    if (!testOtaReconciliationTable()) return 1;
    if (!testOtaLegacySchemaHardwareFloorEvidence()) return 1;
    if (!testOtaReconciliationExhaustiveSafety()) return 1;
    return 0;
}
#endif
