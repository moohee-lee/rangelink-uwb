#include "rangelink_production/ota_journal.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/ota_reconciliation.h"
#include "rangelink_production/ota_transaction_contract.h"
#include "rangelink_production/private_working_frame.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kJournalMagic[4] = {'R', 'L', 'O', 'J'};
constexpr size_t kLegacyCrcOffset = kOtaJournalLegacyEncodedBytes - 4U;
constexpr size_t kCrcOffset = kOtaJournalEncodedBytes - 4U;
constexpr uint32_t kPartitionAlignment = UINT32_C(0x1000);
constexpr uint8_t kAllowedFlags = 0;

uint32_t journalImageCrc(const uint8_t *image, size_t length);

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate == 0;
}

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    if (left == nullptr || right == nullptr) return false;
    uint8_t difference = 0;
    for (size_t index = 0; index < length; ++index) {
        difference |= static_cast<uint8_t>(left[index] ^ right[index]);
    }
    return difference == 0;
}

class ScopedTransactionClear {
public:
    explicit ScopedTransactionClear(OtaJournalTransaction &transaction)
        : transaction_(transaction) {}
    ~ScopedTransactionClear() {
        CryptoProvider::secureZero(&transaction_, sizeof(transaction_));
    }
private:
    OtaJournalTransaction &transaction_;
};

bool validSlot(OtaImageSlot slot) {
    return static_cast<uint8_t>(slot) <= static_cast<uint8_t>(OtaImageSlot::Ota1);
}

bool validPartition(const OtaPartitionIdentity &partition, uint32_t image_size) {
    if (!validSlot(partition.slot) || partition.address == 0 || partition.size == 0 ||
        image_size == 0 || image_size > partition.size ||
        partition.address % kPartitionAlignment != 0 ||
        partition.size % kPartitionAlignment != 0) {
        return false;
    }
    return partition.address <= UINT32_MAX - partition.size;
}

bool partitionsOverlap(
    const OtaPartitionIdentity &left,
    const OtaPartitionIdentity &right
) {
    const uint64_t left_begin = left.address;
    const uint64_t left_end = left_begin + left.size;
    const uint64_t right_begin = right.address;
    const uint64_t right_end = right_begin + right.size;
    return left_begin < right_end && right_begin < left_end;
}

bool bindingIsZero(const OtaImageCapabilityBinding &binding) {
    return bytesAreZero(binding.product_id, sizeof(binding.product_id)) &&
        binding.role == OtaImageRole::LegacyOperational &&
        binding.reader_abi == 0 && binding.writer_schema == 0 &&
        binding.readable_schema_mask == 0 && binding.journal_abi == 0 &&
        binding.authority_abi == 0 && binding.feature_mask == 0 &&
        binding.verified_image_length == 0;
}

bool transactionIsZero(const OtaJournalTransaction &transaction) {
    const OtaPartitionIdentity zero_partition = {
        OtaImageSlot::Ota0, 0, 0,
    };
    return transaction.kind == OtaTransactionKind::Unknown &&
        transaction.flags == 0 &&
        bytesAreZero(transaction.transaction_digest,
                     sizeof(transaction.transaction_digest)) &&
        bytesAreZero(transaction.board_id, sizeof(transaction.board_id)) &&
        otaPartitionIdentityEqual(transaction.source_partition, zero_partition) &&
        otaPartitionIdentityEqual(transaction.target_partition, zero_partition) &&
        transaction.source_image_size == 0 && transaction.target_image_size == 0 &&
        transaction.source_software_version == 0 &&
        transaction.target_software_version == 0 &&
        transaction.source_secure_version == 0 &&
        transaction.source_minimum_secure_version == 0 &&
        transaction.target_secure_version == 0 &&
        bytesAreZero(transaction.source_image_digest,
                     sizeof(transaction.source_image_digest)) &&
        bytesAreZero(transaction.target_image_digest,
                     sizeof(transaction.target_image_digest)) &&
        bindingIsZero(transaction.source_capability) &&
        bindingIsZero(transaction.target_capability) &&
        transaction.persistent_state_generation == 0 &&
        transaction.persistent_state_installed_software_version == 0 &&
        bytesAreZero(transaction.persistent_state_digest,
                     sizeof(transaction.persistent_state_digest)) &&
        bytesAreZero(transaction.target_persistent_state_digest,
                     sizeof(transaction.target_persistent_state_digest)) &&
        transaction.predecessor_receipt.journal_generation == 0 &&
        transaction.predecessor_receipt.phase == OtaJournalPhase::None &&
        transaction.predecessor_receipt.transaction_kind ==
            OtaTransactionKind::Unknown &&
        bytesAreZero(
            transaction.predecessor_receipt.transaction_digest,
            sizeof(transaction.predecessor_receipt.transaction_digest));
}

bool validBinding(
    const OtaImageCapabilityBinding &binding,
    uint32_t image_size
) {
    return binding.verified_image_length == image_size &&
        !bytesAreZero(binding.product_id, sizeof(binding.product_id)) &&
        bytesEqual(binding.product_id, kRangeLinkOtaProductId,
                   sizeof(binding.product_id)) &&
        otaImageRoleContractValid(
            binding.role, binding.reader_abi, binding.writer_schema,
            binding.readable_schema_mask, binding.journal_abi,
            binding.authority_abi, binding.feature_mask);
}

bool receiptLinkZero(const OtaReceiptLink &link) {
    return link.journal_generation == 0 &&
        link.phase == OtaJournalPhase::None &&
        link.transaction_kind == OtaTransactionKind::Unknown &&
        bytesAreZero(link.transaction_digest,
                     sizeof(link.transaction_digest));
}

bool receiptLinkMatchesKind(const OtaJournalTransaction &transaction) {
    const OtaReceiptLink &link = transaction.predecessor_receipt;
    if (transaction.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance) {
        return link.journal_generation != 0 &&
            link.phase == OtaJournalPhase::RescueParked &&
            link.transaction_kind == OtaTransactionKind::RescueValidation &&
            !bytesAreZero(link.transaction_digest,
                          sizeof(link.transaction_digest));
    }
    if (transaction.kind == OtaTransactionKind::RescueToOperational) {
        return link.journal_generation != 0 &&
            ((link.phase == OtaJournalPhase::RescueMaintenance &&
              link.transaction_kind ==
                OtaTransactionKind::EnterParkedRescueForMaintenance) ||
             (link.phase == OtaJournalPhase::RescueRecoveryMaintenance &&
              link.transaction_kind ==
                OtaTransactionKind::RescueToOperational) ||
             (link.phase ==
                OtaJournalPhase::RescueReturnRecoveryMaintenance &&
              link.transaction_kind ==
                OtaTransactionKind::RescueValidation)) &&
            !bytesAreZero(link.transaction_digest,
                          sizeof(link.transaction_digest));
    }
    return receiptLinkZero(link);
}

bool rolesMatchKind(const OtaJournalTransaction &transaction) {
    const OtaImageRole source = transaction.source_capability.role;
    const OtaImageRole target = transaction.target_capability.role;
    switch (transaction.kind) {
        case OtaTransactionKind::OperationalUpdate:
            return source == OtaImageRole::V5Operational &&
                target == OtaImageRole::V5Operational;
        case OtaTransactionKind::CompatibilityUpdate:
            return source == OtaImageRole::CompatibilityOperational &&
                target == OtaImageRole::CompatibilityOperational;
        case OtaTransactionKind::RescueValidation:
        case OtaTransactionKind::EnterParkedRescueForMaintenance:
            return source == OtaImageRole::CompatibilityOperational &&
                target == OtaImageRole::V5RescueMigrator;
        case OtaTransactionKind::RescueToOperational:
            return source == OtaImageRole::V5RescueMigrator &&
                target == OtaImageRole::V5Operational;
        case OtaTransactionKind::Unknown:
            return false;
    }
    return false;
}

bool validTransactionV2(const OtaJournalTransaction &transaction) {
    if ((transaction.flags & static_cast<uint8_t>(~kAllowedFlags)) != 0 ||
        !validPartition(transaction.source_partition,
                        transaction.source_image_size) ||
        !validPartition(transaction.target_partition,
                        transaction.target_image_size) ||
        transaction.source_partition.slot == transaction.target_partition.slot ||
        partitionsOverlap(transaction.source_partition,
                          transaction.target_partition) ||
        transaction.source_software_version == 0 ||
        transaction.target_software_version <=
            transaction.source_software_version ||
        transaction.source_secure_version == 0 ||
        transaction.target_secure_version == 0 ||
        transaction.source_secure_version <
            transaction.source_minimum_secure_version ||
        transaction.target_secure_version <
            transaction.source_minimum_secure_version ||
        transaction.persistent_state_generation == 0 ||
        transaction.persistent_state_generation == UINT64_MAX ||
        transaction.persistent_state_installed_software_version == 0 ||
        !validBinding(transaction.source_capability,
                      transaction.source_image_size) ||
        !validBinding(transaction.target_capability,
                      transaction.target_image_size) ||
        !rolesMatchKind(transaction) ||
        !receiptLinkMatchesKind(transaction)) {
        return false;
    }
    const bool preserves_root =
        transaction.kind == OtaTransactionKind::RescueValidation ||
        transaction.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance ||
        transaction.kind == OtaTransactionKind::RescueToOperational;
    const bool roots_equal = bytesEqual(
        transaction.persistent_state_digest,
        transaction.target_persistent_state_digest,
        sizeof(transaction.persistent_state_digest));
    if (preserves_root != roots_equal ||
        (transaction.kind != OtaTransactionKind::RescueToOperational &&
         transaction.persistent_state_installed_software_version !=
            transaction.source_software_version) ||
        transaction.target_secure_version !=
            transaction.source_secure_version) {
        return false;
    }
    return !bytesAreZero(transaction.transaction_digest,
                         sizeof(transaction.transaction_digest)) &&
        !bytesAreZero(transaction.board_id, sizeof(transaction.board_id)) &&
        !bytesAreZero(transaction.source_image_digest,
                      sizeof(transaction.source_image_digest)) &&
        !bytesAreZero(transaction.target_image_digest,
                      sizeof(transaction.target_image_digest)) &&
        !bytesAreZero(transaction.persistent_state_digest,
                      sizeof(transaction.persistent_state_digest)) &&
        !bytesAreZero(transaction.target_persistent_state_digest,
                      sizeof(transaction.target_persistent_state_digest));
}

bool validTransactionV1(const OtaJournalTransaction &transaction) {
    if ((transaction.flags & static_cast<uint8_t>(~kAllowedFlags)) != 0 ||
        !validPartition(transaction.source_partition,
                        transaction.source_image_size) ||
        !validPartition(transaction.target_partition,
                        transaction.target_image_size) ||
        transaction.source_partition.slot == transaction.target_partition.slot ||
        partitionsOverlap(transaction.source_partition,
                          transaction.target_partition) ||
        transaction.source_software_version == 0 ||
        transaction.target_software_version <=
            transaction.source_software_version ||
        transaction.target_secure_version == 0 ||
        transaction.target_secure_version <
            transaction.source_minimum_secure_version ||
        transaction.persistent_state_generation == 0 ||
        transaction.persistent_state_generation == UINT64_MAX) {
        return false;
    }
    return !bytesAreZero(transaction.transaction_digest,
                         sizeof(transaction.transaction_digest)) &&
        !bytesAreZero(transaction.board_id, sizeof(transaction.board_id)) &&
        !bytesAreZero(transaction.source_image_digest,
                      sizeof(transaction.source_image_digest)) &&
        !bytesAreZero(transaction.target_image_digest,
                      sizeof(transaction.target_image_digest)) &&
        !bytesAreZero(transaction.persistent_state_digest,
                      sizeof(transaction.persistent_state_digest)) &&
        !bytesAreZero(transaction.target_persistent_state_digest,
                      sizeof(transaction.target_persistent_state_digest)) &&
        !bytesEqual(transaction.persistent_state_digest,
                    transaction.target_persistent_state_digest,
                    sizeof(transaction.persistent_state_digest));
}

bool phaseValidForKind(
    OtaJournalPhase phase,
    OtaTransactionKind kind,
    bool legacy
) {
    if (legacy) {
        return phase == OtaJournalPhase::None ||
            phase == OtaJournalPhase::ImageVerified ||
            phase == OtaJournalPhase::BootSelected ||
            phase == OtaJournalPhase::RunningPending ||
            phase == OtaJournalPhase::HealthPassed ||
            phase == OtaJournalPhase::Confirmed;
    }
    if (phase == OtaJournalPhase::None) return true;
    if (phase == OtaJournalPhase::ImageVerified ||
        phase == OtaJournalPhase::BootSelected) {
        return kind != OtaTransactionKind::Unknown;
    }
    if (phase == OtaJournalPhase::RunningPending ||
        phase == OtaJournalPhase::HealthPassed) {
        return kind == OtaTransactionKind::OperationalUpdate ||
            kind == OtaTransactionKind::CompatibilityUpdate ||
            kind == OtaTransactionKind::RescueValidation ||
            kind ==
                OtaTransactionKind::EnterParkedRescueForMaintenance ||
            kind == OtaTransactionKind::RescueToOperational;
    }
    if (phase == OtaJournalPhase::Confirmed) {
        return kind == OtaTransactionKind::OperationalUpdate ||
            kind == OtaTransactionKind::CompatibilityUpdate ||
            kind == OtaTransactionKind::RescueToOperational;
    }
    if (phase == OtaJournalPhase::RescueReturnPrepared ||
        phase == OtaJournalPhase::RescueParked) {
        return kind == OtaTransactionKind::RescueValidation;
    }
    if (phase == OtaJournalPhase::RescueMaintenance) {
        return kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance;
    }
    if (phase == OtaJournalPhase::RescueReturnRecoveryMaintenance) {
        return kind == OtaTransactionKind::RescueValidation;
    }
    if (phase == OtaJournalPhase::RescueRecoveryMaintenance ||
        phase == OtaJournalPhase::TargetWriteIntent) {
        return kind == OtaTransactionKind::RescueToOperational;
    }
    if (phase == OtaJournalPhase::RescueValidationTargetWriteIntent) {
        return kind == OtaTransactionKind::RescueValidation;
    }
    return false;
}

bool knownJournalPhase(OtaJournalPhase phase) {
    switch (phase) {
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
        case OtaJournalPhase::TargetWriteIntent:
        case OtaJournalPhase::RescueValidationTargetWriteIntent:
            return true;
    }
    return false;
}

bool validRecord(const OtaJournalRecord &record, bool persisted) {
    const bool legacy = record.schema_version ==
        kOtaJournalLegacySchemaVersion;
    if ((!legacy && record.schema_version != kOtaJournalSchemaVersion) ||
        !knownJournalPhase(record.phase) ||
        !phaseValidForKind(record.phase, record.transaction.kind, legacy)) {
        return false;
    }
    if (persisted && record.generation == 0) return false;
    if (!persisted && record.generation != 0) return false;
    if (!persisted) {
        return record.phase == OtaJournalPhase::None &&
            transactionIsZero(record.transaction);
    }
    uint64_t minimum_generation = 1;
    if (record.phase != OtaJournalPhase::None) {
        minimum_generation = 2;
        if (record.phase == OtaJournalPhase::BootSelected) minimum_generation = 3;
        if (record.phase == OtaJournalPhase::RunningPending) minimum_generation = 4;
        if (record.phase == OtaJournalPhase::HealthPassed) minimum_generation = 5;
        if (record.phase == OtaJournalPhase::Confirmed ||
            record.phase == OtaJournalPhase::RescueReturnPrepared ||
            record.phase == OtaJournalPhase::RescueMaintenance) {
            minimum_generation = 6;
        }
        if (record.phase == OtaJournalPhase::RescueParked) minimum_generation = 7;
        if (record.phase == OtaJournalPhase::RescueRecoveryMaintenance) {
            minimum_generation = 4;
        }
        if (record.phase == OtaJournalPhase::TargetWriteIntent) {
            minimum_generation = 2;
        }
        if (record.phase ==
                OtaJournalPhase::RescueValidationTargetWriteIntent) {
            minimum_generation = 2;
        }
        if (record.phase ==
                OtaJournalPhase::RescueReturnRecoveryMaintenance) {
            minimum_generation = 7;
        }
    }
    if (record.generation < minimum_generation) {
        // This writer always persists generation-1 NONE before the first
        // IMAGE_VERIFIED record.  Every adjacent phase therefore has this
        // minimum generation; accepting an earlier record would invent a
        // genesis that no schema-1 API can produce.
        return false;
    }
    if (record.phase == OtaJournalPhase::TargetWriteIntent &&
        (record.transaction.predecessor_receipt.journal_generation ==
             UINT64_MAX ||
         record.generation !=
             record.transaction.predecessor_receipt.journal_generation + 1U)) {
        return false;
    }
    return record.phase == OtaJournalPhase::None
        ? transactionIsZero(record.transaction)
        : legacy ? validTransactionV1(record.transaction)
                 : validTransactionV2(record.transaction);
}

OtaJournalStatus hashImage(
    const uint8_t *image,
    size_t length,
    uint8_t digest[32]
) {
    if (image == nullptr || digest == nullptr) return OtaJournalStatus::InvalidArgument;
    const ByteSpan span = {image, length};
    const CryptoStatus status = CryptoProvider::sha256(&span, 1, digest);
    if (status == CryptoStatus::ResourceLimit) return OtaJournalStatus::ResourceLimit;
    return status == CryptoStatus::Ok
        ? OtaJournalStatus::Ok
        : OtaJournalStatus::HashFailure;
}

bool recoverableCodecFailure(OtaJournalStatus status) {
    switch (status) {
        case OtaJournalStatus::CrcMismatch:
            return true;
        default:
            return false;
    }
}

OtaJournalStatus storageFailure(OtaJournalStorageStatus status) {
    return status == OtaJournalStorageStatus::ResourceLimit
        ? OtaJournalStatus::ResourceLimit
        : OtaJournalStatus::IoFailure;
}

size_t storageIndex(OtaJournalStorageSlot slot) {
    return static_cast<size_t>(slot);
}

OtaJournalStorageSlot otherSlot(OtaJournalStorageSlot slot) {
    return slot == OtaJournalStorageSlot::A
        ? OtaJournalStorageSlot::B
        : OtaJournalStorageSlot::A;
}

struct SlotInspection {
    OtaJournalStorageStatus storage_status;
    OtaJournalStatus codec_status;
    size_t length;
    bool valid;
    bool absent;
    bool recoverably_corrupt;
    OtaJournalRecord record;
    uint8_t digest[32];
};

struct OtaJournalLoadWorkingFrame final {
    SlotInspection inspections[2];
    OtaJournalRecord selected_record;
    uint8_t selected_digest[kV5DigestBytes];
};

struct OtaRescueValidationIntentWorkingFrame final {
    OtaJournalTransaction transaction;
    OtaTerminalReceipt compatibility_receipt;
    OtaJournalRecord candidate;
};

struct OtaRescueToOperationalIntentWorkingFrame final {
    OtaJournalTransaction transaction;
    OtaJournalRecord candidate;
};

static_assert(sizeof(OtaJournalLoadWorkingFrame) <= 2048,
              "OTA journal load frame exceeds reserved storage");
static_assert(sizeof(OtaRescueValidationIntentWorkingFrame) <= 2048,
              "OTA rescue-validation intent frame exceeds reserved storage");
static_assert(sizeof(OtaRescueToOperationalIntentWorkingFrame) <= 2048,
              "OTA rescue-to-operational frame exceeds reserved storage");

void initializeInspection(SlotInspection &inspection) {
    memset(&inspection, 0, sizeof(inspection));
    inspection.storage_status = OtaJournalStorageStatus::Ok;
    inspection.codec_status = OtaJournalStatus::InvalidField;
    initializeOtaJournalNone(inspection.record);
}

OtaJournalStatus inspectSlot(
    OtaJournalBlobStore &store,
    OtaJournalStorageSlot slot,
    uint8_t image[kOtaJournalEncodedBytes],
    SlotInspection &inspection
) {
    initializeInspection(inspection);
    memset(image, 0, kOtaJournalEncodedBytes);
    inspection.storage_status = store.readJournalSlot(
        slot, image, kOtaJournalEncodedBytes, inspection.length);
    if (inspection.storage_status == OtaJournalStorageStatus::NotFound) {
        inspection.absent = true;
        return OtaJournalStatus::Ok;
    }
    if (inspection.storage_status != OtaJournalStorageStatus::Ok) {
        return storageFailure(inspection.storage_status);
    }
    if (inspection.length > kOtaJournalEncodedBytes) {
        return OtaJournalStatus::ResourceLimit;
    }
    inspection.codec_status = decodeOtaJournal(
        image, inspection.length, inspection.record);
    if (inspection.codec_status != OtaJournalStatus::Ok) {
        // Only demonstrable tears/corruption may fall back to a valid peer.
        // A complete, CRC-valid record with unknown magic/schema/semantics is
        // authoritative-but-unknown and therefore blocks fallback.
        const bool self_declared_complete = inspection.length >= 8U &&
            readLe16(image + 6) == inspection.length &&
            inspection.length >= 4U &&
            readLe32(image + inspection.length - 4U) ==
                journalImageCrc(image, inspection.length);
        const bool supported_complete =
            inspection.length == kOtaJournalLegacyEncodedBytes ||
            inspection.length == kOtaJournalEncodedBytes;
        inspection.recoverably_corrupt = !self_declared_complete &&
            inspection.length > 0 &&
            (inspection.length < kOtaJournalEncodedBytes ||
             (supported_complete &&
              recoverableCodecFailure(inspection.codec_status)));
        return inspection.codec_status;
    }
    const OtaJournalStatus hashed = hashImage(
        image, inspection.length, inspection.digest);
    if (hashed != OtaJournalStatus::Ok) return hashed;
    inspection.valid = true;
    return OtaJournalStatus::Ok;
}

} // namespace

bool AtomicOtaJournalStore::rollbackProofMatches(
    const OtaJournalRecord &record,
    const OtaRollbackProof &proof
) const {
    if (!proof.valid_ || proof.journal_generation != record.generation ||
        proof.boot_session_nonce == 0 ||
        !bytesEqual(proof.transaction_digest,
                    record.transaction.transaction_digest,
                    sizeof(proof.transaction_digest)) ||
        record.phase == OtaJournalPhase::None ||
        record.phase == OtaJournalPhase::Confirmed ||
        !otaPartitionIdentityEqual(
            proof.running_partition, record.transaction.source_partition) ||
        !otaPartitionIdentityEqual(
            proof.boot_partition, record.transaction.source_partition) ||
        !otaPartitionIdentityEqual(
            proof.target_partition, record.transaction.target_partition) ||
        proof.running_image_size != record.transaction.source_image_size ||
        !bytesEqual(proof.running_image_digest,
                    record.transaction.source_image_digest,
                    sizeof(proof.running_image_digest)) ||
        proof.running_software_version !=
            record.transaction.source_software_version ||
        (record.schema_version == kOtaJournalLegacySchemaVersion
            ? (!proof.hardware_secure_floor_observed ||
               proof.hardware_secure_floor == 0 ||
               proof.running_secure_version != proof.hardware_secure_floor ||
               proof.running_secure_version <
                   record.transaction.source_minimum_secure_version)
            : proof.running_secure_version !=
                record.transaction.source_secure_version) ||
        (record.schema_version == kOtaJournalSchemaVersion &&
         (!proof.hardware_secure_floor_observed ||
          proof.hardware_secure_floor !=
            record.transaction.source_secure_version ||
          proof.hardware_secure_floor !=
            record.transaction.target_secure_version)) ||
        proof.protected_state != OtaObservedProtectedRootState::Loaded ||
        !proof.board_identity_provisioned ||
        !bytesEqual(proof.board_id, record.transaction.board_id,
                    sizeof(proof.board_id)) ||
        proof.persistent_state_generation !=
            record.transaction.persistent_state_generation ||
        !bytesEqual(proof.persistent_state_digest,
                    record.transaction.persistent_state_digest,
                    sizeof(proof.persistent_state_digest)) ||
        proof.persistent_installed_software_version !=
            record.transaction.persistent_state_installed_software_version ||
        proof.persistent_minimum_secure_version !=
            record.transaction.source_minimum_secure_version) {
        return false;
    }
    const bool terminal =
        proof.target_state == OtaObservedRollbackState::Invalid ||
        proof.target_state == OtaObservedRollbackState::Aborted;
    const bool pending_empty = !proof.ota_pending_confirmation &&
        proof.ota_pending_partition == OtaImageSlot::Ota0 &&
        proof.ota_pending_software_version == 0 &&
        proof.ota_pending_secure_version == 0 &&
        bytesAreZero(proof.ota_pending_image_digest,
                     sizeof(proof.ota_pending_image_digest));
    return terminal && pending_empty;
}

bool AtomicOtaJournalStore::sourceReturnRecoveryProofMatches(
    const OtaJournalRecord &record,
    const OtaRescueReturnRecoveryProof &proof
) const {
    const OtaJournalTransaction &transaction = record.transaction;
    if (!proof.valid_ || proof.journal_generation != record.generation ||
        proof.boot_session_nonce == 0 ||
        !bytesEqual(proof.transaction_digest,
                    transaction.transaction_digest,
                    sizeof(proof.transaction_digest)) ||
        record.schema_version != kOtaJournalSchemaVersion ||
        record.phase != OtaJournalPhase::RescueReturnPrepared ||
        transaction.kind != OtaTransactionKind::RescueValidation ||
        !otaPartitionIdentityEqual(
            proof.running_partition, transaction.target_partition) ||
        !otaPartitionIdentityEqual(
            proof.boot_partition, transaction.target_partition) ||
        !otaPartitionIdentityEqual(
            proof.failed_source_partition, transaction.source_partition) ||
        proof.running_image_size != transaction.target_image_size ||
        !bytesEqual(proof.running_image_digest,
                    transaction.target_image_digest,
                    sizeof(proof.running_image_digest)) ||
        proof.running_software_version !=
            transaction.target_software_version ||
        proof.running_secure_version != transaction.target_secure_version ||
        !proof.hardware_secure_floor_observed ||
        proof.hardware_secure_floor != transaction.source_secure_version ||
        proof.hardware_secure_floor != transaction.target_secure_version ||
        proof.protected_state != OtaObservedProtectedRootState::Loaded ||
        !proof.board_identity_provisioned ||
        !bytesEqual(proof.board_id, transaction.board_id,
                    sizeof(proof.board_id)) ||
        proof.persistent_state_generation !=
            transaction.persistent_state_generation ||
        !bytesEqual(proof.persistent_state_digest,
                    transaction.persistent_state_digest,
                    sizeof(proof.persistent_state_digest)) ||
        proof.persistent_installed_software_version !=
            transaction.persistent_state_installed_software_version ||
        proof.persistent_minimum_secure_version !=
            transaction.source_minimum_secure_version) {
        return false;
    }
    const bool source_terminal =
        proof.failed_source_state == OtaObservedRollbackState::Invalid ||
        proof.failed_source_state == OtaObservedRollbackState::Aborted;
    const bool pending_empty = !proof.ota_pending_confirmation &&
        proof.ota_pending_partition == OtaImageSlot::Ota0 &&
        proof.ota_pending_software_version == 0 &&
        proof.ota_pending_secure_version == 0 &&
        bytesAreZero(proof.ota_pending_image_digest,
                     sizeof(proof.ota_pending_image_digest));
    return source_terminal && pending_empty;
}

namespace {

bool confirmedResetProofMatches(
    const OtaJournalRecord &record,
    const OtaConfirmedResetProof &proof
) {
    const bool legacy = record.schema_version ==
        kOtaJournalLegacySchemaVersion;
    if (record.phase != OtaJournalPhase::Confirmed ||
        !otaPartitionIdentityEqual(
            proof.running_partition, record.transaction.target_partition) ||
        !otaPartitionIdentityEqual(
            proof.boot_partition, record.transaction.target_partition) ||
        !otaPartitionIdentityEqual(
            proof.target_partition, record.transaction.target_partition) ||
        proof.running_image_size != record.transaction.target_image_size ||
        !bytesEqual(proof.running_image_digest,
                    record.transaction.target_image_digest,
                    sizeof(proof.running_image_digest)) ||
        proof.running_software_version !=
            record.transaction.target_software_version ||
        proof.running_secure_version !=
            record.transaction.target_secure_version ||
        !proof.hardware_secure_floor_observed ||
        proof.hardware_secure_floor !=
            record.transaction.target_secure_version ||
        proof.hardware_secure_floor == 0 ||
        proof.running_secure_version != proof.hardware_secure_floor ||
        (legacy
            ? proof.hardware_secure_floor <
                record.transaction.source_minimum_secure_version
            : proof.hardware_secure_floor !=
                record.transaction.source_secure_version) ||
        proof.persistent_installed_software_version !=
            record.transaction.target_software_version ||
        proof.persistent_minimum_secure_version !=
            record.transaction.target_secure_version ||
        proof.protected_state != OtaObservedProtectedRootState::Loaded ||
        !proof.board_identity_provisioned ||
        !bytesEqual(proof.board_id, record.transaction.board_id,
                    sizeof(proof.board_id)) ||
        proof.persistent_state_generation !=
            record.transaction.persistent_state_generation + 1U ||
        !bytesEqual(proof.persistent_state_digest,
                    record.transaction.target_persistent_state_digest,
                    sizeof(proof.persistent_state_digest))) {
        return false;
    }
    return proof.target_state == OtaObservedConfirmedState::Valid;
}

bool bindingEqual(
    const OtaImageCapabilityBinding &left,
    const OtaImageCapabilityBinding &right
) {
    return bytesEqual(left.product_id, right.product_id,
                      sizeof(left.product_id)) &&
        left.role == right.role && left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.verified_image_length == right.verified_image_length;
}

bool terminalImageMatches(
    const OtaTerminalImageIdentity &image,
    const OtaPartitionIdentity &partition,
    uint32_t image_size,
    const uint8_t image_digest[32],
    uint64_t software_version,
    uint32_t secure_version,
    const OtaImageCapabilityBinding &capability,
    bool legacy,
    bool source,
    OtaTerminalImageState expected_state
) {
    if (image.state != expected_state ||
        !otaPartitionIdentityEqual(image.partition, partition) ||
        image.image_size != image_size ||
        !bytesEqual(image.image_digest, image_digest,
                    sizeof(image.image_digest)) ||
        image.software_version != software_version ||
        ((legacy && source)
            ? image.secure_version < secure_version
            : image.secure_version != secure_version) ||
        image.capability.verified_image_length != image_size ||
        !validBinding(image.capability, image_size)) {
        return false;
    }
    if (legacy) {
        return image.capability.role ==
                OtaImageRole::CompatibilityOperational ||
            image.capability.role == OtaImageRole::V5Operational;
    }
    return bindingEqual(image.capability, capability);
}

bool terminalReceiptMatches(
    const OtaJournalRecord &record,
    const OtaTerminalReceipt &receipt
) {
    const OtaJournalTransaction &transaction = record.transaction;
    const bool legacy = record.schema_version ==
        kOtaJournalLegacySchemaVersion;
    if (record.phase != receipt.phase ||
        (record.phase != OtaJournalPhase::Confirmed &&
         record.phase != OtaJournalPhase::RescueParked &&
         record.phase != OtaJournalPhase::RescueMaintenance &&
         record.phase != OtaJournalPhase::RescueRecoveryMaintenance &&
         record.phase !=
            OtaJournalPhase::RescueReturnRecoveryMaintenance) ||
        receipt.journal_generation != record.generation ||
        receipt.transaction_kind != transaction.kind ||
        !bytesEqual(receipt.transaction_digest,
                    transaction.transaction_digest,
                    sizeof(receipt.transaction_digest)) ||
        !bytesEqual(receipt.board_id, transaction.board_id,
                    sizeof(receipt.board_id)) ||
        receipt.protected_state != OtaObservedProtectedRootState::Loaded ||
        !receipt.board_identity_provisioned ||
        !receipt.hardware_secure_floor_observed ||
        (legacy
            ? receipt.hardware_secure_floor !=
                transaction.target_secure_version
            : (receipt.hardware_secure_floor !=
                    transaction.source_secure_version ||
               receipt.hardware_secure_floor !=
                    transaction.target_secure_version)) ||
        receipt.ota_pending_confirmation ||
        receipt.ota_pending_partition != OtaImageSlot::Ota0 ||
        receipt.ota_pending_software_version != 0 ||
        receipt.ota_pending_secure_version != 0 ||
        !bytesAreZero(receipt.ota_pending_image_digest,
                      sizeof(receipt.ota_pending_image_digest)) ||
        !terminalImageMatches(
            receipt.source, transaction.source_partition,
            transaction.source_image_size, transaction.source_image_digest,
            transaction.source_software_version,
            legacy ? transaction.source_minimum_secure_version
                   : transaction.source_secure_version,
            transaction.source_capability, legacy, true,
            record.phase ==
                    OtaJournalPhase::RescueReturnRecoveryMaintenance
                ? receipt.source.state
                : OtaTerminalImageState::Valid) ||
        !terminalImageMatches(
            receipt.target, transaction.target_partition,
            transaction.target_image_size, transaction.target_image_digest,
            transaction.target_software_version,
            transaction.target_secure_version,
            transaction.target_capability, legacy, false,
            record.phase == OtaJournalPhase::RescueRecoveryMaintenance
                ? receipt.target.state
                : OtaTerminalImageState::Valid)) {
        return false;
    }
    if (record.phase == OtaJournalPhase::RescueRecoveryMaintenance &&
        receipt.target.state != OtaTerminalImageState::Invalid &&
        receipt.target.state != OtaTerminalImageState::Aborted) {
        return false;
    }
    if (record.phase == OtaJournalPhase::RescueReturnRecoveryMaintenance &&
        receipt.source.state != OtaTerminalImageState::Invalid &&
        receipt.source.state != OtaTerminalImageState::Aborted) {
        return false;
    }
    if (record.phase == OtaJournalPhase::Confirmed) {
        if (!otaPartitionIdentityEqual(
                receipt.running_partition, transaction.target_partition) ||
            !otaPartitionIdentityEqual(
                receipt.boot_partition, transaction.target_partition)) {
            return false;
        }
        if (transaction.kind == OtaTransactionKind::RescueToOperational) {
            return receipt.persistent_state_generation ==
                    transaction.persistent_state_generation &&
                bytesEqual(receipt.persistent_state_digest,
                           transaction.persistent_state_digest,
                           sizeof(receipt.persistent_state_digest)) &&
                receipt.persistent_installed_software_version ==
                    transaction.persistent_state_installed_software_version &&
                receipt.persistent_minimum_secure_version ==
                    transaction.source_minimum_secure_version &&
                bytesEqual(transaction.target_persistent_state_digest,
                           transaction.persistent_state_digest,
                           sizeof(transaction.persistent_state_digest)) &&
                receipt.source.capability.role ==
                    OtaImageRole::V5RescueMigrator &&
                receipt.target.capability.role == OtaImageRole::V5Operational;
        }
        if (
            receipt.persistent_state_generation !=
                transaction.persistent_state_generation + 1U ||
            !bytesEqual(receipt.persistent_state_digest,
                        transaction.target_persistent_state_digest,
                        sizeof(receipt.persistent_state_digest)) ||
            receipt.persistent_installed_software_version !=
                transaction.target_software_version ||
            receipt.persistent_minimum_secure_version !=
                transaction.target_secure_version) {
            return false;
        }
        return legacy || transaction.kind ==
                OtaTransactionKind::OperationalUpdate ||
            transaction.kind == OtaTransactionKind::CompatibilityUpdate;
    }
    const bool preserved_root =
        otaPartitionIdentityEqual(
            receipt.running_partition,
            record.phase == OtaJournalPhase::RescueParked ||
                    record.phase ==
                        OtaJournalPhase::RescueRecoveryMaintenance
                ? transaction.source_partition
                : transaction.target_partition) &&
        otaPartitionIdentityEqual(
            receipt.boot_partition,
            record.phase == OtaJournalPhase::RescueParked ||
                    record.phase ==
                        OtaJournalPhase::RescueRecoveryMaintenance
                ? transaction.source_partition
                : transaction.target_partition) &&
        receipt.persistent_state_generation ==
            transaction.persistent_state_generation &&
        bytesEqual(receipt.persistent_state_digest,
                   transaction.persistent_state_digest,
                   sizeof(receipt.persistent_state_digest)) &&
        receipt.persistent_installed_software_version ==
            transaction.persistent_state_installed_software_version &&
        receipt.persistent_minimum_secure_version ==
            transaction.source_minimum_secure_version;
    return preserved_root &&
        ((record.phase == OtaJournalPhase::RescueParked &&
          transaction.kind == OtaTransactionKind::RescueValidation) ||
         (record.phase == OtaJournalPhase::RescueMaintenance &&
          transaction.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance) ||
         (record.phase == OtaJournalPhase::RescueRecoveryMaintenance &&
          transaction.kind == OtaTransactionKind::RescueToOperational) ||
         (record.phase ==
                OtaJournalPhase::RescueReturnRecoveryMaintenance &&
          transaction.kind == OtaTransactionKind::RescueValidation));
}

bool transactionsEqual(
    const OtaJournalTransaction &left,
    const OtaJournalTransaction &right
) {
    const auto binding_equal = [](const OtaImageCapabilityBinding &a,
                                  const OtaImageCapabilityBinding &b) {
        return bytesEqual(a.product_id, b.product_id,
                          sizeof(a.product_id)) &&
            a.role == b.role && a.reader_abi == b.reader_abi &&
            a.writer_schema == b.writer_schema &&
            a.readable_schema_mask == b.readable_schema_mask &&
            a.journal_abi == b.journal_abi &&
            a.authority_abi == b.authority_abi &&
            a.feature_mask == b.feature_mask &&
            a.verified_image_length == b.verified_image_length;
    };
    return left.kind == right.kind && left.flags == right.flags &&
        bytesEqual(left.transaction_digest, right.transaction_digest,
                   sizeof(left.transaction_digest)) &&
        bytesEqual(left.board_id, right.board_id, sizeof(left.board_id)) &&
        otaPartitionIdentityEqual(left.source_partition,
                                  right.source_partition) &&
        otaPartitionIdentityEqual(left.target_partition,
                                  right.target_partition) &&
        left.source_image_size == right.source_image_size &&
        left.target_image_size == right.target_image_size &&
        left.source_software_version == right.source_software_version &&
        left.target_software_version == right.target_software_version &&
        left.source_secure_version == right.source_secure_version &&
        left.source_minimum_secure_version ==
            right.source_minimum_secure_version &&
        left.target_secure_version == right.target_secure_version &&
        bytesEqual(left.source_image_digest, right.source_image_digest,
                   sizeof(left.source_image_digest)) &&
        bytesEqual(left.target_image_digest, right.target_image_digest,
                   sizeof(left.target_image_digest)) &&
        binding_equal(left.source_capability, right.source_capability) &&
        binding_equal(left.target_capability, right.target_capability) &&
        left.persistent_state_generation == right.persistent_state_generation &&
        left.persistent_state_installed_software_version ==
            right.persistent_state_installed_software_version &&
        bytesEqual(left.persistent_state_digest,
                   right.persistent_state_digest,
                   sizeof(left.persistent_state_digest)) &&
        bytesEqual(left.target_persistent_state_digest,
                   right.target_persistent_state_digest,
                   sizeof(left.target_persistent_state_digest)) &&
        left.predecessor_receipt.journal_generation ==
            right.predecessor_receipt.journal_generation &&
        left.predecessor_receipt.phase ==
            right.predecessor_receipt.phase &&
        left.predecessor_receipt.transaction_kind ==
            right.predecessor_receipt.transaction_kind &&
        bytesEqual(left.predecessor_receipt.transaction_digest,
                   right.predecessor_receipt.transaction_digest,
                   sizeof(left.predecessor_receipt.transaction_digest));
}

bool transitionAllowed(
    const OtaJournalRecord &record,
    OtaJournalPhase next
) {
    if (record.schema_version == kOtaJournalLegacySchemaVersion) {
        return false;
    }
    if (record.phase == OtaJournalPhase::TargetWriteIntent) {
        return record.transaction.kind ==
                OtaTransactionKind::RescueToOperational &&
            next == OtaJournalPhase::ImageVerified;
    }
    if (record.phase ==
            OtaJournalPhase::RescueValidationTargetWriteIntent) {
        return record.transaction.kind == OtaTransactionKind::RescueValidation &&
            next == OtaJournalPhase::ImageVerified;
    }
    if (record.phase == OtaJournalPhase::ImageVerified) {
        return next == OtaJournalPhase::BootSelected;
    }
    if (record.phase == OtaJournalPhase::BootSelected) {
        return next == OtaJournalPhase::RunningPending;
    }
    if (record.phase == OtaJournalPhase::RunningPending) {
        return next == OtaJournalPhase::HealthPassed;
    }
    if (record.phase == OtaJournalPhase::HealthPassed) {
        if (record.transaction.kind ==
                OtaTransactionKind::RescueValidation) {
            return next == OtaJournalPhase::RescueReturnPrepared;
        }
        if (record.transaction.kind ==
                OtaTransactionKind::EnterParkedRescueForMaintenance) {
            return next == OtaJournalPhase::RescueMaintenance;
        }
        return next == OtaJournalPhase::Confirmed;
    }
    return record.phase == OtaJournalPhase::RescueReturnPrepared &&
        record.transaction.kind == OtaTransactionKind::RescueValidation &&
        next == OtaJournalPhase::RescueParked;
}

bool transactionSourceMatchesReceiptImage(
    const OtaJournalTransaction &transaction,
    const OtaTerminalImageIdentity &image
) {
    return otaPartitionIdentityEqual(transaction.source_partition,
                                     image.partition) &&
        transaction.source_image_size == image.image_size &&
        bytesEqual(transaction.source_image_digest, image.image_digest,
                   sizeof(transaction.source_image_digest)) &&
        transaction.source_software_version == image.software_version &&
        transaction.source_secure_version == image.secure_version &&
        bindingEqual(transaction.source_capability, image.capability);
}

bool transactionTargetMatchesReceiptImage(
    const OtaJournalTransaction &transaction,
    const OtaTerminalImageIdentity &image
) {
    return otaPartitionIdentityEqual(transaction.target_partition,
                                     image.partition) &&
        transaction.target_image_size == image.image_size &&
        bytesEqual(transaction.target_image_digest, image.image_digest,
                   sizeof(transaction.target_image_digest)) &&
        transaction.target_software_version == image.software_version &&
        transaction.target_secure_version == image.secure_version &&
        bindingEqual(transaction.target_capability, image.capability);
}

bool transactionRootMatchesReceipt(
    const OtaJournalTransaction &transaction,
    const OtaTerminalReceipt &receipt
) {
    return bytesEqual(transaction.board_id, receipt.board_id,
                      sizeof(transaction.board_id)) &&
        transaction.persistent_state_generation ==
            receipt.persistent_state_generation &&
        transaction.persistent_state_installed_software_version ==
            receipt.persistent_installed_software_version &&
        transaction.source_minimum_secure_version ==
            receipt.persistent_minimum_secure_version &&
        bytesEqual(transaction.persistent_state_digest,
                   receipt.persistent_state_digest,
                   sizeof(transaction.persistent_state_digest));
}

bool parkedContinuationValid(
    const OtaJournalRecord &older,
    const OtaJournalRecord &newer
) {
    const OtaJournalTransaction &new_tx = newer.transaction;
    const OtaJournalTransaction &old_tx = older.transaction;
    return older.phase == OtaJournalPhase::RescueParked &&
        old_tx.kind == OtaTransactionKind::RescueValidation &&
        newer.phase == OtaJournalPhase::ImageVerified &&
        new_tx.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance &&
        new_tx.predecessor_receipt.journal_generation == older.generation &&
        new_tx.predecessor_receipt.phase == older.phase &&
        new_tx.predecessor_receipt.transaction_kind == old_tx.kind &&
        bytesEqual(new_tx.predecessor_receipt.transaction_digest,
                   old_tx.transaction_digest,
                   sizeof(old_tx.transaction_digest)) &&
        bytesEqual(new_tx.board_id, old_tx.board_id,
                   sizeof(old_tx.board_id)) &&
        otaPartitionIdentityEqual(new_tx.source_partition,
                                  old_tx.source_partition) &&
        otaPartitionIdentityEqual(new_tx.target_partition,
                                  old_tx.target_partition) &&
        new_tx.source_image_size == old_tx.source_image_size &&
        new_tx.target_image_size == old_tx.target_image_size &&
        new_tx.source_software_version == old_tx.source_software_version &&
        new_tx.target_software_version == old_tx.target_software_version &&
        new_tx.source_secure_version == old_tx.source_secure_version &&
        new_tx.target_secure_version == old_tx.target_secure_version &&
        bytesEqual(new_tx.source_image_digest, old_tx.source_image_digest,
                   sizeof(old_tx.source_image_digest)) &&
        bytesEqual(new_tx.target_image_digest, old_tx.target_image_digest,
                   sizeof(old_tx.target_image_digest)) &&
        bindingEqual(new_tx.source_capability, old_tx.source_capability) &&
        bindingEqual(new_tx.target_capability, old_tx.target_capability) &&
        new_tx.persistent_state_generation ==
            old_tx.persistent_state_generation &&
        new_tx.persistent_state_installed_software_version ==
            old_tx.persistent_state_installed_software_version &&
        new_tx.source_minimum_secure_version ==
            old_tx.source_minimum_secure_version &&
        bytesEqual(new_tx.persistent_state_digest,
                   old_tx.persistent_state_digest,
                   sizeof(old_tx.persistent_state_digest)) &&
        bytesEqual(new_tx.target_persistent_state_digest,
                   old_tx.target_persistent_state_digest,
                   sizeof(old_tx.target_persistent_state_digest));
}

bool maintenanceContinuationValid(
    const OtaJournalRecord &older,
    const OtaJournalRecord &newer
) {
    const OtaJournalTransaction &old_tx = older.transaction;
    const OtaJournalTransaction &new_tx = newer.transaction;
    const bool first_attempt =
        (older.phase == OtaJournalPhase::RescueMaintenance &&
         old_tx.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance) ||
        (older.phase ==
            OtaJournalPhase::RescueReturnRecoveryMaintenance &&
         old_tx.kind == OtaTransactionKind::RescueValidation);
    const bool retry =
        older.phase == OtaJournalPhase::RescueRecoveryMaintenance &&
        old_tx.kind == OtaTransactionKind::RescueToOperational;
    const OtaPartitionIdentity &expected_source_partition = first_attempt
        ? old_tx.target_partition : old_tx.source_partition;
    const uint32_t expected_source_size = first_attempt
        ? old_tx.target_image_size : old_tx.source_image_size;
    const uint64_t expected_source_version = first_attempt
        ? old_tx.target_software_version : old_tx.source_software_version;
    const uint32_t expected_source_secure = first_attempt
        ? old_tx.target_secure_version : old_tx.source_secure_version;
    const uint8_t *expected_source_digest = first_attempt
        ? old_tx.target_image_digest : old_tx.source_image_digest;
    const OtaImageCapabilityBinding &expected_source_capability = first_attempt
        ? old_tx.target_capability : old_tx.source_capability;
    const OtaPartitionIdentity &expected_target_partition = first_attempt
        ? old_tx.source_partition : old_tx.target_partition;
    return (first_attempt || retry) &&
        (newer.phase == OtaJournalPhase::ImageVerified ||
         newer.phase == OtaJournalPhase::TargetWriteIntent) &&
        new_tx.kind == OtaTransactionKind::RescueToOperational &&
        new_tx.predecessor_receipt.journal_generation == older.generation &&
        new_tx.predecessor_receipt.phase == older.phase &&
        new_tx.predecessor_receipt.transaction_kind == old_tx.kind &&
        bytesEqual(new_tx.predecessor_receipt.transaction_digest,
                   old_tx.transaction_digest,
                   sizeof(old_tx.transaction_digest)) &&
        bytesEqual(new_tx.board_id, old_tx.board_id,
                   sizeof(old_tx.board_id)) &&
        otaPartitionIdentityEqual(new_tx.source_partition,
                                  expected_source_partition) &&
        otaPartitionIdentityEqual(new_tx.target_partition,
                                  expected_target_partition) &&
        new_tx.source_image_size == expected_source_size &&
        new_tx.source_software_version == expected_source_version &&
        new_tx.source_secure_version == expected_source_secure &&
        bytesEqual(new_tx.source_image_digest, expected_source_digest,
                   sizeof(new_tx.source_image_digest)) &&
        bindingEqual(new_tx.source_capability,
                     expected_source_capability) &&
        new_tx.source_capability.role == OtaImageRole::V5RescueMigrator &&
        new_tx.target_capability.role == OtaImageRole::V5Operational &&
        new_tx.persistent_state_generation ==
            old_tx.persistent_state_generation &&
        new_tx.persistent_state_installed_software_version ==
            old_tx.persistent_state_installed_software_version &&
        new_tx.source_minimum_secure_version ==
            old_tx.source_minimum_secure_version &&
        new_tx.target_secure_version == expected_source_secure &&
        bytesEqual(new_tx.persistent_state_digest,
                   old_tx.persistent_state_digest,
                   sizeof(old_tx.persistent_state_digest));
}

bool operationalRollbackParkingValid(
    const OtaJournalRecord &older,
    const OtaJournalRecord &newer
) {
    return older.schema_version == kOtaJournalSchemaVersion &&
        older.transaction.kind == OtaTransactionKind::RescueToOperational &&
        (older.phase == OtaJournalPhase::BootSelected ||
         older.phase == OtaJournalPhase::RunningPending ||
         older.phase == OtaJournalPhase::HealthPassed) &&
        newer.schema_version == kOtaJournalSchemaVersion &&
        newer.phase == OtaJournalPhase::RescueRecoveryMaintenance &&
        transactionsEqual(older.transaction, newer.transaction);
}

bool sourceReturnRollbackParkingValid(
    const OtaJournalRecord &older,
    const OtaJournalRecord &newer
) {
    return older.schema_version == kOtaJournalSchemaVersion &&
        older.phase == OtaJournalPhase::RescueReturnPrepared &&
        older.transaction.kind == OtaTransactionKind::RescueValidation &&
        newer.schema_version == kOtaJournalSchemaVersion &&
        newer.phase == OtaJournalPhase::RescueReturnRecoveryMaintenance &&
        transactionsEqual(older.transaction, newer.transaction);
}

bool adjacentHistoryValid(
    const OtaJournalRecord &older,
    const OtaJournalRecord &newer
) {
    if (older.generation == UINT64_MAX ||
        newer.generation != older.generation + 1U) {
        return false;
    }
    if (older.phase == OtaJournalPhase::None) {
        return (newer.phase == OtaJournalPhase::ImageVerified ||
                newer.phase ==
                    OtaJournalPhase::RescueValidationTargetWriteIntent) &&
            newer.schema_version == kOtaJournalSchemaVersion;
    }
    if (newer.phase == OtaJournalPhase::None) {
        // The only backward edge is an explicit, value-authorized rollback or
        // confirmed-target re-arm.  Both erase transaction material.
        return transactionIsZero(newer.transaction);
    }
    if (maintenanceContinuationValid(older, newer)) return true;
    if (parkedContinuationValid(older, newer)) return true;
    if (operationalRollbackParkingValid(older, newer)) return true;
    if (sourceReturnRollbackParkingValid(older, newer)) return true;
    if (older.schema_version == kOtaJournalLegacySchemaVersion &&
        newer.schema_version == kOtaJournalLegacySchemaVersion) {
        return older.phase != OtaJournalPhase::Confirmed &&
            static_cast<uint8_t>(newer.phase) ==
                static_cast<uint8_t>(older.phase) + 1U &&
            static_cast<uint8_t>(newer.phase) <=
                static_cast<uint8_t>(OtaJournalPhase::Confirmed) &&
            transactionsEqual(older.transaction, newer.transaction);
    }
    return older.schema_version == newer.schema_version &&
        transitionAllowed(older, newer.phase) &&
        transactionsEqual(older.transaction, newer.transaction);
}

} // namespace

OtaRollbackProof::OtaRollbackProof() : valid_(false) { clear(); }

OtaRollbackProof::~OtaRollbackProof() { clear(); }

bool OtaRollbackProof::valid() const { return valid_; }

void OtaRollbackProof::clear() {
    CryptoProvider::secureZero(
        reinterpret_cast<uint8_t *>(this) + sizeof(valid_),
        sizeof(*this) - sizeof(valid_));
    valid_ = false;
}

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
OtaRollbackProof &OtaRollbackProof::sealForTesting(
    OtaRollbackProof &proof,
    const OtaJournalRecord &record,
    uint64_t nonzero_boot_session_nonce
) {
    proof.clear();
    if (nonzero_boot_session_nonce == 0) return proof;
    const OtaJournalTransaction &transaction = record.transaction;
    proof.journal_generation = record.generation;
    memcpy(proof.transaction_digest, transaction.transaction_digest,
           sizeof(proof.transaction_digest));
    proof.boot_session_nonce = nonzero_boot_session_nonce;
    proof.running_partition = transaction.source_partition;
    proof.boot_partition = transaction.source_partition;
    proof.running_image_size = transaction.source_image_size;
    memcpy(proof.running_image_digest, transaction.source_image_digest,
           sizeof(proof.running_image_digest));
    proof.running_software_version = transaction.source_software_version;
    proof.running_secure_version = record.schema_version ==
            kOtaJournalLegacySchemaVersion
        ? transaction.source_minimum_secure_version
        : transaction.source_secure_version;
    proof.hardware_secure_floor_observed = true;
    proof.hardware_secure_floor = proof.running_secure_version;
    proof.target_partition = transaction.target_partition;
    proof.target_state = OtaObservedRollbackState::Aborted;
    proof.protected_state = OtaObservedProtectedRootState::Loaded;
    proof.board_identity_provisioned = true;
    memcpy(proof.board_id, transaction.board_id, sizeof(proof.board_id));
    proof.persistent_state_generation =
        transaction.persistent_state_generation;
    memcpy(proof.persistent_state_digest,
           transaction.persistent_state_digest,
           sizeof(proof.persistent_state_digest));
    proof.persistent_installed_software_version =
        transaction.persistent_state_installed_software_version;
    proof.persistent_minimum_secure_version =
        transaction.source_minimum_secure_version;
    proof.ota_pending_partition = OtaImageSlot::Ota0;
    proof.valid_ = true;
    return proof;
}
#endif

OtaRescueReturnRecoveryProof::OtaRescueReturnRecoveryProof()
    : valid_(false) {
    clear();
}

OtaRescueReturnRecoveryProof::~OtaRescueReturnRecoveryProof() { clear(); }

bool OtaRescueReturnRecoveryProof::valid() const { return valid_; }

void OtaRescueReturnRecoveryProof::clear() {
    CryptoProvider::secureZero(
        reinterpret_cast<uint8_t *>(this) + sizeof(valid_),
        sizeof(*this) - sizeof(valid_));
    valid_ = false;
}

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
OtaRescueReturnRecoveryProof &
OtaRescueReturnRecoveryProof::sealForTesting(
    OtaRescueReturnRecoveryProof &proof,
    const OtaJournalRecord &record,
    uint64_t nonzero_boot_session_nonce
) {
    proof.clear();
    if (nonzero_boot_session_nonce == 0) return proof;
    const OtaJournalTransaction &transaction = record.transaction;
    proof.journal_generation = record.generation;
    memcpy(proof.transaction_digest, transaction.transaction_digest,
           sizeof(proof.transaction_digest));
    proof.boot_session_nonce = nonzero_boot_session_nonce;
    proof.running_partition = transaction.target_partition;
    proof.boot_partition = transaction.target_partition;
    proof.running_image_size = transaction.target_image_size;
    memcpy(proof.running_image_digest, transaction.target_image_digest,
           sizeof(proof.running_image_digest));
    proof.running_software_version = transaction.target_software_version;
    proof.running_secure_version = transaction.target_secure_version;
    proof.failed_source_partition = transaction.source_partition;
    proof.failed_source_state = OtaObservedRollbackState::Aborted;
    proof.hardware_secure_floor_observed = true;
    proof.hardware_secure_floor = transaction.source_secure_version;
    proof.protected_state = OtaObservedProtectedRootState::Loaded;
    proof.board_identity_provisioned = true;
    memcpy(proof.board_id, transaction.board_id, sizeof(proof.board_id));
    proof.persistent_state_generation =
        transaction.persistent_state_generation;
    memcpy(proof.persistent_state_digest,
           transaction.persistent_state_digest,
           sizeof(proof.persistent_state_digest));
    proof.persistent_installed_software_version =
        transaction.persistent_state_installed_software_version;
    proof.persistent_minimum_secure_version =
        transaction.source_minimum_secure_version;
    proof.ota_pending_partition = OtaImageSlot::Ota0;
    proof.valid_ = true;
    return proof;
}
#endif

void initializeOtaJournalNone(OtaJournalRecord &record) {
    memset(&record, 0, sizeof(record));
    record.schema_version = kOtaJournalSchemaVersion;
    record.phase = OtaJournalPhase::None;
    record.transaction.source_partition.slot = OtaImageSlot::Ota0;
    record.transaction.target_partition.slot = OtaImageSlot::Ota0;
}

OtaJournalStatus validateOtaJournalRecord(const OtaJournalRecord &record) {
    return validRecord(record, record.generation != 0)
        ? OtaJournalStatus::Ok
        : OtaJournalStatus::InvalidField;
}

bool otaPartitionIdentityEqual(
    const OtaPartitionIdentity &left,
    const OtaPartitionIdentity &right
) {
    return left.slot == right.slot && left.address == right.address &&
        left.size == right.size;
}

namespace {

bool terminalImageValueEqual(
    const OtaTerminalImageIdentity &left,
    const OtaTerminalImageIdentity &right
) {
    return bindingEqual(left.capability, right.capability) &&
        otaPartitionIdentityEqual(left.partition, right.partition) &&
        left.image_size == right.image_size &&
        bytesEqual(left.image_digest, right.image_digest,
                   sizeof(left.image_digest)) &&
        left.software_version == right.software_version &&
        left.secure_version == right.secure_version &&
        left.state == right.state;
}

bool terminalReceiptValueEqual(
    const OtaTerminalReceipt &left,
    const OtaTerminalReceipt &right
) {
    return left.journal_generation == right.journal_generation &&
        left.phase == right.phase &&
        left.transaction_kind == right.transaction_kind &&
        bytesEqual(left.transaction_digest, right.transaction_digest,
                   sizeof(left.transaction_digest)) &&
        bytesEqual(left.board_id, right.board_id, sizeof(left.board_id)) &&
        otaPartitionIdentityEqual(left.running_partition,
                                  right.running_partition) &&
        otaPartitionIdentityEqual(left.boot_partition,
                                  right.boot_partition) &&
        left.hardware_secure_floor_observed ==
            right.hardware_secure_floor_observed &&
        left.hardware_secure_floor == right.hardware_secure_floor &&
        terminalImageValueEqual(left.source, right.source) &&
        terminalImageValueEqual(left.target, right.target) &&
        left.protected_state == right.protected_state &&
        left.board_identity_provisioned ==
            right.board_identity_provisioned &&
        left.persistent_state_generation ==
            right.persistent_state_generation &&
        bytesEqual(left.persistent_state_digest,
                   right.persistent_state_digest,
                   sizeof(left.persistent_state_digest)) &&
        left.persistent_installed_software_version ==
            right.persistent_installed_software_version &&
        left.persistent_minimum_secure_version ==
            right.persistent_minimum_secure_version &&
        left.ota_pending_confirmation == right.ota_pending_confirmation &&
        left.ota_pending_partition == right.ota_pending_partition &&
        left.ota_pending_software_version ==
            right.ota_pending_software_version &&
        left.ota_pending_secure_version ==
            right.ota_pending_secure_version &&
        bytesEqual(left.ota_pending_image_digest,
                   right.ota_pending_image_digest,
                   sizeof(left.ota_pending_image_digest));
}

} // namespace

VerifiedOtaTerminalReceipt::VerifiedOtaTerminalReceipt()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      boot_session_nonce_(0), observation_sequence_(0), receipt_{} {}

VerifiedOtaTerminalReceipt::~VerifiedOtaTerminalReceipt() { clear(); }

bool VerifiedOtaTerminalReceipt::valid() const { return valid_; }

bool VerifiedOtaTerminalReceipt::currentForJournal(
    const AtomicOtaJournalStore &expected_issuer
) const {
    return valid_ && issuer_ == &expected_issuer && issuer_serial_ != 0 &&
        boot_session_nonce_ != 0 && observation_sequence_ != 0 &&
        expected_issuer.loaded_ && !expected_issuer.quarantined_ &&
        expected_issuer.outstanding_terminal_receipt_serial_ ==
            issuer_serial_;
}

bool VerifiedOtaTerminalReceipt::bindsExactReceipt(
    const AtomicOtaJournalStore &expected_issuer,
    const OtaTerminalReceipt &expected
) const {
    return currentForJournal(expected_issuer) &&
        terminalReceiptValueEqual(receipt_, expected);
}

void VerifiedOtaTerminalReceipt::clear() {
    valid_ = false;
    issuer_ = nullptr;
    issuer_serial_ = 0;
    boot_session_nonce_ = 0;
    observation_sequence_ = 0;
    CryptoProvider::secureZero(&receipt_, sizeof(receipt_));
}

void VerifiedOtaTerminalReceipt::seal(
    AtomicOtaJournalStore *issuer,
    uint64_t nonzero_issuer_serial,
    const OtaTerminalReceipt &receipt,
    uint64_t nonzero_boot_session_nonce,
    uint64_t nonzero_observation_sequence
) {
    clear();
    if (issuer == nullptr || nonzero_issuer_serial == 0 ||
        nonzero_boot_session_nonce == 0 ||
        nonzero_observation_sequence == 0) {
        return;
    }
    issuer_ = issuer;
    issuer_serial_ = nonzero_issuer_serial;
    boot_session_nonce_ = nonzero_boot_session_nonce;
    observation_sequence_ = nonzero_observation_sequence;
    receipt_ = receipt;
    valid_ = true;
}

bool VerifiedOtaTerminalReceipt::take(
    OtaTerminalReceipt &receipt,
    uint64_t &boot_session_nonce,
    uint64_t &observation_sequence
) {
    AtomicOtaJournalStore *const issuer = issuer_;
    if (issuer == nullptr) {
        clear();
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        boot_session_nonce = 0;
        observation_sequence = 0;
        return false;
    }
    return issuer->consumeVerifiedTerminalReceiptBinding(
        *this, receipt, boot_session_nonce, observation_sequence);
}

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
bool VerifiedOtaTerminalReceipt::takeForTesting(
    OtaTerminalReceipt &receipt,
    uint64_t &boot_session_nonce,
    uint64_t &observation_sequence
) {
    return take(receipt, boot_session_nonce, observation_sequence);
}
#endif

namespace {

bool receiptIdentitySane(const OtaTerminalReceipt &receipt) {
    return receipt.journal_generation != 0 &&
        receipt.transaction_kind != OtaTransactionKind::Unknown &&
        (receipt.phase == OtaJournalPhase::Confirmed ||
         receipt.phase == OtaJournalPhase::RescueParked ||
         receipt.phase == OtaJournalPhase::RescueMaintenance ||
         receipt.phase == OtaJournalPhase::RescueRecoveryMaintenance ||
         receipt.phase ==
            OtaJournalPhase::RescueReturnRecoveryMaintenance) &&
        !bytesAreZero(receipt.transaction_digest,
                      sizeof(receipt.transaction_digest)) &&
        !bytesAreZero(receipt.board_id, sizeof(receipt.board_id));
}

} // namespace

OtaDurableAuthorityAcceptance::OtaDurableAuthorityAcceptance()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      purpose_(OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt),
      accepted_receipt_{} {}

OtaDurableAuthorityAcceptance::~OtaDurableAuthorityAcceptance() { clear(); }

bool OtaDurableAuthorityAcceptance::valid() const { return valid_; }

OtaAuthorityAcceptancePurpose OtaDurableAuthorityAcceptance::purpose() const {
    return purpose_;
}

OtaTargetWriteRetryPermit::OtaTargetWriteRetryPermit()
    : valid_(false), authority_issuer_(nullptr), journal_issuer_(nullptr),
      store_(nullptr), journal_observation_serial_(0),
      journal_generation_(0), predecessor_receipt_{},
      transaction_digest_{} {}

OtaTargetWriteRetryPermit::~OtaTargetWriteRetryPermit() { clear(); }

bool OtaTargetWriteRetryPermit::valid() const { return valid_; }

void OtaTargetWriteRetryPermit::clear() {
    valid_ = false;
    authority_issuer_ = nullptr;
    journal_issuer_ = nullptr;
    store_ = nullptr;
    journal_observation_serial_ = 0;
    journal_generation_ = 0;
    CryptoProvider::secureZero(
        &predecessor_receipt_, sizeof(predecessor_receipt_));
    CryptoProvider::secureZero(
        transaction_digest_, sizeof(transaction_digest_));
}

RescueValidationWriteRetryPermit::RescueValidationWriteRetryPermit()
    : valid_(false), issuer_(nullptr), journal_issuer_(nullptr),
      store_(nullptr), journal_observation_serial_(0),
      journal_generation_(0), transaction_digest_{} {}

RescueValidationWriteRetryPermit::~RescueValidationWriteRetryPermit() {
    clear();
}

bool RescueValidationWriteRetryPermit::valid() const { return valid_; }

void RescueValidationWriteRetryPermit::clear() {
    valid_ = false;
    issuer_ = nullptr;
    journal_issuer_ = nullptr;
    store_ = nullptr;
    journal_observation_serial_ = 0;
    journal_generation_ = 0;
    CryptoProvider::secureZero(
        transaction_digest_, sizeof(transaction_digest_));
}

OtaTargetWriteIntentPermit::OtaTargetWriteIntentPermit()
    : valid_(false), issuer_(nullptr), store_(nullptr), issuer_serial_(0),
      journal_observation_serial_(0), journal_generation_(0),
      phase_(OtaJournalPhase::None),
      transaction_kind_(OtaTransactionKind::Unknown),
      transaction_digest_{} {}

OtaTargetWriteIntentPermit::~OtaTargetWriteIntentPermit() { clear(); }

bool OtaTargetWriteIntentPermit::valid() const { return valid_; }

void OtaTargetWriteIntentPermit::clear() {
    valid_ = false;
    issuer_ = nullptr;
    store_ = nullptr;
    issuer_serial_ = 0;
    journal_observation_serial_ = 0;
    journal_generation_ = 0;
    phase_ = OtaJournalPhase::None;
    transaction_kind_ = OtaTransactionKind::Unknown;
    CryptoProvider::secureZero(
        transaction_digest_, sizeof(transaction_digest_));
}

RescueValidationBeginPermit::RescueValidationBeginPermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      authority_observation_serial_(0), authority_generation_(0),
      authority_image_sha256_{}, journal_issuer_(nullptr),
      journal_store_(nullptr), journal_observation_serial_(0),
      journal_active_slot_(OtaJournalStorageSlot::A), none_generation_(0),
      none_image_sha256_{}, compatibility_receipt_{} {}

RescueValidationBeginPermit::~RescueValidationBeginPermit() { clear(); }

bool RescueValidationBeginPermit::valid() const { return valid_; }

void RescueValidationBeginPermit::clear() {
    valid_ = false;
    issuer_ = nullptr;
    issuer_serial_ = 0;
    authority_observation_serial_ = 0;
    authority_generation_ = 0;
    CryptoProvider::secureZero(
        authority_image_sha256_, sizeof(authority_image_sha256_));
    journal_issuer_ = nullptr;
    journal_store_ = nullptr;
    journal_observation_serial_ = 0;
    journal_active_slot_ = OtaJournalStorageSlot::A;
    none_generation_ = 0;
    CryptoProvider::secureZero(
        none_image_sha256_, sizeof(none_image_sha256_));
    CryptoProvider::secureZero(
        &compatibility_receipt_, sizeof(compatibility_receipt_));
}

void OtaDurableAuthorityAcceptance::clear() {
    valid_ = false;
    issuer_ = nullptr;
    issuer_serial_ = 0;
    purpose_ = OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt;
    CryptoProvider::secureZero(
        &accepted_receipt_, sizeof(accepted_receipt_));
}

void OtaDurableAuthorityAcceptance::seal(
    AtomicMigrationAuthorityStore *issuer,
    uint64_t nonzero_issuer_serial,
    OtaAuthorityAcceptancePurpose purpose,
    const OtaTerminalReceipt &receipt
) {
    clear();
    if (issuer == nullptr || nonzero_issuer_serial == 0 ||
        !receiptIdentitySane(receipt)) {
        return;
    }
    valid_ = true;
    issuer_ = issuer;
    issuer_serial_ = nonzero_issuer_serial;
    purpose_ = purpose;
    accepted_receipt_ = receipt;
}

bool OtaDurableAuthorityAcceptance::matches(
    OtaAuthorityAcceptancePurpose expected_purpose,
    const OtaTerminalReceipt &receipt
) const {
    return valid_ && issuer_ != nullptr && issuer_serial_ != 0 &&
        purpose_ == expected_purpose && receiptIdentitySane(receipt) &&
        terminalReceiptValueEqual(accepted_receipt_, receipt);
}

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
OtaDurableAuthorityAcceptance &
OtaDurableAuthorityAcceptance::sealForTesting(
    OtaDurableAuthorityAcceptance &acceptance,
    OtaAuthorityAcceptancePurpose purpose,
    uint64_t nonzero_issuer_serial,
    const OtaTerminalReceipt &receipt
) {
    acceptance.seal(
        reinterpret_cast<AtomicMigrationAuthorityStore *>(
            static_cast<uintptr_t>(1U)),
        nonzero_issuer_serial, purpose, receipt);
    return acceptance;
}
#endif

bool AtomicOtaJournalStore::consumeDurableAuthorityAcceptance(
    OtaDurableAuthorityAcceptance &acceptance,
    OtaAuthorityAcceptancePurpose expected_purpose,
    const OtaTerminalReceipt &expected_receipt
) {
#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    if (acceptance.issuer_ ==
        reinterpret_cast<AtomicMigrationAuthorityStore *>(
            static_cast<uintptr_t>(1U))) {
        const bool matched = acceptance.matches(
            expected_purpose, expected_receipt);
        acceptance.clear();
        return matched;
    }
#endif
    AtomicMigrationAuthorityStore *const issuer = acceptance.issuer_;
    if (issuer == nullptr) {
        acceptance.clear();
        return false;
    }
    return issuer->consumeOtaDurableAuthorityAcceptanceBinding(
        acceptance, expected_purpose, expected_receipt);
}

uint32_t otaJournalCrc32(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr && length != 0) return 0;
    uint32_t crc = UINT32_C(0xFFFFFFFF);
    for (size_t index = 0; index < length; ++index) {
        crc ^= bytes[index];
        for (uint8_t bit = 0; bit < 8; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(
                -(static_cast<int32_t>(crc & 1U)));
            crc = (crc >> 1U) ^ (UINT32_C(0xEDB88320) & mask);
        }
    }
    return ~crc;
}

uint32_t otaJournalImageCrc(
    const uint8_t image[kOtaJournalEncodedBytes]
) {
    if (image == nullptr) return 0;
    uint32_t crc = UINT32_C(0xFFFFFFFF);
    for (size_t index = 0; index < kOtaJournalEncodedBytes; ++index) {
        const uint8_t byte = index >= kCrcOffset ? 0U : image[index];
        crc ^= byte;
        for (uint8_t bit = 0; bit < 8; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(
                -(static_cast<int32_t>(crc & 1U)));
            crc = (crc >> 1U) ^ (UINT32_C(0xEDB88320) & mask);
        }
    }
    return ~crc;
}

namespace {

uint32_t journalImageCrc(const uint8_t *image, size_t length) {
    if (image == nullptr || length < 4U) return 0;
    const size_t crc_offset = length - 4U;
    uint32_t crc = UINT32_C(0xFFFFFFFF);
    for (size_t index = 0; index < length; ++index) {
        const uint8_t byte = index >= crc_offset ? 0U : image[index];
        crc ^= byte;
        for (uint8_t bit = 0; bit < 8; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(
                -(static_cast<int32_t>(crc & 1U)));
            crc = (crc >> 1U) ^ (UINT32_C(0xEDB88320) & mask);
        }
    }
    return ~crc;
}

void encodeBinding(const OtaImageCapabilityBinding &binding, uint8_t *output) {
    memcpy(output, binding.product_id, sizeof(binding.product_id));
    output[16] = static_cast<uint8_t>(binding.role);
    output[17] = 0;
    writeLe16(output + 18, binding.reader_abi);
    writeLe16(output + 20, binding.writer_schema);
    writeLe32(output + 22, binding.readable_schema_mask);
    writeLe16(output + 26, binding.journal_abi);
    writeLe16(output + 28, binding.authority_abi);
    writeLe32(output + 30, binding.feature_mask);
    writeLe32(output + 34, binding.verified_image_length);
    output[38] = 0;
    output[39] = 0;
}

bool decodeBinding(const uint8_t *input, OtaImageCapabilityBinding &binding) {
    memset(&binding, 0, sizeof(binding));
    memcpy(binding.product_id, input, sizeof(binding.product_id));
    binding.role = static_cast<OtaImageRole>(input[16]);
    binding.reader_abi = readLe16(input + 18);
    binding.writer_schema = readLe16(input + 20);
    binding.readable_schema_mask = readLe32(input + 22);
    binding.journal_abi = readLe16(input + 26);
    binding.authority_abi = readLe16(input + 28);
    binding.feature_mask = readLe32(input + 30);
    binding.verified_image_length = readLe32(input + 34);
    return input[17] == 0 && input[38] == 0 && input[39] == 0;
}

void encodeLegacyRecord(const OtaJournalRecord &record, uint8_t *output) {
    memset(output, 0, kOtaJournalLegacyEncodedBytes);
    memcpy(output, kJournalMagic, sizeof(kJournalMagic));
    writeLe16(output + 4, kOtaJournalLegacySchemaVersion);
    writeLe16(output + 6,
              static_cast<uint16_t>(kOtaJournalLegacyEncodedBytes));
    writeLe64(output + 8, record.generation);
    output[16] = static_cast<uint8_t>(record.phase);
    output[17] = record.transaction.flags;
    output[18] = static_cast<uint8_t>(record.transaction.source_partition.slot);
    output[19] = static_cast<uint8_t>(record.transaction.target_partition.slot);
    writeLe32(output + 20, record.transaction.source_partition.address);
    writeLe32(output + 24, record.transaction.source_partition.size);
    writeLe32(output + 28, record.transaction.source_image_size);
    writeLe32(output + 32, record.transaction.target_partition.address);
    writeLe32(output + 36, record.transaction.target_partition.size);
    writeLe32(output + 40, record.transaction.target_image_size);
    writeLe32(output + 44,
              record.transaction.source_minimum_secure_version);
    writeLe32(output + 48, record.transaction.target_secure_version);
    writeLe64(output + 52, record.transaction.source_software_version);
    writeLe64(output + 60, record.transaction.target_software_version);
    writeLe64(output + 68,
              record.transaction.persistent_state_generation);
    memcpy(output + 76, record.transaction.transaction_digest, 32);
    memcpy(output + 108, record.transaction.source_image_digest, 32);
    memcpy(output + 140, record.transaction.target_image_digest, 32);
    memcpy(output + 172, record.transaction.persistent_state_digest, 32);
    memcpy(output + 204, record.transaction.board_id, 16);
    memcpy(output + 220,
           record.transaction.target_persistent_state_digest, 32);
    writeLe32(output + kLegacyCrcOffset,
              journalImageCrc(output, kOtaJournalLegacyEncodedBytes));
}

} // namespace

OtaJournalStatus encodeOtaJournal(
    const OtaJournalRecord &record,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
) {
    output_length = 0;
    if (output == nullptr) return OtaJournalStatus::InvalidArgument;
    const size_t encoded_bytes = record.schema_version ==
            kOtaJournalLegacySchemaVersion
        ? kOtaJournalLegacyEncodedBytes : kOtaJournalEncodedBytes;
    if (capacity < encoded_bytes) return OtaJournalStatus::LengthMismatch;
    if (!validRecord(record, true)) return OtaJournalStatus::InvalidField;

    if (record.schema_version == kOtaJournalLegacySchemaVersion) {
        encodeLegacyRecord(record, output);
        output_length = kOtaJournalLegacyEncodedBytes;
        return OtaJournalStatus::Ok;
    }

    memset(output, 0, kOtaJournalEncodedBytes);
    memcpy(output, kJournalMagic, sizeof(kJournalMagic));
    writeLe16(output + 4, kOtaJournalSchemaVersion);
    writeLe16(output + 6, static_cast<uint16_t>(kOtaJournalEncodedBytes));
    writeLe64(output + 8, record.generation);
    output[16] = static_cast<uint8_t>(record.phase);
    output[17] = static_cast<uint8_t>(record.transaction.kind);
    output[18] = record.transaction.flags;
    output[19] = 0;
    output[20] = static_cast<uint8_t>(record.transaction.source_partition.slot);
    output[21] = static_cast<uint8_t>(record.transaction.target_partition.slot);
    output[22] = 0;
    output[23] = 0;
    writeLe32(output + 24, record.transaction.source_partition.address);
    writeLe32(output + 28, record.transaction.source_partition.size);
    writeLe32(output + 32, record.transaction.source_image_size);
    writeLe32(output + 36, record.transaction.target_partition.address);
    writeLe32(output + 40, record.transaction.target_partition.size);
    writeLe32(output + 44, record.transaction.target_image_size);
    writeLe32(output + 48, record.transaction.source_secure_version);
    writeLe32(output + 52,
              record.transaction.source_minimum_secure_version);
    writeLe32(output + 56, record.transaction.target_secure_version);
    writeLe64(output + 60, record.transaction.source_software_version);
    writeLe64(output + 68, record.transaction.target_software_version);
    writeLe64(output + 76,
              record.transaction.persistent_state_generation);
    writeLe64(output + 84,
              record.transaction.persistent_state_installed_software_version);
    memcpy(output + 92, record.transaction.transaction_digest, 32);
    memcpy(output + 124, record.transaction.source_image_digest, 32);
    memcpy(output + 156, record.transaction.target_image_digest, 32);
    memcpy(output + 188, record.transaction.persistent_state_digest, 32);
    memcpy(output + 220, record.transaction.board_id, 16);
    memcpy(output + 236,
           record.transaction.target_persistent_state_digest, 32);
    encodeBinding(record.transaction.source_capability, output + 268);
    encodeBinding(record.transaction.target_capability, output + 308);
    writeLe64(output + 348,
              record.transaction.predecessor_receipt.journal_generation);
    output[356] = static_cast<uint8_t>(
        record.transaction.predecessor_receipt.phase);
    output[357] = static_cast<uint8_t>(
        record.transaction.predecessor_receipt.transaction_kind);
    memcpy(output + 358,
           record.transaction.predecessor_receipt.transaction_digest, 32);
    // 390..507 remain reserved zero for schema-2 fixed-layout evolution.
    writeLe32(output + kCrcOffset,
              journalImageCrc(output, kOtaJournalEncodedBytes));
    output_length = kOtaJournalEncodedBytes;
    return OtaJournalStatus::Ok;
}

OtaJournalStatus decodeOtaJournal(
    const uint8_t *input,
    size_t length,
    OtaJournalRecord &output
) {
    initializeOtaJournalNone(output);
    if (input == nullptr) return OtaJournalStatus::InvalidArgument;
    if (length != kOtaJournalLegacyEncodedBytes &&
        length != kOtaJournalEncodedBytes) {
        return OtaJournalStatus::LengthMismatch;
    }
    const size_t crc_offset = length - 4U;
    if (readLe32(input + crc_offset) != journalImageCrc(input, length)) {
        return OtaJournalStatus::CrcMismatch;
    }
    if (memcmp(input, kJournalMagic, sizeof(kJournalMagic)) != 0) {
        return OtaJournalStatus::BadMagic;
    }
    if (readLe16(input + 6) != length) {
        return OtaJournalStatus::LengthMismatch;
    }
    const uint16_t schema = readLe16(input + 4);
    if ((schema == kOtaJournalLegacySchemaVersion &&
         length != kOtaJournalLegacyEncodedBytes) ||
        (schema == kOtaJournalSchemaVersion &&
         length != kOtaJournalEncodedBytes) ||
        (schema != kOtaJournalLegacySchemaVersion &&
         schema != kOtaJournalSchemaVersion)) {
        return OtaJournalStatus::UnsupportedSchema;
    }
    output.schema_version = schema;
    output.generation = readLe64(input + 8);
    output.phase = static_cast<OtaJournalPhase>(input[16]);
    if (schema == kOtaJournalLegacySchemaVersion) {
        output.transaction.kind = output.phase == OtaJournalPhase::None
            ? OtaTransactionKind::Unknown
            : OtaTransactionKind::OperationalUpdate;
        output.transaction.flags = input[17];
        output.transaction.source_partition.slot =
            static_cast<OtaImageSlot>(input[18]);
        output.transaction.target_partition.slot =
            static_cast<OtaImageSlot>(input[19]);
        output.transaction.source_partition.address = readLe32(input + 20);
        output.transaction.source_partition.size = readLe32(input + 24);
        output.transaction.source_image_size = readLe32(input + 28);
        output.transaction.target_partition.address = readLe32(input + 32);
        output.transaction.target_partition.size = readLe32(input + 36);
        output.transaction.target_image_size = readLe32(input + 40);
        output.transaction.source_minimum_secure_version = readLe32(input + 44);
        output.transaction.target_secure_version = readLe32(input + 48);
        output.transaction.source_software_version = readLe64(input + 52);
        output.transaction.target_software_version = readLe64(input + 60);
        output.transaction.persistent_state_generation = readLe64(input + 68);
        output.transaction.persistent_state_installed_software_version =
            output.transaction.source_software_version;
        memcpy(output.transaction.transaction_digest, input + 76, 32);
        memcpy(output.transaction.source_image_digest, input + 108, 32);
        memcpy(output.transaction.target_image_digest, input + 140, 32);
        memcpy(output.transaction.persistent_state_digest, input + 172, 32);
        memcpy(output.transaction.board_id, input + 204, 16);
        memcpy(output.transaction.target_persistent_state_digest,
               input + 220, 32);
    } else {
        if (input[19] != 0 || input[22] != 0 || input[23] != 0) {
            return OtaJournalStatus::InvalidField;
        }
        for (size_t index = 390; index < kCrcOffset; ++index) {
            if (input[index] != 0) return OtaJournalStatus::InvalidField;
        }
        output.transaction.kind = static_cast<OtaTransactionKind>(input[17]);
        output.transaction.flags = input[18];
        output.transaction.source_partition.slot =
            static_cast<OtaImageSlot>(input[20]);
        output.transaction.target_partition.slot =
            static_cast<OtaImageSlot>(input[21]);
        output.transaction.source_partition.address = readLe32(input + 24);
        output.transaction.source_partition.size = readLe32(input + 28);
        output.transaction.source_image_size = readLe32(input + 32);
        output.transaction.target_partition.address = readLe32(input + 36);
        output.transaction.target_partition.size = readLe32(input + 40);
        output.transaction.target_image_size = readLe32(input + 44);
        output.transaction.source_secure_version = readLe32(input + 48);
        output.transaction.source_minimum_secure_version = readLe32(input + 52);
        output.transaction.target_secure_version = readLe32(input + 56);
        output.transaction.source_software_version = readLe64(input + 60);
        output.transaction.target_software_version = readLe64(input + 68);
        output.transaction.persistent_state_generation = readLe64(input + 76);
        output.transaction.persistent_state_installed_software_version =
            readLe64(input + 84);
        memcpy(output.transaction.transaction_digest, input + 92, 32);
        memcpy(output.transaction.source_image_digest, input + 124, 32);
        memcpy(output.transaction.target_image_digest, input + 156, 32);
        memcpy(output.transaction.persistent_state_digest, input + 188, 32);
        memcpy(output.transaction.board_id, input + 220, 16);
        memcpy(output.transaction.target_persistent_state_digest,
               input + 236, 32);
        if (!decodeBinding(input + 268,
                           output.transaction.source_capability) ||
            !decodeBinding(input + 308,
                           output.transaction.target_capability)) {
            return OtaJournalStatus::InvalidField;
        }
        output.transaction.predecessor_receipt.journal_generation =
            readLe64(input + 348);
        output.transaction.predecessor_receipt.phase =
            static_cast<OtaJournalPhase>(input[356]);
        output.transaction.predecessor_receipt.transaction_kind =
            static_cast<OtaTransactionKind>(input[357]);
        memcpy(output.transaction.predecessor_receipt.transaction_digest,
               input + 358, 32);
    }
    if (!validRecord(output, true)) {
        initializeOtaJournalNone(output);
        return OtaJournalStatus::InvalidField;
    }
    return OtaJournalStatus::Ok;
}

AtomicOtaJournalStore::AtomicOtaJournalStore()
    : loaded_(false), quarantined_(false), has_active_slot_(false),
      recovered_from_corrupt_peer_(false),
      active_slot_(OtaJournalStorageSlot::A),
      recoverable_peer_slot_(OtaJournalStorageSlot::B),
      recoverable_peer_length_(0), terminal_receipt_serial_(0),
      outstanding_terminal_receipt_serial_(0),
      last_terminal_boot_session_nonce_(0),
      last_terminal_observation_sequence_(0), observation_serial_(0),
      target_write_intent_serial_(0),
      outstanding_target_write_intent_serial_(0),
      bound_store_(nullptr), private_working_storage_{},
      private_working_in_use_(0) {
    memset(slot_images_, 0, sizeof(slot_images_));
    memset(slot_lengths_, 0, sizeof(slot_lengths_));
    memset(readback_, 0, sizeof(readback_));
    scrubAtomicPrivateWorkingStorage(
        private_working_storage_, private_working_in_use_);
}

void AtomicOtaJournalStore::invalidateVerifiedTerminalReceipts() {
    outstanding_terminal_receipt_serial_ = 0;
    outstanding_target_write_intent_serial_ = 0;
}

void AtomicOtaJournalStore::enterQuarantine() {
    invalidateVerifiedTerminalReceipts();
    loaded_ = false;
    quarantined_ = true;
    has_active_slot_ = false;
    recovered_from_corrupt_peer_ = false;
    recoverable_peer_length_ = 0;
    bound_store_ = nullptr;
    memset(slot_lengths_, 0, sizeof(slot_lengths_));
}

OtaJournalStatus AtomicOtaJournalStore::load(
    OtaJournalBlobStore &store,
    OtaJournalRecord &output
) {
    ScopedAtomicPrivateWorkingFrame<OtaJournalLoadWorkingFrame, 2048>
        private_frame(private_working_storage_, private_working_in_use_);
    if (!private_frame.valid()) return OtaJournalStatus::ResourceLimit;
    OtaJournalLoadWorkingFrame &frame = private_frame.get();
    SlotInspection (&inspections)[2] = frame.inspections;
    invalidateVerifiedTerminalReceipts();
    if (observation_serial_ == UINT64_MAX) {
        enterQuarantine();
        return OtaJournalStatus::GenerationExhausted;
    }
    ++observation_serial_;
    initializeOtaJournalNone(output);
    loaded_ = false;
    quarantined_ = false;
    has_active_slot_ = false;
    recovered_from_corrupt_peer_ = false;
    recoverable_peer_length_ = 0;
    bound_store_ = nullptr;

    const OtaJournalStatus inspected_a = inspectSlot(
        store, OtaJournalStorageSlot::A, slot_images_[0], inspections[0]);
    const OtaJournalStatus inspected_b = inspectSlot(
        store, OtaJournalStorageSlot::B, slot_images_[1], inspections[1]);
    slot_lengths_[0] = inspections[0].length;
    slot_lengths_[1] = inspections[1].length;

    for (size_t index = 0; index < 2; ++index) {
        const OtaJournalStatus status = index == 0 ? inspected_a : inspected_b;
        if (status != OtaJournalStatus::Ok &&
            !inspections[index].recoverably_corrupt) {
            enterQuarantine();
            return status;
        }
    }

    if (inspections[0].absent && inspections[1].absent) {
        bound_store_ = &store;
        loaded_ = true;
        return OtaJournalStatus::Ok;
    }
    if ((inspections[0].valid && inspections[1].absent &&
         (inspections[0].record.generation != 1U ||
          inspections[0].record.phase != OtaJournalPhase::None)) ||
        (inspections[1].valid && inspections[0].absent)) {
        enterQuarantine();
        return OtaJournalStatus::GenerationGap;
    }
    if (inspections[1].absent &&
        inspections[0].recoverably_corrupt) {
        // The first physical write is always generation-1 NONE.  Therefore a
        // blank peer beside a demonstrably torn first write cannot conceal an
        // IMAGE_VERIFIED transaction and safely reloads as logical NONE.
        bound_store_ = &store;
        loaded_ = true;
        return OtaJournalStatus::Ok;
    }
    if (inspections[0].absent &&
        inspections[1].recoverably_corrupt) {
        // An initial write always targets A.  A torn B with no A cannot be a
        // history this implementation produced, so absence is not authority
        // to discard it as an interrupted first write.
        enterQuarantine();
        return OtaJournalStatus::GenerationGap;
    }
    if (!inspections[0].valid && !inspections[1].valid) {
        enterQuarantine();
        return inspected_a != OtaJournalStatus::Ok
            ? inspected_a
            : inspected_b;
    }

    recovered_from_corrupt_peer_ =
        (inspections[0].valid && inspections[1].recoverably_corrupt) ||
        (inspections[1].valid && inspections[0].recoverably_corrupt);
    if (recovered_from_corrupt_peer_) {
        const size_t peer_index = inspections[0].recoverably_corrupt ? 0U : 1U;
        recoverable_peer_slot_ = peer_index == 0
            ? OtaJournalStorageSlot::A
            : OtaJournalStorageSlot::B;
        recoverable_peer_length_ = inspections[peer_index].length;
    }

    size_t selected_index = 0;
    if (inspections[0].valid && inspections[1].valid) {
        if (inspections[0].record.generation ==
            inspections[1].record.generation) {
            if (inspections[0].length != inspections[1].length ||
                !bytesEqual(slot_images_[0], slot_images_[1],
                            inspections[0].length) ||
                !bytesEqual(inspections[0].digest, inspections[1].digest,
                            sizeof(inspections[0].digest))) {
                enterQuarantine();
                return OtaJournalStatus::DivergentSlots;
            }
        } else {
            const size_t newer_index = inspections[1].record.generation >
                    inspections[0].record.generation
                ? 1U
                : 0U;
            const size_t older_index = newer_index ^ 1U;
            const uint64_t older_generation =
                inspections[older_index].record.generation;
            const uint64_t newer_generation =
                inspections[newer_index].record.generation;
            if (older_generation == UINT64_MAX ||
                newer_generation != older_generation + 1U) {
                enterQuarantine();
                return OtaJournalStatus::GenerationGap;
            }
            if (!adjacentHistoryValid(inspections[older_index].record,
                                      inspections[newer_index].record)) {
                enterQuarantine();
                return OtaJournalStatus::ImpossibleHistory;
            }
            selected_index = newer_index;
        }
    } else if (inspections[1].valid) {
        selected_index = 1;
    }

    const OtaJournalStorageSlot selected_slot = selected_index == 0
        ? OtaJournalStorageSlot::A
        : OtaJournalStorageSlot::B;
    size_t selected_length = 0;
    const OtaJournalStorageStatus read_status = store.readJournalSlot(
        selected_slot, readback_, sizeof(readback_), selected_length);
    if (read_status != OtaJournalStorageStatus::Ok) {
        enterQuarantine();
        return storageFailure(read_status);
    }
    uint8_t (&selected_digest)[kV5DigestBytes] = frame.selected_digest;
    const OtaJournalStatus hashed =
        selected_length == inspections[selected_index].length
        ? hashImage(readback_, selected_length, selected_digest)
        : OtaJournalStatus::ReadbackFailure;
    OtaJournalRecord &selected_record = frame.selected_record;
    const OtaJournalStatus decoded = hashed == OtaJournalStatus::Ok &&
        bytesEqual(readback_, slot_images_[selected_index],
                   selected_length) &&
        bytesEqual(selected_digest, inspections[selected_index].digest,
                   sizeof(selected_digest))
        ? decodeOtaJournal(readback_, selected_length, selected_record)
        : OtaJournalStatus::ReadbackFailure;
    CryptoProvider::secureZero(selected_digest, sizeof(selected_digest));
    if (hashed != OtaJournalStatus::Ok || decoded != OtaJournalStatus::Ok ||
        selected_record.generation !=
            inspections[selected_index].record.generation) {
        enterQuarantine();
        return hashed == OtaJournalStatus::ResourceLimit ||
                hashed == OtaJournalStatus::HashFailure
            ? hashed
            : OtaJournalStatus::ReadbackFailure;
    }

    memcpy(slot_images_[selected_index], readback_, selected_length);
    slot_lengths_[selected_index] = selected_length;
    output = selected_record;
    active_slot_ = selected_slot;
    has_active_slot_ = true;
    bound_store_ = &store;
    loaded_ = true;
    return OtaJournalStatus::Ok;
}

OtaJournalStatus AtomicOtaJournalStore::verifyActiveSlotUnchanged(
    OtaJournalBlobStore &store
) {
    if (quarantined_) return OtaJournalStatus::Quarantined;
    if (!loaded_) return OtaJournalStatus::NotLoaded;
    if (!has_active_slot_ || bound_store_ != &store) {
        enterQuarantine();
        return OtaJournalStatus::ReadbackFailure;
    }

    const size_t active_index = storageIndex(active_slot_);
    size_t readback_length = 0;
    const OtaJournalStorageStatus read_status = store.readJournalSlot(
        active_slot_, readback_, sizeof(readback_), readback_length);
    if (read_status != OtaJournalStorageStatus::Ok) {
        enterQuarantine();
        return storageFailure(read_status);
    }

    uint8_t cached_digest[32] = {};
    uint8_t readback_digest[32] = {};
    OtaJournalStatus cached_hashed = OtaJournalStatus::ReadbackFailure;
    OtaJournalStatus readback_hashed = OtaJournalStatus::ReadbackFailure;
    if (slot_lengths_[active_index] == kOtaJournalLegacyEncodedBytes ||
        slot_lengths_[active_index] == kOtaJournalEncodedBytes) {
        cached_hashed = hashImage(
            slot_images_[active_index], slot_lengths_[active_index],
            cached_digest);
    }
    if (readback_length == slot_lengths_[active_index]) {
        readback_hashed = hashImage(
            readback_, readback_length, readback_digest);
    }

    const bool exact = cached_hashed == OtaJournalStatus::Ok &&
        readback_hashed == OtaJournalStatus::Ok &&
        bytesEqual(readback_, slot_images_[active_index], readback_length) &&
        bytesEqual(cached_digest, readback_digest, sizeof(cached_digest));
    // slot_images_ is installed only by a successful semantic decode during
    // load or by full decode/readback during commit. Exact length, bytes and
    // SHA-256 therefore prove the physical record is that same already-valid
    // generation; decoding two additional record copies here was redundant.
    CryptoProvider::secureZero(cached_digest, sizeof(cached_digest));
    CryptoProvider::secureZero(readback_digest, sizeof(readback_digest));
    if (!exact) {
        const OtaJournalStatus failure =
            cached_hashed == OtaJournalStatus::HashFailure ||
                    cached_hashed == OtaJournalStatus::ResourceLimit
                ? cached_hashed
                : readback_hashed == OtaJournalStatus::HashFailure ||
                          readback_hashed == OtaJournalStatus::ResourceLimit
                    ? readback_hashed
                    : OtaJournalStatus::ReadbackFailure;
        enterQuarantine();
        return failure;
    }
    return OtaJournalStatus::Ok;
}

OtaJournalStatus AtomicOtaJournalStore::currentMatchesLoaded(
    const OtaJournalRecord &current
) {
    if (quarantined_) return OtaJournalStatus::Quarantined;
    if (!loaded_) return OtaJournalStatus::NotLoaded;
    if (!has_active_slot_) {
        return validRecord(current, false) &&
                current.phase == OtaJournalPhase::None
            ? OtaJournalStatus::Ok
            : OtaJournalStatus::InvalidField;
    }

    size_t encoded_length = 0;
    const size_t active_index = storageIndex(active_slot_);
    const OtaJournalStatus encoded = encodeOtaJournal(
        current, readback_, sizeof(readback_), encoded_length);
    if (encoded != OtaJournalStatus::Ok ||
        encoded_length != slot_lengths_[active_index] ||
        !bytesEqual(readback_, slot_images_[active_index],
                    encoded_length)) {
        return OtaJournalStatus::InvalidField;
    }
    return OtaJournalStatus::Ok;
}

OtaJournalStatus AtomicOtaJournalStore::makeVerifiedTerminalReceipt(
    OtaJournalBlobStore &store,
    const OtaJournalRecord &current,
    const OtaBootObservation &fresh_observation,
    uint64_t observation_sequence,
    VerifiedOtaTerminalReceipt &output
) {
    output.clear();
    invalidateVerifiedTerminalReceipts();
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (!has_active_slot_ || recovered_from_corrupt_peer_) {
        return recovered_from_corrupt_peer_
            ? OtaJournalStatus::RepairRequired
            : OtaJournalStatus::PhaseViolation;
    }
    const OtaJournalStatus physical = verifyActiveSlotUnchanged(store);
    if (physical != OtaJournalStatus::Ok) return physical;
    if (observation_sequence == 0 ||
        fresh_observation.status != OtaObservationStatus::Complete ||
        fresh_observation.journal_quality != OtaJournalQuality::Clean ||
        fresh_observation.current_boot_session_nonce == 0 ||
        fresh_observation.local_health != OtaLocalHealth::Passed ||
        (fresh_observation.current_boot_session_nonce ==
             last_terminal_boot_session_nonce_ &&
         observation_sequence <= last_terminal_observation_sequence_)) {
        return OtaJournalStatus::ReceiptProofMismatch;
    }

    OtaTerminalReceipt receipt = {};
    if (!makeOtaTerminalReceipt(current, fresh_observation, receipt) ||
        !terminalReceiptMatches(current, receipt)) {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return OtaJournalStatus::ReceiptProofMismatch;
    }
    if (terminal_receipt_serial_ == UINT64_MAX) {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return OtaJournalStatus::GenerationExhausted;
    }
    ++terminal_receipt_serial_;
    if (terminal_receipt_serial_ == 0) {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        enterQuarantine();
        return OtaJournalStatus::GenerationExhausted;
    }
    outstanding_terminal_receipt_serial_ = terminal_receipt_serial_;
    last_terminal_boot_session_nonce_ =
        fresh_observation.current_boot_session_nonce;
    last_terminal_observation_sequence_ = observation_sequence;
    output.seal(
        this, terminal_receipt_serial_, receipt,
        fresh_observation.current_boot_session_nonce,
        observation_sequence);
    CryptoProvider::secureZero(&receipt, sizeof(receipt));
    return output.valid() ? OtaJournalStatus::Ok
                          : OtaJournalStatus::ReceiptProofMismatch;
}

bool AtomicOtaJournalStore::consumeVerifiedTerminalReceiptBinding(
    VerifiedOtaTerminalReceipt &verified,
    OtaTerminalReceipt &receipt,
    uint64_t &boot_session_nonce,
    uint64_t &observation_sequence
) {
    CryptoProvider::secureZero(&receipt, sizeof(receipt));
    boot_session_nonce = 0;
    observation_sequence = 0;
    const bool owns_outstanding = verified.issuer_ == this &&
        verified.issuer_serial_ != 0 &&
        verified.issuer_serial_ == outstanding_terminal_receipt_serial_;
    const bool envelope_matches = verified.valid_ && owns_outstanding &&
        verified.boot_session_nonce_ != 0 &&
        verified.observation_sequence_ != 0;
    bool selected_matches = false;
    if (envelope_matches && loaded_ && !quarantined_ && has_active_slot_ &&
        !recovered_from_corrupt_peer_ && bound_store_ != nullptr &&
        verifyActiveSlotUnchanged(*bound_store_) == OtaJournalStatus::Ok) {
        const size_t active_index = storageIndex(active_slot_);
        OtaJournalRecord selected = {};
        selected_matches = decodeOtaJournal(
                slot_images_[active_index], slot_lengths_[active_index],
                selected) == OtaJournalStatus::Ok &&
            terminalReceiptMatches(selected, verified.receipt_);
        CryptoProvider::secureZero(&selected, sizeof(selected));
    }

    if (owns_outstanding) outstanding_terminal_receipt_serial_ = 0;
    if (envelope_matches && selected_matches) {
        receipt = verified.receipt_;
        boot_session_nonce = verified.boot_session_nonce_;
        observation_sequence = verified.observation_sequence_;
        verified.clear();
        return true;
    }
    verified.clear();
    return false;
}

OtaJournalStatus AtomicOtaJournalStore::verifyRecoverablePeerUnchanged(
    OtaJournalBlobStore &store,
    OtaJournalStorageSlot target_slot
) {
    const size_t target_index = storageIndex(target_slot);
    if (!recovered_from_corrupt_peer_ ||
        target_slot != recoverable_peer_slot_ ||
        recoverable_peer_length_ == 0 ||
        recoverable_peer_length_ > kOtaJournalEncodedBytes) {
        enterQuarantine();
        return OtaJournalStatus::ReadbackFailure;
    }

    // Re-establish that the peer is still the exact short/CRC-corrupt value
    // inspected by load().  A CRC-valid, absent, or merely different peer is
    // new authority and must never be overwritten by repair or reset.
    size_t peer_length = 0;
    const OtaJournalStorageStatus peer_read_status = store.readJournalSlot(
        target_slot, readback_, sizeof(readback_), peer_length);
    if (peer_read_status != OtaJournalStorageStatus::Ok) {
        enterQuarantine();
        return storageFailure(peer_read_status);
    }
    const bool peer_unchanged = peer_length == recoverable_peer_length_ &&
        bytesEqual(readback_, slot_images_[target_index], peer_length);
    OtaJournalRecord ignored_peer = {};
    const OtaJournalStatus peer_codec = decodeOtaJournal(
        readback_, peer_length, ignored_peer);
    const bool self_declared_complete = peer_length >= 8U &&
        readLe16(readback_ + 6) == peer_length && peer_length >= 4U &&
        readLe32(readback_ + peer_length - 4U) ==
            journalImageCrc(readback_, peer_length);
    const bool peer_still_recoverable =
        !self_declared_complete && peer_length > 0 &&
        (peer_length < kOtaJournalEncodedBytes ||
         peer_codec == OtaJournalStatus::CrcMismatch);
    if (!peer_unchanged || !peer_still_recoverable) {
        enterQuarantine();
        return OtaJournalStatus::ReadbackFailure;
    }
    return OtaJournalStatus::Ok;
}

OtaJournalStatus AtomicOtaJournalStore::commitCandidate(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    const OtaJournalRecord &candidate
) {
    invalidateVerifiedTerminalReceipts();
    if (quarantined_) return OtaJournalStatus::Quarantined;
    if (!loaded_) return OtaJournalStatus::NotLoaded;
    if (observation_serial_ == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    if (bound_store_ != &store) {
        enterQuarantine();
        return OtaJournalStatus::ReadbackFailure;
    }
    if (has_active_slot_) {
        const OtaJournalStatus active_status =
            verifyActiveSlotUnchanged(store);
        if (active_status != OtaJournalStatus::Ok) return active_status;
    }

    const OtaJournalStorageSlot target_slot = has_active_slot_
        ? otherSlot(active_slot_)
        : OtaJournalStorageSlot::A;
    const size_t target_index = storageIndex(target_slot);
    if (recovered_from_corrupt_peer_) {
        const OtaJournalStatus peer_status =
            verifyRecoverablePeerUnchanged(store, target_slot);
        if (peer_status != OtaJournalStatus::Ok) return peer_status;
    }
    size_t encoded_length = 0;
    OtaJournalStatus status = encodeOtaJournal(
        candidate, slot_images_[target_index], kOtaJournalEncodedBytes,
        encoded_length);
    if (status != OtaJournalStatus::Ok) return status;

    uint8_t expected_digest[32] = {};
    status = hashImage(
        slot_images_[target_index], encoded_length, expected_digest);
    if (status != OtaJournalStatus::Ok) {
        CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
        enterQuarantine();
        return status;
    }

    const OtaJournalStorageStatus write_status = store.writeJournalSlot(
        target_slot, slot_images_[target_index], encoded_length);
    size_t readback_length = 0;
    const OtaJournalStorageStatus read_status = store.readJournalSlot(
        target_slot, readback_, sizeof(readback_), readback_length);

    uint8_t readback_digest[32] = {};
    OtaJournalStatus hashed = OtaJournalStatus::ReadbackFailure;
    if (read_status == OtaJournalStorageStatus::Ok &&
        readback_length == encoded_length) {
        hashed = hashImage(readback_, readback_length, readback_digest);
    }
    OtaJournalRecord decoded = {};
    const bool byte_match = hashed == OtaJournalStatus::Ok &&
        bytesEqual(slot_images_[target_index], readback_,
                   encoded_length);
    const bool hash_match = byte_match &&
        bytesEqual(expected_digest, readback_digest,
                   sizeof(expected_digest));
    const OtaJournalStatus decoded_status = hash_match
        ? decodeOtaJournal(readback_, readback_length, decoded)
        : OtaJournalStatus::ReadbackFailure;
    const bool committed = decoded_status == OtaJournalStatus::Ok &&
        decoded.generation == candidate.generation;
    CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
    CryptoProvider::secureZero(readback_digest, sizeof(readback_digest));

    if (write_status == OtaJournalStorageStatus::ResourceLimit) {
        enterQuarantine();
        return OtaJournalStatus::ResourceLimit;
    }
    if (write_status == OtaJournalStorageStatus::NotFound) {
        enterQuarantine();
        return OtaJournalStatus::IoFailure;
    }
    if (!committed) {
        enterQuarantine();
        if (read_status == OtaJournalStorageStatus::ResourceLimit ||
            write_status == OtaJournalStorageStatus::ResourceLimit) {
            return OtaJournalStatus::ResourceLimit;
        }
        if (read_status != OtaJournalStorageStatus::Ok ||
            write_status == OtaJournalStorageStatus::IoFailure ||
            write_status == OtaJournalStorageStatus::NotFound) {
            return OtaJournalStatus::IoFailure;
        }
        if (hashed == OtaJournalStatus::HashFailure ||
            hashed == OtaJournalStatus::ResourceLimit) {
            return hashed;
        }
        return OtaJournalStatus::ReadbackFailure;
    }

    // A backend is allowed to report an ambiguous write error.  Exact
    // full-byte, SHA-256, CRC, semantic, and generation readback proves that
    // the intended record nevertheless committed.
    memcpy(slot_images_[target_index], readback_, encoded_length);
    slot_lengths_[target_index] = encoded_length;
    current = decoded;
    active_slot_ = target_slot;
    has_active_slot_ = true;
    bound_store_ = &store;
    loaded_ = true;
    quarantined_ = false;
    recovered_from_corrupt_peer_ = false;
    recoverable_peer_length_ = 0;
    ++observation_serial_;
    return OtaJournalStatus::Ok;
}

OtaJournalStatus AtomicOtaJournalStore::beginVerifiedTransaction(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    VerifiedOtaTransaction &verified_transaction
) {
    OtaJournalTransaction transaction = {};
    const bool verified = verified_transaction.take(transaction);
    ScopedTransactionClear clear_transaction(transaction);
    if (!verified) return OtaJournalStatus::InvalidField;
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (current.phase != OtaJournalPhase::None) {
        return OtaJournalStatus::PhaseViolation;
    }
    if (!validTransactionV2(transaction)) return OtaJournalStatus::InvalidField;
    if (transaction.kind != OtaTransactionKind::OperationalUpdate &&
        transaction.kind != OtaTransactionKind::CompatibilityUpdate) {
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    if (recovered_from_corrupt_peer_) {
        return OtaJournalStatus::RepairRequired;
    }
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    if (!has_active_slot_) {
        OtaJournalRecord baseline = {};
        initializeOtaJournalNone(baseline);
        baseline.generation = 1;
        const OtaJournalStatus seeded = commitCandidate(
            store, current, baseline);
        if (seeded != OtaJournalStatus::Ok) return seeded;
    }
    OtaJournalRecord candidate = {};
    candidate.schema_version = kOtaJournalSchemaVersion;
    candidate.generation = current.generation + 1U;
    candidate.phase = OtaJournalPhase::ImageVerified;
    candidate.transaction = transaction;
    return commitCandidate(store, current, candidate);
}

OtaJournalStatus
AtomicOtaJournalStore::beginRescueValidationTargetWriteIntent(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    RescueValidationBeginPermit &permit,
    VerifiedOtaTransaction &verified_transaction,
    OtaTargetWriteIntentPermit &write_permit
) {
    ScopedAtomicPrivateWorkingFrame<
        OtaRescueValidationIntentWorkingFrame, 2048>
        private_frame(private_working_storage_, private_working_in_use_);
    if (!private_frame.valid()) return OtaJournalStatus::ResourceLimit;
    OtaRescueValidationIntentWorkingFrame &frame = private_frame.get();
    write_permit.clear();
    outstanding_target_write_intent_serial_ = 0;
    OtaJournalTransaction &transaction = frame.transaction;
    const bool verified = verified_transaction.take(transaction);
    ScopedTransactionClear clear_transaction(transaction);
    OtaTerminalReceipt &compatibility_receipt = frame.compatibility_receipt;
    AtomicMigrationAuthorityStore *const issuer = permit.issuer_;
    const bool authorized = issuer != nullptr &&
        issuer->consumeRescueValidationBeginPermitBinding(
            permit, *this, store, current, compatibility_receipt);
    if (issuer == nullptr) permit.clear();
    struct ScopedReceiptClear final {
        OtaTerminalReceipt &receipt;
        ~ScopedReceiptClear() {
            CryptoProvider::secureZero(&receipt, sizeof(receipt));
        }
    } clear_receipt{compatibility_receipt};
    if (!verified) return OtaJournalStatus::InvalidField;
    if (!authorized) {
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (recovered_from_corrupt_peer_) {
        return OtaJournalStatus::RepairRequired;
    }
    if (current.phase != OtaJournalPhase::None ||
        current.generation != compatibility_receipt.journal_generation + 1U ||
        compatibility_receipt.journal_generation == UINT64_MAX ||
        compatibility_receipt.phase != OtaJournalPhase::Confirmed ||
        compatibility_receipt.transaction_kind !=
            OtaTransactionKind::CompatibilityUpdate ||
        compatibility_receipt.target.state != OtaTerminalImageState::Valid ||
        compatibility_receipt.target.capability.role !=
            OtaImageRole::CompatibilityOperational ||
        !receiptIdentitySane(compatibility_receipt)) {
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    if (!validTransactionV2(transaction) ||
        transaction.kind != OtaTransactionKind::RescueValidation ||
        !transactionSourceMatchesReceiptImage(
            transaction, compatibility_receipt.target) ||
        !transactionRootMatchesReceipt(transaction, compatibility_receipt)) {
        return OtaJournalStatus::InvalidField;
    }
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord &candidate = frame.candidate;
    candidate.schema_version = kOtaJournalSchemaVersion;
    candidate.generation = current.generation + 1U;
    candidate.phase = OtaJournalPhase::RescueValidationTargetWriteIntent;
    candidate.transaction = transaction;
    if (target_write_intent_serial_ == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    const OtaJournalStatus committed = commitCandidate(
        store, current, candidate);
    if (committed != OtaJournalStatus::Ok) return committed;
    ++target_write_intent_serial_;
    outstanding_target_write_intent_serial_ = target_write_intent_serial_;
    write_permit.valid_ = true;
    write_permit.issuer_ = this;
    write_permit.store_ = &store;
    write_permit.issuer_serial_ = target_write_intent_serial_;
    write_permit.journal_observation_serial_ = observation_serial_;
    write_permit.journal_generation_ = current.generation;
    write_permit.phase_ = current.phase;
    write_permit.transaction_kind_ = current.transaction.kind;
    memcpy(write_permit.transaction_digest_,
           current.transaction.transaction_digest,
           sizeof(write_permit.transaction_digest_));
    return OtaJournalStatus::Ok;
}

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
OtaJournalStatus
AtomicOtaJournalStore::beginRescueValidationAfterCompatibility(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    const OtaTerminalReceipt &compatibility_receipt,
    OtaDurableAuthorityAcceptance &acceptance,
    VerifiedOtaTransaction &verified_transaction
) {
    OtaJournalTransaction transaction = {};
    const bool verified = verified_transaction.take(transaction);
    ScopedTransactionClear clear_transaction(transaction);
    const bool authorized = consumeDurableAuthorityAcceptance(
        acceptance, OtaAuthorityAcceptancePurpose::BeginRescueValidation,
        compatibility_receipt);
    if (!verified) return OtaJournalStatus::InvalidField;
    if (!authorized) {
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (recovered_from_corrupt_peer_) {
        return OtaJournalStatus::RepairRequired;
    }
    if (current.phase != OtaJournalPhase::None ||
        current.generation != compatibility_receipt.journal_generation + 1U ||
        compatibility_receipt.journal_generation == UINT64_MAX ||
        compatibility_receipt.phase != OtaJournalPhase::Confirmed ||
        compatibility_receipt.transaction_kind !=
            OtaTransactionKind::CompatibilityUpdate ||
        compatibility_receipt.target.state != OtaTerminalImageState::Valid ||
        compatibility_receipt.target.capability.role !=
            OtaImageRole::CompatibilityOperational ||
        !receiptIdentitySane(compatibility_receipt)) {
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    if (!validTransactionV2(transaction) ||
        transaction.kind != OtaTransactionKind::RescueValidation ||
        !transactionSourceMatchesReceiptImage(
            transaction, compatibility_receipt.target) ||
        !transactionRootMatchesReceipt(transaction, compatibility_receipt)) {
        return OtaJournalStatus::InvalidField;
    }
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord candidate = {};
    candidate.schema_version = kOtaJournalSchemaVersion;
    candidate.generation = current.generation + 1U;
    candidate.phase = OtaJournalPhase::ImageVerified;
    candidate.transaction = transaction;
    return commitCandidate(store, current, candidate);
}
#endif

OtaJournalStatus AtomicOtaJournalStore::beginTransactionAfterParkedRescue(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    const OtaTerminalReceipt &parked_receipt,
    OtaDurableAuthorityAcceptance &acceptance,
    VerifiedOtaTransaction &verified_transaction
) {
    OtaJournalTransaction transaction = {};
    const bool verified = verified_transaction.take(transaction);
    ScopedTransactionClear clear_transaction(transaction);
    const bool authorized = consumeDurableAuthorityAcceptance(
        acceptance,
        OtaAuthorityAcceptancePurpose::BeginParkedRescueMaintenance,
        parked_receipt);
    if (!verified) return OtaJournalStatus::InvalidField;
    if (!authorized) {
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (recovered_from_corrupt_peer_) {
        return OtaJournalStatus::RepairRequired;
    }
    const bool current_is_parked =
        current.phase == OtaJournalPhase::RescueParked &&
        terminalReceiptMatches(current, parked_receipt);
    const bool current_is_consumed_none =
        current.phase == OtaJournalPhase::None &&
        parked_receipt.journal_generation != UINT64_MAX &&
        current.generation == parked_receipt.journal_generation + 1U;
    if ((!current_is_parked && !current_is_consumed_none) ||
        parked_receipt.phase != OtaJournalPhase::RescueParked ||
        parked_receipt.transaction_kind !=
            OtaTransactionKind::RescueValidation ||
        parked_receipt.source.state != OtaTerminalImageState::Valid ||
        parked_receipt.target.state != OtaTerminalImageState::Valid ||
        !receiptIdentitySane(parked_receipt)) {
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    if (!validTransactionV2(transaction) ||
        transaction.kind !=
            OtaTransactionKind::EnterParkedRescueForMaintenance ||
        !transactionSourceMatchesReceiptImage(
            transaction, parked_receipt.source) ||
        !transactionTargetMatchesReceiptImage(
            transaction, parked_receipt.target) ||
        !transactionRootMatchesReceipt(transaction, parked_receipt) ||
        transaction.predecessor_receipt.journal_generation !=
            parked_receipt.journal_generation ||
        transaction.predecessor_receipt.phase != parked_receipt.phase ||
        transaction.predecessor_receipt.transaction_kind !=
            parked_receipt.transaction_kind ||
        !bytesEqual(transaction.predecessor_receipt.transaction_digest,
                    parked_receipt.transaction_digest,
                    sizeof(parked_receipt.transaction_digest))) {
        return OtaJournalStatus::InvalidField;
    }
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord candidate = {};
    candidate.schema_version = kOtaJournalSchemaVersion;
    candidate.generation = current.generation + 1U;
    candidate.phase = OtaJournalPhase::ImageVerified;
    candidate.transaction = transaction;
    if (current_is_parked && !parkedContinuationValid(current, candidate)) {
        return OtaJournalStatus::PhaseViolation;
    }
    return commitCandidate(store, current, candidate);
}

OtaJournalStatus
AtomicOtaJournalStore::beginTransactionAfterAcceptedParkedRescue(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    OtaDurableAuthorityAcceptance &acceptance,
    VerifiedOtaTransaction &transaction
) {
    OtaTerminalReceipt parked_receipt = {};
    if (acceptance.valid_) {
        parked_receipt = acceptance.accepted_receipt_;
    }
    const OtaJournalStatus status = beginTransactionAfterParkedRescue(
        store, current, parked_receipt, acceptance, transaction);
    CryptoProvider::secureZero(&parked_receipt, sizeof(parked_receipt));
    return status;
}

OtaJournalStatus AtomicOtaJournalStore::advance(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    OtaJournalPhase expected,
    OtaJournalPhase next
) {
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (recovered_from_corrupt_peer_) {
        return OtaJournalStatus::RepairRequired;
    }
    if (current.phase != expected || expected == OtaJournalPhase::None ||
        !transitionAllowed(current, next)) {
        return OtaJournalStatus::PhaseViolation;
    }
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord candidate = current;
    candidate.generation = current.generation + 1U;
    candidate.phase = next;
    return commitCandidate(store, current, candidate);
}

OtaJournalStatus AtomicOtaJournalStore::repairRedundancy(
    OtaJournalBlobStore &store,
    const OtaJournalRecord &current
) {
    invalidateVerifiedTerminalReceipts();
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (bound_store_ != &store) {
        enterQuarantine();
        return OtaJournalStatus::ReadbackFailure;
    }
    if (!recovered_from_corrupt_peer_ || !has_active_slot_) {
        return OtaJournalStatus::PhaseViolation;
    }

    const size_t active_index = storageIndex(active_slot_);
    const OtaJournalStorageSlot target_slot = otherSlot(active_slot_);
    const size_t target_index = storageIndex(target_slot);
    const OtaJournalStatus peer_status =
        verifyRecoverablePeerUnchanged(store, target_slot);
    if (peer_status != OtaJournalStatus::Ok) return peer_status;

    uint8_t expected_digest[32] = {};
    const size_t active_length = slot_lengths_[active_index];
    OtaJournalStatus hashed = hashImage(
        slot_images_[active_index], active_length, expected_digest);
    if (hashed != OtaJournalStatus::Ok) {
        CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
        enterQuarantine();
        return hashed;
    }

    const OtaJournalStorageStatus write_status = store.writeJournalSlot(
        target_slot, slot_images_[active_index], active_length);
    size_t readback_length = 0;
    const OtaJournalStorageStatus read_status = store.readJournalSlot(
        target_slot, readback_, sizeof(readback_), readback_length);
    uint8_t readback_digest[32] = {};
    hashed = read_status == OtaJournalStorageStatus::Ok &&
            readback_length == active_length
        ? hashImage(readback_, readback_length, readback_digest)
        : OtaJournalStatus::ReadbackFailure;
    OtaJournalRecord decoded = {};
    const bool exact = hashed == OtaJournalStatus::Ok &&
        bytesEqual(readback_, slot_images_[active_index],
                   active_length) &&
        bytesEqual(expected_digest, readback_digest,
                   sizeof(expected_digest)) &&
        decodeOtaJournal(readback_, readback_length, decoded) ==
            OtaJournalStatus::Ok &&
        decoded.generation == current.generation;
    CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
    CryptoProvider::secureZero(readback_digest, sizeof(readback_digest));
    if (write_status == OtaJournalStorageStatus::ResourceLimit) {
        enterQuarantine();
        return OtaJournalStatus::ResourceLimit;
    }
    if (write_status == OtaJournalStorageStatus::NotFound) {
        enterQuarantine();
        return OtaJournalStatus::IoFailure;
    }
    if (!exact) {
        enterQuarantine();
        if (read_status == OtaJournalStorageStatus::ResourceLimit ||
            write_status == OtaJournalStorageStatus::ResourceLimit) {
            return OtaJournalStatus::ResourceLimit;
        }
        if (read_status != OtaJournalStorageStatus::Ok ||
            write_status == OtaJournalStorageStatus::IoFailure ||
            write_status == OtaJournalStorageStatus::NotFound) {
            return OtaJournalStatus::IoFailure;
        }
        return hashed == OtaJournalStatus::HashFailure ||
                hashed == OtaJournalStatus::ResourceLimit
            ? hashed
            : OtaJournalStatus::ReadbackFailure;
    }

    // As with a normal commit, an ambiguous backend error is harmless only
    // after exact byte/hash/decode readback proves the intended value.
    memcpy(slot_images_[target_index], readback_, active_length);
    slot_lengths_[target_index] = active_length;
    recovered_from_corrupt_peer_ = false;
    recoverable_peer_length_ = 0;
    return OtaJournalStatus::Ok;
}

OtaJournalStatus AtomicOtaJournalStore::resetAfterObservedRollback(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    OtaRollbackProof &proof
) {
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) {
        proof.clear();
        return matches;
    }
    const bool valid_phase =
        current.phase == OtaJournalPhase::BootSelected ||
        current.phase == OtaJournalPhase::RunningPending ||
        current.phase == OtaJournalPhase::HealthPassed;
    const bool proof_matches = rollbackProofMatches(current, proof);
    proof.clear();
    if (!valid_phase ||
        (current.schema_version == kOtaJournalSchemaVersion &&
         current.transaction.kind ==
            OtaTransactionKind::RescueToOperational)) {
        return OtaJournalStatus::PhaseViolation;
    }
    if (!proof_matches) {
        return OtaJournalStatus::RollbackProofMismatch;
    }
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord candidate = {};
    initializeOtaJournalNone(candidate);
    candidate.generation = current.generation + 1U;
    return commitCandidate(store, current, candidate);
}

OtaJournalStatus AtomicOtaJournalStore::parkRescueAfterOperationalRollback(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    OtaRollbackProof &proof
) {
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) {
        proof.clear();
        return matches;
    }
    if (recovered_from_corrupt_peer_) {
        proof.clear();
        return OtaJournalStatus::RepairRequired;
    }
    const bool proof_matches = rollbackProofMatches(current, proof);
    proof.clear();
    if (current.schema_version != kOtaJournalSchemaVersion ||
        current.transaction.kind !=
            OtaTransactionKind::RescueToOperational ||
        (current.phase != OtaJournalPhase::BootSelected &&
         current.phase != OtaJournalPhase::RunningPending &&
         current.phase != OtaJournalPhase::HealthPassed)) {
        return OtaJournalStatus::PhaseViolation;
    }
    if (!proof_matches) {
        return OtaJournalStatus::RollbackProofMismatch;
    }
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord candidate = current;
    candidate.generation = current.generation + 1U;
    candidate.phase = OtaJournalPhase::RescueRecoveryMaintenance;
    return commitCandidate(store, current, candidate);
}

OtaJournalStatus AtomicOtaJournalStore::parkRescueAfterSourceReturnRollback(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    OtaRescueReturnRecoveryProof &proof
) {
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) {
        proof.clear();
        return matches;
    }
    if (recovered_from_corrupt_peer_) {
        proof.clear();
        return OtaJournalStatus::RepairRequired;
    }
    const bool proof_matches = sourceReturnRecoveryProofMatches(
        current, proof);
    proof.clear();
    if (current.schema_version != kOtaJournalSchemaVersion ||
        current.phase != OtaJournalPhase::RescueReturnPrepared ||
        current.transaction.kind != OtaTransactionKind::RescueValidation) {
        return OtaJournalStatus::PhaseViolation;
    }
    if (!proof_matches) {
        return OtaJournalStatus::RollbackProofMismatch;
    }
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord candidate = current;
    candidate.generation = current.generation + 1U;
    candidate.phase = OtaJournalPhase::RescueReturnRecoveryMaintenance;
    return commitCandidate(store, current, candidate);
}

OtaJournalStatus AtomicOtaJournalStore::resetAfterConfirmed(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    const OtaConfirmedResetProof &proof
) {
    (void)store;
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (recovered_from_corrupt_peer_) {
        return OtaJournalStatus::RepairRequired;
    }
    if (!confirmedResetProofMatches(current, proof)) {
        return OtaJournalStatus::ConfirmedProofMismatch;
    }
    // Schema-2 receipt consumption requires a typed terminal receipt. Keeping
    // this source-compatible overload fail-closed prevents old callers from
    // bypassing Compatibility/Rescue authority acknowledgement.
    return OtaJournalStatus::ReceiptAcknowledgementMismatch;
}

OtaJournalStatus AtomicOtaJournalStore::consumeTerminalReceipt(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    VerifiedOtaTerminalReceipt &verified
) {
    OtaTerminalReceipt receipt = {};
    uint64_t boot_session_nonce = 0;
    uint64_t observation_sequence = 0;
    const bool verified_terminal = verified.take(
        receipt, boot_session_nonce, observation_sequence);
    (void)boot_session_nonce;
    (void)observation_sequence;
    struct ReceiptClear {
        OtaTerminalReceipt &receipt;
        ~ReceiptClear() {
            CryptoProvider::secureZero(&receipt, sizeof(receipt));
        }
    } clear_receipt{receipt};
    if (!verified_terminal) {
        return OtaJournalStatus::ReceiptProofMismatch;
    }
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (recovered_from_corrupt_peer_) {
        return OtaJournalStatus::RepairRequired;
    }
    if (current.phase != OtaJournalPhase::Confirmed ||
        current.transaction.kind !=
            OtaTransactionKind::OperationalUpdate ||
        current.transaction.target_capability.role !=
            OtaImageRole::V5Operational ||
        !terminalReceiptMatches(current, receipt)) {
        return OtaJournalStatus::ReceiptProofMismatch;
    }
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord candidate = {};
    initializeOtaJournalNone(candidate);
    candidate.generation = current.generation + 1U;
    return commitCandidate(store, current, candidate);
}

OtaJournalStatus AtomicOtaJournalStore::consumeTerminalReceipt(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    const OtaTerminalReceipt &receipt,
    OtaDurableAuthorityAcceptance &acceptance
) {
    const bool authorized = consumeDurableAuthorityAcceptance(
        acceptance, OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
        receipt);
    if (!authorized) {
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (recovered_from_corrupt_peer_) {
        return OtaJournalStatus::RepairRequired;
    }
    const bool durable_terminal =
        (current.phase == OtaJournalPhase::Confirmed &&
         current.transaction.kind !=
            OtaTransactionKind::OperationalUpdate) ||
        (current.phase == OtaJournalPhase::RescueParked &&
         current.transaction.kind == OtaTransactionKind::RescueValidation);
    if (!durable_terminal || !terminalReceiptMatches(current, receipt)) {
        return OtaJournalStatus::ReceiptProofMismatch;
    }
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord candidate = {};
    initializeOtaJournalNone(candidate);
    candidate.generation = current.generation + 1U;
    return commitCandidate(store, current, candidate);
}

OtaJournalStatus AtomicOtaJournalStore::beginTransactionAfterRescueMaintenance(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    const OtaTerminalReceipt &maintenance_receipt,
    OtaDurableAuthorityAcceptance &acceptance,
    VerifiedOtaTransaction &verified_transaction,
    OtaTargetWriteIntentPermit &permit
) {
    ScopedAtomicPrivateWorkingFrame<
        OtaRescueToOperationalIntentWorkingFrame, 2048> private_frame(
            private_working_storage_, private_working_in_use_);
    if (!private_frame.valid()) return OtaJournalStatus::ResourceLimit;
    OtaRescueToOperationalIntentWorkingFrame &frame = private_frame.get();
    permit.clear();
    outstanding_target_write_intent_serial_ = 0;
    OtaJournalTransaction &transaction = frame.transaction;
    const bool verified = verified_transaction.take(transaction);
    ScopedTransactionClear clear_transaction(transaction);
    const bool authorized = consumeDurableAuthorityAcceptance(
        acceptance, OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
        maintenance_receipt);
    if (!verified) return OtaJournalStatus::InvalidField;
    if (!authorized) {
        return OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (recovered_from_corrupt_peer_) {
        return OtaJournalStatus::RepairRequired;
    }
    const bool current_is_maintenance =
        (current.phase == OtaJournalPhase::RescueMaintenance ||
         current.phase == OtaJournalPhase::RescueRecoveryMaintenance ||
         current.phase ==
            OtaJournalPhase::RescueReturnRecoveryMaintenance) &&
        terminalReceiptMatches(current, maintenance_receipt);
    const OtaReceiptLink &predecessor =
        transaction.predecessor_receipt;
    const bool receipt_link_exact =
        predecessor.journal_generation ==
            maintenance_receipt.journal_generation &&
        predecessor.phase == maintenance_receipt.phase &&
        predecessor.transaction_kind ==
            maintenance_receipt.transaction_kind &&
        bytesEqual(predecessor.transaction_digest,
                   maintenance_receipt.transaction_digest,
                   sizeof(predecessor.transaction_digest));
    if (!current_is_maintenance || !receipt_link_exact ||
        !receiptIdentitySane(maintenance_receipt)) {
        return OtaJournalStatus::ReceiptProofMismatch;
    }
    if (!validTransactionV2(transaction) ||
        transaction.kind != OtaTransactionKind::RescueToOperational) {
        return OtaJournalStatus::InvalidField;
    }
    if (target_write_intent_serial_ == UINT64_MAX ||
        current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord &candidate = frame.candidate;
    candidate.schema_version = kOtaJournalSchemaVersion;
    candidate.generation = current.generation + 1U;
    candidate.phase = OtaJournalPhase::TargetWriteIntent;
    candidate.transaction = transaction;
    if (!maintenanceContinuationValid(current, candidate)) {
        return OtaJournalStatus::PhaseViolation;
    }
    const OtaJournalStatus committed =
        commitCandidate(store, current, candidate);
    if (committed != OtaJournalStatus::Ok) return committed;
    ++target_write_intent_serial_;
    outstanding_target_write_intent_serial_ =
        target_write_intent_serial_;
    permit.valid_ = true;
    permit.issuer_ = this;
    permit.store_ = &store;
    permit.issuer_serial_ = target_write_intent_serial_;
    permit.journal_observation_serial_ = observation_serial_;
    permit.journal_generation_ = current.generation;
    permit.phase_ = current.phase;
    permit.transaction_kind_ = current.transaction.kind;
    memcpy(permit.transaction_digest_,
           current.transaction.transaction_digest,
           sizeof(permit.transaction_digest_));
    return OtaJournalStatus::Ok;
}

OtaJournalStatus AtomicOtaJournalStore::completeTargetWriteIntent(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    OtaTargetWriteIntentPermit &permit,
    const OtaTargetWriteReadbackEvidence &readback
) {
    const bool owns_current = permit.valid_ && permit.issuer_ == this &&
        permit.store_ == &store &&
        permit.issuer_serial_ != 0 &&
        permit.issuer_serial_ == outstanding_target_write_intent_serial_;
    if (owns_current) outstanding_target_write_intent_serial_ = 0;
    const bool envelope_exact = owns_current && loaded_ && !quarantined_ &&
        !recovered_from_corrupt_peer_ && bound_store_ == &store &&
        permit.journal_observation_serial_ == observation_serial_ &&
        permit.journal_generation_ == current.generation &&
        permit.phase_ == current.phase &&
        permit.transaction_kind_ == current.transaction.kind &&
        ((current.phase == OtaJournalPhase::TargetWriteIntent &&
          current.transaction.kind ==
            OtaTransactionKind::RescueToOperational) ||
         (current.phase ==
            OtaJournalPhase::RescueValidationTargetWriteIntent &&
          current.transaction.kind == OtaTransactionKind::RescueValidation)) &&
        bytesEqual(permit.transaction_digest_,
                   current.transaction.transaction_digest,
                   sizeof(permit.transaction_digest_));
    permit.clear();
    if (!envelope_exact) {
        return recovered_from_corrupt_peer_
            ? OtaJournalStatus::RepairRequired
            : OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    const OtaJournalTransaction &transaction = current.transaction;
    const bool readback_exact =
        otaPartitionIdentityEqual(readback.partition,
                                  transaction.target_partition) &&
        readback.image_length == transaction.target_image_size &&
        bytesEqual(readback.image_sha256,
                   transaction.target_image_digest,
                   sizeof(readback.image_sha256)) &&
        readback.software_version == transaction.target_software_version &&
        readback.secure_version == transaction.target_secure_version &&
        bindingEqual(readback.capability, transaction.target_capability);
    if (!readback_exact) return OtaJournalStatus::ReadbackFailure;
    if (current.generation == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    OtaJournalRecord candidate = current;
    candidate.generation = current.generation + 1U;
    candidate.phase = OtaJournalPhase::ImageVerified;
    if (!transitionAllowed(current, candidate.phase)) {
        return OtaJournalStatus::PhaseViolation;
    }
    return commitCandidate(store, current, candidate);
}

OtaJournalStatus AtomicOtaJournalStore::revokeTargetWriteIntentPermit(
    OtaTargetWriteIntentPermit &permit
) {
    const bool owns_current = permit.valid_ && permit.issuer_ == this &&
        permit.issuer_serial_ != 0 &&
        permit.issuer_serial_ == outstanding_target_write_intent_serial_;
    if (owns_current) outstanding_target_write_intent_serial_ = 0;
    permit.clear();
    return owns_current ? OtaJournalStatus::Ok
                        : OtaJournalStatus::ReceiptAcknowledgementMismatch;
}

OtaJournalStatus AtomicOtaJournalStore::resumeTargetWriteIntent(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    OtaTargetWriteRetryPermit &retry,
    OtaTargetWriteIntentPermit &permit
) {
    permit.clear();
    outstanding_target_write_intent_serial_ = 0;
    const OtaReceiptLink &current_predecessor =
        current.transaction.predecessor_receipt;
    const bool retry_exact = retry.valid_ &&
        retry.authority_issuer_ != nullptr &&
        retry.journal_issuer_ == this && retry.store_ == &store &&
        loaded_ && !quarantined_ && !recovered_from_corrupt_peer_ &&
        bound_store_ == &store &&
        retry.journal_observation_serial_ == observation_serial_ &&
        retry.journal_generation_ == current.generation &&
        current.phase == OtaJournalPhase::TargetWriteIntent &&
        current.transaction.kind == OtaTransactionKind::RescueToOperational &&
        retry.predecessor_receipt_.journal_generation ==
            current_predecessor.journal_generation &&
        retry.predecessor_receipt_.phase == current_predecessor.phase &&
        retry.predecessor_receipt_.transaction_kind ==
            current_predecessor.transaction_kind &&
        bytesEqual(retry.predecessor_receipt_.transaction_digest,
                   current_predecessor.transaction_digest,
                   sizeof(current_predecessor.transaction_digest)) &&
        bytesEqual(retry.transaction_digest_,
                   current.transaction.transaction_digest,
                   sizeof(retry.transaction_digest_));
    retry.clear();
    if (!retry_exact) {
        return recovered_from_corrupt_peer_
            ? OtaJournalStatus::RepairRequired
            : OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    const OtaJournalStatus physical = verifyActiveSlotUnchanged(store);
    if (physical != OtaJournalStatus::Ok) return physical;
    if (target_write_intent_serial_ == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    ++target_write_intent_serial_;
    outstanding_target_write_intent_serial_ = target_write_intent_serial_;
    permit.valid_ = true;
    permit.issuer_ = this;
    permit.store_ = &store;
    permit.issuer_serial_ = target_write_intent_serial_;
    permit.journal_observation_serial_ = observation_serial_;
    permit.journal_generation_ = current.generation;
    permit.phase_ = current.phase;
    permit.transaction_kind_ = current.transaction.kind;
    memcpy(permit.transaction_digest_,
           current.transaction.transaction_digest,
           sizeof(permit.transaction_digest_));
    return OtaJournalStatus::Ok;
}

bool AtomicOtaJournalStore::targetWriteIntentPermitMatches(
    const OtaTargetWriteIntentPermit &permit,
    OtaJournalBlobStore &store,
    const OtaJournalRecord &current
) {
    const bool phase_kind_exact =
        (current.phase == OtaJournalPhase::TargetWriteIntent &&
         current.transaction.kind ==
            OtaTransactionKind::RescueToOperational) ||
        (current.phase ==
             OtaJournalPhase::RescueValidationTargetWriteIntent &&
         current.transaction.kind == OtaTransactionKind::RescueValidation);
    const bool envelope_exact = permit.valid_ && permit.issuer_ == this &&
        permit.store_ == &store && permit.issuer_serial_ != 0 &&
        permit.issuer_serial_ == outstanding_target_write_intent_serial_ &&
        loaded_ && !quarantined_ && !recovered_from_corrupt_peer_ &&
        bound_store_ == &store &&
        permit.journal_observation_serial_ == observation_serial_ &&
        permit.journal_generation_ == current.generation &&
        permit.phase_ == current.phase &&
        permit.transaction_kind_ == current.transaction.kind &&
        bytesEqual(permit.transaction_digest_,
                   current.transaction.transaction_digest,
                   sizeof(permit.transaction_digest_)) &&
        phase_kind_exact;
    if (!envelope_exact || currentMatchesLoaded(current) !=
            OtaJournalStatus::Ok) {
        return false;
    }
    return verifyActiveSlotUnchanged(store) == OtaJournalStatus::Ok;
}

OtaJournalStatus
AtomicOtaJournalStore::sealRescueValidationWriteRetryPermit(
    TrustedRole1MigrationPlanCoordinator &issuer,
    OtaJournalBlobStore &store,
    const OtaJournalRecord &current,
    const uint8_t expected_transaction_digest[32],
    RescueValidationWriteRetryPermit &permit
) {
    permit.clear();
    if (expected_transaction_digest == nullptr) {
        return OtaJournalStatus::InvalidField;
    }
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    if (!loaded_ || quarantined_ || recovered_from_corrupt_peer_ ||
        bound_store_ != &store ||
        current.phase !=
            OtaJournalPhase::RescueValidationTargetWriteIntent ||
        current.transaction.kind != OtaTransactionKind::RescueValidation ||
        !bytesEqual(current.transaction.transaction_digest,
                    expected_transaction_digest,
                    sizeof(current.transaction.transaction_digest))) {
        return recovered_from_corrupt_peer_
            ? OtaJournalStatus::RepairRequired
            : OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    const OtaJournalStatus physical = verifyActiveSlotUnchanged(store);
    if (physical != OtaJournalStatus::Ok) return physical;
    permit.valid_ = true;
    permit.issuer_ = &issuer;
    permit.journal_issuer_ = this;
    permit.store_ = &store;
    permit.journal_observation_serial_ = observation_serial_;
    permit.journal_generation_ = current.generation;
    memcpy(permit.transaction_digest_, expected_transaction_digest,
           sizeof(permit.transaction_digest_));
    return OtaJournalStatus::Ok;
}

OtaJournalStatus
AtomicOtaJournalStore::resumeRescueValidationTargetWriteIntent(
    OtaJournalBlobStore &store,
    OtaJournalRecord &current,
    RescueValidationWriteRetryPermit &retry,
    OtaTargetWriteIntentPermit &permit
) {
    permit.clear();
    outstanding_target_write_intent_serial_ = 0;
    const bool retry_exact = retry.valid_ && retry.issuer_ != nullptr &&
        retry.journal_issuer_ == this && retry.store_ == &store &&
        loaded_ && !quarantined_ && !recovered_from_corrupt_peer_ &&
        bound_store_ == &store &&
        retry.journal_observation_serial_ == observation_serial_ &&
        retry.journal_generation_ == current.generation &&
        current.phase ==
            OtaJournalPhase::RescueValidationTargetWriteIntent &&
        current.transaction.kind == OtaTransactionKind::RescueValidation &&
        bytesEqual(retry.transaction_digest_,
                   current.transaction.transaction_digest,
                   sizeof(retry.transaction_digest_));
    retry.clear();
    if (!retry_exact) {
        return recovered_from_corrupt_peer_
            ? OtaJournalStatus::RepairRequired
            : OtaJournalStatus::ReceiptAcknowledgementMismatch;
    }
    const OtaJournalStatus matches = currentMatchesLoaded(current);
    if (matches != OtaJournalStatus::Ok) return matches;
    const OtaJournalStatus physical = verifyActiveSlotUnchanged(store);
    if (physical != OtaJournalStatus::Ok) return physical;
    if (target_write_intent_serial_ == UINT64_MAX) {
        return OtaJournalStatus::GenerationExhausted;
    }
    ++target_write_intent_serial_;
    outstanding_target_write_intent_serial_ = target_write_intent_serial_;
    permit.valid_ = true;
    permit.issuer_ = this;
    permit.store_ = &store;
    permit.issuer_serial_ = target_write_intent_serial_;
    permit.journal_observation_serial_ = observation_serial_;
    permit.journal_generation_ = current.generation;
    permit.phase_ = current.phase;
    permit.transaction_kind_ = current.transaction.kind;
    memcpy(permit.transaction_digest_,
           current.transaction.transaction_digest,
           sizeof(permit.transaction_digest_));
    return OtaJournalStatus::Ok;
}

bool AtomicOtaJournalStore::loaded() const { return loaded_; }
bool AtomicOtaJournalStore::quarantined() const { return quarantined_; }
bool AtomicOtaJournalStore::hasActiveSlot() const { return has_active_slot_; }
bool AtomicOtaJournalStore::recoveredFromCorruptPeer() const {
    return recovered_from_corrupt_peer_;
}
OtaJournalStorageSlot AtomicOtaJournalStore::activeSlot() const {
    return active_slot_;
}
uint64_t AtomicOtaJournalStore::observationSerial() const {
    return observation_serial_;
}

} // namespace production
} // namespace rangelink
