#include "rangelink_production/lan_receipt_journal.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "protocol_contract.hpp"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kMagic[4] = {'R', 'L', 'R', 'J'};
constexpr size_t kTransitionOffset = 40;
constexpr size_t kTransitionIdOffset = kTransitionOffset;
constexpr size_t kTransitionHashOffset = 56;
constexpr size_t kTransitionControllerEpochOffset = 88;
constexpr size_t kTransitionControllerGenerationOffset = 96;
constexpr size_t kTransitionBoardEpochOffset = 104;
constexpr size_t kTransitionKeyIdOffset = 112;
constexpr size_t kTransitionCredentialGenerationOffset = 116;
constexpr size_t kTransitionReceiptEpochOffset = 120;
constexpr size_t kTransitionBaselineMinorOffset = 128;
constexpr size_t kTransitionTargetMinorOffset = 129;
constexpr size_t kEntryOffset = 160;
constexpr size_t kEntryBytes = 92;
constexpr size_t kMaintenanceOffset =
    kEntryOffset + kLanReceiptJournalCapacity * kEntryBytes;
constexpr size_t kMaintenanceReceiveSequenceOffset = kMaintenanceOffset;
constexpr size_t kMaintenanceAdmissionOffset = kMaintenanceOffset + 8U;
constexpr size_t kMaintenanceAdmissionBytes = 312U;
constexpr size_t kDigestOffset = kLanReceiptJournalEncodedBytes - 36U;
constexpr size_t kCrcOffset = kLanReceiptJournalEncodedBytes - 4U;

static_assert(kEntryOffset + kLanReceiptJournalCapacity * kEntryBytes <=
                  kMaintenanceOffset,
              "LAN receipt journal layout exceeds fixed image");
static_assert(kMaintenanceAdmissionOffset + kMaintenanceAdmissionBytes <=
                  kDigestOffset,
              "LAN maintenance admission exceeds fixed image");
static_assert(kLanReceiptJournalCapacity ==
                  rangelink::protocol::kLanMaxReceiptWalEntries,
              "LAN receipt WAL capacity drifted from the protocol");
static_assert(rangelink::protocol::
                  kLanMaxActiveUpgradeTransitionsPerCredential == 1,
              "journal supports exactly one active upgrade transaction");
static_assert(kTransitionTargetMinorOffset < kEntryOffset,
              "LAN upgrade descriptor overlaps receipt entries");

class ScopedScratchScrub final {
public:
    ScopedScratchScrub(
        uint8_t *images,
        size_t image_bytes,
        LanReceiptJournalRecord &record
    ) : images_(images), image_bytes_(image_bytes), record_(record) {}

    ~ScopedScratchScrub() {
        CryptoProvider::secureZero(images_, image_bytes_);
        clearLanReceiptJournalRecord(record_);
    }

    ScopedScratchScrub(const ScopedScratchScrub &) = delete;
    ScopedScratchScrub &operator=(const ScopedScratchScrub &) = delete;

private:
    uint8_t *images_;
    size_t image_bytes_;
    LanReceiptJournalRecord &record_;
};

bool bytesZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return false;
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

bool knownOperation(LanReceiptOperationKind kind) {
    return kind == LanReceiptOperationKind::RegistrationDecision ||
        kind == LanReceiptOperationKind::ThresholdSet;
}

bool knownStage(LanReceiptStage stage) {
    return stage == LanReceiptStage::WitnessedNotApplied ||
        stage == LanReceiptStage::Applying ||
        stage == LanReceiptStage::Applied;
}

bool resultZero(const LanReceiptAppliedResult &result) {
    return !result.valid && result.record_index == 0 &&
        result.resulting_state == PersistentRegistrationState::Unregistered &&
        !result.resulting_deleted && result.status_generation == 0 &&
        result.credential_generation == 0 && result.board_revision == 0 &&
        result.policy_revision == 0 && result.threshold_mm == 0;
}

bool validAppliedResult(const LanReceiptAppliedResult &result) {
    return result.valid &&
        result.record_index < kPersistentRegistrationCapacity &&
        result.resulting_state !=
            PersistentRegistrationState::Unregistered &&
        static_cast<uint8_t>(result.resulting_state) <=
            static_cast<uint8_t>(PersistentRegistrationState::Revoked) &&
        result.status_generation != 0 && result.board_revision != 0 &&
        result.policy_revision != 0 &&
        result.threshold_mm <= 30000 &&
        (!result.resulting_deleted ||
         result.resulting_state == PersistentRegistrationState::Revoked) &&
        (result.resulting_state != PersistentRegistrationState::Approved ||
         result.threshold_mm >= 100);
}

bool resultEqual(
    const LanReceiptAppliedResult &left,
    const LanReceiptAppliedResult &right
) {
    return left.valid == right.valid &&
        left.record_index == right.record_index &&
        left.resulting_state == right.resulting_state &&
        left.resulting_deleted == right.resulting_deleted &&
        left.status_generation == right.status_generation &&
        left.credential_generation == right.credential_generation &&
        left.board_revision == right.board_revision &&
        left.policy_revision == right.policy_revision &&
        left.threshold_mm == right.threshold_mm;
}

bool transitionZero(const LanUpgradeTransitionDescriptor &transition) {
    return !transition.valid &&
        core::fixedBytesAreZero(transition.transition_id) &&
        bytesZero(transition.transition_hash,
                  sizeof(transition.transition_hash)) &&
        transition.controller_epoch == 0 &&
        transition.controller_generation == 0 &&
        transition.board_epoch == 0 && transition.key_id == 0 &&
        transition.credential_generation == 0 &&
        transition.receipt_epoch == 0 && transition.baseline_minor == 0 &&
        transition.target_minor == 0;
}

bool transitionValid(const LanUpgradeTransitionDescriptor &transition) {
    return transition.valid &&
        !core::fixedBytesAreZero(transition.transition_id) &&
        !bytesZero(transition.transition_hash,
                   sizeof(transition.transition_hash)) &&
        transition.controller_epoch != 0 &&
        transition.controller_generation != 0 &&
        transition.board_epoch != 0 && transition.key_id != 0 &&
        transition.credential_generation != 0 &&
        transition.receipt_epoch == transition.board_epoch &&
        transition.baseline_minor == rangelink::protocol::kLanBaselineMinor &&
        transition.target_minor == rangelink::protocol::kLanCurrentMinor;
}

bool transitionEqual(
    const LanUpgradeTransitionDescriptor &left,
    const LanUpgradeTransitionDescriptor &right
) {
    return left.valid == right.valid &&
        core::fixedBytesEqual(left.transition_id, right.transition_id) &&
        bytesEqual(left.transition_hash, right.transition_hash,
                   sizeof(left.transition_hash)) &&
        left.controller_epoch == right.controller_epoch &&
        left.controller_generation == right.controller_generation &&
        left.board_epoch == right.board_epoch &&
        left.key_id == right.key_id &&
        left.credential_generation == right.credential_generation &&
        left.receipt_epoch == right.receipt_epoch &&
        left.baseline_minor == right.baseline_minor &&
        left.target_minor == right.target_minor;
}

bool knownMaintenanceOperation(LanMaintenanceOperationKind kind) {
    return kind == LanMaintenanceOperationKind::MigrationOpen ||
        kind == LanMaintenanceOperationKind::MigrationCutover;
}

bool knownMaintenanceStage(LanMaintenanceAdmissionStage stage) {
    return stage == LanMaintenanceAdmissionStage::AdmittedPending ||
        stage == LanMaintenanceAdmissionStage::OpenHandoffCommitted ||
        stage == LanMaintenanceAdmissionStage::CutoverTerminal ||
        stage == LanMaintenanceAdmissionStage::AbortedNotApplied;
}

bool maintenanceTerminalStageMatchesKind(
    LanMaintenanceOperationKind kind,
    LanMaintenanceAdmissionStage stage
) {
    return stage == LanMaintenanceAdmissionStage::AdmittedPending ||
        stage == LanMaintenanceAdmissionStage::AbortedNotApplied ||
        (kind == LanMaintenanceOperationKind::MigrationOpen &&
         stage == LanMaintenanceAdmissionStage::OpenHandoffCommitted) ||
        (kind == LanMaintenanceOperationKind::MigrationCutover &&
         stage == LanMaintenanceAdmissionStage::CutoverTerminal);
}

bool maintenanceAdmissionZero(const LanMaintenanceAdmission &admission) {
    return !admission.occupied &&
        admission.operation_kind ==
            static_cast<LanMaintenanceOperationKind>(0) &&
        admission.stage ==
            static_cast<LanMaintenanceAdmissionStage>(0) &&
        !admission.downstream_anchor_present &&
        admission.request_sequence == 0 &&
        admission.pre_storage_generation == 0 &&
        admission.pre_application_receive_sequence == 0 &&
        admission.pre_application_transmit_sequence == 0 &&
        core::fixedBytesAreZero(admission.message_id) &&
        core::fixedBytesAreZero(admission.campaign_operation_id) &&
        core::fixedBytesAreZero(admission.attempt_operation_id) &&
        core::fixedBytesAreZero(admission.board_id) &&
        core::fixedBytesAreZero(admission.pairing_credential_id) &&
        core::fixedBytesAreZero(admission.session_nonce) &&
        admission.key_id == 0 && admission.credential_generation == 0 &&
        admission.credential_epoch == 0 &&
        bytesZero(admission.canonical_request_hash,
                  sizeof(admission.canonical_request_hash)) &&
        bytesZero(admission.artifact_hash,
                  sizeof(admission.artifact_hash)) &&
        bytesZero(admission.pre_persistent_state_hash,
                  sizeof(admission.pre_persistent_state_hash)) &&
        bytesZero(admission.downstream_anchor_hash,
                  sizeof(admission.downstream_anchor_hash)) &&
        bytesZero(admission.downstream_commit_hash,
                  sizeof(admission.downstream_commit_hash));
}

bool maintenanceAdmissionValid(
    const LanMaintenanceAdmission &admission,
    uint64_t receipt_epoch,
    uint64_t next_receive_sequence
) {
    return admission.occupied &&
        knownMaintenanceOperation(admission.operation_kind) &&
        knownMaintenanceStage(admission.stage) &&
        maintenanceTerminalStageMatchesKind(
            admission.operation_kind, admission.stage) &&
        admission.request_sequence != 0 &&
        admission.request_sequence < UINT64_MAX - 1U &&
        admission.request_sequence < next_receive_sequence &&
        admission.pre_storage_generation != 0 &&
        admission.pre_storage_generation != UINT64_MAX &&
        admission.pre_application_receive_sequence != 0 &&
        admission.pre_application_transmit_sequence != 0 &&
        !core::fixedBytesAreZero(admission.message_id) &&
        core::fixedBytesEqual(admission.message_id,
                              admission.attempt_operation_id) &&
        !core::fixedBytesAreZero(admission.campaign_operation_id) &&
        !core::fixedBytesEqual(admission.campaign_operation_id,
                               admission.attempt_operation_id) &&
        !core::fixedBytesAreZero(admission.board_id) &&
        !core::fixedBytesAreZero(admission.pairing_credential_id) &&
        !core::fixedBytesAreZero(admission.session_nonce) &&
        admission.key_id != 0 && admission.credential_generation != 0 &&
        admission.credential_epoch == receipt_epoch &&
        !bytesZero(admission.canonical_request_hash,
                   sizeof(admission.canonical_request_hash)) &&
        !bytesZero(admission.artifact_hash,
                   sizeof(admission.artifact_hash)) &&
        !bytesZero(admission.pre_persistent_state_hash,
                   sizeof(admission.pre_persistent_state_hash)) &&
        (admission.downstream_anchor_present ==
            !bytesZero(admission.downstream_anchor_hash,
                       sizeof(admission.downstream_anchor_hash))) &&
        ((admission.stage ==
              LanMaintenanceAdmissionStage::OpenHandoffCommitted ||
          admission.stage ==
              LanMaintenanceAdmissionStage::CutoverTerminal) ==
            !bytesZero(admission.downstream_commit_hash,
                       sizeof(admission.downstream_commit_hash)));
}

bool maintenanceRequestIdentityEqual(
    const LanMaintenanceAdmission &left,
    const LanMaintenanceAdmission &right
) {
    return left.occupied == right.occupied &&
        left.operation_kind == right.operation_kind &&
        left.downstream_anchor_present ==
            right.downstream_anchor_present &&
        left.request_sequence == right.request_sequence &&
        left.pre_storage_generation == right.pre_storage_generation &&
        left.pre_application_receive_sequence ==
            right.pre_application_receive_sequence &&
        left.pre_application_transmit_sequence ==
            right.pre_application_transmit_sequence &&
        core::fixedBytesEqual(left.message_id, right.message_id) &&
        core::fixedBytesEqual(left.campaign_operation_id,
                              right.campaign_operation_id) &&
        core::fixedBytesEqual(left.attempt_operation_id,
                              right.attempt_operation_id) &&
        core::fixedBytesEqual(left.board_id, right.board_id) &&
        core::fixedBytesEqual(left.pairing_credential_id,
                              right.pairing_credential_id) &&
        core::fixedBytesEqual(left.session_nonce, right.session_nonce) &&
        left.key_id == right.key_id &&
        left.credential_generation == right.credential_generation &&
        left.credential_epoch == right.credential_epoch &&
        bytesEqual(left.canonical_request_hash,
                   right.canonical_request_hash,
                   sizeof(left.canonical_request_hash)) &&
        bytesEqual(left.artifact_hash, right.artifact_hash,
                   sizeof(left.artifact_hash)) &&
        bytesEqual(left.pre_persistent_state_hash,
                   right.pre_persistent_state_hash,
                   sizeof(left.pre_persistent_state_hash)) &&
        bytesEqual(left.downstream_anchor_hash,
                   right.downstream_anchor_hash,
                   sizeof(left.downstream_anchor_hash));
}

bool maintenanceAdmissionPending(const LanReceiptJournalRecord &record) {
    return record.maintenance_admission.occupied &&
        record.maintenance_admission.stage ==
            LanMaintenanceAdmissionStage::AdmittedPending;
}

bool validRecord(const LanReceiptJournalRecord &record) {
    if (record.schema_version != kLanReceiptJournalSchemaVersion ||
        record.generation == 0 || record.receipt_epoch == 0 ||
        record.receipt_generation == 0) {
        return false;
    }
    if (record.next_maintenance_receive_sequence == 0 ||
        (!record.maintenance_admission.occupied &&
         !maintenanceAdmissionZero(record.maintenance_admission)) ||
        (record.maintenance_admission.occupied &&
         !maintenanceAdmissionValid(
             record.maintenance_admission, record.receipt_epoch,
             record.next_maintenance_receive_sequence))) {
        return false;
    }
    if (record.minor_state == LanMinorTransitionState::ActiveBaseline) {
        if (record.selected_minor != 0 ||
            !transitionZero(record.upgrade_transition)) return false;
    } else if (record.minor_state ==
                   LanMinorTransitionState::PreparedTarget) {
        if (record.selected_minor != 1 ||
            !transitionValid(record.upgrade_transition) ||
            record.upgrade_transition.receipt_epoch !=
                record.receipt_epoch) {
            return false;
        }
    } else if (record.minor_state ==
                   LanMinorTransitionState::ActiveTarget) {
        if (record.selected_minor != 1 ||
            !transitionValid(record.upgrade_transition) ||
            record.upgrade_transition.receipt_epoch !=
                record.receipt_epoch) return false;
    } else {
        return false;
    }
    if (record.minor_state != LanMinorTransitionState::ActiveBaseline &&
        !record.baseline_compatibility_established) {
        return false;
    }

    for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
        const LanReceiptJournalEntry &entry = record.entries[index];
        if (!entry.occupied) {
            if (entry.operation_kind !=
                    static_cast<LanReceiptOperationKind>(0) ||
                entry.stage != static_cast<LanReceiptStage>(0) ||
                !core::fixedBytesAreZero(entry.operation_id) ||
                !bytesZero(entry.operation_hash,
                           sizeof(entry.operation_hash)) ||
                entry.reported_generation != 0 ||
                !resultZero(entry.result)) return false;
            continue;
        }
        if (record.minor_state != LanMinorTransitionState::ActiveTarget) {
            return false;
        }
        if (!knownOperation(entry.operation_kind) ||
            !knownStage(entry.stage) ||
            core::fixedBytesAreZero(entry.operation_id) ||
            bytesZero(entry.operation_hash, sizeof(entry.operation_hash)) ||
            entry.reported_generation > record.receipt_generation) {
            return false;
        }
        if (entry.stage == LanReceiptStage::Applied) {
            if (!validAppliedResult(entry.result) ||
                (entry.operation_kind ==
                     LanReceiptOperationKind::ThresholdSet &&
                 (entry.result.resulting_deleted ||
                  entry.result.resulting_state !=
                      PersistentRegistrationState::Approved ||
                  entry.result.threshold_mm < 100))) {
                return false;
            }
        } else if (!resultZero(entry.result)) {
            return false;
        }
        if (entry.stage == LanReceiptStage::Applying &&
            entry.reported_generation != 0) {
            return false;
        }
        for (size_t prior = 0; prior < index; ++prior) {
            if (record.entries[prior].occupied &&
                core::fixedBytesEqual(record.entries[prior].operation_id,
                                      entry.operation_id)) {
                return false;
            }
        }
    }
    return true;
}

void encodeEntry(const LanReceiptJournalEntry &entry, uint8_t *output) {
    output[0] = entry.occupied ? 1U : 0U;
    output[1] = static_cast<uint8_t>(entry.operation_kind);
    output[2] = static_cast<uint8_t>(entry.stage);
    output[3] = 0;
    memcpy(output + 4, entry.operation_id.bytes,
           sizeof(entry.operation_id.bytes));
    memcpy(output + 20, entry.operation_hash,
           sizeof(entry.operation_hash));
    writeLe64(output + 52, entry.reported_generation);
    output[60] = entry.result.valid ? 1U : 0U;
    output[61] = entry.result.record_index;
    output[62] = static_cast<uint8_t>(entry.result.resulting_state);
    output[63] = entry.result.resulting_deleted ? 1U : 0U;
    writeLe64(output + 64, entry.result.status_generation);
    writeLe32(output + 72, entry.result.credential_generation);
    writeLe64(output + 76, entry.result.board_revision);
    writeLe32(output + 84, entry.result.policy_revision);
    writeLe32(output + 88, entry.result.threshold_mm);
}

bool decodeBoolean(uint8_t value, bool &output) {
    if (value > 1U) return false;
    output = value == 1U;
    return true;
}

bool decodeEntry(const uint8_t *input, LanReceiptJournalEntry &entry) {
    memset(&entry, 0, sizeof(entry));
    if (!decodeBoolean(input[0], entry.occupied) || input[3] != 0) {
        return false;
    }
    entry.operation_kind =
        static_cast<LanReceiptOperationKind>(input[1]);
    entry.stage = static_cast<LanReceiptStage>(input[2]);
    memcpy(entry.operation_id.bytes, input + 4,
           sizeof(entry.operation_id.bytes));
    memcpy(entry.operation_hash, input + 20,
           sizeof(entry.operation_hash));
    entry.reported_generation = readLe64(input + 52);
    if (!decodeBoolean(input[60], entry.result.valid)) return false;
    entry.result.record_index = input[61];
    entry.result.resulting_state =
        static_cast<PersistentRegistrationState>(input[62]);
    if (!decodeBoolean(input[63], entry.result.resulting_deleted)) {
        return false;
    }
    entry.result.status_generation = readLe64(input + 64);
    entry.result.credential_generation = readLe32(input + 72);
    entry.result.board_revision = readLe64(input + 76);
    entry.result.policy_revision = readLe32(input + 84);
    entry.result.threshold_mm = readLe32(input + 88);
    return true;
}

void encodeMaintenanceAdmission(
    const LanMaintenanceAdmission &admission,
    uint8_t *output
) {
    memset(output, 0, kMaintenanceAdmissionBytes);
    output[0] = admission.occupied ? 1U : 0U;
    output[1] = static_cast<uint8_t>(admission.operation_kind);
    output[2] = static_cast<uint8_t>(admission.stage);
    output[3] = admission.downstream_anchor_present ? 1U : 0U;
    writeLe64(output + 4, admission.request_sequence);
    writeLe32(output + 12, admission.key_id);
    writeLe32(output + 16, admission.credential_generation);
    writeLe64(output + 20, admission.credential_epoch);
    writeLe64(output + 28, admission.pre_storage_generation);
    writeLe64(output + 36,
              admission.pre_application_receive_sequence);
    writeLe64(output + 44,
              admission.pre_application_transmit_sequence);
    memcpy(output + 52, admission.message_id.bytes,
           sizeof(admission.message_id.bytes));
    memcpy(output + 68, admission.campaign_operation_id.bytes,
           sizeof(admission.campaign_operation_id.bytes));
    memcpy(output + 84, admission.attempt_operation_id.bytes,
           sizeof(admission.attempt_operation_id.bytes));
    memcpy(output + 100, admission.board_id.bytes,
           sizeof(admission.board_id.bytes));
    memcpy(output + 116, admission.pairing_credential_id.bytes,
           sizeof(admission.pairing_credential_id.bytes));
    memcpy(output + 132, admission.session_nonce.bytes,
           sizeof(admission.session_nonce.bytes));
    memcpy(output + 148, admission.canonical_request_hash,
           sizeof(admission.canonical_request_hash));
    memcpy(output + 180, admission.artifact_hash,
           sizeof(admission.artifact_hash));
    memcpy(output + 212, admission.pre_persistent_state_hash,
           sizeof(admission.pre_persistent_state_hash));
    memcpy(output + 244, admission.downstream_anchor_hash,
           sizeof(admission.downstream_anchor_hash));
    memcpy(output + 276, admission.downstream_commit_hash,
           sizeof(admission.downstream_commit_hash));
}

bool decodeMaintenanceAdmission(
    const uint8_t *input,
    LanMaintenanceAdmission &admission
) {
    memset(&admission, 0, sizeof(admission));
    if (!decodeBoolean(input[0], admission.occupied) ||
        !decodeBoolean(
            input[3], admission.downstream_anchor_present) ||
        input[308] != 0 || input[309] != 0 || input[310] != 0 ||
        input[311] != 0) {
        return false;
    }
    admission.operation_kind =
        static_cast<LanMaintenanceOperationKind>(input[1]);
    admission.stage =
        static_cast<LanMaintenanceAdmissionStage>(input[2]);
    admission.request_sequence = readLe64(input + 4);
    admission.key_id = readLe32(input + 12);
    admission.credential_generation = readLe32(input + 16);
    admission.credential_epoch = readLe64(input + 20);
    admission.pre_storage_generation = readLe64(input + 28);
    admission.pre_application_receive_sequence = readLe64(input + 36);
    admission.pre_application_transmit_sequence = readLe64(input + 44);
    memcpy(admission.message_id.bytes, input + 52,
           sizeof(admission.message_id.bytes));
    memcpy(admission.campaign_operation_id.bytes, input + 68,
           sizeof(admission.campaign_operation_id.bytes));
    memcpy(admission.attempt_operation_id.bytes, input + 84,
           sizeof(admission.attempt_operation_id.bytes));
    memcpy(admission.board_id.bytes, input + 100,
           sizeof(admission.board_id.bytes));
    memcpy(admission.pairing_credential_id.bytes, input + 116,
           sizeof(admission.pairing_credential_id.bytes));
    memcpy(admission.session_nonce.bytes, input + 132,
           sizeof(admission.session_nonce.bytes));
    memcpy(admission.canonical_request_hash, input + 148,
           sizeof(admission.canonical_request_hash));
    memcpy(admission.artifact_hash, input + 180,
           sizeof(admission.artifact_hash));
    memcpy(admission.pre_persistent_state_hash, input + 212,
           sizeof(admission.pre_persistent_state_hash));
    memcpy(admission.downstream_anchor_hash, input + 244,
           sizeof(admission.downstream_anchor_hash));
    memcpy(admission.downstream_commit_hash, input + 276,
           sizeof(admission.downstream_commit_hash));
    return true;
}

LanReceiptJournalStatus hashPrefix(
    const uint8_t *input,
    size_t length,
    uint8_t output[32]
) {
    const ByteSpan span = {input, length};
    const CryptoStatus status = CryptoProvider::sha256(&span, 1, output);
    if (status == CryptoStatus::ResourceLimit) {
        return LanReceiptJournalStatus::ResourceLimit;
    }
    return status == CryptoStatus::Ok ? LanReceiptJournalStatus::Ok
                                      : LanReceiptJournalStatus::HashMismatch;
}

LanReceiptJournalStatus mapStorage(LanReceiptStorageStatus status) {
    return status == LanReceiptStorageStatus::ResourceLimit
        ? LanReceiptJournalStatus::ResourceLimit
        : LanReceiptJournalStatus::IoFailure;
}

bool recoverableCodecFailure(LanReceiptJournalStatus status) {
    return status == LanReceiptJournalStatus::LengthMismatch ||
        status == LanReceiptJournalStatus::BadMagic ||
        status == LanReceiptJournalStatus::ChecksumMismatch ||
        status == LanReceiptJournalStatus::HashMismatch ||
        status == LanReceiptJournalStatus::InvalidField;
}

int findEntry(
    const LanReceiptJournalRecord &record,
    const core::RequestId &operation_id
) {
    for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
        if (record.entries[index].occupied &&
            core::fixedBytesEqual(record.entries[index].operation_id,
                                  operation_id)) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

bool intentValid(const LanReceiptIntent &intent) {
    return knownOperation(intent.operation_kind) &&
        !core::fixedBytesAreZero(intent.operation_id) &&
        !bytesZero(intent.operation_hash, sizeof(intent.operation_hash));
}

bool intentMatches(
    const LanReceiptJournalEntry &entry,
    const LanReceiptIntent &intent
) {
    return entry.operation_kind == intent.operation_kind &&
        core::fixedBytesEqual(entry.operation_id, intent.operation_id) &&
        bytesEqual(entry.operation_hash, intent.operation_hash,
                   sizeof(entry.operation_hash));
}

bool kindMatchesPersistent(
    LanReceiptOperationKind receipt,
    PersistentLanOperationKind persistent
) {
    return (receipt == LanReceiptOperationKind::RegistrationDecision &&
            persistent == PersistentLanOperationKind::RegistrationDecision) ||
        (receipt == LanReceiptOperationKind::ThresholdSet &&
         persistent == PersistentLanOperationKind::ThresholdSet);
}

const PersistentLanOperationResult *findPersistentResult(
    const PersistentState &state,
    const LanReceiptJournalEntry &entry
) {
    for (size_t index = 0;
         index < kPersistentLanOperationCacheCapacity; ++index) {
        const PersistentLanOperationResult &candidate =
            state.lan_operation_results[index];
        if (!candidate.occupied ||
            !core::fixedBytesEqual(candidate.operation_id,
                                   entry.operation_id)) {
            continue;
        }
        if (!kindMatchesPersistent(entry.operation_kind, candidate.kind) ||
            !bytesEqual(candidate.operation_hash, entry.operation_hash,
                        sizeof(entry.operation_hash))) {
            return nullptr;
        }
        return &candidate;
    }
    return nullptr;
}

LanReceiptAppliedResult appliedResult(
    const PersistentLanOperationResult &entry
) {
    LanReceiptAppliedResult result = {};
    result.valid = true;
    result.record_index = entry.record_index;
    result.resulting_state = entry.resulting_state;
    result.resulting_deleted = entry.resulting_deleted;
    result.status_generation = entry.status_generation;
    result.credential_generation = entry.credential_generation;
    result.board_revision = entry.board_revision;
    result.policy_revision = entry.policy_revision;
    result.threshold_mm = entry.threshold_mm;
    return result;
}

} // namespace

void clearLanReceiptJournalRecord(LanReceiptJournalRecord &record) {
    CryptoProvider::secureZero(&record, sizeof(record));
}

LanReceiptJournalStatus encodeLanReceiptJournal(
    const LanReceiptJournalRecord &record,
    uint8_t output[kLanReceiptJournalEncodedBytes]
) {
    if (output == nullptr || !validRecord(record)) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    memset(output, 0, kLanReceiptJournalEncodedBytes);
    memcpy(output, kMagic, sizeof(kMagic));
    writeLe16(output + 4, record.schema_version);
    writeLe16(output + 6,
              static_cast<uint16_t>(kLanReceiptJournalEncodedBytes));
    writeLe64(output + 8, record.generation);
    writeLe64(output + 16, record.receipt_epoch);
    writeLe64(output + 24, record.receipt_generation);
    output[32] = static_cast<uint8_t>(record.minor_state);
    output[33] = record.selected_minor;
    output[35] = record.baseline_compatibility_established ? 1U : 0U;
    if (record.minor_state != LanMinorTransitionState::ActiveBaseline) {
        const LanUpgradeTransitionDescriptor &transition =
            record.upgrade_transition;
        output[36] = 1U;
        memcpy(output + kTransitionIdOffset,
               transition.transition_id.bytes,
               sizeof(transition.transition_id.bytes));
        memcpy(output + kTransitionHashOffset,
               transition.transition_hash,
               sizeof(transition.transition_hash));
        writeLe64(output + kTransitionControllerEpochOffset,
                  transition.controller_epoch);
        writeLe64(output + kTransitionControllerGenerationOffset,
                  transition.controller_generation);
        writeLe64(output + kTransitionBoardEpochOffset,
                  transition.board_epoch);
        writeLe32(output + kTransitionKeyIdOffset, transition.key_id);
        writeLe32(output + kTransitionCredentialGenerationOffset,
                  transition.credential_generation);
        writeLe64(output + kTransitionReceiptEpochOffset,
                  transition.receipt_epoch);
        output[kTransitionBaselineMinorOffset] =
            transition.baseline_minor;
        output[kTransitionTargetMinorOffset] = transition.target_minor;
    }
    uint8_t occupied_count = 0;
    for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
        if (record.entries[index].occupied) ++occupied_count;
        encodeEntry(record.entries[index],
                    output + kEntryOffset + index * kEntryBytes);
    }
    writeLe64(output + kMaintenanceReceiveSequenceOffset,
              record.next_maintenance_receive_sequence);
    encodeMaintenanceAdmission(
        record.maintenance_admission,
        output + kMaintenanceAdmissionOffset);
    output[34] = occupied_count;
    uint8_t digest[32] = {};
    LanReceiptJournalStatus status = hashPrefix(
        output, kDigestOffset, digest);
    if (status != LanReceiptJournalStatus::Ok) {
        CryptoProvider::secureZero(output, kLanReceiptJournalEncodedBytes);
        return status;
    }
    memcpy(output + kDigestOffset, digest, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    writeLe32(output + kCrcOffset, crc32(output, kCrcOffset));
    return LanReceiptJournalStatus::Ok;
}

LanReceiptJournalStatus decodeLanReceiptJournal(
    const uint8_t *input,
    size_t length,
    LanReceiptJournalRecord &output
) {
    clearLanReceiptJournalRecord(output);
    if (input == nullptr) return LanReceiptJournalStatus::InvalidArgument;
    if (length != kLanReceiptJournalEncodedBytes) {
        return LanReceiptJournalStatus::LengthMismatch;
    }
    if (memcmp(input, kMagic, sizeof(kMagic)) != 0) {
        return LanReceiptJournalStatus::BadMagic;
    }
    if (readLe16(input + 4) != kLanReceiptJournalSchemaVersion) {
        return LanReceiptJournalStatus::UnsupportedSchema;
    }
    if (readLe16(input + 6) != kLanReceiptJournalEncodedBytes) {
        return LanReceiptJournalStatus::LengthMismatch;
    }
    if (readLe32(input + kCrcOffset) != crc32(input, kCrcOffset)) {
        return LanReceiptJournalStatus::ChecksumMismatch;
    }
    uint8_t digest[32] = {};
    LanReceiptJournalStatus status = hashPrefix(input, kDigestOffset, digest);
    if (status != LanReceiptJournalStatus::Ok) return status;
    const bool digest_matches = bytesEqual(
        digest, input + kDigestOffset, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    if (!digest_matches) return LanReceiptJournalStatus::HashMismatch;
    if (input[35] > 1U || input[36] > 1U) {
        return LanReceiptJournalStatus::InvalidField;
    }
    for (size_t index = 37; index < kTransitionOffset; ++index) {
        if (input[index] != 0) return LanReceiptJournalStatus::InvalidField;
    }

    output.schema_version = readLe16(input + 4);
    output.generation = readLe64(input + 8);
    output.receipt_epoch = readLe64(input + 16);
    output.receipt_generation = readLe64(input + 24);
    output.minor_state = static_cast<LanMinorTransitionState>(input[32]);
    output.selected_minor = input[33];
    output.baseline_compatibility_established = input[35] == 1U;
    if (input[36] == 1U) {
        LanUpgradeTransitionDescriptor &transition =
            output.upgrade_transition;
        transition.valid = true;
        memcpy(transition.transition_id.bytes,
               input + kTransitionIdOffset,
               sizeof(transition.transition_id.bytes));
        memcpy(transition.transition_hash,
               input + kTransitionHashOffset,
               sizeof(transition.transition_hash));
        transition.controller_epoch = readLe64(
            input + kTransitionControllerEpochOffset);
        transition.controller_generation = readLe64(
            input + kTransitionControllerGenerationOffset);
        transition.board_epoch = readLe64(
            input + kTransitionBoardEpochOffset);
        transition.key_id = readLe32(input + kTransitionKeyIdOffset);
        transition.credential_generation = readLe32(
            input + kTransitionCredentialGenerationOffset);
        transition.receipt_epoch = readLe64(
            input + kTransitionReceiptEpochOffset);
        transition.baseline_minor =
            input[kTransitionBaselineMinorOffset];
        transition.target_minor = input[kTransitionTargetMinorOffset];
    } else {
        // A false validity marker has one canonical representation. Reject a
        // hidden descriptor even when an attacker recomputes both integrity
        // fields; otherwise equal logical records could have distinct bytes.
        for (size_t index = kTransitionOffset;
             index <= kTransitionTargetMinorOffset; ++index) {
            if (input[index] != 0) {
                clearLanReceiptJournalRecord(output);
                return LanReceiptJournalStatus::InvalidField;
            }
        }
    }
    for (size_t index = kTransitionTargetMinorOffset + 1U;
         index < kEntryOffset; ++index) {
        if (input[index] != 0) {
            clearLanReceiptJournalRecord(output);
            return LanReceiptJournalStatus::InvalidField;
        }
    }
    uint8_t occupied_count = 0;
    for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
        if (!decodeEntry(input + kEntryOffset + index * kEntryBytes,
                         output.entries[index])) {
            clearLanReceiptJournalRecord(output);
            return LanReceiptJournalStatus::InvalidField;
        }
        if (output.entries[index].occupied) ++occupied_count;
    }
    output.next_maintenance_receive_sequence = readLe64(
        input + kMaintenanceReceiveSequenceOffset);
    if (!decodeMaintenanceAdmission(
            input + kMaintenanceAdmissionOffset,
            output.maintenance_admission)) {
        clearLanReceiptJournalRecord(output);
        return LanReceiptJournalStatus::InvalidField;
    }
    for (size_t index = kMaintenanceAdmissionOffset +
             kMaintenanceAdmissionBytes;
         index < kDigestOffset; ++index) {
        if (input[index] != 0) {
            clearLanReceiptJournalRecord(output);
            return LanReceiptJournalStatus::InvalidField;
        }
    }
    if (occupied_count != input[34] || !validRecord(output)) {
        clearLanReceiptJournalRecord(output);
        return LanReceiptJournalStatus::InvalidField;
    }
    return LanReceiptJournalStatus::Ok;
}

LanReceiptJournalStatus planLanMinorHello(
    const LanReceiptJournalRecord &record,
    const LanMinorHelloInput &input,
    LanMinorHelloPlan &output
) {
    memset(&output, 0, sizeof(output));
    if (!validRecord(record) || maintenanceAdmissionPending(record) ||
        input.envelope_minor > rangelink::protocol::kLanCurrentMinor ||
        input.baseline_minor != rangelink::protocol::kLanBaselineMinor ||
        input.maximum_minor < input.baseline_minor ||
        input.maximum_minor > rangelink::protocol::kLanCurrentMinor) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    if (input.envelope_minor == rangelink::protocol::kLanBaselineMinor) {
        if (input.range_advertisement ||
            input.maximum_minor !=
                rangelink::protocol::kLanBaselineMinor ||
            input.has_receipt_reconciliation || input.receipt_epoch != 0 ||
            input.acknowledged_receipt_generation != 0) {
            return LanReceiptJournalStatus::InvalidArgument;
        }
        if (record.minor_state !=
                LanMinorTransitionState::ActiveBaseline) {
            return LanReceiptJournalStatus::DowngradeForbidden;
        }
        output.selected_minor = rangelink::protocol::kLanBaselineMinor;
        output.mark_baseline_compatibility_after_snapshot =
            !record.baseline_compatibility_established;
        return LanReceiptJournalStatus::Ok;
    }
    if (!input.range_advertisement ||
        input.maximum_minor != rangelink::protocol::kLanCurrentMinor ||
        !input.has_receipt_reconciliation ||
        input.receipt_epoch != record.receipt_epoch ||
        input.acknowledged_receipt_generation >
            record.receipt_generation ||
        record.minor_state != LanMinorTransitionState::ActiveTarget) {
        return LanReceiptJournalStatus::DowngradeForbidden;
    }
    output.selected_minor = rangelink::protocol::kLanCurrentMinor;
    return LanReceiptJournalStatus::Ok;
}

bool lanReceiptIntentsCoverRetainedEntries(
    const LanReceiptJournalRecord &record,
    uint64_t acknowledged_receipt_generation,
    const LanReceiptIntent *intents,
    size_t intent_count
) {
    if (!validRecord(record) ||
        record.minor_state != LanMinorTransitionState::ActiveTarget ||
        acknowledged_receipt_generation > record.receipt_generation ||
        intent_count > kLanReceiptJournalCapacity ||
        (intent_count != 0 && intents == nullptr)) {
        return false;
    }
    for (size_t index = 0; index < intent_count; ++index) {
        if (!intentValid(intents[index])) return false;
        for (size_t prior = 0; prior < index; ++prior) {
            if (core::fixedBytesEqual(intents[prior].operation_id,
                                      intents[index].operation_id)) {
                return false;
            }
        }
    }
    for (size_t entry_index = 0;
         entry_index < kLanReceiptJournalCapacity; ++entry_index) {
        const LanReceiptJournalEntry &entry = record.entries[entry_index];
        if (!entry.occupied) continue;
        if (entry.stage != LanReceiptStage::Applying &&
            entry.reported_generation != 0 &&
            entry.reported_generation <=
                acknowledged_receipt_generation) {
            continue;
        }
        bool covered = false;
        for (size_t intent_index = 0;
             intent_index < intent_count; ++intent_index) {
            if (intentMatches(entry, intents[intent_index])) {
                covered = true;
                break;
            }
        }
        if (!covered) return false;
    }
    return true;
}

AtomicLanReceiptJournal::AtomicLanReceiptJournal()
    : record_{}, loaded_(false), quarantined_(false), active_slot_(0),
      scratch_images_{}, scratch_record_{} {}

AtomicLanReceiptJournal::~AtomicLanReceiptJournal() {
    clearLanReceiptJournalRecord(record_);
    CryptoProvider::secureZero(scratch_images_, sizeof(scratch_images_));
    clearLanReceiptJournalRecord(scratch_record_);
}

void AtomicLanReceiptJournal::quarantineCurrentBoot() {
    clearLanReceiptJournalRecord(record_);
    loaded_ = false;
    quarantined_ = true;
    active_slot_ = 0;
}

bool AtomicLanReceiptJournal::loaded() const { return loaded_; }
bool AtomicLanReceiptJournal::quarantined() const { return quarantined_; }
const LanReceiptJournalRecord &AtomicLanReceiptJournal::record() const {
    return record_;
}

bool AtomicLanReceiptJournal::hasRetainedEntries() const {
    if (!loaded_ || quarantined_) return true;
    for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
        if (record_.entries[index].occupied) return true;
    }
    return false;
}

bool AtomicLanReceiptJournal::baselineCompatibilityEstablished() const {
    return loaded_ && !quarantined_ &&
        record_.baseline_compatibility_established;
}

LanReceiptJournalStatus
AtomicLanReceiptJournal::markBaselineCompatibilityEstablished(
    LanReceiptJournalBlobStore &store
) {
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (record_.baseline_compatibility_established) {
        return LanReceiptJournalStatus::Ok;
    }
    if (record_.minor_state != LanMinorTransitionState::ActiveBaseline) {
        return LanReceiptJournalStatus::StageViolation;
    }
    scratch_record_ = record_;
    scratch_record_.baseline_compatibility_established = true;
    return commit(store, scratch_record_);
}

LanReceiptJournalStatus AtomicLanReceiptJournal::load(
    LanReceiptJournalBlobStore &store
) {
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    clearLanReceiptJournalRecord(record_);
    ScopedScratchScrub scrub(
        &scratch_images_[0][0], sizeof(scratch_images_), scratch_record_);
    loaded_ = false;
    quarantined_ = false;
    active_slot_ = 0;

    size_t lengths[2] = {};
    LanReceiptStorageStatus storage[2] = {};
    LanReceiptJournalStatus codec[2] = {};
    bool valid[2] = {};
    bool absent[2] = {};
    for (uint8_t slot = 0; slot < 2; ++slot) {
        storage[slot] = store.readLanReceiptSlot(
            slot, scratch_images_[slot], sizeof(scratch_images_[slot]),
            lengths[slot]);
        absent[slot] = storage[slot] == LanReceiptStorageStatus::NotFound;
        if (absent[slot]) continue;
        if (storage[slot] != LanReceiptStorageStatus::Ok) {
            quarantined_ = true;
            clearLanReceiptJournalRecord(record_);
            return mapStorage(storage[slot]);
        }
        LanReceiptJournalRecord &decoded = slot == 0
            ? record_ : scratch_record_;
        codec[slot] = decodeLanReceiptJournal(
            scratch_images_[slot], lengths[slot], decoded);
        valid[slot] = codec[slot] == LanReceiptJournalStatus::Ok;
        if (!valid[slot] && !recoverableCodecFailure(codec[slot])) {
            quarantined_ = true;
            clearLanReceiptJournalRecord(record_);
            return codec[slot];
        }
    }
    if (!valid[0] && !valid[1]) {
        if (absent[0] && absent[1]) return LanReceiptJournalStatus::Empty;
        // Before generation-1 exists there is no older authority to roll
        // back.  A single short blob beside one absent slot is therefore the
        // uniquely identifiable torn-genesis case and may be overwritten by
        // initialization.  A full-length corrupt image is never treated as
        // empty because it could be a damaged later authority after external
        // slot loss.
        if ((absent[0] && !absent[1] &&
             lengths[1] < kLanReceiptJournalEncodedBytes) ||
            (absent[1] && !absent[0] &&
             lengths[0] < kLanReceiptJournalEncodedBytes)) {
            return LanReceiptJournalStatus::Empty;
        }
        quarantined_ = true;
        return LanReceiptJournalStatus::Quarantined;
    }

    uint8_t selected = valid[1] ? 1U : 0U;
    if (valid[0] && valid[1]) {
        if (record_.generation == scratch_record_.generation) {
            if (!bytesEqual(scratch_images_[0], scratch_images_[1],
                            kLanReceiptJournalEncodedBytes)) {
                quarantined_ = true;
                clearLanReceiptJournalRecord(record_);
                return LanReceiptJournalStatus::DivergentSlots;
            }
            selected = 0;
        } else {
            const uint64_t high = record_.generation >
                    scratch_record_.generation
                ? record_.generation : scratch_record_.generation;
            const uint64_t low = record_.generation <
                    scratch_record_.generation
                ? record_.generation : scratch_record_.generation;
            if (low == UINT64_MAX || high != low + 1U) {
                quarantined_ = true;
                clearLanReceiptJournalRecord(record_);
                return LanReceiptJournalStatus::GenerationGap;
            }
            selected = scratch_record_.generation > record_.generation
                ? 1U : 0U;
        }
    }
    if (selected == 1U) record_ = scratch_record_;
    active_slot_ = selected;
    loaded_ = true;
    return LanReceiptJournalStatus::Ok;
}

LanReceiptJournalStatus AtomicLanReceiptJournal::initialize(
    LanReceiptJournalBlobStore &store,
    uint64_t nonzero_receipt_epoch,
    uint64_t initial_maintenance_receive_sequence
) {
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (loaded_ || nonzero_receipt_epoch == 0 ||
        initial_maintenance_receive_sequence == 0 ||
        initial_maintenance_receive_sequence == UINT64_MAX) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    ScopedScratchScrub scrub(
        &scratch_images_[0][0], sizeof(scratch_images_), scratch_record_);
    scratch_record_.schema_version = kLanReceiptJournalSchemaVersion;
    scratch_record_.generation = 1;
    scratch_record_.receipt_epoch = nonzero_receipt_epoch;
    scratch_record_.receipt_generation = 1;
    scratch_record_.minor_state = LanMinorTransitionState::ActiveBaseline;
    scratch_record_.selected_minor = 0;
    scratch_record_.next_maintenance_receive_sequence =
        initial_maintenance_receive_sequence;

    LanReceiptJournalStatus status = encodeLanReceiptJournal(
        scratch_record_, scratch_images_[0]);
    if (status != LanReceiptJournalStatus::Ok) return status;
    LanReceiptStorageStatus written = store.writeLanReceiptSlot(
        0, scratch_images_[0], sizeof(scratch_images_[0]));
    if (written != LanReceiptStorageStatus::Ok) {
        const LanReceiptJournalStatus failed = mapStorage(written);
        quarantineCurrentBoot();
        return failed;
    }
    size_t length = 0;
    const LanReceiptStorageStatus read = store.readLanReceiptSlot(
        0, scratch_images_[1], sizeof(scratch_images_[1]), length);
    if (read != LanReceiptStorageStatus::Ok) {
        const LanReceiptJournalStatus failed = mapStorage(read);
        quarantineCurrentBoot();
        return failed;
    }
    if (length != kLanReceiptJournalEncodedBytes ||
        !bytesEqual(scratch_images_[0], scratch_images_[1],
                    kLanReceiptJournalEncodedBytes)) {
        quarantineCurrentBoot();
        return LanReceiptJournalStatus::ReadbackFailure;
    }
    status = decodeLanReceiptJournal(
        scratch_images_[1], length, scratch_record_);
    if (status != LanReceiptJournalStatus::Ok) {
        quarantineCurrentBoot();
        return status;
    }
    record_ = scratch_record_;
    active_slot_ = 0;
    loaded_ = true;
    return LanReceiptJournalStatus::Ok;
}

LanReceiptJournalStatus AtomicLanReceiptJournal::commit(
    LanReceiptJournalBlobStore &store,
    const LanReceiptJournalRecord &candidate_without_generation
) {
    ScopedScratchScrub scrub(
        &scratch_images_[0][0], sizeof(scratch_images_), scratch_record_);
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (record_.generation == UINT64_MAX) {
        return LanReceiptJournalStatus::GenerationExhausted;
    }
    scratch_record_ = candidate_without_generation;
    scratch_record_.schema_version = kLanReceiptJournalSchemaVersion;
    scratch_record_.generation = record_.generation + 1U;
    if (!validRecord(scratch_record_)) {
        return LanReceiptJournalStatus::InvalidField;
    }

    LanReceiptJournalStatus status = encodeLanReceiptJournal(
        scratch_record_, scratch_images_[0]);
    if (status != LanReceiptJournalStatus::Ok) return status;
    const uint8_t target = active_slot_ == 0 ? 1U : 0U;
    const LanReceiptStorageStatus written = store.writeLanReceiptSlot(
        target, scratch_images_[0], sizeof(scratch_images_[0]));
    if (written != LanReceiptStorageStatus::Ok) {
        const LanReceiptJournalStatus failed = mapStorage(written);
        quarantineCurrentBoot();
        return failed;
    }
    size_t length = 0;
    const LanReceiptStorageStatus read = store.readLanReceiptSlot(
        target, scratch_images_[1], sizeof(scratch_images_[1]), length);
    if (read != LanReceiptStorageStatus::Ok) {
        const LanReceiptJournalStatus failed = mapStorage(read);
        quarantineCurrentBoot();
        return failed;
    }
    if (length != kLanReceiptJournalEncodedBytes ||
        !bytesEqual(scratch_images_[0], scratch_images_[1],
                    kLanReceiptJournalEncodedBytes)) {
        quarantineCurrentBoot();
        return LanReceiptJournalStatus::ReadbackFailure;
    }
    status = decodeLanReceiptJournal(
        scratch_images_[1], length, scratch_record_);
    if (status != LanReceiptJournalStatus::Ok ||
        scratch_record_.generation != record_.generation + 1U) {
        const LanReceiptJournalStatus failed =
            status == LanReceiptJournalStatus::Ok
                ? LanReceiptJournalStatus::ReadbackFailure : status;
        quarantineCurrentBoot();
        return failed;
    }
    record_ = scratch_record_;
    active_slot_ = target;
    return LanReceiptJournalStatus::Ok;
}

LanReceiptJournalStatus AtomicLanReceiptJournal::retireForPhysicalPairing(
    LanReceiptJournalBlobStore &store,
    const PersistentPairing &pairing,
    bool physical_authorized
) {
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (!physical_authorized || !pairing.pairing_provisioned ||
        !pairing.claim_consumed || pairing.key_id == 0 || pairing.epoch == 0 ||
        pairing.credential_generation == 0 ||
        core::fixedBytesAreZero(pairing.credential_id) ||
        pairing.next_receive_sequence != 1 || pairing.next_transmit_sequence != 1) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    if (maintenanceAdmissionPending(record_) ||
        record_.minor_state == LanMinorTransitionState::PreparedTarget) {
        return LanReceiptJournalStatus::StageViolation;
    }
    if (!hasRetainedEntries()) return LanReceiptJournalStatus::Ok;
    if (record_.receipt_generation == UINT64_MAX) {
        return LanReceiptJournalStatus::GenerationExhausted;
    }
    ScopedScratchScrub scrub(
        &scratch_images_[0][0], sizeof(scratch_images_), scratch_record_);
    scratch_record_ = record_;
    CryptoProvider::secureZero(scratch_record_.entries, sizeof(scratch_record_.entries));
    scratch_record_.receipt_generation += 1U;
    return commit(store, scratch_record_);
}

LanReceiptJournalStatus AtomicLanReceiptJournal::prepareTarget(
    LanReceiptJournalBlobStore &store,
    const LanUpgradeTransitionDescriptor &transition
) {
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (maintenanceAdmissionPending(record_)) {
        return LanReceiptJournalStatus::StageViolation;
    }
    if (!transitionValid(transition) ||
        transition.receipt_epoch != record_.receipt_epoch) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    if (record_.minor_state == LanMinorTransitionState::PreparedTarget) {
        return record_.selected_minor == transition.target_minor &&
                transitionEqual(record_.upgrade_transition, transition)
            ? LanReceiptJournalStatus::Ok
            : LanReceiptJournalStatus::IdempotencyConflict;
    }
    if (record_.minor_state == LanMinorTransitionState::ActiveTarget) {
        return transitionEqual(record_.upgrade_transition, transition)
            ? LanReceiptJournalStatus::Ok
            : LanReceiptJournalStatus::IdempotencyConflict;
    }
    if (!record_.baseline_compatibility_established) {
        return LanReceiptJournalStatus::StageViolation;
    }
    if (hasRetainedEntries()) {
        return LanReceiptJournalStatus::DowngradeForbidden;
    }
    scratch_record_ = record_;
    scratch_record_.minor_state = LanMinorTransitionState::PreparedTarget;
    scratch_record_.selected_minor = transition.target_minor;
    scratch_record_.upgrade_transition = transition;
    return commit(store, scratch_record_);
}

LanReceiptJournalStatus AtomicLanReceiptJournal::activateTarget(
    LanReceiptJournalBlobStore &store,
    const LanUpgradeTransitionDescriptor &transition
) {
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (!transitionValid(transition) ||
        transition.receipt_epoch != record_.receipt_epoch) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    if (record_.minor_state == LanMinorTransitionState::ActiveTarget) {
        return record_.selected_minor == transition.target_minor &&
                transitionEqual(record_.upgrade_transition, transition)
            ? LanReceiptJournalStatus::Ok
            : LanReceiptJournalStatus::IdempotencyConflict;
    }
    if (record_.minor_state != LanMinorTransitionState::PreparedTarget ||
        record_.selected_minor != transition.target_minor ||
        !transitionEqual(record_.upgrade_transition, transition)) {
        return LanReceiptJournalStatus::StageViolation;
    }
    scratch_record_ = record_;
    scratch_record_.minor_state = LanMinorTransitionState::ActiveTarget;
    return commit(store, scratch_record_);
}

LanReceiptJournalStatus AtomicLanReceiptJournal::witness(
    LanReceiptJournalBlobStore &store,
    const LanReceiptIntent &intent
) {
    if (!intentValid(intent)) return LanReceiptJournalStatus::InvalidArgument;
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (maintenanceAdmissionPending(record_)) {
        return LanReceiptJournalStatus::StageViolation;
    }
    if (record_.minor_state != LanMinorTransitionState::ActiveTarget) {
        return LanReceiptJournalStatus::StageViolation;
    }
    const int existing = findEntry(record_, intent.operation_id);
    if (existing >= 0) {
        return intentMatches(record_.entries[existing], intent)
            ? LanReceiptJournalStatus::Ok
            : LanReceiptJournalStatus::IdempotencyConflict;
    }
    size_t free_index = kLanReceiptJournalCapacity;
    for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
        if (!record_.entries[index].occupied) {
            free_index = index;
            break;
        }
    }
    if (free_index == kLanReceiptJournalCapacity) {
        return LanReceiptJournalStatus::CapacityExhausted;
    }
    scratch_record_ = record_;
    LanReceiptJournalEntry &entry = scratch_record_.entries[free_index];
    memset(&entry, 0, sizeof(entry));
    entry.occupied = true;
    entry.operation_kind = intent.operation_kind;
    entry.stage = LanReceiptStage::WitnessedNotApplied;
    entry.operation_id = intent.operation_id;
    memcpy(entry.operation_hash, intent.operation_hash,
           sizeof(entry.operation_hash));
    return commit(store, scratch_record_);
}

LanReceiptJournalStatus AtomicLanReceiptJournal::markApplying(
    LanReceiptJournalBlobStore &store,
    const LanReceiptIntent &intent
) {
    if (!intentValid(intent)) return LanReceiptJournalStatus::InvalidArgument;
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (maintenanceAdmissionPending(record_)) {
        return LanReceiptJournalStatus::StageViolation;
    }
    if (record_.minor_state != LanMinorTransitionState::ActiveTarget) {
        return LanReceiptJournalStatus::StageViolation;
    }
    const int existing = findEntry(record_, intent.operation_id);
    if (existing < 0) return LanReceiptJournalStatus::StageViolation;
    const LanReceiptJournalEntry &current = record_.entries[existing];
    if (!intentMatches(current, intent)) {
        return LanReceiptJournalStatus::IdempotencyConflict;
    }
    if (current.stage == LanReceiptStage::Applying ||
        current.stage == LanReceiptStage::Applied) {
        return LanReceiptJournalStatus::Ok;
    }
    if (current.stage != LanReceiptStage::WitnessedNotApplied) {
        return LanReceiptJournalStatus::StageViolation;
    }
    scratch_record_ = record_;
    scratch_record_.entries[existing].stage = LanReceiptStage::Applying;
    scratch_record_.entries[existing].reported_generation = 0;
    return commit(store, scratch_record_);
}

LanReceiptJournalStatus AtomicLanReceiptJournal::markApplied(
    LanReceiptJournalBlobStore &store,
    const LanReceiptIntent &intent,
    const LanReceiptAppliedResult &result
) {
    if (!intentValid(intent) || !validAppliedResult(result)) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (maintenanceAdmissionPending(record_)) {
        return LanReceiptJournalStatus::StageViolation;
    }
    if (record_.minor_state != LanMinorTransitionState::ActiveTarget) {
        return LanReceiptJournalStatus::StageViolation;
    }
    const int existing = findEntry(record_, intent.operation_id);
    if (existing < 0) return LanReceiptJournalStatus::StageViolation;
    const LanReceiptJournalEntry &current = record_.entries[existing];
    if (!intentMatches(current, intent)) {
        return LanReceiptJournalStatus::IdempotencyConflict;
    }
    if (current.stage == LanReceiptStage::Applied) {
        return resultEqual(current.result, result)
            ? LanReceiptJournalStatus::Ok
            : LanReceiptJournalStatus::IdempotencyConflict;
    }
    if (current.stage != LanReceiptStage::Applying) {
        return LanReceiptJournalStatus::StageViolation;
    }
    scratch_record_ = record_;
    scratch_record_.entries[existing].stage = LanReceiptStage::Applied;
    scratch_record_.entries[existing].reported_generation = 0;
    scratch_record_.entries[existing].result = result;
    return commit(store, scratch_record_);
}

LanReceiptJournalStatus AtomicLanReceiptJournal::admitMaintenanceRequest(
    LanReceiptJournalBlobStore &store,
    const LanMaintenanceAdmission &requested
) {
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (record_.minor_state == LanMinorTransitionState::PreparedTarget) {
        return LanReceiptJournalStatus::StageViolation;
    }
    // The target image does not import this Role-1 receipt WAL.  Starting a
    // cross-image maintenance handoff while any application receipt remains
    // would discard WITNESSED/APPLYING/APPLIED idempotency authority.
    if (hasRetainedEntries()) {
        return LanReceiptJournalStatus::DowngradeForbidden;
    }
    if (record_.maintenance_admission.occupied) {
        if (maintenanceRequestIdentityEqual(
                record_.maintenance_admission, requested)) {
            return record_.maintenance_admission.stage ==
                    LanMaintenanceAdmissionStage::AdmittedPending
                ? LanReceiptJournalStatus::Ok
                : LanReceiptJournalStatus::StageViolation;
        }
        if (record_.maintenance_admission.stage ==
                LanMaintenanceAdmissionStage::AdmittedPending) {
            return LanReceiptJournalStatus::IdempotencyConflict;
        }
    }
    if (requested.request_sequence == 0 ||
        requested.request_sequence >= UINT64_MAX - 2U ||
        requested.stage !=
            LanMaintenanceAdmissionStage::AdmittedPending ||
        !bytesZero(requested.downstream_commit_hash,
                   sizeof(requested.downstream_commit_hash)) ||
        !maintenanceAdmissionValid(
            requested, record_.receipt_epoch,
            requested.request_sequence + 1U)) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    // The external durable campaign allocator may abandon a reserved value
    // after an uncertain write. Authenticated forward gaps are confined to
    // this maintenance cursor and never alter the application replay floor.
    if (requested.request_sequence <
            record_.next_maintenance_receive_sequence) {
        return LanReceiptJournalStatus::IdempotencyConflict;
    }
    if (requested.request_sequence -
            record_.next_maintenance_receive_sequence >
        rangelink::protocol::
            kLanMaintenanceMaximumAuthenticatedForwardGap) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    scratch_record_ = record_;
    scratch_record_.next_maintenance_receive_sequence =
        requested.request_sequence + 1U;
    scratch_record_.maintenance_admission = requested;
    const LanReceiptJournalStatus committed = commit(
        store, scratch_record_);
    return committed;
}

LanReceiptJournalStatus
AtomicLanReceiptJournal::completeMaintenanceAdmission(
    LanReceiptJournalBlobStore &store,
    const LanMaintenanceAdmission &requested,
    LanMaintenanceAdmissionStage terminal_stage,
    const uint8_t downstream_commit_hash[32]
) {
    if (downstream_commit_hash == nullptr ||
        bytesZero(downstream_commit_hash, 32) ||
        (terminal_stage !=
             LanMaintenanceAdmissionStage::OpenHandoffCommitted &&
         terminal_stage !=
             LanMaintenanceAdmissionStage::CutoverTerminal) ||
        !maintenanceTerminalStageMatchesKind(
            requested.operation_kind, terminal_stage)) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (!record_.maintenance_admission.occupied ||
        !maintenanceRequestIdentityEqual(
            record_.maintenance_admission, requested)) {
        return LanReceiptJournalStatus::IdempotencyConflict;
    }
    const LanMaintenanceAdmission &current =
        record_.maintenance_admission;
    if (current.stage == terminal_stage) {
        return bytesEqual(current.downstream_commit_hash,
                          downstream_commit_hash, 32)
            ? LanReceiptJournalStatus::Ok
            : LanReceiptJournalStatus::IdempotencyConflict;
    }
    if (current.stage !=
            LanMaintenanceAdmissionStage::AdmittedPending) {
        return LanReceiptJournalStatus::StageViolation;
    }
    scratch_record_ = record_;
    scratch_record_.maintenance_admission.stage = terminal_stage;
    memcpy(scratch_record_.maintenance_admission.downstream_commit_hash,
           downstream_commit_hash,
           sizeof(scratch_record_.maintenance_admission.
                      downstream_commit_hash));
    return commit(store, scratch_record_);
}

LanReceiptJournalStatus
AtomicLanReceiptJournal::abortPendingMaintenanceAdmission(
    LanReceiptJournalBlobStore &store,
    const LanMaintenanceAdmission &requested,
    const LanMaintenanceAbortEvidence &evidence
) {
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (!record_.maintenance_admission.occupied ||
        !maintenanceRequestIdentityEqual(
            record_.maintenance_admission, requested)) {
        return LanReceiptJournalStatus::IdempotencyConflict;
    }
    const LanMaintenanceAdmission &current =
        record_.maintenance_admission;
    if (evidence.storage_generation !=
            current.pre_storage_generation ||
        evidence.application_receive_sequence !=
            current.pre_application_receive_sequence ||
        evidence.application_transmit_sequence !=
            current.pre_application_transmit_sequence ||
        evidence.downstream_anchor_present !=
            current.downstream_anchor_present ||
        !bytesEqual(evidence.persistent_state_hash,
                    current.pre_persistent_state_hash, 32) ||
        !bytesEqual(evidence.downstream_anchor_hash,
                    current.downstream_anchor_hash, 32)) {
        return LanReceiptJournalStatus::IdempotencyConflict;
    }
    const LanMaintenanceAdmissionStage stage = current.stage;
    if (stage == LanMaintenanceAdmissionStage::AbortedNotApplied) {
        return LanReceiptJournalStatus::Ok;
    }
    if (stage != LanMaintenanceAdmissionStage::AdmittedPending) {
        return LanReceiptJournalStatus::StageViolation;
    }
    scratch_record_ = record_;
    scratch_record_.maintenance_admission.stage =
        LanMaintenanceAdmissionStage::AbortedNotApplied;
    return commit(store, scratch_record_);
}

LanReceiptJournalStatus AtomicLanReceiptJournal::recoverApplying(
    LanReceiptJournalBlobStore &store,
    const PersistentState &state
) {
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (maintenanceAdmissionPending(record_)) {
        return LanReceiptJournalStatus::StageViolation;
    }
    if (record_.minor_state != LanMinorTransitionState::ActiveTarget) {
        return LanReceiptJournalStatus::StageViolation;
    }
    ScopedScratchScrub scrub(
        &scratch_images_[0][0], sizeof(scratch_images_), scratch_record_);
    scratch_record_ = record_;
    bool changed = false;
    for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
        LanReceiptJournalEntry &entry = scratch_record_.entries[index];
        if (!entry.occupied || entry.stage != LanReceiptStage::Applying) {
            continue;
        }
        const PersistentLanOperationResult *persistent =
            findPersistentResult(state, entry);
        if (persistent == nullptr) continue;
        const LanReceiptAppliedResult recovered = appliedResult(*persistent);
        if (!validAppliedResult(recovered)) continue;
        entry.stage = LanReceiptStage::Applied;
        entry.reported_generation = 0;
        entry.result = recovered;
        changed = true;
    }
    return changed ? commit(store, scratch_record_)
                   : LanReceiptJournalStatus::Ok;
}

LanReceiptJournalStatus AtomicLanReceiptJournal::acknowledgeReported(
    LanReceiptJournalBlobStore &store, uint64_t receipt_epoch,
    uint64_t acknowledged_receipt_generation
) {
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (maintenanceAdmissionPending(record_)) return LanReceiptJournalStatus::StageViolation;
    if (receipt_epoch != record_.receipt_epoch || acknowledged_receipt_generation == 0 ||
        !lanReceiptIntentsCoverRetainedEntries(record_, acknowledged_receipt_generation, nullptr, 0)) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    if (!hasRetainedEntries()) return LanReceiptJournalStatus::Ok;
    ScopedScratchScrub scrub(&scratch_images_[0][0], sizeof(scratch_images_), scratch_record_);
    scratch_record_ = record_;
    for (auto &entry : scratch_record_.entries) memset(&entry, 0, sizeof(entry));
    return commit(store, scratch_record_);
}

LanReceiptJournalStatus AtomicLanReceiptJournal::prepareResolutions(
    LanReceiptJournalBlobStore &store,
    uint64_t receipt_epoch,
    uint64_t acknowledged_receipt_generation,
    const LanReceiptIntent *intents,
    size_t intent_count,
    LanReceiptResolution *resolutions,
    size_t resolution_capacity,
    uint64_t &receipt_generation
) {
    receipt_generation = 0;
    if (!loaded_) return LanReceiptJournalStatus::NotLoaded;
    if (quarantined_) return LanReceiptJournalStatus::Quarantined;
    if (maintenanceAdmissionPending(record_)) {
        return LanReceiptJournalStatus::StageViolation;
    }
    if (record_.minor_state != LanMinorTransitionState::ActiveTarget) {
        return LanReceiptJournalStatus::StageViolation;
    }
    if (receipt_epoch == 0 || receipt_epoch != record_.receipt_epoch ||
        acknowledged_receipt_generation > record_.receipt_generation ||
        intent_count > kLanReceiptJournalCapacity ||
        resolution_capacity < intent_count ||
        (intent_count != 0 && (intents == nullptr || resolutions == nullptr))) {
        return LanReceiptJournalStatus::InvalidArgument;
    }
    for (size_t index = 0; index < intent_count; ++index) {
        if (!intentValid(intents[index])) {
            return LanReceiptJournalStatus::InvalidArgument;
        }
        for (size_t prior = 0; prior < index; ++prior) {
            if (core::fixedBytesEqual(intents[prior].operation_id,
                                      intents[index].operation_id)) {
                return LanReceiptJournalStatus::IdempotencyConflict;
            }
        }
    }
    if (record_.receipt_generation == UINT64_MAX) {
        return LanReceiptJournalStatus::GenerationExhausted;
    }
    ScopedScratchScrub scrub(
        &scratch_images_[0][0], sizeof(scratch_images_), scratch_record_);
    scratch_record_ = record_;
    if (acknowledged_receipt_generation != 0) {
        for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
            LanReceiptJournalEntry &entry = scratch_record_.entries[index];
            if (!entry.occupied || entry.stage == LanReceiptStage::Applying ||
                entry.reported_generation == 0 ||
                entry.reported_generation >
                    acknowledged_receipt_generation) {
                continue;
            }
            memset(&entry, 0, sizeof(entry));
        }
    }
    scratch_record_.receipt_generation += 1U;
    LanReceiptResolution prepared[kLanReceiptJournalCapacity] = {};
    for (size_t index = 0; index < intent_count; ++index) {
        prepared[index].intent = intents[index];
        prepared[index].disposition = LanReceiptDisposition::Conflict;
        const int entry_index = findEntry(
            scratch_record_, intents[index].operation_id);
        if (entry_index < 0) continue;
        LanReceiptJournalEntry &entry =
            scratch_record_.entries[entry_index];
        if (!intentMatches(entry, intents[index])) continue;
        if (entry.stage == LanReceiptStage::WitnessedNotApplied) {
            entry.reported_generation =
                scratch_record_.receipt_generation;
            prepared[index].disposition = LanReceiptDisposition::NotApplied;
        } else if (entry.stage == LanReceiptStage::Applied) {
            entry.reported_generation =
                scratch_record_.receipt_generation;
            prepared[index].disposition = LanReceiptDisposition::Applied;
        }
    }
    const LanReceiptJournalStatus committed = commit(store, scratch_record_);
    if (committed != LanReceiptJournalStatus::Ok) {
        CryptoProvider::secureZero(prepared, sizeof(prepared));
        return committed;
    }
    for (size_t index = 0; index < intent_count; ++index) {
        resolutions[index] = prepared[index];
    }
    receipt_generation = record_.receipt_generation;
    CryptoProvider::secureZero(prepared, sizeof(prepared));
    return LanReceiptJournalStatus::Ok;
}

} // namespace production
} // namespace rangelink
