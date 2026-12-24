#include "rangelink_production/role1_migration_transport_journal.h"

#include <limits.h>
#include <new>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {

class Role1MigrationTransportJournalWorkingLease final {
public:
    Role1MigrationTransportJournalWorkingLease(
        Role1MigrationTransportJournalWorkingSet &owner,
        size_t required,
        size_t alignment
    ) : owner_(owner), memory_(owner_.tryAcquire(required, alignment)) {}

    ~Role1MigrationTransportJournalWorkingLease() {
        if (memory_ != nullptr) owner_.release();
        memory_ = nullptr;
    }

    Role1MigrationTransportJournalWorkingLease(
        const Role1MigrationTransportJournalWorkingLease &) = delete;
    Role1MigrationTransportJournalWorkingLease &operator=(
        const Role1MigrationTransportJournalWorkingLease &) = delete;

    void *memory() const { return memory_; }

private:
    Role1MigrationTransportJournalWorkingSet &owner_;
    void *memory_;
};

namespace {

constexpr uint8_t kMagic[4] = {'R', 'L', 'M', 'T'};
constexpr size_t kRecordDigestOffset = 732;
constexpr size_t kRecordCrcOffset = 764;
constexpr uint8_t kFloorExportDomain[] =
    "RangeLink-v2/role1-migration-replay-floor-export-v1";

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

bool rangesOverlap(
    const void *left,
    size_t left_length,
    const void *right,
    size_t right_length
) {
    if (left == nullptr || right == nullptr || left_length == 0 ||
        right_length == 0) {
        return false;
    }
    const uintptr_t left_begin = reinterpret_cast<uintptr_t>(left);
    const uintptr_t right_begin = reinterpret_cast<uintptr_t>(right);
    if (left_begin > UINTPTR_MAX - left_length ||
        right_begin > UINTPTR_MAX - right_length) {
        return true;
    }
    return left_begin < right_begin + right_length &&
        right_begin < left_begin + left_length;
}

bool requestIdEqual(
    const core::RequestId &left,
    const core::RequestId &right
) {
    return bytesEqual(left.bytes, right.bytes, sizeof(left.bytes));
}

bool requestIdZero(const core::RequestId &value) {
    return bytesZero(value.bytes, sizeof(value.bytes));
}

uint32_t imageCrc(const uint8_t *bytes, size_t length) {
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

Role1MigrationTransportStatus hashBytes(
    const uint8_t *bytes,
    size_t length,
    uint8_t output[32]
) {
    if (bytes == nullptr || output == nullptr) {
        return Role1MigrationTransportStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(output, 32);
    const ByteSpan span = {bytes, length};
    const CryptoStatus status = CryptoProvider::sha256(&span, 1, output);
    if (status == CryptoStatus::Ok) {
        return Role1MigrationTransportStatus::Ok;
    }
    CryptoProvider::secureZero(output, 32);
    return status == CryptoStatus::ResourceLimit
        ? Role1MigrationTransportStatus::ResourceLimit
        : Role1MigrationTransportStatus::HashFailure;
}

bool campaignEqual(
    const Role1MigrationTransportCampaignBinding &left,
    const Role1MigrationTransportCampaignBinding &right
) {
    return core::fixedBytesEqual(left.board_id, right.board_id) &&
        left.board_epoch == right.board_epoch &&
        core::fixedBytesEqual(
            left.pairing_credential_id, right.pairing_credential_id) &&
        left.credential_key_id == right.credential_key_id &&
        left.credential_generation == right.credential_generation &&
        left.credential_epoch == right.credential_epoch &&
        left.frozen_v4_generation == right.frozen_v4_generation &&
        bytesEqual(left.frozen_v4_digest, right.frozen_v4_digest,
                   sizeof(left.frozen_v4_digest)) &&
        bytesEqual(left.signed_manifest_digest,
                   right.signed_manifest_digest,
                   sizeof(left.signed_manifest_digest)) &&
        requestIdEqual(left.root_campaign_operation_id,
                       right.root_campaign_operation_id);
}

bool campaignValid(const Role1MigrationTransportCampaignBinding &campaign) {
    return !core::fixedBytesAreZero(campaign.board_id) &&
        campaign.board_epoch != 0 &&
        !core::fixedBytesAreZero(campaign.pairing_credential_id) &&
        campaign.credential_key_id != 0 &&
        campaign.credential_generation != 0 &&
        campaign.credential_generation != UINT64_MAX &&
        campaign.credential_epoch != 0 &&
        campaign.credential_epoch != UINT64_MAX &&
        campaign.frozen_v4_generation != 0 &&
        campaign.frozen_v4_generation != UINT64_MAX &&
        !bytesZero(campaign.frozen_v4_digest,
                   sizeof(campaign.frozen_v4_digest)) &&
        !bytesZero(campaign.signed_manifest_digest,
                   sizeof(campaign.signed_manifest_digest)) &&
        !requestIdZero(campaign.root_campaign_operation_id);
}

bool ingressPlaneValid(Role1MaintenanceIngressPlane plane) {
    return plane ==
            Role1MaintenanceIngressPlane::LegacyApplicationSession ||
        plane == Role1MaintenanceIngressPlane::DirectMaintenanceSession;
}

bool preFreezeIntentValid(
    const Role1MigrationTransportPreFreezeIntent &intent
) {
    const Role1MigrationTransportCampaignBinding &campaign =
        intent.expected_frozen_campaign;
    return campaignValid(campaign) &&
        ingressPlaneValid(intent.ingress_plane) &&
        intent.expected_old_v4_generation != 0 &&
        intent.expected_old_v4_generation < UINT64_MAX &&
        campaign.frozen_v4_generation ==
            intent.expected_old_v4_generation + 1U &&
        !bytesZero(intent.expected_old_v4_digest,
                   sizeof(intent.expected_old_v4_digest)) &&
        !bytesEqual(intent.expected_old_v4_digest,
                    campaign.frozen_v4_digest,
                    sizeof(intent.expected_old_v4_digest)) &&
        !requestIdZero(intent.initial_attempt_operation_id) &&
        intent.initial_session_serial == campaign.frozen_v4_generation &&
        intent.frozen_v4_receive_floor != 0 &&
        intent.frozen_v4_receive_floor < UINT64_MAX - 1U &&
        intent.migration_open_sequence != 0 &&
        intent.migration_open_sequence < UINT64_MAX - 1U &&
        (intent.ingress_plane ==
             Role1MaintenanceIngressPlane::DirectMaintenanceSession ||
         intent.migration_open_sequence ==
             intent.frozen_v4_receive_floor) &&
        intent.reserved_transmit_begin != 0 &&
        intent.reserved_transmit_begin <=
            UINT64_MAX -
                kRole1MigrationTransportReservedTransmitSequences &&
        intent.reserved_transmit_end ==
            intent.reserved_transmit_begin +
                kRole1MigrationTransportReservedTransmitSequences;
}

bool preFreezeIntentEqual(
    const Role1MigrationTransportPreFreezeIntent &left,
    const Role1MigrationTransportPreFreezeIntent &right
) {
    return campaignEqual(left.expected_frozen_campaign,
                         right.expected_frozen_campaign) &&
        left.ingress_plane == right.ingress_plane &&
        left.expected_old_v4_generation ==
            right.expected_old_v4_generation &&
        bytesEqual(left.expected_old_v4_digest,
                   right.expected_old_v4_digest,
                   sizeof(left.expected_old_v4_digest)) &&
        requestIdEqual(left.initial_attempt_operation_id,
                       right.initial_attempt_operation_id) &&
        left.initial_session_serial == right.initial_session_serial &&
        left.frozen_v4_receive_floor == right.frozen_v4_receive_floor &&
        left.migration_open_sequence == right.migration_open_sequence &&
        left.reserved_transmit_begin == right.reserved_transmit_begin &&
        left.reserved_transmit_end == right.reserved_transmit_end;
}

void intentFromRecord(
    const Role1MigrationTransportRecord &record,
    Role1MigrationTransportPreFreezeIntent &intent
) {
    CryptoProvider::secureZero(&intent, sizeof(intent));
    intent.expected_frozen_campaign = record.campaign;
    intent.ingress_plane = record.ingress_plane;
    intent.expected_old_v4_generation =
        record.pre_freeze_old_v4_generation;
    memcpy(intent.expected_old_v4_digest,
           record.pre_freeze_old_v4_digest,
           sizeof(intent.expected_old_v4_digest));
    intent.initial_attempt_operation_id = record.attempt_operation_id;
    intent.initial_session_serial = record.session_serial;
    intent.frozen_v4_receive_floor = record.rx_replay_floor;
    intent.migration_open_sequence = record.rx_cursor;
    intent.reserved_transmit_begin = record.tx_reservation_begin;
    intent.reserved_transmit_end = record.tx_reserved_end;
}

bool recordMatchesIntent(
    const Role1MigrationTransportRecord &record,
    const Role1MigrationTransportPreFreezeIntent &intent
) {
    Role1MigrationTransportPreFreezeIntent stored = {};
    intentFromRecord(record, stored);
    const bool equal = preFreezeIntentEqual(stored, intent);
    CryptoProvider::secureZero(&stored, sizeof(stored));
    return equal;
}

bool preparationMatchesIntent(
    const Role1MigrationTransportPreparation &preparation,
    const Role1MigrationTransportPreFreezeIntent &intent
) {
    return campaignEqual(preparation.campaign,
                         intent.expected_frozen_campaign) &&
        preparation.ingress_plane == intent.ingress_plane &&
        requestIdEqual(preparation.initial_attempt_operation_id,
                       intent.initial_attempt_operation_id) &&
        preparation.initial_session_serial ==
            intent.initial_session_serial &&
        preparation.frozen_v4_receive_floor ==
            intent.frozen_v4_receive_floor &&
        preparation.migration_open_sequence ==
            intent.migration_open_sequence &&
        preparation.reserved_transmit_begin ==
            intent.reserved_transmit_begin &&
        preparation.reserved_transmit_end ==
            intent.reserved_transmit_end;
}

bool preFreezeAnchorValid(const Role1MigrationTransportRecord &record) {
    return record.pre_freeze_old_v4_generation != 0 &&
        record.pre_freeze_old_v4_generation < UINT64_MAX &&
        record.campaign.frozen_v4_generation ==
            record.pre_freeze_old_v4_generation + 1U &&
        !bytesZero(record.pre_freeze_old_v4_digest,
                   sizeof(record.pre_freeze_old_v4_digest)) &&
        !bytesEqual(record.pre_freeze_old_v4_digest,
                    record.campaign.frozen_v4_digest,
                    sizeof(record.pre_freeze_old_v4_digest));
}

bool stageValueValid(Role1MigrationTransportStage stage) {
    const uint8_t value = static_cast<uint8_t>(stage);
    return (value >= static_cast<uint8_t>(
                Role1MigrationTransportStage::Prepared) &&
            value <= static_cast<uint8_t>(
                Role1MigrationTransportStage::Consumed)) ||
        stage == Role1MigrationTransportStage::PreFreezeIntent;
}

bool attemptStateValid(Role1MigrationTransportAttemptState state) {
    const uint8_t value = static_cast<uint8_t>(state);
    return value >= static_cast<uint8_t>(
            Role1MigrationTransportAttemptState::Active) &&
        value <= static_cast<uint8_t>(
            Role1MigrationTransportAttemptState::Completed);
}

bool writeKindValid(Role1MigrationExactWriteKind kind) {
    return static_cast<uint8_t>(kind) <= static_cast<uint8_t>(
        Role1MigrationExactWriteKind::Terminal);
}

bool writeStateValid(Role1MigrationExactWriteState state) {
    return static_cast<uint8_t>(state) <= static_cast<uint8_t>(
        Role1MigrationExactWriteState::Abandoned);
}

bool mutationValid(Role1MigrationTransportMutation mutation) {
    const uint8_t value = static_cast<uint8_t>(mutation);
    return value >= static_cast<uint8_t>(
            Role1MigrationTransportMutation::Prepare) &&
        value <= static_cast<uint8_t>(
            Role1MigrationTransportMutation::PreFreezeIntent);
}

bool transportProgressValid(Role1MigrationTransportProgress progress) {
    const uint8_t value = static_cast<uint8_t>(progress);
    return value >= static_cast<uint8_t>(
            Role1MigrationTransportProgress::AwaitingHelloResult) &&
        value <= static_cast<uint8_t>(
            Role1MigrationTransportProgress::TerminalDelivered);
}

bool operationInHistory(
    const Role1MigrationTransportRecord &record,
    const core::RequestId &operation
) {
    for (size_t index = 0; index < record.attempt_history_count; ++index) {
        if (requestIdEqual(
                record.attempt_operation_history[index], operation)) {
            return true;
        }
    }
    return false;
}

bool operationHistoryValid(const Role1MigrationTransportRecord &record) {
    if (record.attempt_history_count == 0 ||
        record.attempt_history_count >
            kRole1MigrationTransportMaximumAttempts ||
        record.attempt_serial != record.attempt_history_count ||
        !requestIdEqual(
            record.attempt_operation_id,
            record.attempt_operation_history[
                record.attempt_history_count - 1U])) {
        return false;
    }
    for (size_t index = 0;
         index < kRole1MigrationTransportMaximumAttempts; ++index) {
        const bool occupied = index < record.attempt_history_count;
        if (occupied == requestIdZero(
                record.attempt_operation_history[index])) {
            return false;
        }
        if (!occupied) continue;
        for (size_t previous = 0; previous < index; ++previous) {
            if (requestIdEqual(record.attempt_operation_history[index],
                               record.attempt_operation_history[previous])) {
                return false;
            }
        }
    }
    return true;
}

bool mergeFieldsZero(const Role1MigrationTransportRecord &record) {
    return record.merged_v4_generation == 0 &&
        bytesZero(record.merged_v4_digest,
                  sizeof(record.merged_v4_digest)) &&
        record.catchup_capsule_generation == 0 &&
        bytesZero(record.catchup_capsule_digest,
                  sizeof(record.catchup_capsule_digest)) &&
        record.catchup_authority_generation == 0 &&
        bytesZero(record.catchup_authority_digest,
                  sizeof(record.catchup_authority_digest)) &&
        bytesZero(record.floor_merge_receipt_digest,
                  sizeof(record.floor_merge_receipt_digest)) &&
        record.merged_rx_next_sequence == 0 &&
        record.merged_tx_next_sequence == 0 &&
        static_cast<uint8_t>(record.catchup_phase) == 0 &&
        record.parked_terminal_generation == 0 &&
        bytesZero(record.parked_terminal_digest,
                  sizeof(record.parked_terminal_digest));
}

bool mergeFieldsValid(const Role1MigrationTransportRecord &record) {
    const uint64_t required_rx_floor = record.ingress_plane ==
            Role1MaintenanceIngressPlane::DirectMaintenanceSession
        ? record.rx_replay_floor : record.rx_high_watermark;
    return record.merged_v4_generation >
            record.campaign.frozen_v4_generation &&
        !bytesZero(record.merged_v4_digest,
                   sizeof(record.merged_v4_digest)) &&
        record.catchup_capsule_generation != 0 &&
        record.catchup_capsule_generation != UINT64_MAX &&
        !bytesZero(record.catchup_capsule_digest,
                   sizeof(record.catchup_capsule_digest)) &&
        record.catchup_authority_generation != 0 &&
        record.catchup_authority_generation != UINT64_MAX &&
        !bytesZero(record.catchup_authority_digest,
                   sizeof(record.catchup_authority_digest)) &&
        !bytesZero(record.floor_merge_receipt_digest,
                   sizeof(record.floor_merge_receipt_digest)) &&
        record.merged_rx_next_sequence >= required_rx_floor &&
        record.merged_tx_next_sequence >=
            record.tx_reserved_high_watermark &&
        record.catchup_phase ==
            Role1MigrationReplayFloorCatchUpPhase::RescueVerified &&
        record.parked_terminal_generation != 0 &&
        record.parked_terminal_generation != UINT64_MAX &&
        !bytesZero(record.parked_terminal_digest,
                   sizeof(record.parked_terminal_digest));
}

bool exactWriteFieldsValid(const Role1MigrationTransportRecord &record) {
    if (!writeKindValid(record.exact_write_kind) ||
        !writeStateValid(record.exact_write_state)) {
        return false;
    }
    if (record.exact_write_state ==
            Role1MigrationExactWriteState::None) {
        return record.exact_write_kind ==
                Role1MigrationExactWriteKind::None &&
            record.exact_write_attempt_serial == 0 &&
            record.exact_write_session_serial == 0 &&
            requestIdZero(record.exact_write_operation_id) &&
            record.exact_write_sequence == 0 &&
            bytesZero(record.exact_write_payload_digest,
                      sizeof(record.exact_write_payload_digest));
    }
    if (record.exact_write_kind == Role1MigrationExactWriteKind::None ||
        record.exact_write_attempt_serial == 0 ||
        record.exact_write_attempt_serial == UINT64_MAX ||
        record.exact_write_session_serial == 0 ||
        requestIdZero(record.exact_write_operation_id) ||
        !operationInHistory(record, record.exact_write_operation_id) ||
        record.exact_write_sequence < record.tx_reservation_begin ||
        record.exact_write_sequence >= record.tx_next_sequence ||
        record.exact_write_sequence >= record.tx_reserved_end ||
        bytesZero(record.exact_write_payload_digest,
                  sizeof(record.exact_write_payload_digest))) {
        return false;
    }
    if (record.exact_write_kind ==
            Role1MigrationExactWriteKind::Terminal &&
        record.stage != Role1MigrationTransportStage::Completed &&
        record.stage != Role1MigrationTransportStage::Consumed &&
        record.stage != Role1MigrationTransportStage::Quarantined) {
        return false;
    }
    if (record.exact_write_state ==
            Role1MigrationExactWriteState::Pending) {
        const bool active_attempt = record.attempt_state ==
            Role1MigrationTransportAttemptState::Active;
        const bool completed_terminal =
            record.exact_write_kind ==
                Role1MigrationExactWriteKind::Terminal &&
            record.stage == Role1MigrationTransportStage::Completed &&
            record.attempt_state ==
                Role1MigrationTransportAttemptState::Completed;
        const bool ordered =
            (record.exact_write_kind ==
                 Role1MigrationExactWriteKind::HelloResult &&
             record.transport_progress ==
                 Role1MigrationTransportProgress::AwaitingHelloResult) ||
            (record.exact_write_kind ==
                 Role1MigrationExactWriteKind::MandatorySnapshot &&
             record.transport_progress ==
                 Role1MigrationTransportProgress::
                     AwaitingMandatorySnapshot) ||
            (record.exact_write_kind ==
                 Role1MigrationExactWriteKind::Ready &&
             record.transport_progress ==
                 Role1MigrationTransportProgress::ReadyPermitted) ||
            (record.exact_write_kind ==
                 Role1MigrationExactWriteKind::Terminal &&
             record.transport_progress ==
                 Role1MigrationTransportProgress::ReadyDelivered);
        return ordered && (active_attempt || completed_terminal) &&
            record.exact_write_session_serial == record.session_serial &&
            requestIdEqual(record.exact_write_operation_id,
                           record.attempt_operation_id);
    }
    return true;
}

Role1MigrationTransportStatus recordValid(
    const Role1MigrationTransportRecord &record
) {
    if (record.journal_generation == 0 ||
        record.journal_generation == UINT64_MAX ||
        !stageValueValid(record.stage) ||
        !attemptStateValid(record.attempt_state) ||
        !mutationValid(record.last_mutation) ||
        !transportProgressValid(record.transport_progress) ||
        !campaignValid(record.campaign) ||
        !ingressPlaneValid(record.ingress_plane) ||
        !preFreezeAnchorValid(record) ||
        requestIdZero(record.attempt_operation_id) ||
        record.session_serial == 0 || record.session_serial == UINT64_MAX ||
        !operationHistoryValid(record) ||
        record.rx_replay_floor == 0 ||
        record.rx_replay_floor == UINT64_MAX ||
        record.rx_cursor == 0 ||
        record.rx_cursor == UINT64_MAX ||
        record.rx_high_watermark != record.rx_cursor ||
        record.tx_reservation_begin == 0 ||
        record.tx_reservation_begin >
            UINT64_MAX -
                kRole1MigrationTransportReservedTransmitSequences ||
        record.tx_reserved_end !=
            record.tx_reservation_begin +
                kRole1MigrationTransportReservedTransmitSequences ||
        record.tx_next_sequence < record.tx_reservation_begin ||
        record.tx_next_sequence > record.tx_reserved_end ||
        record.tx_reserved_high_watermark != record.tx_reserved_end ||
        !exactWriteFieldsValid(record)) {
        return Role1MigrationTransportStatus::InvalidField;
    }
    if (record.attempt_abandonment_count > record.attempt_serial ||
        (record.stage == Role1MigrationTransportStage::Consumed &&
         record.attempt_state ==
             Role1MigrationTransportAttemptState::Active) ||
        ((record.stage == Role1MigrationTransportStage::PreFreezeIntent ||
          record.stage == Role1MigrationTransportStage::Prepared ||
          record.stage == Role1MigrationTransportStage::Accepted ||
          record.stage == Role1MigrationTransportStage::Frozen ||
          record.stage ==
              Role1MigrationTransportStage::CompatibilityTerminal) &&
         record.attempt_state ==
             Role1MigrationTransportAttemptState::Completed)) {
        return Role1MigrationTransportStatus::InvalidField;
    }
    if (record.stage == Role1MigrationTransportStage::Consumed) {
        if (!mergeFieldsValid(record) ||
            record.last_mutation !=
                Role1MigrationTransportMutation::ConsumeFloors ||
            record.transport_progress !=
                Role1MigrationTransportProgress::TerminalDelivered ||
            record.exact_write_kind !=
                Role1MigrationExactWriteKind::Terminal ||
            record.exact_write_state !=
                Role1MigrationExactWriteState::Completed ||
            record.attempt_state !=
                Role1MigrationTransportAttemptState::Completed) {
            return Role1MigrationTransportStatus::InvalidField;
        }
    } else if (!mergeFieldsZero(record)) {
        return Role1MigrationTransportStatus::InvalidField;
    }
    if (record.stage == Role1MigrationTransportStage::Quarantined &&
        (record.last_mutation !=
             Role1MigrationTransportMutation::Quarantine ||
         record.attempt_state ==
             Role1MigrationTransportAttemptState::Active ||
         record.exact_write_state ==
             Role1MigrationExactWriteState::Pending)) {
        return Role1MigrationTransportStatus::InvalidField;
    }
    if (record.last_mutation ==
            Role1MigrationTransportMutation::PreFreezeIntent) {
        if (record.journal_generation != 1U ||
            record.stage !=
                Role1MigrationTransportStage::PreFreezeIntent ||
            record.attempt_state !=
                Role1MigrationTransportAttemptState::Active ||
            record.attempt_serial != 1U ||
            record.attempt_history_count != 1U ||
            record.attempt_abandonment_count != 0 ||
            record.session_serial !=
                record.campaign.frozen_v4_generation ||
            record.transport_progress !=
                Role1MigrationTransportProgress::ReadyPermitted ||
            record.exact_write_state !=
                Role1MigrationExactWriteState::None ||
            record.tx_next_sequence != record.tx_reservation_begin) {
            return Role1MigrationTransportStatus::InvalidField;
        }
    } else if (record.last_mutation ==
            Role1MigrationTransportMutation::Prepare) {
        if (record.journal_generation != 2U ||
            record.stage != Role1MigrationTransportStage::Prepared ||
            record.attempt_state !=
                Role1MigrationTransportAttemptState::Active ||
            record.attempt_serial != 1U ||
            record.attempt_history_count != 1U ||
            record.attempt_abandonment_count != 0 ||
            record.session_serial !=
                record.campaign.frozen_v4_generation ||
            record.rx_cursor <= 1U ||
            record.transport_progress !=
                Role1MigrationTransportProgress::ReadyPermitted ||
            record.exact_write_state !=
                Role1MigrationExactWriteState::None ||
            record.tx_next_sequence != record.tx_reservation_begin) {
            return Role1MigrationTransportStatus::InvalidField;
        }
    } else if (record.journal_generation < 2U) {
        return Role1MigrationTransportStatus::InvalidField;
    }
    return Role1MigrationTransportStatus::Ok;
}

void encodeCampaign(
    const Role1MigrationTransportCampaignBinding &campaign,
    uint8_t output[kRole1MigrationTransportJournalEncodedBytes]
) {
    memcpy(output + 24, campaign.board_id.bytes,
           sizeof(campaign.board_id.bytes));
    writeBe64(output + 40, campaign.board_epoch);
    memcpy(output + 48, campaign.pairing_credential_id.bytes,
           sizeof(campaign.pairing_credential_id.bytes));
    writeBe32(output + 64, campaign.credential_key_id);
    writeBe64(output + 72, campaign.credential_generation);
    writeBe64(output + 80, campaign.credential_epoch);
    writeBe64(output + 88, campaign.frozen_v4_generation);
    memcpy(output + 96, campaign.frozen_v4_digest,
           sizeof(campaign.frozen_v4_digest));
    memcpy(output + 128, campaign.signed_manifest_digest,
           sizeof(campaign.signed_manifest_digest));
    memcpy(output + 160, campaign.root_campaign_operation_id.bytes,
           sizeof(campaign.root_campaign_operation_id.bytes));
}

void decodeCampaign(
    const uint8_t input[kRole1MigrationTransportJournalEncodedBytes],
    Role1MigrationTransportCampaignBinding &campaign
) {
    memcpy(campaign.board_id.bytes, input + 24,
           sizeof(campaign.board_id.bytes));
    campaign.board_epoch = readBe64(input + 40);
    memcpy(campaign.pairing_credential_id.bytes, input + 48,
           sizeof(campaign.pairing_credential_id.bytes));
    campaign.credential_key_id = readBe32(input + 64);
    campaign.credential_generation = readBe64(input + 72);
    campaign.credential_epoch = readBe64(input + 80);
    campaign.frozen_v4_generation = readBe64(input + 88);
    memcpy(campaign.frozen_v4_digest, input + 96,
           sizeof(campaign.frozen_v4_digest));
    memcpy(campaign.signed_manifest_digest, input + 128,
           sizeof(campaign.signed_manifest_digest));
    memcpy(campaign.root_campaign_operation_id.bytes, input + 160,
           sizeof(campaign.root_campaign_operation_id.bytes));
}

struct SlotObservation final {
    bool absent;
    bool valid;
    bool recoverably_torn;
    size_t length;
    Role1MigrationTransportStatus status;
    Role1MigrationTransportRecord record;
    uint8_t image[kRole1MigrationTransportJournalEncodedBytes];
};

struct JournalRecordComparisonWorkingSet final {
    Role1MigrationTransportRecord expected;
    uint8_t left_image[kRole1MigrationTransportJournalEncodedBytes];
    uint8_t right_image[kRole1MigrationTransportJournalEncodedBytes];
};

struct JournalLoadWorkingSet final {
    SlotObservation slots[2];
    uint8_t readback[kRole1MigrationTransportJournalEncodedBytes];
    Role1MigrationTransportRecord selected_record;
    JournalRecordComparisonWorkingSet comparison;
};

// A lease-scoped view into JournalLoadWorkingSet.  The pure durable observer
// fills this view without changing an AtomicRole1MigrationTransportJournal;
// callers must consume it before the working-set lease is released.
struct JournalDurableObservationView final {
    bool empty;
    bool durable_quarantine;
    bool recoverable_peer;
    uint8_t selected_slot;
    uint8_t recoverable_peer_slot;
    size_t recoverable_peer_length;
    const Role1MigrationTransportRecord *selected_record;
    const uint8_t *selected_image;
    const uint8_t *recoverable_peer_image;
};

struct JournalCommitWorkingSet final {
    uint8_t candidate_image[kRole1MigrationTransportJournalEncodedBytes];
    uint8_t scratch[kRole1MigrationTransportJournalEncodedBytes];
    Role1MigrationTransportRecord readback_record;
    JournalRecordComparisonWorkingSet comparison;
};

static_assert(
    sizeof(JournalLoadWorkingSet) <=
        kRole1MigrationTransportJournalWorkingSetBytes &&
        sizeof(JournalCommitWorkingSet) <=
            kRole1MigrationTransportJournalWorkingSetBytes &&
        sizeof(JournalRecordComparisonWorkingSet) <=
            kRole1MigrationTransportJournalWorkingSetBytes,
    "Role-1 transport journal working set capacity is too small");
static_assert(
    alignof(JournalLoadWorkingSet) <= alignof(max_align_t) &&
        alignof(JournalCommitWorkingSet) <= alignof(max_align_t) &&
        alignof(JournalRecordComparisonWorkingSet) <= alignof(max_align_t),
    "Role-1 transport journal working set alignment is too small");

template <typename T>
class JournalWorkingLease final {
public:
    explicit JournalWorkingLease(
        Role1MigrationTransportJournalWorkingSet &owner
    ) : lease_(owner, sizeof(T), alignof(T)), value_(nullptr) {
        void *memory = lease_.memory();
        if (memory != nullptr) value_ = new (memory) T{};
    }

    ~JournalWorkingLease() {
        if (value_ == nullptr) return;
        value_->~T();
        value_ = nullptr;
    }

    JournalWorkingLease(const JournalWorkingLease &) = delete;
    JournalWorkingLease &operator=(const JournalWorkingLease &) = delete;

    T *get() { return value_; }

private:
    Role1MigrationTransportJournalWorkingLease lease_;
    T *value_;
};

bool recordsEncodeEqual(
    const Role1MigrationTransportRecord &left,
    const Role1MigrationTransportRecord &right,
    JournalRecordComparisonWorkingSet &working
) {
    const bool encoded = encodeRole1MigrationTransportRecord(
            left, working.left_image) ==
                Role1MigrationTransportStatus::Ok &&
        encodeRole1MigrationTransportRecord(
            right, working.right_image) ==
                Role1MigrationTransportStatus::Ok;
    const bool equal = encoded && bytesEqual(
        working.left_image, working.right_image,
        sizeof(working.left_image));
    CryptoProvider::secureZero(
        working.left_image, sizeof(working.left_image));
    CryptoProvider::secureZero(
        working.right_image, sizeof(working.right_image));
    return equal;
}

bool ordinaryStageSuccessor(
    Role1MigrationTransportStage older,
    Role1MigrationTransportStage newer
) {
    return (older == Role1MigrationTransportStage::Prepared &&
            newer == Role1MigrationTransportStage::Accepted) ||
        (older == Role1MigrationTransportStage::Accepted &&
         newer == Role1MigrationTransportStage::Frozen) ||
        (older == Role1MigrationTransportStage::Frozen &&
         newer == Role1MigrationTransportStage::CompatibilityTerminal) ||
        (older == Role1MigrationTransportStage::CompatibilityTerminal &&
         newer == Role1MigrationTransportStage::Completed);
}

bool historyPrefixEqual(
    const Role1MigrationTransportRecord &older,
    const Role1MigrationTransportRecord &newer
) {
    if (newer.attempt_history_count < older.attempt_history_count) {
        return false;
    }
    for (size_t index = 0; index < older.attempt_history_count; ++index) {
        if (!requestIdEqual(older.attempt_operation_history[index],
                            newer.attempt_operation_history[index])) {
            return false;
        }
    }
    return true;
}

bool adjacentHistoryValid(
    const Role1MigrationTransportRecord &older,
    const Role1MigrationTransportRecord &newer,
    JournalRecordComparisonWorkingSet &working
) {
    if (older.journal_generation == UINT64_MAX ||
        newer.journal_generation != older.journal_generation + 1U ||
        !campaignEqual(older.campaign, newer.campaign) ||
        older.ingress_plane != newer.ingress_plane ||
        older.pre_freeze_old_v4_generation !=
            newer.pre_freeze_old_v4_generation ||
        !bytesEqual(older.pre_freeze_old_v4_digest,
                    newer.pre_freeze_old_v4_digest,
                    sizeof(older.pre_freeze_old_v4_digest)) ||
        older.rx_replay_floor != newer.rx_replay_floor ||
        older.tx_reservation_begin != newer.tx_reservation_begin ||
        older.tx_reserved_end != newer.tx_reserved_end ||
        older.tx_reserved_high_watermark !=
            newer.tx_reserved_high_watermark ||
        newer.rx_cursor < older.rx_cursor ||
        newer.rx_high_watermark != newer.rx_cursor ||
        newer.tx_next_sequence < older.tx_next_sequence ||
        !historyPrefixEqual(older, newer)) {
        return false;
    }

    Role1MigrationTransportRecord &expected = working.expected;
    expected = older;
    expected.journal_generation = newer.journal_generation;
    expected.last_mutation = newer.last_mutation;
    switch (newer.last_mutation) {
        case Role1MigrationTransportMutation::Stage:
            if (!ordinaryStageSuccessor(older.stage, newer.stage) ||
                older.attempt_state !=
                    Role1MigrationTransportAttemptState::Active) {
                return false;
            }
            if ((newer.stage == Role1MigrationTransportStage::Frozen ||
                 newer.stage ==
                     Role1MigrationTransportStage::Completed) &&
                older.transport_progress !=
                    Role1MigrationTransportProgress::ReadyDelivered) {
                return false;
            }
            expected.stage = newer.stage;
            if (newer.stage == Role1MigrationTransportStage::Completed &&
                expected.attempt_state ==
                    Role1MigrationTransportAttemptState::Active) {
                expected.attempt_state =
                    Role1MigrationTransportAttemptState::Completed;
            }
            break;
        case Role1MigrationTransportMutation::Inbound:
            if (older.rx_cursor == UINT64_MAX - 1U ||
                newer.rx_cursor != older.rx_cursor + 1U) {
                return false;
            }
            expected.rx_cursor = newer.rx_cursor;
            expected.rx_high_watermark = newer.rx_high_watermark;
            break;
        case Role1MigrationTransportMutation::FreshAttempt:
            {
            const bool receive_successor = older.ingress_plane ==
                    Role1MaintenanceIngressPlane::DirectMaintenanceSession
                ? newer.rx_cursor > older.rx_cursor &&
                    newer.rx_cursor - older.rx_cursor <=
                        rangelink::protocol::
                            kLanMaintenanceMaximumAuthenticatedForwardGap +
                            1U
                : older.rx_cursor < UINT64_MAX &&
                    newer.rx_cursor == older.rx_cursor + 1U;
            if ((older.attempt_state !=
                     Role1MigrationTransportAttemptState::Abandoned &&
                 !(older.stage ==
                       Role1MigrationTransportStage::Completed &&
                   older.attempt_state ==
                       Role1MigrationTransportAttemptState::Completed)) ||
                older.stage == Role1MigrationTransportStage::Consumed ||
                older.stage ==
                    Role1MigrationTransportStage::Quarantined ||
                older.transport_progress ==
                    Role1MigrationTransportProgress::TerminalDelivered ||
                newer.attempt_history_count !=
                    older.attempt_history_count + 1U ||
                newer.attempt_serial != older.attempt_serial + 1U ||
                newer.session_serial <= older.session_serial ||
                !receive_successor ||
                operationInHistory(older, newer.attempt_operation_id)) {
                return false;
            }
            expected.attempt_history_count = newer.attempt_history_count;
            expected.attempt_operation_history[
                newer.attempt_history_count - 1U] =
                    newer.attempt_operation_id;
            expected.attempt_operation_id = newer.attempt_operation_id;
            expected.session_serial = newer.session_serial;
            expected.attempt_serial = newer.attempt_serial;
            expected.attempt_state =
                Role1MigrationTransportAttemptState::Active;
            expected.transport_progress =
                Role1MigrationTransportProgress::AwaitingHelloResult;
            expected.rx_cursor = newer.rx_cursor;
            expected.rx_high_watermark = newer.rx_high_watermark;
            break;
            }
        case Role1MigrationTransportMutation::BeginExactWrite:
            if (older.exact_write_state ==
                    Role1MigrationExactWriteState::Pending ||
                older.tx_next_sequence == older.tx_reserved_end ||
                older.tx_next_sequence == UINT64_MAX ||
                older.exact_write_attempt_serial >= UINT64_MAX - 1U ||
                newer.exact_write_attempt_serial !=
                    older.exact_write_attempt_serial + 1U ||
                newer.exact_write_state !=
                    Role1MigrationExactWriteState::Pending ||
                newer.exact_write_kind ==
                    Role1MigrationExactWriteKind::None ||
                newer.exact_write_sequence != older.tx_next_sequence ||
                newer.tx_next_sequence != older.tx_next_sequence + 1U ||
                newer.exact_write_session_serial != older.session_serial ||
                !requestIdEqual(newer.exact_write_operation_id,
                                older.attempt_operation_id)) {
                return false;
            }
            expected.exact_write_kind = newer.exact_write_kind;
            expected.exact_write_state = newer.exact_write_state;
            expected.exact_write_attempt_serial =
                newer.exact_write_attempt_serial;
            expected.exact_write_session_serial =
                newer.exact_write_session_serial;
            expected.exact_write_operation_id =
                newer.exact_write_operation_id;
            expected.exact_write_sequence = newer.exact_write_sequence;
            memcpy(expected.exact_write_payload_digest,
                   newer.exact_write_payload_digest,
                   sizeof(expected.exact_write_payload_digest));
            expected.tx_next_sequence = newer.tx_next_sequence;
            break;
        case Role1MigrationTransportMutation::FinishExactWrite:
            if (older.exact_write_state !=
                    Role1MigrationExactWriteState::Pending ||
                (newer.exact_write_state !=
                     Role1MigrationExactWriteState::Completed &&
                 newer.exact_write_state !=
                     Role1MigrationExactWriteState::Abandoned)) {
                return false;
            }
            expected.exact_write_state = newer.exact_write_state;
            if (newer.exact_write_state ==
                    Role1MigrationExactWriteState::Abandoned &&
                expected.attempt_state !=
                    Role1MigrationTransportAttemptState::Abandoned) {
                expected.attempt_state =
                    Role1MigrationTransportAttemptState::Abandoned;
                ++expected.attempt_abandonment_count;
            } else if (newer.exact_write_state ==
                    Role1MigrationExactWriteState::Completed) {
                switch (newer.exact_write_kind) {
                    case Role1MigrationExactWriteKind::HelloResult:
                        expected.transport_progress =
                            Role1MigrationTransportProgress::
                                AwaitingMandatorySnapshot;
                        break;
                    case Role1MigrationExactWriteKind::MandatorySnapshot:
                        expected.transport_progress =
                            Role1MigrationTransportProgress::ReadyPermitted;
                        break;
                    case Role1MigrationExactWriteKind::Ready:
                        expected.transport_progress =
                            Role1MigrationTransportProgress::ReadyDelivered;
                        break;
                    case Role1MigrationExactWriteKind::Terminal:
                        expected.transport_progress =
                            Role1MigrationTransportProgress::
                                TerminalDelivered;
                        if (expected.stage ==
                                Role1MigrationTransportStage::Completed) {
                            expected.attempt_state =
                                Role1MigrationTransportAttemptState::
                                    Completed;
                        }
                        break;
                    case Role1MigrationExactWriteKind::None:
                        return false;
                }
            }
            break;
        case Role1MigrationTransportMutation::RecoverBoot:
            if (older.exact_write_state !=
                    Role1MigrationExactWriteState::Pending &&
                older.attempt_state !=
                    Role1MigrationTransportAttemptState::Active) {
                return false;
            }
            if (expected.exact_write_state ==
                    Role1MigrationExactWriteState::Pending) {
                expected.exact_write_state =
                    Role1MigrationExactWriteState::Abandoned;
            }
            if (expected.attempt_state ==
                    Role1MigrationTransportAttemptState::Active) {
                expected.attempt_state =
                    Role1MigrationTransportAttemptState::Abandoned;
                ++expected.attempt_abandonment_count;
            }
            break;
        case Role1MigrationTransportMutation::ConsumeFloors:
            if (older.stage != Role1MigrationTransportStage::Completed ||
                newer.stage != Role1MigrationTransportStage::Consumed ||
                older.exact_write_state ==
                    Role1MigrationExactWriteState::Pending ||
                older.transport_progress !=
                    Role1MigrationTransportProgress::TerminalDelivered ||
                older.exact_write_kind !=
                    Role1MigrationExactWriteKind::Terminal ||
                older.exact_write_state !=
                    Role1MigrationExactWriteState::Completed ||
                older.attempt_state !=
                    Role1MigrationTransportAttemptState::Completed) {
                return false;
            }
            expected.stage = Role1MigrationTransportStage::Consumed;
            expected.merged_v4_generation = newer.merged_v4_generation;
            memcpy(expected.merged_v4_digest, newer.merged_v4_digest,
                   sizeof(expected.merged_v4_digest));
            expected.catchup_capsule_generation =
                newer.catchup_capsule_generation;
            memcpy(expected.catchup_capsule_digest,
                   newer.catchup_capsule_digest,
                   sizeof(expected.catchup_capsule_digest));
            expected.catchup_authority_generation =
                newer.catchup_authority_generation;
            memcpy(expected.catchup_authority_digest,
                   newer.catchup_authority_digest,
                   sizeof(expected.catchup_authority_digest));
            memcpy(expected.floor_merge_receipt_digest,
                   newer.floor_merge_receipt_digest,
                   sizeof(expected.floor_merge_receipt_digest));
            expected.merged_rx_next_sequence =
                newer.merged_rx_next_sequence;
            expected.merged_tx_next_sequence =
                newer.merged_tx_next_sequence;
            expected.catchup_phase = newer.catchup_phase;
            expected.parked_terminal_generation =
                newer.parked_terminal_generation;
            memcpy(expected.parked_terminal_digest,
                   newer.parked_terminal_digest,
                   sizeof(expected.parked_terminal_digest));
            break;
        case Role1MigrationTransportMutation::Quarantine:
            if (older.stage == Role1MigrationTransportStage::Consumed ||
                older.stage == Role1MigrationTransportStage::Quarantined ||
                newer.stage != Role1MigrationTransportStage::Quarantined) {
                return false;
            }
            expected.stage = Role1MigrationTransportStage::Quarantined;
            if (expected.exact_write_state ==
                    Role1MigrationExactWriteState::Pending) {
                expected.exact_write_state =
                    Role1MigrationExactWriteState::Abandoned;
            }
            if (expected.attempt_state ==
                    Role1MigrationTransportAttemptState::Active) {
                expected.attempt_state =
                    Role1MigrationTransportAttemptState::Abandoned;
                ++expected.attempt_abandonment_count;
            }
            break;
        case Role1MigrationTransportMutation::AbandonAttempt:
            if (older.attempt_state !=
                    Role1MigrationTransportAttemptState::Active) {
                return false;
            }
            if (expected.exact_write_state ==
                    Role1MigrationExactWriteState::Pending) {
                expected.exact_write_state =
                    Role1MigrationExactWriteState::Abandoned;
            }
            expected.attempt_state =
                Role1MigrationTransportAttemptState::Abandoned;
            ++expected.attempt_abandonment_count;
            break;
        case Role1MigrationTransportMutation::Prepare:
            if (older.journal_generation != 1U ||
                older.stage !=
                    Role1MigrationTransportStage::PreFreezeIntent ||
                older.last_mutation !=
                    Role1MigrationTransportMutation::PreFreezeIntent ||
                newer.stage != Role1MigrationTransportStage::Prepared ||
                newer.rx_cursor != older.rx_cursor + 1U ||
                newer.attempt_state != older.attempt_state ||
                newer.transport_progress != older.transport_progress ||
                newer.tx_next_sequence != older.tx_next_sequence) {
                return false;
            }
            expected.stage = Role1MigrationTransportStage::Prepared;
            expected.rx_cursor = newer.rx_cursor;
            expected.rx_high_watermark = newer.rx_high_watermark;
            break;
        case Role1MigrationTransportMutation::PreFreezeIntent:
            return false;
    }
    const bool exact = recordsEncodeEqual(expected, newer, working);
    CryptoProvider::secureZero(&expected, sizeof(expected));
    return exact;
}

Role1MigrationTransportStatus inspectSlot(
    Role1MigrationTransportJournalBlobStore &store,
    uint8_t slot,
    SlotObservation &observation
) {
    CryptoProvider::secureZero(&observation, sizeof(observation));
    if (!store.readRole1MigrationTransportSlot(
            slot, observation.image, sizeof(observation.image),
            observation.length)) {
        observation.status = Role1MigrationTransportStatus::IoFailure;
        return observation.status;
    }
    if (observation.length == 0) {
        observation.absent = true;
        observation.status = Role1MigrationTransportStatus::Empty;
        return observation.status;
    }
    if (observation.length !=
            kRole1MigrationTransportJournalEncodedBytes) {
        observation.recoverably_torn = observation.length <
            kRole1MigrationTransportJournalEncodedBytes;
        observation.status =
            Role1MigrationTransportStatus::LengthMismatch;
        return observation.status;
    }
    observation.status = decodeRole1MigrationTransportRecord(
        observation.image, observation.length, observation.record);
    observation.valid = observation.status ==
        Role1MigrationTransportStatus::Ok;
    return observation.status;
}

bool observationImagesEqual(
    const SlotObservation &left,
    const SlotObservation &right
) {
    return left.length == right.length &&
        bytesEqual(left.image, right.image, left.length);
}

bool slotMatchesGeneration(uint8_t slot, uint64_t generation) {
    return generation != 0 &&
        slot == static_cast<uint8_t>((generation - 1U) & 1U);
}

Role1MigrationTransportBootDecision durableBootDecision(
    bool loaded,
    bool quarantined,
    bool has_record,
    const Role1MigrationTransportRecord *current
) {
    Role1MigrationTransportBootDecision decision = {};
    if (quarantined ||
        (has_record && current != nullptr &&
         current->stage == Role1MigrationTransportStage::Quarantined)) {
        decision.mode = Role1MigrationTransportBootMode::Quarantined;
        return decision;
    }
    if (!loaded || !has_record || current == nullptr) {
        decision.mode = Role1MigrationTransportBootMode::NormalRuntime;
        return decision;
    }
    switch (current->stage) {
        case Role1MigrationTransportStage::PreFreezeIntent:
        case Role1MigrationTransportStage::Prepared:
            decision.mode =
                Role1MigrationTransportBootMode::StickyPreparation;
            break;
        case Role1MigrationTransportStage::Accepted:
        case Role1MigrationTransportStage::Frozen:
        case Role1MigrationTransportStage::CompatibilityTerminal:
            decision.mode =
                Role1MigrationTransportBootMode::StickyMaintenance;
            break;
        case Role1MigrationTransportStage::Completed:
            decision.mode =
                Role1MigrationTransportBootMode::StickyFloorMerge;
            break;
        case Role1MigrationTransportStage::Consumed:
            decision.mode =
                Role1MigrationTransportBootMode::StickyPostMerge;
            break;
        case Role1MigrationTransportStage::Quarantined:
            decision.mode = Role1MigrationTransportBootMode::Quarantined;
            break;
    }
    const bool unresolved_pre_freeze = current->stage ==
        Role1MigrationTransportStage::PreFreezeIntent;
    decision.abandon_active_attempt_before_reconnect =
        !unresolved_pre_freeze && current->attempt_state ==
            Role1MigrationTransportAttemptState::Active;
    decision.abandon_pending_exact_write_before_reconnect =
        !unresolved_pre_freeze && current->exact_write_state ==
            Role1MigrationExactWriteState::Pending;
    decision.fresh_attempt_must_start_at_offset_zero =
        (current->stage != Role1MigrationTransportStage::Completed &&
         current->stage != Role1MigrationTransportStage::Consumed &&
         current->stage != Role1MigrationTransportStage::Quarantined) ||
        (current->stage == Role1MigrationTransportStage::Completed &&
         current->transport_progress !=
             Role1MigrationTransportProgress::TerminalDelivered);
    return decision;
}

// Single physical A/B observation primitive shared by boot load and the
// read-only live observer.  It reads and validates durable bytes only; it has
// no AtomicRole1MigrationTransportJournal reference and therefore cannot
// bind a store, replace current_, alter recovery state or set the volatile
// reboot rebind fence.
Role1MigrationTransportStatus observeDurableJournal(
    Role1MigrationTransportJournalBlobStore &store,
    JournalLoadWorkingSet &working,
    JournalDurableObservationView &observation
) {
    CryptoProvider::secureZero(&observation, sizeof(observation));
    SlotObservation (&slots)[2] = working.slots;
    const Role1MigrationTransportStatus status0 =
        inspectSlot(store, 0, slots[0]);
    const Role1MigrationTransportStatus status1 =
        inspectSlot(store, 1, slots[1]);
    if (status0 == Role1MigrationTransportStatus::IoFailure ||
        status1 == Role1MigrationTransportStatus::IoFailure ||
        status0 == Role1MigrationTransportStatus::ResourceLimit ||
        status1 == Role1MigrationTransportStatus::ResourceLimit ||
        status0 == Role1MigrationTransportStatus::HashFailure ||
        status1 == Role1MigrationTransportStatus::HashFailure) {
        return status0 == Role1MigrationTransportStatus::IoFailure ||
                status0 == Role1MigrationTransportStatus::ResourceLimit ||
                status0 == Role1MigrationTransportStatus::HashFailure
            ? status0 : status1;
    }

    const bool classified0 = slots[0].valid || slots[0].absent ||
        slots[0].recoverably_torn;
    const bool classified1 = slots[1].valid || slots[1].absent ||
        slots[1].recoverably_torn;
    if (!classified0 || !classified1) {
        return !classified0 ? status0 : status1;
    }

    if (slots[0].absent && slots[1].absent) {
        observation.empty = true;
        return Role1MigrationTransportStatus::Empty;
    }
    if ((slots[0].recoverably_torn && slots[1].absent) ||
        (slots[1].recoverably_torn && slots[0].absent) ||
        (!slots[0].valid && !slots[1].valid)) {
        return Role1MigrationTransportStatus::GenerationGap;
    }
    if ((slots[0].valid && slots[1].absent &&
         (slots[0].record.journal_generation != 1U ||
          slots[0].record.last_mutation !=
              Role1MigrationTransportMutation::PreFreezeIntent ||
          slots[0].record.stage !=
              Role1MigrationTransportStage::PreFreezeIntent)) ||
        (slots[1].valid && slots[0].absent)) {
        return Role1MigrationTransportStatus::GenerationGap;
    }

    if ((slots[0].valid && slots[1].recoverably_torn &&
         !slotMatchesGeneration(0, slots[0].record.journal_generation)) ||
        (slots[1].valid && slots[0].recoverably_torn &&
         !slotMatchesGeneration(1, slots[1].record.journal_generation))) {
        return Role1MigrationTransportStatus::ImpossibleHistory;
    }

    size_t selected = slots[1].valid ? 1U : 0U;
    if (slots[0].valid && slots[1].valid) {
        const uint64_t generation0 = slots[0].record.journal_generation;
        const uint64_t generation1 = slots[1].record.journal_generation;
        if (generation0 == generation1) {
            if (!observationImagesEqual(slots[0], slots[1])) {
                return Role1MigrationTransportStatus::DivergentSlots;
            }
            selected = 0;
        } else {
            const size_t newer = generation1 > generation0 ? 1U : 0U;
            const size_t older = newer ^ 1U;
            const uint64_t difference =
                slots[newer].record.journal_generation -
                slots[older].record.journal_generation;
            if (difference != 1U) {
                return Role1MigrationTransportStatus::GenerationGap;
            }
            if (!slotMatchesGeneration(
                    static_cast<uint8_t>(newer),
                    slots[newer].record.journal_generation) ||
                !slotMatchesGeneration(
                    static_cast<uint8_t>(older),
                    slots[older].record.journal_generation)) {
                return Role1MigrationTransportStatus::ImpossibleHistory;
            }
            if (!adjacentHistoryValid(
                    slots[older].record, slots[newer].record,
                    working.comparison)) {
                return Role1MigrationTransportStatus::ImpossibleHistory;
            }
            selected = newer;
        }
    }

    if ((slots[0].valid && slots[1].recoverably_torn) ||
        (slots[1].valid && slots[0].recoverably_torn)) {
        observation.recoverable_peer = true;
        observation.recoverable_peer_slot =
            slots[0].recoverably_torn ? 0U : 1U;
        const SlotObservation &peer =
            slots[observation.recoverable_peer_slot];
        observation.recoverable_peer_length = peer.length;
        observation.recoverable_peer_image = peer.image;
    }

    uint8_t (&readback)[kRole1MigrationTransportJournalEncodedBytes] =
        working.readback;
    size_t readback_length = 0;
    const bool reread = store.readRole1MigrationTransportSlot(
        static_cast<uint8_t>(selected), readback, sizeof(readback),
        readback_length);
    Role1MigrationTransportRecord &selected_record =
        working.selected_record;
    const Role1MigrationTransportStatus decoded = reread &&
            readback_length == slots[selected].length &&
            bytesEqual(readback, slots[selected].image, readback_length)
        ? decodeRole1MigrationTransportRecord(
              readback, readback_length, selected_record)
        : Role1MigrationTransportStatus::ReadbackFailure;
    if (decoded != Role1MigrationTransportStatus::Ok ||
        selected_record.journal_generation !=
            slots[selected].record.journal_generation) {
        return decoded == Role1MigrationTransportStatus::ResourceLimit ||
                decoded == Role1MigrationTransportStatus::HashFailure
            ? decoded : Role1MigrationTransportStatus::ReadbackFailure;
    }

    observation.selected_slot = static_cast<uint8_t>(selected);
    observation.selected_record = &selected_record;
    observation.selected_image = readback;
    observation.durable_quarantine = selected_record.stage ==
        Role1MigrationTransportStage::Quarantined;
    return observation.durable_quarantine
        ? Role1MigrationTransportStatus::Quarantined
        : Role1MigrationTransportStatus::Ok;
}

void fillAdmission(
    const Role1MigrationTransportRecord &record,
    Role1MigrationTransportAttemptAdmission &admission
) {
    CryptoProvider::secureZero(&admission, sizeof(admission));
    admission.operation_id = record.attempt_operation_id;
    admission.session_serial = record.session_serial;
    admission.attempt_serial = record.attempt_serial;
    admission.required_image_offset = 0;
}

} // namespace

Role1MigrationTransportStatus encodeRole1MigrationTransportRecord(
    const Role1MigrationTransportRecord &record,
    uint8_t output[kRole1MigrationTransportJournalEncodedBytes]
) {
    if (output == nullptr) {
        return Role1MigrationTransportStatus::InvalidArgument;
    }
    const Role1MigrationTransportStatus valid = recordValid(record);
    if (valid != Role1MigrationTransportStatus::Ok) {
        CryptoProvider::secureZero(
            output, kRole1MigrationTransportJournalEncodedBytes);
        return valid;
    }
    memset(output, 0, kRole1MigrationTransportJournalEncodedBytes);
    memcpy(output, kMagic, sizeof(kMagic));
    writeBe16(output + 4,
              kRole1MigrationTransportJournalSchemaVersion);
    writeBe16(output + 6,
              static_cast<uint16_t>(
                  kRole1MigrationTransportJournalEncodedBytes));
    writeBe64(output + 8, record.journal_generation);
    output[16] = static_cast<uint8_t>(record.stage);
    output[17] = static_cast<uint8_t>(record.attempt_state);
    output[18] = static_cast<uint8_t>(record.exact_write_kind);
    output[19] = static_cast<uint8_t>(record.exact_write_state);
    output[20] = static_cast<uint8_t>(record.last_mutation);
    output[21] = record.attempt_history_count;
    output[22] = static_cast<uint8_t>(record.transport_progress);
    output[23] = static_cast<uint8_t>(record.ingress_plane);
    encodeCampaign(record.campaign, output);
    memcpy(output + 176, record.attempt_operation_id.bytes,
           sizeof(record.attempt_operation_id.bytes));
    writeBe64(output + 192, record.session_serial);
    writeBe64(output + 200, record.attempt_serial);
    writeBe64(output + 208, record.rx_replay_floor);
    writeBe64(output + 216, record.rx_cursor);
    writeBe64(output + 224, record.rx_high_watermark);
    writeBe64(output + 232, record.tx_reservation_begin);
    writeBe64(output + 240, record.tx_next_sequence);
    writeBe64(output + 248, record.tx_reserved_end);
    writeBe64(output + 256, record.tx_reserved_high_watermark);
    writeBe64(output + 264, record.exact_write_attempt_serial);
    writeBe64(output + 272, record.exact_write_session_serial);
    memcpy(output + 280, record.exact_write_operation_id.bytes,
           sizeof(record.exact_write_operation_id.bytes));
    writeBe64(output + 296, record.exact_write_sequence);
    memcpy(output + 304, record.exact_write_payload_digest,
           sizeof(record.exact_write_payload_digest));
    writeBe64(output + 336, record.attempt_abandonment_count);
    for (size_t index = 0;
         index < kRole1MigrationTransportMaximumAttempts; ++index) {
        memcpy(output + 344 + index * 16U,
               record.attempt_operation_history[index].bytes, 16);
    }
    writeBe64(output + 472, record.merged_v4_generation);
    memcpy(output + 480, record.merged_v4_digest,
           sizeof(record.merged_v4_digest));
    writeBe64(output + 512, record.catchup_capsule_generation);
    memcpy(output + 520, record.catchup_capsule_digest,
           sizeof(record.catchup_capsule_digest));
    writeBe64(output + 552, record.catchup_authority_generation);
    memcpy(output + 560, record.catchup_authority_digest,
           sizeof(record.catchup_authority_digest));
    memcpy(output + 592, record.floor_merge_receipt_digest,
           sizeof(record.floor_merge_receipt_digest));
    writeBe64(output + 624, record.merged_rx_next_sequence);
    writeBe64(output + 632, record.merged_tx_next_sequence);
    output[640] = static_cast<uint8_t>(record.catchup_phase);
    writeBe64(output + 648, record.parked_terminal_generation);
    memcpy(output + 656, record.parked_terminal_digest,
           sizeof(record.parked_terminal_digest));
    writeBe64(output + 688,
              record.pre_freeze_old_v4_generation);
    memcpy(output + 696, record.pre_freeze_old_v4_digest,
           sizeof(record.pre_freeze_old_v4_digest));

    uint8_t digest[32] = {};
    const Role1MigrationTransportStatus hashed = hashBytes(
        output, kRecordDigestOffset, digest);
    if (hashed != Role1MigrationTransportStatus::Ok) {
        CryptoProvider::secureZero(digest, sizeof(digest));
        CryptoProvider::secureZero(
            output, kRole1MigrationTransportJournalEncodedBytes);
        return hashed;
    }
    memcpy(output + kRecordDigestOffset, digest, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    writeBe32(output + kRecordCrcOffset,
              imageCrc(output, kRecordCrcOffset));
    return Role1MigrationTransportStatus::Ok;
}

Role1MigrationTransportStatus decodeRole1MigrationTransportRecord(
    const uint8_t *input,
    size_t length,
    Role1MigrationTransportRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (input == nullptr) {
        return Role1MigrationTransportStatus::InvalidArgument;
    }
    if (length != kRole1MigrationTransportJournalEncodedBytes) {
        return Role1MigrationTransportStatus::LengthMismatch;
    }
    if (memcmp(input, kMagic, sizeof(kMagic)) != 0) {
        return Role1MigrationTransportStatus::BadMagic;
    }
    const uint16_t schema = readBe16(input + 4);
    if (schema != kRole1MigrationTransportJournalSchemaVersion &&
        schema != kRole1MigrationTransportJournalLegacySchemaVersion) {
        return Role1MigrationTransportStatus::UnsupportedSchema;
    }
    if (readBe16(input + 6) !=
            kRole1MigrationTransportJournalEncodedBytes) {
        return Role1MigrationTransportStatus::LengthMismatch;
    }
    if (schema == kRole1MigrationTransportJournalLegacySchemaVersion &&
        input[23] != 0) {
        return Role1MigrationTransportStatus::InvalidField;
    }
    for (size_t index = 68; index < 72; ++index) {
        if (input[index] != 0) {
            return Role1MigrationTransportStatus::InvalidField;
        }
    }
    for (size_t index = 641; index < 648; ++index) {
        if (input[index] != 0) {
            return Role1MigrationTransportStatus::InvalidField;
        }
    }
    for (size_t index = 728; index < kRecordDigestOffset; ++index) {
        if (input[index] != 0) {
            return Role1MigrationTransportStatus::InvalidField;
        }
    }
    if (readBe32(input + kRecordCrcOffset) !=
            imageCrc(input, kRecordCrcOffset)) {
        return Role1MigrationTransportStatus::CrcMismatch;
    }
    uint8_t digest[32] = {};
    const Role1MigrationTransportStatus hashed = hashBytes(
        input, kRecordDigestOffset, digest);
    const bool digest_matches =
        hashed == Role1MigrationTransportStatus::Ok &&
        bytesEqual(digest, input + kRecordDigestOffset, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    if (hashed != Role1MigrationTransportStatus::Ok) return hashed;
    if (!digest_matches) {
        return Role1MigrationTransportStatus::DigestMismatch;
    }

    record.journal_generation = readBe64(input + 8);
    record.stage = static_cast<Role1MigrationTransportStage>(input[16]);
    record.attempt_state =
        static_cast<Role1MigrationTransportAttemptState>(input[17]);
    record.exact_write_kind =
        static_cast<Role1MigrationExactWriteKind>(input[18]);
    record.exact_write_state =
        static_cast<Role1MigrationExactWriteState>(input[19]);
    record.last_mutation =
        static_cast<Role1MigrationTransportMutation>(input[20]);
    record.attempt_history_count = input[21];
    record.transport_progress =
        static_cast<Role1MigrationTransportProgress>(input[22]);
    record.ingress_plane = schema ==
            kRole1MigrationTransportJournalLegacySchemaVersion
        ? Role1MaintenanceIngressPlane::LegacyApplicationSession
        : static_cast<Role1MaintenanceIngressPlane>(input[23]);
    decodeCampaign(input, record.campaign);
    memcpy(record.attempt_operation_id.bytes, input + 176,
           sizeof(record.attempt_operation_id.bytes));
    record.session_serial = readBe64(input + 192);
    record.attempt_serial = readBe64(input + 200);
    record.rx_replay_floor = readBe64(input + 208);
    record.rx_cursor = readBe64(input + 216);
    record.rx_high_watermark = readBe64(input + 224);
    record.tx_reservation_begin = readBe64(input + 232);
    record.tx_next_sequence = readBe64(input + 240);
    record.tx_reserved_end = readBe64(input + 248);
    record.tx_reserved_high_watermark = readBe64(input + 256);
    record.exact_write_attempt_serial = readBe64(input + 264);
    record.exact_write_session_serial = readBe64(input + 272);
    memcpy(record.exact_write_operation_id.bytes, input + 280,
           sizeof(record.exact_write_operation_id.bytes));
    record.exact_write_sequence = readBe64(input + 296);
    memcpy(record.exact_write_payload_digest, input + 304,
           sizeof(record.exact_write_payload_digest));
    record.attempt_abandonment_count = readBe64(input + 336);
    for (size_t index = 0;
         index < kRole1MigrationTransportMaximumAttempts; ++index) {
        memcpy(record.attempt_operation_history[index].bytes,
               input + 344 + index * 16U, 16);
    }
    record.merged_v4_generation = readBe64(input + 472);
    memcpy(record.merged_v4_digest, input + 480,
           sizeof(record.merged_v4_digest));
    record.catchup_capsule_generation = readBe64(input + 512);
    memcpy(record.catchup_capsule_digest, input + 520,
           sizeof(record.catchup_capsule_digest));
    record.catchup_authority_generation = readBe64(input + 552);
    memcpy(record.catchup_authority_digest, input + 560,
           sizeof(record.catchup_authority_digest));
    memcpy(record.floor_merge_receipt_digest, input + 592,
           sizeof(record.floor_merge_receipt_digest));
    record.merged_rx_next_sequence = readBe64(input + 624);
    record.merged_tx_next_sequence = readBe64(input + 632);
    record.catchup_phase =
        static_cast<Role1MigrationReplayFloorCatchUpPhase>(input[640]);
    record.parked_terminal_generation = readBe64(input + 648);
    memcpy(record.parked_terminal_digest, input + 656,
           sizeof(record.parked_terminal_digest));
    record.pre_freeze_old_v4_generation = readBe64(input + 688);
    memcpy(record.pre_freeze_old_v4_digest, input + 696,
           sizeof(record.pre_freeze_old_v4_digest));
    const Role1MigrationTransportStatus valid = recordValid(record);
    if (valid != Role1MigrationTransportStatus::Ok) {
        CryptoProvider::secureZero(&record, sizeof(record));
    }
    return valid;
}

Role1MigrationTransportJournalWorkingSet::
Role1MigrationTransportJournalWorkingSet()
    : storage_{}, leased_(false) {}

Role1MigrationTransportJournalWorkingSet::
~Role1MigrationTransportJournalWorkingSet() {
    CryptoProvider::secureZero(storage_, sizeof(storage_));
    leased_ = false;
}

void *Role1MigrationTransportJournalWorkingSet::tryAcquire(
    size_t required,
    size_t alignment
) {
    if (leased_ || required == 0 || required > sizeof(storage_) ||
        alignment == 0 || (alignment & (alignment - 1U)) != 0U ||
        alignment > alignof(max_align_t) ||
        (reinterpret_cast<uintptr_t>(storage_) & (alignment - 1U)) != 0U) {
        return nullptr;
    }
    CryptoProvider::secureZero(storage_, sizeof(storage_));
    leased_ = true;
    return storage_;
}

void Role1MigrationTransportJournalWorkingSet::release() {
    CryptoProvider::secureZero(storage_, sizeof(storage_));
    leased_ = false;
}

bool Role1MigrationTransportJournalWorkingSet::overlaps(
    const void *address,
    size_t length
) const {
    if (address == nullptr || length == 0) return false;
    const uintptr_t left_begin = reinterpret_cast<uintptr_t>(address);
    const uintptr_t work_begin = reinterpret_cast<uintptr_t>(storage_);
    if (left_begin > UINTPTR_MAX - length ||
        work_begin > UINTPTR_MAX - sizeof(storage_)) {
        return true;
    }
    const uintptr_t left_end = left_begin + length;
    const uintptr_t work_end = work_begin + sizeof(storage_);
    return left_begin < work_end && work_begin < left_end;
}

bool Role1MigrationTransportJournalWorkingSet::idle() const {
    return !leased_;
}

bool Role1MigrationTransportJournalWorkingSet::scrubbedForTesting() const {
    if (leased_) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < sizeof(storage_); ++index) {
        aggregate = static_cast<uint8_t>(aggregate | storage_[index]);
    }
    return aggregate == 0;
}

#if defined(RANGELINK_NATIVE_TESTING)
bool Role1MigrationTransportJournalWorkingSet::tryReserveForTesting(
    size_t required,
    size_t alignment
) {
    return tryAcquire(required, alignment) != nullptr;
}

void Role1MigrationTransportJournalWorkingSet::releaseForTesting() {
    release();
}
#endif

Role1MigrationTransportJournalStrictObserver::
Role1MigrationTransportJournalStrictObserver(
    Role1MigrationTransportJournalWorkingSet &working_set
) : working_set_(working_set) {}

Role1MigrationTransportJournalStrictObserver::
~Role1MigrationTransportJournalStrictObserver() {}

Role1MigrationTransportStatus
Role1MigrationTransportJournalStrictObserver::observe(
    Role1MigrationTransportJournalBlobStore &store,
    Role1MigrationTransportRecord &record,
    Role1MigrationTransportBootDecision &decision
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    CryptoProvider::secureZero(&decision, sizeof(decision));
    if (rangesOverlap(&record, sizeof(record), &decision,
                      sizeof(decision)) ||
        working_set_.overlaps(&record, sizeof(record)) ||
        working_set_.overlaps(&decision, sizeof(decision))) {
        return Role1MigrationTransportStatus::InvalidArgument;
    }
    JournalWorkingLease<JournalLoadWorkingSet> lease(working_set_);
    JournalLoadWorkingSet *working = lease.get();
    if (working == nullptr) {
        return Role1MigrationTransportStatus::ResourceLimit;
    }
    JournalDurableObservationView observation = {};
    const Role1MigrationTransportStatus status = observeDurableJournal(
        store, *working, observation);
    if (status == Role1MigrationTransportStatus::Empty) {
        decision = durableBootDecision(true, false, false, nullptr);
        return status;
    }
    if (status != Role1MigrationTransportStatus::Ok ||
        observation.recoverable_peer ||
        observation.selected_record == nullptr) {
        return status == Role1MigrationTransportStatus::Ok
            ? Role1MigrationTransportStatus::ImpossibleHistory
            : status;
    }
    record = *observation.selected_record;
    decision = durableBootDecision(true, false, true, &record);
    return status;
}

AtomicRole1MigrationTransportJournal::
AtomicRole1MigrationTransportJournal(
    Role1MigrationTransportJournalWorkingSet &working_set
)
    : working_set_(working_set), loaded_(false), quarantined_(false),
      has_record_(false),
      recoverable_peer_(false), transport_rebind_required_(false),
      active_slot_(0),
      recoverable_peer_slot_(0), recoverable_peer_length_(0),
      bound_store_(nullptr), current_{}, merge_attempt_active_(false),
      merge_requested_{}, merge_observation_{}, merge_candidate_{},
      active_image_{},
      recoverable_peer_image_{} {}

AtomicRole1MigrationTransportJournal::
~AtomicRole1MigrationTransportJournal() {
    enterQuarantine();
}

void AtomicRole1MigrationTransportJournal::enterQuarantine() {
    loaded_ = false;
    quarantined_ = true;
    has_record_ = false;
    recoverable_peer_ = false;
    transport_rebind_required_ = false;
    active_slot_ = 0;
    recoverable_peer_slot_ = 0;
    recoverable_peer_length_ = 0;
    bound_store_ = nullptr;
    CryptoProvider::secureZero(&current_, sizeof(current_));
    merge_attempt_active_ = false;
    CryptoProvider::secureZero(&merge_requested_,
                               sizeof(merge_requested_));
    CryptoProvider::secureZero(&merge_observation_,
                               sizeof(merge_observation_));
    CryptoProvider::secureZero(&merge_candidate_,
                               sizeof(merge_candidate_));
    CryptoProvider::secureZero(active_image_, sizeof(active_image_));
    CryptoProvider::secureZero(
        recoverable_peer_image_, sizeof(recoverable_peer_image_));
}

Role1MigrationTransportStatus AtomicRole1MigrationTransportJournal::load(
    Role1MigrationTransportJournalBlobStore &store,
    Role1MigrationTransportRecord &record,
    Role1MigrationTransportBootDecision &decision
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    CryptoProvider::secureZero(&decision, sizeof(decision));
    if (merge_attempt_active_) {
        return Role1MigrationTransportStatus::ResourceLimit;
    }
    if (rangesOverlap(&record, sizeof(record), &decision,
                      sizeof(decision)) ||
        working_set_.overlaps(&record, sizeof(record)) ||
        working_set_.overlaps(&decision, sizeof(decision))) {
        return Role1MigrationTransportStatus::InvalidArgument;
    }
    JournalWorkingLease<JournalLoadWorkingSet> lease(working_set_);
    JournalLoadWorkingSet *working_ptr = lease.get();
    if (working_ptr == nullptr) {
        return Role1MigrationTransportStatus::ResourceLimit;
    }
    JournalLoadWorkingSet &working = *working_ptr;

    // `load` is the stateful boot/object-lifetime operation.  Clear the old
    // binding before physical reads exactly as before; the separate durable
    // observer below never executes this state transition.
    loaded_ = false;
    quarantined_ = false;
    has_record_ = false;
    recoverable_peer_ = false;
    transport_rebind_required_ = false;
    active_slot_ = 0;
    recoverable_peer_slot_ = 0;
    recoverable_peer_length_ = 0;
    bound_store_ = nullptr;
    CryptoProvider::secureZero(&current_, sizeof(current_));
    CryptoProvider::secureZero(&merge_requested_,
                               sizeof(merge_requested_));
    CryptoProvider::secureZero(&merge_observation_,
                               sizeof(merge_observation_));
    CryptoProvider::secureZero(&merge_candidate_,
                               sizeof(merge_candidate_));
    CryptoProvider::secureZero(active_image_, sizeof(active_image_));
    CryptoProvider::secureZero(
        recoverable_peer_image_, sizeof(recoverable_peer_image_));

    JournalDurableObservationView observation = {};
    const Role1MigrationTransportStatus status = observeDurableJournal(
        store, working, observation);
    if (status == Role1MigrationTransportStatus::Empty) {
        loaded_ = true;
        bound_store_ = &store;
        decision = bootDecision();
        return status;
    }
    if (status != Role1MigrationTransportStatus::Ok &&
        status != Role1MigrationTransportStatus::Quarantined) {
        enterQuarantine();
        decision = bootDecision();
        return status;
    }
    if (observation.selected_record == nullptr ||
        observation.selected_image == nullptr) {
        enterQuarantine();
        decision = bootDecision();
        return Role1MigrationTransportStatus::ReadbackFailure;
    }

    loaded_ = true;
    has_record_ = true;
    // Only the stateful load applies this reboot/object-lifetime fence.  The
    // typed durable observer deliberately has no path to this field.
    transport_rebind_required_ = true;
    active_slot_ = observation.selected_slot;
    bound_store_ = &store;
    current_ = *observation.selected_record;
    memcpy(active_image_, observation.selected_image,
           sizeof(active_image_));
    if (observation.recoverable_peer) {
        if (observation.recoverable_peer_image == nullptr ||
            observation.recoverable_peer_length == 0 ||
            observation.recoverable_peer_length >
                sizeof(recoverable_peer_image_)) {
            enterQuarantine();
            decision = bootDecision();
            return Role1MigrationTransportStatus::ReadbackFailure;
        }
        recoverable_peer_ = true;
        recoverable_peer_slot_ = observation.recoverable_peer_slot;
        recoverable_peer_length_ = observation.recoverable_peer_length;
        memcpy(recoverable_peer_image_,
               observation.recoverable_peer_image,
               recoverable_peer_length_);
    }
    record = current_;
    quarantined_ = observation.durable_quarantine;
    decision = bootDecision();
    return status;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::commitCandidate(
    Role1MigrationTransportJournalBlobStore &store,
    Role1MigrationTransportRecord &candidate,
    Role1MigrationTransportRecord &output
) {
    if (rangesOverlap(&candidate, sizeof(candidate), &output,
                      sizeof(output)) ||
        working_set_.overlaps(&candidate, sizeof(candidate)) ||
        working_set_.overlaps(&output, sizeof(output))) {
        return Role1MigrationTransportStatus::InvalidArgument;
    }
    JournalWorkingLease<JournalCommitWorkingSet> lease(working_set_);
    JournalCommitWorkingSet *working_ptr = lease.get();
    if (working_ptr == nullptr) {
        return Role1MigrationTransportStatus::ResourceLimit;
    }
    JournalCommitWorkingSet &working = *working_ptr;
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || bound_store_ != &store) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    const uint64_t expected_generation = has_record_
        ? current_.journal_generation + 1U : 1U;
    if ((has_record_ && current_.journal_generation >= UINT64_MAX - 1U) ||
        candidate.journal_generation != expected_generation ||
        (has_record_ && !adjacentHistoryValid(
            current_, candidate, working.comparison))) {
        return has_record_ && current_.journal_generation >= UINT64_MAX - 1U
            ? Role1MigrationTransportStatus::GenerationExhausted
            : Role1MigrationTransportStatus::ImpossibleHistory;
    }

    uint8_t (&candidate_image)[kRole1MigrationTransportJournalEncodedBytes] =
        working.candidate_image;
    Role1MigrationTransportStatus status =
        encodeRole1MigrationTransportRecord(candidate, candidate_image);
    if (status != Role1MigrationTransportStatus::Ok) {
        CryptoProvider::secureZero(candidate_image,
                                   sizeof(candidate_image));
        return status;
    }

    uint8_t (&scratch)[kRole1MigrationTransportJournalEncodedBytes] =
        working.scratch;
    size_t scratch_length = 0;
    if (has_record_) {
        const bool read = store.readRole1MigrationTransportSlot(
            active_slot_, scratch, sizeof(scratch), scratch_length);
        if (!read || scratch_length != sizeof(active_image_) ||
            !bytesEqual(scratch, active_image_, sizeof(active_image_))) {
            CryptoProvider::secureZero(candidate_image,
                                       sizeof(candidate_image));
            CryptoProvider::secureZero(scratch, sizeof(scratch));
            enterQuarantine();
            return Role1MigrationTransportStatus::ReadbackFailure;
        }
    } else if (!recoverable_peer_) {
        for (uint8_t slot = 0; slot < 2; ++slot) {
            scratch_length = 0;
            if (!store.readRole1MigrationTransportSlot(
                    slot, scratch, sizeof(scratch), scratch_length) ||
                scratch_length != 0) {
                CryptoProvider::secureZero(candidate_image,
                                           sizeof(candidate_image));
                CryptoProvider::secureZero(scratch, sizeof(scratch));
                enterQuarantine();
                return Role1MigrationTransportStatus::ReadbackFailure;
            }
        }
    }

    const uint8_t target_slot = has_record_
        ? static_cast<uint8_t>(active_slot_ ^ 1U) : 0U;
    if (recoverable_peer_) {
        if (target_slot != recoverable_peer_slot_) {
            CryptoProvider::secureZero(candidate_image,
                                       sizeof(candidate_image));
            CryptoProvider::secureZero(scratch, sizeof(scratch));
            enterQuarantine();
            return Role1MigrationTransportStatus::ImpossibleHistory;
        }
        scratch_length = 0;
        const bool read = store.readRole1MigrationTransportSlot(
            target_slot, scratch, sizeof(scratch), scratch_length);
        if (!read || scratch_length != recoverable_peer_length_ ||
            !bytesEqual(scratch, recoverable_peer_image_, scratch_length)) {
            CryptoProvider::secureZero(candidate_image,
                                       sizeof(candidate_image));
            CryptoProvider::secureZero(scratch, sizeof(scratch));
            enterQuarantine();
            return Role1MigrationTransportStatus::ReadbackFailure;
        }
    }

    const bool write_reported = store.writeRole1MigrationTransportSlot(
        target_slot, candidate_image, sizeof(candidate_image));
    scratch_length = 0;
    const bool read_reported = store.readRole1MigrationTransportSlot(
        target_slot, scratch, sizeof(scratch), scratch_length);
    Role1MigrationTransportRecord &readback_record =
        working.readback_record;
    const Role1MigrationTransportStatus decoded = read_reported &&
            scratch_length == sizeof(candidate_image) &&
            bytesEqual(scratch, candidate_image, sizeof(candidate_image))
        ? decodeRole1MigrationTransportRecord(
              scratch, scratch_length, readback_record)
        : Role1MigrationTransportStatus::ReadbackFailure;
    const bool exact = decoded == Role1MigrationTransportStatus::Ok &&
        recordsEncodeEqual(
            readback_record, candidate, working.comparison);
    if (!exact) {
        CryptoProvider::secureZero(candidate_image,
                                   sizeof(candidate_image));
        CryptoProvider::secureZero(scratch, sizeof(scratch));
        CryptoProvider::secureZero(&readback_record,
                                   sizeof(readback_record));
        enterQuarantine();
        if (decoded == Role1MigrationTransportStatus::ResourceLimit ||
            decoded == Role1MigrationTransportStatus::HashFailure) {
            return decoded;
        }
        return !write_reported || !read_reported
            ? Role1MigrationTransportStatus::IoFailure
            : Role1MigrationTransportStatus::ReadbackFailure;
    }

    current_ = readback_record;
    active_slot_ = target_slot;
    has_record_ = true;
    recoverable_peer_ = false;
    recoverable_peer_slot_ = 0;
    recoverable_peer_length_ = 0;
    memcpy(active_image_, scratch, sizeof(active_image_));
    CryptoProvider::secureZero(
        recoverable_peer_image_, sizeof(recoverable_peer_image_));
    output = current_;
    if (current_.stage == Role1MigrationTransportStage::Quarantined) {
        quarantined_ = true;
    }
    CryptoProvider::secureZero(candidate_image, sizeof(candidate_image));
    CryptoProvider::secureZero(scratch, sizeof(scratch));
    CryptoProvider::secureZero(&readback_record, sizeof(readback_record));
    (void)write_reported;
    return current_.stage == Role1MigrationTransportStage::Quarantined
        ? Role1MigrationTransportStatus::Quarantined
        : Role1MigrationTransportStatus::Ok;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::currentInputMatchStatus(
    const Role1MigrationTransportRecord &provided
) {
    if (merge_attempt_active_) {
        return Role1MigrationTransportStatus::ResourceLimit;
    }
    if (working_set_.overlaps(&provided, sizeof(provided))) {
        return Role1MigrationTransportStatus::InvalidArgument;
    }
    JournalWorkingLease<JournalRecordComparisonWorkingSet> lease(
        working_set_);
    JournalRecordComparisonWorkingSet *working = lease.get();
    if (working == nullptr) {
        return Role1MigrationTransportStatus::ResourceLimit;
    }
    return recordsEncodeEqual(current_, provided, *working)
        ? Role1MigrationTransportStatus::Ok
        : Role1MigrationTransportStatus::ImpossibleHistory;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::preparePreFreezeIntent(
    Role1MigrationTransportJournalBlobStore &store,
    const Role1MigrationTransportPreFreezeIntent &intent,
    Role1MigrationTransportRecord &record
) {
    if (merge_attempt_active_) {
        return Role1MigrationTransportStatus::ResourceLimit;
    }
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || bound_store_ != &store) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    if (has_record_) return Role1MigrationTransportStatus::InvalidTransition;
    if (!preFreezeIntentValid(intent)) {
        return Role1MigrationTransportStatus::InvalidArgument;
    }

    Role1MigrationTransportRecord candidate = {};
    candidate.journal_generation = 1;
    candidate.stage = Role1MigrationTransportStage::PreFreezeIntent;
    candidate.attempt_state =
        Role1MigrationTransportAttemptState::Active;
    candidate.exact_write_kind = Role1MigrationExactWriteKind::None;
    candidate.exact_write_state = Role1MigrationExactWriteState::None;
    candidate.last_mutation =
        Role1MigrationTransportMutation::PreFreezeIntent;
    candidate.attempt_history_count = 1;
    candidate.transport_progress =
        Role1MigrationTransportProgress::ReadyPermitted;
    candidate.ingress_plane = intent.ingress_plane;
    candidate.campaign = intent.expected_frozen_campaign;
    candidate.attempt_operation_id =
        intent.initial_attempt_operation_id;
    candidate.session_serial = intent.initial_session_serial;
    candidate.attempt_serial = 1;
    candidate.rx_replay_floor = intent.frozen_v4_receive_floor;
    // migration.open is not consumed until the exact frozen v4 root was
    // read back and phase two commits.
    candidate.rx_cursor = intent.migration_open_sequence;
    candidate.rx_high_watermark = candidate.rx_cursor;
    candidate.tx_reservation_begin =
        intent.reserved_transmit_begin;
    candidate.tx_next_sequence = intent.reserved_transmit_begin;
    candidate.tx_reserved_end = intent.reserved_transmit_end;
    candidate.tx_reserved_high_watermark =
        intent.reserved_transmit_end;
    candidate.attempt_operation_history[0] =
        intent.initial_attempt_operation_id;
    candidate.pre_freeze_old_v4_generation =
        intent.expected_old_v4_generation;
    memcpy(candidate.pre_freeze_old_v4_digest,
           intent.expected_old_v4_digest,
           sizeof(candidate.pre_freeze_old_v4_digest));
    const Role1MigrationTransportStatus status = commitCandidate(
        store, candidate, record);
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    return status;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::finalizePreparedCampaign(
    Role1MigrationTransportJournalBlobStore &store,
    const Role1MigrationTransportPreFreezeIntent &intent,
    const Role1MigrationTransportPreparation &preparation,
    Role1MigrationTransportRecord &record,
    Role1MigrationTransportAttemptAdmission &admission
) {
    CryptoProvider::secureZero(&admission, sizeof(admission));
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || !has_record_ || bound_store_ != &store) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    const Role1MigrationTransportStatus input_match =
        currentInputMatchStatus(record);
    if (input_match != Role1MigrationTransportStatus::Ok) {
        return input_match == Role1MigrationTransportStatus::ResourceLimit
            ? input_match
            : Role1MigrationTransportStatus::InvalidArgument;
    }
    if (current_.stage !=
            Role1MigrationTransportStage::PreFreezeIntent ||
        current_.journal_generation != 1U) {
        return Role1MigrationTransportStatus::InvalidTransition;
    }
    if (!preFreezeIntentValid(intent) ||
        !recordMatchesIntent(current_, intent) ||
        !preparationMatchesIntent(preparation, intent)) {
        return Role1MigrationTransportStatus::WrongCampaign;
    }

    Role1MigrationTransportRecord candidate = current_;
    candidate.journal_generation = 2U;
    candidate.stage = Role1MigrationTransportStage::Prepared;
    candidate.last_mutation = Role1MigrationTransportMutation::Prepare;
    candidate.rx_cursor = intent.migration_open_sequence + 1U;
    candidate.rx_high_watermark = candidate.rx_cursor;
    const Role1MigrationTransportStatus status = commitCandidate(
        store, candidate, record);
    if (status == Role1MigrationTransportStatus::Ok) {
        fillAdmission(record, admission);
    }
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    return status;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::currentPreFreezeIntent(
    Role1MigrationTransportPreFreezeIntent &intent
) const {
    CryptoProvider::secureZero(&intent, sizeof(intent));
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || !has_record_) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    if (current_.stage !=
            Role1MigrationTransportStage::PreFreezeIntent) {
        return Role1MigrationTransportStatus::InvalidTransition;
    }
    intentFromRecord(current_, intent);
    if (!preFreezeIntentValid(intent)) {
        CryptoProvider::secureZero(&intent, sizeof(intent));
        return Role1MigrationTransportStatus::InvalidField;
    }
    return Role1MigrationTransportStatus::Ok;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::advanceStage(
    Role1MigrationTransportJournalBlobStore &store,
    Role1MigrationTransportStage expected,
    Role1MigrationTransportStage next,
    Role1MigrationTransportRecord &record
) {
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || !has_record_ || bound_store_ != &store) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    const Role1MigrationTransportStatus input_match =
        currentInputMatchStatus(record);
    if (input_match != Role1MigrationTransportStatus::Ok) {
        return input_match == Role1MigrationTransportStatus::ResourceLimit
            ? input_match
            : Role1MigrationTransportStatus::InvalidArgument;
    }
    if (current_.stage != expected) {
        return current_.stage == next
            ? Role1MigrationTransportStatus::Ok
            : Role1MigrationTransportStatus::InvalidTransition;
    }
    const bool ordinary = ordinaryStageSuccessor(expected, next);
    const bool quarantine =
        next == Role1MigrationTransportStage::Quarantined &&
        expected != Role1MigrationTransportStage::Consumed &&
        expected != Role1MigrationTransportStage::Quarantined;
    if (!ordinary && !quarantine) {
        return Role1MigrationTransportStatus::InvalidTransition;
    }
    if (ordinary && current_.attempt_state !=
            Role1MigrationTransportAttemptState::Active) {
        return Role1MigrationTransportStatus::InvalidTransition;
    }
    if (next == Role1MigrationTransportStage::Completed &&
        current_.exact_write_state ==
            Role1MigrationExactWriteState::Pending) {
        return Role1MigrationTransportStatus::PendingWrite;
    }
    if ((next == Role1MigrationTransportStage::Frozen ||
         next == Role1MigrationTransportStage::Completed) &&
        current_.transport_progress !=
            Role1MigrationTransportProgress::ReadyDelivered) {
        return Role1MigrationTransportStatus::InvalidTransition;
    }

    Role1MigrationTransportRecord candidate = current_;
    candidate.journal_generation += 1U;
    candidate.stage = next;
    candidate.last_mutation = quarantine
        ? Role1MigrationTransportMutation::Quarantine
        : Role1MigrationTransportMutation::Stage;
    if (next == Role1MigrationTransportStage::Completed &&
        candidate.attempt_state ==
            Role1MigrationTransportAttemptState::Active) {
        candidate.attempt_state =
            Role1MigrationTransportAttemptState::Completed;
    }
    if (quarantine) {
        if (candidate.exact_write_state ==
                Role1MigrationExactWriteState::Pending) {
            candidate.exact_write_state =
                Role1MigrationExactWriteState::Abandoned;
        }
        if (candidate.attempt_state ==
                Role1MigrationTransportAttemptState::Active) {
            candidate.attempt_state =
                Role1MigrationTransportAttemptState::Abandoned;
            ++candidate.attempt_abandonment_count;
        }
    }
    const Role1MigrationTransportStatus status = commitCandidate(
        store, candidate, record);
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    return status;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::recordInboundSequence(
    Role1MigrationTransportJournalBlobStore &store,
    const core::RequestId &attempt_operation_id,
    uint64_t session_serial,
    uint64_t sequence,
    Role1MigrationTransportRecord &record
) {
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || !has_record_ || bound_store_ != &store) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    const Role1MigrationTransportStatus input_match =
        currentInputMatchStatus(record);
    if (input_match != Role1MigrationTransportStatus::Ok) {
        return input_match == Role1MigrationTransportStatus::ResourceLimit
            ? input_match
            : Role1MigrationTransportStatus::InvalidArgument;
    }
    if (current_.stage == Role1MigrationTransportStage::PreFreezeIntent ||
        current_.stage == Role1MigrationTransportStage::Completed ||
        current_.stage == Role1MigrationTransportStage::Consumed ||
        current_.stage == Role1MigrationTransportStage::Quarantined ||
        transport_rebind_required_ ||
        current_.attempt_state !=
            Role1MigrationTransportAttemptState::Active ||
        !requestIdEqual(current_.attempt_operation_id,
                        attempt_operation_id) ||
        current_.session_serial != session_serial) {
        return Role1MigrationTransportStatus::WrongAttempt;
    }
    if (current_.exact_write_state ==
            Role1MigrationExactWriteState::Pending) {
        return Role1MigrationTransportStatus::PendingWrite;
    }
    if (sequence != current_.rx_cursor ||
        current_.rx_cursor >= UINT64_MAX - 1U) {
        return sequence < current_.rx_cursor
            ? Role1MigrationTransportStatus::WrongAttempt
            : Role1MigrationTransportStatus::InvalidArgument;
    }
    Role1MigrationTransportRecord candidate = current_;
    candidate.journal_generation += 1U;
    candidate.last_mutation = Role1MigrationTransportMutation::Inbound;
    ++candidate.rx_cursor;
    candidate.rx_high_watermark = candidate.rx_cursor;
    const Role1MigrationTransportStatus status = commitCandidate(
        store, candidate, record);
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    return status;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::abandonAttempt(
    Role1MigrationTransportJournalBlobStore &store,
    const core::RequestId &attempt_operation_id,
    uint64_t session_serial,
    Role1MigrationTransportRecord &record
) {
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || !has_record_ || bound_store_ != &store) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    const Role1MigrationTransportStatus input_match =
        currentInputMatchStatus(record);
    if (input_match != Role1MigrationTransportStatus::Ok) {
        return input_match == Role1MigrationTransportStatus::ResourceLimit
            ? input_match
            : Role1MigrationTransportStatus::InvalidArgument;
    }
    if (current_.attempt_state !=
            Role1MigrationTransportAttemptState::Active ||
        !requestIdEqual(current_.attempt_operation_id,
                        attempt_operation_id) ||
        current_.session_serial != session_serial ||
        current_.stage == Role1MigrationTransportStage::PreFreezeIntent ||
        current_.stage == Role1MigrationTransportStage::Completed ||
        current_.stage == Role1MigrationTransportStage::Consumed ||
        current_.stage == Role1MigrationTransportStage::Quarantined) {
        return Role1MigrationTransportStatus::WrongAttempt;
    }
    if (current_.attempt_abandonment_count == UINT64_MAX) {
        return Role1MigrationTransportStatus::GenerationExhausted;
    }
    Role1MigrationTransportRecord candidate = current_;
    candidate.journal_generation += 1U;
    candidate.last_mutation =
        Role1MigrationTransportMutation::AbandonAttempt;
    if (candidate.exact_write_state ==
            Role1MigrationExactWriteState::Pending) {
        candidate.exact_write_state =
            Role1MigrationExactWriteState::Abandoned;
    }
    candidate.attempt_state =
        Role1MigrationTransportAttemptState::Abandoned;
    ++candidate.attempt_abandonment_count;
    const Role1MigrationTransportStatus status = commitCandidate(
        store, candidate, record);
    if (status == Role1MigrationTransportStatus::Ok) {
        transport_rebind_required_ = true;
    }
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    return status;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::beginFreshAttempt(
    Role1MigrationTransportJournalBlobStore &store,
    const Role1MigrationTransportCampaignBinding &campaign,
    const core::RequestId &fresh_attempt_operation_id,
    uint64_t fresh_session_serial,
    uint64_t authenticated_hello_sequence,
    Role1MigrationTransportRecord &record,
    Role1MigrationTransportAttemptAdmission &admission
) {
    CryptoProvider::secureZero(&admission, sizeof(admission));
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || !has_record_ || bound_store_ != &store) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    const Role1MigrationTransportStatus input_match =
        currentInputMatchStatus(record);
    if (input_match != Role1MigrationTransportStatus::Ok) {
        return input_match == Role1MigrationTransportStatus::ResourceLimit
            ? input_match
            : Role1MigrationTransportStatus::InvalidArgument;
    }
    if (!campaignEqual(current_.campaign, campaign)) {
        return Role1MigrationTransportStatus::WrongCampaign;
    }
    if (current_.stage == Role1MigrationTransportStage::PreFreezeIntent ||
        current_.stage == Role1MigrationTransportStage::Consumed ||
        current_.stage == Role1MigrationTransportStage::Quarantined ||
        (current_.attempt_state !=
             Role1MigrationTransportAttemptState::Abandoned &&
         !(current_.stage ==
               Role1MigrationTransportStage::Completed &&
           current_.attempt_state ==
               Role1MigrationTransportAttemptState::Completed)) ||
        current_.transport_progress ==
            Role1MigrationTransportProgress::TerminalDelivered ||
        current_.exact_write_state ==
            Role1MigrationExactWriteState::Pending) {
        return Role1MigrationTransportStatus::InvalidTransition;
    }
    const bool authenticated_sequence_allowed =
        authenticated_hello_sequence >= current_.rx_cursor &&
        (current_.ingress_plane ==
             Role1MaintenanceIngressPlane::DirectMaintenanceSession
            ? authenticated_hello_sequence - current_.rx_cursor <=
                  rangelink::protocol::
                      kLanMaintenanceMaximumAuthenticatedForwardGap
            : authenticated_hello_sequence == current_.rx_cursor);
    if (requestIdZero(fresh_attempt_operation_id) ||
        operationInHistory(current_, fresh_attempt_operation_id) ||
        fresh_session_serial <= current_.session_serial ||
        fresh_session_serial == UINT64_MAX ||
        authenticated_hello_sequence >= UINT64_MAX - 2U ||
        !authenticated_sequence_allowed) {
        return Role1MigrationTransportStatus::WrongAttempt;
    }
    if (current_.attempt_history_count >=
            kRole1MigrationTransportMaximumAttempts ||
        current_.attempt_serial >=
            kRole1MigrationTransportMaximumAttempts) {
        return Role1MigrationTransportStatus::AttemptLimit;
    }

    Role1MigrationTransportRecord candidate = current_;
    candidate.journal_generation += 1U;
    candidate.last_mutation =
        Role1MigrationTransportMutation::FreshAttempt;
    candidate.attempt_state =
        Role1MigrationTransportAttemptState::Active;
    candidate.transport_progress =
        Role1MigrationTransportProgress::AwaitingHelloResult;
    candidate.attempt_operation_id = fresh_attempt_operation_id;
    candidate.session_serial = fresh_session_serial;
    ++candidate.attempt_serial;
    candidate.attempt_operation_history[
        candidate.attempt_history_count] = fresh_attempt_operation_id;
    ++candidate.attempt_history_count;
    candidate.rx_cursor = authenticated_hello_sequence + 1U;
    candidate.rx_high_watermark = candidate.rx_cursor;
    const Role1MigrationTransportStatus status = commitCandidate(
        store, candidate, record);
    if (status == Role1MigrationTransportStatus::Ok) {
        transport_rebind_required_ = false;
        fillAdmission(record, admission);
    }
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    return status;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::beginExactWrite(
    Role1MigrationTransportJournalBlobStore &store,
    Role1MigrationExactWriteKind kind,
    const core::RequestId &attempt_operation_id,
    uint64_t session_serial,
    const uint8_t payload_digest[32],
    Role1MigrationTransportRecord &record,
    Role1MigrationExactWritePermit &permit
) {
    CryptoProvider::secureZero(&permit, sizeof(permit));
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || !has_record_ || bound_store_ != &store) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    const Role1MigrationTransportStatus input_match =
        currentInputMatchStatus(record);
    if (input_match != Role1MigrationTransportStatus::Ok) {
        return input_match == Role1MigrationTransportStatus::ResourceLimit
            ? input_match
            : Role1MigrationTransportStatus::InvalidArgument;
    }
    if (payload_digest == nullptr || bytesZero(payload_digest, 32) ||
        kind == Role1MigrationExactWriteKind::None ||
        !writeKindValid(kind)) {
        return Role1MigrationTransportStatus::InvalidArgument;
    }
    if (current_.exact_write_state ==
            Role1MigrationExactWriteState::Pending) {
        return Role1MigrationTransportStatus::PendingWrite;
    }
    if (transport_rebind_required_) {
        return Role1MigrationTransportStatus::WrongAttempt;
    }
    const bool active_attempt = current_.attempt_state ==
        Role1MigrationTransportAttemptState::Active;
    const bool completed_terminal =
        kind == Role1MigrationExactWriteKind::Terminal &&
        current_.stage == Role1MigrationTransportStage::Completed &&
        current_.attempt_state ==
            Role1MigrationTransportAttemptState::Completed;
    const bool ready_stage =
        current_.stage == Role1MigrationTransportStage::Accepted ||
        current_.stage == Role1MigrationTransportStage::Frozen ||
        current_.stage ==
            Role1MigrationTransportStage::CompatibilityTerminal ||
        current_.stage == Role1MigrationTransportStage::Completed;
    // Completed is persisted before the terminal frame.  Allowing a terminal
    // write in CompatibilityTerminal creates a power-cut state that cannot be
    // safely rebound or advanced without risking a duplicate terminal frame.
    const bool terminal_stage =
        current_.stage == Role1MigrationTransportStage::Completed;
    const bool handshake_kind =
        kind == Role1MigrationExactWriteKind::HelloResult ||
        kind == Role1MigrationExactWriteKind::MandatorySnapshot;
    const bool handshake_stage =
        current_.stage == Role1MigrationTransportStage::Prepared ||
        current_.stage == Role1MigrationTransportStage::Accepted ||
        current_.stage == Role1MigrationTransportStage::Frozen ||
        current_.stage ==
            Role1MigrationTransportStage::CompatibilityTerminal ||
        current_.stage == Role1MigrationTransportStage::Completed;
    const bool progress_matches =
        (kind == Role1MigrationExactWriteKind::HelloResult &&
         current_.transport_progress ==
             Role1MigrationTransportProgress::AwaitingHelloResult) ||
        (kind == Role1MigrationExactWriteKind::MandatorySnapshot &&
         current_.transport_progress ==
             Role1MigrationTransportProgress::AwaitingMandatorySnapshot) ||
        (kind == Role1MigrationExactWriteKind::Ready &&
         current_.transport_progress ==
             Role1MigrationTransportProgress::ReadyPermitted) ||
        (kind == Role1MigrationExactWriteKind::Terminal &&
         current_.transport_progress ==
             Role1MigrationTransportProgress::ReadyDelivered);
    if (!progress_matches || (!active_attempt && !completed_terminal) ||
        (handshake_kind && (!active_attempt || !handshake_stage)) ||
        (kind == Role1MigrationExactWriteKind::Ready && !ready_stage) ||
        (kind == Role1MigrationExactWriteKind::Terminal &&
         !terminal_stage) ||
        !requestIdEqual(current_.attempt_operation_id,
                        attempt_operation_id) ||
        current_.session_serial != session_serial) {
        return Role1MigrationTransportStatus::WrongAttempt;
    }
    if (current_.tx_next_sequence >= current_.tx_reserved_end ||
        current_.tx_next_sequence == UINT64_MAX) {
        return Role1MigrationTransportStatus::SequenceExhausted;
    }
    if (current_.exact_write_attempt_serial >= UINT64_MAX - 1U) {
        return Role1MigrationTransportStatus::GenerationExhausted;
    }

    Role1MigrationTransportRecord candidate = current_;
    candidate.journal_generation += 1U;
    candidate.last_mutation =
        Role1MigrationTransportMutation::BeginExactWrite;
    candidate.exact_write_kind = kind;
    candidate.exact_write_state =
        Role1MigrationExactWriteState::Pending;
    ++candidate.exact_write_attempt_serial;
    candidate.exact_write_session_serial = session_serial;
    candidate.exact_write_operation_id = attempt_operation_id;
    candidate.exact_write_sequence = candidate.tx_next_sequence;
    memcpy(candidate.exact_write_payload_digest, payload_digest, 32);
    ++candidate.tx_next_sequence;
    const Role1MigrationTransportStatus status = commitCandidate(
        store, candidate, record);
    if (status == Role1MigrationTransportStatus::Ok) {
        permit.valid = true;
        permit.kind = record.exact_write_kind;
        permit.write_attempt_serial = record.exact_write_attempt_serial;
        permit.operation_id = record.exact_write_operation_id;
        permit.session_serial = record.exact_write_session_serial;
        permit.sequence = record.exact_write_sequence;
        memcpy(permit.payload_digest,
               record.exact_write_payload_digest,
               sizeof(permit.payload_digest));
    }
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    return status;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::finishExactWrite(
    Role1MigrationTransportJournalBlobStore &store,
    const Role1MigrationExactWritePermit &permit,
    Role1MigrationExactWriteOutcome outcome,
    Role1MigrationTransportRecord &record
) {
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || !has_record_ || bound_store_ != &store) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    const Role1MigrationTransportStatus input_match =
        currentInputMatchStatus(record);
    if (input_match != Role1MigrationTransportStatus::Ok) {
        return input_match == Role1MigrationTransportStatus::ResourceLimit
            ? input_match
            : Role1MigrationTransportStatus::InvalidArgument;
    }
    if (transport_rebind_required_) {
        return Role1MigrationTransportStatus::WrongAttempt;
    }
    if (current_.exact_write_state !=
            Role1MigrationExactWriteState::Pending) {
        return Role1MigrationTransportStatus::NoPendingWrite;
    }
    if (!permit.valid ||
        (outcome != Role1MigrationExactWriteOutcome::ExactFullWrite &&
         outcome != Role1MigrationExactWriteOutcome::
             AbandonedWithoutExactFullWrite) ||
        permit.kind != current_.exact_write_kind ||
        permit.write_attempt_serial !=
            current_.exact_write_attempt_serial ||
        permit.session_serial != current_.exact_write_session_serial ||
        permit.sequence != current_.exact_write_sequence ||
        !requestIdEqual(permit.operation_id,
                        current_.exact_write_operation_id) ||
        !bytesEqual(permit.payload_digest,
                    current_.exact_write_payload_digest, 32)) {
        return Role1MigrationTransportStatus::WrongAttempt;
    }
    if (outcome == Role1MigrationExactWriteOutcome::
            AbandonedWithoutExactFullWrite &&
        current_.attempt_abandonment_count == UINT64_MAX) {
        return Role1MigrationTransportStatus::GenerationExhausted;
    }

    Role1MigrationTransportRecord candidate = current_;
    candidate.journal_generation += 1U;
    candidate.last_mutation =
        Role1MigrationTransportMutation::FinishExactWrite;
    candidate.exact_write_state =
        outcome == Role1MigrationExactWriteOutcome::ExactFullWrite
        ? Role1MigrationExactWriteState::Completed
        : Role1MigrationExactWriteState::Abandoned;
    if (outcome == Role1MigrationExactWriteOutcome::ExactFullWrite) {
        switch (candidate.exact_write_kind) {
            case Role1MigrationExactWriteKind::HelloResult:
                candidate.transport_progress =
                    Role1MigrationTransportProgress::
                        AwaitingMandatorySnapshot;
                break;
            case Role1MigrationExactWriteKind::MandatorySnapshot:
                candidate.transport_progress =
                    Role1MigrationTransportProgress::ReadyPermitted;
                break;
            case Role1MigrationExactWriteKind::Ready:
                candidate.transport_progress =
                    Role1MigrationTransportProgress::ReadyDelivered;
                break;
            case Role1MigrationExactWriteKind::Terminal:
                candidate.transport_progress =
                    Role1MigrationTransportProgress::TerminalDelivered;
                if (candidate.stage ==
                        Role1MigrationTransportStage::Completed) {
                    candidate.attempt_state =
                        Role1MigrationTransportAttemptState::Completed;
                }
                break;
            case Role1MigrationExactWriteKind::None:
                CryptoProvider::secureZero(&candidate, sizeof(candidate));
                return Role1MigrationTransportStatus::InvalidTransition;
        }
    }
    if (outcome == Role1MigrationExactWriteOutcome::
            AbandonedWithoutExactFullWrite &&
        candidate.attempt_state !=
            Role1MigrationTransportAttemptState::Abandoned) {
        candidate.attempt_state =
            Role1MigrationTransportAttemptState::Abandoned;
        ++candidate.attempt_abandonment_count;
    }
    const Role1MigrationTransportStatus status = commitCandidate(
        store, candidate, record);
    if (status == Role1MigrationTransportStatus::Ok &&
        outcome == Role1MigrationExactWriteOutcome::
            AbandonedWithoutExactFullWrite) {
        transport_rebind_required_ = true;
    }
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    return status;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::recoverAfterBoot(
    Role1MigrationTransportJournalBlobStore &store,
    Role1MigrationTransportRecord &record,
    Role1MigrationTransportBootDecision &decision
) {
    CryptoProvider::secureZero(&decision, sizeof(decision));
    if (quarantined_) {
        decision = bootDecision();
        return Role1MigrationTransportStatus::Quarantined;
    }
    if (!loaded_ || !has_record_ || bound_store_ != &store) {
        decision = bootDecision();
        return Role1MigrationTransportStatus::NotLoaded;
    }
    const Role1MigrationTransportStatus input_match =
        currentInputMatchStatus(record);
    if (input_match != Role1MigrationTransportStatus::Ok) {
        decision = bootDecision();
        return input_match == Role1MigrationTransportStatus::ResourceLimit
            ? input_match
            : Role1MigrationTransportStatus::InvalidArgument;
    }
    if (current_.stage ==
            Role1MigrationTransportStage::PreFreezeIntent) {
        // The platform must first reconcile the exact old/frozen v4 root and
        // call finalizePreparedCampaign().  Treating this as an ordinary
        // active attempt would abandon the only recoverable 2PC intent.
        transport_rebind_required_ = true;
        decision = bootDecision();
        return Role1MigrationTransportStatus::InvalidTransition;
    }
    const bool pending = current_.exact_write_state ==
        Role1MigrationExactWriteState::Pending;
    const bool active = current_.attempt_state ==
        Role1MigrationTransportAttemptState::Active;
    if (!pending && !active) {
        transport_rebind_required_ = true;
        decision = bootDecision();
        return Role1MigrationTransportStatus::Ok;
    }
    if (active && current_.attempt_abandonment_count == UINT64_MAX) {
        decision = bootDecision();
        return Role1MigrationTransportStatus::GenerationExhausted;
    }
    Role1MigrationTransportRecord candidate = current_;
    candidate.journal_generation += 1U;
    candidate.last_mutation =
        Role1MigrationTransportMutation::RecoverBoot;
    if (pending) {
        candidate.exact_write_state =
            Role1MigrationExactWriteState::Abandoned;
    }
    if (active) {
        candidate.attempt_state =
            Role1MigrationTransportAttemptState::Abandoned;
        ++candidate.attempt_abandonment_count;
    }
    const Role1MigrationTransportStatus status = commitCandidate(
        store, candidate, record);
    if (status == Role1MigrationTransportStatus::Ok) {
        transport_rebind_required_ = true;
    }
    decision = bootDecision();
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    return status;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::exportFinalReplayFloors(
    Role1MigrationReplayFloorExport &output
) const {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || !has_record_) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    if (current_.stage != Role1MigrationTransportStage::Completed ||
        current_.exact_write_state ==
            Role1MigrationExactWriteState::Pending ||
        current_.transport_progress !=
            Role1MigrationTransportProgress::TerminalDelivered ||
        current_.exact_write_kind !=
            Role1MigrationExactWriteKind::Terminal ||
        current_.exact_write_state !=
            Role1MigrationExactWriteState::Completed ||
        current_.attempt_state !=
            Role1MigrationTransportAttemptState::Completed) {
        return current_.exact_write_state ==
                Role1MigrationExactWriteState::Pending
            ? Role1MigrationTransportStatus::PendingWrite
            : Role1MigrationTransportStatus::InvalidTransition;
    }
    output.source_journal_generation = current_.journal_generation;
    output.campaign = current_.campaign;
    output.rx_next_sequence = current_.ingress_plane ==
            Role1MaintenanceIngressPlane::DirectMaintenanceSession
        ? current_.rx_replay_floor : current_.rx_high_watermark;
    output.tx_next_sequence = current_.tx_reserved_high_watermark;
    const ByteSpan spans[] = {
        {kFloorExportDomain, sizeof(kFloorExportDomain) - 1U},
        {active_image_, sizeof(active_image_)},
    };
    const CryptoStatus hashed = CryptoProvider::sha256(
        spans, sizeof(spans) / sizeof(spans[0]), output.export_digest);
    if (hashed != CryptoStatus::Ok) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return hashed == CryptoStatus::ResourceLimit
            ? Role1MigrationTransportStatus::ResourceLimit
            : Role1MigrationTransportStatus::HashFailure;
    }
    return Role1MigrationTransportStatus::Ok;
}

Role1MigrationTransportStatus
AtomicRole1MigrationTransportJournal::consumeFinalReplayFloorMerge(
    Role1MigrationTransportJournalBlobStore &store,
    Role1MigrationReplayFloorMergeVerifier &verifier,
    Role1MigrationTransportRecord &record
) {
    if (merge_attempt_active_) {
        return Role1MigrationTransportStatus::ResourceLimit;
    }
    if (quarantined_) return Role1MigrationTransportStatus::Quarantined;
    if (!loaded_ || !has_record_ || bound_store_ != &store) {
        return Role1MigrationTransportStatus::NotLoaded;
    }
    const Role1MigrationTransportStatus input_match =
        currentInputMatchStatus(record);
    if (input_match != Role1MigrationTransportStatus::Ok) {
        return input_match == Role1MigrationTransportStatus::ResourceLimit
            ? input_match
            : Role1MigrationTransportStatus::InvalidArgument;
    }
    if (current_.stage == Role1MigrationTransportStage::Consumed) {
        return Role1MigrationTransportStatus::Ok;
    }
    merge_attempt_active_ = true;
    struct MergeAttemptCleanup final {
        bool &active;
        Role1MigrationReplayFloorExport &requested;
        Role1MigrationReplayFloorMergeObservation &observation;
        Role1MigrationTransportRecord &candidate;
        ~MergeAttemptCleanup() {
            CryptoProvider::secureZero(&requested, sizeof(requested));
            CryptoProvider::secureZero(&observation, sizeof(observation));
            CryptoProvider::secureZero(&candidate, sizeof(candidate));
            active = false;
        }
    } cleanup{merge_attempt_active_, merge_requested_, merge_observation_,
              merge_candidate_};
    Role1MigrationReplayFloorExport &requested = merge_requested_;
    Role1MigrationTransportStatus status =
        exportFinalReplayFloors(requested);
    if (status != Role1MigrationTransportStatus::Ok) return status;

    Role1MigrationReplayFloorMergeObservation &observation =
        merge_observation_;
    const bool verified = verifier.recoverOrConsumeReplayFloorMerge(
        requested, observation);
    const bool exact = verified &&
        observation.source_journal_generation ==
            requested.source_journal_generation &&
        campaignEqual(observation.campaign, requested.campaign) &&
        bytesEqual(observation.export_digest, requested.export_digest,
                   sizeof(requested.export_digest)) &&
        observation.merged_v4_generation >
            requested.campaign.frozen_v4_generation &&
        !bytesZero(observation.merged_v4_digest,
                   sizeof(observation.merged_v4_digest)) &&
        observation.merged_rx_next_sequence >=
            requested.rx_next_sequence &&
        observation.merged_tx_next_sequence >=
            requested.tx_next_sequence &&
        observation.catchup_capsule_generation != 0 &&
        observation.catchup_capsule_generation != UINT64_MAX &&
        !bytesZero(observation.catchup_capsule_digest,
                   sizeof(observation.catchup_capsule_digest)) &&
        observation.catchup_authority_generation != 0 &&
        observation.catchup_authority_generation != UINT64_MAX &&
        !bytesZero(observation.catchup_authority_digest,
                   sizeof(observation.catchup_authority_digest)) &&
        !bytesZero(observation.merge_receipt_digest,
                   sizeof(observation.merge_receipt_digest)) &&
        observation.catchup_phase ==
            Role1MigrationReplayFloorCatchUpPhase::RescueVerified &&
        observation.parked_terminal_generation != 0 &&
        observation.parked_terminal_generation != UINT64_MAX &&
        !bytesZero(observation.parked_terminal_digest,
                   sizeof(observation.parked_terminal_digest));
    if (!exact) {
        return Role1MigrationTransportStatus::InvalidTransition;
    }

    Role1MigrationTransportRecord &candidate = merge_candidate_;
    candidate = current_;
    candidate.journal_generation += 1U;
    candidate.stage = Role1MigrationTransportStage::Consumed;
    candidate.last_mutation =
        Role1MigrationTransportMutation::ConsumeFloors;
    candidate.merged_v4_generation = observation.merged_v4_generation;
    memcpy(candidate.merged_v4_digest, observation.merged_v4_digest,
           sizeof(candidate.merged_v4_digest));
    candidate.catchup_capsule_generation =
        observation.catchup_capsule_generation;
    memcpy(candidate.catchup_capsule_digest,
           observation.catchup_capsule_digest,
           sizeof(candidate.catchup_capsule_digest));
    candidate.catchup_authority_generation =
        observation.catchup_authority_generation;
    memcpy(candidate.catchup_authority_digest,
           observation.catchup_authority_digest,
           sizeof(candidate.catchup_authority_digest));
    memcpy(candidate.floor_merge_receipt_digest,
           observation.merge_receipt_digest,
           sizeof(candidate.floor_merge_receipt_digest));
    candidate.merged_rx_next_sequence =
        observation.merged_rx_next_sequence;
    candidate.merged_tx_next_sequence =
        observation.merged_tx_next_sequence;
    candidate.catchup_phase = observation.catchup_phase;
    candidate.parked_terminal_generation =
        observation.parked_terminal_generation;
    memcpy(candidate.parked_terminal_digest,
           observation.parked_terminal_digest,
           sizeof(candidate.parked_terminal_digest));
    status = commitCandidate(store, candidate, record);
    return status;
}

bool AtomicRole1MigrationTransportJournal::loaded() const {
    return loaded_;
}

bool AtomicRole1MigrationTransportJournal::quarantined() const {
    return quarantined_;
}

bool AtomicRole1MigrationTransportJournal::hasRecord() const {
    return has_record_;
}

bool AtomicRole1MigrationTransportJournal::currentImageSha256(
    uint8_t output[32]
) const {
    if (output == nullptr) return false;
    CryptoProvider::secureZero(output, 32);
    if (!loaded_ || !has_record_ || quarantined_) return false;
    const ByteSpan span = {active_image_, sizeof(active_image_)};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

Role1MigrationTransportBootDecision
AtomicRole1MigrationTransportJournal::bootDecision() const {
    return durableBootDecision(
        loaded_, quarantined_, has_record_,
        has_record_ ? &current_ : nullptr);
}

} // namespace production
} // namespace rangelink
