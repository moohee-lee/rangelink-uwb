#pragma once

#include <stdint.h>

#include "rangelink_production/ble_application.h"
#include "rangelink_production/lan_protocol.h"
#include "rangelink_production/lan_receipt_journal.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/ranging_authorization.h"

namespace rangelink {
namespace production {

struct LanControlOutcome {
    bool exact_operation_duplicate;
    bool terminal_state_committed;
    uint8_t record_index;
    PersistentRegistrationState state;
    bool deleted;
    uint64_t status_generation;
    uint32_t credential_generation;
    uint64_t board_revision;
    uint32_t policy_revision;
    uint32_t threshold_mm;
};

LanStatus makeLanRecordId(
    const core::FixedBytes<16> &board_id,
    const core::FixedBytes<16> &registration_id,
    core::RequestId &output
);

LanStatus applyLanRegistrationDecision(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    BoardBleApplication &application,
    RangingAuthorizationTerminator &ranging_terminator,
    const LanRegistrationDecisionRequest &request,
    const uint8_t operation_hash[32],
    uint64_t now_epoch_ms,
    LanControlOutcome &output
);

LanStatus applyLanThresholdSet(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    BoardBleApplication &application,
    const LanThresholdSetRequest &request,
    const uint8_t operation_hash[32],
    uint64_t now_epoch_ms,
    LanControlOutcome &output
);

// LAN 2.1 mutation gates.  These functions are the only application-plane
// path that may cross from WITNESSED_NOT_APPLIED through APPLYING into the
// existing PersistentState mutation and APPLIED receipt.
LanStatus applyLanRegistrationDecisionWithReceipt(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    BoardBleApplication &application,
    RangingAuthorizationTerminator &ranging_terminator,
    AtomicLanReceiptJournal &receipt_journal,
    LanReceiptJournalBlobStore &receipt_store,
    const LanRegistrationDecisionRequest &request,
    const uint8_t operation_hash[32],
    uint64_t now_epoch_ms,
    LanControlOutcome &output
);

LanStatus applyLanThresholdSetWithReceipt(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    BoardBleApplication &application,
    AtomicLanReceiptJournal &receipt_journal,
    LanReceiptJournalBlobStore &receipt_store,
    const LanThresholdSetRequest &request,
    const uint8_t operation_hash[32],
    uint64_t now_epoch_ms,
    LanControlOutcome &output
);

} // namespace production
} // namespace rangelink
