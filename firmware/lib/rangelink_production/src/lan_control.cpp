#include "rangelink_production/lan_control.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate == 0;
}

int findRecord(
    const PersistentState &state,
    const core::FixedBytes<16> &registration_id
) {
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        if (state.registrations[index].occupied &&
            core::fixedBytesEqual(state.registrations[index].registration_id,
                                  registration_id)) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

int findOperation(
    const PersistentState &state,
    const core::RequestId &operation_id
) {
    for (size_t index = 0;
         index < kPersistentLanOperationCacheCapacity; ++index) {
        const PersistentLanOperationResult &entry =
            state.lan_operation_results[index];
        if (entry.occupied &&
            core::fixedBytesEqual(entry.operation_id, operation_id)) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

size_t operationInsertIndex(const PersistentState &state) {
    size_t oldest_index = 0;
    uint64_t oldest_revision = UINT64_MAX;
    for (size_t index = 0;
         index < kPersistentLanOperationCacheCapacity; ++index) {
        const PersistentLanOperationResult &entry =
            state.lan_operation_results[index];
        if (!entry.occupied) return index;
        if (entry.board_revision < oldest_revision) {
            oldest_revision = entry.board_revision;
            oldest_index = index;
        }
    }
    return oldest_index;
}

void outcomeFromCache(
    const PersistentLanOperationResult &entry,
    LanControlOutcome &output
) {
    memset(&output, 0, sizeof(output));
    output.exact_operation_duplicate = true;
    output.terminal_state_committed = entry.resulting_deleted ||
        entry.resulting_state != PersistentRegistrationState::Approved;
    output.record_index = entry.record_index;
    output.state = entry.resulting_state;
    output.deleted = entry.resulting_deleted;
    output.status_generation = entry.status_generation;
    output.credential_generation = entry.credential_generation;
    output.board_revision = entry.board_revision;
    output.policy_revision = entry.policy_revision;
    output.threshold_mm = entry.threshold_mm;
}

LanStatus mapApplicationStatus(BleApplicationStatus status) {
    switch (status) {
        case BleApplicationStatus::Ok:
        case BleApplicationStatus::ExactDuplicate:
            return LanStatus::Ok;
        case BleApplicationStatus::InvalidArgument:
        case BleApplicationStatus::InvalidBody:
        case BleApplicationStatus::InvalidRecord:
            return LanStatus::InvalidField;
        case BleApplicationStatus::NotFound:
            return LanStatus::NotFound;
        case BleApplicationStatus::InvalidState:
            return LanStatus::InvalidState;
        case BleApplicationStatus::Unauthorized:
            return LanStatus::AuthenticationFailure;
        case BleApplicationStatus::Forbidden:
            return LanStatus::Forbidden;
        case BleApplicationStatus::IdempotencyConflict:
            return LanStatus::IdempotencyConflict;
        case BleApplicationStatus::ResourceLimit:
            return LanStatus::ResourceLimit;
        case BleApplicationStatus::CryptoFailure:
            return LanStatus::CryptoFailure;
        case BleApplicationStatus::PersistenceFailure:
            return LanStatus::PersistenceFailure;
        case BleApplicationStatus::HandshakeRequired:
        case BleApplicationStatus::Expired:
        case BleApplicationStatus::CapabilityMismatch:
            return LanStatus::InvalidState;
    }
    return LanStatus::InvalidState;
}

bool identityMatches(
    const PersistentState &state,
    const PersistentRegistration &record,
    const core::RequestId &record_id,
    const core::DeviceId &device_id
) {
    core::RequestId expected = {};
    return core::fixedBytesEqual(record.device_id, device_id) &&
        makeLanRecordId(state.provisioning.board_id,
                        record.registration_id, expected) == LanStatus::Ok &&
        core::fixedBytesEqual(expected, record_id);
}

bool commitCacheOrReload(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store
) {
    if (atomic_store.commit(blob_store, state) == StateCodecStatus::Ok) return true;
    (void)atomic_store.load(blob_store, state);
    return false;
}

LanStatus storeOutcome(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    PersistentLanOperationKind kind,
    const core::RequestId &operation_id,
    const uint8_t operation_hash[32],
    uint8_t record_index,
    LanControlOutcome &output
) {
    PersistentLanOperationResult &entry =
        state.lan_operation_results[operationInsertIndex(state)];
    memset(&entry, 0, sizeof(entry));
    entry.occupied = true;
    entry.kind = kind;
    entry.operation_id = operation_id;
    memcpy(entry.operation_hash, operation_hash, sizeof(entry.operation_hash));
    entry.record_index = record_index;
    const PersistentRegistration &record = state.registrations[record_index];
    entry.resulting_state = record.state;
    entry.resulting_deleted = record.deleted;
    entry.status_generation = record.status_generation;
    entry.credential_generation = record.credential_generation;
    entry.board_revision = state.board_revision;
    entry.policy_revision = record.policy_revision;
    entry.threshold_mm = record.threshold_mm;
    if (!commitCacheOrReload(state, atomic_store, blob_store)) {
        return LanStatus::PersistenceFailure;
    }
    outcomeFromCache(entry, output);
    output.exact_operation_duplicate = false;
    return LanStatus::Ok;
}

LanStatus inspectCachedOperation(
    const PersistentState &state,
    PersistentLanOperationKind kind,
    const core::RequestId &operation_id,
    const uint8_t operation_hash[32],
    LanControlOutcome &output,
    bool &found
) {
    found = false;
    const int index = findOperation(state, operation_id);
    if (index < 0) return LanStatus::Ok;
    found = true;
    const PersistentLanOperationResult &entry =
        state.lan_operation_results[index];
    if (entry.kind != kind ||
        !CryptoProvider::constantTimeEqual(entry.operation_hash,
                                           operation_hash, 32)) {
        return LanStatus::IdempotencyConflict;
    }
    outcomeFromCache(entry, output);
    return LanStatus::Ok;
}

bool decisionAlreadyApplied(
    const PersistentRegistration &record,
    const LanRegistrationDecisionRequest &request
) {
    if (record.status_generation <= request.expected_status_generation) return false;
    switch (request.action) {
        case LanRegistrationAction::Approve:
            return !record.tombstone &&
                record.state == PersistentRegistrationState::Approved;
        case LanRegistrationAction::Reject:
            return !record.tombstone &&
                record.state == PersistentRegistrationState::Rejected;
        case LanRegistrationAction::Revoke:
            return record.tombstone && !record.deleted &&
                record.state == PersistentRegistrationState::Revoked;
        case LanRegistrationAction::Delete:
            return record.tombstone && record.deleted &&
                record.state == PersistentRegistrationState::Revoked;
    }
    return false;
}

LanStatus mapReceiptStatus(LanReceiptJournalStatus status) {
    switch (status) {
        case LanReceiptJournalStatus::Ok:
            return LanStatus::Ok;
        case LanReceiptJournalStatus::CapacityExhausted:
            return LanStatus::ResourceLimit;
        case LanReceiptJournalStatus::IdempotencyConflict:
            return LanStatus::IdempotencyConflict;
        case LanReceiptJournalStatus::InvalidArgument:
            return LanStatus::InvalidArgument;
        case LanReceiptJournalStatus::StageViolation:
        case LanReceiptJournalStatus::DowngradeForbidden:
            return LanStatus::InvalidState;
        // Every other status denotes unavailable, corrupt, ambiguous, or
        // exhausted durable receipt authority. Continuing the LAN 2.1 plane
        // after one of these failures could mutate application state without
        // a usable write-ahead witness, so surface it as a fatal persistence
        // failure to the platform owner.
        case LanReceiptJournalStatus::Empty:
        case LanReceiptJournalStatus::NotLoaded:
        case LanReceiptJournalStatus::LengthMismatch:
        case LanReceiptJournalStatus::BadMagic:
        case LanReceiptJournalStatus::UnsupportedSchema:
        case LanReceiptJournalStatus::ChecksumMismatch:
        case LanReceiptJournalStatus::HashMismatch:
        case LanReceiptJournalStatus::InvalidField:
        case LanReceiptJournalStatus::IoFailure:
        case LanReceiptJournalStatus::ResourceLimit:
        case LanReceiptJournalStatus::ReadbackFailure:
        case LanReceiptJournalStatus::DivergentSlots:
        case LanReceiptJournalStatus::GenerationGap:
        case LanReceiptJournalStatus::GenerationExhausted:
        case LanReceiptJournalStatus::Quarantined:
            return LanStatus::PersistenceFailure;
    }
    return LanStatus::PersistenceFailure;
}

LanReceiptAppliedResult receiptResult(const LanControlOutcome &outcome) {
    LanReceiptAppliedResult result = {};
    result.valid = true;
    result.record_index = outcome.record_index;
    result.resulting_state = outcome.state;
    result.resulting_deleted = outcome.deleted;
    result.status_generation = outcome.status_generation;
    result.credential_generation = outcome.credential_generation;
    result.board_revision = outcome.board_revision;
    result.policy_revision = outcome.policy_revision;
    result.threshold_mm = outcome.threshold_mm;
    return result;
}

const LanReceiptJournalEntry *findReceiptEntry(
    const LanReceiptJournalRecord &record,
    const LanReceiptIntent &intent
) {
    for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
        const LanReceiptJournalEntry &entry = record.entries[index];
        if (!entry.occupied ||
            !core::fixedBytesEqual(entry.operation_id,
                                   intent.operation_id)) {
            continue;
        }
        return entry.operation_kind == intent.operation_kind &&
                CryptoProvider::constantTimeEqual(
                    entry.operation_hash, intent.operation_hash,
                    sizeof(entry.operation_hash))
            ? &entry : nullptr;
    }
    return nullptr;
}

void outcomeFromReceipt(
    const LanReceiptJournalEntry &entry,
    LanControlOutcome &output
) {
    memset(&output, 0, sizeof(output));
    output.exact_operation_duplicate = true;
    output.terminal_state_committed = entry.result.resulting_deleted ||
        entry.result.resulting_state !=
            PersistentRegistrationState::Approved;
    output.record_index = entry.result.record_index;
    output.state = entry.result.resulting_state;
    output.deleted = entry.result.resulting_deleted;
    output.status_generation = entry.result.status_generation;
    output.credential_generation = entry.result.credential_generation;
    output.board_revision = entry.result.board_revision;
    output.policy_revision = entry.result.policy_revision;
    output.threshold_mm = entry.result.threshold_mm;
}

// Once an intent reached APPLYING, only the exact typed v4 operation-result
// cache may prove that mutation completed. In particular, the current record
// state (which another operation can make identical) is not authority to
// re-enter the application writer or synthesize a result for this intent.
LanStatus settleExistingReceipt(
    const PersistentState &state,
    AtomicLanReceiptJournal &journal,
    LanReceiptJournalBlobStore &store,
    const LanReceiptIntent &intent,
    bool &may_enter_application_writer,
    LanControlOutcome &output
) {
    may_enter_application_writer = false;
    const LanReceiptJournalEntry *entry = findReceiptEntry(
        journal.record(), intent);
    if (entry == nullptr) return LanStatus::PersistenceFailure;
    if (entry->stage == LanReceiptStage::WitnessedNotApplied) {
        may_enter_application_writer = true;
        return LanStatus::Ok;
    }
    if (entry->stage == LanReceiptStage::Applying) {
        const LanReceiptJournalStatus recovered = journal.recoverApplying(
            store, state);
        if (recovered != LanReceiptJournalStatus::Ok) {
            return mapReceiptStatus(recovered);
        }
        entry = findReceiptEntry(journal.record(), intent);
        if (entry == nullptr) return LanStatus::PersistenceFailure;
        if (entry->stage == LanReceiptStage::Applying) {
            return LanStatus::IdempotencyConflict;
        }
    }
    if (entry->stage != LanReceiptStage::Applied || !entry->result.valid) {
        return LanStatus::PersistenceFailure;
    }
    outcomeFromReceipt(*entry, output);
    return LanStatus::Ok;
}

LanReceiptIntent receiptIntent(
    LanReceiptOperationKind kind,
    const core::RequestId &operation_id,
    const uint8_t operation_hash[32]
) {
    LanReceiptIntent intent = {};
    intent.operation_kind = kind;
    intent.operation_id = operation_id;
    if (operation_hash != nullptr) {
        memcpy(intent.operation_hash, operation_hash,
               sizeof(intent.operation_hash));
    }
    return intent;
}

LanStatus preflightDecision(
    const PersistentState &state,
    const LanRegistrationDecisionRequest &request,
    const uint8_t operation_hash[32]
) {
    if (operation_hash == nullptr || bytesAreZero(operation_hash, 32) ||
        request.policy_revision > UINT32_MAX) {
        return LanStatus::InvalidArgument;
    }
    LanControlOutcome ignored = {};
    bool cached = false;
    LanStatus status = inspectCachedOperation(
        state, PersistentLanOperationKind::RegistrationDecision,
        request.decision_id, operation_hash, ignored, cached);
    if (status != LanStatus::Ok || cached) return status;
    const int index = findRecord(state, request.registration_id);
    if (index < 0) return LanStatus::NotFound;
    const PersistentRegistration &record = state.registrations[index];
    if (!identityMatches(state, record, request.record_id,
                         request.device_id)) {
        return LanStatus::AuthenticationFailure;
    }
    if (record.policy_revision != request.policy_revision) {
        return LanStatus::InvalidState;
    }
    if (decisionAlreadyApplied(record, request)) return LanStatus::Ok;
    if (record.status_generation != request.expected_status_generation) {
        return LanStatus::InvalidState;
    }
    if (request.action == LanRegistrationAction::Approve ||
        request.action == LanRegistrationAction::Reject) {
        return !record.tombstone &&
                record.state == PersistentRegistrationState::Pending &&
                state.board_revision != UINT64_MAX
            ? LanStatus::Ok : LanStatus::InvalidState;
    }
    if (request.action == LanRegistrationAction::Revoke) {
        if (record.tombstone &&
            record.state == PersistentRegistrationState::Revoked) {
            return LanStatus::Ok;
        }
        return state.board_revision != UINT64_MAX &&
                record.credential_generation != UINT32_MAX
            ? LanStatus::Ok : LanStatus::InvalidState;
    }
    if (record.tombstone &&
        record.state == PersistentRegistrationState::Revoked) {
        return record.deleted || state.board_revision != UINT64_MAX
            ? LanStatus::Ok : LanStatus::InvalidState;
    }
    const bool supported_source =
        record.state == PersistentRegistrationState::Approved ||
        record.state == PersistentRegistrationState::Pending ||
        record.state == PersistentRegistrationState::Rejected ||
        record.state == PersistentRegistrationState::Expired;
    const uint64_t commits =
        (record.state == PersistentRegistrationState::Approved ||
         record.state == PersistentRegistrationState::Pending) ? 2U : 1U;
    return supported_source && state.board_revision <= UINT64_MAX - commits &&
            (record.state != PersistentRegistrationState::Approved ||
             record.credential_generation != UINT32_MAX)
        ? LanStatus::Ok : LanStatus::InvalidState;
}

LanStatus preflightThreshold(
    const PersistentState &state,
    const LanThresholdSetRequest &request,
    const uint8_t operation_hash[32]
) {
    if (operation_hash == nullptr || bytesAreZero(operation_hash, 32) ||
        request.policy_revision > UINT32_MAX || request.threshold_mm < 100 ||
        request.threshold_mm > 30000) {
        return LanStatus::InvalidArgument;
    }
    LanControlOutcome ignored = {};
    bool cached = false;
    LanStatus status = inspectCachedOperation(
        state, PersistentLanOperationKind::ThresholdSet,
        request.request_id, operation_hash, ignored, cached);
    if (status != LanStatus::Ok || cached) return status;
    const int index = findRecord(state, request.registration_id);
    if (index < 0) return LanStatus::NotFound;
    const PersistentRegistration &record = state.registrations[index];
    if (!identityMatches(state, record, request.record_id,
                         request.device_id)) {
        return LanStatus::AuthenticationFailure;
    }
    const bool recovered = !record.tombstone &&
        record.state == PersistentRegistrationState::Approved &&
        record.status_generation > request.expected_status_generation &&
        record.threshold_mm == request.threshold_mm &&
        record.policy_revision == request.policy_revision + 1U;
    if (recovered) return LanStatus::Ok;
    return !record.tombstone &&
            record.state == PersistentRegistrationState::Approved &&
            record.status_generation == request.expected_status_generation &&
            record.policy_revision == request.policy_revision &&
            state.board_revision != UINT64_MAX &&
            record.policy_revision != UINT32_MAX
        ? LanStatus::Ok : LanStatus::InvalidState;
}

} // namespace

LanStatus makeLanRecordId(
    const core::FixedBytes<16> &board_id,
    const core::FixedBytes<16> &registration_id,
    core::RequestId &output
) {
    core::clearFixedBytes(output);
    if (core::fixedBytesAreZero(board_id) ||
        core::fixedBytesAreZero(registration_id)) {
        return LanStatus::InvalidField;
    }
    static const uint8_t domain[] = "RangeLink-v2/lan-record-id";
    uint8_t digest[32] = {};
    const ByteSpan parts[] = {
        {domain, sizeof(domain) - 1U},
        {board_id.bytes, sizeof(board_id.bytes)},
        {registration_id.bytes, sizeof(registration_id.bytes)},
    };
    if (CryptoProvider::sha256(parts, sizeof(parts) / sizeof(parts[0]), digest) !=
        CryptoStatus::Ok) {
        return LanStatus::CryptoFailure;
    }
    memcpy(output.bytes, digest, sizeof(output.bytes));
    // Deterministic UUIDv5-shaped identifier; SHA-256 supplies the name hash.
    output.bytes[6] = static_cast<uint8_t>((output.bytes[6] & 0x0FU) | 0x50U);
    output.bytes[8] = static_cast<uint8_t>((output.bytes[8] & 0x3FU) | 0x80U);
    CryptoProvider::secureZero(digest, sizeof(digest));
    return LanStatus::Ok;
}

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
) {
    memset(&output, 0, sizeof(output));
    if (operation_hash == nullptr || bytesAreZero(operation_hash, 32) ||
        now_epoch_ms == 0 || request.policy_revision > UINT32_MAX) {
        return LanStatus::InvalidArgument;
    }
    bool cached = false;
    LanStatus status = inspectCachedOperation(
        state, PersistentLanOperationKind::RegistrationDecision,
        request.decision_id, operation_hash, output, cached);
    if (status != LanStatus::Ok) return status;
    const bool terminal_authorization =
        request.action != LanRegistrationAction::Approve;
    if (cached) {
        // Even an exact duplicate is not allowed to produce a successful LAN
        // result unless this runtime has synchronously crossed the RF barrier.
        return !terminal_authorization ||
                ranging_terminator.stopAndZeroizeRecord(output.record_index)
            ? LanStatus::Ok : LanStatus::InvalidState;
    }

    const int record_index = findRecord(state, request.registration_id);
    if (record_index < 0) return LanStatus::NotFound;
    PersistentRegistration &record = state.registrations[record_index];
    if (!identityMatches(state, record, request.record_id, request.device_id)) {
        return LanStatus::AuthenticationFailure;
    }
    if (record.policy_revision != request.policy_revision) {
        return LanStatus::InvalidState;
    }

    if (!decisionAlreadyApplied(record, request)) {
        BleApplicationStatus applied = BleApplicationStatus::InvalidState;
        if (request.action == LanRegistrationAction::Approve ||
            request.action == LanRegistrationAction::Reject) {
            applied = application.applyRegistrationDecision(
                request.registration_id, request.expected_status_generation,
                request.action == LanRegistrationAction::Approve
                    ? RegistrationDecision::Approve : RegistrationDecision::Reject,
                now_epoch_ms);
        } else if (request.action == LanRegistrationAction::Revoke) {
            applied = application.revokeRegistration(
                request.registration_id, request.expected_status_generation,
                now_epoch_ms);
        } else {
            if (record.status_generation != request.expected_status_generation) {
                return LanStatus::InvalidState;
            }
            if (!record.tombstone &&
                record.state == PersistentRegistrationState::Approved) {
                applied = application.revokeRegistration(
                    request.registration_id, record.status_generation,
                    now_epoch_ms);
            } else if (!record.tombstone &&
                       record.state == PersistentRegistrationState::Pending) {
                applied = application.applyRegistrationDecision(
                    request.registration_id, record.status_generation,
                    RegistrationDecision::Reject, now_epoch_ms);
            } else {
                applied = BleApplicationStatus::Ok;
            }
            if (applied == BleApplicationStatus::Ok) {
                PersistentRegistration &current =
                    state.registrations[record_index];
                applied = application.deleteRegistration(
                    request.registration_id, current.status_generation,
                    now_epoch_ms);
            }
        }
        status = mapApplicationStatus(applied);
    }

    const PersistentRegistration &terminal_record =
        state.registrations[record_index];
    output.record_index = static_cast<uint8_t>(record_index);
    output.state = terminal_record.state;
    output.deleted = terminal_record.deleted;
    const bool terminal_state_observed = !terminal_record.occupied ||
        terminal_record.tombstone || terminal_record.deleted ||
        terminal_record.state != PersistentRegistrationState::Approved;
    // A persistence failure can mean that a preceding step of a multi-commit
    // Delete is already durable, or that reload itself could not prove the old
    // authorization. Treat that uncertainty as terminal for the runtime
    // barrier and telemetry purge even though the error remains uncached.
    output.terminal_state_committed = terminal_authorization &&
        (terminal_state_observed || status == LanStatus::PersistenceFailure);

    // This call is deliberately before the operation-result commit and before
    // the caller can serialize a success response. It synchronously removes
    // desired/active P-STS material and stops RF for terminal authorization
    // outcomes; failure therefore remains fail-closed and uncached.
    if (output.terminal_state_committed &&
        !ranging_terminator.stopAndZeroizeRecord(
            static_cast<uint8_t>(record_index))) {
        return LanStatus::InvalidState;
    }

    if (status != LanStatus::Ok) return status;

    return storeOutcome(
        state, atomic_store, blob_store,
        PersistentLanOperationKind::RegistrationDecision,
        request.decision_id, operation_hash,
        static_cast<uint8_t>(record_index), output);
}

LanStatus applyLanThresholdSet(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    BoardBleApplication &application,
    const LanThresholdSetRequest &request,
    const uint8_t operation_hash[32],
    uint64_t now_epoch_ms,
    LanControlOutcome &output
) {
    memset(&output, 0, sizeof(output));
    if (operation_hash == nullptr || bytesAreZero(operation_hash, 32) ||
        now_epoch_ms == 0 || request.policy_revision > UINT32_MAX) {
        return LanStatus::InvalidArgument;
    }
    bool cached = false;
    LanStatus status = inspectCachedOperation(
        state, PersistentLanOperationKind::ThresholdSet,
        request.request_id, operation_hash, output, cached);
    if (status != LanStatus::Ok || cached) return status;

    const int record_index = findRecord(state, request.registration_id);
    if (record_index < 0) return LanStatus::NotFound;
    PersistentRegistration &record = state.registrations[record_index];
    if (!identityMatches(state, record, request.record_id, request.device_id)) {
        return LanStatus::AuthenticationFailure;
    }
    const bool recovered = !record.tombstone &&
        record.state == PersistentRegistrationState::Approved &&
        record.status_generation > request.expected_status_generation &&
        record.threshold_mm == request.threshold_mm &&
        record.policy_revision == request.policy_revision + 1U;
    if (!recovered) {
        if (record.policy_revision != request.policy_revision) {
            return LanStatus::InvalidState;
        }
        status = mapApplicationStatus(application.setPresenceThreshold(
            request.registration_id, request.expected_status_generation,
            request.threshold_mm, now_epoch_ms));
        if (status != LanStatus::Ok) return status;
    }
    return storeOutcome(
        state, atomic_store, blob_store,
        PersistentLanOperationKind::ThresholdSet,
        request.request_id, operation_hash,
        static_cast<uint8_t>(record_index), output);
}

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
) {
    if (now_epoch_ms == 0) return LanStatus::InvalidArgument;
    const LanStatus preflight = preflightDecision(
        state, request, operation_hash);
    if (preflight != LanStatus::Ok) return preflight;
    const LanReceiptIntent intent = receiptIntent(
        LanReceiptOperationKind::RegistrationDecision,
        request.decision_id, operation_hash);
    LanReceiptJournalStatus journal_status = receipt_journal.witness(
        receipt_store, intent);
    if (journal_status != LanReceiptJournalStatus::Ok) {
        return mapReceiptStatus(journal_status);
    }
    bool may_enter_application_writer = false;
    const LanStatus settled = settleExistingReceipt(
        state, receipt_journal, receipt_store, intent,
        may_enter_application_writer, output);
    if (settled != LanStatus::Ok) return settled;
    if (!may_enter_application_writer) {
        const bool terminal_authorization =
            request.action != LanRegistrationAction::Approve;
        if (terminal_authorization &&
            !ranging_terminator.stopAndZeroizeRecord(
                output.record_index)) {
            return LanStatus::InvalidState;
        }
        return LanStatus::Ok;
    }
    journal_status = receipt_journal.markApplying(receipt_store, intent);
    if (journal_status != LanReceiptJournalStatus::Ok) {
        return mapReceiptStatus(journal_status);
    }
    const LanStatus applied = applyLanRegistrationDecision(
        state, atomic_store, blob_store, application, ranging_terminator,
        request, operation_hash, now_epoch_ms, output);
    if (applied != LanStatus::Ok) return applied;
    journal_status = receipt_journal.markApplied(
        receipt_store, intent, receiptResult(output));
    return journal_status == LanReceiptJournalStatus::Ok
        ? LanStatus::Ok : mapReceiptStatus(journal_status);
}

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
) {
    if (now_epoch_ms == 0) return LanStatus::InvalidArgument;
    const LanStatus preflight = preflightThreshold(
        state, request, operation_hash);
    if (preflight != LanStatus::Ok) return preflight;
    const LanReceiptIntent intent = receiptIntent(
        LanReceiptOperationKind::ThresholdSet,
        request.request_id, operation_hash);
    LanReceiptJournalStatus journal_status = receipt_journal.witness(
        receipt_store, intent);
    if (journal_status != LanReceiptJournalStatus::Ok) {
        return mapReceiptStatus(journal_status);
    }
    bool may_enter_application_writer = false;
    const LanStatus settled = settleExistingReceipt(
        state, receipt_journal, receipt_store, intent,
        may_enter_application_writer, output);
    if (settled != LanStatus::Ok) return settled;
    if (!may_enter_application_writer) return LanStatus::Ok;
    journal_status = receipt_journal.markApplying(receipt_store, intent);
    if (journal_status != LanReceiptJournalStatus::Ok) {
        return mapReceiptStatus(journal_status);
    }
    const LanStatus applied = applyLanThresholdSet(
        state, atomic_store, blob_store, application, request,
        operation_hash, now_epoch_ms, output);
    if (applied != LanStatus::Ok) return applied;
    journal_status = receipt_journal.markApplied(
        receipt_store, intent, receiptResult(output));
    return journal_status == LanReceiptJournalStatus::Ok
        ? LanStatus::Ok : mapReceiptStatus(journal_status);
}

} // namespace production
} // namespace rangelink
