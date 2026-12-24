#include "test_support.h"

#include <string.h>

#include "rangelink_production/lan_control.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

class ControlledBlobStore final : public StateBlobStore {
public:
    ControlledBlobStore() : writes_before_failure(-1) {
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
        if (slot > 1 || lengths[slot] > capacity) return false;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1 || length > sizeof(images[slot])) return false;
        if (writes_before_failure == 0) return false;
        if (writes_before_failure > 0) --writes_before_failure;
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kPersistentImageMaximumBytes];
    size_t lengths[2];
    int writes_before_failure;
};

class ControlledRangingTerminator final
    : public RangingAuthorizationTerminator {
public:
    ControlledRangingTerminator()
        : state(nullptr), expected_operation_id(nullptr), allow(true), calls(0),
          observed_terminal_state(true), observed_uncached_state(true),
          last_record_index(UINT8_MAX) {}

    bool stopAndZeroizeRecord(uint8_t record_index) override {
        ++calls;
        last_record_index = record_index;
        if (state == nullptr ||
            record_index >= kPersistentRegistrationCapacity) {
            observed_terminal_state = false;
            observed_uncached_state = false;
            return false;
        }
        const PersistentRegistration &record =
            state->registrations[record_index];
        observed_terminal_state = observed_terminal_state &&
            (!record.occupied || record.tombstone || record.deleted ||
             record.state != PersistentRegistrationState::Approved);
        if (expected_operation_id != nullptr) {
            for (size_t index = 0;
                 index < kPersistentLanOperationCacheCapacity; ++index) {
                const PersistentLanOperationResult &entry =
                    state->lan_operation_results[index];
                if (entry.occupied && fixedBytesEqual(
                        entry.operation_id, *expected_operation_id)) {
                    observed_uncached_state = false;
                }
            }
        }
        return allow;
    }

    PersistentState *state;
    const RequestId *expected_operation_id;
    bool allow;
    size_t calls;
    bool observed_terminal_state;
    bool observed_uncached_state;
    uint8_t last_record_index;
};

class ControlledReceiptStore final : public LanReceiptJournalBlobStore {
public:
    ControlledReceiptStore() : writes_before_failure(-1) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
        memset(present, 0, sizeof(present));
    }

    LanReceiptStorageStatus readLanReceiptSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1 || output == nullptr) {
            return LanReceiptStorageStatus::IoFailure;
        }
        if (!present[slot]) return LanReceiptStorageStatus::NotFound;
        if (lengths[slot] > capacity) {
            return LanReceiptStorageStatus::ResourceLimit;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return LanReceiptStorageStatus::Ok;
    }

    LanReceiptStorageStatus writeLanReceiptSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1 || input == nullptr ||
            length != kLanReceiptJournalEncodedBytes) {
            return LanReceiptStorageStatus::IoFailure;
        }
        if (writes_before_failure == 0) {
            return LanReceiptStorageStatus::IoFailure;
        }
        if (writes_before_failure > 0) --writes_before_failure;
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        present[slot] = true;
        return LanReceiptStorageStatus::Ok;
    }

    uint8_t images[2][kLanReceiptJournalEncodedBytes];
    size_t lengths[2];
    bool present[2];
    int writes_before_failure;
};

bool initializeReceipt(
    ControlledReceiptStore &store,
    AtomicLanReceiptJournal &journal,
    uint64_t epoch
) {
    LanUpgradeTransitionDescriptor transition = {};
    transition.valid = true;
    transition.transition_id = fixedValue<RequestId>(91);
    memset(transition.transition_hash, 0xA5,
           sizeof(transition.transition_hash));
    transition.controller_epoch = 41;
    transition.controller_generation = 42;
    transition.board_epoch = epoch;
    transition.key_id = 7;
    transition.credential_generation = 2;
    transition.receipt_epoch = epoch;
    transition.baseline_minor = 0;
    transition.target_minor = 1;
    RL_CHECK_EQ(journal.load(store), LanReceiptJournalStatus::Empty);
    RL_CHECK_EQ(journal.initialize(store, epoch),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.markBaselineCompatibilityEstablished(store),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.prepareTarget(store, transition),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.activateTarget(store, transition),
                LanReceiptJournalStatus::Ok);
    return true;
}

void fillPendingRegistration(PersistentState &state) {
    state.board_revision = 9;
    state.provisioning.board_id = fixedValue<FixedBytes<16>>(4);
    PersistentRegistration &record = state.registrations[0];
    memset(&record, 0, sizeof(record));
    record.occupied = true;
    record.state = PersistentRegistrationState::Pending;
    record.device_id = fixedValue<DeviceId>(12);
    record.active_request_id = fixedValue<RequestId>(22);
    record.registration_id = fixedValue<FixedBytes<16>>(32);
    record.identity_fingerprint = fixedValue<PublicKeyFingerprint>(42);
    record.identity_public_key[0] = 0x04;
    memset(record.identity_public_key + 1, 0xA5,
           sizeof(record.identity_public_key) - 1U);
    record.alias = validAlias("LAN control phone");
    record.status_generation = state.board_revision;
    record.policy_revision = 1;
    record.threshold_mm = 1800;
    memset(record.capability_digest, 0xC7,
           sizeof(record.capability_digest));
    record.updated_at_ms = 100000;
    record.pending_expires_at_ms = 200000;
}

LanRegistrationDecisionRequest decisionRequest(
    const PersistentState &state,
    LanRegistrationAction action,
    uint8_t operation_seed
) {
    const PersistentRegistration &record = state.registrations[0];
    LanRegistrationDecisionRequest request = {};
    (void)makeLanRecordId(state.provisioning.board_id,
                          record.registration_id, request.record_id);
    request.decision_id = fixedValue<RequestId>(operation_seed);
    request.registration_id = record.registration_id;
    request.device_id = record.device_id;
    request.action = action;
    request.expected_status_generation = record.status_generation;
    request.policy_revision = record.policy_revision;
    return request;
}

LanThresholdSetRequest thresholdRequest(
    const PersistentState &state,
    uint32_t threshold_mm,
    uint8_t operation_seed
) {
    const PersistentRegistration &record = state.registrations[0];
    LanThresholdSetRequest request = {};
    (void)makeLanRecordId(state.provisioning.board_id,
                          record.registration_id, request.record_id);
    request.request_id = fixedValue<RequestId>(operation_seed);
    request.registration_id = record.registration_id;
    request.device_id = record.device_id;
    request.threshold_mm = threshold_mm;
    request.expected_status_generation = record.status_generation;
    request.policy_revision = record.policy_revision;
    return request;
}

bool hasOperation(
    const PersistentState &state,
    const RequestId &operation_id
) {
    for (size_t index = 0;
         index < kPersistentLanOperationCacheCapacity; ++index) {
        if (state.lan_operation_results[index].occupied &&
            fixedBytesEqual(state.lan_operation_results[index].operation_id,
                            operation_id)) return true;
    }
    return false;
}

} // namespace

bool testLanControlPersistentIdempotency() {
    ControlledBlobStore blobs;
    AtomicPersistentStore atomic_store;
    PersistentState state = {};
    initializeEmptyState(state, 700);
    fillPendingRegistration(state);
    RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
    BoardBleApplication application;
    ControlledRangingTerminator ranging_terminator;
    ranging_terminator.state = &state;
    RL_CHECK(application.begin(
        state, atomic_store, blobs, ranging_terminator));

    LanRegistrationDecisionRequest approve = decisionRequest(
        state, LanRegistrationAction::Approve, 70);
    uint8_t approve_hash[32] = {};
    RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(
                    approve, approve_hash), LanStatus::Ok);

    // The state mutation commit succeeds, while the independent operation-cache
    // commit fails. Reload must preserve the approval and a newly sequenced
    // retry must recover it without applying the transition twice.
    blobs.writes_before_failure = 1;
    LanControlOutcome outcome = {};
    RL_CHECK_EQ(applyLanRegistrationDecision(
                    state, atomic_store, blobs, application,
                    ranging_terminator, approve,
                    approve_hash, 110000, outcome),
                LanStatus::PersistenceFailure);
    RL_CHECK_EQ(state.registrations[0].state,
                PersistentRegistrationState::Approved);
    RL_CHECK(!hasOperation(state, approve.decision_id));

    blobs.writes_before_failure = -1;
    RL_CHECK_EQ(applyLanRegistrationDecision(
                    state, atomic_store, blobs, application,
                    ranging_terminator, approve,
                    approve_hash, 110001, outcome), LanStatus::Ok);
    RL_CHECK(!outcome.exact_operation_duplicate);
    RL_CHECK_EQ(outcome.state, PersistentRegistrationState::Approved);
    RL_CHECK(hasOperation(state, approve.decision_id));
    const uint64_t approved_generation = outcome.status_generation;
    const uint64_t approved_revision = outcome.board_revision;

    RL_CHECK_EQ(applyLanRegistrationDecision(
                    state, atomic_store, blobs, application,
                    ranging_terminator, approve,
                    approve_hash, 110002, outcome), LanStatus::Ok);
    RL_CHECK(outcome.exact_operation_duplicate);
    RL_CHECK_EQ(outcome.status_generation, approved_generation);
    RL_CHECK_EQ(outcome.board_revision, approved_revision);

    uint8_t changed_hash[32] = {};
    memcpy(changed_hash, approve_hash, sizeof(changed_hash));
    changed_hash[0] ^= 0x80U;
    RL_CHECK_EQ(applyLanRegistrationDecision(
                    state, atomic_store, blobs, application,
                    ranging_terminator, approve,
                    changed_hash, 110003, outcome),
                LanStatus::IdempotencyConflict);

    LanThresholdSetRequest threshold = thresholdRequest(state, 2400, 90);
    uint8_t threshold_hash[32] = {};
    RL_CHECK_EQ(hashThresholdSetPayloadCanonical(
                    threshold, threshold_hash), LanStatus::Ok);
    RL_CHECK_EQ(applyLanThresholdSet(
                    state, atomic_store, blobs, application, threshold,
                    threshold_hash, 120000, outcome), LanStatus::Ok);
    RL_CHECK_EQ(outcome.threshold_mm, 2400U);
    RL_CHECK_EQ(outcome.policy_revision, 2U);
    RL_CHECK_EQ(applyLanThresholdSet(
                    state, atomic_store, blobs, application, threshold,
                    threshold_hash, 120001, outcome), LanStatus::Ok);
    RL_CHECK(outcome.exact_operation_duplicate);

    // Operation IDs are global across mutation kinds; reusing a threshold ID
    // for a decision is rejected even if the transport message ID is new.
    LanRegistrationDecisionRequest colliding = decisionRequest(
        state, LanRegistrationAction::Revoke, 90);
    uint8_t colliding_hash[32] = {};
    RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(
                    colliding, colliding_hash), LanStatus::Ok);
    RL_CHECK_EQ(applyLanRegistrationDecision(
                    state, atomic_store, blobs, application,
                    ranging_terminator, colliding,
                    colliding_hash, 120002, outcome),
                LanStatus::IdempotencyConflict);

    LanRegistrationDecisionRequest remove = decisionRequest(
        state, LanRegistrationAction::Delete, 110);
    uint8_t remove_hash[32] = {};
    RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(
                    remove, remove_hash), LanStatus::Ok);
    ranging_terminator.expected_operation_id = &remove.decision_id;
    ranging_terminator.allow = false;
    RL_CHECK_EQ(applyLanRegistrationDecision(
                    state, atomic_store, blobs, application,
                    ranging_terminator, remove,
                    remove_hash, 130000, outcome), LanStatus::InvalidState);
    RL_CHECK_EQ(ranging_terminator.calls, 1U);
    RL_CHECK(ranging_terminator.observed_terminal_state);
    RL_CHECK(ranging_terminator.observed_uncached_state);
    RL_CHECK(outcome.terminal_state_committed);
    RL_CHECK_EQ(outcome.record_index, 0U);
    RL_CHECK(!hasOperation(state, remove.decision_id));
    ranging_terminator.allow = true;
    RL_CHECK_EQ(applyLanRegistrationDecision(
                    state, atomic_store, blobs, application,
                    ranging_terminator, remove,
                    remove_hash, 130001, outcome), LanStatus::Ok);
    RL_CHECK_EQ(ranging_terminator.calls, 2U);
    RL_CHECK_EQ(ranging_terminator.last_record_index, 0U);
    RL_CHECK(outcome.deleted);
    RL_CHECK_EQ(outcome.state, PersistentRegistrationState::Revoked);
    RL_CHECK(state.registrations[0].tombstone);
    RL_CHECK(state.registrations[0].deleted);
    RL_CHECK_EQ(applyLanRegistrationDecision(
                    state, atomic_store, blobs, application,
                    ranging_terminator, remove,
                    remove_hash, 130001, outcome), LanStatus::Ok);
    RL_CHECK_EQ(ranging_terminator.calls, 3U);
    RL_CHECK(outcome.exact_operation_duplicate);
    return true;
}

bool testLanTerminalBarrierMatrix() {
    {
        ControlledBlobStore blobs;
        AtomicPersistentStore atomic_store;
        PersistentState state = {};
        initializeEmptyState(state, 701);
        fillPendingRegistration(state);
        RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
        BoardBleApplication application;
        ControlledRangingTerminator terminator;
        terminator.state = &state;
        RL_CHECK(application.begin(state, atomic_store, blobs, terminator));
        LanRegistrationDecisionRequest request = decisionRequest(
            state, LanRegistrationAction::Approve, 131);
        uint8_t hash[32] = {};
        RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(request, hash),
                    LanStatus::Ok);
        LanControlOutcome outcome = {};
        RL_CHECK_EQ(applyLanRegistrationDecision(
                        state, atomic_store, blobs, application, terminator,
                        request, hash, 140000, outcome), LanStatus::Ok);
        RL_CHECK_EQ(terminator.calls, 0U);
        RL_CHECK(!outcome.terminal_state_committed);
    }

    {
        ControlledBlobStore blobs;
        AtomicPersistentStore atomic_store;
        PersistentState state = {};
        initializeEmptyState(state, 702);
        fillPendingRegistration(state);
        RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
        BoardBleApplication application;
        ControlledRangingTerminator terminator;
        terminator.state = &state;
        RL_CHECK(application.begin(state, atomic_store, blobs, terminator));
        LanRegistrationDecisionRequest request = decisionRequest(
            state, LanRegistrationAction::Reject, 132);
        terminator.expected_operation_id = &request.decision_id;
        uint8_t hash[32] = {};
        RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(request, hash),
                    LanStatus::Ok);
        LanControlOutcome outcome = {};
        RL_CHECK_EQ(applyLanRegistrationDecision(
                        state, atomic_store, blobs, application, terminator,
                        request, hash, 140001, outcome), LanStatus::Ok);
        RL_CHECK_EQ(terminator.calls, 1U);
        RL_CHECK(terminator.observed_terminal_state);
        RL_CHECK(terminator.observed_uncached_state);
        RL_CHECK(outcome.terminal_state_committed);
        RL_CHECK_EQ(outcome.state, PersistentRegistrationState::Rejected);
    }

    {
        ControlledBlobStore blobs;
        AtomicPersistentStore atomic_store;
        PersistentState state = {};
        initializeEmptyState(state, 703);
        fillPendingRegistration(state);
        state.registrations[0].state = PersistentRegistrationState::Approved;
        state.registrations[0].credential_generation = 1;
        state.registrations[0].pending_expires_at_ms = 0;
        RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
        BoardBleApplication application;
        ControlledRangingTerminator terminator;
        terminator.state = &state;
        RL_CHECK(application.begin(state, atomic_store, blobs, terminator));
        LanRegistrationDecisionRequest request = decisionRequest(
            state, LanRegistrationAction::Revoke, 133);
        terminator.expected_operation_id = &request.decision_id;
        uint8_t hash[32] = {};
        RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(request, hash),
                    LanStatus::Ok);
        LanControlOutcome outcome = {};
        RL_CHECK_EQ(applyLanRegistrationDecision(
                        state, atomic_store, blobs, application, terminator,
                        request, hash, 140002, outcome), LanStatus::Ok);
        RL_CHECK_EQ(terminator.calls, 1U);
        RL_CHECK(terminator.observed_terminal_state);
        RL_CHECK(terminator.observed_uncached_state);
        RL_CHECK(state.registrations[0].tombstone);
        RL_CHECK(!state.registrations[0].deleted);
    }

    // Delete is a two-commit transition from Approved and Pending. If its
    // second commit fails, the first terminal state is already durable and
    // must still cross the RF/telemetry barrier before the error is returned.
    for (uint8_t initial = 0; initial < 2; ++initial) {
        ControlledBlobStore blobs;
        AtomicPersistentStore atomic_store;
        PersistentState state = {};
        initializeEmptyState(state, 704 + initial);
        fillPendingRegistration(state);
        if (initial == 0) {
            state.registrations[0].state =
                PersistentRegistrationState::Approved;
            state.registrations[0].credential_generation = 1;
            state.registrations[0].pending_expires_at_ms = 0;
        }
        RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
        BoardBleApplication application;
        ControlledRangingTerminator terminator;
        terminator.state = &state;
        RL_CHECK(application.begin(state, atomic_store, blobs, terminator));
        LanRegistrationDecisionRequest request = decisionRequest(
            state, LanRegistrationAction::Delete,
            static_cast<uint8_t>(134 + initial));
        terminator.expected_operation_id = &request.decision_id;
        uint8_t hash[32] = {};
        RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(request, hash),
                    LanStatus::Ok);
        blobs.writes_before_failure = 1;
        LanControlOutcome outcome = {};
        RL_CHECK_EQ(applyLanRegistrationDecision(
                        state, atomic_store, blobs, application, terminator,
                        request, hash, 140003 + initial, outcome),
                    LanStatus::PersistenceFailure);
        RL_CHECK_EQ(terminator.calls, 1U);
        RL_CHECK(terminator.observed_terminal_state);
        RL_CHECK(terminator.observed_uncached_state);
        RL_CHECK(outcome.terminal_state_committed);
        RL_CHECK(!hasOperation(state, request.decision_id));
        RL_CHECK(!state.registrations[0].deleted);
        if (initial == 0) {
            RL_CHECK(state.registrations[0].tombstone);
            RL_CHECK_EQ(state.registrations[0].state,
                        PersistentRegistrationState::Revoked);
        } else {
            RL_CHECK(!state.registrations[0].tombstone);
            RL_CHECK_EQ(state.registrations[0].state,
                        PersistentRegistrationState::Rejected);
        }
    }
    return true;
}

bool testLanReceiptMutationOrdering() {
    // Semantically invalid commands are rejected before they can consume a
    // non-acknowledgeable APPLYING WAL entry.
    {
        ControlledBlobStore blobs;
        AtomicPersistentStore atomic_store;
        PersistentState state = {};
        initializeEmptyState(state, 801);
        fillPendingRegistration(state);
        RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
        BoardBleApplication application;
        ControlledRangingTerminator terminator;
        terminator.state = &state;
        RL_CHECK(application.begin(state, atomic_store, blobs, terminator));
        ControlledReceiptStore receipts;
        AtomicLanReceiptJournal journal;
        RL_CHECK(initializeReceipt(receipts, journal, 801));
        LanRegistrationDecisionRequest invalid = decisionRequest(
            state, LanRegistrationAction::Approve, 180);
        ++invalid.expected_status_generation;
        uint8_t hash[32] = {};
        RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(invalid, hash),
                    LanStatus::Ok);
        LanControlOutcome outcome = {};
        RL_CHECK_EQ(applyLanRegistrationDecisionWithReceipt(
                        state, atomic_store, blobs, application, terminator,
                        journal, receipts, invalid, hash, 150000, outcome),
                    LanStatus::InvalidState);
        RL_CHECK(!journal.hasRetainedEntries());
        RL_CHECK_EQ(state.registrations[0].state,
                    PersistentRegistrationState::Pending);
    }

    // A cut before APPLYING preserves the durable non-application witness and
    // never enters the application writer.
    {
        ControlledBlobStore blobs;
        AtomicPersistentStore atomic_store;
        PersistentState state = {};
        initializeEmptyState(state, 802);
        fillPendingRegistration(state);
        RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
        BoardBleApplication application;
        ControlledRangingTerminator terminator;
        terminator.state = &state;
        RL_CHECK(application.begin(state, atomic_store, blobs, terminator));
        ControlledReceiptStore receipts;
        AtomicLanReceiptJournal journal;
        RL_CHECK(initializeReceipt(receipts, journal, 802));
        receipts.writes_before_failure = 1;
        LanRegistrationDecisionRequest request = decisionRequest(
            state, LanRegistrationAction::Approve, 181);
        uint8_t hash[32] = {};
        RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(request, hash),
                    LanStatus::Ok);
        LanControlOutcome outcome = {};
        RL_CHECK_EQ(applyLanRegistrationDecisionWithReceipt(
                        state, atomic_store, blobs, application, terminator,
                        journal, receipts, request, hash, 150001, outcome),
                    LanStatus::PersistenceFailure);
        RL_CHECK_EQ(state.registrations[0].state,
                    PersistentRegistrationState::Pending);
        RL_CHECK(journal.quarantined());
        RL_CHECK(!journal.loaded());
        AtomicLanReceiptJournal restarted;
        RL_CHECK_EQ(restarted.load(receipts),
                    LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(restarted.record().entries[0].stage,
                    LanReceiptStage::WitnessedNotApplied);
    }

    // Cuts in either PersistentState mutation commit (0) or operation-cache
    // commit (1) leave APPLYING.  A state change without the exact cache is
    // still insufficient reconciliation evidence and remains conflict.
    for (int successful_state_writes = 0;
         successful_state_writes <= 1; ++successful_state_writes) {
        ControlledBlobStore blobs;
        AtomicPersistentStore atomic_store;
        PersistentState state = {};
        initializeEmptyState(state,
                             810U + successful_state_writes);
        fillPendingRegistration(state);
        RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
        BoardBleApplication application;
        ControlledRangingTerminator terminator;
        terminator.state = &state;
        RL_CHECK(application.begin(state, atomic_store, blobs, terminator));
        ControlledReceiptStore receipts;
        AtomicLanReceiptJournal journal;
        RL_CHECK(initializeReceipt(
            receipts, journal, 810U + successful_state_writes));
        LanRegistrationDecisionRequest request = decisionRequest(
            state, LanRegistrationAction::Approve,
            static_cast<uint8_t>(190 + successful_state_writes));
        uint8_t hash[32] = {};
        RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(request, hash),
                    LanStatus::Ok);
        blobs.writes_before_failure = successful_state_writes;
        LanControlOutcome outcome = {};
        RL_CHECK_EQ(applyLanRegistrationDecisionWithReceipt(
                        state, atomic_store, blobs, application, terminator,
                        journal, receipts, request, hash, 150010, outcome),
                    LanStatus::PersistenceFailure);
        RL_CHECK_EQ(journal.record().entries[0].stage,
                    LanReceiptStage::Applying);
        RL_CHECK(!hasOperation(state, request.decision_id));
        RL_CHECK_EQ(state.registrations[0].state,
                    successful_state_writes == 0
                        ? PersistentRegistrationState::Pending
                        : PersistentRegistrationState::Approved);
        AtomicLanReceiptJournal restarted;
        RL_CHECK_EQ(restarted.load(receipts), LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(restarted.recoverApplying(receipts, state),
                    LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(restarted.record().entries[0].stage,
                    LanReceiptStage::Applying);
    }

    // A cut after the authoritative state/cache commit but before APPLIED is
    // recovered only from that exact persistent operation ID and typed hash.
    {
        ControlledBlobStore blobs;
        AtomicPersistentStore atomic_store;
        PersistentState state = {};
        initializeEmptyState(state, 803);
        fillPendingRegistration(state);
        RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
        BoardBleApplication application;
        ControlledRangingTerminator terminator;
        terminator.state = &state;
        RL_CHECK(application.begin(state, atomic_store, blobs, terminator));
        ControlledReceiptStore receipts;
        AtomicLanReceiptJournal journal;
        RL_CHECK(initializeReceipt(receipts, journal, 803));
        receipts.writes_before_failure = 2;
        LanRegistrationDecisionRequest request = decisionRequest(
            state, LanRegistrationAction::Approve, 182);
        uint8_t hash[32] = {};
        RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(request, hash),
                    LanStatus::Ok);
        LanControlOutcome outcome = {};
        RL_CHECK_EQ(applyLanRegistrationDecisionWithReceipt(
                        state, atomic_store, blobs, application, terminator,
                        journal, receipts, request, hash, 150002, outcome),
                    LanStatus::PersistenceFailure);
        RL_CHECK_EQ(state.registrations[0].state,
                    PersistentRegistrationState::Approved);
        RL_CHECK(hasOperation(state, request.decision_id));
        RL_CHECK(journal.quarantined());
        RL_CHECK(!journal.loaded());
        receipts.writes_before_failure = -1;
        AtomicLanReceiptJournal restarted;
        RL_CHECK_EQ(restarted.load(receipts), LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(restarted.record().entries[0].stage,
                    LanReceiptStage::Applying);
        RL_CHECK_EQ(restarted.recoverApplying(receipts, state),
                    LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(restarted.record().entries[0].stage,
                    LanReceiptStage::Applied);
    }

    // An identical terminal registration state produced by a different
    // operation is not proof for an APPLYING intent.  Retrying the first
    // intent must not invoke the state heuristic and synthesize its cache.
    {
        ControlledBlobStore blobs;
        AtomicPersistentStore atomic_store;
        PersistentState state = {};
        initializeEmptyState(state, 804);
        fillPendingRegistration(state);
        RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
        BoardBleApplication application;
        ControlledRangingTerminator terminator;
        terminator.state = &state;
        RL_CHECK(application.begin(state, atomic_store, blobs, terminator));
        ControlledReceiptStore receipts;
        AtomicLanReceiptJournal journal;
        RL_CHECK(initializeReceipt(receipts, journal, 804));

        LanRegistrationDecisionRequest first = decisionRequest(
            state, LanRegistrationAction::Approve, 183);
        LanRegistrationDecisionRequest other = first;
        other.decision_id = fixedValue<RequestId>(184);
        uint8_t first_hash[32] = {};
        uint8_t other_hash[32] = {};
        RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(
                        first, first_hash), LanStatus::Ok);
        RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(
                        other, other_hash), LanStatus::Ok);
        LanReceiptIntent first_intent = {};
        first_intent.operation_kind =
            LanReceiptOperationKind::RegistrationDecision;
        first_intent.operation_id = first.decision_id;
        memcpy(first_intent.operation_hash, first_hash,
               sizeof(first_intent.operation_hash));
        RL_CHECK_EQ(journal.witness(receipts, first_intent),
                    LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(journal.markApplying(receipts, first_intent),
                    LanReceiptJournalStatus::Ok);

        LanControlOutcome outcome = {};
        RL_CHECK_EQ(applyLanRegistrationDecision(
                        state, atomic_store, blobs, application, terminator,
                        other, other_hash, 150020, outcome), LanStatus::Ok);
        RL_CHECK(hasOperation(state, other.decision_id));
        RL_CHECK(!hasOperation(state, first.decision_id));
        RL_CHECK_EQ(state.registrations[0].state,
                    PersistentRegistrationState::Approved);
        RL_CHECK_EQ(applyLanRegistrationDecisionWithReceipt(
                        state, atomic_store, blobs, application, terminator,
                        journal, receipts, first, first_hash,
                        150021, outcome), LanStatus::IdempotencyConflict);
        RL_CHECK(!hasOperation(state, first.decision_id));
        RL_CHECK_EQ(journal.record().entries[0].stage,
                    LanReceiptStage::Applying);
    }

    // The threshold state heuristic is subject to the same ambiguity: only
    // an exact operation ID + typed hash result may finish APPLYING.
    {
        ControlledBlobStore blobs;
        AtomicPersistentStore atomic_store;
        PersistentState state = {};
        initializeEmptyState(state, 805);
        fillPendingRegistration(state);
        state.registrations[0].state =
            PersistentRegistrationState::Approved;
        state.registrations[0].credential_generation = 1;
        state.registrations[0].pending_expires_at_ms = 0;
        RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
        BoardBleApplication application;
        ControlledRangingTerminator terminator;
        terminator.state = &state;
        RL_CHECK(application.begin(state, atomic_store, blobs, terminator));
        ControlledReceiptStore receipts;
        AtomicLanReceiptJournal journal;
        RL_CHECK(initializeReceipt(receipts, journal, 805));

        LanThresholdSetRequest first = thresholdRequest(state, 2600, 185);
        LanThresholdSetRequest other = first;
        other.request_id = fixedValue<RequestId>(186);
        uint8_t first_hash[32] = {};
        uint8_t other_hash[32] = {};
        RL_CHECK_EQ(hashThresholdSetPayloadCanonical(
                        first, first_hash), LanStatus::Ok);
        RL_CHECK_EQ(hashThresholdSetPayloadCanonical(
                        other, other_hash), LanStatus::Ok);
        LanReceiptIntent first_intent = {};
        first_intent.operation_kind = LanReceiptOperationKind::ThresholdSet;
        first_intent.operation_id = first.request_id;
        memcpy(first_intent.operation_hash, first_hash,
               sizeof(first_intent.operation_hash));
        RL_CHECK_EQ(journal.witness(receipts, first_intent),
                    LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(journal.markApplying(receipts, first_intent),
                    LanReceiptJournalStatus::Ok);

        LanControlOutcome outcome = {};
        RL_CHECK_EQ(applyLanThresholdSet(
                        state, atomic_store, blobs, application, other,
                        other_hash, 150022, outcome), LanStatus::Ok);
        RL_CHECK(hasOperation(state, other.request_id));
        RL_CHECK(!hasOperation(state, first.request_id));
        RL_CHECK_EQ(state.registrations[0].threshold_mm, 2600U);
        RL_CHECK_EQ(applyLanThresholdSetWithReceipt(
                        state, atomic_store, blobs, application,
                        journal, receipts, first, first_hash,
                        150023, outcome), LanStatus::IdempotencyConflict);
        RL_CHECK(!hasOperation(state, first.request_id));
        RL_CHECK_EQ(journal.record().entries[0].stage,
                    LanReceiptStage::Applying);
    }
    return true;
}
