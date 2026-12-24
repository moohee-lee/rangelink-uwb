#include "test_support.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/lan_receipt_journal.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

class ReceiptMemoryStore final : public LanReceiptJournalBlobStore {
public:
    ReceiptMemoryStore()
        : write_calls(0), write_limit(SIZE_MAX), fail_reads(false),
          mutate_readback(false), fail_after_full_write(false) {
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
        if (fail_reads || slot > 1 || output == nullptr) {
            return LanReceiptStorageStatus::IoFailure;
        }
        if (!present[slot]) return LanReceiptStorageStatus::NotFound;
        if (lengths[slot] > capacity) {
            return LanReceiptStorageStatus::ResourceLimit;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        if (mutate_readback && length != 0) output[length / 2U] ^= 1U;
        return LanReceiptStorageStatus::Ok;
    }

    LanReceiptStorageStatus writeLanReceiptSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1 || input == nullptr ||
            length != kLanReceiptJournalEncodedBytes) {
            return LanReceiptStorageStatus::IoFailure;
        }
        const size_t stored = write_limit < length ? write_limit : length;
        if (stored != 0) {
            memset(images[slot], 0, sizeof(images[slot]));
            memcpy(images[slot], input, stored);
            lengths[slot] = stored;
            present[slot] = true;
        }
        if (stored == length && fail_after_full_write) {
            fail_after_full_write = false;
            return LanReceiptStorageStatus::IoFailure;
        }
        return LanReceiptStorageStatus::Ok;
    }

    uint8_t images[2][kLanReceiptJournalEncodedBytes];
    size_t lengths[2];
    bool present[2];
    size_t write_calls;
    size_t write_limit;
    bool fail_reads;
    bool mutate_readback;
    bool fail_after_full_write;
};

LanReceiptIntent intent(uint8_t seed, LanReceiptOperationKind kind) {
    LanReceiptIntent value = {};
    value.operation_kind = kind;
    value.operation_id = fixedValue<RequestId>(seed);
    for (size_t index = 0; index < sizeof(value.operation_hash); ++index) {
        value.operation_hash[index] =
            static_cast<uint8_t>(seed + 3U + index * 7U);
    }
    return value;
}

LanReceiptAppliedResult result(uint8_t seed) {
    LanReceiptAppliedResult value = {};
    value.valid = true;
    value.record_index = static_cast<uint8_t>(seed % 8U);
    value.resulting_state = PersistentRegistrationState::Approved;
    value.status_generation = 10U + seed;
    value.credential_generation = 2U + seed;
    value.board_revision = 20U + seed;
    value.policy_revision = 3U + seed;
    value.threshold_mm = 1800U + seed;
    return value;
}

LanUpgradeTransitionDescriptor upgradeTransition(
    uint64_t epoch,
    uint8_t seed = 9
) {
    LanUpgradeTransitionDescriptor value = {};
    value.valid = true;
    value.transition_id = fixedValue<RequestId>(seed);
    memset(value.transition_hash,
           static_cast<int>(seed + 1U),
           sizeof(value.transition_hash));
    value.controller_epoch = 100U + seed;
    value.controller_generation = 200U + seed;
    value.board_epoch = epoch;
    value.key_id = 7U + seed;
    value.credential_generation = 3U + seed;
    value.receipt_epoch = epoch;
    value.baseline_minor = 0;
    value.target_minor = 1;
    return value;
}

LanMaintenanceAdmission maintenanceAdmission(
    uint64_t epoch,
    uint64_t request_sequence,
    uint8_t seed,
    LanMaintenanceOperationKind kind =
        LanMaintenanceOperationKind::MigrationOpen
) {
    LanMaintenanceAdmission value = {};
    value.occupied = true;
    value.operation_kind = kind;
    value.stage = LanMaintenanceAdmissionStage::AdmittedPending;
    value.request_sequence = request_sequence;
    value.pre_storage_generation = 101U + seed;
    value.pre_application_receive_sequence = 201U + seed;
    value.pre_application_transmit_sequence = 301U + seed;
    value.message_id = fixedValue<RequestId>(seed);
    value.attempt_operation_id = value.message_id;
    value.campaign_operation_id = fixedValue<RequestId>(
        static_cast<uint8_t>(seed + 31U));
    value.board_id = fixedValue<FixedBytes<16>>(
        static_cast<uint8_t>(seed + 1U));
    value.pairing_credential_id = fixedValue<FixedBytes<16>>(
        static_cast<uint8_t>(seed + 2U));
    value.session_nonce = fixedValue<FixedBytes<16>>(
        static_cast<uint8_t>(seed + 3U));
    value.key_id = 7U + seed;
    value.credential_generation = 3U + seed;
    value.credential_epoch = epoch;
    memset(value.canonical_request_hash,
           static_cast<int>(seed + 4U),
           sizeof(value.canonical_request_hash));
    memset(value.artifact_hash,
           static_cast<int>(seed + 5U), sizeof(value.artifact_hash));
    memset(value.pre_persistent_state_hash,
           static_cast<int>(seed + 6U),
           sizeof(value.pre_persistent_state_hash));
    return value;
}

LanMaintenanceAbortEvidence abortEvidence(
    const LanMaintenanceAdmission &admission
) {
    LanMaintenanceAbortEvidence value = {};
    value.storage_generation = admission.pre_storage_generation;
    value.application_receive_sequence =
        admission.pre_application_receive_sequence;
    value.application_transmit_sequence =
        admission.pre_application_transmit_sequence;
    value.downstream_anchor_present =
        admission.downstream_anchor_present;
    memcpy(value.persistent_state_hash,
           admission.pre_persistent_state_hash,
           sizeof(value.persistent_state_hash));
    memcpy(value.downstream_anchor_hash,
           admission.downstream_anchor_hash,
           sizeof(value.downstream_anchor_hash));
    return value;
}

bool loadInitialized(
    ReceiptMemoryStore &store,
    AtomicLanReceiptJournal &journal,
    uint64_t epoch = 77
) {
    if (journal.load(store) != LanReceiptJournalStatus::Empty) return false;
    return journal.initialize(store, epoch) == LanReceiptJournalStatus::Ok;
}

bool activateReceipt(
    ReceiptMemoryStore &store,
    AtomicLanReceiptJournal &journal
) {
    const LanUpgradeTransitionDescriptor transition = upgradeTransition(
        journal.record().receipt_epoch);
    return journal.markBaselineCompatibilityEstablished(store) ==
            LanReceiptJournalStatus::Ok &&
        journal.prepareTarget(store, transition) ==
            LanReceiptJournalStatus::Ok &&
        journal.activateTarget(store, transition) ==
            LanReceiptJournalStatus::Ok;
}

size_t occupied(const LanReceiptJournalRecord &record) {
    size_t count = 0;
    for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
        if (record.entries[index].occupied) ++count;
    }
    return count;
}

template <typename Mutation, typename Verification>
bool verifyEveryInactiveWriteCut(
    const ReceiptMemoryStore &authority,
    Mutation mutation,
    Verification verification
) {
    for (size_t cut = 0; cut <= kLanReceiptJournalEncodedBytes; ++cut) {
        ReceiptMemoryStore trial = authority;
        trial.write_limit = cut;
        AtomicLanReceiptJournal writer;
        RL_CHECK_EQ(writer.load(trial), LanReceiptJournalStatus::Ok);
        const LanReceiptJournalStatus status = mutation(writer, trial);
        const bool fully_written = cut == kLanReceiptJournalEncodedBytes;
        if (fully_written) {
            RL_CHECK_EQ(status, LanReceiptJournalStatus::Ok);
        } else {
            RL_CHECK(status != LanReceiptJournalStatus::Ok);
            RL_CHECK(writer.quarantined());
            RL_CHECK(mutation(writer, trial) !=
                     LanReceiptJournalStatus::Ok);
        }
        trial.write_limit = SIZE_MAX;
        AtomicLanReceiptJournal restarted;
        RL_CHECK_EQ(restarted.load(trial), LanReceiptJournalStatus::Ok);
        RL_CHECK(verification(restarted.record(), fully_written));
    }
    return true;
}

void installPersistentResult(
    PersistentState &state,
    const LanReceiptIntent &source,
    const LanReceiptAppliedResult &applied
) {
    PersistentLanOperationResult &entry = state.lan_operation_results[0];
    memset(&entry, 0, sizeof(entry));
    entry.occupied = true;
    entry.kind = source.operation_kind ==
            LanReceiptOperationKind::RegistrationDecision
        ? PersistentLanOperationKind::RegistrationDecision
        : PersistentLanOperationKind::ThresholdSet;
    entry.operation_id = source.operation_id;
    memcpy(entry.operation_hash, source.operation_hash,
           sizeof(entry.operation_hash));
    entry.record_index = applied.record_index;
    entry.resulting_state = applied.resulting_state;
    entry.resulting_deleted = applied.resulting_deleted;
    entry.status_generation = applied.status_generation;
    entry.credential_generation = applied.credential_generation;
    entry.board_revision = applied.board_revision;
    entry.policy_revision = applied.policy_revision;
    entry.threshold_mm = applied.threshold_mm;
}

bool resealJournalImage(
    uint8_t image[kLanReceiptJournalEncodedBytes]
) {
    constexpr size_t kDigestOffset =
        kLanReceiptJournalEncodedBytes - 36U;
    constexpr size_t kCrcOffset =
        kLanReceiptJournalEncodedBytes - sizeof(uint32_t);
    const ByteSpan prefix = {image, kDigestOffset};
    uint8_t digest[32] = {};
    const bool hashed = CryptoProvider::sha256(
        &prefix, 1, digest) == CryptoStatus::Ok;
    if (hashed) {
        memcpy(image + kDigestOffset, digest, sizeof(digest));
        writeLe32(image + kCrcOffset, crc32(image, kCrcOffset));
    }
    CryptoProvider::secureZero(digest, sizeof(digest));
    return hashed;
}

} // namespace

bool testLanReceiptJournalCodecAndAtomicity() {
    {
        ReceiptMemoryStore policy_store;
        AtomicLanReceiptJournal policy_journal;
        RL_CHECK(loadInitialized(policy_store, policy_journal, 77));
        LanMinorHelloInput hello = {};
        hello.envelope_minor = 0;
        hello.range_advertisement = true;
        hello.baseline_minor = 0;
        hello.maximum_minor = 1;
        LanMinorHelloPlan plan = {};
        RL_CHECK_EQ(planLanMinorHello(
                        policy_journal.record(), hello, plan),
                    LanReceiptJournalStatus::InvalidArgument);

        hello.range_advertisement = false;
        hello.maximum_minor = 0;
        RL_CHECK_EQ(planLanMinorHello(
                        policy_journal.record(), hello, plan),
                    LanReceiptJournalStatus::Ok);
        RL_CHECK(plan.mark_baseline_compatibility_after_snapshot);
        const LanUpgradeTransitionDescriptor policy_transition =
            upgradeTransition(77);
        RL_CHECK_EQ(policy_journal.prepareTarget(
                        policy_store, policy_transition),
                    LanReceiptJournalStatus::StageViolation);
        RL_CHECK_EQ(policy_journal.activateTarget(
                        policy_store, policy_transition),
                    LanReceiptJournalStatus::StageViolation);
        RL_CHECK_EQ(policy_journal.markBaselineCompatibilityEstablished(
                        policy_store), LanReceiptJournalStatus::Ok);

        // A range advertisement is valid only on the sequence-zero control
        // plane, never in this application-hello planner.
        hello.range_advertisement = true;
        hello.maximum_minor = 1;
        RL_CHECK_EQ(planLanMinorHello(
                        policy_journal.record(), hello, plan),
                    LanReceiptJournalStatus::InvalidArgument);
        RL_CHECK_EQ(policy_journal.prepareTarget(
                        policy_store, policy_transition),
                    LanReceiptJournalStatus::Ok);
        const LanMaintenanceAdmission prepared_maintenance =
            maintenanceAdmission(77, 1, 51);
        RL_CHECK_EQ(policy_journal.admitMaintenanceRequest(
                        policy_store, prepared_maintenance),
                    LanReceiptJournalStatus::StageViolation);

        // PREPARED_TARGET rejects all application hellos. Only the exact
        // sequence-zero transition descriptor may query or advance it.
        hello.range_advertisement = false;
        hello.maximum_minor = 0;
        RL_CHECK_EQ(planLanMinorHello(
                        policy_journal.record(), hello, plan),
                    LanReceiptJournalStatus::DowngradeForbidden);
        hello.envelope_minor = 1;
        hello.range_advertisement = true;
        hello.maximum_minor = 1;
        hello.has_receipt_reconciliation = true;
        hello.receipt_epoch = 78;
        RL_CHECK_EQ(planLanMinorHello(
                        policy_journal.record(), hello, plan),
                    LanReceiptJournalStatus::DowngradeForbidden);
        hello.receipt_epoch = 77;
        hello.acknowledged_receipt_generation =
            policy_journal.record().receipt_generation + 1U;
        RL_CHECK_EQ(planLanMinorHello(
                        policy_journal.record(), hello, plan),
                    LanReceiptJournalStatus::DowngradeForbidden);
        hello.acknowledged_receipt_generation = 0;
        RL_CHECK_EQ(planLanMinorHello(
                        policy_journal.record(), hello, plan),
                    LanReceiptJournalStatus::DowngradeForbidden);
        RL_CHECK_EQ(policy_journal.activateTarget(
                        policy_store, policy_transition),
                    LanReceiptJournalStatus::Ok);

        // The maintenance cursor is independent, but the target image does not
        // import this Role-1 receipt WAL. Cross-image handoff is therefore
        // forbidden until every application receipt is acknowledged and
        // drained; rejection must preserve the receipt authority byte-for-byte.
        const LanReceiptIntent retained = intent(
            91, LanReceiptOperationKind::RegistrationDecision);
        RL_CHECK_EQ(policy_journal.witness(policy_store, retained),
                    LanReceiptJournalStatus::Ok);
        const uint64_t retained_generation =
            policy_journal.record().receipt_generation;
        const LanReceiptJournalRecord before_maintenance_reject =
            policy_journal.record();
        LanReceiptJournalEntry retained_entries[
            kLanReceiptJournalCapacity] = {};
        memcpy(retained_entries, policy_journal.record().entries,
               sizeof(retained_entries));
        const LanMaintenanceAdmission active_maintenance =
            maintenanceAdmission(77, 1, 52);
        RL_CHECK_EQ(policy_journal.admitMaintenanceRequest(
                        policy_store, active_maintenance),
                    LanReceiptJournalStatus::DowngradeForbidden);
        RL_CHECK_EQ(policy_journal.record().receipt_generation,
                    retained_generation);
        RL_CHECK(memcmp(retained_entries,
                        policy_journal.record().entries,
                        sizeof(retained_entries)) == 0);
        RL_CHECK(memcmp(&before_maintenance_reject,
                        &policy_journal.record(),
                        sizeof(before_maintenance_reject)) == 0);
        RL_CHECK(!policy_journal.record().maintenance_admission.occupied);

        hello.envelope_minor = 0;
        hello.range_advertisement = false;
        hello.maximum_minor = 0;
        hello.has_receipt_reconciliation = false;
        hello.receipt_epoch = 0;
        RL_CHECK_EQ(planLanMinorHello(
                        policy_journal.record(), hello, plan),
                    LanReceiptJournalStatus::DowngradeForbidden);
        hello.envelope_minor = 1;
        hello.range_advertisement = true;
        hello.maximum_minor = 1;
        hello.has_receipt_reconciliation = true;
        hello.receipt_epoch = 77;
        RL_CHECK_EQ(planLanMinorHello(
                        policy_journal.record(), hello, plan),
                    LanReceiptJournalStatus::Ok);
    }

    ReceiptMemoryStore store;
    AtomicLanReceiptJournal journal;
    RL_CHECK(loadInitialized(store, journal));
    RL_CHECK(journal.loaded());
    RL_CHECK(!journal.quarantined());
    RL_CHECK_EQ(journal.record().generation, 1U);
    RL_CHECK_EQ(journal.record().receipt_epoch, 77U);
    RL_CHECK_EQ(journal.record().minor_state,
                LanMinorTransitionState::ActiveBaseline);
    RL_CHECK_EQ(journal.record().next_maintenance_receive_sequence, 1U);
    RL_CHECK(!journal.record().maintenance_admission.occupied);

    uint8_t encoded[kLanReceiptJournalEncodedBytes] = {};
    RL_CHECK_EQ(encodeLanReceiptJournal(journal.record(), encoded),
                LanReceiptJournalStatus::Ok);
    LanReceiptJournalRecord decoded = {};
    RL_CHECK_EQ(decodeLanReceiptJournal(encoded, sizeof(encoded), decoded),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(decoded.generation, journal.record().generation);

    // transition-valid=false has exactly one byte image.  Every byte in the
    // reserved descriptor region must be zero even if both SHA-256 and CRC
    // are recomputed over a noncanonical image.
    for (size_t offset = 40; offset <= 129; ++offset) {
        uint8_t noncanonical[kLanReceiptJournalEncodedBytes] = {};
        RL_CHECK_EQ(encodeLanReceiptJournal(
                        journal.record(), noncanonical),
                    LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(noncanonical[36], 0U);
        noncanonical[offset] = static_cast<uint8_t>(offset + 1U);
        RL_CHECK(resealJournalImage(noncanonical));
        RL_CHECK_EQ(decodeLanReceiptJournal(
                        noncanonical, sizeof(noncanonical), decoded),
                    LanReceiptJournalStatus::InvalidField);
    }

    // Direct maintenance admission advances only its independent cursors and
    // retains the exact full-frame identity. Receipt reconciliation state is
    // byte-for-byte unchanged by this A/B transaction.
    const uint64_t receipt_generation_before =
        journal.record().receipt_generation;
    const LanMinorTransitionState minor_before =
        journal.record().minor_state;
    const LanMaintenanceAdmission open = maintenanceAdmission(
        77, 1, 61);
    RL_CHECK_EQ(journal.admitMaintenanceRequest(
                    store, open),
                LanReceiptJournalStatus::Ok);
    RL_CHECK(journal.record().maintenance_admission.occupied);
    RL_CHECK_EQ(journal.record().next_maintenance_receive_sequence, 2U);
    RL_CHECK_EQ(journal.record().receipt_generation,
                receipt_generation_before);
    RL_CHECK_EQ(journal.record().minor_state, minor_before);
    RL_CHECK_EQ(occupied(journal.record()), 0U);
    const uint64_t exact_generation = journal.record().generation;
    RL_CHECK_EQ(journal.admitMaintenanceRequest(
                    store, open),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.record().generation, exact_generation);
    LanMaintenanceAdmission changed = open;
    changed.canonical_request_hash[0] ^= 1U;
    RL_CHECK_EQ(journal.admitMaintenanceRequest(
                    store, changed),
                LanReceiptJournalStatus::IdempotencyConflict);

    const LanMaintenanceAdmission gap_admission = maintenanceAdmission(
        77, 4, 71,
        LanMaintenanceOperationKind::MigrationCutover);
    // A still-pending exact request is immutable even when the external
    // coordinator has abandoned later sequence reservations.
    RL_CHECK_EQ(journal.admitMaintenanceRequest(
                    store, gap_admission),
                LanReceiptJournalStatus::IdempotencyConflict);
    uint8_t open_handoff_hash[32] = {};
    memset(open_handoff_hash, 0xA5, sizeof(open_handoff_hash));
    RL_CHECK_EQ(journal.completeMaintenanceAdmission(
                    store, open,
                    LanMaintenanceAdmissionStage::OpenHandoffCommitted,
                    open_handoff_hash),
                LanReceiptJournalStatus::Ok);
    const LanMaintenanceAdmission cutover = maintenanceAdmission(
        77, 4, 72,
        LanMaintenanceOperationKind::MigrationCutover);
    RL_CHECK_EQ(journal.admitMaintenanceRequest(
                    store, cutover),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.record().next_maintenance_receive_sequence, 5U);
    RL_CHECK_EQ(journal.record().receipt_generation,
                receipt_generation_before);
    RL_CHECK_EQ(occupied(journal.record()), 0U);
    uint8_t cutover_terminal_hash[32] = {};
    memset(cutover_terminal_hash, 0xB6,
           sizeof(cutover_terminal_hash));
    RL_CHECK_EQ(journal.completeMaintenanceAdmission(
                    store, cutover,
                    LanMaintenanceAdmissionStage::CutoverTerminal,
                    cutover_terminal_hash),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.record().maintenance_admission.stage,
                LanMaintenanceAdmissionStage::CutoverTerminal);

    const LanReceiptJournalRecord before_oversized_gap = journal.record();
    const size_t writes_before_oversized_gap = store.write_calls;
    const uint64_t cursor =
        journal.record().next_maintenance_receive_sequence;
    const LanMaintenanceAdmission oversized_gap = maintenanceAdmission(
        77,
        cursor + rangelink::protocol::
            kLanMaintenanceMaximumAuthenticatedForwardGap + 1U,
        73, LanMaintenanceOperationKind::MigrationOpen);
    RL_CHECK_EQ(journal.admitMaintenanceRequest(
                    store, oversized_gap),
                LanReceiptJournalStatus::InvalidArgument);
    RL_CHECK_EQ(store.write_calls, writes_before_oversized_gap);
    RL_CHECK(memcmp(&before_oversized_gap, &journal.record(),
                    sizeof(before_oversized_gap)) == 0);

    const LanMaintenanceAdmission maximum_gap = maintenanceAdmission(
        77,
        cursor + rangelink::protocol::
            kLanMaintenanceMaximumAuthenticatedForwardGap,
        74, LanMaintenanceOperationKind::MigrationOpen);
    RL_CHECK_EQ(journal.admitMaintenanceRequest(
                    store, maximum_gap),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.record().next_maintenance_receive_sequence,
                maximum_gap.request_sequence + 1U);
    const LanMaintenanceAbortEvidence maximum_gap_abort =
        abortEvidence(maximum_gap);
    RL_CHECK_EQ(journal.abortPendingMaintenanceAdmission(
                    store, maximum_gap, maximum_gap_abort),
                LanReceiptJournalStatus::Ok);

    ReceiptMemoryStore saturated_store;
    AtomicLanReceiptJournal saturated;
    RL_CHECK_EQ(saturated.load(saturated_store),
                LanReceiptJournalStatus::Empty);
    RL_CHECK_EQ(saturated.initialize(
                    saturated_store, 77U, UINT64_MAX - 2U),
                LanReceiptJournalStatus::Ok);
    const LanReceiptJournalRecord before_saturated = saturated.record();
    const LanMaintenanceAdmission saturating = maintenanceAdmission(
        77U, UINT64_MAX - 2U, 75,
        LanMaintenanceOperationKind::MigrationOpen);
    RL_CHECK_EQ(saturated.admitMaintenanceRequest(
                    saturated_store, saturating),
                LanReceiptJournalStatus::InvalidArgument);
    RL_CHECK(memcmp(&before_saturated, &saturated.record(),
                    sizeof(before_saturated)) == 0);

    encoded[500] ^= 1U;
    RL_CHECK_EQ(decodeLanReceiptJournal(encoded, sizeof(encoded), decoded),
                LanReceiptJournalStatus::ChecksumMismatch);

    // A forged CRC cannot conceal a payload change because the authenticated
    // digest covers the complete journal prefix.
    RL_CHECK_EQ(encodeLanReceiptJournal(journal.record(), encoded),
                LanReceiptJournalStatus::Ok);
    encoded[500] ^= 1U;
    writeLe32(encoded + kLanReceiptJournalEncodedBytes - sizeof(uint32_t),
              crc32(encoded,
                    kLanReceiptJournalEncodedBytes - sizeof(uint32_t)));
    RL_CHECK_EQ(decodeLanReceiptJournal(encoded, sizeof(encoded), decoded),
                LanReceiptJournalStatus::HashMismatch);

    RL_CHECK_EQ(journal.markBaselineCompatibilityEstablished(store),
                LanReceiptJournalStatus::Ok);
    const LanUpgradeTransitionDescriptor restart_transition =
        upgradeTransition(77);
    RL_CHECK_EQ(journal.prepareTarget(store, restart_transition),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.record().minor_state,
                LanMinorTransitionState::PreparedTarget);
    RL_CHECK(fixedBytesEqual(
        journal.record().upgrade_transition.transition_id,
        restart_transition.transition_id));
    AtomicLanReceiptJournal restarted;
    RL_CHECK_EQ(restarted.load(store), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(restarted.record().minor_state,
                LanMinorTransitionState::PreparedTarget);
    const uint64_t prepared_generation = restarted.record().generation;
    RL_CHECK_EQ(restarted.prepareTarget(store, restart_transition),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(restarted.record().generation, prepared_generation);
    LanUpgradeTransitionDescriptor changed_transition = restart_transition;
    changed_transition.transition_hash[0] ^= 1U;
    RL_CHECK_EQ(restarted.prepareTarget(store, changed_transition),
                LanReceiptJournalStatus::IdempotencyConflict);
    const LanUpgradeTransitionDescriptor different_transition =
        upgradeTransition(77, 17);
    RL_CHECK_EQ(restarted.prepareTarget(store, different_transition),
                LanReceiptJournalStatus::IdempotencyConflict);
    RL_CHECK_EQ(restarted.record().generation, prepared_generation);
    RL_CHECK_EQ(restarted.activateTarget(store, restart_transition),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(restarted.record().minor_state,
                LanMinorTransitionState::ActiveTarget);
    RL_CHECK(restarted.record().upgrade_transition.valid);
    RL_CHECK(fixedBytesEqual(
        restarted.record().upgrade_transition.transition_id,
        restart_transition.transition_id));
    const uint64_t terminal_generation = restarted.record().generation;
    RL_CHECK_EQ(restarted.activateTarget(store, restart_transition),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(restarted.record().generation, terminal_generation);
    RL_CHECK_EQ(restarted.prepareTarget(store, restart_transition),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(restarted.record().generation, terminal_generation);
    RL_CHECK_EQ(restarted.activateTarget(store, changed_transition),
                LanReceiptJournalStatus::IdempotencyConflict);
    changed_transition.target_minor = 0;
    RL_CHECK_EQ(restarted.prepareTarget(store, changed_transition),
                LanReceiptJournalStatus::InvalidArgument);

    // Equal-generation but different authenticated images are not resolved by
    // slot preference.
    LanReceiptJournalRecord divergent = restarted.record();
    divergent.receipt_generation += 1U;
    RL_CHECK_EQ(encodeLanReceiptJournal(divergent, store.images[0]),
                LanReceiptJournalStatus::Ok);
    store.lengths[0] = sizeof(store.images[0]);
    store.present[0] = true;
    RL_CHECK_EQ(encodeLanReceiptJournal(restarted.record(), store.images[1]),
                LanReceiptJournalStatus::Ok);
    store.lengths[1] = sizeof(store.images[1]);
    store.present[1] = true;
    AtomicLanReceiptJournal diverged;
    RL_CHECK_EQ(diverged.load(store),
                LanReceiptJournalStatus::DivergentSlots);
    RL_CHECK(diverged.quarantined());

    // A full-size corrupt sole authority is not a torn genesis and must not
    // be silently reinitialized.
    ReceiptMemoryStore corrupt;
    memcpy(corrupt.images[0], store.images[0], sizeof(corrupt.images[0]));
    corrupt.images[0][500] ^= 1U;
    corrupt.lengths[0] = sizeof(corrupt.images[0]);
    corrupt.present[0] = true;
    AtomicLanReceiptJournal corrupt_journal;
    RL_CHECK_EQ(corrupt_journal.load(corrupt),
                LanReceiptJournalStatus::Quarantined);
    RL_CHECK(corrupt_journal.quarantined());

    // Two individually authenticated roots separated by more than one
    // generation are ambiguous and cannot be resolved by newest-wins.
    ReceiptMemoryStore gap;
    LanReceiptJournalRecord lower = restarted.record();
    LanReceiptJournalRecord higher = lower;
    higher.generation += 2U;
    RL_CHECK_EQ(encodeLanReceiptJournal(lower, gap.images[0]),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(encodeLanReceiptJournal(higher, gap.images[1]),
                LanReceiptJournalStatus::Ok);
    gap.lengths[0] = sizeof(gap.images[0]);
    gap.lengths[1] = sizeof(gap.images[1]);
    gap.present[0] = true;
    gap.present[1] = true;
    AtomicLanReceiptJournal gap_journal;
    RL_CHECK_EQ(gap_journal.load(gap),
                LanReceiptJournalStatus::GenerationGap);
    RL_CHECK(gap_journal.quarantined());
    return true;
}

bool testLanReceiptJournalPowerCutAndRecovery() {
    for (size_t cut = 0; cut <= kLanReceiptJournalEncodedBytes; ++cut) {
        ReceiptMemoryStore genesis;
        genesis.write_limit = cut;
        AtomicLanReceiptJournal creator;
        RL_CHECK_EQ(creator.load(genesis), LanReceiptJournalStatus::Empty);
        const LanReceiptJournalStatus created = creator.initialize(
            genesis, 90);
        if (cut == kLanReceiptJournalEncodedBytes) {
            RL_CHECK_EQ(created, LanReceiptJournalStatus::Ok);
        } else {
            RL_CHECK(created != LanReceiptJournalStatus::Ok);
        }
        genesis.write_limit = SIZE_MAX;
        AtomicLanReceiptJournal genesis_restart;
        const LanReceiptJournalStatus loaded = genesis_restart.load(genesis);
        if (cut == kLanReceiptJournalEncodedBytes) {
            RL_CHECK_EQ(loaded, LanReceiptJournalStatus::Ok);
        } else {
            RL_CHECK_EQ(loaded, LanReceiptJournalStatus::Empty);
            RL_CHECK_EQ(genesis_restart.initialize(genesis, 90),
                        LanReceiptJournalStatus::Ok);
        }
    }

    // An I/O error after the medium accepted a complete successor is an
    // uncertain commit, not evidence that the old in-memory root remains
    // authoritative. The same journal object must be poisoned until reboot;
    // a fresh loader deterministically selects the durable successor.
    {
        ReceiptMemoryStore uncertain_genesis;
        uncertain_genesis.fail_after_full_write = true;
        AtomicLanReceiptJournal creator;
        RL_CHECK_EQ(creator.load(uncertain_genesis),
                    LanReceiptJournalStatus::Empty);
        RL_CHECK_EQ(creator.initialize(uncertain_genesis, 90),
                    LanReceiptJournalStatus::IoFailure);
        RL_CHECK(creator.quarantined());
        RL_CHECK_EQ(creator.initialize(uncertain_genesis, 90),
                    LanReceiptJournalStatus::Quarantined);
        AtomicLanReceiptJournal genesis_restart;
        RL_CHECK_EQ(genesis_restart.load(uncertain_genesis),
                    LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(genesis_restart.record().generation, 1U);
    }

    ReceiptMemoryStore uncertain_commit;
    AtomicLanReceiptJournal uncertain_authority;
    RL_CHECK(loadInitialized(uncertain_commit, uncertain_authority, 92));
    uncertain_commit.fail_after_full_write = true;
    RL_CHECK_EQ(uncertain_authority.markBaselineCompatibilityEstablished(
                    uncertain_commit),
                LanReceiptJournalStatus::IoFailure);
    RL_CHECK(uncertain_authority.quarantined());
    RL_CHECK(uncertain_authority.markBaselineCompatibilityEstablished(
                 uncertain_commit) != LanReceiptJournalStatus::Ok);
    AtomicLanReceiptJournal uncertain_restart;
    RL_CHECK_EQ(uncertain_restart.load(uncertain_commit),
                LanReceiptJournalStatus::Ok);
    RL_CHECK(uncertain_restart.baselineCompatibilityEstablished());

    ReceiptMemoryStore unreadable_commit;
    AtomicLanReceiptJournal unreadable_authority;
    RL_CHECK(loadInitialized(unreadable_commit, unreadable_authority, 94));
    unreadable_commit.fail_reads = true;
    RL_CHECK_EQ(unreadable_authority.markBaselineCompatibilityEstablished(
                    unreadable_commit),
                LanReceiptJournalStatus::IoFailure);
    RL_CHECK(unreadable_authority.quarantined());
    unreadable_commit.fail_reads = false;
    RL_CHECK(unreadable_authority.markBaselineCompatibilityEstablished(
                 unreadable_commit) != LanReceiptJournalStatus::Ok);
    AtomicLanReceiptJournal unreadable_restart;
    RL_CHECK_EQ(unreadable_restart.load(unreadable_commit),
                LanReceiptJournalStatus::Ok);
    RL_CHECK(unreadable_restart.baselineCompatibilityEstablished());

    ReceiptMemoryStore corrupt_readback;
    AtomicLanReceiptJournal corrupt_authority;
    RL_CHECK(loadInitialized(corrupt_readback, corrupt_authority, 95));
    corrupt_readback.mutate_readback = true;
    RL_CHECK_EQ(corrupt_authority.markBaselineCompatibilityEstablished(
                    corrupt_readback),
                LanReceiptJournalStatus::ReadbackFailure);
    RL_CHECK(corrupt_authority.quarantined());
    corrupt_readback.mutate_readback = false;
    RL_CHECK(corrupt_authority.markBaselineCompatibilityEstablished(
                 corrupt_readback) != LanReceiptJournalStatus::Ok);
    AtomicLanReceiptJournal corrupt_restart;
    RL_CHECK_EQ(corrupt_restart.load(corrupt_readback),
                LanReceiptJournalStatus::Ok);
    RL_CHECK(corrupt_restart.baselineCompatibilityEstablished());

    // Downstream owns sticky progress once its journal commit is durable. A
    // sticky boot deliberately leaves the old Role-1 receipt untouched; if
    // Role-1 later rolls back, its normal-LAN initialization can bind the exact
    // downstream evidence and terminalize the preserved admission before
    // accepting another request.
    ReceiptMemoryStore sticky_receipts;
    AtomicLanReceiptJournal sticky_role1;
    RL_CHECK(loadInitialized(sticky_receipts, sticky_role1, 96));
    const LanMaintenanceAdmission sticky_open = maintenanceAdmission(
        96, 1, 111, LanMaintenanceOperationKind::MigrationOpen);
    RL_CHECK_EQ(sticky_role1.admitMaintenanceRequest(
                    sticky_receipts, sticky_open),
                LanReceiptJournalStatus::Ok);
    AtomicLanReceiptJournal sticky_boot_view;
    RL_CHECK_EQ(sticky_boot_view.load(sticky_receipts),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(sticky_boot_view.record().maintenance_admission.stage,
                LanMaintenanceAdmissionStage::AdmittedPending);
    const LanMaintenanceAdmission forbidden_replacement =
        maintenanceAdmission(
            96, 2, 112, LanMaintenanceOperationKind::MigrationOpen);
    RL_CHECK_EQ(sticky_boot_view.admitMaintenanceRequest(
                    sticky_receipts, forbidden_replacement),
                LanReceiptJournalStatus::IdempotencyConflict);
    uint8_t sticky_downstream_hash[32] = {};
    memset(sticky_downstream_hash, 0xD4,
           sizeof(sticky_downstream_hash));
    AtomicLanReceiptJournal rollback_role1;
    RL_CHECK_EQ(rollback_role1.load(sticky_receipts),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(rollback_role1.completeMaintenanceAdmission(
                    sticky_receipts, sticky_open,
                    LanMaintenanceAdmissionStage::OpenHandoffCommitted,
                    sticky_downstream_hash),
                LanReceiptJournalStatus::Ok);
    AtomicLanReceiptJournal terminalized_role1;
    RL_CHECK_EQ(terminalized_role1.load(sticky_receipts),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(terminalized_role1.record().maintenance_admission.stage,
                LanMaintenanceAdmissionStage::OpenHandoffCommitted);

    // Exercise every durable state-machine boundary at every possible byte
    // cut. Restart must select exactly the prior authority or the completely
    // written successor; no partial state is observable.
    ReceiptMemoryStore stages;
    AtomicLanReceiptJournal stage_journal;
    RL_CHECK(loadInitialized(stages, stage_journal, 93));
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [](AtomicLanReceiptJournal &candidate, ReceiptMemoryStore &store) {
            return candidate.markBaselineCompatibilityEstablished(store);
        },
        [](const LanReceiptJournalRecord &record, bool complete) {
            return record.baseline_compatibility_established == complete &&
                record.minor_state ==
                    LanMinorTransitionState::ActiveBaseline;
        }));
    RL_CHECK_EQ(stage_journal.markBaselineCompatibilityEstablished(stages),
                LanReceiptJournalStatus::Ok);
    const LanUpgradeTransitionDescriptor stage_transition =
        upgradeTransition(93);
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [&stage_transition](AtomicLanReceiptJournal &candidate,
                            ReceiptMemoryStore &store) {
            return candidate.prepareTarget(store, stage_transition);
        },
        [](const LanReceiptJournalRecord &record, bool complete) {
            return record.minor_state == (complete
                    ? LanMinorTransitionState::PreparedTarget
                    : LanMinorTransitionState::ActiveBaseline) &&
                record.upgrade_transition.valid == complete &&
                (!complete ||
                 record.upgrade_transition.target_minor == 1U);
        }));
    RL_CHECK_EQ(stage_journal.prepareTarget(
                    stages, stage_transition),
                LanReceiptJournalStatus::Ok);
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [&stage_transition](AtomicLanReceiptJournal &candidate,
                            ReceiptMemoryStore &store) {
            return candidate.activateTarget(store, stage_transition);
        },
        [](const LanReceiptJournalRecord &record, bool complete) {
            return record.minor_state == (complete
                ? LanMinorTransitionState::ActiveTarget
                : LanMinorTransitionState::PreparedTarget) &&
                record.upgrade_transition.valid;
        }));
    RL_CHECK_EQ(stage_journal.activateTarget(stages, stage_transition),
                LanReceiptJournalStatus::Ok);

    const LanMaintenanceAdmission stage_maintenance = maintenanceAdmission(
        93, 1, 81);
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [&stage_maintenance](AtomicLanReceiptJournal &candidate,
                             ReceiptMemoryStore &store) {
            return candidate.admitMaintenanceRequest(
                store, stage_maintenance);
        },
        [](const LanReceiptJournalRecord &record, bool complete) {
            return record.maintenance_admission.occupied == complete &&
                record.next_maintenance_receive_sequence ==
                    (complete ? 2U : 1U) &&
                record.receipt_generation == 1U &&
                occupied(record) == 0U;
        }));
    RL_CHECK_EQ(stage_journal.admitMaintenanceRequest(
                    stages, stage_maintenance),
                LanReceiptJournalStatus::Ok);
    uint8_t stage_handoff_hash[32] = {};
    memset(stage_handoff_hash, 0xC7, sizeof(stage_handoff_hash));
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [&stage_maintenance, &stage_handoff_hash](
            AtomicLanReceiptJournal &candidate,
            ReceiptMemoryStore &store
        ) {
            return candidate.completeMaintenanceAdmission(
                store, stage_maintenance,
                LanMaintenanceAdmissionStage::OpenHandoffCommitted,
                stage_handoff_hash);
        },
        [](const LanReceiptJournalRecord &record, bool complete) {
            return record.maintenance_admission.stage == (complete
                ? LanMaintenanceAdmissionStage::OpenHandoffCommitted
                : LanMaintenanceAdmissionStage::AdmittedPending);
        }));
    RL_CHECK_EQ(stage_journal.completeMaintenanceAdmission(
                    stages, stage_maintenance,
                    LanMaintenanceAdmissionStage::OpenHandoffCommitted,
                    stage_handoff_hash),
                LanReceiptJournalStatus::Ok);

    const LanMaintenanceAdmission abortable = maintenanceAdmission(
        93, 3, 91, LanMaintenanceOperationKind::MigrationCutover);
    const LanMaintenanceAbortEvidence abort_evidence =
        abortEvidence(abortable);
    RL_CHECK_EQ(stage_journal.admitMaintenanceRequest(
                    stages, abortable),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(stage_journal.record().next_maintenance_receive_sequence,
                4U);
    LanMaintenanceAbortEvidence mismatched_abort = abort_evidence;
    mismatched_abort.persistent_state_hash[0] ^= 1U;
    RL_CHECK_EQ(stage_journal.abortPendingMaintenanceAdmission(
                    stages, abortable, mismatched_abort),
                LanReceiptJournalStatus::IdempotencyConflict);
    RL_CHECK_EQ(stage_journal.record().maintenance_admission.stage,
                LanMaintenanceAdmissionStage::AdmittedPending);
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [&abortable, &abort_evidence](
            AtomicLanReceiptJournal &candidate,
            ReceiptMemoryStore &store
        ) {
            return candidate.abortPendingMaintenanceAdmission(
                store, abortable, abort_evidence);
        },
        [](const LanReceiptJournalRecord &record, bool complete) {
            return record.maintenance_admission.stage == (complete
                ? LanMaintenanceAdmissionStage::AbortedNotApplied
                : LanMaintenanceAdmissionStage::AdmittedPending);
        }));
    RL_CHECK_EQ(stage_journal.abortPendingMaintenanceAdmission(
                    stages, abortable, abort_evidence),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(stage_journal.abortPendingMaintenanceAdmission(
                    stages, abortable, abort_evidence),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(stage_journal.abortPendingMaintenanceAdmission(
                    stages, abortable, mismatched_abort),
                LanReceiptJournalStatus::IdempotencyConflict);
    RL_CHECK_EQ(stage_journal.admitMaintenanceRequest(
                    stages, abortable),
                LanReceiptJournalStatus::StageViolation);
    const LanMaintenanceAdmission fresh_after_abort =
        maintenanceAdmission(
            93, 6, 101,
            LanMaintenanceOperationKind::MigrationCutover);
    RL_CHECK_EQ(stage_journal.admitMaintenanceRequest(
                    stages, fresh_after_abort),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(stage_journal.record().next_maintenance_receive_sequence,
                7U);
    const LanMaintenanceAbortEvidence fresh_abort_evidence =
        abortEvidence(fresh_after_abort);
    RL_CHECK_EQ(stage_journal.abortPendingMaintenanceAdmission(
                    stages, fresh_after_abort, fresh_abort_evidence),
                LanReceiptJournalStatus::Ok);
    const LanReceiptIntent stage_operation = intent(
        40, LanReceiptOperationKind::RegistrationDecision);
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [&stage_operation](AtomicLanReceiptJournal &candidate,
                           ReceiptMemoryStore &store) {
            return candidate.witness(store, stage_operation);
        },
        [](const LanReceiptJournalRecord &record, bool complete) {
            return occupied(record) == (complete ? 1U : 0U);
        }));
    RL_CHECK_EQ(stage_journal.witness(stages, stage_operation),
                LanReceiptJournalStatus::Ok);
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [&stage_operation](AtomicLanReceiptJournal &candidate,
                           ReceiptMemoryStore &store) {
            return candidate.markApplying(store, stage_operation);
        },
        [](const LanReceiptJournalRecord &record, bool complete) {
            return record.entries[0].stage == (complete
                ? LanReceiptStage::Applying
                : LanReceiptStage::WitnessedNotApplied);
        }));
    RL_CHECK_EQ(stage_journal.markApplying(stages, stage_operation),
                LanReceiptJournalStatus::Ok);
    const LanReceiptAppliedResult stage_result = result(5);
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [&stage_operation, &stage_result](
            AtomicLanReceiptJournal &candidate,
            ReceiptMemoryStore &store
        ) {
            return candidate.markApplied(
                store, stage_operation, stage_result);
        },
        [](const LanReceiptJournalRecord &record, bool complete) {
            return record.entries[0].stage == (complete
                ? LanReceiptStage::Applied : LanReceiptStage::Applying);
        }));
    RL_CHECK_EQ(stage_journal.markApplied(
                    stages, stage_operation, stage_result),
                LanReceiptJournalStatus::Ok);

    const uint64_t generation_before_report =
        stage_journal.record().receipt_generation;
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [&stage_operation](AtomicLanReceiptJournal &candidate,
                           ReceiptMemoryStore &store) {
            LanReceiptResolution resolution = {};
            uint64_t generation = 0;
            return candidate.prepareResolutions(
                store, 93, 0, &stage_operation, 1,
                &resolution, 1, generation);
        },
        [generation_before_report](
            const LanReceiptJournalRecord &record,
            bool complete
        ) {
            return record.receipt_generation ==
                    generation_before_report + (complete ? 1U : 0U) &&
                record.entries[0].reported_generation ==
                    (complete ? generation_before_report + 1U : 0U);
        }));
    LanReceiptResolution stage_resolution = {};
    uint64_t reported_generation = 0;
    RL_CHECK_EQ(stage_journal.prepareResolutions(
                    stages, 93, 0, &stage_operation, 1,
                    &stage_resolution, 1, reported_generation),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(stage_resolution.disposition,
                LanReceiptDisposition::Applied);
    RL_CHECK(verifyEveryInactiveWriteCut(
        stages,
        [reported_generation](AtomicLanReceiptJournal &candidate,
                              ReceiptMemoryStore &store) {
            uint64_t generation = 0;
            return candidate.prepareResolutions(
                store, 93, reported_generation, nullptr, 0,
                nullptr, 0, generation);
        },
        [](const LanReceiptJournalRecord &record, bool complete) {
            return occupied(record) == (complete ? 0U : 1U);
        }));

    ReceiptMemoryStore baseline;
    AtomicLanReceiptJournal journal;
    RL_CHECK(loadInitialized(baseline, journal, 91));
    RL_CHECK(activateReceipt(baseline, journal));
    const LanReceiptIntent operation = intent(
        41, LanReceiptOperationKind::RegistrationDecision);

    // Every byte boundary of the inactive-slot write either leaves the old
    // authenticated root or selects the fully read-back successor.
    for (size_t cut = 0; cut <= kLanReceiptJournalEncodedBytes; ++cut) {
        ReceiptMemoryStore trial = baseline;
        trial.write_limit = cut;
        AtomicLanReceiptJournal writer;
        RL_CHECK_EQ(writer.load(trial), LanReceiptJournalStatus::Ok);
        const LanReceiptJournalStatus written = writer.witness(trial, operation);
        if (cut == kLanReceiptJournalEncodedBytes) {
            RL_CHECK_EQ(written, LanReceiptJournalStatus::Ok);
        } else {
            RL_CHECK(written != LanReceiptJournalStatus::Ok);
        }
        trial.write_limit = SIZE_MAX;
        AtomicLanReceiptJournal after_restart;
        RL_CHECK_EQ(after_restart.load(trial), LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(occupied(after_restart.record()),
                    cut == kLanReceiptJournalEncodedBytes ? 1U : 0U);
    }

    RL_CHECK_EQ(journal.witness(baseline, operation),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.markApplying(baseline, operation),
                LanReceiptJournalStatus::Ok);
    AtomicLanReceiptJournal applying_restart;
    RL_CHECK_EQ(applying_restart.load(baseline),
                LanReceiptJournalStatus::Ok);
    PersistentState state = {};
    initializeEmptyState(state, 91);
    RL_CHECK_EQ(applying_restart.recoverApplying(baseline, state),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(applying_restart.record().entries[0].stage,
                LanReceiptStage::Applying);

    const LanReceiptAppliedResult applied = result(4);
    installPersistentResult(state, operation, applied);
    RL_CHECK_EQ(applying_restart.recoverApplying(baseline, state),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(applying_restart.record().entries[0].stage,
                LanReceiptStage::Applied);
    RL_CHECK_EQ(applying_restart.record().entries[0].result.board_revision,
                applied.board_revision);

    // Same operation ID with different authoritative hash never proves apply.
    ReceiptMemoryStore mismatch_store;
    AtomicLanReceiptJournal mismatch;
    RL_CHECK(loadInitialized(mismatch_store, mismatch, 92));
    RL_CHECK(activateReceipt(mismatch_store, mismatch));
    RL_CHECK_EQ(mismatch.witness(mismatch_store, operation),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(mismatch.markApplying(mismatch_store, operation),
                LanReceiptJournalStatus::Ok);
    state.lan_operation_results[0].operation_hash[0] ^= 1U;
    RL_CHECK_EQ(mismatch.recoverApplying(mismatch_store, state),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(mismatch.record().entries[0].stage,
                LanReceiptStage::Applying);
    return true;
}

bool testLanReceiptPhysicalPairingRetiresPriorController() {
    ReceiptMemoryStore store;
    AtomicLanReceiptJournal journal;
    RL_CHECK(loadInitialized(store, journal));
    RL_CHECK(activateReceipt(store, journal));
    const LanReceiptIntent witnessed = intent(71, LanReceiptOperationKind::RegistrationDecision);
    const LanReceiptIntent applying = intent(72, LanReceiptOperationKind::ThresholdSet);
    const LanReceiptIntent applied = intent(73, LanReceiptOperationKind::ThresholdSet);
    RL_CHECK_EQ(journal.witness(store, witnessed), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.witness(store, applying), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.witness(store, applied), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.markApplying(store, applying), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.markApplying(store, applied), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.markApplied(store, applied, result(4)), LanReceiptJournalStatus::Ok);
    const uint64_t receipt_generation = journal.record().receipt_generation;
    const uint64_t journal_generation = journal.record().generation;
    RL_CHECK(!lanReceiptIntentsCoverRetainedEntries(journal.record(), receipt_generation, nullptr, 0));
    PersistentPairing fresh = {};
    fresh.pairing_provisioned = true;
    fresh.claim_consumed = true;
    fresh.credential_id = fixedValue<FixedBytes<16>>(81);
    fresh.key_id = 2;
    fresh.epoch = 77;
    fresh.credential_generation = 2;
    fresh.next_receive_sequence = fresh.next_transmit_sequence = 1;
    const size_t before = store.write_calls;
    RL_CHECK_EQ(journal.retireForPhysicalPairing(store, fresh, false),
                LanReceiptJournalStatus::InvalidArgument);
    ++fresh.next_receive_sequence;
    RL_CHECK_EQ(journal.retireForPhysicalPairing(store, fresh, true),
                LanReceiptJournalStatus::InvalidArgument);
    --fresh.next_receive_sequence;
    ++fresh.next_transmit_sequence;
    RL_CHECK_EQ(journal.retireForPhysicalPairing(store, fresh, true),
                LanReceiptJournalStatus::InvalidArgument);
    --fresh.next_transmit_sequence;
    RL_CHECK_EQ(store.write_calls, before);
    RL_CHECK_EQ(occupied(journal.record()), 3U);
    RL_CHECK(verifyEveryInactiveWriteCut(store,
        [&fresh](AtomicLanReceiptJournal &writer, ReceiptMemoryStore &target) {
            return writer.retireForPhysicalPairing(target, fresh, true);
        },
        [receipt_generation](const LanReceiptJournalRecord &record, bool complete) {
            return occupied(record) == (complete ? 0U : 3U) &&
                record.receipt_generation == receipt_generation + (complete ? 1U : 0U) &&
                record.receipt_epoch == 77 && record.selected_minor == 1 &&
                record.next_maintenance_receive_sequence == 1 && record.upgrade_transition.valid;
        }));
    const PersistentPairing saved = fresh;
    RL_CHECK_EQ(journal.retireForPhysicalPairing(store, fresh, true), LanReceiptJournalStatus::Ok);
    RL_CHECK(memcmp(&saved, &fresh, sizeof(fresh)) == 0);
    RL_CHECK_EQ(journal.record().generation, journal_generation + 1U);
    RL_CHECK(lanReceiptIntentsCoverRetainedEntries(journal.record(), receipt_generation, nullptr, 0));
    const size_t retired_writes = store.write_calls;
    RL_CHECK_EQ(journal.retireForPhysicalPairing(store, fresh, true), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(store.write_calls, retired_writes);
    LanReceiptResolution unused = {};
    uint64_t next_generation = 0;
    RL_CHECK_EQ(journal.prepareResolutions(store, 77, receipt_generation, nullptr, 0,
        &unused, 0, next_generation), LanReceiptJournalStatus::Ok);
    RL_CHECK(next_generation > receipt_generation);
    RL_CHECK_EQ(journal.admitMaintenanceRequest(store, maintenanceAdmission(77, 1, 51)),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.retireForPhysicalPairing(store, fresh, true),
                LanReceiptJournalStatus::StageViolation);
    return true;
}

bool testLanReceiptLiveAcknowledgement() {
    ReceiptMemoryStore store;
    AtomicLanReceiptJournal journal;
    RL_CHECK(loadInitialized(store, journal, 123));
    RL_CHECK(activateReceipt(store, journal));
    for (uint8_t cycle = 1; cycle <= 32; ++cycle) {
        const auto operation = intent(cycle, LanReceiptOperationKind::RegistrationDecision);
        RL_CHECK_EQ(journal.witness(store, operation), LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(journal.acknowledgeReported(store, 123, journal.record().receipt_generation),
                    LanReceiptJournalStatus::InvalidArgument);
        RL_CHECK_EQ(journal.markApplying(store, operation), LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(journal.acknowledgeReported(store, 123, journal.record().receipt_generation),
                    LanReceiptJournalStatus::InvalidArgument);
        auto applied = result(cycle);
        applied.resulting_state = PersistentRegistrationState::Revoked;
        applied.resulting_deleted = true;
        RL_CHECK_EQ(journal.markApplied(store, operation, applied), LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(journal.acknowledgeReported(store, 123, journal.record().receipt_generation),
                    LanReceiptJournalStatus::InvalidArgument);
        LanReceiptResolution resolution = {};
        uint64_t generation = 0;
        RL_CHECK_EQ(journal.prepareResolutions(store, 123, 0, &operation, 1, &resolution, 1, generation),
                    LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(resolution.disposition, LanReceiptDisposition::Applied);
        const auto writes = store.write_calls;
        RL_CHECK_EQ(journal.acknowledgeReported(store, 124, generation), LanReceiptJournalStatus::InvalidArgument);
        RL_CHECK_EQ(journal.acknowledgeReported(store, 123, generation + 1), LanReceiptJournalStatus::InvalidArgument);
        RL_CHECK_EQ(journal.acknowledgeReported(store, 123, generation - 1), LanReceiptJournalStatus::InvalidArgument);
        RL_CHECK_EQ(store.write_calls, writes);
        // A short atomic-slot write preserves the old report for idempotent retry after reboot.
        if (cycle == 1) {
            ReceiptMemoryStore trial = store;
            AtomicLanReceiptJournal writer;
            RL_CHECK_EQ(writer.load(trial), LanReceiptJournalStatus::Ok);
            trial.write_limit = 17;
            RL_CHECK(writer.acknowledgeReported(trial, 123, generation) != LanReceiptJournalStatus::Ok);
            trial.write_limit = SIZE_MAX;
            AtomicLanReceiptJournal restarted;
            RL_CHECK_EQ(restarted.load(trial), LanReceiptJournalStatus::Ok);
            RL_CHECK_EQ(occupied(restarted.record()), 1U);
            RL_CHECK_EQ(restarted.acknowledgeReported(trial, 123, generation), LanReceiptJournalStatus::Ok);
            RL_CHECK(!restarted.hasRetainedEntries());
        }
        RL_CHECK_EQ(journal.acknowledgeReported(store, 123, generation), LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(occupied(journal.record()), 0U);
        RL_CHECK_EQ(journal.record().receipt_generation, generation);
        const auto acknowledged_writes = store.write_calls;
        RL_CHECK_EQ(journal.acknowledgeReported(store, 123, generation), LanReceiptJournalStatus::Ok);
        RL_CHECK_EQ(store.write_calls, acknowledged_writes);
        RL_CHECK_EQ(journal.load(store), LanReceiptJournalStatus::Ok);
        RL_CHECK(!journal.hasRetainedEntries());
    }
    return true;
}

bool testLanReceiptJournalReconciliationAndCapacity() {
    ReceiptMemoryStore store;
    AtomicLanReceiptJournal journal;
    RL_CHECK(loadInitialized(store, journal, 123));
    RL_CHECK(activateReceipt(store, journal));
    LanReceiptIntent intents[kLanReceiptJournalCapacity] = {};
    for (size_t index = 0; index < kLanReceiptJournalCapacity; ++index) {
        intents[index] = intent(
            static_cast<uint8_t>(50U + index),
            index % 2U == 0
                ? LanReceiptOperationKind::RegistrationDecision
                : LanReceiptOperationKind::ThresholdSet);
        RL_CHECK_EQ(journal.witness(store, intents[index]),
                    LanReceiptJournalStatus::Ok);
    }
    RL_CHECK_EQ(occupied(journal.record()), kLanReceiptJournalCapacity);
    const LanReceiptIntent ninth = intent(
        80, LanReceiptOperationKind::RegistrationDecision);
    RL_CHECK_EQ(journal.witness(store, ninth),
                LanReceiptJournalStatus::CapacityExhausted);
    RL_CHECK_EQ(journal.prepareTarget(
                    store, journal.record().upgrade_transition),
                LanReceiptJournalStatus::Ok);

    RL_CHECK_EQ(journal.markApplying(store, intents[1]),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.markApplying(store, intents[2]),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.markApplied(store, intents[2], result(2)),
                LanReceiptJournalStatus::Ok);

    LanReceiptResolution resolutions[kLanReceiptJournalCapacity] = {};
    uint64_t generation = 0;
    RL_CHECK(lanReceiptIntentsCoverRetainedEntries(
        journal.record(), 0, intents, kLanReceiptJournalCapacity));
    RL_CHECK(!lanReceiptIntentsCoverRetainedEntries(
        journal.record(), 0, intents, kLanReceiptJournalCapacity - 1U));
    LanReceiptIntent changed_coverage[kLanReceiptJournalCapacity] = {};
    memcpy(changed_coverage, intents, sizeof(changed_coverage));
    changed_coverage[3].operation_hash[0] ^= 1U;
    RL_CHECK(!lanReceiptIntentsCoverRetainedEntries(
        journal.record(), 0, changed_coverage,
        kLanReceiptJournalCapacity));
    RL_CHECK_EQ(journal.prepareResolutions(
                    store, 123, 0, intents, kLanReceiptJournalCapacity,
                    resolutions, kLanReceiptJournalCapacity, generation),
                LanReceiptJournalStatus::Ok);
    RL_CHECK(generation > 1);
    RL_CHECK_EQ(resolutions[0].disposition,
                LanReceiptDisposition::NotApplied);
    RL_CHECK_EQ(resolutions[1].disposition,
                LanReceiptDisposition::Conflict);
    RL_CHECK_EQ(resolutions[2].disposition,
                LanReceiptDisposition::Applied);

    // Acknowledgement covers already reported WITNESSED/APPLIED entries, but
    // never an APPLYING record; that unresolved intent must still be echoed.
    RL_CHECK(!lanReceiptIntentsCoverRetainedEntries(
        journal.record(), generation, nullptr, 0));
    RL_CHECK(lanReceiptIntentsCoverRetainedEntries(
        journal.record(), generation, &intents[1], 1));

    // Ack removes only previously reported WITNESSED/APPLIED entries.  The
    // APPLYING entry remains retained and therefore still consumes capacity.
    RL_CHECK_EQ(journal.prepareResolutions(
                    store, 123, generation, nullptr, 0,
                    resolutions, kLanReceiptJournalCapacity, generation),
                LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(occupied(journal.record()), 1U);
    RL_CHECK_EQ(journal.record().entries[1].stage,
                LanReceiptStage::Applying);
    RL_CHECK_EQ(journal.witness(store, ninth), LanReceiptJournalStatus::Ok);

    LanReceiptIntent changed = ninth;
    changed.operation_hash[0] ^= 1U;
    RL_CHECK_EQ(journal.witness(store, changed),
                LanReceiptJournalStatus::IdempotencyConflict);
    RL_CHECK_EQ(journal.prepareResolutions(
                    store, 999, 0, &ninth, 1, resolutions,
                    kLanReceiptJournalCapacity, generation),
                LanReceiptJournalStatus::InvalidArgument);
    return true;
}
