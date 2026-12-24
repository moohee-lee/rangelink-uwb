#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/role1_migration_exact_write_pump.h"

using namespace rangelink;
using namespace rangelink::production;

#define CHECK(expression)                                                       \
    do {                                                                        \
        if (!(expression)) {                                                    \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n",                  \
                    __FILE__, __LINE__, #expression);                           \
            return false;                                                       \
        }                                                                       \
    } while (false)

#define CHECK_EQ(left, right) CHECK((left) == (right))

namespace {

Role1MigrationTransportJournalWorkingSet &exactWriteJournalWorkingSet() {
    static Role1MigrationTransportJournalWorkingSet working;
    return working;
}

class MemoryTransportJournalStore final
    : public Role1MigrationTransportJournalBlobStore {
public:
    MemoryTransportJournalStore()
        : fail_next_write(false), read_calls(0), write_calls(0) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readRole1MigrationTransportSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        ++read_calls;
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        if (lengths[slot] != 0) {
            memcpy(output, images[slot], lengths[slot]);
            length = lengths[slot];
        }
        return true;
    }

    bool writeRole1MigrationTransportSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (fail_next_write) {
            fail_next_write = false;
            return false;
        }
        if (slot > 1U || input == nullptr ||
            length != kRole1MigrationTransportJournalEncodedBytes) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kRole1MigrationTransportJournalEncodedBytes];
    size_t lengths[2];
    bool fail_next_write;
    size_t read_calls;
    size_t write_calls;
};

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 19U);
    }
}

core::RequestId requestId(uint8_t seed) {
    core::RequestId result = {};
    fillBytes(result.bytes, sizeof(result.bytes), seed);
    return result;
}

Role1MigrationTransportPreparation preparation() {
    Role1MigrationTransportPreparation value = {};
    fillBytes(value.campaign.board_id.bytes,
              sizeof(value.campaign.board_id.bytes), 0x11U);
    value.campaign.board_epoch = 7;
    fillBytes(value.campaign.pairing_credential_id.bytes,
              sizeof(value.campaign.pairing_credential_id.bytes), 0x21U);
    value.campaign.credential_key_id = 3;
    value.campaign.credential_generation = 5;
    value.campaign.credential_epoch = 9;
    value.campaign.frozen_v4_generation = 13;
    fillBytes(value.campaign.frozen_v4_digest,
              sizeof(value.campaign.frozen_v4_digest), 0x31U);
    fillBytes(value.campaign.signed_manifest_digest,
              sizeof(value.campaign.signed_manifest_digest), 0x41U);
    value.campaign.root_campaign_operation_id = requestId(0x51U);
    value.initial_attempt_operation_id = requestId(0x61U);
    value.initial_session_serial = value.campaign.frozen_v4_generation;
    value.frozen_v4_receive_floor = 301;
    value.migration_open_sequence = 301;
    value.reserved_transmit_begin = 501;
    value.reserved_transmit_end = value.reserved_transmit_begin +
        kRole1MigrationTransportReservedTransmitSequences;
    return value;
}

Role1MigrationTransportPreFreezeIntent preFreezeIntent() {
    const Role1MigrationTransportPreparation final = preparation();
    Role1MigrationTransportPreFreezeIntent value = {};
    value.expected_frozen_campaign = final.campaign;
    value.expected_old_v4_generation =
        final.campaign.frozen_v4_generation - 1U;
    fillBytes(value.expected_old_v4_digest,
              sizeof(value.expected_old_v4_digest), 0x15U);
    value.initial_attempt_operation_id =
        final.initial_attempt_operation_id;
    value.initial_session_serial = final.initial_session_serial;
    value.frozen_v4_receive_floor = final.frozen_v4_receive_floor;
    value.migration_open_sequence = final.migration_open_sequence;
    value.reserved_transmit_begin = final.reserved_transmit_begin;
    value.reserved_transmit_end = final.reserved_transmit_end;
    return value;
}

bool prepareJournal(
    MemoryTransportJournalStore &store,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record
) {
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(journal.load(store, record, decision),
             Role1MigrationTransportStatus::Empty);
    CHECK_EQ(journal.preparePreFreezeIntent(
                 store, preFreezeIntent(), record),
             Role1MigrationTransportStatus::Ok);
    Role1MigrationTransportAttemptAdmission admission = {};
    CHECK_EQ(journal.finalizePreparedCampaign(
                 store, preFreezeIntent(), preparation(), record,
                 admission),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(admission.required_image_offset, 0U);
    return true;
}

bool directFullWrite(
    MemoryTransportJournalStore &store,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record,
    Role1MigrationExactWriteKind kind,
    uint8_t seed
) {
    uint8_t digest[32] = {};
    fillBytes(digest, sizeof(digest), seed);
    Role1MigrationExactWritePermit permit = {};
    CHECK_EQ(journal.beginExactWrite(
                 store, kind, record.attempt_operation_id,
                 record.session_serial, digest, record, permit),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.finishExactWrite(
                 store, permit,
                 Role1MigrationExactWriteOutcome::ExactFullWrite, record),
             Role1MigrationTransportStatus::Ok);
    return true;
}

bool seedReady(
    MemoryTransportJournalStore &store,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record
) {
    CHECK(prepareJournal(store, journal, record));
    CHECK_EQ(journal.advanceStage(
                 store, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::ReadyPermitted);
    return true;
}

bool startFreshHandshakeAttempt(
    MemoryTransportJournalStore &store,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record
) {
    const core::RequestId previous_operation = record.attempt_operation_id;
    const uint64_t previous_session = record.session_serial;
    CHECK_EQ(journal.abandonAttempt(
                 store, previous_operation, previous_session, record),
             Role1MigrationTransportStatus::Ok);
    Role1MigrationTransportAttemptAdmission admission = {};
    CHECK_EQ(journal.beginFreshAttempt(
                 store, record.campaign, requestId(0xD1U),
                 previous_session + 1U, record.rx_cursor,
                 record, admission),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::AwaitingHelloResult);
    CHECK_EQ(admission.required_image_offset, 0U);
    return true;
}

bool seedTerminal(
    MemoryTransportJournalStore &store,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record
) {
    CHECK(seedReady(store, journal, record));
    CHECK(directFullWrite(
        store, journal, record,
        Role1MigrationExactWriteKind::Ready, 0x91U));
    CHECK_EQ(journal.advanceStage(
                 store, Role1MigrationTransportStage::Accepted,
                 Role1MigrationTransportStage::Frozen, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.advanceStage(
                 store, Role1MigrationTransportStage::Frozen,
                 Role1MigrationTransportStage::CompatibilityTerminal,
                 record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.advanceStage(
                 store,
                 Role1MigrationTransportStage::CompatibilityTerminal,
                 Role1MigrationTransportStage::Completed, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.attempt_state,
             Role1MigrationTransportAttemptState::Completed);
    return true;
}

class ScriptWriteIo final : public Role1MigrationTlsExactWriteIo {
public:
    ScriptWriteIo()
        : count(0), cursor(0), calls(0), expected(nullptr),
          expected_length(0), input_mismatch(false) {
        memset(results, 0, sizeof(results));
    }

    void push(Role1MigrationTlsWriteDisposition disposition,
              int64_t transferred) {
        if (count < sizeof(results) / sizeof(results[0])) {
            results[count++] = {disposition, transferred};
        }
    }

    Role1MigrationTlsWriteResult writeRole1MigrationWireBytes(
        const uint8_t *wire_bytes,
        size_t wire_length
    ) override {
        ++calls;
        if ((expected != nullptr && wire_bytes != expected) ||
            (expected_length != 0 && wire_length != expected_length)) {
            input_mismatch = true;
        }
        if (cursor >= count) {
            return {Role1MigrationTlsWriteDisposition::Failure, -1};
        }
        return results[cursor++];
    }

    Role1MigrationTlsWriteResult results[96];
    size_t count;
    size_t cursor;
    size_t calls;
    const uint8_t *expected;
    size_t expected_length;
    bool input_mismatch;
};

class ScriptCloseIo final : public Role1MigrationTlsReciprocalCloseIo {
public:
    ScriptCloseIo() : count(0), cursor(0), calls(0) {
        memset(results, 0, sizeof(results));
    }

    void push(Role1MigrationTlsCloseDisposition disposition) {
        if (count < sizeof(results) / sizeof(results[0])) {
            results[count++] = disposition;
        }
    }

    Role1MigrationTlsCloseDisposition
    continueRole1MigrationReciprocalClose() override {
        ++calls;
        if (cursor >= count) {
            return Role1MigrationTlsCloseDisposition::Failure;
        }
        return results[cursor++];
    }

    Role1MigrationTlsCloseDisposition results[16];
    size_t count;
    size_t cursor;
    size_t calls;
};

bool beginPump(
    Role1MigrationExactWritePump &pump,
    AtomicRole1MigrationTransportJournal &journal,
    MemoryTransportJournalStore &store,
    Role1MigrationTransportRecord &record,
    Role1MigrationExactWriteKind kind,
    const uint8_t *payload,
    size_t length
) {
    CHECK_EQ(pump.begin(
                 journal, store, record, kind,
                 record.attempt_operation_id, record.session_serial,
                 payload, length),
             Role1MigrationExactWritePumpStatus::Started);
    CHECK(pump.sequence() >= record.tx_reservation_begin);
    CHECK(pump.writeCallMayBeRetried());
    return true;
}

bool testWantLoopsThenExactFullAndNoDuplicate() {
    MemoryTransportJournalStore store;
    AtomicRole1MigrationTransportJournal journal(exactWriteJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    CHECK(seedReady(store, journal, record));

    uint8_t payload[37] = {};
    fillBytes(payload, sizeof(payload), 0xA1U);
    Role1MigrationExactWritePump pump;
    CHECK(beginPump(
        pump, journal, store, record,
        Role1MigrationExactWriteKind::Ready,
        payload, sizeof(payload)));

    ScriptWriteIo io;
    io.expected = payload;
    io.expected_length = sizeof(payload);
    io.push(Role1MigrationTlsWriteDisposition::WantRead, 0);
    io.push(Role1MigrationTlsWriteDisposition::WantWrite, 0);
    io.push(Role1MigrationTlsWriteDisposition::WantRead, 0);
    io.push(Role1MigrationTlsWriteDisposition::Progress,
            static_cast<int64_t>(sizeof(payload)));
    CHECK_EQ(pump.pumpWrite(io),
             Role1MigrationExactWritePumpStatus::WantRead);
    CHECK_EQ(pump.pumpWrite(io),
             Role1MigrationExactWritePumpStatus::WantWrite);
    CHECK_EQ(pump.pumpWrite(io),
             Role1MigrationExactWritePumpStatus::WantRead);
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Pending);
    CHECK_EQ(pump.pumpWrite(io),
             Role1MigrationExactWritePumpStatus::WriteComplete);
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Completed);
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::ReadyDelivered);
    CHECK(!pump.writeCallMayBeRetried());
    CHECK(!pump.restartPermitted());
    CHECK(!pump.recoveryRestartRequired());
    CHECK(!io.input_mismatch);
    CHECK_EQ(io.calls, 4U);
    CHECK_EQ(pump.pumpWrite(io),
             Role1MigrationExactWritePumpStatus::InvalidState);
    CHECK_EQ(io.calls, 4U);
    return true;
}

bool testEveryPositiveShortAndInvalidIoResultAbandons() {
    constexpr size_t kPayloadBytes = 41;
    for (size_t short_length = 1;
         short_length < kPayloadBytes; ++short_length) {
        MemoryTransportJournalStore store;
        AtomicRole1MigrationTransportJournal journal(exactWriteJournalWorkingSet());
        Role1MigrationTransportRecord record = {};
        CHECK(seedReady(store, journal, record));
        uint8_t payload[kPayloadBytes] = {};
        fillBytes(payload, sizeof(payload),
                  static_cast<uint8_t>(0x20U + short_length));
        Role1MigrationExactWritePump pump;
        CHECK(beginPump(
            pump, journal, store, record,
            Role1MigrationExactWriteKind::Ready,
            payload, sizeof(payload)));
        ScriptWriteIo io;
        io.push(Role1MigrationTlsWriteDisposition::Progress,
                static_cast<int64_t>(short_length));
        CHECK_EQ(pump.pumpWrite(io),
                 Role1MigrationExactWritePumpStatus::Abandoned);
        CHECK_EQ(record.exact_write_state,
                 Role1MigrationExactWriteState::Abandoned);
        CHECK_EQ(record.attempt_state,
                 Role1MigrationTransportAttemptState::Abandoned);
        CHECK(!pump.writeCallMayBeRetried());
        CHECK_EQ(pump.pumpWrite(io),
                 Role1MigrationExactWritePumpStatus::InvalidState);
        CHECK_EQ(io.calls, 1U);
    }

    const Role1MigrationTlsWriteResult invalid_results[] = {
        {Role1MigrationTlsWriteDisposition::Progress, 0},
        {Role1MigrationTlsWriteDisposition::Progress, -1},
        {Role1MigrationTlsWriteDisposition::Progress,
         static_cast<int64_t>(kPayloadBytes + 1U)},
        {Role1MigrationTlsWriteDisposition::WantRead, 1},
        {Role1MigrationTlsWriteDisposition::WantWrite, -1},
        {Role1MigrationTlsWriteDisposition::Eof, 0},
        {Role1MigrationTlsWriteDisposition::Failure, -7},
    };
    for (const auto &invalid : invalid_results) {
        MemoryTransportJournalStore store;
        AtomicRole1MigrationTransportJournal journal(exactWriteJournalWorkingSet());
        Role1MigrationTransportRecord record = {};
        CHECK(seedReady(store, journal, record));
        uint8_t payload[kPayloadBytes] = {};
        fillBytes(payload, sizeof(payload), 0xB1U);
        Role1MigrationExactWritePump pump;
        CHECK(beginPump(
            pump, journal, store, record,
            Role1MigrationExactWriteKind::Ready,
            payload, sizeof(payload)));
        ScriptWriteIo io;
        io.push(invalid.disposition, invalid.transferred);
        CHECK_EQ(pump.pumpWrite(io),
                 Role1MigrationExactWritePumpStatus::Abandoned);
        CHECK_EQ(record.exact_write_state,
                 Role1MigrationExactWriteState::Abandoned);
        CHECK_EQ(io.calls, 1U);
    }
    return true;
}

bool runImmediateFull(
    Role1MigrationExactWritePump &pump,
    AtomicRole1MigrationTransportJournal &journal,
    MemoryTransportJournalStore &store,
    Role1MigrationTransportRecord &record,
    Role1MigrationExactWriteKind kind,
    uint8_t *payload,
    size_t length,
    Role1MigrationExactWritePumpStatus expected
) {
    CHECK(beginPump(pump, journal, store, record, kind, payload, length));
    ScriptWriteIo io;
    io.push(Role1MigrationTlsWriteDisposition::Progress,
            static_cast<int64_t>(length));
    CHECK_EQ(pump.pumpWrite(io), expected);
    CHECK_EQ(io.calls, 1U);
    return true;
}

bool testAllKindsAndTerminalReciprocalCloseOrdering() {
    MemoryTransportJournalStore store;
    AtomicRole1MigrationTransportJournal journal(exactWriteJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    CHECK(prepareJournal(store, journal, record));
    CHECK(startFreshHandshakeAttempt(store, journal, record));

    uint8_t hello[17] = {};
    uint8_t snapshot[23] = {};
    uint8_t ready[19] = {};
    uint8_t terminal[29] = {};
    fillBytes(hello, sizeof(hello), 0x11U);
    fillBytes(snapshot, sizeof(snapshot), 0x21U);
    fillBytes(ready, sizeof(ready), 0x31U);
    fillBytes(terminal, sizeof(terminal), 0x41U);

    Role1MigrationExactWritePump hello_pump;
    CHECK(runImmediateFull(
        hello_pump, journal, store, record,
        Role1MigrationExactWriteKind::HelloResult,
        hello, sizeof(hello),
        Role1MigrationExactWritePumpStatus::WriteComplete));
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::AwaitingMandatorySnapshot);

    Role1MigrationExactWritePump snapshot_pump;
    CHECK(runImmediateFull(
        snapshot_pump, journal, store, record,
        Role1MigrationExactWriteKind::MandatorySnapshot,
        snapshot, sizeof(snapshot),
        Role1MigrationExactWritePumpStatus::WriteComplete));
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::ReadyPermitted);
    CHECK_EQ(journal.advanceStage(
                 store, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);

    Role1MigrationExactWritePump ready_pump;
    CHECK(runImmediateFull(
        ready_pump, journal, store, record,
        Role1MigrationExactWriteKind::Ready,
        ready, sizeof(ready),
        Role1MigrationExactWritePumpStatus::WriteComplete));
    CHECK_EQ(journal.advanceStage(
                 store, Role1MigrationTransportStage::Accepted,
                 Role1MigrationTransportStage::Frozen, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.advanceStage(
                 store, Role1MigrationTransportStage::Frozen,
                 Role1MigrationTransportStage::CompatibilityTerminal,
                 record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.advanceStage(
                 store,
                 Role1MigrationTransportStage::CompatibilityTerminal,
                 Role1MigrationTransportStage::Completed, record),
             Role1MigrationTransportStatus::Ok);

    Role1MigrationExactWritePump terminal_pump;
    CHECK(runImmediateFull(
        terminal_pump, journal, store, record,
        Role1MigrationExactWriteKind::Terminal,
        terminal, sizeof(terminal),
        Role1MigrationExactWritePumpStatus::TerminalCloseRequired));
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Pending);
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::ReadyDelivered);
    CHECK(!terminal_pump.restartPermitted());

    ScriptCloseIo close;
    close.push(Role1MigrationTlsCloseDisposition::WantRead);
    close.push(Role1MigrationTlsCloseDisposition::WantWrite);
    close.push(Role1MigrationTlsCloseDisposition::Complete);
    CHECK_EQ(terminal_pump.pumpTerminalReciprocalClose(close),
             Role1MigrationExactWritePumpStatus::WantRead);
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Pending);
    CHECK_EQ(terminal_pump.pumpTerminalReciprocalClose(close),
             Role1MigrationExactWritePumpStatus::WantWrite);
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Pending);
    CHECK_EQ(terminal_pump.pumpTerminalReciprocalClose(close),
             Role1MigrationExactWritePumpStatus::TerminalCloseComplete);
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Completed);
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::TerminalDelivered);
    CHECK(terminal_pump.restartPermitted());
    CHECK_EQ(terminal_pump.pumpTerminalReciprocalClose(close),
             Role1MigrationExactWritePumpStatus::InvalidState);
    CHECK_EQ(close.calls, 3U);

    uint8_t terminal_digest[32] = {};
    const ByteSpan span = {terminal, sizeof(terminal)};
    CHECK_EQ(CryptoProvider::sha256(&span, 1, terminal_digest),
             CryptoStatus::Ok);
    CHECK(CryptoProvider::constantTimeEqual(
        terminal_digest, record.exact_write_payload_digest,
        sizeof(terminal_digest)));
    return true;
}

bool testPayloadMutationAndBoundedView() {
    MemoryTransportJournalStore store;
    AtomicRole1MigrationTransportJournal journal(exactWriteJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    CHECK(seedReady(store, journal, record));
    uint8_t payload[31] = {};
    fillBytes(payload, sizeof(payload), 0x51U);
    Role1MigrationExactWritePump pump;
    CHECK(beginPump(
        pump, journal, store, record,
        Role1MigrationExactWriteKind::Ready,
        payload, sizeof(payload)));
    payload[0] ^= 0x80U;
    ScriptWriteIo io;
    io.push(Role1MigrationTlsWriteDisposition::Progress,
            static_cast<int64_t>(sizeof(payload)));
    CHECK_EQ(pump.pumpWrite(io),
             Role1MigrationExactWritePumpStatus::PayloadChanged);
    CHECK_EQ(io.calls, 0U);
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Abandoned);

    MemoryTransportJournalStore second_store;
    AtomicRole1MigrationTransportJournal second_journal(exactWriteJournalWorkingSet());
    Role1MigrationTransportRecord second_record = {};
    CHECK(seedReady(second_store, second_journal, second_record));
    const uint64_t generation_before_rejection =
        second_record.journal_generation;
    const Role1MigrationExactWriteState state_before_rejection =
        second_record.exact_write_state;
    uint8_t oversized[kRole1MigrationExactWriteMaximumWireBytes + 1U] = {};
    Role1MigrationExactWritePump oversized_pump;
    CHECK_EQ(oversized_pump.begin(
                 second_journal, second_store, second_record,
                 Role1MigrationExactWriteKind::Ready,
                 second_record.attempt_operation_id,
                 second_record.session_serial,
                 oversized, sizeof(oversized)),
             Role1MigrationExactWritePumpStatus::InvalidArgument);
    CHECK_EQ(second_record.journal_generation,
             generation_before_rejection);
    CHECK_EQ(second_record.exact_write_state, state_before_rejection);
    return true;
}

bool testFullWriteFinishPersistenceFailureRecoversPending() {
    MemoryTransportJournalStore store;
    AtomicRole1MigrationTransportJournal journal(exactWriteJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    CHECK(seedReady(store, journal, record));
    uint8_t payload[27] = {};
    fillBytes(payload, sizeof(payload), 0x61U);
    Role1MigrationExactWritePump pump;
    CHECK(beginPump(
        pump, journal, store, record,
        Role1MigrationExactWriteKind::Ready,
        payload, sizeof(payload)));
    ScriptWriteIo io;
    io.push(Role1MigrationTlsWriteDisposition::Progress,
            static_cast<int64_t>(sizeof(payload)));
    store.fail_next_write = true;
    CHECK_EQ(pump.pumpWrite(io),
             Role1MigrationExactWritePumpStatus::JournalFailure);
    CHECK_EQ(pump.state(),
             Role1MigrationExactWritePumpState::JournalPersistenceFailed);
    CHECK(pump.recoveryRestartRequired());
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Pending);
    CHECK(!pump.writeCallMayBeRetried());
    CHECK_EQ(pump.pumpWrite(io),
             Role1MigrationExactWritePumpStatus::InvalidState);
    CHECK_EQ(io.calls, 1U);

    AtomicRole1MigrationTransportJournal rebooted(exactWriteJournalWorkingSet());
    Role1MigrationTransportRecord recovered = {};
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(rebooted.load(store, recovered, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK(decision.abandon_pending_exact_write_before_reconnect);
    CHECK(decision.abandon_active_attempt_before_reconnect);
    CHECK_EQ(recovered.exact_write_state,
             Role1MigrationExactWriteState::Pending);
    CHECK_EQ(rebooted.recoverAfterBoot(store, recovered, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(recovered.exact_write_state,
             Role1MigrationExactWriteState::Abandoned);
    CHECK_EQ(recovered.attempt_state,
             Role1MigrationTransportAttemptState::Abandoned);
    return true;
}

bool beginTerminalWire(
    MemoryTransportJournalStore &store,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record,
    Role1MigrationExactWritePump &pump,
    uint8_t *payload,
    size_t length
) {
    CHECK(seedTerminal(store, journal, record));
    CHECK(beginPump(
        pump, journal, store, record,
        Role1MigrationExactWriteKind::Terminal, payload, length));
    ScriptWriteIo write;
    write.push(Role1MigrationTlsWriteDisposition::Progress,
               static_cast<int64_t>(length));
    CHECK_EQ(pump.pumpWrite(write),
             Role1MigrationExactWritePumpStatus::TerminalCloseRequired);
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Pending);
    CHECK_EQ(write.calls, 1U);
    return true;
}

bool testTerminalCloseEofFailureAndPowerCutAbandon() {
    const Role1MigrationTlsCloseDisposition failures[] = {
        Role1MigrationTlsCloseDisposition::Eof,
        Role1MigrationTlsCloseDisposition::Failure,
    };
    for (const auto failure : failures) {
        MemoryTransportJournalStore store;
        AtomicRole1MigrationTransportJournal journal(exactWriteJournalWorkingSet());
        Role1MigrationTransportRecord record = {};
        uint8_t payload[33] = {};
        fillBytes(payload, sizeof(payload), 0x71U);
        Role1MigrationExactWritePump pump;
        CHECK(beginTerminalWire(
            store, journal, record, pump, payload, sizeof(payload)));
        ScriptCloseIo close;
        close.push(failure);
        const Role1MigrationExactWritePumpStatus expected =
            failure == Role1MigrationTlsCloseDisposition::Eof
            ? Role1MigrationExactWritePumpStatus::TerminalCloseEof
            : Role1MigrationExactWritePumpStatus::TerminalCloseFailure;
        CHECK_EQ(pump.pumpTerminalReciprocalClose(close), expected);
        CHECK_EQ(record.exact_write_state,
                 Role1MigrationExactWriteState::Abandoned);
        CHECK_EQ(pump.state(),
                 Role1MigrationExactWritePumpState::TerminalCloseFailed);
        CHECK(!pump.restartPermitted());
        CHECK(!pump.recoveryRestartRequired());
        CHECK_EQ(pump.pumpTerminalReciprocalClose(close),
                 Role1MigrationExactWritePumpStatus::InvalidState);
        CHECK_EQ(close.calls, 1U);
    }

    MemoryTransportJournalStore store;
    AtomicRole1MigrationTransportJournal journal(exactWriteJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    uint8_t payload[35] = {};
    fillBytes(payload, sizeof(payload), 0x81U);
    Role1MigrationExactWritePump pump;
    CHECK(beginTerminalWire(
        store, journal, record, pump, payload, sizeof(payload)));
    AtomicRole1MigrationTransportJournal rebooted(exactWriteJournalWorkingSet());
    Role1MigrationTransportRecord recovered = {};
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(rebooted.load(store, recovered, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK(decision.abandon_pending_exact_write_before_reconnect);
    CHECK_EQ(rebooted.recoverAfterBoot(store, recovered, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(recovered.exact_write_state,
             Role1MigrationExactWriteState::Abandoned);
    CHECK(!pump.restartPermitted());
    return true;
}

bool testTerminalCloseSuccessPersistenceFailureStaysPending() {
    MemoryTransportJournalStore store;
    AtomicRole1MigrationTransportJournal journal(exactWriteJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    uint8_t payload[39] = {};
    fillBytes(payload, sizeof(payload), 0x91U);
    Role1MigrationExactWritePump pump;
    CHECK(beginTerminalWire(
        store, journal, record, pump, payload, sizeof(payload)));
    ScriptCloseIo close;
    close.push(Role1MigrationTlsCloseDisposition::Complete);
    store.fail_next_write = true;
    CHECK_EQ(pump.pumpTerminalReciprocalClose(close),
             Role1MigrationExactWritePumpStatus::JournalFailure);
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Pending);
    CHECK_EQ(pump.state(),
             Role1MigrationExactWritePumpState::JournalPersistenceFailed);
    CHECK(!pump.restartPermitted());
    CHECK(pump.recoveryRestartRequired());
    CHECK_EQ(pump.pumpTerminalReciprocalClose(close),
             Role1MigrationExactWritePumpStatus::InvalidState);
    CHECK_EQ(close.calls, 1U);

    AtomicRole1MigrationTransportJournal rebooted(exactWriteJournalWorkingSet());
    Role1MigrationTransportRecord recovered = {};
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(rebooted.load(store, recovered, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK(decision.abandon_pending_exact_write_before_reconnect);
    CHECK_EQ(rebooted.recoverAfterBoot(store, recovered, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(recovered.exact_write_state,
             Role1MigrationExactWriteState::Abandoned);
    return true;
}

} // namespace

int main() {
    const struct {
        const char *name;
        bool (*run)();
    } tests[] = {
        {"WANT loops exact full and no duplicate",
         testWantLoopsThenExactFullAndNoDuplicate},
        {"every short and invalid IO result abandons",
         testEveryPositiveShortAndInvalidIoResultAbandons},
        {"all kinds and terminal reciprocal close ordering",
         testAllKindsAndTerminalReciprocalCloseOrdering},
        {"payload mutation and bounded wire view",
         testPayloadMutationAndBoundedView},
        {"full write persistence failure reboots pending",
         testFullWriteFinishPersistenceFailureRecoversPending},
        {"terminal EOF failure and power cut abandon",
         testTerminalCloseEofFailureAndPowerCutAbandon},
        {"terminal close receipt failure stays pending",
         testTerminalCloseSuccessPersistenceFailureStaysPending},
    };
    size_t passed = 0;
    for (const auto &test : tests) {
        if (!test.run()) {
            fprintf(stderr, "[FAIL] %s\n", test.name);
            return 1;
        }
        ++passed;
        printf("[PASS] %s\n", test.name);
    }
    printf("Role1 migration exact-write pump: PASS (%zu tests)\n",
           passed);
    return 0;
}
