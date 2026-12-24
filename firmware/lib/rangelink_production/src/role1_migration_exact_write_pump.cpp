#include "rangelink_production/role1_migration_exact_write_pump.h"

#include <limits.h>
#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

bool hashWireBytes(
    const uint8_t *wire_bytes,
    size_t wire_length,
    uint8_t output[32]
) {
    if (wire_bytes == nullptr || wire_length == 0 || output == nullptr) {
        return false;
    }
    CryptoProvider::secureZero(output, 32);
    const ByteSpan span = {wire_bytes, wire_length};
    if (CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok) {
        return true;
    }
    CryptoProvider::secureZero(output, 32);
    return false;
}

bool digestEqual(const uint8_t left[32], const uint8_t right[32]) {
    return left != nullptr && right != nullptr &&
        CryptoProvider::constantTimeEqual(left, right, 32);
}

} // namespace

Role1MigrationExactWritePump::Role1MigrationExactWritePump()
    : journal_(nullptr), store_(nullptr), record_(nullptr),
      wire_bytes_(nullptr), wire_length_(0), permit_{},
      state_(Role1MigrationExactWritePumpState::Idle),
      last_journal_status_(Role1MigrationTransportStatus::Ok),
      io_outcome_consumed_(false) {}

Role1MigrationExactWritePump::~Role1MigrationExactWritePump() {
    clearWireView();
    CryptoProvider::secureZero(&permit_, sizeof(permit_));
    journal_ = nullptr;
    store_ = nullptr;
    record_ = nullptr;
}

Role1MigrationExactWritePumpStatus Role1MigrationExactWritePump::begin(
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportJournalBlobStore &store,
    Role1MigrationTransportRecord &record,
    Role1MigrationExactWriteKind kind,
    const core::RequestId &attempt_operation_id,
    uint64_t session_serial,
    const uint8_t *wire_bytes,
    size_t wire_length
) {
    if (state_ != Role1MigrationExactWritePumpState::Idle) {
        return Role1MigrationExactWritePumpStatus::InvalidState;
    }
    if (kind == Role1MigrationExactWriteKind::None ||
        wire_bytes == nullptr || wire_length == 0 ||
        wire_length > kRole1MigrationExactWriteMaximumWireBytes ||
        wire_length > static_cast<size_t>(INT64_MAX) ||
        session_serial == 0 ||
        core::fixedBytesAreZero(attempt_operation_id)) {
        return Role1MigrationExactWritePumpStatus::InvalidArgument;
    }

    uint8_t digest[32] = {};
    if (!hashWireBytes(wire_bytes, wire_length, digest)) {
        return Role1MigrationExactWritePumpStatus::HashFailure;
    }
    Role1MigrationExactWritePermit permit = {};
    last_journal_status_ = journal.beginExactWrite(
        store, kind, attempt_operation_id, session_serial, digest,
        record, permit);
    CryptoProvider::secureZero(digest, sizeof(digest));
    if (last_journal_status_ != Role1MigrationTransportStatus::Ok) {
        CryptoProvider::secureZero(&permit, sizeof(permit));
        return Role1MigrationExactWritePumpStatus::JournalFailure;
    }

    journal_ = &journal;
    store_ = &store;
    record_ = &record;
    wire_bytes_ = wire_bytes;
    wire_length_ = wire_length;
    permit_ = permit;
    CryptoProvider::secureZero(&permit, sizeof(permit));
    state_ = Role1MigrationExactWritePumpState::WritePending;
    return Role1MigrationExactWritePumpStatus::Started;
}

bool Role1MigrationExactWritePump::payloadStillMatchesPermit() const {
    if (state_ != Role1MigrationExactWritePumpState::WritePending ||
        wire_bytes_ == nullptr || wire_length_ == 0 || !permit_.valid) {
        return false;
    }
    uint8_t digest[32] = {};
    const bool hashed = hashWireBytes(wire_bytes_, wire_length_, digest);
    const bool matches = hashed &&
        digestEqual(digest, permit_.payload_digest);
    CryptoProvider::secureZero(digest, sizeof(digest));
    return matches;
}

Role1MigrationExactWritePumpStatus
Role1MigrationExactWritePump::abandonPendingWrite(
    Role1MigrationExactWritePumpStatus success_status
) {
    io_outcome_consumed_ = true;
    last_journal_status_ = journal_->finishExactWrite(
        *store_, permit_,
        Role1MigrationExactWriteOutcome::AbandonedWithoutExactFullWrite,
        *record_);
    clearWireView();
    if (last_journal_status_ != Role1MigrationTransportStatus::Ok) {
        state_ =
            Role1MigrationExactWritePumpState::JournalPersistenceFailed;
        return Role1MigrationExactWritePumpStatus::JournalFailure;
    }
    state_ = Role1MigrationExactWritePumpState::Abandoned;
    return success_status;
}

Role1MigrationExactWritePumpStatus
Role1MigrationExactWritePump::pumpWrite(
    Role1MigrationTlsExactWriteIo &io
) {
    if (state_ != Role1MigrationExactWritePumpState::WritePending ||
        io_outcome_consumed_ || journal_ == nullptr || store_ == nullptr ||
        record_ == nullptr || wire_bytes_ == nullptr ||
        wire_length_ == 0 || !permit_.valid) {
        return Role1MigrationExactWritePumpStatus::InvalidState;
    }
    if (!payloadStillMatchesPermit()) {
        return abandonPendingWrite(
            Role1MigrationExactWritePumpStatus::PayloadChanged);
    }

    const Role1MigrationTlsWriteResult result =
        io.writeRole1MigrationWireBytes(wire_bytes_, wire_length_);
    if (result.disposition == Role1MigrationTlsWriteDisposition::WantRead &&
        result.transferred == 0) {
        return Role1MigrationExactWritePumpStatus::WantRead;
    }
    if (result.disposition == Role1MigrationTlsWriteDisposition::WantWrite &&
        result.transferred == 0) {
        return Role1MigrationExactWritePumpStatus::WantWrite;
    }

    const bool exact_full =
        result.disposition == Role1MigrationTlsWriteDisposition::Progress &&
        result.transferred > 0 &&
        static_cast<uint64_t>(result.transferred) ==
            static_cast<uint64_t>(wire_length_);
    if (!exact_full) {
        return abandonPendingWrite(
            Role1MigrationExactWritePumpStatus::Abandoned);
    }

    // Set this before persistence.  Even if the journal write fails, TLS may
    // have delivered the complete frame and this object must never write it a
    // second time.
    io_outcome_consumed_ = true;
    clearWireView();
    if (permit_.kind == Role1MigrationExactWriteKind::Terminal) {
        // Terminal delivery is a compound receipt.  Keep the journal permit
        // Pending across all reciprocal-close WANTs; only a fully flushed
        // local close_notify plus authenticated peer close_notify may commit
        // ExactFullWrite.
        state_ = Role1MigrationExactWritePumpState::
            AwaitingTerminalReciprocalClose;
        return Role1MigrationExactWritePumpStatus::TerminalCloseRequired;
    }
    last_journal_status_ = journal_->finishExactWrite(
        *store_, permit_, Role1MigrationExactWriteOutcome::ExactFullWrite,
        *record_);
    if (last_journal_status_ != Role1MigrationTransportStatus::Ok) {
        state_ =
            Role1MigrationExactWritePumpState::JournalPersistenceFailed;
        return Role1MigrationExactWritePumpStatus::JournalFailure;
    }
    state_ = Role1MigrationExactWritePumpState::Complete;
    return Role1MigrationExactWritePumpStatus::WriteComplete;
}

Role1MigrationExactWritePumpStatus
Role1MigrationExactWritePump::pumpTerminalReciprocalClose(
    Role1MigrationTlsReciprocalCloseIo &io
) {
    if (state_ != Role1MigrationExactWritePumpState::
            AwaitingTerminalReciprocalClose ||
        permit_.kind != Role1MigrationExactWriteKind::Terminal) {
        return Role1MigrationExactWritePumpStatus::InvalidState;
    }
    const Role1MigrationTlsCloseDisposition disposition =
        io.continueRole1MigrationReciprocalClose();
    switch (disposition) {
        case Role1MigrationTlsCloseDisposition::WantRead:
            return Role1MigrationExactWritePumpStatus::WantRead;
        case Role1MigrationTlsCloseDisposition::WantWrite:
            return Role1MigrationExactWritePumpStatus::WantWrite;
        case Role1MigrationTlsCloseDisposition::Complete:
            last_journal_status_ = journal_->finishExactWrite(
                *store_, permit_,
                Role1MigrationExactWriteOutcome::ExactFullWrite,
                *record_);
            if (last_journal_status_ !=
                    Role1MigrationTransportStatus::Ok) {
                state_ = Role1MigrationExactWritePumpState::
                    JournalPersistenceFailed;
                return Role1MigrationExactWritePumpStatus::JournalFailure;
            }
            state_ = Role1MigrationExactWritePumpState::Complete;
            return Role1MigrationExactWritePumpStatus::TerminalCloseComplete;
        case Role1MigrationTlsCloseDisposition::Eof:
        case Role1MigrationTlsCloseDisposition::Failure:
            last_journal_status_ = journal_->finishExactWrite(
                *store_, permit_,
                Role1MigrationExactWriteOutcome::
                    AbandonedWithoutExactFullWrite,
                *record_);
            if (last_journal_status_ !=
                    Role1MigrationTransportStatus::Ok) {
                state_ = Role1MigrationExactWritePumpState::
                    JournalPersistenceFailed;
                return Role1MigrationExactWritePumpStatus::JournalFailure;
            }
            state_ = Role1MigrationExactWritePumpState::TerminalCloseFailed;
            return disposition == Role1MigrationTlsCloseDisposition::Eof
                ? Role1MigrationExactWritePumpStatus::TerminalCloseEof
                : Role1MigrationExactWritePumpStatus::TerminalCloseFailure;
    }
    state_ = Role1MigrationExactWritePumpState::TerminalCloseFailed;
    return Role1MigrationExactWritePumpStatus::TerminalCloseFailure;
}

Role1MigrationExactWritePumpState
Role1MigrationExactWritePump::state() const {
    return state_;
}

Role1MigrationTransportStatus
Role1MigrationExactWritePump::lastJournalStatus() const {
    return last_journal_status_;
}

Role1MigrationExactWriteKind Role1MigrationExactWritePump::kind() const {
    return permit_.kind;
}

uint64_t Role1MigrationExactWritePump::sequence() const {
    return permit_.valid ? permit_.sequence : 0;
}

bool Role1MigrationExactWritePump::writeCallMayBeRetried() const {
    return state_ == Role1MigrationExactWritePumpState::WritePending &&
        !io_outcome_consumed_;
}

bool Role1MigrationExactWritePump::restartPermitted() const {
    return permit_.kind == Role1MigrationExactWriteKind::Terminal &&
        state_ == Role1MigrationExactWritePumpState::Complete;
}

bool Role1MigrationExactWritePump::recoveryRestartRequired() const {
    return state_ ==
            Role1MigrationExactWritePumpState::JournalPersistenceFailed &&
        io_outcome_consumed_;
}

void Role1MigrationExactWritePump::clearWireView() {
    wire_bytes_ = nullptr;
    wire_length_ = 0;
}

} // namespace production
} // namespace rangelink
