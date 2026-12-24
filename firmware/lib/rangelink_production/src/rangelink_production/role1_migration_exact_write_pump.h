#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/role1_migration_transport_journal.h"

namespace rangelink {
namespace production {

// The view includes the complete bytes presented to TLS, including the LAN
// length prefix.  The pump never reconstructs or canonicalizes a frame.
// The largest generated LAN 2.1 snapshot is 6,304 bytes before its four-byte
// prefix. Eight KiB is therefore a closed, measured ceiling for every normal
// and migration control result while retaining more than 1.8 KiB of margin.
constexpr size_t kRole1MigrationExactWriteMaximumWireBytes = 8192;

enum class Role1MigrationTlsWriteDisposition : uint8_t {
    Progress = 1,
    WantRead = 2,
    WantWrite = 3,
    Eof = 4,
    Failure = 5,
};

struct Role1MigrationTlsWriteResult {
    Role1MigrationTlsWriteDisposition disposition;
    int64_t transferred;
};

class Role1MigrationTlsExactWriteIo {
public:
    virtual ~Role1MigrationTlsExactWriteIo() {}

    // WANT_READ/WANT_WRITE must return exactly zero transferred bytes.  A
    // positive short write is a terminal transport fault: the caller must not
    // retry the suffix or the original frame on this TLS session.
    virtual Role1MigrationTlsWriteResult writeRole1MigrationWireBytes(
        const uint8_t *wire_bytes,
        size_t wire_length
    ) = 0;
};

enum class Role1MigrationTlsCloseDisposition : uint8_t {
    Complete = 1,
    WantRead = 2,
    WantWrite = 3,
    Eof = 4,
    Failure = 5,
};

class Role1MigrationTlsReciprocalCloseIo {
public:
    virtual ~Role1MigrationTlsReciprocalCloseIo() {}

    // Complete means both that the local close_notify was fully flushed and
    // that the authenticated peer close_notify was received.  A bare TCP EOF
    // is intentionally not reciprocal TLS closure.  The terminal exact-write
    // journal permit remains Pending until this returns Complete.
    virtual Role1MigrationTlsCloseDisposition
    continueRole1MigrationReciprocalClose() = 0;
};

enum class Role1MigrationExactWritePumpState : uint8_t {
    Idle = 0,
    WritePending,
    AwaitingTerminalReciprocalClose,
    Complete,
    Abandoned,
    JournalPersistenceFailed,
    TerminalCloseFailed,
};

enum class Role1MigrationExactWritePumpStatus : uint8_t {
    Started = 0,
    WantRead,
    WantWrite,
    WriteComplete,
    TerminalCloseRequired,
    TerminalCloseComplete,
    Abandoned,
    InvalidArgument,
    InvalidState,
    PayloadChanged,
    HashFailure,
    JournalFailure,
    TerminalCloseEof,
    TerminalCloseFailure,
};

// A single-use, allocation-free exact-write owner.  The caller must keep the
// immutable wire view and all journal objects alive until the pump reaches a
// terminal state.  A new object is required for every journal write permit.
class Role1MigrationExactWritePump final {
public:
    Role1MigrationExactWritePump();
    ~Role1MigrationExactWritePump();
    Role1MigrationExactWritePump(
        const Role1MigrationExactWritePump &) = delete;
    Role1MigrationExactWritePump &operator=(
        const Role1MigrationExactWritePump &) = delete;

    Role1MigrationExactWritePumpStatus begin(
        AtomicRole1MigrationTransportJournal &journal,
        Role1MigrationTransportJournalBlobStore &store,
        Role1MigrationTransportRecord &record,
        Role1MigrationExactWriteKind kind,
        const core::RequestId &attempt_operation_id,
        uint64_t session_serial,
        const uint8_t *wire_bytes,
        size_t wire_length
    );

    Role1MigrationExactWritePumpStatus pumpWrite(
        Role1MigrationTlsExactWriteIo &io
    );

    Role1MigrationExactWritePumpStatus pumpTerminalReciprocalClose(
        Role1MigrationTlsReciprocalCloseIo &io
    );

    Role1MigrationExactWritePumpState state() const;
    Role1MigrationTransportStatus lastJournalStatus() const;
    Role1MigrationExactWriteKind kind() const;
    uint64_t sequence() const;
    bool writeCallMayBeRetried() const;
    bool restartPermitted() const;
    // Requests only a reboot into the sticky journal recovery path.  It is
    // never permission to resume the normal runtime or to resend this frame.
    bool recoveryRestartRequired() const;

private:
    Role1MigrationExactWritePumpStatus abandonPendingWrite(
        Role1MigrationExactWritePumpStatus success_status
    );
    bool payloadStillMatchesPermit() const;
    void clearWireView();

    AtomicRole1MigrationTransportJournal *journal_;
    Role1MigrationTransportJournalBlobStore *store_;
    Role1MigrationTransportRecord *record_;
    const uint8_t *wire_bytes_;
    size_t wire_length_;
    Role1MigrationExactWritePermit permit_;
    Role1MigrationExactWritePumpState state_;
    Role1MigrationTransportStatus last_journal_status_;
    bool io_outcome_consumed_;
};

} // namespace production
} // namespace rangelink
