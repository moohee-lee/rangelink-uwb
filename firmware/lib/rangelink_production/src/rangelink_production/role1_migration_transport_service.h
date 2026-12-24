#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/lan_serialization.h"
#include "rangelink_production/role1_migration_exact_write_pump.h"
#include "rangelink_production/role1_migration_runtime.h"

namespace rangelink {
namespace production {

// Two sequences are consumed by the authenticated initial connection
// (Ready, terminal).  Every possible fresh attempt consumes four
// (HelloResult, mandatory Snapshot, Ready, terminal).  The reservation is
// committed in v4 before normal writers freeze and can never be extended by
// this service.
constexpr uint64_t kRole1MigrationTransportRequiredTransmitReservation =
    2U + (kRole1MigrationTransportMaximumAttempts - 1U) * 4U;

enum class Role1MigrationTransportServiceState : uint8_t {
    Uninitialized = 0,
    InitialOpenAllowed,
    StickyResumeRequired,
    HelloResultWriteRequired,
    MandatorySnapshotWriteRequired,
    ReadyWriteRequired,
    RawArtifactStreaming,
    TerminalResultWriteRequired,
    TerminalReciprocalCloseRequired,
    KeepFrozenHandoff,
    Reconciled,
    Faulted,
};

enum class Role1MigrationTransportServiceStatus : uint8_t {
    Ok = 0,
    NeedExactWrite,
    NeedRawArtifactBytes,
    WantRead,
    WantWrite,
    TerminalReciprocalCloseRequired,
    KeepFrozen,
    InvalidArgument,
    InvalidState,
    LanRejected,
    AuthenticationRejected,
    ManifestRejected,
    FrozenObservationRejected,
    ReservationRejected,
    JournalFailure,
    RuntimeFailure,
    RuntimeContractFailure,
    ExactWriteFailure,
    TerminalCloseFailure,
    Quarantined,
};

// Read-only observation of the live authenticated v4 authority before any
// migration reservation is committed.  The service verifies the signed
// rescue manifest with this exact policy before reserveInitialOpen() may be
// called, preventing an invalid artifact from creating StickyPreparation.
struct Role1MigrationInitialOpenObservation {
    Role1MigrationAuthenticatedSessionBinding binding;
    OtaV2VerificationContext verification_context;
    uint64_t board_epoch;
    uint64_t pairing_credential_generation;
    uint64_t board_revision;
    uint64_t v4_generation;
    uint8_t v4_digest[32];
    // Exact in-memory projection of the sole allowed v4 mutation: generation
    // +1 and the persisted TX high-watermark advanced by the fixed migration
    // range. It is committed to the transport intent before v4 is touched.
    uint64_t expected_frozen_v4_generation;
    uint8_t expected_frozen_v4_digest[32];
    // The application receive floor is immutable across direct maintenance;
    // it need not equal the independently admitted migration.open sequence.
    uint64_t receive_floor;
    uint64_t next_transmit_sequence;
    uint64_t reserved_transmit_end;
};

// A resume is authenticated without reopening the normal v4 writer. Exact
// controller-proof, challenge and TLS checks remain inside the platform
// authority; only this secret-free view crosses into the transport service.
struct Role1MigrationStickyResumeObservation {
    Role1MigrationAuthenticatedSessionBinding binding;
    uint64_t board_revision;
    uint64_t pairing_credential_generation;
};

class Role1MigrationTransportServicePlatformOps {
public:
    virtual ~Role1MigrationTransportServicePlatformOps() {}

    virtual bool observeInitialOpenReadOnly(
        const LanEnvelope &envelope,
        const LanMigrationOpenRequest &request,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        Role1MaintenanceIngressPlane ingress_plane,
        Role1MigrationInitialOpenObservation &output
    ) = 0;

    // Atomically retires the remaining normal-v4 transmit range, reserves the
    // complete fixed migration range, reloads the resulting root, and returns
    // that exact frozen preparation.  The service has already made the
    // pre-freeze journal intent durable before invoking this callback.  It
    // must not advance the v4 receive floor or write lan_results: the journal
    // is the sole durable consumer of migration.open.  No callback after this
    // one may perform a normal v4 writer commit.
    virtual bool reserveInitialOpen(
        const LanEnvelope &envelope,
        const LanMigrationOpenRequest &request,
        const uint8_t signed_manifest_digest[32],
        const Role1MigrationInitialOpenObservation &observation,
        uint64_t required_transmit_sequences,
        Role1MaintenanceIngressPlane ingress_plane,
        Role1MigrationTransportPreparation &output
    ) = 0;

    // Boot-only completion of a durable pre-freeze intent. The platform may
    // perform the one exact v4 reservation when the old root is live, or only
    // read back the already-frozen root. Any third root fails closed.
    virtual bool recoverPreFreezeIntent(
        const Role1MigrationTransportPreFreezeIntent &intent,
        Role1MigrationTransportPreparation &output
    ) = 0;

    virtual bool authenticateStickyResume(
        const LanEnvelope &envelope,
        const LanMigrationResumeRequest &request,
        const uint8_t *exact_request,
        size_t exact_request_length,
        const uint8_t tls_leaf_sha256[32],
        const Role1MigrationTransportCampaignBinding &campaign,
        Role1MaintenanceIngressPlane ingress_plane,
        uint64_t expected_receive_sequence,
        uint64_t previous_session_serial,
        Role1MigrationStickyResumeObservation &output
    ) = 0;

    // Called only after beginFreshAttempt() has durably committed and before
    // the signed manifest reaches the migration runtime.  The platform owner
    // must prove that record is the sole canonical FreshAttempt successor of
    // the boot-authorized predecessor.  This prevents a preflight snapshot
    // from being (incorrectly) reused after the legitimate attempt/session/RX
    // transition, while still rejecting every unrelated WAL drift.
    virtual bool bindFreshAuthenticatedAttempt(
        const Role1MigrationTransportRecord &record,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &attempt_operation_id,
        uint64_t authenticated_hello_sequence
    ) = 0;
    // Burns any boot-scoped authorization retained for this authenticated
    // session.  It is idempotent and performs no durable mutation.
    // Returns true only when a boot-scoped phase-12 authorization was burned
    // and therefore requires restart.  Ordinary sticky campaigns preserve
    // their existing retry policy.
    virtual bool rejectFreshAuthenticatedAttempt() = 0;

    // Revalidates that this same TLS/controller authority is still live.  It
    // performs no protected-state mutation and is invoked before raw input or
    // any journal-sequenced output is accepted.
    virtual bool revalidateFrozenSession(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &attempt_operation_id
    ) = 0;

    // Generates entropy/time fields only.  sequence is already durably
    // reserved by the journal; this callback must not reserve or commit v4.
    virtual bool makeFrozenOutboundEnvelope(
        LanMessageType type,
        const core::RequestId &correlation_id,
        uint64_t sequence,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        LanOutboundEnvelope &output
    ) = 0;

    // The platform retains PersistentState and all raw stores.  It serializes
    // a fresh authoritative snapshot into the caller-owned fixed buffer.  The
    // service reparses and validates the complete envelope before delivery.
    virtual LanStatus serializeFreshMandatorySnapshot(
        const LanOutboundEnvelope &envelope,
        uint64_t expected_board_revision,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
};

class Role1MigrationTransportRuntimePort {
public:
    virtual ~Role1MigrationTransportRuntimePort() {}
    virtual Role1MigrationRuntimeStatus openAuthenticated(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id,
        const uint8_t *encoded_signed_manifest,
        size_t encoded_signed_manifest_length,
        uint64_t now_ms
    ) = 0;
    virtual Role1MigrationRuntimeStatus receiveAuthenticatedBytes(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const uint8_t *bytes,
        size_t length,
        uint64_t now_ms,
        size_t &consumed
    ) = 0;
    virtual Role1MigrationRuntimeStatus disconnectAuthenticated(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        uint64_t now_ms
    ) = 0;
    virtual Role1MigrationRuntimeStatus tick(uint64_t now_ms) = 0;
    virtual Role1MigrationRuntimeState state() const = 0;
    virtual bool recoveryRestartRequired() const { return false; }
    virtual bool terminalResult(
        Role1MigrationTerminalResult &output
    ) const = 0;
};

class ProductionRole1MigrationRuntimePort final
    : public Role1MigrationTransportRuntimePort {
public:
    explicit ProductionRole1MigrationRuntimePort(
        ProductionRole1MigrationRuntimeFacade &runtime
    );

    Role1MigrationRuntimeStatus openAuthenticated(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id,
        const uint8_t *encoded_signed_manifest,
        size_t encoded_signed_manifest_length,
        uint64_t now_ms
    ) override;
    Role1MigrationRuntimeStatus receiveAuthenticatedBytes(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const uint8_t *bytes,
        size_t length,
        uint64_t now_ms,
        size_t &consumed
    ) override;
    Role1MigrationRuntimeStatus disconnectAuthenticated(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        uint64_t now_ms
    ) override;
    Role1MigrationRuntimeStatus tick(uint64_t now_ms) override;
    Role1MigrationRuntimeState state() const override;
    bool recoveryRestartRequired() const override;
    bool terminalResult(
        Role1MigrationTerminalResult &output
    ) const override;

private:
    ProductionRole1MigrationRuntimeFacade &runtime_;
};

// One bounded internal-RAM workspace is shared exclusively by the normal LAN
// writer and the migration service.  The bridge relinquishes it before
// migration takeover; no second 8 KiB TX arena is required while the
// continuation retains the persistent-store scratch lease.
class Role1MigrationTransportWireWorkspace final {
public:
    Role1MigrationTransportWireWorkspace();
    ~Role1MigrationTransportWireWorkspace();
    Role1MigrationTransportWireWorkspace(
        const Role1MigrationTransportWireWorkspace &) = delete;
    Role1MigrationTransportWireWorkspace &operator=(
        const Role1MigrationTransportWireWorkspace &) = delete;

private:
    alignas(max_align_t)
    uint8_t bytes_[kRole1MigrationExactWriteMaximumWireBytes];

    friend class ProductionRole1MigrationTransportService;
    friend class ProductionRole1MigrationLanTransport;
    friend class ProductionLanBridge;
};

// Transport-neutral sole owner for Role-1 migration delivery.  It never
// exposes a state store, flash handle, replay permit or writer capability.
// The caller supplies a fresh single-use exact-write pump for every outbound
// frame and may switch its TLS socket to raw R1OT only in
// RawArtifactStreaming.
class ProductionRole1MigrationTransportService final {
public:
    ProductionRole1MigrationTransportService(
        AtomicRole1MigrationTransportJournal &journal,
        Role1MigrationTransportJournalBlobStore &journal_store,
        Role1MigrationTransportRuntimePort &runtime,
        Role1MigrationTransportServicePlatformOps &platform
    );
    ~ProductionRole1MigrationTransportService();
    ProductionRole1MigrationTransportService(
        const ProductionRole1MigrationTransportService &) = delete;
    ProductionRole1MigrationTransportService &operator=(
        const ProductionRole1MigrationTransportService &) = delete;

    // Bound exactly once by ProductionLanBridge after its single internal
    // pimpl allocation succeeds.  The same arena is the normal LAN TX buffer
    // until migration takeover.
    bool bindWireWorkspace(
        Role1MigrationTransportWireWorkspace &wire_workspace
    );

    Role1MigrationTransportServiceStatus initializeFromJournal();

    // Performs the complete manifest/root validation without committing the
    // pre-freeze intent or entering any writer barrier.  Direct maintenance
    // admission must call this before consuming its receipt-journal cursor.
    Role1MigrationTransportServiceStatus
    preflightAuthenticatedInitialOpen(
        const uint8_t *json,
        size_t json_length,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        uint64_t now_monotonic_ms,
        uint64_t now_epoch_ms,
        Role1MaintenanceIngressPlane ingress_plane
    );

    Role1MigrationTransportServiceStatus acceptAuthenticatedInitialOpen(
        const uint8_t *json,
        size_t json_length,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        uint64_t now_monotonic_ms,
        uint64_t now_epoch_ms,
        Role1MaintenanceIngressPlane ingress_plane =
            Role1MaintenanceIngressPlane::LegacyApplicationSession
    );

    Role1MigrationTransportServiceStatus acceptAuthenticatedStickyResume(
        const uint8_t *json,
        size_t json_length,
        const uint8_t tls_leaf_sha256[32],
        uint64_t now_monotonic_ms,
        uint64_t now_epoch_ms
    );

    Role1MigrationTransportServiceStatus beginRequiredExactWrite(
        Role1MigrationExactWritePump &fresh_pump
    );
    Role1MigrationTransportServiceStatus pumpRequiredExactWrite(
        Role1MigrationTlsExactWriteIo &io
    );
    Role1MigrationTransportServiceStatus pumpTerminalReciprocalClose(
        Role1MigrationTlsReciprocalCloseIo &io
    );

    Role1MigrationTransportServiceStatus receiveRawAuthenticatedBytes(
        const uint8_t *bytes,
        size_t length,
        uint64_t now_monotonic_ms,
        size_t &consumed
    );
    Role1MigrationTransportServiceStatus disconnect(
        uint64_t now_monotonic_ms
    );
    Role1MigrationTransportServiceStatus tick(uint64_t now_monotonic_ms);

    Role1MigrationTransportServiceState state() const;
    Role1MigrationTransportServiceStatus status() const;
    Role1MigrationTransportStatus lastJournalStatus() const;
    LanStatus lastLanStatus() const;
    bool transferRequired() const;
    bool restartPermitted() const;
    bool recoveryRestartRequired() const;
    const Role1MigrationTransportRecord &journalRecord() const;
    bool initialOpenJournalAbsent() const;
    bool initialOpenCommitEvidence(
        const core::RequestId &campaign_operation_id,
        const core::RequestId &attempt_operation_id,
        const uint8_t artifact_hash[32],
        uint8_t journal_hash[32]
    ) const;

#if defined(RANGELINK_NATIVE_TESTING)
    bool volatileBuffersZeroizedForTesting() const;
    uint8_t *wireBytesForTesting(size_t &capacity);
#endif

private:
    bool bindingStructurallyValid(
        const Role1MigrationAuthenticatedSessionBinding &binding
    ) const;
    bool envelopeMatchesBinding(
        const LanEnvelope &envelope,
        const Role1MigrationAuthenticatedSessionBinding &binding
    ) const;
    bool initialObservationValid(
        const Role1MigrationInitialOpenObservation &observation,
        const LanEnvelope &envelope,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        Role1MaintenanceIngressPlane ingress_plane
    ) const;
    bool preparationValid(
        const Role1MigrationTransportPreparation &preparation,
        const Role1MigrationInitialOpenObservation &observation,
        const LanEnvelope &envelope,
        const LanMigrationOpenRequest &request,
        const uint8_t manifest_digest[32]
    ) const;
    bool resumeObservationValid(
        const Role1MigrationStickyResumeObservation &observation,
        const LanEnvelope &envelope
    ) const;
    bool terminalResultValid(
        const Role1MigrationTerminalResult &result
    ) const;
    bool outboundEnvelopeValid(
        const LanOutboundEnvelope &envelope,
        LanMessageType expected_type,
        const core::RequestId &correlation,
        uint64_t sequence
    ) const;
    bool parsedOutboundMatches(
        const uint8_t *json,
        size_t length,
        const LanOutboundEnvelope &expected
    ) const;
    Role1MigrationExactWriteKind requiredWriteKind() const;
    Role1MigrationTransportServiceStatus buildRequiredWire(
        Role1MigrationExactWriteKind kind
    );
    Role1MigrationTransportServiceStatus onExactWriteComplete(
        Role1MigrationExactWriteKind kind
    );
    Role1MigrationTransportServiceStatus advanceCompletedStages();
    Role1MigrationTransportServiceStatus abandonActiveAttempt(
        uint64_t now_monotonic_ms,
        Role1MigrationTransportServiceStatus failure
    );
    Role1MigrationTransportServiceStatus mapRuntimeOpenResult(
        Role1MigrationRuntimeStatus result
    );
    void clearWire();
    void clearSession();

    AtomicRole1MigrationTransportJournal &journal_;
    Role1MigrationTransportJournalBlobStore &journal_store_;
    Role1MigrationTransportRuntimePort &runtime_;
    Role1MigrationTransportServicePlatformOps &platform_;
    Role1MigrationTransportRecord record_;
    Role1MigrationTransportBootDecision boot_decision_;
    Role1MigrationAuthenticatedSessionBinding binding_;
    core::RequestId inbound_message_id_;
    core::RequestId last_outbound_message_id_;
    core::FixedBytes<16> resume_challenge_nonce_;
    uint64_t board_revision_;
    uint64_t pairing_credential_generation_;
    bool transfer_required_;
    bool terminal_restart_permitted_;
    bool recovery_restart_required_;
    Role1MigrationTerminalResult terminal_result_;
    bool terminal_result_valid_;
    Role1MigrationExactWritePump *active_pump_;
    Role1MigrationExactWriteKind active_write_kind_;
    uint8_t *wire_;
    size_t wire_capacity_;
    size_t wire_length_;
    bool wire_working_set_active_;
    Role1MigrationTransportServiceState state_;
    Role1MigrationTransportServiceStatus status_;
    Role1MigrationTransportStatus last_journal_status_;
    LanStatus last_lan_status_;
};

} // namespace production
} // namespace rangelink
