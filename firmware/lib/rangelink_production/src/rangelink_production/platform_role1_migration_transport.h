#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/ota_transaction_contract.h"
#include "rangelink_production/role1_migration_transport_service.h"

#if defined(ARDUINO_ARCH_ESP32)
#include <esp_tls.h>
#include "rangelink_production/platform_role1_migration_continuation.h"
#endif

namespace rangelink {
namespace production {

// Composite seam implemented by the single production runtime owner.  The
// reservation boundary blocks every further normal-v4 commit but preserves
// the authenticated TLS socket.  The later continuation freeze additionally
// quiesces BLE GATT, UWB and normal LAN output.
class Role1MigrationLanWriterBarrier {
public:
    virtual ~Role1MigrationLanWriterBarrier() {}
    virtual bool normalAuthenticatedBindingLive(
        const Role1MigrationAuthenticatedSessionBinding &binding
    ) const = 0;
    virtual bool enterV4ReservationBoundary(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) = 0;
    virtual bool bindStickyAuthenticatedSession(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) = 0;
    virtual bool bindStickyAuthenticatedTransportAttempt(
        const Role1MigrationTransportRecord &record,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id,
        uint64_t authenticated_hello_sequence
    ) = 0;
    virtual bool rejectStickyAuthenticatedTransportAttempt() = 0;
    virtual bool stickyPreFreezeRecoveryBoundaryLive(
        const Role1MigrationTransportPreFreezeIntent &intent
    ) const = 0;
    virtual bool freezeAllNormalWriters(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) = 0;
    virtual bool frozenSessionLive(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) const = 0;
    virtual void finishFrozenSession(
        const core::RequestId &operation_id,
        bool keep_frozen
    ) = 0;

#if defined(ARDUINO_ARCH_ESP32)
    virtual bool observeFrozenLocalHealth(
        const core::RequestId &operation_id,
        OtaLocalHealth &health
    ) = 0;
#endif
};

class Role1MigrationLanEntropyClock {
public:
    virtual ~Role1MigrationLanEntropyClock() {}
    virtual bool randomUuid(core::RequestId &output) = 0;
    virtual uint64_t trustedEpochMilliseconds() const = 0;
};

// Actual protected-state adapter used by the role-1 service.  It owns no raw
// store getter and exposes only the narrow service callbacks.  All v4 image
// scratch is borrowed, bounded and scrubbed by AtomicPersistentStore.
class ProductionRole1MigrationLanPlatformOps final
    : public Role1MigrationTransportServicePlatformOps
#if defined(ARDUINO_ARCH_ESP32)
    , public EspRole1MigrationLiveController
#endif
{
public:
    ProductionRole1MigrationLanPlatformOps();
    ~ProductionRole1MigrationLanPlatformOps();
    ProductionRole1MigrationLanPlatformOps(
        const ProductionRole1MigrationLanPlatformOps &) = delete;
    ProductionRole1MigrationLanPlatformOps &operator=(
        const ProductionRole1MigrationLanPlatformOps &) = delete;

    bool begin(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store,
        OtaImageSlot inactive_target_slot,
        Role1MigrationLanWriterBarrier &writer_barrier,
        Role1MigrationLanEntropyClock &entropy_clock
    );

#if defined(ARDUINO_ARCH_ESP32)
    // Resolves the alternate canonical OTA slot from the live running
    // partition.  A noncanonical running image fails closed.
    bool beginForRunningRole1(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store,
        Role1MigrationLanWriterBarrier &writer_barrier,
        Role1MigrationLanEntropyClock &entropy_clock
    );
#endif

    bool observeInitialOpenReadOnly(
        const LanEnvelope &envelope,
        const LanMigrationOpenRequest &request,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        Role1MaintenanceIngressPlane ingress_plane,
        Role1MigrationInitialOpenObservation &output
    ) override;
    bool reserveInitialOpen(
        const LanEnvelope &envelope,
        const LanMigrationOpenRequest &request,
        const uint8_t signed_manifest_digest[32],
        const Role1MigrationInitialOpenObservation &observation,
        uint64_t required_transmit_sequences,
        Role1MaintenanceIngressPlane ingress_plane,
        Role1MigrationTransportPreparation &output
    ) override;
    bool recoverPreFreezeIntent(
        const Role1MigrationTransportPreFreezeIntent &intent,
        Role1MigrationTransportPreparation &output
    ) override;
    bool authenticateStickyResume(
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
    ) override;
    bool bindFreshAuthenticatedAttempt(
        const Role1MigrationTransportRecord &record,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &attempt_operation_id,
        uint64_t authenticated_hello_sequence
    ) override;
    bool rejectFreshAuthenticatedAttempt() override;
    bool revalidateFrozenSession(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &attempt_operation_id
    ) override;
    bool makeFrozenOutboundEnvelope(
        LanMessageType type,
        const core::RequestId &correlation_id,
        uint64_t sequence,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        LanOutboundEnvelope &output
    ) override;
    LanStatus serializeFreshMandatorySnapshot(
        const LanOutboundEnvelope &envelope,
        uint64_t expected_board_revision,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;

    bool reservationBoundaryCrossed() const;
    bool commitOutcomeAmbiguous() const;

    // Transport-neutral equivalents are kept public for native seam tests.
    bool beginAuthenticatedWriterFreeze(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    );
    bool revalidateAuthenticatedWriterFreeze(
        const core::RequestId &operation_id
    );
    void finishAuthenticatedWriterFreeze(
        const core::RequestId &operation_id,
        bool keep_frozen
    );

#if defined(ARDUINO_ARCH_ESP32)
    bool revalidateAndFreeze(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) override;
    bool revalidateFrozen(
        const core::RequestId &operation_id
    ) override;
    bool observeFrozenLocalHealth(
        const core::RequestId &operation_id,
        OtaLocalHealth &health
    ) override;
    void releaseFrozen(
        const core::RequestId &operation_id,
        Role1NormalWriterDisposition disposition
    ) override;
#endif

private:
    bool ready() const;
    bool hashCurrentState(uint8_t digest[32], size_t &encoded_length);
    bool hashProjectedFrozenState(
        uint64_t reserved_transmit_end,
        uint8_t digest[32],
        size_t &encoded_length
    );
    bool stateMatchesFrozenRoot();
    bool buildVerificationContext(OtaV2VerificationContext &output) const;
    void clearSession();

    PersistentState *state_;
    AtomicPersistentStore *atomic_store_;
    StateBlobStore *blob_store_;
    Role1MigrationLanWriterBarrier *writer_barrier_;
    Role1MigrationLanEntropyClock *entropy_clock_;
    OtaImageSlot inactive_target_slot_;
    Role1MigrationAuthenticatedSessionBinding binding_;
    core::RequestId operation_id_;
    uint8_t frozen_v4_digest_[32];
    uint64_t frozen_v4_generation_;
    // The transport journal, rather than v4, advances this value on every
    // authenticated sticky attempt.  Keep it distinct from the immutable v4
    // generation and require an exact match with the active binding.
    uint64_t frozen_session_serial_;
    bool begun_;
    bool reservation_boundary_crossed_;
    bool commit_outcome_ambiguous_;
    bool frozen_;
};

class Role1MigrationLanServicePort {
public:
    virtual ~Role1MigrationLanServicePort() {}
    virtual bool bindWireWorkspace(
        Role1MigrationTransportWireWorkspace &workspace
    ) = 0;
    virtual Role1MigrationTransportServiceStatus initialize() = 0;
    virtual Role1MigrationTransportServiceStatus preflightInitial(
        const uint8_t *json,
        size_t json_length,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        uint64_t now_monotonic_ms,
        uint64_t now_epoch_ms,
        Role1MaintenanceIngressPlane ingress_plane
    ) = 0;
    virtual Role1MigrationTransportServiceStatus acceptInitial(
        const uint8_t *json,
        size_t json_length,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        uint64_t now_monotonic_ms,
        uint64_t now_epoch_ms,
        Role1MaintenanceIngressPlane ingress_plane
    ) = 0;
    virtual Role1MigrationTransportServiceStatus acceptResume(
        const uint8_t *json,
        size_t json_length,
        const uint8_t tls_leaf_sha256[32],
        uint64_t now_monotonic_ms,
        uint64_t now_epoch_ms
    ) = 0;
    virtual Role1MigrationTransportServiceStatus beginExactWrite(
        Role1MigrationExactWritePump &fresh_pump
    ) = 0;
    virtual Role1MigrationTransportServiceStatus pumpExactWrite(
        Role1MigrationTlsExactWriteIo &io
    ) = 0;
    virtual Role1MigrationTransportServiceStatus pumpReciprocalClose(
        Role1MigrationTlsReciprocalCloseIo &io
    ) = 0;
    virtual Role1MigrationTransportServiceStatus receiveRaw(
        const uint8_t *bytes,
        size_t length,
        uint64_t now_monotonic_ms,
        size_t &consumed
    ) = 0;
    virtual Role1MigrationTransportServiceStatus disconnect(
        uint64_t now_monotonic_ms
    ) = 0;
    virtual Role1MigrationTransportServiceStatus tick(
        uint64_t now_monotonic_ms
    ) = 0;
    virtual Role1MigrationTransportServiceState state() const = 0;
    virtual bool restartPermitted() const = 0;
    virtual bool recoveryRestartRequired() const = 0;
    virtual bool initialOpenJournalAbsent() const = 0;
    virtual bool initialOpenCommitEvidence(
        const core::RequestId &campaign_operation_id,
        const core::RequestId &attempt_operation_id,
        const uint8_t artifact_hash[32],
        uint8_t journal_hash[32]
    ) const = 0;
};

class ProductionRole1MigrationLanServicePort final
    : public Role1MigrationLanServicePort {
public:
    explicit ProductionRole1MigrationLanServicePort(
        ProductionRole1MigrationTransportService &service
    );
    bool bindWireWorkspace(
        Role1MigrationTransportWireWorkspace &workspace
    ) override;
    Role1MigrationTransportServiceStatus initialize() override;
    Role1MigrationTransportServiceStatus preflightInitial(
        const uint8_t *, size_t,
        const Role1MigrationAuthenticatedSessionBinding &,
        uint64_t, uint64_t, Role1MaintenanceIngressPlane) override;
    Role1MigrationTransportServiceStatus acceptInitial(
        const uint8_t *, size_t,
        const Role1MigrationAuthenticatedSessionBinding &,
        uint64_t, uint64_t, Role1MaintenanceIngressPlane) override;
    Role1MigrationTransportServiceStatus acceptResume(
        const uint8_t *, size_t, const uint8_t[32],
        uint64_t, uint64_t) override;
    Role1MigrationTransportServiceStatus beginExactWrite(
        Role1MigrationExactWritePump &) override;
    Role1MigrationTransportServiceStatus pumpExactWrite(
        Role1MigrationTlsExactWriteIo &) override;
    Role1MigrationTransportServiceStatus pumpReciprocalClose(
        Role1MigrationTlsReciprocalCloseIo &) override;
    Role1MigrationTransportServiceStatus receiveRaw(
        const uint8_t *, size_t, uint64_t, size_t &) override;
    Role1MigrationTransportServiceStatus disconnect(uint64_t) override;
    Role1MigrationTransportServiceStatus tick(uint64_t) override;
    Role1MigrationTransportServiceState state() const override;
    bool restartPermitted() const override;
    bool recoveryRestartRequired() const override;
    bool initialOpenJournalAbsent() const override;
    bool initialOpenCommitEvidence(
        const core::RequestId &campaign_operation_id,
        const core::RequestId &attempt_operation_id,
        const uint8_t artifact_hash[32],
        uint8_t journal_hash[32]
    ) const override;

private:
    ProductionRole1MigrationTransportService &service_;
};

enum class Role1MigrationLanTransportState : uint8_t {
    Uninitialized = 0,
    NormalAuthenticatedOpenOnly,
    StickyAwaitingAuthentication,
    ExactOutput,
    RawArtifactInput,
    TerminalReciprocalClose,
    FrozenShutdownRequired,
    Reconciled,
    Faulted,
};

enum class Role1MigrationLanTransportStatus : uint8_t {
    Ok = 0,
    NeedFramedInput,
    NeedExactOutput,
    NeedRawInput,
    WantRead,
    WantWrite,
    NeedFrozenShutdown,
    RestartSignaled,
    InvalidArgument,
    InvalidState,
    Rejected,
    ProtocolFault,
    ServiceFailure,
};

// Socket-neutral owner used by ProductionLanBridge.  It never retries a
// positive short write and never accepts raw bytes before Ready completed.
class ProductionRole1MigrationLanTransport final {
public:
    ProductionRole1MigrationLanTransport(
        Role1MigrationLanServicePort &service
    );
    ~ProductionRole1MigrationLanTransport();
    ProductionRole1MigrationLanTransport(
        const ProductionRole1MigrationLanTransport &) = delete;
    ProductionRole1MigrationLanTransport &operator=(
        const ProductionRole1MigrationLanTransport &) = delete;

    Role1MigrationLanTransportStatus initialize();
    // Called once by the bridge after its bounded pimpl (which owns the
    // workspace) exists.  Public for platform-neutral allocation seams; the
    // one-shot guard prevents rebinding or aliasing another arena.
    bool bindBridgeOwnedWorkspace(
        Role1MigrationTransportWireWorkspace &workspace
    );
    bool preflightNormalAuthenticatedOpen(
        const uint8_t *json,
        size_t json_length,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        uint64_t now_monotonic_ms,
        uint64_t now_epoch_ms,
        Role1MaintenanceIngressPlane ingress_plane
    );
    Role1MigrationLanTransportStatus acceptNormalAuthenticatedOpen(
        const uint8_t *json,
        size_t json_length,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        bool mandatory_snapshot_fully_written,
        uint64_t now_monotonic_ms,
        uint64_t now_epoch_ms,
        Role1MaintenanceIngressPlane ingress_plane =
            Role1MaintenanceIngressPlane::LegacyApplicationSession
    );
    Role1MigrationLanTransportStatus acceptStickyResume(
        const uint8_t *json,
        size_t json_length,
        const uint8_t tls_leaf_sha256[32],
        uint64_t now_monotonic_ms,
        uint64_t now_epoch_ms
    );
    Role1MigrationLanTransportStatus pumpExactOutput(
        Role1MigrationTlsExactWriteIo &write_io,
        Role1MigrationTlsReciprocalCloseIo &close_io
    );
    Role1MigrationLanTransportStatus receiveRaw(
        const uint8_t *bytes,
        size_t length,
        uint64_t now_monotonic_ms,
        size_t &consumed
    );
    Role1MigrationLanTransportStatus disconnect(
        uint64_t now_monotonic_ms
    );
    Role1MigrationLanTransportStatus tick(uint64_t now_monotonic_ms);

    // The bridge must close the TLS socket and listener and scrub queued PII
    // before confirming this transition.  Only then is restartRequested true.
    bool frozenShutdownRequired() const;
    bool confirmFrozenTransportShutdownAndPiiScrub();
    bool restartRequested() const;
    // A sticky boot cannot safely fall back to normal runtime when the one
    // bounded bridge allocation fails.
    void reportPlatformResourceFailure();
    // Direct maintenance admission is a separate A/B authority. If its
    // terminal readback is uncertain after the migration service was entered,
    // the current process must never reopen normal LAN regardless of the
    // service phase; reboot lets both journals resolve from durable evidence.
    void reportMaintenanceAdmissionFinalizationFailure();
    bool stickyResumeOnly() const;
    bool exactOutputRequired() const;
    bool rawInputPermitted() const;
    Role1MigrationLanTransportState state() const;
    Role1MigrationLanTransportStatus status() const;
    bool initialOpenJournalAbsent() const;
    bool initialOpenCommitEvidence(
        const core::RequestId &campaign_operation_id,
        const core::RequestId &attempt_operation_id,
        const uint8_t artifact_hash[32],
        uint8_t journal_hash[32]
    ) const;

private:
    Role1MigrationLanTransportStatus mapServiceStatus(
        Role1MigrationTransportServiceStatus status
    );
    bool serviceAttemptMayBeActive() const;
    Role1MigrationTransportServiceStatus
    abandonServiceBeforePumpDestruction(uint64_t now_monotonic_ms);
    void destroyPump();
    Role1MigrationExactWritePump &freshPump();
    Role1MigrationLanServicePort &service_;
    Role1MigrationTransportWireWorkspace *shared_workspace_;
    alignas(Role1MigrationExactWritePump)
        uint8_t pump_storage_[sizeof(Role1MigrationExactWritePump)];
    Role1MigrationExactWritePump *pump_;
    bool pump_begun_;
    bool shutdown_confirmed_;
    bool pending_restart_signal_;
    bool restart_requested_;
    Role1MigrationLanTransportState state_;
    Role1MigrationLanTransportStatus status_;

    friend class ProductionLanBridge;
};

enum class Role1MigrationTlsPrimitiveDisposition : uint8_t {
    Progress = 1,
    WantRead,
    WantWrite,
    PeerCloseNotify,
    Eof,
    Failure,
};

struct Role1MigrationTlsPrimitiveResult {
    Role1MigrationTlsPrimitiveDisposition disposition;
    int64_t transferred;
};

class Role1MigrationTlsPrimitiveIo {
public:
    virtual ~Role1MigrationTlsPrimitiveIo() {}
    virtual Role1MigrationTlsPrimitiveResult writeOnce(
        const uint8_t *bytes, size_t length
    ) = 0;
    virtual Role1MigrationTlsPrimitiveResult flushLocalCloseNotify() = 0;
    virtual Role1MigrationTlsPrimitiveResult readPeerCloseNotify() = 0;
};

// Maps a single underlying TLS call to the exact-write contract and owns the
// two-phase reciprocal close state.  Peer TCP EOF is never Complete.
class StrictRole1MigrationTlsIo final
    : public Role1MigrationTlsExactWriteIo,
      public Role1MigrationTlsReciprocalCloseIo {
public:
    explicit StrictRole1MigrationTlsIo(
        Role1MigrationTlsPrimitiveIo &primitive
    );
    Role1MigrationTlsWriteResult writeRole1MigrationWireBytes(
        const uint8_t *wire_bytes,
        size_t wire_length
    ) override;
    Role1MigrationTlsCloseDisposition
    continueRole1MigrationReciprocalClose() override;
    void reset();

private:
    Role1MigrationTlsPrimitiveIo &primitive_;
    bool local_close_notify_flushed_;
};

#if defined(ARDUINO_ARCH_ESP32)
class EspRole1MigrationTlsIo final
    : public Role1MigrationTlsPrimitiveIo,
      public Role1MigrationTlsExactWriteIo,
      public Role1MigrationTlsReciprocalCloseIo {
public:
    EspRole1MigrationTlsIo();
    void bind(esp_tls_t *tls);
    void clear();
    Role1MigrationTlsPrimitiveResult writeOnce(
        const uint8_t *bytes, size_t length) override;
    Role1MigrationTlsPrimitiveResult flushLocalCloseNotify() override;
    Role1MigrationTlsPrimitiveResult readPeerCloseNotify() override;
    Role1MigrationTlsWriteResult writeRole1MigrationWireBytes(
        const uint8_t *wire_bytes, size_t wire_length) override;
    Role1MigrationTlsCloseDisposition
    continueRole1MigrationReciprocalClose() override;

private:
    esp_tls_t *tls_;
    StrictRole1MigrationTlsIo strict_;
};
#endif

} // namespace production
} // namespace rangelink
