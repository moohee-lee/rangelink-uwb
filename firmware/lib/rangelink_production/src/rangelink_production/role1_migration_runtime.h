#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/role1_migration_frames.h"
#include "rangelink_production/trusted_role1_migration_plan.h"

namespace rangelink {
namespace production {

constexpr uint64_t kRole1MigrationStreamIdleTimeoutMs = 10000;
constexpr uint64_t kRole1MigrationAbsoluteTimeoutMs = 15U * 60U * 1000U;
constexpr uint32_t kRole1MigrationMaximumImageBytes = 3U * 1024U * 1024U;

enum class Role1MigrationRuntimeState : uint8_t {
    Idle = 0,
    Freezing,
    Streaming,
    Readback,
    Publishing,
    Terminal,
    Aborted,
    Faulted,
};

enum class Role1MigrationRuntimeStatus : uint8_t {
    Ok = 0,
    Completed,
    Busy,
    InvalidArgument,
    InvalidConfiguration,
    InvalidState,
    WrongSession,
    AuthenticationRejected,
    ReplayRejected,
    DeadlineExceeded,
    ClockRegressed,
    ProtocolFault,
    ManifestRejected,
    FrozenRootRejected,
    SizeExceeded,
    ResourceLimit,
    InstallerFailure,
    PublicationFailure,
    Disconnected,
    AlreadyTerminal,
};

enum class Role1MigrationContinuationStatus : uint8_t {
    Ok = 0,
    AlreadyComplete,
    AuthenticationRejected,
    ManifestRejected,
    FrozenRootMismatch,
    InvalidState,
    PersistenceFailure,
    ResourceLimit,
    Quarantined,
};

struct Role1MigrationRuntimeConfig {
    uint64_t stream_idle_timeout_ms;
    uint64_t absolute_timeout_ms;
    uint32_t maximum_image_bytes;
    uint16_t maximum_chunk_bytes;

    static Role1MigrationRuntimeConfig secureDefaults();
};

// A value projection made only after TLS Hello, controller-proof verification and
// the mandatory snapshot have completed.  Possessing this copy is not itself
// authorization: the continuation must compare it with the still-live local
// LAN/controller authority while freezing the current protected root.
struct Role1MigrationAuthenticatedSessionBinding {
    core::FixedBytes<16> board_id;
    core::FixedBytes<16> pairing_credential_id;
    uint32_t credential_key_id;
    uint64_t credential_epoch;
    uint64_t session_serial;
    core::FixedBytes<16> session_nonce;
};

enum class Role1MigrationCompletionProvenance : uint8_t {
    Streamed = 1,
    FullReadbackRecovery = 2,
    PreviouslyCompleted = 3,
};

constexpr bool role1MigrationRecoveredFromFullReadback(
    Role1MigrationCompletionProvenance provenance
) {
    return provenance ==
        Role1MigrationCompletionProvenance::FullReadbackRecovery;
}

struct Role1MigrationTerminalResult {
    Role1MigrationRuntimeStatus status;
    core::RequestId operation_id;
    uint32_t expected_image_bytes;
    uint32_t received_image_bytes;
    Role1MigrationCompletionProvenance completion_provenance;
    // Compatibility projection for existing controllers.  Producers and the
    // serializer must derive it from completion_provenance; it is never an
    // independent recovery claim.
    bool recovered_from_full_readback;
};

// Narrow local authority boundary.  Implementations retain all raw stores and
// scratch leases.  No flash handle, root digest, mutation permit or store is
// returned to the transport.  derive... must authenticate the exact live
// binding, freeze normal writers and derive every non-manifest plan field from
// fresh local evidence.  publish... must synchronously consume the owner's
// one-shot full-readback evidence before reporting success.
class Role1MigrationLocalContinuation {
public:
    virtual ~Role1MigrationLocalContinuation() {}
    virtual Role1MigrationContinuationStatus deriveSignedRescueInstallPlan(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id,
        const OtaManifestV2 &signed_manifest,
        Role1RescueInstallPlan &output
    ) = 0;
    // Runs before recovery readback or the first flash mutation.  The local
    // owner must durably checkpoint and consume the compatibility terminal
    // while both compatibility images are still intact.  Returning Ok means
    // the journal is exact logical NONE and retry is restart-safe.
    virtual Role1MigrationContinuationStatus prepareRescueInstallPublication(
        const core::RequestId &operation_id,
        ProductionRole1MigrationPlanOwner &owner
    ) = 0;
    virtual Role1MigrationContinuationStatus publishVerifiedRescueInstall(
        const core::RequestId &operation_id,
        ProductionRole1MigrationPlanOwner &owner
    ) = 0;
    // Called at most once for an attempt that entered Freezing and did not
    // publish a terminal success.  It cleans volatile authority/scratch state;
    // it must not reopen normal writers after compatibility-terminal
    // checkpointing or flash mutation began.
    virtual void abortRole1Migration(
        const core::RequestId &operation_id
    ) = 0;
};

class ProductionRole1MigrationRuntimeFacade final {
public:
    ProductionRole1MigrationRuntimeFacade(
        ProductionRole1MigrationPlanOwner &owner,
        Role1MigrationLocalContinuation &continuation,
        const Role1MigrationRuntimeConfig &config =
            Role1MigrationRuntimeConfig::secureDefaults()
    );
    ~ProductionRole1MigrationRuntimeFacade();
    ProductionRole1MigrationRuntimeFacade(
        const ProductionRole1MigrationRuntimeFacade &) = delete;
    ProductionRole1MigrationRuntimeFacade &operator=(
        const ProductionRole1MigrationRuntimeFacade &) = delete;

    Role1MigrationRuntimeStatus openAuthenticated(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id,
        const uint8_t *encoded_signed_manifest,
        size_t encoded_signed_manifest_length,
        uint64_t now_ms
    );
    Role1MigrationRuntimeStatus receiveAuthenticatedBytes(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const uint8_t *bytes,
        size_t length,
        uint64_t now_ms,
        size_t &consumed
    );
    Role1MigrationRuntimeStatus disconnectAuthenticated(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        uint64_t now_ms
    );
    Role1MigrationRuntimeStatus tick(uint64_t now_ms);

    Role1MigrationRuntimeState state() const;
    Role1MigrationRuntimeStatus status() const;
    uint32_t expectedSequence() const;
    uint32_t receivedImageBytes() const;
    // Exact projection of the installer-owned phase-12 restart latch.  Once
    // true, no new authenticated attempt may be admitted in this boot.
    bool recoveryRestartRequired() const;
    bool terminalResult(Role1MigrationTerminalResult &output) const;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_MIGRATION_RUNTIME_STANDALONE)
    bool volatileBuffersZeroizedForTesting() const;
#endif

private:
    bool configValid() const;
    bool structurallyValid(
        const Role1MigrationAuthenticatedSessionBinding &binding
    ) const;
    bool hashSessionBinding(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        uint8_t output[32]
    ) const;
    bool sameActiveSession(
        const Role1MigrationAuthenticatedSessionBinding &binding
    ) const;
    Role1MigrationRuntimeStatus prepareAttempt(
        const uint8_t session_digest[32],
        const core::RequestId &operation_id,
        uint64_t now_ms
    );
    Role1MigrationRuntimeStatus consumeFrame(
        const Role1MigrationFrameView &frame,
        bool has_trailing_input,
        uint64_t now_ms
    );
    Role1MigrationRuntimeStatus publish(bool recovered_from_readback);
    Role1MigrationRuntimeStatus failAttempt(
        Role1MigrationRuntimeStatus status,
        Role1MigrationRuntimeState terminal_state
    );
    void abortAttemptOnce();
    void clearVolatileAttempt();
    void recordTerminal(
        Role1MigrationRuntimeStatus status,
        Role1MigrationCompletionProvenance provenance
    );
    Role1MigrationRuntimeStatus mapContinuationStatus(
        Role1MigrationContinuationStatus status,
        bool publication
    ) const;
    Role1MigrationRuntimeStatus mapInstallerStatus(
        PlatformRole1RescueInstallerStatus status
    ) const;

    ProductionRole1MigrationPlanOwner &owner_;
    Role1MigrationLocalContinuation &continuation_;
    Role1MigrationRuntimeConfig config_;
    Role1MigrationFrameParser parser_;
    Role1MigrationRuntimeState state_;
    Role1MigrationRuntimeStatus status_;
    core::RequestId operation_id_;
    uint8_t active_session_digest_[32];
    uint8_t terminal_session_digest_[32];
    core::RequestId terminal_operation_id_;
    uint32_t expected_sequence_;
    uint32_t expected_image_bytes_;
    uint32_t received_image_bytes_;
    uint64_t absolute_deadline_ms_;
    uint64_t idle_deadline_ms_;
    uint64_t last_now_ms_;
    bool clock_observed_;
    bool continuation_entered_;
    bool artifact_owned_;
    bool abort_issued_;
    bool terminal_result_valid_;
    Role1MigrationTerminalResult terminal_result_;
};

} // namespace production
} // namespace rangelink
