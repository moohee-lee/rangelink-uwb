#pragma once

#include <stdint.h>

#include "rangelink_production/lan_protocol.h"
#include "rangelink_production/controller_rotation.h"
#include "rangelink_production/persistent_state.h"

namespace rangelink {
namespace production {

struct Role1MigrationAuthenticatedSessionBinding;
struct Role1MigrationTransportCampaignBinding;
enum class Role1MaintenanceIngressPlane : uint8_t;

constexpr uint64_t kPairingClaimMaximumWindowMs = 120000;
constexpr uint8_t kPairingClaimMaximumFailures = 5;

struct PairingClaimResult {
    core::FixedBytes<16> pairing_credential_id;
    uint8_t pairing_token[32];
    uint32_t key_id;
    uint64_t board_epoch;
    uint64_t credential_generation;
    uint64_t claimed_at_ms;
    bool has_lan_resume;
    uint8_t lan_protocol_minor;
    uint64_t receipt_epoch;
    uint64_t receipt_generation;
};

// Production boards with an independent authority journal must commit a
// physical replacement through that journal before returning its token.
class PairingReplacementCommitter {
public:
    virtual ~PairingReplacementCommitter() {}
    virtual bool commitPairingReplacement(const PersistentPairing &candidate) = 0;
};

enum class LanReplayDisposition : uint8_t {
    NewRequest = 0,
    CachedDuplicate,
    SequenceConflict,
    OutOfOrder,
    Replay,
    WrongEpoch,
    Invalid,
};

struct CachedLanResult {
    uint16_t response_kind;
    uint64_t result_generation;
};

class PairingClaimController {
public:
    PairingClaimController();

    // These methods must be called by the single production state-owner task.
    // Factory claim installation cannot replace an active credential.
    LanStatus installClaimCode(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store,
        const core::FixedBytes<16> &public_credential_id,
        const uint8_t claim_code[16]
    );
    // Successful physical Wi-Fi setup opens initial registration only.
    // Existing ownership needs the distinct explicit re-pairing gesture.
    LanStatus openInitialClaimWindow(
        const PersistentState &state,
        uint64_t now_monotonic_ms,
        uint64_t duration_ms
    );
    // Explicit seven-second gesture. Opening preserves the current controller;
    // only a new, code-free claim within this window can replace it.
    LanStatus openRepairingWindow(const PersistentState &state,
        uint64_t now_monotonic_ms, uint64_t duration_ms);
    void closePhysicalWindow();
    bool windowOpen(uint64_t now_monotonic_ms) const;
    uint8_t failedAttempts() const;

    LanStatus claim(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store,
        const PairingClaimRequest &request,
        uint64_t now_monotonic_ms,
        uint64_t now_epoch_ms,
        PairingClaimResult &output,
        PairingReplacementCommitter *replacement_committer = nullptr
    );
    // One-use physical claim while no operational clock exists.
    // The physical monotonic window authorizes button mode; legacy label mode
    // additionally authenticates the unused factory claim.
    // The echoed client timestamp is response metadata, never a trusted clock;
    // a fresh proof-authenticated controller Hello must establish that later.
    LanStatus claimPhysicalBootstrap(
        PersistentState &state, AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store, const LanEnvelope &envelope,
        uint64_t now_monotonic_ms,
        PairingClaimResult &output,
        PairingReplacementCommitter *replacement_committer = nullptr);

private:
    bool window_open_;
    uint64_t window_expires_at_monotonic_ms_;
    uint8_t failed_attempts_;
    bool replacement_window_;
    uint64_t replacement_generation_;

    LanStatus failedAuthentication();
};

LanStatus authenticateHelloRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const HelloRequest &request,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    uint8_t canonical_payload_hash[32]
);

LanStatus authenticateControllerRotationRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const LanControllerRotationRequest &request,
    const ControllerCredentialAuthority &authority,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    ControllerChallengeBinding &binding
);
LanStatus authenticateTlsIdentityRotationRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const LanTlsIdentityRotationRequest &request,
    const ControllerCredentialAuthority &authority,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    ControllerChallengeBinding &binding
);

// Read-only sticky-maintenance authentication.  The caller supplies the
// exact journal cursor and prior session serial; successful authentication
// derives the only permitted next serial.  No v4 replay/result field is
// consumed here because beginFreshAttempt() is the durable inbound owner.
LanStatus authenticateMigrationResumeRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const LanMigrationResumeRequest &request,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    const Role1MigrationTransportCampaignBinding &campaign,
    Role1MaintenanceIngressPlane ingress_plane,
    uint64_t expected_receive_sequence,
    uint64_t previous_session_serial,
    Role1MigrationAuthenticatedSessionBinding &binding,
    uint8_t canonical_payload_hash[32]
);

// Direct maintenance-plane admission. These first-record authenticators do
// not establish or alter an application LAN minor/session and do not touch
// its replay floor. The purpose-specific migration/cutover journals own the
// admitted sequence and result authority before any response is emitted.
LanStatus authenticateMigrationOpenRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const LanMigrationOpenRequest &request,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    Role1MigrationAuthenticatedSessionBinding &binding,
    uint8_t canonical_request_hash[32]
);

LanStatus authenticateMigrationCutoverRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const LanMigrationCutoverRequest &request,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    Role1MigrationAuthenticatedSessionBinding &binding,
    uint8_t canonical_request_hash[32]
);

LanReplayDisposition inspectLanReplay(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const uint8_t canonical_payload_hash[32],
    CachedLanResult &cached
);

// The caller has already completed bounded hello schema parsing, exact-wire
// controller-proof authentication, negotiated-minor validation, and freshness
// validation. This
// final replay-layer gate rejects control sequence zero, saturation, identity
// drift, and any messageId still owned by the bounded prior-result cache.
bool canRecoverAuthenticatedLanHelloGap(
    const PersistentState &state,
    const LanEnvelope &envelope
);

LanStatus recordLanResult(
    PersistentState &state,
    const LanEnvelope &envelope,
    const uint8_t canonical_payload_hash[32],
    uint16_t response_kind,
    uint64_t result_generation
);

} // namespace production
} // namespace rangelink
