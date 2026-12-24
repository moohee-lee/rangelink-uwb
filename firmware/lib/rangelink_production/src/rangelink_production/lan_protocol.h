#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/signed_ota.h"
#include "rangelink_production/owner_recovery.h"
#include "rangelink_production/tls_identity_package.h"
#include "protocol_contract.hpp"

namespace rangelink {
namespace production {

// The 64 KiB legacy message bound remains the outbound serialization ceiling.
// Production inbound requests are a much smaller closed schema.  The exact
// compact-JSON maxima below use every schema field at its maximum encoded
// width (including the 256-byte base64url OTA manifest).  Field order cannot
// change a JSON object's byte count and every string alphabet is escape-free.
constexpr size_t kLanMaximumMessageBytes = 65536;
constexpr size_t kProductionLanInboundFrameBytes = 4096;
constexpr size_t kProductionLanPairingClaimMaximumBytes = 549;
constexpr size_t kProductionLanHelloMaximumBytes = 615;
constexpr size_t kProductionLanHelloRangeMaximumBytes =
    rangelink::protocol::kLanMaxCanonicalHelloRequestMinor0Bytes;
constexpr size_t kProductionLanHelloV21MaximumBytes =
    rangelink::protocol::kLanMaxCanonicalHelloRequestMinor1Bytes;
constexpr size_t kProductionLanRegistrationDecisionMaximumBytes = 717;
constexpr size_t kProductionLanThresholdSetMaximumBytes = 709;
constexpr size_t kProductionLanMigrationOpenMaximumBytes = 1049;
constexpr size_t kProductionLanMigrationResumeMaximumBytes = 1051;
constexpr size_t kProductionLanMigrationCutoverMaximumBytes = 1063;
static_assert(kProductionLanMigrationOpenMaximumBytes ==
                  rangelink::protocol::
                      kLanMaxCanonicalAuthenticatedMigrationOpenBytes &&
              kProductionLanMigrationResumeMaximumBytes ==
                  rangelink::protocol::
                      kLanMaxCanonicalAuthenticatedMigrationResumeBytes &&
              kProductionLanMigrationCutoverMaximumBytes ==
                  rangelink::protocol::
                      kLanMaxCanonicalAuthenticatedMigrationCutoverBytes,
              "maintenance frame maxima drifted from generated contract");
constexpr size_t kProductionLanCanonicalInboundMaximumBytes =
    kProductionLanHelloV21MaximumBytes;
static_assert(kProductionLanInboundFrameBytes == 4096,
              "production LAN inbound arena is a sealed 4 KiB contract");
static_assert(kProductionLanCanonicalInboundMaximumBytes <=
                  kProductionLanInboundFrameBytes,
              "every canonical production inbound request must fit RX");
constexpr uint64_t kLanMaximumClockSkewMs = 120000;
constexpr size_t kProductionLanMaximumReconcileIntents =
    rangelink::protocol::kLanMaxReconcileIntents;
static_assert(kProductionLanMaximumReconcileIntents == 8,
              "LAN receipt WAL and protocol capacity must remain equal");

enum class LanMessageType : uint8_t {
    PairingClaimRequest = 0,
    PairingClaimResult,
    HelloRequest,
    HelloResult,
    Snapshot,
    RegistrationPending,
    RegistrationDecision,
    RegistrationResult,
    ThresholdSet,
    ThresholdResult,
    RangingSample,
    PresenceChanged,
    Heartbeat,
    Ack,
    Error,
    ControllerRotatePrepare,
    ControllerRotatePrepareResult,
    ControllerRotateProve,
    ControllerRotateProveResult,
    ControllerRotateCommit,
    ControllerRotateCommitResult,
    OwnerRecoveryChallenge,
    OwnerRecoveryChallengeResult,
    OwnerRecoveryAuthorize,
    OwnerRecoveryAuthorizeResult,
    TlsRotateStage,
    TlsRotateStageResult,
    TlsRotateProbe,
    TlsRotateProbeResult,
    TlsRotateActivate,
    TlsRotateActivateResult,
    TlsRotateFinalize,
    TlsRotateFinalizeResult,
    MigrationResume,
    MigrationOpen,
    MigrationReady,
    MigrationResult,
    // Fresh, post-migration authenticated request that durably binds the
    // release-selected V5Operational manifest before role-1 parking begins.
    MigrationCutover,
    MigrationCutoverResult,
    // Append-only: existing persisted message-type values must not change.
    RangingBatch,
    PairingButtonRequest,
};

enum class LanStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    ResourceLimit,
    MalformedJson,
    InvalidUtf8,
    DuplicateField,
    MissingField,
    InvalidField,
    UnsupportedVersion,
    UnsupportedMessage,
    InvalidBase64Url,
    InvalidUuid,
    IntegerOverflow,
    Expired,
    ClockSkew,
    ForbiddenSecretField,
    AuthenticationFailure,
    Replay,
    OutOfOrder,
    IdempotencyConflict,
    PhysicalWindowClosed,
    RateLimited,
    AlreadyConsumed,
    PersistenceFailure,
    RandomFailure,
    NotFound,
    InvalidState,
    Forbidden,
    CryptoFailure,
};

enum class ProductionLanInboundStatus : uint8_t {
    NeedMore = 0,
    FrameReady,
    InvalidLength,
    InvalidState,
};

// Allocation-free length-prefix receiver used by the ESP TLS bridge.  The
// containing bridge Impl is allocated from INTERNAL RAM before its listener
// starts, so this embedded arena can never fall back to PSRAM or fragment the
// heap on unauthenticated input.  A Lease is the sole body alias; its release
// scrubs the complete arena before another frame may be received.
class ProductionLanInboundFrame final {
public:
    struct WritableRegion {
        uint8_t *data;
        size_t capacity;

        bool valid() const { return data != nullptr && capacity != 0; }
    };

    class Lease final {
    public:
        Lease();
        ~Lease();
        Lease(const Lease &) = delete;
        Lease &operator=(const Lease &) = delete;
        Lease(Lease &&other) noexcept;
        Lease &operator=(Lease &&other) noexcept;

        bool valid() const;
        const uint8_t *data() const;
        size_t size() const;
        void reset();

    private:
        Lease(
            ProductionLanInboundFrame *owner,
            const uint8_t *data,
            size_t size
        );

        ProductionLanInboundFrame *owner_;
        const uint8_t *data_;
        size_t size_;

        friend class ProductionLanInboundFrame;
    };

    ProductionLanInboundFrame();
    ~ProductionLanInboundFrame();
    ProductionLanInboundFrame(const ProductionLanInboundFrame &) = delete;
    ProductionLanInboundFrame &operator=(
        const ProductionLanInboundFrame &) = delete;
    ProductionLanInboundFrame(ProductionLanInboundFrame &&) = delete;
    ProductionLanInboundFrame &operator=(
        ProductionLanInboundFrame &&) = delete;

    WritableRegion writable();
    ProductionLanInboundStatus commit(size_t count);
    Lease acquire();
    void clear();

    bool receiving() const;
    bool processing() const;
    bool idle() const;

private:
    enum class State : uint8_t {
        Header = 0,
        Body,
        Ready,
        Processing,
    };

    void release(const uint8_t *expected);
    void scrubAndReset();

    uint8_t header_[4];
    alignas(max_align_t) uint8_t body_[kProductionLanInboundFrameBytes];
    size_t header_read_;
    size_t body_expected_;
    size_t body_read_;
    State state_;
    bool clear_requested_;
};

struct JsonSlice {
    const uint8_t *data;
    size_t length;
};

struct LanEnvelope {
    uint8_t protocol_major;
    uint8_t protocol_minor;
    LanMessageType type;
    core::RequestId message_id;
    bool has_correlation_id;
    core::RequestId correlation_id;
    core::FixedBytes<16> board_id;
    core::FixedBytes<16> pairing_credential_id;
    uint32_t key_id;
    uint64_t epoch;
    uint64_t sequence;
    core::FixedBytes<16> session_nonce;
    uint64_t sent_at_ms;
    uint64_t expires_at_ms;
    JsonSlice payload;
};

struct PairingClaimRequest {
    bool physical_button;
    core::FixedBytes<16> pairing_credential_id;
    uint8_t claim_code[16];
    core::FixedBytes<16> challenge_nonce;
};

struct LanSupportedProtocol {
    bool range_form;
    uint8_t major;
    uint8_t baseline_minor;
    uint8_t maximum_minor;
};

enum class LanReconcileOperationType : uint8_t {
    RegistrationDecision = 1,
    ThresholdSet = 2,
};

struct LanReconcileIntent {
    LanReconcileOperationType operation_type;
    core::RequestId operation_id;
    uint8_t operation_hash[32];
};

struct HelloRequest {
    core::FixedBytes<16> pairing_credential_id;
    uint8_t controller_proof[32];
    JsonSlice controller_proof_value;
    core::FixedBytes<16> challenge_nonce;
    LanSupportedProtocol supported_protocol;
    bool has_upgrade_transition;
    core::RequestId transition_id;
    uint8_t transition_hash[32];
    uint64_t controller_epoch;
    uint64_t controller_generation;
    uint32_t credential_generation;
    bool has_receipt_reconciliation;
    uint64_t receipt_epoch;
    uint64_t acknowledged_receipt_generation;
    uint8_t reconcile_intent_count;
    LanReconcileIntent
        reconcile_intents[kProductionLanMaximumReconcileIntents];
};

struct LanControllerRotationRequest {
    core::FixedBytes<16> proof_credential_id;
    uint8_t controller_proof[32];
    JsonSlice controller_proof_value;
    core::FixedBytes<16> challenge_nonce;
    core::RequestId rotation_id;
    uint8_t rotation_hash[32];
    bool has_candidate;
    core::FixedBytes<16> candidate_credential_id;
    uint32_t candidate_key_id;
    uint64_t candidate_generation;
};

struct LanOwnerRecoveryChallengeRequest {
    core::FixedBytes<16> challenge_request_nonce;
};

struct LanOwnerRecoveryAuthorizeRequest {
    OwnerRecoveryRequest request;
};

struct LanTlsIdentityRotationRequest {
    core::FixedBytes<16> proof_credential_id;
    uint8_t controller_proof[32];
    JsonSlice controller_proof_value;
    core::FixedBytes<16> challenge_nonce;
    TlsIdentityWrappedCredential wrapped;
    uint64_t deadline_epoch_ms;
};

enum class LanRegistrationAction : uint8_t {
    Approve = 0,
    Reject,
    Revoke,
    Delete,
};
static_assert(static_cast<uint8_t>(LanRegistrationAction::Approve) ==
                  rangelink::protocol::kLanDecisionActionApprove &&
              static_cast<uint8_t>(LanRegistrationAction::Reject) ==
                  rangelink::protocol::kLanDecisionActionReject &&
              static_cast<uint8_t>(LanRegistrationAction::Revoke) ==
                  rangelink::protocol::kLanDecisionActionRevoke &&
              static_cast<uint8_t>(LanRegistrationAction::Delete) ==
                  rangelink::protocol::kLanDecisionActionDelete,
              "generated LAN decision action codes drifted");

struct LanRegistrationDecisionRequest {
    core::RequestId record_id;
    core::RequestId decision_id;
    core::FixedBytes<16> registration_id;
    core::DeviceId device_id;
    LanRegistrationAction action;
    uint64_t expected_status_generation;
    uint64_t policy_revision;
};

struct LanThresholdSetRequest {
    core::RequestId record_id;
    core::RequestId request_id;
    core::FixedBytes<16> registration_id;
    core::DeviceId device_id;
    uint32_t threshold_mm;
    uint64_t expected_status_generation;
    uint64_t policy_revision;
};

// Authenticated control-plane request that changes the current TLS socket
// from framed JSON into the bounded role-1 rescue image stream.  message_id is
// the per-connection attempt operation; campaign_operation_id remains stable
// across a reboot/reconnect and the transport journal rejects every manifest
// change for that campaign.
struct LanMigrationOpenRequest {
    core::FixedBytes<16> pairing_credential_id;
    uint8_t controller_proof[32];
    JsonSlice controller_proof_value;
    core::FixedBytes<16> challenge_nonce;
    uint32_t credential_generation;
    core::RequestId campaign_operation_id;
    core::RequestId attempt_operation_id;
    uint8_t signed_manifest[kOtaManifestV2Bytes];
};

// Sticky maintenance reconnect authentication.  Unlike a normal Hello this
// carries the immutable campaign plus a fresh attempt operation before the
// board emits any journal-sequenced response.  The board must send a fresh
// authoritative snapshot, then open the attempt at image offset zero.
struct LanMigrationResumeRequest {
    core::FixedBytes<16> pairing_credential_id;
    uint8_t controller_proof[32];
    JsonSlice controller_proof_value;
    core::FixedBytes<16> challenge_nonce;
    uint32_t credential_generation;
    core::RequestId campaign_operation_id;
    core::RequestId attempt_operation_id;
    uint8_t signed_manifest[kOtaManifestV2Bytes];
};

// This payload is deliberately a different manifest domain from
// migration.open/resume.  Those messages carry the role-2 rescue-migrator
// artifact; this message carries the role-3 V5Operational artifact.
struct LanMigrationCutoverRequest {
    core::FixedBytes<16> pairing_credential_id;
    uint8_t controller_proof[32];
    JsonSlice controller_proof_value;
    core::FixedBytes<16> challenge_nonce;
    uint32_t credential_generation;
    core::RequestId campaign_operation_id;
    core::RequestId attempt_operation_id;
    uint8_t signed_operational_manifest[kOtaManifestV2Bytes];
};

LanStatus parseLanEnvelope(const uint8_t *json, size_t length, LanEnvelope &output);
LanStatus validateLanSecretFieldPlacement(const LanEnvelope &envelope);
LanStatus validateLanFreshness(
    const LanEnvelope &envelope,
    uint64_t now_ms,
    uint64_t maximum_clock_skew_ms = kLanMaximumClockSkewMs
);
LanStatus parsePairingClaimRequest(
    const LanEnvelope &envelope,
    PairingClaimRequest &output
);
LanStatus parseHelloRequest(const LanEnvelope &envelope, HelloRequest &output);
LanStatus parseControllerRotationRequest(
    const LanEnvelope &envelope,
    LanControllerRotationRequest &output
);
LanStatus parseOwnerRecoveryChallengeRequest(
    const LanEnvelope &envelope,
    LanOwnerRecoveryChallengeRequest &output
);
LanStatus parseOwnerRecoveryAuthorizeRequest(
    const LanEnvelope &envelope,
    LanOwnerRecoveryAuthorizeRequest &output
);
LanStatus parseTlsIdentityRotationRequest(
    const LanEnvelope &envelope,
    LanTlsIdentityRotationRequest &output
);
LanStatus parseRegistrationDecisionRequest(
    const LanEnvelope &envelope,
    LanRegistrationDecisionRequest &output
);
LanStatus parseThresholdSetRequest(
    const LanEnvelope &envelope,
    LanThresholdSetRequest &output
);
LanStatus parseMigrationOpenRequest(
    const LanEnvelope &envelope,
    LanMigrationOpenRequest &output
);
LanStatus parseMigrationResumeRequest(
    const LanEnvelope &envelope,
    LanMigrationResumeRequest &output
);
LanStatus parseMigrationCutoverRequest(
    const LanEnvelope &envelope,
    LanMigrationCutoverRequest &output
);

LanStatus decodeBase64UrlExact(
    const char *encoded,
    size_t encoded_length,
    uint8_t *output,
    size_t output_length
);
LanStatus decodeBase64UrlBounded(
    const char *encoded,
    size_t encoded_length,
    uint8_t *output,
    size_t output_capacity,
    size_t &output_length
);
LanStatus decodeLowercaseUuid(const char *text, size_t length, core::RequestId &output);
LanStatus encodeBase64UrlExact(
    const uint8_t *input,
    size_t input_length,
    char *output,
    size_t output_capacity,
    size_t &output_length
);
LanStatus formatLowercaseUuid(
    const core::RequestId &value,
    char output[37]
);

LanStatus hashHelloPayloadCanonical(
    const HelloRequest &request,
    uint8_t output[32]
);

LanStatus hashLanUpgradeTransitionCanonical(
    const LanEnvelope &envelope,
    const HelloRequest &request,
    uint8_t output[32]
);
LanStatus hashRegistrationDecisionPayloadCanonical(
    const LanRegistrationDecisionRequest &request,
    uint8_t output[32]
);
LanStatus hashThresholdSetPayloadCanonical(
    const LanThresholdSetRequest &request,
    uint8_t output[32]
);
LanStatus hashMigrationOpenPayloadCanonical(
    const LanEnvelope &envelope,
    const LanMigrationOpenRequest &request,
    uint8_t output[32]
);
LanStatus hashMigrationResumePayloadCanonical(
    const LanEnvelope &envelope,
    const LanMigrationResumeRequest &request,
    uint8_t output[32]
);
LanStatus hashMigrationCutoverPayloadCanonical(
    const LanEnvelope &envelope,
    const LanMigrationCutoverRequest &request,
    uint8_t output[32]
);
LanStatus makeLanReplayFingerprint(
    const LanEnvelope &envelope,
    const uint8_t canonical_payload_hash[32],
    core::MessageFingerprint &output
);

} // namespace production
} // namespace rangelink
