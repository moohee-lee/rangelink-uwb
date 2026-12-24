#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/signed_ota.h"

namespace rangelink {
namespace production {

class AtomicMigrationAuthorityStore;
class ProductionRescueOtaAuthenticator;
class ProductionRescueOtaInstaller;
class RescueOtaSession;

constexpr uint8_t kRescueOtaSessionProtocolVersion = 1;
constexpr size_t kRescueOtaSessionFrameHeaderBytes = 16;
constexpr size_t kRescueOtaSessionMaximumFramePayloadBytes = 4096;
constexpr size_t kRescueOtaSessionNonceBytes = 32;
constexpr size_t kRescueOtaSessionRatePeerCapacity = 8;
constexpr char kRescueOtaDiscoveryServiceType[] =
    "_rangelink-rescue._tcp";

enum class RescueOtaSessionFrameType : uint8_t {
    Manifest = 1,
    ImageChunk = 2,
    Finish = 3,
};

enum class RescueOtaSessionState : uint8_t {
    Disabled = 0,
    Listening,
    TlsHandshake,
    AwaitingAuthentication,
    AwaitingManifest,
    AwaitingManifestAuthorization,
    Streaming,
    AwaitingTerminalEvidence,
    Completed,
    Faulted,
    Expired,
};

enum class RescueOtaSessionStatus : uint8_t {
    Ok = 0,
    Completed,
    Busy,
    NotArmed,
    InvalidArgument,
    InvalidConfiguration,
    InvalidState,
    WrongClient,
    RateLimited,
    NotAvailable,
    AdmissionRejected,
    AuthenticationRejected,
    DeadlineExceeded,
    ClockRegressed,
    ProtocolFault,
    ManifestRejected,
    ManifestAuthorizationRejected,
    TerminalEvidenceRejected,
    SizeExceeded,
    ResourceLimit,
    InstallerFailure,
    Disconnected,
    AlreadyTerminal,
};

enum class RescueOtaDisconnectReason : uint8_t {
    PeerClosed = 0,
    TlsFailure,
    AuthenticationFailure,
    TransportFailure,
};

enum class RescueOtaInstallerStatus : uint8_t {
    Ok = 0,
    Rejected,
    IoFailure,
    ResourceLimit,
};

struct RescueOtaSessionConfig {
    uint64_t handshake_timeout_ms;
    uint64_t authentication_timeout_ms;
    uint64_t manifest_timeout_ms;
    uint64_t manifest_authorization_timeout_ms;
    uint64_t stream_idle_timeout_ms;
    uint64_t terminal_evidence_timeout_ms;
    uint64_t absolute_timeout_ms;
    uint64_t peer_cooldown_ms;
    uint64_t global_failure_window_ms;
    uint32_t maximum_image_bytes;
    uint16_t maximum_chunk_bytes;
    uint8_t peer_failure_limit;
    uint8_t global_failure_limit;
    bool publish_discovery_hint;

    static RescueOtaSessionConfig secureDefaults();
};

// Exact authority-selected context. Possessing this value is not authorization:
// only an authority friend may seal it into the one-shot admission below.
struct RescueOtaSessionBinding {
    uint64_t authority_serial;
    uint64_t board_epoch;
    uint64_t boot_session_nonce;
    uint64_t credential_epoch;
    uint64_t credential_generation;
    uint32_t credential_key_id;
    uint64_t maintenance_intent_generation;
    uint64_t rescue_software_version;
    uint64_t intended_target_software_version;
    uint64_t frozen_state_generation;
    uint32_t exact_secure_version;
    OtaPartition running_rescue_partition;
    uint32_t running_rescue_partition_address;
    uint32_t running_rescue_partition_size;
    OtaPartition target_partition;
    uint32_t target_partition_address;
    uint32_t target_partition_size;
    uint32_t intended_target_image_size;
    OtaImageRole intended_target_role;
    uint16_t intended_reader_abi;
    uint16_t intended_writer_schema;
    uint32_t intended_readable_schema_mask;
    uint16_t intended_journal_abi;
    uint16_t intended_authority_abi;
    uint32_t intended_feature_mask;
    uint8_t board_id[16];
    uint8_t product_id[16];
    uint8_t rescue_image_digest[32];
    uint8_t frozen_state_root[32];
    uint8_t discovery_scope_hash[32];
    uint8_t product_ca_spki_digest[32];
    uint8_t tls_uri_san_digest[32];
    uint8_t controller_credential_id[16];
    // Exact PersistentPairing::token_verifier. This is the board-scoped
    // controller proof key. Role-2 wire v3 uses it only as an HMAC key and
    // never accepts or transmits the predecessor raw pairing token.
    uint8_t controller_token_verifier[32];
    uint8_t ota_public_key_digest[32];
    uint8_t intended_target_image_digest[32];
    uint8_t intended_verified_manifest_digest[32];
    bool production_hardware_lockdown_complete;
};

// Safe-to-publish rescue-only TXT material. It deliberately omits alias, full
// board ID, address, credentials, keys, and admission serial. It is a hint for
// rediscovery after DHCP changes and is never sufficient to authorize upload.
struct RescueOtaDiscoveryHint {
    uint8_t protocol_version;
    uint64_t maintenance_intent_generation;
    uint8_t board_scope_hash[32];
};

// Canonical facts attested by the TLS/challenge authenticator before it seals a
// RescueOtaAuthenticatedSession. Raw values remain non-authoritative.
struct RescueOtaAuthenticatedSessionClaims {
    uint64_t authority_serial;
    uint64_t board_epoch;
    uint64_t credential_epoch;
    uint64_t credential_generation;
    uint32_t credential_key_id;
    uint64_t maintenance_intent_generation;
    uint64_t boot_session_nonce;
    uint64_t client_id;
    uint64_t issued_at_ms;
    uint64_t expires_at_ms;
    uint32_t resolved_peer_ipv4;
    uint8_t tls_board_id[16];
    uint8_t discovery_scope_hash[32];
    uint8_t product_ca_spki_digest[32];
    uint8_t tls_uri_san_digest[32];
    uint8_t controller_credential_id[16];
    uint8_t controller_token_verifier[32];
    uint8_t challenge_nonce[kRescueOtaSessionNonceBytes];
    uint8_t tls_transcript_digest[32];
    uint8_t tls_session_nonce[32];
    uint8_t frozen_state_root[32];
};

struct RescueOtaTlsChannelClaims {
    uint64_t client_id;
    uint32_t resolved_peer_ipv4;
    uint8_t tls_board_id[16];
    uint8_t product_ca_spki_digest[32];
    uint8_t tls_uri_san_digest[32];
    uint8_t tls_transcript_digest[32];
    uint8_t tls_session_nonce[32];
};

// Opaque proof of the exact TLS channel after product-CA and URI-SAN checks.
// It is consumed before application authentication and pins that later proof to
// the same transcript/session rather than merely to an IP address.
class RescueOtaTlsChannelEvidence final {
public:
    RescueOtaTlsChannelEvidence();
    ~RescueOtaTlsChannelEvidence();
    RescueOtaTlsChannelEvidence(const RescueOtaTlsChannelEvidence &) = delete;
    RescueOtaTlsChannelEvidence &operator=(
        const RescueOtaTlsChannelEvidence &) = delete;
    RescueOtaTlsChannelEvidence(RescueOtaTlsChannelEvidence &&) = delete;
    RescueOtaTlsChannelEvidence &operator=(
        RescueOtaTlsChannelEvidence &&) = delete;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
    static bool sealForTesting(
        const RescueOtaTlsChannelClaims &claims,
        RescueOtaTlsChannelEvidence &output
    );
    bool validForTesting() const;
#endif

private:
    bool seal(const RescueOtaTlsChannelClaims &claims);
    bool take(RescueOtaTlsChannelClaims &claims);
    void clear();

    bool valid_;
    RescueOtaTlsChannelClaims claims_;

    friend class ProductionRescueOtaAuthenticator;
    friend class RescueOtaSession;
};

// Future migration authority seals exactly one operational-install permit into
// this object. It cannot be copied, moved, default-promoted from bool, or passed
// as a nullable authorization value. arm() consumes it on every attempt.
class RescueOtaSessionAdmission final {
public:
    RescueOtaSessionAdmission();
    ~RescueOtaSessionAdmission();
    RescueOtaSessionAdmission(const RescueOtaSessionAdmission &) = delete;
    RescueOtaSessionAdmission &operator=(
        const RescueOtaSessionAdmission &) = delete;
    RescueOtaSessionAdmission(RescueOtaSessionAdmission &&) = delete;
    RescueOtaSessionAdmission &operator=(RescueOtaSessionAdmission &&) = delete;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
    static bool sealForTesting(
        const RescueOtaSessionBinding &binding,
        RescueOtaSessionAdmission &output
    );
    bool validForTesting() const;
#endif

private:
    using AuthorityConsumer = bool (*)(
        RescueOtaSessionAdmission &admission,
        RescueOtaSessionBinding &binding
    );

    bool seal(const RescueOtaSessionBinding &binding);
    bool take(RescueOtaSessionBinding &binding);
    void clear();

    bool valid_;
    AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    AuthorityConsumer authority_consumer_;
    RescueOtaSessionBinding binding_;

    friend class AtomicMigrationAuthorityStore;
    friend class RescueOtaSession;
};

// Produced only after the transport has completed TLS plus the challenge-bound
// client authenticator. It is tied to one client and one authority admission.
class RescueOtaAuthenticatedSession final {
public:
    RescueOtaAuthenticatedSession();
    ~RescueOtaAuthenticatedSession();
    RescueOtaAuthenticatedSession(
        const RescueOtaAuthenticatedSession &) = delete;
    RescueOtaAuthenticatedSession &operator=(
        const RescueOtaAuthenticatedSession &) = delete;
    RescueOtaAuthenticatedSession(RescueOtaAuthenticatedSession &&) = delete;
    RescueOtaAuthenticatedSession &operator=(
        RescueOtaAuthenticatedSession &&) = delete;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
    static bool sealForTesting(
        const RescueOtaAuthenticatedSessionClaims &claims,
        RescueOtaAuthenticatedSession &output
    );
    bool validForTesting() const;
#endif

private:
    bool seal(const RescueOtaAuthenticatedSessionClaims &claims);
    bool take(RescueOtaAuthenticatedSessionClaims &claims);
    void clear();

    bool valid_;
    RescueOtaAuthenticatedSessionClaims claims_;

    friend class ProductionRescueOtaAuthenticator;
    friend class RescueOtaSession;
};

// Created only by RescueOtaSession after canonical schema-v2 signature and
// context verification. The token is bound to the exact pending manifest and
// issuing session; a raw OtaStatus or bool can never start mutation.
class RescueOtaManifestAuthorization final {
public:
    RescueOtaManifestAuthorization();
    ~RescueOtaManifestAuthorization();
    RescueOtaManifestAuthorization(
        const RescueOtaManifestAuthorization &) = delete;
    RescueOtaManifestAuthorization &operator=(
        const RescueOtaManifestAuthorization &) = delete;
    RescueOtaManifestAuthorization(
        RescueOtaManifestAuthorization &&) = delete;
    RescueOtaManifestAuthorization &operator=(
        RescueOtaManifestAuthorization &&) = delete;

    // Revocation is intentionally public and idempotent. It can only remove
    // authority; minting and consuming the value remain session-private.
    void invalidate();

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
    bool validForTesting() const;
#endif

private:
    void clear();
    bool take(
        RescueOtaSession *expected_issuer,
        uint64_t expected_client_id,
        const uint8_t expected_tls_session_nonce[32],
        const uint8_t expected_challenge_nonce[32],
        uint64_t &authority_serial,
        uint64_t &boot_session_nonce,
        uint8_t manifest_digest[32],
        OtaV2VerificationContext &verification_context,
        uint8_t ota_public_key_digest[32]
    );

    bool valid_;
    RescueOtaSession *issuer_;
    uint64_t authority_serial_;
    uint64_t boot_session_nonce_;
    uint64_t client_id_;
    uint8_t manifest_digest_[32];
    uint8_t tls_session_nonce_[32];
    uint8_t challenge_nonce_[32];
    OtaV2VerificationContext verification_context_;
    uint8_t ota_public_key_digest_[32];

    friend class RescueOtaSession;
};

struct RescueOtaInstallTerminalClaims {
    uint64_t authority_serial;
    uint64_t boot_session_nonce;
    uint64_t client_id;
    OtaPartition target_partition;
    uint32_t target_partition_address;
    uint32_t target_partition_size;
    uint32_t streamed_length;
    uint32_t full_readback_length;
    uint8_t manifest_authorization_digest[32];
    uint8_t streaming_digest[32];
    uint8_t full_readback_digest[32];
    uint8_t tls_session_nonce[32];
    uint8_t challenge_nonce[32];
};

// Sealed by the dedicated installer only after exact streaming SHA, complete
// image length, and full target-partition readback have all succeeded.
class RescueOtaInstallTerminalEvidence final {
public:
    RescueOtaInstallTerminalEvidence();
    ~RescueOtaInstallTerminalEvidence();
    RescueOtaInstallTerminalEvidence(
        const RescueOtaInstallTerminalEvidence &) = delete;
    RescueOtaInstallTerminalEvidence &operator=(
        const RescueOtaInstallTerminalEvidence &) = delete;
    RescueOtaInstallTerminalEvidence(
        RescueOtaInstallTerminalEvidence &&) = delete;
    RescueOtaInstallTerminalEvidence &operator=(
        RescueOtaInstallTerminalEvidence &&) = delete;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
    static bool sealForTesting(
        const RescueOtaInstallTerminalClaims &claims,
        RescueOtaInstallTerminalEvidence &output
    );
    bool validForTesting() const;
#endif

private:
    bool seal(const RescueOtaInstallTerminalClaims &claims);
    bool take(RescueOtaInstallTerminalClaims &claims);
    void clear();

    bool valid_;
    RescueOtaInstallTerminalClaims claims_;

    friend class ProductionRescueOtaInstaller;
    friend class RescueOtaSession;
};

// Only RescueOtaSession can invoke these private virtual operations. This keeps
// transport code from bypassing the typed admission/authentication state machine
// and gives the core one unambiguous owner for begin/write/finish/abort.
class RescueOtaSessionInstaller {
public:
    virtual ~RescueOtaSessionInstaller() {}

private:
    virtual RescueOtaInstallerStatus beginInstall(
        const OtaManifestV2 &manifest,
        const RescueOtaSessionBinding &binding,
        const OtaV2VerificationContext &verification_context,
        const uint8_t verified_ota_public_key_digest[32]
    ) = 0;
    virtual RescueOtaInstallerStatus writeImage(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    ) = 0;
    virtual RescueOtaInstallerStatus endImageStream() = 0;
    virtual RescueOtaInstallerStatus commitVerifiedInstall() = 0;
    virtual void abortInstall() = 0;
    virtual void zeroizeInstallerSession() = 0;

    friend class RescueOtaSession;
};

class RescueOtaSession final {
public:
    explicit RescueOtaSession(RescueOtaSessionInstaller &installer);
    ~RescueOtaSession();
    RescueOtaSession(const RescueOtaSession &) = delete;
    RescueOtaSession &operator=(const RescueOtaSession &) = delete;
    RescueOtaSession(RescueOtaSession &&) = delete;
    RescueOtaSession &operator=(RescueOtaSession &&) = delete;

    RescueOtaSessionStatus arm(
        RescueOtaSessionAdmission &admission,
        const RescueOtaSessionConfig &config,
        uint64_t now_ms
    );
    // Production coordinator boundary: the authority token's hidden binding
    // and the separately frozen transport expectation must be exactly equal.
    // The token is consumed on every attempt, including mismatch.
    RescueOtaSessionStatus armExact(
        RescueOtaSessionAdmission &admission,
        const RescueOtaSessionBinding &expected_binding,
        const RescueOtaSessionConfig &config,
        uint64_t now_ms
    );
    RescueOtaSessionStatus openClient(
        uint64_t client_id,
        uint32_t peer_ipv4,
        uint64_t now_ms
    );
    RescueOtaSessionStatus tlsReady(
        uint64_t client_id,
        RescueOtaTlsChannelEvidence &channel,
        uint64_t now_ms
    );
    RescueOtaSessionStatus acceptAuthenticatedSession(
        uint64_t client_id,
        RescueOtaAuthenticatedSession &authenticated,
        uint64_t now_ms
    );
    RescueOtaSessionStatus receiveBytes(
        uint64_t client_id,
        const uint8_t *bytes,
        size_t length,
        uint64_t now_ms
    );
    RescueOtaSessionStatus verifyPendingManifestAuthorization(
        uint64_t client_id,
        const OtaV2VerificationContext &context,
        RescueOtaManifestAuthorization &output,
        uint64_t now_ms
    );
    RescueOtaSessionStatus beginAuthorizedInstall(
        uint64_t client_id,
        RescueOtaManifestAuthorization &authorization,
        uint64_t now_ms
    );
    RescueOtaSessionStatus completeWithTerminalEvidence(
        uint64_t client_id,
        RescueOtaInstallTerminalEvidence &evidence,
        uint64_t now_ms
    );
    RescueOtaSessionStatus disconnect(
        uint64_t client_id,
        RescueOtaDisconnectReason reason,
        uint64_t now_ms
    );
    RescueOtaSessionStatus tick(uint64_t now_ms);
    void shutdown();

    RescueOtaSessionState state() const;
    uint64_t activeClient() const;
    uint32_t receivedImageBytes() const;
    uint64_t absoluteDeadlineMs() const;
    RescueOtaSessionStatus discoveryHint(
        RescueOtaDiscoveryHint &output
    ) const;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
    bool sensitiveStateZeroForTesting() const;
    bool clientStateZeroForTesting() const;
    bool installerActiveForTesting() const;
    void forceOtaKeyHashResourceLimitForTesting(bool enabled);
    void forceManifestVerificationResourceLimitForTesting(bool enabled);
#endif

private:
    RescueOtaSessionStatus armInternal(
        RescueOtaSessionAdmission &admission,
        const RescueOtaSessionBinding *expected_binding,
        const RescueOtaSessionConfig &config,
        uint64_t now_ms
    );
    struct PeerRateEntry {
        uint32_t peer_ipv4;
        uint64_t cooldown_until_ms;
        uint64_t last_seen_ms;
        uint8_t failures;
        bool occupied;
    };

    bool configurationValid(const RescueOtaSessionConfig &config) const;
    bool bindingValid(const RescueOtaSessionBinding &binding) const;
    bool manifestMatchesBinding(const OtaManifestV2 &manifest) const;
    bool manifestContextMatchesBinding(
        const OtaV2VerificationContext &context
    ) const;
    bool parserEmpty() const;
    bool observeNow(uint64_t now_ms);
    bool deadlineReached(uint64_t now_ms, uint64_t deadline_ms) const;
    uint64_t deadlineFrom(uint64_t now_ms, uint64_t delta_ms) const;
    void resetParser();
    void resetClient(bool preserve_admission);
    void wipeSensitive(bool preserve_admission);
    void abortInstallerIfActive();
    RescueOtaSessionStatus terminalFailure(
        RescueOtaSessionStatus status,
        RescueOtaSessionState terminal_state
    );
    RescueOtaSessionStatus closePreInstallClient(
        RescueOtaSessionStatus status,
        uint64_t now_ms,
        bool record_failure
    );
    bool peerRateLimited(uint32_t peer_ipv4, uint64_t now_ms);
    void recordPeerFailure(uint32_t peer_ipv4, uint64_t now_ms);
    PeerRateEntry &rateEntry(uint32_t peer_ipv4, uint64_t now_ms);
    RescueOtaSessionStatus consumeFrame(
        RescueOtaSessionFrameType type,
        uint32_t sequence,
        const uint8_t *payload,
        size_t payload_length
    );
    RescueOtaSessionStatus parseHeader(size_t trailing_input_bytes);

    RescueOtaSessionInstaller &installer_;
    RescueOtaSessionState state_;
    RescueOtaSessionConfig config_;
    RescueOtaSessionBinding binding_;
    OtaManifestV2 manifest_;
    PeerRateEntry peers_[kRescueOtaSessionRatePeerCapacity];
    uint8_t authenticated_nonce_[kRescueOtaSessionNonceBytes];
    uint8_t tls_transcript_digest_[32];
    uint8_t tls_session_nonce_[32];
    uint8_t authorized_manifest_digest_[32];
    uint8_t frame_header_[kRescueOtaSessionFrameHeaderBytes];
    uint8_t frame_payload_[kRescueOtaSessionMaximumFramePayloadBytes];
    uint64_t active_client_id_;
    uint64_t last_now_ms_;
    uint64_t absolute_deadline_ms_;
    uint64_t phase_deadline_ms_;
    uint64_t global_window_started_ms_;
    uint32_t active_peer_ipv4_;
    uint32_t expected_sequence_;
    uint32_t received_image_bytes_;
    size_t frame_header_used_;
    size_t frame_payload_used_;
    size_t frame_payload_expected_;
    uint8_t global_failures_;
    bool armed_;
    bool authenticated_;
    bool installer_active_;
    bool global_window_active_;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
    bool force_ota_key_hash_resource_limit_for_testing_;
    bool force_manifest_resource_limit_for_testing_;
#endif
};

} // namespace production
} // namespace rangelink
