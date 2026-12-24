#pragma once

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "rangelink_production/platform_rescue_ota.h"

#if defined(RANGELINK_PRODUCTION) && \
    (defined(RANGELINK_NATIVE_TESTING) || \
     defined(RANGELINK_RESCUE_TRANSPORT_STANDALONE))
#error "rescue transport test hooks are forbidden in production"
#endif

namespace rangelink {
namespace production {

struct PersistentProvisioning;

constexpr uint16_t kRescueTransportPort = 51838;
// Version 2 adds a canonical, controller-visible proof context.  The role-2
// coordinator remains version 1 internally; this is the external transport
// wire version advertised over rescue-only discovery.
constexpr uint8_t kRescueTransportProtocolVersion =
    kRescueOtaChallengeProofProtocolVersion;
constexpr size_t kRescueTransportChallengeFrameBytes = 216;
// RLRA-v3 is header/client identity plus proof. No bearer credential follows
// the proof as it did in the 80-byte v2 frame.
constexpr size_t kRescueTransportAuthenticationFrameBytes = 48;
constexpr size_t kRescueTransportCompletedFrameBytes = 16;
constexpr size_t kRescueTransportManifestFrameBytes =
    kRescueOtaSessionFrameHeaderBytes + kOtaManifestV2Bytes;
constexpr size_t kRescueTransportExporterContextBytes = 32;
constexpr size_t kRescueTransportExporterBytes = 32;
constexpr size_t kRescueTransportProtocolVersionTxtBytes = 4;
constexpr ssize_t kRescueTransportWouldBlock = -2;
static_assert(
    kRescueTransportChallengeFrameBytes ==
        8U + kRescueOtaChallengeProofContextBytes,
    "RLCH header and canonical proof context sizes must stay synchronized");
static_assert(
    kRescueTransportProtocolVersion ==
        kRescueOtaChallengeProofProtocolVersion,
    "external rescue frames and proof codec must use one version");

// These labels and their contexts are intentionally distinct.  Reusing one
// exporter for both purposes would allow channel-binding confusion between
// the transcript proof and the per-session nonce.
constexpr char kRescueTransportTranscriptExporterLabel[] =
    "EXPORTER-RangeLink-v2-rescue-transcript";
constexpr char kRescueTransportSessionExporterLabel[] =
    "EXPORTER-RangeLink-v2-rescue-session";

enum class RescueTransportState : uint8_t {
    Disabled = 0,
    Listening,
    TlsHandshake,
    FlushingChallenge,
    AwaitingAuthentication,
    Application,
    FlushingCompleted,
    RestartPending,
    Faulted,
    Expired,
};

enum class RescueTransportStatus : uint8_t {
    Ok = 0,
    NeedMore,
    WouldBlock,
    Completed,
    InvalidArgument,
    InvalidConfiguration,
    PrerequisiteRejected,
    Busy,
    RateLimited,
    TlsRejected,
    AuthenticationRejected,
    SessionRejected,
    DeadlineExceeded,
    ClockRegressed,
    ProtocolFault,
    ShortWrite,
    Disconnected,
    IoFailure,
    RestartFailed,
    AlreadyTerminal,
};

struct RescueTransportConfig {
    uint16_t listener_port;
    uint64_t completed_response_flush_timeout_ms;
    uint16_t maximum_application_read_bytes;

    static RescueTransportConfig secureDefaults();
    bool valid() const;
};

// All values are observations owned by the role-2 boot/runtime authority.
// They are never accepted from the network peer.
struct RescueTransportPrerequisites {
    MigrationBootMode boot_mode;
    bool stored_sta_profile_present;
    bool stored_sta_association_only;
    bool stored_sta_associated;
    bool provisioning_active;
    bool ap_active;
    bool rescue_tls_listener_enabled;
    bool rescue_discovery_enabled;
    bool durable_maintenance_receipt_accepted;
    uint32_t active_normal_services;
    uint8_t expected_protocol_version;
    uint64_t maintenance_intent_generation;
    uint8_t expected_discovery_scope_hash[32];
};

// Narrow, raw-secret-free subset needed to domain-separate TLS exporters.  It
// is copied from a locally sealed authority binding field-by-field; the token
// verifier and OTA authorization material are deliberately excluded.
struct RescueTransportExporterBinding {
    uint64_t authority_serial;
    uint64_t board_epoch;
    uint64_t boot_session_nonce;
    uint64_t credential_epoch;
    uint64_t credential_generation;
    uint32_t credential_key_id;
    uint64_t maintenance_intent_generation;
    uint8_t board_id[16];
    uint8_t controller_credential_id[16];
    uint8_t discovery_scope_hash[32];
    uint8_t product_ca_spki_digest[32];
    uint8_t tls_uri_san_digest[32];
};

using RescueTransportChallengeFrame = RescueOtaChallengeProofContext;

// Value-bearing, non-authoritative freshness input made available only after
// proof-only challenge authentication succeeds. The authority continuation
// must combine it with protected credential/target/runtime observations and
// independently issue a one-shot OperationalInstall permit.
struct RescueTransportAuthenticatedInstallContext {
    RescueTransportExporterBinding pre_tls_binding;
    uint64_t client_id;
    uint32_t resolved_peer_ipv4;
    uint8_t tls_transcript_sha256[32];
    uint8_t tls_session_nonce[32];
    uint8_t challenge_sha256[32];
};

bool makeRescueTransportExporterBinding(
    const RescueOtaSessionBinding &binding,
    RescueTransportExporterBinding &output
);

bool formatRescueTransportProtocolVersionTxt(
    char output[kRescueTransportProtocolVersionTxtBytes]
);

bool deriveRescueTransportExporterContexts(
    const RescueTransportExporterBinding &binding,
    uint64_t client_id,
    uint32_t resolved_peer_ipv4,
    uint8_t transcript_context[kRescueTransportExporterContextBytes],
    uint8_t session_context[kRescueTransportExporterContextBytes]
);

bool encodeRescueTransportChallengeFrame(
    const RescueTransportChallengeFrame &frame,
    uint8_t output[kRescueTransportChallengeFrameBytes]
);

bool decodeRescueTransportChallengeFrame(
    const uint8_t *bytes,
    size_t length,
    RescueTransportChallengeFrame &output
);

// Reference controller algorithm. The board-scoped proof key is the HMAC key;
// the exact canonical v3 challenge frame is the message after domain
// separation. The key is never included in an authentication frame.
bool calculateRescueTransportAuthenticationProof(
    const RescueTransportChallengeFrame &frame,
    const uint8_t controller_proof_key[32],
    uint8_t output[32]
);

// Narrow facade over the already-authoritative rescue coordinator.  Native
// tests replace only this transport-facing interface; no test admission or
// flash bypass is present in production.
class RescueTransportSessionPort {
public:
    virtual ~RescueTransportSessionPort() {}
    virtual RescueOtaSessionStatus openClient(
        uint64_t client_id, uint32_t peer_ipv4, uint64_t now_ms
    ) = 0;
    virtual RescueOtaSessionStatus acceptTlsChannel(
        const RescueOtaTlsChannelObservation &channel,
        uint64_t now_ms,
        RescueOtaChallenge &challenge,
        RescueOtaChallengeProofContext &proof_context
    ) = 0;
    virtual RescueOtaSessionStatus authenticate(
        const RescueOtaChallengeResponse &response,
        uint64_t now_ms
    ) = 0;
    virtual RescueOtaSessionStatus receiveBytes(
        uint64_t client_id,
        const uint8_t *bytes,
        size_t length,
        uint64_t now_ms
    ) = 0;
    virtual RescueOtaSessionStatus advance(
        uint64_t client_id,
        const RescueTransportAuthenticatedInstallContext &context,
        uint64_t now_ms
    ) = 0;
    virtual RescueOtaSessionStatus disconnect(
        uint64_t client_id,
        RescueOtaDisconnectReason reason,
        uint64_t now_ms
    ) = 0;
    virtual RescueOtaSessionStatus tick(uint64_t now_ms) = 0;
    virtual RescueOtaSessionStatus discoveryHint(
        RescueOtaDiscoveryHint &output
    ) const = 0;
    virtual RescueOtaSessionState state() const = 0;
    virtual bool prepareRestart() = 0;
    virtual void shutdown() = 0;
};

// Socket/TLS/mDNS/restart mutations remain behind one fail-closed boundary.
// A positive short write is not retryable because the peer may have observed
// a prefix of the terminal response.  Only an exact write permits restart.
class RescueTransportRuntimeOps {
public:
    virtual ~RescueTransportRuntimeOps() {}
    virtual bool prepareIdentity(
        const RescueOtaSessionBinding &binding
    ) = 0;
    virtual void clearIdentity() = 0;
    virtual bool startListener(uint16_t port) = 0;
    virtual bool publishDiscovery(
        const char *service_type,
        uint16_t port,
        const RescueOtaDiscoveryHint &hint
    ) = 0;
    virtual void stopDiscovery() = 0;
    virtual void stopListener() = 0;
    virtual void closeClient() = 0;
    virtual ssize_t writeClient(const uint8_t *bytes, size_t length) = 0;
    virtual ssize_t finishClientResponse() = 0;
    virtual bool restart() = 0;
};

class ProductionRescueTransport final {
public:
    ProductionRescueTransport(
        RescueTransportSessionPort &session,
        RescueTransportRuntimeOps &runtime
    );
    ~ProductionRescueTransport();
    ProductionRescueTransport(const ProductionRescueTransport &) = delete;
    ProductionRescueTransport &operator=(
        const ProductionRescueTransport &) = delete;
    ProductionRescueTransport(ProductionRescueTransport &&) = delete;
    ProductionRescueTransport &operator=(
        ProductionRescueTransport &&) = delete;

    RescueTransportStatus begin(
        const RescueTransportPrerequisites &prerequisites,
        const RescueOtaSessionBinding &binding,
        const RescueTransportConfig &config,
        uint64_t now_ms
    );
    RescueTransportStatus acceptClient(
        uint64_t client_id, uint32_t peer_ipv4, uint64_t now_ms
    );
    RescueTransportStatus tlsReady(
        const RescueOtaTlsChannelObservation &channel,
        uint64_t now_ms
    );
    RescueTransportStatus receiveAuthenticationBytes(
        const uint8_t *bytes, size_t length, uint64_t now_ms
    );
    RescueTransportStatus receiveApplicationBytes(
        const uint8_t *bytes, size_t length, uint64_t now_ms
    );
    RescueTransportStatus disconnect(
        RescueOtaDisconnectReason reason, uint64_t now_ms
    );
    RescueTransportStatus tick(uint64_t now_ms);
    void shutdown();

    RescueTransportState state() const;
    uint64_t activeClientId() const;
    size_t authenticationBytesRemaining() const;
    uint16_t maximumApplicationReadBytes() const;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_TRANSPORT_STANDALONE)
    bool transientBuffersClearForTesting() const;
#endif

private:
    enum class PendingWrite : uint8_t {
        None = 0,
        Challenge,
        Completed,
    };

    bool prerequisitesValid(
        const RescueTransportPrerequisites &prerequisites,
        const RescueOtaSessionBinding &binding
    ) const;
    RescueTransportStatus checkTime(uint64_t now_ms);
    RescueTransportStatus mapSessionStatus(
        RescueOtaSessionStatus status
    ) const;
    RescueTransportStatus synchronizeSessionState(uint64_t now_ms);
    RescueTransportStatus flushPending(uint64_t now_ms);
    RescueTransportStatus finishCompletedFlush(uint64_t now_ms);
    RescueTransportStatus queueCompleted(uint64_t now_ms);
    RescueTransportStatus rejectClient(
        RescueTransportStatus status,
        RescueOtaDisconnectReason reason,
        uint64_t now_ms
    );
    RescueTransportStatus terminalFailure(
        RescueTransportStatus status,
        RescueTransportState state
    );
    void clearAuthenticationFrame();
    void clearApplicationManifestFraming();
    void clearPendingWrite();
    void clearClient();
    void clearAuthorityContext();
    void stopEndpoints();

    RescueTransportSessionPort &session_;
    RescueTransportRuntimeOps &runtime_;
    RescueTransportConfig config_;
    RescueTransportState state_;
    PendingWrite pending_write_;
    uint64_t active_client_id_;
    uint32_t active_peer_ipv4_;
    uint64_t last_now_ms_;
    uint64_t completed_flush_deadline_ms_;
    bool time_observed_;
    bool listener_started_;
    bool discovery_started_;
    bool identity_prepared_;
    bool completed_bytes_written_;
    bool authenticated_context_ready_;
    RescueTransportExporterBinding pre_tls_binding_;
    RescueTransportAuthenticatedInstallContext authenticated_context_;
    RescueTransportChallengeFrame active_challenge_;
    uint8_t authentication_frame_[
        kRescueTransportAuthenticationFrameBytes];
    size_t authentication_frame_read_;
    uint8_t application_manifest_header_[
        kRescueOtaSessionFrameHeaderBytes];
    size_t application_manifest_bytes_forwarded_;
    uint8_t pending_bytes_[kRescueTransportChallengeFrameBytes];
    size_t pending_length_;
};

#if defined(ARDUINO_ARCH_ESP32)

// Implemented by the role-2 boot/authority owner, not by the network adapter.
// After typed manifest verification it must obtain fresh session-bound
// OperationalInstall evidence, issue and consume the one-shot permit, and call
// coordinator.beginInstall() before returning Ok. It also owns and releases
// the scratch lease and durable issuer-backed receipt/acceptance objects.
class RescueTransportAuthenticatedInstallContinuation {
public:
    virtual ~RescueTransportAuthenticatedInstallContinuation() {}
    virtual bool readyForAuthenticatedInstall() const = 0;
    virtual RescueOtaSessionStatus beginVerifiedInstall(
        ProductionRescueOtaCoordinator &coordinator,
        uint64_t client_id,
        RescueOtaManifestAuthorization &authorization,
        const RescueTransportAuthenticatedInstallContext &transport_context,
        uint64_t now_ms
    ) = 0;
    virtual bool releaseCompletedInstall() = 0;
    // Must be idempotent: terminal cleanup and destructors may both invoke it.
    virtual void abortAndRelease() = 0;
};

class ProductionRescueTransportCoordinatorPort final
    : public RescueTransportSessionPort {
public:
    ProductionRescueTransportCoordinatorPort(
        ProductionRescueOtaCoordinator &coordinator,
        const OtaV2VerificationContext &verification_context,
        RescueTransportAuthenticatedInstallContinuation &continuation
    );
    ~ProductionRescueTransportCoordinatorPort() override;

    PlatformRescueOtaStatus arm(
        RescueOtaSessionAdmission &pre_tls_admission,
        const RescueOtaSessionBinding &binding,
        const RescueOtaRole2ServicePolicy &policy,
        const RescueOtaSessionConfig &config,
        uint64_t now_ms
    );

    RescueOtaSessionStatus openClient(
        uint64_t client_id, uint32_t peer_ipv4, uint64_t now_ms
    ) override;
    RescueOtaSessionStatus acceptTlsChannel(
        const RescueOtaTlsChannelObservation &channel,
        uint64_t now_ms,
        RescueOtaChallenge &challenge,
        RescueOtaChallengeProofContext &proof_context
    ) override;
    RescueOtaSessionStatus authenticate(
        const RescueOtaChallengeResponse &response,
        uint64_t now_ms
    ) override;
    RescueOtaSessionStatus receiveBytes(
        uint64_t client_id,
        const uint8_t *bytes,
        size_t length,
        uint64_t now_ms
    ) override;
    RescueOtaSessionStatus advance(
        uint64_t client_id,
        const RescueTransportAuthenticatedInstallContext &context,
        uint64_t now_ms
    ) override;
    RescueOtaSessionStatus disconnect(
        uint64_t client_id,
        RescueOtaDisconnectReason reason,
        uint64_t now_ms
    ) override;
    RescueOtaSessionStatus tick(uint64_t now_ms) override;
    RescueOtaSessionStatus discoveryHint(
        RescueOtaDiscoveryHint &output
    ) const override;
    RescueOtaSessionState state() const override;
    bool prepareRestart() override;
    void shutdown() override;

private:
    ProductionRescueOtaCoordinator &coordinator_;
    OtaV2VerificationContext verification_context_;
    RescueTransportAuthenticatedInstallContinuation &continuation_;
    RescueOtaManifestAuthorization manifest_authorization_;
    bool armed_;
};

// ESP-IDF/Arduino adapter. configure is performed through prepareIdentity():
// it validates the exact board leaf against the release-compiled product CA,
// checks the private-key pair, and copies exact DER lengths into fixed internal
// RAM before the caller may clear PersistentState.
class EspRescueTransportRuntime final : public RescueTransportRuntimeOps {
public:
    explicit EspRescueTransportRuntime(
        const PersistentProvisioning &provisioning
    );
    ~EspRescueTransportRuntime() override;
    EspRescueTransportRuntime(const EspRescueTransportRuntime &) = delete;
    EspRescueTransportRuntime &operator=(
        const EspRescueTransportRuntime &) = delete;

    // True only when the process-lifetime INTERNAL receive working set and the
    // captured narrow board identity both exist. Role-2 setup checks this
    // before starting stored-STA association or publishing any listener.
    bool resourcesReady() const;

    bool prepareIdentity(
        const RescueOtaSessionBinding &binding
    ) override;
    void clearIdentity() override;
    bool startListener(uint16_t port) override;
    bool publishDiscovery(
        const char *service_type,
        uint16_t port,
        const RescueOtaDiscoveryHint &hint
    ) override;
    void stopDiscovery() override;
    void stopListener() override;
    void closeClient() override;
    ssize_t writeClient(const uint8_t *bytes, size_t length) override;
    ssize_t finishClientResponse() override;
    bool restart() override;

    // Non-blocking pump. It owns one accepted socket, completes server TLS,
    // exports two channel bindings only after ESP_TLS_DONE, and feeds exact
    // auth/application byte ranges into the transport state machine.
    RescueTransportStatus poll(
        ProductionRescueTransport &transport, uint64_t now_ms
    );

private:
    struct Impl;
    Role2InternalObjectOwner<Impl> impl_owner_;
    Impl *impl_;
};

#endif

} // namespace production
} // namespace rangelink
