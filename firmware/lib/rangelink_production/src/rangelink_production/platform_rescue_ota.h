#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/migration_authority.h"
#include "rangelink_production/ota_image_descriptor.h"
#include "rangelink_production/ota_transaction_contract.h"
#include "rangelink_production/rescue_ota_session.h"
#include "rangelink_production/role2_rescue_working_set.h"

#if defined(RANGELINK_PRODUCTION) && \
    (defined(RANGELINK_NATIVE_TESTING) || \
     defined(RANGELINK_PHASE2_C3_STANDALONE) || \
     defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE))
#error "rescue OTA test admission hooks are forbidden in production"
#endif

namespace rangelink {
namespace production {

// This adapter is deliberately transport independent.  The TLS/HTTP listener
// may only feed observations and bytes through ProductionRescueOtaCoordinator;
// it is not given a flash handle, a journal token, or a boot-selection API.
enum class PlatformRescueOtaStatus : uint8_t {
    Ok = 0,
    Completed,
    Idle,
    InvalidArgument,
    InvalidState,
    PolicyRejected,
    HardwareRejected,
    ObservationRejected,
    TlsIdentityRejected,
    AuthenticationRejected,
    AdmissionRejected,
    ManifestRejected,
    TransactionRejected,
    JournalFailure,
    FlashFailure,
    ShortImage,
    DigestMismatch,
    DescriptorMismatch,
    ReadbackFailure,
    ResourceLimit,
};

enum RescueOtaNormalService : uint32_t {
    RescueNormalServiceBle = UINT32_C(1) << 0,
    RescueNormalServiceUwb = UINT32_C(1) << 1,
    RescueNormalServiceLan = UINT32_C(1) << 2,
    RescueNormalServiceClaim = UINT32_C(1) << 3,
    RescueNormalServiceSnapshot = UINT32_C(1) << 4,
    RescueNormalServiceMdns = UINT32_C(1) << 5,
    RescueNormalServiceProvisioningAp = UINT32_C(1) << 6,
};

// Fixed role-2 networking contract.  Rescue may join only an already stored
// STA profile and expose only the authenticated rescue endpoint/discovery hint.
struct RescueOtaRole2ServicePolicy {
    bool stored_sta_profile_present;
    bool stored_sta_association_only;
    bool rescue_tls_listener_enabled;
    bool rescue_discovery_enabled;
    uint32_t enabled_normal_services;

    static RescueOtaRole2ServicePolicy secureDefaults(
        bool stored_sta_profile_present
    );
    bool valid() const;
    bool permitsStoredStaAssociation() const;
    bool permitsRescueDiscovery() const;
    bool permitsNormalService(RescueOtaNormalService service) const;
};

enum class RescueOtaTlsChainStatus : uint8_t {
    NotValidated = 0,
    ValidatedToConfiguredProductCa = 1,
};

// Exact facts exported by the TLS adapter after certificate-path validation.
// uri_san_count must be one: wildcard, multi-board, DNS-only and fallback CN
// identities are intentionally outside this contract.
struct RescueOtaTlsChannelObservation {
    uint64_t client_id;
    uint32_t resolved_peer_ipv4;
    RescueOtaTlsChainStatus chain_status;
    uint8_t uri_san_count;
    uint8_t tls_board_id[16];
    uint8_t product_ca_spki_digest[32];
    uint8_t tls_uri_san_digest[32];
    uint8_t tls_transcript_digest[32];
    uint8_t tls_session_nonce[32];
};

struct RescueOtaChallenge {
    uint64_t client_id;
    uint64_t issued_at_ms;
    uint64_t expires_at_ms;
    uint8_t nonce[kRescueOtaSessionNonceBytes];
};

struct RescueOtaChallengeResponse {
    uint64_t client_id;
    uint8_t proof[32];
};

// Version 3 retires the v2 authentication frame that transmitted the raw
// pairing token. The response now carries only an HMAC computed with the
// already-derived, board-scoped controller proof key.
constexpr uint8_t kRescueOtaChallengeProofProtocolVersion = 3;
constexpr size_t kRescueOtaChallengeProofContextBytes = 208;

// Value-bearing and safe to expose only inside the already authenticated TLS
// connection. The raw TLS exporters, token verifier, and frozen state root are
// represented only by proof_context_sha256; none is placed on the wire.
struct RescueOtaChallengeProofContext {
    uint64_t client_id;
    uint64_t issued_at_ms;
    uint64_t expires_at_ms;
    uint64_t authority_serial;
    uint64_t board_epoch;
    uint64_t boot_session_nonce;
    uint64_t credential_epoch;
    uint64_t credential_generation;
    uint64_t maintenance_intent_generation;
    uint32_t credential_key_id;
    uint32_t resolved_peer_ipv4;
    uint8_t board_id[16];
    uint8_t controller_credential_id[16];
    uint8_t discovery_scope_hash[32];
    uint8_t proof_context_sha256[32];
    uint8_t challenge_nonce[32];
};

bool makeRescueOtaChallengeProofContext(
    const RescueOtaSessionBinding &binding,
    const RescueOtaTlsChannelObservation &channel,
    const RescueOtaChallenge &challenge,
    RescueOtaChallengeProofContext &output
);

bool encodeRescueOtaChallengeProofContext(
    const RescueOtaChallengeProofContext &context,
    uint8_t output[kRescueOtaChallengeProofContextBytes]
);

bool decodeRescueOtaChallengeProofContext(
    const uint8_t *bytes,
    size_t length,
    RescueOtaChallengeProofContext &output
);

// Reference controller entry point. Both the controller and the board HMAC
// the same canonical v3 context with the board-scoped controller proof key.
bool calculateRescueOtaChallengeProof(
    const RescueOtaChallengeProofContext &context,
    const uint8_t controller_proof_key[32],
    uint8_t output[32]
);

// Computes the application proof used by the maintenance client. The proof
// key is never placed on the wire; only the 32-byte HMAC result is sent.
bool calculateRescueOtaChallengeProof(
    const RescueOtaSessionBinding &binding,
    const RescueOtaTlsChannelObservation &channel,
    const RescueOtaChallenge &challenge,
    const uint8_t controller_proof_key[32],
    uint8_t output[32]
);

// Sole friend-backed creator of frozen TLS/authentication evidence.  It pins
// product CA, the one board URI SAN, transcript, TLS nonce, challenge, board
// epoch, boot nonce, credential epoch, maintenance intent and frozen root into
// one proof.
class ProductionRescueOtaAuthenticator final {
public:
    ProductionRescueOtaAuthenticator();
    ~ProductionRescueOtaAuthenticator();
    ProductionRescueOtaAuthenticator(
        const ProductionRescueOtaAuthenticator &) = delete;
    ProductionRescueOtaAuthenticator &operator=(
        const ProductionRescueOtaAuthenticator &) = delete;
    ProductionRescueOtaAuthenticator(
        ProductionRescueOtaAuthenticator &&) = delete;
    ProductionRescueOtaAuthenticator &operator=(
        ProductionRescueOtaAuthenticator &&) = delete;

    PlatformRescueOtaStatus beginTlsChannel(
        const RescueOtaSessionBinding &binding,
        const RescueOtaTlsChannelObservation &channel,
        uint64_t now_ms,
        uint64_t challenge_lifetime_ms,
        RescueOtaTlsChannelEvidence &evidence,
        RescueOtaChallenge &challenge,
        RescueOtaChallengeProofContext &proof_context
    );
    PlatformRescueOtaStatus authenticate(
        const RescueOtaSessionBinding &binding,
        const RescueOtaChallengeResponse &response,
        uint64_t now_ms,
        RescueOtaAuthenticatedSession &authenticated
    );
    bool consumeInstallClaims(RescueOtaAuthenticatedSessionClaims &claims);
    void clear();

private:
    RescueOtaSessionBinding binding_;
    RescueOtaTlsChannelObservation channel_;
    RescueOtaChallenge challenge_;
    RescueOtaAuthenticatedSessionClaims authenticated_claims_;
    bool channel_ready_;
    bool authenticated_ready_;
};

struct RescueOtaRuntimeObservation {
    uint64_t board_epoch;
    uint64_t boot_session_nonce;
    uint64_t session_observation_sequence;
    uint64_t hardware_observation_sequence;
    uint8_t board_id[16];
    uint32_t hardware_hardening_flags;
    uint8_t hardware_identity_sha256[32];
    MigrationRescueIdentity running_rescue;
    OtaImageCapabilityBinding running_rescue_capability;
    MigrationRescueIdentity primary_partition;
    bool running_from_rescue;
    bool stored_sta_profile_present;
    bool stored_sta_associated;
    uint32_t active_normal_services;
};

struct RescueOtaFullReadbackEvidence {
    OtaPartitionIdentity partition;
    uint32_t image_length;
    uint8_t image_sha256[32];
    OtaImageDescriptor descriptor;
    size_t valid_descriptor_count;
};

// The mutation seam is intentionally narrower than the generic OTA platform:
// there is no select-boot, restart, mark-valid, BLE, UWB, LAN or discovery
// mutation.  A listener implementation remains an external integration gate.
class RescueOtaPlatformOps {
public:
    virtual ~RescueOtaPlatformOps() {}
    virtual bool observeRuntime(RescueOtaRuntimeObservation &output) = 0;
    // Reserve the SDK OTA handle and streaming state before durable journal
    // publication. This call must not erase/write flash or mutate boot data;
    // writeFlash() owns the first irreversible mutation.
    virtual bool beginFlash(
        const OtaPartitionIdentity &target,
        uint32_t exact_image_length
    ) = 0;
    // Called only after TargetWriteIntent is durable. It must make the target
    // non-bootable and freshly prove the exact source remains selected before
    // writeFlash() may erase or write target sectors.
    virtual bool armFlashMutation() = 0;
    virtual bool writeFlash(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    ) = 0;
    virtual bool finishFlash(uint8_t streaming_sha256[32]) = 0;
    virtual void abortFlash() = 0;
    virtual bool fullReadback(
        const OtaPartitionIdentity &target,
        uint32_t exact_image_length,
        RescueOtaFullReadbackEvidence &output
    ) = 0;
};

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
class RescueOtaTestAdmissionJournalGate {
public:
    virtual ~RescueOtaTestAdmissionJournalGate() {}
    virtual bool consumeAdmissionAndPublishJournal(
        MigrationRescueOtaSessionAdmission &admission,
        const MigrationRescueOtaSessionClaims &claims,
        VerifiedOtaTransaction &transaction
    ) = 0;
    virtual bool completeTargetWriteIntent(
        const OtaTargetWriteReadbackEvidence &readback
    ) = 0;
};

// Host-only seam for the ESP inactive-slot errno decision. Production calls
// the same predicate with ESP_OK/ESP_FAIL after collecting fresh source and
// target evidence, so arbitrary SDK errors cannot be treated as a retry.
bool rescueOtaInvalidateOutcomeAcceptedForTesting(
    int32_t result,
    int32_t success_result,
    int32_t already_invalid_result,
    bool source_still_exact,
    bool target_not_selectable
);

// Host-only seam for the independent inactive-target state projection.
// ESP_ERR_NOT_FOUND denotes an absent OTA-data entry; otherwise only the
// explicit VALID/UNDEFINED/INVALID/ABORTED state values are disposable.
bool rescueOtaInactiveTargetStateAcceptedForTesting(
    int32_t query_result,
    int32_t success_result,
    int32_t absent_result,
    int32_t target_state,
    int32_t valid_state,
    int32_t undefined_state,
    int32_t invalid_state,
    int32_t aborted_state
);
#endif

// Dedicated role-2 installer.  Production stage() consumes the frozen
// migration admission and publishes the RescueToOperational journal record in
// the same beginInstall call, immediately before flash mutation.
class ProductionRescueOtaInstaller final : public RescueOtaSessionInstaller {
public:
    explicit ProductionRescueOtaInstaller(RescueOtaPlatformOps &platform);
    ~ProductionRescueOtaInstaller();
    ProductionRescueOtaInstaller(
        const ProductionRescueOtaInstaller &) = delete;
    ProductionRescueOtaInstaller &operator=(
        const ProductionRescueOtaInstaller &) = delete;
    ProductionRescueOtaInstaller(ProductionRescueOtaInstaller &&) = delete;
    ProductionRescueOtaInstaller &operator=(
        ProductionRescueOtaInstaller &&) = delete;

    // The inline install/transaction working set is initialized before the
    // rescue listener can be armed and never allocates per install.
    bool resourcesReady() const;

    PlatformRescueOtaStatus stage(
        MigrationRescueOtaSessionAdmission &admission,
        const RescueOtaAuthenticatedSessionClaims &authenticated_claims,
        AtomicMigrationAuthorityStore &authority,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        OtaJournalRecord &journal,
        const OtaTerminalReceipt &maintenance_receipt,
        OtaDurableAuthorityAcceptance &acceptance,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    // Retry is a separate typed entry point: a durable TargetWriteIntent can
    // never be represented as, or silently downgraded to, a terminal
    // maintenance receipt. The authority consumes a fresh authenticated
    // admission and proves the exact existing transaction before reissuing
    // the one-shot target-write permit.
    PlatformRescueOtaStatus stageTargetWriteRetry(
        MigrationRescueOtaSessionAdmission &admission,
        const RescueOtaAuthenticatedSessionClaims &authenticated_claims,
        AtomicMigrationAuthorityStore &authority,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        OtaJournalRecord &target_write_intent,
        uint8_t *workspace,
        size_t workspace_capacity
    );

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
    PlatformRescueOtaStatus stageForTesting(
        MigrationRescueOtaSessionAdmission &admission,
        const MigrationRescueOtaSessionClaims &claims,
        const RescueOtaAuthenticatedSessionClaims &authenticated_claims,
        RescueOtaTestAdmissionJournalGate &gate
    );
    RescueOtaInstallerStatus beginInstallForTesting(
        const OtaManifestV2 &manifest,
        const RescueOtaSessionBinding &binding,
        const OtaV2VerificationContext &verification_context,
        const uint8_t verified_ota_public_key_digest[32]
    );
    RescueOtaInstallerStatus writeImageForTesting(
        uint32_t offset, const uint8_t *bytes, size_t length
    );
    RescueOtaInstallerStatus endImageStreamForTesting();
    RescueOtaInstallerStatus commitVerifiedInstallForTesting();
    void forceOtaKeyHashResourceLimitForTesting(bool enabled);
    bool oneShotAliasesDetachedForTesting() const;
#endif

    bool sealTerminalEvidence(RescueOtaInstallTerminalEvidence &output);
    void cancelStaged();
    bool active() const;
    bool journalPublished() const;
    PlatformRescueOtaStatus status() const;

private:
    RescueOtaInstallerStatus beginInstall(
        const OtaManifestV2 &manifest,
        const RescueOtaSessionBinding &binding,
        const OtaV2VerificationContext &verification_context,
        const uint8_t verified_ota_public_key_digest[32]
    ) override;
    RescueOtaInstallerStatus writeImage(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    ) override;
    RescueOtaInstallerStatus endImageStream() override;
    RescueOtaInstallerStatus commitVerifiedInstall() override;
    void abortInstall() override;
    void zeroizeInstallerSession() override;

    bool claimsAndLiveStateMatch(
        const RescueOtaSessionBinding &binding,
        const RescueOtaRuntimeObservation &observation
    ) const;
    bool buildTransaction(
        const OtaManifestV2 &manifest,
        VerifiedOtaTransaction &transaction,
        VerifiedOtaManifestEvidence &manifest_evidence,
        OtaImageContract &target,
        OtaTransactionContractInput &contract
    );
    bool completeTargetWriteIntent(
        const OtaTargetWriteReadbackEvidence &readback
    );
    void detachAuthenticatedInputs(bool retain_journal_continuation);
    void resetTargetWriteIntentCapability();
    void reset(bool abort_flash);
    RescueOtaInstallerStatus fail(
        PlatformRescueOtaStatus status,
        bool abort_flash = true
    );

    struct BeginInstallWorkingSet final {
        OtaV2VerificationContext context_snapshot;
        uint8_t staged_key_digest[32];
        RescueOtaRuntimeObservation observation;
        uint8_t encoded_manifest[kOtaManifestV2Bytes];
        uint8_t encoded_tbs[kOtaManifestV2TbsBytes];
        uint8_t full_digest[32];
        uint8_t tbs_digest[32];
        VerifiedOtaManifestEvidence manifest_evidence;
        OtaImageContract transaction_target;
        OtaTransactionContractInput transaction_contract;
        VerifiedOtaTransaction transaction;
        OtaPartitionIdentity flash_target;

        BeginInstallWorkingSet()
            : context_snapshot{}, staged_key_digest{}, observation{},
              encoded_manifest{}, encoded_tbs{}, full_digest{},
              tbs_digest{}, manifest_evidence{}, transaction_target{},
              transaction_contract{}, transaction{}, flash_target{} {}
    };

    using BeginInstallWorkingSetOwner =
        Role2InlineWorkingSetOwner<BeginInstallWorkingSet>;

    struct FinishInstallWorkingSet final {
        uint8_t streaming_digest[32];
        OtaPartitionIdentity target;
        RescueOtaFullReadbackEvidence readback;
        OtaTargetWriteReadbackEvidence intent_readback;

        FinishInstallWorkingSet()
            : streaming_digest{}, target{}, readback{}, intent_readback{} {}
    };

    using FinishInstallWorkingSetOwner =
        Role2InlineWorkingSetOwner<FinishInstallWorkingSet>;

    enum class StagedJournalAdmission : uint8_t {
        None = 0,
        InitialTerminal,
        TargetWriteIntentRetry,
        StandaloneTest,
    };

    RescueOtaPlatformOps &platform_;
    BeginInstallWorkingSetOwner begin_install_working_set_;
    FinishInstallWorkingSetOwner finish_install_working_set_;
    MigrationRescueOtaSessionAdmission *admission_;
    AtomicMigrationAuthorityStore *authority_;
    AtomicOtaJournalStore *journal_store_;
    OtaJournalBlobStore *journal_blobs_;
    OtaJournalRecord *journal_;
    const OtaTerminalReceipt *maintenance_receipt_;
    OtaDurableAuthorityAcceptance *acceptance_;
    uint8_t *workspace_;
    size_t workspace_capacity_;
    // The caller's authenticated working-set record is copied here before its
    // lease is released. Only process-lifetime journal objects remain aliased
    // while the one-shot permit bridges durable TargetWriteIntent to the full
    // partition readback that may advance it to ImageVerified.
    OtaJournalRecord intent_journal_;
    OtaTargetWriteIntentPermit target_write_permit_;
    OtaV2VerificationContext verification_context_;
    RescueOtaAuthenticatedSessionClaims authenticated_claims_;
    MigrationRescueOtaSessionClaims claims_;
    OtaManifestV2 manifest_;
    RescueOtaSessionBinding binding_;
    RescueOtaInstallTerminalClaims terminal_claims_;
    uint32_t streamed_length_;
    PlatformRescueOtaStatus status_;
    bool staged_;
    bool flash_active_;
    bool journal_published_;
    bool target_write_intent_pending_;
    bool terminal_ready_;
    bool terminal_issued_;
    StagedJournalAdmission staged_journal_admission_;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
    RescueOtaTestAdmissionJournalGate *test_gate_;
    bool force_ota_key_hash_resource_limit_for_testing_;
#endif
};

// Transport-facing state-machine owner.  Admission #1 is consumed by arm()
// before TLS. Admission #2 is staged only after manifest verification and is
// consumed inside installer begin immediately before journal/flash mutation.
class ProductionRescueOtaCoordinator final {
public:
    ProductionRescueOtaCoordinator(
        ProductionRescueOtaAuthenticator &authenticator,
        ProductionRescueOtaInstaller &installer,
        RescueOtaPlatformOps &platform
    );
    ~ProductionRescueOtaCoordinator();
    ProductionRescueOtaCoordinator(
        const ProductionRescueOtaCoordinator &) = delete;
    ProductionRescueOtaCoordinator &operator=(
        const ProductionRescueOtaCoordinator &) = delete;
    ProductionRescueOtaCoordinator(
        ProductionRescueOtaCoordinator &&) = delete;
    ProductionRescueOtaCoordinator &operator=(
        ProductionRescueOtaCoordinator &&) = delete;

    PlatformRescueOtaStatus arm(
        RescueOtaSessionAdmission &session_admission,
        const RescueOtaSessionBinding &expected_binding,
        const RescueOtaRole2ServicePolicy &policy,
        const RescueOtaSessionConfig &config,
        uint64_t now_ms
    );
    RescueOtaSessionStatus openClient(
        uint64_t client_id, uint32_t peer_ipv4, uint64_t now_ms
    );
    RescueOtaSessionStatus acceptTlsChannel(
        const RescueOtaTlsChannelObservation &channel,
        uint64_t now_ms,
        RescueOtaChallenge &challenge,
        RescueOtaChallengeProofContext &proof_context
    );
    RescueOtaSessionStatus authenticate(
        const RescueOtaChallengeResponse &response,
        uint64_t now_ms
    );
    RescueOtaSessionStatus receiveBytes(
        uint64_t client_id,
        const uint8_t *bytes,
        size_t length,
        uint64_t now_ms
    );
    RescueOtaSessionStatus verifyManifest(
        uint64_t client_id,
        const OtaV2VerificationContext &context,
        RescueOtaManifestAuthorization &authorization,
        uint64_t now_ms
    );
    RescueOtaSessionStatus beginInstall(
        uint64_t client_id,
        RescueOtaManifestAuthorization &authorization,
        MigrationRescueOtaSessionAdmission &migration_admission,
        AtomicMigrationAuthorityStore &authority,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        OtaJournalRecord &journal,
        const OtaTerminalReceipt &maintenance_receipt,
        OtaDurableAuthorityAcceptance &acceptance,
        uint8_t *workspace,
        size_t workspace_capacity,
        uint64_t now_ms
    );
    RescueOtaSessionStatus resumeTargetWriteInstall(
        uint64_t client_id,
        RescueOtaManifestAuthorization &authorization,
        MigrationRescueOtaSessionAdmission &migration_admission,
        AtomicMigrationAuthorityStore &authority,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        OtaJournalRecord &target_write_intent,
        uint8_t *workspace,
        size_t workspace_capacity,
        uint64_t now_ms
    );
    RescueOtaSessionStatus complete(
        uint64_t client_id, uint64_t now_ms
    );
    RescueOtaSessionStatus disconnect(
        uint64_t client_id,
        RescueOtaDisconnectReason reason,
        uint64_t now_ms
    );
    RescueOtaSessionStatus tick(uint64_t now_ms);
    RescueOtaSessionStatus discoveryHint(
        RescueOtaDiscoveryHint &output
    ) const;
    void shutdown();
    RescueOtaSessionState state() const;
    const RescueOtaRole2ServicePolicy &policy() const;

private:
    ProductionRescueOtaAuthenticator &authenticator_;
    ProductionRescueOtaInstaller &installer_;
    RescueOtaPlatformOps &platform_;
    RescueOtaSession session_;
    RescueOtaSessionBinding binding_;
    RescueOtaRole2ServicePolicy policy_;
    RescueOtaSessionConfig config_;
    bool armed_;
};

#if defined(ARDUINO_ARCH_ESP32)
// External owner supplies protected identity/lifecycle/service facts.  The ESP
// adapter independently re-reads both app partitions and owns OTA flash/hash;
// it still exposes no listener or boot-selection operation.
class EspRescueOtaRuntimeIdentityProvider {
public:
    virtual ~EspRescueOtaRuntimeIdentityProvider() {}
    virtual bool readRuntimeIdentity(RescueOtaRuntimeObservation &output) = 0;
};

enum class RescueOtaInternalMemoryBand : uint8_t {
    Unobserved = 0,
    Below8KiB,
    KiB8To16,
    KiB16To32,
    AtLeast32KiB,
};

struct RescueOtaInternalMemoryTelemetry {
    RescueOtaInternalMemoryBand before_handle_reservation;
    RescueOtaInternalMemoryBand before_sdk_end_verification;
};

class EspRescueOtaPlatformOps final : public RescueOtaPlatformOps {
public:
    explicit EspRescueOtaPlatformOps(
        EspRescueOtaRuntimeIdentityProvider &identity_provider
    );
    ~EspRescueOtaPlatformOps() override;
    EspRescueOtaPlatformOps(const EspRescueOtaPlatformOps &) = delete;
    EspRescueOtaPlatformOps &operator=(
        const EspRescueOtaPlatformOps &) = delete;
    EspRescueOtaPlatformOps(EspRescueOtaPlatformOps &&) = delete;
    EspRescueOtaPlatformOps &operator=(EspRescueOtaPlatformOps &&) = delete;
    // Setup checks this before stored-STA association. It reflects both the
    // explicit INTERNAL pimpl allocation and the static mutex construction.
    bool resourcesReady() const;
    // Redacted support/HIL evidence only. A favorable band is never treated
    // as an allocation guarantee; esp_ota_end verification failure leaves the
    // durable TargetWriteIntent recoverable by fresh authentication/retry.
    bool readInternalMemoryTelemetry(
        RescueOtaInternalMemoryTelemetry &output
    ) const;
    bool observeRuntime(RescueOtaRuntimeObservation &output) override;
    bool beginFlash(
        const OtaPartitionIdentity &target,
        uint32_t exact_image_length
    ) override;
    bool armFlashMutation() override;
    bool writeFlash(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    ) override;
    bool finishFlash(uint8_t streaming_sha256[32]) override;
    void abortFlash() override;
    bool fullReadback(
        const OtaPartitionIdentity &target,
        uint32_t exact_image_length,
        RescueOtaFullReadbackEvidence &output
    ) override;

private:
    struct Impl;
    Role2InternalObjectOwner<Impl> impl_owner_;
    Impl *impl_;
};
#endif

} // namespace production
} // namespace rangelink
