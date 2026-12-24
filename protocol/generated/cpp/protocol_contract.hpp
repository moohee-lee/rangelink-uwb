// Generated from protocol/contract.json by tools/protocol_codegen.py.
// Registry SHA-256: c1c2df8f89195135e771b4145c8b86e23a4d65c71361ac06f84d930bb1e9a033
// DO NOT EDIT.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace rangelink {
namespace protocol {
constexpr char kRegistrySha256[] = "c1c2df8f89195135e771b4145c8b86e23a4d65c71361ac06f84d930bb1e9a033";
constexpr std::uint8_t kLegacyV1Version = 1;
constexpr std::size_t kLegacyV1SessionPacketBytes = 21;
constexpr std::size_t kLegacyV1TelemetryPacketBytes = 20;
constexpr std::uint8_t kV2Major = 2;
constexpr std::uint8_t kV2Minor = 0;
constexpr std::uint8_t kBleRenewalVersion = 1;
constexpr std::uint64_t kBleChannelLifetimeMs = 300000ULL;
constexpr std::uint64_t kBleRenewAheadMs = 60000ULL;
constexpr std::uint64_t kBleRenewalTransactionLifetimeMs = 15000ULL;
constexpr std::size_t kBleRenewalInnerRecordMaxBytes = 256;
constexpr char kBleRenewalContextDomain[] = "RangeLink-v2/renewal-context";
constexpr char kBleRenewalClientSignatureDomain[] = "RangeLink-v2/renewal-client";
constexpr char kBleRenewalServerSignatureDomain[] = "RangeLink-v2/renewal-server";
constexpr char kBleRenewalTranscriptDomain[] = "RangeLink-v2/renewal-transcript";
constexpr char kBleRenewalBindingDomain[] = "RangeLink-v2/renewal-binding";
constexpr char kV2ServiceUuid[] = "7a0a1001-7e6d-4f42-9a39-54b83f134001";
constexpr char kV2CapabilitiesUuid[] = "7a0a1002-7e6d-4f42-9a39-54b83f134001";
constexpr char kV2ControlRxUuid[] = "7a0a1003-7e6d-4f42-9a39-54b83f134001";
constexpr char kV2ControlTxUuid[] = "7a0a1004-7e6d-4f42-9a39-54b83f134001";
constexpr char kV2TelemetryUuid[] = "7a0a1005-7e6d-4f42-9a39-54b83f134001";
constexpr std::uint16_t kWireMagic = 0x5557;
constexpr std::size_t kFragmentHeaderBytes = 12;
constexpr std::size_t kRecordHeaderBytes = 36;
constexpr std::size_t kAeadTagBytes = 16;
constexpr std::size_t kMaxRecordBytes = 4096;
constexpr std::size_t kMaxBodyBytes = 4044;
constexpr std::uint16_t kMinimumAttMtu = 23;
constexpr std::uint32_t kReassemblyTimeoutMs = 5000;
constexpr std::size_t kEcdhSharedSecretBytes = 32;
constexpr char kHkdfSaltDomain[] = "RangeLink-v2/handshake-salt";

enum class FragmentFlag : std::uint8_t {
    Start = 0x01,
    End = 0x02,
    Abort = 0x04,
};

enum class RecordFlag : std::uint16_t {
    Encrypted = 0x0001,
    Response = 0x0002,
    Error = 0x0004,
};

enum class MessageType : std::uint16_t {
    ClientHello = 0x0001,
    ServerHello = 0x0002,
    ClientFinish = 0x0003,
    ServerFinish = 0x0004,
    BoardIdentityRequest = 0x0005,
    BoardIdentityResult = 0x0006,
    ChannelRenewalQuery = 0x0007,
    ChannelRenewalCapabilities = 0x0008,
    ChannelRenewalRequest = 0x0009,
    ChannelRenewalResult = 0x000A,
    ChannelRenewalCommit = 0x000B,
    ChannelRenewalCommitted = 0x000C,
    ChannelRenewalConfirm = 0x000D,
    RegisterRequest = 0x0100,
    RegistrationStatus = 0x0101,
    StatusQuery = 0x0102,
    RegistrationUnlock = 0x0103,
    SessionRequest = 0x0200,
    SessionOffer = 0x0201,
    SessionAccept = 0x0202,
    SessionStart = 0x0203,
    SessionStop = 0x0204,
    Telemetry = 0x0300,
    Ack = 0x7FFE,
    Error = 0x7FFF,
};

namespace body_key {
namespace channel_renewal_query {
constexpr std::uint8_t kExtensionVersion = 0;
}  // namespace channel_renewal_query
namespace channel_renewal_capabilities {
constexpr std::uint8_t kExtensionVersion = 0;
constexpr std::uint8_t kChannelLifetimeMs = 1;
constexpr std::uint8_t kRenewAheadMs = 2;
}  // namespace channel_renewal_capabilities
namespace channel_renewal_request {
constexpr std::uint8_t kRenewalNonce = 0;
constexpr std::uint8_t kStage = 1;
constexpr std::uint8_t kRegistrationId = 2;
constexpr std::uint8_t kCredentialGeneration = 3;
constexpr std::uint8_t kSessionHandle = 4;
constexpr std::uint8_t kHandshakeRecord = 5;
}  // namespace channel_renewal_request
namespace channel_renewal_result {
constexpr std::uint8_t kRenewalNonce = 0;
constexpr std::uint8_t kStage = 1;
constexpr std::uint8_t kState = 2;
constexpr std::uint8_t kHandshakeRecord = 3;
}  // namespace channel_renewal_result
namespace channel_renewal_commit {
constexpr std::uint8_t kRenewalNonce = 0;
constexpr std::uint8_t kOldChannelBinding = 1;
constexpr std::uint8_t kNewChannelBinding = 2;
}  // namespace channel_renewal_commit
namespace channel_renewal_committed {
constexpr std::uint8_t kRenewalNonce = 0;
constexpr std::uint8_t kNewChannelBinding = 1;
constexpr std::uint8_t kChannelExpiresAtMs = 2;
}  // namespace channel_renewal_committed
namespace channel_renewal_confirm {
constexpr std::uint8_t kRenewalNonce = 0;
constexpr std::uint8_t kNewChannelBinding = 1;
}  // namespace channel_renewal_confirm
namespace board_identity_request {
constexpr std::uint8_t kNonce = 0;
}  // namespace board_identity_request
namespace board_identity_result {
constexpr std::uint8_t kBoardId = 0;
constexpr std::uint8_t kBoardIdentityPublicKey = 1;
constexpr std::uint8_t kTlsCertificateDer = 2;
constexpr std::uint8_t kIdentitySignature = 3;
}  // namespace board_identity_result
namespace client_hello {
constexpr std::uint8_t kSupportedVersions = 0;
constexpr std::uint8_t kClientNonce = 1;
constexpr std::uint8_t kDeviceId = 2;
constexpr std::uint8_t kIdentityPublicKey = 3;
constexpr std::uint8_t kEphemeralPublicKey = 4;
constexpr std::uint8_t kCapabilities = 5;
constexpr std::uint8_t kExpectedBoardIdentityFingerprint = 6;
}  // namespace client_hello
namespace server_hello {
constexpr std::uint8_t kSelectedVersion = 0;
constexpr std::uint8_t kServerNonce = 1;
constexpr std::uint8_t kBoardId = 2;
constexpr std::uint8_t kBoardIdentityPublicKey = 3;
constexpr std::uint8_t kBoardIdentityFingerprint = 4;
constexpr std::uint8_t kEphemeralPublicKey = 5;
constexpr std::uint8_t kCapabilities = 6;
constexpr std::uint8_t kConnectionId = 7;
constexpr std::uint8_t kClientHelloHash = 8;
constexpr std::uint8_t kTranscriptSignature = 9;
constexpr std::uint8_t kCertificateChainDer = 10;
}  // namespace server_hello
namespace client_finish {
constexpr std::uint8_t kTranscriptHash = 0;
constexpr std::uint8_t kIdentityProofSignature = 1;
constexpr std::uint8_t kClientKeyFingerprint = 2;
}  // namespace client_finish
namespace server_finish {
constexpr std::uint8_t kTranscriptHash = 0;
constexpr std::uint8_t kServerConfirmationSignature = 1;
constexpr std::uint8_t kSecureChannelId = 2;
constexpr std::uint8_t kSecureChannelExpiresAtMs = 3;
}  // namespace server_finish
namespace register_request {
constexpr std::uint8_t kDeviceId = 0;
constexpr std::uint8_t kIdentityPublicKeyFingerprint = 1;
constexpr std::uint8_t kAlias = 2;
constexpr std::uint8_t kProtocolVersion = 3;
constexpr std::uint8_t kCapabilities = 4;
constexpr std::uint8_t kCapabilityDigest = 5;
constexpr std::uint8_t kRegistrationNonce = 6;
constexpr std::uint8_t kProofOfPossessionSignature = 7;
constexpr std::uint8_t kRequestedAtMs = 8;
constexpr std::uint8_t kRegistrationOperationId = 9;
}  // namespace register_request
namespace registration_status {
constexpr std::uint8_t kDeviceId = 0;
constexpr std::uint8_t kRegistrationId = 1;
constexpr std::uint8_t kState = 2;
constexpr std::uint8_t kStatusGeneration = 3;
constexpr std::uint8_t kCredentialGeneration = 4;
constexpr std::uint8_t kReasonCode = 5;
constexpr std::uint8_t kUpdatedAtMs = 6;
constexpr std::uint8_t kExpiresAtMs = 7;
constexpr std::uint8_t kRetryAfterMs = 8;
constexpr std::uint8_t kRegistrationOperationId = 9;
}  // namespace registration_status
namespace registration_unlock {
constexpr std::uint8_t kRegistrationKey = 0;
}  // namespace registration_unlock
namespace status_query {
constexpr std::uint8_t kDeviceId = 0;
constexpr std::uint8_t kKnownStatusGeneration = 1;
constexpr std::uint8_t kRegistrationOperationId = 2;
}  // namespace status_query
namespace session_request {
constexpr std::uint8_t kDeviceId = 0;
constexpr std::uint8_t kRegistrationId = 1;
constexpr std::uint8_t kCredentialGeneration = 2;
constexpr std::uint8_t kClientSessionNonce = 3;
constexpr std::uint8_t kPhoneAddress = 4;
constexpr std::uint8_t kSelectedChannel = 5;
constexpr std::uint8_t kSelectedPreambleIndex = 6;
constexpr std::uint8_t kSupportedConfigIds = 7;
constexpr std::uint8_t kCapabilityDigest = 8;
constexpr std::uint8_t kRequestedFiraProfile = 9;
}  // namespace session_request
namespace session_offer {
constexpr std::uint8_t kDeviceId = 0;
constexpr std::uint8_t kRegistrationId = 1;
constexpr std::uint8_t kCredentialGeneration = 2;
constexpr std::uint8_t kSessionHandle = 3;
constexpr std::uint8_t kSessionNonce = 4;
constexpr std::uint8_t kSessionId = 5;
constexpr std::uint8_t kSubSessionId = 6;
constexpr std::uint8_t kPhoneAddress = 7;
constexpr std::uint8_t kBoardAddress = 8;
constexpr std::uint8_t kChannel = 9;
constexpr std::uint8_t kPreambleIndex = 10;
constexpr std::uint8_t kSlotDurationRstu = 11;
constexpr std::uint8_t kFiraProfile = 12;
constexpr std::uint8_t kFiraConfiguration = 13;
constexpr std::uint8_t kAndroidxConfigId = 14;
constexpr std::uint8_t kStsMode = 15;
constexpr std::uint8_t kProvisionedStsSessionKey = 16;
constexpr std::uint8_t kExpiresAtMs = 17;
constexpr std::uint8_t kOfferHash = 18;
}  // namespace session_offer
namespace session_accept {
constexpr std::uint8_t kSessionHandle = 0;
constexpr std::uint8_t kOfferHash = 1;
constexpr std::uint8_t kCredentialGeneration = 2;
constexpr std::uint8_t kAcceptedFiraProfile = 3;
constexpr std::uint8_t kAcceptedAtMs = 4;
constexpr std::uint8_t kAcceptanceHash = 5;
}  // namespace session_accept
namespace session_start {
constexpr std::uint8_t kSessionHandle = 0;
constexpr std::uint8_t kOfferHash = 1;
constexpr std::uint8_t kCredentialGeneration = 2;
constexpr std::uint8_t kStartGeneration = 3;
constexpr std::uint8_t kStartDeadlineMs = 4;
}  // namespace session_start
namespace session_stop {
constexpr std::uint8_t kSessionHandle = 0;
constexpr std::uint8_t kStopGeneration = 1;
constexpr std::uint8_t kReasonCode = 2;
constexpr std::uint8_t kStoppedAtMs = 3;
}  // namespace session_stop
namespace telemetry {
constexpr std::uint8_t kDeviceId = 0;
constexpr std::uint8_t kRegistrationId = 1;
constexpr std::uint8_t kCredentialGeneration = 2;
constexpr std::uint8_t kSessionHandle = 3;
constexpr std::uint8_t kSampleSequence = 4;
constexpr std::uint8_t kMeasuredAtMs = 5;
constexpr std::uint8_t kDistanceMm = 6;
constexpr std::uint8_t kStsQuality = 7;
constexpr std::uint8_t kRangingFlags = 8;
constexpr std::uint8_t kAuthorized = 9;
constexpr std::uint8_t kStsMode = 10;
constexpr std::uint8_t kFiraProfile = 11;
}  // namespace telemetry
namespace ack {
constexpr std::uint8_t kAckedRequestId = 0;
constexpr std::uint8_t kAckedSequence = 1;
constexpr std::uint8_t kResultGeneration = 2;
}  // namespace ack
namespace error {
constexpr std::uint8_t kErrorCode = 0;
constexpr std::uint8_t kFailedRequestId = 1;
constexpr std::uint8_t kSafeDetail = 2;
constexpr std::uint8_t kRetryable = 3;
constexpr std::uint8_t kCurrentGeneration = 4;
}  // namespace error
}  // namespace body_key

enum class RegistrationState : std::uint8_t {
    Unregistered = 0,
    Pending = 1,
    Approved = 2,
    Rejected = 3,
    Expired = 4,
    Revoked = 5,
};

enum class ErrorCode : std::uint16_t {
    Malformed = 1,
    UnsupportedVersion = 2,
    UnsupportedMessage = 3,
    InvalidState = 4,
    Unauthorized = 5,
    Forbidden = 6,
    Replay = 7,
    OutOfOrder = 8,
    Expired = 9,
    IdempotencyConflict = 10,
    CapabilityMismatch = 11,
    AliasInvalid = 12,
    AddressLengthUnsupported = 13,
    ResourceLimit = 14,
    CryptoFailure = 15,
    NotFound = 16,
    RevocationRequired = 17,
    Internal = 255,
};

constexpr char kHkdfClientToServerWriteKeyLabel[] = "RangeLink-v2/client-write-key";
constexpr char kHkdfServerToClientWriteKeyLabel[] = "RangeLink-v2/server-write-key";
constexpr char kHkdfSecureChannelIdLabel[] = "RangeLink-v2/secure-channel-id";
constexpr char kClientHelloHashDomain[] = "RangeLink-v2/client-hello-hash";
constexpr char kServerHelloSignatureDomain[] = "RangeLink-v2/server-hello-signature";
constexpr char kHelloTranscriptHashDomain[] = "RangeLink-v2/hello-transcript-hash";
constexpr char kClientFinishSignatureDomain[] = "RangeLink-v2/client-finish-signature";
constexpr char kClientFinishTranscriptHashDomain[] = "RangeLink-v2/client-finish-transcript-hash";
constexpr char kServerFinishSignatureDomain[] = "RangeLink-v2/server-finish-signature";
constexpr char kSecureChannelBindingDomain[] = "RangeLink-v2/secure-channel-binding";
constexpr char kRegisterProofOfPossessionSignatureDomain[] = "RangeLink-v2/register-proof-of-possession";
constexpr char kCapabilityDigestDomain[] = "RangeLink-v2/capability-digest";
constexpr char kRegistrationOperationHashDomain[] = "RangeLink-v2/registration-operation-hash";
constexpr char kSessionOfferHashDomain[] = "RangeLink-v2/session-offer-hash";
constexpr char kSessionAcceptanceHashDomain[] = "RangeLink-v2/session-acceptance-hash";
constexpr char kIdempotencyBodyHashDomain[] = "RangeLink-v2/idempotency-body-hash";
constexpr std::array<std::uint8_t, 2> kSupportedUwbAddressLengths = {{2, 8}};
constexpr std::array<std::uint8_t, 2> kProvisionedStsKeyLengths = {{16, 32}};
constexpr std::size_t kAndroidxUwb10ProvisionedStsKeyBytes = 16;
constexpr std::size_t kAliasMaxUnicodeScalars = 32;
constexpr std::size_t kAliasMaxUtf8Bytes = 64;
constexpr std::uint8_t kLanMajor = 2;
constexpr std::uint8_t kLanBaselineMinor = 0;
constexpr std::uint8_t kLanCurrentMinor = 1;
constexpr std::size_t kLanFrameLengthPrefixBytes = 4;
constexpr std::size_t kLanMaxMessageBytes = 65536;
constexpr std::size_t kLanMaxRegistrationsPerSnapshot = 8;
constexpr std::size_t kLanMaxRegistrationSubjectsPerSnapshot = 8;
constexpr std::size_t kLanMaxReconcileIntents = 8;
constexpr std::size_t kLanMaxReceiptWalEntries = 8;
constexpr std::size_t kLanMaxActiveUpgradeTransitionsPerCredential = 1;
constexpr std::size_t kLanMaxSamplesPerBatch = 64;
constexpr std::size_t kLanMaxErrorDetailUtf8Bytes = 192;
constexpr std::uint32_t kLanDefaultExpiryMs = 30000;
constexpr std::uint32_t kLanMaximumClockSkewMs = 120000;
constexpr std::uint64_t kLanMaintenanceMaximumAuthenticatedForwardGap = 32;
constexpr std::size_t kLanExactDuplicateResultCacheEntries = 64;
constexpr std::size_t kLanSequenceDecimalDigits = 20;
constexpr std::size_t kLanJsonMaxDepth = 8;
constexpr std::size_t kLanJsonMaxStringBytes = 4096;
constexpr std::size_t kLanJsonMaxNodesMinor0 = 256;
constexpr std::size_t kLanJsonMaxNodesMinor1 = 320;
constexpr std::size_t kLanProductionInboundRequestBytes = 4096;
constexpr std::size_t kLanProductionOutboundMinimumFrameBytes = 8192;
constexpr std::size_t kLanMaxCanonicalHelloRequestMinor0Bytes = 857;
constexpr std::size_t kLanMaxCanonicalHelloRequestMinor1Bytes = 2006;
constexpr std::size_t kLanMaxCanonicalControlHelloResultMinor0Bytes = 1044;
constexpr std::size_t kLanMaxCanonicalControlHelloResultMinor1Bytes = 1042;
constexpr std::size_t kLanMaxCanonicalAuthenticatedMigrationResumeBytes = 1051;
constexpr std::size_t kLanMaxCanonicalAuthenticatedMigrationOpenBytes = 1049;
constexpr std::size_t kLanMaxCanonicalAuthenticatedMigrationCutoverBytes = 1063;
constexpr std::size_t kLanMaxCanonicalSnapshotMinor0Bytes = 4732;
constexpr std::size_t kLanMaxCanonicalSnapshotMinor1Bytes = 6304;
constexpr std::size_t kLanMaxSnapshotJsonNodesMinor0 = 132;
constexpr std::size_t kLanMaxSnapshotJsonNodesMinor1 = 175;
constexpr std::size_t kLanPairingTokenBytes = 32;
constexpr std::uint8_t kLanControllerChallengeActivationMinor = 0;
constexpr std::uint8_t kLanControllerChallengeMode = 1;
constexpr char kLanControllerProofKeyDomain[] = "RangeLink-v2/pairing-token-verifier";
constexpr char kLanControllerRequestTranscriptDomain[] = "RangeLink-v2/controller-request-transcript-v1";
constexpr char kLanControllerProofMarker[] = "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!";
constexpr char kLanControllerChallengeProofDomain[] = "RangeLink-v2/controller-challenge-proof-v1";
constexpr char kLanControllerRotationHashDomain[] = "RangeLink-v2/controller-credential-rotation-v1";
constexpr char kLanControllerRotatedProofKeyDomain[] = "RangeLink-v2/controller-rotated-proof-key-v1";
constexpr char kLanOwnerRecoveryProofDomain[] = "RangeLink-v2/owner-recovery-proof-v1";
constexpr std::uint64_t kLanOwnerRecoveryWindowMs = 120000ULL;
constexpr std::uint8_t kLanOwnerRecoveryMaximumFailures = 5;
constexpr char kLanTlsIdentityRotationManifestDomain[] = "RangeLink-v2/tls-identity-rotation-manifest-v1";
constexpr char kLanTlsIdentityRotationKeyWrapDomain[] = "RangeLink-v2/tls-identity-key-wrap-v1";
constexpr std::uint64_t kLanTlsIdentityRotationMaximumProbeWindowMs = 300000ULL;
constexpr std::uint64_t kLanTlsIdentityRotationOldIdentityGraceMs = 604800000ULL;
constexpr std::uint32_t kLanPairingClaimWindowMs = 120000;
constexpr std::size_t kLanPairingClaimMaxFailedAttempts = 5;
constexpr std::uint32_t kLanThresholdMinMm = 100;
constexpr std::uint32_t kLanThresholdMaxMm = 30000;
constexpr char kLanDecisionOperationHashDomain[] = "RangeLink-v2/lan-registration-decision-payload";
constexpr char kLanThresholdOperationHashDomain[] = "RangeLink-v2/lan-threshold-set-payload";
constexpr char kLanUpgradeTransitionHashDomain[] = "RangeLink-v2/lan-upgrade-transition";
constexpr char kLanMigrationResumeAuthenticationHashDomain[] = "RangeLink-v2/lan-migration-resume-authenticated-request";
constexpr char kLanMigrationOpenAuthenticationHashDomain[] = "RangeLink-v2/lan-migration-open-authenticated-request";
constexpr char kLanMigrationCutoverAuthenticationHashDomain[] = "RangeLink-v2/lan-migration-cutover-authenticated-request";
constexpr std::uint64_t kLanControlSequence = 0;
constexpr std::uint8_t kLanDecisionActionApprove = 0;
constexpr std::uint8_t kLanDecisionActionReject = 1;
constexpr std::uint8_t kLanDecisionActionRevoke = 2;
constexpr std::uint8_t kLanDecisionActionDelete = 3;
constexpr char kLanReceiptDispositionApplied[] = "applied";
constexpr char kLanReceiptDispositionNotApplied[] = "notApplied";
constexpr char kLanReceiptDispositionConflict[] = "conflict";
constexpr char kLanReceiptWalStageWitnessedNotApplied[] = "WITNESSED_NOT_APPLIED";
constexpr char kLanReceiptWalStageApplying[] = "APPLYING";
constexpr char kLanReceiptWalStageApplied[] = "APPLIED";
constexpr char kLanTransitionActiveBaseline[] = "ACTIVE_BASELINE";
constexpr char kLanTransitionProbeInFlight[] = "PROBE_IN_FLIGHT";
constexpr char kLanTransitionPreparedTarget[] = "PREPARED_TARGET";
constexpr char kLanTransitionActiveTarget[] = "ACTIVE_TARGET";
constexpr char kLanMaintenanceMigrationResume[] = "migration.resume";
constexpr char kLanMaintenanceMigrationOpen[] = "migration.open";
constexpr char kLanMaintenanceMigrationReady[] = "migration.ready";
constexpr char kLanMaintenanceMigrationResult[] = "migration.result";
constexpr char kLanMaintenanceMigrationCutover[] = "migration.cutover";
constexpr char kLanMaintenanceMigrationCutoverResult[] = "migration.cutover.result";
constexpr char kLegacyFiraConfigName[] = "unicast_deferred_ds_twr_static_sts";
constexpr std::uint8_t kLegacyAndroidxConfigId = 1;
constexpr char kProductionFiraConfigName[] = "unicast_deferred_ds_twr_provisioned_sts";
constexpr std::uint8_t kProductionAndroidxConfigId = 4;
constexpr char kLegacyFiraProfile[] = "legacy_static_sts_deferred_ds_twr_6slot_v1";
constexpr char kProductionFiraProfile[] = "production_provisioned_sts_deferred_ds_twr_6slot_v1";
}  // namespace protocol
}  // namespace rangelink
