#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <type_traits>
#include <vector>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/rescue_ota_session.h"

using namespace rangelink::production;

#define CHECK(expression)                                                        \
    do {                                                                         \
        if (!(expression)) {                                                     \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,        \
                    __LINE__, #expression);                                      \
            return false;                                                        \
        }                                                                        \
    } while (false)

#define CHECK_EQ(left, right) CHECK((left) == (right))

namespace {

enum class FailOperation : uint8_t {
    None = 0,
    Begin,
    Write,
    EndStream,
    Commit,
};

class FakeInstaller final : public RescueOtaSessionInstaller {
public:
    FailOperation fail = FailOperation::None;
    size_t begin_count = 0;
    size_t write_count = 0;
    size_t end_stream_count = 0;
    size_t commit_count = 0;
    size_t abort_count = 0;
    size_t zeroize_count = 0;
    RescueOtaSessionBinding observed_binding = {};
    OtaManifestV2 observed_manifest = {};
    OtaV2VerificationContext observed_verification_context = {};
    uint8_t observed_ota_public_key_digest[32] = {};
    std::vector<uint8_t> image;
    uint8_t volatile_secret[32] = {};

    bool zeroized() const {
        uint8_t aggregate = 0;
        for (uint8_t byte : volatile_secret) {
            aggregate = static_cast<uint8_t>(aggregate | byte);
        }
        return aggregate == 0;
    }

private:
    RescueOtaInstallerStatus beginInstall(
        const OtaManifestV2 &manifest,
        const RescueOtaSessionBinding &binding,
        const OtaV2VerificationContext &verification_context,
        const uint8_t verified_ota_public_key_digest[32]
    ) override {
        ++begin_count;
        observed_manifest = manifest;
        observed_binding = binding;
        observed_verification_context = verification_context;
        memcpy(observed_ota_public_key_digest,
               verified_ota_public_key_digest,
               sizeof(observed_ota_public_key_digest));
        memset(volatile_secret, 0xa5, sizeof(volatile_secret));
        image.clear();
        return fail == FailOperation::Begin
            ? RescueOtaInstallerStatus::IoFailure
            : RescueOtaInstallerStatus::Ok;
    }

    RescueOtaInstallerStatus writeImage(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    ) override {
        ++write_count;
        if (fail == FailOperation::Write) {
            return RescueOtaInstallerStatus::IoFailure;
        }
        if (offset != image.size() || bytes == nullptr || length == 0) {
            return RescueOtaInstallerStatus::Rejected;
        }
        image.insert(image.end(), bytes, bytes + length);
        return RescueOtaInstallerStatus::Ok;
    }

    RescueOtaInstallerStatus endImageStream() override {
        ++end_stream_count;
        return fail == FailOperation::EndStream
            ? RescueOtaInstallerStatus::IoFailure
            : RescueOtaInstallerStatus::Ok;
    }

    RescueOtaInstallerStatus commitVerifiedInstall() override {
        ++commit_count;
        return fail == FailOperation::Commit
            ? RescueOtaInstallerStatus::IoFailure
            : RescueOtaInstallerStatus::Ok;
    }

    void abortInstall() override {
        ++abort_count;
        image.clear();
    }

    void zeroizeInstallerSession() override {
        ++zeroize_count;
        memset(volatile_secret, 0, sizeof(volatile_secret));
    }
};

RescueOtaSessionBinding bindingFixture(uint8_t seed = 1) {
    RescueOtaSessionBinding binding = {};
    binding.authority_serial = 1000U + seed;
    binding.board_epoch = 1500U + seed;
    binding.boot_session_nonce = 2000U + seed;
    binding.credential_epoch = 3000U + seed;
    binding.credential_generation = 3100U + seed;
    binding.credential_key_id = 3200U + seed;
    binding.maintenance_intent_generation = 3500U + seed;
    binding.rescue_software_version = 4000U + seed;
    binding.intended_target_software_version =
        binding.rescue_software_version + 1U;
    binding.frozen_state_generation = 5000U + seed;
    binding.exact_secure_version = 7;
    binding.running_rescue_partition = OtaPartition::Ota0;
    binding.running_rescue_partition_address = UINT32_C(0x00010000);
    binding.running_rescue_partition_size = UINT32_C(0x00200000);
    binding.target_partition = OtaPartition::Ota1;
    binding.target_partition_address = UINT32_C(0x00210000);
    binding.target_partition_size = UINT32_C(0x001f0000);
    binding.intended_target_image_size = 6;
    binding.intended_target_role = OtaImageRole::V5Operational;
    binding.intended_reader_abi = kRangeLinkOtaReaderAbi;
    binding.intended_writer_schema = kOtaV5StateSchemaVersion;
    binding.intended_readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    binding.intended_journal_abi = kRangeLinkOtaJournalAbi;
    binding.intended_authority_abi = kRangeLinkMigrationAuthorityAbi;
    binding.intended_feature_mask = 0;
    binding.production_hardware_lockdown_complete = true;
    for (size_t index = 0; index < sizeof(binding.board_id); ++index) {
        binding.board_id[index] = static_cast<uint8_t>(seed + index + 1U);
        binding.product_id[index] = kRangeLinkOtaProductId[index];
    }
    for (size_t index = 0; index < sizeof(binding.rescue_image_digest);
         ++index) {
        binding.rescue_image_digest[index] =
            static_cast<uint8_t>(seed + index + 17U);
        binding.frozen_state_root[index] =
            static_cast<uint8_t>(seed + index + 79U);
        binding.discovery_scope_hash[index] =
            static_cast<uint8_t>(seed + index + 113U);
        binding.product_ca_spki_digest[index] =
            static_cast<uint8_t>(seed + index + 137U);
        binding.tls_uri_san_digest[index] =
            static_cast<uint8_t>(seed + index + 163U);
        binding.controller_token_verifier[index] =
            static_cast<uint8_t>(seed + index + 191U);
        binding.ota_public_key_digest[index] =
            static_cast<uint8_t>(seed + index + 211U);
        binding.intended_target_image_digest[index] =
            static_cast<uint8_t>(index + 1U);
        binding.intended_verified_manifest_digest[index] =
            static_cast<uint8_t>(seed + index + 229U);
    }
    for (size_t index = 0;
         index < sizeof(binding.controller_credential_id); ++index) {
        binding.controller_credential_id[index] =
            static_cast<uint8_t>(seed + index + 33U);
    }
    return binding;
}

RescueOtaSessionConfig configFixture() {
    RescueOtaSessionConfig config = RescueOtaSessionConfig::secureDefaults();
    config.maximum_image_bytes = 4096;
    config.maximum_chunk_bytes = 512;
    return config;
}

OtaManifestV2 manifestFixture(const RescueOtaSessionBinding &binding) {
    OtaManifestV2 manifest = {};
    memcpy(manifest.product_id.bytes, binding.product_id,
           sizeof(binding.product_id));
    manifest.software_version = binding.intended_target_software_version;
    manifest.secure_version = binding.exact_secure_version;
    manifest.target_partition = binding.target_partition;
    manifest.production_profile = true;
    manifest.image_role = binding.intended_target_role;
    manifest.target_partition_address = binding.target_partition_address;
    manifest.target_partition_size = binding.target_partition_size;
    manifest.image_size = binding.intended_target_image_size;
    manifest.verified_image_length = binding.intended_target_image_size;
    memcpy(manifest.image_digest, binding.intended_target_image_digest,
           sizeof(manifest.image_digest));
    manifest.reader_abi = binding.intended_reader_abi;
    manifest.writer_schema = binding.intended_writer_schema;
    manifest.readable_schema_mask = binding.intended_readable_schema_mask;
    manifest.journal_abi = binding.intended_journal_abi;
    manifest.authority_abi = binding.intended_authority_abi;
    manifest.feature_mask = binding.intended_feature_mask;
    return manifest;
}

struct SignedArtifact {
    RescueOtaSessionBinding binding;
    OtaManifestV2 manifest;
    OtaV2VerificationContext context;
    uint8_t private_key[kP256PrivateKeyBytes];
};

bool signManifest(
    OtaManifestV2 &manifest,
    const uint8_t private_key[kP256PrivateKeyBytes]
) {
    static const uint8_t domain[] =
        "RangeLink-v2/ota-manifest-v2-signature";
    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    CHECK_EQ(encodeOtaManifestV2Tbs(manifest, tbs), OtaStatus::Ok);
    const ByteSpan parts[] = {
        {domain, sizeof(domain) - 1U},
        {tbs, sizeof(tbs)},
    };
    CHECK_EQ(CryptoProvider::p256SignRawLowS(
                 private_key, parts, sizeof(parts) / sizeof(parts[0]),
                 manifest.signature),
             CryptoStatus::Ok);
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    return true;
}

bool signedArtifactFixture(uint32_t image_size, SignedArtifact &artifact) {
    memset(&artifact, 0, sizeof(artifact));
    artifact.binding = bindingFixture();
    artifact.binding.intended_target_image_size = image_size;
    uint8_t public_key[kP256PublicKeyBytes] = {};
    CHECK_EQ(CryptoProvider::generateP256KeyPair(
                 artifact.private_key, public_key),
             CryptoStatus::Ok);
    const ByteSpan key_span = {public_key, sizeof(public_key)};
    CHECK_EQ(CryptoProvider::sha256(
                 &key_span, 1, artifact.binding.ota_public_key_digest),
             CryptoStatus::Ok);
    std::vector<uint8_t> intended_image(image_size, 0);
    for (size_t index = 0; index < intended_image.size(); ++index) {
        intended_image[index] = static_cast<uint8_t>(index + 1U);
    }
    const ByteSpan image_span = {
        intended_image.data(), intended_image.size()};
    CHECK_EQ(CryptoProvider::sha256(
                 &image_span, 1,
                 artifact.binding.intended_target_image_digest),
             CryptoStatus::Ok);
    artifact.manifest = manifestFixture(artifact.binding);
    CHECK(signManifest(artifact.manifest, artifact.private_key));

    uint8_t encoded[kOtaManifestV2Bytes] = {};
    CHECK_EQ(encodeOtaManifestV2(artifact.manifest, encoded), OtaStatus::Ok);
    const ByteSpan manifest_span = {encoded, sizeof(encoded)};
    CHECK_EQ(CryptoProvider::sha256(
                 &manifest_span, 1,
                 artifact.binding.intended_verified_manifest_digest),
             CryptoStatus::Ok);
    CryptoProvider::secureZero(encoded, sizeof(encoded));

    memcpy(artifact.context.base.board_id.bytes, artifact.binding.board_id,
           sizeof(artifact.binding.board_id));
    memcpy(artifact.context.base.product_id.bytes, artifact.binding.product_id,
           sizeof(artifact.binding.product_id));
    memcpy(artifact.context.base.ota_public_key, public_key,
           sizeof(artifact.context.base.ota_public_key));
    artifact.context.base.installed_software_version =
        artifact.binding.rescue_software_version;
    artifact.context.base.minimum_secure_version =
        artifact.binding.exact_secure_version;
    artifact.context.base.inactive_partition =
        artifact.binding.target_partition;
    artifact.context.base.ota_key_provisioned = true;
    artifact.context.inactive_partition_address =
        artifact.binding.target_partition_address;
    artifact.context.inactive_partition_size =
        artifact.binding.target_partition_size;
    artifact.context.allowed_image_role_mask =
        otaImageRoleMask(OtaImageRole::V5Operational);
    artifact.context.minimum_reader_abi = kRangeLinkOtaReaderAbi;
    artifact.context.required_journal_abi = kRangeLinkOtaJournalAbi;
    artifact.context.required_authority_abi =
        kRangeLinkMigrationAuthorityAbi;
    artifact.context.allowed_feature_mask = 0;
    CryptoProvider::secureZero(public_key, sizeof(public_key));
    return true;
}

void writeBe32(std::vector<uint8_t> &bytes, size_t offset, uint32_t value) {
    bytes[offset] = static_cast<uint8_t>(value >> 24U);
    bytes[offset + 1] = static_cast<uint8_t>(value >> 16U);
    bytes[offset + 2] = static_cast<uint8_t>(value >> 8U);
    bytes[offset + 3] = static_cast<uint8_t>(value);
}

std::vector<uint8_t> frame(
    RescueOtaSessionFrameType type,
    uint32_t sequence,
    const uint8_t *payload,
    size_t payload_length
) {
    std::vector<uint8_t> encoded(
        kRescueOtaSessionFrameHeaderBytes + payload_length, 0);
    encoded[0] = 'R';
    encoded[1] = '2';
    encoded[2] = 'O';
    encoded[3] = 'T';
    encoded[4] = kRescueOtaSessionProtocolVersion;
    encoded[5] = static_cast<uint8_t>(type);
    writeBe32(encoded, 8, sequence);
    encoded[12] = static_cast<uint8_t>(payload_length >> 8U);
    encoded[13] = static_cast<uint8_t>(payload_length);
    if (payload_length != 0) {
        memcpy(encoded.data() + kRescueOtaSessionFrameHeaderBytes,
               payload, payload_length);
    }
    return encoded;
}

bool sealAuthentication(
    const RescueOtaSessionBinding &binding,
    uint64_t client_id,
    uint64_t now_ms,
    RescueOtaAuthenticatedSession &authenticated,
    uint64_t serial_adjustment = 0,
    uint64_t epoch_adjustment = 0,
    uint32_t resolved_peer_ipv4 = UINT32_C(0x0a000001)
) {
    RescueOtaAuthenticatedSessionClaims claims = {};
    claims.authority_serial = binding.authority_serial + serial_adjustment;
    claims.board_epoch = binding.board_epoch;
    claims.credential_epoch = binding.credential_epoch + epoch_adjustment;
    claims.credential_generation = binding.credential_generation;
    claims.credential_key_id = binding.credential_key_id;
    claims.maintenance_intent_generation =
        binding.maintenance_intent_generation;
    claims.boot_session_nonce = binding.boot_session_nonce;
    claims.client_id = client_id;
    claims.issued_at_ms = now_ms;
    claims.expires_at_ms = now_ms + 1000U;
    claims.resolved_peer_ipv4 = resolved_peer_ipv4;
    memcpy(claims.tls_board_id, binding.board_id,
           sizeof(claims.tls_board_id));
    memcpy(claims.discovery_scope_hash, binding.discovery_scope_hash,
           sizeof(claims.discovery_scope_hash));
    memcpy(claims.product_ca_spki_digest,
           binding.product_ca_spki_digest,
           sizeof(claims.product_ca_spki_digest));
    memcpy(claims.tls_uri_san_digest, binding.tls_uri_san_digest,
           sizeof(claims.tls_uri_san_digest));
    memcpy(claims.controller_credential_id,
           binding.controller_credential_id,
           sizeof(claims.controller_credential_id));
    memcpy(claims.controller_token_verifier,
           binding.controller_token_verifier,
           sizeof(claims.controller_token_verifier));
    for (size_t index = 0; index < sizeof(claims.challenge_nonce); ++index) {
        claims.challenge_nonce[index] = static_cast<uint8_t>(index + 1U);
        claims.tls_transcript_digest[index] =
            static_cast<uint8_t>(index + 43U);
        claims.tls_session_nonce[index] =
            static_cast<uint8_t>(index + 89U);
    }
    memcpy(claims.frozen_state_root, binding.frozen_state_root,
           sizeof(claims.frozen_state_root));
    return RescueOtaAuthenticatedSession::sealForTesting(
        claims, authenticated);
}

RescueOtaAuthenticatedSessionClaims authenticationClaims(
    const RescueOtaSessionBinding &binding,
    uint64_t client_id,
    uint64_t now_ms,
    uint32_t resolved_peer_ipv4
) {
    RescueOtaAuthenticatedSessionClaims claims = {};
    claims.authority_serial = binding.authority_serial;
    claims.board_epoch = binding.board_epoch;
    claims.credential_epoch = binding.credential_epoch;
    claims.credential_generation = binding.credential_generation;
    claims.credential_key_id = binding.credential_key_id;
    claims.maintenance_intent_generation =
        binding.maintenance_intent_generation;
    claims.boot_session_nonce = binding.boot_session_nonce;
    claims.client_id = client_id;
    claims.issued_at_ms = now_ms;
    claims.expires_at_ms = now_ms + 1000U;
    claims.resolved_peer_ipv4 = resolved_peer_ipv4;
    memcpy(claims.tls_board_id, binding.board_id,
           sizeof(claims.tls_board_id));
    memcpy(claims.discovery_scope_hash, binding.discovery_scope_hash,
           sizeof(claims.discovery_scope_hash));
    memcpy(claims.product_ca_spki_digest,
           binding.product_ca_spki_digest,
           sizeof(claims.product_ca_spki_digest));
    memcpy(claims.tls_uri_san_digest, binding.tls_uri_san_digest,
           sizeof(claims.tls_uri_san_digest));
    memcpy(claims.controller_credential_id,
           binding.controller_credential_id,
           sizeof(claims.controller_credential_id));
    memcpy(claims.controller_token_verifier,
           binding.controller_token_verifier,
           sizeof(claims.controller_token_verifier));
    memcpy(claims.frozen_state_root, binding.frozen_state_root,
           sizeof(claims.frozen_state_root));
    for (size_t index = 0; index < sizeof(claims.challenge_nonce); ++index) {
        claims.challenge_nonce[index] = static_cast<uint8_t>(index + 1U);
        claims.tls_transcript_digest[index] =
            static_cast<uint8_t>(index + 43U);
        claims.tls_session_nonce[index] =
            static_cast<uint8_t>(index + 89U);
    }
    return claims;
}

RescueOtaTlsChannelClaims tlsChannelClaims(
    const RescueOtaSessionBinding &binding,
    uint64_t client_id,
    uint32_t resolved_peer_ipv4
) {
    RescueOtaTlsChannelClaims claims = {};
    claims.client_id = client_id;
    claims.resolved_peer_ipv4 = resolved_peer_ipv4;
    memcpy(claims.tls_board_id, binding.board_id,
           sizeof(claims.tls_board_id));
    memcpy(claims.product_ca_spki_digest,
           binding.product_ca_spki_digest,
           sizeof(claims.product_ca_spki_digest));
    memcpy(claims.tls_uri_san_digest, binding.tls_uri_san_digest,
           sizeof(claims.tls_uri_san_digest));
    for (size_t index = 0; index < sizeof(claims.tls_transcript_digest);
         ++index) {
        claims.tls_transcript_digest[index] =
            static_cast<uint8_t>(index + 43U);
        claims.tls_session_nonce[index] =
            static_cast<uint8_t>(index + 89U);
    }
    return claims;
}

bool makeTlsChannel(
    const RescueOtaSessionBinding &binding,
    uint64_t client_id,
    uint32_t resolved_peer_ipv4,
    RescueOtaTlsChannelEvidence &channel
) {
    const RescueOtaTlsChannelClaims claims = tlsChannelClaims(
        binding, client_id, resolved_peer_ipv4);
    return RescueOtaTlsChannelEvidence::sealForTesting(claims, channel);
}

bool armAndAuthenticate(
    RescueOtaSession &session,
    const RescueOtaSessionBinding &binding,
    const RescueOtaSessionConfig &config,
    uint64_t client_id = 11,
    uint32_t peer_ipv4 = UINT32_C(0x0a000001),
    uint64_t start_ms = 100
) {
    RescueOtaSessionAdmission admission;
    CHECK(RescueOtaSessionAdmission::sealForTesting(binding, admission));
    CHECK_EQ(session.arm(admission, config, start_ms),
             RescueOtaSessionStatus::Ok);
    CHECK(!admission.validForTesting());
    CHECK_EQ(session.openClient(client_id, peer_ipv4, start_ms + 1U),
             RescueOtaSessionStatus::Ok);
    RescueOtaTlsChannelEvidence channel;
    CHECK(makeTlsChannel(binding, client_id, peer_ipv4, channel));
    CHECK_EQ(session.tlsReady(client_id, channel, start_ms + 2U),
             RescueOtaSessionStatus::Ok);
    CHECK(!channel.validForTesting());
    RescueOtaAuthenticatedSession authenticated;
    CHECK(sealAuthentication(
        binding, client_id, start_ms + 2U, authenticated, 0, 0,
        peer_ipv4));
    CHECK_EQ(session.acceptAuthenticatedSession(
                 client_id, authenticated, start_ms + 3U),
             RescueOtaSessionStatus::Ok);
    CHECK(!authenticated.validForTesting());
    return true;
}

bool sendManifest(
    RescueOtaSession &session,
    uint64_t client_id,
    const OtaManifestV2 &manifest,
    uint64_t now_ms,
    bool fragmented = false
) {
    uint8_t encoded[kOtaManifestV2Bytes] = {};
    CHECK_EQ(encodeOtaManifestV2(manifest, encoded), OtaStatus::Ok);
    const std::vector<uint8_t> message = frame(
        RescueOtaSessionFrameType::Manifest, 0, encoded, sizeof(encoded));
    if (!fragmented) {
        CHECK_EQ(session.receiveBytes(
                     client_id, message.data(), message.size(), now_ms),
                 RescueOtaSessionStatus::Ok);
        return true;
    }
    for (size_t index = 0; index < message.size(); ++index) {
        CHECK_EQ(session.receiveBytes(
                     client_id, &message[index], 1, now_ms),
                 RescueOtaSessionStatus::Ok);
    }
    return true;
}

bool authorizePendingManifest(
    RescueOtaSession &session,
    const SignedArtifact &artifact,
    uint64_t client_id,
    uint64_t now_ms
) {
    RescueOtaManifestAuthorization authorization;
    CHECK_EQ(session.verifyPendingManifestAuthorization(
                 client_id, artifact.context, authorization, now_ms),
             RescueOtaSessionStatus::Ok);
    CHECK(authorization.validForTesting());
    CHECK_EQ(session.beginAuthorizedInstall(
                 client_id, authorization, now_ms + 1U),
             RescueOtaSessionStatus::Ok);
    CHECK(!authorization.validForTesting());
    return true;
}

bool startStreaming(
    RescueOtaSession &session,
    const SignedArtifact &artifact,
    const RescueOtaSessionConfig &config,
    FakeInstaller &installer,
    uint64_t client_id = 11
) {
    CHECK(armAndAuthenticate(session, artifact.binding, config, client_id));
    CHECK(sendManifest(session, client_id, artifact.manifest, 104));
    CHECK_EQ(session.state(),
             RescueOtaSessionState::AwaitingManifestAuthorization);
    CHECK(authorizePendingManifest(session, artifact, client_id, 105));
    CHECK_EQ(session.state(), RescueOtaSessionState::Streaming);
    CHECK_EQ(installer.begin_count, 1U);
    CHECK(session.installerActiveForTesting());
    return true;
}

RescueOtaInstallTerminalClaims terminalClaims(
    const SignedArtifact &artifact
) {
    RescueOtaInstallTerminalClaims claims = {};
    claims.authority_serial = artifact.binding.authority_serial;
    claims.boot_session_nonce = artifact.binding.boot_session_nonce;
    claims.client_id = 11;
    claims.target_partition = artifact.binding.target_partition;
    claims.target_partition_address =
        artifact.binding.target_partition_address;
    claims.target_partition_size = artifact.binding.target_partition_size;
    claims.streamed_length = artifact.manifest.image_size;
    claims.full_readback_length = artifact.manifest.image_size;
    memcpy(claims.manifest_authorization_digest,
           artifact.binding.intended_verified_manifest_digest,
           sizeof(claims.manifest_authorization_digest));
    memcpy(claims.streaming_digest, artifact.manifest.image_digest,
           sizeof(claims.streaming_digest));
    memcpy(claims.full_readback_digest, artifact.manifest.image_digest,
           sizeof(claims.full_readback_digest));
    for (size_t index = 0; index < sizeof(claims.tls_session_nonce); ++index) {
        claims.tls_session_nonce[index] =
            static_cast<uint8_t>(index + 89U);
        claims.challenge_nonce[index] = static_cast<uint8_t>(index + 1U);
    }
    return claims;
}

bool completeWithEvidence(
    RescueOtaSession &session,
    const SignedArtifact &artifact,
    uint64_t client_id,
    uint64_t now_ms
) {
    RescueOtaInstallTerminalClaims claims = terminalClaims(artifact);
    claims.client_id = client_id;
    RescueOtaInstallTerminalEvidence evidence;
    CHECK(RescueOtaInstallTerminalEvidence::sealForTesting(
        claims, evidence));
    CHECK_EQ(session.completeWithTerminalEvidence(
                 client_id, evidence, now_ms),
             RescueOtaSessionStatus::Completed);
    CHECK(!evidence.validForTesting());
    return true;
}

bool typeSafetyAndAdmissionOneShot() {
    static_assert(!std::is_copy_constructible<
                      RescueOtaSessionAdmission>::value,
                  "admission must not copy");
    static_assert(!std::is_move_constructible<
                      RescueOtaSessionAdmission>::value,
                  "admission must not move");
    static_assert(!std::is_constructible<
                      RescueOtaSessionAdmission, bool>::value,
                  "bool must not become admission");
    static_assert(!std::is_constructible<
                      RescueOtaSessionAdmission, decltype(nullptr)>::value,
                  "null must not become admission");
    static_assert(!std::is_copy_constructible<
                      RescueOtaAuthenticatedSession>::value,
                  "authenticated session must not copy");
    static_assert(!std::is_move_constructible<
                      RescueOtaAuthenticatedSession>::value,
                  "authenticated session must not move");
    static_assert(!std::is_copy_constructible<
                      RescueOtaTlsChannelEvidence>::value,
                  "TLS channel evidence must not copy");
    static_assert(!std::is_move_constructible<
                      RescueOtaTlsChannelEvidence>::value,
                  "TLS channel evidence must not move");
    static_assert(!std::is_copy_constructible<
                      RescueOtaManifestAuthorization>::value,
                  "manifest authorization must not copy");
    static_assert(!std::is_move_constructible<
                      RescueOtaManifestAuthorization>::value,
                  "manifest authorization must not move");
    static_assert(!std::is_constructible<
                      RescueOtaManifestAuthorization, bool>::value,
                  "bool must not become manifest authorization");
    static_assert(!std::is_copy_constructible<
                      RescueOtaInstallTerminalEvidence>::value,
                  "terminal evidence must not copy");
    static_assert(!std::is_move_constructible<
                      RescueOtaInstallTerminalEvidence>::value,
                  "terminal evidence must not move");
    using Arm = RescueOtaSessionStatus (RescueOtaSession::*)(
        RescueOtaSessionAdmission &, const RescueOtaSessionConfig &, uint64_t);
    using Authenticate = RescueOtaSessionStatus (RescueOtaSession::*)(
        uint64_t, RescueOtaAuthenticatedSession &, uint64_t);
    static_assert(std::is_same<decltype(&RescueOtaSession::arm), Arm>::value,
                  "arm signature must remain typed");
    static_assert(std::is_same<
                      decltype(&RescueOtaSession::acceptAuthenticatedSession),
                      Authenticate>::value,
                  "authentication signature must remain typed");
    static_assert(!std::is_invocable<
                      Arm, RescueOtaSession &, bool,
                      const RescueOtaSessionConfig &, uint64_t>::value,
                  "raw bool authorization is forbidden");
    static_assert(!std::is_invocable<
                      Authenticate, RescueOtaSession &, uint64_t, bool,
                      uint64_t>::value,
                  "raw bool authentication is forbidden");

    const RescueOtaSessionConfig config = configFixture();
    const RescueOtaSessionBinding binding = bindingFixture();
    FakeInstaller installer;
    RescueOtaSession session(installer);
    RescueOtaSessionAdmission empty;
    CHECK_EQ(session.arm(empty, config, 1),
             RescueOtaSessionStatus::AdmissionRejected);
    CHECK_EQ(session.state(), RescueOtaSessionState::Disabled);
    CHECK(session.sensitiveStateZeroForTesting());

    RescueOtaSessionAdmission admission;
    CHECK(RescueOtaSessionAdmission::sealForTesting(binding, admission));
    CHECK_EQ(session.arm(admission, config, 2), RescueOtaSessionStatus::Ok);
    CHECK(!admission.validForTesting());
    FakeInstaller other_installer;
    RescueOtaSession other(other_installer);
    CHECK_EQ(other.arm(admission, config, 2),
             RescueOtaSessionStatus::AdmissionRejected);
    CHECK_EQ(session.openClient(11, UINT32_C(0x0a000001), 3),
             RescueOtaSessionStatus::Ok);
    CHECK_EQ(session.openClient(12, UINT32_C(0x0a000002), 3),
             RescueOtaSessionStatus::Busy);
    RescueOtaTlsChannelEvidence wrong_channel;
    CHECK(makeTlsChannel(
        binding, 12, UINT32_C(0x0a000002), wrong_channel));
    CHECK_EQ(session.tlsReady(12, wrong_channel, 4),
             RescueOtaSessionStatus::WrongClient);
    session.shutdown();
    CHECK_EQ(session.state(), RescueOtaSessionState::Disabled);
    CHECK(session.sensitiveStateZeroForTesting());
    CHECK(installer.zeroized());
    return true;
}

bool authenticationBindingReplayAndRateLimit() {
    RescueOtaSessionConfig config = configFixture();
    config.peer_failure_limit = 2;
    config.global_failure_limit = 3;
    const RescueOtaSessionBinding binding = bindingFixture();
    FakeInstaller installer;
    RescueOtaSession session(installer);
    RescueOtaSessionAdmission admission;
    CHECK(RescueOtaSessionAdmission::sealForTesting(binding, admission));
    CHECK_EQ(session.arm(admission, config, 100),
             RescueOtaSessionStatus::Ok);

    CHECK_EQ(session.openClient(11, UINT32_C(0x0a000001), 101),
             RescueOtaSessionStatus::Ok);
    RescueOtaTlsChannelEvidence channel_11;
    CHECK(makeTlsChannel(
        binding, 11, UINT32_C(0x0a000001), channel_11));
    CHECK_EQ(session.tlsReady(11, channel_11, 102),
             RescueOtaSessionStatus::Ok);
    RescueOtaAuthenticatedSession wrong_serial;
    CHECK(sealAuthentication(binding, 11, 102, wrong_serial, 1));
    CHECK_EQ(session.acceptAuthenticatedSession(11, wrong_serial, 103),
             RescueOtaSessionStatus::AuthenticationRejected);
    CHECK(!wrong_serial.validForTesting());
    CHECK_EQ(session.state(), RescueOtaSessionState::Listening);
    CHECK(session.clientStateZeroForTesting());

    CHECK_EQ(session.openClient(12, UINT32_C(0x0a000001), 104),
             RescueOtaSessionStatus::Ok);
    RescueOtaTlsChannelEvidence channel_12;
    CHECK(makeTlsChannel(
        binding, 12, UINT32_C(0x0a000001), channel_12));
    CHECK_EQ(session.tlsReady(12, channel_12, 105),
             RescueOtaSessionStatus::Ok);
    RescueOtaAuthenticatedSession wrong_client;
    CHECK(sealAuthentication(binding, 99, 105, wrong_client));
    CHECK_EQ(session.acceptAuthenticatedSession(12, wrong_client, 106),
             RescueOtaSessionStatus::AuthenticationRejected);
    CHECK(!wrong_client.validForTesting());
    CHECK_EQ(session.openClient(13, UINT32_C(0x0a000001), 107),
             RescueOtaSessionStatus::RateLimited);

    CHECK_EQ(session.openClient(21, UINT32_C(0x0a000002), 107),
             RescueOtaSessionStatus::Ok);
    RescueOtaTlsChannelEvidence channel_21;
    CHECK(makeTlsChannel(
        binding, 21, UINT32_C(0x0a000002), channel_21));
    CHECK_EQ(session.tlsReady(21, channel_21, 108),
             RescueOtaSessionStatus::Ok);
    RescueOtaAuthenticatedSession wrong_epoch;
    CHECK(sealAuthentication(binding, 21, 108, wrong_epoch, 0, 1,
                             UINT32_C(0x0a000002)));
    CHECK_EQ(session.acceptAuthenticatedSession(21, wrong_epoch, 109),
             RescueOtaSessionStatus::AuthenticationRejected);
    CHECK_EQ(session.openClient(22, UINT32_C(0x0a000003), 110),
             RescueOtaSessionStatus::RateLimited);

    // A fresh session proves the successful token is one-shot and tied to the
    // exact client/admission without needing any persistent replay ledger.
    FakeInstaller replay_installer;
    RescueOtaSession replay(replay_installer);
    CHECK(armAndAuthenticate(replay, binding, config, 31,
                             UINT32_C(0x0a000004), 200));
    RescueOtaAuthenticatedSession consumed;
    CHECK(!consumed.validForTesting());
    CHECK_EQ(replay.acceptAuthenticatedSession(31, consumed, 204),
             RescueOtaSessionStatus::InvalidState);
    CHECK_EQ(replay.state(), RescueOtaSessionState::AwaitingManifest);
    return true;
}

bool discoveryHardwareAndCanonicalAdmission() {
    CHECK(strcmp(kRescueOtaDiscoveryServiceType,
                 "_rangelink-rescue._tcp") == 0);
    CHECK(strcmp(kRescueOtaDiscoveryServiceType, "_uwb-access._tcp") != 0);
    CHECK(strstr(kRescueOtaDiscoveryServiceType, "uwb-access") == nullptr);

    RescueOtaSessionBinding binding = bindingFixture();
    RescueOtaSessionConfig config = configFixture();
    FakeInstaller installer;
    RescueOtaSession session(installer);
    RescueOtaSessionAdmission admission;
    CHECK(RescueOtaSessionAdmission::sealForTesting(binding, admission));
    CHECK_EQ(session.arm(admission, config, 10), RescueOtaSessionStatus::Ok);
    RescueOtaDiscoveryHint hint = {};
    CHECK_EQ(session.discoveryHint(hint), RescueOtaSessionStatus::Ok);
    CHECK_EQ(hint.protocol_version, kRescueOtaSessionProtocolVersion);
    CHECK_EQ(hint.maintenance_intent_generation,
             binding.maintenance_intent_generation);
    CHECK_EQ(memcmp(hint.board_scope_hash, binding.discovery_scope_hash,
                    sizeof(hint.board_scope_hash)), 0);
    CHECK(memcmp(hint.board_scope_hash, binding.board_id,
                 sizeof(binding.board_id)) != 0);

    config.publish_discovery_hint = false;
    FakeInstaller hidden_installer;
    RescueOtaSession hidden(hidden_installer);
    RescueOtaSessionAdmission hidden_admission;
    CHECK(RescueOtaSessionAdmission::sealForTesting(
        binding, hidden_admission));
    CHECK_EQ(hidden.arm(hidden_admission, config, 10),
             RescueOtaSessionStatus::Ok);
    memset(&hint, 0xa5, sizeof(hint));
    CHECK_EQ(hidden.discoveryHint(hint),
             RescueOtaSessionStatus::NotAvailable);
    uint8_t aggregate = 0;
    const uint8_t *hint_bytes = reinterpret_cast<const uint8_t *>(&hint);
    for (size_t index = 0; index < sizeof(hint); ++index) {
        aggregate = static_cast<uint8_t>(aggregate | hint_bytes[index]);
    }
    CHECK_EQ(aggregate, 0U);

    for (uint8_t failure = 0; failure < 5; ++failure) {
        RescueOtaSessionBinding rejected = binding;
        if (failure == 0) {
            rejected.production_hardware_lockdown_complete = false;
        } else if (failure == 1) {
            rejected.target_partition = rejected.running_rescue_partition;
        } else if (failure == 2) {
            rejected.target_partition_address =
                rejected.running_rescue_partition_address + 0x1000U;
        } else if (failure == 3) {
            rejected.intended_target_role = OtaImageRole::V5RescueMigrator;
        } else {
            rejected.intended_target_image_size =
                rejected.target_partition_size + 1U;
        }
        RescueOtaSessionAdmission rejected_admission;
        CHECK(!RescueOtaSessionAdmission::sealForTesting(
            rejected, rejected_admission));
        CHECK(!rejected_admission.validForTesting());
    }
    return true;
}

bool endpointIdentityBindingNegatives() {
    const RescueOtaSessionBinding binding = bindingFixture();
    const RescueOtaSessionConfig config = configFixture();
    const uint32_t peer = UINT32_C(0x0a000001);

    // TLS board/IP/product-CA/URI-SAN facts are consumed before application
    // authentication. A rescue discovery hint can never substitute for them.
    for (uint8_t mutation = 0; mutation < 4; ++mutation) {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        RescueOtaSessionAdmission admission;
        CHECK(RescueOtaSessionAdmission::sealForTesting(binding, admission));
        CHECK_EQ(session.arm(admission, config, 100),
                 RescueOtaSessionStatus::Ok);
        CHECK_EQ(session.openClient(11, peer, 101),
                 RescueOtaSessionStatus::Ok);
        RescueOtaTlsChannelClaims claims = tlsChannelClaims(binding, 11, peer);
        if (mutation == 0) claims.tls_board_id[0] ^= 0x80U;
        if (mutation == 1) claims.resolved_peer_ipv4 ^= 1U;
        if (mutation == 2) claims.product_ca_spki_digest[0] ^= 0x80U;
        if (mutation == 3) claims.tls_uri_san_digest[0] ^= 0x80U;
        RescueOtaTlsChannelEvidence channel;
        CHECK(RescueOtaTlsChannelEvidence::sealForTesting(claims, channel));
        CHECK_EQ(session.tlsReady(11, channel, 102),
                 RescueOtaSessionStatus::AuthenticationRejected);
        CHECK(!channel.validForTesting());
        CHECK_EQ(session.state(), RescueOtaSessionState::Listening);
        CHECK(session.clientStateZeroForTesting());
    }

    // The controller proof is also pinned to authority intent/boot, opaque TXT
    // scope, frozen root, and the exact TLS transcript/session.
    for (uint8_t mutation = 0; mutation < 10; ++mutation) {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        RescueOtaSessionAdmission admission;
        CHECK(RescueOtaSessionAdmission::sealForTesting(binding, admission));
        CHECK_EQ(session.arm(admission, config, 200),
                 RescueOtaSessionStatus::Ok);
        CHECK_EQ(session.openClient(21, peer, 201),
                 RescueOtaSessionStatus::Ok);
        RescueOtaTlsChannelEvidence channel;
        CHECK(makeTlsChannel(binding, 21, peer, channel));
        CHECK_EQ(session.tlsReady(21, channel, 202),
                 RescueOtaSessionStatus::Ok);
        RescueOtaAuthenticatedSessionClaims claims =
            authenticationClaims(binding, 21, 202, peer);
        if (mutation == 0) claims.discovery_scope_hash[0] ^= 0x40U;
        if (mutation == 1) ++claims.maintenance_intent_generation;
        if (mutation == 2) ++claims.boot_session_nonce;
        if (mutation == 3) claims.tls_board_id[0] ^= 0x40U;
        if (mutation == 4) claims.frozen_state_root[0] ^= 0x40U;
        if (mutation == 5) claims.controller_token_verifier[0] ^= 0x40U;
        if (mutation == 6) claims.tls_transcript_digest[0] ^= 0x40U;
        if (mutation == 7) claims.tls_session_nonce[0] ^= 0x40U;
        if (mutation == 8) claims.expires_at_ms = 203;
        if (mutation == 9) ++claims.board_epoch;
        RescueOtaAuthenticatedSession authenticated;
        CHECK(RescueOtaAuthenticatedSession::sealForTesting(
            claims, authenticated));
        CHECK_EQ(session.acceptAuthenticatedSession(
                     21, authenticated, 203),
                 RescueOtaSessionStatus::AuthenticationRejected);
        CHECK(!authenticated.validForTesting());
        CHECK_EQ(session.state(), RescueOtaSessionState::Listening);
        CHECK(session.clientStateZeroForTesting());
    }
    return true;
}

bool manifestSignatureKeyAndIntentBinding() {
    const RescueOtaSessionConfig config = configFixture();

    // The authorization owns the exact verification context and key digest.
    // Mutating the caller's object after verify cannot affect install, and the
    // same move-only token cannot start a second install.
    {
        SignedArtifact artifact = {};
        CHECK(signedArtifactFixture(6, artifact));
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, artifact.binding, config));
        CHECK(sendManifest(session, 11, artifact.manifest, 104));
        const OtaV2VerificationContext frozen_context = artifact.context;
        RescueOtaManifestAuthorization authorization;
        CHECK_EQ(session.verifyPendingManifestAuthorization(
                     11, artifact.context, authorization, 105),
                 RescueOtaSessionStatus::Ok);
        artifact.context.base.board_id.bytes[0] ^= 1U;
        artifact.context.base.ota_public_key[1] ^= 1U;
        artifact.context.allowed_feature_mask ^= 1U;
        CHECK_EQ(session.beginAuthorizedInstall(11, authorization, 106),
                 RescueOtaSessionStatus::Ok);
        CHECK(!authorization.validForTesting());
        CHECK_EQ(installer.begin_count, 1U);
        CHECK(memcmp(&installer.observed_verification_context,
                     &frozen_context, sizeof(frozen_context)) == 0);
        CHECK(memcmp(installer.observed_ota_public_key_digest,
                     artifact.binding.ota_public_key_digest,
                     sizeof(installer.observed_ota_public_key_digest)) == 0);
        CHECK_EQ(session.beginAuthorizedInstall(11, authorization, 107),
                 RescueOtaSessionStatus::InvalidState);
        CHECK_EQ(installer.begin_count, 1U);
    }

    // Wrong signature is rejected by canonical v2 production-key verification.
    {
        SignedArtifact artifact = {};
        CHECK(signedArtifactFixture(6, artifact));
        artifact.manifest.signature[0] ^= 0x80U;
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, artifact.binding, config));
        CHECK(sendManifest(session, 11, artifact.manifest, 104));
        RescueOtaManifestAuthorization authorization;
        CHECK_EQ(session.verifyPendingManifestAuthorization(
                     11, artifact.context, authorization, 105),
                 RescueOtaSessionStatus::ManifestAuthorizationRejected);
        CHECK(!authorization.validForTesting());
        CHECK_EQ(installer.begin_count, 0U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    // A different otherwise-valid OTA key cannot substitute for the key digest
    // sealed by authority admission.
    {
        SignedArtifact artifact = {};
        CHECK(signedArtifactFixture(6, artifact));
        uint8_t other_private[kP256PrivateKeyBytes] = {};
        uint8_t other_public[kP256PublicKeyBytes] = {};
        CHECK_EQ(CryptoProvider::generateP256KeyPair(
                     other_private, other_public),
                 CryptoStatus::Ok);
        memcpy(artifact.context.base.ota_public_key, other_public,
               sizeof(other_public));
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, artifact.binding, config));
        CHECK(sendManifest(session, 11, artifact.manifest, 104));
        RescueOtaManifestAuthorization authorization;
        CHECK_EQ(session.verifyPendingManifestAuthorization(
                     11, artifact.context, authorization, 105),
                 RescueOtaSessionStatus::ManifestAuthorizationRejected);
        CHECK(session.sensitiveStateZeroForTesting());
        CryptoProvider::secureZero(other_private, sizeof(other_private));
        CryptoProvider::secureZero(other_public, sizeof(other_public));
    }
    // The admission's OTA-key digest is itself authoritative.  A corrupt or
    // stale authority binding may not be ignored merely because the supplied
    // key still verifies this one manifest.
    {
        SignedArtifact artifact = {};
        CHECK(signedArtifactFixture(6, artifact));
        artifact.binding.ota_public_key_digest[0] ^= 0x40U;
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, artifact.binding, config));
        CHECK(sendManifest(session, 11, artifact.manifest, 104));
        RescueOtaManifestAuthorization authorization;
        CHECK_EQ(session.verifyPendingManifestAuthorization(
                     11, artifact.context, authorization, 105),
                 RescueOtaSessionStatus::ManifestAuthorizationRejected);
        CHECK(!authorization.validForTesting());
        CHECK_EQ(installer.begin_count, 0U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    // Resource exhaustion while hashing the authority-bound OTA key is
    // classified distinctly and fails before signature verification or flash
    // mutation. This exercises the first fallible crypto operation directly.
    {
        SignedArtifact artifact = {};
        CHECK(signedArtifactFixture(6, artifact));
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, artifact.binding, config));
        CHECK(sendManifest(session, 11, artifact.manifest, 104));
        session.forceOtaKeyHashResourceLimitForTesting(true);
        RescueOtaManifestAuthorization authorization;
        CHECK_EQ(session.verifyPendingManifestAuthorization(
                     11, artifact.context, authorization, 105),
                 RescueOtaSessionStatus::ResourceLimit);
        CHECK_EQ(installer.begin_count, 0U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    // Resource exhaustion during signed-manifest verification is likewise
    // operational and fail-closed; it never creates an authorization token or
    // starts flash mutation.
    {
        SignedArtifact artifact = {};
        CHECK(signedArtifactFixture(6, artifact));
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, artifact.binding, config));
        CHECK(sendManifest(session, 11, artifact.manifest, 104));
        session.forceManifestVerificationResourceLimitForTesting(true);
        RescueOtaManifestAuthorization authorization;
        CHECK_EQ(session.verifyPendingManifestAuthorization(
                     11, artifact.context, authorization, 105),
                 RescueOtaSessionStatus::ResourceLimit);
        CHECK_EQ(installer.begin_count, 0U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    // Even a valid signature under the intended key is insufficient when the
    // artifact differs from the exact maintenance intent.
    {
        SignedArtifact artifact = {};
        CHECK(signedArtifactFixture(6, artifact));
        OtaManifestV2 alternate = artifact.manifest;
        ++alternate.software_version;
        alternate.image_digest[0] ^= 0x20U;
        CHECK(signManifest(alternate, artifact.private_key));
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, artifact.binding, config));
        uint8_t encoded[kOtaManifestV2Bytes] = {};
        CHECK_EQ(encodeOtaManifestV2(alternate, encoded), OtaStatus::Ok);
        const std::vector<uint8_t> message = frame(
            RescueOtaSessionFrameType::Manifest, 0, encoded, sizeof(encoded));
        CHECK_EQ(session.receiveBytes(
                     11, message.data(), message.size(), 104),
                 RescueOtaSessionStatus::ManifestRejected);
        CHECK_EQ(installer.begin_count, 0U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    // Authority also binds the digest of the complete verified signed
    // manifest, not just its decoded fields.
    {
        SignedArtifact artifact = {};
        CHECK(signedArtifactFixture(6, artifact));
        artifact.binding.intended_verified_manifest_digest[0] ^= 0x40U;
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, artifact.binding, config));
        CHECK(sendManifest(session, 11, artifact.manifest, 104));
        RescueOtaManifestAuthorization authorization;
        CHECK_EQ(session.verifyPendingManifestAuthorization(
                     11, artifact.context, authorization, 105),
                 RescueOtaSessionStatus::ManifestAuthorizationRejected);
        CHECK_EQ(installer.begin_count, 0U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    return true;
}

bool terminalDigestLengthAndReadbackBinding() {
    const RescueOtaSessionConfig config = configFixture();
    for (uint8_t mutation = 0; mutation < 5; ++mutation) {
        SignedArtifact artifact = {};
        CHECK(signedArtifactFixture(6, artifact));
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(startStreaming(session, artifact, config, installer));
        const uint8_t image[] = {1, 2, 3, 4, 5, 6};
        const std::vector<uint8_t> chunk = frame(
            RescueOtaSessionFrameType::ImageChunk, 1, image, sizeof(image));
        CHECK_EQ(session.receiveBytes(
                     11, chunk.data(), chunk.size(), 107),
                 RescueOtaSessionStatus::Ok);
        const std::vector<uint8_t> finish = frame(
            RescueOtaSessionFrameType::Finish, 2, nullptr, 0);
        CHECK_EQ(session.receiveBytes(
                     11, finish.data(), finish.size(), 108),
                 RescueOtaSessionStatus::Ok);
        RescueOtaInstallTerminalClaims claims = terminalClaims(artifact);
        if (mutation == 0) claims.streaming_digest[0] ^= 0x80U;
        if (mutation == 1) claims.full_readback_digest[0] ^= 0x80U;
        if (mutation == 2) --claims.full_readback_length;
        if (mutation == 3) claims.target_partition_address += 0x1000U;
        if (mutation == 4) {
            claims.manifest_authorization_digest[0] ^= 0x80U;
        }
        RescueOtaInstallTerminalEvidence evidence;
        CHECK(RescueOtaInstallTerminalEvidence::sealForTesting(
            claims, evidence));
        CHECK_EQ(session.completeWithTerminalEvidence(
                     11, evidence, 109),
                 RescueOtaSessionStatus::TerminalEvidenceRejected);
        CHECK(!evidence.validForTesting());
        CHECK_EQ(installer.commit_count, 0U);
        CHECK_EQ(installer.abort_count, 1U);
        CHECK(session.sensitiveStateZeroForTesting());
    }

    // Wrong bytes of the right length produce internally consistent stream and
    // readback hashes, but still cannot match the signed intended image digest.
    {
        SignedArtifact artifact = {};
        CHECK(signedArtifactFixture(6, artifact));
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(startStreaming(session, artifact, config, installer));
        const uint8_t wrong_image[] = {9, 9, 9, 9, 9, 9};
        const std::vector<uint8_t> chunk = frame(
            RescueOtaSessionFrameType::ImageChunk, 1, wrong_image,
            sizeof(wrong_image));
        CHECK_EQ(session.receiveBytes(
                     11, chunk.data(), chunk.size(), 107),
                 RescueOtaSessionStatus::Ok);
        const std::vector<uint8_t> finish = frame(
            RescueOtaSessionFrameType::Finish, 2, nullptr, 0);
        CHECK_EQ(session.receiveBytes(
                     11, finish.data(), finish.size(), 108),
                 RescueOtaSessionStatus::Ok);
        RescueOtaInstallTerminalClaims claims = terminalClaims(artifact);
        const ByteSpan wrong_span = {wrong_image, sizeof(wrong_image)};
        CHECK_EQ(CryptoProvider::sha256(
                     &wrong_span, 1, claims.streaming_digest),
                 CryptoStatus::Ok);
        memcpy(claims.full_readback_digest, claims.streaming_digest,
               sizeof(claims.full_readback_digest));
        RescueOtaInstallTerminalEvidence evidence;
        CHECK(RescueOtaInstallTerminalEvidence::sealForTesting(
            claims, evidence));
        CHECK_EQ(session.completeWithTerminalEvidence(
                     11, evidence, 109),
                 RescueOtaSessionStatus::TerminalEvidenceRejected);
        CHECK_EQ(installer.abort_count, 1U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    return true;
}

bool fragmentedSuccessAndExactBinding() {
    SignedArtifact artifact = {};
    CHECK(signedArtifactFixture(6, artifact));
    const RescueOtaSessionConfig config = configFixture();
    FakeInstaller installer;
    RescueOtaSession session(installer);
    CHECK(armAndAuthenticate(session, artifact.binding, config));
    CHECK(sendManifest(session, 11, artifact.manifest, 104, true));
    CHECK(authorizePendingManifest(session, artifact, 11, 105));
    CHECK_EQ(installer.begin_count, 1U);
    CHECK_EQ(installer.observed_binding.authority_serial,
             artifact.binding.authority_serial);
    CHECK_EQ(memcmp(installer.observed_binding.frozen_state_root,
                    artifact.binding.frozen_state_root,
                    sizeof(artifact.binding.frozen_state_root)), 0);

    const uint8_t first[] = {1, 2, 3};
    const uint8_t second[] = {4, 5, 6};
    const std::vector<uint8_t> first_frame = frame(
        RescueOtaSessionFrameType::ImageChunk, 1, first, sizeof(first));
    const std::vector<uint8_t> second_frame = frame(
        RescueOtaSessionFrameType::ImageChunk, 2, second, sizeof(second));
    CHECK_EQ(session.receiveBytes(
                 11, first_frame.data(), 5, 107),
             RescueOtaSessionStatus::Ok);
    CHECK_EQ(session.receiveBytes(
                 11, first_frame.data() + 5, first_frame.size() - 5, 107),
             RescueOtaSessionStatus::Ok);
    CHECK_EQ(session.receiveBytes(
                 11, second_frame.data(), second_frame.size(), 108),
             RescueOtaSessionStatus::Ok);
    const std::vector<uint8_t> finish = frame(
        RescueOtaSessionFrameType::Finish, 3, nullptr, 0);
    CHECK_EQ(session.receiveBytes(11, finish.data(), finish.size(), 109),
             RescueOtaSessionStatus::Ok);
    CHECK_EQ(session.state(),
             RescueOtaSessionState::AwaitingTerminalEvidence);
    CHECK(completeWithEvidence(session, artifact, 11, 110));
    CHECK_EQ(session.state(), RescueOtaSessionState::Completed);
    CHECK_EQ(installer.write_count, 2U);
    CHECK_EQ(installer.end_stream_count, 1U);
    CHECK_EQ(installer.commit_count, 1U);
    CHECK_EQ(installer.abort_count, 0U);
    CHECK_EQ(installer.image.size(), 6U);
    for (size_t index = 0; index < installer.image.size(); ++index) {
        CHECK_EQ(installer.image[index], static_cast<uint8_t>(index + 1U));
    }
    CHECK(installer.zeroized());
    CHECK(session.sensitiveStateZeroForTesting());
    return true;
}

bool manifestAndOrderFaultsFailClosed() {
    const RescueOtaSessionBinding binding = bindingFixture();
    const RescueOtaSessionConfig config = configFixture();

    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, binding, config));
        const uint8_t byte = 7;
        const std::vector<uint8_t> out_of_order = frame(
            RescueOtaSessionFrameType::ImageChunk, 0, &byte, 1);
        CHECK_EQ(session.receiveBytes(
                     11, out_of_order.data(), out_of_order.size(), 104),
                 RescueOtaSessionStatus::ProtocolFault);
        CHECK_EQ(installer.begin_count, 0U);
        CHECK_EQ(session.state(), RescueOtaSessionState::Faulted);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, binding, config));
        uint8_t short_manifest[kOtaManifestV2Bytes - 1U] = {};
        const std::vector<uint8_t> malformed = frame(
            RescueOtaSessionFrameType::Manifest, 0, short_manifest,
            sizeof(short_manifest));
        CHECK_EQ(session.receiveBytes(
                     11, malformed.data(), malformed.size(), 104),
                 RescueOtaSessionStatus::ProtocolFault);
        CHECK_EQ(installer.begin_count, 0U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, binding, config));
        OtaManifestV2 wrong_target = manifestFixture(binding);
        wrong_target.target_partition = OtaPartition::Ota0;
        uint8_t encoded[kOtaManifestV2Bytes] = {};
        CHECK_EQ(encodeOtaManifestV2(wrong_target, encoded), OtaStatus::Ok);
        const std::vector<uint8_t> message = frame(
            RescueOtaSessionFrameType::Manifest, 0, encoded, sizeof(encoded));
        CHECK_EQ(session.receiveBytes(
                     11, message.data(), message.size(), 104),
                 RescueOtaSessionStatus::ManifestRejected);
        CHECK_EQ(installer.begin_count, 0U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, binding, config));
        OtaManifestV2 wrong_role = manifestFixture(binding);
        wrong_role.image_role = OtaImageRole::V5RescueMigrator;
        wrong_role.writer_schema = kPersistentSchemaVersionV4;
        wrong_role.readable_schema_mask =
            otaReadableSchemaBit(kPersistentSchemaVersionV3) |
            otaReadableSchemaBit(kPersistentSchemaVersionV4) |
            otaReadableSchemaBit(kOtaV5StateSchemaVersion);
        uint8_t encoded[kOtaManifestV2Bytes] = {};
        CHECK_EQ(encodeOtaManifestV2(wrong_role, encoded), OtaStatus::Ok);
        const std::vector<uint8_t> message = frame(
            RescueOtaSessionFrameType::Manifest, 0, encoded, sizeof(encoded));
        CHECK_EQ(session.receiveBytes(
                     11, message.data(), message.size(), 104),
                 RescueOtaSessionStatus::ManifestRejected);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, binding, config));
        const OtaManifestV2 manifest = manifestFixture(binding);
        uint8_t encoded[kOtaManifestV2Bytes] = {};
        CHECK_EQ(encodeOtaManifestV2(manifest, encoded), OtaStatus::Ok);
        const std::vector<uint8_t> wrong_sequence = frame(
            RescueOtaSessionFrameType::Manifest, 1, encoded, sizeof(encoded));
        CHECK_EQ(session.receiveBytes(
                     11, wrong_sequence.data(), wrong_sequence.size(), 104),
                 RescueOtaSessionStatus::ProtocolFault);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    return true;
}

bool streamLengthAndInstallerFailuresAbort() {
    SignedArtifact artifact = {};
    CHECK(signedArtifactFixture(6, artifact));
    const RescueOtaSessionConfig config = configFixture();

    for (FailOperation fail : {FailOperation::Begin, FailOperation::Write,
                               FailOperation::EndStream,
                               FailOperation::Commit}) {
        FakeInstaller installer;
        installer.fail = fail;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, artifact.binding, config));
        CHECK(sendManifest(session, 11, artifact.manifest, 104));
        if (fail == FailOperation::Begin) {
            RescueOtaManifestAuthorization authorization;
            CHECK_EQ(session.verifyPendingManifestAuthorization(
                         11, artifact.context, authorization, 105),
                     RescueOtaSessionStatus::Ok);
            CHECK_EQ(session.beginAuthorizedInstall(
                         11, authorization, 106),
                     RescueOtaSessionStatus::InstallerFailure);
        } else {
            CHECK(authorizePendingManifest(session, artifact, 11, 105));
            const uint8_t image[] = {1, 2, 3, 4, 5, 6};
            const std::vector<uint8_t> chunk = frame(
                RescueOtaSessionFrameType::ImageChunk, 1, image,
                sizeof(image));
            const RescueOtaSessionStatus write_status = session.receiveBytes(
                11, chunk.data(), chunk.size(), 107);
            if (fail == FailOperation::Write) {
                CHECK_EQ(write_status,
                         RescueOtaSessionStatus::InstallerFailure);
            } else {
                CHECK_EQ(write_status, RescueOtaSessionStatus::Ok);
                const std::vector<uint8_t> finish = frame(
                    RescueOtaSessionFrameType::Finish, 2, nullptr, 0);
                const RescueOtaSessionStatus end_status = session.receiveBytes(
                    11, finish.data(), finish.size(), 108);
                if (fail == FailOperation::EndStream) {
                    CHECK_EQ(end_status,
                             RescueOtaSessionStatus::InstallerFailure);
                } else {
                    CHECK_EQ(end_status, RescueOtaSessionStatus::Ok);
                    const RescueOtaInstallTerminalClaims claims =
                        terminalClaims(artifact);
                    RescueOtaInstallTerminalEvidence evidence;
                    CHECK(RescueOtaInstallTerminalEvidence::sealForTesting(
                        claims, evidence));
                    CHECK_EQ(session.completeWithTerminalEvidence(
                                 11, evidence, 109),
                             RescueOtaSessionStatus::InstallerFailure);
                }
            }
        }
        CHECK_EQ(installer.abort_count, 1U);
        CHECK(installer.zeroized());
        CHECK(session.sensitiveStateZeroForTesting());
        CHECK_EQ(session.state(), RescueOtaSessionState::Faulted);
    }

    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(startStreaming(session, artifact, config, installer));
        const uint8_t short_image[] = {1, 2, 3};
        const std::vector<uint8_t> chunk = frame(
            RescueOtaSessionFrameType::ImageChunk, 1, short_image,
            sizeof(short_image));
        CHECK_EQ(session.receiveBytes(
                     11, chunk.data(), chunk.size(), 107),
                 RescueOtaSessionStatus::Ok);
        const std::vector<uint8_t> finish = frame(
            RescueOtaSessionFrameType::Finish, 2, nullptr, 0);
        CHECK_EQ(session.receiveBytes(
                     11, finish.data(), finish.size(), 108),
                 RescueOtaSessionStatus::SizeExceeded);
        CHECK_EQ(installer.abort_count, 1U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(startStreaming(session, artifact, config, installer));
        const uint8_t too_much[] = {1, 2, 3, 4, 5, 6, 7};
        const std::vector<uint8_t> chunk = frame(
            RescueOtaSessionFrameType::ImageChunk, 1, too_much,
            sizeof(too_much));
        CHECK_EQ(session.receiveBytes(
                     11, chunk.data(), chunk.size(), 107),
                 RescueOtaSessionStatus::SizeExceeded);
        CHECK_EQ(installer.abort_count, 1U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    return true;
}

bool deadlinesDisconnectAndClockRegression() {
    SignedArtifact artifact = {};
    CHECK(signedArtifactFixture(6, artifact));
    const RescueOtaSessionBinding &binding = artifact.binding;
    RescueOtaSessionConfig config = configFixture();
    config.handshake_timeout_ms = 5;
    config.authentication_timeout_ms = 5;
    config.manifest_timeout_ms = 5;
    config.manifest_authorization_timeout_ms = 5;
    config.stream_idle_timeout_ms = 5;
    config.terminal_evidence_timeout_ms = 5;
    config.absolute_timeout_ms = 50;

    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        RescueOtaSessionAdmission admission;
        CHECK(RescueOtaSessionAdmission::sealForTesting(binding, admission));
        CHECK_EQ(session.arm(admission, config, 100),
                 RescueOtaSessionStatus::Ok);
        CHECK_EQ(session.openClient(11, UINT32_C(0x0a000001), 101),
                 RescueOtaSessionStatus::Ok);
        CHECK_EQ(session.tick(106), RescueOtaSessionStatus::DeadlineExceeded);
        CHECK_EQ(session.state(), RescueOtaSessionState::Listening);
        CHECK(session.clientStateZeroForTesting());
        CHECK_EQ(installer.abort_count, 0U);
        CHECK_EQ(session.tick(150), RescueOtaSessionStatus::DeadlineExceeded);
        CHECK_EQ(session.state(), RescueOtaSessionState::Expired);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(startStreaming(session, artifact, config, installer));
        CHECK_EQ(session.tick(111), RescueOtaSessionStatus::DeadlineExceeded);
        CHECK_EQ(installer.abort_count, 1U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(startStreaming(session, artifact, config, installer));
        CHECK_EQ(session.disconnect(
                     11, RescueOtaDisconnectReason::PeerClosed, 107),
                 RescueOtaSessionStatus::Disconnected);
        CHECK_EQ(installer.abort_count, 1U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(startStreaming(session, artifact, config, installer));
        CHECK_EQ(session.tick(105), RescueOtaSessionStatus::ClockRegressed);
        CHECK_EQ(installer.abort_count, 1U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    return true;
}

bool parserBoundsAndTrailingFinish() {
    SignedArtifact artifact = {};
    CHECK(signedArtifactFixture(4, artifact));
    RescueOtaSessionConfig config = configFixture();
    config.maximum_chunk_bytes = 4;

    // A manifest is an authorization barrier.  No bytes belonging to the
    // image stream may be accepted or retained before the manifest has been
    // independently verified and its one-shot authorization consumed.  Test
    // every possible incomplete next-frame header, since those fragments used
    // to evade the complete-header parser and survive across the barrier.
    uint8_t encoded_manifest[kOtaManifestV2Bytes] = {};
    CHECK_EQ(encodeOtaManifestV2(
                 artifact.manifest, encoded_manifest),
             OtaStatus::Ok);
    const std::vector<uint8_t> manifest_frame = frame(
        RescueOtaSessionFrameType::Manifest, 0, encoded_manifest,
        sizeof(encoded_manifest));
    const uint8_t image[] = {1, 2, 3, 4};
    const std::vector<uint8_t> next_frame = frame(
        RescueOtaSessionFrameType::ImageChunk, 1, image, sizeof(image));
    for (size_t trailing = 1;
         trailing < kRescueOtaSessionFrameHeaderBytes; ++trailing) {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(armAndAuthenticate(session, artifact.binding, config));
        std::vector<uint8_t> combined = manifest_frame;
        combined.insert(
            combined.end(), next_frame.begin(), next_frame.begin() + trailing);
        CHECK_EQ(session.receiveBytes(
                     11, combined.data(), combined.size(), 104),
                 RescueOtaSessionStatus::ProtocolFault);
        CHECK_EQ(session.state(), RescueOtaSessionState::Faulted);
        CHECK_EQ(installer.begin_count, 0U);
        CHECK_EQ(installer.write_count, 0U);
        CHECK_EQ(installer.end_stream_count, 0U);
        CHECK_EQ(installer.commit_count, 0U);
        CHECK_EQ(installer.abort_count, 0U);
        CHECK(session.sensitiveStateZeroForTesting());
        CHECK(!session.installerActiveForTesting());
    }

    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(startStreaming(session, artifact, config, installer));
        const uint8_t too_large[] = {1, 2, 3, 4, 5};
        const std::vector<uint8_t> chunk = frame(
            RescueOtaSessionFrameType::ImageChunk, 1, too_large,
            sizeof(too_large));
        CHECK_EQ(session.receiveBytes(
                     11, chunk.data(), chunk.size(), 107),
                 RescueOtaSessionStatus::SizeExceeded);
        CHECK_EQ(installer.abort_count, 1U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    {
        FakeInstaller installer;
        RescueOtaSession session(installer);
        CHECK(startStreaming(session, artifact, config, installer));
        const uint8_t exact[] = {1, 2, 3, 4};
        const std::vector<uint8_t> chunk = frame(
            RescueOtaSessionFrameType::ImageChunk, 1, exact,
            sizeof(exact));
        CHECK_EQ(session.receiveBytes(
                     11, chunk.data(), chunk.size(), 107),
                 RescueOtaSessionStatus::Ok);
        std::vector<uint8_t> finish = frame(
            RescueOtaSessionFrameType::Finish, 2, nullptr, 0);
        finish.push_back(0xaa);
        CHECK_EQ(session.receiveBytes(
                     11, finish.data(), finish.size(), 108),
                 RescueOtaSessionStatus::ProtocolFault);
        CHECK_EQ(installer.end_stream_count, 0U);
        CHECK_EQ(installer.abort_count, 1U);
        CHECK(session.sensitiveStateZeroForTesting());
    }
    return true;
}

} // namespace

bool testRescueOtaSessionCore() {
    const struct {
        const char *name;
        bool (*run)();
    } tests[] = {
        {"type safety and admission one-shot", typeSafetyAndAdmissionOneShot},
        {"authentication binding, replay, and rate limit",
         authenticationBindingReplayAndRateLimit},
        {"discovery, hardware, and canonical admission",
         discoveryHardwareAndCanonicalAdmission},
        {"endpoint identity binding negatives",
         endpointIdentityBindingNegatives},
        {"manifest signature, key, and intent binding",
         manifestSignatureKeyAndIntentBinding},
        {"terminal digest, length, and readback binding",
         terminalDigestLengthAndReadbackBinding},
        {"fragmented success and exact binding",
         fragmentedSuccessAndExactBinding},
        {"manifest and order faults", manifestAndOrderFaultsFailClosed},
        {"stream length and installer failures",
         streamLengthAndInstallerFailuresAbort},
        {"deadlines, disconnect, and clock regression",
         deadlinesDisconnectAndClockRegression},
        {"parser bounds and trailing finish", parserBoundsAndTrailingFinish},
    };
    size_t passed = 0;
    for (const auto &test : tests) {
        if (!test.run()) {
            fprintf(stderr, "FAILED: %s\n", test.name);
            return false;
        }
        ++passed;
    }
    printf("Rescue OTA session native: PASS (%zu tests)\n", passed);
    return true;
}

#if defined(RANGELINK_RESCUE_OTA_STANDALONE)
int main() { return testRescueOtaSessionCore() ? 0 : 1; }
#endif
