#include "rangelink_production/rescue_ota_session.h"

#include <limits.h>
#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kFrameMagic[4] = {'R', '2', 'O', 'T'};
constexpr uint64_t kMaximumConfiguredTimeoutMs = UINT64_C(24) * 60U * 60U * 1000U;

void secureWipe(void *memory, size_t length) {
    volatile uint8_t *bytes = static_cast<volatile uint8_t *>(memory);
    while (length-- != 0) *bytes++ = 0;
}

uint16_t readBe16(const uint8_t *bytes) {
    return static_cast<uint16_t>(
        static_cast<uint16_t>(bytes[0]) << 8U |
        static_cast<uint16_t>(bytes[1]));
}

uint32_t readBe32(const uint8_t *bytes) {
    return static_cast<uint32_t>(bytes[0]) << 24U |
        static_cast<uint32_t>(bytes[1]) << 16U |
        static_cast<uint32_t>(bytes[2]) << 8U |
        static_cast<uint32_t>(bytes[3]);
}

bool nonzero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

bool allZero(const uint8_t *bytes, size_t length) {
    return !nonzero(bytes, length);
}

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    uint8_t difference = 0;
    for (size_t index = 0; index < length; ++index) {
        difference = static_cast<uint8_t>(difference |
            static_cast<uint8_t>(left[index] ^ right[index]));
    }
    return difference == 0;
}

bool validBindingValue(const RescueOtaSessionBinding &binding) {
    const bool source_geometry =
        binding.running_rescue_partition_address != 0 &&
        binding.running_rescue_partition_size != 0 &&
        (binding.running_rescue_partition_address & UINT32_C(0xfff)) == 0 &&
        (binding.running_rescue_partition_size & UINT32_C(0xfff)) == 0 &&
        binding.running_rescue_partition_address <=
            UINT32_MAX - binding.running_rescue_partition_size;
    const uint32_t source_end = source_geometry
        ? binding.running_rescue_partition_address +
            binding.running_rescue_partition_size
        : 0;
    const uint32_t target_end = binding.target_partition_address <=
            UINT32_MAX - binding.target_partition_size
        ? binding.target_partition_address + binding.target_partition_size
        : 0;
    const bool partitions_disjoint = source_geometry && target_end != 0 &&
        (source_end <= binding.target_partition_address ||
         target_end <= binding.running_rescue_partition_address);
    return binding.authority_serial != 0 && binding.board_epoch != 0 &&
        binding.boot_session_nonce != 0 &&
        binding.credential_epoch != 0 &&
        binding.credential_generation != 0 &&
        binding.credential_key_id != 0 &&
        binding.maintenance_intent_generation != 0 &&
        binding.rescue_software_version != 0 &&
        binding.intended_target_software_version >
            binding.rescue_software_version &&
        binding.frozen_state_generation != 0 &&
        binding.exact_secure_version != 0 &&
        static_cast<uint8_t>(binding.running_rescue_partition) <= 1U &&
        static_cast<uint8_t>(binding.target_partition) <= 1U &&
        binding.running_rescue_partition != binding.target_partition &&
        binding.target_partition_address != 0 &&
        binding.target_partition_size != 0 &&
        (binding.target_partition_address & UINT32_C(0xfff)) == 0 &&
        (binding.target_partition_size & UINT32_C(0xfff)) == 0 &&
        binding.target_partition_address <=
            UINT32_MAX - binding.target_partition_size &&
        binding.intended_target_image_size != 0 &&
        binding.intended_target_image_size <= binding.target_partition_size &&
        binding.intended_target_role == OtaImageRole::V5Operational &&
        otaImageRoleContractValid(
            binding.intended_target_role, binding.intended_reader_abi,
            binding.intended_writer_schema,
            binding.intended_readable_schema_mask,
            binding.intended_journal_abi,
            binding.intended_authority_abi,
            binding.intended_feature_mask) &&
        partitions_disjoint &&
        nonzero(binding.board_id, sizeof(binding.board_id)) &&
        nonzero(binding.product_id, sizeof(binding.product_id)) &&
        nonzero(binding.rescue_image_digest,
                sizeof(binding.rescue_image_digest)) &&
        nonzero(binding.frozen_state_root,
                sizeof(binding.frozen_state_root)) &&
        nonzero(binding.discovery_scope_hash,
                sizeof(binding.discovery_scope_hash)) &&
        nonzero(binding.product_ca_spki_digest,
                sizeof(binding.product_ca_spki_digest)) &&
        nonzero(binding.tls_uri_san_digest,
                sizeof(binding.tls_uri_san_digest)) &&
        nonzero(binding.controller_credential_id,
                sizeof(binding.controller_credential_id)) &&
        nonzero(binding.controller_token_verifier,
                sizeof(binding.controller_token_verifier)) &&
        nonzero(binding.ota_public_key_digest,
                sizeof(binding.ota_public_key_digest)) &&
        nonzero(binding.intended_target_image_digest,
                sizeof(binding.intended_target_image_digest)) &&
        nonzero(binding.intended_verified_manifest_digest,
                sizeof(binding.intended_verified_manifest_digest)) &&
        binding.production_hardware_lockdown_complete;
}

bool bindingValuesEqual(
    const RescueOtaSessionBinding &left,
    const RescueOtaSessionBinding &right
) {
    return left.authority_serial == right.authority_serial &&
        left.board_epoch == right.board_epoch &&
        left.boot_session_nonce == right.boot_session_nonce &&
        left.credential_epoch == right.credential_epoch &&
        left.credential_generation == right.credential_generation &&
        left.credential_key_id == right.credential_key_id &&
        left.maintenance_intent_generation ==
            right.maintenance_intent_generation &&
        left.rescue_software_version == right.rescue_software_version &&
        left.intended_target_software_version ==
            right.intended_target_software_version &&
        left.frozen_state_generation == right.frozen_state_generation &&
        left.exact_secure_version == right.exact_secure_version &&
        left.running_rescue_partition == right.running_rescue_partition &&
        left.running_rescue_partition_address ==
            right.running_rescue_partition_address &&
        left.running_rescue_partition_size ==
            right.running_rescue_partition_size &&
        left.target_partition == right.target_partition &&
        left.target_partition_address == right.target_partition_address &&
        left.target_partition_size == right.target_partition_size &&
        left.intended_target_image_size ==
            right.intended_target_image_size &&
        left.intended_target_role == right.intended_target_role &&
        left.intended_reader_abi == right.intended_reader_abi &&
        left.intended_writer_schema == right.intended_writer_schema &&
        left.intended_readable_schema_mask ==
            right.intended_readable_schema_mask &&
        left.intended_journal_abi == right.intended_journal_abi &&
        left.intended_authority_abi == right.intended_authority_abi &&
        left.intended_feature_mask == right.intended_feature_mask &&
        left.production_hardware_lockdown_complete ==
            right.production_hardware_lockdown_complete &&
        bytesEqual(left.board_id, right.board_id,
                   sizeof(left.board_id)) &&
        bytesEqual(left.product_id, right.product_id,
                   sizeof(left.product_id)) &&
        bytesEqual(left.rescue_image_digest, right.rescue_image_digest,
                   sizeof(left.rescue_image_digest)) &&
        bytesEqual(left.frozen_state_root, right.frozen_state_root,
                   sizeof(left.frozen_state_root)) &&
        bytesEqual(left.discovery_scope_hash, right.discovery_scope_hash,
                   sizeof(left.discovery_scope_hash)) &&
        bytesEqual(left.product_ca_spki_digest,
                   right.product_ca_spki_digest,
                   sizeof(left.product_ca_spki_digest)) &&
        bytesEqual(left.tls_uri_san_digest, right.tls_uri_san_digest,
                   sizeof(left.tls_uri_san_digest)) &&
        bytesEqual(left.controller_credential_id,
                   right.controller_credential_id,
                   sizeof(left.controller_credential_id)) &&
        bytesEqual(left.controller_token_verifier,
                   right.controller_token_verifier,
                   sizeof(left.controller_token_verifier)) &&
        bytesEqual(left.ota_public_key_digest,
                   right.ota_public_key_digest,
                   sizeof(left.ota_public_key_digest)) &&
        bytesEqual(left.intended_target_image_digest,
                   right.intended_target_image_digest,
                   sizeof(left.intended_target_image_digest)) &&
        bytesEqual(left.intended_verified_manifest_digest,
                   right.intended_verified_manifest_digest,
                   sizeof(left.intended_verified_manifest_digest));
}

} // namespace

RescueOtaSessionConfig RescueOtaSessionConfig::secureDefaults() {
    RescueOtaSessionConfig config = {};
    config.handshake_timeout_ms = 10000;
    config.authentication_timeout_ms = 10000;
    config.manifest_timeout_ms = 10000;
    config.manifest_authorization_timeout_ms = 10000;
    config.stream_idle_timeout_ms = 10000;
    config.terminal_evidence_timeout_ms = 10000;
    config.absolute_timeout_ms = 15U * 60U * 1000U;
    config.peer_cooldown_ms = 30000;
    config.global_failure_window_ms = 60000;
    config.maximum_image_bytes = 3U * 1024U * 1024U;
    config.maximum_chunk_bytes = 2048;
    config.peer_failure_limit = 3;
    config.global_failure_limit = 4;
    config.publish_discovery_hint = true;
    return config;
}

RescueOtaSessionAdmission::RescueOtaSessionAdmission()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      authority_consumer_(nullptr), binding_{} {}

RescueOtaSessionAdmission::~RescueOtaSessionAdmission() { clear(); }

void RescueOtaSessionAdmission::clear() {
    valid_ = false;
    issuer_ = nullptr;
    issuer_serial_ = 0;
    authority_consumer_ = nullptr;
    secureWipe(&binding_, sizeof(binding_));
}

bool RescueOtaSessionAdmission::seal(
    const RescueOtaSessionBinding &binding
) {
    clear();
    if (!validBindingValue(binding)) return false;
    binding_ = binding;
    valid_ = true;
    return true;
}

bool RescueOtaSessionAdmission::take(RescueOtaSessionBinding &binding) {
    secureWipe(&binding, sizeof(binding));
    if (authority_consumer_ != nullptr) {
        return authority_consumer_(*this, binding);
    }
    const bool accepted = valid_ && validBindingValue(binding_);
    if (accepted) binding = binding_;
    clear();
    return accepted;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
bool RescueOtaSessionAdmission::sealForTesting(
    const RescueOtaSessionBinding &binding,
    RescueOtaSessionAdmission &output
) {
    return output.seal(binding);
}

bool RescueOtaSessionAdmission::validForTesting() const { return valid_; }
#endif

RescueOtaAuthenticatedSession::RescueOtaAuthenticatedSession()
    : valid_(false), claims_{} {}

RescueOtaAuthenticatedSession::~RescueOtaAuthenticatedSession() { clear(); }

void RescueOtaAuthenticatedSession::clear() {
    valid_ = false;
    secureWipe(&claims_, sizeof(claims_));
}

bool RescueOtaAuthenticatedSession::seal(
    const RescueOtaAuthenticatedSessionClaims &claims
) {
    clear();
    if (claims.authority_serial == 0 || claims.board_epoch == 0 ||
        claims.credential_epoch == 0 ||
        claims.credential_generation == 0 ||
        claims.credential_key_id == 0 ||
        claims.maintenance_intent_generation == 0 ||
        claims.boot_session_nonce == 0 || claims.client_id == 0 ||
        claims.resolved_peer_ipv4 == 0 ||
        claims.issued_at_ms > claims.expires_at_ms ||
        !nonzero(claims.tls_board_id, sizeof(claims.tls_board_id)) ||
        !nonzero(claims.discovery_scope_hash,
                 sizeof(claims.discovery_scope_hash)) ||
        !nonzero(claims.product_ca_spki_digest,
                 sizeof(claims.product_ca_spki_digest)) ||
        !nonzero(claims.tls_uri_san_digest,
                 sizeof(claims.tls_uri_san_digest)) ||
        !nonzero(claims.controller_credential_id,
                 sizeof(claims.controller_credential_id)) ||
        !nonzero(claims.controller_token_verifier,
                 sizeof(claims.controller_token_verifier)) ||
        !nonzero(claims.challenge_nonce, sizeof(claims.challenge_nonce)) ||
        !nonzero(claims.tls_transcript_digest,
                 sizeof(claims.tls_transcript_digest)) ||
        !nonzero(claims.tls_session_nonce,
                 sizeof(claims.tls_session_nonce)) ||
        !nonzero(claims.frozen_state_root,
                 sizeof(claims.frozen_state_root))) {
        return false;
    }
    claims_ = claims;
    valid_ = true;
    return true;
}

bool RescueOtaAuthenticatedSession::take(
    RescueOtaAuthenticatedSessionClaims &claims
) {
    secureWipe(&claims, sizeof(claims));
    const bool accepted = valid_;
    if (accepted) claims = claims_;
    clear();
    return accepted;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
bool RescueOtaAuthenticatedSession::sealForTesting(
    const RescueOtaAuthenticatedSessionClaims &claims,
    RescueOtaAuthenticatedSession &output
) {
    const bool sealed = output.seal(claims);
    return sealed;
}

bool RescueOtaAuthenticatedSession::validForTesting() const { return valid_; }
#endif

RescueOtaTlsChannelEvidence::RescueOtaTlsChannelEvidence()
    : valid_(false), claims_{} {}

RescueOtaTlsChannelEvidence::~RescueOtaTlsChannelEvidence() { clear(); }

void RescueOtaTlsChannelEvidence::clear() {
    valid_ = false;
    secureWipe(&claims_, sizeof(claims_));
}

bool RescueOtaTlsChannelEvidence::seal(
    const RescueOtaTlsChannelClaims &claims
) {
    clear();
    if (claims.client_id == 0 || claims.resolved_peer_ipv4 == 0 ||
        !nonzero(claims.tls_board_id, sizeof(claims.tls_board_id)) ||
        !nonzero(claims.product_ca_spki_digest,
                 sizeof(claims.product_ca_spki_digest)) ||
        !nonzero(claims.tls_uri_san_digest,
                 sizeof(claims.tls_uri_san_digest)) ||
        !nonzero(claims.tls_transcript_digest,
                 sizeof(claims.tls_transcript_digest)) ||
        !nonzero(claims.tls_session_nonce,
                 sizeof(claims.tls_session_nonce))) {
        return false;
    }
    claims_ = claims;
    valid_ = true;
    return true;
}

bool RescueOtaTlsChannelEvidence::take(
    RescueOtaTlsChannelClaims &claims
) {
    secureWipe(&claims, sizeof(claims));
    const bool accepted = valid_;
    if (accepted) claims = claims_;
    clear();
    return accepted;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
bool RescueOtaTlsChannelEvidence::sealForTesting(
    const RescueOtaTlsChannelClaims &claims,
    RescueOtaTlsChannelEvidence &output
) {
    return output.seal(claims);
}

bool RescueOtaTlsChannelEvidence::validForTesting() const { return valid_; }
#endif

RescueOtaManifestAuthorization::RescueOtaManifestAuthorization()
    : valid_(false), issuer_(nullptr), authority_serial_(0),
      boot_session_nonce_(0), client_id_(0), manifest_digest_{},
      tls_session_nonce_{}, challenge_nonce_{}, verification_context_{},
      ota_public_key_digest_{} {}

RescueOtaManifestAuthorization::~RescueOtaManifestAuthorization() { clear(); }

void RescueOtaManifestAuthorization::invalidate() { clear(); }

void RescueOtaManifestAuthorization::clear() {
    valid_ = false;
    issuer_ = nullptr;
    authority_serial_ = 0;
    boot_session_nonce_ = 0;
    client_id_ = 0;
    secureWipe(manifest_digest_, sizeof(manifest_digest_));
    secureWipe(tls_session_nonce_, sizeof(tls_session_nonce_));
    secureWipe(challenge_nonce_, sizeof(challenge_nonce_));
    secureWipe(&verification_context_, sizeof(verification_context_));
    secureWipe(ota_public_key_digest_, sizeof(ota_public_key_digest_));
}

bool RescueOtaManifestAuthorization::take(
    RescueOtaSession *expected_issuer,
    uint64_t expected_client_id,
    const uint8_t expected_tls_session_nonce[32],
    const uint8_t expected_challenge_nonce[32],
    uint64_t &authority_serial,
    uint64_t &boot_session_nonce,
    uint8_t manifest_digest[32],
    OtaV2VerificationContext &verification_context,
    uint8_t ota_public_key_digest[32]
) {
    authority_serial = 0;
    boot_session_nonce = 0;
    secureWipe(manifest_digest, 32);
    secureWipe(&verification_context, sizeof(verification_context));
    secureWipe(ota_public_key_digest, 32);
    const bool accepted = valid_ && issuer_ == expected_issuer &&
        client_id_ == expected_client_id &&
        authority_serial_ != 0 && boot_session_nonce_ != 0 &&
        nonzero(manifest_digest_, sizeof(manifest_digest_)) &&
        nonzero(ota_public_key_digest_,
                sizeof(ota_public_key_digest_)) &&
        bytesEqual(tls_session_nonce_, expected_tls_session_nonce,
                   sizeof(tls_session_nonce_)) &&
        bytesEqual(challenge_nonce_, expected_challenge_nonce,
                   sizeof(challenge_nonce_));
    if (accepted) {
        authority_serial = authority_serial_;
        boot_session_nonce = boot_session_nonce_;
        memcpy(manifest_digest, manifest_digest_, sizeof(manifest_digest_));
        verification_context = verification_context_;
        memcpy(ota_public_key_digest, ota_public_key_digest_,
               sizeof(ota_public_key_digest_));
    }
    clear();
    return accepted;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
bool RescueOtaManifestAuthorization::validForTesting() const { return valid_; }
#endif

RescueOtaInstallTerminalEvidence::RescueOtaInstallTerminalEvidence()
    : valid_(false), claims_{} {}

RescueOtaInstallTerminalEvidence::~RescueOtaInstallTerminalEvidence() {
    clear();
}

void RescueOtaInstallTerminalEvidence::clear() {
    valid_ = false;
    secureWipe(&claims_, sizeof(claims_));
}

bool RescueOtaInstallTerminalEvidence::seal(
    const RescueOtaInstallTerminalClaims &claims
) {
    clear();
    if (claims.authority_serial == 0 || claims.boot_session_nonce == 0 ||
        claims.client_id == 0 ||
        static_cast<uint8_t>(claims.target_partition) > 1U ||
        claims.target_partition_address == 0 ||
        claims.target_partition_size == 0 || claims.streamed_length == 0 ||
        claims.full_readback_length == 0 ||
        !nonzero(claims.manifest_authorization_digest,
                 sizeof(claims.manifest_authorization_digest)) ||
        !nonzero(claims.streaming_digest,
                 sizeof(claims.streaming_digest)) ||
        !nonzero(claims.full_readback_digest,
                 sizeof(claims.full_readback_digest)) ||
        !nonzero(claims.tls_session_nonce,
                 sizeof(claims.tls_session_nonce)) ||
        !nonzero(claims.challenge_nonce,
                 sizeof(claims.challenge_nonce))) {
        return false;
    }
    claims_ = claims;
    valid_ = true;
    return true;
}

bool RescueOtaInstallTerminalEvidence::take(
    RescueOtaInstallTerminalClaims &claims
) {
    secureWipe(&claims, sizeof(claims));
    const bool accepted = valid_;
    if (accepted) claims = claims_;
    clear();
    return accepted;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
bool RescueOtaInstallTerminalEvidence::sealForTesting(
    const RescueOtaInstallTerminalClaims &claims,
    RescueOtaInstallTerminalEvidence &output
) {
    return output.seal(claims);
}

bool RescueOtaInstallTerminalEvidence::validForTesting() const {
    return valid_;
}
#endif

RescueOtaSession::RescueOtaSession(RescueOtaSessionInstaller &installer)
    : installer_(installer), state_(RescueOtaSessionState::Disabled), config_{},
      binding_{}, manifest_{}, peers_{}, authenticated_nonce_{},
      tls_transcript_digest_{}, tls_session_nonce_{},
      authorized_manifest_digest_{}, frame_header_{},
      frame_payload_{}, active_client_id_(0), last_now_ms_(0),
      absolute_deadline_ms_(0), phase_deadline_ms_(0),
      global_window_started_ms_(0), active_peer_ipv4_(0), expected_sequence_(0),
      received_image_bytes_(0), frame_header_used_(0), frame_payload_used_(0),
      frame_payload_expected_(0), global_failures_(0), armed_(false),
      authenticated_(false), installer_active_(false),
      global_window_active_(false)
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
      , force_ota_key_hash_resource_limit_for_testing_(false),
      force_manifest_resource_limit_for_testing_(false)
#endif
      {}

RescueOtaSession::~RescueOtaSession() { shutdown(); }

bool RescueOtaSession::configurationValid(
    const RescueOtaSessionConfig &config
) const {
    return config.handshake_timeout_ms != 0 &&
        config.authentication_timeout_ms != 0 &&
        config.manifest_timeout_ms != 0 &&
        config.manifest_authorization_timeout_ms != 0 &&
        config.stream_idle_timeout_ms != 0 &&
        config.terminal_evidence_timeout_ms != 0 &&
        config.absolute_timeout_ms != 0 &&
        config.peer_cooldown_ms != 0 &&
        config.global_failure_window_ms != 0 &&
        config.handshake_timeout_ms <= kMaximumConfiguredTimeoutMs &&
        config.authentication_timeout_ms <= kMaximumConfiguredTimeoutMs &&
        config.manifest_timeout_ms <= kMaximumConfiguredTimeoutMs &&
        config.manifest_authorization_timeout_ms <=
            kMaximumConfiguredTimeoutMs &&
        config.stream_idle_timeout_ms <= kMaximumConfiguredTimeoutMs &&
        config.terminal_evidence_timeout_ms <=
            kMaximumConfiguredTimeoutMs &&
        config.absolute_timeout_ms <= kMaximumConfiguredTimeoutMs &&
        config.peer_cooldown_ms <= kMaximumConfiguredTimeoutMs &&
        config.global_failure_window_ms <= kMaximumConfiguredTimeoutMs &&
        config.maximum_image_bytes != 0 &&
        config.maximum_chunk_bytes != 0 &&
        config.maximum_chunk_bytes <=
            kRescueOtaSessionMaximumFramePayloadBytes &&
        config.peer_failure_limit != 0 &&
        config.global_failure_limit != 0;
}

bool RescueOtaSession::bindingValid(
    const RescueOtaSessionBinding &binding
) const {
    return validBindingValue(binding);
}

uint64_t RescueOtaSession::deadlineFrom(
    uint64_t now_ms,
    uint64_t delta_ms
) const {
    return now_ms > UINT64_MAX - delta_ms ? UINT64_MAX : now_ms + delta_ms;
}

bool RescueOtaSession::deadlineReached(
    uint64_t now_ms,
    uint64_t deadline_ms
) const {
    return deadline_ms != 0 && now_ms >= deadline_ms;
}

bool RescueOtaSession::observeNow(uint64_t now_ms) {
    if (armed_ && now_ms < last_now_ms_) return false;
    last_now_ms_ = now_ms;
    return true;
}

RescueOtaSessionStatus RescueOtaSession::arm(
    RescueOtaSessionAdmission &admission,
    const RescueOtaSessionConfig &config,
    uint64_t now_ms
) {
    return armInternal(admission, nullptr, config, now_ms);
}

RescueOtaSessionStatus RescueOtaSession::armExact(
    RescueOtaSessionAdmission &admission,
    const RescueOtaSessionBinding &expected_binding,
    const RescueOtaSessionConfig &config,
    uint64_t now_ms
) {
    return armInternal(admission, &expected_binding, config, now_ms);
}

RescueOtaSessionStatus RescueOtaSession::armInternal(
    RescueOtaSessionAdmission &admission,
    const RescueOtaSessionBinding *expected_binding,
    const RescueOtaSessionConfig &config,
    uint64_t now_ms
) {
    RescueOtaSessionBinding candidate = {};
    const bool admitted = admission.take(candidate);
    if (state_ != RescueOtaSessionState::Disabled || armed_) {
        secureWipe(&candidate, sizeof(candidate));
        return RescueOtaSessionStatus::InvalidState;
    }
    config_ = config;
    if (!admitted ||
        (expected_binding != nullptr &&
         !bindingValuesEqual(candidate, *expected_binding))) {
        secureWipe(&candidate, sizeof(candidate));
        installer_.zeroizeInstallerSession();
        secureWipe(&config_, sizeof(config_));
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    if (!configurationValid(config_)) {
        secureWipe(&candidate, sizeof(candidate));
        installer_.zeroizeInstallerSession();
        secureWipe(&config_, sizeof(config_));
        return RescueOtaSessionStatus::InvalidConfiguration;
    }
    binding_ = candidate;
    secureWipe(&candidate, sizeof(candidate));
    if (!bindingValid(binding_)) {
        wipeSensitive(false);
        installer_.zeroizeInstallerSession();
        secureWipe(&config_, sizeof(config_));
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    secureWipe(peers_, sizeof(peers_));
    global_failures_ = 0;
    global_window_active_ = false;
    global_window_started_ms_ = 0;
    armed_ = true;
    state_ = RescueOtaSessionState::Listening;
    last_now_ms_ = now_ms;
    absolute_deadline_ms_ = deadlineFrom(now_ms, config_.absolute_timeout_ms);
    phase_deadline_ms_ = 0;
    return RescueOtaSessionStatus::Ok;
}

RescueOtaSession::PeerRateEntry &RescueOtaSession::rateEntry(
    uint32_t peer_ipv4,
    uint64_t now_ms
) {
    size_t replacement = 0;
    uint64_t oldest = UINT64_MAX;
    for (size_t index = 0; index < kRescueOtaSessionRatePeerCapacity;
         ++index) {
        if (peers_[index].occupied &&
            peers_[index].peer_ipv4 == peer_ipv4) {
            return peers_[index];
        }
        if (!peers_[index].occupied) return peers_[index];
        if (peers_[index].last_seen_ms < oldest) {
            oldest = peers_[index].last_seen_ms;
            replacement = index;
        }
    }
    secureWipe(&peers_[replacement], sizeof(peers_[replacement]));
    peers_[replacement].last_seen_ms = now_ms;
    return peers_[replacement];
}

bool RescueOtaSession::peerRateLimited(
    uint32_t peer_ipv4,
    uint64_t now_ms
) {
    if (global_window_active_ &&
        deadlineReached(now_ms, deadlineFrom(
            global_window_started_ms_, config_.global_failure_window_ms))) {
        global_window_active_ = false;
        global_failures_ = 0;
        global_window_started_ms_ = 0;
    }
    if (global_window_active_ &&
        global_failures_ >= config_.global_failure_limit) {
        return true;
    }
    for (size_t index = 0; index < kRescueOtaSessionRatePeerCapacity;
         ++index) {
        if (!peers_[index].occupied ||
            peers_[index].peer_ipv4 != peer_ipv4) {
            continue;
        }
        if (deadlineReached(now_ms, peers_[index].cooldown_until_ms)) {
            peers_[index].cooldown_until_ms = 0;
            peers_[index].failures = 0;
            return false;
        }
        return peers_[index].cooldown_until_ms != 0;
    }
    return false;
}

void RescueOtaSession::recordPeerFailure(
    uint32_t peer_ipv4,
    uint64_t now_ms
) {
    if (!global_window_active_ || deadlineReached(
            now_ms, deadlineFrom(global_window_started_ms_,
                                 config_.global_failure_window_ms))) {
        global_window_active_ = true;
        global_window_started_ms_ = now_ms;
        global_failures_ = 0;
    }
    if (global_failures_ != UINT8_MAX) ++global_failures_;

    PeerRateEntry &entry = rateEntry(peer_ipv4, now_ms);
    if (!entry.occupied || entry.peer_ipv4 != peer_ipv4) {
        secureWipe(&entry, sizeof(entry));
        entry.occupied = true;
        entry.peer_ipv4 = peer_ipv4;
    }
    entry.last_seen_ms = now_ms;
    if (entry.failures != UINT8_MAX) ++entry.failures;
    if (entry.failures >= config_.peer_failure_limit) {
        entry.cooldown_until_ms = deadlineFrom(now_ms, config_.peer_cooldown_ms);
    }
}

RescueOtaSessionStatus RescueOtaSession::openClient(
    uint64_t client_id,
    uint32_t peer_ipv4,
    uint64_t now_ms
) {
    const RescueOtaSessionStatus time_status = tick(now_ms);
    if (time_status == RescueOtaSessionStatus::ClockRegressed ||
        time_status == RescueOtaSessionStatus::DeadlineExceeded) {
        return time_status;
    }
    if (!armed_ || state_ == RescueOtaSessionState::Disabled) {
        return RescueOtaSessionStatus::NotArmed;
    }
    if (state_ == RescueOtaSessionState::Completed ||
        state_ == RescueOtaSessionState::Faulted ||
        state_ == RescueOtaSessionState::Expired) {
        return RescueOtaSessionStatus::AlreadyTerminal;
    }
    if (client_id == 0 || peer_ipv4 == 0) {
        return RescueOtaSessionStatus::InvalidArgument;
    }
    if (state_ != RescueOtaSessionState::Listening || active_client_id_ != 0) {
        return RescueOtaSessionStatus::Busy;
    }
    if (peerRateLimited(peer_ipv4, now_ms)) {
        return RescueOtaSessionStatus::RateLimited;
    }
    active_client_id_ = client_id;
    active_peer_ipv4_ = peer_ipv4;
    state_ = RescueOtaSessionState::TlsHandshake;
    phase_deadline_ms_ = deadlineFrom(now_ms, config_.handshake_timeout_ms);
    resetParser();
    return RescueOtaSessionStatus::Ok;
}

RescueOtaSessionStatus RescueOtaSession::tlsReady(
    uint64_t client_id,
    RescueOtaTlsChannelEvidence &channel,
    uint64_t now_ms
) {
    RescueOtaTlsChannelClaims claims = {};
    const bool presented = channel.take(claims);
    const RescueOtaSessionStatus time_status = tick(now_ms);
    if (time_status != RescueOtaSessionStatus::Ok) {
        secureWipe(&claims, sizeof(claims));
        return time_status;
    }
    if (client_id == 0 || client_id != active_client_id_) {
        secureWipe(&claims, sizeof(claims));
        return RescueOtaSessionStatus::WrongClient;
    }
    if (state_ != RescueOtaSessionState::TlsHandshake) {
        secureWipe(&claims, sizeof(claims));
        return RescueOtaSessionStatus::InvalidState;
    }
    const bool exact = presented && claims.client_id == client_id &&
        claims.resolved_peer_ipv4 == active_peer_ipv4_ &&
        bytesEqual(claims.tls_board_id, binding_.board_id,
                   sizeof(binding_.board_id)) &&
        bytesEqual(claims.product_ca_spki_digest,
                   binding_.product_ca_spki_digest,
                   sizeof(binding_.product_ca_spki_digest)) &&
        bytesEqual(claims.tls_uri_san_digest,
                   binding_.tls_uri_san_digest,
                   sizeof(binding_.tls_uri_san_digest));
    if (!exact) {
        secureWipe(&claims, sizeof(claims));
        return closePreInstallClient(
            RescueOtaSessionStatus::AuthenticationRejected, now_ms, true);
    }
    memcpy(tls_transcript_digest_, claims.tls_transcript_digest,
           sizeof(tls_transcript_digest_));
    memcpy(tls_session_nonce_, claims.tls_session_nonce,
           sizeof(tls_session_nonce_));
    secureWipe(&claims, sizeof(claims));
    state_ = RescueOtaSessionState::AwaitingAuthentication;
    phase_deadline_ms_ = deadlineFrom(
        now_ms, config_.authentication_timeout_ms);
    return RescueOtaSessionStatus::Ok;
}

RescueOtaSessionStatus RescueOtaSession::acceptAuthenticatedSession(
    uint64_t client_id,
    RescueOtaAuthenticatedSession &authenticated,
    uint64_t now_ms
) {
    RescueOtaAuthenticatedSessionClaims claims = {};
    const bool presented = authenticated.take(claims);
    const RescueOtaSessionStatus time_status = tick(now_ms);
    if (time_status != RescueOtaSessionStatus::Ok) {
        secureWipe(&claims, sizeof(claims));
        return time_status;
    }
    if (client_id == 0 || client_id != active_client_id_) {
        secureWipe(&claims, sizeof(claims));
        return RescueOtaSessionStatus::WrongClient;
    }
    if (state_ != RescueOtaSessionState::AwaitingAuthentication) {
        secureWipe(&claims, sizeof(claims));
        return RescueOtaSessionStatus::InvalidState;
    }
    const bool accepted = presented &&
        claims.authority_serial == binding_.authority_serial &&
        claims.board_epoch == binding_.board_epoch &&
        claims.credential_epoch == binding_.credential_epoch &&
        claims.credential_generation == binding_.credential_generation &&
        claims.credential_key_id == binding_.credential_key_id &&
        claims.maintenance_intent_generation ==
            binding_.maintenance_intent_generation &&
        claims.boot_session_nonce == binding_.boot_session_nonce &&
        claims.client_id == client_id && claims.issued_at_ms <= now_ms &&
        now_ms < claims.expires_at_ms &&
        claims.resolved_peer_ipv4 == active_peer_ipv4_ &&
        bytesEqual(claims.tls_board_id, binding_.board_id,
                   sizeof(binding_.board_id)) &&
        bytesEqual(claims.discovery_scope_hash,
                   binding_.discovery_scope_hash,
                   sizeof(binding_.discovery_scope_hash)) &&
        bytesEqual(claims.product_ca_spki_digest,
                   binding_.product_ca_spki_digest,
                   sizeof(binding_.product_ca_spki_digest)) &&
        bytesEqual(claims.tls_uri_san_digest,
                   binding_.tls_uri_san_digest,
                   sizeof(binding_.tls_uri_san_digest)) &&
        bytesEqual(claims.controller_credential_id,
                   binding_.controller_credential_id,
                   sizeof(binding_.controller_credential_id)) &&
        bytesEqual(claims.controller_token_verifier,
                   binding_.controller_token_verifier,
                   sizeof(binding_.controller_token_verifier)) &&
        bytesEqual(claims.frozen_state_root, binding_.frozen_state_root,
                   sizeof(binding_.frozen_state_root)) &&
        bytesEqual(claims.tls_transcript_digest, tls_transcript_digest_,
                   sizeof(tls_transcript_digest_)) &&
        bytesEqual(claims.tls_session_nonce, tls_session_nonce_,
                   sizeof(tls_session_nonce_)) &&
        nonzero(claims.challenge_nonce, sizeof(claims.challenge_nonce)) &&
        nonzero(claims.tls_transcript_digest,
                sizeof(claims.tls_transcript_digest)) &&
        nonzero(claims.tls_session_nonce,
                sizeof(claims.tls_session_nonce));
    if (!accepted) {
        secureWipe(&claims, sizeof(claims));
        return closePreInstallClient(
            RescueOtaSessionStatus::AuthenticationRejected, now_ms, true);
    }
    memcpy(authenticated_nonce_, claims.challenge_nonce,
           sizeof(authenticated_nonce_));
    secureWipe(&claims, sizeof(claims));
    authenticated_ = true;
    state_ = RescueOtaSessionState::AwaitingManifest;
    phase_deadline_ms_ = deadlineFrom(now_ms, config_.manifest_timeout_ms);
    resetParser();
    return RescueOtaSessionStatus::Ok;
}

bool RescueOtaSession::manifestMatchesBinding(
    const OtaManifestV2 &manifest
) const {
    return allZero(manifest.artifact_scope.bytes,
                   sizeof(manifest.artifact_scope.bytes)) &&
        bytesEqual(manifest.product_id.bytes, binding_.product_id,
                   sizeof(binding_.product_id)) &&
        manifest.software_version ==
            binding_.intended_target_software_version &&
        manifest.secure_version == binding_.exact_secure_version &&
        manifest.target_partition == binding_.target_partition &&
        manifest.production_profile &&
        manifest.image_role == binding_.intended_target_role &&
        manifest.target_partition_address ==
            binding_.target_partition_address &&
        manifest.target_partition_size == binding_.target_partition_size &&
        manifest.image_size == binding_.intended_target_image_size &&
        manifest.image_size <= config_.maximum_image_bytes &&
        manifest.image_size <= binding_.target_partition_size &&
        manifest.verified_image_length == manifest.image_size &&
        bytesEqual(manifest.image_digest,
                   binding_.intended_target_image_digest,
                   sizeof(binding_.intended_target_image_digest)) &&
        manifest.reader_abi == binding_.intended_reader_abi &&
        manifest.writer_schema == binding_.intended_writer_schema &&
        manifest.readable_schema_mask ==
            binding_.intended_readable_schema_mask &&
        manifest.journal_abi == binding_.intended_journal_abi &&
        manifest.authority_abi == binding_.intended_authority_abi &&
        manifest.feature_mask == binding_.intended_feature_mask &&
        otaImageRoleContractValid(
            manifest.image_role, manifest.reader_abi, manifest.writer_schema,
            manifest.readable_schema_mask, manifest.journal_abi,
            manifest.authority_abi, manifest.feature_mask);
}

bool RescueOtaSession::manifestContextMatchesBinding(
    const OtaV2VerificationContext &context
) const {
    if (!context.base.ota_key_provisioned ||
        !bytesEqual(context.base.board_id.bytes, binding_.board_id,
                    sizeof(binding_.board_id)) ||
        !bytesEqual(context.base.product_id.bytes, binding_.product_id,
                    sizeof(binding_.product_id)) ||
        context.base.installed_software_version !=
            binding_.rescue_software_version ||
        context.base.minimum_secure_version != binding_.exact_secure_version ||
        context.base.inactive_partition != binding_.target_partition ||
        context.inactive_partition_address !=
            binding_.target_partition_address ||
        context.inactive_partition_size != binding_.target_partition_size ||
        context.allowed_image_role_mask !=
            otaImageRoleMask(OtaImageRole::V5Operational) ||
        context.minimum_reader_abi != kRangeLinkOtaReaderAbi ||
        context.required_journal_abi != kRangeLinkOtaJournalAbi ||
        context.required_authority_abi != kRangeLinkMigrationAuthorityAbi ||
        context.allowed_feature_mask != 0) {
        return false;
    }
    return true;
}

void RescueOtaSession::resetParser() {
    secureWipe(frame_header_, sizeof(frame_header_));
    secureWipe(frame_payload_, sizeof(frame_payload_));
    frame_header_used_ = 0;
    frame_payload_used_ = 0;
    frame_payload_expected_ = 0;
}

bool RescueOtaSession::parserEmpty() const {
    return frame_header_used_ == 0 && frame_payload_used_ == 0 &&
        frame_payload_expected_ == 0 &&
        allZero(frame_header_, sizeof(frame_header_)) &&
        allZero(frame_payload_, sizeof(frame_payload_));
}

void RescueOtaSession::abortInstallerIfActive() {
    if (installer_active_) {
        installer_.abortInstall();
        installer_active_ = false;
    }
}

void RescueOtaSession::wipeSensitive(bool preserve_admission) {
    secureWipe(&manifest_, sizeof(manifest_));
    secureWipe(authenticated_nonce_, sizeof(authenticated_nonce_));
    secureWipe(tls_transcript_digest_, sizeof(tls_transcript_digest_));
    secureWipe(tls_session_nonce_, sizeof(tls_session_nonce_));
    secureWipe(authorized_manifest_digest_,
               sizeof(authorized_manifest_digest_));
    resetParser();
    authenticated_ = false;
    expected_sequence_ = 0;
    received_image_bytes_ = 0;
    if (!preserve_admission) {
        secureWipe(&binding_, sizeof(binding_));
        armed_ = false;
        absolute_deadline_ms_ = 0;
    }
}

void RescueOtaSession::resetClient(bool preserve_admission) {
    active_client_id_ = 0;
    active_peer_ipv4_ = 0;
    phase_deadline_ms_ = 0;
    wipeSensitive(preserve_admission);
}

RescueOtaSessionStatus RescueOtaSession::terminalFailure(
    RescueOtaSessionStatus status,
    RescueOtaSessionState terminal_state
) {
    abortInstallerIfActive();
    installer_.zeroizeInstallerSession();
    resetClient(false);
    state_ = terminal_state;
    return status;
}

RescueOtaSessionStatus RescueOtaSession::closePreInstallClient(
    RescueOtaSessionStatus status,
    uint64_t now_ms,
    bool record_failure
) {
    if (installer_active_) {
        return terminalFailure(status, RescueOtaSessionState::Faulted);
    }
    if (record_failure && active_peer_ipv4_ != 0) {
        recordPeerFailure(active_peer_ipv4_, now_ms);
    }
    installer_.zeroizeInstallerSession();
    resetClient(true);
    state_ = RescueOtaSessionState::Listening;
    return status;
}

RescueOtaSessionStatus RescueOtaSession::parseHeader(
    size_t trailing_input_bytes
) {
    if (memcmp(frame_header_, kFrameMagic, sizeof(kFrameMagic)) != 0 ||
        frame_header_[4] != kRescueOtaSessionProtocolVersion ||
        frame_header_[6] != 0 || frame_header_[7] != 0 ||
        readBe16(frame_header_ + 14) != 0) {
        return terminalFailure(
            RescueOtaSessionStatus::ProtocolFault,
            RescueOtaSessionState::Faulted);
    }
    const uint8_t raw_type = frame_header_[5];
    if (raw_type < static_cast<uint8_t>(RescueOtaSessionFrameType::Manifest) ||
        raw_type > static_cast<uint8_t>(RescueOtaSessionFrameType::Finish)) {
        return terminalFailure(
            RescueOtaSessionStatus::ProtocolFault,
            RescueOtaSessionState::Faulted);
    }
    const RescueOtaSessionFrameType type =
        static_cast<RescueOtaSessionFrameType>(raw_type);
    const uint32_t sequence = readBe32(frame_header_ + 8);
    const uint32_t payload_length = readBe16(frame_header_ + 12);
    if (sequence != expected_sequence_ ||
        payload_length > kRescueOtaSessionMaximumFramePayloadBytes ||
        (type == RescueOtaSessionFrameType::Manifest &&
         (state_ != RescueOtaSessionState::AwaitingManifest ||
          payload_length != kOtaManifestV2Bytes)) ||
        (type == RescueOtaSessionFrameType::ImageChunk &&
         (state_ != RescueOtaSessionState::Streaming || payload_length == 0 ||
          payload_length > config_.maximum_chunk_bytes)) ||
        (type == RescueOtaSessionFrameType::Finish &&
         (state_ != RescueOtaSessionState::Streaming || payload_length != 0 ||
          trailing_input_bytes != 0))) {
        return terminalFailure(
            payload_length > config_.maximum_chunk_bytes
                ? RescueOtaSessionStatus::SizeExceeded
                : RescueOtaSessionStatus::ProtocolFault,
            RescueOtaSessionState::Faulted);
    }
    frame_payload_expected_ = payload_length;
    if (payload_length == 0) {
        return consumeFrame(type, sequence, frame_payload_, 0);
    }
    return RescueOtaSessionStatus::Ok;
}

RescueOtaSessionStatus RescueOtaSession::consumeFrame(
    RescueOtaSessionFrameType type,
    uint32_t sequence,
    const uint8_t *payload,
    size_t payload_length
) {
    if (sequence != expected_sequence_) {
        return terminalFailure(
            RescueOtaSessionStatus::ProtocolFault,
            RescueOtaSessionState::Faulted);
    }
    if (type == RescueOtaSessionFrameType::Manifest) {
        OtaManifestV2 decoded = {};
        const OtaStatus decode_status = decodeOtaManifestV2(
            payload, payload_length, decoded);
        if (decode_status != OtaStatus::Ok ||
            !manifestMatchesBinding(decoded)) {
            secureWipe(&decoded, sizeof(decoded));
            return terminalFailure(
                RescueOtaSessionStatus::ManifestRejected,
                RescueOtaSessionState::Faulted);
        }
        manifest_ = decoded;
        secureWipe(&decoded, sizeof(decoded));
        state_ = RescueOtaSessionState::AwaitingManifestAuthorization;
        received_image_bytes_ = 0;
    } else if (type == RescueOtaSessionFrameType::ImageChunk) {
        if (payload_length > UINT32_MAX - received_image_bytes_ ||
            received_image_bytes_ + payload_length > manifest_.image_size) {
            return terminalFailure(
                RescueOtaSessionStatus::SizeExceeded,
                RescueOtaSessionState::Faulted);
        }
        if (installer_.writeImage(
                received_image_bytes_, payload, payload_length) !=
            RescueOtaInstallerStatus::Ok) {
            return terminalFailure(
                RescueOtaSessionStatus::InstallerFailure,
                RescueOtaSessionState::Faulted);
        }
        received_image_bytes_ = static_cast<uint32_t>(
            received_image_bytes_ + payload_length);
    } else {
        if (received_image_bytes_ != manifest_.image_size) {
            return terminalFailure(
                RescueOtaSessionStatus::SizeExceeded,
                RescueOtaSessionState::Faulted);
        }
        if (installer_.endImageStream() != RescueOtaInstallerStatus::Ok) {
            return terminalFailure(
                RescueOtaSessionStatus::InstallerFailure,
                RescueOtaSessionState::Faulted);
        }
        state_ = RescueOtaSessionState::AwaitingTerminalEvidence;
    }
    if (expected_sequence_ == UINT32_MAX) {
        return terminalFailure(
            RescueOtaSessionStatus::ProtocolFault,
            RescueOtaSessionState::Faulted);
    }
    ++expected_sequence_;
    resetParser();
    if (state_ == RescueOtaSessionState::AwaitingManifestAuthorization) {
        phase_deadline_ms_ = deadlineFrom(
            last_now_ms_, config_.manifest_authorization_timeout_ms);
    } else if (state_ == RescueOtaSessionState::Streaming) {
        phase_deadline_ms_ = deadlineFrom(
            last_now_ms_, config_.stream_idle_timeout_ms);
    } else if (state_ == RescueOtaSessionState::AwaitingTerminalEvidence) {
        phase_deadline_ms_ = deadlineFrom(
            last_now_ms_, config_.terminal_evidence_timeout_ms);
    }
    return RescueOtaSessionStatus::Ok;
}

RescueOtaSessionStatus RescueOtaSession::verifyPendingManifestAuthorization(
    uint64_t client_id,
    const OtaV2VerificationContext &context,
    RescueOtaManifestAuthorization &output,
    uint64_t now_ms
) {
    // Freeze the complete verification policy before examining any field.
    // The caller-owned object may otherwise be concurrently changed between
    // the key-lineage hash and signature/policy verification below.
    OtaV2VerificationContext context_snapshot = context;
    struct ScopedContextWipe {
        OtaV2VerificationContext *value;
        ~ScopedContextWipe() {
            if (value != nullptr) secureWipe(value, sizeof(*value));
        }
    } context_wipe{&context_snapshot};
    output.clear();
    const RescueOtaSessionStatus time_status = tick(now_ms);
    if (time_status != RescueOtaSessionStatus::Ok) return time_status;
    if (client_id == 0 || client_id != active_client_id_) {
        return RescueOtaSessionStatus::WrongClient;
    }
    if (state_ != RescueOtaSessionState::AwaitingManifestAuthorization) {
        return RescueOtaSessionStatus::InvalidState;
    }
    if (!parserEmpty()) {
        return terminalFailure(
            RescueOtaSessionStatus::ProtocolFault,
            RescueOtaSessionState::Faulted);
    }
    if (!bindingValid(binding_) || !manifestMatchesBinding(manifest_) ||
        !manifestContextMatchesBinding(context_snapshot)) {
        return terminalFailure(
            RescueOtaSessionStatus::ManifestAuthorizationRejected,
            RescueOtaSessionState::Faulted);
    }

    const ByteSpan key_span = {
        context_snapshot.base.ota_public_key,
        sizeof(context_snapshot.base.ota_public_key)};
    uint8_t key_digest[32] = {};
    struct ScopedDigestWipe {
        uint8_t *value;
        size_t length;
        ~ScopedDigestWipe() {
            if (value != nullptr) secureWipe(value, length);
        }
    } key_digest_wipe{key_digest, sizeof(key_digest)};
    CryptoStatus key_hashed = CryptoStatus::InvalidArgument;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
    if (force_ota_key_hash_resource_limit_for_testing_) {
        key_hashed = CryptoStatus::ResourceLimit;
    } else
#endif
    {
        key_hashed = CryptoProvider::sha256(&key_span, 1, key_digest);
    }
    if (key_hashed != CryptoStatus::Ok ||
        !bytesEqual(key_digest, binding_.ota_public_key_digest,
                    sizeof(binding_.ota_public_key_digest))) {
        return terminalFailure(
            key_hashed == CryptoStatus::ResourceLimit
                ? RescueOtaSessionStatus::ResourceLimit
                : RescueOtaSessionStatus::ManifestAuthorizationRejected,
            RescueOtaSessionState::Faulted);
    }
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
    if (force_manifest_resource_limit_for_testing_) {
        return terminalFailure(
            RescueOtaSessionStatus::ResourceLimit,
            RescueOtaSessionState::Faulted);
    }
#endif

    VerifiedOtaManifestEvidence evidence;
    const OtaStatus verified = makeVerifiedOtaManifestV2Evidence(
        manifest_, context_snapshot, evidence);
    if (verified != OtaStatus::Ok || !evidence.valid() ||
        evidence.schema() != kOtaManifestSchemaVersionV2 ||
        !evidence.matchesBoard(binding_.board_id)) {
        return terminalFailure(
            verified == OtaStatus::ResourceLimit
                ? RescueOtaSessionStatus::ResourceLimit
                : RescueOtaSessionStatus::ManifestAuthorizationRejected,
            RescueOtaSessionState::Faulted);
    }
    memcpy(authorized_manifest_digest_, evidence.digest(),
           sizeof(authorized_manifest_digest_));
    if (!bytesEqual(authorized_manifest_digest_,
                    binding_.intended_verified_manifest_digest,
                    sizeof(authorized_manifest_digest_))) {
        return terminalFailure(
            RescueOtaSessionStatus::ManifestAuthorizationRejected,
            RescueOtaSessionState::Faulted);
    }
    output.valid_ = true;
    output.issuer_ = this;
    output.authority_serial_ = binding_.authority_serial;
    output.boot_session_nonce_ = binding_.boot_session_nonce;
    output.client_id_ = active_client_id_;
    memcpy(output.manifest_digest_, authorized_manifest_digest_,
           sizeof(output.manifest_digest_));
    memcpy(output.tls_session_nonce_, tls_session_nonce_,
           sizeof(output.tls_session_nonce_));
    memcpy(output.challenge_nonce_, authenticated_nonce_,
           sizeof(output.challenge_nonce_));
    output.verification_context_ = context_snapshot;
    memcpy(output.ota_public_key_digest_, key_digest,
           sizeof(output.ota_public_key_digest_));
    return RescueOtaSessionStatus::Ok;
}

RescueOtaSessionStatus RescueOtaSession::beginAuthorizedInstall(
    uint64_t client_id,
    RescueOtaManifestAuthorization &authorization,
    uint64_t now_ms
) {
    uint64_t authority_serial = 0;
    uint64_t boot_session_nonce = 0;
    uint8_t manifest_digest[32] = {};
    OtaV2VerificationContext verification_context = {};
    uint8_t verified_ota_public_key_digest[32] = {};
    struct ScopedAuthorizationWipe {
        uint8_t *manifest_digest;
        OtaV2VerificationContext *verification_context;
        uint8_t *ota_public_key_digest;
        ~ScopedAuthorizationWipe() {
            secureWipe(manifest_digest, 32);
            secureWipe(verification_context, sizeof(*verification_context));
            secureWipe(ota_public_key_digest, 32);
        }
    } authorization_wipe{
        manifest_digest, &verification_context,
        verified_ota_public_key_digest};
    const bool presented = authorization.take(
        this, client_id, tls_session_nonce_, authenticated_nonce_,
        authority_serial, boot_session_nonce, manifest_digest,
        verification_context, verified_ota_public_key_digest);
    const RescueOtaSessionStatus time_status = tick(now_ms);
    if (time_status != RescueOtaSessionStatus::Ok) return time_status;
    if (client_id == 0 || client_id != active_client_id_) {
        return RescueOtaSessionStatus::WrongClient;
    }
    if (state_ != RescueOtaSessionState::AwaitingManifestAuthorization) {
        return RescueOtaSessionStatus::InvalidState;
    }
    if (!parserEmpty()) {
        return terminalFailure(
            RescueOtaSessionStatus::ProtocolFault,
            RescueOtaSessionState::Faulted);
    }
    const bool exact = presented &&
        authority_serial == binding_.authority_serial &&
        boot_session_nonce == binding_.boot_session_nonce &&
        bytesEqual(manifest_digest, authorized_manifest_digest_,
                   sizeof(manifest_digest)) && bindingValid(binding_) &&
        manifestMatchesBinding(manifest_) &&
        manifestContextMatchesBinding(verification_context) &&
        bytesEqual(verified_ota_public_key_digest,
                   binding_.ota_public_key_digest,
                   sizeof(verified_ota_public_key_digest)) &&
        binding_.running_rescue_partition != binding_.target_partition;
    if (!exact) {
        return terminalFailure(
            RescueOtaSessionStatus::ManifestAuthorizationRejected,
            RescueOtaSessionState::Faulted);
    }
    // beginInstall may acquire a platform OTA handle before reporting its
    // final status, so arm abort before invoking it.
    installer_active_ = true;
    const RescueOtaInstallerStatus installer_status = installer_.beginInstall(
        manifest_, binding_, verification_context,
        verified_ota_public_key_digest);
    if (installer_status != RescueOtaInstallerStatus::Ok) {
        return terminalFailure(
            installer_status == RescueOtaInstallerStatus::ResourceLimit
                ? RescueOtaSessionStatus::ResourceLimit
                : RescueOtaSessionStatus::InstallerFailure,
            RescueOtaSessionState::Faulted);
    }
    state_ = RescueOtaSessionState::Streaming;
    phase_deadline_ms_ = deadlineFrom(
        now_ms, config_.stream_idle_timeout_ms);
    return RescueOtaSessionStatus::Ok;
}

RescueOtaSessionStatus RescueOtaSession::completeWithTerminalEvidence(
    uint64_t client_id,
    RescueOtaInstallTerminalEvidence &evidence,
    uint64_t now_ms
) {
    RescueOtaInstallTerminalClaims claims = {};
    const bool presented = evidence.take(claims);
    const RescueOtaSessionStatus time_status = tick(now_ms);
    if (time_status != RescueOtaSessionStatus::Ok) {
        secureWipe(&claims, sizeof(claims));
        return time_status;
    }
    if (client_id == 0 || client_id != active_client_id_) {
        secureWipe(&claims, sizeof(claims));
        return RescueOtaSessionStatus::WrongClient;
    }
    if (state_ != RescueOtaSessionState::AwaitingTerminalEvidence ||
        !installer_active_) {
        secureWipe(&claims, sizeof(claims));
        return RescueOtaSessionStatus::InvalidState;
    }
    const bool exact = presented &&
        claims.authority_serial == binding_.authority_serial &&
        claims.boot_session_nonce == binding_.boot_session_nonce &&
        claims.client_id == active_client_id_ &&
        claims.target_partition == binding_.target_partition &&
        claims.target_partition_address == binding_.target_partition_address &&
        claims.target_partition_size == binding_.target_partition_size &&
        claims.streamed_length == manifest_.image_size &&
        claims.full_readback_length == manifest_.image_size &&
        bytesEqual(claims.manifest_authorization_digest,
                   authorized_manifest_digest_,
                   sizeof(authorized_manifest_digest_)) &&
        bytesEqual(claims.streaming_digest, manifest_.image_digest,
                   sizeof(manifest_.image_digest)) &&
        bytesEqual(claims.full_readback_digest, manifest_.image_digest,
                   sizeof(manifest_.image_digest)) &&
        bytesEqual(claims.streaming_digest, claims.full_readback_digest,
                   sizeof(claims.streaming_digest)) &&
        bytesEqual(claims.tls_session_nonce, tls_session_nonce_,
                   sizeof(tls_session_nonce_)) &&
        bytesEqual(claims.challenge_nonce, authenticated_nonce_,
                   sizeof(authenticated_nonce_));
    secureWipe(&claims, sizeof(claims));
    if (!exact) {
        return terminalFailure(
            RescueOtaSessionStatus::TerminalEvidenceRejected,
            RescueOtaSessionState::Faulted);
    }
    if (installer_.commitVerifiedInstall() != RescueOtaInstallerStatus::Ok) {
        return terminalFailure(
            RescueOtaSessionStatus::InstallerFailure,
            RescueOtaSessionState::Faulted);
    }
    installer_active_ = false;
    installer_.zeroizeInstallerSession();
    resetClient(false);
    state_ = RescueOtaSessionState::Completed;
    return RescueOtaSessionStatus::Completed;
}

RescueOtaSessionStatus RescueOtaSession::receiveBytes(
    uint64_t client_id,
    const uint8_t *bytes,
    size_t length,
    uint64_t now_ms
) {
    const RescueOtaSessionStatus time_status = tick(now_ms);
    if (time_status != RescueOtaSessionStatus::Ok) return time_status;
    if (client_id == 0 || client_id != active_client_id_) {
        return RescueOtaSessionStatus::WrongClient;
    }
    if (state_ != RescueOtaSessionState::AwaitingManifest &&
        state_ != RescueOtaSessionState::Streaming) {
        return RescueOtaSessionStatus::InvalidState;
    }
    if (bytes == nullptr || length == 0) {
        return terminalFailure(
            RescueOtaSessionStatus::InvalidArgument,
            RescueOtaSessionState::Faulted);
    }

    size_t cursor = 0;
    while (cursor < length) {
        if (frame_header_used_ < sizeof(frame_header_)) {
            const size_t remaining_header =
                sizeof(frame_header_) - frame_header_used_;
            const size_t remaining_input = length - cursor;
            const size_t copied = remaining_header < remaining_input
                ? remaining_header : remaining_input;
            memcpy(frame_header_ + frame_header_used_, bytes + cursor, copied);
            frame_header_used_ += copied;
            cursor += copied;
            if (frame_header_used_ == sizeof(frame_header_)) {
                const RescueOtaSessionStatus header_status =
                    parseHeader(length - cursor);
                if (header_status != RescueOtaSessionStatus::Ok) {
                    return header_status;
                }
            }
            continue;
        }

        const size_t remaining_payload =
            frame_payload_expected_ - frame_payload_used_;
        const size_t remaining_input = length - cursor;
        const size_t copied = remaining_payload < remaining_input
            ? remaining_payload : remaining_input;
        memcpy(frame_payload_ + frame_payload_used_, bytes + cursor, copied);
        frame_payload_used_ += copied;
        cursor += copied;
        if (frame_payload_used_ == frame_payload_expected_) {
            const RescueOtaSessionFrameType type =
                static_cast<RescueOtaSessionFrameType>(frame_header_[5]);
            const uint32_t sequence = readBe32(frame_header_ + 8);
            const RescueOtaSessionStatus frame_status = consumeFrame(
                type, sequence, frame_payload_, frame_payload_used_);
            if (frame_status != RescueOtaSessionStatus::Ok) {
                return frame_status;
            }
            if ((state_ ==
                     RescueOtaSessionState::AwaitingManifestAuthorization ||
                 state_ ==
                     RescueOtaSessionState::AwaitingTerminalEvidence) &&
                cursor != length) {
                return terminalFailure(
                    RescueOtaSessionStatus::ProtocolFault,
                    RescueOtaSessionState::Faulted);
            }
        }
    }
    phase_deadline_ms_ = state_ == RescueOtaSessionState::Streaming
        ? deadlineFrom(now_ms, config_.stream_idle_timeout_ms)
        : phase_deadline_ms_;
    return RescueOtaSessionStatus::Ok;
}

RescueOtaSessionStatus RescueOtaSession::disconnect(
    uint64_t client_id,
    RescueOtaDisconnectReason reason,
    uint64_t now_ms
) {
    const RescueOtaSessionStatus time_status = tick(now_ms);
    if (time_status != RescueOtaSessionStatus::Ok) return time_status;
    if (client_id == 0 || client_id != active_client_id_) {
        return RescueOtaSessionStatus::WrongClient;
    }
    if (installer_active_ || state_ == RescueOtaSessionState::Streaming) {
        return terminalFailure(
            RescueOtaSessionStatus::Disconnected,
            RescueOtaSessionState::Faulted);
    }
    const bool record_failure =
        reason == RescueOtaDisconnectReason::TlsFailure ||
        reason == RescueOtaDisconnectReason::AuthenticationFailure ||
        reason == RescueOtaDisconnectReason::TransportFailure;
    return closePreInstallClient(
        RescueOtaSessionStatus::Disconnected, now_ms, record_failure);
}

RescueOtaSessionStatus RescueOtaSession::tick(uint64_t now_ms) {
    if (!observeNow(now_ms)) {
        return terminalFailure(
            RescueOtaSessionStatus::ClockRegressed,
            RescueOtaSessionState::Faulted);
    }
    if (!armed_) {
        return state_ == RescueOtaSessionState::Completed ||
                state_ == RescueOtaSessionState::Faulted ||
                state_ == RescueOtaSessionState::Expired
            ? RescueOtaSessionStatus::AlreadyTerminal
            : RescueOtaSessionStatus::Ok;
    }
    if (deadlineReached(now_ms, absolute_deadline_ms_)) {
        return terminalFailure(
            RescueOtaSessionStatus::DeadlineExceeded,
            RescueOtaSessionState::Expired);
    }
    if (phase_deadline_ms_ != 0 &&
        deadlineReached(now_ms, phase_deadline_ms_)) {
        if (installer_active_ || state_ == RescueOtaSessionState::Streaming) {
            return terminalFailure(
                RescueOtaSessionStatus::DeadlineExceeded,
                RescueOtaSessionState::Faulted);
        }
        return closePreInstallClient(
            RescueOtaSessionStatus::DeadlineExceeded, now_ms, true);
    }
    return RescueOtaSessionStatus::Ok;
}

void RescueOtaSession::shutdown() {
    abortInstallerIfActive();
    installer_.zeroizeInstallerSession();
    resetClient(false);
    secureWipe(&config_, sizeof(config_));
    secureWipe(peers_, sizeof(peers_));
    global_failures_ = 0;
    global_window_active_ = false;
    global_window_started_ms_ = 0;
    last_now_ms_ = 0;
    state_ = RescueOtaSessionState::Disabled;
}

RescueOtaSessionState RescueOtaSession::state() const { return state_; }
uint64_t RescueOtaSession::activeClient() const { return active_client_id_; }
uint32_t RescueOtaSession::receivedImageBytes() const {
    return received_image_bytes_;
}
uint64_t RescueOtaSession::absoluteDeadlineMs() const {
    return absolute_deadline_ms_;
}

RescueOtaSessionStatus RescueOtaSession::discoveryHint(
    RescueOtaDiscoveryHint &output
) const {
    secureWipe(&output, sizeof(output));
    if (!armed_ || !config_.publish_discovery_hint ||
        state_ == RescueOtaSessionState::Disabled ||
        state_ == RescueOtaSessionState::Completed ||
        state_ == RescueOtaSessionState::Faulted ||
        state_ == RescueOtaSessionState::Expired) {
        return RescueOtaSessionStatus::NotAvailable;
    }
    output.protocol_version = kRescueOtaSessionProtocolVersion;
    output.maintenance_intent_generation =
        binding_.maintenance_intent_generation;
    memcpy(output.board_scope_hash, binding_.discovery_scope_hash,
           sizeof(output.board_scope_hash));
    return RescueOtaSessionStatus::Ok;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_OTA_STANDALONE)
bool RescueOtaSession::sensitiveStateZeroForTesting() const {
    RescueOtaSessionBinding zero_binding = {};
    OtaManifestV2 zero_manifest = {};
    uint8_t zero_nonce[kRescueOtaSessionNonceBytes] = {};
    uint8_t zero_tls_digest[32] = {};
    uint8_t zero_manifest_digest[32] = {};
    uint8_t zero_header[kRescueOtaSessionFrameHeaderBytes] = {};
    uint8_t zero_payload[kRescueOtaSessionMaximumFramePayloadBytes] = {};
    return memcmp(&binding_, &zero_binding, sizeof(binding_)) == 0 &&
        memcmp(&manifest_, &zero_manifest, sizeof(manifest_)) == 0 &&
        memcmp(authenticated_nonce_, zero_nonce,
               sizeof(authenticated_nonce_)) == 0 &&
        memcmp(tls_transcript_digest_, zero_tls_digest,
               sizeof(tls_transcript_digest_)) == 0 &&
        memcmp(tls_session_nonce_, zero_tls_digest,
               sizeof(tls_session_nonce_)) == 0 &&
        memcmp(authorized_manifest_digest_, zero_manifest_digest,
               sizeof(authorized_manifest_digest_)) == 0 &&
        memcmp(frame_header_, zero_header, sizeof(frame_header_)) == 0 &&
        memcmp(frame_payload_, zero_payload, sizeof(frame_payload_)) == 0;
}

bool RescueOtaSession::clientStateZeroForTesting() const {
    OtaManifestV2 zero_manifest = {};
    uint8_t zero_nonce[kRescueOtaSessionNonceBytes] = {};
    uint8_t zero_tls_digest[32] = {};
    uint8_t zero_manifest_digest[32] = {};
    uint8_t zero_header[kRescueOtaSessionFrameHeaderBytes] = {};
    uint8_t zero_payload[kRescueOtaSessionMaximumFramePayloadBytes] = {};
    return active_client_id_ == 0 && active_peer_ipv4_ == 0 &&
        !authenticated_ && frame_header_used_ == 0 &&
        frame_payload_used_ == 0 && frame_payload_expected_ == 0 &&
        memcmp(&manifest_, &zero_manifest, sizeof(manifest_)) == 0 &&
        memcmp(authenticated_nonce_, zero_nonce,
               sizeof(authenticated_nonce_)) == 0 &&
        memcmp(tls_transcript_digest_, zero_tls_digest,
               sizeof(tls_transcript_digest_)) == 0 &&
        memcmp(tls_session_nonce_, zero_tls_digest,
               sizeof(tls_session_nonce_)) == 0 &&
        memcmp(authorized_manifest_digest_, zero_manifest_digest,
               sizeof(authorized_manifest_digest_)) == 0 &&
        memcmp(frame_header_, zero_header, sizeof(frame_header_)) == 0 &&
        memcmp(frame_payload_, zero_payload, sizeof(frame_payload_)) == 0;
}

bool RescueOtaSession::installerActiveForTesting() const {
    return installer_active_;
}

void RescueOtaSession::forceOtaKeyHashResourceLimitForTesting(
    bool enabled
) {
    force_ota_key_hash_resource_limit_for_testing_ = enabled;
}

void RescueOtaSession::forceManifestVerificationResourceLimitForTesting(
    bool enabled
) {
    force_manifest_resource_limit_for_testing_ = enabled;
}
#endif

} // namespace production
} // namespace rangelink
