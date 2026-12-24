#include "rangelink_production/platform_rescue_transport.h"

#if !defined(RANGELINK_PRODUCTION) || \
    (defined(RANGELINK_OTA_IMAGE_ROLE) && \
     RANGELINK_OTA_IMAGE_ROLE == 2)

#include <limits.h>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/rescue_discovery_scope.h"
#include "rangelink_production/role2_rescue_working_set.h"

#if defined(ARDUINO_ARCH_ESP32)
#include <Arduino.h>
#include <ESPmDNS.h>
#include <errno.h>
#include <esp_heap_caps.h>
#include <esp_system.h>
#include <esp_tls.h>
#include <esp_tls_errors.h>
#include <fcntl.h>
#include <lwip/inet.h>
#include <lwip/sockets.h>
#include <lwip/tcp.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <new>
#include <stdio.h>

#include "rangelink_production/persistent_state.h"
#include "rangelink_production/product_trust_anchor.h"
#endif

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kChallengeMagic[4] = {'R', 'L', 'C', 'H'};
constexpr uint8_t kAuthenticationMagic[4] = {'R', 'L', 'R', 'A'};
constexpr uint8_t kCompletedMagic[4] = {'R', 'L', 'C', 'O'};
constexpr uint8_t kChallengeFrameType = 1;
constexpr uint8_t kAuthenticationFrameType = 2;
constexpr uint8_t kCompletedFrameType = 3;
constexpr uint64_t kMaximumCompletedFlushTimeoutMs = 10000;
constexpr uint16_t kMaximumApplicationReadBytes = 4096;

constexpr uint8_t kTranscriptContextDomain[] =
    "RangeLink-v2/rescue-exporter-transcript-context";
constexpr uint8_t kSessionContextDomain[] =
    "RangeLink-v2/rescue-exporter-session-context";

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

uint64_t deadlineFrom(uint64_t now_ms, uint64_t duration_ms) {
    return duration_ms > UINT64_MAX - now_ms
        ? UINT64_MAX : now_ms + duration_ms;
}

bool hintsEqual(
    const RescueOtaDiscoveryHint &left,
    const RescueOtaDiscoveryHint &right
) {
    return left.protocol_version == right.protocol_version &&
        left.maintenance_intent_generation ==
            right.maintenance_intent_generation &&
        CryptoProvider::constantTimeEqual(
            left.board_scope_hash, right.board_scope_hash,
            sizeof(left.board_scope_hash));
}

bool tlsObservationMatchesBinding(
    const RescueOtaTlsChannelObservation &channel,
    const RescueTransportExporterBinding &binding,
    uint64_t client_id,
    uint32_t peer_ipv4
) {
    return client_id != 0 && peer_ipv4 != 0 &&
        channel.client_id == client_id &&
        channel.resolved_peer_ipv4 == peer_ipv4 &&
        channel.chain_status ==
            RescueOtaTlsChainStatus::ValidatedToConfiguredProductCa &&
        channel.uri_san_count == 1 &&
        bytesNonzero(channel.tls_transcript_digest,
                     sizeof(channel.tls_transcript_digest)) &&
        bytesNonzero(channel.tls_session_nonce,
                     sizeof(channel.tls_session_nonce)) &&
        !CryptoProvider::constantTimeEqual(
            channel.tls_transcript_digest, channel.tls_session_nonce,
            sizeof(channel.tls_transcript_digest)) &&
        CryptoProvider::constantTimeEqual(
            channel.tls_board_id, binding.board_id,
            sizeof(channel.tls_board_id)) &&
        CryptoProvider::constantTimeEqual(
            channel.product_ca_spki_digest,
            binding.product_ca_spki_digest,
            sizeof(channel.product_ca_spki_digest)) &&
        CryptoProvider::constantTimeEqual(
            channel.tls_uri_san_digest, binding.tls_uri_san_digest,
            sizeof(channel.tls_uri_san_digest));
}

bool proofContextMatches(
    const RescueOtaChallengeProofContext &context,
    const RescueTransportExporterBinding &binding,
    const RescueOtaTlsChannelObservation &channel,
    const RescueOtaChallenge &challenge
) {
    uint8_t encoded[kRescueOtaChallengeProofContextBytes] = {};
    const bool valid = encodeRescueOtaChallengeProofContext(
            context, encoded) &&
        context.client_id == challenge.client_id &&
        context.client_id == channel.client_id &&
        context.issued_at_ms == challenge.issued_at_ms &&
        context.expires_at_ms == challenge.expires_at_ms &&
        context.authority_serial == binding.authority_serial &&
        context.board_epoch == binding.board_epoch &&
        context.boot_session_nonce == binding.boot_session_nonce &&
        context.credential_epoch == binding.credential_epoch &&
        context.credential_generation == binding.credential_generation &&
        context.maintenance_intent_generation ==
            binding.maintenance_intent_generation &&
        context.credential_key_id == binding.credential_key_id &&
        context.resolved_peer_ipv4 == channel.resolved_peer_ipv4 &&
        CryptoProvider::constantTimeEqual(
            context.board_id, binding.board_id,
            sizeof(context.board_id)) &&
        CryptoProvider::constantTimeEqual(
            context.controller_credential_id,
            binding.controller_credential_id,
            sizeof(context.controller_credential_id)) &&
        CryptoProvider::constantTimeEqual(
            context.discovery_scope_hash, binding.discovery_scope_hash,
            sizeof(context.discovery_scope_hash)) &&
        CryptoProvider::constantTimeEqual(
            context.challenge_nonce, challenge.nonce,
            sizeof(context.challenge_nonce));
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    return valid;
}

} // namespace

RescueTransportConfig RescueTransportConfig::secureDefaults() {
    RescueTransportConfig output = {};
    output.listener_port = kRescueTransportPort;
    output.completed_response_flush_timeout_ms = 2000;
    output.maximum_application_read_bytes = 2048;
    return output;
}

bool RescueTransportConfig::valid() const {
    return listener_port == kRescueTransportPort &&
        completed_response_flush_timeout_ms != 0 &&
        completed_response_flush_timeout_ms <=
            kMaximumCompletedFlushTimeoutMs &&
        maximum_application_read_bytes != 0 &&
        maximum_application_read_bytes <= kMaximumApplicationReadBytes;
}

bool formatRescueTransportProtocolVersionTxt(
    char output[kRescueTransportProtocolVersionTxtBytes]
) {
    if (output == nullptr) return false;
    memset(output, 0, kRescueTransportProtocolVersionTxtBytes);
    const uint8_t version = kRescueTransportProtocolVersion;
    if (version >= 100) {
        output[0] = static_cast<char>('0' + version / 100U);
        output[1] = static_cast<char>('0' + (version / 10U) % 10U);
        output[2] = static_cast<char>('0' + version % 10U);
    } else if (version >= 10) {
        output[0] = static_cast<char>('0' + version / 10U);
        output[1] = static_cast<char>('0' + version % 10U);
    } else {
        output[0] = static_cast<char>('0' + version);
    }
    return true;
}

bool deriveRescueTransportExporterContexts(
    const RescueTransportExporterBinding &binding,
    uint64_t client_id,
    uint32_t resolved_peer_ipv4,
    uint8_t transcript_context[kRescueTransportExporterContextBytes],
    uint8_t session_context[kRescueTransportExporterContextBytes]
) {
    if (transcript_context == nullptr || session_context == nullptr ||
        client_id == 0 || resolved_peer_ipv4 == 0 ||
        binding.authority_serial == 0 || binding.board_epoch == 0 ||
        binding.boot_session_nonce == 0 || binding.credential_epoch == 0 ||
        binding.credential_generation == 0 ||
        binding.credential_key_id == 0 ||
        binding.maintenance_intent_generation == 0 ||
        !bytesNonzero(binding.board_id, sizeof(binding.board_id)) ||
        !bytesNonzero(binding.controller_credential_id,
                      sizeof(binding.controller_credential_id)) ||
        !bytesNonzero(binding.discovery_scope_hash,
                      sizeof(binding.discovery_scope_hash)) ||
        !bytesNonzero(binding.product_ca_spki_digest,
                      sizeof(binding.product_ca_spki_digest)) ||
        !bytesNonzero(binding.tls_uri_san_digest,
                      sizeof(binding.tls_uri_san_digest))) {
        if (transcript_context != nullptr) {
            CryptoProvider::secureZero(
                transcript_context, kRescueTransportExporterContextBytes);
        }
        if (session_context != nullptr) {
            CryptoProvider::secureZero(
                session_context, kRescueTransportExporterContextBytes);
        }
        return false;
    }

    uint8_t shared_prefix[16] = {};
    uint8_t transcript_suffix[20] = {};
    uint8_t session_suffix[44] = {};
    writeBe64(shared_prefix, binding.authority_serial);
    writeBe64(shared_prefix + 8, binding.board_epoch);
    writeBe64(transcript_suffix, binding.maintenance_intent_generation);
    writeBe64(transcript_suffix + 8, client_id);
    writeBe32(transcript_suffix + 16, resolved_peer_ipv4);
    writeBe64(session_suffix, binding.boot_session_nonce);
    writeBe64(session_suffix + 8, binding.credential_epoch);
    writeBe64(session_suffix + 16, binding.credential_generation);
    writeBe32(session_suffix + 24, binding.credential_key_id);
    writeBe64(session_suffix + 28,
              binding.maintenance_intent_generation);
    writeBe64(session_suffix + 36, client_id);

    const ByteSpan transcript_parts[] = {
        {kTranscriptContextDomain, sizeof(kTranscriptContextDomain) - 1U},
        {shared_prefix, sizeof(shared_prefix)},
        {binding.board_id, sizeof(binding.board_id)},
        {binding.discovery_scope_hash,
         sizeof(binding.discovery_scope_hash)},
        {binding.product_ca_spki_digest,
         sizeof(binding.product_ca_spki_digest)},
        {binding.tls_uri_san_digest,
         sizeof(binding.tls_uri_san_digest)},
        {transcript_suffix, sizeof(transcript_suffix)},
    };
    const ByteSpan session_parts[] = {
        {kSessionContextDomain, sizeof(kSessionContextDomain) - 1U},
        {shared_prefix, sizeof(shared_prefix)},
        {binding.board_id, sizeof(binding.board_id)},
        {session_suffix, sizeof(session_suffix)},
    };
    const CryptoStatus transcript_status = CryptoProvider::sha256(
        transcript_parts,
        sizeof(transcript_parts) / sizeof(transcript_parts[0]),
        transcript_context);
    const CryptoStatus session_status = CryptoProvider::sha256(
        session_parts, sizeof(session_parts) / sizeof(session_parts[0]),
        session_context);
    CryptoProvider::secureZero(shared_prefix, sizeof(shared_prefix));
    CryptoProvider::secureZero(transcript_suffix,
                               sizeof(transcript_suffix));
    CryptoProvider::secureZero(session_suffix, sizeof(session_suffix));
    if (transcript_status != CryptoStatus::Ok ||
        session_status != CryptoStatus::Ok ||
        CryptoProvider::constantTimeEqual(
            transcript_context, session_context,
            kRescueTransportExporterContextBytes)) {
        CryptoProvider::secureZero(
            transcript_context, kRescueTransportExporterContextBytes);
        CryptoProvider::secureZero(
            session_context, kRescueTransportExporterContextBytes);
        return false;
    }
    return true;
}

bool encodeRescueTransportChallengeFrame(
    const RescueTransportChallengeFrame &frame,
    uint8_t output[kRescueTransportChallengeFrameBytes]
) {
    if (output == nullptr) return false;
    CryptoProvider::secureZero(
        output, kRescueTransportChallengeFrameBytes);
    memcpy(output, kChallengeMagic, sizeof(kChallengeMagic));
    output[4] = kRescueTransportProtocolVersion;
    output[5] = kChallengeFrameType;
    writeBe16(output + 6,
              static_cast<uint16_t>(kRescueTransportChallengeFrameBytes));
    if (!encodeRescueOtaChallengeProofContext(frame, output + 8)) {
        CryptoProvider::secureZero(
            output, kRescueTransportChallengeFrameBytes);
        return false;
    }
    return true;
}

bool decodeRescueTransportChallengeFrame(
    const uint8_t *bytes,
    size_t length,
    RescueTransportChallengeFrame &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (bytes == nullptr || length != kRescueTransportChallengeFrameBytes ||
        memcmp(bytes, kChallengeMagic, sizeof(kChallengeMagic)) != 0 ||
        bytes[4] != kRescueTransportProtocolVersion ||
        bytes[5] != kChallengeFrameType ||
        readBe16(bytes + 6) != kRescueTransportChallengeFrameBytes) {
        return false;
    }
    return decodeRescueOtaChallengeProofContext(
        bytes + 8, kRescueOtaChallengeProofContextBytes, output);
}

bool calculateRescueTransportAuthenticationProof(
    const RescueTransportChallengeFrame &frame,
    const uint8_t controller_proof_key[32],
    uint8_t output[32]
) {
    return calculateRescueOtaChallengeProof(
        frame, controller_proof_key, output);
}

ProductionRescueTransport::ProductionRescueTransport(
    RescueTransportSessionPort &session,
    RescueTransportRuntimeOps &runtime
) : session_(session), runtime_(runtime), config_{},
    state_(RescueTransportState::Disabled),
    pending_write_(PendingWrite::None), active_client_id_(0),
    active_peer_ipv4_(0), last_now_ms_(0),
    completed_flush_deadline_ms_(0), time_observed_(false),
    listener_started_(false), discovery_started_(false),
    identity_prepared_(false), completed_bytes_written_(false),
    authenticated_context_ready_(false), pre_tls_binding_{},
    authenticated_context_{}, active_challenge_{}, authentication_frame_{},
    authentication_frame_read_(0), application_manifest_header_{},
    application_manifest_bytes_forwarded_(0), pending_bytes_{},
    pending_length_(0) {}

ProductionRescueTransport::~ProductionRescueTransport() {
    shutdown();
}

bool ProductionRescueTransport::prerequisitesValid(
    const RescueTransportPrerequisites &prerequisites,
    const RescueOtaSessionBinding &binding
) const {
    RescueTransportExporterBinding narrow = {};
    const bool binding_valid =
        makeRescueTransportExporterBinding(binding, narrow);
    CryptoProvider::secureZero(&narrow, sizeof(narrow));
    return binding_valid &&
        prerequisites.boot_mode == MigrationBootMode::V5Maintenance &&
        prerequisites.stored_sta_profile_present &&
        prerequisites.stored_sta_association_only &&
        prerequisites.stored_sta_associated &&
        !prerequisites.provisioning_active && !prerequisites.ap_active &&
        prerequisites.rescue_tls_listener_enabled &&
        prerequisites.rescue_discovery_enabled &&
        prerequisites.durable_maintenance_receipt_accepted &&
        prerequisites.active_normal_services == 0 &&
        prerequisites.expected_protocol_version ==
            kRescueTransportProtocolVersion &&
        prerequisites.maintenance_intent_generation != 0 &&
        prerequisites.maintenance_intent_generation ==
            binding.maintenance_intent_generation &&
        bytesNonzero(prerequisites.expected_discovery_scope_hash,
                     sizeof(prerequisites.expected_discovery_scope_hash)) &&
        CryptoProvider::constantTimeEqual(
            prerequisites.expected_discovery_scope_hash,
            binding.discovery_scope_hash,
            sizeof(binding.discovery_scope_hash));
}

RescueTransportStatus ProductionRescueTransport::begin(
    const RescueTransportPrerequisites &prerequisites,
    const RescueOtaSessionBinding &binding,
    const RescueTransportConfig &config,
    uint64_t now_ms
) {
    if (state_ != RescueTransportState::Disabled) {
        return RescueTransportStatus::AlreadyTerminal;
    }
    config_ = config;
    last_now_ms_ = now_ms;
    time_observed_ = true;
    if (!config.valid()) {
        return terminalFailure(
            RescueTransportStatus::InvalidConfiguration,
            RescueTransportState::Faulted);
    }
    if (!prerequisitesValid(prerequisites, binding)) {
        return terminalFailure(
            RescueTransportStatus::PrerequisiteRejected,
            RescueTransportState::Faulted);
    }
    if (!makeRescueTransportExporterBinding(binding, pre_tls_binding_)) {
        return terminalFailure(
            RescueTransportStatus::PrerequisiteRejected,
            RescueTransportState::Faulted);
    }

    RescueOtaDiscoveryHint expected = {};
    expected.protocol_version = prerequisites.expected_protocol_version;
    expected.maintenance_intent_generation =
        prerequisites.maintenance_intent_generation;
    memcpy(expected.board_scope_hash,
           prerequisites.expected_discovery_scope_hash,
           sizeof(expected.board_scope_hash));
    RescueOtaDiscoveryHint actual = {};
    const RescueOtaSessionStatus hint_status = session_.discoveryHint(actual);
    const bool exact_hint = hint_status == RescueOtaSessionStatus::Ok &&
        hintsEqual(expected, actual) &&
        actual.protocol_version == kRescueTransportProtocolVersion;
    CryptoProvider::secureZero(&expected, sizeof(expected));
    if (!exact_hint) {
        CryptoProvider::secureZero(&actual, sizeof(actual));
        return terminalFailure(
            RescueTransportStatus::PrerequisiteRejected,
            RescueTransportState::Faulted);
    }

    identity_prepared_ = runtime_.prepareIdentity(binding);
    if (!identity_prepared_) {
        CryptoProvider::secureZero(&actual, sizeof(actual));
        return terminalFailure(
            RescueTransportStatus::TlsRejected,
            RescueTransportState::Faulted);
    }
    if (!runtime_.startListener(config.listener_port)) {
        CryptoProvider::secureZero(&actual, sizeof(actual));
        return terminalFailure(
            RescueTransportStatus::IoFailure,
            RescueTransportState::Faulted);
    }
    listener_started_ = true;
    if (!runtime_.publishDiscovery(
            kRescueOtaDiscoveryServiceType, config.listener_port, actual)) {
        CryptoProvider::secureZero(&actual, sizeof(actual));
        return terminalFailure(
            RescueTransportStatus::IoFailure,
            RescueTransportState::Faulted);
    }
    discovery_started_ = true;
    CryptoProvider::secureZero(&actual, sizeof(actual));
    state_ = RescueTransportState::Listening;
    return RescueTransportStatus::Ok;
}

RescueTransportStatus ProductionRescueTransport::checkTime(uint64_t now_ms) {
    if (time_observed_ && now_ms < last_now_ms_) {
        (void)session_.tick(now_ms);
        return terminalFailure(
            RescueTransportStatus::ClockRegressed,
            RescueTransportState::Faulted);
    }
    last_now_ms_ = now_ms;
    time_observed_ = true;
    return RescueTransportStatus::Ok;
}

RescueTransportStatus ProductionRescueTransport::mapSessionStatus(
    RescueOtaSessionStatus status
) const {
    switch (status) {
        case RescueOtaSessionStatus::Ok:
            return RescueTransportStatus::Ok;
        case RescueOtaSessionStatus::Completed:
            return RescueTransportStatus::Completed;
        case RescueOtaSessionStatus::Busy:
            return RescueTransportStatus::Busy;
        case RescueOtaSessionStatus::RateLimited:
            return RescueTransportStatus::RateLimited;
        case RescueOtaSessionStatus::AuthenticationRejected:
            return RescueTransportStatus::AuthenticationRejected;
        case RescueOtaSessionStatus::AdmissionRejected:
            return RescueTransportStatus::SessionRejected;
        case RescueOtaSessionStatus::DeadlineExceeded:
            return RescueTransportStatus::DeadlineExceeded;
        case RescueOtaSessionStatus::ClockRegressed:
            return RescueTransportStatus::ClockRegressed;
        case RescueOtaSessionStatus::ProtocolFault:
            return RescueTransportStatus::ProtocolFault;
        case RescueOtaSessionStatus::Disconnected:
            return RescueTransportStatus::Disconnected;
        case RescueOtaSessionStatus::AlreadyTerminal:
            return RescueTransportStatus::AlreadyTerminal;
        case RescueOtaSessionStatus::InvalidArgument:
            return RescueTransportStatus::InvalidArgument;
        default:
            return RescueTransportStatus::SessionRejected;
    }
}

RescueTransportStatus ProductionRescueTransport::acceptClient(
    uint64_t client_id, uint32_t peer_ipv4, uint64_t now_ms
) {
    const RescueTransportStatus time_status = checkTime(now_ms);
    if (time_status != RescueTransportStatus::Ok) return time_status;
    if (state_ != RescueTransportState::Listening ||
        active_client_id_ != 0) {
        return RescueTransportStatus::Busy;
    }
    if (client_id == 0 || peer_ipv4 == 0) {
        return RescueTransportStatus::InvalidArgument;
    }
    const RescueOtaSessionStatus opened = session_.openClient(
        client_id, peer_ipv4, now_ms);
    if (opened != RescueOtaSessionStatus::Ok) {
        return mapSessionStatus(opened);
    }
    active_client_id_ = client_id;
    active_peer_ipv4_ = peer_ipv4;
    state_ = RescueTransportState::TlsHandshake;
    return RescueTransportStatus::Ok;
}

RescueTransportStatus ProductionRescueTransport::tlsReady(
    const RescueOtaTlsChannelObservation &channel,
    uint64_t now_ms
) {
    const RescueTransportStatus time_status = checkTime(now_ms);
    if (time_status != RescueTransportStatus::Ok) return time_status;
    if (state_ != RescueTransportState::TlsHandshake ||
        active_client_id_ == 0 ||
        !tlsObservationMatchesBinding(
            channel, pre_tls_binding_, active_client_id_,
            active_peer_ipv4_)) {
        return rejectClient(
            RescueTransportStatus::TlsRejected,
            RescueOtaDisconnectReason::TlsFailure, now_ms);
    }

    authenticated_context_ready_ = false;
    CryptoProvider::secureZero(&authenticated_context_,
                               sizeof(authenticated_context_));

    RescueOtaChallenge challenge = {};
    RescueOtaChallengeProofContext proof_context = {};
    const RescueOtaSessionStatus accepted = session_.acceptTlsChannel(
        channel, now_ms, challenge, proof_context);
    if (accepted != RescueOtaSessionStatus::Ok ||
        challenge.client_id != active_client_id_ ||
        challenge.issued_at_ms > challenge.expires_at_ms ||
        !bytesNonzero(challenge.nonce, sizeof(challenge.nonce)) ||
        !proofContextMatches(
            proof_context, pre_tls_binding_, channel, challenge)) {
        CryptoProvider::secureZero(&challenge, sizeof(challenge));
        CryptoProvider::secureZero(&proof_context,
                                   sizeof(proof_context));
        return rejectClient(
            RescueTransportStatus::TlsRejected,
            RescueOtaDisconnectReason::TlsFailure, now_ms);
    }

    authenticated_context_.pre_tls_binding = pre_tls_binding_;
    authenticated_context_.client_id = active_client_id_;
    authenticated_context_.resolved_peer_ipv4 = active_peer_ipv4_;
    memcpy(authenticated_context_.tls_transcript_sha256,
           channel.tls_transcript_digest,
           sizeof(authenticated_context_.tls_transcript_sha256));
    memcpy(authenticated_context_.tls_session_nonce,
           channel.tls_session_nonce,
           sizeof(authenticated_context_.tls_session_nonce));
    const ByteSpan challenge_part = {
        challenge.nonce, sizeof(challenge.nonce)};
    const bool challenge_hash_ready = CryptoProvider::sha256(
        &challenge_part, 1,
        authenticated_context_.challenge_sha256) == CryptoStatus::Ok &&
        bytesNonzero(authenticated_context_.challenge_sha256,
                     sizeof(authenticated_context_.challenge_sha256));
    if (!challenge_hash_ready) {
        CryptoProvider::secureZero(&challenge, sizeof(challenge));
        CryptoProvider::secureZero(&proof_context,
                                   sizeof(proof_context));
        CryptoProvider::secureZero(&authenticated_context_,
                                   sizeof(authenticated_context_));
        return rejectClient(
            RescueTransportStatus::TlsRejected,
            RescueOtaDisconnectReason::TlsFailure, now_ms);
    }

    clearPendingWrite();
    CryptoProvider::secureZero(&active_challenge_,
                               sizeof(active_challenge_));
    active_challenge_ = proof_context;
    if (!encodeRescueTransportChallengeFrame(
            active_challenge_, pending_bytes_)) {
        CryptoProvider::secureZero(&challenge, sizeof(challenge));
        CryptoProvider::secureZero(&proof_context,
                                   sizeof(proof_context));
        CryptoProvider::secureZero(&active_challenge_,
                                   sizeof(active_challenge_));
        return rejectClient(
            RescueTransportStatus::TlsRejected,
            RescueOtaDisconnectReason::TlsFailure, now_ms);
    }
    CryptoProvider::secureZero(&challenge, sizeof(challenge));
    CryptoProvider::secureZero(&proof_context, sizeof(proof_context));
    pending_length_ = kRescueTransportChallengeFrameBytes;
    pending_write_ = PendingWrite::Challenge;
    state_ = RescueTransportState::FlushingChallenge;
    return flushPending(now_ms);
}

RescueTransportStatus
ProductionRescueTransport::receiveAuthenticationBytes(
    const uint8_t *bytes, size_t length, uint64_t now_ms
) {
    const RescueTransportStatus time_status = checkTime(now_ms);
    if (time_status != RescueTransportStatus::Ok) return time_status;
    if (state_ != RescueTransportState::AwaitingAuthentication ||
        active_client_id_ == 0 || bytes == nullptr || length == 0) {
        return RescueTransportStatus::InvalidArgument;
    }
    const size_t remaining = kRescueTransportAuthenticationFrameBytes -
        authentication_frame_read_;
    if (length > remaining) {
        clearAuthenticationFrame();
        return rejectClient(
            RescueTransportStatus::ProtocolFault,
            RescueOtaDisconnectReason::AuthenticationFailure, now_ms);
    }
    memcpy(authentication_frame_ + authentication_frame_read_,
           bytes, length);
    authentication_frame_read_ += length;
    if (authentication_frame_read_ !=
        kRescueTransportAuthenticationFrameBytes) {
        return RescueTransportStatus::NeedMore;
    }

    const bool header_valid =
        memcmp(authentication_frame_, kAuthenticationMagic,
               sizeof(kAuthenticationMagic)) == 0 &&
        authentication_frame_[4] == kRescueTransportProtocolVersion &&
        authentication_frame_[5] == kAuthenticationFrameType &&
        authentication_frame_[6] == 0 &&
        authentication_frame_[7] == 0 &&
        readBe64(authentication_frame_ + 8) == active_client_id_;
    if (!header_valid) {
        clearAuthenticationFrame();
        return rejectClient(
            RescueTransportStatus::ProtocolFault,
            RescueOtaDisconnectReason::AuthenticationFailure, now_ms);
    }

    RescueOtaChallengeResponse response = {};
    response.client_id = active_client_id_;
    memcpy(response.proof, authentication_frame_ + 16,
           sizeof(response.proof));
    const RescueOtaSessionStatus authenticated = session_.authenticate(
        response, now_ms);
    CryptoProvider::secureZero(&response, sizeof(response));
    clearAuthenticationFrame();
    if (authenticated != RescueOtaSessionStatus::Ok) {
        return rejectClient(
            mapSessionStatus(authenticated),
            RescueOtaDisconnectReason::AuthenticationFailure, now_ms);
    }
    authenticated_context_ready_ = true;
    state_ = RescueTransportState::Application;
    return RescueTransportStatus::Ok;
}

RescueTransportStatus ProductionRescueTransport::receiveApplicationBytes(
    const uint8_t *bytes, size_t length, uint64_t now_ms
) {
    const RescueTransportStatus time_status = checkTime(now_ms);
    if (time_status != RescueTransportStatus::Ok) return time_status;
    if (state_ != RescueTransportState::Application ||
        active_client_id_ == 0 || bytes == nullptr || length == 0) {
        return RescueTransportStatus::InvalidArgument;
    }
    if (length > config_.maximum_application_read_bytes) {
        return rejectClient(
            RescueTransportStatus::ProtocolFault,
            RescueOtaDisconnectReason::TransportFailure, now_ms);
    }
    if (!authenticated_context_ready_ ||
        authenticated_context_.client_id != active_client_id_ ||
        authenticated_context_.resolved_peer_ipv4 != active_peer_ipv4_) {
        return terminalFailure(
            RescueTransportStatus::SessionRejected,
            RescueTransportState::Faulted);
    }
    const uint8_t *cursor = bytes;
    size_t remaining = length;

    // TLS is a byte stream, so the controller may coalesce the exact manifest
    // frame and the first image chunk into one read.  Hold only the fixed
    // 16-byte manifest header, forward exactly one 208-byte manifest frame,
    // authorize it synchronously, and only then expose trailing bytes to the
    // Streaming state.  No heuristic packet pacing is part of the protocol.
    if (session_.state() == RescueOtaSessionState::AwaitingManifest) {
        if (application_manifest_bytes_forwarded_ <
                kRescueOtaSessionFrameHeaderBytes) {
            const size_t header_remaining =
                kRescueOtaSessionFrameHeaderBytes -
                application_manifest_bytes_forwarded_;
            const size_t copied = remaining < header_remaining
                ? remaining : header_remaining;
            memcpy(application_manifest_header_ +
                       application_manifest_bytes_forwarded_,
                   cursor, copied);
            application_manifest_bytes_forwarded_ += copied;
            cursor += copied;
            remaining -= copied;
            if (application_manifest_bytes_forwarded_ <
                    kRescueOtaSessionFrameHeaderBytes) {
                return RescueTransportStatus::NeedMore;
            }
            const bool exact_header =
                memcmp(application_manifest_header_, "R2OT", 4) == 0 &&
                application_manifest_header_[4] ==
                    kRescueOtaSessionProtocolVersion &&
                application_manifest_header_[5] ==
                    static_cast<uint8_t>(
                        RescueOtaSessionFrameType::Manifest) &&
                application_manifest_header_[6] == 0 &&
                application_manifest_header_[7] == 0 &&
                readBe32(application_manifest_header_ + 8) == 0 &&
                readBe16(application_manifest_header_ + 12) ==
                    kOtaManifestV2Bytes &&
                readBe16(application_manifest_header_ + 14) == 0;
            if (!exact_header) {
                return rejectClient(
                    RescueTransportStatus::ProtocolFault,
                    RescueOtaDisconnectReason::TransportFailure, now_ms);
            }
            const RescueOtaSessionStatus header_status = session_.receiveBytes(
                active_client_id_, application_manifest_header_,
                sizeof(application_manifest_header_), now_ms);
            CryptoProvider::secureZero(application_manifest_header_,
                                       sizeof(application_manifest_header_));
            if (header_status != RescueOtaSessionStatus::Ok) {
                const RescueTransportStatus synchronized =
                    synchronizeSessionState(now_ms);
                return synchronized == RescueTransportStatus::Ok
                    ? mapSessionStatus(header_status) : synchronized;
            }
        }

        const size_t manifest_remaining =
            kRescueTransportManifestFrameBytes -
            application_manifest_bytes_forwarded_;
        const size_t forwarded = remaining < manifest_remaining
            ? remaining : manifest_remaining;
        if (forwarded != 0) {
            const RescueOtaSessionStatus payload_status =
                session_.receiveBytes(
                    active_client_id_, cursor, forwarded, now_ms);
            application_manifest_bytes_forwarded_ += forwarded;
            cursor += forwarded;
            remaining -= forwarded;
            if (payload_status != RescueOtaSessionStatus::Ok) {
                const RescueTransportStatus synchronized =
                    synchronizeSessionState(now_ms);
                return synchronized == RescueTransportStatus::Ok
                    ? mapSessionStatus(payload_status) : synchronized;
            }
        }
        if (application_manifest_bytes_forwarded_ <
                kRescueTransportManifestFrameBytes) {
            return RescueTransportStatus::NeedMore;
        }
        if (session_.state() !=
                RescueOtaSessionState::AwaitingManifestAuthorization) {
            return rejectClient(
                RescueTransportStatus::ProtocolFault,
                RescueOtaDisconnectReason::TransportFailure, now_ms);
        }
        const RescueOtaSessionStatus authorized = session_.advance(
            active_client_id_, authenticated_context_, now_ms);
        clearApplicationManifestFraming();
        if (authorized != RescueOtaSessionStatus::Ok ||
            session_.state() != RescueOtaSessionState::Streaming) {
            return terminalFailure(
                mapSessionStatus(authorized), RescueTransportState::Faulted);
        }
    }

    if (remaining == 0) return synchronizeSessionState(now_ms);
    const RescueOtaSessionStatus received = session_.receiveBytes(
        active_client_id_, cursor, remaining, now_ms);
    if (received != RescueOtaSessionStatus::Ok &&
        received != RescueOtaSessionStatus::Completed) {
        const RescueTransportStatus synchronized =
            synchronizeSessionState(now_ms);
        return synchronized == RescueTransportStatus::Ok
            ? mapSessionStatus(received) : synchronized;
    }
    const RescueOtaSessionStatus advanced = session_.advance(
        active_client_id_, authenticated_context_, now_ms);
    if (advanced != RescueOtaSessionStatus::Ok &&
        advanced != RescueOtaSessionStatus::Completed) {
        return terminalFailure(
            mapSessionStatus(advanced), RescueTransportState::Faulted);
    }
    return synchronizeSessionState(now_ms);
}

RescueTransportStatus ProductionRescueTransport::disconnect(
    RescueOtaDisconnectReason reason, uint64_t now_ms
) {
    const RescueTransportStatus time_status = checkTime(now_ms);
    if (time_status != RescueTransportStatus::Ok) return time_status;
    if (active_client_id_ == 0) {
        return RescueTransportStatus::InvalidArgument;
    }
    if (state_ == RescueTransportState::FlushingCompleted ||
        state_ == RescueTransportState::RestartPending) {
        return terminalFailure(
            RescueTransportStatus::Disconnected,
            RescueTransportState::Faulted);
    }
    const uint64_t client_id = active_client_id_;
    const RescueOtaSessionStatus disconnected = session_.disconnect(
        client_id, reason, now_ms);
    runtime_.closeClient();
    clearClient();
    const RescueTransportStatus synchronized =
        synchronizeSessionState(now_ms);
    return synchronized == RescueTransportStatus::Ok
        ? mapSessionStatus(disconnected) : synchronized;
}

RescueTransportStatus ProductionRescueTransport::synchronizeSessionState(
    uint64_t now_ms
) {
    switch (session_.state()) {
        case RescueOtaSessionState::Listening:
            if (active_client_id_ != 0) runtime_.closeClient();
            clearClient();
            state_ = RescueTransportState::Listening;
            return RescueTransportStatus::Ok;
        case RescueOtaSessionState::TlsHandshake:
            state_ = RescueTransportState::TlsHandshake;
            return RescueTransportStatus::Ok;
        case RescueOtaSessionState::AwaitingAuthentication:
            state_ = pending_write_ == PendingWrite::Challenge
                ? RescueTransportState::FlushingChallenge
                : RescueTransportState::AwaitingAuthentication;
            return RescueTransportStatus::Ok;
        case RescueOtaSessionState::AwaitingManifest:
        case RescueOtaSessionState::AwaitingManifestAuthorization:
        case RescueOtaSessionState::Streaming:
        case RescueOtaSessionState::AwaitingTerminalEvidence:
            state_ = RescueTransportState::Application;
            return RescueTransportStatus::Ok;
        case RescueOtaSessionState::Completed:
            return queueCompleted(now_ms);
        case RescueOtaSessionState::Expired:
            return terminalFailure(
                RescueTransportStatus::DeadlineExceeded,
                RescueTransportState::Expired);
        case RescueOtaSessionState::Faulted:
            return terminalFailure(
                RescueTransportStatus::SessionRejected,
                RescueTransportState::Faulted);
        case RescueOtaSessionState::Disabled:
            return terminalFailure(
                RescueTransportStatus::SessionRejected,
                RescueTransportState::Faulted);
    }
    return terminalFailure(
        RescueTransportStatus::SessionRejected,
        RescueTransportState::Faulted);
}

RescueTransportStatus ProductionRescueTransport::queueCompleted(
    uint64_t now_ms
) {
    if (state_ == RescueTransportState::RestartPending) {
        return RescueTransportStatus::Completed;
    }
    if (active_client_id_ == 0) {
        return terminalFailure(
            RescueTransportStatus::Disconnected,
            RescueTransportState::Faulted);
    }
    if (completed_bytes_written_) {
        return finishCompletedFlush(now_ms);
    }
    if (pending_write_ != PendingWrite::Completed) {
        clearPendingWrite();
        memcpy(pending_bytes_, kCompletedMagic, sizeof(kCompletedMagic));
        pending_bytes_[4] = kRescueTransportProtocolVersion;
        pending_bytes_[5] = kCompletedFrameType;
        pending_bytes_[6] = 0;
        pending_bytes_[7] = 0;
        writeBe64(pending_bytes_ + 8, active_client_id_);
        pending_length_ = kRescueTransportCompletedFrameBytes;
        pending_write_ = PendingWrite::Completed;
        completed_bytes_written_ = false;
        completed_flush_deadline_ms_ = deadlineFrom(
            now_ms, config_.completed_response_flush_timeout_ms);
        state_ = RescueTransportState::FlushingCompleted;
    }
    return flushPending(now_ms);
}

RescueTransportStatus ProductionRescueTransport::flushPending(
    uint64_t now_ms
) {
    if (pending_write_ == PendingWrite::None || pending_length_ == 0) {
        return RescueTransportStatus::Ok;
    }
    if (pending_write_ == PendingWrite::Completed &&
        now_ms >= completed_flush_deadline_ms_) {
        return terminalFailure(
            RescueTransportStatus::DeadlineExceeded,
            RescueTransportState::Expired);
    }
    const PendingWrite kind = pending_write_;
    const size_t expected = pending_length_;
    const ssize_t written = runtime_.writeClient(pending_bytes_, expected);
    if (written == kRescueTransportWouldBlock) {
        return RescueTransportStatus::WouldBlock;
    }
    if (written == 0) {
        return kind == PendingWrite::Completed
            ? terminalFailure(RescueTransportStatus::Disconnected,
                              RescueTransportState::Faulted)
            : rejectClient(RescueTransportStatus::Disconnected,
                           RescueOtaDisconnectReason::TransportFailure,
                           now_ms);
    }
    if (written < 0 || static_cast<size_t>(written) > expected) {
        return kind == PendingWrite::Completed
            ? terminalFailure(RescueTransportStatus::IoFailure,
                              RescueTransportState::Faulted)
            : rejectClient(RescueTransportStatus::IoFailure,
                           RescueOtaDisconnectReason::TransportFailure,
                           now_ms);
    }
    if (static_cast<size_t>(written) != expected) {
        return kind == PendingWrite::Completed
            ? terminalFailure(RescueTransportStatus::ShortWrite,
                              RescueTransportState::Faulted)
            : rejectClient(RescueTransportStatus::ShortWrite,
                           RescueOtaDisconnectReason::TransportFailure,
                           now_ms);
    }

    clearPendingWrite();
    if (kind == PendingWrite::Challenge) {
        state_ = RescueTransportState::AwaitingAuthentication;
        return RescueTransportStatus::Ok;
    }

    completed_bytes_written_ = true;
    state_ = RescueTransportState::FlushingCompleted;
    return finishCompletedFlush(now_ms);
}

RescueTransportStatus ProductionRescueTransport::finishCompletedFlush(
    uint64_t now_ms
) {
    if (!completed_bytes_written_ ||
        state_ != RescueTransportState::FlushingCompleted) {
        return RescueTransportStatus::InvalidArgument;
    }
    if (now_ms >= completed_flush_deadline_ms_) {
        return terminalFailure(
            RescueTransportStatus::DeadlineExceeded,
            RescueTransportState::Expired);
    }
    const ssize_t flushed = runtime_.finishClientResponse();
    if (flushed == kRescueTransportWouldBlock) {
        return RescueTransportStatus::WouldBlock;
    }
    if (flushed == 0) {
        return terminalFailure(
            RescueTransportStatus::Disconnected,
            RescueTransportState::Faulted);
    }
    if (flushed != 1) {
        return terminalFailure(
            RescueTransportStatus::IoFailure,
            RescueTransportState::Faulted);
    }

    runtime_.closeClient();
    clearClient();
    stopEndpoints();
    if (!session_.prepareRestart()) {
        return terminalFailure(
            RescueTransportStatus::SessionRejected,
            RescueTransportState::Faulted);
    }
    runtime_.clearIdentity();
    identity_prepared_ = false;
    clearAuthorityContext();
    state_ = RescueTransportState::RestartPending;
    if (!runtime_.restart()) {
        return terminalFailure(
            RescueTransportStatus::RestartFailed,
            RescueTransportState::Faulted);
    }
    return RescueTransportStatus::Completed;
}

RescueTransportStatus ProductionRescueTransport::tick(uint64_t now_ms) {
    const RescueTransportStatus time_status = checkTime(now_ms);
    if (time_status != RescueTransportStatus::Ok) return time_status;
    if (state_ == RescueTransportState::Disabled ||
        state_ == RescueTransportState::Faulted ||
        state_ == RescueTransportState::Expired) {
        return RescueTransportStatus::AlreadyTerminal;
    }
    if (state_ == RescueTransportState::RestartPending) {
        return RescueTransportStatus::Completed;
    }
    const RescueOtaSessionStatus session_status = session_.tick(now_ms);
    const RescueOtaSessionState session_state = session_.state();
    if (session_state == RescueOtaSessionState::Listening &&
        active_client_id_ != 0) {
        runtime_.closeClient();
        clearClient();
        state_ = RescueTransportState::Listening;
        return mapSessionStatus(session_status);
    }
    if (session_state == RescueOtaSessionState::Faulted ||
        session_state == RescueOtaSessionState::Expired ||
        session_state == RescueOtaSessionState::Disabled) {
        RescueTransportStatus failure = mapSessionStatus(session_status);
        if (failure == RescueTransportStatus::Ok ||
            failure == RescueTransportStatus::AlreadyTerminal) {
            failure = session_state == RescueOtaSessionState::Expired
                ? RescueTransportStatus::DeadlineExceeded
                : RescueTransportStatus::SessionRejected;
        }
        return terminalFailure(
            failure,
            session_state == RescueOtaSessionState::Expired
                ? RescueTransportState::Expired
                : RescueTransportState::Faulted);
    }
    if (session_state == RescueOtaSessionState::Completed) {
        return queueCompleted(now_ms);
    }
    if (pending_write_ != PendingWrite::None) {
        return flushPending(now_ms);
    }
    if (session_status != RescueOtaSessionStatus::Ok) {
        return mapSessionStatus(session_status);
    }
    return synchronizeSessionState(now_ms);
}

RescueTransportStatus ProductionRescueTransport::rejectClient(
    RescueTransportStatus status,
    RescueOtaDisconnectReason reason,
    uint64_t now_ms
) {
    if (active_client_id_ != 0) {
        (void)session_.disconnect(active_client_id_, reason, now_ms);
    }
    runtime_.closeClient();
    clearClient();
    const RescueOtaSessionState session_state = session_.state();
    if (session_state == RescueOtaSessionState::Listening) {
        state_ = RescueTransportState::Listening;
        return status;
    }
    return terminalFailure(
        status,
        session_state == RescueOtaSessionState::Expired
            ? RescueTransportState::Expired
            : RescueTransportState::Faulted);
}

RescueTransportStatus ProductionRescueTransport::terminalFailure(
    RescueTransportStatus status,
    RescueTransportState state
) {
    runtime_.closeClient();
    stopEndpoints();
    session_.shutdown();
    clearClient();
    runtime_.clearIdentity();
    identity_prepared_ = false;
    clearAuthorityContext();
    CryptoProvider::secureZero(&config_, sizeof(config_));
    state_ = state;
    return status;
}

void ProductionRescueTransport::clearAuthenticationFrame() {
    CryptoProvider::secureZero(authentication_frame_,
                               sizeof(authentication_frame_));
    authentication_frame_read_ = 0;
}

void ProductionRescueTransport::clearApplicationManifestFraming() {
    CryptoProvider::secureZero(application_manifest_header_,
                               sizeof(application_manifest_header_));
    application_manifest_bytes_forwarded_ = 0;
}

void ProductionRescueTransport::clearPendingWrite() {
    CryptoProvider::secureZero(pending_bytes_, sizeof(pending_bytes_));
    pending_length_ = 0;
    pending_write_ = PendingWrite::None;
}

void ProductionRescueTransport::clearClient() {
    clearAuthenticationFrame();
    clearApplicationManifestFraming();
    clearPendingWrite();
    CryptoProvider::secureZero(&authenticated_context_,
                               sizeof(authenticated_context_));
    CryptoProvider::secureZero(&active_challenge_,
                               sizeof(active_challenge_));
    authenticated_context_ready_ = false;
    active_client_id_ = 0;
    active_peer_ipv4_ = 0;
    completed_flush_deadline_ms_ = 0;
    completed_bytes_written_ = false;
}

void ProductionRescueTransport::clearAuthorityContext() {
    CryptoProvider::secureZero(&pre_tls_binding_,
                               sizeof(pre_tls_binding_));
}

void ProductionRescueTransport::stopEndpoints() {
    runtime_.stopDiscovery();
    runtime_.stopListener();
    discovery_started_ = false;
    listener_started_ = false;
}

void ProductionRescueTransport::shutdown() {
    runtime_.closeClient();
    stopEndpoints();
    session_.shutdown();
    clearClient();
    runtime_.clearIdentity();
    identity_prepared_ = false;
    clearAuthorityContext();
    CryptoProvider::secureZero(&config_, sizeof(config_));
    last_now_ms_ = 0;
    completed_flush_deadline_ms_ = 0;
    time_observed_ = false;
    state_ = RescueTransportState::Disabled;
}

RescueTransportState ProductionRescueTransport::state() const {
    return state_;
}

uint64_t ProductionRescueTransport::activeClientId() const {
    return active_client_id_;
}

size_t ProductionRescueTransport::authenticationBytesRemaining() const {
    return kRescueTransportAuthenticationFrameBytes -
        authentication_frame_read_;
}

uint16_t ProductionRescueTransport::maximumApplicationReadBytes() const {
    return config_.maximum_application_read_bytes;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_RESCUE_TRANSPORT_STANDALONE)
bool ProductionRescueTransport::transientBuffersClearForTesting() const {
    const bool terminal_state =
        state_ == RescueTransportState::Disabled ||
        state_ == RescueTransportState::Faulted ||
        state_ == RescueTransportState::Expired ||
        state_ == RescueTransportState::RestartPending;
    const bool authority_context_consistent = terminal_state
        ? !bytesNonzero(
            reinterpret_cast<const uint8_t *>(&pre_tls_binding_),
            sizeof(pre_tls_binding_))
        : bytesNonzero(
            reinterpret_cast<const uint8_t *>(&pre_tls_binding_),
            sizeof(pre_tls_binding_));
    const bool authenticated_context_consistent =
        authenticated_context_ready_
        ? state_ == RescueTransportState::Application &&
            active_client_id_ != 0 &&
            authenticated_context_.client_id == active_client_id_ &&
            authenticated_context_.resolved_peer_ipv4 == active_peer_ipv4_
        : !bytesNonzero(
            reinterpret_cast<const uint8_t *>(&authenticated_context_),
            sizeof(authenticated_context_));
    return authority_context_consistent &&
        authenticated_context_consistent &&
        !bytesNonzero(authentication_frame_,
                      sizeof(authentication_frame_)) &&
        !bytesNonzero(application_manifest_header_,
                      sizeof(application_manifest_header_)) &&
        application_manifest_bytes_forwarded_ == 0 &&
        !bytesNonzero(pending_bytes_, sizeof(pending_bytes_)) &&
        authentication_frame_read_ == 0 && pending_length_ == 0 &&
        pending_write_ == PendingWrite::None &&
        !completed_bytes_written_;
}
#endif

#if defined(ARDUINO_ARCH_ESP32)

ProductionRescueTransportCoordinatorPort::
ProductionRescueTransportCoordinatorPort(
    ProductionRescueOtaCoordinator &coordinator,
    const OtaV2VerificationContext &verification_context,
    RescueTransportAuthenticatedInstallContinuation &continuation
) : coordinator_(coordinator), verification_context_(verification_context),
    continuation_(continuation), manifest_authorization_{}, armed_(false) {}

ProductionRescueTransportCoordinatorPort::
~ProductionRescueTransportCoordinatorPort() {
    shutdown();
}

PlatformRescueOtaStatus
ProductionRescueTransportCoordinatorPort::arm(
    RescueOtaSessionAdmission &pre_tls_admission,
    const RescueOtaSessionBinding &binding,
    const RescueOtaRole2ServicePolicy &policy,
    const RescueOtaSessionConfig &config,
    uint64_t now_ms
) {
    if (armed_ || !continuation_.readyForAuthenticatedInstall() ||
        !policy.valid() ||
        policy.enabled_normal_services != 0 ||
        !policy.stored_sta_profile_present ||
        !policy.stored_sta_association_only ||
        !policy.rescue_tls_listener_enabled ||
        !policy.rescue_discovery_enabled) {
        return PlatformRescueOtaStatus::PolicyRejected;
    }
    const PlatformRescueOtaStatus status = coordinator_.arm(
        pre_tls_admission, binding, policy, config, now_ms);
    armed_ = status == PlatformRescueOtaStatus::Ok;
    return status;
}

RescueOtaSessionStatus
ProductionRescueTransportCoordinatorPort::openClient(
    uint64_t client_id, uint32_t peer_ipv4, uint64_t now_ms
) {
    return coordinator_.openClient(client_id, peer_ipv4, now_ms);
}

RescueOtaSessionStatus
ProductionRescueTransportCoordinatorPort::acceptTlsChannel(
    const RescueOtaTlsChannelObservation &channel,
    uint64_t now_ms,
    RescueOtaChallenge &challenge,
    RescueOtaChallengeProofContext &proof_context
) {
    return coordinator_.acceptTlsChannel(
        channel, now_ms, challenge, proof_context);
}

RescueOtaSessionStatus
ProductionRescueTransportCoordinatorPort::authenticate(
    const RescueOtaChallengeResponse &response,
    uint64_t now_ms
) {
    return coordinator_.authenticate(response, now_ms);
}

RescueOtaSessionStatus
ProductionRescueTransportCoordinatorPort::receiveBytes(
    uint64_t client_id,
    const uint8_t *bytes,
    size_t length,
    uint64_t now_ms
) {
    return coordinator_.receiveBytes(client_id, bytes, length, now_ms);
}

RescueOtaSessionStatus
ProductionRescueTransportCoordinatorPort::advance(
    uint64_t client_id,
    const RescueTransportAuthenticatedInstallContext &context,
    uint64_t now_ms
) {
    if (!armed_ || client_id == 0 || context.client_id != client_id ||
        context.resolved_peer_ipv4 == 0 ||
        !bytesNonzero(context.tls_transcript_sha256,
                      sizeof(context.tls_transcript_sha256)) ||
        !bytesNonzero(context.tls_session_nonce,
                      sizeof(context.tls_session_nonce)) ||
        !bytesNonzero(context.challenge_sha256,
                      sizeof(context.challenge_sha256))) {
        return RescueOtaSessionStatus::NotArmed;
    }
    if (coordinator_.state() ==
        RescueOtaSessionState::AwaitingManifestAuthorization) {
        if (!continuation_.readyForAuthenticatedInstall()) {
            return RescueOtaSessionStatus::AdmissionRejected;
        }
        RescueOtaSessionStatus status = coordinator_.verifyManifest(
            client_id, verification_context_, manifest_authorization_,
            now_ms);
        if (status != RescueOtaSessionStatus::Ok) {
            manifest_authorization_.invalidate();
            CryptoProvider::secureZero(
                &verification_context_, sizeof(verification_context_));
            return status;
        }
        // The continuation must issue and consume fresh OperationalInstall
        // authority inside this call, then invoke coordinator.beginInstall().
        // No pre-auth permit or raw receipt/acceptance is stored here.
        status = continuation_.beginVerifiedInstall(
            coordinator_, client_id, manifest_authorization_,
            context, now_ms);
        CryptoProvider::secureZero(
            &verification_context_, sizeof(verification_context_));
        if (status != RescueOtaSessionStatus::Ok) {
            manifest_authorization_.invalidate();
            return status;
        }
        if (coordinator_.state() != RescueOtaSessionState::Streaming) {
            continuation_.abortAndRelease();
            return RescueOtaSessionStatus::AdmissionRejected;
        }
    }
    if (coordinator_.state() ==
        RescueOtaSessionState::AwaitingTerminalEvidence) {
        return coordinator_.complete(client_id, now_ms);
    }
    return RescueOtaSessionStatus::Ok;
}

RescueOtaSessionStatus
ProductionRescueTransportCoordinatorPort::disconnect(
    uint64_t client_id,
    RescueOtaDisconnectReason reason,
    uint64_t now_ms
) {
    const RescueOtaSessionStatus status = coordinator_.disconnect(
        client_id, reason, now_ms);
    if (status != RescueOtaSessionStatus::WrongClient) {
        manifest_authorization_.invalidate();
    }
    return status;
}

RescueOtaSessionStatus
ProductionRescueTransportCoordinatorPort::tick(uint64_t now_ms) {
    const RescueOtaSessionStatus status = coordinator_.tick(now_ms);
    if (coordinator_.state() == RescueOtaSessionState::Disabled ||
        coordinator_.state() == RescueOtaSessionState::Listening ||
        coordinator_.state() == RescueOtaSessionState::Faulted ||
        coordinator_.state() == RescueOtaSessionState::Expired ||
        coordinator_.state() == RescueOtaSessionState::Completed) {
        manifest_authorization_.invalidate();
    }
    return status;
}

RescueOtaSessionStatus
ProductionRescueTransportCoordinatorPort::discoveryHint(
    RescueOtaDiscoveryHint &output
) const {
    const RescueOtaSessionStatus status = coordinator_.discoveryHint(output);
    if (status == RescueOtaSessionStatus::Ok) {
        output.protocol_version = kRescueTransportProtocolVersion;
    }
    return status;
}

RescueOtaSessionState
ProductionRescueTransportCoordinatorPort::state() const {
    return coordinator_.state();
}

bool ProductionRescueTransportCoordinatorPort::prepareRestart() {
    if (!armed_ || coordinator_.state() !=
            RescueOtaSessionState::Completed) {
        return false;
    }
    if (!continuation_.releaseCompletedInstall()) return false;
    manifest_authorization_.invalidate();
    coordinator_.shutdown();
    armed_ = false;
    CryptoProvider::secureZero(&verification_context_,
                               sizeof(verification_context_));
    return true;
}

void ProductionRescueTransportCoordinatorPort::shutdown() {
    manifest_authorization_.invalidate();
    coordinator_.shutdown();
    continuation_.abortAndRelease();
    armed_ = false;
    CryptoProvider::secureZero(&verification_context_,
                               sizeof(verification_context_));
}

namespace {

bool isWantIo(ssize_t result) {
    return result == ESP_TLS_ERR_SSL_WANT_READ ||
        result == ESP_TLS_ERR_SSL_WANT_WRITE ||
        (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
}

int rescueRandom(void *, unsigned char *output, size_t length) {
    return CryptoProvider::randomBytes(output, length) == CryptoStatus::Ok
        ? 0 : -1;
}

struct Role2RescueTransportIoWorkingSet final {
    uint8_t read_buffer[kMaximumApplicationReadBytes];

    Role2RescueTransportIoWorkingSet() : read_buffer{} {}
};

constexpr size_t kRole2RescueTransportObjectAlignment = alignof(uint64_t);
static_assert(alignof(Role2RescueTransportIoWorkingSet) <=
                  kRole2RescueTransportObjectAlignment,
              "Role-2 transport I/O working-set alignment changed");

using Role2RescueTransportIoOwner =
    Role2RescueWorkingSetOwner<Role2RescueTransportIoWorkingSet>;

void *allocateRole2RescueTransportIo(void *, size_t bytes) {
    return heap_caps_aligned_alloc(
        kRole2RescueTransportObjectAlignment, bytes,
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

void scrubRole2RescueTransportIo(
    void *, void *memory, size_t bytes
) {
    if (memory != nullptr && bytes != 0U) {
        CryptoProvider::secureZero(memory, bytes);
    }
}

void releaseRole2RescueTransportIo(void *, void *memory) {
    if (memory != nullptr) heap_caps_free(memory);
}

const Role2RescueTransportIoOwner::Operations
    kRole2RescueTransportIoOperations = {
        nullptr,
        &allocateRole2RescueTransportIo,
        &scrubRole2RescueTransportIo,
        &releaseRole2RescueTransportIo,
    };

} // namespace

struct EspRescueTransportRuntime::Impl {
    enum class ClientPhase : uint8_t {
        None = 0,
        Handshaking,
        Established,
    };

    uint8_t certificate[kPersistentTlsCertificateMaximumBytes];
    uint8_t private_key[kPersistentTlsPrivateKeyMaximumBytes];
    uint16_t certificate_length;
    uint16_t private_key_length;
    uint8_t captured_board_id[16];
    RescueTransportExporterBinding exporter_binding;
    int listener_fd;
    int client_fd;
    esp_tls_t *tls;
    uint64_t client_id;
    uint32_t peer_ipv4;
    ClientPhase client_phase;
    Role2RescueTransportIoOwner io_working_set;
    bool captured;
    bool identity_ready;
    bool mdns_running;
    bool close_notify_sent;

    explicit Impl(const PersistentProvisioning &provisioning)
        : certificate{}, private_key{}, certificate_length(0),
          private_key_length(0), captured_board_id{}, exporter_binding{},
          listener_fd(-1), client_fd(-1), tls(nullptr), client_id(0),
          peer_ipv4(0), client_phase(ClientPhase::None), io_working_set{},
          captured(false), identity_ready(false), mdns_running(false),
          close_notify_sent(false) {
        if (!provisioning.board_identity_provisioned ||
            !provisioning.tls_identity_provisioned ||
            provisioning.tls_certificate_length == 0 ||
            provisioning.tls_certificate_length > sizeof(certificate) ||
            provisioning.tls_private_key_length == 0 ||
            provisioning.tls_private_key_length > sizeof(private_key) ||
            !bytesNonzero(provisioning.board_id.bytes,
                          sizeof(provisioning.board_id.bytes))) {
            return;
        }
        // Reserve the project-owned application/TLS receive buffer in
        // INTERNAL RAM before identity capture, listener publication, or
        // authentication. poll() performs no project working-set allocation;
        // ESP-TLS still owns pre-auth session/handshake allocation after a
        // socket accept, and any such failure disconnects before a challenge,
        // authenticated ACK, journal write, or radio-mode change.
        if (!io_working_set.reserve(kRole2RescueTransportIoOperations)) {
            return;
        }
        certificate_length = provisioning.tls_certificate_length;
        private_key_length = provisioning.tls_private_key_length;
        memcpy(certificate, provisioning.tls_certificate_der,
               certificate_length);
        memcpy(private_key, provisioning.tls_private_key_der,
               private_key_length);
        memcpy(captured_board_id, provisioning.board_id.bytes,
               sizeof(captured_board_id));
        captured = true;
    }

    void closeClient() {
        if (client_fd >= 0) {
            (void)::shutdown(client_fd, SHUT_RDWR);
            (void)::close(client_fd);
            client_fd = -1;
        }
        if (tls != nullptr) {
            esp_tls_server_session_delete(tls);
            tls = nullptr;
        }
        client_id = 0;
        peer_ipv4 = 0;
        client_phase = ClientPhase::None;
        close_notify_sent = false;
    }

    void stopListener() {
        if (listener_fd >= 0) {
            (void)::close(listener_fd);
            listener_fd = -1;
        }
    }

    void stopDiscovery() {
        if (mdns_running) {
            MDNS.end();
            mdns_running = false;
        }
    }

    void clearIdentity() {
        closeClient();
        stopListener();
        stopDiscovery();
        CryptoProvider::secureZero(certificate, sizeof(certificate));
        CryptoProvider::secureZero(private_key, sizeof(private_key));
        CryptoProvider::secureZero(captured_board_id,
                                   sizeof(captured_board_id));
        CryptoProvider::secureZero(&exporter_binding,
                                   sizeof(exporter_binding));
        certificate_length = 0;
        private_key_length = 0;
        captured = false;
        identity_ready = false;
    }

    bool makeObservation(RescueOtaTlsChannelObservation &output) {
        CryptoProvider::secureZero(&output, sizeof(output));
        if (!identity_ready || tls == nullptr || client_id == 0 ||
            peer_ipv4 == 0 || client_phase != ClientPhase::Handshaking) {
            return false;
        }
        esp_tls_conn_state_t connection_state = ESP_TLS_INIT;
        if (esp_tls_get_conn_state(tls, &connection_state) != ESP_OK ||
            connection_state != ESP_TLS_DONE) {
            return false;
        }
        uint8_t transcript_context[kRescueTransportExporterContextBytes] = {};
        uint8_t session_context[kRescueTransportExporterContextBytes] = {};
        const bool contexts_ready = deriveRescueTransportExporterContexts(
            exporter_binding, client_id, peer_ipv4,
            transcript_context, session_context);
        if (!contexts_ready) return false;

        bool exported = false;
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && \
    defined(MBEDTLS_SSL_KEYING_MATERIAL_EXPORT)
        void *raw_ssl = esp_tls_get_ssl_context(tls);
        if (raw_ssl != nullptr) {
            mbedtls_ssl_context *ssl =
                static_cast<mbedtls_ssl_context *>(raw_ssl);
            const int transcript_status =
                mbedtls_ssl_export_keying_material(
                    ssl, output.tls_transcript_digest,
                    sizeof(output.tls_transcript_digest),
                    kRescueTransportTranscriptExporterLabel,
                    sizeof(kRescueTransportTranscriptExporterLabel) - 1U,
                    transcript_context, sizeof(transcript_context), 1);
            const int session_status =
                mbedtls_ssl_export_keying_material(
                    ssl, output.tls_session_nonce,
                    sizeof(output.tls_session_nonce),
                    kRescueTransportSessionExporterLabel,
                    sizeof(kRescueTransportSessionExporterLabel) - 1U,
                    session_context, sizeof(session_context), 1);
            exported = transcript_status == 0 && session_status == 0 &&
                !CryptoProvider::constantTimeEqual(
                    output.tls_transcript_digest,
                    output.tls_session_nonce,
                    sizeof(output.tls_transcript_digest));
        }
#endif
        CryptoProvider::secureZero(transcript_context,
                                   sizeof(transcript_context));
        CryptoProvider::secureZero(session_context,
                                   sizeof(session_context));
        if (!exported) {
            CryptoProvider::secureZero(&output, sizeof(output));
            return false;
        }
        output.client_id = client_id;
        output.resolved_peer_ipv4 = peer_ipv4;
        output.chain_status =
            RescueOtaTlsChainStatus::ValidatedToConfiguredProductCa;
        output.uri_san_count = 1;
        memcpy(output.tls_board_id, exporter_binding.board_id,
               sizeof(output.tls_board_id));
        memcpy(output.product_ca_spki_digest,
               exporter_binding.product_ca_spki_digest,
               sizeof(output.product_ca_spki_digest));
        memcpy(output.tls_uri_san_digest,
               exporter_binding.tls_uri_san_digest,
               sizeof(output.tls_uri_san_digest));
        return true;
    }
};

EspRescueTransportRuntime::EspRescueTransportRuntime(
    const PersistentProvisioning &provisioning
) : impl_owner_{}, impl_(nullptr) {
    static_assert(alignof(Impl) <= kRole2RescueTransportObjectAlignment,
                  "Role-2 transport owner alignment changed");
    const Role2InternalObjectOwner<Impl>::Operations operations = {
        nullptr,
        &allocateRole2RescueTransportIo,
        &scrubRole2RescueTransportIo,
        &releaseRole2RescueTransportIo,
    };
    if (impl_owner_.reserve(operations, provisioning)) {
        impl_ = impl_owner_.get();
    }
}

EspRescueTransportRuntime::~EspRescueTransportRuntime() {
    if (impl_ != nullptr) {
        impl_->clearIdentity();
        impl_ = nullptr;
    }
}

bool EspRescueTransportRuntime::resourcesReady() const {
    return impl_ != nullptr && impl_->captured &&
        impl_->io_working_set.ready() && !impl_->io_working_set.busy();
}

bool EspRescueTransportRuntime::prepareIdentity(
    const RescueOtaSessionBinding &binding
) {
    if (impl_ == nullptr || !impl_->captured || impl_->identity_ready ||
        impl_->listener_fd >= 0 || impl_->client_fd >= 0 ||
        !CryptoProvider::constantTimeEqual(
            impl_->captured_board_id, binding.board_id,
            sizeof(impl_->captured_board_id))) {
        if (impl_ != nullptr && !impl_->captured) impl_->clearIdentity();
        return false;
    }
    RescueTransportExporterBinding exporter_binding = {};
    ProductTrustAnchorView anchor = {};
    BoardTlsCertificateValidation validation = {};
    mbedtls_x509_crt certificate;
    mbedtls_pk_context private_key;
    mbedtls_x509_crt_init(&certificate);
    mbedtls_pk_init(&private_key);

    const bool narrow_ready = makeRescueTransportExporterBinding(
        binding, exporter_binding);
    const bool anchor_ready = narrow_ready &&
        loadCompiledProductTrustAnchor(anchor) ==
            ProductTrustAnchorStatus::Ok;
    const ProductTrustAnchorStatus certificate_status = anchor_ready
        ? validateBoardTlsCertificate(
              anchor, impl_->certificate, impl_->certificate_length,
              impl_->captured_board_id, false, validation)
        : ProductTrustAnchorStatus::InvalidArgument;
    const bool exact_leaf =
        certificate_status == ProductTrustAnchorStatus::LocalIdentityOnly &&
        validation.localIdentityValid() &&
        CryptoProvider::constantTimeEqual(
            validation.product_ca_spki_sha256,
            binding.product_ca_spki_digest,
            sizeof(binding.product_ca_spki_digest)) &&
        CryptoProvider::constantTimeEqual(
            validation.board_uri_san_sha256,
            binding.tls_uri_san_digest,
            sizeof(binding.tls_uri_san_digest));
    const bool certificate_parsed = exact_leaf &&
        mbedtls_x509_crt_parse_der(
            &certificate, impl_->certificate,
            impl_->certificate_length) == 0 &&
        certificate.next == nullptr &&
        certificate.raw.len == impl_->certificate_length;
    const bool key_parsed = certificate_parsed &&
        mbedtls_pk_parse_key(
            &private_key, impl_->private_key, impl_->private_key_length,
            nullptr, 0, rescueRandom, nullptr) == 0;
    const bool key_matches = key_parsed &&
        mbedtls_pk_check_pair(
            &certificate.pk, &private_key, rescueRandom, nullptr) == 0;
    if (key_matches) {
        impl_->exporter_binding = exporter_binding;
        impl_->identity_ready = true;
    }
    mbedtls_pk_free(&private_key);
    mbedtls_x509_crt_free(&certificate);
    CryptoProvider::secureZero(&validation, sizeof(validation));
    CryptoProvider::secureZero(&anchor, sizeof(anchor));
    CryptoProvider::secureZero(&exporter_binding,
                               sizeof(exporter_binding));
    if (!key_matches) impl_->clearIdentity();
    return key_matches;
}

void EspRescueTransportRuntime::clearIdentity() {
    if (impl_ != nullptr) impl_->clearIdentity();
}

bool EspRescueTransportRuntime::startListener(uint16_t port) {
    if (impl_ == nullptr || !impl_->identity_ready ||
        port != kRescueTransportPort || impl_->listener_fd >= 0) {
        return false;
    }
    const int listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener < 0) return false;
    int enabled = 1;
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR,
                     &enabled, sizeof(enabled));
    const int flags = fcntl(listener, F_GETFL, 0);
    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    if (flags < 0 ||
        fcntl(listener, F_SETFL, flags | O_NONBLOCK) < 0 ||
        bind(listener, reinterpret_cast<sockaddr *>(&address),
             sizeof(address)) != 0 ||
        listen(listener, 1) != 0) {
        (void)::close(listener);
        return false;
    }
    impl_->listener_fd = listener;
    return true;
}

bool EspRescueTransportRuntime::publishDiscovery(
    const char *service_type,
    uint16_t port,
    const RescueOtaDiscoveryHint &hint
) {
    if (impl_ == nullptr || !impl_->identity_ready ||
        impl_->listener_fd < 0 || impl_->mdns_running ||
        service_type == nullptr ||
        strcmp(service_type, kRescueOtaDiscoveryServiceType) != 0 ||
        port != kRescueTransportPort ||
        hint.protocol_version != kRescueTransportProtocolVersion ||
        hint.maintenance_intent_generation !=
            impl_->exporter_binding.maintenance_intent_generation) {
        return false;
    }
    uint8_t canonical_scope[32] = {};
    const bool scope_ready = calculateRescueDiscoveryScopeHash(
        impl_->exporter_binding.board_id,
        impl_->exporter_binding.board_epoch,
        impl_->exporter_binding.credential_epoch,
        impl_->exporter_binding.credential_generation,
        impl_->exporter_binding.maintenance_intent_generation,
        canonical_scope) &&
        CryptoProvider::constantTimeEqual(
            canonical_scope,
            impl_->exporter_binding.discovery_scope_hash,
            sizeof(canonical_scope)) &&
        CryptoProvider::constantTimeEqual(
            canonical_scope, hint.board_scope_hash,
            sizeof(canonical_scope));
    CryptoProvider::secureZero(canonical_scope, sizeof(canonical_scope));
    if (!scope_ready) return false;
    static const char digits[] = "0123456789abcdef";
    char hostname[32] = {};
    memcpy(hostname, "rangelink-rescue-", 17);
    for (size_t index = 0; index < 6; ++index) {
        hostname[17 + index * 2U] =
            digits[hint.board_scope_hash[index] >> 4U];
        hostname[18 + index * 2U] =
            digits[hint.board_scope_hash[index] & 0x0FU];
    }
    char scope[65] = {};
    for (size_t index = 0; index < sizeof(hint.board_scope_hash); ++index) {
        scope[index * 2U] = digits[hint.board_scope_hash[index] >> 4U];
        scope[index * 2U + 1U] =
            digits[hint.board_scope_hash[index] & 0x0FU];
    }
    char intent[24] = {};
    const int intent_length = snprintf(
        intent, sizeof(intent), "%llu",
        static_cast<unsigned long long>(
            hint.maintenance_intent_generation));
    char service[] = "rangelink-rescue";
    char protocol[] = "tcp";
    char scope_key[] = "scope";
    char version_key[] = "protocol";
    // The formatter always scrubs the complete buffer before writing it.
    char version[kRescueTransportProtocolVersionTxtBytes];
    char intent_key[] = "intent";
    const bool published = formatRescueTransportProtocolVersionTxt(version) &&
        intent_length > 0 &&
        static_cast<size_t>(intent_length) < sizeof(intent) &&
        MDNS.begin(hostname) &&
        MDNS.addService(service, protocol, port) &&
        MDNS.addServiceTxt(service, protocol, scope_key, scope) &&
        MDNS.addServiceTxt(service, protocol, version_key, version) &&
        MDNS.addServiceTxt(service, protocol, intent_key, intent);
    CryptoProvider::secureZero(hostname, sizeof(hostname));
    CryptoProvider::secureZero(scope, sizeof(scope));
    CryptoProvider::secureZero(intent, sizeof(intent));
    if (!published) {
        MDNS.end();
        return false;
    }
    impl_->mdns_running = true;
    return true;
}

void EspRescueTransportRuntime::stopDiscovery() {
    if (impl_ != nullptr) impl_->stopDiscovery();
}

void EspRescueTransportRuntime::stopListener() {
    if (impl_ != nullptr) impl_->stopListener();
}

void EspRescueTransportRuntime::closeClient() {
    if (impl_ != nullptr) impl_->closeClient();
}

ssize_t EspRescueTransportRuntime::writeClient(
    const uint8_t *bytes, size_t length
) {
    if (impl_ == nullptr || impl_->tls == nullptr || bytes == nullptr ||
        length == 0 || impl_->client_phase != Impl::ClientPhase::Established) {
        return -1;
    }
    const ssize_t written = esp_tls_conn_write(impl_->tls, bytes, length);
    return isWantIo(written) ? kRescueTransportWouldBlock : written;
}

ssize_t EspRescueTransportRuntime::finishClientResponse() {
    if (impl_ == nullptr || impl_->tls == nullptr ||
        impl_->client_phase != Impl::ClientPhase::Established) {
        return -1;
    }
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS)
    void *raw_ssl = esp_tls_get_ssl_context(impl_->tls);
    if (raw_ssl == nullptr) return -1;
    mbedtls_ssl_context *ssl = static_cast<mbedtls_ssl_context *>(raw_ssl);
    if (!impl_->close_notify_sent) {
        const int close_status = mbedtls_ssl_close_notify(ssl);
        if (isWantIo(close_status)) return kRescueTransportWouldBlock;
        if (close_status != 0) return -1;
        impl_->close_notify_sent = true;
    }
    uint8_t unexpected = 0;
    const int peer_status = mbedtls_ssl_read(ssl, &unexpected, 1);
    CryptoProvider::secureZero(&unexpected, sizeof(unexpected));
    if (peer_status == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return 1;
    if (isWantIo(peer_status)) return kRescueTransportWouldBlock;
    // A raw EOF is not proof of reciprocal TLS shutdown, and application data
    // after Completed is a protocol violation. Neither permits reboot.
    return peer_status == 0 ? 0 : -1;
#else
    return -1;
#endif
}

bool EspRescueTransportRuntime::restart() {
    esp_restart();
    return false;
}

RescueTransportStatus EspRescueTransportRuntime::poll(
    ProductionRescueTransport &transport, uint64_t now_ms
) {
    if (impl_ == nullptr || !impl_->identity_ready) {
        return RescueTransportStatus::TlsRejected;
    }
    if (!impl_->io_working_set.ready()) {
        return RescueTransportStatus::InvalidConfiguration;
    }
    RescueTransportStatus status = transport.tick(now_ms);
    if (status == RescueTransportStatus::Completed ||
        transport.state() == RescueTransportState::RestartPending ||
        transport.state() == RescueTransportState::Faulted ||
        transport.state() == RescueTransportState::Expired ||
        transport.state() == RescueTransportState::Disabled) {
        return status;
    }

    if (impl_->client_fd >= 0) {
        sockaddr_storage queued_address = {};
        socklen_t queued_length = sizeof(queued_address);
        const int queued = accept(
            impl_->listener_fd,
            reinterpret_cast<sockaddr *>(&queued_address),
            &queued_length);
        if (queued >= 0) {
            (void)::shutdown(queued, SHUT_RDWR);
            (void)::close(queued);
        }
    } else if (transport.state() == RescueTransportState::Listening) {
        sockaddr_storage address = {};
        socklen_t address_length = sizeof(address);
        const int accepted = accept(
            impl_->listener_fd, reinterpret_cast<sockaddr *>(&address),
            &address_length);
        if (accepted >= 0) {
            if (address.ss_family != AF_INET ||
                address_length < sizeof(sockaddr_in)) {
                (void)::close(accepted);
                return RescueTransportStatus::InvalidArgument;
            }
            const int flags = fcntl(accepted, F_GETFL, 0);
            int enabled = 1;
            if (flags < 0 ||
                fcntl(accepted, F_SETFL, flags | O_NONBLOCK) < 0 ||
                setsockopt(accepted, IPPROTO_TCP, TCP_NODELAY,
                           &enabled, sizeof(enabled)) != 0) {
                (void)::close(accepted);
                return RescueTransportStatus::IoFailure;
            }
            // randomBytes fills all bytes on success. The failure branch never
            // reads them and the buffer is scrubbed on both branches.
            uint8_t client_bytes[8];
            const bool random_ready = CryptoProvider::randomBytes(
                client_bytes, sizeof(client_bytes)) == CryptoStatus::Ok;
            const uint64_t client_id = random_ready
                ? readBe64(client_bytes) : 0;
            CryptoProvider::secureZero(client_bytes, sizeof(client_bytes));
            impl_->client_fd = accepted;
            impl_->client_id = client_id;
            // Session/exporter protocol uses a host-order scalar which is
            // serialized once with writeBe32. sin_addr.s_addr is network
            // order; retaining it would reverse bytes on little-endian ESP32.
            impl_->peer_ipv4 = ntohl(
                reinterpret_cast<const sockaddr_in *>(&address)
                    ->sin_addr.s_addr);
            if (client_id == 0 || impl_->peer_ipv4 == 0 ||
                transport.acceptClient(
                    client_id, impl_->peer_ipv4, now_ms) !=
                    RescueTransportStatus::Ok) {
                impl_->closeClient();
                return RescueTransportStatus::SessionRejected;
            }
            impl_->tls = esp_tls_init();
            if (impl_->tls == nullptr) {
                return transport.disconnect(
                    RescueOtaDisconnectReason::TlsFailure, now_ms);
            }
            esp_tls_cfg_server_t config = {};
            config.servercert_buf = impl_->certificate;
            config.servercert_bytes = impl_->certificate_length;
            config.serverkey_buf = impl_->private_key;
            config.serverkey_bytes = impl_->private_key_length;
            config.tls_handshake_timeout_ms = 10000;
            if (esp_tls_server_session_init(
                    &config, accepted, impl_->tls) != ESP_OK) {
                return transport.disconnect(
                    RescueOtaDisconnectReason::TlsFailure, now_ms);
            }
            impl_->client_phase = Impl::ClientPhase::Handshaking;
        }
    }

    if (impl_->client_phase == Impl::ClientPhase::Handshaking &&
        impl_->tls != nullptr) {
        const int handshake =
            esp_tls_server_session_continue_async(impl_->tls);
        if (handshake == 0) {
            if (esp_tls_set_conn_state(impl_->tls, ESP_TLS_DONE) != ESP_OK) {
                return transport.disconnect(
                    RescueOtaDisconnectReason::TlsFailure, now_ms);
            }
            RescueOtaTlsChannelObservation observation = {};
            if (!impl_->makeObservation(observation)) {
                CryptoProvider::secureZero(&observation,
                                           sizeof(observation));
                return transport.disconnect(
                    RescueOtaDisconnectReason::TlsFailure, now_ms);
            }
            impl_->client_phase = Impl::ClientPhase::Established;
            status = transport.tlsReady(observation, now_ms);
            CryptoProvider::secureZero(&observation, sizeof(observation));
            return status;
        }
        if (!isWantIo(handshake)) {
            return transport.disconnect(
                RescueOtaDisconnectReason::TlsFailure, now_ms);
        }
        return RescueTransportStatus::WouldBlock;
    }

    if (impl_->client_phase != Impl::ClientPhase::Established ||
        impl_->tls == nullptr) {
        return status;
    }
    if (transport.state() == RescueTransportState::FlushingChallenge ||
        transport.state() == RescueTransportState::FlushingCompleted) {
        return transport.tick(now_ms);
    }
    if (transport.state() !=
            RescueTransportState::AwaitingAuthentication &&
        transport.state() != RescueTransportState::Application) {
        return status;
    }

    Role2RescueTransportIoOwner::Lease io =
        impl_->io_working_set.tryAcquire();
    if (!io.valid()) return RescueTransportStatus::Busy;
    uint8_t *const read_buffer = io->read_buffer;
    size_t requested = transport.state() ==
            RescueTransportState::AwaitingAuthentication
        ? transport.authenticationBytesRemaining()
        : transport.maximumApplicationReadBytes();
    if (requested > sizeof(io->read_buffer)) {
        requested = sizeof(io->read_buffer);
    }
    const ssize_t received = esp_tls_conn_read(
        impl_->tls, read_buffer, requested);
    if (received > 0) {
        status = transport.state() ==
                RescueTransportState::AwaitingAuthentication
            ? transport.receiveAuthenticationBytes(
                  read_buffer, static_cast<size_t>(received), now_ms)
            : transport.receiveApplicationBytes(
                  read_buffer, static_cast<size_t>(received), now_ms);
        return status;
    }
    if (received == 0) {
        return transport.disconnect(
            RescueOtaDisconnectReason::PeerClosed, now_ms);
    }
    return isWantIo(received)
        ? RescueTransportStatus::WouldBlock
        : transport.disconnect(
              RescueOtaDisconnectReason::TransportFailure, now_ms);
}

#endif

} // namespace production
} // namespace rangelink

#endif
