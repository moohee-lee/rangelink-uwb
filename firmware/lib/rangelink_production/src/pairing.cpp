#include "rangelink_production/pairing.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/controller_challenge.h"
#include "rangelink_production/role1_migration_runtime.h"
#include "rangelink_production/role1_migration_transport_journal.h"

namespace rangelink {
namespace production {
namespace {

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate == 0;
}

LanStatus makeVerifier(
    const char *domain,
    const PersistentState &state,
    const core::FixedBytes<16> &credential_id,
    const uint8_t *secret,
    size_t secret_length,
    uint8_t output[32]
) {
    if (domain == nullptr || secret == nullptr || output == nullptr ||
        !state.provisioning.board_identity_provisioned) return LanStatus::InvalidField;
    const ByteSpan parts[] = {
        {reinterpret_cast<const uint8_t *>(domain), strlen(domain)},
        {state.provisioning.board_id.bytes, sizeof(state.provisioning.board_id.bytes)},
        {credential_id.bytes, sizeof(credential_id.bytes)},
        {secret, secret_length},
    };
    return CryptoProvider::sha256(parts, sizeof(parts) / sizeof(parts[0]), output) ==
        CryptoStatus::Ok ? LanStatus::Ok : LanStatus::AuthenticationFailure;
}

LanStatus claimVerifier(
    const PersistentState &state,
    const core::FixedBytes<16> &credential_id,
    const uint8_t claim_code[16],
    uint8_t output[32]
) {
    return makeVerifier("RangeLink-v2/pairing-claim-verifier", state,
                        credential_id, claim_code, 16, output);
}

LanStatus tokenVerifier(
    const PersistentState &state,
    const core::FixedBytes<16> &credential_id,
    const uint8_t token[32],
    uint8_t output[32]
) {
    return makeVerifier("RangeLink-v2/pairing-token-verifier", state,
                        credential_id, token, 32, output);
}

bool randomNonzero(uint8_t *output, size_t length) {
    for (uint8_t attempt = 0; attempt < 4; ++attempt) {
        if (CryptoProvider::randomBytes(output, length) != CryptoStatus::Ok) return false;
        if (!bytesAreZero(output, length)) return true;
    }
    CryptoProvider::secureZero(output, length);
    return false;
}

template <typename Request>
LanStatus authenticateControllerProof(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const Request &request,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32]
) {
    if (exact_request == nullptr || exact_request_length == 0 ||
        tls_leaf_sha256 == nullptr) {
        return LanStatus::AuthenticationFailure;
    }
    ControllerChallengeBinding challenge = {};
    memcpy(challenge.board_id, state.provisioning.board_id.bytes,
           sizeof(challenge.board_id));
    memcpy(challenge.credential_id, state.pairing.credential_id.bytes,
           sizeof(challenge.credential_id));
    challenge.key_id = state.pairing.key_id;
    challenge.board_epoch = state.board_epoch;
    challenge.credential_generation =
        state.pairing.credential_generation;
    memcpy(challenge.session_nonce, envelope.session_nonce.bytes,
           sizeof(challenge.session_nonce));
    memcpy(challenge.message_id, envelope.message_id.bytes,
           sizeof(challenge.message_id));
    memcpy(challenge.tls_leaf_sha256, tls_leaf_sha256,
           sizeof(challenge.tls_leaf_sha256));
    const ControllerChallengeStatus transcript =
        hashControllerRequestTranscript(
            exact_request, exact_request_length,
            request.controller_proof_value.data,
            request.controller_proof_value.length,
            challenge.request_transcript_sha256);
    const ControllerChallengeStatus verified =
        transcript == ControllerChallengeStatus::Ok
        ? verifyControllerChallengeProof(
              state.pairing.token_verifier, challenge,
              request.controller_proof)
        : transcript;
    CryptoProvider::secureZero(&challenge, sizeof(challenge));
    return verified == ControllerChallengeStatus::Ok
        ? LanStatus::Ok : LanStatus::AuthenticationFailure;
}

void restoreCommittedStateOrClear(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store
) {
    if (atomic_store.load(blob_store, state) != StateCodecStatus::Ok) {
        // A persistence failure must never leave uncommitted authorization in
        // RAM. Clearing the state makes the caller remain fail-closed.
        clearPersistentState(state);
    }
}

} // namespace

PairingClaimController::PairingClaimController()
    : window_open_(false), window_expires_at_monotonic_ms_(0), failed_attempts_(0),
      replacement_window_(false), replacement_generation_(0) {}

LanStatus PairingClaimController::installClaimCode(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    const core::FixedBytes<16> &public_credential_id,
    const uint8_t claim_code[16]
) {
    if (claim_code == nullptr || core::fixedBytesAreZero(public_credential_id) ||
        bytesAreZero(claim_code, 16) || state.pairing.claim_generation == UINT64_MAX) {
        return LanStatus::InvalidField;
    }
    // Factory label installation never replaces an active controller; physical
    // re-pairing has its own bounded window and authority journal path.
    if (state.pairing.pairing_provisioned) return LanStatus::InvalidState;
    uint8_t verifier[32] = {};
    LanStatus status = claimVerifier(state, public_credential_id, claim_code, verifier);
    if (status != LanStatus::Ok) {
        return status;
    }
    state.pairing.claim_code_provisioned = true;
    state.pairing.claim_consumed = false;
    memcpy(state.pairing.claim_code_verifier, verifier, sizeof(verifier));
    state.pairing.claim_generation += 1U;
    state.pairing.claim_credential_id = public_credential_id;
    CryptoProvider::secureZero(verifier, sizeof(verifier));
    const StateCodecStatus committed = atomic_store.commit(blob_store, state);
    if (committed != StateCodecStatus::Ok) {
        restoreCommittedStateOrClear(state, atomic_store, blob_store);
        return LanStatus::PersistenceFailure;
    }
    closePhysicalWindow();
    return LanStatus::Ok;
}

LanStatus PairingClaimController::openInitialClaimWindow(
    const PersistentState &state,
    uint64_t now_monotonic_ms,
    uint64_t duration_ms
) {
    if (duration_ms == 0 || duration_ms > kPairingClaimMaximumWindowMs) {
        return LanStatus::InvalidField;
    }
    if (!state.pairing.claim_code_provisioned ||
        state.pairing.claim_consumed ||
        state.pairing.pairing_provisioned) {
        closePhysicalWindow();
        return LanStatus::InvalidState;
    }
    replacement_window_ = false;
    replacement_generation_ = 0;
    window_open_ = true;
    window_expires_at_monotonic_ms_ =
        core::saturatingAddMilliseconds(now_monotonic_ms, duration_ms);
    failed_attempts_ = 0;
    return LanStatus::Ok;
}

LanStatus PairingClaimController::openRepairingWindow(
    const PersistentState &state, uint64_t now_ms, uint64_t duration_ms
) {
    closePhysicalWindow();
    if (!state.pairing.pairing_provisioned) {
        return openInitialClaimWindow(state, now_ms, duration_ms);
    }
    if (duration_ms == 0 || duration_ms > kPairingClaimMaximumWindowMs ||
        !state.pairing.claim_code_provisioned ||
        state.pairing.credential_generation == 0) return LanStatus::InvalidField;
    window_open_ = true;
    window_expires_at_monotonic_ms_ = core::saturatingAddMilliseconds(now_ms, duration_ms);
    replacement_window_ = true;
    replacement_generation_ = state.pairing.credential_generation;
    return LanStatus::Ok;
}

void PairingClaimController::closePhysicalWindow() {
    window_open_ = false;
    window_expires_at_monotonic_ms_ = 0;
    replacement_window_ = false;
    replacement_generation_ = 0;
    failed_attempts_ = 0;
}

bool PairingClaimController::windowOpen(uint64_t now_monotonic_ms) const {
    return window_open_ && now_monotonic_ms <= window_expires_at_monotonic_ms_ &&
        failed_attempts_ < kPairingClaimMaximumFailures;
}

uint8_t PairingClaimController::failedAttempts() const { return failed_attempts_; }

LanStatus PairingClaimController::failedAuthentication() {
    if (failed_attempts_ < UINT8_MAX) ++failed_attempts_;
    if (failed_attempts_ >= kPairingClaimMaximumFailures) {
        window_open_ = false;
        return LanStatus::RateLimited;
    }
    return LanStatus::AuthenticationFailure;
}

LanStatus PairingClaimController::claim(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    const PairingClaimRequest &request,
    uint64_t now_monotonic_ms,
    uint64_t now_epoch_ms,
    PairingClaimResult &output,
    PairingReplacementCommitter *replacement_committer
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (now_epoch_ms == 0) return LanStatus::Expired;
    const bool replacing = state.pairing.pairing_provisioned;
    if (replacing && (!request.physical_button || !replacement_window_ ||
        replacement_generation_ != state.pairing.credential_generation)) {
        return LanStatus::InvalidState;
    }
    if (!windowOpen(now_monotonic_ms)) {
        if (window_open_ && now_monotonic_ms > window_expires_at_monotonic_ms_) {
            closePhysicalWindow();
        }
        return failed_attempts_ >= kPairingClaimMaximumFailures
            ? LanStatus::RateLimited : LanStatus::PhysicalWindowClosed;
    }
    if (!state.pairing.claim_code_provisioned) return LanStatus::InvalidField;
    if (state.pairing.claim_consumed && !replacing) return LanStatus::AlreadyConsumed;

    if (core::fixedBytesAreZero(request.pairing_credential_id)) return failedAuthentication();
    uint8_t verifier[32] = {};
    const LanStatus verifier_status = claimVerifier(
        state, request.pairing_credential_id, request.claim_code, verifier
    );
    const bool identity_matches = core::fixedBytesEqual(
        state.pairing.claim_credential_id, request.pairing_credential_id
    );
    const bool code_matches = verifier_status == LanStatus::Ok &&
        CryptoProvider::constantTimeEqual(verifier,
                                          state.pairing.claim_code_verifier,
                                          sizeof(verifier));
    CryptoProvider::secureZero(verifier, sizeof(verifier));
    // Only explicit physical re-pairing can replace an existing controller.
    // Legacy label requests never authorize replacement.
    if (!request.physical_button && (!identity_matches || !code_matches)) {
        return failedAuthentication();
    }
    if (state.pairing.credential_generation == UINT64_MAX ||
        state.board_revision == UINT64_MAX ||
        (replacing && (state.pairing.key_id == UINT32_MAX ||
         core::fixedBytesEqual(state.pairing.credential_id,
                               request.pairing_credential_id)))) return LanStatus::InvalidField;

    uint8_t token[32] = {};
    uint8_t key_id_bytes[4] = {};
    if (!randomNonzero(token, sizeof(token)) ||
        !randomNonzero(key_id_bytes, sizeof(key_id_bytes))) {
        CryptoProvider::secureZero(token, sizeof(token));
        CryptoProvider::secureZero(key_id_bytes, sizeof(key_id_bytes));
        return LanStatus::RandomFailure;
    }
    const uint32_t key_id = replacing ? state.pairing.key_id + 1U :
        (static_cast<uint32_t>(key_id_bytes[0]) << 24U) |
        (static_cast<uint32_t>(key_id_bytes[1]) << 16U) |
        (static_cast<uint32_t>(key_id_bytes[2]) << 8U) |
        static_cast<uint32_t>(key_id_bytes[3]);
    CryptoProvider::secureZero(key_id_bytes, sizeof(key_id_bytes));

    uint8_t token_verifier[32] = {};
    LanStatus status = tokenVerifier(state, request.pairing_credential_id,
                                     token, token_verifier);
    if (status != LanStatus::Ok) {
        CryptoProvider::secureZero(token, sizeof(token));
        return status;
    }
    PersistentPairing candidate = state.pairing;
    candidate.claim_consumed = true;
    CryptoProvider::secureZero(candidate.claim_code_verifier, sizeof(candidate.claim_code_verifier));
    candidate.pairing_provisioned = true;
    candidate.credential_id = request.pairing_credential_id;
    memcpy(candidate.token_verifier, token_verifier, sizeof(token_verifier));
    candidate.key_id = key_id;
    candidate.epoch = replacing ? state.pairing.epoch : state.board_epoch;
    candidate.credential_generation += 1U;
    candidate.next_receive_sequence = 1;
    candidate.next_transmit_sequence = 1;
    CryptoProvider::secureZero(token_verifier, sizeof(token_verifier));
    bool committed = false;
    if (replacing && replacement_committer != nullptr) {
        committed = replacement_committer->commitPairingReplacement(candidate);
    } else {
        state.pairing = candidate;
        memset(state.lan_results, 0, sizeof(state.lan_results));
        state.board_revision += 1U;
        committed = atomic_store.commit(blob_store, state) == StateCodecStatus::Ok;
    }
    const bool exact = committed && memcmp(&state.pairing, &candidate, sizeof(candidate)) == 0;
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    if (!exact) {
        CryptoProvider::secureZero(token, sizeof(token));
        restoreCommittedStateOrClear(state, atomic_store, blob_store);
        return LanStatus::PersistenceFailure;
    }
    output.pairing_credential_id = state.pairing.credential_id;
    memcpy(output.pairing_token, token, sizeof(output.pairing_token));
    output.key_id = state.pairing.key_id;
    output.board_epoch = state.board_epoch;
    output.credential_generation = state.pairing.credential_generation;
    output.claimed_at_ms = now_epoch_ms;
    CryptoProvider::secureZero(token, sizeof(token));
    closePhysicalWindow();
    return LanStatus::Ok;
}

LanStatus PairingClaimController::claimPhysicalBootstrap(
    PersistentState &state, AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store, const LanEnvelope &envelope,
    uint64_t now_monotonic_ms,
    PairingClaimResult &output,
    PairingReplacementCommitter *replacement_committer
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if ((state.pairing.pairing_provisioned && !replacement_window_) ||
        (envelope.type != LanMessageType::PairingClaimRequest &&
         envelope.type != LanMessageType::PairingButtonRequest) ||
        envelope.key_id != 0 || envelope.epoch != 0 || envelope.sequence != 0 ||
        envelope.has_correlation_id ||
        envelope.sent_at_ms < UINT64_C(1704067200000) ||
        envelope.expires_at_ms <= envelope.sent_at_ms ||
        envelope.expires_at_ms - envelope.sent_at_ms >
            rangelink::protocol::kLanDefaultExpiryMs ||
        !core::fixedBytesEqual(envelope.board_id, state.provisioning.board_id) ||
        validateLanSecretFieldPlacement(envelope) != LanStatus::Ok ||
        validateLanFreshness(envelope, envelope.sent_at_ms) != LanStatus::Ok) {
        return LanStatus::InvalidField;
    }
    PairingClaimRequest request = {};
    const LanStatus parsed = parsePairingClaimRequest(envelope, request);
    if (parsed != LanStatus::Ok) {
        CryptoProvider::secureZero(&request, sizeof(request));
        return parsed;
    }
    // This checks envelope shape/lifetime only. Freshness authority is the
    // locally opened, bounded monotonic window plus the still-unused claim.
    // claim() verifies both and durably consumes the secret before returning.
    const LanStatus claimed = claim(
        state, atomic_store, blob_store, request, now_monotonic_ms,
        envelope.sent_at_ms, output, replacement_committer);
    CryptoProvider::secureZero(&request, sizeof(request));
    return claimed;
}

LanStatus authenticateHelloRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const HelloRequest &request,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    uint8_t canonical_payload_hash[32]
) {
    if (canonical_payload_hash == nullptr || !state.pairing.pairing_provisioned ||
        !state.provisioning.board_identity_provisioned ||
        !core::fixedBytesEqual(envelope.board_id, state.provisioning.board_id) ||
        !core::fixedBytesEqual(envelope.pairing_credential_id,
                               state.pairing.credential_id) ||
        !core::fixedBytesEqual(request.pairing_credential_id,
                               state.pairing.credential_id) ||
        envelope.key_id != state.pairing.key_id || envelope.epoch != state.pairing.epoch) {
        return LanStatus::AuthenticationFailure;
    }
    if (authenticateControllerProof(
            state, envelope, request, exact_request,
            exact_request_length, tls_leaf_sha256) != LanStatus::Ok) {
        return LanStatus::AuthenticationFailure;
    }
    return hashHelloPayloadCanonical(request, canonical_payload_hash);
}

LanStatus authenticateControllerRotationRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const LanControllerRotationRequest &request,
    const ControllerCredentialAuthority &authority,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    ControllerChallengeBinding &binding
) {
    CryptoProvider::secureZero(&binding, sizeof(binding));
    if (exact_request == nullptr || exact_request_length == 0 ||
        tls_leaf_sha256 == nullptr || !state.pairing.pairing_provisioned ||
        !state.provisioning.board_identity_provisioned ||
        !core::fixedBytesEqual(envelope.board_id,
                               state.provisioning.board_id) ||
        !core::fixedBytesEqual(envelope.pairing_credential_id,
                               state.pairing.credential_id) ||
        envelope.key_id != state.pairing.key_id ||
        envelope.epoch != state.pairing.epoch ||
        !core::fixedBytesEqual(request.challenge_nonce,
                               envelope.session_nonce) ||
        memcmp(request.proof_credential_id.bytes,
               authority.credential_id,
               sizeof(authority.credential_id)) != 0 ||
        authority.key_id == 0 || authority.generation == 0 ||
        bytesAreZero(authority.proof_key, sizeof(authority.proof_key))) {
        return LanStatus::AuthenticationFailure;
    }
    memcpy(binding.board_id, state.provisioning.board_id.bytes,
           sizeof(binding.board_id));
    memcpy(binding.credential_id, authority.credential_id,
           sizeof(binding.credential_id));
    binding.key_id = authority.key_id;
    binding.board_epoch = state.board_epoch;
    binding.credential_generation = authority.generation;
    memcpy(binding.session_nonce, envelope.session_nonce.bytes,
           sizeof(binding.session_nonce));
    memcpy(binding.message_id, envelope.message_id.bytes,
           sizeof(binding.message_id));
    memcpy(binding.tls_leaf_sha256, tls_leaf_sha256,
           sizeof(binding.tls_leaf_sha256));
    const ControllerChallengeStatus transcript =
        hashControllerRequestTranscript(
            exact_request, exact_request_length,
            request.controller_proof_value.data,
            request.controller_proof_value.length,
            binding.request_transcript_sha256);
    const ControllerChallengeStatus verified =
        transcript == ControllerChallengeStatus::Ok
        ? verifyControllerChallengeProof(
              authority.proof_key, binding, request.controller_proof)
        : transcript;
    if (verified != ControllerChallengeStatus::Ok) {
        CryptoProvider::secureZero(&binding, sizeof(binding));
        return LanStatus::AuthenticationFailure;
    }
    return LanStatus::Ok;
}

LanStatus authenticateTlsIdentityRotationRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const LanTlsIdentityRotationRequest &request,
    const ControllerCredentialAuthority &authority,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    ControllerChallengeBinding &binding
) {
    CryptoProvider::secureZero(&binding, sizeof(binding));
    if (exact_request == nullptr || exact_request_length == 0 ||
        tls_leaf_sha256 == nullptr || !state.pairing.pairing_provisioned ||
        !state.provisioning.board_identity_provisioned ||
        !core::fixedBytesEqual(
            envelope.board_id, state.provisioning.board_id) ||
        !core::fixedBytesEqual(
            envelope.pairing_credential_id, state.pairing.credential_id) ||
        envelope.key_id != state.pairing.key_id ||
        envelope.epoch != state.pairing.epoch ||
        !core::fixedBytesEqual(
            request.challenge_nonce, envelope.session_nonce) ||
        memcmp(request.proof_credential_id.bytes, authority.credential_id,
               sizeof(authority.credential_id)) != 0 ||
        authority.key_id == 0 || authority.generation == 0 ||
        bytesAreZero(authority.proof_key, sizeof(authority.proof_key))) {
        return LanStatus::AuthenticationFailure;
    }
    memcpy(binding.board_id, state.provisioning.board_id.bytes,
           sizeof(binding.board_id));
    memcpy(binding.credential_id, authority.credential_id,
           sizeof(binding.credential_id));
    binding.key_id = authority.key_id;
    binding.board_epoch = state.board_epoch;
    binding.credential_generation = authority.generation;
    memcpy(binding.session_nonce, envelope.session_nonce.bytes,
           sizeof(binding.session_nonce));
    memcpy(binding.message_id, envelope.message_id.bytes,
           sizeof(binding.message_id));
    memcpy(binding.tls_leaf_sha256, tls_leaf_sha256,
           sizeof(binding.tls_leaf_sha256));
    const ControllerChallengeStatus transcript =
        hashControllerRequestTranscript(
            exact_request, exact_request_length,
            request.controller_proof_value.data,
            request.controller_proof_value.length,
            binding.request_transcript_sha256);
    const ControllerChallengeStatus verified =
        transcript == ControllerChallengeStatus::Ok
        ? verifyControllerChallengeProof(
              authority.proof_key, binding, request.controller_proof)
        : transcript;
    if (verified != ControllerChallengeStatus::Ok) {
        CryptoProvider::secureZero(&binding, sizeof(binding));
        return LanStatus::AuthenticationFailure;
    }
    return LanStatus::Ok;
}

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
) {
    CryptoProvider::secureZero(&binding, sizeof(binding));
    if (canonical_payload_hash == nullptr) return LanStatus::InvalidArgument;
    CryptoProvider::secureZero(canonical_payload_hash, 32);
    const bool known_ingress_plane = ingress_plane ==
            Role1MaintenanceIngressPlane::LegacyApplicationSession ||
        ingress_plane ==
            Role1MaintenanceIngressPlane::DirectMaintenanceSession;
    const bool sequence_allowed = known_ingress_plane &&
        envelope.sequence >= expected_receive_sequence &&
        (ingress_plane ==
             Role1MaintenanceIngressPlane::DirectMaintenanceSession
            ? envelope.sequence - expected_receive_sequence <=
                  rangelink::protocol::
                      kLanMaintenanceMaximumAuthenticatedForwardGap
            : envelope.sequence == expected_receive_sequence);
    if (!state.pairing.pairing_provisioned ||
        !state.provisioning.board_identity_provisioned ||
        expected_receive_sequence == 0 ||
        expected_receive_sequence == UINT64_MAX ||
        previous_session_serial == 0 ||
        previous_session_serial >= UINT64_MAX - 1U ||
        envelope.sequence >= UINT64_MAX - 2U ||
        !sequence_allowed ||
        core::fixedBytesAreZero(envelope.session_nonce) ||
        core::fixedBytesAreZero(request.challenge_nonce) ||
        core::fixedBytesAreZero(request.attempt_operation_id) ||
        !core::fixedBytesEqual(envelope.board_id,
                               state.provisioning.board_id) ||
        !core::fixedBytesEqual(envelope.board_id,
                               campaign.board_id) ||
        !core::fixedBytesEqual(envelope.pairing_credential_id,
                               state.pairing.credential_id) ||
        !core::fixedBytesEqual(request.pairing_credential_id,
                               state.pairing.credential_id) ||
        !core::fixedBytesEqual(state.pairing.credential_id,
                               campaign.pairing_credential_id) ||
        envelope.key_id != state.pairing.key_id ||
        envelope.key_id != campaign.credential_key_id ||
        envelope.epoch != state.pairing.epoch ||
        envelope.epoch != campaign.credential_epoch ||
        state.pairing.credential_generation !=
            campaign.credential_generation ||
        request.credential_generation !=
            state.pairing.credential_generation ||
        !core::fixedBytesEqual(request.campaign_operation_id,
                               campaign.root_campaign_operation_id)) {
        return LanStatus::AuthenticationFailure;
    }

    const ByteSpan manifest_span = {
        request.signed_manifest, sizeof(request.signed_manifest)};
    uint8_t manifest_digest[32] = {};
    const bool manifest_matches =
        CryptoProvider::sha256(&manifest_span, 1, manifest_digest) ==
            CryptoStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            manifest_digest, campaign.signed_manifest_digest,
            sizeof(manifest_digest));
    CryptoProvider::secureZero(manifest_digest,
                               sizeof(manifest_digest));
    if (!manifest_matches) return LanStatus::AuthenticationFailure;

    if (authenticateControllerProof(
            state, envelope, request, exact_request,
            exact_request_length, tls_leaf_sha256) != LanStatus::Ok) {
        return LanStatus::AuthenticationFailure;
    }

    const LanStatus hashed = hashMigrationResumePayloadCanonical(
        envelope, request, canonical_payload_hash);
    if (hashed != LanStatus::Ok) {
        CryptoProvider::secureZero(canonical_payload_hash, 32);
        return hashed;
    }
    binding.board_id = state.provisioning.board_id;
    binding.pairing_credential_id = state.pairing.credential_id;
    binding.credential_key_id = state.pairing.key_id;
    binding.credential_epoch = state.pairing.epoch;
    binding.session_serial = previous_session_serial + 1U;
    binding.session_nonce = envelope.session_nonce;
    return LanStatus::Ok;
}

namespace {

template <typename Request>
LanStatus authenticateDirectMaintenanceIdentity(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const Request &request
) {
    if (!state.pairing.pairing_provisioned ||
        !state.provisioning.board_identity_provisioned ||
        state.storage_generation == 0 ||
        envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor !=
            rangelink::protocol::kLanBaselineMinor ||
        envelope.sequence == 0 || envelope.sequence == UINT64_MAX ||
        envelope.has_correlation_id ||
        !core::fixedBytesEqual(
            envelope.board_id, state.provisioning.board_id) ||
        !core::fixedBytesEqual(
            envelope.pairing_credential_id,
            state.pairing.credential_id) ||
        !core::fixedBytesEqual(
            request.pairing_credential_id,
            state.pairing.credential_id) ||
        core::fixedBytesAreZero(envelope.session_nonce) ||
        !core::fixedBytesEqual(
            request.challenge_nonce, envelope.session_nonce) ||
        !core::fixedBytesEqual(
            request.attempt_operation_id, envelope.message_id) ||
        request.credential_generation !=
            state.pairing.credential_generation ||
        core::fixedBytesAreZero(request.campaign_operation_id) ||
        core::fixedBytesAreZero(request.attempt_operation_id) ||
        core::fixedBytesEqual(
            request.campaign_operation_id,
            request.attempt_operation_id) ||
        envelope.key_id != state.pairing.key_id ||
        envelope.epoch != state.pairing.epoch) {
        return LanStatus::AuthenticationFailure;
    }
    return LanStatus::Ok;
}

void fillMaintenanceBinding(
    const PersistentState &state,
    const LanEnvelope &envelope,
    uint64_t session_serial,
    Role1MigrationAuthenticatedSessionBinding &binding
) {
    binding.board_id = state.provisioning.board_id;
    binding.pairing_credential_id = state.pairing.credential_id;
    binding.credential_key_id = state.pairing.key_id;
    binding.credential_epoch = state.pairing.epoch;
    binding.session_serial = session_serial;
    binding.session_nonce = envelope.session_nonce;
}

} // namespace

LanStatus authenticateMigrationOpenRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const LanMigrationOpenRequest &request,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    Role1MigrationAuthenticatedSessionBinding &binding,
    uint8_t canonical_request_hash[32]
) {
    CryptoProvider::secureZero(&binding, sizeof(binding));
    if (canonical_request_hash == nullptr ||
        state.storage_generation >= UINT64_MAX - 1U) {
        return LanStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(canonical_request_hash, 32);
    LanStatus status = authenticateDirectMaintenanceIdentity(
        state, envelope, request);
    if (status == LanStatus::Ok) {
        status = authenticateControllerProof(
            state, envelope, request, exact_request,
            exact_request_length, tls_leaf_sha256);
    }
    if (status == LanStatus::Ok) {
        status = hashMigrationOpenPayloadCanonical(
            envelope, request, canonical_request_hash);
    }
    if (status != LanStatus::Ok) {
        CryptoProvider::secureZero(canonical_request_hash, 32);
        return status;
    }
    fillMaintenanceBinding(
        state, envelope, state.storage_generation + 1U, binding);
    return LanStatus::Ok;
}

LanStatus authenticateMigrationCutoverRequest(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const LanMigrationCutoverRequest &request,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    Role1MigrationAuthenticatedSessionBinding &binding,
    uint8_t canonical_request_hash[32]
) {
    CryptoProvider::secureZero(&binding, sizeof(binding));
    if (canonical_request_hash == nullptr) {
        return LanStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(canonical_request_hash, 32);
    LanStatus status = authenticateDirectMaintenanceIdentity(
        state, envelope, request);
    if (status == LanStatus::Ok) {
        status = authenticateControllerProof(
            state, envelope, request, exact_request,
            exact_request_length, tls_leaf_sha256);
    }
    if (status == LanStatus::Ok) {
        status = hashMigrationCutoverPayloadCanonical(
            envelope, request, canonical_request_hash);
    }
    if (status != LanStatus::Ok) {
        CryptoProvider::secureZero(canonical_request_hash, 32);
        return status;
    }
    fillMaintenanceBinding(
        state, envelope, state.storage_generation, binding);
    return LanStatus::Ok;
}

LanReplayDisposition inspectLanReplay(
    const PersistentState &state,
    const LanEnvelope &envelope,
    const uint8_t canonical_payload_hash[32],
    CachedLanResult &cached
) {
    memset(&cached, 0, sizeof(cached));
    if (canonical_payload_hash == nullptr || envelope.sequence == 0 ||
        bytesAreZero(canonical_payload_hash, 32)) return LanReplayDisposition::Invalid;
    if (!state.pairing.pairing_provisioned || envelope.epoch != state.pairing.epoch) {
        return LanReplayDisposition::WrongEpoch;
    }
    const uint64_t expected = state.pairing.next_receive_sequence;
    if (envelope.sequence == expected) return LanReplayDisposition::NewRequest;
    if (envelope.sequence > expected) return LanReplayDisposition::OutOfOrder;
    for (size_t index = 0; index < kPersistentLanReplayCacheCapacity; ++index) {
        const PersistentLanResult &entry = state.lan_results[index];
        if (!entry.occupied || entry.epoch != envelope.epoch ||
            entry.sequence != envelope.sequence) continue;
        if (!core::fixedBytesEqual(entry.message_id, envelope.message_id) ||
            !CryptoProvider::constantTimeEqual(entry.canonical_payload_hash,
                                               canonical_payload_hash, 32)) {
            return LanReplayDisposition::SequenceConflict;
        }
        cached.response_kind = entry.response_kind;
        cached.result_generation = entry.result_generation;
        return LanReplayDisposition::CachedDuplicate;
    }
    return LanReplayDisposition::Replay;
}

bool canRecoverAuthenticatedLanHelloGap(
    const PersistentState &state,
    const LanEnvelope &envelope
) {
    if (!state.pairing.pairing_provisioned ||
        envelope.type != LanMessageType::HelloRequest ||
        envelope.sequence == rangelink::protocol::kLanControlSequence ||
        envelope.sequence == UINT64_MAX ||
        envelope.sequence <= state.pairing.next_receive_sequence ||
        envelope.epoch != state.pairing.epoch ||
        envelope.key_id != state.pairing.key_id ||
        !core::fixedBytesEqual(envelope.board_id,
                               state.provisioning.board_id) ||
        !core::fixedBytesEqual(envelope.pairing_credential_id,
                               state.pairing.credential_id) ||
        core::fixedBytesAreZero(envelope.message_id) ||
        core::fixedBytesAreZero(envelope.session_nonce)) {
        return false;
    }
    for (size_t index = 0;
         index < kPersistentLanReplayCacheCapacity; ++index) {
        const PersistentLanResult &entry = state.lan_results[index];
        if (entry.occupied && entry.epoch == envelope.epoch &&
            core::fixedBytesEqual(entry.message_id,
                                  envelope.message_id)) {
            return false;
        }
    }
    return true;
}

LanStatus recordLanResult(
    PersistentState &state,
    const LanEnvelope &envelope,
    const uint8_t canonical_payload_hash[32],
    uint16_t response_kind,
    uint64_t result_generation
) {
    if (canonical_payload_hash == nullptr || bytesAreZero(canonical_payload_hash, 32) ||
        response_kind == 0 || result_generation == 0 || envelope.sequence == 0 ||
        envelope.epoch != state.pairing.epoch ||
        envelope.sequence != state.pairing.next_receive_sequence ||
        state.pairing.next_receive_sequence == UINT64_MAX) {
        return LanStatus::InvalidField;
    }
    const size_t index = static_cast<size_t>(
        (envelope.sequence - 1U) % kPersistentLanReplayCacheCapacity
    );
    PersistentLanResult &entry = state.lan_results[index];
    memset(&entry, 0, sizeof(entry));
    entry.occupied = true;
    entry.epoch = envelope.epoch;
    entry.sequence = envelope.sequence;
    entry.message_id = envelope.message_id;
    memcpy(entry.canonical_payload_hash, canonical_payload_hash, 32);
    entry.response_kind = response_kind;
    entry.result_generation = result_generation;
    state.pairing.next_receive_sequence += 1U;
    return LanStatus::Ok;
}

} // namespace production
} // namespace rangelink
