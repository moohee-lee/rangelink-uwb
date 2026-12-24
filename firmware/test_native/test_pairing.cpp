#include "test_support.h"

#include <string.h>
#include <stdio.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/pairing.h"
#include "rangelink_production/controller_challenge.h"
#include "rangelink_production/role1_migration_transport_service.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

bool bytesAllZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

class PairingMemoryStore final : public StateBlobStore {
public:
    PairingMemoryStore() {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readSlot(uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override {
        length = 0;
        if (slot > 1 || lengths[slot] > capacity) return false;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeSlot(uint8_t slot, const uint8_t *input, size_t length) override {
        if (fail_writes) return false;
        if (slot > 1 || length > sizeof(images[slot])) return false;
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kPersistentImageMaximumBytes];
    size_t lengths[2];
    bool fail_writes = false;
};

void makeBoardProvisioned(PersistentState &state) {
    initializeEmptyState(state, 88);
    state.board_revision = 1;
    state.provisioning.board_identity_provisioned = true;
    state.provisioning.board_id = fixedValue<FixedBytes<16>>(3);
    memset(state.provisioning.board_identity_private_key, 0x11,
           sizeof(state.provisioning.board_identity_private_key));
    state.provisioning.board_identity_public_key[0] = 0x04;
    memset(state.provisioning.board_identity_public_key + 1, 0x22, 64);
}

template <typename Request>
bool bindMaintenanceControllerProof(
    const PersistentState &state,
    const LanEnvelope &envelope,
    Request &request,
    char exact_request[80],
    uint8_t tls_leaf_sha256[32]
) {
    static const char kTemplate[] =
        "{\"payload\":{\"controllerProof\":"
        "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}";
    static_assert(sizeof(kTemplate) <= 80U,
                  "maintenance proof test request grew");
    memcpy(exact_request, kTemplate, sizeof(kTemplate));
    char *proof_value = strstr(
        exact_request,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    if (proof_value == nullptr) return false;
    memset(tls_leaf_sha256, 0xD4, 32U);
    request.controller_proof_value = {
        reinterpret_cast<const uint8_t *>(proof_value), 43U};
    ControllerChallengeBinding challenge = {};
    memcpy(challenge.board_id, state.provisioning.board_id.bytes, 16U);
    memcpy(challenge.credential_id, state.pairing.credential_id.bytes, 16U);
    challenge.key_id = state.pairing.key_id;
    challenge.board_epoch = state.board_epoch;
    challenge.credential_generation =
        state.pairing.credential_generation;
    memcpy(challenge.session_nonce, envelope.session_nonce.bytes, 16U);
    memcpy(challenge.message_id, envelope.message_id.bytes, 16U);
    memcpy(challenge.tls_leaf_sha256, tls_leaf_sha256, 32U);
    if (hashControllerRequestTranscript(
            reinterpret_cast<const uint8_t *>(exact_request),
            sizeof(kTemplate) - 1U,
            request.controller_proof_value.data,
            request.controller_proof_value.length,
            challenge.request_transcript_sha256) !=
            ControllerChallengeStatus::Ok ||
        computeControllerChallengeProof(
            state.pairing.token_verifier, challenge,
            request.controller_proof) != ControllerChallengeStatus::Ok) {
        CryptoProvider::secureZero(&challenge, sizeof(challenge));
        return false;
    }
    char encoded[44] = {};
    size_t encoded_length = 0;
    const bool encoded_ok = encodeBase64UrlExact(
        request.controller_proof, sizeof(request.controller_proof),
        encoded, sizeof(encoded), encoded_length) == LanStatus::Ok &&
        encoded_length == 43U;
    if (encoded_ok) memcpy(proof_value, encoded, encoded_length);
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    CryptoProvider::secureZero(&challenge, sizeof(challenge));
    return encoded_ok;
}

} // namespace

bool testPhysicalPairingClaimLifecycle() {
    PairingMemoryStore blobs;
    AtomicPersistentStore atomic;
    PairingClaimController pairing;
    PersistentState state = {};
    makeBoardProvisioned(state);
    const FixedBytes<16> credential_id = fixedValue<FixedBytes<16>>(21);
    uint8_t claim_code[16] = {};
    for (size_t index = 0; index < sizeof(claim_code); ++index) {
        claim_code[index] = static_cast<uint8_t>(0x80U + index);
    }
    RL_CHECK_EQ(pairing.installClaimCode(state, atomic, blobs, credential_id, claim_code),
                LanStatus::Ok);
    RL_CHECK(state.pairing.claim_code_provisioned);
    RL_CHECK(!state.pairing.claim_consumed);
    RL_CHECK(memcmp(state.pairing.claim_code_verifier, claim_code, sizeof(claim_code)) != 0);
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 1000, 120001),
                LanStatus::InvalidField);
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 1000, 120000), LanStatus::Ok);

    PairingClaimRequest request = {};
    request.pairing_credential_id = credential_id;
    memcpy(request.claim_code, claim_code, sizeof(claim_code));
    PairingClaimResult result = {};
    request.claim_code[0] ^= 1U;
    for (uint8_t attempt = 0; attempt < 4; ++attempt) {
        RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 1001 + attempt,
                                  1700000000000ULL + attempt, result),
                    LanStatus::AuthenticationFailure);
    }
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 1005, 1700000000005ULL, result),
                LanStatus::RateLimited);
    RL_CHECK(!pairing.windowOpen(1005));

    request.claim_code[0] ^= 1U;
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 2000, 1000), LanStatus::Ok);
    const PersistentPairing before_untrusted_time = state.pairing;
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 2001, 0, result),
                LanStatus::Expired);
    RL_CHECK(memcmp(&state.pairing, &before_untrusted_time,
                    sizeof(state.pairing)) == 0);
    RL_CHECK(pairing.windowOpen(2001));
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 2001, 1700000002001ULL, result),
                LanStatus::Ok);
    RL_CHECK(state.pairing.claim_consumed);
    uint8_t zero[32] = {};
    RL_CHECK(memcmp(state.pairing.claim_code_verifier, zero, 32) == 0);
    RL_CHECK(state.pairing.pairing_provisioned);
    RL_CHECK_EQ(result.board_epoch, state.board_epoch);
    RL_CHECK_EQ(result.credential_generation, 1U);
    RL_CHECK_EQ(result.claimed_at_ms, 1700000002001ULL);
    RL_CHECK(memcmp(result.pairing_token, zero, 32) != 0);
    RL_CHECK(memcmp(result.pairing_token, state.pairing.token_verifier, 32) != 0);
    uint8_t challenge_proof_key[32] = {};
    RL_CHECK_EQ(
        deriveControllerChallengeProofKey(
            result.pairing_token,
            state.provisioning.board_id.bytes,
            state.pairing.credential_id.bytes,
            challenge_proof_key
        ),
        ControllerChallengeStatus::Ok
    );
    RL_CHECK(memcmp(
        challenge_proof_key, state.pairing.token_verifier,
        sizeof(challenge_proof_key)) == 0);
    CryptoProvider::secureZero(
        challenge_proof_key, sizeof(challenge_proof_key));
    RL_CHECK_EQ(state.pairing.next_receive_sequence, 1U);
    RL_CHECK_EQ(state.pairing.next_transmit_sequence, 1U);

    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 3000, 1000),
                LanStatus::InvalidState);
    RL_CHECK(!pairing.windowOpen(3000));
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 3001, 1700000003001ULL, result),
                LanStatus::InvalidState);
    CryptoProvider::secureZero(result.pairing_token, sizeof(result.pairing_token));
    CryptoProvider::secureZero(request.claim_code, sizeof(request.claim_code));
    CryptoProvider::secureZero(claim_code, sizeof(claim_code));
    clearPersistentState(state);
    return true;
}

bool testPhysicalPairingTimeBootstrap() {
    PairingMemoryStore blobs;
    AtomicPersistentStore atomic;
    PairingClaimController pairing;
    PersistentState state = {};
    makeBoardProvisioned(state);
    const FixedBytes<16> credential = fixedValue<FixedBytes<16>>(21);
    const FixedBytes<16> nonce = fixedValue<FixedBytes<16>>(24);
    uint8_t claim_code[16];
    memset(claim_code, 0x51, sizeof(claim_code));
    RL_CHECK_EQ(pairing.installClaimCode(state, atomic, blobs, credential, claim_code), LanStatus::Ok);
    char encoded_credential[23], encoded_nonce[23], encoded_claim[23];
    size_t length = 0;
    RL_CHECK_EQ(encodeBase64UrlExact(credential.bytes, 16, encoded_credential, 23, length), LanStatus::Ok);
    RL_CHECK_EQ(encodeBase64UrlExact(nonce.bytes, 16, encoded_nonce, 23, length), LanStatus::Ok);
    RL_CHECK_EQ(encodeBase64UrlExact(claim_code, 16, encoded_claim, 23, length), LanStatus::Ok);
    char payload[256] = {};
    const int written = snprintf(payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"claimCode\":\"%s\","
        "\"challengeNonce\":\"%s\",\"supportedProtocol\":{\"major\":2,\"minor\":0}}",
        encoded_credential, encoded_claim, encoded_nonce);
    RL_CHECK(written > 0 && static_cast<size_t>(written) < sizeof(payload));
    LanEnvelope envelope = {};
    envelope.protocol_major = 2;
    envelope.protocol_minor = 0;
    envelope.type = LanMessageType::PairingClaimRequest;
    envelope.board_id = state.provisioning.board_id;
    envelope.pairing_credential_id = credential;
    envelope.session_nonce = nonce;
    envelope.sent_at_ms = UINT64_C(1800000000000);
    envelope.expires_at_ms = envelope.sent_at_ms + 30000;
    envelope.payload = {reinterpret_cast<const uint8_t *>(payload), static_cast<size_t>(written)};
    PairingClaimResult result = {};
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 999, result),
                LanStatus::PhysicalWindowClosed);
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 1000, 100), LanStatus::Ok);
    char *claim_value = strstr(payload, encoded_claim);
    RL_CHECK(claim_value != nullptr);
    const char original = *claim_value;
    *claim_value = original == 'A' ? 'B' : 'A';
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 1001, result),
                LanStatus::AuthenticationFailure);
    *claim_value = original;
    RL_CHECK(!state.pairing.pairing_provisioned && !state.pairing.claim_consumed);
    envelope.sequence = 1;
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 1001, result),
                LanStatus::InvalidField);
    envelope.sequence = 0;
    envelope.expires_at_ms += 1;
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 1001, result),
                LanStatus::InvalidField);
    envelope.expires_at_ms -= 1;
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 1101, result),
                LanStatus::PhysicalWindowClosed);
    RL_CHECK(!state.pairing.pairing_provisioned);
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 2000, 100), LanStatus::Ok);
    blobs.fail_writes = true;
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 2001, result),
                LanStatus::PersistenceFailure);
    RL_CHECK(!state.pairing.pairing_provisioned && !state.pairing.claim_consumed);
    RL_CHECK(bytesAllZero(result.pairing_token, sizeof(result.pairing_token)));
    blobs.fail_writes = false;
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 2002, result), LanStatus::Ok);
    RL_CHECK(state.pairing.pairing_provisioned && state.pairing.claim_consumed);
    RL_CHECK_EQ(result.claimed_at_ms, envelope.sent_at_ms);
    RL_CHECK(!pairing.windowOpen(2002));
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 2003, result),
                LanStatus::InvalidField);
    return true;
}

bool testButtonPairingWithoutClaimCode() {
    PairingMemoryStore blobs;
    AtomicPersistentStore atomic;
    PairingClaimController pairing;
    PersistentState state = {};
    makeBoardProvisioned(state);
    const FixedBytes<16> factory_id = fixedValue<FixedBytes<16>>(21);
    const FixedBytes<16> controller_id = fixedValue<FixedBytes<16>>(51);
    uint8_t factory_code[16];
    memset(factory_code, 0x51, sizeof(factory_code));
    RL_CHECK_EQ(pairing.installClaimCode(state, atomic, blobs, factory_id, factory_code), LanStatus::Ok);
    char encoded[23]; size_t encoded_length = 0;
    RL_CHECK_EQ(encodeBase64UrlExact(controller_id.bytes, 16, encoded, sizeof(encoded), encoded_length), LanStatus::Ok);
    char payload[256];
    const int length = snprintf(payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0}}", encoded, encoded);
    RL_CHECK(length > 0 && static_cast<size_t>(length) < sizeof(payload));
    LanEnvelope envelope = {};
    envelope.protocol_major = 2;
    envelope.type = LanMessageType::PairingButtonRequest;
    envelope.board_id = state.provisioning.board_id;
    envelope.pairing_credential_id = controller_id;
    envelope.session_nonce = controller_id;
    envelope.sent_at_ms = UINT64_C(1800000000000);
    envelope.expires_at_ms = envelope.sent_at_ms + 30000;
    envelope.payload = {reinterpret_cast<const uint8_t *>(payload), static_cast<size_t>(length)};
    PairingClaimRequest parsed = {};
    RL_CHECK_EQ(parsePairingClaimRequest(envelope, parsed), LanStatus::Ok);
    RL_CHECK(parsed.physical_button && bytesAllZero(parsed.claim_code, sizeof(parsed.claim_code)));
    envelope.type = LanMessageType::PairingClaimRequest;
    RL_CHECK_EQ(parsePairingClaimRequest(envelope, parsed), LanStatus::MissingField);
    envelope.type = LanMessageType::PairingButtonRequest;
    PairingClaimResult result = {};
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 999, result), LanStatus::PhysicalWindowClosed);
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 1000, 100), LanStatus::Ok);
    envelope.pairing_credential_id = factory_id;
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 1001, result), LanStatus::InvalidField);
    envelope.pairing_credential_id = controller_id;
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 1101, result), LanStatus::PhysicalWindowClosed);
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 2000, 100), LanStatus::Ok);
    blobs.fail_writes = true;
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 2001, result), LanStatus::PersistenceFailure);
    RL_CHECK(!state.pairing.pairing_provisioned && !state.pairing.claim_consumed);
    RL_CHECK(bytesAllZero(result.pairing_token, sizeof(result.pairing_token)));
    blobs.fail_writes = false;
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 2002, result), LanStatus::Ok);
    RL_CHECK(fixedBytesEqual(state.pairing.credential_id, controller_id));
    RL_CHECK(state.pairing.pairing_provisioned && state.pairing.claim_consumed);
    RL_CHECK(!bytesAllZero(result.pairing_token, sizeof(result.pairing_token)));
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 3000, 100), LanStatus::InvalidState);
    RL_CHECK_EQ(pairing.claimPhysicalBootstrap(state, atomic, blobs, envelope, 3001, result), LanStatus::InvalidField);
    PairingClaimController rebooted;
    RL_CHECK_EQ(atomic.load(blobs, state), StateCodecStatus::Ok);
    RL_CHECK_EQ(rebooted.openInitialClaimWindow(state, 1, 100), LanStatus::InvalidState);
    RL_CHECK(fixedBytesEqual(state.pairing.credential_id, controller_id));
    return true;
}

bool testPersistentLanReplayLedger() {
    PairingMemoryStore blobs;
    AtomicPersistentStore atomic;
    PairingClaimController pairing;
    PersistentState state = {};
    makeBoardProvisioned(state);
    const FixedBytes<16> credential_id = fixedValue<FixedBytes<16>>(51);
    uint8_t claim_code[16] = {};
    memset(claim_code, 0x3C, sizeof(claim_code));
    RL_CHECK_EQ(pairing.installClaimCode(state, atomic, blobs, credential_id, claim_code),
                LanStatus::Ok);
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 1, 100), LanStatus::Ok);
    PairingClaimRequest claim = {};
    claim.pairing_credential_id = credential_id;
    memcpy(claim.claim_code, claim_code, 16);
    PairingClaimResult result = {};
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, claim, 2, 1700000000002ULL, result),
                LanStatus::Ok);

    LanEnvelope envelope = {};
    envelope.type = LanMessageType::HelloRequest;
    envelope.board_id = state.provisioning.board_id;
    envelope.pairing_credential_id = credential_id;
    envelope.key_id = state.pairing.key_id;
    envelope.epoch = state.pairing.epoch;
    envelope.sequence = 1;
    envelope.message_id = fixedValue<RequestId>(8);
    envelope.session_nonce = fixedValue<FixedBytes<16>>(70);
    HelloRequest hello = {};
    hello.pairing_credential_id = credential_id;
    hello.challenge_nonce = envelope.session_nonce;
    char hello_wire[80] = {};
    uint8_t hello_tls_leaf_sha256[32] = {};
    RL_CHECK(bindMaintenanceControllerProof(
        state, envelope, hello, hello_wire, hello_tls_leaf_sha256));
    uint8_t payload_hash[32] = {};
    RL_CHECK_EQ(authenticateHelloRequest(
                    state, envelope, hello,
                    reinterpret_cast<const uint8_t *>(hello_wire),
                    strlen(hello_wire), hello_tls_leaf_sha256,
                    payload_hash), LanStatus::Ok);
    hello.controller_proof[0] ^= 1U;
    RL_CHECK_EQ(authenticateHelloRequest(
                    state, envelope, hello,
                    reinterpret_cast<const uint8_t *>(hello_wire),
                    strlen(hello_wire), hello_tls_leaf_sha256,
                    payload_hash), LanStatus::AuthenticationFailure);
    hello.controller_proof[0] ^= 1U;
    CachedLanResult cached = {};
    RL_CHECK_EQ(inspectLanReplay(state, envelope, payload_hash, cached),
                LanReplayDisposition::NewRequest);
    RL_CHECK_EQ(recordLanResult(state, envelope, payload_hash, 4, 19), LanStatus::Ok);
    RL_CHECK_EQ(state.pairing.next_receive_sequence, 2U);
    RL_CHECK_EQ(inspectLanReplay(state, envelope, payload_hash, cached),
                LanReplayDisposition::CachedDuplicate);
    RL_CHECK_EQ(cached.response_kind, 4U);
    RL_CHECK_EQ(cached.result_generation, 19U);

    envelope.message_id.bytes[0] ^= 1U;
    RL_CHECK_EQ(inspectLanReplay(state, envelope, payload_hash, cached),
                LanReplayDisposition::SequenceConflict);
    envelope.message_id.bytes[0] ^= 1U;
    envelope.sequence = 3;
    RL_CHECK_EQ(inspectLanReplay(state, envelope, payload_hash, cached),
                LanReplayDisposition::OutOfOrder);
    RL_CHECK(!canRecoverAuthenticatedLanHelloGap(state, envelope));
    envelope.message_id = fixedValue<RequestId>(9);
    RL_CHECK(canRecoverAuthenticatedLanHelloGap(state, envelope));
    PersistentState recovered_gap = state;
    memset(recovered_gap.lan_results, 0,
           sizeof(recovered_gap.lan_results));
    recovered_gap.pairing.next_receive_sequence = envelope.sequence;
    RL_CHECK_EQ(recordLanResult(
                    recovered_gap, envelope, payload_hash, 4, 21),
                LanStatus::Ok);
    RL_CHECK_EQ(recovered_gap.pairing.next_receive_sequence, 4U);
    RL_CHECK_EQ(inspectLanReplay(
                    recovered_gap, envelope, payload_hash, cached),
                LanReplayDisposition::CachedDuplicate);
    envelope.sequence = UINT64_MAX;
    RL_CHECK(!canRecoverAuthenticatedLanHelloGap(state, envelope));
    envelope.sequence = 3;
    ++envelope.key_id;
    RL_CHECK(!canRecoverAuthenticatedLanHelloGap(state, envelope));
    --envelope.key_id;
    envelope.sequence = 2;
    payload_hash[0] ^= 1U;
    RL_CHECK_EQ(inspectLanReplay(state, envelope, payload_hash, cached),
                LanReplayDisposition::NewRequest);

    // Direct maintenance authentication is independent from the application
    // receive floor. Its caller must commit the exact full-frame identity in
    // the dedicated A/B admission journal before entering a downstream writer.
    LanMigrationOpenRequest maintenance = {};
    maintenance.pairing_credential_id = state.pairing.credential_id;
    maintenance.challenge_nonce = fixedValue<FixedBytes<16>>(73);
    maintenance.credential_generation =
        state.pairing.credential_generation;
    maintenance.campaign_operation_id = fixedValue<RequestId>(74);
    maintenance.attempt_operation_id = fixedValue<RequestId>(75);
    for (size_t index = 0; index < sizeof(maintenance.signed_manifest);
         ++index) {
        maintenance.signed_manifest[index] =
            static_cast<uint8_t>(index + 1U);
    }
    LanEnvelope maintenance_envelope = {};
    maintenance_envelope.protocol_major = 2;
    maintenance_envelope.protocol_minor = 0;
    maintenance_envelope.type = LanMessageType::MigrationOpen;
    maintenance_envelope.message_id =
        maintenance.attempt_operation_id;
    maintenance_envelope.board_id = state.provisioning.board_id;
    maintenance_envelope.pairing_credential_id =
        state.pairing.credential_id;
    maintenance_envelope.key_id = state.pairing.key_id;
    maintenance_envelope.epoch = state.pairing.epoch;
    maintenance_envelope.sequence =
        state.pairing.next_receive_sequence + 7U;
    maintenance_envelope.session_nonce = maintenance.challenge_nonce;
    char maintenance_wire[80] = {};
    uint8_t maintenance_tls_leaf_sha256[32] = {};
    RL_CHECK(bindMaintenanceControllerProof(
        state, maintenance_envelope, maintenance, maintenance_wire,
        maintenance_tls_leaf_sha256));
    Role1MigrationAuthenticatedSessionBinding maintenance_binding = {};
    uint8_t maintenance_hash[32] = {};
    RL_CHECK_EQ(authenticateMigrationOpenRequest(
                    state, maintenance_envelope, maintenance,
                    reinterpret_cast<const uint8_t *>(maintenance_wire),
                    strlen(maintenance_wire),
                    maintenance_tls_leaf_sha256,
                    maintenance_binding, maintenance_hash), LanStatus::Ok);
    RL_CHECK_EQ(maintenance_binding.session_serial,
                state.storage_generation + 1U);
    RL_CHECK(!bytesAllZero(maintenance_hash, sizeof(maintenance_hash)));
    ++maintenance.credential_generation;
    RL_CHECK_EQ(authenticateMigrationOpenRequest(
                    state, maintenance_envelope, maintenance,
                    reinterpret_cast<const uint8_t *>(maintenance_wire),
                    strlen(maintenance_wire),
                    maintenance_tls_leaf_sha256,
                    maintenance_binding, maintenance_hash),
                LanStatus::AuthenticationFailure);
    --maintenance.credential_generation;
    maintenance.controller_proof[0] ^= 1U;
    RL_CHECK_EQ(authenticateMigrationOpenRequest(
                    state, maintenance_envelope, maintenance,
                    reinterpret_cast<const uint8_t *>(maintenance_wire),
                    strlen(maintenance_wire),
                    maintenance_tls_leaf_sha256,
                    maintenance_binding, maintenance_hash),
                LanStatus::AuthenticationFailure);
    maintenance.controller_proof[0] ^= 1U;
    maintenance_tls_leaf_sha256[0] ^= 1U;
    RL_CHECK_EQ(authenticateMigrationOpenRequest(
                    state, maintenance_envelope, maintenance,
                    reinterpret_cast<const uint8_t *>(maintenance_wire),
                    strlen(maintenance_wire),
                    maintenance_tls_leaf_sha256,
                    maintenance_binding, maintenance_hash),
                LanStatus::AuthenticationFailure);
    maintenance_tls_leaf_sha256[0] ^= 1U;
    maintenance_wire[0] ^= 1U;
    RL_CHECK_EQ(authenticateMigrationOpenRequest(
                    state, maintenance_envelope, maintenance,
                    reinterpret_cast<const uint8_t *>(maintenance_wire),
                    strlen(maintenance_wire),
                    maintenance_tls_leaf_sha256,
                    maintenance_binding, maintenance_hash),
                LanStatus::AuthenticationFailure);
    maintenance_wire[0] ^= 1U;

    // Equality is not freshness: an all-zero challenge/session pair must not
    // authenticate either direct maintenance operation, and rejected calls
    // must not leave a usable binding or request hash behind.
    LanMigrationCutoverRequest maintenance_cutover = {};
    maintenance_cutover.pairing_credential_id =
        maintenance.pairing_credential_id;
    memcpy(maintenance_cutover.controller_proof,
           maintenance.controller_proof,
           sizeof(maintenance_cutover.controller_proof));
    maintenance_cutover.controller_proof_value =
        maintenance.controller_proof_value;
    maintenance_cutover.credential_generation =
        maintenance.credential_generation;
    maintenance_cutover.campaign_operation_id =
        maintenance.campaign_operation_id;
    maintenance_cutover.attempt_operation_id =
        maintenance.attempt_operation_id;
    memcpy(maintenance_cutover.signed_operational_manifest,
           maintenance.signed_manifest,
           sizeof(maintenance_cutover.signed_operational_manifest));
    clearFixedBytes(maintenance.challenge_nonce);
    clearFixedBytes(maintenance_envelope.session_nonce);
    memset(&maintenance_binding, 0xA5, sizeof(maintenance_binding));
    memset(maintenance_hash, 0xA5, sizeof(maintenance_hash));
    RL_CHECK_EQ(authenticateMigrationOpenRequest(
                    state, maintenance_envelope, maintenance,
                    reinterpret_cast<const uint8_t *>(maintenance_wire),
                    strlen(maintenance_wire),
                    maintenance_tls_leaf_sha256,
                    maintenance_binding, maintenance_hash),
                LanStatus::AuthenticationFailure);
    RL_CHECK(bytesAllZero(
        reinterpret_cast<const uint8_t *>(&maintenance_binding),
        sizeof(maintenance_binding)));
    RL_CHECK(bytesAllZero(maintenance_hash, sizeof(maintenance_hash)));
    maintenance_envelope.type = LanMessageType::MigrationCutover;
    memset(&maintenance_binding, 0xA5, sizeof(maintenance_binding));
    memset(maintenance_hash, 0xA5, sizeof(maintenance_hash));
    RL_CHECK_EQ(authenticateMigrationCutoverRequest(
                    state, maintenance_envelope, maintenance_cutover,
                    reinterpret_cast<const uint8_t *>(maintenance_wire),
                    strlen(maintenance_wire),
                    maintenance_tls_leaf_sha256,
                    maintenance_binding, maintenance_hash),
                LanStatus::AuthenticationFailure);
    RL_CHECK(bytesAllZero(
        reinterpret_cast<const uint8_t *>(&maintenance_binding),
        sizeof(maintenance_binding)));
    RL_CHECK(bytesAllZero(maintenance_hash, sizeof(maintenance_hash)));
    CryptoProvider::secureZero(
        &maintenance_cutover, sizeof(maintenance_cutover));
    CryptoProvider::secureZero(&maintenance, sizeof(maintenance));
    CryptoProvider::secureZero(&maintenance_binding,
                               sizeof(maintenance_binding));
    CryptoProvider::secureZero(maintenance_hash,
                               sizeof(maintenance_hash));
    CryptoProvider::secureZero(
        maintenance_wire, sizeof(maintenance_wire));
    CryptoProvider::secureZero(
        maintenance_tls_leaf_sha256,
        sizeof(maintenance_tls_leaf_sha256));

    CryptoProvider::secureZero(result.pairing_token, sizeof(result.pairing_token));
    CryptoProvider::secureZero(&hello, sizeof(hello));
    CryptoProvider::secureZero(hello_wire, sizeof(hello_wire));
    CryptoProvider::secureZero(
        hello_tls_leaf_sha256, sizeof(hello_tls_leaf_sha256));
    clearPersistentState(state);
    return true;
}

bool testActivePairingCredentialPreservedUntilStagedRotation() {
    PairingMemoryStore blobs;
    AtomicPersistentStore atomic;
    PairingClaimController pairing;
    PersistentState state = {};
    makeBoardProvisioned(state);

    const FixedBytes<16> active_credential_id = fixedValue<FixedBytes<16>>(81);
    uint8_t active_claim_code[16] = {};
    memset(active_claim_code, 0x4A, sizeof(active_claim_code));
    RL_CHECK_EQ(pairing.installClaimCode(
                    state, atomic, blobs, active_credential_id,
                    active_claim_code), LanStatus::Ok);
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 10, 1000), LanStatus::Ok);

    PairingClaimRequest active_request = {};
    active_request.pairing_credential_id = active_credential_id;
    active_request.challenge_nonce = fixedValue<FixedBytes<16>>(97);
    memcpy(active_request.claim_code, active_claim_code,
           sizeof(active_request.claim_code));
    PairingClaimResult active_result = {};
    RL_CHECK_EQ(pairing.claim(
                    state, atomic, blobs, active_request, 11,
                    UINT64_C(1700000000011), active_result), LanStatus::Ok);
    const PersistentPairing committed_active = state.pairing;

    const FixedBytes<16> candidate_credential_id = fixedValue<FixedBytes<16>>(113);
    uint8_t candidate_claim_code[16] = {};
    memset(candidate_claim_code, 0xB7, sizeof(candidate_claim_code));
    RL_CHECK_EQ(pairing.installClaimCode(
                    state, atomic, blobs, candidate_credential_id,
                    candidate_claim_code), LanStatus::InvalidState);
    RL_CHECK(memcmp(&state.pairing, &committed_active,
                    sizeof(state.pairing)) == 0);
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 20, 1000),
                LanStatus::InvalidState);
    RL_CHECK(!pairing.windowOpen(20));

    // Rejected replacement input must leave the original controller capable of
    // authenticating; this is the tactical invariant until two-phase rotation.
    LanEnvelope envelope = {};
    envelope.board_id = state.provisioning.board_id;
    envelope.pairing_credential_id = active_credential_id;
    envelope.key_id = state.pairing.key_id;
    envelope.epoch = state.pairing.epoch;
    HelloRequest hello = {};
    hello.pairing_credential_id = active_credential_id;
    hello.challenge_nonce = fixedValue<FixedBytes<16>>(129);
    envelope.message_id = fixedValue<RequestId>(131);
    envelope.session_nonce = hello.challenge_nonce;
    char hello_wire[80] = {};
    uint8_t hello_tls_leaf_sha256[32] = {};
    RL_CHECK(bindMaintenanceControllerProof(
        state, envelope, hello, hello_wire, hello_tls_leaf_sha256));
    uint8_t canonical_payload_hash[32] = {};
    RL_CHECK_EQ(authenticateHelloRequest(
                    state, envelope, hello,
                    reinterpret_cast<const uint8_t *>(hello_wire),
                    strlen(hello_wire), hello_tls_leaf_sha256,
                    canonical_payload_hash),
                LanStatus::Ok);

    CryptoProvider::secureZero(canonical_payload_hash,
                               sizeof(canonical_payload_hash));
    CryptoProvider::secureZero(&hello, sizeof(hello));
    CryptoProvider::secureZero(hello_wire, sizeof(hello_wire));
    CryptoProvider::secureZero(
        hello_tls_leaf_sha256, sizeof(hello_tls_leaf_sha256));
    CryptoProvider::secureZero(&active_result, sizeof(active_result));
    CryptoProvider::secureZero(&active_request, sizeof(active_request));
    CryptoProvider::secureZero(active_claim_code,
                               sizeof(active_claim_code));
    CryptoProvider::secureZero(candidate_claim_code,
                               sizeof(candidate_claim_code));
    clearPersistentState(state);
    return true;
}


bool testExplicitPhysicalRepairingPreservesBoardAndPhones() {
    PairingMemoryStore blobs;
    AtomicPersistentStore atomic;
    PairingClaimController pairing;
    PersistentState state = {};
    makeBoardProvisioned(state);
    auto &phone = state.registrations[0];
    phone.occupied = true;
    phone.state = PersistentRegistrationState::Approved;
    phone.device_id = fixedValue<DeviceId>(9);
    phone.active_request_id = fixedValue<RequestId>(17);
    phone.registration_id = fixedValue<FixedBytes<16>>(33);
    phone.identity_fingerprint = fixedValue<PublicKeyFingerprint>(49);
    phone.identity_public_key[0] = 4;
    memcpy(phone.alias.bytes, "Phone", 5);
    phone.alias.byte_length = phone.alias.scalar_count = 5;
    phone.alias.nfc_asserted = true;
    phone.status_generation = 2;
    phone.credential_generation = 1;
    phone.policy_revision = 1;
    phone.threshold_mm = 1800;
    memset(phone.capability_digest, 0x33, 32);
    phone.updated_at_ms = 100000;
    state.provisioning.wifi_provisioned = true;
    state.provisioning.wifi_ssid_length = 3;
    memcpy(state.provisioning.wifi_ssid, "AP1", 3);
    uint8_t code[16]; memset(code, 0x51, sizeof(code));
    const auto factory = fixedValue<FixedBytes<16>>(21);
    RL_CHECK_EQ(pairing.installClaimCode(state, atomic, blobs, factory, code), LanStatus::Ok);
    RL_CHECK_EQ(pairing.openInitialClaimWindow(state, 1000, 100), LanStatus::Ok);
    PairingClaimRequest request = {};
    request.physical_button = true;
    request.pairing_credential_id = fixedValue<FixedBytes<16>>(61);
    PairingClaimResult result = {};
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 1001, 1800000000000ULL, result), LanStatus::Ok);
    const auto old_pairing = state.pairing;
    const auto old_phone = state.registrations[0];
    const auto old_provisioning = state.provisioning;
    request.pairing_credential_id = fixedValue<FixedBytes<16>>(91);
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 1002, 1800000000000ULL, result), LanStatus::InvalidState);
    RL_CHECK_EQ(pairing.openRepairingWindow(state, 2000, 100), LanStatus::Ok);
    RL_CHECK(memcmp(&state.pairing, &old_pairing, sizeof(old_pairing)) == 0);
    request.physical_button = false;
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 2001, 1800000000000ULL, result), LanStatus::InvalidState);
    request.physical_button = true;
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 2101, 1800000000000ULL, result), LanStatus::PhysicalWindowClosed);
    RL_CHECK_EQ(pairing.openRepairingWindow(state, 3000, 100), LanStatus::Ok);
    blobs.fail_writes = true;
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 3001, 1800000000000ULL, result), LanStatus::PersistenceFailure);
    RL_CHECK(bytesAllZero(result.pairing_token, sizeof(result.pairing_token)));
    RL_CHECK(memcmp(&state.pairing, &old_pairing, sizeof(old_pairing)) == 0);
    blobs.fail_writes = false;
    RL_CHECK_EQ(pairing.claim(state, atomic, blobs, request, 3002, 1800000000000ULL, result), LanStatus::Ok);
    RL_CHECK_EQ(state.pairing.credential_generation, old_pairing.credential_generation + 1);
    RL_CHECK_EQ(state.pairing.key_id, old_pairing.key_id + 1);
    RL_CHECK(memcmp(old_pairing.token_verifier, state.pairing.token_verifier, 32) != 0);
    RL_CHECK(memcmp(&state.registrations[0], &old_phone, sizeof(old_phone)) == 0);
    RL_CHECK(memcmp(&state.provisioning, &old_provisioning, sizeof(old_provisioning)) == 0);
    RL_CHECK(!pairing.windowOpen(3003));
    const auto new_pairing = state.pairing;
    clearPersistentState(state);
    AtomicPersistentStore restarted;
    RL_CHECK_EQ(restarted.load(blobs, state), StateCodecStatus::Ok);
    RL_CHECK(memcmp(&state.pairing, &new_pairing, sizeof(new_pairing)) == 0);
    PairingClaimController rebooted;
    RL_CHECK_EQ(rebooted.claim(state, restarted, blobs, request, 1, 1800000000000ULL, result), LanStatus::InvalidState);
    clearPersistentState(state);
    return true;
}
