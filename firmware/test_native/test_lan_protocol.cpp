#include "test_support.h"

#include <stdio.h>
#include <string.h>
#include <new>
#include <utility>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/lan_protocol.h"
#include "rangelink_production/ota_transaction_contract.h"
#include "rangelink_production/private_sensitive_stack_bytes.h"

using namespace rangelink::core;
using namespace rangelink::production;

namespace {

size_t base64Url(const uint8_t *input, size_t length, char *output, size_t capacity) {
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const size_t required = (length * 8U + 5U) / 6U;
    if (required + 1U > capacity) return 0;
    uint32_t accumulator = 0;
    uint8_t bits = 0;
    size_t written = 0;
    for (size_t index = 0; index < length; ++index) {
        accumulator = (accumulator << 8U) | input[index];
        bits = static_cast<uint8_t>(bits + 8U);
        while (bits >= 6U) {
            bits = static_cast<uint8_t>(bits - 6U);
            output[written++] = alphabet[(accumulator >> bits) & 0x3FU];
            accumulator &= bits == 0 ? 0U : ((UINT32_C(1) << bits) - 1U);
        }
    }
    if (bits != 0) output[written++] = alphabet[(accumulator << (6U - bits)) & 0x3FU];
    output[written] = '\0';
    return written;
}

size_t buildEnvelope(
    char *output,
    size_t capacity,
    const char *type,
    const char *credential,
    const char *session_nonce,
    const char *key_id,
    const char *epoch,
    const char *sequence,
    const char *payload,
    const char *message_id = "00112233-4455-6677-8899-aabbccddeeff"
) {
    const int count = snprintf(
        output,
        capacity,
        "{\"protocol\":{\"major\":2,\"minor\":0},"
        "\"type\":\"%s\",\"messageId\":\"%s\",\"correlationId\":null,"
        "\"boardId\":\"AAAAAAAAAAAAAAAAAAAAAA\","
        "\"pairingCredentialId\":\"%s\",\"keyId\":\"%s\","
        "\"epoch\":\"%s\",\"sequence\":\"%s\",\"sessionNonce\":\"%s\","
        "\"sentAtMs\":\"1000\",\"expiresAtMs\":\"31000\",\"payload\":%s}",
        type,
        message_id,
        credential,
        key_id,
        epoch,
        sequence,
        session_nonce,
        payload
    );
    return count < 0 || static_cast<size_t>(count) >= capacity ? 0U : static_cast<size_t>(count);
}

size_t buildEnvelopeMinor(
    char *output,
    size_t capacity,
    uint8_t minor,
    const char *type,
    const char *credential,
    const char *session_nonce,
    const char *payload,
    const char *sequence = "3",
    const char *board_id = "AAAAAAAAAAAAAAAAAAAAAA",
    const char *key_id = "7",
    const char *epoch = "91"
) {
    const int count = snprintf(
        output,
        capacity,
        "{\"protocol\":{\"major\":2,\"minor\":%u},"
        "\"type\":\"%s\","
        "\"messageId\":\"00112233-4455-4677-8899-aabbccddeeff\","
        "\"correlationId\":null,"
        "\"boardId\":\"%s\","
        "\"pairingCredentialId\":\"%s\",\"keyId\":\"%s\","
        "\"epoch\":\"%s\",\"sequence\":\"%s\","
        "\"sessionNonce\":\"%s\","
        "\"sentAtMs\":\"1000\",\"expiresAtMs\":\"31000\","
        "\"payload\":%s}",
        static_cast<unsigned>(minor), type, board_id, credential, key_id,
        epoch, sequence, session_nonce, payload);
    return count < 0 || static_cast<size_t>(count) >= capacity
        ? 0U : static_cast<size_t>(count);
}

bool decodeHex(const char *input, uint8_t *output, size_t length) {
    if (input == nullptr || output == nullptr || strlen(input) != length * 2U) {
        return false;
    }
    const auto digit = [](char value) -> int {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        return -1;
    };
    for (size_t index = 0; index < length; ++index) {
        const int high = digit(input[index * 2U]);
        const int low = digit(input[index * 2U + 1U]);
        if (high < 0 || low < 0) return false;
        output[index] = static_cast<uint8_t>((high << 4U) | low);
    }
    return true;
}

size_t buildMaximumEnvelope(
    char *output,
    size_t capacity,
    const char *type,
    const char *payload,
    bool preauthentication
) {
    static const char kId[] = "AAAAAAAAAAAAAAAAAAAAAQ";
    static const char kUuid[] =
        "ffffffff-ffff-4fff-bfff-ffffffffffff";
    const int count = snprintf(
        output,
        capacity,
        "{\"protocol\":{\"major\":2,\"minor\":0},"
        "\"type\":\"%s\",\"messageId\":\"%s\",\"correlationId\":null,"
        "\"boardId\":\"%s\",\"pairingCredentialId\":\"%s\","
        "\"keyId\":\"%s\",\"epoch\":\"%s\",\"sequence\":\"%s\","
        "\"sessionNonce\":\"%s\","
        "\"sentAtMs\":\"18446744073709551614\","
        "\"expiresAtMs\":\"18446744073709551615\",\"payload\":%s}",
        type,
        kUuid,
        kId,
        kId,
        preauthentication ? "0" : "4294967295",
        preauthentication ? "0" : "18446744073709551615",
        preauthentication ? "0" : "18446744073709551615",
        kId,
        payload
    );
    return count < 0 || static_cast<size_t>(count) >= capacity
        ? 0U : static_cast<size_t>(count);
}

bool allZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0U;
}

} // namespace

bool testLan21ProtocolAndOperationHashVectors() {
    static const char credential[] = "AAAAAAAAAAAAAAAAAAAAAQ";
    static const char session[] = "AgAAAAAAAAAAAAAAAAAAAA";
    static const char payload[] =
        "{\"pairingCredentialId\":\"AAAAAAAAAAAAAAAAAAAAAQ\","
        "\"controllerProof\":"
        "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\","
        "\"challengeNonce\":\"AgAAAAAAAAAAAAAAAAAAAA\","
        "\"supportedProtocol\":{\"major\":2,\"baselineMinor\":0,"
        "\"maxMinor\":1},\"receiptEpoch\":\"91\","
        "\"acknowledgedReceiptGeneration\":\"0\","
        "\"reconcileIntents\":[{"
        "\"operationType\":\"registration.decision\","
        "\"operationId\":\"22222222-2222-4222-8222-222222222222\","
        "\"operationHash\":"
        "\"-qeG2lv5n-aoQwPnTjlL3IuXM2fn2oo7XnYqX1T14tI\"},{"
        "\"operationType\":\"threshold.set\","
        "\"operationId\":\"33333333-3333-4333-8333-333333333333\","
        "\"operationHash\":"
        "\"JPx-xw3PUDykTgBLScuRyXVgelhqkh9ZqaPbkc7D1Ds\"}]}";
    char json[2500] = {};
    const size_t length = buildEnvelopeMinor(
        json, sizeof(json), 1, "hello.request", credential, session,
        payload);
    RL_CHECK(length != 0 && length <= kProductionLanHelloV21MaximumBytes);
    LanEnvelope envelope = {};
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json), length,
                    envelope), LanStatus::Ok);
    HelloRequest hello = {};
    RL_CHECK_EQ(parseHelloRequest(envelope, hello), LanStatus::Ok);
    RL_CHECK(hello.has_receipt_reconciliation);
    RL_CHECK(hello.supported_protocol.range_form);
    RL_CHECK_EQ(hello.receipt_epoch, 91U);
    RL_CHECK_EQ(hello.reconcile_intent_count, 2U);
    RL_CHECK_EQ(hello.reconcile_intents[0].operation_type,
                LanReconcileOperationType::RegistrationDecision);

    char epoch_mismatch[2500] = {};
    memcpy(epoch_mismatch, json, length + 1U);
    char *receipt_epoch = strstr(epoch_mismatch,
                                 "\"receiptEpoch\":\"91\"");
    RL_CHECK(receipt_epoch != nullptr);
    receipt_epoch[strlen("\"receiptEpoch\":\"9")] = '2';
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(epoch_mismatch),
                    length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(parseHelloRequest(envelope, hello), LanStatus::InvalidField);

    // Receipt extensions are not additive to a 2.0 application envelope.
    const size_t wrong_minor = buildEnvelopeMinor(
        json, sizeof(json), 0, "hello.request", credential, session,
        payload);
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json), wrong_minor,
                    envelope), LanStatus::Ok);
    RL_CHECK_EQ(parseHelloRequest(envelope, hello), LanStatus::MissingField);

    uint8_t transition_credential_bytes[16] = {};
    uint8_t transition_board_bytes[16] = {};
    RL_CHECK(decodeHex("0102030405060708090a0b0c0d0e0f10",
                       transition_credential_bytes, 16));
    RL_CHECK(decodeHex("2122232425262728292a2b2c2d2e2f30",
                       transition_board_bytes, 16));
    char transition_credential[24] = {};
    char transition_board[24] = {};
    RL_CHECK_EQ(base64Url(
                    transition_credential_bytes, 16,
                    transition_credential, sizeof(transition_credential)),
                22U);
    RL_CHECK_EQ(base64Url(
                    transition_board_bytes, 16,
                    transition_board, sizeof(transition_board)),
                22U);
    static const char transition_hash_text[] =
        "u3bHrUnDVYQm3ajDzIS4fdAvZaRdLpjmw3IiH7rnAAM";
    char control_payload[1400] = {};
    int control_payload_length = snprintf(
        control_payload, sizeof(control_payload),
        "{\"pairingCredentialId\":\"%s\","
        "\"controllerProof\":"
        "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"baselineMinor\":0,"
        "\"maxMinor\":1},"
        "\"transitionId\":\"44444444-4444-4444-8444-444444444444\","
        "\"transitionHash\":\"%s\",\"controllerEpoch\":\"5\","
        "\"controllerGeneration\":\"6\","
        "\"credentialGeneration\":\"9\"}",
        transition_credential, session, transition_hash_text);
    RL_CHECK(control_payload_length > 0);
    const size_t control_length = buildEnvelopeMinor(
        json, sizeof(json), 0, "hello.request", transition_credential,
        session, control_payload, "0", transition_board, "8", "7");
    RL_CHECK(control_length != 0 &&
             control_length <=
                 rangelink::protocol::kLanMaxCanonicalHelloRequestMinor0Bytes);
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json), control_length,
                    envelope), LanStatus::Ok);
    HelloRequest control = {};
    RL_CHECK_EQ(parseHelloRequest(envelope, control), LanStatus::Ok);
    RL_CHECK(control.has_upgrade_transition);
    RL_CHECK_EQ(control.controller_epoch, 5U);
    RL_CHECK_EQ(control.controller_generation, 6U);
    RL_CHECK_EQ(control.credential_generation, 9U);
    uint8_t transition_digest[32] = {};
    uint8_t expected_transition_digest[32] = {};
    RL_CHECK(decodeHex(
        "bb76c7ad49c3558426dda8c3cc84b87dd02f65a45d2e98e6c372221fbae70003",
        expected_transition_digest, sizeof(expected_transition_digest)));
    RL_CHECK_EQ(hashLanUpgradeTransitionCanonical(
                    envelope, control, transition_digest), LanStatus::Ok);
    RL_CHECK(CryptoProvider::constantTimeEqual(
        transition_digest, expected_transition_digest,
        sizeof(transition_digest)));
    RL_CHECK(CryptoProvider::constantTimeEqual(
        control.transition_hash, expected_transition_digest,
        sizeof(control.transition_hash)));
    HelloRequest changed_control = control;
    ++changed_control.controller_generation;
    RL_CHECK_EQ(hashLanUpgradeTransitionCanonical(
                    envelope, changed_control, transition_digest),
                LanStatus::Ok);
    RL_CHECK(!CryptoProvider::constantTimeEqual(
        transition_digest, expected_transition_digest,
        sizeof(transition_digest)));

    // C2/C3 use fresh sequence-zero envelopes, while the stable descriptor
    // and typed hash remain identical. A range form cannot enter 2.0 app replay.
    const size_t range_on_application_sequence = buildEnvelopeMinor(
        json, sizeof(json), 0, "hello.request", transition_credential,
        session, control_payload, "1", transition_board, "8", "7");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json),
                    range_on_application_sequence, envelope), LanStatus::Ok);
    RL_CHECK(parseHelloRequest(envelope, control) != LanStatus::Ok);

    control_payload_length = snprintf(
        control_payload, sizeof(control_payload),
        "{\"pairingCredentialId\":\"%s\","
        "\"controllerProof\":"
        "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"baselineMinor\":0,"
        "\"maxMinor\":1},\"receiptEpoch\":\"7\","
        "\"acknowledgedReceiptGeneration\":\"0\","
        "\"reconcileIntents\":[],"
        "\"transitionId\":\"44444444-4444-4444-8444-444444444444\","
        "\"transitionHash\":\"%s\",\"controllerEpoch\":\"5\","
        "\"controllerGeneration\":\"6\","
        "\"credentialGeneration\":\"9\"}",
        transition_credential, session, transition_hash_text);
    RL_CHECK(control_payload_length > 0);
    const size_t commit_control_length = buildEnvelopeMinor(
        json, sizeof(json), 1, "hello.request", transition_credential,
        session, control_payload, "0", transition_board, "8", "7");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json),
                    commit_control_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(parseHelloRequest(envelope, control), LanStatus::Ok);
    RL_CHECK(control.has_upgrade_transition);
    RL_CHECK(control.has_receipt_reconciliation);
    RL_CHECK_EQ(control.reconcile_intent_count, 0U);
    RL_CHECK_EQ(hashLanUpgradeTransitionCanonical(
                    envelope, control, transition_digest), LanStatus::Ok);
    RL_CHECK(CryptoProvider::constantTimeEqual(
        transition_digest, expected_transition_digest,
        sizeof(transition_digest)));
    char *control_ack = strstr(
        control_payload, "\"acknowledgedReceiptGeneration\":\"0\"");
    RL_CHECK(control_ack != nullptr);
    control_ack[strlen("\"acknowledgedReceiptGeneration\":\"")] = '1';
    const size_t invalid_commit_length = buildEnvelopeMinor(
        json, sizeof(json), 1, "hello.request", transition_credential,
        session, control_payload, "0", transition_board, "8", "7");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json),
                    invalid_commit_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(parseHelloRequest(envelope, control), LanStatus::InvalidField);

    static const char rotation_proof[] =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    static const char rotation_hash[] =
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
    static const char candidate_credential[] =
        "CCCCCCCCCCCCCCCCCCCCCA";
    char rotation_payload[768] = {};
    int rotation_count = snprintf(
        rotation_payload, sizeof(rotation_payload),
        "{\"proofCredentialId\":\"%s\",\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\","
        "\"rotationId\":\"77777777-7777-4777-8777-777777777777\","
        "\"candidateCredentialId\":\"%s\",\"candidateKeyId\":\"8\","
        "\"candidateGeneration\":\"2\",\"rotationHash\":\"%s\"}",
        transition_credential, rotation_proof, session,
        candidate_credential, rotation_hash);
    RL_CHECK(rotation_count > 0 &&
             static_cast<size_t>(rotation_count) < sizeof(rotation_payload));
    const size_t rotation_length = buildEnvelopeMinor(
        json, sizeof(json), 1, "controller.rotate.prepare",
        transition_credential, session, rotation_payload, "4",
        transition_board, "7", "7");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json),
                    rotation_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(validateLanSecretFieldPlacement(envelope), LanStatus::Ok);
    LanControllerRotationRequest rotation = {};
    RL_CHECK_EQ(parseControllerRotationRequest(envelope, rotation),
                LanStatus::Ok);
    RL_CHECK(rotation.has_candidate && rotation.candidate_key_id == 8 &&
             rotation.candidate_generation == 2);
    RL_CHECK(rotation.controller_proof_value.data >=
             reinterpret_cast<const uint8_t *>(json));

    rotation_count = snprintf(
        rotation_payload, sizeof(rotation_payload),
        "{\"proofCredentialId\":\"%s\",\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\","
        "\"rotationId\":\"77777777-7777-4777-8777-777777777777\","
        "\"rotationHash\":\"%s\"}",
        candidate_credential, rotation_proof, session, rotation_hash);
    RL_CHECK(rotation_count > 0);
    const size_t prove_length = buildEnvelopeMinor(
        json, sizeof(json), 1, "controller.rotate.prove",
        transition_credential, session, rotation_payload, "5",
        transition_board, "7", "7");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json),
                    prove_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(parseControllerRotationRequest(envelope, rotation),
                LanStatus::Ok);
    RL_CHECK(!rotation.has_candidate);

    // Owner recovery uses a distinct sequence-zero, physical-window plane.
    // Challenge binds a client nonce; authorize redundantly binds its candidate
    // credential, key, epoch and challenge in both envelope and signed payload.
    const size_t recovery_challenge_length = buildEnvelopeMinor(
        json, sizeof(json), 1, "owner.recovery.challenge",
        transition_board, session,
        "{\"challengeRequestNonce\":\"AgAAAAAAAAAAAAAAAAAAAA\"}",
        "0", transition_board, "0", "0");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json),
                    recovery_challenge_length, envelope), LanStatus::Ok);
    LanOwnerRecoveryChallengeRequest recovery_challenge = {};
    RL_CHECK_EQ(parseOwnerRecoveryChallengeRequest(
                    envelope, recovery_challenge), LanStatus::Ok);
    RL_CHECK(fixedBytesEqual(
        recovery_challenge.challenge_request_nonce,
        envelope.session_nonce));

    uint8_t candidate_proof_bytes[32] = {};
    uint8_t recovery_public_bytes[65] = {};
    uint8_t recovery_signature_bytes[64] = {};
    for (size_t index = 0; index < sizeof(candidate_proof_bytes); ++index) {
        candidate_proof_bytes[index] = static_cast<uint8_t>(0x31U + index);
    }
    recovery_public_bytes[0] = 0x04;
    for (size_t index = 1; index < sizeof(recovery_public_bytes); ++index) {
        recovery_public_bytes[index] = static_cast<uint8_t>(0x41U + index);
    }
    for (size_t index = 0; index < sizeof(recovery_signature_bytes); ++index) {
        recovery_signature_bytes[index] = static_cast<uint8_t>(0x51U + index);
    }
    char candidate_proof_text[48] = {};
    char recovery_public_text[90] = {};
    char recovery_signature_text[90] = {};
    RL_CHECK_EQ(base64Url(
                    candidate_proof_bytes, sizeof(candidate_proof_bytes),
                    candidate_proof_text, sizeof(candidate_proof_text)), 43U);
    RL_CHECK_EQ(base64Url(
                    recovery_public_bytes, sizeof(recovery_public_bytes),
                    recovery_public_text, sizeof(recovery_public_text)), 87U);
    RL_CHECK_EQ(base64Url(
                    recovery_signature_bytes,
                    sizeof(recovery_signature_bytes),
                    recovery_signature_text,
                    sizeof(recovery_signature_text)), 86U);
    char recovery_payload[1200] = {};
    const int recovery_payload_length = snprintf(
        recovery_payload, sizeof(recovery_payload),
        "{\"windowGeneration\":\"2\",\"challengeNonce\":\"%s\","
        "\"priorBoardEpoch\":\"7\",\"nextBoardEpoch\":\"8\","
        "\"priorControllerEpoch\":\"5\","
        "\"nextControllerEpoch\":\"6\","
        "\"candidateCredentialId\":\"%s\","
        "\"candidateKeyId\":\"8\",\"candidateGeneration\":\"2\","
        "\"candidateProofKey\":\"%s\","
        "\"recoveryPublicKey\":\"%s\",\"ownerSignature\":\"%s\"}",
        session, candidate_credential, candidate_proof_text,
        recovery_public_text, recovery_signature_text);
    RL_CHECK(recovery_payload_length > 0 &&
             static_cast<size_t>(recovery_payload_length) <
                 sizeof(recovery_payload));
    const size_t recovery_authorize_length = buildEnvelopeMinor(
        json, sizeof(json), 1, "owner.recovery.authorize",
        candidate_credential, session, recovery_payload, "0",
        transition_board, "8", "8");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json),
                    recovery_authorize_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(validateLanSecretFieldPlacement(envelope), LanStatus::Ok);
    LanOwnerRecoveryAuthorizeRequest recovery_authorize = {};
    RL_CHECK_EQ(parseOwnerRecoveryAuthorizeRequest(
                    envelope, recovery_authorize), LanStatus::Ok);
    RL_CHECK_EQ(recovery_authorize.request.window_generation, 2U);
    RL_CHECK_EQ(recovery_authorize.request.candidate.key_id, 8U);
    RL_CHECK_EQ(recovery_authorize.request.next_board_epoch, 8U);
    RL_CHECK(memcmp(recovery_authorize.request.recovery_public_key,
                    recovery_public_bytes,
                    sizeof(recovery_public_bytes)) == 0);

    char *wrong_owner_key = strstr(recovery_payload,
                                   "\"candidateKeyId\":\"8\"");
    RL_CHECK(wrong_owner_key != nullptr);
    wrong_owner_key[strlen("\"candidateKeyId\":\"")] = '9';
    const size_t mismatched_recovery_length = buildEnvelopeMinor(
        json, sizeof(json), 1, "owner.recovery.authorize",
        candidate_credential, session, recovery_payload, "0",
        transition_board, "8", "8");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json),
                    mismatched_recovery_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(parseOwnerRecoveryAuthorizeRequest(
                    envelope, recovery_authorize), LanStatus::InvalidField);

    LanRegistrationDecisionRequest decision = {};
    RL_CHECK_EQ(decodeLowercaseUuid(
                    "11111111-1111-4111-8111-111111111111", 36,
                    decision.record_id), LanStatus::Ok);
    RL_CHECK_EQ(decodeLowercaseUuid(
                    "22222222-2222-4222-8222-222222222222", 36,
                    decision.decision_id), LanStatus::Ok);
    RL_CHECK(decodeHex("0102030405060708090a0b0c0d0e0f10",
                       decision.registration_id.bytes, 16));
    RL_CHECK(decodeHex("2122232425262728292a2b2c2d2e2f30",
                       decision.device_id.bytes, 16));
    decision.action = LanRegistrationAction::Approve;
    decision.expected_status_generation = 7;
    decision.policy_revision = 3;
    uint8_t digest[32] = {};
    uint8_t expected[32] = {};
    RL_CHECK(decodeHex(
        "faa786da5bf99fe6a84303e74e394bdc8b973367e7da8a3b5e762a5f54f5e2d2",
        expected, sizeof(expected)));
    RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(decision, digest),
                LanStatus::Ok);
    RL_CHECK(CryptoProvider::constantTimeEqual(digest, expected, 32));

    LanThresholdSetRequest threshold = {};
    threshold.record_id = decision.record_id;
    RL_CHECK_EQ(decodeLowercaseUuid(
                    "33333333-3333-4333-8333-333333333333", 36,
                    threshold.request_id), LanStatus::Ok);
    threshold.registration_id = decision.registration_id;
    threshold.device_id = decision.device_id;
    threshold.threshold_mm = 1800;
    threshold.expected_status_generation = 8;
    threshold.policy_revision = 4;
    RL_CHECK(decodeHex(
        "24fc7ec70dcf503ca44e004b49cb91c975607a586a921f59a9a3db91cec3d43b",
        expected, sizeof(expected)));
    RL_CHECK_EQ(hashThresholdSetPayloadCanonical(threshold, digest),
                LanStatus::Ok);
    RL_CHECK(CryptoProvider::constantTimeEqual(digest, expected, 32));

    // Firmware KATs for the token-free typed maintenance-authentication
    // preimages. The opaque token is verified separately in constant time;
    // the exact received JSON hash is retained by the admission journal.
    LanEnvelope maintenance_envelope = {};
    maintenance_envelope.protocol_major = 2;
    maintenance_envelope.protocol_minor = 0;
    maintenance_envelope.key_id = 17;
    maintenance_envelope.epoch = 91;
    RL_CHECK(decodeHex("0102030405060708090a0b0c0d0e0f10",
                       maintenance_envelope.board_id.bytes, 16));
    RL_CHECK(decodeHex("2122232425262728292a2b2c2d2e2f30",
                       maintenance_envelope.pairing_credential_id.bytes, 16));
    RL_CHECK(decodeHex("3132333435363738393a3b3c3d3e3f40",
                       maintenance_envelope.session_nonce.bytes, 16));
    RequestId campaign = {};
    RequestId attempt = {};
    RL_CHECK_EQ(decodeLowercaseUuid(
                    "44444444-4444-4444-8444-444444444444", 36,
                    campaign), LanStatus::Ok);
    RL_CHECK_EQ(decodeLowercaseUuid(
                    "22222222-2222-4222-8222-222222222222", 36,
                    attempt), LanStatus::Ok);

    LanMigrationOpenRequest open = {};
    open.pairing_credential_id =
        maintenance_envelope.pairing_credential_id;
    open.challenge_nonce = maintenance_envelope.session_nonce;
    open.credential_generation = 4;
    open.campaign_operation_id = campaign;
    open.attempt_operation_id = attempt;
    for (size_t index = 0; index < sizeof(open.signed_manifest); ++index) {
        open.signed_manifest[index] = static_cast<uint8_t>(index);
    }
    maintenance_envelope.sequence = 7;
    maintenance_envelope.message_id = attempt;
    RL_CHECK(decodeHex(
        "755e45a0712d7b16a9621c36c5187bcbf88f0033d2f5970b77c0f0fa2f2bb480",
        expected, sizeof(expected)));
    RL_CHECK_EQ(hashMigrationOpenPayloadCanonical(
                    maintenance_envelope, open, digest), LanStatus::Ok);
    RL_CHECK(CryptoProvider::constantTimeEqual(digest, expected, 32));

    LanMigrationResumeRequest resume = {};
    resume.pairing_credential_id =
        maintenance_envelope.pairing_credential_id;
    resume.challenge_nonce = maintenance_envelope.session_nonce;
    resume.credential_generation = 4;
    resume.campaign_operation_id = campaign;
    resume.attempt_operation_id = attempt;
    memcpy(resume.signed_manifest, open.signed_manifest,
           sizeof(resume.signed_manifest));
    maintenance_envelope.sequence = 9;
    maintenance_envelope.message_id = attempt;
    maintenance_envelope.message_id.bytes[0] ^= 1U;
    RL_CHECK(decodeHex(
        "9c695effabafab1c618647dcba43769b3859dafe88e8dd29f819321a4a7fc49b",
        expected, sizeof(expected)));
    RL_CHECK_EQ(hashMigrationResumePayloadCanonical(
                    maintenance_envelope, resume, digest), LanStatus::Ok);
    RL_CHECK(CryptoProvider::constantTimeEqual(digest, expected, 32));

    LanMigrationCutoverRequest cutover = {};
    cutover.pairing_credential_id =
        maintenance_envelope.pairing_credential_id;
    cutover.challenge_nonce = maintenance_envelope.session_nonce;
    cutover.credential_generation = 4;
    cutover.campaign_operation_id = campaign;
    cutover.attempt_operation_id = attempt;
    for (size_t index = 0;
         index < sizeof(cutover.signed_operational_manifest); ++index) {
        cutover.signed_operational_manifest[index] =
            static_cast<uint8_t>(1U + index * 3U);
    }
    maintenance_envelope.sequence = 8;
    maintenance_envelope.message_id = attempt;
    RL_CHECK(decodeHex(
        "7aa2bb493f655bda777a86648bd50fad13c0ad4a098dd1b2dfbb8fd8f238a360",
        expected, sizeof(expected)));
    RL_CHECK_EQ(hashMigrationCutoverPayloadCanonical(
                    maintenance_envelope, cutover, digest), LanStatus::Ok);
    RL_CHECK(CryptoProvider::constantTimeEqual(digest, expected, 32));
    CryptoProvider::secureZero(&open, sizeof(open));
    CryptoProvider::secureZero(&resume, sizeof(resume));
    CryptoProvider::secureZero(&cutover, sizeof(cutover));
    return true;
}

bool testTlsIdentityRotationLanPayloadBounds() {
    uint8_t digest_bytes[32] = {};
    uint8_t signature_bytes[64] = {};
    uint8_t public_key_bytes[65] = {};
    uint8_t nonce_bytes[12] = {};
    uint8_t tag_bytes[16] = {};
    uint8_t certificate_bytes[96] = {};
    uint8_t encrypted_key_bytes[121] = {};
    memset(digest_bytes, 0x11, sizeof(digest_bytes));
    memset(signature_bytes, 0x22, sizeof(signature_bytes));
    memset(public_key_bytes, 0x33, sizeof(public_key_bytes));
    public_key_bytes[0] = 0x04;
    memset(nonce_bytes, 0x44, sizeof(nonce_bytes));
    memset(tag_bytes, 0x55, sizeof(tag_bytes));
    memset(certificate_bytes, 0x66, sizeof(certificate_bytes));
    memset(encrypted_key_bytes, 0x77, sizeof(encrypted_key_bytes));
    char digest[44] = {};
    char signature[88] = {};
    char public_key[88] = {};
    char nonce[17] = {};
    char tag[23] = {};
    char certificate[129] = {};
    char encrypted_key[163] = {};
    RL_CHECK(base64Url(digest_bytes, sizeof(digest_bytes),
                       digest, sizeof(digest)) == 43);
    RL_CHECK(base64Url(signature_bytes, sizeof(signature_bytes),
                       signature, sizeof(signature)) == 86);
    RL_CHECK(base64Url(public_key_bytes, sizeof(public_key_bytes),
                       public_key, sizeof(public_key)) == 87);
    RL_CHECK(base64Url(nonce_bytes, sizeof(nonce_bytes),
                       nonce, sizeof(nonce)) == 16);
    RL_CHECK(base64Url(tag_bytes, sizeof(tag_bytes),
                       tag, sizeof(tag)) == 22);
    RL_CHECK(base64Url(certificate_bytes, sizeof(certificate_bytes),
                       certificate, sizeof(certificate)) == 128);
    RL_CHECK(base64Url(encrypted_key_bytes, sizeof(encrypted_key_bytes),
                       encrypted_key, sizeof(encrypted_key)) == 162);

    char payload[2048] = {};
    const int payload_length = snprintf(
        payload, sizeof(payload),
        "{\"proofCredentialId\":\"AAAAAAAAAAAAAAAAAAAAAQ\","
        "\"controllerProof\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\","
        "\"challengeNonce\":\"AgAAAAAAAAAAAAAAAAAAAA\","
        "\"rotationId\":\"12345678-1234-4234-8234-123456789abc\","
        "\"fromGeneration\":\"1\",\"candidateGeneration\":\"2\","
        "\"candidateCertificateSha256\":\"%s\","
        "\"candidateSpkiSha256\":\"%s\","
        "\"candidatePrivateKeySha256\":\"%s\","
        "\"candidateNotBeforeEpochMs\":\"1704067200000\","
        "\"candidateNotAfterEpochMs\":\"1800000000000\","
        "\"activationNotBeforeEpochMs\":\"1704067200000\","
        "\"activationNotAfterEpochMs\":\"1790000000000\","
        "\"rotationHash\":\"%s\",\"vendorSignature\":\"%s\","
        "\"certificateDer\":\"%s\","
        "\"senderEphemeralPublicKey\":\"%s\","
        "\"wrapNonce\":\"%s\",\"encryptedPrivateKey\":\"%s\","
        "\"authenticationTag\":\"%s\"}",
        digest, digest, digest, digest, signature, certificate,
        public_key, nonce, encrypted_key, tag);
    RL_CHECK(payload_length > 0 &&
             static_cast<size_t>(payload_length) < sizeof(payload));
    char json[kProductionLanInboundFrameBytes + 1] = {};
    const size_t json_length = buildEnvelopeMinor(
        json, sizeof(json), 1, "tls.rotate.stage",
        "AAAAAAAAAAAAAAAAAAAAAQ", "AgAAAAAAAAAAAAAAAAAAAA",
        payload, "3");
    RL_CHECK(json_length != 0);
    LanEnvelope envelope = {};
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json),
                    json_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(envelope.type, LanMessageType::TlsRotateStage);
    LanTlsIdentityRotationRequest request = {};
    RL_CHECK_EQ(parseTlsIdentityRotationRequest(envelope, request),
                LanStatus::Ok);
    RL_CHECK_EQ(request.wrapped.certificate_length,
                sizeof(certificate_bytes));
    RL_CHECK_EQ(request.wrapped.encrypted_private_key_length,
                sizeof(encrypted_key_bytes));
    RL_CHECK_EQ(request.wrapped.manifest.candidate.generation, 2U);

    char *certificate_field = strstr(json, "\"certificateDer\":\"");
    RL_CHECK(certificate_field != nullptr);
    certificate_field += strlen("\"certificateDer\":\"");
    certificate_field[0] = '=';
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json),
                    json_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(parseTlsIdentityRotationRequest(envelope, request),
                LanStatus::InvalidBase64Url);
    return true;
}

bool testProductionLanInboundFrameBoundsAndScrub() {
    static const char kId[] = "AAAAAAAAAAAAAAAAAAAAAQ";
    static const char kUuid[] =
        "ffffffff-ffff-4fff-bfff-ffffffffffff";
    char token[44] = {};
    memset(token, 'A', sizeof(token) - 1U);
    token[sizeof(token) - 2U] = 'Q';
    char manifest[257] = {};
    memset(manifest, 'A', sizeof(manifest) - 1U);

    char payload[768] = {};
    char envelope_json[1200] = {};
    LanEnvelope envelope = {};
    const auto checkMaximum = [&envelope, &envelope_json](
        const char *type,
        const char *body,
        bool preauthentication,
        size_t expected
    ) {
        const size_t length = buildMaximumEnvelope(
            envelope_json, sizeof(envelope_json), type, body,
            preauthentication);
        return length == expected &&
            length <= kProductionLanInboundFrameBytes &&
            parseLanEnvelope(
                reinterpret_cast<const uint8_t *>(envelope_json),
                length, envelope) == LanStatus::Ok;
    };

    int count = snprintf(
        payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"claimCode\":\"%s\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0}}",
        kId, kId, kId);
    RL_CHECK(count > 0);
    RL_CHECK(checkMaximum(
        "pairing.claim.request", payload, true,
        kProductionLanPairingClaimMaximumBytes));

    count = snprintf(
        payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0}}",
        kId, token, kId);
    RL_CHECK(count > 0);
    RL_CHECK(checkMaximum(
        "hello.request", payload, false,
        kProductionLanHelloMaximumBytes));

    count = snprintf(
        payload, sizeof(payload),
        "{\"recordId\":\"%s\",\"decisionId\":\"%s\","
        "\"registrationId\":\"%s\",\"deviceId\":\"%s\","
        "\"action\":\"approve\","
        "\"expectedStatusGeneration\":\"18446744073709551615\","
        "\"policyRevision\":\"18446744073709551615\"}",
        kUuid, kUuid, kId, kId);
    RL_CHECK(count > 0);
    RL_CHECK(checkMaximum(
        "registration.decision", payload, false,
        kProductionLanRegistrationDecisionMaximumBytes));

    count = snprintf(
        payload, sizeof(payload),
        "{\"recordId\":\"%s\",\"requestId\":\"%s\","
        "\"registrationId\":\"%s\",\"deviceId\":\"%s\","
        "\"thresholdMm\":30000,"
        "\"expectedStatusGeneration\":\"18446744073709551615\","
        "\"policyRevision\":\"18446744073709551615\"}",
        kUuid, kUuid, kId, kId);
    RL_CHECK(count > 0);
    RL_CHECK(checkMaximum(
        "threshold.set", payload, false,
        kProductionLanThresholdSetMaximumBytes));

    count = snprintf(
        payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0},"
        "\"credentialGeneration\":\"4294967295\","
        "\"campaignOperationId\":\"%s\","
        "\"attemptOperationId\":\"%s\","
        "\"signedManifest\":\"%s\"}",
        kId, token, kId, kUuid, kUuid, manifest);
    RL_CHECK(count > 0);
    RL_CHECK(checkMaximum(
        "migration.open", payload, false,
        kProductionLanMigrationOpenMaximumBytes));

    count = snprintf(
        payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0},"
        "\"credentialGeneration\":\"4294967295\","
        "\"campaignOperationId\":\"%s\","
        "\"attemptOperationId\":\"%s\","
        "\"signedManifest\":\"%s\"}",
        kId, token, kId, kUuid, kUuid, manifest);
    RL_CHECK(count > 0);
    RL_CHECK(checkMaximum(
        "migration.resume", payload, false,
        kProductionLanMigrationResumeMaximumBytes));

    count = snprintf(
        payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0},"
        "\"credentialGeneration\":\"4294967295\","
        "\"campaignOperationId\":\"%s\","
        "\"attemptOperationId\":\"%s\","
        "\"signedOperationalManifest\":\"%s\"}",
        kId, token, kId, kUuid, kUuid, manifest);
    RL_CHECK(count > 0);
    RL_CHECK(checkMaximum(
        "migration.cutover", payload, false,
        kProductionLanMigrationCutoverMaximumBytes));
    RL_CHECK_EQ(
        kProductionLanCanonicalInboundMaximumBytes,
        kProductionLanHelloV21MaximumBytes);
    RL_CHECK(kProductionLanMigrationResumeMaximumBytes <
             kProductionLanCanonicalInboundMaximumBytes);

    ProductionLanInboundFrame receiver;
    RL_CHECK(receiver.idle());
    RL_CHECK(!receiver.receiving());
    RL_CHECK(!receiver.processing());
    RL_CHECK_EQ(
        receiver.commit(0), ProductionLanInboundStatus::InvalidState);

    const auto beginLength = [&receiver](size_t length, bool fragmented) {
        uint8_t header[4] = {
            static_cast<uint8_t>(length >> 24U),
            static_cast<uint8_t>(length >> 16U),
            static_cast<uint8_t>(length >> 8U),
            static_cast<uint8_t>(length),
        };
        ProductionLanInboundFrame::WritableRegion region =
            receiver.writable();
        if (!region.valid() || region.capacity != 4U) {
            return ProductionLanInboundStatus::InvalidState;
        }
        if (!fragmented) {
            memcpy(region.data, header, sizeof(header));
            return receiver.commit(sizeof(header));
        }
        memcpy(region.data, header, 1U);
        if (receiver.commit(1U) != ProductionLanInboundStatus::NeedMore) {
            return ProductionLanInboundStatus::InvalidState;
        }
        region = receiver.writable();
        memcpy(region.data, header + 1U, 3U);
        return receiver.commit(3U);
    };

    RL_CHECK_EQ(beginLength(0U, true),
                ProductionLanInboundStatus::InvalidLength);
    RL_CHECK(receiver.idle());
    RL_CHECK_EQ(beginLength(1U, false),
                ProductionLanInboundStatus::InvalidLength);
    RL_CHECK(receiver.idle());
    RL_CHECK_EQ(beginLength(kProductionLanInboundFrameBytes + 1U, false),
                ProductionLanInboundStatus::InvalidLength);
    RL_CHECK(receiver.idle());

    RL_CHECK_EQ(beginLength(kProductionLanInboundFrameBytes - 1U, false),
                ProductionLanInboundStatus::NeedMore);
    RL_CHECK(receiver.receiving());
    receiver.clear();
    RL_CHECK(receiver.idle());

    RL_CHECK_EQ(beginLength(kProductionLanInboundFrameBytes, true),
                ProductionLanInboundStatus::NeedMore);
    size_t written = 0;
    while (written < kProductionLanInboundFrameBytes) {
        ProductionLanInboundFrame::WritableRegion region =
            receiver.writable();
        RL_CHECK(region.valid());
        const size_t chunk = region.capacity > 777U ? 777U : region.capacity;
        memset(region.data, 0xA7, chunk);
        written += chunk;
        const ProductionLanInboundStatus status = receiver.commit(chunk);
        RL_CHECK_EQ(
            status,
            written == kProductionLanInboundFrameBytes
                ? ProductionLanInboundStatus::FrameReady
                : ProductionLanInboundStatus::NeedMore);
    }
    ProductionLanInboundFrame::Lease lease = receiver.acquire();
    RL_CHECK(lease.valid());
    RL_CHECK(receiver.processing());
    RL_CHECK(!receiver.receiving());
    RL_CHECK(!receiver.writable().valid());
    RL_CHECK_EQ(receiver.commit(1U),
                ProductionLanInboundStatus::InvalidState);
    RL_CHECK(!receiver.acquire().valid());
    RL_CHECK_EQ(lease.size(), kProductionLanInboundFrameBytes);
    RL_CHECK_EQ(lease.data()[0], 0xA7U);
    receiver.clear();
    RL_CHECK(receiver.processing());
    RL_CHECK_EQ(lease.data()[kProductionLanInboundFrameBytes - 1U], 0xA7U);
    ProductionLanInboundFrame::Lease moved = std::move(lease);
    RL_CHECK(!lease.valid());
    RL_CHECK(moved.valid());
    moved.reset();
    RL_CHECK(receiver.idle());

    RL_CHECK_EQ(beginLength(kProductionLanInboundFrameBytes, false),
                ProductionLanInboundStatus::NeedMore);
    const ProductionLanInboundFrame::WritableRegion scrubbed =
        receiver.writable();
    RL_CHECK(scrubbed.valid());
    RL_CHECK_EQ(scrubbed.capacity, kProductionLanInboundFrameBytes);
    RL_CHECK(allZero(scrubbed.data, scrubbed.capacity));
    receiver.clear();
    RL_CHECK(receiver.idle());

    uint8_t oversized[kProductionLanInboundFrameBytes + 1U] = {};
    RL_CHECK_EQ(parseLanEnvelope(
                    oversized, sizeof(oversized), envelope),
                LanStatus::ResourceLimit);
    return true;
}

bool testLanEnvelopeAndPairingPayloads() {
    // The fixed stack owner is the exit-path scrub used by all secret base64
    // parser/serializer temporaries, including early returns.
    using SecretBuffer = SensitiveStackBytes<48>;
    alignas(SecretBuffer) uint8_t secret_storage[sizeof(SecretBuffer)] = {};
    SecretBuffer *secret = new (secret_storage) SecretBuffer();
    memset(secret->data(), 0xA5, secret->size());
    secret->~SecretBuffer();
    RL_CHECK(allZero(secret_storage, sizeof(secret_storage)));

    uint8_t credential_bytes[16] = {};
    uint8_t challenge_bytes[16] = {};
    uint8_t claim_bytes[16] = {};
    uint8_t token_bytes[32] = {};
    for (size_t index = 0; index < 16; ++index) {
        credential_bytes[index] = static_cast<uint8_t>(index + 1U);
        challenge_bytes[index] = static_cast<uint8_t>(index + 33U);
        claim_bytes[index] = static_cast<uint8_t>(index + 65U);
    }
    for (size_t index = 0; index < 32; ++index) token_bytes[index] = static_cast<uint8_t>(index + 97U);
    char credential[24] = {};
    char challenge[24] = {};
    char claim[24] = {};
    char token[48] = {};
    RL_CHECK_EQ(base64Url(credential_bytes, 16, credential, sizeof(credential)), 22U);
    RL_CHECK_EQ(base64Url(challenge_bytes, 16, challenge, sizeof(challenge)), 22U);
    RL_CHECK_EQ(base64Url(claim_bytes, 16, claim, sizeof(claim)), 22U);
    RL_CHECK_EQ(base64Url(token_bytes, 32, token, sizeof(token)), 43U);

    char payload[1024] = {};
    int payload_length = snprintf(
        payload,
        sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"claimCode\":\"%s\","
        "\"challengeNonce\":\"%s\",\"supportedProtocol\":{\"major\":2,\"minor\":0}}",
        credential,
        claim,
        challenge
    );
    RL_CHECK(payload_length > 0 && static_cast<size_t>(payload_length) < sizeof(payload));
    char envelope_json[2048] = {};
    const size_t envelope_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "pairing.claim.request", credential,
        challenge, "0", "0", "0", payload
    );
    RL_CHECK(envelope_length != 0);
    LanEnvelope envelope = {};
    RL_CHECK_EQ(parseLanEnvelope(reinterpret_cast<const uint8_t *>(envelope_json),
                                envelope_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(validateLanFreshness(envelope, 2000), LanStatus::Ok);
    RL_CHECK_EQ(validateLanSecretFieldPlacement(envelope), LanStatus::Ok);
    PairingClaimRequest request = {};
    RL_CHECK_EQ(parsePairingClaimRequest(envelope, request), LanStatus::Ok);
    RL_CHECK(memcmp(request.claim_code, claim_bytes, 16) == 0);
    CryptoProvider::secureZero(request.claim_code, sizeof(request.claim_code));

    payload_length = snprintf(
        payload,
        sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"claimCode\":\"%s\","
        "\"challengeNonce\":\"%s\"}",
        credential, claim, challenge);
    RL_CHECK(payload_length > 0);
    const size_t incomplete_claim_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "pairing.claim.request",
        credential, challenge, "0", "0", "0", payload);
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(envelope_json),
                    incomplete_claim_length, envelope), LanStatus::Ok);
    memset(&request, 0xA5, sizeof(request));
    RL_CHECK_EQ(parsePairingClaimRequest(envelope, request),
                LanStatus::MissingField);
    RL_CHECK(allZero(request.claim_code, sizeof(request.claim_code)));

    payload_length = snprintf(
        payload,
        sizeof(payload),
        "{\"supportedProtocol\":{\"minor\":0,\"major\":2},"
        "\"challengeNonce\":\"%s\",\"controllerProof\":\"%s\","
        "\"pairingCredentialId\":\"%s\"}",
        challenge,
        token,
        credential
    );
    RL_CHECK(payload_length > 0);
    const size_t hello_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "hello.request", credential,
        challenge, "17", "91", "1", payload
    );
    RL_CHECK_EQ(parseLanEnvelope(reinterpret_cast<const uint8_t *>(envelope_json),
                                hello_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(validateLanSecretFieldPlacement(envelope), LanStatus::Ok);
    HelloRequest hello = {};
    RL_CHECK_EQ(parseHelloRequest(envelope, hello), LanStatus::Ok);
    RL_CHECK(memcmp(hello.controller_proof, token_bytes, 32) == 0);
    uint8_t first_hash[32] = {};
    RL_CHECK_EQ(hashHelloPayloadCanonical(hello, first_hash), LanStatus::Ok);

    payload_length = snprintf(
        payload,
        sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\"}",
        credential, token, challenge);
    RL_CHECK(payload_length > 0);
    const size_t incomplete_hello_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "hello.request", credential,
        challenge, "17", "91", "1", payload);
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(envelope_json),
                    incomplete_hello_length, envelope), LanStatus::Ok);
    HelloRequest incomplete_hello = {};
    RL_CHECK_EQ(parseHelloRequest(envelope, incomplete_hello),
                LanStatus::MissingField);
    RL_CHECK(allZero(incomplete_hello.controller_proof,
                     sizeof(incomplete_hello.controller_proof)));

    payload_length = snprintf(
        payload,
        sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\",\"supportedProtocol\":{\"major\":2,\"minor\":0}}",
        credential,
        token,
        challenge
    );
    RL_CHECK(payload_length > 0);
    const size_t reordered_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "hello.request", credential,
        challenge, "17", "91", "1", payload
    );
    RL_CHECK_EQ(parseLanEnvelope(reinterpret_cast<const uint8_t *>(envelope_json),
                                reordered_length, envelope), LanStatus::Ok);
    HelloRequest reordered = {};
    RL_CHECK_EQ(parseHelloRequest(envelope, reordered), LanStatus::Ok);
    uint8_t reordered_hash[32] = {};
    RL_CHECK_EQ(hashHelloPayloadCanonical(reordered, reordered_hash), LanStatus::Ok);
    RL_CHECK(memcmp(first_hash, reordered_hash, 32) == 0);
    CryptoProvider::secureZero(
        hello.controller_proof, sizeof(hello.controller_proof));
    CryptoProvider::secureZero(
        reordered.controller_proof, sizeof(reordered.controller_proof));

    payload_length = snprintf(
        payload,
        sizeof(payload),
        "{\"recordId\":\"11111111-1111-4111-8111-111111111111\","
        "\"decisionId\":\"22222222-2222-4222-8222-222222222222\","
        "\"registrationId\":\"%s\",\"deviceId\":\"%s\","
        "\"action\":\"approve\",\"expectedStatusGeneration\":\"7\","
        "\"policyRevision\":\"3\"}",
        credential, challenge);
    RL_CHECK(payload_length > 0);
    const size_t decision_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "registration.decision", credential,
        challenge, "17", "91", "2", payload);
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(envelope_json),
                    decision_length, envelope), LanStatus::Ok);
    LanRegistrationDecisionRequest decision = {};
    RL_CHECK_EQ(parseRegistrationDecisionRequest(envelope, decision), LanStatus::Ok);
    RL_CHECK_EQ(decision.action, LanRegistrationAction::Approve);
    RL_CHECK_EQ(decision.expected_status_generation, 7U);
    RL_CHECK_EQ(decision.policy_revision, 3U);
    uint8_t decision_hash[32] = {};
    RL_CHECK_EQ(hashRegistrationDecisionPayloadCanonical(decision, decision_hash),
                LanStatus::Ok);

    payload_length = snprintf(
        payload,
        sizeof(payload),
        "{\"recordId\":\"11111111-1111-4111-8111-111111111111\","
        "\"requestId\":\"33333333-3333-4333-8333-333333333333\","
        "\"registrationId\":\"%s\",\"deviceId\":\"%s\","
        "\"thresholdMm\":1800,\"expectedStatusGeneration\":\"8\","
        "\"policyRevision\":\"4\"}",
        credential, challenge);
    RL_CHECK(payload_length > 0);
    const size_t threshold_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "threshold.set", credential,
        challenge, "17", "91", "3", payload);
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(envelope_json),
                    threshold_length, envelope), LanStatus::Ok);
    LanThresholdSetRequest threshold = {};
    RL_CHECK_EQ(parseThresholdSetRequest(envelope, threshold), LanStatus::Ok);
    RL_CHECK_EQ(threshold.threshold_mm, 1800U);
    RL_CHECK_EQ(threshold.expected_status_generation, 8U);
    uint8_t threshold_hash[32] = {};
    RL_CHECK_EQ(hashThresholdSetPayloadCanonical(threshold, threshold_hash),
                LanStatus::Ok);
    RL_CHECK(memcmp(decision_hash, threshold_hash, sizeof(decision_hash)) != 0);

    char uuid[37] = {};
    RL_CHECK_EQ(formatLowercaseUuid(decision.record_id, uuid), LanStatus::Ok);
    RL_CHECK(strcmp(uuid, "11111111-1111-4111-8111-111111111111") == 0);
    char encoded_again[24] = {};
    size_t encoded_length = 0;
    RL_CHECK_EQ(encodeBase64UrlExact(
                    credential_bytes, sizeof(credential_bytes), encoded_again,
                    sizeof(encoded_again), encoded_length), LanStatus::Ok);
    RL_CHECK_EQ(encoded_length, 22U);
    RL_CHECK(strcmp(encoded_again, credential) == 0);

    OtaManifestV2 manifest = {};
    memcpy(manifest.product_id.bytes, kRangeLinkOtaProductId,
           sizeof(manifest.product_id.bytes));
    manifest.software_version = 11;
    manifest.secure_version = 5;
    manifest.target_partition = OtaPartition::Ota1;
    manifest.production_profile = true;
    manifest.image_role = OtaImageRole::V5RescueMigrator;
    manifest.target_partition_address = kCanonicalOta1Address;
    manifest.target_partition_size = kCanonicalOtaPartitionBytes;
    manifest.image_size = 4096;
    manifest.verified_image_length = manifest.image_size;
    memset(manifest.image_digest, 0x5A, sizeof(manifest.image_digest));
    manifest.reader_abi = kRangeLinkOtaReaderAbi;
    manifest.writer_schema = kPersistentSchemaVersionV4;
    manifest.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    manifest.journal_abi = kRangeLinkOtaJournalAbi;
    manifest.authority_abi = kRangeLinkMigrationAuthorityAbi;
    memset(manifest.signature, 0x6B, sizeof(manifest.signature));
    uint8_t encoded_manifest[kOtaManifestV2Bytes] = {};
    RL_CHECK_EQ(encodeOtaManifestV2(manifest, encoded_manifest),
                OtaStatus::Ok);
    char manifest_text[(kOtaManifestV2Bytes * 8U + 5U) / 6U + 1U] = {};
    RL_CHECK_EQ(base64Url(
                    encoded_manifest, sizeof(encoded_manifest),
                    manifest_text, sizeof(manifest_text)),
                (kOtaManifestV2Bytes * 8U + 5U) / 6U);
    payload_length = snprintf(
        payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0},"
        "\"credentialGeneration\":\"3\","
        "\"campaignOperationId\":\"44444444-4444-4444-8444-444444444444\","
        "\"attemptOperationId\":\"55555555-5555-4555-8555-555555555555\","
        "\"signedManifest\":\"%s\"}",
        credential, token, challenge, manifest_text);
    RL_CHECK(payload_length > 0 &&
             static_cast<size_t>(payload_length) < sizeof(payload));
    const size_t migration_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "migration.open", credential,
        challenge, "17", "91", "4", payload,
        "55555555-5555-4555-8555-555555555555");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(envelope_json),
                    migration_length, envelope), LanStatus::Ok);
    LanMigrationOpenRequest migration = {};
    RL_CHECK_EQ(parseMigrationOpenRequest(envelope, migration),
                LanStatus::Ok);
    RL_CHECK_EQ(migration.controller_proof_value.length, 43U);
    RL_CHECK(memcmp(migration.controller_proof_value.data, token, 43U) == 0);
    RL_CHECK(memcmp(migration.signed_manifest, encoded_manifest,
                    sizeof(encoded_manifest)) == 0);
    RL_CHECK_EQ(migration.credential_generation, 3U);
    RL_CHECK(fixedBytesEqual(
        migration.pairing_credential_id,
        envelope.pairing_credential_id));
    RL_CHECK(fixedBytesEqual(
        migration.challenge_nonce, envelope.session_nonce));
    RL_CHECK(fixedBytesEqual(
        migration.attempt_operation_id, envelope.message_id));
    RL_CHECK(!fixedBytesEqual(
        migration.campaign_operation_id,
        migration.attempt_operation_id));
    uint8_t migration_hash[32] = {};
    RL_CHECK_EQ(hashMigrationOpenPayloadCanonical(
                    envelope, migration, migration_hash), LanStatus::Ok);
    RL_CHECK(memcmp(migration_hash, decision_hash,
                    sizeof(migration_hash)) != 0);

    // The exact-wire proof value must be one unescaped canonical 43-byte
    // base64url string, and duplicate proof fields are never resolved by
    // first/last-wins parsing.
    payload_length = snprintf(
        payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\","
        "\"controllerProof\":"
        "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\\u0041\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0},"
        "\"credentialGeneration\":\"3\","
        "\"campaignOperationId\":"
        "\"44444444-4444-4444-8444-444444444444\","
        "\"attemptOperationId\":"
        "\"55555555-5555-4555-8555-555555555555\","
        "\"signedManifest\":\"%s\"}",
        credential, challenge, manifest_text);
    RL_CHECK(payload_length > 0 &&
             static_cast<size_t>(payload_length) < sizeof(payload));
    size_t rejected_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "migration.open",
        credential, challenge, "17", "91", "4", payload,
        "55555555-5555-4555-8555-555555555555");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(envelope_json),
                    rejected_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(parseMigrationOpenRequest(envelope, migration),
                LanStatus::InvalidBase64Url);

    payload_length = snprintf(
        payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\","
        "\"controllerProof\":\"%s\","
        "\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0},"
        "\"credentialGeneration\":\"3\","
        "\"campaignOperationId\":"
        "\"44444444-4444-4444-8444-444444444444\","
        "\"attemptOperationId\":"
        "\"55555555-5555-4555-8555-555555555555\","
        "\"signedManifest\":\"%s\"}",
        credential, token, token, challenge, manifest_text);
    RL_CHECK(payload_length > 0 &&
             static_cast<size_t>(payload_length) < sizeof(payload));
    rejected_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "migration.open",
        credential, challenge, "17", "91", "4", payload,
        "55555555-5555-4555-8555-555555555555");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(envelope_json),
                    rejected_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(parseMigrationOpenRequest(envelope, migration),
                LanStatus::DuplicateField);

    payload_length = snprintf(
        payload, sizeof(payload),
        "{\"pairingCredentialId\":\"%s\",\"controllerProof\":\"%s\","
        "\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0},"
        "\"credentialGeneration\":\"3\","
        "\"campaignOperationId\":"
        "\"44444444-4444-4444-8444-444444444444\","
        "\"attemptOperationId\":"
        "\"66666666-6666-4666-8666-666666666666\","
        "\"signedManifest\":\"%s\"}",
        credential, token, challenge, manifest_text);
    RL_CHECK(payload_length > 0 &&
             static_cast<size_t>(payload_length) < sizeof(payload));
    const size_t resume_length = buildEnvelope(
        envelope_json, sizeof(envelope_json), "migration.resume",
        credential, challenge, "17", "91", "9", payload,
        "77777777-7777-4777-8777-777777777777");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(envelope_json),
                    resume_length, envelope), LanStatus::Ok);
    RL_CHECK_EQ(validateLanSecretFieldPlacement(envelope), LanStatus::Ok);
    LanMigrationResumeRequest resume = {};
    RL_CHECK_EQ(parseMigrationResumeRequest(envelope, resume),
                LanStatus::Ok);
    RL_CHECK(memcmp(resume.signed_manifest, encoded_manifest,
                    sizeof(encoded_manifest)) == 0);
    uint8_t resume_hash[32] = {};
    RL_CHECK_EQ(hashMigrationResumePayloadCanonical(
                    envelope, resume, resume_hash),
                LanStatus::Ok);
    RL_CHECK(memcmp(resume_hash, migration_hash,
                    sizeof(resume_hash)) != 0);
    CryptoProvider::secureZero(&resume, sizeof(resume));
    CryptoProvider::secureZero(&migration, sizeof(migration));
    CryptoProvider::secureZero(&manifest, sizeof(manifest));
    CryptoProvider::secureZero(encoded_manifest,
                               sizeof(encoded_manifest));
    return true;
}

bool testLanEnvelopeNegativeCases() {
    const char *credential = "AAAAAAAAAAAAAAAAAAAAAA";
    const char *nonce = "AAAAAAAAAAAAAAAAAAAAAA";
    char json[2048] = {};
    const char *payload =
        "{\"pairingCredentialId\":\"AAAAAAAAAAAAAAAAAAAAAA\","
        "\"controllerProof\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\","
        "\"challengeNonce\":\"AAAAAAAAAAAAAAAAAAAAAA\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0}}";
    size_t length = buildEnvelope(json, sizeof(json), "hello.request", credential,
                                  nonce, "1", "1", "1", payload);
    LanEnvelope envelope = {};
    RL_CHECK_EQ(parseLanEnvelope(reinterpret_cast<const uint8_t *>(json), length, envelope),
                LanStatus::Ok);
    RL_CHECK_EQ(validateLanFreshness(envelope, 32000), LanStatus::Expired);

    length = buildEnvelope(json, sizeof(json), "heartbeat", credential,
                           nonce, "1", "1", "1",
                           "{\"pairingToken\":\"secret\",\"boardRevision\":\"1\",\"uptimeMs\":\"1\"}");
    RL_CHECK_EQ(parseLanEnvelope(reinterpret_cast<const uint8_t *>(json), length, envelope),
                LanStatus::Ok);
    RL_CHECK_EQ(validateLanSecretFieldPlacement(envelope), LanStatus::ForbiddenSecretField);

    length = buildEnvelope(
        json, sizeof(json), "migration.open", credential, nonce,
        "1", "1", "1",
        "{\"pairingToken\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json), length,
                    envelope), LanStatus::Ok);
    RL_CHECK_EQ(validateLanSecretFieldPlacement(envelope),
                LanStatus::ForbiddenSecretField);

    length = buildEnvelope(
        json, sizeof(json), "heartbeat", credential, nonce,
        "1", "1", "1",
        "{\"controllerProof\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}");
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(json), length,
                    envelope), LanStatus::Ok);
    RL_CHECK_EQ(validateLanSecretFieldPlacement(envelope),
                LanStatus::ForbiddenSecretField);

    length = buildEnvelope(json, sizeof(json), "hello.request", credential,
                           nonce, "1", "1", "01", payload);
    RL_CHECK_EQ(parseLanEnvelope(reinterpret_cast<const uint8_t *>(json), length, envelope),
                LanStatus::InvalidField);
    length = buildEnvelope(json, sizeof(json), "hello.request", credential,
                           nonce, "1", "1", "1", payload,
                           "00112233-4455-6677-8899-Aabbccddeeff");
    RL_CHECK_EQ(parseLanEnvelope(reinterpret_cast<const uint8_t *>(json), length, envelope),
                LanStatus::InvalidUuid);

    uint8_t decoded[16] = {};
    RL_CHECK_EQ(decodeBase64UrlExact("AAAAAAAAAAAAAAAAAAAAAB", 22, decoded, 16),
                LanStatus::InvalidBase64Url);
    RL_CHECK_EQ(decodeBase64UrlExact("AAAAAAAAAAAAAAAAAAAAAA=", 23, decoded, 16),
                LanStatus::InvalidBase64Url);

    // Duplicate security-relevant fields are never resolved by first/last wins.
    const char *duplicate =
        "{\"protocol\":{\"major\":2,\"minor\":0},\"type\":\"heartbeat\","
        "\"type\":\"hello.request\",\"messageId\":\"00112233-4455-6677-8899-aabbccddeeff\","
        "\"correlationId\":null,\"boardId\":\"AAAAAAAAAAAAAAAAAAAAAA\","
        "\"pairingCredentialId\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"keyId\":\"1\","
        "\"epoch\":\"1\",\"sequence\":\"1\",\"sessionNonce\":\"AAAAAAAAAAAAAAAAAAAAAA\","
        "\"sentAtMs\":\"1\",\"expiresAtMs\":\"2\",\"payload\":{}}";
    RL_CHECK_EQ(parseLanEnvelope(reinterpret_cast<const uint8_t *>(duplicate), strlen(duplicate),
                                envelope), LanStatus::DuplicateField);
    return true;
}
