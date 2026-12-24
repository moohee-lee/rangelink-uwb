#include "test_support.h"

#include <string.h>

#include "rangelink_production/controller_challenge.h"

using namespace rangelink::production;

namespace {

void fill(uint8_t *value, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        value[index] = static_cast<uint8_t>(seed + index);
    }
}

} // namespace

bool testControllerChallengeProofBinding() {
    uint8_t token[32] = {};
    fill(token, sizeof(token), 0x00);
    ControllerChallengeBinding binding = {};
    fill(binding.board_id, sizeof(binding.board_id), 0x10);
    fill(binding.credential_id, sizeof(binding.credential_id), 0x20);
    binding.key_id = UINT32_C(0x01020304);
    binding.board_epoch = UINT64_C(0x0102030405060708);
    binding.credential_generation = 9;
    fill(binding.session_nonce, sizeof(binding.session_nonce), 0x30);
    fill(binding.message_id, sizeof(binding.message_id), 0x50);
    fill(binding.tls_leaf_sha256, sizeof(binding.tls_leaf_sha256), 0x60);
    static const char request_wire[] =
        "{\"payload\":{\"controllerProof\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}";
    const char *proof_value = strstr(request_wire, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    RL_CHECK(proof_value != nullptr);
    RL_CHECK_EQ(
        hashControllerRequestTranscript(
            reinterpret_cast<const uint8_t *>(request_wire),
            sizeof(request_wire) - 1U,
            reinterpret_cast<const uint8_t *>(proof_value), 43U,
            binding.request_transcript_sha256),
        ControllerChallengeStatus::Ok
    );
    static const uint8_t expected_transcript[32] = {
        0x75, 0x07, 0x03, 0x3e, 0x10, 0x05, 0xce, 0x82,
        0x5c, 0xd4, 0xec, 0x17, 0xe2, 0x84, 0x46, 0xee,
        0x82, 0xf4, 0x0f, 0x53, 0x97, 0xed, 0x7c, 0xf5,
        0x96, 0xef, 0x9b, 0x10, 0xf6, 0xa7, 0x23, 0xd2,
    };
    RL_CHECK(memcmp(binding.request_transcript_sha256,
                    expected_transcript, 32) == 0);
    uint8_t proof_key[32] = {};
    uint8_t proof[32] = {};
    RL_CHECK_EQ(
        deriveControllerChallengeProofKey(
            token, binding.board_id, binding.credential_id, proof_key
        ),
        ControllerChallengeStatus::Ok
    );
    RL_CHECK_EQ(
        computeControllerChallengeProof(proof_key, binding, proof),
        ControllerChallengeStatus::Ok
    );
    static const uint8_t expected_key[32] = {
        0x38, 0x8a, 0x1d, 0x61, 0xc3, 0x51, 0x36, 0x67,
        0x5f, 0x5e, 0x83, 0x1e, 0xee, 0x8f, 0x0a, 0xce,
        0x8e, 0xef, 0xbd, 0x61, 0xe6, 0x11, 0xfb, 0xa3,
        0x75, 0x01, 0x8b, 0x83, 0x03, 0x08, 0xf7, 0x09,
    };
    uint8_t rotation_id[16] = {};
    uint8_t candidate_credential_id[16] = {};
    fill(rotation_id, sizeof(rotation_id), 0x70);
    rotation_id[6] = 0x46;
    rotation_id[8] = 0xb8;
    fill(candidate_credential_id, sizeof(candidate_credential_id), 0x80);
    uint8_t rotated_key[32] = {};
    RL_CHECK_EQ(
        deriveRotatedControllerProofKey(
            proof_key, binding.board_id, rotation_id,
            candidate_credential_id, UINT32_C(0x01020305), 10,
            rotated_key),
        ControllerChallengeStatus::Ok
    );
    static const uint8_t expected_rotated_key[32] = {
        0x2d, 0x49, 0xd4, 0xa7, 0x6f, 0x8a, 0xe5, 0x3c,
        0x90, 0x0a, 0x8b, 0xfe, 0x1e, 0xa1, 0xd1, 0x88,
        0x00, 0x7f, 0x05, 0xc2, 0x57, 0x39, 0x9b, 0xbf,
        0xbc, 0xf1, 0x4f, 0xd9, 0xc0, 0x4c, 0xfa, 0x8f,
    };
    RL_CHECK(memcmp(rotated_key, expected_rotated_key, 32) == 0);
    rotation_id[0] ^= 1U;
    uint8_t changed_rotated_key[32] = {};
    RL_CHECK_EQ(
        deriveRotatedControllerProofKey(
            proof_key, binding.board_id, rotation_id,
            candidate_credential_id, UINT32_C(0x01020305), 10,
            changed_rotated_key),
        ControllerChallengeStatus::Ok
    );
    RL_CHECK(memcmp(rotated_key, changed_rotated_key, 32) != 0);
    static const uint8_t expected_proof[32] = {
        0x6b, 0x17, 0x77, 0x7e, 0x74, 0xc4, 0x4e, 0xeb,
        0xc5, 0x56, 0x1f, 0x11, 0x32, 0x9a, 0x00, 0x75,
        0xf3, 0x4f, 0xce, 0x78, 0xb2, 0x1d, 0x96, 0xcd,
        0x50, 0x59, 0xe2, 0x50, 0xb5, 0xdf, 0x27, 0x9b,
    };
    RL_CHECK(memcmp(proof_key, expected_key, 32) == 0);
    RL_CHECK(memcmp(proof, expected_proof, 32) == 0);
    RL_CHECK_EQ(
        verifyControllerChallengeProof(proof_key, binding, proof),
        ControllerChallengeStatus::Ok
    );
    for (size_t mutation = 0; mutation < 9; ++mutation) {
        ControllerChallengeBinding changed = binding;
        switch (mutation) {
            case 0: changed.board_id[0] ^= 1U; break;
            case 1: changed.credential_id[0] ^= 1U; break;
            case 2: ++changed.key_id; break;
            case 3: ++changed.board_epoch; break;
            case 4: ++changed.credential_generation; break;
            case 5: changed.session_nonce[0] ^= 1U; break;
            case 6: changed.message_id[0] ^= 1U; break;
            case 7: changed.tls_leaf_sha256[0] ^= 1U; break;
            case 8: changed.request_transcript_sha256[0] ^= 1U; break;
        }
        RL_CHECK_EQ(
            verifyControllerChallengeProof(proof_key, changed, proof),
            ControllerChallengeStatus::AuthenticationFailure
        );
    }
    proof[0] ^= 1U;
    RL_CHECK_EQ(
        verifyControllerChallengeProof(proof_key, binding, proof),
        ControllerChallengeStatus::AuthenticationFailure
    );
    uint8_t rejected_transcript[32] = {};
    RL_CHECK_EQ(
        hashControllerRequestTranscript(
            reinterpret_cast<const uint8_t *>(request_wire),
            sizeof(request_wire) - 1U,
            reinterpret_cast<const uint8_t *>(proof_value) + 1U, 43U,
            rejected_transcript),
        ControllerChallengeStatus::InvalidBinding
    );
    RL_CHECK_EQ(
        hashControllerRequestTranscript(
            reinterpret_cast<const uint8_t *>(request_wire),
            sizeof(request_wire) - 1U,
            reinterpret_cast<const uint8_t *>(proof_value), 42U,
            rejected_transcript),
        ControllerChallengeStatus::InvalidBinding
    );
    CryptoProvider::secureZero(token, sizeof(token));
    CryptoProvider::secureZero(proof_key, sizeof(proof_key));
    CryptoProvider::secureZero(rotated_key, sizeof(rotated_key));
    CryptoProvider::secureZero(
        changed_rotated_key, sizeof(changed_rotated_key));
    CryptoProvider::secureZero(proof, sizeof(proof));
    return true;
}
