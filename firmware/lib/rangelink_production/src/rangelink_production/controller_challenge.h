#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {

struct ControllerChallengeBinding {
    uint8_t board_id[16];
    uint8_t credential_id[16];
    uint32_t key_id;
    uint64_t board_epoch;
    uint64_t credential_generation;
    uint8_t session_nonce[16];
    uint8_t message_id[16];
    uint8_t tls_leaf_sha256[32];
    uint8_t request_transcript_sha256[32];
};

enum class ControllerChallengeStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    InvalidBinding,
    CryptoFailure,
    AuthenticationFailure,
};

ControllerChallengeStatus deriveControllerChallengeProofKey(
    const uint8_t pairing_token[32],
    const uint8_t board_id[16],
    const uint8_t credential_id[16],
    uint8_t output[32]
);

// Derives the next controller proof key independently at both peers. The
// candidate secret never crosses the wire; the active credential and the
// complete candidate identity/generation transaction bind the result.
ControllerChallengeStatus deriveRotatedControllerProofKey(
    const uint8_t active_proof_key[32],
    const uint8_t board_id[16],
    const uint8_t rotation_id[16],
    const uint8_t candidate_credential_id[16],
    uint32_t candidate_key_id,
    uint64_t candidate_generation,
    uint8_t output[32]
);

// Hashes the exact received UTF-8 request after replacing only the
// parser-captured, fixed-width controllerProof value with the protocol marker.
// proof_value must point inside request and must contain exactly 43 canonical
// base64url characters. No JSON re-encoding or heap allocation is performed.
ControllerChallengeStatus hashControllerRequestTranscript(
    const uint8_t *request,
    size_t request_length,
    const uint8_t *proof_value,
    size_t proof_value_length,
    uint8_t output[32]
);

ControllerChallengeStatus computeControllerChallengeProof(
    const uint8_t proof_key[32],
    const ControllerChallengeBinding &binding,
    uint8_t output[32]
);

ControllerChallengeStatus verifyControllerChallengeProof(
    const uint8_t proof_key[32],
    const ControllerChallengeBinding &binding,
    const uint8_t supplied_proof[32]
);

} // namespace production
} // namespace rangelink
