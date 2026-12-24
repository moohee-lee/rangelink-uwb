#include "rangelink_production/controller_challenge.h"

#include <string.h>

#include "protocol_contract.hpp"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kDomainTerminator[] = {0};
constexpr char kControllerProofFieldPrefix[] = "\"controllerProof\":\"";
constexpr size_t kMaximumControllerRequestBytes = 4096;
static_assert(sizeof(protocol::kLanControllerProofMarker) - 1U == 43U,
              "controller proof marker must retain base64url width");
static_assert(
    protocol::kLanControllerChallengeActivationMinor ==
        protocol::kLanBaselineMinor,
    "challenge proof must protect every post-claim LAN minor"
);

bool nonzero(const uint8_t *value, size_t length) {
    if (value == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= value[index];
    return aggregate != 0;
}

bool base64UrlCharacter(uint8_t value) {
    return (value >= 'A' && value <= 'Z') ||
        (value >= 'a' && value <= 'z') ||
        (value >= '0' && value <= '9') || value == '-' || value == '_';
}

void writeU32(uint8_t output[4], uint32_t value) {
    for (size_t index = 0; index < 4; ++index) {
        output[index] = static_cast<uint8_t>(value >> (24U - index * 8U));
    }
}

void writeU64(uint8_t output[8], uint64_t value) {
    // Split the ABI's native high/low words before byte serialization.  The
    // Xtensa compiler otherwise emits two identical unlabeled __lshrdi3 graph
    // edges for the two fields but one shared direct-sibling call site, which
    // cannot be represented by the sealed exact-pair stack evidence.  This is
    // also smaller and preserves the exact big-endian bytes.
    writeU32(output, static_cast<uint32_t>(value >> 32U));
    writeU32(output + 4U, static_cast<uint32_t>(value));
}

bool validBinding(const ControllerChallengeBinding &binding) {
    return binding.key_id != 0 && binding.board_epoch != 0 &&
        binding.credential_generation != 0 &&
        nonzero(binding.board_id, sizeof(binding.board_id)) &&
        nonzero(binding.credential_id, sizeof(binding.credential_id)) &&
        nonzero(binding.session_nonce, sizeof(binding.session_nonce)) &&
        nonzero(binding.message_id, sizeof(binding.message_id)) &&
        nonzero(binding.tls_leaf_sha256, sizeof(binding.tls_leaf_sha256)) &&
        nonzero(
            binding.request_transcript_sha256,
            sizeof(binding.request_transcript_sha256)
        );
}

} // namespace

ControllerChallengeStatus hashControllerRequestTranscript(
    const uint8_t *request,
    size_t request_length,
    const uint8_t *proof_value,
    size_t proof_value_length,
    uint8_t output[32]
) {
    if (request == nullptr || proof_value == nullptr || output == nullptr) {
        return ControllerChallengeStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(output, 32);
    constexpr size_t kMarkerLength =
        sizeof(protocol::kLanControllerProofMarker) - 1U;
    constexpr size_t kPrefixLength =
        sizeof(kControllerProofFieldPrefix) - 1U;
    if (request_length == 0 ||
        request_length > kMaximumControllerRequestBytes ||
        proof_value_length != kMarkerLength) {
        return ControllerChallengeStatus::InvalidBinding;
    }
    const uintptr_t request_address = reinterpret_cast<uintptr_t>(request);
    const uintptr_t proof_address = reinterpret_cast<uintptr_t>(proof_value);
    if (request_address > UINTPTR_MAX - request_length) {
        return ControllerChallengeStatus::InvalidBinding;
    }
    const uintptr_t request_end = request_address + request_length;
    if (proof_address < request_address || proof_address > request_end ||
        proof_value_length > request_end - proof_address) {
        return ControllerChallengeStatus::InvalidBinding;
    }
    const size_t proof_offset =
        static_cast<size_t>(proof_address - request_address);
    if (proof_offset < kPrefixLength ||
        proof_offset + proof_value_length >= request_length ||
        request[proof_offset + proof_value_length] != '"' ||
        memcmp(request + proof_offset - kPrefixLength,
               kControllerProofFieldPrefix, kPrefixLength) != 0) {
        return ControllerChallengeStatus::InvalidBinding;
    }
    for (size_t index = 0; index < proof_value_length; ++index) {
        if (!base64UrlCharacter(proof_value[index])) {
            return ControllerChallengeStatus::InvalidBinding;
        }
    }
    const size_t suffix_offset = proof_offset + proof_value_length;
    const ByteSpan parts[] = {
        {reinterpret_cast<const uint8_t *>(
             protocol::kLanControllerRequestTranscriptDomain),
         sizeof(protocol::kLanControllerRequestTranscriptDomain) - 1U},
        {kDomainTerminator, sizeof(kDomainTerminator)},
        {request, proof_offset},
        {reinterpret_cast<const uint8_t *>(
             protocol::kLanControllerProofMarker),
         kMarkerLength},
        {request + suffix_offset, request_length - suffix_offset},
    };
    return CryptoProvider::sha256(
               parts, sizeof(parts) / sizeof(parts[0]), output
           ) == CryptoStatus::Ok
        ? ControllerChallengeStatus::Ok
        : ControllerChallengeStatus::CryptoFailure;
}

ControllerChallengeStatus deriveControllerChallengeProofKey(
    const uint8_t pairing_token[32],
    const uint8_t board_id[16],
    const uint8_t credential_id[16],
    uint8_t output[32]
) {
    if (pairing_token == nullptr || board_id == nullptr ||
        credential_id == nullptr || output == nullptr) {
        return ControllerChallengeStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(output, 32);
    if (!nonzero(pairing_token, 32) || !nonzero(board_id, 16) ||
        !nonzero(credential_id, 16)) {
        return ControllerChallengeStatus::InvalidBinding;
    }
    const ByteSpan parts[] = {
        {reinterpret_cast<const uint8_t *>(
             protocol::kLanControllerProofKeyDomain),
         sizeof(protocol::kLanControllerProofKeyDomain) - 1},
        {board_id, 16},
        {credential_id, 16},
        {pairing_token, 32},
    };
    return CryptoProvider::sha256(
               parts, sizeof(parts) / sizeof(parts[0]), output
           ) == CryptoStatus::Ok
        ? ControllerChallengeStatus::Ok
        : ControllerChallengeStatus::CryptoFailure;
}

ControllerChallengeStatus deriveRotatedControllerProofKey(
    const uint8_t active_proof_key[32],
    const uint8_t board_id[16],
    const uint8_t rotation_id[16],
    const uint8_t candidate_credential_id[16],
    uint32_t candidate_key_id,
    uint64_t candidate_generation,
    uint8_t output[32]
) {
    if (active_proof_key == nullptr || board_id == nullptr ||
        rotation_id == nullptr || candidate_credential_id == nullptr ||
        output == nullptr) {
        return ControllerChallengeStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(output, 32);
    if (!nonzero(active_proof_key, 32) || !nonzero(board_id, 16) ||
        !nonzero(rotation_id, 16) ||
        !nonzero(candidate_credential_id, 16) ||
        candidate_key_id == 0 || candidate_generation == 0) {
        return ControllerChallengeStatus::InvalidBinding;
    }
    uint8_t key_id[4] = {};
    uint8_t generation[8] = {};
    writeU32(key_id, candidate_key_id);
    writeU64(generation, candidate_generation);
    const ByteSpan parts[] = {
        {reinterpret_cast<const uint8_t *>(
             protocol::kLanControllerRotatedProofKeyDomain),
         sizeof(protocol::kLanControllerRotatedProofKeyDomain) - 1U},
        {kDomainTerminator, sizeof(kDomainTerminator)},
        {active_proof_key, 32},
        {board_id, 16},
        {rotation_id, 16},
        {candidate_credential_id, 16},
        {key_id, sizeof(key_id)},
        {generation, sizeof(generation)},
    };
    const CryptoStatus status = CryptoProvider::sha256(
        parts, sizeof(parts) / sizeof(parts[0]), output);
    CryptoProvider::secureZero(key_id, sizeof(key_id));
    CryptoProvider::secureZero(generation, sizeof(generation));
    return status == CryptoStatus::Ok ? ControllerChallengeStatus::Ok
                                      : ControllerChallengeStatus::CryptoFailure;
}

ControllerChallengeStatus computeControllerChallengeProof(
    const uint8_t proof_key[32],
    const ControllerChallengeBinding &binding,
    uint8_t output[32]
) {
    if (proof_key == nullptr || output == nullptr) {
        return ControllerChallengeStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(output, 32);
    if (!nonzero(proof_key, 32) || !validBinding(binding)) {
        return ControllerChallengeStatus::InvalidBinding;
    }
    uint8_t mode[] = {protocol::kLanControllerChallengeMode};
    uint8_t key_id[4] = {};
    uint8_t board_epoch[8] = {};
    uint8_t credential_generation[8] = {};
    writeU32(key_id, binding.key_id);
    writeU64(board_epoch, binding.board_epoch);
    writeU64(credential_generation, binding.credential_generation);
    uint8_t preimage[149] = {};
    size_t offset = 0;
#define RL_CHALLENGE_APPEND(value, length) \
    do { memcpy(preimage + offset, value, length); offset += length; } while (false)
    RL_CHALLENGE_APPEND(mode, sizeof(mode));
    RL_CHALLENGE_APPEND(binding.board_id, sizeof(binding.board_id));
    RL_CHALLENGE_APPEND(binding.credential_id, sizeof(binding.credential_id));
    RL_CHALLENGE_APPEND(key_id, sizeof(key_id));
    RL_CHALLENGE_APPEND(board_epoch, sizeof(board_epoch));
    RL_CHALLENGE_APPEND(credential_generation, sizeof(credential_generation));
    RL_CHALLENGE_APPEND(binding.session_nonce, sizeof(binding.session_nonce));
    RL_CHALLENGE_APPEND(binding.message_id, sizeof(binding.message_id));
    RL_CHALLENGE_APPEND(binding.tls_leaf_sha256, sizeof(binding.tls_leaf_sha256));
    RL_CHALLENGE_APPEND(
        binding.request_transcript_sha256,
        sizeof(binding.request_transcript_sha256)
    );
#undef RL_CHALLENGE_APPEND
    if (offset != sizeof(preimage)) {
        CryptoProvider::secureZero(preimage, sizeof(preimage));
        return ControllerChallengeStatus::CryptoFailure;
    }
    const ByteSpan parts[] = {
        {reinterpret_cast<const uint8_t *>(
             protocol::kLanControllerChallengeProofDomain),
         sizeof(protocol::kLanControllerChallengeProofDomain) - 1},
        {kDomainTerminator, sizeof(kDomainTerminator)},
        {preimage, sizeof(preimage)},
    };
    const CryptoStatus status = CryptoProvider::hmacSha256(
        proof_key, 32, parts, sizeof(parts) / sizeof(parts[0]), output
    );
    CryptoProvider::secureZero(key_id, sizeof(key_id));
    CryptoProvider::secureZero(board_epoch, sizeof(board_epoch));
    CryptoProvider::secureZero(
        credential_generation, sizeof(credential_generation)
    );
    CryptoProvider::secureZero(preimage, sizeof(preimage));
    return status == CryptoStatus::Ok ? ControllerChallengeStatus::Ok
                                      : ControllerChallengeStatus::CryptoFailure;
}

ControllerChallengeStatus verifyControllerChallengeProof(
    const uint8_t proof_key[32],
    const ControllerChallengeBinding &binding,
    const uint8_t supplied_proof[32]
) {
    if (supplied_proof == nullptr) {
        return ControllerChallengeStatus::InvalidArgument;
    }
    uint8_t expected[32] = {};
    const ControllerChallengeStatus status = computeControllerChallengeProof(
        proof_key, binding, expected
    );
    const bool verified = status == ControllerChallengeStatus::Ok &&
        CryptoProvider::constantTimeEqual(expected, supplied_proof, 32);
    CryptoProvider::secureZero(expected, sizeof(expected));
    return status != ControllerChallengeStatus::Ok
        ? status
        : (verified ? ControllerChallengeStatus::Ok
                    : ControllerChallengeStatus::AuthenticationFailure);
}

} // namespace production
} // namespace rangelink
