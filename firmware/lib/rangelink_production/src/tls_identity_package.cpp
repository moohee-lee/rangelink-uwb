#include "rangelink_production/tls_identity_package.h"

#include <string.h>

#include "protocol_contract.hpp"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

bool nonzero(const uint8_t *value, size_t length) {
    if (value == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= value[index];
    return aggregate != 0;
}

void write64(uint8_t output[8], uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(value >> (56U - index * 8U));
    }
}

} // namespace

TlsIdentityPackageStatus deriveTlsIdentityPackageKey(
    const uint8_t local_private_key[32],
    const uint8_t peer_public_key[65],
    const uint8_t board_id[16],
    const uint8_t rotation_id[16],
    uint64_t candidate_generation,
    const uint8_t rotation_hash[32],
    uint8_t output_key[32]
) {
    if (local_private_key == nullptr || peer_public_key == nullptr ||
        board_id == nullptr || rotation_id == nullptr ||
        rotation_hash == nullptr || output_key == nullptr ||
        candidate_generation == 0 || !nonzero(board_id, 16) ||
        !nonzero(rotation_id, 16) || !nonzero(rotation_hash, 32)) {
        return TlsIdentityPackageStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(output_key, 32);
    uint8_t shared[32] = {};
    uint8_t generation[8] = {};
    write64(generation, candidate_generation);
    static const uint8_t kNul = 0;
    const ByteSpan info[] = {
        {reinterpret_cast<const uint8_t *>(
             protocol::kLanTlsIdentityRotationKeyWrapDomain),
         sizeof(protocol::kLanTlsIdentityRotationKeyWrapDomain) - 1U},
        {&kNul, 1},
        {board_id, 16},
        {rotation_id, 16},
        {generation, sizeof(generation)},
    };
    const CryptoStatus status = CryptoProvider::p256Ecdh(
            local_private_key, peer_public_key, shared) == CryptoStatus::Ok
        ? CryptoProvider::hkdfSha256(
            rotation_hash, 32, shared, sizeof(shared), info,
            sizeof(info) / sizeof(info[0]), output_key, 32)
        : CryptoStatus::KeyFailure;
    CryptoProvider::secureZero(shared, sizeof(shared));
    CryptoProvider::secureZero(generation, sizeof(generation));
    return status == CryptoStatus::Ok
        ? TlsIdentityPackageStatus::Ok
        : TlsIdentityPackageStatus::KeyAgreementFailure;
}

TlsIdentityPackageStatus unwrapTlsIdentityCredential(
    const TlsIdentityWrappedCredential &wrapped,
    const uint8_t board_identity_private_key[32],
    TlsIdentityCredential &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (board_identity_private_key == nullptr ||
        wrapped.certificate_length == 0 ||
        wrapped.certificate_length > sizeof(wrapped.certificate_der) ||
        wrapped.encrypted_private_key_length == 0 ||
        wrapped.encrypted_private_key_length >
            sizeof(wrapped.encrypted_private_key) ||
        !nonzero(wrapped.nonce, sizeof(wrapped.nonce)) ||
        !nonzero(wrapped.authentication_tag,
                 sizeof(wrapped.authentication_tag))) {
        return TlsIdentityPackageStatus::InvalidPackage;
    }
    uint8_t key[32] = {};
    const TlsIdentityPackageStatus derived = deriveTlsIdentityPackageKey(
        board_identity_private_key, wrapped.sender_ephemeral_public_key,
        wrapped.manifest.board_id, wrapped.manifest.rotation_id,
        wrapped.manifest.candidate.generation,
        wrapped.manifest.rotation_hash, key);
    if (derived != TlsIdentityPackageStatus::Ok) {
        CryptoProvider::secureZero(key, sizeof(key));
        return derived;
    }
    output.descriptor = wrapped.manifest.candidate;
    output.certificate_length = wrapped.certificate_length;
    output.private_key_length = wrapped.encrypted_private_key_length;
    memcpy(output.certificate_der, wrapped.certificate_der,
           wrapped.certificate_length);
    const CryptoStatus decrypted = CryptoProvider::aes256GcmDecrypt(
        key, wrapped.nonce, wrapped.manifest.rotation_hash, 32,
        wrapped.encrypted_private_key,
        wrapped.encrypted_private_key_length,
        wrapped.authentication_tag, output.private_key_der);
    CryptoProvider::secureZero(key, sizeof(key));
    if (decrypted != CryptoStatus::Ok) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return TlsIdentityPackageStatus::DecryptionFailure;
    }
    if (!tlsIdentityCredentialValid(output)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return TlsIdentityPackageStatus::DigestMismatch;
    }
    return TlsIdentityPackageStatus::Ok;
}

} // namespace production
} // namespace rangelink
