#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

constexpr size_t kSha256Bytes = 32;
constexpr size_t kP256PrivateKeyBytes = 32;
constexpr size_t kP256PublicKeyBytes = 65;
constexpr size_t kP256RawSignatureBytes = 64;
constexpr size_t kAes256KeyBytes = 32;
constexpr size_t kGcmNonceBytes = 12;
constexpr size_t kGcmTagBytes = 16;
constexpr size_t kAes128KeyBytes = 16;
constexpr size_t kCcmNonceBytes = 13;
constexpr size_t kCcmTagBytes = 8;
constexpr size_t kMaximumCryptoSpans = 8;

struct ByteSpan {
    const uint8_t *data;
    size_t length;
};

enum class CryptoStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    RandomFailure,
    HashFailure,
    KeyFailure,
    InvalidPublicKey,
    InvalidSignature,
    AuthenticationFailure,
    ResourceLimit,
};

class CryptoProvider {
public:
    static CryptoStatus randomBytes(uint8_t *output, size_t length);
    static CryptoStatus sha256(
        const ByteSpan *parts,
        size_t part_count,
        uint8_t output[kSha256Bytes]
    );
    static CryptoStatus hmacSha256(
        const uint8_t *key,
        size_t key_length,
        const ByteSpan *parts,
        size_t part_count,
        uint8_t output[kSha256Bytes]
    );
    static CryptoStatus pbkdf2Sha256(
        const uint8_t *password, size_t password_length,
        const uint8_t *salt, size_t salt_length,
        uint32_t iterations, uint8_t output[kSha256Bytes]
    );
    static CryptoStatus hkdfSha256(
        const uint8_t *salt,
        size_t salt_length,
        const uint8_t *ikm,
        size_t ikm_length,
        const ByteSpan *info,
        size_t info_count,
        uint8_t *output,
        size_t output_length
    );
    static CryptoStatus aes256GcmEncrypt(
        const uint8_t key[kAes256KeyBytes],
        const uint8_t nonce[kGcmNonceBytes],
        const uint8_t *aad,
        size_t aad_length,
        const uint8_t *plaintext,
        size_t plaintext_length,
        uint8_t *ciphertext,
        uint8_t tag[kGcmTagBytes]
    );
    static CryptoStatus aes256GcmDecrypt(
        const uint8_t key[kAes256KeyBytes],
        const uint8_t nonce[kGcmNonceBytes],
        const uint8_t *aad,
        size_t aad_length,
        const uint8_t *ciphertext,
        size_t ciphertext_length,
        const uint8_t tag[kGcmTagBytes],
        uint8_t *plaintext
    );
    static CryptoStatus aes128Cmac(
        const uint8_t key[kAes128KeyBytes],
        const uint8_t *input,
        size_t input_length,
        uint8_t output[16]
    );
    static CryptoStatus aes128EcbEncrypt(
        const uint8_t key[kAes128KeyBytes],
        const uint8_t input[16],
        uint8_t output[16]
    );
    static CryptoStatus aes128EcbDecrypt(
        const uint8_t key[kAes128KeyBytes],
        const uint8_t input[16],
        uint8_t output[16]
    );
    static CryptoStatus aes128CcmEncrypt(
        const uint8_t key[kAes128KeyBytes],
        const uint8_t nonce[kCcmNonceBytes],
        const uint8_t *aad,
        size_t aad_length,
        const uint8_t *plaintext,
        size_t plaintext_length,
        uint8_t *ciphertext,
        uint8_t tag[kCcmTagBytes]
    );
    static CryptoStatus aes128CcmDecrypt(
        const uint8_t key[kAes128KeyBytes],
        const uint8_t nonce[kCcmNonceBytes],
        const uint8_t *aad,
        size_t aad_length,
        const uint8_t *ciphertext,
        size_t ciphertext_length,
        const uint8_t tag[kCcmTagBytes],
        uint8_t *plaintext
    );
    static CryptoStatus generateP256KeyPair(
        uint8_t private_key[kP256PrivateKeyBytes],
        uint8_t public_key[kP256PublicKeyBytes]
    );
    static CryptoStatus p256Ecdh(
        const uint8_t private_key[kP256PrivateKeyBytes],
        const uint8_t peer_public_key[kP256PublicKeyBytes],
        uint8_t shared_secret[kSha256Bytes]
    );
    static CryptoStatus p256SignRawLowS(
        const uint8_t private_key[kP256PrivateKeyBytes],
        const ByteSpan *preimage,
        size_t preimage_count,
        uint8_t signature[kP256RawSignatureBytes]
    );
    static CryptoStatus p256SignDerKeyRawLowS(
        const uint8_t *private_key_der, size_t private_key_length,
        const ByteSpan *preimage, size_t preimage_count,
        uint8_t signature[kP256RawSignatureBytes]
    );
    static CryptoStatus p256VerifyRawLowS(
        const uint8_t public_key[kP256PublicKeyBytes],
        const ByteSpan *preimage,
        size_t preimage_count,
        const uint8_t signature[kP256RawSignatureBytes]
    );

    static bool constantTimeEqual(const uint8_t *left, const uint8_t *right, size_t length);
    static void secureZero(void *value, size_t length);
};

} // namespace production
} // namespace rangelink
