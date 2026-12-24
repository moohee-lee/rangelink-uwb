#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {

struct ProvisionedStsConfig {
    uint32_t session_id;
    uint8_t channel;
    uint8_t preamble_code_index;
    uint16_t slot_duration_rstu;
    uint8_t session_key[16];
};

struct ProvisionedStsMaterial {
    uint8_t config_digest[16];
    uint8_t privacy_key[16];
    uint8_t data_protection_key[16];
    uint8_t authentication_key[16];
    uint8_t payload_key[16];
    uint8_t authentication_iv[16];
    uint8_t sts_v[16];
    uint32_t phy_sts_index_init;
    uint32_t crypto_sts_index;
};

enum class PstsStatus : uint8_t {
    Ok = 0,
    InvalidConfiguration,
    CryptoFailure,
    AuthenticationFailure,
    UnsupportedAddressLength,
};

class ProvisionedStsCrypto {
public:
    // Startup known-answer test for the FiRa KDF and DW3000 word ordering.
    // Fixture material is interoperability-only and is never used by a session.
    static bool selfTest();
    static PstsStatus derive(
        const ProvisionedStsConfig &config,
        ProvisionedStsMaterial &output
    );
    // Reuses the same FiRa DerAuthI/DerAuthK/DerPaylK derivation at the
    // rotation block's STS index. Failure leaves material unchanged.
    static PstsStatus rotate(ProvisionedStsMaterial &material,
                             uint32_t crypto_sts_index);
    // source_address is the unchanged opaque on-air MAC address. The nonce
    // converts its little-endian wire order to FiRa's big-endian integer.
    static PstsStatus encryptPayload(
        const ProvisionedStsMaterial &material,
        const uint8_t *source_address,
        size_t source_address_length,
        uint32_t crypto_sts_index,
        const uint8_t *header,
        size_t header_length,
        const uint8_t *plaintext,
        size_t plaintext_length,
        uint8_t *ciphertext,
        uint8_t tag[8]
    );
    static PstsStatus decryptPayload(
        const ProvisionedStsMaterial &material,
        const uint8_t *source_address,
        size_t source_address_length,
        uint32_t crypto_sts_index,
        const uint8_t *header,
        size_t header_length,
        const uint8_t *ciphertext,
        size_t ciphertext_length,
        const uint8_t tag[8],
        uint8_t *plaintext
    );
    static PstsStatus encryptHeaderInformation(
        const ProvisionedStsMaterial &material,
        const uint8_t plaintext[16],
        uint8_t ciphertext[16]
    );
    static PstsStatus decryptHeaderInformation(
        const ProvisionedStsMaterial &material,
        const uint8_t ciphertext[16],
        uint8_t plaintext[16]
    );

    // DW3000 STS_KEY0..3 / STS_IV0..3 register order. Input remains the
    // FiRa-defined 16-byte big-endian logical value.
    static void encodeDw3000Words(const uint8_t logical[16], uint32_t words_0_to_3[4]);
    // Same word mapping, serialized for one contiguous little-endian SPI write.
    static void encodeDw3000Registers(const uint8_t logical[16], uint8_t registers[16]);
    static void clear(ProvisionedStsMaterial &material);
};

} // namespace production
} // namespace rangelink
