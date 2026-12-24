#include "rangelink_production/psts_crypto.h"

#include <string.h>
#if defined(ARDUINO_ARCH_ESP32)
#include <esp_attr.h>
#define RANGELINK_PSTS_FAST_CODE IRAM_ATTR
#else
#define RANGELINK_PSTS_FAST_CODE
#endif

#include "rangelink_production/byte_order.h"

namespace rangelink {
namespace production {
namespace {

bool allZero(const uint8_t *value, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= value[index];
    return aggregate == 0;
}

uint16_t slotDurationMicroseconds(uint16_t rstu) {
    return static_cast<uint16_t>((static_cast<uint32_t>(rstu) * 5U + 3U) / 6U);
}

CryptoStatus firaKdf(
    const uint8_t key[16],
    const char label[8],
    const uint8_t context[16],
    uint8_t output[16]
) {
    uint8_t input[32] = {};
    writeBe32(input, 1);
    memcpy(input + 4, label, 8);
    memcpy(input + 12, context, 16);
    writeBe32(input + 28, 128);
    const CryptoStatus status = CryptoProvider::aes128Cmac(key, input, sizeof(input), output);
    CryptoProvider::secureZero(input, sizeof(input));
    return status;
}

PstsStatus buildCcmNonce(
    const uint8_t *source_address,
    size_t source_address_length,
    uint32_t crypto_sts_index,
    uint8_t nonce[13]
) {
    if (source_address == nullptr ||
        (source_address_length != 2U && source_address_length != 8U)) {
        return PstsStatus::UnsupportedAddressLength;
    }
    memset(nonce, 0, 13);
    // MAC addresses remain opaque on-air octets at every transport boundary.
    // FiRa CCM serializes the numeric source address in big-endian order.
    for (size_t index = 0; index < source_address_length; ++index) {
        nonce[8U - source_address_length + index] =
            source_address[source_address_length - index - 1U];
    }
    writeBe32(nonce + 8, crypto_sts_index);
    nonce[12] = 0x06U;
    return PstsStatus::Ok;
}

} // namespace

void RANGELINK_PSTS_FAST_CODE ProvisionedStsCrypto::clear(ProvisionedStsMaterial &material) {
    CryptoProvider::secureZero(&material, sizeof(material));
}

bool ProvisionedStsCrypto::selfTest() {
    // Independent mode-3 AES-CMAC fixture. The upstream historical KAT
    // concatenates Dynamic STS mode 1 and is retained separately in JSON.
    ProvisionedStsConfig fixture = {};
    fixture.session_id = UINT32_C(0x01234567);
    fixture.channel = 9;
    fixture.preamble_code_index = 10;
    fixture.slot_duration_rstu = 2400;
    static const uint8_t fixture_key[16] = {
        0x44, 0x79, 0x6e, 0x61, 0x6d, 0x69, 0x63, 0x53,
        0x54, 0x53, 0x4e, 0x6f, 0x52, 0x6f, 0x74, 0x30,
    };
    static const uint8_t expected_config_digest[16] = {
        0x47, 0x74, 0x67, 0xf0, 0x8d, 0xf8, 0x1d, 0xde,
        0xdc, 0xba, 0x4c, 0xa2, 0xa0, 0xb1, 0x74, 0x68,
    };
    static const uint8_t expected_authentication_key[16] = {
        0x1f, 0xf5, 0xe7, 0xe5, 0xc3, 0xc5, 0x58, 0x49,
        0xae, 0xd8, 0x5e, 0x36, 0x79, 0xb7, 0xd5, 0x7b,
    };
    static const uint8_t expected_sts_v[16] = {
        0x4a, 0xa0, 0x15, 0xdb, 0xe8, 0x1b, 0x8e, 0x0d,
        0x46, 0x30, 0xcd, 0x1b, 0x53, 0x2f, 0x38, 0xf7,
    };
    memcpy(fixture.session_key, fixture_key, sizeof(fixture.session_key));
    ProvisionedStsMaterial material = {};
    bool valid = derive(fixture, material) == PstsStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            material.config_digest, expected_config_digest, 16) &&
        CryptoProvider::constantTimeEqual(
            material.authentication_key, expected_authentication_key, 16) &&
        CryptoProvider::constantTimeEqual(material.sts_v, expected_sts_v, 16) &&
        material.phy_sts_index_init == UINT32_C(0x4630cd1b) &&
        material.crypto_sts_index == UINT32_C(0x4630cd1b);
    uint32_t words[4] = {};
    if (valid) {
        encodeDw3000Words(material.authentication_key, words);
        valid = words[0] == UINT32_C(0x79b7d57b) &&
            words[1] == UINT32_C(0xaed85e36) &&
            words[2] == UINT32_C(0xc3c55849) &&
            words[3] == UINT32_C(0x1ff5e7e5);
    }
    CryptoProvider::secureZero(words, sizeof(words));
    clear(material);
    CryptoProvider::secureZero(&fixture, sizeof(fixture));
    return valid;
}

PstsStatus ProvisionedStsCrypto::derive(
    const ProvisionedStsConfig &config,
    ProvisionedStsMaterial &output
) {
    clear(output);
    if (config.session_id == 0 || (config.channel != 5U && config.channel != 9U) ||
        config.preamble_code_index == 0 || config.slot_duration_rstu != 2400U ||
        allZero(config.session_key, sizeof(config.session_key))) {
        return PstsStatus::InvalidConfiguration;
    }

    uint8_t config_data[17] = {
        0x02U, // deferred DS-TWR
        0x03U, // FiRa UCI STS_CONFIG_PROVISIONED (1 is Dynamic STS)
        0x00U, // unicast
        config.channel,
        0x00U, 0x00U,
        0x00U, // CRC-16
        0x03U, // SP3 ranging frame
        config.preamble_code_index,
        0x02U, // 4z SFD
        0x00U, // 6.8 Mb/s
        0x01U, // 64-symbol preamble
        0x03U,
        0x00U, 0x00U, 0x00U, 0x00U,
    };
    writeBe16(config_data + 4, slotDurationMicroseconds(config.slot_duration_rstu));
    writeBe32(config_data + 13, config.session_id);
    const uint8_t zero_key[16] = {};
    CryptoStatus status = CryptoProvider::aes128Cmac(
        zero_key,
        config_data,
        sizeof(config_data),
        output.config_digest
    );
    if (status == CryptoStatus::Ok) {
        status = firaKdf(config.session_key, "PrivacyK", output.config_digest, output.privacy_key);
    }
    if (status == CryptoStatus::Ok) {
        status = firaKdf(
            config.session_key,
            "DataPrtK",
            output.config_digest,
            output.data_protection_key
        );
    }
    uint8_t phy_index_bytes[16] = {};
    if (status == CryptoStatus::Ok) {
        status = firaKdf(
            output.data_protection_key,
            "StsIndIn",
            output.config_digest,
            phy_index_bytes
        );
    }
    if (status == CryptoStatus::Ok) {
        output.phy_sts_index_init = readBe32(phy_index_bytes + 12) & 0x7FFFFFFFU;
        output.crypto_sts_index = output.phy_sts_index_init;
        if (output.crypto_sts_index == 0) status = CryptoStatus::KeyFailure;
    }

    if (status == CryptoStatus::Ok &&
        rotate(output, output.crypto_sts_index) != PstsStatus::Ok) {
        status = CryptoStatus::KeyFailure;
    }
    CryptoProvider::secureZero(config_data, sizeof(config_data));
    CryptoProvider::secureZero(phy_index_bytes, sizeof(phy_index_bytes));
    if (status != CryptoStatus::Ok) {
        clear(output);
        return PstsStatus::CryptoFailure;
    }
    return PstsStatus::Ok;
}

PstsStatus ProvisionedStsCrypto::rotate(
    ProvisionedStsMaterial &material, uint32_t crypto_sts_index
) {
    if (material.phy_sts_index_init == 0 ||
        crypto_sts_index < material.phy_sts_index_init) {
        return PstsStatus::InvalidConfiguration;
    }
    ProvisionedStsMaterial candidate = material;
    candidate.crypto_sts_index = crypto_sts_index;
    CryptoStatus status = CryptoStatus::Ok;
    uint8_t rotation_context[16] = {};
    if (status == CryptoStatus::Ok) {
        memcpy(rotation_context, candidate.config_digest + 4, 12);
        writeBe32(rotation_context + 12, candidate.crypto_sts_index);
        status = firaKdf(
            candidate.data_protection_key,
            "DerAuthI",
            rotation_context,
            candidate.authentication_iv
        );
    }
    if (status == CryptoStatus::Ok) {
        status = firaKdf(
            candidate.data_protection_key,
            "DerAuthK",
            rotation_context,
            candidate.authentication_key
        );
    }
    if (status == CryptoStatus::Ok) {
        status = firaKdf(
            candidate.data_protection_key,
            "DerPaylK",
            rotation_context,
            candidate.payload_key
        );
    }
    if (status == CryptoStatus::Ok) {
        memcpy(candidate.sts_v, candidate.authentication_iv, 8);
        writeBe32(candidate.sts_v + 8, candidate.crypto_sts_index);
        writeBe32(
            candidate.sts_v + 12,
            readBe32(candidate.authentication_iv + 12) & 0x7FFFFFFFU
        );
    }
    CryptoProvider::secureZero(rotation_context, sizeof(rotation_context));
    if (status == CryptoStatus::Ok) material = candidate;
    clear(candidate);
    return status == CryptoStatus::Ok ? PstsStatus::Ok : PstsStatus::CryptoFailure;
}

PstsStatus ProvisionedStsCrypto::encryptPayload(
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
) {
    uint8_t nonce[13] = {};
    const PstsStatus nonce_status = buildCcmNonce(
        source_address,
        source_address_length,
        crypto_sts_index,
        nonce
    );
    if (nonce_status != PstsStatus::Ok) return nonce_status;
    const CryptoStatus status = CryptoProvider::aes128CcmEncrypt(
        material.payload_key,
        nonce,
        header,
        header_length,
        plaintext,
        plaintext_length,
        ciphertext,
        tag
    );
    CryptoProvider::secureZero(nonce, sizeof(nonce));
    return status == CryptoStatus::Ok ? PstsStatus::Ok : PstsStatus::CryptoFailure;
}

PstsStatus RANGELINK_PSTS_FAST_CODE ProvisionedStsCrypto::decryptPayload(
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
) {
    uint8_t nonce[13] = {};
    const PstsStatus nonce_status = buildCcmNonce(
        source_address,
        source_address_length,
        crypto_sts_index,
        nonce
    );
    if (nonce_status != PstsStatus::Ok) return nonce_status;
    const CryptoStatus status = CryptoProvider::aes128CcmDecrypt(
        material.payload_key,
        nonce,
        header,
        header_length,
        ciphertext,
        ciphertext_length,
        tag,
        plaintext
    );
    CryptoProvider::secureZero(nonce, sizeof(nonce));
    return status == CryptoStatus::Ok ? PstsStatus::Ok : PstsStatus::AuthenticationFailure;
}

PstsStatus ProvisionedStsCrypto::encryptHeaderInformation(
    const ProvisionedStsMaterial &material,
    const uint8_t plaintext[16],
    uint8_t ciphertext[16]
) {
    return CryptoProvider::aes128EcbEncrypt(
        material.privacy_key, plaintext, ciphertext
    ) == CryptoStatus::Ok ? PstsStatus::Ok : PstsStatus::CryptoFailure;
}

PstsStatus RANGELINK_PSTS_FAST_CODE ProvisionedStsCrypto::decryptHeaderInformation(
    const ProvisionedStsMaterial &material,
    const uint8_t ciphertext[16],
    uint8_t plaintext[16]
) {
    return CryptoProvider::aes128EcbDecrypt(
        material.privacy_key, ciphertext, plaintext
    ) == CryptoStatus::Ok ? PstsStatus::Ok : PstsStatus::CryptoFailure;
}

void ProvisionedStsCrypto::encodeDw3000Words(
    const uint8_t logical[16],
    uint32_t words_0_to_3[4]
) {
    words_0_to_3[0] = readBe32(logical + 12);
    words_0_to_3[1] = readBe32(logical + 8);
    words_0_to_3[2] = readBe32(logical + 4);
    words_0_to_3[3] = readBe32(logical);
}

void RANGELINK_PSTS_FAST_CODE ProvisionedStsCrypto::encodeDw3000Registers(
    const uint8_t logical[16], uint8_t registers[16]
) {
    for (size_t index = 0; index < 16; ++index) registers[index] = logical[15U - index];
}

} // namespace production
} // namespace rangelink
