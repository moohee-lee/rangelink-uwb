#include "FiraCrypto.h"

#include <mbedtls/aes.h>
#include <mbedtls/ccm.h>
#include <string.h>

namespace {
constexpr uint8_t kStaticSessionKey[16] = {
    'S', 't', 'a', 't', 'i', 'c', 'T', 'S',
    'S', 't', 'a', 't', 'i', 'c', 'T', 'S',
};

uint16_t slotDurationMicroseconds(uint16_t rstu) {
    // One FiRa RSTU is 1/1.2 microseconds. 2400 RSTU therefore equals 2000 us.
    return static_cast<uint16_t>((static_cast<uint32_t>(rstu) * 5U + 3U) / 6U);
}

void putBe16(uint8_t *target, uint16_t value) {
    target[0] = static_cast<uint8_t>(value >> 8);
    target[1] = static_cast<uint8_t>(value);
}

void putBe32(uint8_t *target, uint32_t value) {
    target[0] = static_cast<uint8_t>(value >> 24);
    target[1] = static_cast<uint8_t>(value >> 16);
    target[2] = static_cast<uint8_t>(value >> 8);
    target[3] = static_cast<uint8_t>(value);
}

void putBe16Nonce(uint8_t *target, uint16_t value) {
    target[0] = static_cast<uint8_t>(value >> 8);
    target[1] = static_cast<uint8_t>(value);
}

void buildCcmNonce(uint16_t sourceShortAddress, uint32_t cryptoStsIndex, uint8_t nonce[13]) {
    // FiRa expands the 16-bit source to an IEEE EUI-64 with six leading zero
    // bytes, then appends the static crypto STS index and Security Level 6
    // (encrypted payload with a 64-bit MIC).
    memset(nonce, 0, 13);
    putBe16Nonce(nonce + 6, sourceShortAddress);
    putBe32(nonce + 8, cryptoStsIndex);
    nonce[12] = 0x06;
}

uint32_t getBe32(const uint8_t *source) {
    return (static_cast<uint32_t>(source[0]) << 24) |
           (static_cast<uint32_t>(source[1]) << 16) |
           (static_cast<uint32_t>(source[2]) << 8) |
           static_cast<uint32_t>(source[3]);
}

void xorBlock(uint8_t target[16], const uint8_t left[16], const uint8_t right[16]) {
    for (size_t i = 0; i < 16; ++i) target[i] = left[i] ^ right[i];
}

void doubleBlock(const uint8_t input[16], uint8_t output[16]) {
    uint8_t carry = 0;
    for (int i = 15; i >= 0; --i) {
        const uint8_t nextCarry = static_cast<uint8_t>((input[i] & 0x80U) != 0);
        output[i] = static_cast<uint8_t>((input[i] << 1) | carry);
        carry = nextCarry;
    }
    if (carry != 0) output[15] ^= 0x87;
}
} // namespace

bool FiraCrypto::cmac(
    const uint8_t key[16],
    const uint8_t *data,
    size_t length,
    uint8_t output[16]
) {
    // RFC 4493 AES-CMAC, implemented on top of the AES ECB primitive that is
    // enabled in the Arduino-ESP32 mbedTLS build.
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    if (mbedtls_aes_setkey_enc(&aes, key, 128) != 0) {
        mbedtls_aes_free(&aes);
        return false;
    }

    uint8_t zero[16] = {};
    uint8_t l[16];
    uint8_t k1[16];
    uint8_t k2[16];
    mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, zero, l);
    doubleBlock(l, k1);
    doubleBlock(k1, k2);

    const size_t blockCount = length == 0 ? 1 : (length + 15) / 16;
    const bool completeLastBlock = length != 0 && (length % 16) == 0;
    uint8_t last[16] = {};
    if (completeLastBlock) {
        memcpy(last, data + (blockCount - 1) * 16, 16);
        for (size_t i = 0; i < 16; ++i) last[i] ^= k1[i];
    } else {
        const size_t remainder = length == 0 ? 0 : length % 16;
        if (remainder != 0) memcpy(last, data + (blockCount - 1) * 16, remainder);
        last[remainder] = 0x80;
        for (size_t i = 0; i < 16; ++i) last[i] ^= k2[i];
    }

    uint8_t x[16] = {};
    uint8_t y[16];
    for (size_t block = 0; block + 1 < blockCount; ++block) {
        xorBlock(y, x, data + block * 16);
        mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, y, x);
    }
    xorBlock(y, x, last);
    const int result = mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, y, output);
    mbedtls_aes_free(&aes);
    return result == 0;
}

bool FiraCrypto::kdf(
    const uint8_t key[16],
    const char label[8],
    const uint8_t context[16],
    uint8_t output[16]
) {
    // NIST SP 800-108 counter mode: counter || label || context || L.
    uint8_t input[32] = {};
    input[3] = 1;
    memcpy(input + 4, label, 8);
    memcpy(input + 12, context, 16);
    input[31] = 0x80; // output length: 128 bits, big-endian
    return cmac(key, input, sizeof(input), output);
}

bool FiraCrypto::deriveStatic(const FiraStaticConfig &config, FiraStsMaterial &output) {
    const uint16_t slotUs = slotDurationMicroseconds(config.slotDurationRstu);
    uint8_t derivationData[17] = {
        0x02, // deferred DS-TWR
        0x00, // Static STS
        0x00, // unicast
        config.channel,
        0x00, 0x00,
        0x00, // CRC-16
        0x03, // SP3 ranging frame
        config.preambleCodeIndex,
        0x02, // 4z SFD identifier in FiRa session digest
        0x00, // 6.8 Mb/s
        0x01, // 64-symbol preamble
        0x03, // FiRa constant
        0x00, 0x00, 0x00, 0x00,
    };
    putBe16(derivationData + 4, slotUs);
    putBe32(derivationData + 13, config.sessionId);

    const uint8_t zeroKey[16] = {};
    if (!cmac(zeroKey, derivationData, sizeof(derivationData), output.configDigest)) return false;

    uint8_t dataProtectionKey[16];
    if (!kdf(kStaticSessionKey, "DataPrtK", output.configDigest, dataProtectionKey)) return false;

    uint8_t phyStsIndexBytes[16];
    if (!kdf(dataProtectionKey, "StsIndIn", output.configDigest, phyStsIndexBytes)) return false;
    output.phyStsIndexInit = getBe32(phyStsIndexBytes + 12) & 0x7fffffffU;

    uint8_t rotationContext[16];
    memcpy(rotationContext, output.configDigest + 4, 12);
    memset(rotationContext + 12, 0, 4); // Static STS crypto_sts_index is zero.

    if (!kdf(dataProtectionKey, "DerAuthK", rotationContext, output.key)) return false;
    if (!kdf(dataProtectionKey, "DerPaylK", rotationContext, output.payloadKey)) return false;

    uint8_t derivedAuthenticationIv[16];
    if (!kdf(dataProtectionKey, "DerAuthI", rotationContext, derivedAuthenticationIv)) return false;
    const uint32_t vCounter = getBe32(derivedAuthenticationIv + 12) & 0x7fffffffU;

    // Android/GMS splits sessionKeyInfo as VENDOR_ID(2) || STATIC_STS_IV(6),
    // while FiRa defines VUpper64 as STATIC_STS_IV(6) || VENDOR_ID(2).
    // Copying sessionKeyInfo verbatim therefore produces a valid KDF key but
    // the wrong STS nonce, which DW3000 reports as CPERR for every RFRAME.
    memcpy(output.baseIv, config.keyInfo + 2, 6);
    memcpy(output.baseIv + 6, config.keyInfo, 2);
    memset(output.baseIv + 8, 0, 4);
    putBe32(output.baseIv + 12, vCounter);
    return true;
}

void FiraCrypto::ivForSlot(
    const FiraStsMaterial &material,
    uint32_t slotIndex,
    uint8_t output[16]
) {
    memcpy(output, material.baseIv, 16);
    putBe32(output + 8, slotIndex);
}

bool FiraCrypto::encryptPayload(
    const FiraStsMaterial &material,
    uint16_t sourceShortAddress,
    uint32_t cryptoStsIndex,
    const uint8_t *header,
    size_t headerLength,
    const uint8_t *plaintext,
    size_t plaintextLength,
    uint8_t *ciphertext,
    uint8_t tag[8]
) {
    uint8_t nonce[13];
    buildCcmNonce(sourceShortAddress, cryptoStsIndex, nonce);

    mbedtls_ccm_context ccm;
    mbedtls_ccm_init(&ccm);
    int result = mbedtls_ccm_setkey(
        &ccm,
        MBEDTLS_CIPHER_ID_AES,
        material.payloadKey,
        128
    );
    if (result == 0) {
        result = mbedtls_ccm_encrypt_and_tag(
            &ccm,
            plaintextLength,
            nonce,
            sizeof(nonce),
            header,
            headerLength,
            plaintext,
            ciphertext,
            tag,
            8
        );
    }
    mbedtls_ccm_free(&ccm);
    return result == 0;
}

bool FiraCrypto::decryptPayload(
    const FiraStsMaterial &material,
    uint16_t sourceShortAddress,
    uint32_t cryptoStsIndex,
    const uint8_t *header,
    size_t headerLength,
    const uint8_t *ciphertext,
    size_t ciphertextLength,
    const uint8_t tag[8],
    uint8_t *plaintext
) {
    uint8_t nonce[13];
    buildCcmNonce(sourceShortAddress, cryptoStsIndex, nonce);

    mbedtls_ccm_context ccm;
    mbedtls_ccm_init(&ccm);
    int result = mbedtls_ccm_setkey(
        &ccm,
        MBEDTLS_CIPHER_ID_AES,
        material.payloadKey,
        128
    );
    if (result == 0) {
        result = mbedtls_ccm_auth_decrypt(
            &ccm,
            ciphertextLength,
            nonce,
            sizeof(nonce),
            header,
            headerLength,
            ciphertext,
            plaintext,
            tag,
            8
        );
    }
    mbedtls_ccm_free(&ccm);
    return result == 0;
}

bool FiraCrypto::selfTest() {
    FiraStaticConfig config = {
        0x01234567,
        9,
        10,
        2400,
        {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07},
    };
    FiraStsMaterial material = {};
    if (!deriveStatic(config, material)) return false;

    const uint8_t expectedDigest[16] = {
        0xA0, 0x43, 0x90, 0xCF, 0x8A, 0x33, 0xF6, 0xEB,
        0x7E, 0x2F, 0xC3, 0x78, 0x87, 0xB6, 0xB2, 0xA3,
    };
    const uint8_t expectedKey[16] = {
        0xDD, 0x98, 0x97, 0xF2, 0xB8, 0x5C, 0x9D, 0xC8,
        0xA7, 0xDE, 0xC0, 0x1C, 0xCA, 0x5B, 0x61, 0xDB,
    };
    const uint8_t expectedPayloadKey[16] = {
        0xA5, 0x5F, 0xAB, 0x83, 0xB6, 0x20, 0xF9, 0xF6,
        0xA4, 0x7C, 0xDB, 0x72, 0x91, 0x7C, 0x73, 0x8A,
    };
    const uint8_t expectedIv[16] = {
        0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x17, 0x27, 0x41, 0x19,
    };
    // FiRa 1.3 static-STS RCM vector. This additionally verifies that ESP32's
    // mbedTLS CCM implementation is byte-for-byte compatible with FiRa's
    // secured non-ranging MRM/RRRM frames.
    const uint8_t plainFrame[] = {
        0x49, 0x2B, 0xA2, 0xAA, 0x26, 0x13, 0x00, 0xFF,
        0x18, 0x5A, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
        0x08, 0x08, 0x67, 0x45, 0x23, 0x01, 0x78, 0xBE,
        0x9B, 0x0B, 0x00, 0x3F, 0x1B, 0x90, 0xFF, 0x18,
        0x5A, 0x03, 0x05, 0x00, 0x00, 0x03, 0x42, 0x55,
        0x01, 0x04, 0x44, 0x55, 0x03, 0x07, 0x42, 0x55,
        0x05, 0x09, 0x42, 0x55, 0x09, 0x0A, 0x44, 0x55,
        0x0B,
    };
    const uint8_t expectedSecuredPayload[] = {
        0xCB, 0xA4, 0xFD, 0x37, 0xD1, 0x99, 0x44, 0x88,
        0x7C, 0x2B, 0xEC, 0x2E, 0x1A, 0x99, 0x8E, 0x80,
        0x61, 0x7C, 0x44, 0xB5, 0xE8, 0xE3, 0xF3, 0x35,
        0x3A, 0xB9, 0xF2, 0x29, 0x1B, 0x80, 0x4B, 0xBA,
        0xE1, 0xA9, 0x2A, 0x20, 0x28,
    };
    uint8_t securedPayload[sizeof(plainFrame) - 28];
    uint8_t mic[8];
    const bool ccmOk = encryptPayload(
        material,
        0xAAA1,
        0,
        plainFrame,
        28,
        plainFrame + 28,
        sizeof(plainFrame) - 28,
        securedPayload,
        mic
    );

    // Golden vector for the exact profile selected by the tested Galaxy S25U:
    // session 0x12345678, CH9/P11, 2400 RSTU and Android key-info 07:08|01..06.
    FiraStaticConfig s25Config = {
        0x12345678,
        9,
        11,
        2400,
        {0x07, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06},
    };
    FiraStsMaterial s25Material = {};
    const bool s25Derived = deriveStatic(s25Config, s25Material);
    const uint8_t expectedS25Digest[16] = {
        0x7C, 0x34, 0x7C, 0x14, 0xBF, 0x14, 0x28, 0x75,
        0x3A, 0xD7, 0xF1, 0xA0, 0xE0, 0x99, 0x28, 0x9C,
    };
    const uint8_t expectedS25Key[16] = {
        0x0E, 0xE4, 0xAB, 0x8F, 0x10, 0x53, 0x29, 0x80,
        0x28, 0xE3, 0x37, 0xE4, 0x32, 0xCE, 0x46, 0x3C,
    };
    const uint8_t expectedS25PayloadKey[16] = {
        0x7C, 0x7B, 0x45, 0xC1, 0x59, 0x9C, 0xE7, 0xAA,
        0x3D, 0xE2, 0x08, 0xBE, 0x73, 0xFB, 0x0F, 0x4E,
    };
    const uint8_t expectedS25BaseIv[16] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x00, 0x00, 0x00, 0x00, 0x68, 0x1C, 0x59, 0xD3,
    };

    return memcmp(material.configDigest, expectedDigest, 16) == 0 &&
           memcmp(material.key, expectedKey, 16) == 0 &&
           memcmp(material.payloadKey, expectedPayloadKey, 16) == 0 &&
           material.phyStsIndexInit == 0x0B9BBE78 &&
           memcmp(material.baseIv, expectedIv, 16) == 0 &&
           ccmOk &&
           memcmp(securedPayload, expectedSecuredPayload, sizeof(securedPayload)) == 0 &&
           memcmp(mic, expectedSecuredPayload + sizeof(securedPayload), sizeof(mic)) == 0 &&
           s25Derived &&
           memcmp(s25Material.configDigest, expectedS25Digest, 16) == 0 &&
           memcmp(s25Material.key, expectedS25Key, 16) == 0 &&
           memcmp(s25Material.payloadKey, expectedS25PayloadKey, 16) == 0 &&
           s25Material.phyStsIndexInit == 0x725703EA &&
           memcmp(s25Material.baseIv, expectedS25BaseIv, 16) == 0;
}
