#pragma once

#include <stddef.h>
#include <stdint.h>

struct FiraStaticConfig {
    uint32_t sessionId;
    uint8_t channel;
    uint8_t preambleCodeIndex;
    uint16_t slotDurationRstu;
    // Android RangingParameters.sessionKeyInfo encoding:
    // vendorId(2) || staticStsIv(6). FiRa VUpper64 uses the opposite field
    // order; deriveStatic() performs that conversion explicitly.
    uint8_t keyInfo[8];
};

struct FiraStsMaterial {
    uint8_t key[16];       // MSB-first, as produced by FiRa KDF
    uint8_t baseIv[16];    // MSB-first; bytes 8..11 are replaced per slot
    uint8_t configDigest[16];
    uint8_t payloadKey[16];
    uint32_t phyStsIndexInit;
};

class FiraCrypto {
public:
    static bool deriveStatic(const FiraStaticConfig &config, FiraStsMaterial &output);
    static void ivForSlot(const FiraStsMaterial &material, uint32_t slotIndex, uint8_t output[16]);
    static bool encryptPayload(
        const FiraStsMaterial &material,
        uint16_t sourceShortAddress,
        uint32_t cryptoStsIndex,
        const uint8_t *header,
        size_t headerLength,
        const uint8_t *plaintext,
        size_t plaintextLength,
        uint8_t *ciphertext,
        uint8_t tag[8]
    );
    static bool decryptPayload(
        const FiraStsMaterial &material,
        uint16_t sourceShortAddress,
        uint32_t cryptoStsIndex,
        const uint8_t *header,
        size_t headerLength,
        const uint8_t *ciphertext,
        size_t ciphertextLength,
        const uint8_t tag[8],
        uint8_t *plaintext
    );
    static bool selfTest();

private:
    static bool cmac(const uint8_t key[16], const uint8_t *data, size_t length, uint8_t output[16]);
    static bool kdf(const uint8_t key[16], const char label[8], const uint8_t context[16], uint8_t output[16]);
};
