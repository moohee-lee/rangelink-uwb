#include "rangelink_production/registration_configuration.h"
#include "rangelink_production/lan_protocol.h"
#include "rangelink_production/crypto_provider.h"
#include <string.h>

namespace rangelink { namespace production {
bool parseRegistrationConfiguration(const uint8_t *input, size_t length,
    const uint8_t session_nonce[16], uint8_t key[32]) {
    if (key == nullptr) return false;
    CryptoProvider::secureZero(key, 32);
    if (input == nullptr || session_nonce == nullptr || length != kRegistrationConfigurationBytes ||
        memcmp(input, "RLE1", 4) != 0) return false;
    char encoded[23] = {};
    size_t encoded_length = 0;
    uint8_t nonzero = 0;
    for (size_t i = 0; i < 16; ++i) nonzero |= session_nonce[i];
    if (nonzero == 0 || encodeBase64UrlExact(session_nonce, 16, encoded,
            sizeof(encoded), encoded_length) != LanStatus::Ok || encoded_length != 22 ||
        !CryptoProvider::constantTimeEqual(input + 4,
            reinterpret_cast<const uint8_t *>(encoded), 22)) return false;
    nonzero = 0;
    for (size_t i = 26; i < length; ++i) nonzero |= input[i];
    if (nonzero == 0) return false;
    memcpy(key, input + 26, 32);
    return true;
}
} }
