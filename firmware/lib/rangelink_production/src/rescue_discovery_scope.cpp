#include "rangelink_production/rescue_discovery_scope.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kDomain[] =
    "RangeLink-v2/rescue-discovery-scope-v1\0";

bool nonzero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    if (bytes == nullptr) return false;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

} // namespace

bool calculateRescueDiscoveryScopeHash(
    const uint8_t board_id[16],
    uint64_t board_epoch,
    uint64_t credential_epoch,
    uint64_t credential_generation,
    uint64_t maintenance_intent_generation,
    uint8_t output[32]
) {
    if (output == nullptr) return false;
    CryptoProvider::secureZero(output, 32);
    if (!nonzero(board_id, 16) || board_epoch == 0 ||
        credential_epoch == 0 || credential_generation == 0 ||
        maintenance_intent_generation == 0) {
        return false;
    }
    uint8_t scalars[32] = {};
    writeBe64(scalars, board_epoch);
    writeBe64(scalars + 8, credential_epoch);
    writeBe64(scalars + 16, credential_generation);
    writeBe64(scalars + 24, maintenance_intent_generation);
    const ByteSpan spans[] = {
        {kDomain, sizeof(kDomain) - 1U},
        {board_id, 16},
        {scalars, sizeof(scalars)},
    };
    const CryptoStatus status = CryptoProvider::sha256(
        spans, sizeof(spans) / sizeof(spans[0]), output);
    CryptoProvider::secureZero(scalars, sizeof(scalars));
    if (status != CryptoStatus::Ok) {
        CryptoProvider::secureZero(output, 32);
        return false;
    }
    return true;
}

} // namespace production
} // namespace rangelink
