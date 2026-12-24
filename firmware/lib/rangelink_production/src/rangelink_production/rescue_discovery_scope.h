#pragma once

#include <stdint.h>

namespace rangelink {
namespace production {

// Canonical, rotation-sensitive rescue-only discovery pseudonym.  It is a
// routing hint, not an authenticator.  The credential/intent generations
// prevent a stable raw board-ID hash from becoming a long-lived tracking ID.
// Output is cleared on every failure.
bool calculateRescueDiscoveryScopeHash(
    const uint8_t board_id[16],
    uint64_t board_epoch,
    uint64_t credential_epoch,
    uint64_t credential_generation,
    uint64_t maintenance_intent_generation,
    uint8_t output[32]
);

} // namespace production
} // namespace rangelink
