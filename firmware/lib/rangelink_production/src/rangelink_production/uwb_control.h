#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/psts_crypto.h"

namespace rangelink {
namespace production {

enum class UwbControlStatus : uint8_t {
    Ok = 0,
    InvalidFrame,
    WrongSession,
    Replay,
    AuthenticationFailed,
    UnsupportedSchedule,
};

// Eight 240ms blocks leave derivation headroom across radio lease switches.
// These are derived keys only, never authorization or replay state; the radio
// owner clears the entire window with its active lease/session.
constexpr size_t kUwbControlKeyWindowBlocks = 8;
struct UwbControlKeyWindow {
    ProvisionedStsMaterial materials[kUwbControlKeyWindowBlocks];
    size_t count;
};
bool prepareUwbControlKeyWindow(const ProvisionedStsMaterial &material,
                                uint32_t reference_index, UwbControlKeyWindow &window);
// Prepare at most one new block after a completed ranging exchange.
bool advanceUwbControlKeyWindow(const ProvisionedStsMaterial &material,
                                UwbControlKeyWindow &window);

// Authenticates the short-address, unicast, six-slot production RCM. Input
// excludes the PHY FCS. The output stays zero unless the complete frame,
// session, strictly increasing STS index and both peers' schedule match.
// The config-4 AUTOMATIC profile rotates each 120-slot block (rate 0), even
// when round hopping places the RCM later in that block. The accepted index
// is the actual RCM index; accepted_material holds the block's rotated keys.
// Optional accepted_material
// is a separate output, cleared on failure and filled only after MIC validation.
UwbControlStatus authenticateUwbControlFrame(
    const ProvisionedStsMaterial &material,
    const uint8_t *frame,
    size_t length,
    uint32_t session_id,
    const uint8_t phone_address[2],
    const uint8_t board_address[2],
    uint32_t last_control_sts_index,
    uint32_t &control_sts_index,
    ProvisionedStsMaterial *accepted_material = nullptr,
    uint8_t *schedule_issue = nullptr,
    const UwbControlKeyWindow *key_window = nullptr
);

} // namespace production
} // namespace rangelink
