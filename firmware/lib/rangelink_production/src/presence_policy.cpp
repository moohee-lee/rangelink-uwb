#include "rangelink_production/presence_policy.h"

#include "rangelink_core/fixed_types.h"

namespace rangelink {
namespace production {

bool makeProductionPresenceConfig(
    uint32_t entry_threshold_mm,
    core::PresenceConfig &output
) {
    if (entry_threshold_mm < kPresenceEntryThresholdMinimumMm ||
        entry_threshold_mm > kPresenceEntryThresholdMaximumMm) return false;
    output = core::PresenceConfig::defaults();
    // Presence describes sustained proximity, including a phone already near
    // the board after reconnect. Directional approach is not required.
    output.required_decreasing_steps = 0;
    output.entry_threshold_mm = entry_threshold_mm;
    output.exit_threshold_mm = entry_threshold_mm >
        UINT32_MAX - kPresenceExitHysteresisMm
        ? UINT32_MAX
        : entry_threshold_mm + kPresenceExitHysteresisMm;
    return core::PresenceEvaluator::isConfigValid(output);
}

} // namespace production
} // namespace rangelink
