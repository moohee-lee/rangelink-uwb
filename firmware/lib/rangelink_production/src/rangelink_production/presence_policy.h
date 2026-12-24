#pragma once

#include <stdint.h>

#include "rangelink_core/presence_evaluator.h"

namespace rangelink {
namespace production {

constexpr uint32_t kPresenceEntryThresholdMinimumMm = 100;
constexpr uint32_t kPresenceEntryThresholdMaximumMm = 30000;
constexpr uint32_t kPresenceExitHysteresisMm = 300;

bool makeProductionPresenceConfig(
    uint32_t entry_threshold_mm,
    core::PresenceConfig &output
);

} // namespace production
} // namespace rangelink
