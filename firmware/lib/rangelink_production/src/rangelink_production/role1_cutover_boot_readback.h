#pragma once

#include <stdint.h>

namespace rangelink {
namespace production {

enum class Role1CutoverBootPreselectionDecision : uint8_t {
    SelectRequired = 0,
    AlreadySelected,
    Unsafe,
};

enum class Role1CutoverBootApplyDecision : uint8_t {
    Applied = 0,
    RetryableFailure,
    Unsafe,
};

// Pure projection of the physical proof rules used by the ESP selector. The
// `*_exact` inputs mean full partition identity, descriptor/capability, image
// digest/version and the named OTA state were freshly verified together.
inline Role1CutoverBootPreselectionDecision
decideRole1CutoverBootPreselection(
    bool running_primary,
    bool boot_primary,
    bool boot_rescue,
    bool rescue_valid_exact,
    bool rescue_new_exact
) {
    if (!running_primary || boot_primary == boot_rescue) {
        return Role1CutoverBootPreselectionDecision::Unsafe;
    }
    if (boot_primary) {
        return rescue_valid_exact && !rescue_new_exact
            ? Role1CutoverBootPreselectionDecision::SelectRequired
            : Role1CutoverBootPreselectionDecision::Unsafe;
    }
    return rescue_new_exact && !rescue_valid_exact
        ? Role1CutoverBootPreselectionDecision::AlreadySelected
        : Role1CutoverBootPreselectionDecision::Unsafe;
}

inline Role1CutoverBootApplyDecision decideRole1CutoverBootApplyReadback(
    bool set_call_succeeded,
    bool running_primary,
    bool boot_primary,
    bool boot_rescue,
    bool rescue_valid_exact,
    bool rescue_new_exact
) {
    if (running_primary && boot_rescue && !boot_primary &&
        rescue_new_exact && !rescue_valid_exact) {
        // Exact readback proves the effect even if the platform return was an
        // ambiguous error.
        return Role1CutoverBootApplyDecision::Applied;
    }
    if (!set_call_succeeded && running_primary && boot_primary &&
        !boot_rescue && rescue_valid_exact && !rescue_new_exact) {
        return Role1CutoverBootApplyDecision::RetryableFailure;
    }
    return Role1CutoverBootApplyDecision::Unsafe;
}

} // namespace production
} // namespace rangelink
