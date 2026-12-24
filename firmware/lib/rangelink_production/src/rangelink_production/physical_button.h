#pragma once

#include <stdint.h>

namespace rangelink {
namespace production {

enum class PhysicalButtonAction : uint8_t {
    None, InitialClaim, OpenRegistration, ConfigureWifi, PairSmartThings,
};

// Decide every gesture on release: a twelve-second hold must not open either
// registration or pairing on its way through three/seven seconds. GPIO0 is active low; callers
// pass its logical pressed state after boot, without changing the strap pin.
class PhysicalButton final {
public:
    PhysicalButtonAction update(bool pressed, uint64_t now_ms) {
        completed_ = false;
        if (pressed && !pressed_) {
            pressed_ = true;
            fired_ = false;
            releasing_ = false;
            release_glitches_ = 0;
            started_ = now_ms;
            return PhysicalButtonAction::None;
        }
        if (!pressed_) return PhysicalButtonAction::None;
        if (now_ms < started_) {
            fired_ = true; // A clock discontinuity cannot synthesize a hold.
        }
        if (pressed) {
            if (releasing_ && release_glitches_ < UINT16_MAX) ++release_glitches_;
            releasing_ = false;
            return PhysicalButtonAction::None;
        }
        if (!releasing_) {
            releasing_ = true;
            released_ = now_ms;
            return PhysicalButtonAction::None;
        }
        if (now_ms < released_) {
            fired_ = true;
            released_ = now_ms;
        }
        // Mechanical contact chatter must not split one long hold into phone
        // registration followed by a second gesture. Confirm a stable release,
        // but classify using its first edge, excluding the debounce delay.
        if (now_ms - released_ < 50) return PhysicalButtonAction::None;
        held_ms_ = released_ >= started_ ? released_ - started_ : 0;
        PhysicalButtonAction action = PhysicalButtonAction::None;
        if (!fired_) {
            if (held_ms_ >= 12000) action = PhysicalButtonAction::ConfigureWifi;
            else if (held_ms_ >= 7000) action = PhysicalButtonAction::PairSmartThings;
            else if (held_ms_ >= 3000) action = PhysicalButtonAction::OpenRegistration;
        }
        pressed_ = false;
        releasing_ = false;
        completed_ = true;
        return action;
    }
    bool completed() const { return completed_; }
    uint64_t heldMs() const { return held_ms_; }
    uint16_t releaseGlitches() const { return release_glitches_; }

private:
    bool pressed_ = false;
    bool fired_ = false;
    bool releasing_ = false;
    bool completed_ = false;
    uint64_t started_ = 0;
    uint64_t released_ = 0;
    uint64_t held_ms_ = 0;
    uint16_t release_glitches_ = 0;
};

} // namespace production
} // namespace rangelink
