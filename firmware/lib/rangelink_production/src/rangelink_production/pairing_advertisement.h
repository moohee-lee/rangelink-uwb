#pragma once

#include <stdint.h>

namespace rangelink {
namespace production {

// TXT is a discovery hint, not authority. A Hub may start listening after the
// opening announcement, so refresh it while the physical window remains open.
class PairingAdvertisementRefresh final {
public:
    bool due(uint8_t state, uint64_t now_ms) const {
        return state != state_ || now_ms < attempted_at_ms_ ||
            ((state == 1 || !published_) && now_ms - attempted_at_ms_ >= 5000);
    }
    void attempted(uint8_t state, uint64_t now_ms, bool published) {
        state_ = state;
        attempted_at_ms_ = now_ms;
        published_ = published;
    }

private:
    uint64_t attempted_at_ms_ = 0;
    uint8_t state_ = 255;
    bool published_ = false;
};

} // namespace production
} // namespace rangelink
