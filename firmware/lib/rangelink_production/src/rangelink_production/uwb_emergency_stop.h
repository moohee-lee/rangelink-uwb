#pragma once

#include <atomic>

namespace rangelink {
namespace production {

// Cross-core, one-way emergency latch. Runtime code may only clear it from the
// explicit reinitialization path after the previous radio task has exited.
class UwbEmergencyStopLatch {
public:
    UwbEmergencyStopLatch() : latched_(false) {}

    void request() {
        latched_.store(true, std::memory_order_release);
    }

    bool latched() const {
        return latched_.load(std::memory_order_acquire);
    }

    void clearForReinitialization() {
        latched_.store(false, std::memory_order_release);
    }

private:
    std::atomic<bool> latched_;
};

inline bool productionUwbHardwareActionAllowed(
    const UwbEmergencyStopLatch &latch,
    bool run_requested
) {
    return run_requested && !latch.latched();
}

} // namespace production
} // namespace rangelink
