#pragma once

#if defined(ARDUINO_ARCH_ESP32)

#include <stdint.h>

#include "rangelink_production/trusted_time.h"

namespace rangelink {
namespace production {

class ProductionEpochClock {
public:
    ProductionEpochClock();

    bool begin(TrustedTimeAnchorBlobStore &store);
    void beginNetworkSynchronization();
    uint64_t nowEpochMs(uint64_t *sampled_monotonic_ms = nullptr);
    bool acceptAuthenticatedControllerTime(
        uint64_t asserted_epoch_ms,
        uint64_t valid_until_epoch_ms,
        uint32_t authority_generation,
        uint64_t assertion_serial,
        uint64_t monotonic_ms);
    bool synchronized() const;
    bool credentialActivationAllowed() const;
    TrustedTimeState trustState() const;

private:
    uint64_t monotonicNowMs() const;

    TrustedTimeAnchorBlobStore *store_;
    TrustedTimeAnchorJournal journal_;
    TrustedTimePolicy policy_;
    bool initialized_;
    bool synchronization_started_;
    bool synchronized_;
    uint64_t last_epoch_ms_;
};

class MonotonicMillis64 {
public:
    MonotonicMillis64();
    uint64_t sample(uint32_t millis32);

private:
    uint32_t last_millis32_;
    uint64_t wrap_base_;
    bool sampled_;
};

} // namespace production
} // namespace rangelink

#endif
