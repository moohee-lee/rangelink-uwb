#pragma once

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/platform_uwb.h"

namespace rangelink { namespace production {

enum class UwbEventPublish : uint8_t { Queued, ReplacedSample, Ignored, StateOverflow };

// The caller holds its event mutex. State events preserve FIFO order; a phone
// owns one latest valid measurement, independent of every other phone. No
// sample can consume state-queue capacity or evict a session acknowledgement.
template <size_t Records, size_t States = Records * 2U>
class UwbEventMailbox {
    static_assert(Records > 0 && Records <= 255 && States > 0 && States <= 255,
                  "bounded UWB mailbox indices must fit in one byte");
public:
    UwbEventPublish publish(const ProductionUwbEvent &event) {
        if (event.record_index >= Records) return UwbEventPublish::Ignored;
        if (event.type == ProductionUwbEventType::RangingSample) {
            if (!productionUwbDistanceMeasurementValid(event)) return UwbEventPublish::Ignored;
            const uint8_t index = event.record_index;
            const bool replaced = pending_[index];
            if (replaced) ++samples_replaced;
            samples_[index] = event;
            pending_[index] = true;
            return replaced ? UwbEventPublish::ReplacedSample : UwbEventPublish::Queued;
        }
        if (event.type != ProductionUwbEventType::SessionStarted &&
            event.type != ProductionUwbEventType::SessionFault) return UwbEventPublish::Ignored;
        if (count_ == States) {
            ++state_overflows;
            return UwbEventPublish::StateOverflow;
        }
        states_[tail_] = event;
        tail_ = static_cast<uint8_t>((tail_ + 1U) % States);
        ++count_;
        if (count_ > state_high_water) state_high_water = count_;
        return UwbEventPublish::Queued;
    }

    bool take(ProductionUwbEvent &out) {
        CryptoProvider::secureZero(&out, sizeof(out));
        if (count_ != 0) {
            out = states_[head_];
            CryptoProvider::secureZero(&states_[head_], sizeof(states_[head_]));
            head_ = static_cast<uint8_t>((head_ + 1U) % States);
            --count_;
            return true;
        }
        for (size_t offset = 0; offset < Records; ++offset) {
            const uint8_t index = static_cast<uint8_t>((next_ + offset) % Records);
            if (!pending_[index]) continue;
            out = samples_[index];
            CryptoProvider::secureZero(&samples_[index], sizeof(samples_[index]));
            pending_[index] = false;
            next_ = static_cast<uint8_t>((index + 1U) % Records);
            return true;
        }
        return false;
    }

    void clear() {
        CryptoProvider::secureZero(states_, sizeof(states_));
        CryptoProvider::secureZero(samples_, sizeof(samples_));
        CryptoProvider::secureZero(pending_, sizeof(pending_));
        head_ = tail_ = count_ = next_ = 0;
    }

    // Cumulative non-sensitive counters survive scrubbing of private events.
    uint32_t samples_replaced = 0;
    uint32_t state_overflows = 0;
    uint32_t state_high_water = 0;
private:
    ProductionUwbEvent states_[States]{};
    ProductionUwbEvent samples_[Records]{};
    bool pending_[Records]{};
    uint8_t head_ = 0, tail_ = 0, count_ = 0, next_ = 0;
};

}} // namespace rangelink::production
