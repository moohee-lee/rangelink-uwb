#include "rangelink_production/uwb_round.h"

#include <limits.h>

namespace rangelink {
namespace production {

bool pstsIndexForRoundSlot(
    uint32_t phy_sts_index_init,
    uint32_t round_index,
    uint8_t slot_index,
    uint32_t &output
) {
    output = 0;
    if (phy_sts_index_init == 0 || slot_index >= kProductionUwbSlotsPerRound) {
        return false;
    }
    const uint64_t absolute_slot =
        static_cast<uint64_t>(round_index) * kProductionUwbSlotsPerRound +
        slot_index;
    if (absolute_slot > UINT32_MAX - phy_sts_index_init) return false;
    output = phy_sts_index_init + static_cast<uint32_t>(absolute_slot);
    return true;
}

bool calculateDeferredDsTwrTofRctu(
    uint32_t remote_round_trip_rctu,
    uint32_t remote_reply_rctu,
    uint32_t local_reply_rctu,
    uint32_t local_round_trip_rctu,
    int32_t &output
) {
    output = 0;
    constexpr uint32_t kMaximumValidIntervalRctu = 1000000000U;
    if (remote_round_trip_rctu == 0 || remote_reply_rctu == 0 ||
        local_reply_rctu == 0 || local_round_trip_rctu == 0 ||
        remote_round_trip_rctu > kMaximumValidIntervalRctu ||
        remote_reply_rctu > kMaximumValidIntervalRctu ||
        local_reply_rctu > kMaximumValidIntervalRctu ||
        local_round_trip_rctu > kMaximumValidIntervalRctu) {
        return false;
    }
    const int64_t numerator =
        static_cast<int64_t>(remote_round_trip_rctu) * local_round_trip_rctu -
        static_cast<int64_t>(remote_reply_rctu) * local_reply_rctu;
    const int64_t denominator =
        static_cast<int64_t>(remote_round_trip_rctu) + local_round_trip_rctu +
        remote_reply_rctu + local_reply_rctu;
    if (denominator == 0) return false;
    const int64_t result = numerator / denominator;
    if (result < INT32_MIN || result > INT32_MAX) return false;
    output = static_cast<int32_t>(result);
    return true;
}

int32_t distanceMillimetersFromRctu(int32_t tof_rctu) {
    const int64_t distance =
        static_cast<int64_t>(tof_rctu) * INT64_C(299702547000) /
        INT64_C(63897600000);
    if (distance < INT32_MIN) return INT32_MIN;
    if (distance > INT32_MAX) return INT32_MAX;
    return static_cast<int32_t>(distance);
}

} // namespace production
} // namespace rangelink
