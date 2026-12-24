#pragma once

#include <stdint.h>

namespace rangelink {
namespace production {

constexpr uint8_t kProductionUwbSlotsPerRound = 6;
// AndroidX Core UWB 1.0 config 4 + AUTOMATIC uses a 240ms block and 2ms
// slots, with round hopping enabled. This is the profile selected by
// AndroidProductionUwbController; it is not the six-slot round duration.
constexpr uint32_t kProductionUwbSlotsPerBlock = 120;
static_assert(kProductionUwbSlotsPerBlock % kProductionUwbSlotsPerRound == 0,
              "A production block must contain complete ranging rounds");
constexpr uint8_t kProductionUwbRimSlot = 1;
constexpr uint8_t kProductionUwbRrmSlot = 2;
constexpr uint8_t kProductionUwbRfmSlot = 3;
constexpr uint8_t kProductionUwbMeasurementSlot = 4;
constexpr uint8_t kProductionUwbResultSlot = 5;

bool pstsIndexForRoundSlot(
    uint32_t phy_sts_index_init,
    uint32_t round_index,
    uint8_t slot_index,
    uint32_t &output
);

bool calculateDeferredDsTwrTofRctu(
    uint32_t remote_round_trip_rctu,
    uint32_t remote_reply_rctu,
    uint32_t local_reply_rctu,
    uint32_t local_round_trip_rctu,
    int32_t &output
);

int32_t distanceMillimetersFromRctu(int32_t tof_rctu);

} // namespace production
} // namespace rangelink
