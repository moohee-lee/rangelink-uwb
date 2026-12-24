#include "test_support.h"

#include "rangelink_production/uwb_round.h"

using namespace rangelink::production;

bool testProductionUwbRoundIndexesAndTof() {
    uint32_t index = 0;
    RL_CHECK(pstsIndexForRoundSlot(0x041F3BA0U, 0, kProductionUwbRimSlot, index));
    RL_CHECK_EQ(index, 0x041F3BA1U);
    RL_CHECK(pstsIndexForRoundSlot(
        0x041F3BA0U, 7, kProductionUwbMeasurementSlot, index));
    RL_CHECK_EQ(index, 0x041F3BCEU);
    RL_CHECK(!pstsIndexForRoundSlot(0, 0, kProductionUwbRimSlot, index));
    RL_CHECK(!pstsIndexForRoundSlot(
        UINT32_MAX - 2U, 1, kProductionUwbRimSlot, index));
    RL_CHECK(!pstsIndexForRoundSlot(
        1, 0, kProductionUwbSlotsPerRound, index));

    int32_t tof = 0;
    RL_CHECK(calculateDeferredDsTwrTofRctu(200, 100, 100, 200, tof));
    RL_CHECK_EQ(tof, 50);
    RL_CHECK_EQ(distanceMillimetersFromRctu(tof), 234);
    RL_CHECK(calculateDeferredDsTwrTofRctu(100, 200, 200, 100, tof));
    RL_CHECK_EQ(tof, -50);
    RL_CHECK_EQ(distanceMillimetersFromRctu(tof), -234);
    RL_CHECK(!calculateDeferredDsTwrTofRctu(0, 100, 100, 200, tof));
    RL_CHECK(!calculateDeferredDsTwrTofRctu(
        1000000001U, 100, 100, 200, tof));
    return true;
}
