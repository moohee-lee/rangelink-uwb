package com.astrix.rangelink.recovery

import org.junit.Assert.*
import org.junit.Test

class BackgroundBatteryStateTest {
    @Test fun userRestrictionWinsOverACompanionOrDozeExemption() {
        assertEquals(BackgroundBatteryState.RESTRICTED, backgroundBatteryState(true, true))
        assertEquals(BackgroundBatteryState.RESTRICTED, backgroundBatteryState(true, null))
    }

    @Test fun exemptionRequiresBothPublicSignalsToBeKnown() {
        assertEquals(BackgroundBatteryState.EXEMPT, backgroundBatteryState(false, true))
        assertEquals(BackgroundBatteryState.UNKNOWN, backgroundBatteryState(null, true))
        assertEquals(BackgroundBatteryState.UNKNOWN, backgroundBatteryState(false, null))
    }

    @Test fun defaultOptimizationIsDistinguishedFromAUserRestriction() {
        assertEquals(BackgroundBatteryState.OPTIMIZED, backgroundBatteryState(false, false))
        assertTrue(BackgroundBatteryState.OPTIMIZED.needsAttention)
        assertTrue(BackgroundBatteryState.RESTRICTED.needsAttention)
        assertFalse(BackgroundBatteryState.EXEMPT.needsAttention)
        assertFalse(BackgroundBatteryState.UNKNOWN.needsAttention)
    }
}
