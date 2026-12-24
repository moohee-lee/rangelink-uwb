package com.astrix.rangelink.secure

import androidx.core.uwb.RangingParameters
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PhoneProtocolCapabilitiesTest {
    @Test
    fun productionEligibilityIsCapabilityBasedAndAllowsDeferredPreamble() {
        val capable = PhoneProtocolCapabilities(
            uwbSupported = true,
            provisionedStsSupported = true,
            addressLengths = setOf(2),
            configIds = setOf(RangingParameters.CONFIG_PROVISIONED_UNICAST_DS_TWR),
            channels = setOf(9),
            preambleIndexes = emptySet(),
            slotDurationsMillis = setOf(2),
            backgroundRangingSupported = false,
        )

        assertTrue(capable.supportsProductionRanging())
        assertFalse(capable.copy(uwbSupported = false).supportsProductionRanging())
        assertFalse(capable.copy(provisionedStsSupported = false).supportsProductionRanging())
        assertFalse(capable.copy(configIds = emptySet()).supportsProductionRanging())
        assertFalse(capable.copy(channels = setOf(7)).supportsProductionRanging())
        assertFalse(capable.copy(slotDurationsMillis = setOf(1)).supportsProductionRanging())
    }
}
