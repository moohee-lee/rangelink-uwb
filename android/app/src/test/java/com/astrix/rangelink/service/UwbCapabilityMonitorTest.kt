package com.astrix.rangelink.service

import com.astrix.rangelink.secure.PhoneProtocolCapabilities
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class UwbCapabilityMonitorTest {
    @Test
    fun emitsOnlyChangesAndHasOneOwner() = runTest {
        var current = capabilities(true)
        val observed = mutableListOf<PhoneProtocolCapabilities>()
        val monitor = UwbCapabilityMonitor(this, { current }, intervalMillis = 250)
        assertTrue(monitor.start { observed += it })
        assertFalse(monitor.start { observed += it })
        advanceTimeBy(251)
        assertTrue(observed.isEmpty())
        current = capabilities(false)
        advanceTimeBy(251)
        assertEquals(listOf(current), observed)
        monitor.stop()
        advanceUntilIdle()
    }

    private fun capabilities(enabled: Boolean) = PhoneProtocolCapabilities(
        uwbSupported = enabled,
        provisionedStsSupported = enabled,
        addressLengths = if (enabled) setOf(2) else emptySet(),
        configIds = if (enabled) setOf(4) else emptySet(),
        channels = if (enabled) setOf(9) else emptySet(),
        preambleIndexes = emptySet(),
        slotDurationsMillis = if (enabled) setOf(2) else emptySet(),
        backgroundRangingSupported = enabled,
    )
}
