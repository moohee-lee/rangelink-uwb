package com.astrix.rangelink.service

import com.astrix.rangelink.secure.PhoneProtocolCapabilities
import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import org.junit.Assert.assertEquals
import org.junit.Test

class RangingCapabilityGateTest {
    @Test
    fun identicalProductionSnapshotAllowsRanging() {
        val capabilities = productionCapabilities()

        assertEquals(
            RangingCapabilityGate.Decision.ALLOW,
            RangingCapabilityGate.evaluate(capabilities, capabilities.copy()),
        )
    }

    @Test
    fun latePermissionGrantRequiresFreshSecureHandshake() {
        assertEquals(
            RangingCapabilityGate.Decision.RENEGOTIATE,
            RangingCapabilityGate.evaluate(noUwbCapabilities(), productionCapabilities()),
        )
    }

    @Test
    fun runtimeCapabilityChangeCannotReuseStaleSecureSession() {
        val negotiated = productionCapabilities()
        val changed = negotiated.copy(channels = setOf(5))

        assertEquals(
            RangingCapabilityGate.Decision.RENEGOTIATE,
            RangingCapabilityGate.evaluate(negotiated, changed),
        )
    }

    @Test
    fun permissionRevokeFailsClosedWithoutReconnectLoop() {
        assertEquals(
            RangingCapabilityGate.Decision.UNAVAILABLE,
            RangingCapabilityGate.evaluate(productionCapabilities(), noUwbCapabilities()),
        )
    }

    private fun productionCapabilities() = PhoneProtocolCapabilities(
        uwbSupported = true,
        provisionedStsSupported = true,
        addressLengths = setOf(2, 8),
        configIds = setOf(ProductionProtocolV2.Fira.ANDROIDX_CONFIG_ID),
        channels = setOf(5, 9),
        preambleIndexes = emptySet(),
        slotDurationsMillis = setOf(2),
        backgroundRangingSupported = false,
    )

    private fun noUwbCapabilities() = PhoneProtocolCapabilities(
        uwbSupported = false,
        provisionedStsSupported = false,
        addressLengths = emptySet(),
        configIds = emptySet(),
        channels = emptySet(),
        preambleIndexes = emptySet(),
        slotDurationsMillis = emptySet(),
        backgroundRangingSupported = false,
    )
}
