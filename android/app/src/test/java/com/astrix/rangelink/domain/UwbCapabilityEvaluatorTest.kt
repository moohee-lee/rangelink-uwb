package com.astrix.rangelink.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UwbCapabilityEvaluatorTest {
    private val evaluator = UwbCapabilityEvaluator()

    @Test
    fun noUwbInstallIsSupportedWithoutPermission() {
        assertEquals(
            UwbSupportStatus.NotPresent,
            evaluator.evaluate(false, false, false, null),
        )
    }

    @Test
    fun distinguishesPermissionAndDisabledStates() {
        assertEquals(
            UwbSupportStatus.PermissionRequired,
            evaluator.evaluate(true, false, false, null),
        )
        assertEquals(
            UwbSupportStatus.Disabled,
            evaluator.evaluate(true, true, false, null),
        )
    }

    @Test
    fun productionRequiresProvisionedProfileAndSixteenByteKey() {
        val noProfile = capabilities().copy(supportedProfiles = emptySet())
        assertDiagnostic(noProfile, DiagnosticOnlyReason.PROVISIONED_UNICAST_NOT_SUPPORTED)

        val wrongKeyLength = capabilities().copy(supportedSessionKeyLengths = setOf(32))
        assertDiagnostic(wrongKeyLength, DiagnosticOnlyReason.SESSION_KEY_LENGTH_NOT_SUPPORTED)
    }

    @Test
    fun productionRequiresDistanceOpaqueSupportedAddressChannelAndTwoMillisecondSlot() {
        assertDiagnostic(
            capabilities().copy(distanceSupported = false),
            DiagnosticOnlyReason.DISTANCE_NOT_SUPPORTED,
        )
        assertDiagnostic(
            capabilities().copy(localAddress = null),
            DiagnosticOnlyReason.ADDRESS_LENGTH_NOT_SUPPORTED,
        )
        assertDiagnostic(
            capabilities().copy(supportedChannels = emptySet()),
            DiagnosticOnlyReason.CHANNEL_NOT_SUPPORTED,
        )
        assertDiagnostic(
            capabilities().copy(supportedSlotDurationsMillis = setOf(1)),
            DiagnosticOnlyReason.SLOT_DURATION_NOT_SUPPORTED,
        )
    }

    @Test
    fun acceptsOpaqueTwoAndEightByteAddressesWithoutEndianConversion() {
        listOf(2, 8).forEach { length ->
            val addressBytes = ByteArray(length) { it.toByte() }
            val result = evaluator.evaluate(
                true,
                true,
                true,
                capabilities().copy(localAddress = OpaqueUwbAddress.from(addressBytes)),
            )
            assertTrue(result is UwbSupportStatus.ProductionCapable)
            val profile = (result as UwbSupportStatus.ProductionCapable).profile
            assertEquals(length, profile.localAddress.size)
            assertTrue(profile.localAddress.copyBytes().contentEquals(addressBytes))
            assertEquals(16, profile.sessionKeyLength)
            assertEquals(SemanticRangingProfile.PROVISIONED_UNICAST_DS_TWR, profile.rangingProfile)
        }
    }

    @Test
    fun rejectsOtherAddressLengthsAtTheOpaqueBoundary() {
        assertEquals(null, OpaqueUwbAddress.from(ByteArray(0)))
        assertEquals(null, OpaqueUwbAddress.from(ByteArray(3)))
        assertEquals(null, OpaqueUwbAddress.from(ByteArray(16)))
    }

    private fun assertDiagnostic(
        capabilities: RuntimeUwbCapabilities,
        reason: DiagnosticOnlyReason,
    ) {
        assertEquals(
            UwbSupportStatus.DiagnosticOnly(reason),
            evaluator.evaluate(true, true, true, capabilities),
        )
    }

    private fun capabilities() = RuntimeUwbCapabilities(
        distanceSupported = true,
        supportedProfiles = setOf(SemanticRangingProfile.PROVISIONED_UNICAST_DS_TWR),
        supportedSessionKeyLengths = setOf(16),
        localAddress = OpaqueUwbAddress.from(byteArrayOf(0x01, 0x02)),
        supportedChannels = setOf(5, 9),
        supportedSlotDurationsMillis = setOf(1, 2),
        supportedUpdateRates = setOf(1, 2, 3),
        minimumRangingIntervalMillis = 120,
        backgroundRangingSupported = false,
    )
}
