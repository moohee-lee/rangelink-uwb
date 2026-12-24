package com.astrix.rangelink.uwb

import androidx.core.uwb.RangingCapabilities
import androidx.core.uwb.RangingControleeParameters
import androidx.core.uwb.RangingParameters
import androidx.core.uwb.RangingResult
import androidx.core.uwb.UwbAddress
import androidx.core.uwb.UwbComplexChannel
import androidx.core.uwb.UwbControllerSessionScope
import com.astrix.rangelink.domain.OpaqueUwbAddress
import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ProductionUwbOfferValidatorTest {
    @Test
    fun freshAuthenticatedStartSurvivesClockOffsetWithoutAcceptingLateResponses() {
        val fixture = fixture(2, 2)
        val offer = fixture.offer.copy(expiresAtEpochMillis = NOW - 12_500 + 30_000)
        val start = fixture.start.copy(startDeadlineEpochMillis = NOW - 12_500 + 220 + 5_000)
        assertEquals(UwbOfferRejection.EXPIRED, ProductionUwbOfferValidator.validate(
            fixture.reservation, fixture.expected, offer, start, NOW,
        ))
        val times = RangingRequestTimes(1_000, 1_200)
        val boundedNow = requireNotNull(times.upperBoardEpochMillis(
            offer.expiresAtEpochMillis, start.startDeadlineEpochMillis, 1_300,
        ))
        assertNull(ProductionUwbOfferValidator.validate(
            fixture.reservation, fixture.expected, offer, start, boundedNow,
        ))
        assertEquals(UwbOfferRejection.START_MISMATCH, ProductionUwbOfferValidator.validate(
            fixture.reservation, fixture.expected, offer,
            start.copy(offerHash = ByteArray(32) { 9 }), boundedNow,
        ))
        assertNull(times.upperBoardEpochMillis(
            offer.expiresAtEpochMillis, start.startDeadlineEpochMillis, 6_200,
        ))
    }

    @Test
    fun acceptsOpaqueTwoAndEightByteAddressCombinations() {
        for (phoneLength in listOf(2, 8)) {
            for (boardLength in listOf(2, 8)) {
                val fixture = fixture(phoneLength, boardLength)
                assertNull(
                    ProductionUwbOfferValidator.validate(
                        fixture.reservation,
                        fixture.expected,
                        fixture.offer,
                        fixture.start,
                        NOW,
                    ),
                )
            }
        }
    }

    @Test
    fun rejectsTamperedCredentialAndStartHash() {
        val fixture = fixture(8, 2)
        assertEquals(
            UwbOfferRejection.STALE_CREDENTIAL,
            ProductionUwbOfferValidator.validate(
                fixture.reservation,
                fixture.expected,
                fixture.offer.copy(credentialGeneration = 8),
                fixture.start,
                NOW,
            ),
        )
        assertEquals(
            UwbOfferRejection.START_MISMATCH,
            ProductionUwbOfferValidator.validate(
                fixture.reservation,
                fixture.expected,
                fixture.offer,
                fixture.start.copy(offerHash = ByteArray(32) { 9 }),
                NOW,
            ),
        )
    }

    @Test
    fun rejectsExpiredOrAllZeroSessionMaterial() {
        val fixture = fixture(2, 8)
        assertEquals(
            UwbOfferRejection.EXPIRED,
            ProductionUwbOfferValidator.validate(
                fixture.reservation,
                fixture.expected,
                fixture.offer.copy(expiresAtEpochMillis = NOW),
                fixture.start,
                NOW,
            ),
        )
        assertEquals(
            UwbOfferRejection.INVALID_SESSION_MATERIAL,
            ProductionUwbOfferValidator.validate(
                fixture.reservation,
                fixture.expected,
                fixture.offer.copy(provisionedSessionKey = ByteArray(16)),
                fixture.start,
                NOW,
            ),
        )
    }

    @Test
    fun sessionMaterialCannotBeReusedAndRotatedMaterialIsAccepted() {
        val guard = FreshSessionMaterialGuard()
        val first = fixture(2, 2).offer
        assertEquals(true, guard.accept(first))
        assertEquals(false, guard.accept(first.copy()))
        assertEquals(true, guard.accept(first.copy(sessionId = first.sessionId + 1)))
        assertEquals(true, guard.accept(first.copy(sessionNonce = ByteArray(32) { 8 })))
        assertEquals(true, guard.accept(first.copy(provisionedSessionKey = ByteArray(16) { 9 })))
    }

    private fun fixture(phoneLength: Int, boardLength: Int): Fixture {
        val phone = requireNotNull(OpaqueUwbAddress.from(ByteArray(phoneLength) { (it + 1).toByte() }))
        val board = requireNotNull(OpaqueUwbAddress.from(ByteArray(boardLength) { (it + 20).toByte() }))
        val scope = FakeControllerScope(phone.copyBytes(), UwbComplexChannel(9, 11))
        val reservation = ReservedControllerScope(
            scope,
            LocalUwbProposal(ByteArray(32) { 3 }, phone, 9, 11),
        )
        val expected = ExpectedRegistration(ByteArray(16) { 1 }, ByteArray(16) { 2 }, 7)
        val hash = ByteArray(32) { 4 }
        val handle = ByteArray(16) { 5 }
        val offer = AuthenticatedSessionOffer(
            deviceId = expected.deviceId.copyOf(),
            registrationId = expected.registrationId.copyOf(),
            credentialGeneration = 7,
            sessionHandle = handle,
            sessionNonce = ByteArray(32) { 6 },
            sessionId = 42,
            subSessionId = 0,
            phoneAddress = phone,
            boardAddress = board,
            channel = 9,
            preambleIndex = 11,
            slotDurationRstu = 2400,
            firaProfile = ProductionProtocolV2.Fira.PROFILE,
            firaConfiguration = ProductionProtocolV2.Fira.CONFIG_NAME,
            androidxConfigId = ProductionProtocolV2.Fira.ANDROIDX_CONFIG_ID,
            stsMode = AndroidProductionUwbController.PROVISIONED_STS_MODE,
            provisionedSessionKey = ByteArray(16) { 7 },
            expiresAtEpochMillis = NOW + 10_000,
            offerHash = hash,
            hashAuthenticated = true,
        )
        val start = AuthenticatedSessionStart(
            sessionHandle = handle.copyOf(),
            offerHash = hash.copyOf(),
            credentialGeneration = 7,
            startGeneration = 1,
            startDeadlineEpochMillis = NOW + 5_000,
            authenticated = true,
        )
        return Fixture(reservation, expected, offer, start)
    }

    private data class Fixture(
        val reservation: ReservedControllerScope,
        val expected: ExpectedRegistration,
        val offer: AuthenticatedSessionOffer,
        val start: AuthenticatedSessionStart,
    )

    private class FakeControllerScope(
        address: ByteArray,
        override val uwbComplexChannel: UwbComplexChannel,
    ) : UwbControllerSessionScope {
        override val localAddress = UwbAddress(address)
        override val rangingCapabilities = RangingCapabilities(
            true,
            false,
            false,
            100,
            setOf(9),
            emptySet(),
            setOf(RangingParameters.CONFIG_PROVISIONED_UNICAST_DS_TWR),
            setOf(2),
            setOf(RangingParameters.RANGING_UPDATE_RATE_AUTOMATIC),
            false,
            true,
        )

        override fun prepareSession(parameters: RangingParameters): Flow<RangingResult> = emptyFlow()
        override suspend fun addControlee(address: UwbAddress) = Unit
        override suspend fun addControlee(
            address: UwbAddress,
            parameters: RangingControleeParameters,
        ) = Unit
        override suspend fun removeControlee(address: UwbAddress) = Unit
        override suspend fun reconfigureRangingInterval(intervalSkipCount: Int) = Unit
        override suspend fun reconfigureRangeDataNtf(
            configType: Int,
            proximityNear: Int,
            proximityFar: Int,
        ) = Unit
    }

    private companion object {
        const val NOW = 1_700_000_000_000L
    }
}
