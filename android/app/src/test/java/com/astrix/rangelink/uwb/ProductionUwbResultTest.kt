package com.astrix.rangelink.uwb

import androidx.core.uwb.RangingMeasurement
import androidx.core.uwb.RangingPosition
import androidx.core.uwb.RangingResult
import androidx.core.uwb.UwbAddress
import androidx.core.uwb.UwbDevice
import org.junit.Assert.assertEquals
import org.junit.Test

class ProductionUwbResultTest {
    private val peer = UwbDevice(UwbAddress(byteArrayOf(1, 2)))

    private fun position(distance: Float?) = RangingResult.RangingResultPosition(
        peer, RangingPosition(distance?.let(::RangingMeasurement), null, null, 1L),
    )

    @Test fun preservesSignedMeasurementsAndSeparatesMissingValuesFromSessionFailure() {
        for (distance in listOf(null, Float.NaN, Float.POSITIVE_INFINITY)) {
            assertEquals(UwbSessionEvent.MeasurementUnavailable, position(distance).toSessionEvent())
        }
        for (distance in listOf(-0.08f, -0.03f, -1.5f)) {
            assertEquals(UwbSessionEvent.Distance(distance.toDouble()), position(distance).toSessionEvent())
        }
        assertEquals(UwbSessionEvent.Distance(0.0), position(0.0f).toSessionEvent())
        assertEquals(UwbSessionEvent.Distance(0.5), position(0.5f).toSessionEvent())
    }

    @Test fun realPlatformFailuresAndPeerDisconnectionKeepTheirTerminalReasons() {
        val reason = RangingResult.RANGING_FAILURE_REASON_STOPPED_BY_PEER
        assertEquals(UwbSessionEvent.Failed(reason),
            RangingResult.RangingResultFailure(peer, reason).toSessionEvent())
        assertEquals(UwbSessionEvent.PeerDisconnected(reason),
            RangingResult.RangingResultPeerDisconnected(peer, reason).toSessionEvent())
    }
}
