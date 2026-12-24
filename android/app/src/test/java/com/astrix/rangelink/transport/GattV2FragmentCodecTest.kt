package com.astrix.rangelink.transport

import com.astrix.rangelink.protocolv2.ProtocolV2Fixtures
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

class GattV2FragmentCodecTest {
    @Test
    fun controlAndTelemetryTransfersCanBeInterleavedIndependently() {
        val control = GattV2FragmentCodec(clockMillis = { 1_000L })
        val telemetry = GattV2FragmentCodec(clockMillis = { 1_000L })
        val controlRecord = ProtocolV2Fixtures.bytes(83, 0x10)
        val telemetryRecord = ProtocolV2Fixtures.bytes(71, 0x60)
        val controlFragments = control.fragment(controlRecord, transferId = 7, mtu = 23)
        val telemetryFragments = telemetry.fragment(telemetryRecord, transferId = 7, mtu = 23)

        val controlResults = ArrayList<ByteArray>()
        val telemetryResults = ArrayList<ByteArray>()
        val maximum = maxOf(controlFragments.size, telemetryFragments.size)
        repeat(maximum) { index ->
            if (index < controlFragments.size) {
                control.accept(controlFragments[index])?.let(controlResults::add)
            }
            if (index < telemetryFragments.size) {
                telemetry.accept(telemetryFragments[index])?.let(telemetryResults::add)
            }
        }

        assertArrayEquals(controlRecord, controlResults.single())
        assertArrayEquals(telemetryRecord, telemetryResults.single())
        assertNull(control.accept(control.fragment(ByteArray(40), 8, 23).first()))
        control.reset()
    }
}
