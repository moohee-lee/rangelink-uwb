package com.astrix.rangelink.legacy

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class LegacyV1OobProtocolTest {
    @Test
    fun genericSessionEncodingRemainsStable() {
        val encoded = LegacyV1OobProtocol.encodeSession(
            sessionId = LegacyCh9P11InteropFixture.SESSION_ID,
            phoneAddress = byteArrayOf(0x01, 0x00),
            boardAddress = byteArrayOf(0x02, 0x00),
            channel = 5,
            preambleIndex = 10,
        )

        assertEquals(LegacyV1OobProtocol.SESSION_PACKET_SIZE, encoded.size)
        assertArrayEquals(
            byteArrayOf(
                0x01,
                0x12, 0x34, 0x56, 0x78,
                0x01, 0x00,
                0x02, 0x00,
                0x05, 0x0A,
                0x07, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                0x09, 0x60,
            ),
            encoded,
        )
    }

    @Test
    fun legacyCh9P11InteropFixtureRemainsByteExact() {
        val encoded = LegacyV1OobProtocol.encodeSession(
            sessionId = LegacyCh9P11InteropFixture.SESSION_ID,
            phoneAddress = LegacyCh9P11InteropFixture.PHONE_ADDRESS,
            boardAddress = LegacyCh9P11InteropFixture.BOARD_ADDRESS,
            channel = LegacyCh9P11InteropFixture.CHANNEL,
            preambleIndex = LegacyCh9P11InteropFixture.PREAMBLE_INDEX,
        )

        assertArrayEquals(LegacyCh9P11InteropFixture.EXPECTED_SESSION_PACKET, encoded)
    }

    @Test
    fun legacyServiceIdentifiersRemainExact() {
        assertEquals("7a0a0001-7e6d-4f42-9a39-54b83f134001", LegacyV1BleOobClient.SERVICE_UUID.toString())
        assertEquals("7a0a0002-7e6d-4f42-9a39-54b83f134001", LegacyV1BleOobClient.BOARD_INFO_UUID.toString())
        assertEquals("7a0a0003-7e6d-4f42-9a39-54b83f134001", LegacyV1BleOobClient.SESSION_UUID.toString())
        assertEquals("7a0a0004-7e6d-4f42-9a39-54b83f134001", LegacyV1BleOobClient.COMMAND_UUID.toString())
        assertEquals("7a0a0005-7e6d-4f42-9a39-54b83f134001", LegacyV1BleOobClient.TELEMETRY_UUID.toString())
    }

    @Test
    fun unsupportedChannelIsRejectedBeforeTransportWrite() {
        assertThrows(IllegalArgumentException::class.java) {
            LegacyV1OobProtocol.encodeSession(
                sessionId = LegacyCh9P11InteropFixture.SESSION_ID,
                phoneAddress = byteArrayOf(0x01, 0x00),
                boardAddress = byteArrayOf(0x02, 0x00),
                channel = 7,
                preambleIndex = 11,
            )
        }
    }

    @Test
    fun telemetryUsesLittleEndianCounters() {
        val packet = byteArrayOf(
            1, 2, 1, 90,
            1, 0, 0, 0,
            2, 0, 0, 0,
            3, 0, 0, 0,
            0xD2.toByte(), 0x04, 0, 0,
        )
        val telemetry = LegacyV1OobProtocol.decodeTelemetry(packet)
        assertEquals(1, telemetry.rimCount)
        assertEquals(2, telemetry.responseCount)
        assertEquals(3, telemetry.finalCount)
        assertEquals(1234, telemetry.boardDistanceMm)
    }
}
