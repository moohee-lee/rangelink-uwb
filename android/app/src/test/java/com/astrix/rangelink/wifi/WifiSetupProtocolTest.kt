package com.astrix.rangelink.wifi

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class WifiSetupProtocolTest {
    @Test
    fun sessionAndSafeStatusAreStrict() {
        val board = "00112233445566778899aabbccddeeff"
        val token = "11".repeat(32)
        val session = WifiSetupProtocol.parseSession(
            "{\"schema\":1,\"boardId\":\"$board\",\"csrf\":\"$token\"}",
        )
        assertArrayEquals(hex(board), session?.boardId)
        assertArrayEquals(hex(token), session?.csrf)
        assertEquals(
            WifiSetupStatusResponse("FAILED", "AUTH_FAILED"),
            WifiSetupProtocol.parseStatus(
                "{\"schema\":1,\"status\":\"FAILED\",\"failure\":\"AUTH_FAILED\"}",
            ),
        )
        assertNull(
            WifiSetupProtocol.parseStatus(
                "{\"schema\":1,\"status\":\"FAILED\",\"failure\":\"raw driver 201\"}",
            ),
        )
    }

    @Test
    fun sessionParserRejectsMalformedOrExtendedObjectsWithoutRegexInitialization() {
        val board = "00112233445566778899aabbccddeeff"
        val token = "11".repeat(32)
        val valid = "{\"schema\":1,\"boardId\":\"$board\",\"csrf\":\"$token\"}"

        assertNull(WifiSetupProtocol.parseSession(" $valid"))
        assertNull(WifiSetupProtocol.parseSession(valid.dropLast(1) + ",\"extra\":1}"))
        assertNull(WifiSetupProtocol.parseSession(valid.replace(board, board.uppercase())))
        assertNull(WifiSetupProtocol.parseSession(valid.replace("\"csrf\"", "\"token\"")))
        assertNull(
            WifiSetupProtocol.parseStatus(
                "{\"schema\":1,\"failure\":\"NONE\",\"status\":\"CONNECTED\"}",
            ),
        )
    }

    @Test
    fun submissionUsesBoundedHexWithoutLoggingSecrets() {
        assertEquals(
            "ssid=486f6d65&psk=70c3a47373",
            WifiSetupProtocol.encodeSubmission("Home", "päss").toString(Charsets.US_ASCII),
        )
    }

    private fun hex(value: String): ByteArray = ByteArray(value.length / 2) { index ->
        value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }
}
