package com.astrix.rangelink.legacy

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Exact version-one codec retained only for isolated interoperability regression testing. */
object LegacyV1OobProtocol {
    const val VERSION: Byte = 1
    const val SESSION_PACKET_SIZE = 21
    const val TELEMETRY_PACKET_SIZE = 20
    const val COMMAND_STOP: Byte = 0
    const val COMMAND_START: Byte = 1
    const val COMMAND_RESET_COUNTERS: Byte = 2

    val STATIC_STS_KEY_INFO = byteArrayOf(
        0x07, 0x08,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    )

    fun staticStsKeyInfo(reverseVendorId: Boolean): ByteArray =
        STATIC_STS_KEY_INFO.copyOf().also { keyInfo ->
            if (reverseVendorId) {
                val first = keyInfo[0]
                keyInfo[0] = keyInfo[1]
                keyInfo[1] = first
            }
        }

    data class BoardInfo(
        val address: ByteArray,
        val channel: Int,
        val preambleIndex: Int,
        val staticStsSupported: Boolean,
    ) {
        val addressText: String
            get() = address.joinToString(":") { "%02X".format(it.toInt() and 0xff) }
    }

    data class Telemetry(
        val state: Int,
        val cperr: Boolean,
        val stsQuality: Int,
        val rimCount: Long,
        val responseCount: Long,
        val finalCount: Long,
        val boardDistanceMm: Int,
    )

    fun decodeBoardInfo(value: ByteArray): BoardInfo {
        require(value.size >= 8) { "Legacy board info must contain 8 bytes" }
        require(value[0] == VERSION) { "Unsupported legacy protocol ${value[0]}" }
        require(value[1].toInt() == 2) { "Legacy fixture requires a 2-byte UWB address" }
        return BoardInfo(
            address = byteArrayOf(value[2], value[3]),
            staticStsSupported = value[4].toInt() and 0x01 != 0,
            channel = value[5].toInt() and 0xff,
            preambleIndex = value[6].toInt() and 0xff,
        )
    }

    fun encodeSession(
        sessionId: Int,
        phoneAddress: ByteArray,
        boardAddress: ByteArray,
        channel: Int,
        preambleIndex: Int,
        keyInfo: ByteArray = STATIC_STS_KEY_INFO,
        slotDurationRstu: Int = 2400,
    ): ByteArray {
        require(phoneAddress.size == 2) { "Legacy fixture requires a 2-byte phone address" }
        require(boardAddress.size == 2) { "Legacy fixture requires a 2-byte board address" }
        require(keyInfo.size == 8) { "Legacy key info must be 8 bytes" }
        require(channel == 5 || channel == 9) { "Unsupported legacy channel $channel" }
        require(slotDurationRstu in 1..0xffff)

        return ByteBuffer.allocate(SESSION_PACKET_SIZE).order(ByteOrder.BIG_ENDIAN).apply {
            put(VERSION)
            putInt(sessionId)
            put(phoneAddress)
            put(boardAddress)
            put(channel.toByte())
            put(preambleIndex.toByte())
            put(keyInfo)
            putShort(slotDurationRstu.toShort())
        }.array()
    }

    fun decodeTelemetry(value: ByteArray): Telemetry {
        require(value.size >= TELEMETRY_PACKET_SIZE) {
            "Legacy telemetry must contain $TELEMETRY_PACKET_SIZE bytes"
        }
        require(value[0] == VERSION) { "Unsupported legacy telemetry ${value[0]}" }
        val buffer = ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN)
        buffer.position(4)
        return Telemetry(
            state = value[1].toInt() and 0xff,
            cperr = value[2].toInt() and 0x01 != 0,
            stsQuality = value[3].toInt(),
            rimCount = buffer.int.toLong() and 0xffffffffL,
            responseCount = buffer.int.toLong() and 0xffffffffL,
            finalCount = buffer.int.toLong() and 0xffffffffL,
            boardDistanceMm = buffer.int,
        )
    }
}
