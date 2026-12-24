package com.astrix.rangelink.legacy

/** Known-good controller/initiator fixture; never used by production variants. */
object LegacyCh9P11InteropFixture {
    const val SESSION_ID: Int = 0x12345678
    const val CHANNEL: Int = 9
    const val PREAMBLE_INDEX: Int = 11
    const val SLOT_DURATION_RSTU: Int = 2400

    val PHONE_ADDRESS: ByteArray = byteArrayOf(0x57, 0xD5.toByte())
    val BOARD_ADDRESS: ByteArray = byteArrayOf(0x02, 0x00)
    val EXPECTED_SESSION_PACKET: ByteArray = byteArrayOf(
        0x01,
        0x12, 0x34, 0x56, 0x78,
        0x57, 0xD5.toByte(),
        0x02, 0x00,
        0x09, 0x0B,
        0x07, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x09, 0x60,
    )
}
