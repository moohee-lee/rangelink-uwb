package com.astrix.rangelink.secure

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class ProductionKeyScheduleTest {
    @Test
    fun frozenDirectionalScheduleMatchesIndependentOracle() {
        val secrets = ProductionKeySchedule.derive(
            ecdhSharedSecret = ByteArray(32) { it.toByte() },
            clientNonce = ByteArray(32) { (it + 32).toByte() },
            serverNonce = ByteArray(32) { (it + 64).toByte() },
            connectionId = hex("01020304"),
            helloTranscriptHash = ByteArray(32) { (it + 96).toByte() },
        )

        assertArrayEquals(
            hex("7e639981b2c539bcf2e84b3a2764791305105643eff9cc84aa85a493efebfdd2"),
            secrets.clientToServerWriteKey,
        )
        assertArrayEquals(
            hex("16b96c63f0376d6b95ba39669a45d323ed80210a9575ab729f5b525af9ed0652"),
            secrets.serverToClientWriteKey,
        )
        assertArrayEquals(
            hex("3d99bd98dd4bffe55523b996cffc8bf6"),
            secrets.secureChannelId,
        )
        assertFalse(secrets.clientToServerWriteKey.contentEquals(secrets.serverToClientWriteKey))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsWrongConnectionIdWidth() {
        ProductionKeySchedule.derive(
            ByteArray(32),
            ByteArray(32),
            ByteArray(32),
            ByteArray(3),
            ByteArray(32),
        )
    }

    private fun hex(value: String): ByteArray = ByteArray(value.length / 2) { index ->
        value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }
}
