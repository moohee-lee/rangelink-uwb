package com.astrix.rangelink.protocolv2

import java.util.Random
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class DeterministicCborTest {
    @Test
    fun canonicalMapEncodingIsStable() {
        val value = CborValue.MapValue.of(
            2 to CborValue.Bytes(byteArrayOf(0xff.toByte())),
            0 to CborValue.Unsigned(1uL),
            1 to CborValue.Text("é"),
        )
        val encoded = DeterministicCbor.encode(value)

        assertEquals("a300010162c3a90241ff", encoded.toHex())
        assertEquals(value, DeterministicCbor.decode(encoded))
    }

    @Test
    fun unsignedAndNegativeBoundariesRoundTrip() {
        val value = CborValue.ListValue(
            CborValue.Unsigned(23uL),
            CborValue.Unsigned(24uL),
            CborValue.Unsigned(0xffuL),
            CborValue.Unsigned(0x100uL),
            CborValue.Unsigned(UInt.MAX_VALUE.toULong()),
            CborValue.Unsigned(ULong.MAX_VALUE),
            CborValue.Negative(-1),
            CborValue.Negative(Long.MIN_VALUE),
        )
        assertEquals(value, DeterministicCbor.decode(DeterministicCbor.encode(value)))
    }

    @Test
    fun nonCanonicalDuplicateUnorderedInvalidTextAndTrailingDataAreRejected() {
        val cases = listOf(
            byteArrayOf(0x18, 0x17),
            byteArrayOf(0xa2.toByte(), 0x01, 0x00, 0x00, 0x00),
            byteArrayOf(0xa2.toByte(), 0x00, 0x00, 0x00, 0x01),
            byteArrayOf(0x61, 0xff.toByte()),
            byteArrayOf(0x63, 0x65, 0xcc.toByte(), 0x81.toByte()),
            byteArrayOf(0x9f.toByte(), 0xff.toByte()),
            byteArrayOf(0x00, 0x00),
        )
        cases.forEach {
            assertThrows(ProtocolV2Exception::class.java) { DeterministicCbor.decode(it) }
        }
    }

    @Test
    fun encoderRejectsNonNfcAndInvalidSurrogateText() {
        assertThrows(ProtocolV2Exception::class.java) {
            DeterministicCbor.encode(CborValue.Text("e\u0301"))
        }
        assertThrows(ProtocolV2Exception::class.java) {
            DeterministicCbor.encode(CborValue.Text("bad\uD800"))
        }
    }

    @Test
    fun deterministicRandomTreesRoundTrip() {
        val random = Random(0x5557)
        repeat(500) {
            val original = randomValue(random, depth = 0)
            val encoded = DeterministicCbor.encode(original)
            val decoded = DeterministicCbor.decode(encoded)
            assertEquals(original, decoded)
            assertArrayEquals(encoded, DeterministicCbor.encode(decoded))
        }
    }

    private fun randomValue(random: Random, depth: Int): CborValue {
        val kind = if (depth >= 3) random.nextInt(6) else random.nextInt(8)
        return when (kind) {
            0 -> CborValue.Unsigned(random.nextLong().toULong())
            1 -> CborValue.Negative(-1L - (random.nextLong() and Long.MAX_VALUE))
            2 -> CborValue.Bytes(ByteArray(random.nextInt(16)).also(random::nextBytes))
            3 -> CborValue.Text(listOf("alpha", "한글", "Café", "👩‍👩‍👧")[random.nextInt(4)])
            4 -> CborValue.Bool(random.nextBoolean())
            5 -> CborValue.Null
            6 -> CborValue.ListValue(List(random.nextInt(5)) { randomValue(random, depth + 1) })
            else -> {
                val keys = (0 until random.nextInt(5)).map { random.nextInt(32).toULong() }.toSet()
                CborValue.MapValue.of(keys.associateWith { randomValue(random, depth + 1) })
            }
        }
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
