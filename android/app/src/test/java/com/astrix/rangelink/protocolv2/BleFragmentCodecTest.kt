package com.astrix.rangelink.protocolv2

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test

class BleFragmentCodecTest {
    @Test
    fun minimumMtuFragmentsAndReassemblesMaximumRecord() {
        val record = ProtocolV2Fixtures.bytes(V2WireSpec.Fragment.MAX_RECORD_BYTES, 7)
        val fragments = BleFragmentCodec.fragment(record, 0x01020304, 23)

        assertEquals(512, fragments.size)
        assertEquals(0x55, fragments.first()[0].toInt() and 0xff)
        assertEquals(0x57, fragments.first()[1].toInt() and 0xff)
        assertEquals(0x01, fragments.first()[3].toInt() and 0xff)
        assertEquals(0x02, fragments.last()[3].toInt() and 0xff)
        assertEquals(listOf(1, 2, 3, 4), fragments.first().slice(4..7).map { it.toInt() and 0xff })

        var now = 100L
        val reassembler = BleFragmentReassembler(clockMs = { now })
        var result: BleFragmentReassembler.Result = BleFragmentReassembler.Result.InProgress
        fragments.forEach {
            result = reassembler.accept(it)
            now++
        }
        assertTrue(result is BleFragmentReassembler.Result.Complete)
        assertArrayEquals(record, (result as BleFragmentReassembler.Result.Complete).record())
    }

    @Test
    fun singleFragmentCarriesStartAndEnd() {
        val record = ProtocolV2Fixtures.bytes(36)
        val wire = BleFragmentCodec.fragment(record, 42, 128).single()
        val decoded = BleFragmentCodec.decode(wire)

        assertTrue(decoded.isStart)
        assertTrue(decoded.isEnd)
        assertEquals(0, decoded.offset)
        assertEquals(record.size, decoded.totalLength)
        assertArrayEquals(record, decoded.payload())
    }

    @Test
    fun malformedHeadersFlagsAndBoundsFailClosed() {
        val valid = BleFragmentCodec.fragment(ByteArray(36), 1, 64).first()
        val cases = listOf(
            valid.copyOf(11),
            valid.copyOf().also { it[0] = 0 },
            valid.copyOf().also { it[2] = 3 },
            valid.copyOf().also { it[3] = 0x08 },
            valid.copyOf().also { it[3] = (it[3].toInt() and V2WireSpec.Fragment.FLAG_START.inv()).toByte() },
            valid.copyOf().also { it.writeU16Be(10, 4097) },
            valid.copyOf().also { it.writeU16Be(8, 35) },
        )

        cases.forEach { wire ->
            assertThrows(ProtocolV2Exception::class.java) { BleFragmentCodec.decode(wire) }
        }
    }

    @Test
    fun outOfOrderMixedTransferTimeoutAndAbortAreHandled() {
        val record = ProtocolV2Fixtures.bytes(80)
        val fragments = BleFragmentCodec.fragment(record, 7, 23)
        var now = 0L
        val reassembler = BleFragmentReassembler(clockMs = { now })

        assertEquals(BleFragmentReassembler.Result.InProgress, reassembler.accept(fragments[0]))
        assertViolation(ProtocolViolation.OUT_OF_ORDER) { reassembler.accept(fragments[2]) }

        val otherStart = BleFragmentCodec.fragment(record, 8, 23).first()
        assertViolation(ProtocolViolation.OUT_OF_ORDER) { reassembler.accept(otherStart) }

        now = V2WireSpec.Fragment.REASSEMBLY_TIMEOUT_MS + 1
        assertViolation(ProtocolViolation.TIMEOUT) { reassembler.accept(fragments[1]) }

        now++
        assertEquals(BleFragmentReassembler.Result.InProgress, reassembler.accept(otherStart))
        val aborted = reassembler.accept(BleFragmentCodec.abort(8, record.size))
        assertEquals(BleFragmentReassembler.Result.Aborted(8), aborted)
    }

    @Test
    fun invalidMtuSizeAndAbortEncodingAreRejected() {
        assertThrows(ProtocolV2Exception::class.java) {
            BleFragmentCodec.fragment(ByteArray(1), 1, 22)
        }
        assertThrows(ProtocolV2Exception::class.java) {
            BleFragmentCodec.fragment(ByteArray(4097), 1, 23)
        }
        val abort = BleFragmentCodec.abort(99)
        assertTrue(BleFragmentCodec.decode(abort).isAbort)
        assertThrows(ProtocolV2Exception::class.java) {
            BleFragmentCodec.decode(abort + byteArrayOf(1))
        }
        val reassembler = BleFragmentReassembler(clockMs = { 0L })
        assertViolation(ProtocolViolation.OUT_OF_ORDER) { reassembler.accept(abort) }
    }

    @Test
    fun reassemblyTimeoutIsAHardDeadlineNotAnIdleTimeout() {
        val fragments = BleFragmentCodec.fragment(ProtocolV2Fixtures.bytes(80), 4, 23)
        var now = 0L
        val reassembler = BleFragmentReassembler(clockMs = { now })

        assertEquals(BleFragmentReassembler.Result.InProgress, reassembler.accept(fragments[0]))
        now = 4_000L
        assertEquals(BleFragmentReassembler.Result.InProgress, reassembler.accept(fragments[1]))
        now = V2WireSpec.Fragment.REASSEMBLY_TIMEOUT_MS + 1
        assertViolation(ProtocolViolation.TIMEOUT) { reassembler.accept(fragments[2]) }
    }

    @Test
    fun completedRecordStillReturnsDefensiveCopies() {
        val record = ProtocolV2Fixtures.bytes(36)
        val fragment = BleFragmentCodec.fragment(record, 5, 128).single()
        val result = BleFragmentReassembler(clockMs = { 0L }).accept(fragment)
            as BleFragmentReassembler.Result.Complete

        val first = result.record()
        first[0] = (first[0].toInt() xor 0xff).toByte()
        assertArrayEquals(record, result.record())
    }

    private fun assertViolation(expected: ProtocolViolation, action: () -> Unit) {
        val error = assertThrows(ProtocolV2Exception::class.java, action)
        assertEquals(expected, error.violation)
    }
}
