package com.astrix.rangelink.protocolv2

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SequenceIdempotencyCacheTest {
    @Test
    fun exactRetryReturnsDefensiveCachedResponse() {
        val cache = InboundSequenceCache(capacity = 4)
        val wireRecord = ProtocolV2Fixtures.bytes(64, 3)
        val result = cache.begin(1uL, wireRecord)
        assertTrue(result is InboundSequenceCache.BeginResult.New)
        val ticket = (result as InboundSequenceCache.BeginResult.New).ticket
        val response = byteArrayOf(9, 8, 7)
        cache.commit(ticket, response)
        response[0] = 0

        val duplicate = cache.begin(1uL, wireRecord)
            as InboundSequenceCache.BeginResult.Cached
        assertArrayEquals(byteArrayOf(9, 8, 7), duplicate.response())
        duplicate.response()[0] = 0
        assertArrayEquals(
            byteArrayOf(9, 8, 7),
            (cache.begin(1uL, wireRecord) as InboundSequenceCache.BeginResult.Cached)
                .response(),
        )
        assertEquals(2uL, cache.expectedSequence())
    }

    @Test
    fun gapsReplaysAndModifiedDuplicatesFailClosed() {
        val cache = InboundSequenceCache(capacity = 1)
        val firstWire = ProtocolV2Fixtures.bytes(64, 1)
        assertViolation(ProtocolViolation.OUT_OF_ORDER) {
            cache.begin(2uL, firstWire)
        }
        val first = cache.begin(1uL, firstWire) as InboundSequenceCache.BeginResult.New
        cache.commit(first.ticket, byteArrayOf(1))
        assertViolation(ProtocolViolation.IDEMPOTENCY_CONFLICT) {
            cache.begin(1uL, firstWire.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() })
        }

        val secondWire = ProtocolV2Fixtures.bytes(64, 2)
        val second = cache.begin(2uL, secondWire) as InboundSequenceCache.BeginResult.New
        cache.commit(second.ticket, byteArrayOf(2))
        assertViolation(ProtocolViolation.REPLAY) { cache.begin(1uL, firstWire) }
    }

    @Test
    fun inFlightDuplicateAndAbortAreDeterministic() {
        val cache = InboundSequenceCache()
        val wireRecord = ProtocolV2Fixtures.bytes(64, 1)
        val first = cache.begin(1uL, wireRecord) as InboundSequenceCache.BeginResult.New
        assertEquals(InboundSequenceCache.BeginResult.InFlight, cache.begin(1uL, wireRecord))
        assertViolation(ProtocolViolation.IDEMPOTENCY_CONFLICT) {
            cache.begin(1uL, wireRecord.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() })
        }
        cache.abort(first.ticket)
        assertTrue(cache.begin(1uL, wireRecord) is InboundSequenceCache.BeginResult.New)
    }

    @Test
    fun requestIdCacheRejectsConflictsAndEvictsOldest() {
        val cache = RequestIdempotencyCache(capacity = 1)
        val firstId = ProtocolV2Fixtures.bytes(16, 1)
        val firstHash = ProtocolCrypto.sha256(byteArrayOf(1))
        assertEquals(RequestIdempotencyCache.Lookup.Miss, cache.lookup(firstId, firstHash))
        cache.store(firstId, firstHash, byteArrayOf(7))
        assertArrayEquals(
            byteArrayOf(7),
            (cache.lookup(firstId, firstHash) as RequestIdempotencyCache.Lookup.Cached).response(),
        )
        assertViolation(ProtocolViolation.IDEMPOTENCY_CONFLICT) {
            cache.lookup(firstId, ProtocolCrypto.sha256(byteArrayOf(2)))
        }

        val secondId = ProtocolV2Fixtures.bytes(16, 2)
        val secondHash = ProtocolCrypto.sha256(byteArrayOf(2))
        cache.store(secondId, secondHash, byteArrayOf(8))
        assertEquals(RequestIdempotencyCache.Lookup.Miss, cache.lookup(firstId, firstHash))
    }

    @Test
    fun eightRegistrationRequestsRemainSeparatedAndReinstallHasNoInheritedCache() {
        val cache = RequestIdempotencyCache(capacity = 8)
        val tuples = (0 until 8).map { index ->
            val id = ProtocolV2Fixtures.bytes(16, index + 20)
            val hash = ProtocolCrypto.sha256(byteArrayOf(index.toByte()))
            cache.store(id, hash, byteArrayOf(index.toByte()))
            id to hash
        }
        tuples.forEachIndexed { index, (id, hash) ->
            assertArrayEquals(
                byteArrayOf(index.toByte()),
                (cache.lookup(id, hash) as RequestIdempotencyCache.Lookup.Cached).response(),
            )
        }

        val afterReinstall = RequestIdempotencyCache(capacity = 8)
        tuples.forEach { (id, hash) ->
            assertEquals(RequestIdempotencyCache.Lookup.Miss, afterReinstall.lookup(id, hash))
        }
    }

    private fun assertViolation(expected: ProtocolViolation, action: () -> Unit) {
        try {
            action()
            throw AssertionError("Expected $expected")
        } catch (error: ProtocolV2Exception) {
            assertEquals(expected, error.violation)
        }
    }
}
