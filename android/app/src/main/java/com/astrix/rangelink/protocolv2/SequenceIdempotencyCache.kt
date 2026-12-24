package com.astrix.rangelink.protocolv2

import java.util.LinkedHashMap

/**
 * Enforces an exact next secure sequence and permits only byte-identical wire retries.
 * Request-ID/body idempotency is deliberately handled separately by [RequestIdempotencyCache].
 */
class InboundSequenceCache(
    initialSequence: ULong = V2WireSpec.Record.FIRST_SECURE_SEQUENCE,
    private val capacity: Int = 64,
) {
    sealed interface BeginResult {
        data class New(val ticket: Ticket) : BeginResult
        class Cached(response: ByteArray) : BeginResult {
            private val bytes = response.copyOf()
            fun response(): ByteArray = bytes.copyOf()
        }
        data object InFlight : BeginResult
    }

    class Ticket internal constructor(
        internal val generation: Long,
        internal val sequence: ULong,
        internal val wireRecord: ImmutableBytes,
    )

    private data class Pending(
        val ticket: Ticket,
    )

    private data class Completed(
        val wireRecord: ImmutableBytes,
        val response: ByteArray,
    )

    private val completed = LinkedHashMap<ULong, Completed>()
    private var nextSequence = initialSequence
    private var pending: Pending? = null
    private var generation = 0L
    private var exhausted = false

    init {
        require(initialSequence >= 1uL) { "Secure sequence must begin at one or later" }
        require(capacity > 0) { "Sequence cache capacity must be positive" }
    }

    @Synchronized
    fun begin(sequence: ULong, wireRecord: ByteArray): BeginResult {
        validateWireRecord(wireRecord)
        val wireKey = ImmutableBytes.of(wireRecord)

        if (sequence < nextSequence || exhausted) {
            val previous = completed[sequence]
                ?: protocolFailure(ProtocolViolation.REPLAY, "Secure sequence was already consumed")
            if (!ProtocolCrypto.constantTimeEquals(previous.wireRecord.copy(), wireRecord)) {
                protocolFailure(
                    ProtocolViolation.IDEMPOTENCY_CONFLICT,
                    "Secure sequence retry is not byte-identical",
                )
            }
            return BeginResult.Cached(previous.response)
        }
        if (sequence > nextSequence) {
            protocolFailure(ProtocolViolation.OUT_OF_ORDER, "Secure sequence contains a forward gap")
        }

        val current = pending
        if (current != null) {
            if (!ProtocolCrypto.constantTimeEquals(current.ticket.wireRecord.copy(), wireRecord)) {
                protocolFailure(
                    ProtocolViolation.IDEMPOTENCY_CONFLICT,
                    "In-flight secure sequence retry is not byte-identical",
                )
            }
            return BeginResult.InFlight
        }

        val ticket = Ticket(++generation, sequence, wireKey)
        pending = Pending(ticket)
        return BeginResult.New(ticket)
    }

    @Synchronized
    fun commit(ticket: Ticket, response: ByteArray) {
        val current = pending?.ticket
            ?: protocolFailure(ProtocolViolation.INVALID_STATE, "No secure sequence is in flight")
        if (current !== ticket || current.generation != ticket.generation) {
            protocolFailure(ProtocolViolation.INVALID_STATE, "Secure sequence ticket is stale")
        }
        completed[ticket.sequence] = Completed(
            wireRecord = ticket.wireRecord,
            response = response.copyOf(),
        )
        while (completed.size > capacity) {
            completed.remove(completed.entries.first().key)
        }
        pending = null
        if (nextSequence == ULong.MAX_VALUE) {
            exhausted = true
        } else {
            nextSequence++
        }
    }

    @Synchronized
    fun abort(ticket: Ticket) {
        if (pending?.ticket === ticket) pending = null
    }

    @Synchronized
    fun expectedSequence(): ULong = nextSequence

    private fun validateWireRecord(wireRecord: ByteArray) {
        if (wireRecord.isEmpty() || wireRecord.size > V2WireSpec.Fragment.MAX_RECORD_BYTES) {
            protocolFailure(ProtocolViolation.MALFORMED, "Wire record size is invalid")
        }
    }
}

/** Bounded request-ID cache for application idempotency across transport retries/reconnects. */
class RequestIdempotencyCache(
    private val capacity: Int = 64,
) {
    sealed interface Lookup {
        data object Miss : Lookup
        class Cached(response: ByteArray) : Lookup {
            private val bytes = response.copyOf()
            fun response(): ByteArray = bytes.copyOf()
        }
    }

    private data class Entry(val bodyHash: ImmutableBytes, val response: ByteArray)
    private val entries = LinkedHashMap<ImmutableBytes, Entry>()

    init {
        require(capacity > 0) { "Idempotency cache capacity must be positive" }
    }

    @Synchronized
    fun lookup(requestId: ByteArray, bodyHash: ByteArray): Lookup {
        validateTuple(requestId, bodyHash)
        val entry = entries[ImmutableBytes.of(requestId)] ?: return Lookup.Miss
        if (entry.bodyHash != ImmutableBytes.of(bodyHash)) {
            protocolFailure(
                ProtocolViolation.IDEMPOTENCY_CONFLICT,
                "Request ID was reused with different content",
            )
        }
        return Lookup.Cached(entry.response)
    }

    @Synchronized
    fun store(requestId: ByteArray, bodyHash: ByteArray, response: ByteArray) {
        validateTuple(requestId, bodyHash)
        val requestKey = ImmutableBytes.of(requestId)
        val hashKey = ImmutableBytes.of(bodyHash)
        val existing = entries[requestKey]
        if (existing != null) {
            if (existing.bodyHash != hashKey || !existing.response.contentEquals(response)) {
                protocolFailure(
                    ProtocolViolation.IDEMPOTENCY_CONFLICT,
                    "Idempotency result conflicts with an existing request",
                )
            }
            return
        }
        entries[requestKey] = Entry(hashKey, response.copyOf())
        while (entries.size > capacity) entries.remove(entries.entries.first().key)
    }

    private fun validateTuple(requestId: ByteArray, bodyHash: ByteArray) {
        if (requestId.size != V2WireSpec.Record.REQUEST_ID_BYTES) {
            protocolFailure(ProtocolViolation.MALFORMED, "Request ID must be 16 bytes")
        }
        if (bodyHash.size != ProtocolCrypto.SHA256_BYTES) {
            protocolFailure(ProtocolViolation.MALFORMED, "Body hash must be SHA-256")
        }
    }
}
