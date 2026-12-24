package com.astrix.rangelink.protocolv2

class BleFragment private constructor(
    val transferId: Long,
    val offset: Int,
    val totalLength: Int,
    val flags: Int,
    payload: ByteArray,
    copyPayload: Boolean,
) {
    private val payloadBytes = if (copyPayload) payload.copyOf() else payload

    val isStart: Boolean get() = flags and V2WireSpec.Fragment.FLAG_START != 0
    val isEnd: Boolean get() = flags and V2WireSpec.Fragment.FLAG_END != 0
    val isAbort: Boolean get() = flags and V2WireSpec.Fragment.FLAG_ABORT != 0

    fun payload(): ByteArray = payloadBytes.copyOf()
    internal fun payloadUnsafe(): ByteArray = payloadBytes

    companion object {
        internal fun validated(
            transferId: Long,
            offset: Int,
            totalLength: Int,
            flags: Int,
            payload: ByteArray,
        ): BleFragment = BleFragment(transferId, offset, totalLength, flags, payload, copyPayload = true)

        internal fun owned(
            transferId: Long,
            offset: Int,
            totalLength: Int,
            flags: Int,
            payload: ByteArray,
        ): BleFragment = BleFragment(transferId, offset, totalLength, flags, payload, copyPayload = false)
    }
}

object BleFragmentCodec {
    private const val ATT_PROTOCOL_OVERHEAD = 3

    fun fragment(record: ByteArray, transferId: Long, attMtu: Int): List<ByteArray> {
        if (record.isEmpty() || record.size > V2WireSpec.Fragment.MAX_RECORD_BYTES) {
            protocolFailure(
                ProtocolViolation.RESOURCE_LIMIT,
                "Record length must be in 1..${V2WireSpec.Fragment.MAX_RECORD_BYTES}",
            )
        }
        validateTransferId(transferId)
        if (attMtu < V2WireSpec.Fragment.MINIMUM_ATT_MTU) {
            protocolFailure(
                ProtocolViolation.RESOURCE_LIMIT,
                "ATT MTU must be at least ${V2WireSpec.Fragment.MINIMUM_ATT_MTU}",
            )
        }
        val payloadCapacity = attMtu - ATT_PROTOCOL_OVERHEAD - V2WireSpec.Fragment.HEADER_BYTES
        if (payloadCapacity <= 0) {
            protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "ATT MTU leaves no fragment payload")
        }

        val result = ArrayList<ByteArray>((record.size + payloadCapacity - 1) / payloadCapacity)
        var offset = 0
        while (offset < record.size) {
            val payloadLength = minOf(payloadCapacity, record.size - offset)
            var flags = 0
            if (offset == 0) flags = flags or V2WireSpec.Fragment.FLAG_START
            if (offset + payloadLength == record.size) flags = flags or V2WireSpec.Fragment.FLAG_END
            result += encode(
                transferId = transferId,
                offset = offset,
                totalLength = record.size,
                flags = flags,
                payload = record,
                payloadOffset = offset,
                payloadLength = payloadLength,
            )
            offset += payloadLength
        }
        return result
    }

    /** Encodes an explicit abort for an active transfer. A zero total length means unspecified. */
    fun abort(transferId: Long, totalLength: Int = 0): ByteArray {
        validateTransferId(transferId)
        if (totalLength !in 0..V2WireSpec.Fragment.MAX_RECORD_BYTES) {
            protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "Abort total length is invalid")
        }
        return encode(
            BleFragment.owned(
                transferId = transferId,
                offset = 0,
                totalLength = totalLength,
                flags = V2WireSpec.Fragment.FLAG_ABORT,
                payload = byteArrayOf(),
            ),
        )
    }

    fun decode(wire: ByteArray): BleFragment {
        if (wire.size < V2WireSpec.Fragment.HEADER_BYTES) {
            protocolFailure(ProtocolViolation.MALFORMED, "Fragment header is truncated")
        }
        if (wire.readU16Be(0) != V2WireSpec.MAGIC) {
            protocolFailure(ProtocolViolation.MALFORMED, "Fragment magic is invalid")
        }
        if ((wire[2].toInt() and 0xff) != V2WireSpec.MAJOR) {
            protocolFailure(ProtocolViolation.UNSUPPORTED_VERSION, "Fragment major version is unsupported")
        }

        val flags = wire[3].toInt() and 0xff
        if (flags and V2WireSpec.Fragment.KNOWN_FLAGS.inv() != 0) {
            protocolFailure(ProtocolViolation.MALFORMED, "Fragment contains unknown flags")
        }
        val transferId = wire.readU32Be(4)
        val offset = wire.readU16Be(8)
        val totalLength = wire.readU16Be(10)
        val payload = wire.copyOfRange(V2WireSpec.Fragment.HEADER_BYTES, wire.size)

        if (flags and V2WireSpec.Fragment.FLAG_ABORT != 0) {
            if (flags != V2WireSpec.Fragment.FLAG_ABORT || offset != 0 || payload.isNotEmpty()) {
                protocolFailure(ProtocolViolation.MALFORMED, "Abort fragment is malformed")
            }
            if (totalLength > V2WireSpec.Fragment.MAX_RECORD_BYTES) {
                protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "Abort total length exceeds the limit")
            }
            return BleFragment.owned(transferId, offset, totalLength, flags, payload)
        }

        if (flags == 0 && payload.isEmpty()) {
            protocolFailure(ProtocolViolation.MALFORMED, "Empty fragment is not allowed")
        }
        if (totalLength !in 1..V2WireSpec.Fragment.MAX_RECORD_BYTES) {
            protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "Fragment total length is invalid")
        }
        if (payload.isEmpty() || offset >= totalLength || payload.size > totalLength - offset) {
            protocolFailure(ProtocolViolation.MALFORMED, "Fragment payload bounds are invalid")
        }

        val startsAtZero = offset == 0
        val hasStart = flags and V2WireSpec.Fragment.FLAG_START != 0
        if (startsAtZero != hasStart) {
            protocolFailure(ProtocolViolation.MALFORMED, "START flag does not match offset")
        }
        val reachesEnd = offset + payload.size == totalLength
        val hasEnd = flags and V2WireSpec.Fragment.FLAG_END != 0
        if (reachesEnd != hasEnd) {
            protocolFailure(ProtocolViolation.MALFORMED, "END flag does not match payload bounds")
        }
        // payload is a fresh slice owned by this decoder; the fragment keeps it without recopying.
        return BleFragment.owned(transferId, offset, totalLength, flags, payload)
    }

    private fun encode(fragment: BleFragment): ByteArray {
        val payload = fragment.payloadUnsafe()
        return encode(
            transferId = fragment.transferId,
            offset = fragment.offset,
            totalLength = fragment.totalLength,
            flags = fragment.flags,
            payload = payload,
            payloadOffset = 0,
            payloadLength = payload.size,
        )
    }

    private fun encode(
        transferId: Long,
        offset: Int,
        totalLength: Int,
        flags: Int,
        payload: ByteArray,
        payloadOffset: Int,
        payloadLength: Int,
    ): ByteArray {
        val wire = ByteArray(V2WireSpec.Fragment.HEADER_BYTES + payloadLength)
        wire.writeU16Be(0, V2WireSpec.MAGIC)
        wire[2] = V2WireSpec.MAJOR.toByte()
        wire[3] = flags.toByte()
        wire.writeU32Be(4, transferId)
        wire.writeU16Be(8, offset)
        wire.writeU16Be(10, totalLength)
        payload.copyInto(
            destination = wire,
            destinationOffset = V2WireSpec.Fragment.HEADER_BYTES,
            startIndex = payloadOffset,
            endIndex = payloadOffset + payloadLength,
        )
        return wire
    }

    private fun validateTransferId(transferId: Long) {
        if (transferId !in 0..0xffff_ffffL) {
            protocolFailure(ProtocolViolation.MALFORMED, "Transfer ID is outside u32")
        }
    }
}

class BleFragmentReassembler(
    private val timeoutMs: Long = V2WireSpec.Fragment.REASSEMBLY_TIMEOUT_MS,
    private val clockMs: () -> Long,
) {
    sealed interface Result {
        data object InProgress : Result
        class Complete(record: ByteArray) : Result {
            private val recordBytes = record
            fun record(): ByteArray = recordBytes.copyOf()
        }
        data class Aborted(val transferId: Long) : Result
    }

    private data class ActiveTransfer(
        val transferId: Long,
        val totalLength: Int,
        val startedAtMs: Long,
        var lastObservedMs: Long,
        var nextOffset: Int,
        val buffer: ByteArray,
    )

    private var active: ActiveTransfer? = null

    init {
        require(timeoutMs > 0) { "Reassembly timeout must be positive" }
    }

    fun accept(wire: ByteArray): Result {
        val nowMs = clockMs()
        if (nowMs < 0) protocolFailure(ProtocolViolation.MALFORMED, "Clock must be monotonic")
        validateClockAndExpire(nowMs)
        val fragment = BleFragmentCodec.decode(wire)

        if (fragment.isAbort) {
            val current = active
                ?: protocolFailure(ProtocolViolation.OUT_OF_ORDER, "Abort has no active transfer")
            if (current.transferId != fragment.transferId) {
                protocolFailure(ProtocolViolation.OUT_OF_ORDER, "Abort targets another transfer")
            }
            if (fragment.totalLength != 0 && fragment.totalLength != current.totalLength) {
                protocolFailure(ProtocolViolation.MALFORMED, "Abort total length does not match")
            }
            active = null
            return Result.Aborted(fragment.transferId)
        }

        var current = active
        if (fragment.isStart) {
            if (current != null) {
                protocolFailure(ProtocolViolation.OUT_OF_ORDER, "Another transfer is already active")
            }
            current = ActiveTransfer(
                transferId = fragment.transferId,
                totalLength = fragment.totalLength,
                startedAtMs = nowMs,
                lastObservedMs = nowMs,
                nextOffset = 0,
                buffer = ByteArray(fragment.totalLength),
            )
            active = current
        } else if (current == null) {
            protocolFailure(ProtocolViolation.OUT_OF_ORDER, "Continuation arrived without START")
        }

        current = requireNotNull(current)
        if (current.transferId != fragment.transferId || current.totalLength != fragment.totalLength) {
            protocolFailure(ProtocolViolation.OUT_OF_ORDER, "Fragment transfer metadata changed")
        }
        if (fragment.offset != current.nextOffset) {
            protocolFailure(ProtocolViolation.OUT_OF_ORDER, "Fragment offset is not contiguous")
        }

        val payload = fragment.payloadUnsafe()
        payload.copyInto(current.buffer, current.nextOffset)
        current.nextOffset += payload.size
        current.lastObservedMs = nowMs

        if (!fragment.isEnd) return Result.InProgress
        if (current.nextOffset != current.totalLength) {
            active = null
            protocolFailure(ProtocolViolation.MALFORMED, "END arrived before the complete record")
        }
        active = null
        // The active transfer was the only writer and is cleared before return; callers still get
        // a defensive copy from Complete.record() at coroutine/platform ownership boundaries.
        return Result.Complete(current.buffer)
    }

    fun reset() {
        active = null
    }

    private fun validateClockAndExpire(nowMs: Long) {
        val current = active ?: return
        if (nowMs < current.lastObservedMs) {
            active = null
            protocolFailure(ProtocolViolation.MALFORMED, "Clock moved backwards")
        }
        current.lastObservedMs = nowMs
        if (nowMs - current.startedAtMs <= timeoutMs) return
        active = null
        protocolFailure(ProtocolViolation.TIMEOUT, "Fragment transfer expired")
    }
}
