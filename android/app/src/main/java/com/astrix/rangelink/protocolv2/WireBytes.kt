package com.astrix.rangelink.protocolv2

internal fun ByteArray.readU16Be(offset: Int): Int {
    requireRange(offset, 2)
    return ((this[offset].toInt() and 0xff) shl 8) or
        (this[offset + 1].toInt() and 0xff)
}

internal fun ByteArray.readU32Be(offset: Int): Long {
    requireRange(offset, 4)
    return ((this[offset].toLong() and 0xffL) shl 24) or
        ((this[offset + 1].toLong() and 0xffL) shl 16) or
        ((this[offset + 2].toLong() and 0xffL) shl 8) or
        (this[offset + 3].toLong() and 0xffL)
}

internal fun ByteArray.readU64Be(offset: Int): ULong {
    requireRange(offset, 8)
    var value = 0uL
    repeat(8) { index ->
        value = (value shl 8) or (this[offset + index].toUByte().toULong())
    }
    return value
}

internal fun ByteArray.writeU16Be(offset: Int, value: Int) {
    require(value in 0..0xffff)
    requireRange(offset, 2)
    this[offset] = (value ushr 8).toByte()
    this[offset + 1] = value.toByte()
}

internal fun ByteArray.writeU32Be(offset: Int, value: Long) {
    require(value in 0..0xffff_ffffL)
    requireRange(offset, 4)
    this[offset] = (value ushr 24).toByte()
    this[offset + 1] = (value ushr 16).toByte()
    this[offset + 2] = (value ushr 8).toByte()
    this[offset + 3] = value.toByte()
}

internal fun ByteArray.writeU64Be(offset: Int, value: ULong) {
    requireRange(offset, 8)
    repeat(8) { index ->
        this[offset + index] = (value shr ((7 - index) * 8)).toByte()
    }
}

private fun ByteArray.requireRange(offset: Int, length: Int) {
    if (offset < 0 || length < 0 || offset > size - length) {
        protocolFailure(ProtocolViolation.MALFORMED, "Wire field is outside the input")
    }
}

internal class ImmutableBytes private constructor(private val value: ByteArray) {
    override fun equals(other: Any?): Boolean =
        other is ImmutableBytes && value.contentEquals(other.value)

    override fun hashCode(): Int = value.contentHashCode()

    fun copy(): ByteArray = value.copyOf()

    companion object {
        fun of(value: ByteArray): ImmutableBytes = ImmutableBytes(value.copyOf())
    }
}
