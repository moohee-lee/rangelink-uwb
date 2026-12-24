package com.astrix.rangelink.protocolv2

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.text.Normalizer
import java.util.Collections
import java.util.TreeMap

sealed interface CborValue {
    data class Unsigned(val value: ULong) : CborValue

    data class Negative(val value: Long) : CborValue {
        init {
            require(value < 0) { "CBOR negative integer must be below zero" }
        }
    }

    class Bytes(value: ByteArray) : CborValue {
        private val bytes = value.copyOf()
        fun copyBytes(): ByteArray = bytes.copyOf()
        internal fun unsafeBytes(): ByteArray = bytes

        override fun equals(other: Any?): Boolean =
            other is Bytes && bytes.contentEquals(other.bytes)

        override fun hashCode(): Int = bytes.contentHashCode()
        override fun toString(): String = "Bytes(size=${bytes.size})"
    }

    data class Text(val value: String) : CborValue
    class ListValue(values: List<CborValue>) : CborValue {
        val values: List<CborValue> = Collections.unmodifiableList(values.toList())
        constructor(vararg values: CborValue) : this(values.toList())

        override fun equals(other: Any?): Boolean = other is ListValue && values == other.values
        override fun hashCode(): Int = values.hashCode()
        override fun toString(): String = "ListValue(size=${values.size})"
    }

    class MapValue private constructor(entries: Map<ULong, CborValue>) : CborValue {
        private val values = Collections.unmodifiableMap(TreeMap(entries))

        operator fun get(key: Int): CborValue? = values[key.toULong()]
        operator fun get(key: ULong): CborValue? = values[key]
        fun keys(): Set<ULong> = values.keys
        fun entries(): Set<Map.Entry<ULong, CborValue>> = values.entries
        fun size(): Int = values.size
        fun without(key: Int): MapValue = of(values.filterKeys { it != key.toULong() })

        override fun equals(other: Any?): Boolean = other is MapValue && values == other.values
        override fun hashCode(): Int = values.hashCode()
        override fun toString(): String = "MapValue(keys=${values.keys})"

        companion object {
            fun of(entries: Map<ULong, CborValue>): MapValue = MapValue(entries)

            fun of(vararg entries: Pair<Int, CborValue>): MapValue {
                val map = LinkedHashMap<ULong, CborValue>(entries.size)
                entries.forEach { (key, value) ->
                    require(key >= 0) { "CBOR map keys must be unsigned" }
                    require(map.put(key.toULong(), value) == null) { "Duplicate CBOR map key $key" }
                }
                return MapValue(map)
            }
        }
    }

    data class Bool(val value: Boolean) : CborValue
    data object Null : CborValue
}

/** Strict RFC 8949 deterministic subset used by RangeLink v2 bodies. */
object DeterministicCbor {
    private const val MAX_DEPTH = 24
    private const val MAX_CONTAINER_ITEMS = 4_096

    fun encode(value: CborValue): ByteArray {
        val output = ByteArrayOutputStream()
        encodeValue(value, output, 0)
        return output.toByteArray()
    }

    fun encodeMap(value: CborValue.MapValue): ByteArray = encode(value)

    fun decode(wire: ByteArray): CborValue {
        if (wire.size > V2WireSpec.Record.MAX_BODY_BYTES) {
            protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "CBOR body exceeds the record limit")
        }
        val decoder = Decoder(wire)
        val result = decoder.readValue(0)
        if (!decoder.atEnd()) {
            protocolFailure(ProtocolViolation.MALFORMED, "CBOR body contains trailing bytes")
        }
        return result
    }

    fun decodeMap(wire: ByteArray): CborValue.MapValue =
        decode(wire) as? CborValue.MapValue
            ?: protocolFailure(ProtocolViolation.SCHEMA_VIOLATION, "CBOR body must be a map")

    private fun encodeValue(value: CborValue, output: ByteArrayOutputStream, depth: Int) {
        if (depth > MAX_DEPTH) {
            protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "CBOR nesting is too deep")
        }
        when (value) {
            is CborValue.Unsigned -> writeHead(output, 0, value.value)
            is CborValue.Negative -> writeHead(output, 1, (-1L - value.value).toULong())
            is CborValue.Bytes -> {
                val bytes = value.unsafeBytes()
                writeHead(output, 2, bytes.size.toULong())
                output.write(bytes)
            }
            is CborValue.Text -> {
                validateText(value.value)
                val bytes = value.value.toByteArray(StandardCharsets.UTF_8)
                writeHead(output, 3, bytes.size.toULong())
                output.write(bytes)
            }
            is CborValue.ListValue -> {
                if (value.values.size > MAX_CONTAINER_ITEMS) {
                    protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "CBOR array has too many items")
                }
                writeHead(output, 4, value.values.size.toULong())
                value.values.forEach { encodeValue(it, output, depth + 1) }
            }
            is CborValue.MapValue -> {
                if (value.size() > MAX_CONTAINER_ITEMS) {
                    protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "CBOR map has too many items")
                }
                writeHead(output, 5, value.size().toULong())
                value.entries().forEach { (key, item) ->
                    writeHead(output, 0, key)
                    encodeValue(item, output, depth + 1)
                }
            }
            is CborValue.Bool -> output.write(if (value.value) 0xf5 else 0xf4)
            CborValue.Null -> output.write(0xf6)
        }
    }

    private fun writeHead(output: ByteArrayOutputStream, major: Int, argument: ULong) {
        val prefix = major shl 5
        when {
            argument <= 23uL -> output.write(prefix or argument.toInt())
            argument <= 0xffuL -> {
                output.write(prefix or 24)
                output.write(argument.toInt())
            }
            argument <= 0xffffuL -> {
                output.write(prefix or 25)
                output.write((argument shr 8).toInt())
                output.write(argument.toInt())
            }
            argument <= 0xffff_ffffuL -> {
                output.write(prefix or 26)
                repeat(4) { index -> output.write((argument shr ((3 - index) * 8)).toInt()) }
            }
            else -> {
                output.write(prefix or 27)
                repeat(8) { index -> output.write((argument shr ((7 - index) * 8)).toInt()) }
            }
        }
    }

    private fun validateText(value: String) {
        if (containsUnpairedSurrogate(value)) {
            protocolFailure(ProtocolViolation.SCHEMA_VIOLATION, "CBOR text contains an invalid surrogate")
        }
        if (!Normalizer.isNormalized(value, Normalizer.Form.NFC)) {
            protocolFailure(ProtocolViolation.SCHEMA_VIOLATION, "CBOR text is not NFC-normalized")
        }
    }

    private fun containsUnpairedSurrogate(value: String): Boolean {
        var index = 0
        while (index < value.length) {
            when {
                Character.isHighSurrogate(value[index]) -> {
                    if (index + 1 >= value.length || !Character.isLowSurrogate(value[index + 1])) {
                        return true
                    }
                    index += 2
                }
                Character.isLowSurrogate(value[index]) -> return true
                else -> index++
            }
        }
        return false
    }

    private class Decoder(private val wire: ByteArray) {
        private var position = 0

        fun atEnd(): Boolean = position == wire.size

        fun readValue(depth: Int): CborValue {
            if (depth > MAX_DEPTH) {
                protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "CBOR nesting is too deep")
            }
            val initial = readByte()
            val major = initial ushr 5
            val additional = initial and 0x1f
            return when (major) {
                0 -> CborValue.Unsigned(readArgument(additional))
                1 -> decodeNegative(readArgument(additional))
                2 -> CborValue.Bytes(readSizedBytes(readLength(additional)))
                3 -> CborValue.Text(decodeText(readSizedBytes(readLength(additional))))
                4 -> decodeArray(readLength(additional), depth)
                5 -> decodeMap(readLength(additional), depth)
                7 -> when (additional) {
                    20 -> CborValue.Bool(false)
                    21 -> CborValue.Bool(true)
                    22 -> CborValue.Null
                    else -> protocolFailure(
                        ProtocolViolation.MALFORMED,
                        "Unsupported CBOR simple or floating-point value",
                    )
                }
                else -> protocolFailure(ProtocolViolation.MALFORMED, "Unsupported CBOR major type")
            }
        }

        private fun decodeNegative(argument: ULong): CborValue.Negative {
            if (argument > Long.MAX_VALUE.toULong()) {
                protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "Negative integer is outside int64")
            }
            return CborValue.Negative(-1L - argument.toLong())
        }

        private fun decodeArray(length: Int, depth: Int): CborValue.ListValue {
            if (length > MAX_CONTAINER_ITEMS) {
                protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "CBOR array has too many items")
            }
            return CborValue.ListValue(List(length) { readValue(depth + 1) })
        }

        private fun decodeMap(length: Int, depth: Int): CborValue.MapValue {
            if (length > MAX_CONTAINER_ITEMS) {
                protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "CBOR map has too many items")
            }
            val values = LinkedHashMap<ULong, CborValue>(length)
            var previousKey: ULong? = null
            repeat(length) {
                val keyInitial = readByte()
                if (keyInitial ushr 5 != 0) {
                    protocolFailure(ProtocolViolation.SCHEMA_VIOLATION, "CBOR map key must be unsigned")
                }
                val key = readArgument(keyInitial and 0x1f)
                if (previousKey?.let { key <= it } == true) {
                    protocolFailure(
                        ProtocolViolation.MALFORMED,
                        "CBOR map keys are duplicate or not in deterministic order",
                    )
                }
                previousKey = key
                values[key] = readValue(depth + 1)
            }
            return CborValue.MapValue.of(values)
        }

        private fun readLength(additional: Int): Int {
            val length = readArgument(additional)
            if (length > Int.MAX_VALUE.toULong()) {
                protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "CBOR item length is too large")
            }
            return length.toInt()
        }

        private fun readArgument(additional: Int): ULong = when (additional) {
            in 0..23 -> additional.toULong()
            24 -> readUnsigned(1).also {
                if (it < 24uL) nonCanonicalInteger()
            }
            25 -> readUnsigned(2).also {
                if (it <= 0xffuL) nonCanonicalInteger()
            }
            26 -> readUnsigned(4).also {
                if (it <= 0xffffuL) nonCanonicalInteger()
            }
            27 -> readUnsigned(8).also {
                if (it <= 0xffff_ffffuL) nonCanonicalInteger()
            }
            31 -> protocolFailure(ProtocolViolation.MALFORMED, "Indefinite-length CBOR is forbidden")
            else -> protocolFailure(ProtocolViolation.MALFORMED, "Reserved CBOR additional information")
        }

        private fun readUnsigned(length: Int): ULong {
            requireRemaining(length)
            var value = 0uL
            repeat(length) { value = (value shl 8) or readByte().toULong() }
            return value
        }

        private fun readSizedBytes(length: Int): ByteArray {
            requireRemaining(length)
            val result = wire.copyOfRange(position, position + length)
            position += length
            return result
        }

        private fun decodeText(bytes: ByteArray): String {
            val decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            val result = try {
                decoder.decode(ByteBuffer.wrap(bytes)).toString()
            } catch (error: Exception) {
                throw ProtocolV2Exception(
                    ProtocolViolation.MALFORMED,
                    "CBOR text is not valid UTF-8",
                    error,
                )
            }
            validateText(result)
            return result
        }

        private fun readByte(): Int {
            requireRemaining(1)
            return wire[position++].toInt() and 0xff
        }

        private fun requireRemaining(length: Int) {
            if (length < 0 || position > wire.size - length) {
                protocolFailure(ProtocolViolation.MALFORMED, "CBOR item is truncated")
            }
        }

        private fun nonCanonicalInteger(): Nothing =
            protocolFailure(ProtocolViolation.MALFORMED, "CBOR integer or length is not shortest form")
    }
}
