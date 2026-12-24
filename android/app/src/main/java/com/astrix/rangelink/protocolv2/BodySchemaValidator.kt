package com.astrix.rangelink.protocolv2

import java.nio.charset.StandardCharsets

/** Validates the complete minor-version-zero CBOR body registry from protocol/contract.json. */
object BodySchemaValidator {
    fun validate(
        messageType: Int,
        recordFlags: Int,
        sequence: ULong,
        body: CborValue.MapValue,
    ) {
        validateRecordSecurity(messageType, recordFlags, sequence)
        when (messageType) {
            V2WireSpec.MessageType.CLIENT_HELLO -> validateClientHello(body)
            V2WireSpec.MessageType.SERVER_HELLO -> validateServerHello(body)
            V2WireSpec.MessageType.CLIENT_FINISH -> validateClientFinish(body)
            V2WireSpec.MessageType.SERVER_FINISH -> validateServerFinish(body)
            V2WireSpec.MessageType.CHANNEL_RENEWAL_QUERY,
            V2WireSpec.MessageType.CHANNEL_RENEWAL_CAPABILITIES,
            V2WireSpec.MessageType.CHANNEL_RENEWAL_REQUEST,
            V2WireSpec.MessageType.CHANNEL_RENEWAL_RESULT,
            V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMIT,
            V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMITTED,
            V2WireSpec.MessageType.CHANNEL_RENEWAL_CONFIRM,
            -> validateChannelRenewal(messageType, recordFlags, sequence, body)
            V2WireSpec.MessageType.BOARD_IDENTITY_REQUEST -> {
                exactKeys(body, BOARD_IDENTITY_REQUEST_KEYS)
                bytes(body, 0, 32)
                if (recordFlags != 0) schemaFailure("Identity request flags are invalid")
            }
            V2WireSpec.MessageType.BOARD_IDENTITY_RESULT -> {
                exactKeys(body, BOARD_IDENTITY_RESULT_KEYS)
                bytes(body, 0, 16)
                sec1PublicKey(body, 1)
                val certificate = (body[2] as? CborValue.Bytes)?.copyBytes()
                    ?: schemaFailure("Identity certificate is missing")
                if (certificate.size !in 1..2048) schemaFailure("Identity certificate size is invalid")
                rawSignature(body, 3)
                if (recordFlags != V2WireSpec.Record.FLAG_RESPONSE) schemaFailure("Identity result flags are invalid")
            }
            V2WireSpec.MessageType.REGISTER_REQUEST -> validateRegisterRequest(body)
            V2WireSpec.MessageType.REGISTRATION_STATUS -> validateRegistrationStatus(body)
            V2WireSpec.MessageType.STATUS_QUERY -> validateStatusQuery(body)
            V2WireSpec.MessageType.REGISTRATION_UNLOCK -> {
                exactKeys(body, REGISTRATION_UNLOCK_KEYS)
                bytes(body, 0, 32)
            }
            V2WireSpec.MessageType.SESSION_REQUEST -> validateSessionRequest(body)
            V2WireSpec.MessageType.SESSION_OFFER -> validateSessionOffer(body)
            V2WireSpec.MessageType.SESSION_ACCEPT -> validateSessionAccept(body)
            V2WireSpec.MessageType.SESSION_START -> validateSessionStart(body)
            V2WireSpec.MessageType.SESSION_STOP -> validateSessionStop(body)
            V2WireSpec.MessageType.TELEMETRY -> validateTelemetry(body)
            V2WireSpec.MessageType.ACK -> validateAck(body)
            V2WireSpec.MessageType.ERROR -> validateError(body)
            else -> protocolFailure(ProtocolViolation.UNSUPPORTED_MESSAGE, "Message type is unsupported")
        }
    }

    private fun validateRecordSecurity(messageType: Int, flags: Int, sequence: ULong) {
        val encrypted = flags and V2WireSpec.Record.FLAG_ENCRYPTED != 0
        val plaintextHello = messageType == V2WireSpec.MessageType.CLIENT_HELLO ||
            messageType == V2WireSpec.MessageType.SERVER_HELLO ||
            messageType == V2WireSpec.MessageType.BOARD_IDENTITY_REQUEST ||
            messageType == V2WireSpec.MessageType.BOARD_IDENTITY_RESULT
        if (plaintextHello) {
            if (encrypted || sequence != V2WireSpec.Record.PLAINTEXT_SEQUENCE) {
                schemaFailure("Hello records must be plaintext sequence zero")
            }
        } else {
            if (!encrypted || sequence < V2WireSpec.Record.FIRST_SECURE_SEQUENCE) {
                schemaFailure("Post-hello records must use a secure sequence")
            }
        }
        if (
            (messageType == V2WireSpec.MessageType.CLIENT_FINISH ||
                messageType == V2WireSpec.MessageType.SERVER_FINISH) &&
            sequence != V2WireSpec.Record.FIRST_SECURE_SEQUENCE
        ) {
            schemaFailure("Finish record must be the first directional secure sequence")
        }
        val errorFlag = flags and V2WireSpec.Record.FLAG_ERROR != 0
        if (errorFlag != (messageType == V2WireSpec.MessageType.ERROR)) {
            schemaFailure("ERROR flag and message type disagree")
        }
    }

    private fun validateClientHello(body: CborValue.MapValue) {
        exactKeys(body, CLIENT_HELLO_KEYS)
        versionPairs(body.value(0), 1, 4)
        bytes(body, 1, 32)
        bytes(body, 2, 16)
        sec1PublicKey(body, 3)
        sec1PublicKey(body, 4)
        capabilityMap(body.map(5))
        bytes(body, 6, 32)
    }

    private fun validateChannelRenewal(type: Int, flags: Int, sequence: ULong, body: CborValue.MapValue) {
        val response = type == V2WireSpec.MessageType.CHANNEL_RENEWAL_CAPABILITIES ||
            type == V2WireSpec.MessageType.CHANNEL_RENEWAL_RESULT ||
            type == V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMITTED
        val expectedFlags = V2WireSpec.Record.FLAG_ENCRYPTED or
            if (response) V2WireSpec.Record.FLAG_RESPONSE else 0
        if (flags != expectedFlags) schemaFailure("Renewal direction flags are invalid")
        if ((type == V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMIT ||
                type == V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMITTED) && sequence != 1uL) {
            schemaFailure("Renewal commit must prove the first new-key sequence")
        }
        if (type == V2WireSpec.MessageType.CHANNEL_RENEWAL_CONFIRM && sequence != 2uL) {
            schemaFailure("Renewal confirm must follow the new-key commit")
        }
        when (type) {
            V2WireSpec.MessageType.CHANNEL_RENEWAL_QUERY -> {
                exactKeys(body, schema(0..0))
                constantUInt(body, 0, 1u)
            }
            V2WireSpec.MessageType.CHANNEL_RENEWAL_CAPABILITIES -> {
                exactKeys(body, schema(0..2))
                constantUInt(body, 0, 1u)
                uint(body, 1, 32)
                uint(body, 2, 32)
            }
            V2WireSpec.MessageType.CHANNEL_RENEWAL_REQUEST -> {
                exactKeys(body, schema(0..5))
                bytes(body, 0, 32)
                val stage = uint(body, 1, 8)
                if (stage > 3u || stage == 1uL) schemaFailure("Renewal stage is invalid")
                bytes(body, 2, 16)
                if (uint(body, 3, 32) == 0uL) schemaFailure("Renewal credential is invalid")
                bytes(body, 4, 16)
                val record = (body.value(5) as? CborValue.Bytes)?.copyBytes()
                    ?: schemaFailure("Renewal record is invalid")
                if (record.size > 256 || (stage == 0uL) != record.isNotEmpty()) {
                    schemaFailure("Renewal record bounds are invalid")
                }
            }
            V2WireSpec.MessageType.CHANNEL_RENEWAL_RESULT -> {
                exactKeys(body, schema(0..3))
                bytes(body, 0, 32)
                if (uint(body, 1, 8) > 3u || uint(body, 2, 8) > 3u) {
                    schemaFailure("Renewal result state is invalid")
                }
                val record = (body.value(3) as? CborValue.Bytes)?.copyBytes()
                    ?: schemaFailure("Renewal result record is invalid")
                if (record.size > 256) schemaFailure("Renewal result is too large")
            }
            V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMIT -> {
                exactKeys(body, schema(0..2))
                bytes(body, 0, 32); bytes(body, 1, 32); bytes(body, 2, 32)
            }
            V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMITTED -> {
                exactKeys(body, schema(0..2))
                bytes(body, 0, 32); bytes(body, 1, 32); uint(body, 2, 64)
            }
            V2WireSpec.MessageType.CHANNEL_RENEWAL_CONFIRM -> {
                exactKeys(body, schema(0..1))
                bytes(body, 0, 32); bytes(body, 1, 32)
            }
        }
    }

    private fun validateServerHello(body: CborValue.MapValue) {
        exactKeys(body, SERVER_HELLO_KEYS)
        versionPair(body.value(0))
        bytes(body, 1, 32)
        bytes(body, 2, 16)
        sec1PublicKey(body, 3)
        bytes(body, 4, 32)
        sec1PublicKey(body, 5)
        capabilityMap(body.map(6))
        bytes(body, 7, 4)
        bytes(body, 8, 32)
        rawSignature(body, 9)
        body[10]?.let { arrayBytes(it, maxItems = 2, maxItemBytes = 1536) }
    }

    private fun validateClientFinish(body: CborValue.MapValue) {
        exactKeys(body, CLIENT_FINISH_KEYS)
        bytes(body, 0, 32)
        rawSignature(body, 1)
        bytes(body, 2, 32)
    }

    private fun validateServerFinish(body: CborValue.MapValue) {
        exactKeys(body, SERVER_FINISH_KEYS)
        bytes(body, 0, 32)
        rawSignature(body, 1)
        bytes(body, 2, 16)
        uint(body, 3, 64)
    }

    private fun validateRegisterRequest(body: CborValue.MapValue) {
        exactKeys(body, REGISTER_REQUEST_KEYS)
        bytes(body, 0, 16)
        bytes(body, 1, 32)
        alias(body.text(2))
        versionPair(body.value(3))
        capabilityMap(body.map(4))
        bytes(body, 5, 32)
        bytes(body, 6, 32)
        rawSignature(body, 7)
        uint(body, 8, 64)
        bytes(body, 9, 16)
    }

    private fun validateRegistrationStatus(body: CborValue.MapValue) {
        exactKeys(body, REGISTRATION_STATUS_KEYS)
        bytes(body, 0, 16)
        nullableBytes(body, 1, 16)
        enum(body, 2, V2WireSpec.RegistrationState.ALL)
        uint(body, 3, 64)
        uint(body, 4, 32)
        nullableEnum(body, 5, V2WireSpec.ErrorCode.ALL)
        uint(body, 6, 64)
        nullableUInt(body, 7, 64)
        nullableUInt(body, 8, 32)
        bytes(body, 9, 16)
    }

    private fun validateStatusQuery(body: CborValue.MapValue) {
        exactKeys(body, STATUS_QUERY_KEYS)
        bytes(body, 0, 16)
        uint(body, 1, 64)
        bytes(body, 2, 16)
    }

    private fun validateSessionRequest(body: CborValue.MapValue) {
        exactKeys(body, SESSION_REQUEST_KEYS)
        bytes(body, 0, 16)
        bytes(body, 1, 16)
        uint(body, 2, 32)
        bytes(body, 3, 32)
        uwbAddress(body, 4)
        uint(body, 5, 8)
        uint(body, 6, 8)
        arrayUInt(body.value(7), minItems = 1, maxItems = 8, itemBits = 8)
        bytes(body, 8, 32)
        constantText(body, 9, V2WireSpec.PRODUCTION_FIRA_PROFILE)
    }

    private fun validateSessionOffer(body: CborValue.MapValue) {
        exactKeys(body, SESSION_OFFER_KEYS)
        bytes(body, 0, 16)
        bytes(body, 1, 16)
        uint(body, 2, 32)
        bytes(body, 3, 16)
        bytes(body, 4, 32)
        uint(body, 5, 32)
        constantUInt(body, 6, 0uL)
        uwbAddress(body, 7)
        uwbAddress(body, 8)
        uint(body, 9, 8)
        uint(body, 10, 8)
        constantUInt(body, 11, V2WireSpec.SLOT_DURATION_RSTU)
        constantText(body, 12, V2WireSpec.PRODUCTION_FIRA_PROFILE)
        constantText(body, 13, V2WireSpec.PRODUCTION_FIRA_CONFIGURATION)
        constantUInt(body, 14, V2WireSpec.PRODUCTION_ANDROIDX_CONFIG_ID)
        constantText(body, 15, V2WireSpec.PROVISIONED_STS_MODE)
        bytes(body, 16, V2WireSpec.Limits.ANDROIDX_PROVISIONED_STS_KEY_BYTES)
        uint(body, 17, 64)
        bytes(body, 18, 32)
    }

    private fun validateSessionAccept(body: CborValue.MapValue) {
        exactKeys(body, SESSION_ACCEPT_KEYS)
        bytes(body, 0, 16)
        bytes(body, 1, 32)
        uint(body, 2, 32)
        constantText(body, 3, V2WireSpec.PRODUCTION_FIRA_PROFILE)
        uint(body, 4, 64)
        bytes(body, 5, 32)
    }

    private fun validateSessionStart(body: CborValue.MapValue) {
        exactKeys(body, SESSION_START_KEYS)
        bytes(body, 0, 16)
        bytes(body, 1, 32)
        uint(body, 2, 32)
        uint(body, 3, 64)
        uint(body, 4, 64)
    }

    private fun validateSessionStop(body: CborValue.MapValue) {
        exactKeys(body, SESSION_STOP_KEYS)
        bytes(body, 0, 16)
        uint(body, 1, 64)
        enum(body, 2, V2WireSpec.ErrorCode.ALL)
        uint(body, 3, 64)
    }

    private fun validateTelemetry(body: CborValue.MapValue) {
        exactKeys(body, TELEMETRY_KEYS)
        bytes(body, 0, 16)
        bytes(body, 1, 16)
        uint(body, 2, 32)
        bytes(body, 3, 16)
        uint(body, 4, 64)
        uint(body, 5, 64)
        signed(body, 6, 32)
        signed(body, 7, 16)
        uint(body, 8, 32)
        if ((body.value(9) as? CborValue.Bool)?.value != true) {
            schemaFailure("Telemetry authorization must be true")
        }
        constantText(body, 10, V2WireSpec.PROVISIONED_STS_MODE)
        constantText(body, 11, V2WireSpec.PRODUCTION_FIRA_PROFILE)
    }

    private fun validateAck(body: CborValue.MapValue) {
        exactKeys(body, ACK_KEYS)
        bytes(body, 0, 16)
        uint(body, 1, 64)
        uint(body, 2, 64)
    }

    private fun validateError(body: CborValue.MapValue) {
        exactKeys(body, ERROR_KEYS)
        enum(body, 0, V2WireSpec.ErrorCode.ALL)
        bytes(body, 1, 16)
        val detail = body.text(2)
        if (detail.toByteArray(StandardCharsets.UTF_8).size > V2WireSpec.Limits.ERROR_DETAIL_MAX_UTF8_BYTES) {
            schemaFailure("Safe error detail is too long")
        }
        if (body.value(3) !is CborValue.Bool) schemaFailure("Field 3 must be boolean")
        uint(body, 4, 64)
    }

    private fun capabilityMap(value: CborValue.MapValue) {
        exactKeys(value, CAPABILITY_KEYS)
        val uwb = (value.value(0) as? CborValue.Bool)?.value
        val provisionedSts = (value.value(1) as? CborValue.Bool)?.value
        if (uwb == null || provisionedSts == null) {
            schemaFailure("Capability support fields must be boolean")
        }
        val addresses = arrayUInt(
            value.value(2),
            allowedValues = V2WireSpec.Limits.SUPPORTED_UWB_ADDRESS_BYTES.map(Int::toULong).toSet(),
            uniqueItems = true,
        )
        val configs = arrayUInt(value.value(3), maxItems = 8, itemBits = 8, uniqueItems = true)
        val channels = arrayUInt(value.value(4), maxItems = 16, itemBits = 8, uniqueItems = true)
        val preambles = arrayUInt(value.value(5), maxItems = 32, itemBits = 8, uniqueItems = true)
        if (preambles.any { it == 0uL }) schemaFailure("Preamble index zero is invalid")
        val slots = arrayUInt(
            value.value(6),
            maxItems = 2,
            allowedValues = setOf(1uL, 2uL),
            uniqueItems = true,
        )
        val background = (value.value(7) as? CborValue.Bool)?.value
            ?: schemaFailure("Background capability must be boolean")
        if (!uwb) {
            if (provisionedSts || background ||
                addresses.isNotEmpty() || configs.isNotEmpty() || channels.isNotEmpty() ||
                preambles.isNotEmpty() || slots.isNotEmpty()
            ) schemaFailure("Unsupported UWB capabilities must be empty")
            return
        }
        if (provisionedSts && (
                addresses.isEmpty() || 4uL !in configs ||
                    channels.none { it == 5uL || it == 9uL } || 2uL !in slots
                )
        ) schemaFailure("Provisioned STS production capabilities do not intersect")
    }

    private fun exactKeys(body: CborValue.MapValue, schema: KeySchema) {
        var actualMask = 0uL
        body.keys().forEach { key ->
            if (key >= 64uL) schemaFailure("Unknown CBOR body field is not negotiated")
            actualMask = actualMask or bit(key.toInt())
        }
        if (actualMask and schema.requiredMask != schema.requiredMask) {
            schemaFailure("Required CBOR body field is missing")
        }
        if (actualMask and schema.allowedMask.inv() != 0uL) {
            schemaFailure("Unknown CBOR body field is not negotiated")
        }
    }

    private fun CborValue.MapValue.value(key: Int): CborValue =
        this[key] ?: schemaFailure("Required field $key is missing")

    private fun CborValue.MapValue.map(key: Int): CborValue.MapValue =
        value(key) as? CborValue.MapValue ?: schemaFailure("Field $key must be a map")

    private fun CborValue.MapValue.text(key: Int): String =
        (value(key) as? CborValue.Text)?.value ?: schemaFailure("Field $key must be text")

    private fun bytes(body: CborValue.MapValue, key: Int, size: Int): ByteArray {
        val result = (body.value(key) as? CborValue.Bytes)?.copyBytes()
            ?: schemaFailure("Field $key must be bytes")
        if (result.size != size) schemaFailure("Field $key has an invalid byte length")
        return result
    }

    private fun nullableBytes(body: CborValue.MapValue, key: Int, size: Int) {
        if (body.value(key) === CborValue.Null) return
        bytes(body, key, size)
    }

    private fun sec1PublicKey(body: CborValue.MapValue, key: Int) {
        val encoded = bytes(body, key, V2WireSpec.Limits.P256_SEC1_PUBLIC_KEY_BYTES)
        P256Codec.decodePublicKey(encoded)
    }

    private fun rawSignature(body: CborValue.MapValue, key: Int) {
        P256SignatureCodec.validateRawLowS(
            bytes(body, key, V2WireSpec.Limits.P256_RAW_SIGNATURE_BYTES),
        )
    }

    private fun uint(body: CborValue.MapValue, key: Int, bits: Int): ULong {
        val value = (body.value(key) as? CborValue.Unsigned)?.value
            ?: schemaFailure("Field $key must be unsigned")
        if (bits < 64 && value >= (1uL shl bits)) schemaFailure("Field $key exceeds u$bits")
        return value
    }

    private fun nullableUInt(body: CborValue.MapValue, key: Int, bits: Int) {
        if (body.value(key) === CborValue.Null) return
        uint(body, key, bits)
    }

    private fun signed(body: CborValue.MapValue, key: Int, bits: Int) {
        val min = -(1L shl (bits - 1))
        val max = (1L shl (bits - 1)) - 1
        when (val value = body.value(key)) {
            is CborValue.Unsigned -> if (value.value > max.toULong()) {
                schemaFailure("Field $key exceeds i$bits")
            }
            is CborValue.Negative -> if (value.value < min) schemaFailure("Field $key exceeds i$bits")
            else -> schemaFailure("Field $key must be an integer")
        }
    }

    private fun enum(body: CborValue.MapValue, key: Int, allowed: Set<ULong>) {
        if (uint(body, key, 8) !in allowed) schemaFailure("Field $key contains an unknown enum")
    }

    private fun nullableEnum(body: CborValue.MapValue, key: Int, allowed: Set<ULong>) {
        if (body.value(key) === CborValue.Null) return
        enum(body, key, allowed)
    }

    private fun constantUInt(body: CborValue.MapValue, key: Int, expected: ULong) {
        if (uint(body, key, 64) != expected) schemaFailure("Field $key has an invalid constant")
    }

    private fun constantText(body: CborValue.MapValue, key: Int, expected: String) {
        if (body.text(key) != expected) schemaFailure("Field $key has an invalid constant")
    }

    private fun versionPair(value: CborValue) {
        val pair = value as? CborValue.ListValue ?: schemaFailure("Version must be an array")
        if (pair.values.size != 2) schemaFailure("Version must contain major and minor")
        pair.values.forEach {
            val component = (it as? CborValue.Unsigned)?.value
                ?: schemaFailure("Version components must be unsigned")
            if (component > 0xffuL) schemaFailure("Version component exceeds u8")
        }
    }

    private fun versionPairs(value: CborValue, minItems: Int, maxItems: Int) {
        val versions = value as? CborValue.ListValue
            ?: schemaFailure("Supported versions must be an array")
        if (versions.values.size !in minItems..maxItems) {
            schemaFailure("Supported version count is invalid")
        }
        versions.values.forEach(::versionPair)
    }

    private fun arrayBytes(value: CborValue, maxItems: Int, maxItemBytes: Int) {
        val array = value as? CborValue.ListValue ?: schemaFailure("Field must be an array")
        if (array.values.size > maxItems) schemaFailure("Array has too many items")
        array.values.forEach {
            val bytes = (it as? CborValue.Bytes)?.copyBytes()
                ?: schemaFailure("Array item must be bytes")
            if (bytes.size > maxItemBytes) schemaFailure("Byte array item is too large")
        }
    }

    private fun arrayUInt(
        value: CborValue,
        minItems: Int = 0,
        maxItems: Int = Int.MAX_VALUE,
        itemBits: Int = 64,
        allowedValues: Set<ULong>? = null,
        uniqueItems: Boolean = false,
    ): List<ULong> {
        val array = value as? CborValue.ListValue ?: schemaFailure("Field must be an array")
        if (array.values.size !in minItems..maxItems) schemaFailure("Array item count is invalid")
        val result = array.values.map {
            val item = (it as? CborValue.Unsigned)?.value
                ?: schemaFailure("Array item must be unsigned")
            if (itemBits < 64 && item >= (1uL shl itemBits)) {
                schemaFailure("Array item exceeds u$itemBits")
            }
            if (allowedValues != null && item !in allowedValues) {
                schemaFailure("Array item is not allowed")
            }
            item
        }
        if (uniqueItems && result.toSet().size != result.size) {
            schemaFailure("Array items must be unique")
        }
        return result
    }

    private fun uwbAddress(body: CborValue.MapValue, key: Int) {
        val address = body.value(key) as? CborValue.Bytes
            ?: schemaFailure("UWB address must be bytes")
        if (address.copyBytes().size !in V2WireSpec.Limits.SUPPORTED_UWB_ADDRESS_BYTES) {
            schemaFailure("UWB address length is unsupported")
        }
    }

    private fun alias(value: String) {
        val scalarCount = value.codePointCount(0, value.length)
        if (scalarCount !in 1..V2WireSpec.Limits.ALIAS_MAX_UNICODE_SCALARS) {
            schemaFailure("Alias scalar count is invalid")
        }
        if (value.toByteArray(StandardCharsets.UTF_8).size > V2WireSpec.Limits.ALIAS_MAX_UTF8_BYTES) {
            schemaFailure("Alias UTF-8 length is invalid")
        }
        if (isUnicodeWhitespace(value.codePointAt(0)) ||
            isUnicodeWhitespace(value.codePointBefore(value.length))
        ) {
            schemaFailure("Alias has boundary whitespace")
        }
        var index = 0
        while (index < value.length) {
            val codePoint = value.codePointAt(index)
            if (isForbiddenAliasCodePoint(codePoint)) schemaFailure("Alias has a forbidden character")
            index += Character.charCount(codePoint)
        }
    }

    private fun isUnicodeWhitespace(codePoint: Int): Boolean =
        Character.isWhitespace(codePoint) || Character.isSpaceChar(codePoint)

    private fun isForbiddenAliasCodePoint(codePoint: Int): Boolean =
        codePoint in 0x0000..0x001f ||
            codePoint in 0x007f..0x009f ||
            codePoint == 0x061c ||
            codePoint in 0x200e..0x200f ||
            codePoint in 0x2028..0x202e ||
            codePoint in 0x2066..0x2069 ||
            codePoint in 0xfdd0..0xfdef ||
            (codePoint and 0xffff) == 0xfffe ||
            (codePoint and 0xffff) == 0xffff

    private fun schemaFailure(message: String): Nothing =
        protocolFailure(ProtocolViolation.SCHEMA_VIOLATION, message)

    private data class KeySchema(val requiredMask: ULong, val allowedMask: ULong = requiredMask)

    private fun bit(key: Int): ULong = 1uL shl key
    private fun rangeMask(range: IntRange?): ULong =
        range?.fold(0uL) { mask, key -> mask or bit(key) } ?: 0uL

    private fun schema(required: IntRange, optional: IntRange? = null): KeySchema {
        val requiredMask = rangeMask(required)
        return KeySchema(requiredMask, requiredMask or rangeMask(optional))
    }

    private val BOARD_IDENTITY_REQUEST_KEYS = schema(0..0)
    private val BOARD_IDENTITY_RESULT_KEYS = schema(0..3)
    private val CLIENT_HELLO_KEYS = schema(0..6)
    private val SERVER_HELLO_KEYS = schema(0..9, 10..10)
    private val CLIENT_FINISH_KEYS = schema(0..2)
    private val SERVER_FINISH_KEYS = schema(0..3)
    private val REGISTER_REQUEST_KEYS = schema(0..9)
    private val REGISTRATION_STATUS_KEYS = schema(0..9)
    private val STATUS_QUERY_KEYS = schema(0..2)
    private val REGISTRATION_UNLOCK_KEYS = schema(0..0)
    private val SESSION_REQUEST_KEYS = schema(0..9)
    private val SESSION_OFFER_KEYS = schema(0..18)
    private val SESSION_ACCEPT_KEYS = schema(0..5)
    private val SESSION_START_KEYS = schema(0..4)
    private val SESSION_STOP_KEYS = schema(0..3)
    private val TELEMETRY_KEYS = schema(0..11)
    private val ACK_KEYS = schema(0..2)
    private val ERROR_KEYS = schema(0..4)
    private val CAPABILITY_KEYS = schema(0..7)
}
