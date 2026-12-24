package com.astrix.rangelink.protocolv2

class V2RecordHeader internal constructor(
    val minor: Int,
    val messageType: Int,
    val flags: Int,
    requestId: ByteArray,
    val sequence: ULong,
    val bodyLength: Int,
) {
    private val requestIdBytes = requestId.copyOf()
    fun requestId(): ByteArray = requestIdBytes.copyOf()
}

class DecodedV2Record internal constructor(
    val header: V2RecordHeader,
    val body: CborValue.MapValue,
    plaintextBody: ByteArray,
    headerBytes: ByteArray,
) {
    private val bodyBytes = plaintextBody.copyOf()
    private val encodedHeader = headerBytes.copyOf()

    fun plaintextBody(): ByteArray = bodyBytes.copyOf()
    fun wireHeader(): ByteArray = encodedHeader.copyOf()
}

class EncodedV2Record internal constructor(
    val header: V2RecordHeader,
    headerBytes: ByteArray,
    transmittedBody: ByteArray,
    authenticationTag: ByteArray?,
) {
    private val headerValue = headerBytes.copyOf()
    private val bodyValue = transmittedBody.copyOf()
    private val tagValue = authenticationTag?.copyOf()

    fun wireHeader(): ByteArray = headerValue.copyOf()
    fun transmittedBody(): ByteArray = bodyValue.copyOf()
    fun authenticationTag(): ByteArray? = tagValue?.copyOf()
    internal fun wireHeaderUnsafe(): ByteArray = headerValue
    internal fun transmittedBodyUnsafe(): ByteArray = bodyValue
    internal fun authenticationTagUnsafe(): ByteArray? = tagValue
}

object V2RecordCodec {
    fun encodePlaintext(
        messageType: Int,
        requestId: ByteArray,
        body: CborValue.MapValue,
        flags: Int = 0,
    ): ByteArray {
        if (flags and V2WireSpec.Record.FLAG_ENCRYPTED != 0) {
            protocolFailure(ProtocolViolation.MALFORMED, "Plaintext flags contain ENCRYPTED")
        }
        return encode(
            messageType = messageType,
            requestId = requestId,
            sequence = V2WireSpec.Record.PLAINTEXT_SEQUENCE,
            body = body,
            flags = flags,
            encryption = null,
        )
    }

    fun encodeEncrypted(
        messageType: Int,
        requestId: ByteArray,
        sequence: ULong,
        body: CborValue.MapValue,
        key: ByteArray,
        nonce: ByteArray,
        flags: Int = 0,
    ): ByteArray {
        if (flags and V2WireSpec.Record.FLAG_ENCRYPTED != 0) {
            protocolFailure(ProtocolViolation.MALFORMED, "ENCRYPTED flag is managed by the codec")
        }
        if (key.size != 32) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "RangeLink v2 requires AES-256")
        }
        return encode(
            messageType = messageType,
            requestId = requestId,
            sequence = sequence,
            body = body,
            flags = flags or V2WireSpec.Record.FLAG_ENCRYPTED,
            encryption = Encryption(key.copyOf(), nonce.copyOf()),
        )
    }

    fun inspect(wire: ByteArray): EncodedV2Record {
        if (wire.size < V2WireSpec.Record.HEADER_BYTES) {
            protocolFailure(ProtocolViolation.MALFORMED, "Record header is truncated")
        }
        if (wire.size > V2WireSpec.Fragment.MAX_RECORD_BYTES) {
            protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "Record exceeds maximum wire size")
        }
        if (wire.readU16Be(0) != V2WireSpec.MAGIC) {
            protocolFailure(ProtocolViolation.MALFORMED, "Record magic is invalid")
        }
        if ((wire[2].toInt() and 0xff) != V2WireSpec.MAJOR) {
            protocolFailure(ProtocolViolation.UNSUPPORTED_VERSION, "Record major version is unsupported")
        }
        val minor = wire[3].toInt() and 0xff
        if (minor != V2WireSpec.MINOR) {
            protocolFailure(ProtocolViolation.UNSUPPORTED_VERSION, "Record minor version was not negotiated")
        }
        val messageType = wire.readU16Be(4)
        if (messageType !in V2WireSpec.MessageType.ALL) {
            protocolFailure(ProtocolViolation.UNSUPPORTED_MESSAGE, "Record message type is unsupported")
        }
        val flags = wire.readU16Be(6)
        if (flags and V2WireSpec.Record.KNOWN_FLAGS.inv() != 0) {
            protocolFailure(ProtocolViolation.MALFORMED, "Record contains unknown flags")
        }
        val sequence = wire.readU64Be(24)
        val encrypted = flags and V2WireSpec.Record.FLAG_ENCRYPTED != 0
        val hello = messageType == V2WireSpec.MessageType.CLIENT_HELLO ||
            messageType == V2WireSpec.MessageType.SERVER_HELLO ||
            messageType == V2WireSpec.MessageType.BOARD_IDENTITY_REQUEST ||
            messageType == V2WireSpec.MessageType.BOARD_IDENTITY_RESULT
        if (hello) {
            if (encrypted || sequence != V2WireSpec.Record.PLAINTEXT_SEQUENCE) {
                protocolFailure(ProtocolViolation.MALFORMED, "Hello record security is invalid")
            }
        } else if (!encrypted || sequence < V2WireSpec.Record.FIRST_SECURE_SEQUENCE) {
            protocolFailure(ProtocolViolation.MALFORMED, "Post-hello record security is invalid")
        }
        val errorFlag = flags and V2WireSpec.Record.FLAG_ERROR != 0
        if (errorFlag != (messageType == V2WireSpec.MessageType.ERROR)) {
            protocolFailure(ProtocolViolation.MALFORMED, "ERROR flag and message type disagree")
        }
        val bodyLengthLong = wire.readU32Be(32)
        if (bodyLengthLong > V2WireSpec.Record.MAX_BODY_BYTES.toLong()) {
            protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "Record body exceeds maximum size")
        }
        val bodyLength = bodyLengthLong.toInt()
        val tagLength = if (encrypted) V2WireSpec.Record.AEAD_TAG_BYTES else 0
        val expectedLength = V2WireSpec.Record.HEADER_BYTES + bodyLength + tagLength
        if (wire.size != expectedLength) {
            protocolFailure(ProtocolViolation.MALFORMED, "Record wire length does not match header")
        }

        val bodyStart = V2WireSpec.Record.HEADER_BYTES
        val bodyEnd = bodyStart + bodyLength
        return EncodedV2Record(
            header = V2RecordHeader(
                minor = minor,
                messageType = messageType,
                flags = flags,
                requestId = wire.copyOfRange(8, 24),
                sequence = sequence,
                bodyLength = bodyLength,
            ),
            headerBytes = wire.copyOfRange(0, bodyStart),
            transmittedBody = wire.copyOfRange(bodyStart, bodyEnd),
            authenticationTag = if (encrypted) wire.copyOfRange(bodyEnd, wire.size) else null,
        )
    }

    fun decodePlaintext(wire: ByteArray): DecodedV2Record {
        val encoded = inspect(wire)
        if (encoded.header.flags and V2WireSpec.Record.FLAG_ENCRYPTED != 0) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "Encrypted record requires a key and nonce")
        }
        return decodeBody(encoded, encoded.transmittedBody())
    }

    fun decodeEncrypted(
        wire: ByteArray,
        key: ByteArray,
        nonce: ByteArray,
    ): DecodedV2Record {
        if (key.size != 32) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "RangeLink v2 requires AES-256")
        }
        val encoded = inspect(wire)
        if (encoded.header.flags and V2WireSpec.Record.FLAG_ENCRYPTED == 0) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "Record is not encrypted")
        }
        val plaintext = ProtocolCrypto.aesGcmDecrypt(
            key = key,
            nonce = nonce,
            ciphertext = encoded.transmittedBodyUnsafe(),
            authenticationTag = requireNotNull(encoded.authenticationTagUnsafe()),
            associatedData = encoded.wireHeaderUnsafe(),
        )
        if (plaintext.size != encoded.header.bodyLength) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "Decrypted body length is invalid")
        }
        return decodeBody(encoded, plaintext)
    }

    private fun encode(
        messageType: Int,
        requestId: ByteArray,
        sequence: ULong,
        body: CborValue.MapValue,
        flags: Int,
        encryption: Encryption?,
    ): ByteArray {
        validateHeaderInputs(messageType, requestId, flags)
        val bodyBytes = DeterministicCbor.encodeMap(body)
        if (bodyBytes.size > V2WireSpec.Record.MAX_BODY_BYTES) {
            protocolFailure(ProtocolViolation.RESOURCE_LIMIT, "Record body exceeds maximum size")
        }
        BodySchemaValidator.validate(messageType, flags, sequence, body)
        val header = encodeHeader(messageType, flags, requestId, sequence, bodyBytes.size)
        if (encryption == null) return header + bodyBytes

        val encrypted = try {
            ProtocolCrypto.aesGcmEncrypt(
                key = encryption.key,
                nonce = encryption.nonce,
                plaintext = bodyBytes,
                associatedData = header,
            )
        } finally {
            encryption.key.fill(0)
        }
        return header + encrypted
    }

    private fun decodeBody(encoded: EncodedV2Record, plaintext: ByteArray): DecodedV2Record {
        val body = DeterministicCbor.decodeMap(plaintext)
        val canonical = DeterministicCbor.encodeMap(body)
        if (!ProtocolCrypto.constantTimeEquals(canonical, plaintext)) {
            protocolFailure(ProtocolViolation.MALFORMED, "CBOR body is not deterministic")
        }
        BodySchemaValidator.validate(
            messageType = encoded.header.messageType,
            recordFlags = encoded.header.flags,
            sequence = encoded.header.sequence,
            body = body,
        )
        return DecodedV2Record(
            header = encoded.header,
            body = body,
            plaintextBody = plaintext,
            headerBytes = encoded.wireHeaderUnsafe(),
        )
    }

    private fun encodeHeader(
        messageType: Int,
        flags: Int,
        requestId: ByteArray,
        sequence: ULong,
        bodyLength: Int,
    ): ByteArray {
        val header = ByteArray(V2WireSpec.Record.HEADER_BYTES)
        header.writeU16Be(0, V2WireSpec.MAGIC)
        header[2] = V2WireSpec.MAJOR.toByte()
        header[3] = V2WireSpec.MINOR.toByte()
        header.writeU16Be(4, messageType)
        header.writeU16Be(6, flags)
        requestId.copyInto(header, 8)
        header.writeU64Be(24, sequence)
        header.writeU32Be(32, bodyLength.toLong())
        return header
    }

    private fun validateHeaderInputs(messageType: Int, requestId: ByteArray, flags: Int) {
        if (messageType !in V2WireSpec.MessageType.ALL) {
            protocolFailure(ProtocolViolation.UNSUPPORTED_MESSAGE, "Record message type is unsupported")
        }
        if (requestId.size != V2WireSpec.Record.REQUEST_ID_BYTES) {
            protocolFailure(ProtocolViolation.MALFORMED, "Request ID must be 16 bytes")
        }
        if (flags and V2WireSpec.Record.KNOWN_FLAGS.inv() != 0) {
            protocolFailure(ProtocolViolation.MALFORMED, "Record contains unknown flags")
        }
    }

    private class Encryption(val key: ByteArray, val nonce: ByteArray)
}
