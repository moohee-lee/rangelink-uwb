package com.astrix.rangelink.protocolv2

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class V2RecordCodecTest {
    @Test
    fun encryptedRecordUsesExactHeaderAndAuthenticatedBody() {
        val body = ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.STATUS_QUERY)
        val wire = V2RecordCodec.encodeEncrypted(
            messageType = V2WireSpec.MessageType.STATUS_QUERY,
            requestId = ProtocolV2Fixtures.requestId,
            sequence = 7uL,
            body = body,
            key = ProtocolV2Fixtures.key,
            nonce = ProtocolV2Fixtures.nonce,
        )

        val inspected = V2RecordCodec.inspect(wire)
        assertEquals(V2WireSpec.Record.HEADER_BYTES, inspected.wireHeader().size)
        assertEquals(V2WireSpec.MessageType.STATUS_QUERY, inspected.header.messageType)
        assertEquals(7uL, inspected.header.sequence)
        assertEquals(V2WireSpec.Record.FLAG_ENCRYPTED, inspected.header.flags)
        assertEquals(inspected.header.bodyLength, inspected.transmittedBody().size)
        assertEquals(V2WireSpec.Record.AEAD_TAG_BYTES, inspected.authenticationTag()?.size)

        val decoded = V2RecordCodec.decodeEncrypted(
            wire,
            ProtocolV2Fixtures.key,
            ProtocolV2Fixtures.nonce,
        )
        assertEquals(body, decoded.body)
        assertArrayEquals(ProtocolV2Fixtures.requestId, decoded.header.requestId())
        assertArrayEquals(DeterministicCbor.encodeMap(body), decoded.plaintextBody())
    }

    @Test
    fun plaintextClientHelloRoundTrips() {
        val body = ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.CLIENT_HELLO)
        val wire = V2RecordCodec.encodePlaintext(
            V2WireSpec.MessageType.CLIENT_HELLO,
            ProtocolV2Fixtures.requestId,
            body,
        )
        val inspected = V2RecordCodec.inspect(wire)
        assertNull(inspected.authenticationTag())
        assertEquals(0uL, inspected.header.sequence)
        assertEquals(body, V2RecordCodec.decodePlaintext(wire).body)
    }

    @Test
    fun everySingleByteTamperOfEncryptedRecordIsRejected() {
        val wire = V2RecordCodec.encodeEncrypted(
            V2WireSpec.MessageType.STATUS_QUERY,
            ProtocolV2Fixtures.requestId,
            1uL,
            ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.STATUS_QUERY),
            ProtocolV2Fixtures.key,
            ProtocolV2Fixtures.nonce,
        )

        wire.indices.forEach { index ->
            val tampered = wire.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
            assertThrows("tamper at byte $index", ProtocolV2Exception::class.java) {
                V2RecordCodec.decodeEncrypted(
                    tampered,
                    ProtocolV2Fixtures.key,
                    ProtocolV2Fixtures.nonce,
                )
            }
        }
    }

    @Test
    fun strictLengthVersionFlagsAndModeChecksRejectMalformedRecords() {
        val plaintext = V2RecordCodec.encodePlaintext(
            V2WireSpec.MessageType.CLIENT_HELLO,
            ProtocolV2Fixtures.requestId,
            ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.CLIENT_HELLO),
        )
        val malformed = listOf(
            plaintext.copyOf(35),
            plaintext + byteArrayOf(0),
            plaintext.copyOf().also { it[0] = 0 },
            plaintext.copyOf().also { it[2] = 3 },
            plaintext.copyOf().also { it[3] = 1 },
            plaintext.copyOf().also { it[7] = 0x08 },
            plaintext.copyOf().also { it.writeU32Be(32, 4045) },
        )
        malformed.forEach {
            assertThrows(ProtocolV2Exception::class.java) { V2RecordCodec.inspect(it) }
        }
        assertThrows(ProtocolV2Exception::class.java) {
            V2RecordCodec.decodeEncrypted(plaintext, ProtocolV2Fixtures.key, ProtocolV2Fixtures.nonce)
        }

        val wrongSecurityForType = plaintext.copyOf().also {
            it.writeU16Be(4, V2WireSpec.MessageType.STATUS_QUERY)
        }
        assertThrows(ProtocolV2Exception::class.java) { V2RecordCodec.inspect(wrongSecurityForType) }

        val encrypted = V2RecordCodec.encodeEncrypted(
            V2WireSpec.MessageType.STATUS_QUERY,
            ProtocolV2Fixtures.requestId,
            1uL,
            ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.STATUS_QUERY),
            ProtocolV2Fixtures.key,
            ProtocolV2Fixtures.nonce,
        )
        val mismatchedErrorFlag = encrypted.copyOf().also {
            it.writeU16Be(6, V2WireSpec.Record.FLAG_ENCRYPTED or V2WireSpec.Record.FLAG_ERROR)
        }
        assertThrows(ProtocolV2Exception::class.java) { V2RecordCodec.inspect(mismatchedErrorFlag) }
    }

    @Test
    fun recordSurvivesBleFragmentRoundTrip() {
        val record = V2RecordCodec.encodeEncrypted(
            V2WireSpec.MessageType.SESSION_REQUEST,
            ProtocolV2Fixtures.requestId,
            9uL,
            ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.SESSION_REQUEST, 8),
            ProtocolV2Fixtures.key,
            ProtocolV2Fixtures.nonce,
        )
        val fragments = BleFragmentCodec.fragment(record, 0xffff_ffffL, 64)
        var time = 0L
        val reassembler = BleFragmentReassembler(clockMs = { time })
        var completed: BleFragmentReassembler.Result.Complete? = null
        fragments.forEach {
            val result = reassembler.accept(it)
            if (result is BleFragmentReassembler.Result.Complete) completed = result
            time++
        }
        assertNotNull(completed)
        val completedRecord = requireNotNull(completed).record()
        assertArrayEquals(record, completedRecord)
        assertEquals(
            ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.SESSION_REQUEST, 8),
            V2RecordCodec.decodeEncrypted(
                completedRecord,
                ProtocolV2Fixtures.key,
                ProtocolV2Fixtures.nonce,
            ).body,
        )
        assertTrue(fragments.size > 1)
    }
}
