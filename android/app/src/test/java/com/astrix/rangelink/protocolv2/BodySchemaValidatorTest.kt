package com.astrix.rangelink.protocolv2

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class BodySchemaValidatorTest {
    @Test
    fun everyRegisteredMessageSchemaAcceptsItsCanonicalFixture() {
        V2WireSpec.MessageType.ALL.forEach { messageType ->
            BodySchemaValidator.validate(
                messageType = messageType,
                recordFlags = ProtocolV2Fixtures.flagsFor(messageType),
                sequence = ProtocolV2Fixtures.sequenceFor(messageType),
                body = ProtocolV2Fixtures.bodyFor(messageType),
            )
        }
    }

    @Test
    fun renewalRejectsWrongDirectionAndUnboundedOrWrongStageRecords() {
        val requestType = V2WireSpec.MessageType.CHANNEL_RENEWAL_REQUEST
        val request = ProtocolV2Fixtures.bodyFor(requestType)
        assertSchemaFailure(request.with(1, ProtocolV2Fixtures.u(4)), requestType)
        assertSchemaFailure(request.with(1, ProtocolV2Fixtures.u(1)), requestType)
        assertSchemaFailure(request.with(3, ProtocolV2Fixtures.u(0)), requestType)
        assertSchemaFailure(request.with(5, CborValue.Bytes(ByteArray(257))), requestType)
        assertSchemaFailure(request.with(5, CborValue.Bytes(ByteArray(0))), requestType)
        assertSchemaFailure(request.with(1, ProtocolV2Fixtures.u(2)), requestType)
        assertSchemaFailure(request, requestType, flags = V2WireSpec.Record.FLAG_ENCRYPTED or V2WireSpec.Record.FLAG_RESPONSE)
        BodySchemaValidator.validate(requestType, ProtocolV2Fixtures.flagsFor(requestType), 2uL,
            request.with(1, ProtocolV2Fixtures.u(2)).with(5, CborValue.Bytes(ByteArray(0))))
        val resultType = V2WireSpec.MessageType.CHANNEL_RENEWAL_RESULT
        val result = ProtocolV2Fixtures.bodyFor(resultType)
        assertSchemaFailure(result.with(3, CborValue.Bytes(ByteArray(257))), resultType)
        assertSchemaFailure(result.with(2, ProtocolV2Fixtures.u(4)), resultType)
        assertSchemaFailure(result, resultType, flags = V2WireSpec.Record.FLAG_ENCRYPTED)
    }

    @Test
    fun missingAndUnknownFieldsAreRejectedAtMinorZero() {
        val body = ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.STATUS_QUERY)
        assertSchemaFailure(body.without(0), V2WireSpec.MessageType.STATUS_QUERY)
        assertSchemaFailure(body.with(99, ProtocolV2Fixtures.u(1)), V2WireSpec.MessageType.STATUS_QUERY)
    }

    @Test
    fun onlyTwoAndEightByteUwbAddressesAreAccepted() {
        listOf(2, 8).forEach { addressBytes ->
            BodySchemaValidator.validate(
                V2WireSpec.MessageType.SESSION_REQUEST,
                V2WireSpec.Record.FLAG_ENCRYPTED,
                2uL,
                ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.SESSION_REQUEST, addressBytes),
            )
            BodySchemaValidator.validate(
                V2WireSpec.MessageType.SESSION_OFFER,
                V2WireSpec.Record.FLAG_ENCRYPTED,
                2uL,
                ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.SESSION_OFFER, addressBytes),
            )
        }
        assertSchemaFailure(
            ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.SESSION_REQUEST, 3),
            V2WireSpec.MessageType.SESSION_REQUEST,
        )
    }

    @Test
    fun aliasAndProductionOnlyConstantsFailClosed() {
        val register = ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.REGISTER_REQUEST)
        listOf(" phone", "phone\u202E", "😀".repeat(17)).forEach { alias ->
            assertSchemaFailure(
                register.with(2, CborValue.Text(alias)),
                V2WireSpec.MessageType.REGISTER_REQUEST,
            )
        }

        val offer = ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.SESSION_OFFER)
        assertSchemaFailure(offer.with(14, ProtocolV2Fixtures.u(1)), V2WireSpec.MessageType.SESSION_OFFER)
        assertSchemaFailure(
            offer.with(15, CborValue.Text("static")),
            V2WireSpec.MessageType.SESSION_OFFER,
        )

        val telemetry = ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.TELEMETRY)
        assertSchemaFailure(
            telemetry.with(9, CborValue.Bool(false)),
            V2WireSpec.MessageType.TELEMETRY,
        )
    }

    @Test
    fun capabilityArraysEnforceU8UniquenessAndUnsupportedSemantics() {
        val hello = ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.CLIENT_HELLO)
        val capabilities = hello[5] as CborValue.MapValue
        val widened = capabilities.with(
            3,
            CborValue.ListValue(CborValue.Unsigned(0x1_0000uL)),
        )
        assertSchemaFailure(
            hello.with(5, widened),
            V2WireSpec.MessageType.CLIENT_HELLO,
        )
        assertSchemaFailure(
            hello.with(
                5,
                capabilities.with(
                    4,
                    CborValue.ListValue(
                        CborValue.Unsigned(9uL),
                        CborValue.Unsigned(9uL),
                    ),
                ),
            ),
            V2WireSpec.MessageType.CLIENT_HELLO,
        )
        val unsupported = CborValue.MapValue.of(
            0 to CborValue.Bool(false),
            1 to CborValue.Bool(false),
            2 to CborValue.ListValue(emptyList()),
            3 to CborValue.ListValue(emptyList()),
            4 to CborValue.ListValue(emptyList()),
            5 to CborValue.ListValue(emptyList()),
            6 to CborValue.ListValue(emptyList()),
            7 to CborValue.Bool(false),
        )
        BodySchemaValidator.validate(
            V2WireSpec.MessageType.CLIENT_HELLO,
            recordFlags = 0,
            sequence = 0uL,
            body = hello.with(5, unsupported),
        )
        assertSchemaFailure(
            hello.with(5, unsupported.with(1, CborValue.Bool(true))),
            V2WireSpec.MessageType.CLIENT_HELLO,
        )
    }

    @Test
    fun securityModeSequenceAndErrorFlagAreValidated() {
        val hello = ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.CLIENT_HELLO)
        assertSchemaFailure(
            hello,
            V2WireSpec.MessageType.CLIENT_HELLO,
            flags = V2WireSpec.Record.FLAG_ENCRYPTED,
            sequence = 1uL,
        )

        val finish = ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.CLIENT_FINISH)
        assertSchemaFailure(
            finish,
            V2WireSpec.MessageType.CLIENT_FINISH,
            flags = V2WireSpec.Record.FLAG_ENCRYPTED,
            sequence = 2uL,
        )

        val error = ProtocolV2Fixtures.bodyFor(V2WireSpec.MessageType.ERROR)
        assertSchemaFailure(
            error,
            V2WireSpec.MessageType.ERROR,
            flags = V2WireSpec.Record.FLAG_ENCRYPTED,
            sequence = 2uL,
        )
    }

    private fun assertSchemaFailure(
        body: CborValue.MapValue,
        messageType: Int,
        flags: Int = ProtocolV2Fixtures.flagsFor(messageType),
        sequence: ULong = ProtocolV2Fixtures.sequenceFor(messageType),
    ) {
        val error = assertThrows(ProtocolV2Exception::class.java) {
            BodySchemaValidator.validate(messageType, flags, sequence, body)
        }
        assertEquals(ProtocolViolation.SCHEMA_VIOLATION, error.violation)
    }

    private fun CborValue.MapValue.with(key: Int, value: CborValue): CborValue.MapValue {
        val copy = entries().associate { it.key to it.value }.toMutableMap()
        copy[key.toULong()] = value
        return CborValue.MapValue.of(copy)
    }
}
