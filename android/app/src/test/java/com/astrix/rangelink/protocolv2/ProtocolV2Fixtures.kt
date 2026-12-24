package com.astrix.rangelink.protocolv2

import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

@OptIn(ExperimentalUnsignedTypes::class)
internal object ProtocolV2Fixtures {
    val requestId: ByteArray get() = bytes(16, 0x10)
    val key: ByteArray get() = bytes(32, 0x40)
    val nonce: ByteArray get() = bytes(12, 0x70)

    private val sec1Key: ByteArray by lazy {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        P256Codec.encodePublicKey(generator.generateKeyPair().public)
    }

    fun bytes(size: Int, seed: Int = 0): ByteArray =
        ByteArray(size) { index -> (seed + index).toByte() }

    fun validRawSignature(): ByteArray = ByteArray(64).also {
        it[31] = 1
        it[63] = 1
    }

    fun capabilityMap(): CborValue.MapValue = CborValue.MapValue.of(
        0 to CborValue.Bool(true),
        1 to CborValue.Bool(true),
        2 to listOfUInt(2uL, 8uL),
        3 to listOfUInt(4uL),
        4 to listOfUInt(5uL, 9uL),
        5 to listOfUInt(9uL, 10uL, 11uL),
        6 to listOfUInt(2uL),
        7 to CborValue.Bool(true),
    )

    fun bodyFor(messageType: Int, addressBytes: Int = 2): CborValue.MapValue = when (messageType) {
        V2WireSpec.MessageType.BOARD_IDENTITY_REQUEST -> CborValue.MapValue.of(0 to CborValue.Bytes(bytes(32)))
        V2WireSpec.MessageType.BOARD_IDENTITY_RESULT -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)), 1 to CborValue.Bytes(sec1Key),
            2 to CborValue.Bytes(bytes(512)), 3 to CborValue.Bytes(validRawSignature()),
        )
        V2WireSpec.MessageType.CLIENT_HELLO -> CborValue.MapValue.of(
            0 to CborValue.ListValue(versionPair()),
            1 to CborValue.Bytes(bytes(32, 1)),
            2 to CborValue.Bytes(bytes(16, 2)),
            3 to CborValue.Bytes(sec1Key),
            4 to CborValue.Bytes(sec1Key),
            5 to capabilityMap(),
            6 to CborValue.Bytes(bytes(32, 6)),
        )
        V2WireSpec.MessageType.SERVER_HELLO -> CborValue.MapValue.of(
            0 to versionPair(),
            1 to CborValue.Bytes(bytes(32, 1)),
            2 to CborValue.Bytes(bytes(16, 2)),
            3 to CborValue.Bytes(sec1Key),
            4 to CborValue.Bytes(bytes(32, 4)),
            5 to CborValue.Bytes(sec1Key),
            6 to capabilityMap(),
            7 to CborValue.Bytes(bytes(4, 7)),
            8 to CborValue.Bytes(bytes(32, 8)),
            9 to CborValue.Bytes(validRawSignature()),
        )
        V2WireSpec.MessageType.CLIENT_FINISH -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(32)),
            1 to CborValue.Bytes(validRawSignature()),
            2 to CborValue.Bytes(bytes(32, 2)),
        )
        V2WireSpec.MessageType.SERVER_FINISH -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(32)),
            1 to CborValue.Bytes(validRawSignature()),
            2 to CborValue.Bytes(bytes(16, 2)),
            3 to u(123456),
        )
        V2WireSpec.MessageType.CHANNEL_RENEWAL_QUERY -> CborValue.MapValue.of(0 to u(1))
        V2WireSpec.MessageType.CHANNEL_RENEWAL_CAPABILITIES -> CborValue.MapValue.of(
            0 to u(1), 1 to u(300000), 2 to u(60000),
        )
        V2WireSpec.MessageType.CHANNEL_RENEWAL_REQUEST -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(32)), 1 to u(0),
            2 to CborValue.Bytes(bytes(16)), 3 to u(1),
            4 to CborValue.Bytes(bytes(16)), 5 to CborValue.Bytes(bytes(128)),
        )
        V2WireSpec.MessageType.CHANNEL_RENEWAL_RESULT -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(32)), 1 to u(0), 2 to u(1),
            3 to CborValue.Bytes(bytes(128)),
        )
        V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMIT -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(32)), 1 to CborValue.Bytes(bytes(32, 1)),
            2 to CborValue.Bytes(bytes(32, 2)),
        )
        V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMITTED -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(32)), 1 to CborValue.Bytes(bytes(32, 1)), 2 to u(123456),
        )
        V2WireSpec.MessageType.CHANNEL_RENEWAL_CONFIRM -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(32)), 1 to CborValue.Bytes(bytes(32, 1)),
        )
        V2WireSpec.MessageType.REGISTER_REQUEST -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)),
            1 to CborValue.Bytes(bytes(32, 1)),
            2 to CborValue.Text("현관 Phone"),
            3 to versionPair(),
            4 to capabilityMap(),
            5 to CborValue.Bytes(bytes(32, 5)),
            6 to CborValue.Bytes(bytes(32, 6)),
            7 to CborValue.Bytes(validRawSignature()),
            8 to u(123456),
            9 to CborValue.Bytes(bytes(16, 9)),
        )
        V2WireSpec.MessageType.REGISTRATION_STATUS -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)),
            1 to CborValue.Bytes(bytes(16, 1)),
            2 to u(2),
            3 to u(7),
            4 to u(3),
            5 to CborValue.Null,
            6 to u(123456),
            7 to CborValue.Null,
            8 to CborValue.Null,
            9 to CborValue.Bytes(bytes(16, 9)),
        )
        V2WireSpec.MessageType.REGISTRATION_UNLOCK -> CborValue.MapValue.of(0 to CborValue.Bytes(bytes(32)))
        V2WireSpec.MessageType.STATUS_QUERY -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)),
            1 to u(7),
            2 to CborValue.Bytes(bytes(16, 2)),
        )
        V2WireSpec.MessageType.SESSION_REQUEST -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)),
            1 to CborValue.Bytes(bytes(16, 1)),
            2 to u(3),
            3 to CborValue.Bytes(bytes(32, 3)),
            4 to CborValue.Bytes(bytes(addressBytes, 4)),
            5 to u(9),
            6 to u(11),
            7 to listOfUInt(4uL),
            8 to CborValue.Bytes(bytes(32, 8)),
            9 to CborValue.Text(V2WireSpec.PRODUCTION_FIRA_PROFILE),
        )
        V2WireSpec.MessageType.SESSION_OFFER -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)),
            1 to CborValue.Bytes(bytes(16, 1)),
            2 to u(3),
            3 to CborValue.Bytes(bytes(16, 3)),
            4 to CborValue.Bytes(bytes(32, 4)),
            5 to u(0x12345678),
            6 to u(0),
            7 to CborValue.Bytes(bytes(addressBytes, 7)),
            8 to CborValue.Bytes(bytes(addressBytes, 8)),
            9 to u(9),
            10 to u(11),
            11 to u(2400),
            12 to CborValue.Text(V2WireSpec.PRODUCTION_FIRA_PROFILE),
            13 to CborValue.Text(V2WireSpec.PRODUCTION_FIRA_CONFIGURATION),
            14 to u(4),
            15 to CborValue.Text(V2WireSpec.PROVISIONED_STS_MODE),
            16 to CborValue.Bytes(bytes(16, 16)),
            17 to u(123456),
            18 to CborValue.Bytes(bytes(32, 18)),
        )
        V2WireSpec.MessageType.SESSION_ACCEPT -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)),
            1 to CborValue.Bytes(bytes(32, 1)),
            2 to u(3),
            3 to CborValue.Text(V2WireSpec.PRODUCTION_FIRA_PROFILE),
            4 to u(123456),
            5 to CborValue.Bytes(bytes(32, 5)),
        )
        V2WireSpec.MessageType.SESSION_START -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)),
            1 to CborValue.Bytes(bytes(32, 1)),
            2 to u(3),
            3 to u(8),
            4 to u(123456),
        )
        V2WireSpec.MessageType.SESSION_STOP -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)),
            1 to u(8),
            2 to u(4),
            3 to u(123456),
        )
        V2WireSpec.MessageType.TELEMETRY -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)),
            1 to CborValue.Bytes(bytes(16, 1)),
            2 to u(3),
            3 to CborValue.Bytes(bytes(16, 3)),
            4 to u(99),
            5 to u(123456),
            6 to u(1250),
            7 to CborValue.Negative(-12),
            8 to u(1),
            9 to CborValue.Bool(true),
            10 to CborValue.Text(V2WireSpec.PROVISIONED_STS_MODE),
            11 to CborValue.Text(V2WireSpec.PRODUCTION_FIRA_PROFILE),
        )
        V2WireSpec.MessageType.ACK -> CborValue.MapValue.of(
            0 to CborValue.Bytes(bytes(16)),
            1 to u(2),
            2 to u(8),
        )
        V2WireSpec.MessageType.ERROR -> CborValue.MapValue.of(
            0 to u(1),
            1 to CborValue.Bytes(bytes(16, 1)),
            2 to CborValue.Text("Malformed request"),
            3 to CborValue.Bool(false),
            4 to u(8),
        )
        else -> error("No fixture for message type $messageType")
    }

    fun flagsFor(messageType: Int): Int = when (messageType) {
        V2WireSpec.MessageType.CHANNEL_RENEWAL_CAPABILITIES,
        V2WireSpec.MessageType.CHANNEL_RENEWAL_RESULT,
        V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMITTED,
        -> V2WireSpec.Record.FLAG_ENCRYPTED or V2WireSpec.Record.FLAG_RESPONSE
        V2WireSpec.MessageType.BOARD_IDENTITY_RESULT -> V2WireSpec.Record.FLAG_RESPONSE
        V2WireSpec.MessageType.CLIENT_HELLO,
        V2WireSpec.MessageType.SERVER_HELLO,
        V2WireSpec.MessageType.BOARD_IDENTITY_REQUEST,
        -> 0
        V2WireSpec.MessageType.ERROR ->
            V2WireSpec.Record.FLAG_ENCRYPTED or V2WireSpec.Record.FLAG_ERROR
        else -> V2WireSpec.Record.FLAG_ENCRYPTED
    }

    fun sequenceFor(messageType: Int): ULong = when (messageType) {
        V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMIT,
        V2WireSpec.MessageType.CHANNEL_RENEWAL_COMMITTED,
        -> 1uL
        V2WireSpec.MessageType.CLIENT_HELLO,
        V2WireSpec.MessageType.SERVER_HELLO,
        V2WireSpec.MessageType.BOARD_IDENTITY_REQUEST,
        V2WireSpec.MessageType.BOARD_IDENTITY_RESULT,
        -> 0uL
        V2WireSpec.MessageType.CLIENT_FINISH,
        V2WireSpec.MessageType.SERVER_FINISH,
        -> 1uL
        else -> 2uL
    }

    fun u(value: Int): CborValue.Unsigned = CborValue.Unsigned(value.toULong())
    fun u(value: Long): CborValue.Unsigned = CborValue.Unsigned(value.toULong())

    private fun versionPair(): CborValue.ListValue = CborValue.ListValue(u(2), u(0))
    private fun listOfUInt(vararg values: ULong): CborValue.ListValue =
        CborValue.ListValue(values.map(CborValue::Unsigned))
}
