package com.astrix.rangelink.secure

import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import com.astrix.rangelink.protocolv2.CborValue
import com.astrix.rangelink.protocolv2.DeterministicCbor
import com.astrix.rangelink.protocolv2.P256Codec
import com.astrix.rangelink.protocolv2.P256SignatureCodec
import com.astrix.rangelink.protocolv2.ProtocolCrypto
import com.astrix.rangelink.security.DeviceIdentityStore
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

/** Fresh, mutually signed ECDH on the exact authority context of the live channel. */
internal object ProductionChannelRenewal {
    suspend fun perform(
        identityStore: DeviceIdentityStore,
        deviceId: ByteArray,
        peer: RenewalPeer,
        context: ByteArray,
        previousExpiry: Long,
        clock: () -> Long,
        exchange: suspend (ByteArray) -> ByteArray,
    ): AuthenticatedChannelMaterial {
        require(context.size == 32 && context.any { it != 0.toByte() })
        val identity = identityStore.loadOrCreate()
        require(identity.installationId.copyBytes().contentEquals(deviceId))
        require(ProtocolCrypto.sha256(peer.identityKey).contentEquals(peer.fingerprint.copyBytes()))
        val ephemeral = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val publicKey = P256Codec.encodePublicKey(ephemeral.public)
        val signature = identityStore.sign(
            domain(ProductionProtocolV2.ChannelRenewal.CLIENT_SIGNATURE_DOMAIN) + context + publicKey,
        )
        val hello = DeterministicCbor.encodeMap(CborValue.MapValue.of(
            0 to CborValue.Bytes(publicKey), 1 to CborValue.Bytes(signature),
        ))
        val server = exchange(hello)
        require(server.size <= ProductionProtocolV2.ChannelRenewal.INNER_RECORD_MAX_BYTES)
        val body = DeterministicCbor.decodeMap(server)
        require(body.entries().map { it.key }.toSet() == (0uL..4uL).toSet())
        val serverEphemeral = bytes(body, 0, 65)
        val serverNonce = bytes(body, 1, 32)
        val connection = bytes(body, 2, 4)
        require(connection.any { it != 0.toByte() } && serverNonce.any { it != 0.toByte() })
        val expiry = (body[3] as? CborValue.Unsigned)?.value
            ?.takeIf { it <= Long.MAX_VALUE.toULong() }?.toLong()
            ?: throw IllegalArgumentException("Invalid renewal expiry")
        require(expiry > clock() && expiry > previousExpiry &&
            expiry - previousExpiry <= ProductionProtocolV2.ChannelRenewal.CHANNEL_LIFETIME_MS)
        val tbs = DeterministicCbor.encodeMap(body.without(4))
        require(P256SignatureCodec.verifySha256(P256Codec.decodePublicKey(peer.identityKey),
            domain(ProductionProtocolV2.ChannelRenewal.SERVER_SIGNATURE_DOMAIN) + context + hello + tbs,
            bytes(body, 4, 64)))
        val transcript = ProtocolCrypto.sha256(
            domain(ProductionProtocolV2.ChannelRenewal.TRANSCRIPT_DOMAIN) + context + hello + server,
        )
        val shared = P256Codec.ecdh(ephemeral.private, serverEphemeral)
        val secrets = try {
            ProductionKeySchedule.derive(shared, context, serverNonce, connection, transcript)
        } finally { shared.fill(0) }
        try {
            val binding = ProtocolCrypto.sha256(
                domain(ProductionProtocolV2.ChannelRenewal.BINDING_DOMAIN) + transcript + secrets.secureChannelId,
            )
            return AuthenticatedChannelMaterial(deviceId.copyOf(), peer.boardId.copyOf(), peer.fingerprint,
                connection, secrets.clientToServerWriteKey.copyOf(), secrets.serverToClientWriteKey.copyOf(),
                binding, expiry, peer.identityKey.copyOf())
        } finally {
            secrets.clientToServerWriteKey.fill(0)
            secrets.serverToClientWriteKey.fill(0)
            secrets.secureChannelId.fill(0)
        }
    }

    private fun domain(value: String): ByteArray = value.toByteArray(Charsets.US_ASCII)
    private fun bytes(body: CborValue.MapValue, key: Int, size: Int): ByteArray =
        (body[key] as? CborValue.Bytes)?.copyBytes()?.also { require(it.size == size) }
            ?: throw IllegalArgumentException("Invalid renewal field")
}
