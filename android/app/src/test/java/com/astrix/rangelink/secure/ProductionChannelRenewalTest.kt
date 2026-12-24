package com.astrix.rangelink.secure

import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import com.astrix.rangelink.protocolv2.CborValue
import com.astrix.rangelink.protocolv2.DeterministicCbor
import com.astrix.rangelink.protocolv2.P256Codec
import com.astrix.rangelink.protocolv2.P256SignatureCodec
import com.astrix.rangelink.protocolv2.ProtocolCrypto
import com.astrix.rangelink.security.DeviceIdentityStore
import com.astrix.rangelink.security.InstallationId
import com.astrix.rangelink.security.PublicDeviceIdentity
import com.astrix.rangelink.transport.BoardFingerprint
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ProductionChannelRenewalTest {
    private val client = keyPair()
    private val board = keyPair()
    private val device = ByteArray(16) { (it + 1).toByte() }
    private val context = ByteArray(32) { (it + 21).toByte() }
    private val now = 1_700_000_000_000L
    private val store = object : DeviceIdentityStore {
        override suspend fun loadOrCreate() = PublicDeviceIdentity(
            InstallationId.from(device), P256Codec.encodePublicKey(client.public),
        )
        override suspend fun sign(message: ByteArray) = P256SignatureCodec.signSha256(client.private, message)
    }
    private val peer = P256Codec.encodePublicKey(board.public).let {
        RenewalPeer(ByteArray(16) { 7 }, requireNotNull(BoardFingerprint.from(ProtocolCrypto.sha256(it))), it)
    }

    @Test
    fun bothSignaturesBindFreshEcdhToTheExistingAuthorityContext() = runTest {
        var serverKeys: DirectionalChannelSecrets? = null
        val material = ProductionChannelRenewal.perform(store, device, peer, context, now + 60_000, { now }) { hello ->
            response(hello, context, now + 300_000) { serverKeys = it }
        }
        assertArrayEquals(requireNotNull(serverKeys).clientToServerWriteKey, material.clientWriteKey)
        assertArrayEquals(requireNotNull(serverKeys).serverToClientWriteKey, material.serverWriteKey)
        assertArrayEquals(device, material.deviceId)
        material.close()
        assertTrue(material.clientWriteKey.all { it == 0.toByte() })
    }

    @Test
    fun aResponseSignedForAnotherAuthorityContextIsRejected() = runTest {
        val failure = runCatching {
            ProductionChannelRenewal.perform(store, device, peer, context, now + 60_000, { now }) { hello ->
                response(hello, context.copyOf().also { it[0] = 0 }, now + 300_000, verifyClient = false)
            }
        }.exceptionOrNull()
        assertTrue(failure is IllegalArgumentException)
    }

    @Test
    fun tamperedServerSignatureIsRejectedBeforeKeysAreReturned() = runTest {
        val failure = runCatching {
            ProductionChannelRenewal.perform(store, device, peer, context, now + 60_000, { now }) { hello ->
                response(hello, context, now + 300_000).also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
            }
        }.exceptionOrNull()
        assertTrue(failure is IllegalArgumentException)
    }

    @Test
    fun expiredOrUnboundedCandidateLeaseIsRejected() = runTest {
        for (expiry in listOf(now, now + 60_000, now + 360_001)) {
            val failure = runCatching {
                ProductionChannelRenewal.perform(store, device, peer, context, now + 60_000, { now }) { hello ->
                    response(hello, context, expiry)
                }
            }.exceptionOrNull()
            assertTrue(failure is IllegalArgumentException)
        }
    }

    private fun response(
        hello: ByteArray, authority: ByteArray, expiry: Long,
        verifyClient: Boolean = true, derived: (DirectionalChannelSecrets) -> Unit = {},
    ): ByteArray {
        val request = DeterministicCbor.decodeMap(hello)
        val ephemeral = bytes(request, 0)
        if (verifyClient) assertTrue(P256SignatureCodec.verifySha256(client.public,
            domain(ProductionProtocolV2.ChannelRenewal.CLIENT_SIGNATURE_DOMAIN) + authority + ephemeral,
            bytes(request, 1)))
        val server = keyPair()
        val nonce = ByteArray(32) { (it + 71).toByte() }
        val connection = byteArrayOf(1, 2, 3, 4)
        val unsigned = CborValue.MapValue.of(
            0 to CborValue.Bytes(P256Codec.encodePublicKey(server.public)), 1 to CborValue.Bytes(nonce),
            2 to CborValue.Bytes(connection), 3 to CborValue.Unsigned(expiry.toULong()),
        )
        val signature = P256SignatureCodec.signSha256(board.private,
            domain(ProductionProtocolV2.ChannelRenewal.SERVER_SIGNATURE_DOMAIN) + authority + hello +
                DeterministicCbor.encodeMap(unsigned))
        val body = CborValue.MapValue.of(unsigned.entries().associate { it.key to it.value } +
            (4uL to CborValue.Bytes(signature)))
        val wire = DeterministicCbor.encodeMap(body)
        val transcript = ProtocolCrypto.sha256(
            domain(ProductionProtocolV2.ChannelRenewal.TRANSCRIPT_DOMAIN) + authority + hello + wire,
        )
        val shared = P256Codec.ecdh(server.private, ephemeral)
        derived(ProductionKeySchedule.derive(shared, authority, nonce, connection, transcript))
        shared.fill(0)
        return wire
    }

    private fun bytes(value: CborValue.MapValue, key: Int) = (value[key] as CborValue.Bytes).copyBytes()
    private fun domain(value: String) = value.toByteArray(Charsets.US_ASCII)
    private fun keyPair() = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
}
