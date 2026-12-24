package com.astrix.rangelink.protocolv2

import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class P256CodecTest {
    @Test
    fun sec1RoundTripAndEcdhAgreementUseFixedWidth() {
        val alice = keyPair()
        val bob = keyPair()
        val aliceSec1 = P256Codec.encodePublicKey(alice.public)
        val bobSec1 = P256Codec.encodePublicKey(bob.public)

        assertArrayEquals(aliceSec1, P256Codec.encodePublicKey(P256Codec.decodePublicKey(aliceSec1)))
        assertArrayEquals(aliceSec1, P256Codec.x509ToSec1(alice.public.encoded))
        val aliceSecret = P256Codec.ecdh(alice.private, bobSec1)
        val bobSecret = P256Codec.ecdh(bob.private, aliceSec1)
        assertArrayEquals(aliceSecret, bobSecret)
        assertTrue(aliceSecret.size == 32)
    }

    @Test
    fun invalidSec1EncodingAndOffCurvePointAreRejected() {
        assertThrows(ProtocolV2Exception::class.java) {
            P256Codec.decodePublicKey(ByteArray(64))
        }
        assertThrows(ProtocolV2Exception::class.java) {
            P256Codec.decodePublicKey(ByteArray(65).also { it[0] = 0x02 })
        }
        assertThrows(ProtocolV2Exception::class.java) {
            P256Codec.decodePublicKey(ByteArray(65).also { it[0] = 0x04 })
        }
    }

    @Test
    fun javaDerSignaturesConvertToCanonicalRawAndVerify() {
        val keyPair = keyPair()
        val message = "signed exactly once by SHA256withECDSA".toByteArray()
        val raw = P256SignatureCodec.signSha256(keyPair.private, message)

        assertTrue(P256SignatureCodec.verifySha256(keyPair.public, message, raw))
        assertFalse(
            P256SignatureCodec.verifySha256(
                keyPair.public,
                message + byteArrayOf(0),
                raw,
            ),
        )
        val der = P256SignatureCodec.rawToDer(raw)
        assertArrayEquals(raw, P256SignatureCodec.derToRawLowS(der))
    }

    @Test
    fun zeroHighSAndNonCanonicalDerAreRejected() {
        assertThrows(ProtocolV2Exception::class.java) {
            P256SignatureCodec.validateRawLowS(ByteArray(64))
        }

        val order = BigInteger(
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
            16,
        )
        val highS = ByteArray(64)
        highS[31] = 1
        order.subtract(BigInteger.ONE).toFixed32().copyInto(highS, 32)
        assertThrows(ProtocolV2Exception::class.java) {
            P256SignatureCodec.validateRawLowS(highS)
        }

        listOf(
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01),
            byteArrayOf(0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01),
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x80.toByte(), 0x02, 0x01, 0x01),
        ).forEach { malformed ->
            assertThrows(ProtocolV2Exception::class.java) {
                P256SignatureCodec.derToRawLowS(malformed)
            }
        }
    }

    @Test
    fun sharedSecretNormalizationPadsOnlyValidLeadingZeroForms() {
        assertArrayEquals(
            ByteArray(32).also { it[31] = 1 },
            P256Codec.normalizeSharedSecret(byteArrayOf(1)),
        )
        assertArrayEquals(
            ByteArray(32) { 7 },
            P256Codec.normalizeSharedSecret(byteArrayOf(0) + ByteArray(32) { 7 }),
        )
        assertThrows(ProtocolV2Exception::class.java) {
            P256Codec.normalizeSharedSecret(byteArrayOf(1) + ByteArray(32))
        }
    }

    private fun keyPair() = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }

    private fun BigInteger.toFixed32(): ByteArray {
        val raw = toByteArray().let { if (it.size == 33 && it[0].toInt() == 0) it.copyOfRange(1, 33) else it }
        return ByteArray(32).also { raw.copyInto(it, 32 - raw.size) }
    }
}
