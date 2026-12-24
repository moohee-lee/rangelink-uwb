package com.astrix.rangelink.transport

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TrustedBoardClaimVerifierTest {
    @Test
    fun signedFactoryClaimBindsIdentityTlsAndSoftApCredentials() {
        val keys = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val payload = payload()
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(keys.private)
            update(payload)
            sign()
        }
        val compact = "rlc1.${encoded(payload)}.${encoded(signature)}"
        val result = TrustedBoardClaimVerifier(keys.public.encoded) { NOW }.verify(compact)
        assertTrue(result is TrustedBoardClaimResult.Verified)
        val claim = (result as TrustedBoardClaimResult.Verified).claim
        assertEquals("RangeLink", claim.product)
        assertEquals("RL-SETUP-A1B2C3", claim.softApSsid)
        assertEquals("factory_password_1234567", claim.softApPassword)
        assertTrue(claim.toString().contains("redacted"))

        val tampered = payload.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }
        assertEquals(
            TrustedBoardClaimResult.SignatureRejected,
            TrustedBoardClaimVerifier(keys.public.encoded) { NOW }
                .verify("rlc1.${encoded(tampered)}.${encoded(signature)}"),
        )
    }

    @Test
    fun missingOrWrongManufacturerKeyFailsClosed() {
        assertEquals(
            TrustedBoardClaimResult.MissingTrustAnchor,
            TrustedBoardClaimVerifier(ByteArray(0)) { NOW }.verify("rlc1.AA.AA"),
        )
        val keys = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val other = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val payload = payload()
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(other.private)
            update(payload)
            sign()
        }
        assertEquals(
            TrustedBoardClaimResult.SignatureRejected,
            TrustedBoardClaimVerifier(keys.public.encoded) { NOW }
                .verify("rlc1.${encoded(payload)}.${encoded(signature)}"),
        )
    }

    private fun payload(): ByteArray {
        val ssid = "RL-SETUP-A1B2C3".toByteArray()
        val password = "factory_password_1234567".toByteArray()
        return ByteBuffer.allocate(112 + 1 + ssid.size + 1 + password.size)
            .order(ByteOrder.BIG_ENDIAN)
            .put(byteArrayOf('R'.code.toByte(), 'L'.code.toByte(), 'C'.code.toByte(), '1'.code.toByte()))
            .put(1).put(1).put(1).put(0)
            .put(ByteArray(16) { (it + 1).toByte() })
            .put(ByteArray(32) { (it + 2).toByte() })
            .put(ByteArray(32) { (it + 3).toByte() })
            .put(ByteArray(16) { (it + 4).toByte() })
            .putLong(NOW - 1000)
            .put(ssid.size.toByte()).put(ssid)
            .put(password.size.toByte()).put(password)
            .array()
    }

    private fun encoded(value: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(value)

    private companion object {
        const val NOW = 1_800_000_000_000L
    }
}
