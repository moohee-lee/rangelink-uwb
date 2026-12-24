package com.astrix.rangelink.protocolv2

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ProtocolCryptoTest {
    @Test
    fun sha256KnownAnswer() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ProtocolCrypto.sha256("abc".toByteArray()).toHex(),
        )
    }

    @Test
    fun rfc5869Sha256CaseOne() {
        val ikm = ByteArray(22) { 0x0b }
        val salt = "000102030405060708090a0b0c".hex()
        val info = "f0f1f2f3f4f5f6f7f8f9".hex()
        val prk = ProtocolCrypto.hkdfExtractSha256(salt, ikm)
        assertEquals(
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            prk.toHex(),
        )
        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a" +
                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf" +
                "34007208d5b887185865",
            ProtocolCrypto.hkdfExpandSha256(prk, info, 42).toHex(),
        )
    }

    @Test
    fun aes256GcmKnownAnswerAndTamperRejection() {
        val encrypted = ProtocolCrypto.aesGcmEncrypt(
            key = ByteArray(32),
            nonce = ByteArray(12),
            plaintext = ByteArray(16),
        )
        assertEquals(
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
            encrypted.toHex(),
        )
        assertArrayEquals(
            ByteArray(16),
            ProtocolCrypto.aesGcmDecrypt(ByteArray(32), ByteArray(12), encrypted),
        )
        val tampered = encrypted.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        assertThrows(ProtocolV2Exception::class.java) {
            ProtocolCrypto.aesGcmDecrypt(ByteArray(32), ByteArray(12), tampered)
        }
    }

    @Test
    fun genericPrimitivesRejectInvalidLengths() {
        assertThrows(ProtocolV2Exception::class.java) {
            ProtocolCrypto.hkdfExpandSha256(ByteArray(31), byteArrayOf(), 1)
        }
        assertThrows(ProtocolV2Exception::class.java) {
            ProtocolCrypto.hkdfExpandSha256(ByteArray(32), byteArrayOf(), 8161)
        }
        assertThrows(ProtocolV2Exception::class.java) {
            ProtocolCrypto.aesGcmEncrypt(ByteArray(15), ByteArray(12), byteArrayOf())
        }
        assertThrows(ProtocolV2Exception::class.java) {
            ProtocolCrypto.aesGcmEncrypt(ByteArray(32), ByteArray(11), byteArrayOf())
        }
    }

    private fun String.hex(): ByteArray {
        require(length % 2 == 0)
        return ByteArray(length / 2) { index -> substring(index * 2, index * 2 + 2).toInt(16).toByte() }
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
