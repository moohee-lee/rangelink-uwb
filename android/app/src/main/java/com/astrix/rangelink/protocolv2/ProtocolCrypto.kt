package com.astrix.rangelink.protocolv2

import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Generic primitives only. Protocol-specific labels and transcript preimages belong to the registry. */
object ProtocolCrypto {
    const val SHA256_BYTES = 32
    const val AES_GCM_NONCE_BYTES = 12
    const val AES_GCM_TAG_BYTES = 16

    fun sha256(vararg parts: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        parts.forEach(digest::update)
        return digest.digest()
    }

    fun hkdfExtractSha256(salt: ByteArray?, inputKeyMaterial: ByteArray): ByteArray {
        val effectiveSalt = if (salt == null || salt.isEmpty()) ByteArray(SHA256_BYTES) else salt
        return hmacSha256(effectiveSalt, inputKeyMaterial)
    }

    fun hkdfExpandSha256(pseudoRandomKey: ByteArray, info: ByteArray, outputLength: Int): ByteArray {
        if (pseudoRandomKey.size != SHA256_BYTES) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "HKDF-SHA256 PRK must be 32 bytes")
        }
        if (outputLength !in 0..(255 * SHA256_BYTES)) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "HKDF output length is invalid")
        }
        if (outputLength == 0) return byteArrayOf()

        val output = ByteArray(outputLength)
        var previous = byteArrayOf()
        var written = 0
        var counter = 1
        while (written < outputLength) {
            previous = hmacSha256(
                pseudoRandomKey,
                previous + info + byteArrayOf(counter.toByte()),
            )
            val count = minOf(previous.size, outputLength - written)
            previous.copyInto(output, written, 0, count)
            written += count
            counter++
        }
        previous.fill(0)
        return output
    }

    fun hkdfSha256(
        salt: ByteArray?,
        inputKeyMaterial: ByteArray,
        info: ByteArray,
        outputLength: Int,
    ): ByteArray {
        val prk = hkdfExtractSha256(salt, inputKeyMaterial)
        return try {
            hkdfExpandSha256(prk, info, outputLength)
        } finally {
            prk.fill(0)
        }
    }

    fun aesGcmEncrypt(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray = byteArrayOf(),
    ): ByteArray = aesGcm(Cipher.ENCRYPT_MODE, key, nonce, plaintext, associatedData)

    fun aesGcmDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertextAndTag: ByteArray,
        associatedData: ByteArray = byteArrayOf(),
    ): ByteArray {
        if (ciphertextAndTag.size < AES_GCM_TAG_BYTES) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "AES-GCM payload is truncated")
        }
        return aesGcm(Cipher.DECRYPT_MODE, key, nonce, ciphertextAndTag, associatedData)
    }

    fun aesGcmDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        authenticationTag: ByteArray,
        associatedData: ByteArray = byteArrayOf(),
    ): ByteArray {
        if (authenticationTag.size != AES_GCM_TAG_BYTES) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "AES-GCM tag length is invalid")
        }
        if (key.size !in setOf(16, 24, 32)) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "AES key length is invalid")
        }
        if (nonce.size != AES_GCM_NONCE_BYTES) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "AES-GCM nonce must be 12 bytes")
        }
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(AES_GCM_TAG_BYTES * 8, nonce),
            )
            if (associatedData.isNotEmpty()) cipher.updateAAD(associatedData, 0, associatedData.size)
            val plaintext = cipher.update(ciphertext, 0, ciphertext.size) ?: byteArrayOf()
            val final = cipher.doFinal(authenticationTag, 0, authenticationTag.size)
            plaintext + final
        } catch (error: AEADBadTagException) {
            throw ProtocolV2Exception(
                ProtocolViolation.CRYPTO_FAILURE,
                "AES-GCM authentication failed",
                error,
            )
        } catch (error: GeneralSecurityException) {
            throw ProtocolV2Exception(
                ProtocolViolation.CRYPTO_FAILURE,
                "AES-GCM operation failed",
                error,
            )
        }
    }

    fun constantTimeEquals(left: ByteArray, right: ByteArray): Boolean =
        MessageDigest.isEqual(left, right)

    private fun aesGcm(
        mode: Int,
        key: ByteArray,
        nonce: ByteArray,
        input: ByteArray,
        associatedData: ByteArray,
    ): ByteArray {
        if (key.size !in setOf(16, 24, 32)) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "AES key length is invalid")
        }
        if (nonce.size != AES_GCM_NONCE_BYTES) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "AES-GCM nonce must be 12 bytes")
        }
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                mode,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(AES_GCM_TAG_BYTES * 8, nonce),
            )
            if (associatedData.isNotEmpty()) cipher.updateAAD(associatedData, 0, associatedData.size)
            cipher.doFinal(input, 0, input.size)
        } catch (error: AEADBadTagException) {
            throw ProtocolV2Exception(
                ProtocolViolation.CRYPTO_FAILURE,
                "AES-GCM authentication failed",
                error,
            )
        } catch (error: GeneralSecurityException) {
            throw ProtocolV2Exception(
                ProtocolViolation.CRYPTO_FAILURE,
                "AES-GCM operation failed",
                error,
            )
        }
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val keyCopy = key.copyOf()
        val dataCopy = data.copyOf()
        return try {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(keyCopy, "HmacSHA256"))
            mac.doFinal(dataCopy)
        } catch (error: GeneralSecurityException) {
            throw ProtocolV2Exception(
                ProtocolViolation.CRYPTO_FAILURE,
                "HMAC-SHA256 operation failed",
                error,
            )
        } finally {
            keyCopy.fill(0)
            dataCopy.fill(0)
        }
    }
}
