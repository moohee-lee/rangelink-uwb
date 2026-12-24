package com.astrix.rangelink.secure

import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest

/** Transient input only: no password or derived key belongs in a registration draft. */
object RegistrationPassword {
    fun key(password: CharArray): ByteArray? {
        if (Character.codePointCount(password, 0, password.size) < 8) return null
        val encoded = try {
            Charsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(password))
        } catch (_: java.nio.charset.CharacterCodingException) {
            return null
        }
        return try {
            if (encoded.remaining() > 64) return null
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update("RangeLink registration v1\u0000".toByteArray(Charsets.UTF_8))
            digest.update(encoded)
            digest.digest()
        } finally {
            if (encoded.hasArray()) encoded.array().fill(0)
        }
    }
}
