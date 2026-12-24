package com.astrix.rangelink.secure

import java.security.MessageDigest
import org.junit.Assert.*
import org.junit.Test

class RegistrationPasswordTest {
    @Test fun passwordEncodingIsSharedWithEdgeWithoutNormalization() {
        val password = "RangeLink-암호123"
        assertArrayEquals(
            MessageDigest.getInstance("SHA-256").digest(
                ("RangeLink registration v1\u0000" + password).toByteArray(Charsets.UTF_8),
            ),
            RegistrationPassword.key(password.toCharArray()),
        )
        assertFalse(RegistrationPassword.key("password123".toCharArray())!!.contentEquals(
            RegistrationPassword.key("Password123".toCharArray())!!,
        ))
    }

    @Test fun passwordBoundsUseUnicodeCharactersAndUtf8Bytes() {
        assertNull(RegistrationPassword.key("1234567".toCharArray()))
        assertNotNull(RegistrationPassword.key("가나다라마바사아".toCharArray()))
        assertNotNull(RegistrationPassword.key("x".repeat(64).toCharArray()))
        assertNull(RegistrationPassword.key("x".repeat(65).toCharArray()))
        assertNull(RegistrationPassword.key("가".repeat(22).toCharArray()))
        assertNull(RegistrationPassword.key(charArrayOf('a','b','c','d','e','f','g','h','\uD800')))
    }
}
