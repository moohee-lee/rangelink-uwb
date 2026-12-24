package com.astrix.rangelink.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AliasValidatorTest {
    private val validator = AliasValidator()

    @Test
    fun normalizesToNfcWithoutTrimmingOrCollapsing() {
        val result = validator.validate("Cafe\u0301  phone")
        assertEquals(AliasValidator.Result.Valid("Café  phone"), result)
    }

    @Test
    fun allowsEmojiJoinerPrivateUseAndDuplicateLookingNames() {
        assertTrue(validator.validate("가족 👩‍👩‍👧") is AliasValidator.Result.Valid)
        assertTrue(validator.validate("장치\uE000") is AliasValidator.Result.Valid)
        assertTrue(validator.validate("Phone") is AliasValidator.Result.Valid)
        assertTrue(validator.validate("phone") is AliasValidator.Result.Valid)
    }

    @Test
    fun acceptsExactlyThirtyTwoScalarsAndSixtyFourBytes() {
        val result = validator.validate("é".repeat(32))
        assertTrue(result is AliasValidator.Result.Valid)
    }

    @Test
    fun rejectsEmptyAndScalarOverflow() {
        assertInvalid("", AliasValidator.AliasError.EMPTY)
        assertInvalid("a".repeat(33), AliasValidator.AliasError.TOO_MANY_SCALARS)
    }

    @Test
    fun rejectsUtf8ByteOverflowAfterScalarCheck() {
        assertInvalid("😀".repeat(17), AliasValidator.AliasError.TOO_MANY_UTF8_BYTES)
    }

    @Test
    fun rejectsUnicodeWhitespaceOnlyAtBoundaries() {
        assertInvalid(" phone", AliasValidator.AliasError.LEADING_OR_TRAILING_WHITESPACE)
        assertInvalid("phone\u00A0", AliasValidator.AliasError.LEADING_OR_TRAILING_WHITESPACE)
        assertTrue(validator.validate("my phone") is AliasValidator.Result.Valid)
    }

    @Test
    fun rejectsUnpairedSurrogates() {
        assertInvalid("bad\uD800", AliasValidator.AliasError.INVALID_SURROGATE)
        assertInvalid("bad\uDC00", AliasValidator.AliasError.INVALID_SURROGATE)
    }

    @Test
    fun rejectsControlsLineSeparatorsAndBidiControls() {
        listOf(0x0000, 0x001f, 0x007f, 0x009f, 0x2028, 0x2029, 0x061c, 0x200e, 0x202e, 0x2066)
            .forEach { codePoint ->
                assertInvalid(
                    "a${String(Character.toChars(codePoint))}b",
                    AliasValidator.AliasError.FORBIDDEN_CHARACTER,
                )
            }
    }

    @Test
    fun rejectsAllNoncharacterForms() {
        listOf(0xfdd0, 0xfdef, 0xfffe, 0xffff, 0x1fffe, 0x10ffff).forEach { codePoint ->
            assertInvalid(
                "a${String(Character.toChars(codePoint))}",
                AliasValidator.AliasError.FORBIDDEN_CHARACTER,
            )
        }
    }

    private fun assertInvalid(value: String, expected: AliasValidator.AliasError) {
        assertEquals(AliasValidator.Result.Invalid(expected), validator.validate(value))
    }
}
