package com.astrix.rangelink.domain

import java.nio.charset.StandardCharsets
import java.text.Normalizer

/** Canonical alias policy shared by every RangeLink protocol participant. */
class AliasValidator {
    sealed interface Result {
        data class Valid(val normalized: String) : Result
        data class Invalid(val reason: AliasError) : Result
    }

    enum class AliasError {
        EMPTY,
        TOO_MANY_SCALARS,
        TOO_MANY_UTF8_BYTES,
        INVALID_SURROGATE,
        LEADING_OR_TRAILING_WHITESPACE,
        FORBIDDEN_CHARACTER,
    }

    fun validate(input: String): Result {
        if (containsUnpairedSurrogate(input)) return Result.Invalid(AliasError.INVALID_SURROGATE)

        val normalized = Normalizer.normalize(input, Normalizer.Form.NFC)
        val scalarCount = normalized.codePointCount(0, normalized.length)
        if (scalarCount == 0) return Result.Invalid(AliasError.EMPTY)
        if (scalarCount > MAX_SCALARS) return Result.Invalid(AliasError.TOO_MANY_SCALARS)
        if (normalized.toByteArray(StandardCharsets.UTF_8).size > MAX_UTF8_BYTES) {
            return Result.Invalid(AliasError.TOO_MANY_UTF8_BYTES)
        }

        val first = normalized.codePointAt(0)
        val last = normalized.codePointBefore(normalized.length)
        if (isUnicodeWhitespace(first) || isUnicodeWhitespace(last)) {
            return Result.Invalid(AliasError.LEADING_OR_TRAILING_WHITESPACE)
        }

        var index = 0
        while (index < normalized.length) {
            val codePoint = normalized.codePointAt(index)
            if (isForbidden(codePoint)) return Result.Invalid(AliasError.FORBIDDEN_CHARACTER)
            index += Character.charCount(codePoint)
        }
        return Result.Valid(normalized)
    }

    private fun containsUnpairedSurrogate(value: String): Boolean {
        var index = 0
        while (index < value.length) {
            val character = value[index]
            when {
                Character.isHighSurrogate(character) -> {
                    if (index + 1 >= value.length || !Character.isLowSurrogate(value[index + 1])) {
                        return true
                    }
                    index += 2
                }
                Character.isLowSurrogate(character) -> return true
                else -> index += 1
            }
        }
        return false
    }

    private fun isUnicodeWhitespace(codePoint: Int): Boolean =
        Character.isWhitespace(codePoint) || Character.isSpaceChar(codePoint)

    private fun isForbidden(codePoint: Int): Boolean =
        codePoint in 0x0000..0x001f ||
            codePoint in 0x007f..0x009f ||
            codePoint == 0x2028 ||
            codePoint == 0x2029 ||
            codePoint == 0x061c ||
            codePoint in 0x200e..0x200f ||
            codePoint in 0x202a..0x202e ||
            codePoint in 0x2066..0x2069 ||
            codePoint in 0xfdd0..0xfdef ||
            (codePoint and 0xffff) == 0xfffe ||
            (codePoint and 0xffff) == 0xffff

    private companion object {
        const val MAX_SCALARS = 32
        const val MAX_UTF8_BYTES = 64
    }
}
