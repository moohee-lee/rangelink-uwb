package com.astrix.rangelink.transport

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

enum class BoardClaimProvenance(val code: Int) {
    FACTORY_QR(1),
}

class TrustedBoardClaim internal constructor(
    val version: Int,
    val product: String,
    val provenance: BoardClaimProvenance,
    private val boardId: ByteArray,
    val expectedFingerprint: BoardFingerprint,
    private val tlsLeafSha256: ByteArray,
    private val claimId: ByteArray,
    val issuedAtEpochMillis: Long,
    val softApSsid: String,
    val softApPassword: String,
) {
    fun boardIdCopy(): ByteArray = boardId.copyOf()
    fun tlsLeafSha256Copy(): ByteArray = tlsLeafSha256.copyOf()
    fun claimIdCopy(): ByteArray = claimId.copyOf()
    override fun toString(): String = "TrustedBoardClaim(identity=redacted,setup=redacted)"
}

sealed interface TrustedBoardClaimResult {
    data class Verified(val claim: TrustedBoardClaim) : TrustedBoardClaimResult
    data object MissingTrustAnchor : TrustedBoardClaimResult
    data object Malformed : TrustedBoardClaimResult
    data object SignatureRejected : TrustedBoardClaimResult
}

class TrustedBoardClaimVerifier(
    manufacturerPublicKeyDer: ByteArray,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val publicKey: PublicKey? = decodePublicKey(manufacturerPublicKeyDer)

    fun verify(compact: String): TrustedBoardClaimResult {
        val key = publicKey ?: return TrustedBoardClaimResult.MissingTrustAnchor
        val parts = compact.trim().split('.')
        if (parts.size != 3 || parts[0] != PREFIX) return TrustedBoardClaimResult.Malformed
        val payload = decodeBase64Url(parts[1]) ?: return TrustedBoardClaimResult.Malformed
        val signature = decodeBase64Url(parts[2]) ?: return TrustedBoardClaimResult.Malformed
        if (payload.size !in MIN_PAYLOAD_BYTES..MAX_PAYLOAD_BYTES ||
            signature.size !in 64..80
        ) return TrustedBoardClaimResult.Malformed
        val verified = runCatching {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(key)
                update(payload)
                verify(signature)
            }
        }.getOrDefault(false)
        if (!verified) return TrustedBoardClaimResult.SignatureRejected
        return parseVerifiedPayload(payload) ?: TrustedBoardClaimResult.Malformed
    }

    private fun parseVerifiedPayload(payload: ByteArray): TrustedBoardClaimResult.Verified? {
        val input = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN)
        val magic = ByteArray(4).also(input::get)
        if (!MessageDigest.isEqual(magic, MAGIC) ||
            input.get().toInt() and 0xff != VERSION ||
            input.get().toInt() and 0xff != PRODUCT_CODE
        ) return null
        val provenanceCode = input.get().toInt() and 0xff
        if (input.get().toInt() != 0) return null
        val provenance = BoardClaimProvenance.entries.firstOrNull {
            it.code == provenanceCode
        } ?: return null
        val boardId = ByteArray(16).also(input::get)
        val fingerprintBytes = ByteArray(32).also(input::get)
        val tlsDigest = ByteArray(32).also(input::get)
        val claimId = ByteArray(16).also(input::get)
        val issuedAt = input.long
        if (boardId.all { it == 0.toByte() } ||
            fingerprintBytes.all { it == 0.toByte() } ||
            tlsDigest.all { it == 0.toByte() } || claimId.all { it == 0.toByte() } ||
            issuedAt <= 0 || issuedAt > clock() + MAX_FUTURE_SKEW_MS ||
            input.remaining() < 2
        ) return null
        val ssidLength = input.get().toInt() and 0xff
        if (ssidLength !in 1..32 || input.remaining() < ssidLength + 1) return null
        val ssid = decodeUtf8(ByteArray(ssidLength).also(input::get)) ?: return null
        val passwordLength = input.get().toInt() and 0xff
        if (passwordLength != SOFT_AP_PASSWORD_LENGTH || input.remaining() != passwordLength) return null
        val password = decodeUtf8(ByteArray(passwordLength).also(input::get)) ?: return null
        if (!ssid.matches(Regex("RL-SETUP-[0-9A-F]{6}")) ||
            !password.matches(Regex("[A-Za-z0-9_-]{$SOFT_AP_PASSWORD_LENGTH}"))
        ) return null
        val fingerprint = BoardFingerprint.from(fingerprintBytes) ?: return null
        return TrustedBoardClaimResult.Verified(
            TrustedBoardClaim(
                version = VERSION,
                product = PRODUCT,
                provenance = provenance,
                boardId = boardId,
                expectedFingerprint = fingerprint,
                tlsLeafSha256 = tlsDigest,
                claimId = claimId,
                issuedAtEpochMillis = issuedAt,
                softApSsid = ssid,
                softApPassword = password,
            ),
        )
    }

    private fun decodePublicKey(encoded: ByteArray): PublicKey? = runCatching {
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encoded.copyOf()))
        (key as? ECPublicKey)?.takeIf { it.params.curve.field.fieldSize == 256 }
    }.getOrNull()

    private fun decodeBase64Url(value: String): ByteArray? {
        if (value.isEmpty() || value.any { !it.isLetterOrDigit() && it != '-' && it != '_' }) {
            return null
        }
        return runCatching {
            Base64.getUrlDecoder().decode(value)
        }.getOrNull()
    }

    private fun decodeUtf8(value: ByteArray): String? = runCatching {
        StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(value)).toString()
    }.getOrNull()

    companion object {
        const val PREFIX = "rlc1"
        const val VERSION = 1
        const val PRODUCT = "RangeLink"
        private const val PRODUCT_CODE = 1
        private const val FIXED_PAYLOAD_BYTES = 112
        private const val SOFT_AP_PASSWORD_LENGTH = 24
        private const val MIN_PAYLOAD_BYTES = FIXED_PAYLOAD_BYTES + 1 + 1 + 1 + SOFT_AP_PASSWORD_LENGTH
        private const val MAX_PAYLOAD_BYTES = FIXED_PAYLOAD_BYTES + 1 + 32 + 1 + SOFT_AP_PASSWORD_LENGTH
        private const val MAX_FUTURE_SKEW_MS = 86_400_000L
        private val MAGIC = byteArrayOf('R'.code.toByte(), 'L'.code.toByte(), 'C'.code.toByte(), '1'.code.toByte())
    }
}
