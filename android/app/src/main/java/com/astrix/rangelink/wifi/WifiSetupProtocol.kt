package com.astrix.rangelink.wifi

import java.security.MessageDigest

data class VerifiedWifiSetupClaim(
    val boardId: ByteArray,
    val boardIdentityFingerprint: ByteArray,
    val tlsLeafSha256: ByteArray,
    val setupSsid: String,
    val setupPassword: String,
    val productCaDer: ByteArray,
) {
    init {
        require(boardId.size == 16 && boardId.any { it != 0.toByte() })
        require(boardIdentityFingerprint.size == 32 && boardIdentityFingerprint.any { it != 0.toByte() })
        require(tlsLeafSha256.size == 32 && tlsLeafSha256.any { it != 0.toByte() })
        require(setupSsid.matches(Regex("RL-SETUP-[0-9A-F]{6}")))
        require(setupPassword.matches(Regex("[A-Za-z0-9_-]{24}")))
        require(productCaDer.isNotEmpty())
    }

    fun boardIdCopy(): ByteArray = boardId.copyOf()
    fun tlsLeafSha256Copy(): ByteArray = tlsLeafSha256.copyOf()
    fun productCaDerCopy(): ByteArray = productCaDer.copyOf()

    override fun equals(other: Any?): Boolean = other is VerifiedWifiSetupClaim &&
        MessageDigest.isEqual(boardId, other.boardId) &&
        MessageDigest.isEqual(boardIdentityFingerprint, other.boardIdentityFingerprint) &&
        MessageDigest.isEqual(tlsLeafSha256, other.tlsLeafSha256) &&
        setupSsid == other.setupSsid && setupPassword == other.setupPassword &&
        MessageDigest.isEqual(productCaDer, other.productCaDer)

    override fun hashCode(): Int = boardId.contentHashCode()
    override fun toString(): String = "VerifiedWifiSetupClaim(identity=redacted,credentials=redacted)"
}

enum class WifiSetupFailure {
    AUTH_FAILED,
    SSID_NOT_FOUND,
    DHCP_TIMEOUT,
    NETWORK_UNREACHABLE,
    STORAGE_ERROR,
    INTERNAL_RETRY,
}

sealed interface WifiSetupResult {
    data object Connected : WifiSetupResult
    data object ConnectedAwaitingController : WifiSetupResult
    data class BoardRejected(val failure: WifiSetupFailure) : WifiSetupResult
    data class Unavailable(val reason: Reason) : WifiSetupResult {
        enum class Reason {
            PERMISSION,
            SETUP_AP_NOT_FOUND,
            BOARD_IDENTITY_MISMATCH,
            LOCAL_NETWORK_POLICY_BLOCKED,
            PROTOCOL,
            TIMEOUT,
            NETWORK,
        }
    }
}

internal data class WifiSetupSessionResponse(val boardId: ByteArray, val csrf: ByteArray)
internal data class WifiSetupStatusResponse(val status: String, val failure: String)

internal object WifiSetupProtocol {
    private const val SESSION_PREFIX = "{\"schema\":1,\"boardId\":\""
    private const val SESSION_SEPARATOR = "\",\"csrf\":\""
    private const val STATUS_PREFIX = "{\"schema\":1,\"status\":\""
    private const val STATUS_SEPARATOR = "\",\"failure\":\""
    private const val OBJECT_SUFFIX = "\"}"

    fun parseSession(input: String): WifiSetupSessionResponse? {
        val expectedLength = SESSION_PREFIX.length + 32 + SESSION_SEPARATOR.length + 64 + OBJECT_SUFFIX.length
        if (input.length != expectedLength || !input.startsWith(SESSION_PREFIX)) return null
        val boardStart = SESSION_PREFIX.length
        val separatorStart = boardStart + 32
        if (!input.regionMatches(separatorStart, SESSION_SEPARATOR, 0, SESSION_SEPARATOR.length)) return null
        val csrfStart = separatorStart + SESSION_SEPARATOR.length
        if (!input.endsWith(OBJECT_SUFFIX)) return null
        return WifiSetupSessionResponse(
            boardId = decodeHex(input.substring(boardStart, separatorStart)) ?: return null,
            csrf = decodeHex(input.substring(csrfStart, csrfStart + 64)) ?: return null,
        )
    }

    fun parseStatus(input: String): WifiSetupStatusResponse? {
        if (!input.startsWith(STATUS_PREFIX) || !input.endsWith(OBJECT_SUFFIX)) return null
        val separatorStart = input.indexOf(STATUS_SEPARATOR, STATUS_PREFIX.length)
        if (separatorStart < 0) return null
        val status = input.substring(STATUS_PREFIX.length, separatorStart)
        val failureStart = separatorStart + STATUS_SEPARATOR.length
        val failure = input.substring(failureStart, input.length - OBJECT_SUFFIX.length)
        if (status !in setOf("OPEN", "CONNECTING", "CONNECTED", "FAILED", "RATE_LIMITED") ||
            failure !in setOf(
                "NONE", "AUTH_FAILED", "SSID_NOT_FOUND", "DHCP_TIMEOUT",
                "NETWORK_UNREACHABLE", "STORAGE_ERROR", "INTERNAL_RETRY",
            )
        ) return null
        return WifiSetupStatusResponse(status, failure)
    }

    fun encodeSubmission(ssid: String, password: String): ByteArray {
        val ssidBytes = ssid.toByteArray(Charsets.UTF_8)
        val passwordBytes = password.toByteArray(Charsets.UTF_8)
        require(ssidBytes.isNotEmpty() && ssidBytes.size <= 32)
        require(passwordBytes.size <= 64)
        return "ssid=${ssidBytes.toHex()}&psk=${passwordBytes.toHex()}".toByteArray(Charsets.US_ASCII)
    }

    fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun decodeHex(value: String): ByteArray? {
        if (value.length % 2 != 0 || value.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
        return ByteArray(value.length / 2) { index ->
            value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }
}
