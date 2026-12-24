package com.astrix.rangelink.protocolv2

enum class ProtocolViolation {
    MALFORMED,
    UNSUPPORTED_VERSION,
    UNSUPPORTED_MESSAGE,
    RESOURCE_LIMIT,
    OUT_OF_ORDER,
    REPLAY,
    IDEMPOTENCY_CONFLICT,
    INVALID_STATE,
    CRYPTO_FAILURE,
    SCHEMA_VIOLATION,
    EXPIRED,
    TIMEOUT,
}

/** Fail-closed protocol exception whose message is safe to expose in diagnostics. */
class ProtocolV2Exception(
    val violation: ProtocolViolation,
    message: String,
    cause: Throwable? = null,
) : IllegalArgumentException(message, cause)

internal fun protocolFailure(
    violation: ProtocolViolation,
    message: String,
): Nothing = throw ProtocolV2Exception(violation, message)
