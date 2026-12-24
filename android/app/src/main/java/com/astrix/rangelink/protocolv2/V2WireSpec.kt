package com.astrix.rangelink.protocolv2

import com.astrix.rangelink.protocol.generated.ProductionProtocolV2

/**
 * Production-only RangeLink v2 wire constants.
 *
 * Contract-owned values delegate to the generated production-only registry. Only local transport
 * requirements and derived sets that are absent from that registry live here.
 */
object V2WireSpec {
    const val MAJOR = ProductionProtocolV2.MAJOR
    const val MINOR = ProductionProtocolV2.MINOR
    const val MAGIC = ProductionProtocolV2.Fragment.MAGIC

    object Fragment {
        const val HEADER_BYTES = ProductionProtocolV2.Fragment.HEADER_BYTES
        const val MAX_RECORD_BYTES = ProductionProtocolV2.Fragment.MAX_RECORD_BYTES
        const val REASSEMBLY_TIMEOUT_MS = ProductionProtocolV2.Fragment.REASSEMBLY_TIMEOUT_MS
        const val MINIMUM_ATT_MTU = 23

        const val FLAG_START = ProductionProtocolV2.Fragment.FLAG_START
        const val FLAG_END = ProductionProtocolV2.Fragment.FLAG_END
        const val FLAG_ABORT = ProductionProtocolV2.Fragment.FLAG_ABORT
        const val KNOWN_FLAGS = FLAG_START or FLAG_END or FLAG_ABORT
    }

    object Record {
        const val HEADER_BYTES = ProductionProtocolV2.Record.HEADER_BYTES
        const val AEAD_TAG_BYTES = ProductionProtocolV2.Record.AEAD_TAG_BYTES
        const val MAX_BODY_BYTES = ProductionProtocolV2.Record.MAX_BODY_BYTES

        const val FLAG_ENCRYPTED = ProductionProtocolV2.Record.FLAG_ENCRYPTED
        const val FLAG_RESPONSE = ProductionProtocolV2.Record.FLAG_RESPONSE
        const val FLAG_ERROR = ProductionProtocolV2.Record.FLAG_ERROR
        const val KNOWN_FLAGS = FLAG_ENCRYPTED or FLAG_RESPONSE or FLAG_ERROR

        const val REQUEST_ID_BYTES = ProductionProtocolV2.Limits.REQUEST_ID_BYTES
        const val PLAINTEXT_SEQUENCE: ULong = 0uL
        const val FIRST_SECURE_SEQUENCE: ULong = 1uL
    }

    object MessageType {
        const val CLIENT_HELLO = ProductionProtocolV2.MessageType.CLIENT_HELLO
        const val SERVER_HELLO = ProductionProtocolV2.MessageType.SERVER_HELLO
        const val CLIENT_FINISH = ProductionProtocolV2.MessageType.CLIENT_FINISH
        const val SERVER_FINISH = ProductionProtocolV2.MessageType.SERVER_FINISH
        const val BOARD_IDENTITY_REQUEST = ProductionProtocolV2.MessageType.BOARD_IDENTITY_REQUEST
        const val BOARD_IDENTITY_RESULT = ProductionProtocolV2.MessageType.BOARD_IDENTITY_RESULT
        const val CHANNEL_RENEWAL_QUERY = ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_QUERY
        const val CHANNEL_RENEWAL_CAPABILITIES = ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_CAPABILITIES
        const val CHANNEL_RENEWAL_REQUEST = ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_REQUEST
        const val CHANNEL_RENEWAL_RESULT = ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_RESULT
        const val CHANNEL_RENEWAL_COMMIT = ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_COMMIT
        const val CHANNEL_RENEWAL_COMMITTED = ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_COMMITTED
        const val CHANNEL_RENEWAL_CONFIRM = ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_CONFIRM
        const val REGISTER_REQUEST = ProductionProtocolV2.MessageType.REGISTER_REQUEST
        const val REGISTRATION_STATUS = ProductionProtocolV2.MessageType.REGISTRATION_STATUS
        const val STATUS_QUERY = ProductionProtocolV2.MessageType.STATUS_QUERY
        const val REGISTRATION_UNLOCK = ProductionProtocolV2.MessageType.REGISTRATION_UNLOCK
        const val SESSION_REQUEST = ProductionProtocolV2.MessageType.SESSION_REQUEST
        const val SESSION_OFFER = ProductionProtocolV2.MessageType.SESSION_OFFER
        const val SESSION_ACCEPT = ProductionProtocolV2.MessageType.SESSION_ACCEPT
        const val SESSION_START = ProductionProtocolV2.MessageType.SESSION_START
        const val SESSION_STOP = ProductionProtocolV2.MessageType.SESSION_STOP
        const val TELEMETRY = ProductionProtocolV2.MessageType.TELEMETRY
        const val ACK = ProductionProtocolV2.MessageType.ACK
        const val ERROR = ProductionProtocolV2.MessageType.ERROR

        val ALL: Set<Int> = setOf(
            CLIENT_HELLO,
            SERVER_HELLO,
            CLIENT_FINISH,
            SERVER_FINISH,
            BOARD_IDENTITY_REQUEST,
            BOARD_IDENTITY_RESULT,
            CHANNEL_RENEWAL_QUERY,
            CHANNEL_RENEWAL_CAPABILITIES,
            CHANNEL_RENEWAL_REQUEST,
            CHANNEL_RENEWAL_RESULT,
            CHANNEL_RENEWAL_COMMIT,
            CHANNEL_RENEWAL_COMMITTED,
            CHANNEL_RENEWAL_CONFIRM,
            REGISTER_REQUEST,
            REGISTRATION_STATUS,
            STATUS_QUERY,
            REGISTRATION_UNLOCK,
            SESSION_REQUEST,
            SESSION_OFFER,
            SESSION_ACCEPT,
            SESSION_START,
            SESSION_STOP,
            TELEMETRY,
            ACK,
            ERROR,
        )
    }

    object Limits {
        const val DEVICE_ID_BYTES = ProductionProtocolV2.Limits.DEVICE_ID_BYTES
        const val BOARD_ID_BYTES = ProductionProtocolV2.Limits.BOARD_ID_BYTES
        const val NONCE_BYTES = ProductionProtocolV2.Limits.NONCE_BYTES
        const val FINGERPRINT_BYTES = ProductionProtocolV2.Limits.FINGERPRINT_SHA256_BYTES
        const val P256_SEC1_PUBLIC_KEY_BYTES = 65
        const val P256_RAW_SIGNATURE_BYTES = 64
        const val ANDROIDX_PROVISIONED_STS_KEY_BYTES =
            ProductionProtocolV2.Limits.ANDROIDX_UWB_1_0_PROVISIONED_STS_KEY_BYTES
        const val ALIAS_MAX_UNICODE_SCALARS =
            ProductionProtocolV2.Limits.ALIAS_MAX_UNICODE_SCALARS
        const val ALIAS_MAX_UTF8_BYTES = ProductionProtocolV2.Limits.ALIAS_MAX_UTF8_BYTES
        const val ERROR_DETAIL_MAX_UTF8_BYTES = 192

        val SUPPORTED_UWB_ADDRESS_BYTES: Set<Int> =
            ProductionProtocolV2.Limits.SUPPORTED_UWB_ADDRESS_LENGTHS_BYTES.toSet()
    }

    object RegistrationState {
        val ALL: Set<ULong> = setOf(
            ProductionProtocolV2.RegistrationState.UNREGISTERED.toULong(),
            ProductionProtocolV2.RegistrationState.PENDING.toULong(),
            ProductionProtocolV2.RegistrationState.APPROVED.toULong(),
            ProductionProtocolV2.RegistrationState.REJECTED.toULong(),
            ProductionProtocolV2.RegistrationState.EXPIRED.toULong(),
            ProductionProtocolV2.RegistrationState.REVOKED.toULong(),
        )
    }

    object ErrorCode {
        val ALL: Set<ULong> = setOf(
            ProductionProtocolV2.ErrorCode.MALFORMED.toULong(),
            ProductionProtocolV2.ErrorCode.UNSUPPORTED_VERSION.toULong(),
            ProductionProtocolV2.ErrorCode.UNSUPPORTED_MESSAGE.toULong(),
            ProductionProtocolV2.ErrorCode.INVALID_STATE.toULong(),
            ProductionProtocolV2.ErrorCode.UNAUTHORIZED.toULong(),
            ProductionProtocolV2.ErrorCode.FORBIDDEN.toULong(),
            ProductionProtocolV2.ErrorCode.REPLAY.toULong(),
            ProductionProtocolV2.ErrorCode.OUT_OF_ORDER.toULong(),
            ProductionProtocolV2.ErrorCode.EXPIRED.toULong(),
            ProductionProtocolV2.ErrorCode.IDEMPOTENCY_CONFLICT.toULong(),
            ProductionProtocolV2.ErrorCode.CAPABILITY_MISMATCH.toULong(),
            ProductionProtocolV2.ErrorCode.ALIAS_INVALID.toULong(),
            ProductionProtocolV2.ErrorCode.ADDRESS_LENGTH_UNSUPPORTED.toULong(),
            ProductionProtocolV2.ErrorCode.RESOURCE_LIMIT.toULong(),
            ProductionProtocolV2.ErrorCode.CRYPTO_FAILURE.toULong(),
            ProductionProtocolV2.ErrorCode.NOT_FOUND.toULong(),
            ProductionProtocolV2.ErrorCode.REVOCATION_REQUIRED.toULong(),
            ProductionProtocolV2.ErrorCode.INTERNAL.toULong(),
        )
    }

    const val PRODUCTION_FIRA_PROFILE =
        ProductionProtocolV2.Fira.PROFILE
    const val PRODUCTION_FIRA_CONFIGURATION = ProductionProtocolV2.Fira.CONFIG_NAME
    const val PROVISIONED_STS_MODE = "provisioned"
    val PRODUCTION_ANDROIDX_CONFIG_ID: ULong =
        ProductionProtocolV2.Fira.ANDROIDX_CONFIG_ID.toULong()
    const val SLOT_DURATION_RSTU: ULong = 2400uL
}
