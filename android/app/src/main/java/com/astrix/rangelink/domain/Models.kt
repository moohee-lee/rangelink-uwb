package com.astrix.rangelink.domain

sealed interface RegistrationState {
    data class Unregistered(val savedAlias: String? = null) : RegistrationState
    /**
     * Local fail-closed state. Durable registration material exists, but it is not proven to
     * belong to the currently authenticated board. It must never authorize status UI or UWB.
     */
    data class BoardBindingRequired(val savedAlias: String? = null) : RegistrationState
    data class Pending(
        val alias: String,
        val requestReference: String,
        val submittedAtEpochMillis: Long,
        val statusGeneration: Long = 0,
        val expiresAtEpochMillis: Long? = null,
        val shortKeyFingerprint: String = "",
    ) : RegistrationState
    data class Approved(
        val alias: String,
        val shortKeyFingerprint: String,
        val credentialVersion: Long,
        val registrationId: ByteArray? = null,
        val statusGeneration: Long = 0,
        val expiresAtEpochMillis: Long? = null,
    ) : RegistrationState
    data class Rejected(val alias: String, val reason: String? = null) : RegistrationState
    data class Expired(val alias: String) : RegistrationState
    data class Revoked(
        val alias: String,
        val revokedAtEpochMillis: Long,
        val reason: String? = null,
    ) : RegistrationState
    /**
     * A local removal request is waiting for an authoritative board-side revoke. Registration
     * keys and operation identifiers are retained so that an offline board can be reconciled.
     */
    data class RevocationPending(
        val alias: String,
        val requestedAtEpochMillis: Long,
    ) : RegistrationState
}

sealed interface ConnectionState {
    data object NotConnected : ConnectionState
    data object Discovering : ConnectionState
    data object Connecting : ConnectionState
    data object Authenticating : ConnectionState
    data object Ready : ConnectionState
    data class Ranging(val distanceMeters: Double?) : ConnectionState
    data class Unavailable(val reason: ConnectionUnavailableReason) : ConnectionState
    data object RevokedTerminal : ConnectionState
}

enum class ConnectionUnavailableReason {
    SECURE_BLUETOOTH_TRANSPORT_NOT_AVAILABLE,
    NO_BOARD_SELECTED,
    BLUETOOTH_LE_NOT_PRESENT,
    UWB_NOT_PRODUCTION_CAPABLE,
    UWB_SESSION_REJECTED,
    UWB_CAPABILITY_MISMATCH,
    UWB_SESSION_EXPIRED,
    UWB_PERMISSION_DENIED,
    IDENTITY_STORE_UNAVAILABLE,
    BOARD_IDENTITY_NOT_CONFIRMED,
    BLUETOOTH_PERMISSION_DENIED,
    AUTHENTICATION_FAILED,
    PROTOCOL_ERROR,
}

sealed interface RecoveryState {
    data object Idle : RecoveryState
    data class Scheduled(val attempt: Int, val delayMillis: Long) : RecoveryState
    data class Attempting(val attempt: Int) : RecoveryState
    data object WaitingForPresence : RecoveryState
    data class Blocked(val reason: RecoveryBlockReason) : RecoveryState
    data object RevokedTerminal : RecoveryState
}

enum class RecoveryBlockReason {
    REGISTRATION_REQUIRED,
    REMOTE_REVOCATION_PENDING,
    SECURE_TRANSPORT_UNAVAILABLE,
    UWB_NOT_PRODUCTION_CAPABLE,
    SYSTEM_BACKGROUND_RESTRICTED,
}

enum class SemanticRangingProfile {
    PROVISIONED_UNICAST_DS_TWR,
}

class OpaqueUwbAddress private constructor(private val bytes: ByteArray) {
    val size: Int get() = bytes.size

    fun copyBytes(): ByteArray = bytes.copyOf()

    override fun equals(other: Any?): Boolean =
        other is OpaqueUwbAddress && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "OpaqueUwbAddress(length=$size)"

    companion object {
        val SUPPORTED_LENGTHS: Set<Int> = setOf(2, 8)

        fun from(bytes: ByteArray): OpaqueUwbAddress? =
            bytes.takeIf { it.size in SUPPORTED_LENGTHS }?.let { OpaqueUwbAddress(it.copyOf()) }
    }
}

data class RuntimeUwbCapabilities(
    val distanceSupported: Boolean,
    val supportedProfiles: Set<SemanticRangingProfile>,
    val supportedSessionKeyLengths: Set<Int>,
    val localAddress: OpaqueUwbAddress?,
    val supportedChannels: Set<Int>,
    val supportedSlotDurationsMillis: Set<Int>,
    val supportedUpdateRates: Set<Int>,
    val minimumRangingIntervalMillis: Int,
    val backgroundRangingSupported: Boolean,
)

sealed interface UwbSupportStatus {
    data object Checking : UwbSupportStatus
    data object NotPresent : UwbSupportStatus
    data object PermissionRequired : UwbSupportStatus
    data object Disabled : UwbSupportStatus
    data class DiagnosticOnly(val reason: DiagnosticOnlyReason) : UwbSupportStatus
    data class ProductionCapable(val profile: ProductionUwbProfile) : UwbSupportStatus
    data class EvaluationFailed(val failure: CapabilityFailure) : UwbSupportStatus
}

enum class DiagnosticOnlyReason {
    DISTANCE_NOT_SUPPORTED,
    PROVISIONED_UNICAST_NOT_SUPPORTED,
    SESSION_KEY_LENGTH_NOT_SUPPORTED,
    ADDRESS_LENGTH_NOT_SUPPORTED,
    CHANNEL_NOT_SUPPORTED,
    SLOT_DURATION_NOT_SUPPORTED,
}

enum class CapabilityFailure {
    SERVICE_UNAVAILABLE,
    SECURITY_ERROR,
    UNKNOWN,
}

data class ProductionUwbProfile(
    val rangingProfile: SemanticRangingProfile,
    val sessionKeyLength: Int,
    val localAddress: OpaqueUwbAddress,
    val supportedChannels: Set<Int>,
    val slotDurationMillis: Int,
    val supportedUpdateRates: Set<Int>,
    val minimumRangingIntervalMillis: Int,
    val backgroundRangingSupported: Boolean,
)
