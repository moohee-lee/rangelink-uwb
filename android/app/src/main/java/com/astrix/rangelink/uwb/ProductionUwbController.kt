package com.astrix.rangelink.uwb

import android.content.Context
import androidx.core.uwb.RangingParameters
import androidx.core.uwb.RangingResult
import androidx.core.uwb.UwbAddress
import androidx.core.uwb.UwbComplexChannel
import androidx.core.uwb.UwbControllerSessionScope
import androidx.core.uwb.UwbDevice
import androidx.core.uwb.UwbManager
import com.astrix.rangelink.domain.OpaqueUwbAddress
import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onCompletion

/** Parameters advertised to an authenticated board before it creates an offer. */
data class LocalUwbProposal(
    val clientSessionNonce: ByteArray,
    val phoneAddress: OpaqueUwbAddress,
    val channel: Int,
    val preambleIndex: Int,
    val supportedConfigIds: Set<Int> = setOf(ProductionProtocolV2.Fira.ANDROIDX_CONFIG_ID),
) {
    init {
        require(clientSessionNonce.size == NONCE_BYTES)
        require(channel > 0)
        require(preambleIndex > 0)
    }

    fun nonceCopy(): ByteArray = clientSessionNonce.copyOf()

    private companion object {
        const val NONCE_BYTES = 32
    }
}

/** A session offer after the secure BLE channel authenticated and hash-validated it. */
data class AuthenticatedSessionOffer(
    val deviceId: ByteArray,
    val registrationId: ByteArray,
    val credentialGeneration: Long,
    val sessionHandle: ByteArray,
    val sessionNonce: ByteArray,
    val sessionId: Int,
    val subSessionId: Int,
    val phoneAddress: OpaqueUwbAddress,
    val boardAddress: OpaqueUwbAddress,
    val channel: Int,
    val preambleIndex: Int,
    val slotDurationRstu: Int,
    val firaProfile: String,
    val firaConfiguration: String,
    val androidxConfigId: Int,
    val stsMode: String,
    val provisionedSessionKey: ByteArray,
    val expiresAtEpochMillis: Long,
    val offerHash: ByteArray,
    val hashAuthenticated: Boolean,
) {
    init {
        require(deviceId.size == 16)
        require(registrationId.size == 16)
        require(sessionHandle.size == 16)
        require(sessionNonce.size == 32)
        require(offerHash.size == 32)
    }

    fun keyCopy(): ByteArray = provisionedSessionKey.copyOf()
}

data class AuthenticatedSessionStart(
    val sessionHandle: ByteArray,
    val offerHash: ByteArray,
    val credentialGeneration: Long,
    val startGeneration: Long,
    val startDeadlineEpochMillis: Long,
    val authenticated: Boolean,
)

data class ExpectedRegistration(
    val deviceId: ByteArray,
    val registrationId: ByteArray,
    val credentialGeneration: Long,
)

sealed interface UwbSessionEvent {
    data object Initialized : UwbSessionEvent
    data class Distance(val meters: Double) : UwbSessionEvent
    data object MeasurementUnavailable : UwbSessionEvent
    data class PeerDisconnected(val reason: Int) : UwbSessionEvent
    data class Failed(val reason: Int) : UwbSessionEvent
}

internal fun RangingResult.toSessionEvent(): UwbSessionEvent = when (this) {
    is RangingResult.RangingResultInitialized -> UwbSessionEvent.Initialized
    is RangingResult.RangingResultPosition -> {
        val meters = position.distance?.value
        // Preserve the reported sign and value, including negative distances.
        // Only an absent or non-finite measurement has no displayable value.
        if (meters == null || !meters.isFinite()) {
            UwbSessionEvent.MeasurementUnavailable
        } else {
            UwbSessionEvent.Distance(meters.toDouble())
        }
    }
    is RangingResult.RangingResultPeerDisconnected -> UwbSessionEvent.PeerDisconnected(reason)
    is RangingResult.RangingResultFailure -> UwbSessionEvent.Failed(reason)
}

enum class UwbOfferRejection {
    BOARD_BUSY,
    BOARD_REJECTED,
    CAPABILITY_MISMATCH,
    REGISTRATION_UNAVAILABLE,
    UNAUTHENTICATED,
    WRONG_REGISTRATION,
    STALE_CREDENTIAL,
    EXPIRED,
    START_MISMATCH,
    ADDRESS_MISMATCH,
    COMPLEX_CHANNEL_MISMATCH,
    UNSUPPORTED_PROFILE,
    INVALID_SESSION_MATERIAL,
}

sealed interface UwbStartResult {
    data class Started(val events: Flow<UwbSessionEvent>) : UwbStartResult
    data class Rejected(val reason: UwbOfferRejection) : UwbStartResult
}

class ReservedControllerScope internal constructor(
    val scope: UwbControllerSessionScope,
    val proposal: LocalUwbProposal,
) {
    private val consumed = AtomicBoolean(false)

    fun consume(): Boolean = consumed.compareAndSet(false, true)
}

/**
 * Production-only AndroidX UWB adapter. Every proposal owns a newly-created controller scope;
 * session material exists only in memory and is zeroed when collection ends.
 */
class AndroidProductionUwbController(
    context: Context,
    private val secureRandom: SecureRandom = SecureRandom(),
    private val elapsedClock: () -> Long = android.os.SystemClock::elapsedRealtime,
    private val scopeFactory: suspend () -> UwbControllerSessionScope = {
        UwbManager.createInstance(context.applicationContext).controllerSessionScope()
    },
    private val sessionMaterialGuard: FreshSessionMaterialGuard = FreshSessionMaterialGuard(),
) {
    suspend fun reserve(): ReservedControllerScope {
        val scope = scopeFactory()
        if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
            when (scope.uwbComplexChannel.preambleIndex) {
                9 -> android.util.Log.i("RangeLinkBle", "UWB proposal: preamble 9")
                10 -> android.util.Log.i("RangeLinkBle", "UWB proposal: preamble 10")
                11 -> android.util.Log.i("RangeLinkBle", "UWB proposal: preamble 11")
                12 -> android.util.Log.i("RangeLinkBle", "UWB proposal: preamble 12")
                else -> android.util.Log.i("RangeLinkBle", "UWB proposal: preamble outside BPRF profile")
            }
        }
        val localAddress = requireNotNull(OpaqueUwbAddress.from(scope.localAddress.address)) {
            "The platform returned an unsupported opaque UWB address length"
        }
        val nonce = ByteArray(SESSION_NONCE_BYTES).also(secureRandom::nextBytes)
        return ReservedControllerScope(
            scope = scope,
            proposal = LocalUwbProposal(
                clientSessionNonce = nonce,
                phoneAddress = localAddress,
                channel = scope.uwbComplexChannel.channel,
                preambleIndex = scope.uwbComplexChannel.preambleIndex,
            ),
        )
    }

    internal fun start(
        reservation: ReservedControllerScope,
        expected: ExpectedRegistration,
        offer: AuthenticatedSessionOffer,
        start: AuthenticatedSessionStart,
        requestTimes: RangingRequestTimes,
    ): UwbStartResult {
        val boardNow = requestTimes.upperBoardEpochMillis(
            offer.expiresAtEpochMillis, start.startDeadlineEpochMillis, elapsedClock(),
        )
        val rejection = if (boardNow == null) UwbOfferRejection.EXPIRED
            else validate(reservation, expected, offer, start, boardNow)
        if (rejection != null || !reservation.consume() || !sessionMaterialGuard.accept(offer)) {
            offer.provisionedSessionKey.fill(0)
            return UwbStartResult.Rejected(rejection ?: UwbOfferRejection.INVALID_SESSION_MATERIAL)
        }

        val key = offer.keyCopy()
        offer.provisionedSessionKey.fill(0)
        val parameters = try {
            RangingParameters(
                uwbConfigType = RangingParameters.CONFIG_PROVISIONED_UNICAST_DS_TWR,
                sessionId = offer.sessionId,
                subSessionId = offer.subSessionId,
                sessionKeyInfo = key,
                subSessionKeyInfo = null,
                complexChannel = UwbComplexChannel(offer.channel, offer.preambleIndex),
                peerDevices = listOf(UwbDevice(UwbAddress(offer.boardAddress.copyBytes()))),
                updateRateType = RangingParameters.RANGING_UPDATE_RATE_AUTOMATIC,
                slotDurationMillis = RangingParameters.RANGING_SLOT_DURATION_2_MILLIS,
            )
        } catch (error: IllegalArgumentException) {
            key.fill(0)
            return UwbStartResult.Rejected(UwbOfferRejection.INVALID_SESSION_MATERIAL)
        }

        val platformEvents = try {
            reservation.scope.prepareSession(parameters)
        } catch (cancelled: CancellationException) {
            key.fill(0)
            throw cancelled
        } catch (_: Exception) {
            key.fill(0)
            return UwbStartResult.Rejected(UwbOfferRejection.INVALID_SESSION_MATERIAL)
        }
        val events = platformEvents
            .map { it.toSessionEvent() }
            .onCompletion { key.fill(0) }
        return UwbStartResult.Started(events)
    }

    internal fun validate(
        reservation: ReservedControllerScope,
        expected: ExpectedRegistration,
        offer: AuthenticatedSessionOffer,
        start: AuthenticatedSessionStart,
        nowEpochMillis: Long,
    ): UwbOfferRejection? {
        return ProductionUwbOfferValidator.validate(reservation, expected, offer, start, nowEpochMillis)
    }

    companion object {
        const val REQUIRED_SLOT_DURATION_RSTU = 2400
        const val PROVISIONED_KEY_BYTES = 16
        const val PROVISIONED_STS_MODE = "provisioned"
        private const val SESSION_NONCE_BYTES = 32
    }
}

/** In-memory only replay guard; it deliberately does not persist any session secret material. */
class FreshSessionMaterialGuard(private val capacity: Int = 32) {
    private val fingerprints = LinkedHashSet<String>()

    init {
        require(capacity > 0)
    }

    @Synchronized
    fun accept(offer: AuthenticatedSessionOffer): Boolean {
        val sessionId = byteArrayOf(
            (offer.sessionId ushr 24).toByte(),
            (offer.sessionId ushr 16).toByte(),
            (offer.sessionId ushr 8).toByte(),
            offer.sessionId.toByte(),
        )
        val digest = MessageDigest.getInstance("SHA-256").digest(
            sessionId + offer.sessionHandle + offer.sessionNonce + offer.provisionedSessionKey,
        )
        val fingerprint = digest.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        digest.fill(0)
        if (!fingerprints.add(fingerprint)) return false
        while (fingerprints.size > capacity) fingerprints.remove(fingerprints.first())
        return true
    }
}

internal object ProductionUwbOfferValidator {
    fun validate(
        reservation: ReservedControllerScope,
        expected: ExpectedRegistration,
        offer: AuthenticatedSessionOffer,
        start: AuthenticatedSessionStart,
        nowEpochMillis: Long,
    ): UwbOfferRejection? {
        if (!offer.hashAuthenticated || !start.authenticated) return UwbOfferRejection.UNAUTHENTICATED
        if (
            !MessageDigest.isEqual(expected.deviceId, offer.deviceId) ||
            !MessageDigest.isEqual(expected.registrationId, offer.registrationId)
        ) return UwbOfferRejection.WRONG_REGISTRATION
        if (
            offer.credentialGeneration != expected.credentialGeneration ||
            start.credentialGeneration != expected.credentialGeneration
        ) return UwbOfferRejection.STALE_CREDENTIAL
        if (offer.expiresAtEpochMillis <= nowEpochMillis || start.startDeadlineEpochMillis <= nowEpochMillis) {
            return UwbOfferRejection.EXPIRED
        }
        if (
            !MessageDigest.isEqual(offer.sessionHandle, start.sessionHandle) ||
            !MessageDigest.isEqual(offer.offerHash, start.offerHash) ||
            start.startGeneration <= 0
        ) return UwbOfferRejection.START_MISMATCH
        if (offer.phoneAddress != reservation.proposal.phoneAddress) {
            return UwbOfferRejection.ADDRESS_MISMATCH
        }
        if (
            offer.channel != reservation.proposal.channel ||
            offer.preambleIndex != reservation.proposal.preambleIndex ||
            offer.channel != reservation.scope.uwbComplexChannel.channel ||
            offer.preambleIndex != reservation.scope.uwbComplexChannel.preambleIndex
        ) return UwbOfferRejection.COMPLEX_CHANNEL_MISMATCH
        if (
            offer.androidxConfigId != ProductionProtocolV2.Fira.ANDROIDX_CONFIG_ID ||
            offer.firaProfile != ProductionProtocolV2.Fira.PROFILE ||
            offer.firaConfiguration != ProductionProtocolV2.Fira.CONFIG_NAME ||
            offer.stsMode != AndroidProductionUwbController.PROVISIONED_STS_MODE ||
            offer.slotDurationRstu != AndroidProductionUwbController.REQUIRED_SLOT_DURATION_RSTU
        ) return UwbOfferRejection.UNSUPPORTED_PROFILE
        if (
            offer.sessionId == 0 ||
            offer.sessionNonce.all { it == 0.toByte() } ||
            offer.provisionedSessionKey.size != AndroidProductionUwbController.PROVISIONED_KEY_BYTES ||
            offer.provisionedSessionKey.all { it == 0.toByte() } ||
            offer.phoneAddress.size !in OpaqueUwbAddress.SUPPORTED_LENGTHS ||
            offer.boardAddress.size !in OpaqueUwbAddress.SUPPORTED_LENGTHS
        ) return UwbOfferRejection.INVALID_SESSION_MATERIAL
        return null
    }
}
