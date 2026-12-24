package com.astrix.rangelink.legacy

import android.content.Context
import androidx.core.uwb.RangingParameters
import androidx.core.uwb.RangingResult
import androidx.core.uwb.UwbAddress
import androidx.core.uwb.UwbClientSessionScope
import androidx.core.uwb.UwbComplexChannel
import androidx.core.uwb.UwbDevice
import androidx.core.uwb.UwbManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

/** Legacy static controller retained verbatim in role and ranging configuration. */
class LegacyV1UwbRangingController(context: Context) {
    data class PreparedSession(
        val localAddress: ByteArray,
        val complexChannel: UwbComplexChannel,
        val capabilitySummary: String,
    )

    private val manager = UwbManager.createInstance(context.applicationContext)
    private var clientSession: UwbClientSessionScope? = null
    private var rangingJob: Job? = null

    suspend fun prepare(): PreparedSession {
        stop()
        require(manager.isAvailable()) { "UWB is unavailable or disabled" }
        val session = manager.controllerSessionScope()
        val capabilities = session.rangingCapabilities
        require(capabilities.isDistanceSupported) { "Distance ranging is unavailable" }
        require(RangingParameters.CONFIG_UNICAST_DS_TWR in capabilities.supportedConfigIds) {
            "Legacy static configuration is unavailable"
        }
        val channel = requireNotNull(session.uwbComplexChannel) {
            "Controller did not provide a complex channel"
        }
        require(channel.channel in capabilities.supportedChannels) {
            "Controller selected unsupported channel ${channel.channel}"
        }
        clientSession = session
        return PreparedSession(
            localAddress = session.localAddress.address,
            complexChannel = channel,
            capabilitySummary = "configIds=${capabilities.supportedConfigIds}, " +
                "channels=${capabilities.supportedChannels}, " +
                "slots=${capabilities.supportedSlotDurations}, " +
                "background=${capabilities.isBackgroundRangingSupported}",
        )
    }

    fun start(
        coroutineScope: CoroutineScope,
        remoteAddress: ByteArray,
        sessionId: Int,
        channel: UwbComplexChannel,
        keyInfo: ByteArray,
        onDistance: (Float) -> Unit,
        onStatus: (String) -> Unit,
    ) {
        val session = requireNotNull(clientSession) { "Prepare UWB before start" }
        val parameters = RangingParameters(
            uwbConfigType = RangingParameters.CONFIG_UNICAST_DS_TWR,
            sessionKeyInfo = keyInfo,
            complexChannel = channel,
            peerDevices = listOf(UwbDevice(UwbAddress(remoteAddress))),
            updateRateType = RangingParameters.RANGING_UPDATE_RATE_FREQUENT,
            sessionId = sessionId,
            subSessionId = 0,
            subSessionKeyInfo = null,
            slotDurationMillis = RangingParameters.RANGING_SLOT_DURATION_2_MILLIS,
        )

        rangingJob = coroutineScope.launch {
            try {
                onStatus("Legacy UWB session starting")
                session.prepareSession(parameters).collect { result ->
                    when (result) {
                        is RangingResult.RangingResultPosition ->
                            result.position.distance?.value?.let(onDistance)
                        is RangingResult.RangingResultPeerDisconnected ->
                            onStatus("Legacy UWB peer disconnected")
                        is RangingResult.RangingResultInitialized ->
                            onStatus("Legacy UWB peer initialized")
                        is RangingResult.RangingResultFailure ->
                            onStatus("Legacy UWB failure: reason=${result.reason}")
                    }
                }
            } catch (throwable: Throwable) {
                onStatus("Legacy UWB error: ${throwable.javaClass.simpleName}")
            }
        }
    }

    fun stop() {
        rangingJob?.cancel()
        rangingJob = null
        clientSession = null
    }
}
