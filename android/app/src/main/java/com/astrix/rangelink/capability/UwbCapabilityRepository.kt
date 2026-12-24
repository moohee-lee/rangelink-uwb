package com.astrix.rangelink.capability

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.uwb.RangingParameters
import androidx.core.uwb.UwbManager
import androidx.core.uwb.UwbAvailabilityCallback
import androidx.core.uwb.UwbControllerSessionScope
import java.util.concurrent.Executor
import com.astrix.rangelink.domain.OpaqueUwbAddress
import com.astrix.rangelink.domain.RuntimeUwbCapabilities
import com.astrix.rangelink.domain.SemanticRangingProfile
import com.astrix.rangelink.domain.UwbCapabilityEvaluator
import com.astrix.rangelink.domain.UwbSupportStatus

fun interface UwbCapabilityRepository {
    suspend fun evaluate(): UwbSupportStatus
    fun invalidate() = Unit
}

class AndroidUwbCapabilityRepository(
    context: Context,
    private val evaluator: UwbCapabilityEvaluator = UwbCapabilityEvaluator(),
) : UwbCapabilityRepository {
    private val appContext = context.applicationContext

    private val hasFeature by lazy { appContext.packageManager.hasSystemFeature(UWB_FEATURE_NAME) }
    private val manager: UwbManager by lazy {
        UwbManager.createInstance(appContext).also { created ->
            // 1.0.0 has no close API: retain one application-owned manager.
            // Polling still works on backends without availability callbacks.
            try {
                created.setUwbAvailabilityCallback(Executor { it.run() }, object : UwbAvailabilityCallback {
                    override fun onUwbStateChanged(isAvailable: Boolean, reason: Int) {
                        cache.invalidate()
                    }
                })
            } catch (_: Exception) {
                // A failed subscription must not cause repeated manager creation.
            }
        }
    }
    private val cache = CachedUwbCapabilityRepository(
        hasFeature = { hasFeature },
        hasPermission = {
            appContext.checkSelfPermission(Manifest.permission.UWB_RANGING) == PackageManager.PERMISSION_GRANTED
        },
        isAvailable = { manager.isAvailable() },
        readCapabilities = { readCapabilities() },
        evaluator = evaluator,
    )

    override suspend fun evaluate(): UwbSupportStatus = cache.evaluate()

    override fun invalidate() = cache.invalidate()

    /** Actual proposals always obtain a fresh scope; cached addresses are only capability evidence. */
    suspend fun newControllerSessionScope(): UwbControllerSessionScope = try {
        manager.controllerSessionScope()
    } catch (error: Exception) {
        cache.invalidate()
        throw error
    }

    private suspend fun readCapabilities(): RuntimeUwbCapabilities {
        val session = newControllerSessionScope()
        val runtime = session.rangingCapabilities
        return RuntimeUwbCapabilities(
            distanceSupported = runtime.isDistanceSupported,
            supportedProfiles = buildSet {
                if (RangingParameters.CONFIG_PROVISIONED_UNICAST_DS_TWR in runtime.supportedConfigIds) {
                    add(SemanticRangingProfile.PROVISIONED_UNICAST_DS_TWR)
                }
            },
            supportedSessionKeyLengths = setOf(UwbCapabilityEvaluator.PROVISIONED_SESSION_KEY_BYTES),
            localAddress = OpaqueUwbAddress.from(session.localAddress.address),
            supportedChannels = runtime.supportedChannels.toSet(),
            supportedSlotDurationsMillis = runtime.supportedSlotDurations.toSet(),
            supportedUpdateRates = runtime.supportedRangingUpdateRates.toSet(),
            minimumRangingIntervalMillis = runtime.minRangingInterval,
            backgroundRangingSupported = runtime.isBackgroundRangingSupported,
        )
    }

    private companion object {
        // The public SDK constant was added after the app's minimum API level.
        const val UWB_FEATURE_NAME = "android.hardware.uwb"
    }
}
