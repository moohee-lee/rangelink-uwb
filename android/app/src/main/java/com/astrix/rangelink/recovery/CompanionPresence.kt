package com.astrix.rangelink.recovery

import android.companion.AssociationInfo
import android.companion.CompanionDeviceManager
import android.companion.CompanionDeviceService
import android.companion.DevicePresenceEvent
import android.companion.ObservingDevicePresenceRequest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.annotation.RequiresApi
import com.astrix.rangelink.service.RangeLinkForegroundService
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardAssociationStore
import com.astrix.rangelink.transport.SharedPreferencesBoardAssociationStore

class CompanionPresenceController(
    context: Context,
    private val associationStore: BoardAssociationStore =
        SharedPreferencesBoardAssociationStore(context),
) {
    private val appContext = context.applicationContext
    private val manager = appContext.getSystemService(CompanionDeviceManager::class.java)

    fun start(association: BoardAssociation): Boolean = try {
        if (Build.VERSION.SDK_INT >= 36) {
            val resolved = resolveApi36Association(association) ?: return false
            manager.startObservingDevicePresence(
                ObservingDevicePresenceRequest.Builder()
                    .setAssociationId(resolved.associationId)
                    .build(),
            )
        } else {
            @Suppress("DEPRECATION")
            manager.startObservingDevicePresence(association.deviceAddress)
        }
        true
    } catch (_: SecurityException) {
        false
    } catch (_: IllegalArgumentException) {
        false
    } catch (_: IllegalStateException) {
        false
    }

    fun stop(association: BoardAssociation) {
        runCatching {
            if (Build.VERSION.SDK_INT >= 36) {
                val resolved = resolveApi36Association(association) ?: return@runCatching
                manager.stopObservingDevicePresence(
                    ObservingDevicePresenceRequest.Builder()
                        .setAssociationId(resolved.associationId)
                        .build(),
                )
            } else {
                @Suppress("DEPRECATION")
                manager.stopObservingDevicePresence(association.deviceAddress)
            }
        }
    }

    @RequiresApi(36)
    private fun resolveApi36Association(association: BoardAssociation): BoardAssociation? {
        val exact = manager.myAssociations.firstOrNull {
            it.id == association.associationId &&
                it.deviceMacAddress?.toString()
                    ?.equals(association.deviceAddress, ignoreCase = true) == true
        }
        if (exact != null) return association
        if (association.associationId != BoardAssociation.LEGACY_ADDRESS_ONLY_ASSOCIATION_ID) {
            return null
        }
        val addressMatch = manager.myAssociations.singleOrNull {
            it.deviceMacAddress?.toString()
                ?.equals(association.deviceAddress, ignoreCase = true) == true
        } ?: return null
        val address = addressMatch.deviceMacAddress?.toString() ?: return null
        return associationStore.migrateLegacySystemAssociation(addressMatch.id, address)
    }
}

/** API 31-32 String, API 33-35 AssociationInfo, and API 36+ event entry points. */
class RangeLinkCompanionDeviceService : CompanionDeviceService() {
    @Deprecated("API 31-32 callback")
    override fun onDeviceAppeared(address: String) {
        RangeLinkForegroundService.reportPresence(
            this,
            associationId = null,
            deviceAddress = address,
            present = true,
        )
    }

    @Deprecated("API 31-32 callback")
    override fun onDeviceDisappeared(address: String) {
        RangeLinkForegroundService.reportPresence(
            this,
            associationId = null,
            deviceAddress = address,
            present = false,
        )
    }

    @Deprecated("API 33-35 callback")
    @RequiresApi(33)
    override fun onDeviceAppeared(associationInfo: AssociationInfo) {
        RangeLinkForegroundService.reportPresence(
            this,
            associationInfo.id,
            associationInfo.deviceMacAddress?.toString(),
            present = true,
        )
    }

    @Deprecated("API 33-35 callback")
    @RequiresApi(33)
    override fun onDeviceDisappeared(associationInfo: AssociationInfo) {
        RangeLinkForegroundService.reportPresence(
            this,
            associationInfo.id,
            associationInfo.deviceMacAddress?.toString(),
            present = false,
        )
    }

    @RequiresApi(36)
    override fun onDevicePresenceEvent(event: DevicePresenceEvent) {
        val present = when (event.event) {
            DevicePresenceEvent.EVENT_BLE_APPEARED,
            DevicePresenceEvent.EVENT_BT_CONNECTED,
            DevicePresenceEvent.EVENT_SELF_MANAGED_APPEARED,
            DevicePresenceEvent.EVENT_SELF_MANAGED_NEARBY,
            -> true
            DevicePresenceEvent.EVENT_BLE_DISAPPEARED,
            DevicePresenceEvent.EVENT_BT_DISCONNECTED,
            DevicePresenceEvent.EVENT_SELF_MANAGED_DISAPPEARED,
            DevicePresenceEvent.EVENT_SELF_MANAGED_NOT_NEARBY,
            DevicePresenceEvent.EVENT_ASSOCIATION_REMOVED,
            -> false
            else -> return
        }
        val associationInfo = companionDeviceManager.myAssociations.firstOrNull {
            it.id == event.associationId
        }
        val address = associationInfo?.deviceMacAddress?.toString()
        if (address != null) {
            com.astrix.rangelink.RangeLinkRuntime.get(this).associationStore
                .migrateLegacySystemAssociation(event.associationId, address)
        }
        RangeLinkForegroundService.reportPresence(
            this,
            event.associationId.takeUnless { it == DevicePresenceEvent.NO_ASSOCIATION },
            deviceAddress = address,
            present = present,
            definitiveLoss = companionLossRequiresStop(event.event),
        )
    }

    private val companionDeviceManager: CompanionDeviceManager
        get() = getSystemService(CompanionDeviceManager::class.java)
}

/** ACL disconnect ends a link; it does not revoke the association or its retry. */
@RequiresApi(36)
internal fun companionLossRequiresStop(event: Int): Boolean = when (event) {
    DevicePresenceEvent.EVENT_ASSOCIATION_REMOVED -> true
    else -> false
}

class BootRecoveryReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) {
            RangeLinkForegroundService.restoreAfterBoot(context)
        }
    }
}
