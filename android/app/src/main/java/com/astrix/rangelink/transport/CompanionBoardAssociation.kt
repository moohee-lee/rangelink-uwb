package com.astrix.rangelink.transport

import android.bluetooth.BluetoothDevice
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanFilter
import android.companion.AssociationInfo
import android.companion.AssociationRequest
import android.companion.BluetoothLeDeviceFilter
import android.companion.CompanionDeviceManager
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Parcelable
import android.os.ParcelUuid
import androidx.annotation.RequiresApi
import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

sealed interface AssociationUiResult {
    data class Associated(val association: BoardAssociation) : AssociationUiResult
    data class Candidate(val associationId: Int, val deviceAddress: String) : AssociationUiResult
    data class Failed(val safeReason: String) : AssociationUiResult
    data object Cancelled : AssociationUiResult
}

data class AssociationUiEvent(
    val sequence: Long,
    val chooser: IntentSender? = null,
    val result: AssociationUiResult? = null,
)

data class AssociationCancellation(val generation: Long, val sender: IntentSender)

/** Uses the system-owned companion association UI, filtered to the production v2 service. */
class CompanionBoardAssociationController(
    context: Context,
    private val store: BoardAssociationStore,
) {
    private val appContext = context.applicationContext
    private val manager = appContext.getSystemService(CompanionDeviceManager::class.java)
    private var expectedFingerprint: BoardFingerprint? = null
    private var associating = false
    private var generation = 0L
    private var eventSequence = 0L
    private val mainHandler = Handler(Looper.getMainLooper())
    private var timeout: Runnable? = null
    private var chooserGeneration: Long? = null
    private val mutableCancellation = MutableStateFlow<AssociationCancellation?>(null)
    val cancellation: StateFlow<AssociationCancellation?> = mutableCancellation.asStateFlow()
    private val mutableEvents = MutableStateFlow<AssociationUiEvent?>(null)
    val events: StateFlow<AssociationUiEvent?> = mutableEvents.asStateFlow()

    fun consumeEvent(event: AssociationUiEvent): Boolean = mutableEvents.compareAndSet(event, null)

    fun consumeCancellation(event: AssociationCancellation): Boolean =
        mutableCancellation.compareAndSet(event, null) && generation == event.generation &&
            chooserGeneration == event.generation

    fun requestAssociation(
        fingerprint: BoardFingerprint? = null,
    ) {
        if (associating) return
        if (chooserGeneration != null) {
            mutableEvents.value = AssociationUiEvent(++eventSequence,
                result = AssociationUiResult.Failed("association_cancellation_pending"))
            return
        }
        expectedFingerprint = fingerprint
        associating = true
        val requestGeneration = ++generation
        fingerprint?.let(::reusableAssociation)?.let {
            if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                android.util.Log.i("RangeLinkBle", "Existing companion association reused")
            }
            finish(AssociationUiResult.Associated(it))
            return
        }
        fun current() = generation == requestGeneration && associating
        fun launchSystemUi(sender: IntentSender) {
            if (current()) {
                chooserGeneration = requestGeneration
                mutableEvents.value = AssociationUiEvent(++eventSequence, chooser = sender)
            }
        }
        val serviceFilter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(UUID.fromString(ProductionProtocolV2.SERVICE_UUID)))
            .build()
        val request = AssociationRequest.Builder()
            .addDeviceFilter(BluetoothLeDeviceFilter.Builder().setScanFilter(serviceFilter).build())
            .setSingleDevice(false)
            .build()
        val callback = object : CompanionDeviceManager.Callback() {
            override fun onAssociationPending(intentSender: IntentSender) {
                launchSystemUi(intentSender)
            }

            @Deprecated("API 31 callback")
            override fun onDeviceFound(chooserLauncher: IntentSender) {
                launchSystemUi(chooserLauncher)
            }

            @RequiresApi(33)
            override fun onAssociationCreated(associationInfo: AssociationInfo) {
                if (current()) finishAssociation(associationInfo)
            }

            override fun onFailure(errorMessage: CharSequence?) {
                if (current()) finish(AssociationUiResult.Failed("association_failed"))
            }

            override fun onFailure(errorCode: Int, errorMessage: CharSequence?) {
                if (current()) finish(AssociationUiResult.Failed("association_error_$errorCode"))
            }
        }
        // The Handler overload is available across the supported API 31+
        // range. A new association still requires system-owned confirmation.
        // Reusing an existing grant above does not create or authenticate one.
        @Suppress("DEPRECATION")
        try {
            manager.associate(request, callback, mainHandler)
            // API 34+ can close this app's system chooser. Keep the timer alive
            // while the activity is stopped behind that chooser.
            if (Build.VERSION.SDK_INT >= 34) {
                timeout = Runnable {
                    if (current()) {
                        val sender = runCatching { manager.buildAssociationCancellationIntent() }.getOrNull()
                        finish(AssociationUiResult.Failed("association_timeout"))
                        if (sender != null && chooserGeneration == requestGeneration) {
                            mutableCancellation.value = AssociationCancellation(requestGeneration, sender)
                        }
                    }
                }.also { mainHandler.postDelayed(it, ASSOCIATION_TIMEOUT_MS) }
            }
        } catch (_: Exception) {
            finish(AssociationUiResult.Failed("association_unavailable"))
        }
    }

    private fun reusableAssociation(fingerprint: BoardFingerprint): BoardAssociation? {
        val saved = if (store is BoardScopeRepository) {
            store.activeContext()?.userConnectionCandidate(fingerprint)
        } else {
            store.load()?.takeIf { it.expectedFingerprint == fingerprint }
        } ?: return null
        val stillAssociated = runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                manager.myAssociations.any {
                    it.id == saved.associationId &&
                        (Build.VERSION.SDK_INT < 35 || !it.isSelfManaged) &&
                        it.deviceMacAddress?.toString()
                            ?.equals(saved.deviceAddress, ignoreCase = true) == true
                }
            } else {
                @Suppress("DEPRECATION")
                manager.associations.any { it.equals(saved.deviceAddress, ignoreCase = true) }
            }
        }.getOrDefault(false)
        return saved.takeIf { stillAssociated }
    }

    /** Completes the pre-API 33 chooser path. No BLE identity is trusted by this method. */
    fun onSystemUiResult(resultCode: Int, data: Intent?) {
        chooserGeneration = null
        mutableCancellation.value = null
        if (!associating) return
        if (resultCode != CompanionDeviceManager.RESULT_OK && resultCode != android.app.Activity.RESULT_OK) {
            finish(AssociationUiResult.Cancelled)
            return
        }
        val selected = companionSelectedDevice(data)
        if (Build.VERSION.SDK_INT < 33) {
            val address = selected?.address
            if (address.isNullOrBlank()) {
                finish(AssociationUiResult.Failed("association_result_missing"))
            } else {
                finishLegacyAssociation(address)
            }
            return
        }
        finishApi33Association(data, selected)
    }

    @RequiresApi(33)
    private fun finishApi33Association(data: Intent?, selected: BluetoothDevice?) {
        val association = data?.getParcelableExtra(
            CompanionDeviceManager.EXTRA_ASSOCIATION,
            AssociationInfo::class.java,
        )
        if (association != null) {
            finishAssociation(association)
            return
        }
        val info = manager.myAssociations.firstOrNull {
            selected != null && it.deviceMacAddress?.toString().equals(selected.address, ignoreCase = true)
        } ?: manager.myAssociations.singleOrNull()
        val resolved = info
        if (resolved == null) {
            finish(AssociationUiResult.Failed("association_result_missing"))
        } else {
            finishAssociation(resolved)
        }
    }

    @RequiresApi(33)
    private fun finishAssociation(info: AssociationInfo) {
        val expected = expectedFingerprint
        val address = info.deviceMacAddress?.toString()?.let(::bluetoothGattAddress)
        if (address.isNullOrBlank()) {
            finish(AssociationUiResult.Failed("association_has_no_ble_address"))
            return
        }
        if (expected == null) {
            finish(AssociationUiResult.Candidate(info.id, address))
            return
        }
        val saved = runCatching {
            store.saveUnverified(info.id, address, expected)
        }.getOrElse {
            finish(AssociationUiResult.Failed("association_storage_quarantined"))
            return
        }
        finish(AssociationUiResult.Associated(saved))
    }

    private fun finishLegacyAssociation(address: String) {
        val expected = expectedFingerprint
        if (address.isBlank()) {
            finish(AssociationUiResult.Failed("association_has_no_ble_address"))
            return
        }
        if (expected == null) {
            finish(AssociationUiResult.Candidate(LEGACY_ASSOCIATION_ID, address))
            return
        }
        val saved = runCatching {
            store.saveUnverified(LEGACY_ASSOCIATION_ID, address, expected)
        }.getOrElse {
            finish(AssociationUiResult.Failed("association_storage_quarantined"))
            return
        }
        finish(AssociationUiResult.Associated(saved))
    }

    private fun finish(result: AssociationUiResult) {
        if (!associating) return
        timeout?.let(mainHandler::removeCallbacks)
        timeout = null
        expectedFingerprint = null
        associating = false
        mutableEvents.value = AssociationUiEvent(++eventSequence, result = result)
    }

    private companion object {
        const val ASSOCIATION_TIMEOUT_MS = 60_000L
        // API 31-32 exposes only the associated BLE address. Presence matching
        // on those versions is address-based; API 33+ stores the system ID.
        const val LEGACY_ASSOCIATION_ID = BoardAssociation.LEGACY_ADDRESS_ONLY_ASSOCIATION_ID
    }
}

/** EXTRA_DEVICE contains ScanResult for BLE and BluetoothDevice for classic Bluetooth. */
@Suppress("DEPRECATION")
internal fun companionSelectedDevice(data: Intent?): BluetoothDevice? =
    when (val extra = data?.getParcelableExtra<Parcelable>(CompanionDeviceManager.EXTRA_DEVICE)) {
        is ScanResult -> extra.device
        is BluetoothDevice -> extra
        else -> null
    }
