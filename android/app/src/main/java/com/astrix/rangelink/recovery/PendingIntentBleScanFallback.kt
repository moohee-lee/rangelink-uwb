package com.astrix.rangelink.recovery

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.os.Build
import android.os.ParcelUuid
import android.os.SystemClock
import com.astrix.rangelink.RangeLinkRuntime
import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import com.astrix.rangelink.service.RangeLinkForegroundService
import com.astrix.rangelink.transport.BoardAssociation
import java.security.MessageDigest
import java.util.UUID

internal interface PendingIntentScanBackend {
    fun isAvailable(): Boolean
    fun start(association: BoardAssociation, intent: PendingIntent): Int
    fun stop(intent: PendingIntent)
}

@SuppressLint("MissingPermission")
private class AndroidPendingIntentScanBackend(private val context: Context) : PendingIntentScanBackend {
    private val adapter: BluetoothAdapter?
        get() = context.getSystemService(BluetoothManager::class.java)?.adapter

    override fun isAvailable(): Boolean = runCatching {
        context.checkSelfPermission(android.Manifest.permission.BLUETOOTH_SCAN) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED && adapter?.isEnabled == true
    }.getOrDefault(false)

    override fun start(association: BoardAssociation, intent: PendingIntent): Int {
        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(UUID.fromString(ProductionProtocolV2.SERVICE_UUID)))
            .setDeviceAddress(association.deviceAddress)
            .build()
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH)
            .setMatchMode(ScanSettings.MATCH_MODE_AGGRESSIVE)
            .setReportDelay(0)
            .build()
        return adapter?.bluetoothLeScanner?.startScan(listOf(filter), settings, intent)
            ?: ScanCallback.SCAN_FAILED_INTERNAL_ERROR
    }

    override fun stop(intent: PendingIntent) { adapter?.bluetoothLeScanner?.stopScan(intent) }
}

/**
 * System-owned discovery survives process death. Persisted random generations are PendingIntent
 * identities, not mutable extras, so a retired scan can never impersonate its replacement.
 */
internal class PendingIntentBleScanFallback(
    context: Context,
    private val preferences: SharedPreferences = context.applicationContext.getSharedPreferences(
        "ble_discovery_registration", Context.MODE_PRIVATE,
    ),
    private val backend: PendingIntentScanBackend = AndroidPendingIntentScanBackend(context.applicationContext),
    private val nowMillis: () -> Long = SystemClock::elapsedRealtime,
    private val processOwner: String = PROCESS_OWNER,
) {
    private val appContext = context.applicationContext

    fun start(association: BoardAssociation, scopeId: String): BleScanStart = synchronized(LOCK) {
        retireLegacy()
        if (!association.isAuthenticated) return@synchronized BleScanStart.Unavailable
        val policy = policy()
        if (policy.snapshot.generation != null && preferences.getString(KEY_PROCESS_OWNER, null) != processOwner) {
            // A saved lease is enough to validate a delivered result, but is not proof the OS still
            // owns a scan (process death during start, or a Bluetooth reset while the app was dead).
            // Reconcile once when the new process actually enters discovery, never before consuming
            // a valid PendingIntent that woke it.
            val retired = policy.snapshot.generation
            policy.invalidateRegistration(resetFailures = false)
            persist(policy)
            retire(retired)
        }
        if (!backend.isAvailable()) {
            val retired = policy.snapshot.generation
            policy.invalidateRegistration()
            persist(policy)
            // The app may have missed STATE_OFF while its process was dead. Do not let an old
            // recorded ON make the next real STATE_ON look like a duplicate.
            check(preferences.edit().remove(KEY_RADIO_ENABLED).commit())
            retire(retired)
            return@synchronized BleScanStart.Unavailable
        }
        val target = target(association, scopeId)
        val retired = policy.snapshot.generation.takeIf { policy.snapshot.target != target }
        val decision = policy.begin(target, registrationNotBeforeMillis())
        persist(policy)
        retire(retired)
        if (decision !is BleScanStart.Register) return@synchronized decision
        check(preferences.edit().putBoolean(KEY_RADIO_ENABLED, true)
            .putString(KEY_PROCESS_OWNER, processOwner)
            .putLong(KEY_LAST_START, nowMillis()).commit())
        // Persist before calling Android: an immediate error/result must see this exact generation.
        val code = try {
            backend.start(association, requireNotNull(pendingIntent(decision.generation, create = true)))
        } catch (_: SecurityException) {
            ScanCallback.SCAN_FAILED_FEATURE_UNSUPPORTED
        } catch (_: IllegalStateException) {
            ScanCallback.SCAN_FAILED_INTERNAL_ERROR
        }
        if (code == 0) return@synchronized BleScanStart.Active
        policy.failed(target, decision.generation, retryable = retryable(code), throttled = code == 6)
        persist(policy)
        retire(decision.generation)
        policy.begin(target, registrationNotBeforeMillis())
    }

    fun isCurrent(association: BoardAssociation, scopeId: String, generation: String): Boolean =
        synchronized(LOCK) { policy().isCurrent(target(association, scopeId), generation) }

    fun isSuppressed(association: BoardAssociation, scopeId: String): Boolean = synchronized(LOCK) {
        val state = policy().snapshot
        state.target == target(association, scopeId) && state.suppressed
    }

    /** Called only after the service has rechecked the current association and taken ownership. */
    fun consume(association: BoardAssociation, scopeId: String, generation: String): Boolean = synchronized(LOCK) {
        val policy = policy()
        if (!policy.consume(target(association, scopeId), generation)) return@synchronized false
        persist(policy)
        retire(generation)
        true
    }

    fun failed(association: BoardAssociation, scopeId: String, generation: String, code: Int): Boolean =
        synchronized(LOCK) {
            val policy = policy()
            if (!policy.failed(target(association, scopeId), generation, retryable(code), code == 6)) {
                return@synchronized false
            }
            persist(policy)
            retire(generation)
            true
        }

    fun stop() = synchronized(LOCK) {
        retireLegacy()
        val policy = policy()
        val retired = policy.snapshot.generation
        policy.reset()
        persist(policy)
        retire(retired)
    }

    fun stopPreservingSuppression() = synchronized(LOCK) { invalidateRegistration() }

    fun suppress(association: BoardAssociation, scopeId: String) = synchronized(LOCK) {
        val policy = policy()
        val retired = policy.snapshot.generation
        policy.suppress(target(association, scopeId))
        persist(policy)
        retire(retired)
    }

    /** Duplicate adapter broadcasts do not replenish retries or churn scanner registrations. */
    fun bluetoothChanged(enabled: Boolean): Boolean = synchronized(LOCK) {
        if (preferences.contains(KEY_RADIO_ENABLED) && preferences.getBoolean(KEY_RADIO_ENABLED, false) == enabled) {
            return@synchronized false
        }
        invalidateRegistration()
        check(preferences.edit().putBoolean(KEY_RADIO_ENABLED, enabled).commit())
        true
    }

    fun afterBoot() = synchronized(LOCK) {
        invalidateRegistration()
        check(preferences.edit().remove(KEY_RADIO_ENABLED).remove(KEY_LAST_START).commit())
    }

    private fun registrationNotBeforeMillis(): Long {
        if (!preferences.contains(KEY_LAST_START)) return 0
        val lastStart = preferences.getLong(KEY_LAST_START, 0)
        if (lastStart > nowMillis()) {
            // A manual app launch may precede BOOT_COMPLETED delivery after an elapsed-clock reset.
            check(preferences.edit().remove(KEY_LAST_START).commit())
            return 0
        }
        return lastStart + MIN_REGISTRATION_INTERVAL_MILLIS
    }

    private fun invalidateRegistration() {
        val policy = policy()
        val retired = policy.snapshot.generation
        policy.invalidateRegistration()
        persist(policy)
        retire(retired)
    }

    private fun policy() = BleScanRecovery(
        initial = BleScanRecoverySnapshot(
            target = preferences.getString("target", null),
            generation = preferences.getString("generation", null),
            failures = preferences.getInt("failures", 0),
            retryAtMillis = preferences.getLong("retry_at", 0),
            suppressed = preferences.getBoolean("suppressed", false),
        ),
        nowMillis = nowMillis,
        newGeneration = { UUID.randomUUID().toString() },
    )

    private fun persist(policy: BleScanRecovery) {
        val state = policy.snapshot
        check(preferences.edit()
            .putString("target", state.target)
            .putString("generation", state.generation)
            .putInt("failures", state.failures)
            .putLong("retry_at", state.retryAtMillis)
            .putBoolean("suppressed", state.suppressed)
            .commit()) { "Discovery registration could not be saved" }
    }

    private fun pendingIntent(generation: String, create: Boolean): PendingIntent? = PendingIntent.getBroadcast(
        appContext,
        REQUEST_CODE,
        Intent(appContext, BleScanResultReceiver::class.java)
            .setAction(ACTION_SCAN_RESULT)
            .setData(Uri.Builder().scheme("rangelink").authority("ble-discovery").appendPath(generation).build()),
        (if (create) PendingIntent.FLAG_UPDATE_CURRENT else PendingIntent.FLAG_NO_CREATE) or PendingIntent.FLAG_MUTABLE,
    )

    private fun retire(generation: String?) {
        val intent = generation?.let { pendingIntent(it, create = false) } ?: return
        runCatching { backend.stop(intent) }
        intent.cancel()
    }

    private fun retireLegacy() {
        // App updates can leave the previous data-less system registration alive.
        val legacy = PendingIntent.getBroadcast(
            appContext, REQUEST_CODE,
            Intent(appContext, BleScanResultReceiver::class.java).setAction(ACTION_SCAN_RESULT),
            PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_MUTABLE,
        ) ?: return
        runCatching { backend.stop(legacy) }
        legacy.cancel()
    }

    private fun target(association: BoardAssociation, scopeId: String): String {
        // Only an opaque scope/identity digest is stored here; board data remains in its encrypted store.
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(scopeId.toByteArray(Charsets.UTF_8))
        digest.update(association.expectedFingerprint.copyBytes())
        digest.update(association.associationId.toString().toByteArray(Charsets.UTF_8))
        digest.update(association.deviceAddress.uppercase(java.util.Locale.ROOT).toByteArray(Charsets.UTF_8))
        return digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    companion object {
        private val LOCK = Any()
        private val PROCESS_OWNER = UUID.randomUUID().toString()
        private const val REQUEST_CODE = 2201
        private const val KEY_RADIO_ENABLED = "radio_enabled"
        private const val KEY_PROCESS_OWNER = "process_owner"
        private const val KEY_LAST_START = "last_start_elapsed"
        private const val MIN_REGISTRATION_INTERVAL_MILLIS = 10_000L
        const val ACTION_SCAN_RESULT = "com.astrix.rangelink.action.BLE_SCAN_RESULT"

        fun generation(intent: Intent): String? = intent.data
            ?.takeIf { it.scheme == "rangelink" && it.authority == "ble-discovery" }
            ?.lastPathSegment

        private fun retryable(code: Int): Boolean = code != ScanCallback.SCAN_FAILED_FEATURE_UNSUPPORTED
    }
}

class BleScanResultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != PendingIntentBleScanFallback.ACTION_SCAN_RESULT) return
        val runtime = RangeLinkRuntime.get(context)
        val association = runtime.associationStore.load() ?: return
        val scopeId = runtime.scopeRepository.activeLocalId.value ?: return
        val generation = PendingIntentBleScanFallback.generation(intent) ?: return
        val scans = PendingIntentBleScanFallback(context)
        if (!association.isAuthenticated || !scans.isCurrent(association, scopeId, generation)) return
        val error = intent.getIntExtra(BluetoothLeScanner.EXTRA_ERROR_CODE, 0)
        if (error != 0) {
            RangeLinkForegroundService.reportScanFailure(context, generation, error)
            return
        }
        val results = if (Build.VERSION.SDK_INT >= 33) {
            intent.getParcelableArrayListExtra(BluetoothLeScanner.EXTRA_LIST_SCAN_RESULT, ScanResult::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableArrayListExtra<ScanResult>(BluetoothLeScanner.EXTRA_LIST_SCAN_RESULT)
        }
        val candidateAddress = runCatching {
            results?.firstOrNull { it.device.address.equals(association.deviceAddress, ignoreCase = true) }?.device?.address
        }.getOrNull() ?: return
        // Starting a service is not an ownership acknowledgement. It validates and retires this scan.
        RangeLinkForegroundService.reportPresence(
            context, null, candidateAddress, present = true, filteredCandidate = true,
            scanGeneration = generation,
        )
    }
}

class BluetoothRecoveryReceiver : BroadcastReceiver() {
    @SuppressLint("MissingPermission")
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
        val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
        if (state != BluetoothAdapter.STATE_ON && state != BluetoothAdapter.STATE_OFF &&
            state != BluetoothAdapter.STATE_TURNING_OFF
        ) return
        val current = runCatching {
            context.getSystemService(BluetoothManager::class.java)?.adapter?.state
        }.getOrNull()
        if (current != state) return // A delayed OFF must not retire an already-recovered ON scan.
        val enabled = state == BluetoothAdapter.STATE_ON
        if (PendingIntentBleScanFallback(context).bluetoothChanged(enabled)) {
            RangeLinkForegroundService.reportBluetoothState(context, enabled)
        }
    }
}
