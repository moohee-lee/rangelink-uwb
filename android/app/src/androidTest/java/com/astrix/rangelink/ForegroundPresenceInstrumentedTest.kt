package com.astrix.rangelink

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.companion.DevicePresenceEvent
import android.app.PendingIntent
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.net.Uri
import androidx.test.filters.SdkSuppress
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.astrix.rangelink.service.RangeLinkForegroundService
import com.astrix.rangelink.recovery.companionLossRequiresStop
import com.astrix.rangelink.recovery.BleScanResultReceiver
import com.astrix.rangelink.recovery.BleScanStart
import com.astrix.rangelink.recovery.PendingIntentBleScanFallback
import com.astrix.rangelink.recovery.PendingIntentScanBackend
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardFingerprint
import com.astrix.rangelink.domain.RecoveryState
import org.junit.After
import org.junit.Before
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

/** Installs its own local association fixture; intercepts starts without opening a real GATT link. */
@RunWith(AndroidJUnit4::class)
class ForegroundPresenceInstrumentedTest {
    private val app: Context = ApplicationProvider.getApplicationContext()
    private val runtime get() = RangeLinkRuntime.get(app)
    private lateinit var saved: BoardAssociation
    private lateinit var scopeId: String
    private var previousScope: String? = null

    @Before fun createAssociationFixture() {
        previousScope = runtime.scopeRepository.activeLocalId.value
        val fingerprint = requireNotNull(BoardFingerprint.from(ByteArray(32) { 113 }))
        runtime.associationStore.saveUnverified(113, "AA:BB:CC:DD:EE:71", fingerprint)
        scopeId = requireNotNull(runtime.scopeRepository.activeLocalId.value)
        saved = requireNotNull(runtime.associationStore.authenticate(ByteArray(16) { 113 }, fingerprint))
        PendingIntentBleScanFallback(app).stop()
        app.getSharedPreferences("ble_discovery_registration", Context.MODE_PRIVATE).edit().clear().commit()
    }

    @After fun removeAssociationFixture() {
        PendingIntentBleScanFallback(app).stop()
        app.getSharedPreferences("ble_discovery_registration", Context.MODE_PRIVATE).edit().clear().commit()
        if (::scopeId.isInitialized) {
            val operation = "10000000-0000-4000-8000-000000000113"
            runtime.scopeRepository.beginRevocation(scopeId, operation)
            runtime.scopeRepository.acknowledgeRevoked(scopeId, operation)
            runtime.scopeRepository.markForgettable(scopeId)
            runtime.scopeRepository.forget(scopeId)
        }
        previousScope?.let { runtime.scopeRepository.select(it) }
    }

    @Test
    @SdkSuppress(minSdkVersion = 36)
    fun disconnectAndAdvertisementLossDoNotRevokeAssociationRecovery() {
        assertFalse(companionLossRequiresStop(DevicePresenceEvent.EVENT_BT_DISCONNECTED))
        assertFalse(companionLossRequiresStop(DevicePresenceEvent.EVENT_BLE_DISAPPEARED))
    }

    @Test
    fun staleAssociationCannotLaunchForegroundService() {
        var starts = 0
        val context = object : ContextWrapper(app) {
            override fun startForegroundService(service: Intent): ComponentName? {
                starts++
                return null
            }
        }
        RangeLinkForegroundService.reportPresence(context, Int.MAX_VALUE, saved.deviceAddress, true)
        RangeLinkForegroundService.reportPresence(context, null, null, true)
        assertEquals(0, starts)
        RangeLinkForegroundService.reportPresence(context, saved.associationId, saved.deviceAddress, true)
        assertEquals(1, starts)
    }

    @Test fun firstDisappearedIntentStartsForegroundAndRequestsItsAcknowledgement() {
        val foreground = mutableListOf<Intent>()
        var backgroundStarts = 0
        val context = object : ContextWrapper(app) {
            override fun startForegroundService(service: Intent): ComponentName? {
                foreground += Intent(service)
                return null
            }
            override fun startService(service: Intent): ComponentName? {
                backgroundStarts++
                return null
            }
        }
        assertTrue(RangeLinkForegroundService.reportPresence(
            context, saved.associationId, saved.deviceAddress, present = false,
        ))
        assertEquals(0, backgroundStarts)
        assertEquals(1, foreground.size)
        assertTrue(foreground.single().getBooleanExtra("foreground_start", false))
        assertFalse(foreground.single().getBooleanExtra("present", true))
    }

    @Test fun associationRemovalBlocksLatePresenceAndBluetoothRecovery() {
        var foregroundStarts = 0
        var terminalStarts = 0
        val context = object : ContextWrapper(app) {
            override fun startForegroundService(service: Intent): ComponentName? {
                foregroundStarts++
                return null
            }
            override fun startService(service: Intent): ComponentName? {
                terminalStarts++
                return null
            }
        }
        assertTrue(RangeLinkForegroundService.reportBluetoothState(context, true))
        assertTrue(RangeLinkForegroundService.reportPresence(
            context, saved.associationId, saved.deviceAddress, false, definitiveLoss = true,
        ))
        assertFalse(RangeLinkForegroundService.reportBluetoothState(context, true))
        assertFalse(RangeLinkForegroundService.reportPresence(context, saved.associationId, saved.deviceAddress, true))
        assertEquals(1, foregroundStarts)
        assertEquals(1, terminalStarts)
        assertTrue(PendingIntentBleScanFallback(app).isSuppressed(saved, scopeId))
    }

    @Test fun scanErrorIsDispatchedAndRetiredGenerationCannotDispatchAgain() {
        val scanner = scannerWithFakeRadio()
        assertEquals(BleScanStart.Active, scanner.start(saved, scopeId))
        val generation = scanGeneration()
        val starts = mutableListOf<Intent>()
        val context = object : ContextWrapper(app) {
            override fun startForegroundService(service: Intent): ComponentName? {
                starts += Intent(service)
                return null
            }
        }
        val event = Intent(PendingIntentBleScanFallback.ACTION_SCAN_RESULT)
            .setData(Uri.parse("rangelink://ble-discovery/$generation"))
            .putExtra(BluetoothLeScanner.EXTRA_ERROR_CODE, ScanCallback.SCAN_FAILED_INTERNAL_ERROR)
        BleScanResultReceiver().onReceive(context, event)
        assertEquals(1, starts.size)
        assertEquals("com.astrix.rangelink.action.SCAN_FAILURE", starts.single().action)
        assertEquals(generation, starts.single().getStringExtra("scan_generation"))
        // Simulate the service accepting this generation after its foreground acknowledgement.
        assertTrue(scanner.failed(saved, scopeId, generation, ScanCallback.SCAN_FAILED_INTERNAL_ERROR))
        BleScanResultReceiver().onReceive(context, event)
        assertEquals(1, starts.size)
        assertFalse(RangeLinkForegroundService.reportScanFailure(context, generation, 3))
    }

    @Test fun failedForegroundStartDoesNotLeaveAnErroredScanMarkedActive() {
        val scanner = scannerWithFakeRadio()
        scanner.start(saved, scopeId)
        val generation = scanGeneration()
        val context = object : ContextWrapper(app) {
            override fun startForegroundService(service: Intent): ComponentName? {
                throw SecurityException("Test permission withdrawal")
            }
        }
        assertFalse(RangeLinkForegroundService.reportScanFailure(context, generation, 3))
        assertFalse(scanner.isCurrent(saved, scopeId, generation))
        assertNull(app.getSharedPreferences("ble_discovery_registration", Context.MODE_PRIVATE)
            .getString("generation", null))
        assertTrue(runtime.recovery.value is RecoveryState.Blocked)
    }

    private fun scanGeneration(): String = requireNotNull(
        app.getSharedPreferences("ble_discovery_registration", Context.MODE_PRIVATE).getString("generation", null),
    )

    private fun scannerWithFakeRadio() = PendingIntentBleScanFallback(app, backend = object : PendingIntentScanBackend {
        override fun isAvailable() = true
        override fun start(association: BoardAssociation, intent: PendingIntent) = 0
        override fun stop(intent: PendingIntent) = Unit
    })
}
