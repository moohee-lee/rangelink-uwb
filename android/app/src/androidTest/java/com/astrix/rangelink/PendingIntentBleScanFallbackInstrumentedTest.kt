package com.astrix.rangelink

import android.app.PendingIntent
import android.bluetooth.le.ScanCallback
import android.content.Context
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.astrix.rangelink.recovery.BleScanResultReceiver
import com.astrix.rangelink.recovery.BleScanStart
import com.astrix.rangelink.recovery.PendingIntentBleScanFallback
import com.astrix.rangelink.recovery.PendingIntentScanBackend
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardFingerprint
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** Exercises actual PendingIntent identities and durable preferences without a BLE radio or board. */
@RunWith(AndroidJUnit4::class)
class PendingIntentBleScanFallbackInstrumentedTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val preferences = context.getSharedPreferences("test_ble_discovery_registration", Context.MODE_PRIVATE)
    private val backend = FakeBackend()
    private var now = 1_000L
    private val association = BoardAssociation(
        17, "AA:BB:CC:DD:EE:17", fingerprint(), ByteArray(16) { 17 }, fingerprint(),
    )
    private val scopeId = "10000000-0000-4000-8000-000000000017"
    private fun scans(process: String = "process-a") = PendingIntentBleScanFallback(
        context, preferences, backend, { now }, process,
    )
    private fun generation() = requireNotNull(preferences.getString("generation", null))

    @Before fun before() { preferences.edit().clear().commit() }
    @After fun after() { scans().stop(); preferences.edit().clear().commit() }

    @Test fun repeatedWaitRegistersOnceAndOldPendingIntentCannotConsumeReplacement() {
        val scanner = scans()
        repeat(20) { assertEquals(BleScanStart.Active, scanner.start(association, scopeId)) }
        assertEquals(1, backend.started.size)
        val oldGeneration = generation()
        val oldIntent = backend.started.single()
        assertTrue(scanner.failed(association, scopeId, oldGeneration, ScanCallback.SCAN_FAILED_INTERNAL_ERROR))
        assertFalse(scanner.failed(association, scopeId, oldGeneration, ScanCallback.SCAN_FAILED_INTERNAL_ERROR))
        assertEquals(BleScanStart.RetryAfter(10_000), scanner.start(association, scopeId))
        now += 10_000
        assertEquals(BleScanStart.Active, scanner.start(association, scopeId))
        assertNotEquals(oldIntent, backend.started.last())
        assertFalse(scanner.consume(association, scopeId, oldGeneration))
        assertTrue(scanner.consume(association, scopeId, generation()))
        assertEquals(2, backend.stopped.size)
        assertNull(preferences.getString("generation", null))
    }

    @Test fun newProcessCanAcceptExistingResultButReconcilesRegistrationBeforeWaiting() {
        assertEquals(BleScanStart.Active, scans().start(association, scopeId))
        val original = generation()
        val recreated = scans("process-b")
        assertTrue(recreated.isCurrent(association, scopeId, original))
        assertEquals(BleScanStart.RetryAfter(10_000), recreated.start(association, scopeId))
        now += 10_000
        repeat(10) { assertEquals(BleScanStart.Active, recreated.start(association, scopeId)) }
        assertEquals(2, backend.started.size)
        assertEquals(1, backend.stopped.size)
        assertFalse(recreated.isCurrent(association, scopeId, original))
        assertTrue(recreated.isCurrent(association, scopeId, generation()))
    }

    @Test fun asynchronousFailuresRemainBoundedAcrossScannerWrapperRecreation() {
        for (delay in listOf(10_000L, 15_000L, 30_000L)) {
            val scanner = scans()
            assertEquals(BleScanStart.Active, scanner.start(association, scopeId))
            assertTrue(scanner.failed(association, scopeId, generation(), ScanCallback.SCAN_FAILED_INTERNAL_ERROR))
            repeat(10) { assertEquals(BleScanStart.RetryAfter(delay), scans().start(association, scopeId)) }
            now += delay
        }
        assertEquals(BleScanStart.Active, scans().start(association, scopeId))
        assertTrue(scans().failed(association, scopeId, generation(), ScanCallback.SCAN_FAILED_INTERNAL_ERROR))
        repeat(10) { assertEquals(BleScanStart.Exhausted, scans().start(association, scopeId)) }
        assertEquals(4, backend.started.size)
    }

    @Test fun bluetoothOffOnInvalidatesOldScanAndDuplicateOnDoesNotRestartIt() {
        val scanner = scans()
        scanner.start(association, scopeId)
        val old = generation()
        backend.available = false
        assertTrue(scanner.bluetoothChanged(false))
        assertFalse(scanner.bluetoothChanged(false))
        repeat(10) { assertEquals(BleScanStart.Unavailable, scanner.start(association, scopeId)) }
        assertFalse(scanner.isCurrent(association, scopeId, old))
        assertEquals(1, backend.started.size)
        backend.available = true
        assertTrue(scanner.bluetoothChanged(true))
        now += 10_000
        scanner.start(association, scopeId)
        assertFalse(scanner.bluetoothChanged(true))
        assertEquals(BleScanStart.Active, scanner.start(association, scopeId))
        assertEquals(2, backend.started.size)
    }

    @Test fun unavailableAfterMissedOffDoesNotCauseTheNextOnToBeIgnored() {
        scans().start(association, scopeId)
        backend.available = false // The old process missed STATE_OFF.
        assertEquals(BleScanStart.Unavailable, scans("process-b").start(association, scopeId))
        backend.available = true
        val recreated = scans("process-b")
        assertTrue(recreated.bluetoothChanged(true))
        assertEquals(BleScanStart.RetryAfter(10_000), recreated.start(association, scopeId))
        now += 10_000
        assertEquals(BleScanStart.Active, recreated.start(association, scopeId))
        assertEquals(2, backend.started.size)
    }

    @Test fun terminalStopSurvivesQueuedRadioEventBootAndServiceCleanup() {
        val scanner = scans()
        scanner.start(association, scopeId)
        val old = generation()
        scanner.suppress(association, scopeId)
        scanner.bluetoothChanged(false)
        scanner.bluetoothChanged(true)
        scanner.afterBoot()
        scanner.stopPreservingSuppression()
        assertTrue(scanner.isSuppressed(association, scopeId))
        assertEquals(BleScanStart.Exhausted, scanner.start(association, scopeId))
        assertFalse(scanner.consume(association, scopeId, old))
        assertEquals(1, backend.started.size)
    }

    @Test fun bootRetiresOldRegistrationAndLegacyAppUpdateTokenIsAlsoRetired() {
        val legacy = PendingIntent.getBroadcast(
            context, 2201,
            Intent(context, BleScanResultReceiver::class.java).setAction(PendingIntentBleScanFallback.ACTION_SCAN_RESULT),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
        )
        val scanner = scans()
        scanner.start(association, scopeId)
        assertTrue(legacy in backend.stopped)
        val old = generation()
        scanner.afterBoot()
        assertFalse(scanner.isCurrent(association, scopeId, old))
        scanner.start(association, scopeId)
        assertEquals(2, backend.started.size)
    }

    @Test fun unverifiedAssociationNeverRegistersAndOtherScopeCannotConsume() {
        val scanner = scans()
        assertEquals(BleScanStart.Unavailable, scanner.start(association.copy(authenticatedBoardId = null), scopeId))
        assertEquals(0, backend.started.size)
        scanner.start(association, scopeId)
        assertFalse(scanner.consume(association, "other-scope", generation()))
        assertFalse(scanner.failed(association.copy(associationId = 99), scopeId, generation(), 3))
        assertEquals(0, backend.stopped.size)
    }

    @Test fun synchronousStartFailureUsesTheSameBoundedRecovery() {
        backend.startCode = ScanCallback.SCAN_FAILED_INTERNAL_ERROR
        assertEquals(BleScanStart.RetryAfter(10_000), scans().start(association, scopeId))
        repeat(20) { scans().start(association, scopeId) }
        assertEquals(1, backend.started.size)
        now += 10_000
        backend.startCode = ScanCallback.SCAN_FAILED_FEATURE_UNSUPPORTED
        assertEquals(BleScanStart.Exhausted, scans().start(association, scopeId))
        now += 60_000
        assertEquals(BleScanStart.Exhausted, scans().start(association, scopeId))
        assertEquals(2, backend.started.size)
    }

    @Test fun rapidConsumeStopAndScopeChangeCannotBypassTheRegistrationInterval() {
        val scanner = scans()
        scanner.start(association, scopeId)
        assertTrue(scanner.consume(association, scopeId, generation()))
        repeat(10) {
            scanner.stop()
            assertEquals(BleScanStart.RetryAfter(10_000), scanner.start(association, "next-scope"))
        }
        assertEquals(1, backend.started.size)
        assertNull(preferences.getString("generation", null))
        now += 9_999
        assertEquals(BleScanStart.RetryAfter(1), scanner.start(association, "next-scope"))
        now++
        assertEquals(BleScanStart.Active, scanner.start(association, "next-scope"))
        assertEquals(2, backend.started.size)
    }

    @Test fun elapsedClockResetWithoutBootBroadcastDoesNotDelayRegistrationIndefinitely() {
        val scanner = scans()
        now = 1_000_000L
        scanner.start(association, scopeId)
        scanner.consume(association, scopeId, generation())
        now = 500L
        assertEquals(BleScanStart.Active, scans("new-boot-process").start(association, scopeId))
        assertEquals(2, backend.started.size)
    }

    private class FakeBackend : PendingIntentScanBackend {
        var available = true
        var startCode = 0
        val started = mutableListOf<PendingIntent>()
        val stopped = mutableListOf<PendingIntent>()
        override fun isAvailable() = available
        override fun start(association: BoardAssociation, intent: PendingIntent): Int {
            started += intent
            return startCode
        }
        override fun stop(intent: PendingIntent) { stopped += intent }
    }

    companion object {
        private fun fingerprint() = requireNotNull(BoardFingerprint.from(ByteArray(32) { 17 }))
    }
}
