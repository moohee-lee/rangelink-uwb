package com.astrix.rangelink.service

import com.astrix.rangelink.uwb.UwbSessionEvent
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class RangingEventMonitorTest {
    @Test fun invalidSamplesExpireTheDistanceButAllowRecoveryInTheSameSession() = runTest {
        val events = MutableSharedFlow<UwbSessionEvent>()
        var value: Double? = null
        var ended = false
        val job = launch {
            try {
                monitorRangingEvents(events, { true }, { value = null }, {
                    if (it is UwbSessionEvent.Distance) value = it.meters
                    if (it is UwbSessionEvent.Failed || it is UwbSessionEvent.PeerDisconnected) {
                        throw RangingSessionEnded()
                    }
                }, { testScheduler.currentTime })
            } catch (_: RangingSessionEnded) { ended = true }
        }
        runCurrent()
        events.emit(UwbSessionEvent.Distance(0.04))
        repeat(80) {
            events.emit(UwbSessionEvent.MeasurementUnavailable)
            advanceTimeBy(500); runCurrent()
        }
        assertNull(value)
        assertFalse(ended)
        events.emit(UwbSessionEvent.Distance(-0.08))
        assertEquals(-0.08, value)
        assertFalse(ended)
        job.cancelAndJoin()
    }

    @Test fun clearsOldDistanceAndRestartsSilentForegroundSession() = runTest {
        val events = MutableSharedFlow<UwbSessionEvent>()
        var value: Double? = null
        var ended = false
        val job = launch {
            try {
                monitorRangingEvents(events, { true }, { value = null }, {
                    if (it is UwbSessionEvent.Distance) value = it.meters
                }, { testScheduler.currentTime })
            } catch (end: RangingSessionEnded) {
                assertFalse(end.confirmed)
                ended = true
            }
        }
        runCurrent()
        events.emit(UwbSessionEvent.Distance(1.25))
        assertEquals(1.25, value)
        advanceTimeBy(5_000); runCurrent()
        assertNull(value)
        assertFalse(ended)
        advanceTimeBy(2_999); runCurrent()
        assertFalse(ended)
        advanceTimeBy(1); runCurrent()
        assertTrue(ended)
        job.join()
    }

    @Test fun backgroundSilenceDoesNotInterruptBoardRangingAndReturnRestarts() = runTest {
        val events = MutableSharedFlow<UwbSessionEvent>()
        var visible = false
        var ended = false
        var stale = 0
        val job = launch {
            try {
                monitorRangingEvents(events, { visible }, { stale++ }, {}, { testScheduler.currentTime })
            } catch (_: RangingSessionEnded) { ended = true }
        }
        runCurrent()
        advanceTimeBy(30 * 60_000L); runCurrent()
        assertFalse(ended)
        assertEquals(1, stale)
        events.emit(UwbSessionEvent.Distance(2.0))
        visible = true
        advanceTimeBy(4_500); runCurrent()
        assertFalse(ended)
        advanceTimeBy(25_500); runCurrent()
        assertTrue(ended)
        job.join()
    }

    @Test fun normalCompletionAlsoRequestsNewSession() = runTest {
        var ended = false
        try {
            monitorRangingEvents(emptyFlow(), { true }, {}, {}, { testScheduler.currentTime })
        } catch (end: RangingSessionEnded) {
            assertTrue(end.confirmed)
            ended = true
        }
        assertTrue(ended)
    }

    @Test fun cancellationEndsWatchdogWithoutLateUiUpdates() = runTest {
        var stale = 0
        val job = launch {
            monitorRangingEvents(MutableSharedFlow(), { true }, { stale++ }, {}, { testScheduler.currentTime })
        }
        runCurrent()
        job.cancelAndJoin()
        advanceTimeBy(60_000); runCurrent()
        assertEquals(0, stale)
    }

    @Test fun presenceInterruptsLongBackoffWithoutDuplicatingAttempts() = runTest {
        val wakeup = RetryWakeup()
        var attempts = 0
        val job = launch { wakeup.await(15 * 60_000, "board"); attempts++ }
        advanceTimeBy(30_000)
        assertEquals(0, attempts)
        repeat(4) { wakeup.wake("board") }
        runCurrent()
        assertEquals(1, attempts)
        job.join()
        wakeup.clear()
        val next = launch { wakeup.await(1_000, "board"); attempts++ }
        advanceTimeBy(999); runCurrent()
        assertEquals(1, attempts)
        advanceTimeBy(1); runCurrent()
        assertEquals(2, attempts)
        next.join()
    }
}
