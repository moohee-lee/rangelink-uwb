package com.astrix.rangelink.service

import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ConnectionAttemptOwnerTest {
    @Test
    fun anArrivalDuringTheFailedAttemptWaitsForCleanupAndWakesOneRetryForThatBoard() = runTest {
        val owner = ConnectionAttemptOwner(backgroundScope)
        val wakeup = RetryWakeup()
        val cleaning = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        var retries = 0
        owner.startIfIdle({ true }) {
            try { awaitCancellation() } finally {
                withContext(NonCancellable) { cleaning.complete(Unit); finish.await() }
            }
        }
        runCurrent()
        assertTrue(owner.isConnecting)
        repeat(2) { wakeup.wake("board-A") }
        assertTrue(owner.recover({ wakeup.await(2_000, "board-A"); true }) { retries++ })
        runCurrent()
        assertTrue(cleaning.isCompleted)
        assertEquals(0, retries)
        finish.complete(Unit)
        runCurrent()
        assertEquals(1, retries)
        assertFalse(wakeup.consume("board-A"))

        wakeup.wake("board-A")
        assertTrue(owner.recover({ wakeup.await(2_000, "board-B"); true }) { retries++ })
        advanceTimeBy(1_999); runCurrent()
        assertEquals(1, retries)
        advanceTimeBy(1); runCurrent()
        assertEquals(2, retries)
        owner.close()
    }

    @Test
    fun simultaneousPresenceAndManualRequestsStartOneHandshake() = runTest {
        val owner = ConnectionAttemptOwner(backgroundScope)
        val entered = AtomicInteger()
        val accepted = List(64) {
            async(Dispatchers.Default) {
                owner.startIfIdle({ true }) { entered.incrementAndGet(); awaitCancellation() }
            }
        }.awaitAll()
        runCurrent()
        assertEquals(1, accepted.count { it })
        assertEquals(1, entered.get())
        owner.close()
    }

    @Test
    fun retryJoinsPreviousCleanupAndRejectsManualStartDuringBackoff() = runTest {
        val owner = ConnectionAttemptOwner(backgroundScope)
        val cleanupEntered = CompletableDeferred<Unit>()
        val releaseCleanup = CompletableDeferred<Unit>()
        val retryDelay = CompletableDeferred<Unit>()
        var restarted = 0
        owner.startIfIdle({ true }) {
            try { awaitCancellation() } finally {
                withContext(NonCancellable) { cleanupEntered.complete(Unit); releaseCleanup.await() }
            }
        }
        runCurrent()
        assertTrue(owner.recover({ retryDelay.await(); true }) {
            owner.startIfIdle({ true }) { restarted++ }
        })
        runCurrent()
        assertTrue(cleanupEntered.isCompleted)
        assertTrue(owner.hasPendingWork)
        assertFalse(owner.startIfIdle({ true }) { error("parallel cleanup") })
        releaseCleanup.complete(Unit)
        runCurrent()
        assertFalse(owner.startIfIdle({ true }) { error("parallel backoff") })
        assertTrue(owner.hasPendingWork)
        assertFalse(owner.recover({ true }) { error("duplicate recovery") })
        retryDelay.complete(Unit)
        runCurrent()
        assertEquals(1, restarted)
        assertFalse(owner.hasPendingWork)
        owner.close()
    }

    @Test
    fun failedAttemptCanScheduleItsOwnRetryWithoutSelfJoin() = runTest {
        val owner = ConnectionAttemptOwner(backgroundScope)
        var restarted = false
        owner.startIfIdle({ true }) {
            owner.recover({ true }) { owner.startIfIdle({ true }) { restarted = true } }
        }
        runCurrent()
        assertTrue(restarted)
        owner.close()
    }

    @Test
    fun liveChannelAndServiceDestructionRejectStaleStarts() = runTest {
        val owner = ConnectionAttemptOwner(backgroundScope)
        assertFalse(owner.startIfIdle({ false }) { error("channel already open") })
        val delayed = CompletableDeferred<Unit>()
        owner.recover({ delayed.await(); true }) { error("destroyed service restarted") }
        runCurrent()
        owner.close()
        delayed.complete(Unit)
        runCurrent()
        assertFalse(owner.startIfIdle({ true }) { error("destroyed service") })
    }

    @Test
    fun arrivalDuringAbsenceCleanupStartsOnceAfterOldTransportIsClosed() = runTest {
        val owner = ConnectionAttemptOwner(backgroundScope)
        val releaseCleanup = CompletableDeferred<Unit>()
        var present = false
        var transportClosed = false
        var connected = 0
        fun connectIfPresent() {
            owner.startIfIdle({ present }) {
                assertTrue(transportClosed)
                connected++
            }
        }
        assertTrue(owner.recover({
            releaseCleanup.await()
            transportClosed = true
            true // The actual presence is checked at restart, not captured before cleanup.
        }, ::connectIfPresent))
        runCurrent()
        present = true
        repeat(10) { connectIfPresent() }
        assertEquals(0, connected)
        releaseCleanup.complete(Unit)
        runCurrent()
        assertEquals(1, connected)
        owner.close()
    }
}
