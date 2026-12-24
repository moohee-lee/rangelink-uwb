package com.astrix.rangelink.secure

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ChannelRenewalWorkTest {
    @Test
    fun rangingRecoveryCancelsPendingNetworkWorkWithoutWaitingForItsDeadline() = runTest {
        var uncertain = 0
        var cleaned = false
        val owner = ChannelRenewalWork(backgroundScope) { uncertain++ }
        val oldLease = CompletableDeferred<ChannelRenewalWork.Lease>()
        owner.start { lease ->
            oldLease.complete(lease)
            try { awaitCancellation() } finally { cleaned = true }
        }
        runCurrent()
        val before = testScheduler.currentTime
        owner.interruptForRanging()
        assertEquals(before, testScheduler.currentTime)
        assertTrue(cleaned)
        assertFalse(owner.busy)
        assertEquals(0, uncertain)
        assertFalse(oldLease.await().enterCommit())
        var nextStarted = false
        assertTrue(owner.start { nextStarted = true })
        runCurrent()
        assertTrue(nextStarted)
        owner.close()
    }

    @Test
    fun interruptionDuringAnUnconfirmedKeyCommitRequestsFreshConnection() = runTest {
        var reconnects = 0
        val owner = ChannelRenewalWork(backgroundScope) { reconnects++ }
        owner.start { lease ->
            assertTrue(lease.enterCommit())
            awaitCancellation()
        }
        runCurrent()
        owner.interruptForRanging()
        assertEquals(1, reconnects)
        assertFalse(owner.busy)
        owner.close()
    }

    @Test
    fun confirmedRenewalDoesNotForceReconnectWhenUwbNeedsRecovery() = runTest {
        var reconnects = 0
        val owner = ChannelRenewalWork(backgroundScope) { reconnects++ }
        owner.start { lease ->
            assertTrue(lease.enterCommit())
            lease.confirmCommit()
            awaitCancellation()
        }
        runCurrent()
        owner.interruptForRanging()
        assertEquals(0, reconnects)
        owner.close()
    }

    @Test
    fun channelCloseRejectsDuplicateAndLateRenewals() = runTest {
        val owner = ChannelRenewalWork(backgroundScope) { error("Already closing") }
        val lease = CompletableDeferred<ChannelRenewalWork.Lease>()
        assertTrue(owner.start { lease.complete(it); awaitCancellation() })
        assertFalse(owner.start { error("Duplicate renewal") })
        runCurrent()
        owner.close()
        runCurrent()
        assertFalse(lease.await().enterCommit())
        assertFalse(owner.start { error("Closed connection") })
    }
}
