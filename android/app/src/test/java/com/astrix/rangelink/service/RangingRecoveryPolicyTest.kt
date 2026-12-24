package com.astrix.rangelink.service

import androidx.core.uwb.RangingResult
import com.astrix.rangelink.domain.JitterSource
import com.astrix.rangelink.uwb.UwbOfferRejection
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class RangingRecoveryPolicyTest {
    @Test fun confirmedRfEndCanUseOneMatchingArrivalAfterPlatformCleanup() = runTest {
        val retry = RangingRetryWait()
        retry.boardAppeared("board")
        val noNewArrival = launch { retry.await("board", 1_000, confirmedEnd = true) }
        runCurrent()
        retry.boardAppeared("other")
        advanceTimeBy(999); runCurrent()
        assertFalse(noNewArrival.isCompleted)
        advanceTimeBy(1); runCurrent()
        assertTrue(noNewArrival.isCompleted)

        val early = launch { retry.await("board", 1_000, confirmedEnd = true) }
        runCurrent()
        repeat(3) { retry.boardAppeared("board") }
        advanceTimeBy(249); runCurrent()
        assertFalse(early.isCompleted)
        advanceTimeBy(1); runCurrent()
        assertTrue(early.isCompleted)

        val late = launch { retry.await("board", 1_000, confirmedEnd = true) }
        advanceTimeBy(700); runCurrent()
        assertFalse(late.isCompleted)
        retry.boardAppeared("board"); runCurrent()
        assertTrue(late.isCompleted)
    }

    @Test fun policyWaitAndUnconfirmedSilenceKeepTheirDeadlinesAndCancelledWaitsLeaveNoHint() = runTest {
        val retry = RangingRetryWait()
        val cancelled = launch { retry.await("board", 1_000, confirmedEnd = true) }
        runCurrent()
        cancelled.cancelAndJoin()
        retry.boardAppeared("board")
        for ((millis, confirmed) in listOf(5_000L to true, 1_000L to false)) {
            val waiting = launch { retry.await("board", millis, confirmed) }
            runCurrent()
            retry.boardAppeared("board")
            advanceTimeBy(millis-1); runCurrent()
            assertFalse(waiting.isCompleted)
            advanceTimeBy(1); runCurrent()
            assertTrue(waiting.isCompleted)
        }
    }

    @Test fun expiredStartRecoversWithoutMakingIdentityOrMaterialFailuresRetryable() {
        val policy = RangingRecoveryPolicy(JitterSource { 0 })
        assertTrue(policy.retryStartRejection(UwbOfferRejection.EXPIRED))
        assertTrue(policy.retryStartRejection(UwbOfferRejection.BOARD_BUSY))
        for (reason in UwbOfferRejection.entries) {
            if (reason != UwbOfferRejection.EXPIRED && reason != UwbOfferRejection.BOARD_BUSY) {
                assertEquals("Must remain terminal: $reason", false, policy.retryStartRejection(reason))
            }
        }
    }

    @Test fun longAbsenceDoesNotAccumulateAThirtySecondUwbGapOnALiveBleLink() {
        val policy = RangingRecoveryPolicy(JitterSource { it - 1 })
        repeat(120) { index ->
            assertTrue(policy.delayMillis(index + 1,
                RangingResult.RANGING_FAILURE_REASON_MAX_RR_RETRY_REACHED) in 250..1_000)
        }
        assertEquals(1_000, policy.delayMillis(Int.MAX_VALUE, null))
    }

    @Test fun cleanupIsGivenTimeEvenAtMinimumJitter() {
        val policy = RangingRecoveryPolicy(JitterSource { 0 })
        assertEquals(250, policy.delayMillis(1, RangingResult.RANGING_FAILURE_REASON_STOPPED_BY_PEER))
    }

    @Test fun platformRestrictionsAreNotRetriedAtTheRadioLossRate() {
        val policy = RangingRecoveryPolicy(JitterSource { 0 })
        assertEquals(5_000, policy.delayMillis(1, RangingResult.RANGING_FAILURE_REASON_SYSTEM_POLICY))
        assertEquals(5_000, policy.delayMillis(1, RangingResult.RANGING_FAILURE_REASON_BAD_PARAMETERS))
    }

    @Test fun availableInitializedPeerTimeoutDoesNotAddFiveSecondsToReapproach() {
        val policy = RangingRecoveryPolicy(JitterSource { 0 })
        assertEquals(250, policy.delayMillis(
            1, RangingResult.RANGING_FAILURE_REASON_SYSTEM_POLICY, true, 10_000,
        ))
        val maximum = RangingRecoveryPolicy(JitterSource { it - 1 })
        assertEquals(1_000, maximum.delayMillis(
            Int.MAX_VALUE, RangingResult.RANGING_FAILURE_REASON_SYSTEM_POLICY, true, 120_000,
        ))
    }

    @Test fun freshAvailabilityCannotAccelerateImmediatePolicyOrConfigurationFailures() {
        val policy = RangingRecoveryPolicy(JitterSource { 0 })
        assertEquals(5_000, policy.delayMillis(
            1, RangingResult.RANGING_FAILURE_REASON_SYSTEM_POLICY, true, 9_999,
        ))
        assertEquals(5_000, policy.delayMillis(
            1, RangingResult.RANGING_FAILURE_REASON_SYSTEM_POLICY, false, 120_000,
        ))
        assertEquals(5_000, policy.delayMillis(
            1, RangingResult.RANGING_FAILURE_REASON_BAD_PARAMETERS, true, 120_000,
        ))
    }
}
