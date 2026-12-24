package com.astrix.rangelink.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BleScanRecoveryTest {
    private var now = 1_000L
    private var generations = 0
    private fun policy(initial: BleScanRecoverySnapshot = BleScanRecoverySnapshot()) =
        BleScanRecovery(initial, { now }, { "scan-${++generations}" })

    @Test fun duplicateWaitAndAsyncErrorsDoNotReplenishTheThreeRetryBudget() {
        val owner = policy()
        val expectedDelays = listOf(5_000L, 15_000L, 30_000L)
        for (delay in expectedDelays) {
            val registration = owner.begin("board") as BleScanStart.Register
            repeat(20) { assertEquals(BleScanStart.Active, owner.begin("board")) }
            assertTrue(owner.failed("board", registration.generation, retryable = true))
            repeat(20) {
                assertFalse(owner.failed("board", registration.generation, retryable = true))
                assertEquals(BleScanStart.RetryAfter(delay), owner.begin("board"))
            }
            now += delay - 1
            assertEquals(BleScanStart.RetryAfter(1), owner.begin("board"))
            now++
        }
        val last = owner.begin("board") as BleScanStart.Register
        assertTrue(owner.failed("board", last.generation, retryable = true))
        now += 60_000
        repeat(20) { assertEquals(BleScanStart.Exhausted, owner.begin("board")) }
        assertEquals(4, generations) // initial registration + exactly three retries
    }

    @Test fun oldGenerationCannotConsumeOrFailTheReplacement() {
        val owner = policy()
        val first = owner.begin("board") as BleScanStart.Register
        owner.failed("board", first.generation, true)
        now += 5_000
        val replacement = owner.begin("board") as BleScanStart.Register
        assertFalse(owner.consume("board", first.generation))
        assertFalse(owner.failed("board", first.generation, true))
        assertTrue(owner.isCurrent("board", replacement.generation))
        assertTrue(owner.consume("board", replacement.generation))
        assertFalse(owner.consume("board", replacement.generation))
        assertTrue(owner.begin("board") is BleScanStart.Register)
        assertEquals(0, owner.snapshot.failures)
    }

    @Test fun restoredFailureDeadlineAndBudgetSurviveRecreation() {
        val first = policy()
        val registration = first.begin("board") as BleScanStart.Register
        first.failed("board", registration.generation, true)
        val recreated = policy(first.snapshot)
        now += 1_000
        assertEquals(BleScanStart.RetryAfter(4_000), recreated.begin("board"))
        assertFalse(recreated.failed("board", registration.generation, true))
        assertEquals(1, recreated.snapshot.failures)
    }

    @Test fun radioOrBootResetInvalidatesOldGenerationWithoutUndoingTerminalStop() {
        val owner = policy()
        val beforeOff = owner.begin("board") as BleScanStart.Register
        owner.invalidateRegistration()
        assertFalse(owner.consume("board", beforeOff.generation))
        val afterOn = owner.begin("board") as BleScanStart.Register
        assertTrue(owner.isCurrent("board", afterOn.generation))
        owner.suppress("board")
        owner.invalidateRegistration()
        assertEquals(BleScanStart.Exhausted, owner.begin("board"))
        assertFalse(owner.consume("board", afterOn.generation))
        owner.reset() // explicit user reconnect is a fresh recovery opportunity
        assertTrue(owner.begin("board") is BleScanStart.Register)
    }

    @Test fun differentBoardCannotReuseAnOldLeaseAndUnsupportedErrorsDoNotLoop() {
        val owner = policy()
        val old = owner.begin("A") as BleScanStart.Register
        val next = owner.begin("B") as BleScanStart.Register
        assertFalse(owner.consume("A", old.generation))
        assertFalse(owner.failed("A", old.generation, true))
        assertTrue(owner.failed("B", next.generation, retryable = false))
        assertEquals(BleScanStart.Exhausted, owner.begin("B"))
    }

    @Test fun throttlingWaitsAtLeastThirtySecondsAndImpossibleDeadlineIsBounded() {
        val owner = policy()
        val registration = owner.begin("board") as BleScanStart.Register
        owner.failed("board", registration.generation, true, throttled = true)
        assertEquals(BleScanStart.RetryAfter(30_000), owner.begin("board"))
        val restored = policy(owner.snapshot.copy(retryAtMillis = Long.MAX_VALUE))
        assertEquals(BleScanStart.RetryAfter(30_000), restored.begin("board"))
        now += 30_000
        assertTrue(restored.begin("board") is BleScanStart.Register)
    }

    @Test fun successfulConsumptionDoesNotBypassRegistrationFloorButActiveReuseIsImmediate() {
        val owner = policy()
        val first = owner.begin("A") as BleScanStart.Register
        val nextAllowed = now + 10_000
        assertEquals(BleScanStart.Active, owner.begin("A", nextAllowed))
        owner.consume("A", first.generation)
        assertEquals(BleScanStart.RetryAfter(10_000), owner.begin("A", nextAllowed))
        assertEquals(BleScanStart.RetryAfter(10_000), owner.begin("B", nextAllowed))
        assertEquals(null, owner.snapshot.generation) // A delayed registration is never a fake Active lease.
        owner.reset()
        assertEquals(BleScanStart.RetryAfter(10_000), owner.begin("B", nextAllowed))
        now += 10_000
        assertTrue(owner.begin("B", nextAllowed) is BleScanStart.Register)
    }
}
