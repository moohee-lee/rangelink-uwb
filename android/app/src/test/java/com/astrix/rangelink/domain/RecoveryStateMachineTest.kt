package com.astrix.rangelink.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RecoveryStateMachineTest {
    private val approved = RegistrationState.Approved("phone", "a1b2c3", 1)

    @Test
    fun fullJitterUsesExponentialCapsAndMaximum() {
        val policy = FullJitterBackoffPolicy(
            baseDelayMillis = 1_000,
            maximumDelayMillis = 5_000,
            jitterSource = JitterSource { upperExclusive -> upperExclusive - 1 },
        )
        assertEquals(1_000, policy.delayForAttempt(1))
        assertEquals(2_000, policy.delayForAttempt(2))
        assertEquals(4_000, policy.delayForAttempt(3))
        assertEquals(5_000, policy.delayForAttempt(4))
        assertEquals(5_000, policy.delayForAttempt(60))
    }

    @Test
    fun fullJitterIncludesZero() {
        val policy = FullJitterBackoffPolicy(jitterSource = JitterSource { 0 })
        assertEquals(0, policy.delayForAttempt(1))
    }

    @Test
    fun connectionFailuresScheduleThenRetryAndHealthyConnectionResets() {
        val machine = RecoveryStateMachine(
            FullJitterBackoffPolicy(jitterSource = JitterSource { it / 2 }),
        )
        val initial = RecoverySnapshot(approved)
        val scheduled = machine.transition(initial, RecoveryEvent.ConnectionLost)
        assertEquals(1, scheduled.failedAttempts)
        assertTrue(scheduled.recovery is RecoveryState.Scheduled)

        val attempting = machine.transition(scheduled, RecoveryEvent.RetryDue)
        assertEquals(RecoveryState.Attempting(1), attempting.recovery)

        val second = machine.transition(attempting, RecoveryEvent.AttemptFailed)
        assertEquals(2, second.failedAttempts)
        assertTrue(second.recovery is RecoveryState.Scheduled)

        val healthy = machine.transition(second, RecoveryEvent.ConnectionHealthy)
        assertEquals(0, healthy.failedAttempts)
        assertEquals(RecoveryState.Idle, healthy.recovery)
    }

    @Test
    fun duplicateWakeEventsDoNotCreateConcurrentRetryAttempts() {
        val machine = RecoveryStateMachine(
            FullJitterBackoffPolicy(jitterSource = JitterSource { it / 2 }),
        )
        val scheduled = machine.transition(
            RecoverySnapshot(approved),
            RecoveryEvent.ConnectionLost,
        )
        assertEquals(scheduled, machine.transition(scheduled, RecoveryEvent.ConnectionLost))
        assertEquals(scheduled, machine.transition(scheduled, RecoveryEvent.BoardAppeared))

        val waiting = machine.transition(scheduled, RecoveryEvent.BoardAbsent)
        val resumed = machine.transition(waiting, RecoveryEvent.BoardAppeared)
        assertTrue(resumed.recovery is RecoveryState.Scheduled)
        assertEquals(2, resumed.failedAttempts)
    }

    @Test
    fun unapprovedRegistrationCannotScheduleReconnect() {
        val snapshot = RecoverySnapshot(RegistrationState.Unregistered())
        val result = RecoveryStateMachine().transition(snapshot, RecoveryEvent.ConnectionLost)
        assertEquals(
            RecoveryState.Blocked(RecoveryBlockReason.REGISTRATION_REQUIRED),
            result.recovery,
        )
    }

    @Test
    fun revocationIsAnAbsorbingTerminalState() {
        val machine = RecoveryStateMachine()
        val revoked = RegistrationState.Revoked("phone", 1234L)
        val terminal = machine.transition(
            RecoverySnapshot(approved),
            RecoveryEvent.RegistrationChanged(revoked),
        )
        assertEquals(RecoveryState.RevokedTerminal, terminal.recovery)

        listOf(
            RecoveryEvent.ConnectionLost,
            RecoveryEvent.AttemptFailed,
            RecoveryEvent.RetryDue,
            RecoveryEvent.BoardAppeared,
            RecoveryEvent.ConnectionHealthy,
        ).forEach { event ->
            assertEquals(terminal, machine.transition(terminal, event))
        }
    }

    @Test
    fun virtualThirtyMinuteOutInAndRepeatedDisconnectsStayBounded() {
        val machine = RecoveryStateMachine(
            FullJitterBackoffPolicy(
                baseDelayMillis = 60_000,
                maximumDelayMillis = 15 * 60_000,
                jitterSource = JitterSource { it - 1 },
            ),
        )
        var snapshot = RecoverySnapshot(approved)
        var virtualElapsed = 0L
        repeat(8) {
            snapshot = machine.transition(snapshot, RecoveryEvent.ConnectionLost)
            val scheduled = snapshot.recovery as RecoveryState.Scheduled
            virtualElapsed += scheduled.delayMillis
            assertTrue(scheduled.delayMillis <= 15 * 60_000)
            // Repeated OS/BLE loss callbacks must not allocate parallel attempts.
            assertEquals(snapshot, machine.transition(snapshot, RecoveryEvent.ConnectionLost))
            snapshot = machine.transition(snapshot, RecoveryEvent.RetryDue)
            snapshot = machine.transition(snapshot, RecoveryEvent.AttemptFailed)
        }
        assertTrue(virtualElapsed >= 30 * 60_000)

        snapshot = machine.transition(snapshot, RecoveryEvent.BoardAbsent)
        assertEquals(RecoveryState.WaitingForPresence, snapshot.recovery)
        snapshot = machine.transition(snapshot, RecoveryEvent.BoardAppeared)
        assertTrue(snapshot.recovery is RecoveryState.Scheduled)
    }
}
