package com.astrix.rangelink.domain

import java.security.SecureRandom

fun interface JitterSource {
    /** Returns a value in [0, upperExclusive). */
    fun nextLong(upperExclusive: Long): Long
}

class SecureJitterSource(
    private val secureRandom: SecureRandom = SecureRandom(),
) : JitterSource {
    override fun nextLong(upperExclusive: Long): Long {
        require(upperExclusive > 0)
        val mask = upperExclusive - 1
        var candidate = secureRandom.nextLong().ushr(1)
        if ((upperExclusive and mask) == 0L) return candidate and mask
        var remainder = candidate % upperExclusive
        while (candidate + mask - remainder < 0L) {
            candidate = secureRandom.nextLong().ushr(1)
            remainder = candidate % upperExclusive
        }
        return remainder
    }
}

/** Exponential retry where every delay is uniformly selected from zero to the current cap. */
class FullJitterBackoffPolicy(
    private val baseDelayMillis: Long = 1_000,
    private val maximumDelayMillis: Long = 15 * 60 * 1_000,
    private val jitterSource: JitterSource = SecureJitterSource(),
) {
    init {
        require(baseDelayMillis > 0)
        require(maximumDelayMillis >= baseDelayMillis)
    }

    fun delayForAttempt(attempt: Int): Long {
        require(attempt >= 1)
        val exponent = (attempt - 1).coerceAtMost(MAX_SAFE_EXPONENT)
        val multiplied = if (baseDelayMillis > Long.MAX_VALUE.shr(exponent)) {
            Long.MAX_VALUE
        } else {
            baseDelayMillis.shl(exponent)
        }
        val cap = multiplied.coerceAtMost(maximumDelayMillis)
        if (cap == Long.MAX_VALUE) return jitterSource.nextLong(Long.MAX_VALUE)
        return jitterSource.nextLong(cap + 1)
    }

    private companion object {
        const val MAX_SAFE_EXPONENT = 62
    }
}

data class RecoverySnapshot(
    val registration: RegistrationState,
    val recovery: RecoveryState = RecoveryState.Idle,
    val failedAttempts: Int = 0,
)

sealed interface RecoveryEvent {
    data object ConnectionLost : RecoveryEvent
    data object AttemptFailed : RecoveryEvent
    data object RetryDue : RecoveryEvent
    data object ConnectionHealthy : RecoveryEvent
    data object BoardAbsent : RecoveryEvent
    data object BoardAppeared : RecoveryEvent
    data class RegistrationChanged(val registration: RegistrationState) : RecoveryEvent
}

class RecoveryStateMachine(
    private val backoff: FullJitterBackoffPolicy = FullJitterBackoffPolicy(),
) {
    fun transition(snapshot: RecoverySnapshot, event: RecoveryEvent): RecoverySnapshot {
        if (snapshot.recovery is RecoveryState.RevokedTerminal) return snapshot
        if (event is RecoveryEvent.RegistrationChanged && event.registration is RegistrationState.Revoked) {
            return RecoverySnapshot(
                registration = event.registration,
                recovery = RecoveryState.RevokedTerminal,
                failedAttempts = snapshot.failedAttempts,
            )
        }

        val currentRegistration = when (event) {
            is RecoveryEvent.RegistrationChanged -> event.registration
            else -> snapshot.registration
        }
        if (currentRegistration is RegistrationState.Revoked) {
            return snapshot.copy(
                registration = currentRegistration,
                recovery = RecoveryState.RevokedTerminal,
            )
        }
        if (currentRegistration !is RegistrationState.Approved) {
            return snapshot.copy(
                registration = currentRegistration,
                recovery = RecoveryState.Blocked(RecoveryBlockReason.REGISTRATION_REQUIRED),
            )
        }

        return when (event) {
            RecoveryEvent.ConnectionHealthy -> snapshot.copy(
                registration = currentRegistration,
                recovery = RecoveryState.Idle,
                failedAttempts = 0,
            )
            RecoveryEvent.ConnectionLost -> when (snapshot.recovery) {
                is RecoveryState.Scheduled,
                is RecoveryState.Attempting,
                -> snapshot.copy(registration = currentRegistration)
                else -> scheduleNext(snapshot.copy(registration = currentRegistration))
            }
            RecoveryEvent.AttemptFailed -> if (snapshot.recovery is RecoveryState.Attempting) {
                scheduleNext(snapshot.copy(registration = currentRegistration))
            } else {
                snapshot.copy(registration = currentRegistration)
            }
            RecoveryEvent.BoardAppeared -> if (
                snapshot.recovery is RecoveryState.WaitingForPresence
            ) {
                scheduleNext(snapshot.copy(registration = currentRegistration))
            } else {
                snapshot.copy(registration = currentRegistration)
            }
            RecoveryEvent.BoardAbsent -> snapshot.copy(
                registration = currentRegistration,
                recovery = RecoveryState.WaitingForPresence,
            )
            RecoveryEvent.RetryDue -> {
                val scheduled = snapshot.recovery as? RecoveryState.Scheduled ?: return snapshot
                snapshot.copy(
                    registration = currentRegistration,
                    recovery = RecoveryState.Attempting(scheduled.attempt),
                )
            }
            is RecoveryEvent.RegistrationChanged -> snapshot.copy(
                registration = currentRegistration,
                recovery = RecoveryState.Idle,
                failedAttempts = 0,
            )
        }
    }

    private fun scheduleNext(snapshot: RecoverySnapshot): RecoverySnapshot {
        val attempt = if (snapshot.failedAttempts == Int.MAX_VALUE) {
            Int.MAX_VALUE
        } else {
            snapshot.failedAttempts + 1
        }
        return snapshot.copy(
            recovery = RecoveryState.Scheduled(attempt, backoff.delayForAttempt(attempt)),
            failedAttempts = attempt,
        )
    }
}
