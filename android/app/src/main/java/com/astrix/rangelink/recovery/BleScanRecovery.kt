package com.astrix.rangelink.recovery

/** Durable discovery bookkeeping only. None of these values grants board authority. */
internal data class BleScanRecoverySnapshot(
    val target: String? = null,
    val generation: String? = null,
    val failures: Int = 0,
    val retryAtMillis: Long = 0,
    val suppressed: Boolean = false,
)

internal sealed interface BleScanStart {
    data object Active : BleScanStart
    data class Register(val generation: String) : BleScanStart
    data class RetryAfter(val millis: Long) : BleScanStart
    data object Unavailable : BleScanStart
    data object Exhausted : BleScanStart
}

/**
 * A new registration does not reset the failure budget: asynchronous scan failures must be bounded
 * too. The Android adapter serializes this policy with persistence and scanner calls.
 */
internal class BleScanRecovery(
    initial: BleScanRecoverySnapshot = BleScanRecoverySnapshot(),
    private val nowMillis: () -> Long,
    private val newGeneration: () -> String,
) {
    var snapshot: BleScanRecoverySnapshot = initial
        private set

    fun begin(target: String, registrationNotBeforeMillis: Long = 0): BleScanStart {
        if (snapshot.target != target) snapshot = BleScanRecoverySnapshot(target = target)
        if (snapshot.suppressed || snapshot.failures > RETRY_DELAYS.size) return BleScanStart.Exhausted
        if (snapshot.generation != null) return BleScanStart.Active
        val now = nowMillis()
        if (snapshot.retryAtMillis > now + 30_000) {
            snapshot = snapshot.copy(retryAtMillis = now + 30_000)
        }
        val remaining = maxOf(snapshot.retryAtMillis, registrationNotBeforeMillis) - now
        if (remaining > 0) return BleScanStart.RetryAfter(remaining)
        val generation = newGeneration()
        snapshot = snapshot.copy(generation = generation, retryAtMillis = 0)
        return BleScanStart.Register(generation)
    }

    fun isCurrent(target: String, generation: String): Boolean =
        !snapshot.suppressed && snapshot.target == target && snapshot.generation == generation

    fun failed(target: String, generation: String, retryable: Boolean, throttled: Boolean = false): Boolean {
        if (!isCurrent(target, generation)) return false
        val failures = if (retryable) snapshot.failures + 1 else RETRY_DELAYS.size + 1
        val delay = RETRY_DELAYS.getOrNull(failures - 1)
        snapshot = snapshot.copy(
            generation = null,
            failures = failures,
            retryAtMillis = if (delay == null) 0 else nowMillis() +
                if (throttled) delay.coerceAtLeast(30_000) else delay,
        )
        return true
    }

    fun consume(target: String, generation: String): Boolean {
        if (!isCurrent(target, generation)) return false
        snapshot = BleScanRecoverySnapshot()
        return true
    }

    /** Bluetooth/boot destroys OS registrations, but must not undo an association-removal stop. */
    fun invalidateRegistration(resetFailures: Boolean = true) {
        snapshot = snapshot.copy(
            generation = null,
            failures = if (resetFailures) 0 else snapshot.failures,
            retryAtMillis = if (resetFailures) 0 else snapshot.retryAtMillis,
        )
    }

    fun suppress(target: String) {
        snapshot = BleScanRecoverySnapshot(target = target, suppressed = true)
    }

    fun reset() { snapshot = BleScanRecoverySnapshot() }

    companion object {
        private val RETRY_DELAYS = longArrayOf(5_000, 15_000, 30_000)
    }
}
