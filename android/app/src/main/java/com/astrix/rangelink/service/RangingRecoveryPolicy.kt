package com.astrix.rangelink.service

import androidx.core.uwb.RangingResult
import com.astrix.rangelink.domain.FullJitterBackoffPolicy
import com.astrix.rangelink.domain.JitterSource
import com.astrix.rangelink.uwb.UwbOfferRejection
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull

private const val CLEANUP_MILLIS = 250L
private const val MAX_RF_RETRY_MILLIS = 1_000L

/** A live authenticated BLE link is already evidence that the board is nearby. */
internal class RangingRecoveryPolicy(
    jitter: JitterSource = com.astrix.rangelink.domain.SecureJitterSource(),
) {
    private val backoff = FullJitterBackoffPolicy(
        baseDelayMillis = CLEANUP_MILLIS,
        maximumDelayMillis = MAX_RF_RETRY_MILLIS,
        jitterSource = jitter,
    )

    // An expired, authenticated start is a transient exchange deadline, not
    // lost registration. Discard its material and request a fresh controller
    // scope/nonce/offer. Identity, profile and binding failures stay terminal.
    fun retryStartRejection(reason: UwbOfferRejection): Boolean =
        reason == UwbOfferRejection.EXPIRED || reason == UwbOfferRejection.BOARD_BUSY

    fun delayMillis(
        attempt: Int,
        platformReason: Int?,
        currentCapabilitiesAllowRanging: Boolean = false,
        initializedSessionMillis: Long = 0,
    ): Long =
        if (platformReason == RangingResult.RANGING_FAILURE_REASON_BAD_PARAMETERS ||
            (platformReason == RangingResult.RANGING_FAILURE_REASON_SYSTEM_POLICY &&
                (!currentCapabilitiesAllowRanging || initializedSessionMillis < 10_000))
        ) {
            // Keep unavailable or immediately policy-rejected sessions slow.
            5_000
        } else {
            // Some GMS devices also report the 10s peer-no-results timeout as
            // SYSTEM_POLICY. A fresh permission/availability/profile check and
            // an initialized session lasting >=10s permit bounded RF recovery.
            // Leave time for AndroidX's asynchronous stopRanging cleanup, but
            // never accumulate a 30 s gap while the secure BLE link is live.
            backoff.delayForAttempt(attempt).coerceAtLeast(CLEANUP_MILLIS)
        }
}

/** Only a currently waiting, ended RF session can consume an arrival. */
internal class RangingRetryWait {
    private data class Wait(val scopeId: String, val arrival: CompletableDeferred<Unit>)
    private val pending = AtomicReference<Wait?>(null)

    fun boardAppeared(scopeId: String) {
        val wait = pending.get() ?: return
        if (wait.scopeId == scopeId) wait.arrival.complete(Unit)
    }

    suspend fun await(scopeId: String?, delayMillis: Long, confirmedEnd: Boolean) {
        if (!confirmedEnd || scopeId == null || delayMillis <= CLEANUP_MILLIS ||
            delayMillis > MAX_RF_RETRY_MILLIS) {
            delay(delayMillis)
            return
        }
        val wait = Wait(scopeId, CompletableDeferred())
        pending.set(wait)
        try {
            withTimeoutOrNull(delayMillis) {
                delay(CLEANUP_MILLIS)
                wait.arrival.await()
            }
        } finally {
            pending.compareAndSet(wait, null)
        }
    }
}
