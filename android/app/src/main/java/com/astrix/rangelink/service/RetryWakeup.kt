package com.astrix.rangelink.service

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeoutOrNull

/** A fresh presence/user event can shorten backoff without starting a second connection job. */
internal class RetryWakeup {
    private val signal = Channel<String?>(Channel.CONFLATED)
    fun wake(scopeId: String?) { signal.trySend(scopeId) }
    fun clear() { signal.tryReceive() }

    fun consume(scopeId: String?): Boolean {
        val next = signal.tryReceive()
        return next.isSuccess && next.getOrNull() == scopeId
    }

    suspend fun await(delayMillis: Long, scopeId: String?) {
        if (delayMillis <= 0) {
            consume(scopeId)
            return
        }
        withTimeoutOrNull(delayMillis) {
            while (signal.receive() != scopeId) {
                // A late signal from a different board cannot shorten this wait.
            }
        }
    }
}
