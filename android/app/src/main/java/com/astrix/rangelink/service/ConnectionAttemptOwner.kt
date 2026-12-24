package com.astrix.rangelink.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch

/** Serializes connection attempts with their cleanup and retry delay. */
internal class ConnectionAttemptOwner(private val scope: CoroutineScope) {
    private val lock = Any()
    private var attempt: Job? = null
    private var recovery: Job? = null
    private var closed = false

    val isConnecting: Boolean
        get() = synchronized(lock) { attempt?.isCompleted == false }

    val hasPendingWork: Boolean
        get() = synchronized(lock) {
            attempt?.isCompleted == false || recovery?.isCompleted == false
        }

    fun startIfIdle(canStart: () -> Boolean, block: suspend () -> Unit): Boolean = synchronized(lock) {
        if (closed || attempt?.isCompleted == false || recovery?.isCompleted == false || !canStart()) {
            return@synchronized false
        }
        val candidate = scope.launch(start = CoroutineStart.LAZY) { block() }
        attempt = candidate
        candidate.start()
        true
    }

    fun recover(prepare: suspend () -> Boolean, restart: () -> Unit): Boolean = synchronized(lock) {
        if (closed || recovery?.isCompleted == false) return@synchronized false
        val previous = attempt
        lateinit var scheduled: Job
        scheduled = scope.launch(start = CoroutineStart.LAZY) {
            try {
                // This runs in a separate job even when the failed attempt
                // requested recovery itself. No second handshake can start
                // until the old attempt and its cleanup have joined.
                previous?.cancelAndJoin()
                synchronized(lock) { if (attempt === previous) attempt = null }
                val ready = prepare()
                synchronized(lock) {
                    if (recovery === scheduled) {
                        recovery = null
                        if (!closed && ready) restart()
                    }
                }
            } finally {
                synchronized(lock) { if (recovery === scheduled) recovery = null }
            }
        }
        recovery = scheduled
        scheduled.start()
        true
    }

    fun close() = synchronized(lock) {
        closed = true
        recovery?.cancel()
        attempt?.cancel()
    }
}
