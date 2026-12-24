package com.astrix.rangelink.secure

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch

/** Ranging recovery preempts preparation; an uncertain key commit requires a fresh link. */
internal class ChannelRenewalWork(
    private val scope: CoroutineScope,
    private val onUncertainCommit: () -> Unit,
) {
    private val lock = Any()
    private var generation = 0L
    private var job: Job? = null
    private var committing = false
    private var closed = false

    inner class Lease internal constructor(private val id: Long) {
        fun enterCommit(): Boolean = synchronized(lock) {
            if (closed || id != generation || job?.isActive != true) false
            else { committing = true; true }
        }
        fun confirmCommit() = synchronized(lock) {
            if (id == generation) committing = false
        }
    }

    val busy: Boolean get() = synchronized(lock) { job?.isCompleted == false }

    fun start(block: suspend (Lease) -> Unit): Boolean = synchronized(lock) {
        if (closed || job?.isCompleted == false) return@synchronized false
        val lease = Lease(++generation)
        committing = false
        lateinit var candidate: Job
        candidate = scope.launch(start = CoroutineStart.LAZY) {
            try { block(lease) }
            finally {
                synchronized(lock) {
                    if (job === candidate) { job = null; committing = false }
                }
            }
        }
        job = candidate
        candidate.start()
        true
    }

    suspend fun interruptForRanging() {
        val previous = synchronized(lock) {
            ++generation
            (job to committing)
        }
        if (previous.second) onUncertainCommit()
        previous.first?.cancelAndJoin()
    }

    fun close() = synchronized(lock) {
        closed = true
        ++generation
        job?.cancel()
    }
}
