package com.astrix.rangelink.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Owns at most one ranging coroutine. Lazy creation and publication happen under the same JVM
 * monitor, so callers on different Dispatchers.IO workers cannot lose a job handle. Teardown
 * invalidates its generation before cancellation and does not admit another owner until cleanup
 * and join have completed.
 */
internal class RangingJobOwner(
    private val scope: CoroutineScope,
) {
    private val stateLock = Any()
    private val teardownMutex = Mutex()
    private var generation = 0L
    private var activeJob: Job? = null
    private var acceptingStarts = true

    fun start(block: suspend Lease.() -> Unit): Boolean = synchronized(stateLock) {
        if (!acceptingStarts || activeJob?.isCompleted == false) return@synchronized false
        generation += 1
        val lease = Lease(generation, this)
        lateinit var candidate: Job
        candidate = scope.launch(start = CoroutineStart.LAZY) {
            try {
                lease.block()
            } finally {
                synchronized(stateLock) {
                    if (activeJob === candidate) activeJob = null
                }
            }
        }
        activeJob = candidate
        candidate.start()
        true
    }

    suspend fun cancelAndJoin() {
        // collectLatest and service retry jobs can cancel their callers. Once teardown closes the
        // admission gate, cleanup must finish even if that outer caller is replaced.
        withContext(NonCancellable) {
            teardownMutex.withLock {
                val target = synchronized(stateLock) {
                    acceptingStarts = false
                    generation += 1
                    activeJob
                }
                try {
                    target?.cancelAndJoin()
                } finally {
                    synchronized(stateLock) {
                        if (activeJob === target) activeJob = null
                        acceptingStarts = true
                    }
                }
            }
        }
    }

    /** Service destruction cannot suspend; parent-scope cancellation completes the join. */
    fun cancelNow() {
        val target = synchronized(stateLock) {
            acceptingStarts = false
            generation += 1
            activeJob
        }
        target?.cancel()
    }

    private fun isCurrent(expectedGeneration: Long): Boolean = synchronized(stateLock) {
        acceptingStarts && generation == expectedGeneration && activeJob?.isActive == true
    }

    internal class Lease internal constructor(
        private val generation: Long,
        private val owner: RangingJobOwner,
    ) {
        fun isCurrent(): Boolean = owner.isCurrent(generation)
    }
}
