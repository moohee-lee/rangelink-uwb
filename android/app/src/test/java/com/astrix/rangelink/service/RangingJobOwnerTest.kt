package com.astrix.rangelink.service

import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class RangingJobOwnerTest {
    @Test
    fun concurrentStartsPublishExactlyOneTrackedOwner() = runTest {
        val owner = RangingJobOwner(backgroundScope)
        val entered = AtomicInteger()
        val cleaned = AtomicInteger()

        val accepted = List(64) {
            async(Dispatchers.Default) {
                owner.start {
                    entered.incrementAndGet()
                    try {
                        awaitCancellation()
                    } finally {
                        cleaned.incrementAndGet()
                    }
                }
            }
        }.awaitAll()

        assertEquals(1, accepted.count { it })
        runCurrent()
        assertEquals(1, entered.get())
        owner.cancelAndJoin()
        assertEquals(1, cleaned.get())
    }

    @Test
    fun teardownRejectsNewOwnerUntilCancelledSessionCleanupHasJoined() = runTest {
        val owner = RangingJobOwner(backgroundScope)
        val cleanupStarted = CompletableDeferred<Unit>()
        val releaseCleanup = CompletableDeferred<Unit>()
        assertTrue(
            owner.start {
                try {
                    awaitCancellation()
                } finally {
                    withContext(NonCancellable) {
                        cleanupStarted.complete(Unit)
                        releaseCleanup.await()
                    }
                }
            },
        )
        runCurrent()

        val teardown = launch { owner.cancelAndJoin() }
        runCurrent()
        cleanupStarted.await()
        teardown.cancel()
        assertFalse(owner.start { error("A second session started before cleanup") })

        releaseCleanup.complete(Unit)
        teardown.join()
        assertTrue(owner.start { })
        runCurrent()
        owner.cancelAndJoin()
    }
}
