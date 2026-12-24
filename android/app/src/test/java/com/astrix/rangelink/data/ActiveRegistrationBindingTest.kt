package com.astrix.rangelink.data

import com.astrix.rangelink.domain.RegistrationState
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ActiveRegistrationBindingTest {
    private class Repository(id: String) {
        val state = MutableStateFlow<RegistrationState>(RegistrationState.Unregistered(id))
    }

    @Test fun repositoryPruningKeepsActiveAndRevocationPendingScopes() {
        val contexts = setOf("present")

        assertFalse(shouldPruneRegistrationRepository(
            contextIds = contexts,
            activeLocalId = "active",
            localId = "present",
            state = RegistrationState.Unregistered(),
        ))
        assertFalse(shouldPruneRegistrationRepository(
            contextIds = contexts,
            activeLocalId = "active",
            localId = "active",
            state = RegistrationState.Unregistered(),
        ))
        assertFalse(shouldPruneRegistrationRepository(
            contextIds = contexts,
            activeLocalId = "active",
            localId = "removed-revoking",
            state = RegistrationState.RevocationPending("Phone", 1L),
        ))
        assertTrue(shouldPruneRegistrationRepository(
            contextIds = contexts,
            activeLocalId = "active",
            localId = "removed-settled",
            state = RegistrationState.Revoked("Phone", 2L),
        ))
    }

    @Test fun delayedPreviousLoadCannotReplaceTheNewScope() = runTest {
        val active = AtomicReference<String?>("A")
        val loading = CountDownLatch(1)
        val release = CountDownLatch(1)
        val failure = AtomicReference<Throwable?>()
        val published = mutableListOf<String>()
        val a = Repository("A")
        val b = Repository("B")
        val binding = ActiveRegistrationBinding(backgroundScope, active::get, { id ->
            if (id == "A") {
                loading.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                a
            } else b
        }, { it.state }, { id, _ -> synchronized(published) { published += id } })
        fun worker() = Thread {
            try { binding.rebind() } catch (error: Throwable) { failure.set(error) }
        }.apply { isDaemon = true; start() }
        val old = worker()
        assertTrue(loading.await(5, TimeUnit.SECONDS))
        active.set("B")
        val newer = worker()
        release.countDown()
        old.join(5000); newer.join(5000)
        assertFalse(old.isAlive); assertFalse(newer.isAlive)
        assertNull(failure.get())
        runCurrent()
        assertEquals("B", binding.current()?.localId)
        assertEquals(b.state.value, binding.registration.value)
        assertTrue(published.all { it == "B" })
        assertEquals(0, a.state.subscriptionCount.value)
        assertEquals(1, b.state.subscriptionCount.value)
    }

    @Test fun duplicateNotificationsKeepOneCollectorAndStillReconcileContextChanges() = runTest {
        val repo = Repository("A")
        var creations = 0
        var pendingCleanup = false
        var cleanupCount = 0
        val binding = ActiveRegistrationBinding(backgroundScope, { "A" }, {
            creations++; repo
        }, { it.state }, { _, _ ->
            if (pendingCleanup) { pendingCleanup = false; cleanupCount++ }
        })
        binding.rebind()
        runCurrent()
        repeat(100) { binding.rebind() }
        pendingCleanup = true
        binding.rebind()
        runCurrent()
        assertEquals(1, creations)
        assertEquals(1, repo.state.subscriptionCount.value)
        assertEquals(1, cleanupCount)
    }

    @Test fun staleStateCannotPublishBeforeRebindOrAfterSwitchingBack() = runTest {
        var active: String? = "A"
        val repos = mapOf("A" to Repository("A"), "B" to Repository("B"))
        val binding = ActiveRegistrationBinding(backgroundScope, { active }, { repos.getValue(it) },
            { it.state }, { _, _ -> })
        binding.rebind(); runCurrent()
        val oldA = requireNotNull(binding.current())
        active = "B"
        assertNull(binding.current())
        assertFalse(binding.publish(oldA, RegistrationState.Unregistered("obsolete")))
        binding.rebind(); runCurrent()
        assertEquals(0, repos.getValue("A").state.subscriptionCount.value)
        assertEquals(1, repos.getValue("B").state.subscriptionCount.value)
        active = "A"
        binding.rebind(); runCurrent()
        assertFalse(binding.publish(oldA, RegistrationState.Unregistered("obsolete")))
        assertEquals(repos.getValue("A").state.value, binding.registration.value)
        assertEquals(1, repos.getValue("A").state.subscriptionCount.value)
        assertEquals(0, repos.getValue("B").state.subscriptionCount.value)
    }

    @Test fun quarantineClearsTheSelectionAndStopsPublication() = runTest {
        var active: String? = "A"
        val repo = Repository("A")
        val binding = ActiveRegistrationBinding(backgroundScope, { active }, { repo },
            { it.state }, { _, _ -> })
        binding.rebind(); runCurrent()
        val old = requireNotNull(binding.current())
        active = null
        binding.rebind(); runCurrent()
        repo.state.value = RegistrationState.Unregistered("late")
        runCurrent()
        assertNull(binding.current())
        assertEquals(RegistrationState.Unregistered(), binding.registration.value)
        assertEquals(0, repo.state.subscriptionCount.value)
        assertFalse(binding.publish(old, repo.state.value))
    }
}
