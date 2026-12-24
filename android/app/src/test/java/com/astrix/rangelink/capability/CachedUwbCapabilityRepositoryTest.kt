package com.astrix.rangelink.capability

import com.astrix.rangelink.domain.CapabilityFailure
import com.astrix.rangelink.domain.OpaqueUwbAddress
import com.astrix.rangelink.domain.RuntimeUwbCapabilities
import com.astrix.rangelink.domain.SemanticRangingProfile
import com.astrix.rangelink.domain.UwbSupportStatus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

class CachedUwbCapabilityRepositoryTest {
    private class Fixture {
        var feature = true
        var permission = true
        var available = true
        var availabilityReads = 0
        var capabilityReads = 0
        var failure: Exception? = null
        var duringRead: suspend () -> Unit = {}
        var capabilities = RuntimeUwbCapabilities(
            distanceSupported = true,
            supportedProfiles = setOf(SemanticRangingProfile.PROVISIONED_UNICAST_DS_TWR),
            supportedSessionKeyLengths = setOf(16),
            localAddress = OpaqueUwbAddress.from(byteArrayOf(1, 2)),
            supportedChannels = setOf(5, 9),
            supportedSlotDurationsMillis = setOf(2),
            supportedUpdateRates = setOf(1),
            minimumRangingIntervalMillis = 120,
            backgroundRangingSupported = false,
        )
        val repository = CachedUwbCapabilityRepository(
            hasFeature = { feature },
            hasPermission = { permission },
            isAvailable = { availabilityReads++; failure?.let { throw it }; available },
            readCapabilities = { capabilityReads++; duringRead(); capabilities },
        )
    }

    @Test fun repeatedAndConcurrentChecksReadCapabilitiesOnceButAlwaysProbeAvailability() = runTest {
        val fx = Fixture()
        val results = List(100) { async { fx.repository.evaluate() } }.awaitAll()
        assertTrue(results.all { it is UwbSupportStatus.ProductionCapable })
        assertEquals(100, fx.availabilityReads)
        assertEquals(1, fx.capabilityReads)
    }

    @Test fun permissionLossAndToggleInvalidateTheSnapshot() = runTest {
        val fx = Fixture()
        assertTrue(fx.repository.evaluate() is UwbSupportStatus.ProductionCapable)
        fx.permission = false
        assertEquals(UwbSupportStatus.PermissionRequired, fx.repository.evaluate())
        assertEquals(1, fx.availabilityReads)
        fx.permission = true
        fx.capabilities = fx.capabilities.copy(supportedChannels = setOf(9))
        val restored = fx.repository.evaluate() as UwbSupportStatus.ProductionCapable
        assertEquals(setOf(9), restored.profile.supportedChannels)
        fx.available = false
        assertEquals(UwbSupportStatus.Disabled, fx.repository.evaluate())
        fx.available = true
        assertTrue(fx.repository.evaluate() is UwbSupportStatus.ProductionCapable)
        assertEquals(3, fx.capabilityReads)
    }

    @Test fun absentHardwareDoesNotTouchTheBackend() = runTest {
        val fx = Fixture()
        fx.feature = false
        repeat(10) { assertEquals(UwbSupportStatus.NotPresent, fx.repository.evaluate()) }
        assertEquals(0, fx.availabilityReads)
        assertEquals(0, fx.capabilityReads)
    }

    @Test fun serviceFailureDiscardsCachedSuccessAndRecoveryReadsAgain() = runTest {
        val fx = Fixture()
        fx.repository.evaluate()
        for ((failure, reason) in listOf(
            SecurityException() to CapabilityFailure.SECURITY_ERROR,
            IllegalStateException() to CapabilityFailure.SERVICE_UNAVAILABLE,
            RuntimeException() to CapabilityFailure.UNKNOWN,
        )) {
            fx.failure = failure
            assertEquals(UwbSupportStatus.EvaluationFailed(reason), fx.repository.evaluate())
            fx.failure = null
            assertTrue(fx.repository.evaluate() is UwbSupportStatus.ProductionCapable)
        }
        assertEquals(4, fx.capabilityReads)
    }

    @Test fun callbackAndExplicitRefreshDiscardUnchangedAvailabilityCache() = runTest {
        val fx = Fixture()
        fx.repository.evaluate()
        fx.capabilities = fx.capabilities.copy(distanceSupported = false)
        fx.repository.invalidate()
        assertTrue(fx.repository.evaluate() is UwbSupportStatus.DiagnosticOnly)
        repeat(10) { assertTrue(fx.repository.evaluate() is UwbSupportStatus.DiagnosticOnly) }
        assertEquals(2, fx.capabilityReads)
    }

    @Test fun invalidationDuringSuspendingReadCannotPublishOldCapabilities() = runTest {
        val fx = Fixture()
        val started = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        fx.duringRead = { started.complete(Unit); release.await() }
        val pending = async { fx.repository.evaluate() }
        started.await()
        fx.repository.invalidate()
        release.complete(Unit)
        assertEquals(UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE), pending.await())
        fx.duringRead = {}
        assertTrue(fx.repository.evaluate() is UwbSupportStatus.ProductionCapable)
        assertEquals(2, fx.capabilityReads)
    }

    @Test fun cancellationPropagatesAndReleasesTheProbeLock() = runTest {
        val fx = Fixture()
        fx.duringRead = { throw CancellationException("cancel probe") }
        val cancelled = async { fx.repository.evaluate() }
        try {
            cancelled.await()
            fail("cancellation must propagate")
        } catch (_: CancellationException) {
            // Expected; a cancelled read must never become capability authority.
        }
        fx.duringRead = {}
        assertTrue(fx.repository.evaluate() is UwbSupportStatus.ProductionCapable)
        assertEquals(2, fx.capabilityReads)
    }
}
