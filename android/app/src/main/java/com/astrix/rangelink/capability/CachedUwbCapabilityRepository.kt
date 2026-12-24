package com.astrix.rangelink.capability

import com.astrix.rangelink.domain.CapabilityFailure
import com.astrix.rangelink.domain.RuntimeUwbCapabilities
import com.astrix.rangelink.domain.UwbCapabilityEvaluator
import com.astrix.rangelink.domain.UwbSupportStatus
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Caches the capability snapshot, never the current permission or availability. */
internal class CachedUwbCapabilityRepository(
    private val hasFeature: () -> Boolean,
    private val hasPermission: () -> Boolean,
    private val isAvailable: suspend () -> Boolean,
    private val readCapabilities: suspend () -> RuntimeUwbCapabilities,
    private val evaluator: UwbCapabilityEvaluator = UwbCapabilityEvaluator(),
) : UwbCapabilityRepository {
    private val mutex = Mutex()
    private val generation = AtomicLong()
    private var cached: Pair<Long, UwbSupportStatus>? = null

    // Availability callbacks can arrive while a suspending probe is in flight.
    override fun invalidate() { generation.incrementAndGet() }

    override suspend fun evaluate(): UwbSupportStatus = mutex.withLock {
        try {
            val feature = hasFeature()
            val permission = hasPermission()
            if (!feature || !permission) {
                cached = null
                return@withLock evaluator.evaluate(feature, permission, false, null)
            }
            if (!isAvailable()) {
                cached = null
                return@withLock UwbSupportStatus.Disabled
            }
            val revision = generation.get()
            val status = cached?.takeIf { it.first == revision }?.second
                ?: evaluator.evaluate(true, true, true, readCapabilities())
            if (generation.get() != revision) {
                cached = null
                return@withLock UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE)
            }
            cached = if (status is UwbSupportStatus.EvaluationFailed) null else revision to status
            status
        } catch (cancelled: CancellationException) {
            cached = null
            throw cancelled
        } catch (_: SecurityException) {
            cached = null
            UwbSupportStatus.EvaluationFailed(CapabilityFailure.SECURITY_ERROR)
        } catch (_: IllegalStateException) {
            cached = null
            UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE)
        } catch (_: Throwable) {
            cached = null
            UwbSupportStatus.EvaluationFailed(CapabilityFailure.UNKNOWN)
        }
    }
}
