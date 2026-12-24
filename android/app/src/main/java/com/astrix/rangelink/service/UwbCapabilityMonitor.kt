package com.astrix.rangelink.service

import com.astrix.rangelink.secure.PhoneProtocolCapabilities
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Polls runtime permission/toggle/capability state without trusting Activity lifetime. */
internal class UwbCapabilityMonitor(
    private val scope: CoroutineScope,
    private val sample: suspend () -> PhoneProtocolCapabilities,
    private val intervalMillis: Long = 2_000,
) {
    private var job: Job? = null

    init {
        require(intervalMillis in 250..60_000)
    }

    fun start(onChanged: suspend (PhoneProtocolCapabilities) -> Unit): Boolean {
        if (job?.isActive == true) return false
        job = scope.launch {
            var previous: PhoneProtocolCapabilities? = null
            while (true) {
                try {
                    val current = sample()
                    if (previous != null && previous != current) onChanged(current)
                    previous = current
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: SecurityException) {
                    // The next sample represents revoked permission as an
                    // unavailable capability through the production source.
                } catch (_: RuntimeException) {
                    // Availability probes are retried; no stale sample is
                    // converted into authority by this monitor.
                }
                delay(intervalMillis)
            }
        }
        return true
    }

    fun stop() {
        job?.cancel()
        job = null
    }
}
