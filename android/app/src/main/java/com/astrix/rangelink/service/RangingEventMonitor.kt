package com.astrix.rangelink.service

import com.astrix.rangelink.uwb.UwbSessionEvent
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch

internal class RangingSessionEnded(val platformReason: Int? = null, val confirmed: Boolean = true) : Exception()

/** Expires displayed measurements independently from BLE connectivity. */
internal suspend fun monitorRangingEvents(
    events: Flow<UwbSessionEvent>,
    mayRestartSilentSession: () -> Boolean,
    onStale: () -> Unit,
    onEvent: (UwbSessionEvent) -> Unit,
    nowMillis: () -> Long = { System.nanoTime() / 1_000_000 },
    staleAfterMillis: Long = 5_000,
    restartAfterMillis: Long = 8_000,
): Nothing = coroutineScope {
    require(staleAfterMillis > 0 && restartAfterMillis > staleAfterMillis)
    val lock = Any()
    var lastMeasurement = nowMillis()
    var lastPlatformEvent = lastMeasurement
    var stalePublished = false
    val watchdog = launch {
        while (true) {
            delay(500)
            synchronized(lock) {
                val age = nowMillis() - lastMeasurement
                if (age >= staleAfterMillis && !stalePublished) {
                    onStale()
                    stalePublished = true
                }
                // Some devices intentionally suppress phone-side UWB reports
                // in the background. Do not tear down board-side ranging just
                // because this UI has no fresh sample while it is hidden.
                if (nowMillis() - lastPlatformEvent >= restartAfterMillis && mayRestartSilentSession()) {
                    throw RangingSessionEnded(confirmed = false)
                }
            }
        }
    }
    try {
        events.collect { event ->
            synchronized(lock) {
                // An unavailable sample still proves the platform is alive;
                // only valid distances renew the displayed measurement.
                lastPlatformEvent = nowMillis()
                if (event is UwbSessionEvent.Distance) {
                    lastMeasurement = lastPlatformEvent
                    stalePublished = false
                }
                onEvent(event)
            }
        }
        // A normally completed platform flow also needs a fresh session.
        throw RangingSessionEnded()
    } finally {
        watchdog.cancel()
    }
}
