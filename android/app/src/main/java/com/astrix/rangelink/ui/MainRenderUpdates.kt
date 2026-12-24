package com.astrix.rangelink.ui

import com.astrix.rangelink.domain.ConnectionState
import kotlin.math.roundToLong
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

internal data class MainDistanceUiState(
    val visible: Boolean,
    val ranging: Boolean,
    val roundedCentimeters: Long?,
)

/** Ignore only measurement magnitude; waiting/measurement transitions change the summary too. */
internal fun Flow<MainUiState>.screenUpdates(): Flow<MainUiState> = distinctUntilChanged { before, after ->
    val previous = before.connection
    val current = after.connection
    if (previous is ConnectionState.Ranging && current is ConnectionState.Ranging &&
        (previous.distanceMeters == null) == (current.distanceMeters == null)
    ) {
        before.copy(connection = current) == after
    } else {
        before == after
    }
}

internal fun Flow<MainUiState>.distanceUpdates(): Flow<MainDistanceUiState> = map { state ->
    MainDistanceUiState(
        visible = state.screen == AppScreen.HOME,
        ranging = state.connection is ConnectionState.Ranging,
        roundedCentimeters = (state.connection as? ConnectionState.Ranging)?.distanceMeters
            ?.let { (it * 100.0).roundToLong() },
    )
}.distinctUntilChanged()
