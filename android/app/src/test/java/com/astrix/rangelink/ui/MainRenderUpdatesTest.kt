package com.astrix.rangelink.ui

import com.astrix.rangelink.domain.ConnectionState
import com.astrix.rangelink.domain.UwbSupportStatus
import kotlin.math.roundToLong
import kotlinx.coroutines.flow.asFlow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

class MainRenderUpdatesTest {
    @Test fun distanceChangesKeepAllMeasurementsAndRenderScreenOnlyOnce() = runTest {
        val states = List(100) { index ->
            MainUiState(AppScreen.HOME, connection = ConnectionState.Ranging(index / 100.0))
        }
        assertEquals(listOf(states.first()), states.asFlow().screenUpdates().toList())
        assertEquals(states.map { ((it.connection as ConnectionState.Ranging).distanceMeters!! * 100).roundToLong() },
            states.asFlow().distanceUpdates().toList().map { it.roundedCentimeters })
    }

    @Test fun distanceUpdatesAreConflatedByDisplayedCentimeterValue() = runTest {
        val states = listOf(
            MainUiState(AppScreen.HOME, connection = ConnectionState.Ranging(1.231)),
            MainUiState(AppScreen.HOME, connection = ConnectionState.Ranging(1.234)),
            MainUiState(AppScreen.HOME, connection = ConnectionState.Ranging(1.236)),
            MainUiState(AppScreen.HOME, connection = ConnectionState.Ranging(1.244)),
        )
        assertEquals(
            listOf(123L, 124L),
            states.asFlow().distanceUpdates().toList().map { it.roundedCentimeters },
        )
    }

    @Test fun waitingDisconnectAndNewSessionStillRefreshConnectionSummary() = runTest {
        val initial = MainUiState(AppScreen.HOME)
        val states = listOf(initial,
            initial.copy(connection = ConnectionState.Ranging(null)),
            initial.copy(connection = ConnectionState.Ranging(-0.5)),
            initial.copy(connection = ConnectionState.Ranging(null)),
            initial,
            initial.copy(connection = ConnectionState.Ranging(0.0)))
        assertEquals(states, states.asFlow().screenUpdates().toList())
        assertEquals(listOf(false, true, true, true, false, true),
            states.asFlow().distanceUpdates().toList().map { it.ranging })
    }

    @Test fun capabilityInputAndActionChangesCannotBeHiddenByRanging() = runTest {
        val initial = MainUiState(AppScreen.HOME, connection = ConnectionState.Ranging(1.0))
        val states = listOf(initial,
            initial.copy(capability = UwbSupportStatus.PermissionRequired),
            initial.copy(busy = true),
            initial.copy(aliasDraft = "Phone"),
            initial.copy(registrationPasswordClearGeneration = 1),
            initial.copy(notice = UiNotice.REGISTRATION_CAPABILITY_CHANGED),
            initial.copy(screen = AppScreen.DIAGNOSTICS))
        assertEquals(states, states.asFlow().screenUpdates().toList())
        assertEquals(listOf(true, false), states.asFlow().distanceUpdates().toList().map { it.visible })
    }

    @Test fun newCollectionRendersTheCurrentStateAgain() = runTest {
        val state = MainUiState(AppScreen.HOME, connection = ConnectionState.Ranging(1.0))
        val flow = listOf(state, state).asFlow()
        repeat(2) {
            assertEquals(listOf(state), flow.screenUpdates().toList())
            assertEquals(1, flow.distanceUpdates().toList().size)
        }
    }
}
