package com.astrix.rangelink.service

import com.astrix.rangelink.R
import com.astrix.rangelink.domain.ConnectionState
import com.astrix.rangelink.domain.ConnectionUnavailableReason
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ConnectionNotificationTest {
    @Test
    fun followsAuthenticationRangingLossAndReconnect() = runTest {
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.NotConnected)
        val messages = mutableListOf<Int>()
        backgroundScope.launch { connection.notificationMessages().collect { messages += it } }
        runCurrent()
        for (state in listOf(
            ConnectionState.Connecting,
            ConnectionState.Authenticating,
            ConnectionState.Ready,
            ConnectionState.Ranging(null),
            ConnectionState.Ranging(0.7),
            ConnectionState.Ranging(null),
            ConnectionState.NotConnected,
            ConnectionState.Connecting,
        )) {
            connection.value = state
            runCurrent()
        }
        assertEquals(
            listOf(
                R.string.notification_waiting,
                R.string.notification_connecting,
                R.string.notification_authenticating,
                R.string.notification_connected,
                R.string.notification_waiting_range,
                R.string.notification_ranging,
                R.string.notification_waiting_range,
                R.string.notification_waiting,
                R.string.notification_connecting,
            ),
            messages,
        )
    }

    @Test
    fun observingAnExistingLinkKeepsItsStateAndDoesNotNotifyForEveryDistance() = runTest {
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.Ranging(0.7))
        val messages = mutableListOf<Int>()
        backgroundScope.launch { connection.notificationMessages().collect { messages += it } }
        runCurrent()
        for (distance in listOf(0.8, 0.0, -0.02, 1.2)) {
            connection.value = ConnectionState.Ranging(distance)
            runCurrent()
            assertEquals(R.string.notification_ranging, connectionNotificationMessage(connection.value))
        }
        assertEquals(listOf(R.string.notification_ranging), messages)
        connection.value = ConnectionState.Ranging(null)
        runCurrent()
        assertEquals(
            listOf(R.string.notification_ranging, R.string.notification_waiting_range),
            messages,
        )
    }

    @Test
    fun permissionFailureAndRevocationDoNotKeepTheMeasuringMessage() = runTest {
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.Ranging(0.7))
        val messages = mutableListOf<Int>()
        backgroundScope.launch { connection.notificationMessages().collect { messages += it } }
        runCurrent()
        connection.value = ConnectionState.Unavailable(ConnectionUnavailableReason.UWB_PERMISSION_DENIED)
        runCurrent()
        connection.value = ConnectionState.RevokedTerminal
        runCurrent()
        assertEquals(
            listOf(
                R.string.notification_ranging,
                R.string.notification_unavailable,
                R.string.notification_revoked,
            ),
            messages,
        )
    }
}
