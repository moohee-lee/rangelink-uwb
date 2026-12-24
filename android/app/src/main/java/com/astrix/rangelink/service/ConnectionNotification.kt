package com.astrix.rangelink.service

import androidx.annotation.StringRes
import com.astrix.rangelink.R
import com.astrix.rangelink.domain.ConnectionState
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

@StringRes
internal fun connectionNotificationMessage(state: ConnectionState): Int = when (state) {
    ConnectionState.NotConnected,
    ConnectionState.Discovering,
    -> R.string.notification_waiting
    ConnectionState.Connecting -> R.string.notification_connecting
    ConnectionState.Authenticating -> R.string.notification_authenticating
    ConnectionState.Ready -> R.string.notification_connected
    is ConnectionState.Ranging -> if (state.distanceMeters == null) {
        R.string.notification_waiting_range
    } else {
        R.string.notification_ranging
    }
    is ConnectionState.Unavailable -> R.string.notification_unavailable
    ConnectionState.RevokedTerminal -> R.string.notification_revoked
}

/** Distance samples change frequently; only publish a changed status message. */
internal fun Flow<ConnectionState>.notificationMessages(): Flow<Int> =
    map(::connectionNotificationMessage).distinctUntilChanged()
