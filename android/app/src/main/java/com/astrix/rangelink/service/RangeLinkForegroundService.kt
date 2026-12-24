package com.astrix.rangelink.service

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.core.uwb.RangingResult
import com.astrix.rangelink.MainActivity
import com.astrix.rangelink.R
import com.astrix.rangelink.RangeLinkRuntime
import com.astrix.rangelink.data.RegistrationSubmissionResult
import com.astrix.rangelink.domain.ConnectionState
import com.astrix.rangelink.domain.FullJitterBackoffPolicy
import com.astrix.rangelink.domain.RecoveryBlockReason
import com.astrix.rangelink.domain.RecoveryState
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.domain.UwbSupportStatus
import com.astrix.rangelink.recovery.CompanionPresenceController
import com.astrix.rangelink.recovery.BleScanStart
import com.astrix.rangelink.recovery.BluetoothRecoveryReceiver
import com.astrix.rangelink.recovery.PendingIntentBleScanFallback
import com.astrix.rangelink.secure.PhoneProtocolCapabilities
import com.astrix.rangelink.secure.ProductionBoardHandshake
import com.astrix.rangelink.secure.SecureBoardChannel
import com.astrix.rangelink.secure.SecureChannelOpenResult
import com.astrix.rangelink.transport.BleConnectResult
import com.astrix.rangelink.transport.BleGattState
import com.astrix.rangelink.transport.PresenceEventMatcher
import com.astrix.rangelink.uwb.AndroidProductionUwbController
import com.astrix.rangelink.uwb.UwbSessionEvent
import com.astrix.rangelink.uwb.UwbStartResult
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Foreground owner for production GATT and UWB lifetimes. Activity rotation does not own either. */
class RangeLinkForegroundService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var runtime: RangeLinkRuntime
    private val backoff = FullJitterBackoffPolicy(baseDelayMillis = 500, maximumDelayMillis = 2_000)
    private val statusFallbackBackoff = FullJitterBackoffPolicy(
        baseDelayMillis = 10_000,
        maximumDelayMillis = 5 * 60_000,
    )
    private var attempt = 0
    private var consecutiveConnectionFailures = 0
    private val connectionAttempts = ConnectionAttemptOwner(serviceScope)
    private val retryWakeup = RetryWakeup()
    private val rangingRetryWait = RangingRetryWait()
    // A disappearance hint may precede a real return while GATT is still open.
    // Track that edge separately from the connection owner's boardPresent flag.
    private var lastReportedPresentScope: String? = null
    private var registrationSyncJob: Job? = null
    private var registrationPushJob: Job? = null
    private var foregroundStarted = false
    private var discoveryRetryJob: Job? = null
    private val bluetoothRecoveryReceiver = BluetoothRecoveryReceiver()
    private val discovery by lazy { PendingIntentBleScanFallback(this) }
    @Volatile private var secureChannel: SecureBoardChannel? = null
    private var negotiatedCapabilities: PhoneProtocolCapabilities? = null
    @Volatile private var boardPresent = true
    private var pendingCandidateAddress: String? = null
    private val rangingOwner = RangingJobOwner(serviceScope)
    private val uwbController by lazy {
        AndroidProductionUwbController(this, scopeFactory = runtime.uwbCapabilityRepository::newControllerSessionScope)
    }
    private val capabilityMonitor by lazy {
        UwbCapabilityMonitor(serviceScope, ::phoneCapabilities)
    }

    override fun onCreate() {
        super.onCreate()
        runtime = RangeLinkRuntime.get(this)
        runtime.setForegroundServiceRunning(true)
        createNotificationChannel()
        // STATE_CHANGED is not an implicit-broadcast exemption. Keep a live receiver with the FGS;
        // CDM and the system-owned PendingIntent remain the process-death recovery mechanisms.
        ContextCompat.registerReceiver(
            this, bluetoothRecoveryReceiver, IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_EXPORTED,
        )
        serviceScope.launch(Dispatchers.Main.immediate) {
            runtime.connection.notificationMessages().collect { message ->
                if (foregroundStarted &&
                    (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
                        ContextCompat.checkSelfPermission(
                            this@RangeLinkForegroundService,
                            Manifest.permission.POST_NOTIFICATIONS,
                        ) == PackageManager.PERMISSION_GRANTED)
                ) {
                    getSystemService(NotificationManager::class.java)
                        .notify(NOTIFICATION_ID, notification(message))
                }
            }
        }
        serviceScope.launch {
            runtime.registrationRepository.registration.collectLatest { registration ->
                when (registration) {
                    is RegistrationState.Revoked -> stopForRevocation()
                    is RegistrationState.BoardBindingRequired -> stopForBoardBindingFailure()
                    is RegistrationState.Pending -> startStatusSynchronization()
                    is RegistrationState.RevocationPending -> enterRevocationPending()
                    is RegistrationState.Approved -> startRanging()
                    else -> Unit
                }
            }
        }
        capabilityMonitor.start { renegotiateCapabilities() }
        serviceScope.launch {
            // StateFlow's initial value can describe the previous service's
            // closed transport. Attempt failures are also handled by connect().
            runtime.gattClient.state.drop(1).collectLatest { state ->
                if (
                    (secureChannel != null || connectionAttempts.isConnecting) &&
                    (state is BleGattState.Disconnected || state is BleGattState.Failed) &&
                    runtime.registrationRepository.registration.value !is RegistrationState.Revoked
                ) {
                    scheduleRetry()
                }
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // A foreground start must be acknowledged even if an association
        // changed before this queued intent arrived and validation rejects it.
        if (intent?.getBooleanExtra(EXTRA_FOREGROUND_START, false) == true) {
            if (!startConnectedDeviceForeground()) return START_NOT_STICKY
        }
        if (intent?.action != ACTION_CONNECT && stopAutomaticRecoveryIfTerminal()) {
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_CONNECT) {
            stopDiscovery()
            attempt = 0
            consecutiveConnectionFailures = 0
            userRequestedHandshakeScope = runtime.scopeRepository.activeLocalId.value
            boardPresent = true
            retryWakeup.wake(userRequestedHandshakeScope)
        }
        when (intent?.action) {
            ACTION_SCAN_FAILURE -> {
                val association = runtime.associationStore.load() ?: return START_NOT_STICKY
                val scopeId = runtime.scopeRepository.activeLocalId.value ?: return START_NOT_STICKY
                val generation = intent.getStringExtra(EXTRA_SCAN_GENERATION) ?: return START_NOT_STICKY
                if (!automaticRecoveryAllowed(runtime) ||
                    !discovery.failed(association, scopeId, generation, intent.getIntExtra(EXTRA_SCAN_ERROR, 0))
                ) return START_STICKY
                if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                    android.util.Log.i("RangeLinkBle", "Discovery scan failed; bounded recovery")
                }
                if (!boardPresent || secureChannel == null && !connectionAttempts.hasPendingWork) {
                    waitForPresence()
                }
                return START_STICKY
            }
            ACTION_BLUETOOTH_CHANGED -> {
                if (!automaticRecoveryAllowed(runtime)) return START_NOT_STICKY
                val enabled = intent.getBooleanExtra(EXTRA_BLUETOOTH_ENABLED, false)
                val currentEnabled = runCatching {
                    getSystemService(BluetoothManager::class.java)?.adapter?.isEnabled == true
                }.getOrDefault(false)
                if (enabled != currentEnabled) return START_STICKY
                discoveryRetryJob?.cancel()
                discoveryRetryJob = null
                if (enabled && (secureChannel != null || connectionAttempts.hasPendingWork)) {
                    return START_STICKY
                }
                // OFF retires the OS registration; ON creates one fresh registration. Cleanup and
                // an arrival during that handoff share the same connection owner.
                waitForPresence()
                return START_STICKY
            }
            ACTION_PRESENCE -> {
                val association = runtime.associationStore.load() ?: return START_NOT_STICKY
                val scopeId = runtime.scopeRepository.activeLocalId.value ?: return START_NOT_STICKY
                if (!automaticRecoveryAllowed(runtime)) {
                    stopDiscovery()
                    return START_NOT_STICKY
                }
                val filteredCandidate = intent.getBooleanExtra(EXTRA_FILTERED_SCAN, false)
                val observedAddress = intent.getStringExtra(EXTRA_DEVICE_ADDRESS)
                if (filteredCandidate && intent.getBooleanExtra(EXTRA_PRESENT, false)) {
                    if (observedAddress.isNullOrBlank()) return START_NOT_STICKY
                    val generation = intent.getStringExtra(EXTRA_SCAN_GENERATION) ?: return START_NOT_STICKY
                    if (runtime.scopeRepository.activeLocalId.value != scopeId ||
                        !association.deviceAddress.equals(observedAddress, ignoreCase = true) ||
                        !discovery.consume(association, scopeId, generation)
                    ) return START_STICKY
                    if (!runtime.scopeRepository.stageAddressCandidate(
                            scopeId, observedAddress,
                        )
                    ) return START_NOT_STICKY
                    if (runtime.scopeRepository.activeLocalId.value != scopeId) {
                        runtime.scopeRepository.clearAddressCandidate(scopeId)
                        return START_NOT_STICKY
                    }
                    pendingCandidateAddress = observedAddress
                } else if (!PresenceEventMatcher.matches(
                        association = association,
                        associationId = intent.takeIf { it.hasExtra(EXTRA_ASSOCIATION_ID) }
                            ?.getIntExtra(EXTRA_ASSOCIATION_ID, -1),
                        deviceAddress = observedAddress,
                        allowUnattributedFilteredScan = false,
                    )
                ) return START_NOT_STICKY
                val observedPresent = intent.getBooleanExtra(EXTRA_PRESENT, false)
                val definitiveLoss = intent.getBooleanExtra(EXTRA_DEFINITIVE_LOSS, false)
                if (!definitiveLoss && discovery.isSuppressed(association, scopeId)) return START_STICKY
                val freshArrival = observedPresent && (filteredCandidate || lastReportedPresentScope != scopeId)
                lastReportedPresentScope = if (observedPresent) scopeId else null
                if (!observedPresent) retryWakeup.clear()
                if (!observedPresent && !intent.getBooleanExtra(EXTRA_DEFINITIVE_LOSS, false) &&
                    (connectionAttempts.hasPendingWork || secureChannel != null)
                ) {
                    // A connected peripheral may stop advertising. An absent
                    // scan result must not tear down that live/authenticating
                    // GATT link or its pending retry. The GATT callback owns
                    // disconnect recovery; association removal remains final.
                    if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                        android.util.Log.i("RangeLinkBle", "Presence hint absent; connection recovery retained")
                    }
                    return START_STICKY
                }
                val arrivedAfterAbsence = observedPresent && !boardPresent
                boardPresent = observedPresent
                if (observedPresent) stopDiscovery()
                if (freshArrival && secureChannel == null) {
                    if (!connectionAttempts.isConnecting) {
                        attempt = 0
                        if (arrivedAfterAbsence) consecutiveConnectionFailures = 0
                    }
                    retryWakeup.wake(scopeId)
                } else if (freshArrival) {
                    rangingRetryWait.boardAppeared(scopeId)
                }
                if (!boardPresent) {
                    val terminalLoss = !association.isAuthenticated ||
                        definitiveLoss
                    if (terminalLoss) {
                        discoveryRetryJob?.cancel()
                        discoveryRetryJob = null
                        discovery.suppress(association, scopeId)
                        connectionAttempts.close()
                        serviceScope.launch { disconnectTransport(stopService = true) }
                    } else waitForPresence()
                    return if (terminalLoss) START_NOT_STICKY else START_STICKY
                }
            }
            ACTION_CAPABILITY_CHANGED -> {
                runtime.uwbCapabilityRepository.invalidate()
                if (!startConnectedDeviceForeground()) return START_NOT_STICKY
                serviceScope.launch { renegotiateCapabilities() }
                return START_STICKY
            }
            ACTION_RESTORE_BOOT,
            ACTION_CONNECT,
            null,
            -> Unit
            else -> return START_NOT_STICKY
        }
        if (runtime.registrationRepository.registration.value is RegistrationState.Revoked) {
            runtime.updateConnection(ConnectionState.RevokedTerminal)
            runtime.updateRecovery(RecoveryState.RevokedTerminal)
            stopSelf()
            return START_NOT_STICKY
        }
        if (!startConnectedDeviceForeground()) return START_NOT_STICKY
        if (intent?.action == ACTION_CONNECT && secureChannel != null &&
            runtime.associationStore.load()?.isAuthenticated != true
        ) {
            // A new chooser selection can replace the discovery hint while
            // the old GATT channel is still open. Authenticate the selection
            // afresh instead of returning early because a channel exists.
            scheduleRetry()
            return START_STICKY
        }
        startConnectionIfNeeded()
        return START_STICKY
    }

    override fun onDestroy() {
        unregisterReceiver(bluetoothRecoveryReceiver)
        discoveryRetryJob?.cancel()
        foregroundStarted = false
        capabilityMonitor.stop()
        connectionAttempts.close()
        registrationSyncJob?.cancel()
        registrationPushJob?.cancel()
        rangingOwner.cancelNow()
        secureChannel?.close()
        secureChannel = null
        runtime.registrationTransport.detach()
        runtime.gattClient.closeNow()
        serviceScope.cancel()
        runtime.setForegroundServiceRunning(false)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    // Scope-specific and process-local: boot/presence callbacks cannot promote
    // a persisted unverified discovery hint into an automatic connection.
    private var userRequestedHandshakeScope: String? = null

    private fun startConnectionIfNeeded() {
        if (!boardPresent || connectionAttempts.isConnecting || secureChannel != null) return
        val association = runtime.associationStore.load()
            ?: runtime.scopeRepository.activeContext()
                ?.takeIf { it.scopeId.localId == userRequestedHandshakeScope }
                ?.unverifiedHandshakeCandidate()
        val scopeId = runtime.scopeRepository.activeLocalId.value
        if (association != null && scopeId != null && userRequestedHandshakeScope != scopeId &&
            discovery.isSuppressed(association, scopeId)
        ) return
        if (association == null) {
            runtime.updateConnection(
                ConnectionState.Unavailable(
                    com.astrix.rangelink.domain.ConnectionUnavailableReason.NO_BOARD_SELECTED,
                ),
            )
            stopSelf()
            return
        }
        connectionAttempts.startIfIdle({ boardPresent && secureChannel == null }) {
            runtime.updateConnection(ConnectionState.Connecting)
            val connectionAddress = pendingCandidateAddress ?: association.deviceAddress
            // Count at admission: a concurrent GATT failure callback may
            // cancel connect() before its Failed return branch executes.
            consecutiveConnectionFailures = consecutiveConnectionFailures.saturatingIncrement()
            when (runtime.gattClient.connect(connectionAddress)) {
                is BleConnectResult.Failed -> {
                    clearAddressCandidate()
                    scheduleRetry()
                }
                is BleConnectResult.Connected -> {
                    consecutiveConnectionFailures = 0
                    if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                        android.util.Log.i("RangeLinkBle", "GATT connected; authenticating board")
                    }
                    runtime.updateConnection(ConnectionState.Authenticating)
                    val capabilities = phoneCapabilities()
                    when (
                        val result = ProductionBoardHandshake.open(
                            runtime.gattClient,
                            runtime.identityStore,
                            association,
                            runtime.associationStore,
                            capabilities,
                        )
                    ) {
                        is SecureChannelOpenResult.Open -> {
                            userRequestedHandshakeScope = null
                            pendingCandidateAddress = null
                            if (!runtime.registrationRepository.confirmAuthenticatedBoard()) {
                                result.channel.close()
                                runtime.gattClient.disconnect()
                                runtime.updateConnection(
                                    ConnectionState.Unavailable(
                                        com.astrix.rangelink.domain.ConnectionUnavailableReason
                                            .BOARD_IDENTITY_NOT_CONFIRMED,
                                    ),
                                )
                                stopSelf()
                                return@startIfIdle
                            }
                            secureChannel = result.channel
                            negotiatedCapabilities = capabilities
                            runtime.registrationTransport.attach(result.channel)
                            val synchronization = runtime.registrationRepository.synchronize()
                            val registration = runtime.registrationRepository.registration.value
                            if (registration is RegistrationState.BoardBindingRequired) {
                                disconnectTransport(stopService = true)
                                return@startIfIdle
                            }
                            if (
                                registration is RegistrationState.Approved &&
                                synchronization !is RegistrationSubmissionResult.Accepted
                            ) {
                                scheduleRetry()
                                return@startIfIdle
                            }
                            registrationPushJob?.cancel()
                            registrationPushJob = serviceScope.launch {
                                result.channel.registrationStatusUpdates.collect { status ->
                                    runtime.registrationRepository.applyAuthenticatedStatus(status)
                                }
                            }
                            attempt = 0
                            runtime.updateConnection(ConnectionState.Ready)
                            if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                                android.util.Log.i("RangeLinkBle", "Secure channel ready")
                            }
                            runtime.updateRecovery(RecoveryState.Idle)
                            retryWakeup.clear()
                            when (registration) {
                                is RegistrationState.Pending,
                                is RegistrationState.RevocationPending,
                                -> startStatusSynchronization()
                                is RegistrationState.Approved -> startRanging()
                                else -> Unit
                            }
                        }
                        SecureChannelOpenResult.BoardIdentityMismatch -> {
                            clearAddressCandidate()
                            runtime.registrationRepository.markBoardAuthenticationFailed()
                            runtime.updateConnection(
                                ConnectionState.Unavailable(
                                    com.astrix.rangelink.domain.ConnectionUnavailableReason
                                        .AUTHENTICATION_FAILED,
                                ),
                            )
                            disconnectTransport(stopService = true)
                        }
                        SecureChannelOpenResult.ProtocolFailure,
                        SecureChannelOpenResult.Timeout,
                        -> {
                            if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                                if (result == SecureChannelOpenResult.Timeout) {
                                    android.util.Log.i("RangeLinkBle", "Secure handshake timed out")
                                } else {
                                    android.util.Log.i("RangeLinkBle", "Secure handshake protocol rejected")
                                }
                            }
                            clearAddressCandidate()
                            scheduleRetry()
                        }
                    }
                }
            }
        }
    }

    private suspend fun phoneCapabilities(): PhoneProtocolCapabilities {
        return when (val status = runtime.uwbCapabilityRepository.evaluate()) {
            is UwbSupportStatus.ProductionCapable -> PhoneProtocolCapabilities(
                uwbSupported = true,
                provisionedStsSupported = true,
                addressLengths = setOf(status.profile.localAddress.size),
                configIds = setOf(androidx.core.uwb.RangingParameters.CONFIG_PROVISIONED_UNICAST_DS_TWR),
                channels = status.profile.supportedChannels,
                // AndroidX selects the controller preamble when a fresh scope is created.
                preambleIndexes = emptySet(),
                slotDurationsMillis = setOf(status.profile.slotDurationMillis),
                backgroundRangingSupported = status.profile.backgroundRangingSupported,
            )
            else -> PhoneProtocolCapabilities(
                uwbSupported = false,
                provisionedStsSupported = false,
                addressLengths = emptySet(),
                configIds = emptySet(),
                channels = emptySet(),
                preambleIndexes = emptySet(),
                slotDurationsMillis = emptySet(),
                backgroundRangingSupported = false,
            )
        }
    }

    private fun scheduleRetry() {
        val scopeId = runtime.scopeRepository.activeLocalId.value
        connectionAttempts.recover(
            prepare = {
                disconnectTransport(stopService = false)
                if (runtime.registrationRepository.registration.value is RegistrationState.Revoked) {
                    false
                } else if (!boardPresent) {
                    withContext(Dispatchers.Main.immediate) { ensurePresenceDiscovery() }
                    true // restart checks current presence after cleanup, including a just-arrived event.
                } else {
                    val association = runtime.associationStore.load()
                    if (consecutiveConnectionFailures >= 5 && association?.isAuthenticated == true) {
                        // Serialize handoff with onStartCommand: a fast scan
                        // callback must not be overwritten by WaitingForPresence.
                        withContext(Dispatchers.Main.immediate) {
                            if (!retryWakeup.consume(scopeId)) {
                                boardPresent = false
                                lastReportedPresentScope = null
                                ensurePresenceDiscovery()
                            }
                        }
                        return@recover true
                    }
                    attempt = attempt.saturatingIncrement()
                    val retryDelay = backoff.delayForAttempt(attempt)
                    runtime.updateRecovery(RecoveryState.Scheduled(attempt, retryDelay))
                    retryWakeup.await(retryDelay, scopeId)
                    if (boardPresent) runtime.updateRecovery(RecoveryState.Attempting(attempt))
                    boardPresent
                }
            },
            restart = ::startConnectionIfNeeded,
        )
    }

    /** Every nonterminal absence, including the first intent of a new service, owns discovery. */
    private fun waitForPresence() {
        boardPresent = false
        lastReportedPresentScope = null
        retryWakeup.clear()
        ensurePresenceDiscovery()
        connectionAttempts.recover(
            prepare = { disconnectTransport(stopService = false); true },
            restart = ::startConnectionIfNeeded,
        )
    }

    private fun ensurePresenceDiscovery() {
        if (boardPresent || !automaticRecoveryAllowed(runtime)) return
        if (!startConnectedDeviceForeground()) return
        runtime.updateRecovery(RecoveryState.WaitingForPresence)
        when (val result = startPresenceObservation(this, runtime)) {
            BleScanStart.Active -> Unit
            is BleScanStart.RetryAfter -> {
                if (discoveryRetryJob?.isActive == true) return
                discoveryRetryJob = serviceScope.launch(Dispatchers.Main.immediate) {
                    delay(result.millis)
                    discoveryRetryJob = null
                    ensurePresenceDiscovery()
                }
            }
            BleScanStart.Unavailable, BleScanStart.Exhausted -> {
                if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                    android.util.Log.i("RangeLinkBle", "Discovery unavailable; awaiting system or user event")
                }
                runtime.updateRecovery(RecoveryState.Blocked(RecoveryBlockReason.SECURE_TRANSPORT_UNAVAILABLE))
            }
            is BleScanStart.Register -> error("Scanner did not complete registration")
        }
    }

    private fun stopDiscovery() {
        discoveryRetryJob?.cancel()
        discoveryRetryJob = null
        discovery.stop()
    }

    private fun stopAutomaticRecoveryIfTerminal(): Boolean {
        val association = runtime.associationStore.load()
        val scopeId = runtime.scopeRepository.activeLocalId.value
        val suppressed = association != null && scopeId != null && discovery.isSuppressed(association, scopeId)
        if (automaticRecoveryAllowed(runtime) && !suppressed) return false
        // A queued ON/presence/error intent must acknowledge its foreground start, then honor the
        // *current* terminal state. Never clear an association-removal suppression here.
        discoveryRetryJob?.cancel()
        discoveryRetryJob = null
        discovery.stopPreservingSuppression()
        connectionAttempts.close()
        stopSelf()
        return true
    }

    private fun startStatusSynchronization() {
        if (secureChannel == null || registrationSyncJob?.isActive == true) return
        registrationSyncJob = serviceScope.launch {
            for (statusAttempt in 1..REGISTRATION_SYNC_MAX_ATTEMPTS) {
                val registration = runtime.registrationRepository.registration.value
                if (
                    secureChannel == null ||
                    registration !is RegistrationState.Pending &&
                    registration !is RegistrationState.RevocationPending
                ) break
                delay(statusFallbackBackoff.delayForAttempt(statusAttempt))
                runtime.registrationRepository.synchronize()
            }
        }
    }

    private suspend fun enterRevocationPending() {
        stopRangingAndJoin()
        runtime.updateConnection(
            if (secureChannel == null) ConnectionState.NotConnected else ConnectionState.Ready,
        )
        runtime.updateRecovery(
            RecoveryState.Blocked(
                com.astrix.rangelink.domain.RecoveryBlockReason.REMOTE_REVOCATION_PENDING,
            ),
        )
        startStatusSynchronization()
    }

    private fun startRanging() {
        val channel = secureChannel ?: return
        val scopeId = runtime.scopeRepository.activeLocalId.value
        rangingOwner.start ranging@{
            try {
                if (
                    !isCurrent() ||
                    runtime.registrationRepository.registration.value !is RegistrationState.Approved ||
                    !runtime.registrationRepository.hasValidBoardBinding()
                ) {
                    runtime.registrationRepository.refreshBoardBinding()
                    return@ranging
                }
                when (
                    RangingCapabilityGate.evaluate(
                        negotiated = negotiatedCapabilities,
                        current = phoneCapabilities(),
                    )
                ) {
                    RangingCapabilityGate.Decision.RENEGOTIATE -> {
                        scheduleRetry()
                        return@ranging
                    }
                    RangingCapabilityGate.Decision.UNAVAILABLE -> {
                        runtime.updateConnection(
                            ConnectionState.Unavailable(
                                com.astrix.rangelink.domain.ConnectionUnavailableReason
                                    .UWB_NOT_PRODUCTION_CAPABLE,
                            ),
                        )
                        return@ranging
                    }
                    RangingCapabilityGate.Decision.ALLOW -> Unit
                }
                if (!isCurrent() || secureChannel !== channel) return@ranging
                val rangingRecovery = RangingRecoveryPolicy()
                var rangingAttempt = 0
                while (isCurrent() && secureChannel === channel) {
                    val currentRegistration = runtime.registrationRepository.registration.value
                        as? RegistrationState.Approved ?: return@ranging
                    var initializedAtMillis: Long? = null
                    try {
                        when (val result = channel.beginRanging(uwbController, currentRegistration)) {
                            is UwbStartResult.Rejected -> {
                                if (rangingRecovery.retryStartRejection(result.reason)) {
                                    if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                                        android.util.Log.i("RangeLinkBle",
                                            "UWB start temporarily unavailable; requesting fresh offer; BLE retained")
                                    }
                                    throw RangingSessionEnded()
                                }
                                if (result.reason == com.astrix.rangelink.uwb.UwbOfferRejection.REGISTRATION_UNAVAILABLE) {
                                    runtime.registrationRepository.synchronize()
                                    if (runtime.registrationRepository.registration.value !is RegistrationState.Approved) {
                                        return@ranging
                                    }
                                }
                                // Fixed categories only; peer text and session material stay private.
                                when (result.reason) {
                                    com.astrix.rangelink.uwb.UwbOfferRejection.CAPABILITY_MISMATCH ->
                                        android.util.Log.w("RangeLinkUwb", "Board rejected UWB capabilities")
                                    com.astrix.rangelink.uwb.UwbOfferRejection.REGISTRATION_UNAVAILABLE ->
                                        android.util.Log.w("RangeLinkUwb", "Board rejected ranging registration")
                                    else -> android.util.Log.w("RangeLinkUwb", "Ranging start rejected")
                                }
                                if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                                    when (result.reason) {
                                        com.astrix.rangelink.uwb.UwbOfferRejection.EXPIRED ->
                                            android.util.Log.i("RangeLinkBle", "UWB start rejected: expired")
                                        com.astrix.rangelink.uwb.UwbOfferRejection.UNSUPPORTED_PROFILE ->
                                            android.util.Log.i("RangeLinkBle", "UWB start rejected: unsupported profile")
                                        else -> android.util.Log.i("RangeLinkBle", "UWB start rejected: session validation")
                                    }
                                }
                                runtime.updateConnection(ConnectionState.Unavailable(
                                    when (result.reason) {
                                        com.astrix.rangelink.uwb.UwbOfferRejection.UNSUPPORTED_PROFILE ->
                                            com.astrix.rangelink.domain.ConnectionUnavailableReason.UWB_NOT_PRODUCTION_CAPABLE
                                        com.astrix.rangelink.uwb.UwbOfferRejection.CAPABILITY_MISMATCH ->
                                            com.astrix.rangelink.domain.ConnectionUnavailableReason.UWB_CAPABILITY_MISMATCH
                                        com.astrix.rangelink.uwb.UwbOfferRejection.EXPIRED ->
                                            com.astrix.rangelink.domain.ConnectionUnavailableReason.UWB_SESSION_EXPIRED
                                        else -> com.astrix.rangelink.domain.ConnectionUnavailableReason.UWB_SESSION_REJECTED
                                    },
                                ))
                                return@ranging
                            }
                            is UwbStartResult.Started -> monitorRangingEvents(
                                events = result.events,
                                mayRestartSilentSession = { runtime.uiVisible },
                                onStale = {
                                    if (isCurrent() && secureChannel === channel) {
                                        runtime.updateConnection(ConnectionState.Ranging(null))
                                    }
                                },
                                onEvent = { event ->
                                    if (!isCurrent() || secureChannel !== channel) {
                                        throw CancellationException("Ranging ownership changed")
                                    }
                                    when (event) {
                                        UwbSessionEvent.Initialized -> {
                                            initializedAtMillis = initializedAtMillis ?: SystemClock.elapsedRealtime()
                                            runtime.updateConnection(ConnectionState.Ranging(null))
                                        }
                                        is UwbSessionEvent.Distance -> {
                                            rangingAttempt = 0
                                            runtime.updateConnection(ConnectionState.Ranging(event.meters))
                                        }
                                        // The existing freshness watchdog clears the
                                        // displayed value after five seconds without
                                        // a valid sample. Keep this session alive.
                                        UwbSessionEvent.MeasurementUnavailable -> Unit
                                        is UwbSessionEvent.Failed -> throw RangingSessionEnded(event.reason)
                                        is UwbSessionEvent.PeerDisconnected -> throw RangingSessionEnded(event.reason)
                                    }
                                },
                            )
                        }
                    } catch (ended: RangingSessionEnded) {
                        if (!isCurrent() || secureChannel !== channel) return@ranging
                        runtime.updateConnection(ConnectionState.Ranging(null))
                        rangingAttempt = rangingAttempt.saturatingIncrement()
                        // Platform collection has ended and zeroized its key.
                        // Retry UWB on this authenticated link with a new nonce,
                        // controller scope and board offer; retain BLE for the
                        // other phone and for registration/status operations.
                        val initializedSessionMillis = initializedAtMillis?.let {
                            (SystemClock.elapsedRealtime() - it).coerceAtLeast(0)
                        } ?: 0
                        val currentCapabilitiesAllowRanging =
                            ended.platformReason == RangingResult.RANGING_FAILURE_REASON_SYSTEM_POLICY &&
                                RangingCapabilityGate.evaluate(
                                    negotiated = negotiatedCapabilities,
                                    current = phoneCapabilities(),
                                ) == RangingCapabilityGate.Decision.ALLOW
                        if (!isCurrent() || secureChannel !== channel) return@ranging
                        val retryMillis = rangingRecovery.delayMillis(
                            rangingAttempt, ended.platformReason,
                            currentCapabilitiesAllowRanging, initializedSessionMillis,
                        )
                        if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                            android.util.Log.i("RangeLinkBle",
                                "UWB recovery reason=${ended.platformReason ?: -1} delayMs=$retryMillis; BLE retained")
                        }
                        rangingRetryWait.await(scopeId, retryMillis, ended.confirmed)
                    }
                }
            } catch (cancellation: CancellationException) {
                throw cancellation
            } catch (_: SecurityException) {
                runtime.updateConnection(
                    ConnectionState.Unavailable(
                        com.astrix.rangelink.domain.ConnectionUnavailableReason
                            .UWB_PERMISSION_DENIED,
                    ),
                )
            } catch (_: IllegalStateException) {
                scheduleRetry()
            } catch (_: Exception) {
                // Platform/session stream failures must not kill the service.
                scheduleRetry()
            }
        }
    }

    private suspend fun disconnectTransport(stopService: Boolean) {
        val channel = secureChannel
        secureChannel = null
        negotiatedCapabilities = null
        registrationSyncJob?.cancel()
        registrationSyncJob = null
        registrationPushJob?.cancel()
        registrationPushJob = null
        stopRangingAndJoin()
        runtime.registrationTransport.detach(channel)
        channel?.close()
        runtime.gattClient.disconnect()
        clearAddressCandidate()
        if (runtime.registrationRepository.registration.value !is RegistrationState.Revoked) {
            runtime.updateConnection(ConnectionState.NotConnected)
        }
        if (stopService) stopSelf()
    }

    private suspend fun stopForRevocation() {
        stopDiscovery()
        connectionAttempts.close()
        runtime.updateConnection(ConnectionState.RevokedTerminal)
        runtime.updateRecovery(RecoveryState.RevokedTerminal)
        disconnectTransport(stopService = true)
    }

    private suspend fun stopForBoardBindingFailure() {
        stopDiscovery()
        runtime.updateConnection(
            ConnectionState.Unavailable(
                com.astrix.rangelink.domain.ConnectionUnavailableReason
                    .BOARD_IDENTITY_NOT_CONFIRMED,
            ),
        )
        runtime.updateRecovery(
            RecoveryState.Blocked(
                com.astrix.rangelink.domain.RecoveryBlockReason.SECURE_TRANSPORT_UNAVAILABLE,
            ),
        )
        disconnectTransport(stopService = true)
    }

    private suspend fun renegotiateCapabilities() {
        if (runtime.associationStore.load() == null) return
        if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
            android.util.Log.i("RangeLinkBle", "Capabilities changed; reconnecting")
        }
        if (
            runtime.registrationRepository.registration.value is RegistrationState.Revoked ||
            runtime.registrationRepository.registration.value is RegistrationState.BoardBindingRequired
        ) {
            stopSelf()
            return
        }
        connectionAttempts.recover(
            prepare = { disconnectTransport(stopService = false); boardPresent },
            restart = ::startConnectionIfNeeded,
        )
    }

    private suspend fun stopRangingAndJoin() {
        rangingOwner.cancelAndJoin()
    }

    private fun clearAddressCandidate() {
        runtime.scopeRepository.activeLocalId.value?.let(
            runtime.scopeRepository::clearAddressCandidate,
        )
        pendingCandidateAddress = null
    }

    private fun startConnectedDeviceForeground(): Boolean {
        // Presence and repeated connect intents also reach this path while an
        // authenticated link is already ranging. Preserve its actual state.
        val notification = notification(connectionNotificationMessage(runtime.connection.value))
        return try {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
            )
            foregroundStarted = true
            true
        } catch (_: SecurityException) {
            foregroundStartRejected()
        } catch (_: android.app.ForegroundServiceStartNotAllowedException) {
            foregroundStartRejected()
        }
    }

    private fun foregroundStartRejected(): Boolean {
        foregroundStarted = false
        discoveryRetryJob?.cancel()
        discoveryRetryJob = null
        discovery.stopPreservingSuppression()
        connectionAttempts.close()
        runtime.updateRecovery(RecoveryState.Blocked(RecoveryBlockReason.SYSTEM_BACKGROUND_RESTRICTED))
        stopSelf()
        return false
    }

    private fun notification(message: Int): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_rangelink)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(getString(message))
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                getString(R.string.notification_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    private fun Int.saturatingIncrement(): Int = if (this == Int.MAX_VALUE) this else this + 1


    companion object {
        private const val ACTION_CONNECT = "com.astrix.rangelink.action.CONNECT"
        private const val ACTION_PRESENCE = "com.astrix.rangelink.action.PRESENCE"
        private const val ACTION_RESTORE_BOOT = "com.astrix.rangelink.action.RESTORE_BOOT"
        private const val ACTION_CAPABILITY_CHANGED =
            "com.astrix.rangelink.action.CAPABILITY_CHANGED"
        private const val ACTION_SCAN_FAILURE = "com.astrix.rangelink.action.SCAN_FAILURE"
        private const val ACTION_BLUETOOTH_CHANGED = "com.astrix.rangelink.action.BLUETOOTH_CHANGED"
        private const val EXTRA_ASSOCIATION_ID = "association_id"
        private const val EXTRA_DEVICE_ADDRESS = "device_address"
        private const val EXTRA_PRESENT = "present"
        private const val EXTRA_DEFINITIVE_LOSS = "definitive_loss"
        private const val EXTRA_FILTERED_SCAN = "filtered_scan"
        private const val EXTRA_FOREGROUND_START = "foreground_start"
        private const val EXTRA_SCAN_GENERATION = "scan_generation"
        private const val EXTRA_SCAN_ERROR = "scan_error"
        private const val EXTRA_BLUETOOTH_ENABLED = "bluetooth_enabled"
        private const val NOTIFICATION_CHANNEL_ID = "secure_board_connection"
        private const val NOTIFICATION_ID = 4310
        private const val REGISTRATION_SYNC_MAX_ATTEMPTS = 6

        fun connect(context: Context) {
            start(context, Intent(context, RangeLinkForegroundService::class.java).setAction(ACTION_CONNECT))
        }

        fun reportPresence(
            context: Context,
            associationId: Int?,
            deviceAddress: String?,
            present: Boolean,
            filteredCandidate: Boolean = false,
            definitiveLoss: Boolean = false,
            scanGeneration: String? = null,
        ): Boolean {
            val runtime = RangeLinkRuntime.get(context)
            val association = runtime.associationStore.load() ?: return false
            val scopeId = runtime.scopeRepository.activeLocalId.value ?: return false
            if (!automaticRecoveryAllowed(runtime)) return false
            val discovery = PendingIntentBleScanFallback(context)
            if (filteredCandidate) {
                if (!present || deviceAddress.isNullOrBlank() || scanGeneration == null ||
                    !association.deviceAddress.equals(deviceAddress, ignoreCase = true) ||
                    !discovery.isCurrent(association, scopeId, scanGeneration)
                ) return false
            } else if (!PresenceEventMatcher.matches(association, associationId, deviceAddress)) {
                return false
            }
            if (definitiveLoss) discovery.suppress(association, scopeId)
            else if (discovery.isSuppressed(association, scopeId)) return false
            val intent = Intent(context, RangeLinkForegroundService::class.java)
                .setAction(ACTION_PRESENCE)
                .putExtra(EXTRA_PRESENT, present)
                .putExtra(EXTRA_DEFINITIVE_LOSS, definitiveLoss)
            associationId?.let { intent.putExtra(EXTRA_ASSOCIATION_ID, it) }
            deviceAddress?.let { intent.putExtra(EXTRA_DEVICE_ADDRESS, it) }
            if (filteredCandidate) {
                intent.putExtra(EXTRA_FILTERED_SCAN, true)
                intent.putExtra(EXTRA_SCAN_GENERATION, scanGeneration)
            }
            if (!present && definitiveLoss) return runCatching { context.startService(intent) }.isSuccess
            val started = startRecoveryService(context, runtime, intent)
            if (!started && filteredCandidate && scanGeneration != null) {
                // FIRST_MATCH may never repeat this result. Do not leave a failed handoff marked
                // active; a later permitted CDM/user recovery can register it again with a budget.
                discovery.failed(association, scopeId, scanGeneration, android.bluetooth.le.ScanCallback.SCAN_FAILED_INTERNAL_ERROR)
            }
            return started
        }

        fun reportScanFailure(context: Context, generation: String, code: Int): Boolean {
            val runtime = RangeLinkRuntime.get(context)
            val association = runtime.associationStore.load() ?: return false
            val scopeId = runtime.scopeRepository.activeLocalId.value ?: return false
            if (!automaticRecoveryAllowed(runtime) ||
                !PendingIntentBleScanFallback(context).isCurrent(association, scopeId, generation)
            ) return false
            val started = startRecoveryService(context, runtime,
                Intent(context, RangeLinkForegroundService::class.java).setAction(ACTION_SCAN_FAILURE)
                    .putExtra(EXTRA_SCAN_GENERATION, generation).putExtra(EXTRA_SCAN_ERROR, code))
            if (!started) PendingIntentBleScanFallback(context).failed(association, scopeId, generation, code)
            return started
        }

        fun reportBluetoothState(context: Context, enabled: Boolean): Boolean {
            val runtime = RangeLinkRuntime.get(context)
            val association = runtime.associationStore.load() ?: return false
            val scopeId = runtime.scopeRepository.activeLocalId.value ?: return false
            if (!automaticRecoveryAllowed(runtime) ||
                PendingIntentBleScanFallback(context).isSuppressed(association, scopeId)
            ) return false
            if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                if (enabled) android.util.Log.i("RangeLinkBle", "Bluetooth available; restoring discovery")
                else android.util.Log.i("RangeLinkBle", "Bluetooth unavailable; suspending discovery")
            }
            return startRecoveryService(context, runtime,
                Intent(context, RangeLinkForegroundService::class.java).setAction(ACTION_BLUETOOTH_CHANGED)
                    .putExtra(EXTRA_BLUETOOTH_ENABLED, enabled))
        }

        private fun startRecoveryService(context: Context, runtime: RangeLinkRuntime, intent: Intent): Boolean {
            return try {
                start(context, intent)
                true
            } catch (_: android.app.ForegroundServiceStartNotAllowedException) {
                runtime.updateRecovery(RecoveryState.Blocked(RecoveryBlockReason.SYSTEM_BACKGROUND_RESTRICTED))
                false
            } catch (_: SecurityException) {
                runtime.updateRecovery(RecoveryState.Blocked(RecoveryBlockReason.SYSTEM_BACKGROUND_RESTRICTED))
                false
            }
        }

        fun restoreAfterBoot(context: Context) {
            val runtime = RangeLinkRuntime.get(context)
            val discovery = PendingIntentBleScanFallback(context)
            discovery.afterBoot()
            val association = runtime.associationStore.load() ?: return
            if (!automaticRecoveryAllowed(runtime)) return
            if (!reportPresence(context, association.associationId, association.deviceAddress, present = false)) {
                startPresenceObservation(context, runtime)
            }
        }

        private fun startPresenceObservation(context: Context, runtime: RangeLinkRuntime): BleScanStart {
            val association = runtime.associationStore.load()?.takeIf { it.isAuthenticated }
                ?: return BleScanStart.Unavailable
            val scopeId = runtime.scopeRepository.activeLocalId.value ?: return BleScanStart.Unavailable
            if (!automaticRecoveryAllowed(runtime)) return BleScanStart.Unavailable
            val discovery = PendingIntentBleScanFallback(context)
            if (discovery.isSuppressed(association, scopeId)) return BleScanStart.Exhausted
            CompanionPresenceController(context, runtime.associationStore).start(association)
            // CDM reports presence changes; a nearby board that just rebooted
            // may still be "present" and produce no new appeared event. Arm a
            // fresh filtered scan even when observation registration succeeds.
            // API 36 can migrate a legacy address-only CDM ID during observation registration.
            // Bind the scan to that updated association, never to an old ID or a newly selected scope.
            if (runtime.scopeRepository.activeLocalId.value != scopeId) return BleScanStart.Unavailable
            val current = runtime.associationStore.load() ?: return BleScanStart.Unavailable
            return discovery.start(current, scopeId)
        }

        private fun automaticRecoveryAllowed(runtime: RangeLinkRuntime): Boolean =
            runtime.associationStore.load()?.isAuthenticated == true &&
                runtime.registrationRepository.registration.value !is RegistrationState.Revoked &&
                runtime.registrationRepository.registration.value !is RegistrationState.BoardBindingRequired

        fun capabilityChanged(context: Context) {
            val runtime = RangeLinkRuntime.get(context)
            if (!automaticRecoveryAllowed(runtime)) return
            val association = runtime.associationStore.load() ?: return
            val scopeId = runtime.scopeRepository.activeLocalId.value ?: return
            if (PendingIntentBleScanFallback(context).isSuppressed(association, scopeId)) return
            start(
                context,
                Intent(context, RangeLinkForegroundService::class.java)
                    .setAction(ACTION_CAPABILITY_CHANGED),
            )
        }

        private fun start(context: Context, intent: Intent) {
            ContextCompat.startForegroundService(context, intent.putExtra(EXTRA_FOREGROUND_START, true))
        }
    }
}
