package com.astrix.rangelink.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.astrix.rangelink.capability.UwbCapabilityRepository
import com.astrix.rangelink.data.RegistrationDraft
import com.astrix.rangelink.data.RegistrationRepository
import com.astrix.rangelink.data.RegistrationSubmissionResult
import com.astrix.rangelink.domain.AliasValidator
import com.astrix.rangelink.domain.CapabilityFailure
import com.astrix.rangelink.domain.ConnectionState
import com.astrix.rangelink.domain.ConnectionUnavailableReason
import com.astrix.rangelink.domain.RecoveryBlockReason
import com.astrix.rangelink.domain.RecoveryState
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.domain.UwbSupportStatus
import com.astrix.rangelink.security.DeviceIdentityStore
import com.astrix.rangelink.transport.BoardFingerprint
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardVerificationInput
import com.astrix.rangelink.transport.BoardVerificationParser
import com.astrix.rangelink.transport.TrustedBoardClaimResult
import com.astrix.rangelink.transport.TrustedBoardClaim
import com.astrix.rangelink.wifi.WifiSetupFailure
import com.astrix.rangelink.wifi.WifiSetupResult
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withContext

enum class AppScreen {
    BOARD_SETUP,
    ALIAS_REGISTRATION,
    PENDING,
    REJECTED,
    RECOVERY,
    HOME,
    DIAGNOSTICS,
}

enum class UiNotice {
    REGISTRATION_TRANSPORT_UNAVAILABLE,
    BOARD_AUTHENTICATION_FAILED,
    INSTALLED_BOARD_CONNECTION_FAILED,
    PROTOCOL_REJECTED,
    ASSOCIATION_CANCELLED,
    ASSOCIATION_TIMEOUT,
    NEW_REGISTRATION_FAILED,
    REMOTE_REVOCATION_REQUIRED,
    WIFI_SETUP_FAILED,
    CONTROLLER_PAIRING_REQUIRED,
    BOARD_RESOURCE_UNAVAILABLE,
    BOARD_STORAGE_FAILED,
    REGISTRATION_CAPABILITY_CHANGED,
    REGISTRATION_EXPIRED,
    REGISTRATION_PASSWORD_REQUIRED,
    REGISTRATION_PASSWORD_REJECTED,
    REGISTRATION_WINDOW_EXPIRED,
}

enum class SetupPath { NEW_BOARD, ADD_PHONE }

enum class RegistrationStep { CONNECT_BOARD, DETAILS, VERIFYING_PASSWORD, REGISTERING }

enum class WifiSetupDisplayFailure {
    AUTH_FAILED,
    SSID_NOT_FOUND,
    DHCP_TIMEOUT,
    NETWORK_UNREACHABLE,
    STORAGE_ERROR,
    INTERNAL_RETRY,
    PERMISSION_DENIED,
    SETUP_AP_NOT_FOUND,
    BOARD_IDENTITY_MISMATCH,
    LOCAL_NETWORK_POLICY_BLOCKED,
    PROTOCOL_ERROR,
    TIMEOUT,
    NETWORK_ERROR,
}

sealed interface UiCommand {
    data object StartInstalledBoardAssociation : UiCommand
    data class StartBoardAssociation(val expectedFingerprint: BoardFingerprint) : UiCommand
    data object RequestWifiPermissions : UiCommand
    data object RequestBluetoothPermissions : UiCommand
    data object ShowSmartThingsGuide : UiCommand
}

data class MainUiState(
    val screen: AppScreen,
    val setupPath: SetupPath = SetupPath.ADD_PHONE,
    val hasRememberedBoard: Boolean = false,
    val wifiConfigured: Boolean = false,
    val showClaimInput: Boolean = false,
    val capability: UwbSupportStatus = UwbSupportStatus.Checking,
    val registration: RegistrationState = RegistrationState.Unregistered(),
    val connection: ConnectionState = ConnectionState.NotConnected,
    val recovery: RecoveryState = RecoveryState.Idle,
    val aliasDraft: String = "",
    val aliasError: AliasValidator.AliasError? = null,
    val registrationPasswordClearGeneration: Int = 0,
    val boardFingerprintDraft: String = "",
    val boardFingerprintError: Boolean = false,
    val wifiSsidDraft: String = "",
    val wifiPasswordDraft: String = "",
    val wifiCredentialError: Boolean = false,
    val wifiSetupFailure: WifiSetupDisplayFailure? = null,
    val notice: UiNotice? = null,
    val busy: Boolean = false,
    val registrationProgress: RegistrationStep? = null,
    val relinkingAfterRemoval: Boolean = false,
) {
    val registrationStep: RegistrationStep?
        get() = if (screen != AppScreen.ALIAS_REGISTRATION) null else when {
            registration is RegistrationState.Revoked -> RegistrationStep.CONNECT_BOARD
            registrationProgress != null -> registrationProgress
            connection != ConnectionState.Ready -> RegistrationStep.CONNECT_BOARD
            // Registration requires an authenticated BLE link, not a working UWB session.
            // Ranging capabilities remain enforced by the service after approval.
            else -> RegistrationStep.DETAILS
        }

    val registrationDetailsEditable: Boolean
        get() = registrationStep == RegistrationStep.DETAILS && !busy

    val canSetUpNewBoard: Boolean
        get() = screen == AppScreen.ALIAS_REGISTRATION &&
            registration is RegistrationState.Unregistered && !hasRememberedBoard &&
            connection != ConnectionState.Ready

    val needsRegistrationConnection: Boolean
        get() = screen in setOf(AppScreen.PENDING, AppScreen.HOME,
            AppScreen.ALIAS_REGISTRATION, AppScreen.REJECTED) &&
            registration !is RegistrationState.Revoked &&
            registration !is RegistrationState.RevocationPending &&
            registration !is RegistrationState.BoardBindingRequired &&
            (connection == ConnectionState.NotConnected || connection is ConnectionState.Unavailable)
}

class MainViewModel(
    private val registrationRepository: RegistrationRepository,
    private val capabilityRepository: UwbCapabilityRepository,
    private val identityStore: DeviceIdentityStore,
    private val bluetoothLePresent: Boolean,
    private val aliasValidator: AliasValidator = AliasValidator(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val connectionStates: StateFlow<ConnectionState>? = null,
    recoveryStates: StateFlow<RecoveryState>? = null,
    private val allowManualBoardIdentity: Boolean = true,
    private val verifyBoardClaim: (String) -> TrustedBoardClaimResult = {
        TrustedBoardClaimResult.Malformed
    },
    private val configureWifi: suspend (TrustedBoardClaim, String, String) -> WifiSetupResult = { _, _, _ ->
        WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.NETWORK)
    },
    private val connectedBoardFingerprint: () -> BoardFingerprint? = { null },
    private val unlockRegistration: suspend (ByteArray) -> Boolean = { false },
    private val verifyInstalledBoard: suspend (Int, String) -> BoardAssociation? = { _, _ -> null },
    private val startNewRegistration: suspend () -> Boolean = { registrationRepository.beginNewRegistration() },
) : ViewModel() {
    private var registrationPassword = CharArray(0)

    fun onRegistrationPasswordChanged(value: CharArray) {
        if (registrationSubmissionInFlight.get() && value.isNotEmpty()) {
            value.fill('\u0000')
            return
        }
        registrationPassword.fill('\u0000')
        registrationPassword = value.copyOf()
        value.fill('\u0000')
    }

    override fun onCleared() {
        registrationPassword.fill('\u0000')
        super.onCleared()
    }
    private val mutableUiState = MutableStateFlow(
        MainUiState(
            hasRememberedBoard = connectedBoardFingerprint() != null && registrationRepository.hasValidBoardBinding(),
            screen = screenFor(registrationRepository.registration.value),
            registration = registrationRepository.registration.value,
            aliasDraft = (registrationRepository.registration.value as? RegistrationState.Unregistered)
                ?.savedAlias.orEmpty(),
        ),
    )
    val uiState: StateFlow<MainUiState> = mutableUiState.asStateFlow()
    private val mutableCommands = MutableStateFlow<UiCommand?>(null)
    val commands: StateFlow<UiCommand?> = mutableCommands.asStateFlow()
    private val registrationSubmissionInFlight = AtomicBoolean(false)
    private val newRegistrationInFlight = AtomicBoolean(false)
    private val capabilityCheckInFlight = AtomicBoolean(false)
    private var initialConnectionAttempted = false
    private var uiVisible = false
    private var connectAfterRenewal = false
    private class WifiRequest(val claim: TrustedBoardClaim, val ssid: String, val password: String)
    private var pendingWifiRequest: WifiRequest? = null
    private var pendingAssociation: BoardAssociation? = null
    private var pendingInstalledBoard: Pair<Int, String>? = null
    private var awaitingInstalledIdentity = false
    private var requestedFingerprint: BoardFingerprint? = null
    private var wifiReadyFingerprint: BoardFingerprint? = null
    private var wifiReadyBoardId: ByteArray? = null

    fun consumeCommand(command: UiCommand): Boolean = mutableCommands.compareAndSet(command, null)

    fun onUiVisible() {
        uiVisible = true
        continueRegistrationPreparation()
    }

    fun onUiHidden() {
        uiVisible = false
    }

    private fun continueRegistrationPreparation() {
        if (!uiVisible) return
        val state = mutableUiState.value
        if (state.registration is RegistrationState.Revoked) {
            if (state.notice != UiNotice.NEW_REGISTRATION_FAILED) beginNewRegistration()
            return
        }
        val actualConnection = connectionStates?.value ?: state.connection
        if (state.needsRegistrationConnection &&
            (state.registration is RegistrationState.Pending || state.registration is RegistrationState.Approved ||
                state.registration is RegistrationState.Unregistered) &&
            actualConnection == ConnectionState.NotConnected &&
            (state.hasRememberedBoard || connectAfterRenewal ||
                state.screen == AppScreen.ALIAS_REGISTRATION && !initialConnectionAttempted) &&
            !state.busy && mutableCommands.value == null &&
            state.notice == null
        ) {
            connectAfterRenewal = false
            beginDiscovery(configureNetwork = false)
        }
    }

    fun onWifiPermissionsResult(granted: Boolean) {
        val request = pendingWifiRequest ?: return
        pendingWifiRequest = null
        if (!granted) {
            onWifiSetupResult(WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.PERMISSION))
            return
        }
        viewModelScope.launch {
            try {
                val result = withContext(workerDispatcher) {
                    configureWifi(request.claim, request.ssid, request.password)
                }
                onWifiSetupResult(result)
                if (result == WifiSetupResult.Connected || result == WifiSetupResult.ConnectedAwaitingController) {
                    wifiReadyFingerprint = request.claim.expectedFingerprint
                    wifiReadyBoardId = request.claim.boardIdCopy()
                    mutableUiState.update {
                        it.copy(busy = result == WifiSetupResult.Connected, wifiPasswordDraft = "")
                    }
                    if (result == WifiSetupResult.Connected) {
                        mutableCommands.value = UiCommand.StartBoardAssociation(request.claim.expectedFingerprint)
                    }
                }
            } catch (cancelled: CancellationException) {
                mutableUiState.update { it.copy(busy = false, connection = ConnectionState.NotConnected) }
                throw cancelled
            } catch (_: Exception) {
                onWifiSetupResult(WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.NETWORK))
            }
        }
    }

    fun onAssociationSelected(association: BoardAssociation) {
        awaitingInstalledIdentity = false
        requestedFingerprint = association.expectedFingerprint
        pendingAssociation = association
        mutableCommands.value = UiCommand.RequestBluetoothPermissions
    }

    fun onInstalledBoardSelected(associationId: Int, deviceAddress: String) {
        pendingInstalledBoard = associationId to deviceAddress
        mutableCommands.value = UiCommand.RequestBluetoothPermissions
    }

    fun onBluetoothPermissionsResult(granted: Boolean): BoardAssociation? {
        pendingInstalledBoard?.let { candidate ->
            pendingInstalledBoard = null
            if (!granted) {
                onAssociationResult(success = false)
                mutableUiState.update { it.copy(connection = ConnectionState.Unavailable(
                    ConnectionUnavailableReason.BLUETOOTH_PERMISSION_DENIED,
                )) }
                return null
            }
            mutableUiState.update { it.copy(busy = true, connection = ConnectionState.Connecting) }
            viewModelScope.launch(workerDispatcher) {
                val verified = try {
                    verifyInstalledBoard(candidate.first, candidate.second)
                } catch (_: kotlinx.coroutines.TimeoutCancellationException) {
                    null
                } catch (cancelled: CancellationException) {
                    onAssociationResult(success = false)
                    throw cancelled
                } catch (_: Exception) {
                    null
                }
                if (verified != null) {
                    onAssociationSelected(verified)
                } else {
                    onAssociationResult(success = false)
                    mutableUiState.update { it.copy(screen = AppScreen.ALIAS_REGISTRATION,
                        setupPath = SetupPath.ADD_PHONE, notice = UiNotice.INSTALLED_BOARD_CONNECTION_FAILED) }
                }
            }
            return null
        }
        val pending = pendingAssociation ?: return null
        if (!granted) {
            onAssociationResult(success = false)
            mutableUiState.update {
                it.copy(connection = ConnectionState.Unavailable(
                    ConnectionUnavailableReason.BLUETOOTH_PERMISSION_DENIED,
                ))
            }
            return null
        }
        pendingAssociation = null
        return pending
    }

    fun onExistingBoardAction() = beginDiscovery(configureNetwork = false)

    fun selectSetupPath(path: SetupPath) {
        if (mutableUiState.value.busy) return
        mutableUiState.update { it.copy(
            screen = if (path == SetupPath.NEW_BOARD) AppScreen.BOARD_SETUP else AppScreen.ALIAS_REGISTRATION,
            setupPath = path, wifiCredentialError = false, notice = null,
        ) }
    }

    fun showSmartThingsGuide() { mutableCommands.value = UiCommand.ShowSmartThingsGuide }
    fun showClaimInput() { mutableUiState.update { it.copy(showClaimInput = true) } }

    private fun invalidateWifiCheckpoint() {
        wifiReadyFingerprint = null
        wifiReadyBoardId = null
        mutableUiState.update { it.copy(wifiConfigured = false) }
    }

    init {
        viewModelScope.launch {
            registrationRepository.registration.collectLatest(::onRepositoryState)
        }
        connectionStates?.let { states ->
            viewModelScope.launch { states.collectLatest(::onConnectionState) }
        }
        recoveryStates?.let { states ->
            viewModelScope.launch { states.collectLatest { value -> mutableUiState.update {
                it.copy(recovery = when (it.registration) {
                    is RegistrationState.Revoked -> RecoveryState.RevokedTerminal
                    is RegistrationState.RevocationPending -> RecoveryState.Blocked(RecoveryBlockReason.REMOTE_REVOCATION_PENDING)
                    else -> value
                })
            } } }
        }
        refreshCapability(force = false)
    }

    fun pollCapability() {
        if (uiVisible) refreshCapability(force = false)
    }

    /** Foreground polling reuses cached capabilities; only an explicit retry invalidates them. */
    fun refreshCapability(force: Boolean = true) {
        if (!capabilityCheckInFlight.compareAndSet(false, true)) return
        if (force) {
            capabilityRepository.invalidate()
            mutableUiState.update { it.copy(capability = UwbSupportStatus.Checking) }
        }
        viewModelScope.launch(workerDispatcher) {
            val capability = try {
                withTimeout(5_000) { capabilityRepository.evaluate() }
            } catch (_: TimeoutCancellationException) {
                UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: SecurityException) {
                UwbSupportStatus.EvaluationFailed(CapabilityFailure.SECURITY_ERROR)
            } catch (_: Exception) {
                UwbSupportStatus.EvaluationFailed(CapabilityFailure.UNKNOWN)
            }
            mutableUiState.update { it.copy(capability = capability) }
        }.invokeOnCompletion { capabilityCheckInFlight.set(false) }
    }

    private fun connectionFailureScreen(): AppScreen {
        val state = mutableUiState.value
        return if (state.setupPath == SetupPath.NEW_BOARD) AppScreen.RECOVERY else when (state.registration) {
            is RegistrationState.Unregistered, is RegistrationState.Rejected, is RegistrationState.Expired ->
                AppScreen.ALIAS_REGISTRATION
            else -> AppScreen.RECOVERY
        }
    }

    fun onAliasChanged(value: String) {
        if (registrationSubmissionInFlight.get()) return
        mutableUiState.update { state ->
            if (value == state.aliasDraft) state
            else state.copy(aliasDraft = value, aliasError = null, notice = null)
        }
    }

    fun onBoardFingerprintChanged(value: String) {
        if (value != mutableUiState.value.boardFingerprintDraft) invalidateWifiCheckpoint()
        mutableUiState.update {
            if (value == it.boardFingerprintDraft) it
            else it.copy(boardFingerprintDraft = value, boardFingerprintError = false, notice = null)
        }
    }

    fun onWifiSsidChanged(value: String) {
        if (value != mutableUiState.value.wifiSsidDraft) invalidateWifiCheckpoint()
        mutableUiState.update {
            if (value == it.wifiSsidDraft) it else it.copy(
                wifiSsidDraft = value,
                wifiCredentialError = false,
                wifiSetupFailure = null,
                notice = null,
            )
        }
    }

    fun onWifiPasswordChanged(value: String) {
        if (value != mutableUiState.value.wifiPasswordDraft) invalidateWifiCheckpoint()
        mutableUiState.update {
            if (value == it.wifiPasswordDraft) it else it.copy(
                wifiPasswordDraft = value,
                wifiCredentialError = false,
                wifiSetupFailure = null,
                notice = null,
            )
        }
    }

    fun onWifiSetupResult(result: WifiSetupResult) {
        mutableUiState.update { state ->
            when (result) {
                WifiSetupResult.Connected -> state.copy(
                    wifiConfigured = true,
                    busy = false,
                    connection = ConnectionState.Discovering,
                    wifiSetupFailure = null,
                    notice = null,
                )
                WifiSetupResult.ConnectedAwaitingController -> state.copy(
                    wifiConfigured = true,
                    busy = false,
                    connection = ConnectionState.NotConnected,
                    wifiSetupFailure = null,
                    notice = UiNotice.CONTROLLER_PAIRING_REQUIRED,
                )
                is WifiSetupResult.BoardRejected -> state.copy(
                    busy = false,
                    connection = ConnectionState.NotConnected,
                    wifiSetupFailure = when (result.failure) {
                        WifiSetupFailure.AUTH_FAILED -> WifiSetupDisplayFailure.AUTH_FAILED
                        WifiSetupFailure.SSID_NOT_FOUND -> WifiSetupDisplayFailure.SSID_NOT_FOUND
                        WifiSetupFailure.DHCP_TIMEOUT -> WifiSetupDisplayFailure.DHCP_TIMEOUT
                        WifiSetupFailure.NETWORK_UNREACHABLE ->
                            WifiSetupDisplayFailure.NETWORK_UNREACHABLE
                        WifiSetupFailure.STORAGE_ERROR -> WifiSetupDisplayFailure.STORAGE_ERROR
                        WifiSetupFailure.INTERNAL_RETRY -> WifiSetupDisplayFailure.INTERNAL_RETRY
                    },
                    notice = UiNotice.WIFI_SETUP_FAILED,
                )
                is WifiSetupResult.Unavailable -> state.copy(
                    busy = false,
                    connection = ConnectionState.NotConnected,
                    wifiSetupFailure = when (result.reason) {
                        WifiSetupResult.Unavailable.Reason.PERMISSION ->
                            WifiSetupDisplayFailure.PERMISSION_DENIED
                        WifiSetupResult.Unavailable.Reason.SETUP_AP_NOT_FOUND ->
                            WifiSetupDisplayFailure.SETUP_AP_NOT_FOUND
                        WifiSetupResult.Unavailable.Reason.BOARD_IDENTITY_MISMATCH ->
                            WifiSetupDisplayFailure.BOARD_IDENTITY_MISMATCH
                        WifiSetupResult.Unavailable.Reason.LOCAL_NETWORK_POLICY_BLOCKED ->
                            WifiSetupDisplayFailure.LOCAL_NETWORK_POLICY_BLOCKED
                        WifiSetupResult.Unavailable.Reason.PROTOCOL ->
                            WifiSetupDisplayFailure.PROTOCOL_ERROR
                        WifiSetupResult.Unavailable.Reason.TIMEOUT ->
                            WifiSetupDisplayFailure.TIMEOUT
                        WifiSetupResult.Unavailable.Reason.NETWORK ->
                            WifiSetupDisplayFailure.NETWORK_ERROR
                    },
                    notice = UiNotice.WIFI_SETUP_FAILED,
                )
            }
        }
    }

    fun onAssociationResult(success: Boolean, cancelled: Boolean = false, timedOut: Boolean = false) {
        registrationRepository.refreshBoardBinding()
        mutableUiState.update { it.copy(busy = false) }
        // The service can finish authentication while the system chooser or
        // permission UI is open. A late UI result is not a transport failure.
        val actualConnection = connectionStates?.value ?: mutableUiState.value.connection
        if (actualConnection == ConnectionState.Ready && readyForRequestedBoard()) {
            mutableCommands.value = null
            pendingAssociation = null
            onConnectionState(actualConnection)
            return
        }
        mutableUiState.update {
            if (success) {
                if (registrationRepository.hasValidBoardBinding()) {
                    it.copy(
                        screen = if (it.registration is RegistrationState.Unregistered) {
                            AppScreen.ALIAS_REGISTRATION
                        } else screenFor(it.registration),
                        connection = ConnectionState.Connecting,
                        recovery = RecoveryState.Idle,
                        notice = null,
                    )
                } else {
                    it.copy(
                        screen = connectionFailureScreen(),
                        connection = ConnectionState.Unavailable(ConnectionUnavailableReason.BOARD_IDENTITY_NOT_CONFIRMED),
                        recovery = RecoveryState.Blocked(
                            RecoveryBlockReason.SECURE_TRANSPORT_UNAVAILABLE,
                        ),
                        notice = null,
                    )
                }
            } else {
                it.copy(
                    screen = connectionFailureScreen(),
                    connection = ConnectionState.Unavailable(
                        ConnectionUnavailableReason.NO_BOARD_SELECTED,
                    ),
                    notice = when {
                        timedOut -> UiNotice.ASSOCIATION_TIMEOUT
                        cancelled -> UiNotice.ASSOCIATION_CANCELLED
                        else -> null
                    },
                )
            }
        }
    }

    fun onPrimaryAction() {
        if (mutableUiState.value.busy) return
        if (mutableUiState.value.registration is RegistrationState.Revoked) {
            beginNewRegistration()
            return
        }
        if (mutableUiState.value.needsRegistrationConnection) {
            beginDiscovery(configureNetwork = false)
            return
        }
        when (mutableUiState.value.screen) {
            AppScreen.BOARD_SETUP -> beginDiscovery(configureNetwork = true)
            AppScreen.ALIAS_REGISTRATION -> when (mutableUiState.value.registrationStep) {
                RegistrationStep.DETAILS -> submitRegistration()
                else -> Unit
            }
            AppScreen.REJECTED -> mutableUiState.update {
                it.copy(screen = AppScreen.ALIAS_REGISTRATION, notice = null)
            }
            AppScreen.RECOVERY -> if (mutableUiState.value.registration is RegistrationState.RevocationPending) {
                showSmartThingsGuide()
            } else beginDiscovery(
                configureNetwork = mutableUiState.value.setupPath == SetupPath.NEW_BOARD &&
                    !mutableUiState.value.hasRememberedBoard,
            )
            AppScreen.PENDING -> showSmartThingsGuide()
            AppScreen.HOME,
            AppScreen.DIAGNOSTICS,
            -> Unit
        }
    }

    fun onSecondaryAction() {
        val state = mutableUiState.value
        if (state.busy) return
        when (state.screen) {
            AppScreen.PENDING, AppScreen.HOME -> showSmartThingsGuide()
            AppScreen.BOARD_SETUP -> selectSetupPath(SetupPath.ADD_PHONE)
            AppScreen.ALIAS_REGISTRATION -> when {
                state.canSetUpNewBoard -> selectSetupPath(SetupPath.NEW_BOARD)
                state.connection == ConnectionState.Ready && state.registration is RegistrationState.Unregistered -> {
                    registrationPassword.fill('\u0000')
                    registrationPassword = CharArray(0)
                    requestedFingerprint = null
                    mutableUiState.update { it.copy(registrationPasswordClearGeneration = it.registrationPasswordClearGeneration + 1) }
                    beginDiscovery(configureNetwork = false, chooseDifferentBoard = true)
                }
            }
            AppScreen.RECOVERY -> returnFromRecovery()
            else -> Unit
        }
    }

    private fun returnFromRecovery() {
        mutableUiState.update {
            it.copy(screen = if (it.registration is RegistrationState.Unregistered &&
                it.setupPath == SetupPath.NEW_BOARD) AppScreen.BOARD_SETUP else screenFor(it.registration),
                notice = null)
        }
    }

    fun onSystemBack(): Boolean {
        val state = mutableUiState.value
        if (state.busy) return true
        when (state.screen) {
            AppScreen.BOARD_SETUP -> selectSetupPath(SetupPath.ADD_PHONE)
            AppScreen.RECOVERY -> {
                returnFromRecovery()
                return mutableUiState.value.screen != AppScreen.RECOVERY
            }
            else -> return false
        }
        return true
    }

    private fun beginDiscovery(configureNetwork: Boolean = true, chooseDifferentBoard: Boolean = false) {
        if (mutableUiState.value.busy) return
        if (mutableUiState.value.registration is RegistrationState.RevocationPending) {
            mutableUiState.update { it.copy(notice = UiNotice.REMOTE_REVOCATION_REQUIRED) }
            return
        }
        if (mutableUiState.value.registration is RegistrationState.Revoked) {
            beginNewRegistration()
            return
        }
        initialConnectionAttempted = true
        if (!bluetoothLePresent) {
            mutableUiState.update {
                it.copy(
                    screen = connectionFailureScreen(),
                    connection = ConnectionState.Unavailable(
                        ConnectionUnavailableReason.BLUETOOTH_LE_NOT_PRESENT,
                    ),
                    recovery = RecoveryState.Blocked(RecoveryBlockReason.SECURE_TRANSPORT_UNAVAILABLE),
                )
            }
            return
        }
        val draft = mutableUiState.value.boardFingerprintDraft
        if (!configureNetwork && !chooseDifferentBoard && draft.isBlank() && registrationRepository.hasValidBoardBinding()) {
            connectedBoardFingerprint()?.let { saved ->
                awaitingInstalledIdentity = false
                requestedFingerprint = saved
                mutableUiState.update { it.copy(busy = true, connection = ConnectionState.Discovering, notice = null) }
                mutableCommands.value = UiCommand.StartBoardAssociation(saved)
                return
            }
        }
        if (!configureNetwork) {
            pendingAssociation = null
            awaitingInstalledIdentity = true
            mutableUiState.update {
                it.copy(busy = true, connection = if (it.registration is RegistrationState.BoardBindingRequired)
                    it.connection else ConnectionState.Discovering,
                    boardFingerprintError = false, notice = null)
            }
            mutableCommands.value = UiCommand.StartInstalledBoardAssociation
            return
        }
        val trustedClaim = if (allowManualBoardIdentity) null else verifyBoardClaim(draft)
        val verification = if (allowManualBoardIdentity) {
            BoardVerificationParser.parseManual(draft)
        } else {
            when (val claim = trustedClaim) {
                is TrustedBoardClaimResult.Verified ->
                    BoardVerificationInput.Valid(claim.claim.expectedFingerprint)
                TrustedBoardClaimResult.Malformed,
                TrustedBoardClaimResult.MissingTrustAnchor,
                TrustedBoardClaimResult.SignatureRejected,
                null,
                -> BoardVerificationInput.Malformed
            }
        }
        when (verification) {
            is BoardVerificationInput.Valid -> {
                requestedFingerprint = verification.fingerprint
                val state = mutableUiState.value
                val selected = pendingAssociation
                if (selected != null && selected.expectedFingerprint == verification.fingerprint) {
                    mutableUiState.update { it.copy(busy = true, notice = null) }
                    mutableCommands.value = UiCommand.RequestBluetoothPermissions
                    return
                }
                pendingAssociation = null
                if (!allowManualBoardIdentity) {
                    val claim = (trustedClaim as? TrustedBoardClaimResult.Verified)?.claim
                    if (claim != null && (!configureNetwork ||
                            (wifiReadyFingerprint == claim.expectedFingerprint &&
                                wifiReadyBoardId?.contentEquals(claim.boardIdCopy()) == true))) {
                        mutableUiState.update {
                            it.copy(busy = true, connection = ConnectionState.Discovering,
                                boardFingerprintError = false, notice = null, wifiSetupFailure = null)
                        }
                        mutableCommands.value = UiCommand.StartBoardAssociation(claim.expectedFingerprint)
                        return
                    }
                    val ssidBytes = state.wifiSsidDraft.toByteArray(Charsets.UTF_8)
                    val passwordBytes = state.wifiPasswordDraft.toByteArray(Charsets.UTF_8)
                    if (claim == null || ssidBytes.isEmpty() || ssidBytes.size > 32 ||
                        passwordBytes.size > 64
                    ) {
                        mutableUiState.update { it.copy(wifiCredentialError = true) }
                        return
                    }
                    mutableUiState.update {
                        it.copy(
                            busy = true,
                            connection = ConnectionState.Connecting,
                            boardFingerprintError = false,
                            wifiCredentialError = false,
                            wifiSetupFailure = null,
                            notice = null,
                        )
                    }
                    pendingWifiRequest = WifiRequest(claim, state.wifiSsidDraft, state.wifiPasswordDraft)
                    mutableCommands.value = UiCommand.RequestWifiPermissions
                    return
                }
                mutableUiState.update {
                    it.copy(
                        connection = ConnectionState.Discovering,
                        boardFingerprintError = false,
                        notice = null,
                    )
                }
                mutableCommands.value = UiCommand.StartBoardAssociation(verification.fingerprint)
            }
            BoardVerificationInput.Malformed,
            BoardVerificationInput.Missing,
            -> mutableUiState.update { it.copy(boardFingerprintError = true) }
        }
    }

    private fun submitRegistration() {
        val liveConnection = connectionStates?.value ?: mutableUiState.value.connection
        if (liveConnection != ConnectionState.Ready) {
            mutableUiState.update { it.copy(notice = UiNotice.REGISTRATION_TRANSPORT_UNAVAILABLE) }
            return
        }
        if (!registrationRepository.hasValidBoardBinding()) {
            registrationRepository.refreshBoardBinding()
            mutableUiState.update {
                it.copy(
                    screen = connectionFailureScreen(),
                    connection = ConnectionState.Unavailable(
                        ConnectionUnavailableReason.BOARD_IDENTITY_NOT_CONFIRMED,
                    ),
                    recovery = RecoveryState.Blocked(
                        RecoveryBlockReason.SECURE_TRANSPORT_UNAVAILABLE,
                    ),
                    notice = UiNotice.BOARD_AUTHENTICATION_FAILED,
                )
            }
            return
        }
        val current = mutableUiState.value
        when (val validation = aliasValidator.validate(current.aliasDraft)) {
            is AliasValidator.Result.Invalid -> mutableUiState.update {
                it.copy(aliasError = validation.reason, notice = null)
            }
            is AliasValidator.Result.Valid -> {
                if (!registrationSubmissionInFlight.compareAndSet(false, true)) return
                val passwordKey = com.astrix.rangelink.secure.RegistrationPassword.key(registrationPassword)
                if (passwordKey == null) {
                    registrationSubmissionInFlight.set(false)
                    mutableUiState.update { it.copy(notice = UiNotice.REGISTRATION_PASSWORD_REQUIRED) }
                    return
                }
                mutableUiState.update {
                    it.copy(busy = true, aliasError = null, notice = null,
                        registrationProgress = RegistrationStep.VERIFYING_PASSWORD)
                }
                viewModelScope.launch(workerDispatcher) {
                    try {
                        if (!unlockRegistration(passwordKey)) {
                            mutableUiState.update { it.copy(notice = UiNotice.REGISTRATION_PASSWORD_REJECTED) }
                            return@launch
                        }
                        mutableUiState.update { it.copy(registrationProgress = RegistrationStep.REGISTERING) }
                        val identity = runCatching { identityStore.loadOrCreate() }.getOrElse {
                            mutableUiState.update {
                                it.copy(
                                    screen = connectionFailureScreen(),
                                    connection = ConnectionState.Unavailable(
                                        ConnectionUnavailableReason.IDENTITY_STORE_UNAVAILABLE,
                                    ),
                                    recovery = RecoveryState.Blocked(
                                        RecoveryBlockReason.SECURE_TRANSPORT_UNAVAILABLE,
                                    ),
                                )
                            }
                            return@launch
                        }
                        when (
                            val result = registrationRepository.submit(
                                RegistrationDraft(
                                    normalizedAlias = validation.normalized,
                                    shortSigningKeyFingerprint = identity.shortSigningKeyFingerprint(),
                                ),
                            )
                        ) {
                            is RegistrationSubmissionResult.BoardRejected -> mutableUiState.update {
                                it.copy(notice = when (result.code) {
                                    14 -> UiNotice.BOARD_RESOURCE_UNAVAILABLE
                                    255 -> UiNotice.BOARD_STORAGE_FAILED
                                    11 -> UiNotice.REGISTRATION_CAPABILITY_CHANGED
                                    9 -> UiNotice.REGISTRATION_EXPIRED
                                    else -> UiNotice.PROTOCOL_REJECTED
                                })
                            }
                            is RegistrationSubmissionResult.Accepted -> {
                                registrationPassword.fill('\u0000')
                                registrationPassword = CharArray(0)
                                mutableUiState.update {
                                    it.copy(
                                        screen = screenFor(result.state),
                                        registration = result.state,
                                        connection = connectionStates?.value ?: it.connection,
                                        recovery = RecoveryState.Idle,
                                        registrationPasswordClearGeneration = it.registrationPasswordClearGeneration + 1,
                                    )
                                }
                            }
                            RegistrationSubmissionResult.SecureTransportUnavailable ->
                                mutableUiState.update {
                                    it.copy(
                                        screen = connectionFailureScreen(),
                                        aliasDraft = validation.normalized,
                                        connection = ConnectionState.Unavailable(
                                            ConnectionUnavailableReason
                                                .SECURE_BLUETOOTH_TRANSPORT_NOT_AVAILABLE,
                                        ),
                                        recovery = RecoveryState.Blocked(
                                            RecoveryBlockReason.SECURE_TRANSPORT_UNAVAILABLE,
                                        ),
                                        notice = UiNotice.REGISTRATION_TRANSPORT_UNAVAILABLE,
                                    )
                                }
                            RegistrationSubmissionResult.BoardAuthenticationFailed ->
                                mutableUiState.update {
                                    it.copy(
                                        screen = connectionFailureScreen(),
                                        connection = ConnectionState.Unavailable(
                                            ConnectionUnavailableReason.AUTHENTICATION_FAILED,
                                        ),
                                        notice = UiNotice.BOARD_AUTHENTICATION_FAILED,
                                    )
                                }
                            RegistrationSubmissionResult.ProtocolRejected -> mutableUiState.update {
                                it.copy(
                                    screen = connectionFailureScreen(),
                                    connection = ConnectionState.Unavailable(
                                        ConnectionUnavailableReason.PROTOCOL_ERROR,
                                    ),
                                    notice = UiNotice.PROTOCOL_REJECTED,
                                )
                            }
                        }
                    } catch (_: com.astrix.rangelink.data.RegistrationWindowClosedException) {
                        mutableUiState.update { it.copy(notice = UiNotice.REGISTRATION_WINDOW_EXPIRED) }
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        mutableUiState.update {
                            it.copy(screen = connectionFailureScreen(),
                                connection = ConnectionState.Unavailable(ConnectionUnavailableReason.SECURE_BLUETOOTH_TRANSPORT_NOT_AVAILABLE),
                                notice = UiNotice.REGISTRATION_TRANSPORT_UNAVAILABLE)
                        }
                    } finally {
                        passwordKey.fill(0)
                        registrationSubmissionInFlight.set(false)
                        mutableUiState.update { it.copy(busy = false, registrationProgress = null) }
                    }
                }.invokeOnCompletion {
                    // Also runs if cancellation happens before the coroutine starts.
                    passwordKey.fill(0)
                }
            }
        }
    }

    private fun beginNewRegistration() {
        if (!uiVisible || mutableUiState.value.registration !is RegistrationState.Revoked ||
            !newRegistrationInFlight.compareAndSet(false, true)) return
        registrationPassword.fill('\u0000')
        registrationPassword = CharArray(0)
        mutableCommands.value = null
        pendingAssociation = null
        pendingInstalledBoard = null
        requestedFingerprint = null
        awaitingInstalledIdentity = false
        mutableUiState.update { it.copy(screen = AppScreen.ALIAS_REGISTRATION,
            setupPath = SetupPath.ADD_PHONE, busy = true, notice = null, aliasError = null,
            boardFingerprintDraft = "", boardFingerprintError = false,
            relinkingAfterRemoval = true, registrationProgress = null,
            registrationPasswordClearGeneration = it.registrationPasswordClearGeneration + 1) }
        viewModelScope.launch {
            try {
                if (!withContext(workerDispatcher) { startNewRegistration() }) {
                    mutableUiState.update { it.copy(notice = UiNotice.NEW_REGISTRATION_FAILED) }
                    return@launch
                }
                connectAfterRenewal = true
                mutableUiState.update {
                    it.copy(screen = AppScreen.ALIAS_REGISTRATION, setupPath = SetupPath.ADD_PHONE,
                        registration = registrationRepository.registration.value,
                        connection = ConnectionState.NotConnected, recovery = RecoveryState.Idle,
                        busy = false, notice = null)
                }
                continueRegistrationPreparation()
            } catch (_: kotlinx.coroutines.TimeoutCancellationException) {
                mutableUiState.update { it.copy(notice = UiNotice.NEW_REGISTRATION_FAILED) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                mutableUiState.update { it.copy(notice = UiNotice.NEW_REGISTRATION_FAILED) }
            } finally {
                newRegistrationInFlight.set(false)
                if (mutableCommands.value == null) mutableUiState.update { it.copy(busy = false) }
            }
        }
    }

    private fun readyForRequestedBoard(): Boolean =
        !awaitingInstalledIdentity && registrationRepository.hasValidBoardBinding() &&
            (requestedFingerprint == null || connectedBoardFingerprint() == requestedFingerprint)

    private fun onConnectionState(connection: ConnectionState) {
        // Ignore events from the old service while it is being stopped and its identity retired.
        if (newRegistrationInFlight.get()) return
        if (
            connection == ConnectionState.Ready ||
            connection is ConnectionState.Unavailable &&
            connection.reason == ConnectionUnavailableReason.AUTHENTICATION_FAILED
        ) {
            registrationRepository.refreshBoardBinding()
        }
        val registration = registrationRepository.registration.value
        if (registration is RegistrationState.Revoked) {
            mutableUiState.update { it.copy(registration = registration,
                connection = ConnectionState.RevokedTerminal, recovery = RecoveryState.RevokedTerminal) }
            return
        }
        mutableUiState.update { state ->
            when {
                registration is RegistrationState.BoardBindingRequired -> state.copy(
                    screen = AppScreen.RECOVERY,
                    registration = registration,
                    connection = ConnectionState.Unavailable(
                        ConnectionUnavailableReason.BOARD_IDENTITY_NOT_CONFIRMED,
                    ),
                )
                registration is RegistrationState.RevocationPending -> state.copy(
                    screen = AppScreen.RECOVERY,
                    registration = registration,
                    connection = ConnectionState.NotConnected,
                )
                connection is ConnectionState.Ranging &&
                    registration !is RegistrationState.Approved -> state.copy(
                        registration = registration,
                        connection = ConnectionState.NotConnected,
                    )
                connection == ConnectionState.Ready &&
                    (registration is RegistrationState.Unregistered ||
                        registration is RegistrationState.Rejected || registration is RegistrationState.Expired) &&
                    readyForRequestedBoard() -> state.copy(
                        screen = AppScreen.ALIAS_REGISTRATION,
                        hasRememberedBoard = connectedBoardFingerprint() != null && registrationRepository.hasValidBoardBinding(),
                        setupPath = SetupPath.ADD_PHONE,
                        registration = registration,
                        connection = connection,
                        recovery = RecoveryState.Idle,
                        busy = registrationSubmissionInFlight.get(),
                        notice = state.notice.takeIf {
                            it == UiNotice.REGISTRATION_PASSWORD_REQUIRED ||
                                it == UiNotice.REGISTRATION_PASSWORD_REJECTED ||
                                it == UiNotice.REGISTRATION_WINDOW_EXPIRED
                        },
                    )
                connection is ConnectionState.Unavailable &&
                    connection.reason == ConnectionUnavailableReason.AUTHENTICATION_FAILED -> state.copy(
                        screen = connectionFailureScreen(),
                        registration = registration,
                        connection = connection,
                    )
                connection == ConnectionState.Ready && !readyForRequestedBoard() ->
                    state.copy(registration = registration, connection = ConnectionState.Connecting)
                else -> state.copy(registration = registration, connection = connection)
            }
        }
    }

    private fun onRepositoryState(registration: RegistrationState) {
        mutableUiState.update { state ->
            val terminal = registration is RegistrationState.Revoked
            val bindingBlocked = registration is RegistrationState.BoardBindingRequired
            val revocationPending = registration is RegistrationState.RevocationPending
            state.copy(
                registration = registration,
                screen = when {
                    terminal -> AppScreen.ALIAS_REGISTRATION
                    bindingBlocked || revocationPending -> AppScreen.RECOVERY
                    registration is RegistrationState.Approved && state.screen == AppScreen.HOME -> AppScreen.HOME
                    (registration is RegistrationState.Rejected || registration is RegistrationState.Expired) &&
                        state.screen == AppScreen.ALIAS_REGISTRATION -> AppScreen.ALIAS_REGISTRATION
                    registration !is RegistrationState.Unregistered -> screenFor(registration)
                    else -> state.screen
                },
                connection = when {
                    terminal -> ConnectionState.RevokedTerminal
                    bindingBlocked -> ConnectionState.Unavailable(
                        ConnectionUnavailableReason.BOARD_IDENTITY_NOT_CONFIRMED,
                    )
                    revocationPending -> ConnectionState.NotConnected
                    else -> state.connection
                },
                recovery = when {
                    terminal -> RecoveryState.RevokedTerminal
                    bindingBlocked -> RecoveryState.Blocked(
                        RecoveryBlockReason.SECURE_TRANSPORT_UNAVAILABLE,
                    )
                    revocationPending -> RecoveryState.Blocked(
                        RecoveryBlockReason.REMOTE_REVOCATION_PENDING,
                    )
                    else -> state.recovery
                },
                aliasDraft = when (registration) {
                    is RegistrationState.Unregistered -> registration.savedAlias ?: state.aliasDraft
                    is RegistrationState.BoardBindingRequired ->
                        registration.savedAlias ?: state.aliasDraft
                    is RegistrationState.Pending -> registration.alias
                    is RegistrationState.Approved -> registration.alias
                    is RegistrationState.Rejected -> registration.alias
                    is RegistrationState.Expired -> registration.alias
                    is RegistrationState.Revoked -> registration.alias
                    is RegistrationState.RevocationPending -> registration.alias
                },
                relinkingAfterRemoval = terminal || (state.relinkingAfterRemoval &&
                    registration !is RegistrationState.Approved && registration !is RegistrationState.Pending),
                busy = if (terminal) newRegistrationInFlight.get() else state.busy,
                registrationProgress = if (terminal) null else state.registrationProgress,
            )
        }
        if (registration is RegistrationState.Revoked) continueRegistrationPreparation()
    }

    class Factory(
        private val registrationRepository: RegistrationRepository,
        private val capabilityRepository: UwbCapabilityRepository,
        private val identityStore: DeviceIdentityStore,
        private val bluetoothLePresent: Boolean,
        private val connectionStates: StateFlow<ConnectionState>? = null,
        private val recoveryStates: StateFlow<RecoveryState>? = null,
        private val allowManualBoardIdentity: Boolean = true,
        private val verifyBoardClaim: (String) -> TrustedBoardClaimResult = {
            TrustedBoardClaimResult.Malformed
        },
        private val configureWifi: suspend (TrustedBoardClaim, String, String) -> WifiSetupResult = { _, _, _ ->
            WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.NETWORK)
        },
        private val connectedBoardFingerprint: () -> BoardFingerprint? = { null },
        private val unlockRegistration: suspend (ByteArray) -> Boolean = { false },
        private val verifyInstalledBoard: suspend (Int, String) -> BoardAssociation? = { _, _ -> null },
        private val startNewRegistration: suspend () -> Boolean = { registrationRepository.beginNewRegistration() },
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            require(modelClass.isAssignableFrom(MainViewModel::class.java))
            return MainViewModel(
                registrationRepository = registrationRepository,
                capabilityRepository = capabilityRepository,
                identityStore = identityStore,
                bluetoothLePresent = bluetoothLePresent,
                connectionStates = connectionStates,
                recoveryStates = recoveryStates,
                allowManualBoardIdentity = allowManualBoardIdentity,
                verifyBoardClaim = verifyBoardClaim,
                configureWifi = configureWifi,
                connectedBoardFingerprint = connectedBoardFingerprint,
                unlockRegistration = unlockRegistration,
                verifyInstalledBoard = verifyInstalledBoard,
                startNewRegistration = startNewRegistration,
            ) as T
        }
    }

    private companion object {
        fun screenFor(registration: RegistrationState): AppScreen = when (registration) {
            is RegistrationState.Unregistered -> AppScreen.ALIAS_REGISTRATION
            is RegistrationState.BoardBindingRequired -> AppScreen.RECOVERY
            is RegistrationState.Pending -> AppScreen.PENDING
            is RegistrationState.Approved -> AppScreen.HOME
            is RegistrationState.Rejected,
            is RegistrationState.Expired,
            -> AppScreen.REJECTED
            is RegistrationState.Revoked -> AppScreen.ALIAS_REGISTRATION
            is RegistrationState.RevocationPending -> AppScreen.RECOVERY
        }
    }
}
