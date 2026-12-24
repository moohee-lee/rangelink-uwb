package com.astrix.rangelink.ui

import com.astrix.rangelink.capability.UwbCapabilityRepository
import com.astrix.rangelink.data.LocalStateClearResult
import com.astrix.rangelink.data.RegistrationDraft
import com.astrix.rangelink.data.RegistrationRepository
import com.astrix.rangelink.data.RegistrationSubmissionResult
import com.astrix.rangelink.data.RemoteRegistrationStatus
import com.astrix.rangelink.domain.AliasValidator
import com.astrix.rangelink.domain.CapabilityFailure
import com.astrix.rangelink.domain.ConnectionState
import com.astrix.rangelink.domain.ConnectionUnavailableReason
import com.astrix.rangelink.domain.RecoveryState
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.domain.UwbSupportStatus
import com.astrix.rangelink.security.DeviceIdentityStore
import com.astrix.rangelink.security.InstallationId
import com.astrix.rangelink.security.PublicDeviceIdentity
import com.astrix.rangelink.wifi.WifiSetupFailure
import com.astrix.rangelink.wifi.WifiSetupResult
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardClaimProvenance
import com.astrix.rangelink.transport.BoardFingerprint
import com.astrix.rangelink.transport.TrustedBoardClaim
import com.astrix.rangelink.transport.TrustedBoardClaimResult
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class MainViewModelTest {
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun firstInstallRequiresExplicitBoardFingerprintAndNeverFakesAssociation() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository()
        val viewModel = viewModel(repository)
        advanceUntilIdle()

        assertEquals(AppScreen.ALIAS_REGISTRATION, viewModel.uiState.value.screen)

        viewModel.onSecondaryAction()
        viewModel.onPrimaryAction()
        assertEquals(AppScreen.BOARD_SETUP, viewModel.uiState.value.screen)
        assertTrue(viewModel.uiState.value.boardFingerprintError)

        viewModel.onBoardFingerprintChanged("00".repeat(32))
        viewModel.onPrimaryAction()
        assertEquals(ConnectionState.Discovering, viewModel.uiState.value.connection)
        assertTrue(viewModel.uiState.value.registration is RegistrationState.Unregistered)
    }

    @Test
    fun registrationConnectsDirectlyWithoutSubmittingBeforeAuthentication() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val identity = FakeIdentityStore()
        val model = viewModel(repository, identity)
        advanceUntilIdle()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals(SetupPath.ADD_PHONE, model.uiState.value.setupPath)
        model.onAliasChanged("Draft phone")
        model.onPrimaryAction()
        assertEquals(UiCommand.StartInstalledBoardAssociation, model.commands.value)
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals(0, repository.submissions)
        assertEquals(0, identity.loadCalls)
    }

    @Test
    fun unverifiedAssociationNeverEnablesAliasOrRegistration() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(
            onboardingCompleted = true,
            boardBindingValid = false,
        )
        val identityStore = FakeIdentityStore()
        val viewModel = viewModel(repository, identityStore)
        advanceUntilIdle()

        viewModel.onAssociationResult(success = true)
        viewModel.onAliasChanged("Untrusted phone")
        viewModel.onPrimaryAction()
        advanceUntilIdle()

        assertEquals(AppScreen.ALIAS_REGISTRATION, viewModel.uiState.value.screen)
        assertEquals(0, identityStore.loadCalls)
        assertEquals(0, repository.submissions)
    }

    @Test
    fun aliasEntryUnlocksOnlyAfterAuthenticatedReadySignal() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(
            onboardingCompleted = true,
            boardBindingValid = false,
        )
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.NotConnected)
        val viewModel = viewModel(repository, connectionStates = connection)
        advanceUntilIdle()

        viewModel.onAssociationResult(success = true)
        assertEquals(AppScreen.ALIAS_REGISTRATION, viewModel.uiState.value.screen)

        repository.boardBindingValid = true
        connection.value = ConnectionState.Ready
        advanceUntilIdle()

        assertEquals(AppScreen.ALIAS_REGISTRATION, viewModel.uiState.value.screen)
    }

    @Test
    fun invalidAliasIsRejectedBeforeIdentityOrRepositoryUse() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val identityStore = FakeIdentityStore()
        val viewModel = viewModel(repository, identityStore, connectionStates = MutableStateFlow(ConnectionState.Ready))
        advanceUntilIdle()

        viewModel.onAssociationResult(success = true)
        viewModel.onAliasChanged(" invalid")
        viewModel.onPrimaryAction()
        advanceUntilIdle()

        assertEquals(
            AliasValidator.AliasError.LEADING_OR_TRAILING_WHITESPACE,
            viewModel.uiState.value.aliasError,
        )
        assertEquals(0, identityStore.loadCalls)
        assertEquals(0, repository.submissions)
    }

    @Test
    fun validAliasIsNormalizedButUnavailableTransportDoesNotCreatePendingState() =
        runTest(dispatcher) {
            val repository = FakeRegistrationRepository(onboardingCompleted = true)
            val identityStore = FakeIdentityStore()
            val viewModel = viewModel(repository, identityStore, connectionStates = MutableStateFlow(ConnectionState.Ready))
            advanceUntilIdle()

            viewModel.onAssociationResult(success = true)
            viewModel.onAliasChanged("Cafe\u0301")
            viewModel.onRegistrationPasswordChanged("test-password".toCharArray())
            viewModel.onPrimaryAction()
            advanceUntilIdle()

            assertEquals(1, identityStore.loadCalls)
            assertEquals(1, repository.submissions)
            assertEquals("Café", repository.lastDraft?.normalizedAlias)
            assertTrue(repository.registration.value is RegistrationState.Unregistered)
            assertEquals(AppScreen.ALIAS_REGISTRATION, viewModel.uiState.value.screen)
        }

    @Test
    fun rapidDoubleSubmitIsGatedBeforeWorkerCoroutineLaunch() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val identityStore = FakeIdentityStore()
        val viewModel = viewModel(repository, identityStore, connectionStates = MutableStateFlow(ConnectionState.Ready))
        advanceUntilIdle()

        viewModel.onAssociationResult(success = true)
        viewModel.onAliasChanged("Single request")
        viewModel.onRegistrationPasswordChanged("test-password".toCharArray())
        viewModel.onPrimaryAction()
        viewModel.onPrimaryAction()

        assertTrue(viewModel.uiState.value.busy)
        advanceUntilIdle()
        assertEquals(1, identityStore.loadCalls)
        assertEquals(1, repository.submissions)
    }

    @Test
    fun rejectedPasswordCannotCreateOrPersistARegistrationDraft() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val identity = FakeIdentityStore()
        var sentKey: ByteArray? = null
        var unlockCalls = 0
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.Ready)
        val model = viewModel(repository, identity,
            connectionStates = connection,
            unlock = { key -> sentKey = key; unlockCalls++; false })
        advanceUntilIdle()
        model.onAssociationResult(success = true)
        model.onAliasChanged("Phone")
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(UiNotice.REGISTRATION_PASSWORD_REQUIRED, model.uiState.value.notice)
        assertNull(sentKey)
        model.onRegistrationPasswordChanged("wrong-password".toCharArray())
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(UiNotice.REGISTRATION_PASSWORD_REJECTED, model.uiState.value.notice)
        assertEquals(0, identity.loadCalls)
        assertEquals(0, repository.submissions)
        assertTrue(requireNotNull(sentKey).all { it == 0.toByte() })
        assertFalse(model.uiState.value.toString().contains("wrong-password"))
        assertEquals(0, model.uiState.value.registrationPasswordClearGeneration)
        connection.value = ConnectionState.Connecting
        advanceUntilIdle()
        connection.value = ConnectionState.Ready
        advanceUntilIdle()
        assertEquals(UiNotice.REGISTRATION_PASSWORD_REJECTED, model.uiState.value.notice)
        // Reopening the board's window permits retry without asking for the password again.
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(2, unlockCalls)
        assertEquals(0, model.uiState.value.registrationPasswordClearGeneration)
        assertEquals(0, repository.submissions)
        assertTrue(requireNotNull(sentKey).all { it == 0.toByte() })
    }

    @Test
    fun acceptedRegistrationClearsPasswordOnlyAfterTheBoardAccepts() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        repository.submitResult = RegistrationSubmissionResult.Accepted(RegistrationState.Pending("Phone", "request", 1), com.astrix.rangelink.data.StatusGenerationRelation.APPLIED)
        val model = viewModel(repository, connectionStates = MutableStateFlow(ConnectionState.Ready))
        advanceUntilIdle()
        model.onAssociationResult(true)
        model.onAliasChanged("Phone")
        model.onRegistrationPasswordChanged("test-password".toCharArray())
        model.onPrimaryAction()
        assertEquals(0, model.uiState.value.registrationPasswordClearGeneration)
        advanceUntilIdle()
        assertEquals(AppScreen.PENDING, model.uiState.value.screen)
        assertEquals(1, model.uiState.value.registrationPasswordClearGeneration)
        assertEquals(1, repository.submissions)
    }

    @Test
    fun passwordAuthorizedRegistrationOpensDistanceScreenWithoutDoneStep() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        repository.submitResult = RegistrationSubmissionResult.Accepted(
            RegistrationState.Approved("Phone", "abcdef", 1L),
            com.astrix.rangelink.data.StatusGenerationRelation.APPLIED,
        )
        val model = viewModel(repository, connectionStates = MutableStateFlow(ConnectionState.Ready))
        advanceUntilIdle()
        model.onAssociationResult(true)
        model.onAliasChanged("Phone")
        model.onRegistrationPasswordChanged("test-password".toCharArray())
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(AppScreen.HOME, model.uiState.value.screen)
        assertTrue(model.uiState.value.registration is RegistrationState.Approved)
        assertEquals(1, model.uiState.value.registrationPasswordClearGeneration)
        assertEquals(1, repository.submissions)
    }

    @Test
    fun expiredRegistrationWindowKeepsPasswordAndShowsFlashRetryInstruction() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.Ready)
        var calls = 0
        val model = viewModel(repository, connectionStates = connection,
            unlock = { calls++; throw com.astrix.rangelink.data.RegistrationWindowClosedException() })
        advanceUntilIdle()
        model.onAssociationResult(true)
        model.onAliasChanged("Phone")
        model.onRegistrationPasswordChanged("test-password".toCharArray())
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(UiNotice.REGISTRATION_WINDOW_EXPIRED, model.uiState.value.notice)
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertFalse(model.uiState.value.busy)
        assertEquals(0, model.uiState.value.registrationPasswordClearGeneration)
        assertEquals(0, repository.submissions)
        connection.value = ConnectionState.Connecting
        advanceUntilIdle()
        connection.value = ConnectionState.Ready
        advanceUntilIdle()
        assertEquals(UiNotice.REGISTRATION_WINDOW_EXPIRED, model.uiState.value.notice)
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(2, calls)
    }

    @Test
    fun unexpectedRegistrationTransportFailureOffersRecoveryWithoutCrashingOrLosingAlias() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val model = viewModel(repository, connectionStates = MutableStateFlow(ConnectionState.Ready),
            unlock = { throw java.io.IOException("connection closed") })
        advanceUntilIdle()
        model.onAssociationResult(true)
        model.onAliasChanged("Phone to retry")
        model.onRegistrationPasswordChanged("test-password".toCharArray())
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals("Phone to retry", model.uiState.value.aliasDraft)
        assertEquals(UiNotice.REGISTRATION_TRANSPORT_UNAVAILABLE, model.uiState.value.notice)
        assertEquals(0, repository.submissions)
        assertFalse(model.uiState.value.busy)
    }

    @Test
    fun disconnectedAliasEntryOffersConnectionAndBusyBackCannotLaunchAnotherFlow() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.Ready)
        val model = viewModel(repository, connectionStates = connection)
        advanceUntilIdle()
        model.onAssociationResult(true)
        model.onAliasChanged("Draft phone")
        connection.value = ConnectionState.NotConnected
        advanceUntilIdle()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertTrue(model.uiState.value.needsRegistrationConnection)
        model.onPrimaryAction()
        assertTrue(model.uiState.value.busy)
        assertTrue(model.onSystemBack())
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals("Draft phone", model.uiState.value.aliasDraft)
        assertEquals(0, repository.submissions)
    }

    @Test
    fun bindingLossAfterAliasScreenFailsClosedBeforeIdentityUse() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val identityStore = FakeIdentityStore()
        val viewModel = viewModel(repository, identityStore)
        advanceUntilIdle()

        viewModel.onAssociationResult(success = true)
        repository.boardBindingValid = false
        repository.mutableRegistration.value = RegistrationState.BoardBindingRequired("Phone")
        advanceUntilIdle()
        viewModel.onAliasChanged("Phone")
        viewModel.onPrimaryAction()
        advanceUntilIdle()

        assertEquals(AppScreen.RECOVERY, viewModel.uiState.value.screen)
        assertEquals(0, identityStore.loadCalls)
        assertEquals(0, repository.submissions)
        assertTrue(viewModel.uiState.value.connection is ConnectionState.Unavailable)
        assertTrue(viewModel.uiState.value.registration is RegistrationState.BoardBindingRequired)
        assertEquals(UiCommand.StartInstalledBoardAssociation, viewModel.commands.value)
    }

    @Test
    fun backgroundRevocationOpensRegistrationButDoesNotStartConnection() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val viewModel = viewModel(repository)
        advanceUntilIdle()

        repository.mutableRegistration.value = RegistrationState.Revoked("Phone", 100L)
        advanceUntilIdle()

        assertEquals(AppScreen.ALIAS_REGISTRATION, viewModel.uiState.value.screen)
        assertTrue(viewModel.uiState.value.relinkingAfterRemoval)
        assertEquals(ConnectionState.RevokedTerminal, viewModel.uiState.value.connection)
        assertEquals(RecoveryState.RevokedTerminal, viewModel.uiState.value.recovery)
        assertEquals(0, repository.newRegistrationCalls)
        assertNull(viewModel.commands.value)
        assertFalse(viewModel.uiState.value.registrationDetailsEditable)
    }

    @Test
    fun failedAutomaticPreparationStaysOnRegistrationAndRetriesOnlyOnUserAction() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val viewModel = viewModel(repository)
        repository.mutableRegistration.value = RegistrationState.Revoked("Phone", 100L)
        advanceUntilIdle()

        viewModel.onUiVisible()
        advanceUntilIdle()

        assertEquals(0, repository.clearCalls)
        assertEquals(1, repository.newRegistrationCalls)
        assertTrue(viewModel.uiState.value.registration is RegistrationState.Revoked)
        assertEquals(UiNotice.NEW_REGISTRATION_FAILED, viewModel.uiState.value.notice)
        assertFalse(viewModel.uiState.value.busy)
        assertEquals(AppScreen.ALIAS_REGISTRATION, viewModel.uiState.value.screen)
        assertFalse(viewModel.onSystemBack())
        viewModel.onUiHidden()
        viewModel.onUiVisible()
        advanceUntilIdle()
        assertEquals(1, repository.newRegistrationCalls)
        repository.newRegistrationAllowed = true
        viewModel.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(2, repository.newRegistrationCalls)
        assertTrue(viewModel.uiState.value.registration is RegistrationState.Unregistered)
        assertEquals(UiCommand.StartInstalledBoardAssociation, viewModel.commands.value)
        assertEquals(0, repository.submissions)
    }

    @Test
    fun approvedScreenExplainsSmartThingsUnlinkWithoutCreatingLocalRevocationDeadEnd() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true).apply {
            mutableRegistration.value = RegistrationState.Approved(
                alias = "Phone",
                shortKeyFingerprint = "abcdef",
                credentialVersion = 3,
                registrationId = ByteArray(16) { 1 },
            )
            clearResult = LocalStateClearResult.RevocationPending
        }
        val viewModel = viewModel(repository)
        advanceUntilIdle()

        viewModel.onSecondaryAction()
        advanceUntilIdle()

        assertEquals(0, repository.clearCalls)
        assertTrue(viewModel.uiState.value.registration is RegistrationState.Approved)
        assertEquals(AppScreen.HOME, viewModel.uiState.value.screen)
        assertEquals(UiCommand.ShowSmartThingsGuide, viewModel.commands.value)
    }

    @Test
    fun foregroundRemovalAutomaticallyPreparesOnceKeepsAliasAndClearsPassword() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true).apply {
            newRegistrationAllowed = true
            newRegistrationGate = CompletableDeferred()
        }
        val fingerprint = requireNotNull(BoardFingerprint.from(ByteArray(32) { 7 }))
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.NotConnected)
        val model = viewModel(repository, connectionStates = connection, fingerprint = fingerprint)
        model.onRegistrationPasswordChanged("Previous password".toCharArray())
        model.onBoardFingerprintChanged("ab".repeat(32)) // A previous Wi-Fi setup draft must not override the saved board.
        // Become visible before receiving the authenticated removal notification.
        model.onUiVisible()
        repository.mutableRegistration.value = RegistrationState.Revoked("My phone", 100L)
        advanceUntilIdle()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertTrue(model.uiState.value.busy)
        assertFalse(model.uiState.value.registrationDetailsEditable)
        assertNull(model.commands.value)
        model.onUiVisible()
        model.onPrimaryAction()
        repository.mutableRegistration.value = RegistrationState.Revoked("My phone", 101L)
        advanceUntilIdle()
        assertEquals(1, repository.newRegistrationCalls)
        repository.newRegistrationGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(1, repository.newRegistrationCalls)
        assertEquals(0, repository.submissions)
        assertEquals(0, repository.clearCalls)
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals(SetupPath.ADD_PHONE, model.uiState.value.setupPath)
        assertEquals("My phone", model.uiState.value.aliasDraft)
        assertTrue(model.uiState.value.registration is RegistrationState.Unregistered)
        assertEquals(UiCommand.StartBoardAssociation(fingerprint), model.commands.value)
        assertEquals("", model.uiState.value.boardFingerprintDraft)
        assertEquals(1, model.uiState.value.registrationPasswordClearGeneration)
        model.consumeCommand(model.commands.value!!)
        connection.value = ConnectionState.Ready
        advanceUntilIdle()
        assertTrue(model.uiState.value.registrationDetailsEditable)
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(UiNotice.REGISTRATION_PASSWORD_REQUIRED, model.uiState.value.notice)
        assertEquals(0, repository.submissions)
    }

    @Test
    fun serviceInitialAndLateIdleStatesCannotOverwriteRevokedStatus() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true).apply {
            mutableRegistration.value = RegistrationState.Revoked("Phone", 100L)
        }
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.NotConnected)
        val recovery = MutableStateFlow<RecoveryState>(RecoveryState.Idle)
        val model = MainViewModel(repository, UwbCapabilityRepository { UwbSupportStatus.NotPresent },
            FakeIdentityStore(), true, workerDispatcher = dispatcher,
            connectionStates = connection, recoveryStates = recovery)
        advanceUntilIdle()
        connection.value = ConnectionState.Ready
        recovery.value = RecoveryState.Attempting(1)
        advanceUntilIdle()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals(ConnectionState.RevokedTerminal, model.uiState.value.connection)
        assertEquals(RecoveryState.RevokedTerminal, model.uiState.value.recovery)
        assertFalse(model.uiState.value.registrationDetailsEditable)
        assertEquals(0, repository.newRegistrationCalls)
    }

    @Test
    fun preparationFinishingInBackgroundWaitsForForegroundBeforeConnecting() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true).apply {
            mutableRegistration.value = RegistrationState.Revoked("Phone", 100L)
            newRegistrationAllowed = true
            newRegistrationGate = CompletableDeferred()
        }
        val model = viewModel(repository)
        model.onUiVisible()
        advanceUntilIdle()
        model.onUiHidden()
        repository.newRegistrationGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(1, repository.newRegistrationCalls)
        assertNull(model.commands.value)
        assertFalse(model.uiState.value.busy)
        model.onUiVisible()
        advanceUntilIdle()
        assertEquals(UiCommand.StartInstalledBoardAssociation, model.commands.value)
        assertEquals(1, repository.newRegistrationCalls)
    }

    @Test
    fun restartAfterIdentityRetirementReconnectsRememberedBoardWithoutAnotherRenewal() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true).apply {
            mutableRegistration.value = RegistrationState.Unregistered("Saved phone")
        }
        val fingerprint = requireNotNull(BoardFingerprint.from(ByteArray(32) { 7 }))
        val model = viewModel(repository, fingerprint = fingerprint)
        advanceUntilIdle()
        model.onUiVisible()
        advanceUntilIdle()
        assertEquals(UiCommand.StartBoardAssociation(fingerprint), model.commands.value)
        assertEquals("Saved phone", model.uiState.value.aliasDraft)
        assertEquals(0, repository.newRegistrationCalls)
        assertEquals(0, repository.submissions)
    }

    @Test
    fun offlineAndUnconfirmedRemovalNeverPrepareNewIdentity() = runTest(dispatcher) {
        for (registration in listOf(RegistrationState.Approved("Phone", "abcdef", 3),
            RegistrationState.RevocationPending("Phone", 100L),
            RegistrationState.BoardBindingRequired("Phone"))) {
            val repository = FakeRegistrationRepository(onboardingCompleted = true).apply {
                mutableRegistration.value = registration
            }
            val connection = MutableStateFlow<ConnectionState>(ConnectionState.Unavailable(
                ConnectionUnavailableReason.SECURE_BLUETOOTH_TRANSPORT_NOT_AVAILABLE))
            val model = viewModel(repository, connectionStates = connection)
            advanceUntilIdle()
            model.onUiVisible()
            advanceUntilIdle()
            assertEquals(0, repository.newRegistrationCalls)
            assertEquals(registration, model.uiState.value.registration)
            assertFalse(model.uiState.value.relinkingAfterRemoval)
        }
    }

    @Test
    fun oldServiceReadyCannotUnlockDetailsWhileRetirementIsRunning() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true).apply {
            mutableRegistration.value = RegistrationState.Revoked("Phone", 100L)
            newRegistrationAllowed = true
            newRegistrationGate = CompletableDeferred()
        }
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.NotConnected)
        val model = viewModel(repository, connectionStates = connection)
        model.onUiVisible()
        advanceUntilIdle()
        connection.value = ConnectionState.Ready
        advanceUntilIdle()
        assertEquals(ConnectionState.RevokedTerminal, model.uiState.value.connection)
        assertFalse(model.uiState.value.registrationDetailsEditable)
        connection.value = ConnectionState.NotConnected
        repository.newRegistrationGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(UiCommand.StartInstalledBoardAssociation, model.commands.value)
    }

    @Test
    fun rejectedAndExpiredPhonesCanReconnectBeforeResubmitting() = runTest(dispatcher) {
        for (state in listOf(RegistrationState.Rejected("Phone"), RegistrationState.Expired("Phone"))) {
            val repository = FakeRegistrationRepository(onboardingCompleted = true).apply {
                mutableRegistration.value = state
            }
            val connection = MutableStateFlow<ConnectionState>(ConnectionState.NotConnected)
            val model = MainViewModel(repository, UwbCapabilityRepository { UwbSupportStatus.NotPresent },
                FakeIdentityStore(), true, workerDispatcher = dispatcher, connectionStates = connection,
                connectedBoardFingerprint = { trustedClaim().expectedFingerprint })
            advanceUntilIdle()
            assertTrue(model.uiState.value.needsRegistrationConnection)
            model.onPrimaryAction()
            assertEquals(UiCommand.StartBoardAssociation(trustedClaim().expectedFingerprint), model.commands.value)
            model.onAssociationSelected(BoardAssociation(7, "AA:BB:CC:DD:EE:FF", trustedClaim().expectedFingerprint))
            model.onBluetoothPermissionsResult(true)
            connection.value = ConnectionState.Ready
            advanceUntilIdle()
            assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
            assertEquals(0, repository.submissions)
        }
    }

    @Test
    fun firstInstallReturnsToRegistrationAndKeepsDraftThenFollowsApproval() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val model = viewModel(repository)
        advanceUntilIdle()
        model.onAliasChanged("Saved name")
        model.onSecondaryAction()
        assertEquals(AppScreen.BOARD_SETUP, model.uiState.value.screen)
        model.onBoardFingerprintChanged("00".repeat(32))
        model.onWifiSsidChanged("home")
        assertTrue(model.onSystemBack())
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals("Saved name", model.uiState.value.aliasDraft)
        assertEquals("home", model.uiState.value.wifiSsidDraft)
        assertFalse(model.onSystemBack()) // No redundant board-finding page behind registration.
        model.onSecondaryAction()
        model.onSecondaryAction()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        repository.mutableRegistration.value = RegistrationState.Pending("Saved name", "request", 1L)
        advanceUntilIdle()
        assertEquals(AppScreen.PENDING, model.uiState.value.screen)
        repository.mutableRegistration.value = RegistrationState.Approved("Saved name", "abcdef", 1L)
        advanceUntilIdle()
        assertEquals(AppScreen.HOME, model.uiState.value.screen)
    }

    @Test
    fun revocationPendingRecoveryHasWorkingSmartThingsGuideAndNeverStartsNewIdentity() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true).apply {
            mutableRegistration.value = RegistrationState.RevocationPending("Phone", 1L)
        }
        val model = viewModel(repository)
        advanceUntilIdle()
        model.onPrimaryAction()
        assertEquals(UiCommand.ShowSmartThingsGuide, model.commands.value)
        assertEquals(0, repository.newRegistrationCalls)
        assertEquals(0, repository.submissions)
    }

    @Test
    fun noBluetoothHardwareUsesDistinctUnavailableReason() = runTest(dispatcher) {
        val viewModel = viewModel(
            repository = FakeRegistrationRepository(onboardingCompleted = true),
            bluetoothLePresent = false,
        )
        advanceUntilIdle()
        viewModel.onPrimaryAction()
        assertEquals(
            ConnectionState.Unavailable(ConnectionUnavailableReason.BLUETOOTH_LE_NOT_PRESENT),
            viewModel.uiState.value.connection,
        )
    }

    @Test
    fun wifiSetupPreservesSafeBoardFailureReasonForRetryUi() = runTest(dispatcher) {
        val viewModel = viewModel(FakeRegistrationRepository(onboardingCompleted = true))
        advanceUntilIdle()

        viewModel.onWifiSetupResult(
            WifiSetupResult.BoardRejected(WifiSetupFailure.AUTH_FAILED),
        )

        assertEquals(
            WifiSetupDisplayFailure.AUTH_FAILED,
            viewModel.uiState.value.wifiSetupFailure,
        )
        assertEquals(ConnectionState.NotConnected, viewModel.uiState.value.connection)
        assertEquals(UiNotice.WIFI_SETUP_FAILED, viewModel.uiState.value.notice)
        viewModel.onWifiPasswordChanged("replacement")
        assertEquals(null, viewModel.uiState.value.wifiSetupFailure)
    }

    @Test
    fun wifiSetupIdentityMismatchIsDistinctFromNetworkFailure() = runTest(dispatcher) {
        val viewModel = viewModel(FakeRegistrationRepository(onboardingCompleted = true))
        advanceUntilIdle()

        viewModel.onWifiSetupResult(
            WifiSetupResult.Unavailable(
                WifiSetupResult.Unavailable.Reason.BOARD_IDENTITY_MISMATCH,
            ),
        )

        assertEquals(
            WifiSetupDisplayFailure.BOARD_IDENTITY_MISMATCH,
            viewModel.uiState.value.wifiSetupFailure,
        )
        assertEquals(ConnectionState.NotConnected, viewModel.uiState.value.connection)
    }

    @Test
    fun wifiSetupLocalNetworkPolicyBlockIsActionable() = runTest(dispatcher) {
        val viewModel = viewModel(FakeRegistrationRepository(onboardingCompleted = true))
        advanceUntilIdle()

        viewModel.onWifiSetupResult(
            WifiSetupResult.Unavailable(
                WifiSetupResult.Unavailable.Reason.LOCAL_NETWORK_POLICY_BLOCKED,
            ),
        )

        assertEquals(
            WifiSetupDisplayFailure.LOCAL_NETWORK_POLICY_BLOCKED,
            viewModel.uiState.value.wifiSetupFailure,
        )
        assertEquals(ConnectionState.NotConnected, viewModel.uiState.value.connection)
    }

    @Test
    fun wifiSuccessThenChooserCancellationRetriesOnlyBluetooth() = runTest(dispatcher) {
        var calls = 0
        val model = productionViewModel { _, _, _ -> calls++; WifiSetupResult.Connected }
        advanceUntilIdle()
        model.selectSetupPath(SetupPath.NEW_BOARD)
        model.onBoardFingerprintChanged("verified")
        model.onWifiSsidChanged("home")
        model.onWifiPasswordChanged("password")
        model.onPrimaryAction()
        assertEquals(UiCommand.RequestWifiPermissions, model.commands.value)
        assertTrue(model.consumeCommand(UiCommand.RequestWifiPermissions))
        model.onWifiPermissionsResult(true)
        advanceUntilIdle()
        assertEquals(1, calls)
        assertTrue(model.commands.value is UiCommand.StartBoardAssociation)
        model.consumeCommand(requireNotNull(model.commands.value))
        model.onAssociationResult(false, cancelled = true)
        model.onPrimaryAction()
        assertTrue(model.commands.value is UiCommand.StartBoardAssociation)
        assertEquals(1, calls)
        assertEquals("", model.uiState.value.wifiPasswordDraft)
    }

    @Test
    fun chooserTimeoutShowsActionableRecoveryWithoutRepeatingWifiSetup() = runTest(dispatcher) {
        var calls = 0
        val model = productionViewModel { _, _, _ -> calls++; WifiSetupResult.Connected }
        advanceUntilIdle()
        model.selectSetupPath(SetupPath.NEW_BOARD)
        model.onBoardFingerprintChanged("verified")
        model.onWifiSsidChanged("home")
        model.onWifiPasswordChanged("password")
        model.onPrimaryAction()
        model.consumeCommand(UiCommand.RequestWifiPermissions)
        model.onWifiPermissionsResult(true)
        advanceUntilIdle()
        model.consumeCommand(requireNotNull(model.commands.value))
        model.onAssociationResult(false, timedOut = true)
        assertEquals(AppScreen.RECOVERY, model.uiState.value.screen)
        assertEquals(UiNotice.ASSOCIATION_TIMEOUT, model.uiState.value.notice)
        assertFalse(model.uiState.value.busy)
        model.onPrimaryAction()
        assertTrue(model.commands.value is UiCommand.StartBoardAssociation)
        assertEquals(1, calls)
    }

    @Test
    fun existingBoardSelectionUsesCertificateDiscoveryWithoutClaimOrWifiPassword() = runTest(dispatcher) {
        val model = productionViewModel { _, _, _ -> error("Wi-Fi must not run") }
        advanceUntilIdle()
        model.onExistingBoardAction()
        assertFalse(model.uiState.value.boardFingerprintError)
        assertTrue(model.uiState.value.boardFingerprintDraft.isBlank())
        assertEquals(UiCommand.StartInstalledBoardAssociation, model.commands.value)
        model.consumeCommand(UiCommand.StartInstalledBoardAssociation)
        model.onAssociationResult(false, cancelled = true)
        model.onBoardFingerprintChanged("untrusted QR must not be used")
        model.onExistingBoardAction()
        assertEquals(UiCommand.StartInstalledBoardAssociation, model.commands.value)
    }

    @Test
    fun wifiJobAndPermissionRequestSurviveAbsentUiCollectorsWithoutDuplicateWork() = runTest(dispatcher) {
        val outcome = CompletableDeferred<WifiSetupResult>()
        var calls = 0
        val model = productionViewModel { _, _, _ -> calls++; outcome.await() }
        advanceUntilIdle()
        model.selectSetupPath(SetupPath.NEW_BOARD)
        model.onBoardFingerprintChanged("verified")
        model.onWifiSsidChanged("home")
        model.onPrimaryAction()
        // No Activity collector is attached during this interval.
        advanceUntilIdle()
        assertEquals(UiCommand.RequestWifiPermissions, model.commands.value)
        model.consumeCommand(UiCommand.RequestWifiPermissions)
        model.onWifiPermissionsResult(true)
        model.onWifiPermissionsResult(true)
        advanceUntilIdle()
        model.onPrimaryAction()
        assertTrue(model.uiState.value.busy)
        assertEquals(1, calls)
        outcome.complete(WifiSetupResult.Connected)
        advanceUntilIdle()
        assertTrue(model.commands.value is UiCommand.StartBoardAssociation)
        val next = requireNotNull(model.commands.value)
        assertTrue(model.consumeCommand(next))
        assertEquals(false, model.consumeCommand(next))
    }

    @Test
    fun bluetoothPermissionResultRetainsCandidateAcrossUiReattachment() = runTest(dispatcher) {
        val model = productionViewModel { _, _, _ -> error("unused") }
        advanceUntilIdle()
        val selected = BoardAssociation(7, "AA:BB:CC:DD:EE:FF", trustedClaim().expectedFingerprint)
        model.onAssociationSelected(selected)
        model.consumeCommand(UiCommand.RequestBluetoothPermissions)
        advanceUntilIdle()
        assertEquals(selected, model.onBluetoothPermissionsResult(true))
        assertEquals(null, model.onBluetoothPermissionsResult(true))
        assertEquals(false, selected.isAuthenticated)
    }

    @Test
    fun lateChooserCancellationCannotOverwriteAuthenticatedConnection() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true, boardBindingValid = false)
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.NotConnected)
        val model = productionViewModel(repository, connection) { _, _, _ -> WifiSetupResult.Connected }
        advanceUntilIdle()
        model.selectSetupPath(SetupPath.NEW_BOARD)
        model.onBoardFingerprintChanged("verified")
        model.onExistingBoardAction()
        model.consumeCommand(requireNotNull(model.commands.value))
        assertTrue(model.uiState.value.busy)
        model.onAssociationSelected(BoardAssociation(7, "AA:BB:CC:DD:EE:FF", trustedClaim().expectedFingerprint))
        repository.boardBindingValid = true
        connection.value = ConnectionState.Ready
        advanceUntilIdle()
        assertEquals(false, model.uiState.value.busy)
        model.onAssociationResult(false, cancelled = true)
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals(ConnectionState.Ready, model.uiState.value.connection)
        assertEquals(null, model.uiState.value.notice)
    }

    @Test
    fun reusingSelectedBoardReadsLiveReadyEvenIfUiWasSetToDiscovering() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.Ready)
        val model = productionViewModel(repository, connection) { _, _, _ -> error("unused") }
        advanceUntilIdle()
        model.onSecondaryAction()
        model.onBoardFingerprintChanged("verified")
        model.onExistingBoardAction()
        assertEquals(ConnectionState.Discovering, model.uiState.value.connection)
        val association = BoardAssociation(7, "AA:BB:CC:DD:EE:FF", trustedClaim().expectedFingerprint)
        model.onAssociationSelected(association)
        assertEquals(association, model.onBluetoothPermissionsResult(true))
        model.onAssociationResult(true)
        assertEquals(ConnectionState.Ready, model.uiState.value.connection)
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals(false, model.uiState.value.busy)
        assertEquals(null, model.commands.value)
    }

    @Test
    fun lateChooserFailureCannotUseReadyForAnotherBoard() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true)
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.Ready)
        val model = productionViewModel(repository, connection) { _, _, _ -> error("unused") }
        advanceUntilIdle()
        val other = BoardAssociation(8, "AA:BB:CC:DD:EE:01", requireNotNull(BoardFingerprint.from(ByteArray(32) { 9 })))
        model.onAssociationSelected(other)
        model.onAssociationResult(false, cancelled = true)
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals(ConnectionState.Unavailable(ConnectionUnavailableReason.NO_BOARD_SELECTED), model.uiState.value.connection)
    }

    @Test
    fun deniedBluetoothPermissionRetriesTheAlreadySelectedCandidate() = runTest(dispatcher) {
        val model = productionViewModel { _, _, _ -> error("Wi-Fi must not restart") }
        advanceUntilIdle()
        model.selectSetupPath(SetupPath.NEW_BOARD)
        model.onBoardFingerprintChanged("verified")
        val selected = BoardAssociation(7, "AA:BB:CC:DD:EE:FF", trustedClaim().expectedFingerprint)
        model.onAssociationSelected(selected)
        model.consumeCommand(UiCommand.RequestBluetoothPermissions)
        assertEquals(null, model.onBluetoothPermissionsResult(false))
        assertEquals(
            ConnectionState.Unavailable(ConnectionUnavailableReason.BLUETOOTH_PERMISSION_DENIED),
            model.uiState.value.connection,
        )
        model.onPrimaryAction()
        assertEquals(UiCommand.RequestBluetoothPermissions, model.commands.value)
        assertEquals(selected, model.onBluetoothPermissionsResult(true))
    }

    @Test
    fun productionWifiCompletionExplainsControllerBootstrapBeforeBluetooth() = runTest(dispatcher) {
        val model = productionViewModel { _, _, _ -> WifiSetupResult.ConnectedAwaitingController }
        advanceUntilIdle()
        model.selectSetupPath(SetupPath.NEW_BOARD)
        model.onBoardFingerprintChanged("verified")
        model.onWifiSsidChanged("home")
        model.onPrimaryAction()
        model.consumeCommand(UiCommand.RequestWifiPermissions)
        model.onWifiPermissionsResult(true)
        advanceUntilIdle()
        assertEquals(UiNotice.CONTROLLER_PAIRING_REQUIRED, model.uiState.value.notice)
        // Rebinding an Activity's empty text views must not erase the notice.
        model.onBoardFingerprintChanged("verified")
        model.onWifiSsidChanged("home")
        model.onWifiPasswordChanged("")
        assertEquals(UiNotice.CONTROLLER_PAIRING_REQUIRED, model.uiState.value.notice)
        assertEquals(false, model.uiState.value.busy)
        assertEquals(null, model.commands.value)
        model.onPrimaryAction()
        assertTrue(model.commands.value is UiCommand.StartBoardAssociation)
    }

    @Test
    fun cancelledWifiDoesNotBecomeNetworkFailureOrLeaveUiBusy() = runTest(dispatcher) {
        val model = productionViewModel { _, _, _ -> throw CancellationException() }
        advanceUntilIdle()
        model.selectSetupPath(SetupPath.NEW_BOARD)
        model.onBoardFingerprintChanged("verified")
        model.onWifiSsidChanged("home")
        model.onPrimaryAction()
        model.consumeCommand(UiCommand.RequestWifiPermissions)
        model.onWifiPermissionsResult(true)
        advanceUntilIdle()
        assertEquals(false, model.uiState.value.busy)
        assertEquals(null, model.uiState.value.wifiSetupFailure)
        assertEquals(ConnectionState.NotConnected, model.uiState.value.connection)
    }

    @Test
    fun savedBindingDoesNotPermitSubmissionDuringReconnection() = runTest(dispatcher) {
        val repo = FakeRegistrationRepository(onboardingCompleted = true)
        val model = viewModel(repo)
        advanceUntilIdle()
        model.onAssociationResult(true)
        model.onAliasChanged("My phone")
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(0, repo.submissions)
        assertEquals(RegistrationStep.CONNECT_BOARD, model.uiState.value.registrationStep)
        assertFalse(model.uiState.value.registrationDetailsEditable)
    }

    @Test
    fun openingPendingRegistrationReconnectsSavedBoardOnceWithoutWifiOrQr() = runTest(dispatcher) {
        val repo = FakeRegistrationRepository(onboardingCompleted = true)
        repo.mutableRegistration.value = RegistrationState.Pending("Phone", "request", 1)
        val model = productionViewModel(repo) { _, _, _ -> error("must preserve board Wi-Fi") }
        advanceUntilIdle()
        assertTrue(model.uiState.value.needsRegistrationConnection)
        model.onUiVisible()
        val command = requireNotNull(model.commands.value)
        assertTrue(command is UiCommand.StartBoardAssociation)
        model.onUiVisible()
        assertEquals(command, model.commands.value)
        assertEquals(AppScreen.PENDING, model.uiState.value.screen)
        assertEquals(0, repo.submissions)
    }

    @Test
    fun openingAnAlreadyConnectedRegistrationDoesNotRestartItsChannel() = runTest(dispatcher) {
        val repo = FakeRegistrationRepository(onboardingCompleted = true)
        repo.mutableRegistration.value = RegistrationState.Pending("Phone", "request", 1)
        val model = productionViewModel(repo, MutableStateFlow(ConnectionState.Ready)) { _, _, _ -> error("unused") }
        advanceUntilIdle()
        model.onUiVisible()
        assertEquals(null, model.commands.value)
        assertFalse(model.uiState.value.needsRegistrationConnection)
    }

    @Test
    fun openingRevocationPendingDoesNotReconnectOrRecreateAuthority() = runTest(dispatcher) {
        val repo = FakeRegistrationRepository(onboardingCompleted = true)
        repo.mutableRegistration.value = RegistrationState.RevocationPending("Phone", 1)
        val model = productionViewModel(repo) { _, _, _ -> error("unused") }
        advanceUntilIdle()
        model.onUiVisible()
        assertEquals(null, model.commands.value)
        assertEquals(0, repo.submissions)
    }

    @Test
    fun pendingScreenOffersManualReconnectAndSeparateApprovalInstructions() = runTest(dispatcher) {
        val repo = FakeRegistrationRepository(onboardingCompleted = true)
        repo.mutableRegistration.value = RegistrationState.Pending("Phone", "request", 1)
        val model = productionViewModel(repo) { _, _, _ -> error("unused") }
        advanceUntilIdle()
        model.onSecondaryAction()
        assertTrue(model.consumeCommand(UiCommand.ShowSmartThingsGuide))
        model.onPrimaryAction()
        assertTrue(model.commands.value is UiCommand.StartBoardAssociation)
    }

    @Test
    fun addPhonePathNeverSubmitsWifiCredentials() = runTest(dispatcher) {
        val model = productionViewModel { _, _, _ -> error("additional phone must not set Wi-Fi") }
        advanceUntilIdle()
        model.selectSetupPath(SetupPath.ADD_PHONE)
        model.onPrimaryAction()
        assertEquals(UiCommand.StartInstalledBoardAssociation, model.commands.value)
        assertEquals(false, model.uiState.value.wifiCredentialError)
    }

    @Test
    fun changingNetworkInvalidatesCompletedWifiCheckpoint() = runTest(dispatcher) {
        val model = productionViewModel { _, _, _ -> WifiSetupResult.Connected }
        advanceUntilIdle()
        model.selectSetupPath(SetupPath.NEW_BOARD)
        model.onBoardFingerprintChanged("verified")
        model.onWifiSsidChanged("first-network")
        model.onPrimaryAction()
        model.consumeCommand(UiCommand.RequestWifiPermissions)
        model.onWifiPermissionsResult(true)
        advanceUntilIdle()
        model.consumeCommand(requireNotNull(model.commands.value))
        model.onAssociationResult(false, cancelled = true)
        model.onSecondaryAction()
        model.onWifiSsidChanged("changed-network")
        assertEquals(false, model.uiState.value.wifiConfigured)
        model.onPrimaryAction()
        assertEquals(UiCommand.RequestWifiPermissions, model.commands.value)
    }

    @Test
    fun registrationWaitsForAuthenticatedBoardButNeverForUwbReadiness() = runTest(dispatcher) {
        for (capability in listOf(UwbSupportStatus.Checking, UwbSupportStatus.PermissionRequired,
            UwbSupportStatus.Disabled, UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE))) {
            val repo = FakeRegistrationRepository(onboardingCompleted = true)
            val connection = MutableStateFlow<ConnectionState>(ConnectionState.NotConnected)
            val model = MainViewModel(repo, UwbCapabilityRepository { capability }, FakeIdentityStore(),
                bluetoothLePresent = true, workerDispatcher = dispatcher, connectionStates = connection)
            advanceUntilIdle()
            assertEquals(RegistrationStep.CONNECT_BOARD, model.uiState.value.registrationStep)
            assertFalse(model.uiState.value.registrationDetailsEditable)
            connection.value = ConnectionState.Ready
            advanceUntilIdle()
            assertEquals(RegistrationStep.DETAILS, model.uiState.value.registrationStep)
            assertTrue(model.uiState.value.registrationDetailsEditable)
            assertNull(model.commands.value) // No ranging permission dialog during phone registration.
            assertEquals(0, repo.submissions)
        }
    }

    @Test
    fun restartedUnregisteredPhoneCanSubmitWithUwbUnavailableButStillRequiresPassword() = runTest(dispatcher) {
        val repo = FakeRegistrationRepository(onboardingCompleted = true).apply {
            mutableRegistration.value = RegistrationState.Unregistered("Saved phone")
            submitResult = RegistrationSubmissionResult.Accepted(
                RegistrationState.Approved("Saved phone", "abcdef", 1L),
                com.astrix.rangelink.data.StatusGenerationRelation.APPLIED)
        }
        var unlockCalls = 0
        val unavailable = UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE)
        val model = MainViewModel(repo, UwbCapabilityRepository { unavailable }, FakeIdentityStore(),
            bluetoothLePresent = true, workerDispatcher = dispatcher,
            connectionStates = MutableStateFlow(ConnectionState.Ready),
            unlockRegistration = { unlockCalls++; true })
        advanceUntilIdle()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertFalse(model.uiState.value.relinkingAfterRemoval) // Transient removal flag does not survive restart.
        assertTrue(model.uiState.value.registrationDetailsEditable)
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(UiNotice.REGISTRATION_PASSWORD_REQUIRED, model.uiState.value.notice)
        assertEquals(0, unlockCalls)
        assertEquals(0, repo.submissions)
        model.onRegistrationPasswordChanged("Test password".toCharArray())
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(1, unlockCalls)
        assertEquals(1, repo.submissions)
        assertEquals("Saved phone", repo.lastDraft?.normalizedAlias)
        assertEquals(AppScreen.HOME, model.uiState.value.screen)
        assertEquals(unavailable, model.uiState.value.capability)
        assertFalse(model.uiState.value.connection is ConnectionState.Ranging)
    }

    @Test
    fun submissionLocksDetailsAcrossPasswordAndRegistrationAndKeepsAliasOnError() = runTest(dispatcher) {
        val repo = FakeRegistrationRepository(onboardingCompleted = true)
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.Ready)
        val unlocked = CompletableDeferred<Boolean>()
        val submitted = CompletableDeferred<Unit>()
        repo.submissionGate = submitted
        repo.submitResult = RegistrationSubmissionResult.BoardRejected(14, retryable = true)
        val model = viewModel(repo, connectionStates = connection, unlock = { unlocked.await() })
        advanceUntilIdle()
        model.onAliasChanged("My phone")
        model.onRegistrationPasswordChanged("test-password".toCharArray())
        model.onPrimaryAction()
        advanceUntilIdle()
        assertEquals(RegistrationStep.VERIFYING_PASSWORD, model.uiState.value.registrationStep)
        assertFalse(model.uiState.value.registrationDetailsEditable)
        model.onAliasChanged("Wrong phone")
        model.onPrimaryAction()
        assertEquals("My phone", model.uiState.value.aliasDraft)
        assertEquals(0, repo.submissions)
        unlocked.complete(true)
        advanceUntilIdle()
        assertEquals(RegistrationStep.REGISTERING, model.uiState.value.registrationStep)
        assertFalse(model.uiState.value.registrationDetailsEditable)
        submitted.complete(Unit)
        advanceUntilIdle()
        assertEquals(1, repo.submissions)
        assertEquals("My phone", repo.lastDraft?.normalizedAlias)
        assertEquals(RegistrationStep.DETAILS, model.uiState.value.registrationStep)
        assertEquals(UiNotice.BOARD_RESOURCE_UNAVAILABLE, model.uiState.value.notice)
        assertEquals("My phone", model.uiState.value.aliasDraft)
    }

    @Test
    fun changingBoardClearsPasswordAndDoesNotAcceptOldBoardsReadyEvent() = runTest(dispatcher) {
        val repo = FakeRegistrationRepository(onboardingCompleted = true)
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.Ready)
        val model = viewModel(repo, connectionStates = connection)
        advanceUntilIdle()
        model.onAliasChanged("My phone")
        model.onRegistrationPasswordChanged("test-password".toCharArray())
        model.onSecondaryAction()
        assertEquals(UiCommand.StartInstalledBoardAssociation, model.commands.value)
        assertEquals(RegistrationStep.CONNECT_BOARD, model.uiState.value.registrationStep)
        assertEquals(1, model.uiState.value.registrationPasswordClearGeneration)
        connection.value = ConnectionState.Connecting
        advanceUntilIdle()
        connection.value = ConnectionState.Ready
        advanceUntilIdle()
        assertEquals(RegistrationStep.CONNECT_BOARD, model.uiState.value.registrationStep)
        assertFalse(model.uiState.value.registrationDetailsEditable)
        assertEquals("My phone", model.uiState.value.aliasDraft)
        assertEquals(0, repo.submissions)
    }

    private fun trustedClaim() = TrustedBoardClaim(
        version = 1, product = "RangeLink", provenance = BoardClaimProvenance.FACTORY_QR,
        boardId = ByteArray(16) { 1 }, expectedFingerprint = requireNotNull(BoardFingerprint.from(ByteArray(32) { 2 })),
        tlsLeafSha256 = ByteArray(32) { 3 }, claimId = ByteArray(16) { 4 }, issuedAtEpochMillis = 1,
        softApSsid = "RL-SETUP-010101", softApPassword = "A".repeat(24),
    )

    private fun productionViewModel(
        repository: FakeRegistrationRepository = FakeRegistrationRepository(onboardingCompleted = true, boardBindingValid = false),
        connection: StateFlow<ConnectionState>? = null,
        configure: suspend (TrustedBoardClaim, String, String) -> WifiSetupResult,
    ) = MainViewModel(
        registrationRepository = repository,
        capabilityRepository = UwbCapabilityRepository { UwbSupportStatus.NotPresent },
        identityStore = FakeIdentityStore(), bluetoothLePresent = true, workerDispatcher = dispatcher,
        allowManualBoardIdentity = false,
        verifyBoardClaim = { if (it == "verified") TrustedBoardClaimResult.Verified(trustedClaim()) else TrustedBoardClaimResult.SignatureRejected },
        configureWifi = configure,
        connectionStates = connection,
        connectedBoardFingerprint = { trustedClaim().expectedFingerprint },
    )

    @Test
    fun installedCandidateNeedsPermissionAndProofBeforeOrdinaryHandshake() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true, boardBindingValid = false)
        val result = CompletableDeferred<BoardAssociation?>()
        var calls = 0
        val model = MainViewModel(repository, UwbCapabilityRepository { UwbSupportStatus.NotPresent },
            FakeIdentityStore(), bluetoothLePresent = true, workerDispatcher = dispatcher, allowManualBoardIdentity = false,
            verifyInstalledBoard = { id, address ->
                assertEquals(7, id); assertEquals("AA:BB:CC:DD:EE:FF", address)
                calls++; result.await()
            })
        advanceUntilIdle()
        model.onExistingBoardAction()
        model.consumeCommand(UiCommand.StartInstalledBoardAssociation)
        model.onInstalledBoardSelected(7, "AA:BB:CC:DD:EE:FF")
        assertEquals(0, calls)
        model.consumeCommand(UiCommand.RequestBluetoothPermissions)
        assertNull(model.onBluetoothPermissionsResult(true))
        advanceUntilIdle()
        assertEquals(1, calls)
        assertEquals(0, repository.submissions)
        assertFalse(repository.hasValidBoardBinding())
        assertTrue(model.uiState.value.busy)
        assertNull(model.onBluetoothPermissionsResult(true))
        val verified = BoardAssociation(7, "AA:BB:CC:DD:EE:FF", trustedClaim().expectedFingerprint)
        result.complete(verified)
        advanceUntilIdle()
        assertEquals(UiCommand.RequestBluetoothPermissions, model.commands.value)
        assertEquals(verified, model.onBluetoothPermissionsResult(true))
        assertFalse(verified.isAuthenticated)
        assertEquals(0, repository.submissions)
    }

    @Test
    fun failedInstalledProofCannotReuseAnotherReadyBoard() = runTest(dispatcher) {
        val repository = FakeRegistrationRepository(onboardingCompleted = true, boardBindingValid = true)
        val connection = MutableStateFlow<ConnectionState>(ConnectionState.NotConnected)
        val model = MainViewModel(repository, UwbCapabilityRepository { UwbSupportStatus.NotPresent },
            FakeIdentityStore(), bluetoothLePresent = true, workerDispatcher = dispatcher, connectionStates = connection,
            verifyInstalledBoard = { _, _ -> throw IllegalArgumentException("bad proof") })
        advanceUntilIdle()
        model.selectSetupPath(SetupPath.ADD_PHONE)
        model.onExistingBoardAction()
        model.consumeCommand(UiCommand.StartInstalledBoardAssociation)
        model.onInstalledBoardSelected(7, "AA:BB:CC:DD:EE:FF")
        model.consumeCommand(UiCommand.RequestBluetoothPermissions)
        connection.value = ConnectionState.Ready
        assertNull(model.onBluetoothPermissionsResult(true))
        advanceUntilIdle()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals(UiNotice.INSTALLED_BOARD_CONNECTION_FAILED, model.uiState.value.notice)
        assertFalse(model.uiState.value.busy)
        assertNull(model.commands.value)
        assertEquals(0, repository.submissions)
    }

    @Test
    fun closedWindowTimeoutReturnsToPhoneDiscoveryWithPhysicalWindowGuidance() = runTest(dispatcher) {
        val model = MainViewModel(FakeRegistrationRepository(onboardingCompleted = true, boardBindingValid = false),
            UwbCapabilityRepository { UwbSupportStatus.NotPresent }, FakeIdentityStore(),
            bluetoothLePresent = true, workerDispatcher = dispatcher,
            verifyInstalledBoard = { _, _ -> kotlinx.coroutines.withTimeout(1) { kotlinx.coroutines.awaitCancellation() } })
        advanceUntilIdle()
        model.onExistingBoardAction()
        model.consumeCommand(UiCommand.StartInstalledBoardAssociation)
        model.onInstalledBoardSelected(7, "AA:BB:CC:DD:EE:FF")
        model.consumeCommand(UiCommand.RequestBluetoothPermissions)
        assertNull(model.onBluetoothPermissionsResult(true))
        advanceUntilIdle()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals(SetupPath.ADD_PHONE, model.uiState.value.setupPath)
        assertEquals(UiNotice.INSTALLED_BOARD_CONNECTION_FAILED, model.uiState.value.notice)
        assertFalse(model.uiState.value.busy)
    }

    @Test
    fun firstLaunchAutomaticallyFindsBoardWithoutWaitingForUwbOrSubmitting() = runTest(dispatcher) {
        val repo = FakeRegistrationRepository(boardBindingValid = false)
        val identity = FakeIdentityStore()
        val model = viewModel(repo, identity)
        advanceUntilIdle()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertNull(model.commands.value)
        model.onUiVisible()
        assertEquals(UiCommand.StartInstalledBoardAssociation, model.commands.value)
        assertTrue(model.uiState.value.busy)
        assertEquals(0, repo.submissions)
        assertEquals(0, identity.loadCalls)
        model.consumeCommand(UiCommand.StartInstalledBoardAssociation)
        model.onAssociationResult(false, cancelled = true)
        model.onUiHidden()
        model.onUiVisible()
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
        assertEquals(UiNotice.ASSOCIATION_CANCELLED, model.uiState.value.notice)
        assertFalse(model.uiState.value.busy)
        assertNull(model.commands.value)
        model.onPrimaryAction()
        assertEquals(UiCommand.StartInstalledBoardAssociation, model.commands.value)
    }

    @Test
    fun foregroundCapabilityChecksRecoverInPlaceWithoutInvalidatingOrLosingDetails() = runTest(dispatcher) {
        var next: UwbSupportStatus = UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE)
        var calls = 0
        var invalidations = 0
        val capability = object : UwbCapabilityRepository {
            override suspend fun evaluate(): UwbSupportStatus { calls++; return next }
            override fun invalidate() { invalidations++ }
        }
        val model = MainViewModel(FakeRegistrationRepository(), capability, FakeIdentityStore(),
            bluetoothLePresent = true, workerDispatcher = dispatcher,
            connectionStates = MutableStateFlow(ConnectionState.Ready))
        advanceUntilIdle()
        model.onAliasChanged("My phone")
        model.onUiVisible()
        val ready = UwbSupportStatus.ProductionCapable(com.astrix.rangelink.domain.ProductionUwbProfile(
            com.astrix.rangelink.domain.SemanticRangingProfile.PROVISIONED_UNICAST_DS_TWR,
            16, requireNotNull(com.astrix.rangelink.domain.OpaqueUwbAddress.from(byteArrayOf(1, 2))),
            setOf(9), 2, setOf(1), 100, false))
        for (status in listOf(UwbSupportStatus.PermissionRequired, UwbSupportStatus.Disabled,
            ready)) {
            next = status
            model.pollCapability()
            // Periodic checks preserve the last result while the probe is pending.
            assertTrue(model.uiState.value.capability != UwbSupportStatus.Checking)
            advanceUntilIdle()
            assertEquals(status, model.uiState.value.capability)
            assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
            assertEquals("My phone", model.uiState.value.aliasDraft)
            assertTrue(model.uiState.value.registrationDetailsEditable)
        }
        assertEquals(4, calls)
        assertEquals(0, invalidations)
        model.onUiHidden()
        model.pollCapability()
        advanceUntilIdle()
        assertEquals(4, calls)
        model.refreshCapability()
        assertEquals(UwbSupportStatus.Checking, model.uiState.value.capability)
        advanceUntilIdle()
        assertEquals(1, invalidations)
    }

    @Test
    fun stuckCapabilityProbeTimesOutAndRetryDoesNotLaunchConcurrentProbes() = runTest(dispatcher) {
        var calls = 0
        var blocked = true
        val capability = UwbCapabilityRepository {
            calls++
            if (blocked) kotlinx.coroutines.awaitCancellation() else UwbSupportStatus.PermissionRequired
        }
        val model = MainViewModel(FakeRegistrationRepository(), capability, FakeIdentityStore(),
            bluetoothLePresent = true, workerDispatcher = dispatcher)
        model.refreshCapability()
        advanceUntilIdle()
        assertEquals(1, calls)
        assertEquals(UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE), model.uiState.value.capability)
        blocked = false
        model.refreshCapability()
        advanceUntilIdle()
        assertEquals(2, calls)
        assertEquals(UwbSupportStatus.PermissionRequired, model.uiState.value.capability)
        assertEquals(AppScreen.ALIAS_REGISTRATION, model.uiState.value.screen)
    }

    private fun viewModel(
        repository: FakeRegistrationRepository,
        identityStore: FakeIdentityStore = FakeIdentityStore(),
        bluetoothLePresent: Boolean = true,
        connectionStates: StateFlow<ConnectionState>? = null,
        unlock: suspend (ByteArray) -> Boolean = { true },
        fingerprint: BoardFingerprint? = null,
    ) = MainViewModel(
        registrationRepository = repository,
        capabilityRepository = UwbCapabilityRepository { UwbSupportStatus.NotPresent },
        identityStore = identityStore,
        bluetoothLePresent = bluetoothLePresent,
        workerDispatcher = dispatcher,
        connectionStates = connectionStates,
        unlockRegistration = unlock,
        connectedBoardFingerprint = { fingerprint },
    )

    private class FakeRegistrationRepository(
        override val onboardingCompleted: Boolean = false,
        var boardBindingValid: Boolean = true,
    ) : RegistrationRepository {
        val mutableRegistration = MutableStateFlow<RegistrationState>(RegistrationState.Unregistered())
        override val registration: StateFlow<RegistrationState> = mutableRegistration
        var submissions = 0
        var submissionGate: CompletableDeferred<Unit>? = null
        var clearCalls = 0
        var newRegistrationCalls = 0
        var newRegistrationAllowed = false
        var newRegistrationGate: CompletableDeferred<Unit>? = null
        var clearResult: LocalStateClearResult = LocalStateClearResult.Cleared
        var lastDraft: RegistrationDraft? = null
        var submitResult: RegistrationSubmissionResult = RegistrationSubmissionResult.SecureTransportUnavailable

        override suspend fun markOnboardingCompleted() = Unit

        override suspend fun saveValidatedAlias(normalizedAlias: String) {
            mutableRegistration.value = RegistrationState.Unregistered(normalizedAlias)
        }

        override suspend fun submit(draft: RegistrationDraft): RegistrationSubmissionResult {
            submissionGate?.await()
            submissions += 1
            lastDraft = draft
            saveValidatedAlias(draft.normalizedAlias)
            if (submitResult is RegistrationSubmissionResult.Accepted) {
                mutableRegistration.value = (submitResult as RegistrationSubmissionResult.Accepted).state
            }
            return submitResult
        }

        override suspend fun synchronize(): RegistrationSubmissionResult =
            RegistrationSubmissionResult.SecureTransportUnavailable

        override suspend fun applyAuthenticatedStatus(status: RemoteRegistrationStatus) = Unit

        override fun refreshBoardBinding() = Unit

        override suspend fun confirmAuthenticatedBoard(): Boolean = boardBindingValid

        override suspend fun markBoardAuthenticationFailed() {
            boardBindingValid = false
            mutableRegistration.value = RegistrationState.BoardBindingRequired()
        }

        override fun hasValidBoardBinding(): Boolean = boardBindingValid

        override suspend fun beginNewRegistration(): Boolean {
            newRegistrationCalls++
            newRegistrationGate?.await()
            if (!newRegistrationAllowed) return false
            val previous = mutableRegistration.value as? RegistrationState.Revoked ?: return false
            mutableRegistration.value = RegistrationState.Unregistered(previous.alias)
            return true
        }

        override suspend fun clearLocalState(): LocalStateClearResult {
            clearCalls += 1
            mutableRegistration.value = when (clearResult) {
                LocalStateClearResult.Cleared -> RegistrationState.Unregistered()
                LocalStateClearResult.RevocationPending -> RegistrationState.RevocationPending(
                    alias = when (val state = mutableRegistration.value) {
                        is RegistrationState.Approved -> state.alias
                        else -> "Phone"
                    },
                    requestedAtEpochMillis = 1L,
                )
            }
            return clearResult
        }
    }

    private class FakeIdentityStore : DeviceIdentityStore {
        var loadCalls = 0

        override suspend fun loadOrCreate(): PublicDeviceIdentity {
            loadCalls += 1
            return PublicDeviceIdentity(
                installationId = InstallationId.from(ByteArray(16) { it.toByte() }),
                signingPublicKey = byteArrayOf(1, 2, 3),
            )
        }

        override suspend fun sign(message: ByteArray): ByteArray = byteArrayOf(7)

    }
}
