package com.astrix.rangelink

import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.Build
import android.text.format.DateUtils
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.result.IntentSenderRequest
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.core.net.toUri
import androidx.core.view.isVisible
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.astrix.rangelink.databinding.ActivityMainBinding
import com.astrix.rangelink.diagnostics.FlavorDiagnosticEntryPoint
import com.astrix.rangelink.domain.AliasValidator
import com.astrix.rangelink.domain.CapabilityFailure
import com.astrix.rangelink.domain.ConnectionState
import com.astrix.rangelink.domain.ConnectionUnavailableReason
import com.astrix.rangelink.domain.DiagnosticOnlyReason
import com.astrix.rangelink.domain.RecoveryBlockReason
import com.astrix.rangelink.domain.RecoveryState
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.domain.UwbSupportStatus
import com.astrix.rangelink.recovery.CompanionPresenceController
import com.astrix.rangelink.recovery.BackgroundBatteryAccess
import com.astrix.rangelink.recovery.BackgroundBatteryState
import com.astrix.rangelink.service.RangeLinkForegroundService
import com.astrix.rangelink.transport.AssociationUiResult
import com.astrix.rangelink.ui.RegistrationStep
import com.astrix.rangelink.ui.AppScreen
import com.astrix.rangelink.ui.MainUiState
import com.astrix.rangelink.ui.MainDistanceUiState
import com.astrix.rangelink.ui.screenUpdates
import com.astrix.rangelink.ui.distanceUpdates
import com.astrix.rangelink.ui.MainViewModel
import com.astrix.rangelink.ui.UiNotice
import com.astrix.rangelink.ui.UiCommand
import com.astrix.rangelink.ui.WifiSetupDisplayFailure
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Locale

class MainActivity : AppCompatActivity() {
    private var registrationPasswordClearGeneration = 0
    private lateinit var binding: ActivityMainBinding
    private val runtime by lazy { RangeLinkRuntime.get(applicationContext) }
    private val associationController get() = runtime.associationController
    private val backgroundBatteryAccess by lazy { BackgroundBatteryAccess(this) }
    private var batterySetupDialog: androidx.appcompat.app.AlertDialog? = null

    private val viewModel: MainViewModel by viewModels {
        MainViewModel.Factory(
            registrationRepository = runtime.registrationRepository,
            capabilityRepository = runtime.uwbCapabilityRepository,
            identityStore = runtime.identityStore,
            bluetoothLePresent = packageManager.hasSystemFeature(
                PackageManager.FEATURE_BLUETOOTH_LE,
            ),
            connectionStates = runtime.connection,
            recoveryStates = runtime.recovery,
            allowManualBoardIdentity = BuildConfig.DIAGNOSTICS_ENABLED,
            verifyBoardClaim = runtime::verifyBoardClaim,
            configureWifi = runtime::configureWifi,
            verifyInstalledBoard = runtime::verifyInstalledBoard,
            startNewRegistration = runtime::beginNewRegistration,
            unlockRegistration = runtime.registrationTransport::unlockRegistration,
            connectedBoardFingerprint = {
                runtime.associationStore.load()?.takeIf { it.isAuthenticated }?.authenticatedFingerprint
            },
        )
    }

    private val uwbPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        viewModel.refreshCapability()
        RangeLinkForegroundService.capabilityChanged(this)
        if (!granted && !shouldShowRequestPermissionRationale(Manifest.permission.UWB_RANGING)) {
            com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(R.string.action_app_permissions)
                .setMessage(R.string.uwb_permission_settings_body)
                .setPositiveButton(R.string.action_app_permissions) { _, _ ->
                    openSystemSettings(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        "package:$packageName".toUri())
                }
                .setNegativeButton(R.string.action_cancel, null)
                .show()
        }
    }

    private val systemSettingsLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        viewModel.refreshCapability()
        RangeLinkForegroundService.capabilityChanged(this)
    }

    private val batterySettingsLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        // The Settings action has no grant result. Re-read the two independent OS signals.
        renderBackgroundBatterySetup(viewModel.uiState.value)
    }

    private fun openSystemSettings(action: String, data: android.net.Uri? = null) {
        runCatching { systemSettingsLauncher.launch(android.content.Intent(action, data)) }
            .onFailure {
                viewModel.refreshCapability()
                Toast.makeText(this, R.string.system_settings_unavailable, Toast.LENGTH_LONG).show()
            }
    }

    private val associationUiLauncher = registerForActivityResult(
        ActivityResultContracts.StartIntentSenderForResult(),
    ) { result -> associationController.onSystemUiResult(result.resultCode, result.data) }

    private val associationCancellationLauncher = registerForActivityResult(
        ActivityResultContracts.StartIntentSenderForResult(),
    ) { /* The original chooser delivers its cancellation separately. */ }

    private val boardClaimScanner by lazy {
        val options = GmsBarcodeScannerOptions.Builder()
            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
            .enableAutoZoom()
            .build()
        GmsBarcodeScanning.getClient(this, options)
    }

    private val wifiPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        viewModel.onWifiPermissionsResult(requiredWifiRuntimePermissions(Build.VERSION.SDK_INT).all { permission ->
            checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
        })
    }
    private val nearbyPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        val granted = arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT).all { permission ->
            checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
        }
        onBluetoothPermissionsResult(granted)
    }

    private fun onBluetoothPermissionsResult(granted: Boolean) {
        val pending = viewModel.onBluetoothPermissionsResult(granted)
        if (pending != null) {
            CompanionPresenceController(this, runtime.associationStore).start(pending)
            RangeLinkForegroundService.connect(this)
            viewModel.onAssociationResult(success = true)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        androidx.core.view.ViewCompat.setOnApplyWindowInsetsListener(binding.root) { view, insets ->
            val bars = insets.getInsets(
                androidx.core.view.WindowInsetsCompat.Type.systemBars() or
                    androidx.core.view.WindowInsetsCompat.Type.displayCutout(),
            )
            val ime = insets.getInsets(androidx.core.view.WindowInsetsCompat.Type.ime())
            view.setPadding(bars.left, bars.top, bars.right, maxOf(bars.bottom, ime.bottom))
            insets
        }
        androidx.core.view.ViewCompat.requestApplyInsets(binding.root)
        binding.integrationWarning.isVisible = BuildConfig.INTEGRATION_BUILD

        binding.aliasInput.doAfterTextChanged { text ->
            viewModel.onAliasChanged(text?.toString().orEmpty())
        }
        binding.registrationPasswordInput.doAfterTextChanged { text ->
            val chars = CharArray(text?.length ?: 0) { text!![it] }
            viewModel.onRegistrationPasswordChanged(chars)
        }
        binding.boardFingerprintInput.doAfterTextChanged { text ->
            viewModel.onBoardFingerprintChanged(text?.toString().orEmpty())
        }
        binding.wifiSsidInput.doAfterTextChanged { text ->
            viewModel.onWifiSsidChanged(text?.toString().orEmpty())
        }
        binding.wifiPasswordInput.doAfterTextChanged { text ->
            viewModel.onWifiPasswordChanged(text?.toString().orEmpty())
        }
        binding.primaryButton.setOnClickListener {
            androidx.core.view.WindowCompat.getInsetsController(window, binding.root)
                .hide(androidx.core.view.WindowInsetsCompat.Type.ime())
            viewModel.onPrimaryAction()
        }
        binding.manualClaimButton.setOnClickListener { viewModel.showClaimInput() }
        binding.smartThingsButton.setOnClickListener { viewModel.showSmartThingsGuide() }
        binding.scanBoardClaimButton.setOnClickListener { scanBoardClaim() }
        binding.secondaryButton.setOnClickListener { viewModel.onSecondaryAction() }
        binding.refreshCapabilityButton.setOnClickListener { refreshCapabilityWithPermission() }
        binding.diagnosticButton.setOnClickListener { FlavorDiagnosticEntryPoint.launch(this) }
        binding.backgroundBatteryButton.setOnClickListener { showBackgroundBatterySetup() }

        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    if (!viewModel.onSystemBack()) {
                        isEnabled = false
                        onBackPressedDispatcher.onBackPressed()
                    }
                }
            },
        )

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { viewModel.uiState.screenUpdates().collect(::render) }
                launch { viewModel.uiState.distanceUpdates().collect(::renderDistance) }
                launch {
                    while (true) {
                        viewModel.pollCapability()
                        delay(5_000)
                    }
                }
            }
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.RESUMED) {
                viewModel.uiState.screenUpdates().collect { state ->
                    renderBackgroundBatterySetup(state, offerSetup = true)
                }
            }
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                viewModel.commands.collect { command ->
                    if (command != null && viewModel.consumeCommand(command)) handleCommand(command)
                }
            }
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                associationController.events.collect { event ->
                    if (event != null && associationController.consumeEvent(event)) {
                        event.chooser?.let { sender ->
                            associationUiLauncher.launch(IntentSenderRequest.Builder(sender).build())
                        }
                        event.result?.let(::onAssociationResult)
                    }
                }
            }
        }
        lifecycleScope.launch {
            // Cancellation must also run while the system chooser covers this activity.
            associationController.cancellation.collect { event ->
                if (event != null && associationController.consumeCancellation(event)) {
                    runCatching {
                        associationCancellationLauncher.launch(IntentSenderRequest.Builder(event.sender).build())
                    }.onFailure {
                        Toast.makeText(this@MainActivity, R.string.association_cancel_manually, Toast.LENGTH_LONG).show()
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        runtime.uiVisible = true
        viewModel.onUiVisible()
    }

    override fun onStop() {
        runtime.uiVisible = false
        viewModel.onUiHidden()
        super.onStop()
    }

    override fun onDestroy() {
        batterySetupDialog?.dismiss()
        batterySetupDialog = null
        super.onDestroy()
    }

    private fun renderBackgroundBatterySetup(state: MainUiState, offerSetup: Boolean = false) {
        val linkedHome = state.screen == AppScreen.HOME && state.registration is RegistrationState.Approved
        binding.backgroundBatteryCard.isVisible = linkedHome
        if (!linkedHome) {
            batterySetupDialog?.dismiss()
            return
        }
        val battery = backgroundBatteryAccess.currentState()
        binding.backgroundBatteryText.setText(when (battery) {
            BackgroundBatteryState.RESTRICTED -> R.string.background_battery_restricted
            BackgroundBatteryState.OPTIMIZED -> R.string.background_battery_optimized
            BackgroundBatteryState.EXEMPT -> R.string.background_battery_exempt
            BackgroundBatteryState.UNKNOWN -> R.string.background_battery_unknown
        })
        binding.backgroundBatteryButton.isEnabled = !state.busy
        if (offerSetup && lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) &&
            backgroundBatteryAccess.shouldOfferSetup(
                readyRegisteredHome = !state.busy && state.capability is UwbSupportStatus.ProductionCapable,
                state = battery,
            )
        ) showBackgroundBatterySetup()
    }

    private fun showBackgroundBatterySetup() {
        if (isFinishing || isDestroyed || batterySetupDialog != null) return
        val state = viewModel.uiState.value
        if (state.screen != AppScreen.HOME || state.registration !is RegistrationState.Approved) return
        val explanation = getString(R.string.background_battery_setup_body) +
            if (Build.MANUFACTURER.equals("samsung", ignoreCase = true)) {
                "\n\n" + getString(R.string.background_battery_samsung_help)
            } else ""
        batterySetupDialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.section_background_battery)
            .setMessage(explanation)
            .setPositiveButton(R.string.action_background_battery_settings) { _, _ ->
                val opened = backgroundBatteryAccess.openSettings {
                    batterySettingsLauncher.launch(it)
                }
                if (!opened) Toast.makeText(this, R.string.background_battery_settings_unavailable,
                    Toast.LENGTH_LONG).show()
            }
            .setNegativeButton(R.string.action_later, null)
            .setOnDismissListener { batterySetupDialog = null }
            .show()
        // Declining is remembered across launches. The inline settings button remains available.
        backgroundBatteryAccess.recordPromptShown()
    }

    private fun handleCommand(command: UiCommand) {
        when (command) {
            UiCommand.ShowSmartThingsGuide ->
                com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                    .setTitle(R.string.action_smartthings_guide)
                    .setMessage(if (viewModel.uiState.value.registration is RegistrationState.RevocationPending ||
                        viewModel.uiState.value.registration is RegistrationState.Approved
                    ) R.string.smartthings_unlink_guide_body else R.string.smartthings_guide_body)
                    .setPositiveButton(R.string.action_open_smartthings) { _, _ ->
                        val launch = packageManager.getLaunchIntentForPackage("com.samsung.android.oneconnect")
                        if (launch == null || runCatching { startActivity(launch) }.isFailure) {
                            Toast.makeText(this, R.string.smartthings_app_unavailable, Toast.LENGTH_LONG).show()
                        }
                    }
                    .setNegativeButton(R.string.action_back, null)
                    .show()
            UiCommand.StartInstalledBoardAssociation -> associationController.requestAssociation()
            is UiCommand.StartBoardAssociation -> associationController.requestAssociation(
                fingerprint = command.expectedFingerprint,
            )
            UiCommand.RequestWifiPermissions -> {
                val permissions = requiredWifiRuntimePermissions(Build.VERSION.SDK_INT)
                if (permissions.all {
                        checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
                    }
                ) {
                    viewModel.onWifiPermissionsResult(true)
                } else {
                    wifiPermissionLauncher.launch(permissions)
                }
            }
            UiCommand.RequestBluetoothPermissions -> {
                val permissions = arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
                if (permissions.all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }) {
                    onBluetoothPermissionsResult(true)
                } else {
                    nearbyPermissionLauncher.launch(permissions)
                }
            }
        }
    }

    private fun scanBoardClaim() {
        boardClaimScanner.startScan()
            .addOnSuccessListener { barcode ->
                val rawClaim = barcode.rawValue.orEmpty().trim()
                if (rawClaim.startsWith(SIGNED_CLAIM_PREFIX) && !rawClaim.contains('\n')) {
                    viewModel.onBoardFingerprintChanged(rawClaim)
                } else {
                    Toast.makeText(this, R.string.claim_scan_invalid, Toast.LENGTH_LONG).show()
                }
            }
            .addOnFailureListener {
                Toast.makeText(this, R.string.claim_scan_unavailable, Toast.LENGTH_LONG).show()
            }
    }

    private fun onAssociationResult(result: AssociationUiResult) {
        when (result) {
            is AssociationUiResult.Associated -> {
                viewModel.onAssociationSelected(result.association)
            }
            is AssociationUiResult.Candidate -> viewModel.onInstalledBoardSelected(result.associationId, result.deviceAddress)
            AssociationUiResult.Cancelled -> viewModel.onAssociationResult(false, cancelled = true)
            is AssociationUiResult.Failed -> viewModel.onAssociationResult(
                false, timedOut = result.safeReason == "association_timeout",
            )
        }
    }

    private fun refreshCapabilityWithPermission() {
        if (viewModel.uiState.value.capability is UwbSupportStatus.Disabled) {
            openSystemSettings(android.provider.Settings.ACTION_WIRELESS_SETTINGS)
            return
        }
        val capability = viewModel.uiState.value.capability
        if (capability is UwbSupportStatus.EvaluationFailed && capability.failure == CapabilityFailure.SECURITY_ERROR) {
            openSystemSettings(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, "package:$packageName".toUri())
            return
        }
        val hasUwb = packageManager.hasSystemFeature(UWB_FEATURE_NAME)
        if (
            hasUwb &&
            checkSelfPermission(Manifest.permission.UWB_RANGING) != PackageManager.PERMISSION_GRANTED
        ) {
            uwbPermissionLauncher.launch(Manifest.permission.UWB_RANGING)
        } else {
            viewModel.refreshCapability()
            RangeLinkForegroundService.capabilityChanged(this)
        }
    }

    private fun renderDistance(state: MainDistanceUiState) = with(binding) {
        distanceLabel.isVisible = state.visible
        distanceText.isVisible = state.visible
        val text = state.roundedCentimeters?.let {
            getString(R.string.distance_value, String.format(Locale.getDefault(), "%.2f", it / 100.0))
        } ?: getString(if (state.ranging) R.string.distance_waiting else R.string.distance_unavailable)
        if (distanceText.text.toString() != text) distanceText.text = text
    }

    private fun render(state: MainUiState) = with(binding) {
        val copy = screenCopy(state.screen)
        screenTitle.setText(copy.title)
        screenBody.setText(copy.body)
        when {
            state.screen == AppScreen.REJECTED && state.registration is RegistrationState.Expired -> {
                screenTitle.setText(R.string.screen_expired_title)
                screenBody.setText(R.string.screen_expired_body)
            }
            state.screen == AppScreen.RECOVERY && state.registration is RegistrationState.RevocationPending -> {
                screenTitle.setText(R.string.screen_unlink_pending_title)
                screenBody.setText(R.string.smartthings_unlink_guide_body)
            }
            state.screen == AppScreen.HOME &&
                state.capability !is UwbSupportStatus.ProductionCapable &&
                state.capability !is UwbSupportStatus.Checking -> screenBody.setText(
                    if (state.capability is UwbSupportStatus.NotPresent || state.capability is UwbSupportStatus.DiagnosticOnly)
                        R.string.screen_approved_unsupported_body else R.string.screen_approved_permission_body)
        }

        val boardSetup = state.screen == AppScreen.BOARD_SETUP
        val registrationStep = state.registrationStep
        when (registrationStep) {
            RegistrationStep.CONNECT_BOARD -> {
                screenBody.setText(if (state.hasRememberedBoard) R.string.setup_remembered_board_body else R.string.setup_add_phone_body)
            }
            RegistrationStep.VERIFYING_PASSWORD, RegistrationStep.REGISTERING -> {
                screenTitle.setText(if (registrationStep == RegistrationStep.VERIFYING_PASSWORD)
                    R.string.screen_password_check_title else R.string.screen_phone_registering_title)
                screenBody.setText(R.string.screen_phone_registering_body)
            }
            else -> Unit
        }
        registrationUnlinkedText.isVisible = state.screen == AppScreen.ALIAS_REGISTRATION &&
            state.relinkingAfterRemoval && state.registrationProgress == null
        if (registrationUnlinkedText.isVisible) screenTitle.setText(R.string.screen_alias_title)
        setupStepText.isVisible = state.screen in setOf(AppScreen.BOARD_SETUP, AppScreen.ALIAS_REGISTRATION, AppScreen.PENDING)
        setupStepText.setText(when {
            state.screen == AppScreen.PENDING || state.registrationProgress != null -> R.string.setup_step_phone_registering
            registrationStep == RegistrationStep.DETAILS -> R.string.setup_step_phone_details
            registrationStep != null -> R.string.setup_step_phone_connect
            state.notice == UiNotice.CONTROLLER_PAIRING_REQUIRED -> R.string.setup_step_hub
            !boardSetup || state.wifiConfigured -> R.string.setup_step_connect
            else -> R.string.setup_step_wifi
        })
        capabilityCard.isVisible = state.registrationProgress == null &&
            (state.screen == AppScreen.DIAGNOSTICS || state.screen == AppScreen.ALIAS_REGISTRATION ||
                state.screen == AppScreen.HOME && state.capability !is UwbSupportStatus.ProductionCapable)
        connectionSummaryCard.isVisible = state.registration !is RegistrationState.Revoked && (!boardSetup || state.busy || state.wifiConfigured) &&
            (registrationStep == null || registrationStep == RegistrationStep.CONNECT_BOARD)
        smartThingsButton.isVisible = state.notice == UiNotice.CONTROLLER_PAIRING_REQUIRED
        smartThingsButton.isEnabled = !state.busy

        capabilityText.text = capabilityText(state.capability)
        val capabilityAction = when (state.capability) {
            UwbSupportStatus.PermissionRequired -> R.string.action_enable_uwb
            UwbSupportStatus.Disabled -> R.string.action_wireless_settings
            is UwbSupportStatus.EvaluationFailed -> if (state.capability.failure == CapabilityFailure.SECURITY_ERROR)
                R.string.action_app_permissions else R.string.action_retry_uwb
            else -> null
        }
        refreshCapabilityButton.isVisible = capabilityAction != null
        capabilityAction?.let(refreshCapabilityButton::setText)
        refreshCapabilityButton.contentDescription = refreshCapabilityButton.text
        refreshCapabilityButton.isEnabled = !state.busy && state.capability !is UwbSupportStatus.Checking
        registrationText.text = registrationText(state.registration)
        connectionText.text = connectionText(state.connection)
        recoveryText.text = recoveryText(state.recovery)

        val showRegistrationDetails = registrationStep == RegistrationStep.DETAILS
        val leavingDetails = registrationPasswordLayout.isVisible && !showRegistrationDetails
        aliasInputLayout.isVisible = showRegistrationDetails
        registrationPasswordLayout.isVisible = showRegistrationDetails
        registrationPasswordInput.isEnabled = state.registrationDetailsEditable
        aliasInput.isEnabled = state.registrationDetailsEditable
        if (leavingDetails) {
            aliasInput.clearFocus()
            registrationPasswordInput.clearFocus()
            androidx.core.view.WindowInsetsControllerCompat(window, root)
                .hide(androidx.core.view.WindowInsetsCompat.Type.ime())
        }
        // A hidden connection/progress step still belongs to this attempt.
        // Keep transient input for retries; never persist it in saved state.
        if (state.screen != AppScreen.ALIAS_REGISTRATION) registrationPasswordInput.text?.clear()
        registrationSummaryText.isVisible = registrationStep == RegistrationStep.DETAILS || state.registrationProgress != null
        val boardId = runCatching { runtime.associationStore.load() }.getOrNull()?.takeIf { it.isAuthenticated }
            ?.authenticatedBoardId?.take(4)?.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val selectedBoard = if (boardId == null) getString(R.string.registration_board_connected)
            else getString(R.string.registration_selected_board, boardId)
        registrationSummaryText.text = if (state.registrationProgress != null)
            getString(R.string.registration_progress_summary, selectedBoard, state.aliasDraft) else selectedBoard
        if (registrationPasswordClearGeneration != state.registrationPasswordClearGeneration) {
            registrationPasswordClearGeneration = state.registrationPasswordClearGeneration
            registrationPasswordInput.text?.clear()
        }
        if (aliasInput.text?.toString() != state.aliasDraft) {
            aliasInput.setText(state.aliasDraft)
            aliasInput.setSelection(state.aliasDraft.length)
        }
        aliasInputLayout.error = state.aliasError?.let(::aliasErrorText)
        aliasInputLayout.isErrorEnabled = state.aliasError != null

        val needsClaim = boardSetup
        boardFingerprintInputLayout.isVisible = needsClaim &&
            (state.showClaimInput || state.boardFingerprintError || BuildConfig.DIAGNOSTICS_ENABLED)
        boardFingerprintInput.isEnabled = !state.busy
        wifiSsidInput.isEnabled = !state.busy
        wifiPasswordInput.isEnabled = !state.busy
        manualClaimButton.isVisible = needsClaim && !state.showClaimInput && !BuildConfig.DIAGNOSTICS_ENABLED
        manualClaimButton.isEnabled = !state.busy
        claimStatusText.isVisible = needsClaim && state.boardFingerprintDraft.isNotBlank() && !state.boardFingerprintError
        scanBoardClaimButton.isVisible = needsClaim &&
            !BuildConfig.DIAGNOSTICS_ENABLED
        scanBoardClaimButton.isEnabled = !state.busy
        if (boardFingerprintInput.text?.toString() != state.boardFingerprintDraft) {
            boardFingerprintInput.setText(state.boardFingerprintDraft)
            boardFingerprintInput.setSelection(state.boardFingerprintDraft.length)
        }
        boardFingerprintInputLayout.error = if (state.boardFingerprintError) {
            getString(R.string.board_fingerprint_error)
        } else {
            null
        }
        boardFingerprintInputLayout.isErrorEnabled = state.boardFingerprintError

        wifiSsidInputLayout.isVisible = state.screen == AppScreen.BOARD_SETUP &&
            !BuildConfig.DIAGNOSTICS_ENABLED
        wifiPasswordInputLayout.isVisible = wifiSsidInputLayout.isVisible
        if (wifiSsidInput.text?.toString() != state.wifiSsidDraft) {
            wifiSsidInput.setText(state.wifiSsidDraft)
            wifiSsidInput.setSelection(state.wifiSsidDraft.length)
        }
        if (wifiPasswordInput.text?.toString() != state.wifiPasswordDraft) {
            wifiPasswordInput.setText(state.wifiPasswordDraft)
            wifiPasswordInput.setSelection(state.wifiPasswordDraft.length)
        }
        wifiSsidInputLayout.error = if (state.wifiCredentialError) {
            getString(R.string.wifi_credential_error)
        } else null
        wifiSsidInputLayout.isErrorEnabled = state.wifiCredentialError

        noticeText.isVisible = state.notice != null || state.wifiSetupFailure != null
        noticeText.text = state.wifiSetupFailure?.let(::wifiSetupFailureText) ?: when (state.notice) {
            UiNotice.REGISTRATION_TRANSPORT_UNAVAILABLE ->
                getString(R.string.notice_registration_unavailable)
            UiNotice.BOARD_AUTHENTICATION_FAILED ->
                getString(R.string.notice_board_authentication_failed)
            UiNotice.INSTALLED_BOARD_CONNECTION_FAILED ->
                getString(R.string.notice_installed_board_connection_failed)
            UiNotice.PROTOCOL_REJECTED -> getString(R.string.notice_protocol_rejected)
            UiNotice.ASSOCIATION_CANCELLED -> getString(R.string.notice_association_cancelled)
            UiNotice.NEW_REGISTRATION_FAILED -> getString(R.string.notice_new_registration_failed)
            UiNotice.REMOTE_REVOCATION_REQUIRED ->
                getString(R.string.notice_remote_revocation_required)
            UiNotice.WIFI_SETUP_FAILED -> getString(R.string.notice_wifi_setup_failed)
            UiNotice.CONTROLLER_PAIRING_REQUIRED -> getString(R.string.notice_controller_pairing_required)
            UiNotice.BOARD_RESOURCE_UNAVAILABLE -> getString(R.string.notice_board_resource)
            UiNotice.BOARD_STORAGE_FAILED -> getString(R.string.notice_board_storage)
            UiNotice.REGISTRATION_CAPABILITY_CHANGED -> getString(R.string.notice_registration_capability)
            UiNotice.REGISTRATION_EXPIRED -> getString(R.string.notice_registration_expired)
            UiNotice.REGISTRATION_PASSWORD_REQUIRED -> getString(R.string.notice_registration_password_required)
            UiNotice.REGISTRATION_PASSWORD_REJECTED -> getString(R.string.notice_registration_password_rejected)
            UiNotice.REGISTRATION_WINDOW_EXPIRED -> getString(R.string.notice_registration_window_expired)
            UiNotice.ASSOCIATION_TIMEOUT -> getString(R.string.notice_association_timeout)
            null -> ""
        }
        val passwordError = showRegistrationDetails &&
            (state.notice == UiNotice.REGISTRATION_PASSWORD_REQUIRED ||
                state.notice == UiNotice.REGISTRATION_PASSWORD_REJECTED ||
                state.notice == UiNotice.REGISTRATION_WINDOW_EXPIRED)
        val previousPasswordError = registrationPasswordLayout.error?.toString()
        registrationPasswordLayout.error = if (passwordError) noticeText.text else null
        registrationPasswordLayout.isErrorEnabled = passwordError
        if (passwordError) {
            noticeText.isVisible = false
            if (previousPasswordError != noticeText.text.toString()) {
                registrationPasswordLayout.post {
                    registrationPasswordLayout.requestRectangleOnScreen(android.graphics.Rect(
                        0, 0, registrationPasswordLayout.width, registrationPasswordLayout.height,
                    ), false)
                }
            }
        }

        progressIndicator.isVisible = state.busy ||
            (capabilityCard.isVisible && state.capability is UwbSupportStatus.Checking) ||
            (registrationStep == RegistrationStep.CONNECT_BOARD && state.connection in setOf(
                ConnectionState.Discovering, ConnectionState.Connecting, ConnectionState.Authenticating))
        renderActions(state, state.busy)
        diagnosticButton.isVisible = BuildConfig.DIAGNOSTICS_ENABLED &&
            FlavorDiagnosticEntryPoint.isAvailable
        renderBackgroundBatterySetup(state)
    }

    private fun renderActions(state: MainUiState, busy: Boolean) = with(binding) {
        val actions = if (state.registrationProgress != null) {
            Actions()
        } else if (state.registration is RegistrationState.Revoked) {
            Actions(if (state.notice == UiNotice.NEW_REGISTRATION_FAILED) R.string.action_try_again else null)
        } else if (state.registrationStep == RegistrationStep.CONNECT_BOARD) {
            Actions(if (state.needsRegistrationConnection) {
                if (state.connection is ConnectionState.Unavailable || state.notice != null)
                    R.string.action_try_again else R.string.action_find_board
            } else null,
                if (state.canSetUpNewBoard) R.string.action_setup_new_board else null)
        } else if (state.needsRegistrationConnection) {
            Actions(R.string.action_connect_phone, when (state.screen) {
                AppScreen.PENDING -> R.string.action_smartthings_guide
                AppScreen.HOME -> R.string.action_unlink_guide
                AppScreen.ALIAS_REGISTRATION -> if (state.canSetUpNewBoard) R.string.action_setup_new_board else null
                else -> null
            })
        } else when (state.screen) {
            AppScreen.BOARD_SETUP -> Actions(
                if (state.wifiConfigured) R.string.action_connect_phone else R.string.action_setup_and_connect,
                R.string.action_back_to_registration,
            )
            AppScreen.ALIAS_REGISTRATION -> Actions(
                if (state.notice == UiNotice.REGISTRATION_WINDOW_EXPIRED) R.string.action_try_again else R.string.action_submit_registration,
                if (state.registration is RegistrationState.Unregistered) R.string.action_change_board else null,
            )
            AppScreen.REJECTED -> Actions(R.string.action_register_again)
            AppScreen.RECOVERY -> if (state.registration is RegistrationState.RevocationPending) {
                Actions(R.string.action_unlink_guide, R.string.action_back)
            } else Actions(R.string.action_try_again, R.string.action_back)
            AppScreen.PENDING -> Actions(R.string.action_smartthings_guide)
            AppScreen.HOME -> Actions(secondary = R.string.action_unlink_guide)
            AppScreen.DIAGNOSTICS -> Actions()
        }
        primaryButton.isVisible = actions.primary != null
        actions.primary?.let(primaryButton::setText)
        primaryButton.contentDescription = primaryButton.text
        primaryButton.isEnabled = !busy && (state.needsRegistrationConnection || state.screen != AppScreen.ALIAS_REGISTRATION ||
            state.registration is RegistrationState.Revoked && state.notice == UiNotice.NEW_REGISTRATION_FAILED ||
            state.connection == ConnectionState.Ready) &&
            (state.screen == AppScreen.ALIAS_REGISTRATION || state.capability !is UwbSupportStatus.Checking)
        secondaryButton.isVisible = actions.secondary != null
        actions.secondary?.let(secondaryButton::setText)
        secondaryButton.contentDescription = secondaryButton.text
        secondaryButton.isEnabled = !busy
    }

    private fun capabilityText(status: UwbSupportStatus): String = when (status) {
        UwbSupportStatus.Checking -> getString(R.string.capability_checking)
        UwbSupportStatus.NotPresent -> getString(R.string.capability_uwb_absent)
        UwbSupportStatus.PermissionRequired -> getString(R.string.capability_uwb_permission)
        UwbSupportStatus.Disabled -> getString(R.string.capability_uwb_disabled)
        is UwbSupportStatus.DiagnosticOnly -> getString(
            R.string.capability_diagnostic_only,
            getString(
                when (status.reason) {
                    DiagnosticOnlyReason.DISTANCE_NOT_SUPPORTED -> R.string.reason_distance_missing
                    DiagnosticOnlyReason.PROVISIONED_UNICAST_NOT_SUPPORTED ->
                        R.string.reason_psts_missing
                    DiagnosticOnlyReason.SESSION_KEY_LENGTH_NOT_SUPPORTED ->
                        R.string.reason_key_length_missing
                    DiagnosticOnlyReason.ADDRESS_LENGTH_NOT_SUPPORTED ->
                        R.string.reason_address_length
                    DiagnosticOnlyReason.CHANNEL_NOT_SUPPORTED -> R.string.reason_channel_missing
                    DiagnosticOnlyReason.SLOT_DURATION_NOT_SUPPORTED -> R.string.reason_slot_missing
                },
            ),
        )
        is UwbSupportStatus.ProductionCapable -> getString(R.string.capability_ready)
        is UwbSupportStatus.EvaluationFailed -> getString(
            R.string.capability_failure,
            when (status.failure) {
                CapabilityFailure.SERVICE_UNAVAILABLE ->
                    getString(R.string.capability_failure_service)
                CapabilityFailure.SECURITY_ERROR ->
                    getString(R.string.capability_failure_permission)
                CapabilityFailure.UNKNOWN -> getString(R.string.capability_failure_unknown)
            },
        )
    }

    private fun registrationText(state: RegistrationState): String = when (state) {
        is RegistrationState.Unregistered -> getString(R.string.registration_unregistered)
        is RegistrationState.BoardBindingRequired ->
            getString(R.string.registration_board_binding_required)
        is RegistrationState.Pending -> getString(
            R.string.registration_pending,
            state.alias,
            state.shortKeyFingerprint.ifBlank { getString(R.string.verification_pending) },
        )
        is RegistrationState.Approved -> getString(
            R.string.registration_approved,
            state.shortKeyFingerprint,
        )
        is RegistrationState.Rejected -> getString(R.string.registration_rejected)
        is RegistrationState.Expired -> getString(R.string.registration_expired)
        is RegistrationState.Revoked -> getString(R.string.registration_revoked)
        is RegistrationState.RevocationPending ->
            getString(R.string.registration_revocation_pending)
    }

    private fun connectionText(state: ConnectionState): String = when (state) {
        ConnectionState.NotConnected -> getString(R.string.connection_not_connected)
        ConnectionState.Discovering -> getString(R.string.connection_discovering)
        ConnectionState.Connecting -> getString(R.string.connection_connecting)
        ConnectionState.Authenticating -> getString(R.string.connection_authenticating)
        ConnectionState.Ready -> getString(R.string.connection_ready)
        is ConnectionState.Ranging -> getString(
            if (state.distanceMeters == null) R.string.connection_waiting_range else R.string.connection_ranging,
        )
        is ConnectionState.Unavailable -> getString(
            R.string.connection_unavailable,
            getString(
                when (state.reason) {
                    ConnectionUnavailableReason.SECURE_BLUETOOTH_TRANSPORT_NOT_AVAILABLE ->
                        R.string.transport_unavailable
                    ConnectionUnavailableReason.NO_BOARD_SELECTED -> R.string.board_not_selected
                    ConnectionUnavailableReason.BLUETOOTH_LE_NOT_PRESENT ->
                        R.string.bluetooth_unavailable
                    ConnectionUnavailableReason.UWB_NOT_PRODUCTION_CAPABLE ->
                        R.string.reason_psts_missing
                    ConnectionUnavailableReason.UWB_SESSION_REJECTED -> R.string.uwb_session_rejected
                    ConnectionUnavailableReason.UWB_CAPABILITY_MISMATCH -> R.string.uwb_capability_mismatch
                    ConnectionUnavailableReason.UWB_SESSION_EXPIRED -> R.string.uwb_session_expired
                    ConnectionUnavailableReason.UWB_PERMISSION_DENIED -> R.string.capability_uwb_permission
                    ConnectionUnavailableReason.IDENTITY_STORE_UNAVAILABLE ->
                        R.string.identity_store_unavailable
                    ConnectionUnavailableReason.BOARD_IDENTITY_NOT_CONFIRMED ->
                        R.string.board_identity_unconfirmed
                    ConnectionUnavailableReason.BLUETOOTH_PERMISSION_DENIED ->
                        R.string.bluetooth_permission_denied
                    ConnectionUnavailableReason.AUTHENTICATION_FAILED ->
                        R.string.authentication_failed
                    ConnectionUnavailableReason.PROTOCOL_ERROR -> R.string.protocol_error
                },
            ),
        )
        ConnectionState.RevokedTerminal -> getString(R.string.connection_revoked)
    }

    private fun recoveryText(state: RecoveryState): String = when (state) {
        RecoveryState.Idle -> getString(R.string.recovery_idle)
        is RecoveryState.Scheduled -> getString(
            R.string.recovery_scheduled,
            state.attempt,
            DateUtils.formatElapsedTime(state.delayMillis / 1_000),
        )
        is RecoveryState.Attempting -> getString(R.string.recovery_attempting, state.attempt)
        RecoveryState.WaitingForPresence -> getString(R.string.recovery_waiting_presence)
        is RecoveryState.Blocked -> getString(
            R.string.recovery_blocked,
            getString(
                when (state.reason) {
                    RecoveryBlockReason.REGISTRATION_REQUIRED -> R.string.registration_unregistered
                    RecoveryBlockReason.REMOTE_REVOCATION_PENDING ->
                        R.string.registration_revocation_pending
                    RecoveryBlockReason.SECURE_TRANSPORT_UNAVAILABLE -> R.string.transport_unavailable
                    RecoveryBlockReason.UWB_NOT_PRODUCTION_CAPABLE -> R.string.reason_psts_missing
                    RecoveryBlockReason.SYSTEM_BACKGROUND_RESTRICTED -> R.string.background_start_restricted
                },
            ),
        )
        RecoveryState.RevokedTerminal -> getString(R.string.recovery_revoked)
    }

    private fun aliasErrorText(error: AliasValidator.AliasError): String = getString(
        when (error) {
            AliasValidator.AliasError.EMPTY -> R.string.alias_error_empty
            AliasValidator.AliasError.TOO_MANY_SCALARS ->
                R.string.alias_error_too_many_characters
            AliasValidator.AliasError.TOO_MANY_UTF8_BYTES -> R.string.alias_error_too_many_bytes
            AliasValidator.AliasError.INVALID_SURROGATE -> R.string.alias_error_surrogate
            AliasValidator.AliasError.LEADING_OR_TRAILING_WHITESPACE ->
                R.string.alias_error_whitespace
            AliasValidator.AliasError.FORBIDDEN_CHARACTER ->
                R.string.alias_error_forbidden_character
        },
    )

    private fun wifiSetupFailureText(failure: WifiSetupDisplayFailure): String = getString(
        when (failure) {
            WifiSetupDisplayFailure.AUTH_FAILED -> R.string.wifi_failure_auth
            WifiSetupDisplayFailure.SSID_NOT_FOUND -> R.string.wifi_failure_ssid_not_found
            WifiSetupDisplayFailure.DHCP_TIMEOUT -> R.string.wifi_failure_dhcp
            WifiSetupDisplayFailure.NETWORK_UNREACHABLE -> R.string.wifi_failure_unreachable
            WifiSetupDisplayFailure.STORAGE_ERROR -> R.string.wifi_failure_storage
            WifiSetupDisplayFailure.INTERNAL_RETRY -> R.string.wifi_failure_internal
            WifiSetupDisplayFailure.PERMISSION_DENIED -> R.string.wifi_failure_permission
            WifiSetupDisplayFailure.SETUP_AP_NOT_FOUND -> R.string.wifi_failure_ap_not_found
            WifiSetupDisplayFailure.BOARD_IDENTITY_MISMATCH -> R.string.wifi_failure_identity
            WifiSetupDisplayFailure.LOCAL_NETWORK_POLICY_BLOCKED ->
                R.string.wifi_failure_local_network_policy
            WifiSetupDisplayFailure.PROTOCOL_ERROR -> R.string.wifi_failure_protocol
            WifiSetupDisplayFailure.TIMEOUT -> R.string.wifi_failure_timeout
            WifiSetupDisplayFailure.NETWORK_ERROR -> R.string.wifi_failure_network
        },
    )

    private fun screenCopy(screen: AppScreen): ScreenCopy = when (screen) {
        AppScreen.BOARD_SETUP -> ScreenCopy(
            R.string.screen_board_setup_title,
            R.string.screen_board_setup_body,
        )
        AppScreen.ALIAS_REGISTRATION -> ScreenCopy(
            R.string.screen_alias_title,
            R.string.screen_alias_body,
        )
        AppScreen.PENDING -> ScreenCopy(
            R.string.screen_pending_title,
            R.string.screen_pending_body,
        )
        AppScreen.REJECTED -> ScreenCopy(
            R.string.screen_rejected_title,
            R.string.screen_rejected_body,
        )
        AppScreen.RECOVERY -> ScreenCopy(
            R.string.screen_recovery_title,
            R.string.screen_recovery_body,
        )
        AppScreen.HOME -> ScreenCopy(R.string.screen_home_title, R.string.screen_home_body)
        AppScreen.DIAGNOSTICS -> ScreenCopy(
            R.string.screen_diagnostics_title,
            R.string.screen_diagnostics_body,
        )
    }

    private data class ScreenCopy(val title: Int, val body: Int)
    private data class Actions(val primary: Int? = null, val secondary: Int? = null)

    private companion object {
        const val UWB_FEATURE_NAME = "android.hardware.uwb"
        const val SIGNED_CLAIM_PREFIX = "rlc1."
    }
}

// Permission names are inlined strings; the supplied SDK level gates each one
// and is tested independently for the API 31/33/37 boundaries.
@android.annotation.SuppressLint("InlinedApi")
internal fun requiredWifiRuntimePermissions(sdkInt: Int): Array<String> = buildList {
    if (sdkInt >= 33) {
        add(Manifest.permission.NEARBY_WIFI_DEVICES)
    } else {
        add(Manifest.permission.ACCESS_COARSE_LOCATION)
        add(Manifest.permission.ACCESS_FINE_LOCATION)
    }
    if (sdkInt >= 37) {
        add(Manifest.permission.ACCESS_LOCAL_NETWORK)
    }
}.toTypedArray()
