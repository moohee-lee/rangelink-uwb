package com.astrix.rangelink

import android.view.View
import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.astrix.rangelink.domain.ConnectionState
import com.astrix.rangelink.domain.CapabilityFailure
import com.astrix.rangelink.domain.RecoveryState
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.domain.UwbSupportStatus
import com.astrix.rangelink.ui.RegistrationStep
import com.astrix.rangelink.ui.AppScreen
import com.astrix.rangelink.ui.MainUiState
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** View assertions supplement the ViewModel transition tests using the real inflated layout. */
@RunWith(AndroidJUnit4::class)
class AppFlowRenderingInstrumentedTest {
    @get:org.junit.Rule val registrationUi = RegistrationUiTestRule()
    @Test
    fun registrationStartsHereAndOffersDirectConnectionWithOptionalFirstInstall() = withActivity { activity ->
        render(activity, MainUiState(screen = AppScreen.ALIAS_REGISTRATION,
            capability = UwbSupportStatus.NotPresent, aliasDraft = "Draft phone"))
        assertAction(activity, R.string.action_find_board)
        assertEquals(activity.getString(R.string.action_setup_new_board), text(activity, R.id.secondaryButton))
        assertEquals("Draft phone", text(activity, R.id.aliasInput))
        assertEquals(View.GONE, activity.findViewById<View>(R.id.aliasInputLayout).visibility)
    }

    @Test
    fun unlinkedPhoneUsesRegistrationPageWithoutIntermediateActions() = withActivity { activity ->
        val state = MainUiState(screen = AppScreen.ALIAS_REGISTRATION,
            capability = UwbSupportStatus.NotPresent,
            registration = RegistrationState.Revoked("Phone", 1L),
            connection = ConnectionState.RevokedTerminal, recovery = RecoveryState.RevokedTerminal,
            relinkingAfterRemoval = true, busy = true)
        render(activity, state)
        assertEquals(activity.getString(R.string.screen_alias_title), text(activity, R.id.screenTitle))
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.registrationUnlinkedText).visibility)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.primaryButton).visibility)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.secondaryButton).visibility)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.aliasInputLayout).visibility)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.connectionSummaryCard).visibility)
        render(activity, state.copy(busy = false, notice = com.astrix.rangelink.ui.UiNotice.NEW_REGISTRATION_FAILED))
        assertAction(activity, R.string.action_try_again)
        assertTrue(activity.findViewById<View>(R.id.primaryButton).isEnabled)
        render(activity, state.copy(registration = RegistrationState.Unregistered("Phone"),
            connection = ConnectionState.Ready, recovery = RecoveryState.Idle,
            aliasDraft = "Phone", busy = false))
        assertAction(activity, R.string.action_submit_registration)
        assertEquals(activity.getString(R.string.screen_alias_title), text(activity, R.id.screenTitle))
        assertEquals("Phone", text(activity, R.id.aliasInput))
        assertEquals("", text(activity, R.id.registrationPasswordInput))
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.aliasInputLayout).visibility)
    }

    @Test
    fun expiredRequestAndPendingUnlinkExplainDifferentNextSteps() = withActivity { activity ->
        render(activity, MainUiState(screen = AppScreen.REJECTED, capability = UwbSupportStatus.NotPresent,
            registration = RegistrationState.Expired("Phone"), connection = ConnectionState.Ready))
        assertEquals(activity.getString(R.string.screen_expired_title), text(activity, R.id.screenTitle))
        assertAction(activity, R.string.action_register_again)
        render(activity, MainUiState(screen = AppScreen.RECOVERY, capability = UwbSupportStatus.NotPresent,
            registration = RegistrationState.RevocationPending("Phone", 1L)))
        assertEquals(activity.getString(R.string.screen_unlink_pending_title), text(activity, R.id.screenTitle))
        assertAction(activity, R.string.action_unlink_guide)
    }

    @Test
    fun distanceScreenKeepsUnlinkGuideAndPermissionHelpWithoutSettings() = withActivity { activity ->
        render(activity, MainUiState(screen = AppScreen.HOME, capability = UwbSupportStatus.Disabled,
            registration = RegistrationState.Approved("Phone", "abcdef", 1L), connection = ConnectionState.Ready))
        assertEquals(View.GONE, activity.findViewById<View>(R.id.primaryButton).visibility)
        assertEquals(activity.getString(R.string.action_unlink_guide), text(activity, R.id.secondaryButton))
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.capabilityCard).visibility)
        assertEquals(activity.getString(R.string.action_wireless_settings), text(activity, R.id.refreshCapabilityButton))
        val button = activity.findViewById<TextView>(R.id.secondaryButton)
        assertEquals(button.text.toString(), button.contentDescription.toString())
    }

    @Test
    fun readyRegistrationHasNoExtraNavigationAndFirstInstallIsClearlySeparated() = withActivity { activity ->
        render(activity, MainUiState(screen = AppScreen.ALIAS_REGISTRATION, capability = UwbSupportStatus.NotPresent,
            connection = ConnectionState.Ready, hasRememberedBoard = true))
        assertAction(activity, R.string.action_submit_registration)
        assertEquals(activity.getString(R.string.action_change_board), text(activity, R.id.secondaryButton))
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.aliasInputLayout).visibility)
        render(activity, MainUiState(screen = AppScreen.BOARD_SETUP, capability = UwbSupportStatus.NotPresent,
            setupPath = com.astrix.rangelink.ui.SetupPath.NEW_BOARD))
        assertEquals(activity.getString(R.string.screen_board_setup_title), text(activity, R.id.screenTitle))
        assertEquals(View.GONE, activity.findViewById<View>(R.id.aliasInputLayout).visibility)
        assertEquals(activity.getString(R.string.action_back_to_registration), text(activity, R.id.secondaryButton))
    }

    @Test
    fun approvedUnsupportedPhoneDoesNotPromiseAutomaticRanging() = withActivity { activity ->
        render(activity, MainUiState(screen = AppScreen.HOME, capability = UwbSupportStatus.NotPresent,
            registration = RegistrationState.Approved("Phone", "abcdef", 1L)))
        assertEquals(activity.getString(R.string.screen_approved_unsupported_body), text(activity, R.id.screenBody))
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.capabilityCard).visibility)
        assertEquals(activity.getString(R.string.distance_unavailable), text(activity, R.id.distanceText))
    }

    @Test
    fun uwbReadinessDoesNotHideRegistrationAndSubmissionStillLocksDetails() = withActivity { activity ->
        val details = MainUiState(screen = AppScreen.ALIAS_REGISTRATION,
            connection = ConnectionState.Ready, capability = UwbSupportStatus.NotPresent, aliasDraft = "Test phone")
        for (capability in listOf(UwbSupportStatus.Checking, UwbSupportStatus.PermissionRequired,
            UwbSupportStatus.Disabled, UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE))) {
            render(activity, details.copy(capability = capability))
            assertEquals(activity.getString(R.string.screen_alias_title), text(activity, R.id.screenTitle))
            assertAction(activity, R.string.action_submit_registration)
            assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.aliasInputLayout).visibility)
            assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.registrationPasswordLayout).visibility)
            assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.capabilityCard).visibility)
            assertTrue(activity.findViewById<View>(R.id.aliasInput).isEnabled)
            assertTrue(activity.findViewById<View>(R.id.registrationPasswordInput).isEnabled)
            assertEquals(if (capability == UwbSupportStatus.Checking) View.VISIBLE else View.GONE,
                activity.findViewById<View>(R.id.progressIndicator).visibility)
            render(activity, details.copy(capability = capability, connection = ConnectionState.Authenticating))
            assertEquals(activity.getString(R.string.screen_alias_title), text(activity, R.id.screenTitle))
            assertEquals(View.GONE, activity.findViewById<View>(R.id.aliasInputLayout).visibility)
            assertEquals(View.GONE, activity.findViewById<View>(R.id.primaryButton).visibility)
        }
        render(activity, details)
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.registrationPasswordLayout).visibility)
        for (step in listOf(RegistrationStep.VERIFYING_PASSWORD, RegistrationStep.REGISTERING)) {
            render(activity, details.copy(busy = true, registrationProgress = step))
            assertEquals(View.GONE, activity.findViewById<View>(R.id.aliasInputLayout).visibility)
            assertEquals(View.GONE, activity.findViewById<View>(R.id.registrationPasswordLayout).visibility)
            assertFalse(activity.findViewById<View>(R.id.aliasInput).isEnabled)
            assertFalse(activity.findViewById<View>(R.id.registrationPasswordInput).isEnabled)
            assertEquals(View.GONE, activity.findViewById<View>(R.id.primaryButton).visibility)
            assertEquals(View.GONE, activity.findViewById<View>(R.id.connectionSummaryCard).visibility)
            assertTrue(text(activity, R.id.registrationSummaryText).contains("Test phone"))
        }
        render(activity, details.copy(notice = com.astrix.rangelink.ui.UiNotice.REGISTRATION_WINDOW_EXPIRED))
        assertAction(activity, R.string.action_try_again)
        assertEquals("Test phone", text(activity, R.id.aliasInput))
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.registrationPasswordLayout).visibility)
    }

    @Test
    fun linkedPhoneKeepsUwbFailureAndRecoveryActionVisible() = withActivity { activity ->
        render(activity, MainUiState(screen = AppScreen.HOME,
            capability = UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE),
            registration = RegistrationState.Approved("Phone", "abcdef", 1L),
            connection = ConnectionState.Ready))
        assertEquals(activity.getString(R.string.screen_home_title), text(activity, R.id.screenTitle))
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.capabilityCard).visibility)
        val retry = activity.findViewById<TextView>(R.id.refreshCapabilityButton)
        assertEquals(View.VISIBLE, retry.visibility)
        assertTrue(retry.isEnabled)
        assertEquals(activity.getString(R.string.action_retry_uwb), retry.text.toString())
        assertEquals(View.GONE, activity.findViewById<View>(R.id.aliasInputLayout).visibility)
        assertEquals(activity.getString(R.string.distance_unavailable), text(activity, R.id.distanceText))
    }

    @Test
    fun inlineCapabilityOnlyOffersAnActionWhenUserInterventionIsNeeded() = withActivity { activity ->
        val base = MainUiState(screen = AppScreen.ALIAS_REGISTRATION, connection = ConnectionState.Ready)
        val cases = listOf(
            UwbSupportStatus.Checking to null,
            UwbSupportStatus.NotPresent to null,
            supportedUwb() to null,
            UwbSupportStatus.PermissionRequired to R.string.action_enable_uwb,
            UwbSupportStatus.Disabled to R.string.action_wireless_settings,
            UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE) to R.string.action_retry_uwb,
            UwbSupportStatus.EvaluationFailed(CapabilityFailure.SECURITY_ERROR) to R.string.action_app_permissions,
        )
        for ((status, action) in cases) {
            render(activity, base.copy(capability = status))
            assertEquals(activity.getString(R.string.screen_alias_title), text(activity, R.id.screenTitle))
            assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.capabilityCard).visibility)
            val button = activity.findViewById<TextView>(R.id.refreshCapabilityButton)
            assertEquals(if (action == null) View.GONE else View.VISIBLE, button.visibility)
            if (action != null) {
                assertTrue(button.isEnabled)
                assertEquals(activity.getString(action), button.text.toString())
            }
            assertAction(activity, R.string.action_submit_registration)
        }
    }

    @Test
    fun failedBoardConnectionKeepsRegistrationPageAndRetryAction() = withActivity { activity ->
        render(activity, MainUiState(screen = AppScreen.ALIAS_REGISTRATION,
            connection = ConnectionState.Unavailable(com.astrix.rangelink.domain.ConnectionUnavailableReason.NO_BOARD_SELECTED),
            capability = UwbSupportStatus.PermissionRequired,
            notice = com.astrix.rangelink.ui.UiNotice.ASSOCIATION_TIMEOUT))
        assertEquals(activity.getString(R.string.screen_alias_title), text(activity, R.id.screenTitle))
        assertAction(activity, R.string.action_try_again)
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.noticeText).visibility)
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.capabilityCard).visibility)
    }

    @Test
    fun captureRegistrationStages() {
        val instrumentation = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation()
        val base = MainUiState(screen = AppScreen.ALIAS_REGISTRATION,
            capability = UwbSupportStatus.NotPresent, aliasDraft = "My phone")
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val stages = listOf(
                "connect" to base,
                "uwb-unavailable" to base.copy(connection = ConnectionState.Ready,
                    capability = UwbSupportStatus.EvaluationFailed(CapabilityFailure.SERVICE_UNAVAILABLE)),
                "details" to base.copy(connection = ConnectionState.Ready, capability = supportedUwb()),
                "checking" to base.copy(connection = ConnectionState.Ready, capability = UwbSupportStatus.Checking),
                "permission" to base.copy(connection = ConnectionState.Ready, capability = UwbSupportStatus.PermissionRequired),
                "progress" to base.copy(connection = ConnectionState.Ready, busy = true,
                    registrationProgress = RegistrationStep.REGISTERING),
                "relink-preparing" to base.copy(registration = RegistrationState.Revoked("My phone", 1L),
                    connection = ConnectionState.RevokedTerminal, recovery = RecoveryState.RevokedTerminal,
                    relinkingAfterRemoval = true, busy = true),
                "relink-details" to base.copy(connection = ConnectionState.Ready,
                    hasRememberedBoard = true, relinkingAfterRemoval = true),
            )
            for ((name, state) in stages) {
                val drawn = java.util.concurrent.CountDownLatch(1)
                scenario.onActivity { activity ->
                    render(activity, state)
                    val root = activity.findViewById<View>(android.R.id.content)
                    root.postOnAnimation { root.postOnAnimation { drawn.countDown() } }
                }
                assertTrue(drawn.await(5, java.util.concurrent.TimeUnit.SECONDS))
                instrumentation.waitForIdleSync()
                // Surface composition can trail the View tree by a frame on the physical phone.
                android.os.SystemClock.sleep(350)
                val bitmap = requireNotNull(instrumentation.uiAutomation.takeScreenshot())
                // Shell-owned QA output survives orchestrator clearing the test app.
                val pipes = instrumentation.uiAutomation.executeShellCommandRw(
                    "dd of=/data/local/tmp/rangelink-registration-$name.png",
                )
                android.os.ParcelFileDescriptor.AutoCloseOutputStream(pipes[1]).use {
                    bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it)
                }
                android.os.ParcelFileDescriptor.AutoCloseInputStream(pipes[0]).use { it.readBytes() }
                bitmap.recycle()
            }
        }
    }

    private fun supportedUwb() = UwbSupportStatus.ProductionCapable(com.astrix.rangelink.domain.ProductionUwbProfile(
            com.astrix.rangelink.domain.SemanticRangingProfile.PROVISIONED_UNICAST_DS_TWR,
            16, requireNotNull(com.astrix.rangelink.domain.OpaqueUwbAddress.from(byteArrayOf(1, 2))),
            setOf(9), 2, setOf(1), 100, false))

    private fun withActivity(block: (MainActivity) -> Unit) {
        ActivityScenario.launch(MainActivity::class.java).use { scenario -> scenario.onActivity(block) }
    }

    private fun render(activity: MainActivity, state: MainUiState) {
        // Keep fixture state injection in the test APK; production has no test intent or override.
        // Match the source StateFlow too: setText invokes the real alias TextWatcher synchronously.
        val model = MainActivity::class.java.getDeclaredMethod("getViewModel").apply {
            isAccessible = true
        }.invoke(activity)
        (model as com.astrix.rangelink.ui.MainViewModel).onUiHidden()
        val stateField = com.astrix.rangelink.ui.MainViewModel::class.java.getDeclaredField("mutableUiState")
            .apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        val states = stateField.get(model) as kotlinx.coroutines.flow.MutableStateFlow<MainUiState>
        states.value = state
        MainActivity::class.java.getDeclaredMethod("render", MainUiState::class.java).apply {
            isAccessible = true
        }.invoke(activity, state)
    }

    private fun text(activity: MainActivity, id: Int) = activity.findViewById<TextView>(id).text.toString()

    private fun assertAction(activity: MainActivity, stringId: Int) {
        val button = activity.findViewById<TextView>(R.id.primaryButton)
        assertEquals(View.VISIBLE, button.visibility)
        assertTrue(button.isEnabled)
        assertEquals(activity.getString(stringId), button.text.toString())
        assertEquals(button.text.toString(), button.contentDescription.toString())
    }
}
