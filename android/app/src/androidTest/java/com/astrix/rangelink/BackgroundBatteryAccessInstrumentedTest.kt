package com.astrix.rangelink

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Canvas
import android.provider.Settings
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.astrix.rangelink.databinding.ActivityMainBinding
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.domain.UwbSupportStatus
import com.astrix.rangelink.recovery.BackgroundBatteryAccess
import com.astrix.rangelink.recovery.BackgroundBatteryState
import com.astrix.rangelink.ui.AppScreen
import com.astrix.rangelink.ui.MainUiState
import com.astrix.rangelink.ui.MainViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.File
import java.util.Locale
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BackgroundBatteryAccessInstrumentedTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val preferences = context.getSharedPreferences("test_background_battery_setup", Context.MODE_PRIVATE)
    private fun access() = BackgroundBatteryAccess(context, preferences)

    @get:Rule val registrationUi = RegistrationUiTestRule()
    @Before fun before() { preferences.edit().clear().commit() }
    @After fun after() { preferences.edit().clear().commit() }

    @Test fun newRegistrationOnlyOffersSetupWhenAccessNeedsAttention() {
        for (state in BackgroundBatteryState.entries) {
            assertFalse(access().shouldOfferSetup(false, state))
        }
        assertFalse(access().shouldOfferSetup(true, BackgroundBatteryState.EXEMPT))
        assertFalse(access().shouldOfferSetup(true, BackgroundBatteryState.UNKNOWN))
        assertTrue(access().shouldOfferSetup(true, BackgroundBatteryState.OPTIMIZED))
        assertTrue(access().shouldOfferSetup(true, BackgroundBatteryState.RESTRICTED))
    }

    @Test fun decliningIsRememberedAcrossRecreationButManualSettingsRemainAvailable() {
        access().recordPromptShown()
        val recreated = access()
        assertFalse(recreated.shouldOfferSetup(true, BackgroundBatteryState.OPTIMIZED))
        assertFalse(recreated.shouldOfferSetup(true, BackgroundBatteryState.RESTRICTED))
        var opened = false
        assertTrue(recreated.openSettings { opened = true })
        assertTrue(opened)
    }

    @Test fun batterySettingsTargetOnlyThisPackageAndNeverAssumeAGrant() {
        val intents = mutableListOf<Intent>()
        assertTrue(access().openSettings { intents += it })
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, intents.single().action)
        assertEquals("package:${context.packageName}", intents.single().data.toString())
        // An opened or cancelled Settings activity is not an exemption stored by the app.
        assertTrue(preferences.all.isEmpty())
        assertTrue(access().shouldOfferSetup(true, BackgroundBatteryState.OPTIMIZED))
    }

    @Test fun batterySetupDoesNotRequestDirectExemptionOrSettingsWritePermissions() {
        val requested = context.packageManager.getPackageInfo(context.packageName,
            android.content.pm.PackageManager.GET_PERMISSIONS).requestedPermissions.orEmpty()
        assertFalse(android.Manifest.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS in requested)
        assertFalse(android.Manifest.permission.WRITE_SETTINGS in requested)
        assertFalse(android.Manifest.permission.WRITE_SECURE_SETTINGS in requested)
    }

    @Test fun missingAppDetailsFallsBackToStandardOptimizationSettings() {
        val actions = mutableListOf<String?>()
        assertTrue(access().openSettings {
            actions += it.action
            if (actions.size == 1) throw ActivityNotFoundException()
        })
        assertEquals(listOf(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS), actions)
    }

    @Test fun deniedOrMissingSettingsDoNotCrashOrChangeTheRecordedState() {
        var attempts = 0
        assertFalse(access().openSettings {
            attempts++
            if (attempts == 1) throw SecurityException() else throw ActivityNotFoundException()
        })
        assertEquals(2, attempts)
        assertTrue(preferences.all.isEmpty())
    }

    @Test fun registrationAndRevocationDoNotShowBatterySetupButApprovedHomeDoes() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val base = MainUiState(screen = AppScreen.ALIAS_REGISTRATION, capability = UwbSupportStatus.NotPresent)
                render(activity, base)
                assertEquals(View.GONE, activity.findViewById<View>(R.id.backgroundBatteryCard).visibility)
                render(activity, base.copy(screen = AppScreen.HOME,
                    registration = RegistrationState.Approved("Phone", "fingerprint", 1L)))
                assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.backgroundBatteryCard).visibility)
                assertTrue(activity.findViewById<TextView>(R.id.backgroundBatteryText).text.isNotBlank())
                assertTrue(activity.findViewById<View>(R.id.backgroundBatteryButton).isEnabled)
                render(activity, base.copy(registration = RegistrationState.Revoked("Phone", 1L)))
                assertEquals(View.GONE, activity.findViewById<View>(R.id.backgroundBatteryCard).visibility)
            }
        }
    }

    @Test fun automaticExplanationWaitsForReadyRegistrationAndDoesNotRepeatAfterDismissal() {
        org.junit.Assume.assumeTrue(access().currentState().needsAttention)
        val setupPreferences = context.getSharedPreferences("background_battery_setup", Context.MODE_PRIVATE)
        setupPreferences.edit().clear().commit()
        val ready = MainUiState(screen = AppScreen.HOME,
            registration = RegistrationState.Approved("Phone", "fingerprint", 1L),
            capability = UwbSupportStatus.ProductionCapable(com.astrix.rangelink.domain.ProductionUwbProfile(
                com.astrix.rangelink.domain.SemanticRangingProfile.PROVISIONED_UNICAST_DS_TWR,
                16, requireNotNull(com.astrix.rangelink.domain.OpaqueUwbAddress.from(byteArrayOf(1, 2))),
                setOf(9), 2, setOf(1), 100, false)))
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        try {
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                scenario.onActivity { render(it, ready.copy(capability = UwbSupportStatus.PermissionRequired)) }
                instrumentation.waitForIdleSync()
                scenario.onActivity { assertNull(dialog(it)); render(it, ready) }
                instrumentation.waitForIdleSync()
                scenario.onActivity { activity ->
                    val prompt = requireNotNull(dialog(activity))
                    assertTrue(prompt.isShowing)
                    prompt.getButton(android.content.DialogInterface.BUTTON_NEGATIVE).performClick()
                }
                instrumentation.waitForIdleSync()
                scenario.onActivity { assertNull(dialog(it)) }
                scenario.recreate()
                scenario.onActivity { render(it, ready) }
                instrumentation.waitForIdleSync()
                scenario.onActivity {
                    assertNull(dialog(it))
                    assertEquals(View.VISIBLE, it.findViewById<View>(R.id.backgroundBatteryCard).visibility)
                }
            }
        } finally { setupPreferences.edit().clear().commit() }
    }

    @Test fun batteryCardWrapsAtLargeFontInBothLanguagesAndThemes() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        instrumentation.runOnMainSync {
            for ((language, night) in listOf("en" to false, "ko" to true)) {
                for (widthDp in listOf(375, 667)) {
                    val configuration = Configuration(context.resources.configuration).apply {
                        setLocale(Locale.forLanguageTag(language))
                        fontScale = 2f
                        uiMode = (uiMode and Configuration.UI_MODE_NIGHT_MASK.inv()) or
                            if (night) Configuration.UI_MODE_NIGHT_YES else Configuration.UI_MODE_NIGHT_NO
                    }
                    val themed = ContextThemeWrapper(context.createConfigurationContext(configuration), R.style.AppTheme)
                    val binding = ActivityMainBinding.inflate(LayoutInflater.from(themed))
                    val card = binding.backgroundBatteryCard
                    card.visibility = View.VISIBLE
                    binding.backgroundBatteryText.setText(R.string.background_battery_restricted)
                    val density = themed.resources.displayMetrics.density
                    val width = ((widthDp - 48) * density).toInt()
                    card.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
                        View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
                    card.layout(0, 0, width, card.measuredHeight)
                    assertTrue(binding.backgroundBatteryButton.height >= (48 * density).toInt())
                    for (view in listOf(binding.backgroundBatteryText, binding.backgroundBatteryButton)) {
                        val layout = requireNotNull(view.layout)
                        assertEquals(0, layout.getEllipsisCount(layout.lineCount - 1))
                        assertEquals(view.text.length, layout.getLineEnd(layout.lineCount - 1))
                    }
                    val bitmap = Bitmap.createBitmap(width, card.height, Bitmap.Config.ARGB_8888)
                    card.draw(Canvas(bitmap))
                    val folder = File(context.getExternalFilesDir(null), "battery-ui").apply { mkdirs() }
                    File(folder, "card-$language-$widthDp.png").outputStream().use {
                        bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)
                    }
                    bitmap.recycle()
                }
            }
        }
    }

    private fun dialog(activity: MainActivity) = MainActivity::class.java.getDeclaredField("batterySetupDialog")
        .apply { isAccessible = true }.get(activity) as? androidx.appcompat.app.AlertDialog

    private fun render(activity: MainActivity, state: MainUiState) {
        // Test-APK-only view fixture; production has no registration or permission override.
        val model = MainActivity::class.java.getDeclaredMethod("getViewModel")
            .apply { isAccessible = true }.invoke(activity) as MainViewModel
        model.onUiHidden()
        @Suppress("UNCHECKED_CAST")
        val states = MainViewModel::class.java.getDeclaredField("mutableUiState")
            .apply { isAccessible = true }.get(model) as MutableStateFlow<MainUiState>
        states.value = state
        MainActivity::class.java.getDeclaredMethod("render", MainUiState::class.java)
            .apply { isAccessible = true }.invoke(activity, state)
    }
}
