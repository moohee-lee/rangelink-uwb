package com.astrix.rangelink.recovery

import android.app.ActivityManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import androidx.core.content.edit

/** Current public Android signals, not a claim about Samsung's sleeping-app list. */
internal enum class BackgroundBatteryState {
    RESTRICTED, OPTIMIZED, EXEMPT, UNKNOWN;

    val needsAttention: Boolean get() = this == RESTRICTED || this == OPTIMIZED
}

internal fun backgroundBatteryState(
    backgroundRestricted: Boolean?,
    ignoringOptimizations: Boolean?,
): BackgroundBatteryState = when {
    backgroundRestricted == true -> BackgroundBatteryState.RESTRICTED
    backgroundRestricted == null || ignoringOptimizations == null -> BackgroundBatteryState.UNKNOWN
    ignoringOptimizations -> BackgroundBatteryState.EXEMPT
    else -> BackgroundBatteryState.OPTIMIZED
}

internal class BackgroundBatteryAccess(
    context: Context,
    private val preferences: SharedPreferences = context.getSharedPreferences(
        "background_battery_setup", Context.MODE_PRIVATE,
    ),
) {
    private val appContext = context.applicationContext

    fun currentState(): BackgroundBatteryState = backgroundBatteryState(
        runCatching {
            appContext.getSystemService(ActivityManager::class.java)?.isBackgroundRestricted
        }.getOrNull(),
        runCatching {
            appContext.getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(appContext.packageName)
        }.getOrNull(),
    )

    fun shouldOfferSetup(readyRegisteredHome: Boolean, state: BackgroundBatteryState): Boolean =
        readyRegisteredHome && state.needsAttention && !preferences.getBoolean(PROMPT_SHOWN, false)

    fun recordPromptShown() {
        preferences.edit { putBoolean(PROMPT_SHOWN, true) }
    }

    /** Launching/returning from Settings never grants or persists an exemption in app state. */
    fun openSettings(launch: (Intent) -> Unit): Boolean {
        val packageUri = Uri.fromParts("package", appContext.packageName, null)
        // A user-imposed background restriction is separate from the Doze allowlist.
        // Let the user select Battery > Unrestricted in their app's system settings.
        // No direct-exemption permission or private OEM component is required.
        val intents = listOf(
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageUri),
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
        )
        for (intent in intents) {
            try {
                launch(intent)
                return true
            } catch (_: ActivityNotFoundException) {
                // OEM Settings may omit an app-details activity.
            } catch (_: SecurityException) {
                // Fall back to the user-managed settings screen without bypassing the denial.
            }
        }
        return false
    }

    private companion object {
        const val PROMPT_SHOWN = "setup_prompt_shown_v1"
    }
}
