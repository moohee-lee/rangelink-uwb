package com.astrix.rangelink.diagnostics

import android.content.Context
import android.content.Intent
import com.astrix.rangelink.legacy.LegacyDiagnosticActivity

object FlavorDiagnosticEntryPoint {
    const val isAvailable: Boolean = true

    fun launch(context: Context) {
        context.startActivity(Intent(context, LegacyDiagnosticActivity::class.java))
    }
}
