package com.astrix.rangelink

import android.app.Activity
import android.app.Application
import android.os.Bundle
import androidx.test.core.app.ApplicationProvider
import com.astrix.rangelink.ui.MainViewModel
import org.junit.rules.ExternalResource

/** View fixtures must not open a real board chooser; automatic discovery is covered by ViewModel tests. */
class RegistrationUiTestRule : ExternalResource() {
    private val app get() = ApplicationProvider.getApplicationContext<Application>()
    private val callbacks = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityCreated(activity: Activity, state: Bundle?) {
            if (activity !is MainActivity) return
            val model = MainActivity::class.java.getDeclaredMethod("getViewModel").apply {
                isAccessible = true
            }.invoke(activity) as MainViewModel
            MainViewModel::class.java.getDeclaredField("initialConnectionAttempted").apply {
                isAccessible = true
            }.setBoolean(model, true)
        }
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityResumed(activity: Activity) = Unit
        override fun onActivityPaused(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
        override fun onActivityDestroyed(activity: Activity) = Unit
    }
    override fun before() { app.registerActivityLifecycleCallbacks(callbacks) }
    override fun after() { app.unregisterActivityLifecycleCallbacks(callbacks) }
}
