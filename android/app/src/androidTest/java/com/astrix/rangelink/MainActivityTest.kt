package com.astrix.rangelink

import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.action.ViewActions.typeText
import androidx.test.espresso.action.ViewActions.scrollTo
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MainActivityTest {
    @get:org.junit.Rule val registrationUi = RegistrationUiTestRule()
    @Test
    fun launcherRendersPhoneRegistrationAndInlineCapability() {
        ActivityScenario.launch(MainActivity::class.java).use {
            onView(withId(R.id.toolbar)).check(matches(isDisplayed()))
            onView(withText(R.string.screen_alias_title)).check(matches(isDisplayed()))
            onView(withId(R.id.capabilityCard)).check(matches(isDisplayed()))
            onView(withId(R.id.primaryButton)).check(matches(isDisplayed()))
        }
    }

    @Test
    fun trustedFingerprintDraftSurvivesActivityRecreation() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            onView(withText(R.string.screen_alias_title)).check(matches(isDisplayed()))
            onView(withId(R.id.secondaryButton)).perform(scrollTo(), click())
            val fingerprint = "ab".repeat(32)
            onView(withId(R.id.boardFingerprintInput)).perform(scrollTo(), typeText(fingerprint))
            scenario.recreate()
            onView(withId(R.id.boardFingerprintInput)).check(matches(withText(fingerprint)))
        }
    }
}
