buildscript {
    dependencies {
        // AGP 9 uses built-in Kotlin. Declaring KGP here upgrades that compiler
        // without applying the now-incompatible kotlin-android plugin.
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.10")
    }
}

plugins {
    id("com.android.application") version "9.4.0" apply false
}
