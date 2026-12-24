package com.astrix.rangelink.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceIdentityValueTest {
    @Test
    fun identityStringRepresentationsNeverContainFullValues() {
        val installationBytes = ByteArray(16) { it.toByte() }
        val installationId = InstallationId.from(installationBytes)
        val identity = PublicDeviceIdentity(
            installationId = installationId,
            signingPublicKey = byteArrayOf(1, 2, 3, 4),
        )

        assertTrue(installationId.toString().contains("redacted"))
        assertTrue(identity.toString().contains("redacted"))
        assertFalse(installationId.toString().contains("00010203"))
        assertFalse(identity.toString().contains("1, 2, 3, 4"))
    }

    @Test
    fun returnedArraysAreDefensiveCopies() {
        val source = ByteArray(16) { it.toByte() }
        val installationId = InstallationId.from(source)
        source.fill(99)
        assertFalse(installationId.copyBytes().contentEquals(source))

        val firstCopy = installationId.copyBytes()
        firstCopy.fill(88)
        assertFalse(firstCopy.contentEquals(installationId.copyBytes()))
    }
}
