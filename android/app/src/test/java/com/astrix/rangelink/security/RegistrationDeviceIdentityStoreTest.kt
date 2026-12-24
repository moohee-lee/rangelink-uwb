package com.astrix.rangelink.security

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class RegistrationDeviceIdentityStoreTest {
    @Test
    fun renewalSelectsOnlyThatBoardAndOpenChannelsKeepTheirOriginalIdentity() = runTest {
        var selected: String? = null
        var creations = 0
        val stores = RegistrationDeviceIdentityStore({ selected }) {
            val marker = ++creations
            object : DeviceIdentityStore {
                override suspend fun loadOrCreate() = PublicDeviceIdentity(
                    InstallationId.from(ByteArray(16) { marker.toByte() }), byteArrayOf(marker.toByte()),
                )
                override suspend fun sign(message: ByteArray) = byteArrayOf(marker.toByte())
            }
        }
        val existingChannel = stores.snapshot()
        val existingIdentity = existingChannel.loadOrCreate()
        selected = "renewed-board-a"
        val renewedIdentity = stores.loadOrCreate()
        assertNotEquals(existingIdentity.installationId, renewedIdentity.installationId)
        assertEquals(1, existingChannel.sign(byteArrayOf(1)).single().toInt())
        assertEquals(2, stores.sign(byteArrayOf(1)).single().toInt())
        selected = null // An unchanged board still selects the legacy installation identity.
        assertEquals(existingIdentity.installationId, stores.loadOrCreate().installationId)
        selected = "renewed-board-a"
        assertEquals(renewedIdentity.installationId, stores.loadOrCreate().installationId)
        assertEquals(2, creations)
    }

    @Test
    fun inactiveNamespacesArePrunedWithoutChangingTheCurrentSelection() = runTest {
        var selected: String? = null
        var creations = 0
        val stores = RegistrationDeviceIdentityStore({ selected }) {
            val marker = ++creations
            object : DeviceIdentityStore {
                override suspend fun loadOrCreate() = PublicDeviceIdentity(
                    InstallationId.from(ByteArray(16) { marker.toByte() }), byteArrayOf(marker.toByte()),
                )
                override suspend fun sign(message: ByteArray) = byteArrayOf(marker.toByte())
            }
        }

        selected = "active-board"
        val active = stores.snapshot()
        selected = "stale-board"
        stores.snapshot()
        selected = "active-board"
        stores.pruneNamespaces(setOf("active-board", null))

        assertEquals(1, active.sign(byteArrayOf(1)).single().toInt())
        selected = "stale-board"
        assertEquals(3, stores.sign(byteArrayOf(1)).single().toInt())
        assertEquals(3, creations)
    }
}
