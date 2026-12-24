package com.astrix.rangelink

import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothAdapter
import android.bluetooth.le.ScanResult
import android.companion.CompanionDeviceManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.net.MacAddress
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardAssociationStore
import com.astrix.rangelink.transport.BoardFingerprint
import com.astrix.rangelink.transport.AssociationUiResult
import com.astrix.rangelink.transport.CompanionBoardAssociationController
import com.astrix.rangelink.transport.companionSelectedDevice
import com.astrix.rangelink.transport.bluetoothGattAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.Assume.assumeTrue
import org.junit.runner.RunWith

/** Reads system grants and decodes chooser values; never changes app data or grants. */
@RunWith(AndroidJUnit4::class)
class CompanionChooserResultInstrumentedTest {
    @Test
    fun existingSystemGrantIsReusedWithoutChooserOrStoreMutation() {
        assumeTrue(android.os.Build.VERSION.SDK_INT >= 33)
        val context = ApplicationProvider.getApplicationContext<Context>()
        val manager = context.getSystemService(CompanionDeviceManager::class.java)
        val grant = manager.myAssociations.firstOrNull {
            (android.os.Build.VERSION.SDK_INT < 35 || !it.isSelfManaged) && it.deviceMacAddress != null
        }
        assumeTrue(grant != null)
        val fingerprint = requireNotNull(BoardFingerprint.from(ByteArray(32) { 1 }))
        val selected = BoardAssociation(
            requireNotNull(grant).id, grant.deviceMacAddress.toString(), fingerprint,
            ByteArray(16) { 2 }, fingerprint,
        )
        val store = object : BoardAssociationStore {
            override fun load() = selected
            override fun saveUnverified(associationId: Int, deviceAddress: String, expectedFingerprint: BoardFingerprint): BoardAssociation = error("must not replace authenticated association")
            override fun authenticate(boardId: ByteArray, presentedFingerprint: BoardFingerprint): BoardAssociation? = error("no handshake in chooser")
            override fun migrateLegacySystemAssociation(associationId: Int, deviceAddress: String): BoardAssociation? = error("no migration")
            override fun clear(): Unit = error("must not clear")
        }
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            val controller = CompanionBoardAssociationController(context, store)
            controller.requestAssociation(fingerprint)
            val event = requireNotNull(controller.events.value)
            assertNull(event.chooser)
            assertEquals(selected, (event.result as AssociationUiResult.Associated).association)
            assertTrue(store.load().isAuthenticated)
            assertTrue(controller.consumeEvent(event))
            assertFalse(controller.consumeEvent(event))
        }
    }

    @Test
    fun cdmAddressIsCanonicalizedBeforeBluetoothAdapterLookup() {
        val fromCdm = MacAddress.fromString("02:ab:cd:ef:10:20").toString()
        assertFalse(BluetoothAdapter.checkBluetoothAddress(fromCdm))
        val normalized = bluetoothGattAddress(fromCdm)
        assertTrue(BluetoothAdapter.checkBluetoothAddress(normalized))
        val adapter = ApplicationProvider.getApplicationContext<Context>()
            .getSystemService(BluetoothManager::class.java).adapter
        assertEquals(normalized, adapter.getRemoteDevice(normalized).address)
    }

    private fun device() = ApplicationProvider.getApplicationContext<Context>()
        .getSystemService(BluetoothManager::class.java).adapter
        .getRemoteDevice("02:00:00:00:00:01")

    @Suppress("DEPRECATION")
    @Test
    fun bleScanResultReturnsItsDevice() {
        val expected = device()
        val data = Intent().putExtra(
            CompanionDeviceManager.EXTRA_DEVICE, ScanResult(expected, null, -40, 1L),
        )
        assertEquals(expected, companionSelectedDevice(data))
    }

    @Test
    fun classicBluetoothDeviceRemainsSupported() {
        val expected = device()
        assertEquals(expected, companionSelectedDevice(
            Intent().putExtra(CompanionDeviceManager.EXTRA_DEVICE, expected),
        ))
    }

    @Test
    fun missingAndDifferentParcelableDoNotCrash() {
        assertNull(companionSelectedDevice(null))
        assertNull(companionSelectedDevice(Intent()))
        assertNull(companionSelectedDevice(
            Intent().putExtra(CompanionDeviceManager.EXTRA_DEVICE, Bundle()),
        ))
    }
}
