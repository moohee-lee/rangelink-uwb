package com.astrix.rangelink

import android.Manifest
import org.junit.Assert.assertArrayEquals
import org.junit.Test

class WifiPermissionPolicyTest {
    @Test
    fun android12AndEarlierRequireLocationForKnownSsidAssociation() {
        assertArrayEquals(
            arrayOf(
                Manifest.permission.ACCESS_COARSE_LOCATION,
                Manifest.permission.ACCESS_FINE_LOCATION,
            ),
            requiredWifiRuntimePermissions(32),
        )
    }

    @Test
    fun android13Through16UseNearbyWifiPermission() {
        assertArrayEquals(
            arrayOf(Manifest.permission.NEARBY_WIFI_DEVICES),
            requiredWifiRuntimePermissions(36),
        )
    }

    @Test
    fun android17AlsoRequiresLocalNetworkPermission() {
        assertArrayEquals(
            arrayOf(
                Manifest.permission.NEARBY_WIFI_DEVICES,
                Manifest.permission.ACCESS_LOCAL_NETWORK,
            ),
            requiredWifiRuntimePermissions(37),
        )
    }
}
