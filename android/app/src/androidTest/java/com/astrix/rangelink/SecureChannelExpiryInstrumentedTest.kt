package com.astrix.rangelink

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.astrix.rangelink.protocolv2.CborValue
import com.astrix.rangelink.secure.SecureBoardChannel
import com.astrix.rangelink.security.DeviceIdentityStore
import com.astrix.rangelink.security.PublicDeviceIdentity
import com.astrix.rangelink.transport.BleV2GattClient
import java.security.SecureRandom
import java.util.concurrent.ConcurrentLinkedQueue
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Exercises real channel expiry with a disconnected, test-local GATT client; no stored data changes. */
@RunWith(AndroidJUnit4::class)
class SecureChannelExpiryInstrumentedTest {
    @Test
    fun expiryCancelsStatusConsumerWithoutCrashingItsService() = runBlocking {
        val failures = ConcurrentLinkedQueue<Throwable>()
        val handler = CoroutineExceptionHandler { _, error -> failures.add(error) }
        val collector = CoroutineScope(SupervisorJob() + Dispatchers.Default + handler)
        val service = CoroutineScope(SupervisorJob() + Dispatchers.Default + handler)
        val identity = object : DeviceIdentityStore {
            override suspend fun loadOrCreate(): PublicDeviceIdentity = error("No identity access")
            override suspend fun sign(message: ByteArray): ByteArray = error("No signing")
        }
        val channel = SecureBoardChannel(
            gatt = BleV2GattClient(ApplicationProvider.getApplicationContext<Context>()),
            inbox = Channel(8), collectorScope = collector, identityStore = identity,
            deviceId = ByteArray(16), capabilities = CborValue.MapValue.of(),
            productionRangingSupported = false, connectionId = ByteArray(4),
            clientWriteKey = ByteArray(32), serverWriteKey = ByteArray(32),
            channelBinding = ByteArray(32),
            secureChannelExpiresAtEpochMillis = System.currentTimeMillis() + 50,
            clock = System::currentTimeMillis, secureRandom = SecureRandom(),
        )
        try {
            val consumer = service.launch(start = CoroutineStart.UNDISPATCHED) {
                channel.registrationStatusUpdates.collect { error("No status expected") }
            }
            withTimeout(3_000) { consumer.join() }
            assertTrue("Expiry must cancel the obsolete consumer", consumer.isCancelled)
            assertTrue("No uncaught exception may escape expiry", failures.isEmpty())
            var stillUsable = false
            service.launch { stillUsable = true }.join()
            assertTrue("The service must remain available for reconnection", stillUsable)
        } finally {
            channel.close()
            collector.cancel()
            service.cancel()
        }
    }
}
