package com.astrix.rangelink.transport

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.content.Context
import android.util.Log
import com.astrix.rangelink.BuildConfig
import java.util.Locale
import android.os.Build
import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import com.astrix.rangelink.protocolv2.BleFragmentCodec
import com.astrix.rangelink.protocolv2.BleFragmentReassembler
import com.astrix.rangelink.protocolv2.ProtocolV2Exception
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/** CDM MacAddress uses lowercase; BluetoothAdapter accepts uppercase hex only. */
internal fun bluetoothGattAddress(address: String): String = address.uppercase(Locale.ROOT)

sealed interface BleGattState {
    data object Disconnected : BleGattState
    data object Connecting : BleGattState
    data object Discovering : BleGattState
    data object EnablingIndications : BleGattState
    data class Ready(val negotiatedMtu: Int) : BleGattState
    data class Failed(val reason: BleGattFailure) : BleGattState
}

enum class BleGattFailure {
    PERMISSION_DENIED,
    ADAPTER_UNAVAILABLE,
    DEVICE_NOT_FOUND,
    CONNECTION_FAILED,
    OPERATION_REJECTED,
    OPERATION_TIMEOUT,
    SERVICE_MISSING,
    CHARACTERISTIC_MISSING,
    INDICATION_SETUP_FAILED,
    MALFORMED_FRAGMENT,
}

sealed interface BleConnectResult {
    data class Connected(val negotiatedMtu: Int) : BleConnectResult
    data class Failed(val reason: BleGattFailure) : BleConnectResult
}

/** Exact bounded, one-transfer fragmenter/reassembler used at the GATT boundary. */
class GattV2FragmentCodec(
    private val clockMillis: () -> Long = System::currentTimeMillis,
) {
    private var reassembler = BleFragmentReassembler(clockMs = clockMillis)

    fun fragment(record: ByteArray, transferId: Long, mtu: Int): List<ByteArray> {
        return BleFragmentCodec.fragment(record, transferId, mtu)
    }

    @Synchronized
    fun accept(fragment: ByteArray): ByteArray? {
        return when (val result = reassembler.accept(fragment)) {
            BleFragmentReassembler.Result.InProgress,
            is BleFragmentReassembler.Result.Aborted,
            -> null
            is BleFragmentReassembler.Result.Complete -> result.record()
        }
    }

    @Synchronized
    fun reset() {
        reassembler.reset()
    }
}

/**
 * A serialized, generation-safe GATT client. It enables both inbound indication paths before any
 * control write and never uses RSSI as a ranging signal.
 */
@SuppressLint("MissingPermission")
class BleV2GattClient(
    context: Context,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val secureRandom: SecureRandom = SecureRandom(),
    private val controlFragmentCodec: GattV2FragmentCodec = GattV2FragmentCodec(),
    private val telemetryFragmentCodec: GattV2FragmentCodec = GattV2FragmentCodec(),
) {
    private val appContext = context.applicationContext
    private val bluetoothManager = appContext.getSystemService(BluetoothManager::class.java)
    private val generationCounter = AtomicLong(0)
    private val operationMutex = Mutex()
    private val mutableState = MutableStateFlow<BleGattState>(BleGattState.Disconnected)
    private val mutableIncoming = MutableSharedFlow<ByteArray>(extraBufferCapacity = 8)

    val state: StateFlow<BleGattState> = mutableState.asStateFlow()
    val incomingRecords: SharedFlow<ByteArray> = mutableIncoming.asSharedFlow()

    @Volatile private var activeGeneration = 0L
    @Volatile private var gatt: BluetoothGatt? = null
    @Volatile private var controlRx: BluetoothGattCharacteristic? = null
    @Volatile private var mtu = MINIMUM_MTU
    @Volatile private var connectedSignal: CompletableDeferred<Int>? = null
    @Volatile private var mtuSignal: CompletableDeferred<Int>? = null
    @Volatile private var servicesSignal: CompletableDeferred<Int>? = null
    @Volatile private var descriptorSignal: CompletableDeferred<Int>? = null
    @Volatile private var writeSignal: CompletableDeferred<Int>? = null

    suspend fun connect(deviceAddress: String): BleConnectResult = operationMutex.withLock {
        withContext(dispatcher) {
            // This is setup for a new generation, not loss of its live link.
            // Publishing Disconnected here can make the service cancel the
            // very connection it just requested.
            closeLocked(publishDisconnected = false)
            mutableState.value = BleGattState.Connecting
            val adapter = bluetoothManager?.adapter
                ?: return@withContext fail(BleGattFailure.ADAPTER_UNAVAILABLE)
            val device = runCatching { adapter.getRemoteDevice(bluetoothGattAddress(deviceAddress)) }.getOrNull()
                ?: return@withContext fail(BleGattFailure.DEVICE_NOT_FOUND)
            val generation = generationCounter.incrementAndGet()
            activeGeneration = generation
            connectedSignal = CompletableDeferred()
            val callback = callbackFor(generation)
            gatt = try {
                device.connectGatt(appContext, false, callback, BluetoothDevice.TRANSPORT_LE)
            } catch (_: SecurityException) {
                return@withContext fail(BleGattFailure.PERMISSION_DENIED)
            }
            if (awaitStatus(connectedSignal) != BluetoothGatt.GATT_SUCCESS) {
                return@withContext fail(BleGattFailure.CONNECTION_FAILED)
            }

            val activeGatt = gatt ?: return@withContext fail(BleGattFailure.CONNECTION_FAILED)
            mtuSignal = CompletableDeferred()
            if (!activeGatt.requestMtu(PREFERRED_MTU)) {
                mtu = MINIMUM_MTU
            } else {
                val mtuStatus = awaitStatus(mtuSignal)
                if (mtuStatus != BluetoothGatt.GATT_SUCCESS) mtu = MINIMUM_MTU
            }

            mutableState.value = BleGattState.Discovering
            servicesSignal = CompletableDeferred()
            if (!activeGatt.discoverServices() ||
                awaitStatus(servicesSignal) != BluetoothGatt.GATT_SUCCESS
            ) return@withContext fail(BleGattFailure.OPERATION_REJECTED)
            val service = activeGatt.getService(SERVICE_UUID)
                ?: return@withContext fail(BleGattFailure.SERVICE_MISSING)
            val rx = service.getCharacteristic(CONTROL_RX_UUID)
                ?: return@withContext fail(BleGattFailure.CHARACTERISTIC_MISSING)
            val tx = service.getCharacteristic(CONTROL_TX_UUID)
                ?: return@withContext fail(BleGattFailure.CHARACTERISTIC_MISSING)
            val telemetry = service.getCharacteristic(TELEMETRY_UUID)
                ?: return@withContext fail(BleGattFailure.CHARACTERISTIC_MISSING)
            controlRx = rx
            mutableState.value = BleGattState.EnablingIndications
            if (!enableUpdates(activeGatt, tx, indicate = true) ||
                !enableUpdates(activeGatt, telemetry, indicate = false)
            ) {
                return@withContext fail(BleGattFailure.INDICATION_SETUP_FAILED)
            }
            mutableState.value = BleGattState.Ready(mtu)
            BleConnectResult.Connected(mtu)
        }
    }

    suspend fun sendRecord(record: ByteArray): Boolean = operationMutex.withLock {
        withContext(dispatcher) {
            val activeGatt = gatt ?: return@withContext false
            val characteristic = controlRx ?: return@withContext false
            if (mutableState.value !is BleGattState.Ready) return@withContext false
            val transferId = secureRandom.nextInt().toLong() and UINT_MASK
            for (fragment in controlFragmentCodec.fragment(record, transferId, mtu)) {
                writeSignal = CompletableDeferred()
                val started = writeCharacteristic(activeGatt, characteristic, fragment)
                if (!started || awaitStatus(writeSignal) != BluetoothGatt.GATT_SUCCESS) {
                    poisonConnection(BleGattFailure.OPERATION_TIMEOUT)
                    return@withContext false
                }
            }
            true
        }
    }

    suspend fun disconnect() = operationMutex.withLock { withContext(dispatcher) { closeLocked() } }

    /** Lifecycle emergency cleanup; callback generation is invalidated before handles are closed. */
    fun closeNow() {
        activeGeneration = generationCounter.incrementAndGet()
        resetFragmentCodecs()
        closeGattOnly()
        mutableState.value = BleGattState.Disconnected
    }

    private suspend fun enableUpdates(
        activeGatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        indicate: Boolean,
    ): Boolean {
        if (!activeGatt.setCharacteristicNotification(characteristic, true)) return false
        val ccc = characteristic.getDescriptor(CLIENT_CHARACTERISTIC_CONFIG) ?: return false
        descriptorSignal = CompletableDeferred()
        val cccValue = if (indicate) {
            BluetoothGattDescriptor.ENABLE_INDICATION_VALUE
        } else {
            BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
        }
        val started = writeDescriptor(activeGatt, ccc, cccValue)
        return started &&
            awaitStatus(descriptorSignal) == BluetoothGatt.GATT_SUCCESS
    }

    private suspend fun awaitStatus(signal: CompletableDeferred<Int>?): Int = try {
        withTimeout(OPERATION_TIMEOUT_MS) { requireNotNull(signal).await() }
    } catch (_: TimeoutCancellationException) {
        BluetoothGatt.GATT_FAILURE
    }

    private fun callbackFor(generation: Long) = object : BluetoothGattCallback() {
        private fun current(callbackGatt: BluetoothGatt): Boolean =
            generation == activeGeneration && callbackGatt === gatt

        override fun onConnectionStateChange(callbackGatt: BluetoothGatt, status: Int, newState: Int) {
            if (!current(callbackGatt)) return
            if (newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS) {
                connectedSignal?.complete(status)
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                if (BuildConfig.INTEGRATION_BUILD) Log.i("RangeLinkBle", "GATT disconnected status=$status")
                connectedSignal?.complete(status.takeUnless { it == BluetoothGatt.GATT_SUCCESS }
                    ?: BluetoothGatt.GATT_FAILURE)
                mutableState.value = BleGattState.Disconnected
            }
        }

        override fun onMtuChanged(callbackGatt: BluetoothGatt, negotiatedMtu: Int, status: Int) {
            if (!current(callbackGatt)) return
            if (status == BluetoothGatt.GATT_SUCCESS) mtu = negotiatedMtu.coerceAtLeast(MINIMUM_MTU)
            mtuSignal?.complete(status)
        }

        override fun onServicesDiscovered(callbackGatt: BluetoothGatt, status: Int) {
            if (current(callbackGatt)) servicesSignal?.complete(status)
        }

        override fun onDescriptorWrite(
            callbackGatt: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int,
        ) {
            if (current(callbackGatt)) descriptorSignal?.complete(status)
        }

        override fun onCharacteristicWrite(
            callbackGatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            if (current(callbackGatt) && characteristic.uuid == CONTROL_RX_UUID) {
                writeSignal?.complete(status)
            }
        }

        override fun onCharacteristicChanged(
            callbackGatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            handleChanged(callbackGatt, characteristic, value)
        }

        @Deprecated("API 31-32 callback")
        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(
            callbackGatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
        ) {
            if (Build.VERSION.SDK_INT < 33) {
                handleChanged(callbackGatt, characteristic, characteristic.value ?: return)
            }
        }

        private fun handleChanged(
            callbackGatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            if (
                !current(callbackGatt) ||
                (characteristic.uuid != CONTROL_TX_UUID && characteristic.uuid != TELEMETRY_UUID)
            ) return
            try {
                val codec = if (characteristic.uuid == CONTROL_TX_UUID) {
                    controlFragmentCodec
                } else {
                    telemetryFragmentCodec
                }
                codec.accept(value.copyOf())?.let { record ->
                    if (!mutableIncoming.tryEmit(record)) {
                        resetFragmentCodecs()
                        activeGeneration = generationCounter.incrementAndGet()
                        mutableState.value = BleGattState.Failed(BleGattFailure.MALFORMED_FRAGMENT)
                        closeGattOnly()
                    }
                }
            } catch (_: ProtocolV2Exception) {
                resetFragmentCodecs()
                activeGeneration = generationCounter.incrementAndGet()
                mutableState.value = BleGattState.Failed(BleGattFailure.MALFORMED_FRAGMENT)
                closeGattOnly()
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun writeCharacteristic(
        activeGatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ): Boolean = if (Build.VERSION.SDK_INT >= 33) {
        activeGatt.writeCharacteristic(
            characteristic,
            value,
            BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
        ) == BluetoothStatusCodes.SUCCESS
    } else {
        characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        characteristic.value = value
        activeGatt.writeCharacteristic(characteristic)
    }

    @Suppress("DEPRECATION")
    private fun writeDescriptor(
        activeGatt: BluetoothGatt,
        descriptor: BluetoothGattDescriptor,
        value: ByteArray,
    ): Boolean = if (Build.VERSION.SDK_INT >= 33) {
        activeGatt.writeDescriptor(descriptor, value) == BluetoothStatusCodes.SUCCESS
    } else {
        descriptor.value = value
        activeGatt.writeDescriptor(descriptor)
    }

    private fun fail(reason: BleGattFailure): BleConnectResult.Failed {
        if (BuildConfig.INTEGRATION_BUILD) Log.i("RangeLinkBle", "GATT failure: ${reason.name}")
        mutableState.value = BleGattState.Failed(reason)
        closeGattOnly()
        return BleConnectResult.Failed(reason)
    }

    private fun poisonConnection(reason: BleGattFailure) {
        activeGeneration = generationCounter.incrementAndGet()
        resetFragmentCodecs()
        mutableState.value = BleGattState.Failed(reason)
        closeGattOnly()
    }

    private fun closeLocked(publishDisconnected: Boolean = true) {
        activeGeneration = generationCounter.incrementAndGet()
        closeGattOnly()
        resetFragmentCodecs()
        if (publishDisconnected) mutableState.value = BleGattState.Disconnected
    }

    private fun resetFragmentCodecs() {
        controlFragmentCodec.reset()
        telemetryFragmentCodec.reset()
    }

    private fun closeGattOnly() {
        runCatching { gatt?.disconnect() }
        runCatching { gatt?.close() }
        gatt = null
        controlRx = null
        connectedSignal = null
        mtuSignal = null
        servicesSignal = null
        descriptorSignal = null
        writeSignal = null
        mtu = MINIMUM_MTU
    }

    private companion object {
        const val MINIMUM_MTU = 23
        const val PREFERRED_MTU = 247
        const val OPERATION_TIMEOUT_MS = 10_000L
        const val UINT_MASK = 0xffff_ffffL
        val SERVICE_UUID: UUID = UUID.fromString(ProductionProtocolV2.SERVICE_UUID)
        val CONTROL_RX_UUID: UUID = UUID.fromString(ProductionProtocolV2.CONTROL_RX_UUID)
        val CONTROL_TX_UUID: UUID = UUID.fromString(ProductionProtocolV2.CONTROL_TX_UUID)
        val TELEMETRY_UUID: UUID = UUID.fromString(ProductionProtocolV2.TELEMETRY_UUID)
        val CLIENT_CHARACTERISTIC_CONFIG: UUID =
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }
}
