package com.astrix.rangelink.legacy

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import java.util.UUID

@SuppressLint("MissingPermission")
class LegacyV1BleOobClient(
    context: Context,
    private val onStatus: (String) -> Unit,
    private val onTelemetry: (LegacyV1OobProtocol.Telemetry) -> Unit,
) {
    companion object {
        val SERVICE_UUID: UUID = UUID.fromString("7a0a0001-7e6d-4f42-9a39-54b83f134001")
        val BOARD_INFO_UUID: UUID = UUID.fromString("7a0a0002-7e6d-4f42-9a39-54b83f134001")
        val SESSION_UUID: UUID = UUID.fromString("7a0a0003-7e6d-4f42-9a39-54b83f134001")
        val COMMAND_UUID: UUID = UUID.fromString("7a0a0004-7e6d-4f42-9a39-54b83f134001")
        val TELEMETRY_UUID: UUID = UUID.fromString("7a0a0005-7e6d-4f42-9a39-54b83f134001")
        val CCC_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }

    private val bluetoothManager = context.getSystemService(BluetoothManager::class.java)
    private val adapter = requireNotNull(bluetoothManager.adapter) { "Bluetooth is unavailable" }
    private val appContext = context.applicationContext

    private var gatt: BluetoothGatt? = null
    private var boardInfoCharacteristic: BluetoothGattCharacteristic? = null
    private var sessionCharacteristic: BluetoothGattCharacteristic? = null
    private var commandCharacteristic: BluetoothGattCharacteristic? = null
    private var telemetryCharacteristic: BluetoothGattCharacteristic? = null
    private var scanResult = CompletableDeferred<ScanResult>()
    private var boardInfoResult = CompletableDeferred<LegacyV1OobProtocol.BoardInfo>()
    private var pendingWrite: CompletableDeferred<Unit>? = null
    private val writeMutex = Mutex()

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            if (!scanResult.isCompleted) scanResult.complete(result)
        }

        override fun onScanFailed(errorCode: Int) {
            if (!scanResult.isCompleted) {
                scanResult.completeExceptionally(
                    IllegalStateException("Legacy BLE scan failed: $errorCode"),
                )
            }
        }
    }

    private val gattCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                failPending(IllegalStateException("Legacy GATT connection failed: $status"))
                return
            }
            when (newState) {
                BluetoothProfile.STATE_CONNECTED -> {
                    onStatus("Legacy BLE connected; negotiating MTU")
                    if (!gatt.requestMtu(64)) gatt.discoverServices()
                }
                BluetoothProfile.STATE_DISCONNECTED -> {
                    failPending(IllegalStateException("Legacy BLE disconnected"))
                    onStatus("Legacy BLE disconnected")
                }
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            onStatus("Legacy BLE MTU=$mtu; discovering services")
            gatt.discoverServices()
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                boardInfoResult.completeExceptionally(
                    IllegalStateException("Legacy service discovery failed: $status"),
                )
                return
            }
            val service = gatt.getService(SERVICE_UUID)
            if (service == null) {
                boardInfoResult.completeExceptionally(
                    IllegalStateException("Legacy interoperability service not found"),
                )
                return
            }
            boardInfoCharacteristic = service.getCharacteristic(BOARD_INFO_UUID)
            sessionCharacteristic = service.getCharacteristic(SESSION_UUID)
            commandCharacteristic = service.getCharacteristic(COMMAND_UUID)
            telemetryCharacteristic = service.getCharacteristic(TELEMETRY_UUID)

            val telemetry = telemetryCharacteristic
            val info = boardInfoCharacteristic
            if (telemetry == null || info == null || sessionCharacteristic == null ||
                commandCharacteristic == null
            ) {
                boardInfoResult.completeExceptionally(
                    IllegalStateException("Legacy GATT service is incomplete"),
                )
                return
            }

            gatt.setCharacteristicNotification(telemetry, true)
            val descriptor = telemetry.getDescriptor(CCC_UUID)
            if (descriptor == null) {
                gatt.readCharacteristic(info)
            } else if (!writeNotificationDescriptor(gatt, descriptor)) {
                boardInfoResult.completeExceptionally(
                    IllegalStateException("Could not enable legacy telemetry"),
                )
            }
        }

        override fun onDescriptorWrite(
            gatt: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int,
        ) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                boardInfoCharacteristic?.let(gatt::readCharacteristic)
            } else {
                boardInfoResult.completeExceptionally(
                    IllegalStateException("Legacy descriptor write failed: $status"),
                )
            }
        }

        @Deprecated("Deprecated in API 33")
        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            handleBoardInfoRead(characteristic.uuid, characteristic.value, status)
        }

        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int,
        ) {
            handleBoardInfoRead(characteristic.uuid, value, status)
        }

        @Deprecated("Deprecated in API 33")
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
        ) {
            handleNotification(characteristic.uuid, characteristic.value)
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            handleNotification(characteristic.uuid, value)
        }

        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            val result = pendingWrite ?: return
            pendingWrite = null
            if (status == BluetoothGatt.GATT_SUCCESS) result.complete(Unit)
            else result.completeExceptionally(
                IllegalStateException("Legacy GATT write failed: $status"),
            )
        }

        private fun handleBoardInfoRead(uuid: UUID, value: ByteArray, status: Int) {
            if (uuid != BOARD_INFO_UUID) return
            if (status == BluetoothGatt.GATT_SUCCESS) {
                runCatching { LegacyV1OobProtocol.decodeBoardInfo(value) }
                    .onSuccess(boardInfoResult::complete)
                    .onFailure(boardInfoResult::completeExceptionally)
            } else {
                boardInfoResult.completeExceptionally(
                    IllegalStateException("Legacy board info read failed: $status"),
                )
            }
        }
    }

    private fun handleNotification(uuid: UUID, value: ByteArray) {
        if (uuid != TELEMETRY_UUID) return
        runCatching { LegacyV1OobProtocol.decodeTelemetry(value) }
            .onSuccess(onTelemetry)
            .onFailure { onStatus("Invalid legacy telemetry") }
    }

    suspend fun connect(): LegacyV1OobProtocol.BoardInfo = withTimeout(15_000) {
        disconnect()
        scanResult = CompletableDeferred()
        boardInfoResult = CompletableDeferred()
        onStatus("Scanning for the legacy interoperability service")
        val scanner = requireNotNull(adapter.bluetoothLeScanner) {
            "BLE scanner is unavailable"
        }
        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE_UUID)).build()
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        try {
            scanner.startScan(listOf(filter), settings, scanCallback)
            val result = scanResult.await()
            onStatus("Legacy service found; connecting")
            gatt = result.device.connectGatt(
                appContext,
                false,
                gattCallback,
                BluetoothDevice.TRANSPORT_LE,
            )
            boardInfoResult.await()
        } finally {
            runCatching { scanner.stopScan(scanCallback) }
        }
    }

    suspend fun configureSession(payload: ByteArray) {
        write(requireNotNull(sessionCharacteristic) { "Legacy board is not connected" }, payload)
    }

    suspend fun startRanging() {
        write(
            requireNotNull(commandCharacteristic) { "Legacy board is not connected" },
            byteArrayOf(LegacyV1OobProtocol.COMMAND_START),
        )
    }

    suspend fun stopRanging() {
        commandCharacteristic?.let {
            write(it, byteArrayOf(LegacyV1OobProtocol.COMMAND_STOP))
        }
    }

    private suspend fun write(characteristic: BluetoothGattCharacteristic, value: ByteArray) {
        writeMutex.withLock {
            val currentGatt = requireNotNull(gatt) { "Legacy board is not connected" }
            val result = CompletableDeferred<Unit>()
            pendingWrite = result
            if (!queueWrite(currentGatt, characteristic, value)) {
                pendingWrite = null
                error("Could not queue legacy BLE write")
            }
            try {
                withTimeout(5_000) { result.await() }
            } finally {
                if (pendingWrite === result) pendingWrite = null
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun queueWrite(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ): Boolean = if (Build.VERSION.SDK_INT >= 33) {
        gatt.writeCharacteristic(
            characteristic,
            value,
            BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
        ) == BluetoothStatusCodes.SUCCESS
    } else {
        characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        characteristic.value = value
        gatt.writeCharacteristic(characteristic)
    }

    @Suppress("DEPRECATION")
    private fun writeNotificationDescriptor(
        gatt: BluetoothGatt,
        descriptor: BluetoothGattDescriptor,
    ): Boolean = if (Build.VERSION.SDK_INT >= 33) {
        gatt.writeDescriptor(
            descriptor,
            BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE,
        ) == BluetoothStatusCodes.SUCCESS
    } else {
        descriptor.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
        gatt.writeDescriptor(descriptor)
    }

    private fun failPending(error: Throwable) {
        if (!boardInfoResult.isCompleted) boardInfoResult.completeExceptionally(error)
        pendingWrite?.completeExceptionally(error)
        pendingWrite = null
    }

    fun disconnect() {
        runCatching { adapter.bluetoothLeScanner?.stopScan(scanCallback) }
        failPending(IllegalStateException("Legacy connection closed"))
        gatt?.disconnect()
        gatt?.close()
        gatt = null
        boardInfoCharacteristic = null
        sessionCharacteristic = null
        commandCharacteristic = null
        telemetryCharacteristic = null
    }
}
