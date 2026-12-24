package com.astrix.rangelink.legacy

import android.annotation.SuppressLint
import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.astrix.rangelink.databinding.ActivityLegacyDiagnosticBinding
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Locale

/** Explicitly selected legacy interoperability screen; excluded from production variants. */
class LegacyDiagnosticActivity : AppCompatActivity() {
    private lateinit var binding: ActivityLegacyDiagnosticBinding
    private lateinit var ble: LegacyV1BleOobClient
    private var uwb: LegacyV1UwbRangingController? = null
    private var boardInfo: LegacyV1OobProtocol.BoardInfo? = null
    private var reverseVendorId = false

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { updateButtons() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityLegacyDiagnosticBinding.inflate(layoutInflater)
        setContentView(binding.root)

        ble = LegacyV1BleOobClient(
            context = this,
            onStatus = ::appendLogFromAnyThread,
            onTelemetry = ::showTelemetryFromAnyThread,
        )
        if (packageManager.hasSystemFeature(UWB_FEATURE_NAME)) {
            uwb = LegacyV1UwbRangingController(this)
        } else {
            appendLog("UWB hardware is not present")
        }

        binding.connectButton.setOnClickListener { connect() }
        binding.startButton.setOnClickListener { startLegacyRanging() }
        binding.stopButton.setOnClickListener { stopLegacyRanging() }
        binding.vendorOrderButton.setOnClickListener {
            reverseVendorId = !reverseVendorId
            updateVendorOrderButton()
        }
        updateVendorOrderButton()
        requestPermissionsIfNeeded()
        updateButtons()
    }

    private fun connect() {
        lifecycleScope.launch {
            runCatching { ble.connect() }
                .onSuccess {
                    boardInfo = it
                    binding.boardText.text = getString(
                        com.astrix.rangelink.R.string.legacy_board_connected,
                        it.addressText,
                        it.channel,
                        it.preambleIndex,
                    )
                }
                .onFailure { appendLog("Connection failed: ${it.javaClass.simpleName}") }
            updateButtons()
        }
    }

    private fun startLegacyRanging() {
        val board = boardInfo ?: return
        binding.startButton.isEnabled = false
        lifecycleScope.launch {
            runCatching {
                val controller = requireNotNull(uwb) { "UWB hardware is not present" }
                val prepared = controller.prepare()
                require(prepared.localAddress.size == 2) {
                    "Legacy fixture requires a 2-byte controller address"
                }
                val channel = prepared.complexChannel
                val keyInfo = LegacyV1OobProtocol.staticStsKeyInfo(reverseVendorId)
                val packet = LegacyV1OobProtocol.encodeSession(
                    sessionId = LegacyCh9P11InteropFixture.SESSION_ID,
                    phoneAddress = prepared.localAddress,
                    boardAddress = board.address,
                    channel = channel.channel,
                    preambleIndex = channel.preambleIndex,
                    keyInfo = keyInfo,
                    slotDurationRstu = LegacyCh9P11InteropFixture.SLOT_DURATION_RSTU,
                )
                ble.configureSession(packet)
                ble.startRanging()
                delay(150)
                controller.start(
                    coroutineScope = lifecycleScope,
                    remoteAddress = board.address,
                    sessionId = LegacyCh9P11InteropFixture.SESSION_ID,
                    channel = channel,
                    keyInfo = keyInfo,
                    onDistance = { distance ->
                        runOnUiThread {
                            binding.distanceText.text = String.format(
                                Locale.getDefault(),
                                "%.3f m",
                                distance,
                            )
                        }
                    },
                    onStatus = ::appendLogFromAnyThread,
                )
                appendLog("Legacy controller started")
            }.onFailure {
                uwb?.stop()
                appendLog("Start failed: ${it.javaClass.simpleName}")
            }
            updateButtons()
        }
    }

    private fun stopLegacyRanging() {
        lifecycleScope.launch {
            uwb?.stop()
            runCatching { ble.stopRanging() }
            appendLog("Legacy ranging stopped")
            updateButtons()
        }
    }

    private fun requestPermissionsIfNeeded() {
        val missing = REQUIRED_PERMISSIONS.filter {
            checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isNotEmpty()) permissionLauncher.launch(missing.toTypedArray())
    }

    private fun allPermissionsGranted(): Boolean = REQUIRED_PERMISSIONS.all {
        checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
    }

    private fun updateButtons() {
        val allowed = allPermissionsGranted()
        binding.connectButton.isEnabled = allowed
        binding.startButton.isEnabled = allowed && boardInfo != null && uwb != null
        binding.stopButton.isEnabled = allowed && boardInfo != null && uwb != null
    }

    private fun updateVendorOrderButton() {
        binding.vendorOrderButton.setText(
            if (reverseVendorId) {
                com.astrix.rangelink.R.string.legacy_vendor_reversed
            } else {
                com.astrix.rangelink.R.string.legacy_vendor_current
            },
        )
    }

    private fun showTelemetryFromAnyThread(value: LegacyV1OobProtocol.Telemetry) {
        runOnUiThread {
            binding.telemetryText.text = getString(
                com.astrix.rangelink.R.string.legacy_telemetry_value,
                value.state,
                value.cperr,
                value.stsQuality,
                value.rimCount,
                value.responseCount,
                value.finalCount,
            )
        }
    }

    private fun appendLogFromAnyThread(message: String) = runOnUiThread { appendLog(message) }

    @SuppressLint("SetTextI18n")
    private fun appendLog(message: String) {
        val current = binding.logText.text.toString().lines().takeLast(24).filter(String::isNotBlank)
        binding.logText.text = (current + message).joinToString("\n")
    }

    override fun onDestroy() {
        uwb?.stop()
        ble.disconnect()
        super.onDestroy()
    }

    private companion object {
        const val UWB_FEATURE_NAME = "android.hardware.uwb"
        val REQUIRED_PERMISSIONS = arrayOf(
            Manifest.permission.UWB_RANGING,
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
        )
    }
}
