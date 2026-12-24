import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[3]
BLE_SOURCE = ROOT / "firmware/lib/rangelink_production/src/platform_ble.cpp"
MAIN_SOURCE = ROOT / "firmware/src/production_main.cpp"
SDKCONFIG_DEFAULTS = ROOT / "firmware/sdkconfig.defaults"


def function_block(source: str, signature: str) -> str:
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
    raise AssertionError(f"unterminated function: {signature}")


class PlatformBleLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = BLE_SOURCE.read_text(encoding="utf-8")

    def test_runtime_owns_expiry_even_when_gatt_cannot_run(self) -> None:
        gatt = function_block(self.source, "void ProductionBleGattServer::loop(")
        self.assertNotIn("application_->expire(", gatt)
        main = MAIN_SOURCE.read_text(encoding="utf-8")
        for signature in ("void runIntegrationLoop(", "void loop()"):
            runtime = function_block(main, signature)
            expiry = runtime.index("ble_application.expire(epoch_ms);")
            self.assertEqual(runtime.count("ble_application.expire(epoch_ms);"), 1)
            self.assertLess(expiry, runtime.index("ble_gatt.loop(now_ms, epoch_ms);"))
            self.assertLess(expiry, runtime.index("if (!ble_gatt.running() && now_ms"))
            self.assertIn("ble_application.expire(0);", runtime)

    def test_raw_idf_ble_prevents_arduino_pre_setup_memory_release(self) -> None:
        hook = function_block(self.source, 'extern "C" bool bleInUse(void)')
        self.assertIn("return true;", hook)

    def test_runtime_stop_disables_but_does_not_deinitialize_one_shot_stack(self) -> None:
        shutdown = function_block(
            self.source,
            "bool ProductionBleGattServer::shutdownBluetoothStack()",
        )
        self.assertIn("esp_bluedroid_disable()", shutdown)
        self.assertIn("esp_bt_controller_disable()", shutdown)
        self.assertNotIn("esp_bluedroid_deinit()", shutdown)
        self.assertNotIn("esp_bt_controller_deinit()", shutdown)

    def test_offline_probe_hands_the_enabled_service_to_runtime(self) -> None:
        probe = function_block(
            self.source, "bool ProductionBleGattServer::probeOffline("
        )
        self.assertIn("probe_handoff_ready_ = true;", probe)
        self.assertNotIn("shutdownBluetoothStack()", probe)
        begin = function_block(
            self.source, "bool ProductionBleGattServer::beginInternal("
        )
        self.assertIn("if (probe_handoff_ready_)", begin)
        self.assertIn("BLE probe handoff activated", begin)

    def test_untrusted_time_preserves_dormant_probe_handoff(self) -> None:
        main = MAIN_SOURCE.read_text(encoding="utf-8")
        integration_loop = function_block(main, "void runIntegrationLoop(")
        self.assertIn(
            "if (ble_gatt.running()) ble_gatt.stop();", integration_loop
        )
        self.assertNotIn("\n        ble_gatt.stop();", integration_loop)
        # The release and integration paths must apply the same lifecycle
        # rule while epoch time is unavailable.
        self.assertGreaterEqual(
            main.count("if (ble_gatt.running()) ble_gatt.stop();"), 2
        )

    def test_runtime_storage_is_reserved_before_network_heap_fragmentation(self) -> None:
        reserve = function_block(
            self.source,
            "bool ProductionBleGattServer::reserveRuntimeStorage()",
        )
        self.assertIn("allocateInitialConnectionStorage()", reserve)
        self.assertIn("runtime_storage_reserved_ = true;", reserve)
        self.assertIn("runtime_storage_reserved_", self.source)

    def test_no_psram_runtime_omits_only_unused_transport_capacity(self) -> None:
        config = SDKCONFIG_DEFAULTS.read_text(encoding="utf-8")
        for entry in (
            "CONFIG_BTDM_CTRL_BLE_MAX_CONN=2",
            "CONFIG_BT_ACL_CONNECTIONS=2",
            "CONFIG_BT_SMP_MAX_BONDS=8",
            "CONFIG_BT_ALARM_MAX_NUM=16",
            "CONFIG_BT_BLE_DYNAMIC_ENV_MEMORY=y",
            "CONFIG_BT_GATT_MAX_SR_PROFILES=3",
            "CONFIG_BT_GATT_MAX_SR_ATTRIBUTES=16",
            "CONFIG_BT_GATTC_ENABLE=n",
            "CONFIG_BT_BLE_42_DTM_TEST_EN=n",
            "CONFIG_BT_BLE_42_SCAN_EN=n",
            "CONFIG_BTDM_CTRL_FULL_SCAN_SUPPORTED=n",
            "CONFIG_LWIP_IPV6=n",
            "CONFIG_MDNS_MAX_INTERFACES=1",
            "CONFIG_MDNS_MAX_SERVICES=1",
            "CONFIG_MDNS_ACTION_QUEUE_LEN=8",
            "CONFIG_MDNS_TASK_STACK_SIZE=3072",
            "CONFIG_MDNS_PREDEF_NETIF_AP=n",
            "CONFIG_MDNS_PREDEF_NETIF_ETH=n",
            "CONFIG_FMB_MDNS_INTEGRATION_ENABLE=n",
            "CONFIG_SPIRAM=y",
            "CONFIG_SPIRAM_BOOT_INIT=y",
            "CONFIG_SPIRAM_USE_CAPS_ALLOC=y",
            "CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP=y",
            "CONFIG_SPIRAM_IGNORE_NOTFOUND=n",
            "CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=n",
            "CONFIG_SPIRAM_ALLOW_NOINIT_SEG_EXTERNAL_MEMORY=n",
            "CONFIG_ESP_WIFI_STATIC_RX_BUFFER_NUM=4",
            "CONFIG_ESP_WIFI_RX_BA_WIN=4",
            "CONFIG_ESP_WIFI_DYNAMIC_RX_BUFFER_NUM=16",
            "CONFIG_ESP_WIFI_STATIC_TX_BUFFER=y",
            "CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER=n",
            "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4",
            "CONFIG_ESP_WIFI_CACHE_TX_BUFFER_NUM=8",
            "CONFIG_ESP_WIFI_MGMT_SBUF_NUM=8",
        ):
            self.assertIn(entry, config)
        self.assertNotIn("CONFIG_BT_BLE_SMP_ENABLE=n", config)
        self.assertIn("CONFIG_MBEDTLS_INTERNAL_MEM_ALLOC=y", config)
        self.assertIn("CONFIG_MBEDTLS_DYNAMIC_BUFFER=y", config)
        self.assertNotIn("CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC=y", config)
        self.assertNotIn("CONFIG_SPIRAM_USE_MALLOC=y", config)

    def test_arduino_cannot_override_audited_wifi_buffer_policy(self) -> None:
        main = MAIN_SOURCE.read_text(encoding="utf-8")
        setup = function_block(main, "void setup()")
        self.assertIn("WiFi.useStaticBuffers(true);", setup)

    def test_service_uuid_and_name_use_distinct_legacy_advertising_packets(self) -> None:
        self.assertIn("esp_ble_adv_data_t scan_response_data", self.source)
        self.assertIn(".include_name = false", self.source)
        self.assertIn(".set_scan_rsp = true", self.source)
        self.assertIn(".include_name = true", self.source)
        self.assertIn(
            "ESP_GAP_BLE_SCAN_RSP_DATA_SET_COMPLETE_EVT", self.source
        )
        start = function_block(
            self.source,
            "void ProductionBleGattServer::startAdvertisingIfPossible()",
        )
        self.assertIn("scan_response_configured_", start)


if __name__ == "__main__":
    unittest.main()
