import importlib.util
from pathlib import Path
import unittest

MODULE = Path(__file__).resolve().parents[1] / "prepare_integration_sdkconfig.py"
spec = importlib.util.spec_from_file_location("integration_sdkconfig", MODULE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
OPTIMIZATION = ("CONFIG_COMPILER_OPTIMIZATION_SIZE=y\n"
                "CONFIG_MBEDTLS_ECP_FIXED_POINT_OPTIM=y\n"
                "CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN=2048\n"
                "CONFIG_LWIP_TCP_TMR_INTERVAL=50\n"
                "CONFIG_LWIP_TCP_RTO_TIME=500\n"
                "CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ_240=y\n")


class IntegrationSdkconfigTest(unittest.TestCase):
    def test_tcp_retry_clock_is_consistent_across_new_and_existing_kits(self):
        memory = "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n"
        runtime = (MODULE.parents[1] / "sdkconfig.defaults").read_text()
        previous = "CONFIG_LWIP_TCP_TMR_INTERVAL=250\nCONFIG_LWIP_TCP_RTO_TIME=1500\n"
        for kit in (memory, memory + previous, memory + OPTIMIZATION,
                    memory + "CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ_160=y\n"):
            self.assertEqual(module.prepare_config(kit, runtime), memory + OPTIMIZATION)
        with self.assertRaisesRegex(ValueError, "ambiguous kit TCP"):
            module.prepare_config(memory + previous * 2, runtime)
        with self.assertRaisesRegex(ValueError, "runtime TCP"):
            module.prepare_config(memory, runtime.replace("TCP_TMR_INTERVAL=50", "TCP_TMR_INTERVAL=250"))

    def test_old_kit_keeps_identity_and_security_settings_but_updates_buffer_count(self):
        original = "# CONFIG_SECURE_BOOT is not set\nCONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=8\nCONFIG_BOARD_SENTINEL=23\n"
        self.assertEqual(module.prepare_config(original, "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n" + OPTIMIZATION),
                         original.replace("STATIC_TX_BUFFER_NUM=8", "STATIC_TX_BUFFER_NUM=4") + OPTIMIZATION)

    def test_missing_or_duplicate_kit_key_is_rejected(self):
        setting = "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n"
        for kit in ("", setting + setting):
            with self.subTest(kit=kit), self.assertRaises(ValueError):
                module.prepare_config(kit, setting + OPTIMIZATION)

    def test_invalid_or_ambiguous_runtime_setting_is_rejected(self):
        setting = "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n"
        for runtime in ("", setting + setting, setting.replace("=4", "=0"), setting.replace("=4", "=65")):
            with self.subTest(runtime=runtime), self.assertRaises(ValueError):
                module.prepare_config(setting, runtime + OPTIMIZATION)

    def test_matching_config_is_unchanged(self):
        setting = "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n" + OPTIMIZATION
        self.assertEqual(module.prepare_config(setting, setting), setting)

    def test_old_debug_choice_is_replaced_without_changing_assertions_or_identity(self):
        preserved = ("CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n"
                     "CONFIG_COMPILER_OPTIMIZATION_ASSERTIONS_ENABLE=y\n"
                     "CONFIG_SECURE_BOOT=n\nCONFIG_BOARD_SENTINEL=23\n")
        kit = preserved + ("CONFIG_COMPILER_OPTIMIZATION_DEBUG=y\n"
                           "# CONFIG_COMPILER_OPTIMIZATION_SIZE is not set\n"
                           "CONFIG_COMPILER_OPTIMIZATION_DEFAULT=y\n"
                           "CONFIG_COMPILER_OPTIMIZATION_LEVEL_DEBUG=y\n")
        runtime = "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n" + OPTIMIZATION
        self.assertEqual(module.prepare_config(kit, runtime), preserved + OPTIMIZATION)

    def test_ambiguous_missing_or_disabled_optimization_is_rejected(self):
        memory = "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n"
        for choice in ("", OPTIMIZATION * 2, "CONFIG_COMPILER_OPTIMIZATION_SIZE=n\n",
                       OPTIMIZATION + "CONFIG_COMPILER_OPTIMIZATION_DEBUG=y\n"):
            with self.subTest(choice=choice), self.assertRaises(ValueError):
                module.prepare_config(memory, memory + choice)

    def test_old_kit_crypto_heap_policy_is_upgraded_without_touching_identity(self):
        memory = "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n"
        preserved = memory + "CONFIG_MBEDTLS_INTERNAL_MEM_ALLOC=y\nCONFIG_BOARD_SENTINEL=23\n"
        for old in ("", "CONFIG_MBEDTLS_ECP_FIXED_POINT_OPTIM=n\n",
                    "# CONFIG_MBEDTLS_ECP_FIXED_POINT_OPTIM is not set\n"):
            with self.subTest(old=old):
                self.assertEqual(module.prepare_config(preserved + old, memory + OPTIMIZATION),
                                 preserved + OPTIMIZATION)

    def test_crypto_policy_rejects_disabled_or_ambiguous_runtime_input(self):
        memory = "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n"
        for runtime in (OPTIMIZATION.replace("FIXED_POINT_OPTIM=y", "FIXED_POINT_OPTIM=n"),
                        OPTIMIZATION + "CONFIG_MBEDTLS_ECP_FIXED_POINT_OPTIM=y\n",
                        OPTIMIZATION + "# CONFIG_MBEDTLS_ECP_FIXED_POINT_OPTIM is not set\n"):
            with self.subTest(runtime=runtime), self.assertRaisesRegex(ValueError, "curve tables"):
                module.prepare_config(memory, memory + runtime)

    def test_conflicting_kit_crypto_policy_is_rejected(self):
        memory = "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n"
        kit = memory + ("CONFIG_MBEDTLS_ECP_FIXED_POINT_OPTIM=y\n"
                        "# CONFIG_MBEDTLS_ECP_FIXED_POINT_OPTIM is not set\n")
        with self.assertRaisesRegex(ValueError, "ambiguous kit"):
            module.prepare_config(kit, memory + OPTIMIZATION)

    def test_tls_output_shrinks_without_reducing_incoming_record_or_private_memory_limits(self):
        preserved = ("CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n"
                     "CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN=16384\n"
                     "CONFIG_MBEDTLS_INTERNAL_MEM_ALLOC=y\nCONFIG_BOARD_SENTINEL=23\n")
        for old in ("", "CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN=4096\n"):
            with self.subTest(old=old):
                self.assertEqual(module.prepare_config(preserved + old, preserved + OPTIMIZATION),
                                 preserved + OPTIMIZATION)

    def test_tls_output_rejects_missing_ambiguous_or_unbounded_runtime_input(self):
        memory = "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n"
        output = "CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN=2048\n"
        for runtime in (OPTIMIZATION.replace(output, ""), OPTIMIZATION + output,
                        OPTIMIZATION.replace("OUT_CONTENT_LEN=2048", "OUT_CONTENT_LEN=4096")):
            with self.subTest(runtime=runtime), self.assertRaisesRegex(ValueError, "TLS writes"):
                module.prepare_config(memory, memory + runtime)


if __name__ == "__main__":
    unittest.main()
