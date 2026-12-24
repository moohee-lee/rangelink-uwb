import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[3]
MAIN_SOURCE = ROOT / "firmware/src/production_main.cpp"


class IntegrationRuntimeCompositionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = MAIN_SOURCE.read_text(encoding="utf-8")

    def test_integration_runtime_initializes_lan_receipt_preflight(self) -> None:
        self.assertIn("IntegrationNoMaintenanceReceiptEvidence", self.source)
        self.assertIn("lan_bridge.preflightMaintenanceReceiptRecovery(", self.source)
        self.assertIn("crossImageMaintenancePresent() const override { return false; }", self.source)
        # Runtime Wi-Fi reset also revalidates receipts. These ordering
        # assertions specifically describe the initial setup/probe sequence.
        setup = self.source[self.source.index("void setup()"):
                            self.source.index("void loop()")]
        self.assertLess(
            setup.index("ble_gatt.reserveRuntimeStorage()", setup.index("state_loaded = true;")),
            setup.index("lan_bridge.preflightMaintenanceReceiptRecovery(", setup.index("state_loaded = true;")),
        )
        self.assertLess(
            setup.index("ble_gatt.probeOffline(", setup.index("state_loaded = true;")),
            setup.index("lan_bridge.preflightMaintenanceReceiptRecovery(", setup.index("state_loaded = true;")),
        )
        self.assertLess(
            setup.index("uwb_radio.reserveRuntimeStorage()", setup.index("state_loaded = true;")),
            setup.index("lan_bridge.preflightMaintenanceReceiptRecovery(", setup.index("state_loaded = true;")),
        )

    def test_integration_ready_remains_distinct_from_production_ready(self) -> None:
        self.assertIn("reportGate(RuntimeGate::IntegrationReady);", self.source)
        self.assertIn("Never emit production gate=12", self.source)

    def test_runtime_reserves_codec_except_setup_and_starts_uwb_on_demand(self) -> None:
        self.assertGreaterEqual(
            self.source.count("releaseRuntimeScratchBacking()"), 3
        )
        prepare = self.source[self.source.index("bool prepareRuntimeMutationStorage()"):
                              self.source.index("bool authorizedRangingDemand(")]
        self.assertIn("RuntimeScratchReservationGuard", prepare)
        self.assertIn("if (integration_lan_needs_preflight) return releaseRuntimeScratchBacking();", prepare)
        self.assertIn("wifi.provisioningActive() || !runtimeState().provisioning.wifi_provisioned", prepare)
        self.assertLess(prepare.index("return releaseRuntimeScratchBacking();"),
                        prepare.index("runtimeStore().reserveScratchBackingForRuntime()"))
        self.assertIn("if (!prepareRuntimeMutationStorage())", prepare)
        self.assertIn("runtime_ready = false", prepare)
        self.assertIn("authorizedRangingDemand", self.source)
        self.assertIn("reconcileUwbRuntimeDemand", self.source)
        self.assertIn("uwb_radio.standbyReady()", self.source)


if __name__ == "__main__":
    unittest.main()
