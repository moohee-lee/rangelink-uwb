from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]


class FactoryIdentityBootIntegrationTests(unittest.TestCase):
    def test_role1_gate_precedes_migration_and_every_radio_owner(self) -> None:
        source = (ROOT / "firmware/src/production_main.cpp").read_text()
        gate = source.index("verifyFactoryIdentityBeforeRuntime(factory_identity_scratch)")
        migration = source.index("role1_migration.beginEarly(")
        self.assertLess(gate, migration)
        for marker in (
            "probeOfflineLocalHealth();",
            "wifi.begin(\n",
            "ble_gatt.begin(",
            "uwb_radio.begin(",
            "lan_bridge.begin(",
        ):
            self.assertLess(gate, source.index(marker))
        self.assertIn("FactoryIdentityRejected = 17", source)

    def test_role2_selected_root_is_bound_before_offline_probe_or_sta(self) -> None:
        source = (ROOT / "firmware/src/production_main.cpp").read_text()
        role2 = source.index(
            "// The migration guard has now selected and freshly validated"
        )
        gate = source.index("verifyFactoryIdentityBeforeRuntime(scratch)", role2)
        offline = source.index("offline_health = probeOfflineLocalHealth();", role2)
        sta = source.index("wifi.beginStoredStaOnly(", role2)
        self.assertLess(gate, offline)
        self.assertLess(gate, sta)

    def test_role3_checks_predecessor_before_publication_and_active_before_health(self) -> None:
        source = (
            ROOT
            / "firmware/lib/rangelink_production/src/platform_v5_operational_owner.cpp"
        ).read_text()
        predecessor = source.index("!factoryIdentityExact())")
        publication = source.index("publisher.recover(")
        self.assertLess(predecessor, publication)
        active_gate = source.index("if (!impl_->factoryIdentityExact())")
        offline = source.index("platformProbeOfflineSecurity", active_gate)
        self.assertLess(active_gate, offline)

    def test_runtime_observation_does_not_claim_nonexporting_key_measurement(self) -> None:
        header = (
            ROOT
            / "firmware/lib/rangelink_production/src/rangelink_production/factory_identity.h"
        ).read_text()
        observation = header.split("struct FactoryIdentityObservation", 1)[1].split(
            "};", 1
        )[0]
        self.assertNotIn("flash_encryption_key_sha256", observation)
        self.assertNotIn("recovery_public_key_sha256", observation)


if __name__ == "__main__":
    unittest.main()
