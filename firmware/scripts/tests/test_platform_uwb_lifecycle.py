import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[3]
SOURCE = ROOT / "firmware/lib/rangelink_production/src/platform_uwb.cpp"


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


class PlatformUwbLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = SOURCE.read_text(encoding="utf-8")

    def test_runtime_owner_is_reserved_before_network_fragmentation(self) -> None:
        reserve = function_block(
            self.source, "bool ProductionUwbRadio::reserveRuntimeStorage()"
        )
        self.assertIn("heap_caps_aligned_alloc(", reserve)
        self.assertIn("impl_ = new (storage) Impl();", reserve)

    def test_offline_probe_retains_the_zero_session_runtime_owner(self) -> None:
        probe = function_block(self.source, "bool ProductionUwbRadio::probeOffline()")
        self.assertIn("reserveRuntimeStorage()", probe)
        self.assertIn("requestEmergencyStop()", probe)
        self.assertNotIn("heap_caps_free", probe)

    def test_radio_task_keeps_its_secret_bearing_stack_internal(self) -> None:
        self.assertIn("constexpr uint32_t kRadioTaskStackBytes = 5120;", self.source)
        begin = function_block(self.source, "bool ProductionUwbRadio::begin()")
        self.assertIn(
            'Impl::taskEntry, "rangelink-uwb", kRadioTaskStackBytes', begin
        )

    def test_zero_session_standby_is_explicitly_observable(self) -> None:
        standby = function_block(
            self.source, "bool ProductionUwbRadio::standbyReady() const"
        )
        self.assertIn("!impl_->run_requested", standby)
        self.assertIn("impl_->task_handle == nullptr", standby)
        self.assertIn("!impl_->runtime_faulted", standby)


if __name__ == "__main__":
    unittest.main()
