"""Exercise the actual radio receive functions with a deterministic fake clock/SPI."""
import pathlib
import subprocess
import tempfile
import unittest

from test_platform_uwb_lifecycle import SOURCE, function_block


class PlatformUwbReceiveDeadlineTests(unittest.TestCase):
    def test_unrelated_frames_and_rx_errors_cannot_renew_or_starve_a_lease(self):
        source = SOURCE.read_text(encoding="utf-8")
        arm = function_block(source, "bool armControlReceiver()")
        process = function_block(source, "void processRadio()")
        harness = r'''
#include <cstdint>
#include <cstdio>
#include <cstdlib>
namespace core { enum class RoundOutcome { Timeout, ProtocolError }; }
enum class RadioState { Idle, WaitControl, WaitRim, WaitFinal, WaitMeasurement };
constexpr int DWT_SUCCESS=0, DWT_STS_MODE_OFF=0, DWT_START_RX_IMMEDIATE=0;
constexpr uint32_t SYS_STATUS_ID=0, SYS_STATUS_RXFCG_BIT_MASK=1,
    SYS_STATUS_RXFR_BIT_MASK=2, SYS_STATUS_ALL_RX_TO=4, SYS_STATUS_ALL_RX_ERR=8;
constexpr uint64_t kRoundAcquisitionTimeoutMs=500;
uint64_t now_ms=0;
uint32_t status_bits=0;
uint64_t radioMonotonicMs() { return now_ms; }
void dwt_forcetrxoff() {}
void dwt_configurestsmode(int) {}
void dwt_write32bitreg(uint32_t, uint32_t bits) { status_bits &= ~bits; }
void dwt_setrxtimeout(int) {}
int dwt_rxenable(int) { return DWT_SUCCESS; }
uint32_t dwt_read32bitreg(uint32_t) { return status_bits; }
struct Radio {
    struct { bool occupied=true; uint64_t round_deadline_ms=kRoundAcquisitionTimeoutMs;
             uint64_t final_wait_started_ms=0, measurement_wait_started_ms=0; } active;
    RadioState radio_state=RadioState::WaitControl;
    int control_calls=0, timeouts=0;
    uint64_t expired_at=0;
    bool radioOperationAllowed() { return true; }
    void reassertEmergencyReset() {}
    void selectNext(core::RoundOutcome) {
        ++timeouts; expired_at=now_ms; active.occupied=false; radio_state=RadioState::Idle;
    }
    // Same rearm used when a received control frame is not for this lease.
    void handleControl(uint32_t) { ++control_calls; armControlReceiver(); }
    void handleRim(uint32_t) {}
    void handleFinal(uint32_t) {}
    void handleMeasurement(uint32_t) {}
''' + arm + '\n' + process + r'''
};
void check(bool condition, const char *message) {
    if (!condition) { std::fprintf(stderr, "%s\n", message); std::exit(1); }
}
int main() {
    // A different phone's 240 ms control traffic used to reset the 500 ms
    // deadline forever. Every SPI rearm must retain the original lease end.
    Radio spaced;
    for (now_ms=0; now_ms<=500; ++now_ms) {
        status_bits=now_ms % 240 == 0 ? SYS_STATUS_RXFCG_BIT_MASK : 0;
        spaced.processRadio();
    }
    check(spaced.control_calls==3, "pre-deadline frames must still be processed");
    check(spaced.timeouts==1 && spaced.expired_at==500,
          "240ms unrelated traffic extended the lease beyond 500ms");
    // Even continuously-ready data/error bits must not skip the expiry check.
    for (uint32_t bits : {SYS_STATUS_RXFCG_BIT_MASK, SYS_STATUS_ALL_RX_ERR}) {
        Radio flood;
        for (now_ms=0; now_ms<=500; ++now_ms) {
            status_bits=bits;
            flood.processRadio();
        }
        check(flood.timeouts==1 && flood.expired_at==500,
              "continuous receive events starved lease expiry");
        check(flood.control_calls <= 500, "expired lease dispatched another frame");
    }
    // Starting the next round with a fresh deadline remains possible.
    Radio fresh;
    fresh.active.round_deadline_ms=1500;
    now_ms=1000; fresh.armControlReceiver();
    now_ms=1499; status_bits=0; fresh.processRadio();
    check(fresh.timeouts==0, "fresh round expired early");
    now_ms=1500; fresh.processRadio();
    check(fresh.timeouts==1, "fresh round failed to expire at its own deadline");
}
'''
        harness = harness.replace('#include <cstdint>', '#include <cstdint>\n#include <initializer_list>')
        with tempfile.TemporaryDirectory(prefix="rangelink-uwb-deadline-") as directory:
            root = pathlib.Path(directory)
            (root / "test.cpp").write_text(harness, encoding="utf-8")
            compiled = subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                                       str(root / "test.cpp"), "-o", str(root / "test")],
                                      capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(root / "test")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
