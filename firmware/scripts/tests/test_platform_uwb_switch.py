"""Run the ESP32 lease switch code with a fake DW3000 and clock."""
import pathlib
import subprocess
import tempfile
import unittest

from test_platform_uwb_lifecycle import ROOT, SOURCE, function_block


class PlatformUwbSwitchTests(unittest.TestCase):
    def test_reacquire_a_started_phone_after_transient_setup_failure(self):
        source = SOURCE.read_text(encoding="utf-8")
        lib = ROOT / "firmware/lib"

        def section(start, end):
            first = source.index(start)
            return source[first:source.index(end, first)]

        methods = "\n".join(function_block(source, signature) for signature in (
            "ProductionUwbEvent makeEvent(", "bool copyDesiredByDevice(",
            "void synchronizeDesiredState(", "void clearActive()",
            "bool configureActive(", "void selectNext(",
        ))
        harness = r'''
#include <cassert>
#include <cstring>
#include <initializer_list>
#include "rangelink_core/lease_scheduler.h"
#include "rangelink_production/platform_uwb.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/uwb_control.h"
#define portENTER_CRITICAL(lock) ((void)0)
#define portEXIT_CRITICAL(lock) ((void)0)
namespace rangelink { namespace production {
void CryptoProvider::secureZero(void *p, size_t n) { std::memset(p, 0, n); }
''' + section("constexpr uint64_t kRoundAcquisitionTimeoutMs", "// Two start/") + section(
            "enum class RadioState", "bool sameDesiredSession(") + r'''
struct Radio {
    uint64_t now = 100;
    uint32_t desired_revision{}, applied_desired_revision{};
    DesiredSession desired[kPersistentRegistrationCapacity]{};
    bool runtime_faulted = false;
    struct { bool latched() const { return false; } } emergency_stop;
''' + section("core::LeaseScheduler scheduler;", "dwt_config_t radio_config;") + r'''
    bool phy_ok = true, rx_ok = true, keys_ok = true;
    bool fail_rx = false;
    unsigned remaining_failures = 0;
    uint64_t last_failure = 0;
    int faults = 0;
    uint64_t radioMonotonicMs() const { return now; }
    void snapshotClocks(uint64_t &a, uint64_t &b) { a = b = now; }
    bool radioOperationAllowed() const { return true; }
    bool tryRadio(bool is_rx) {
        if (!remaining_failures || fail_rx != is_rx) return true;
        --remaining_failures;
        last_failure = now;
        return false;
    }
    bool configureSessionPhy(const ProductionBleSession &) { return phy_ok && tryRadio(false); }
    bool armControlReceiver() { return rx_ok && tryRadio(true); }
    void forceRadioOffAndWipeHardwareSts() {}
    bool prepareUwbControlKeyWindow(const ProvisionedStsMaterial &, uint32_t,
                                    UwbControlKeyWindow &) { return keys_ok; }
    bool advanceUwbControlKeyWindow(const ProvisionedStsMaterial &, UwbControlKeyWindow &) {
        return true;
    }
    void enqueueEvent(const ProductionUwbEvent &event) {
        if (event.type == ProductionUwbEventType::SessionFault) ++faults;
    }
''' + methods + r'''
    bool on(int i) const { return active.occupied && active.desired.session.record_index == i; }
    void startBoth(bool starting) {
        for (int i = 0; i < 2; ++i) {
            auto &s = desired[i].session;
            desired[i].occupied = s.occupied = s.accepted = true;
            s.device_id.bytes[0] = s.session_handle.bytes[0] = i + 1;
            s.record_index = i;
            s.address_length = 2;
            s.start_generation = i + 1;
        }
        selectNext(core::RoundOutcome::None);
        assert(on(0));
        if (starting) return;
        selectNext(core::RoundOutcome::Success);
        assert(on(1));
        accepted_control_index[1] = 1234;
        selectNext(core::RoundOutcome::Success);
        assert(on(0));
    }
};
// Two retained sessions are silent for 10s. Vary both the phase within
// the current lease and the order/spacing of the two returning phones.
void reenter(bool rx, unsigned failures, int first, uint64_t skew, uint64_t phase) {
    using core::RoundOutcome;
    auto r = Radio();
    r.startBoth(false);
    const uint64_t entry = r.now + 10000 + phase, both = entry + skew;
    uint64_t start[2] = {entry, entry}, updated[2] = {};
    start[1-first] = both;
    r.fail_rx = rx;
    bool inject = true;
    while (r.now < both + 5000) {
        auto outcome = RoundOutcome::None;
        if (!r.active.occupied) r.now += 20;
        else {
            int phone = r.on(0) ? 0 : 1;
            uint64_t next = start[phone];
            if (next < r.now) next += ((r.now - next + 239) / 240) * 240;
            if (next >= r.active.round_deadline_ms) {
                r.now = r.active.round_deadline_ms;
                outcome = RoundOutcome::Timeout;
            } else {
                r.now = next + 13;
                updated[phone] = r.now;
                outcome = RoundOutcome::Success;
            }
        }
        if (inject && r.now >= entry) {
            r.remaining_failures = failures;
            inject = false;
        }
        r.selectNext(outcome);
        const auto since = r.last_failure > both ? r.last_failure : both;
        if (!inject && !r.remaining_failures && updated[0] > since && updated[1] > since) {
            assert(!r.runtime_faulted && !r.faults && r.now - since < 1500);
            return;
        }
    }
    assert(false && "both returning phones must recover within the stale timeout");
}
void exercise() {
    using core::RoundOutcome;
    enum Failure { Phy, Rx, Withdrawn, FirstStart, Keys, Expired, ExpiresDuringRetry };
    for (Failure mode : {Phy, Rx, Withdrawn, FirstStart, Keys, Expired, ExpiresDuringRetry}) {
        auto r = Radio();
        r.startBoth(mode == FirstStart || mode == Expired || mode == ExpiresDuringRetry);
        if (mode == Phy || mode == Withdrawn || mode == FirstStart || mode == ExpiresDuringRetry)
            r.phy_ok = false;
        if (mode == Rx) r.rx_ok = false;
        if (mode == FirstStart) r.desired[1].session.start_deadline_ms = 5000;
        if (mode == Keys) r.keys_ok = false;
        if (mode == Expired) r.desired[1].session.start_deadline_ms = r.now - 1;
        if (mode == ExpiresDuringRetry) r.desired[1].session.start_deadline_ms = r.now + 499;
        r.selectNext(RoundOutcome::Success);
        assert(!r.active.occupied);
        if (mode == Withdrawn) r.desired[1].occupied = false;
        r.phy_ok = r.rx_ok = r.keys_ok = true;
        r.selectNext(RoundOutcome::None);
        assert(r.on(0));
        r.now += 499;
        r.selectNext(RoundOutcome::Success);
        assert(r.on(0));
        ++r.now;
        r.selectNext(RoundOutcome::Success);
        if (mode == Phy || mode == Rx || mode == FirstStart) {
            assert(r.on(1));
            if (mode != FirstStart) assert(r.accepted_control_index[1] == 1234);
            r.selectNext(RoundOutcome::Success);
            assert(r.on(0) && r.faults == 0);
        } else {
            assert(!r.on(1) && r.faults == (mode == Withdrawn ? 0 : 1));
            if (!r.active.occupied) r.selectNext(RoundOutcome::None);
            assert(r.on(0));
        }
    }
    // Both setups can fail in the same pass. Once the radio is back,
    // neither phone should need a new session to get its next round.
    auto r = Radio();
    r.startBoth(false);
    r.phy_ok = false;
    r.selectNext(RoundOutcome::Success);
    r.selectNext(RoundOutcome::None);
    assert(!r.active.occupied);
    r.phy_ok = true;
    r.now += 499;
    r.selectNext(RoundOutcome::None);
    assert(!r.active.occupied);
    ++r.now;
    r.selectNext(RoundOutcome::None);
    assert(r.on(1));
    r.selectNext(RoundOutcome::Success);
    assert(r.on(0));
    // Missing a follow-up frame after hearing an authenticated control
    // must not classify a present phone as absent.
    for (int i = 0; i < 5; ++i) {
        r.now += 240;
        r.selectNext(RoundOutcome::Success);
        assert(r.on(1));
        r.active.control_sts_index = 1234;
        r.now += 25;
        r.selectNext(RoundOutcome::Timeout);
        assert(r.on(0));
    }
    // Neither phone answers for several seconds. Their shared silence
    // must not consume the returning phone's fast retry attempts.
    for (int i = 0; i < 16; ++i) {
        r.now += 500;
        r.selectNext(RoundOutcome::Timeout);
        if (!r.active.occupied) {
            r.now += 100;
            r.selectNext(RoundOutcome::None);
        }
        assert(r.active.occupied);
    }
    assert(!r.missed_rounds[0] && !r.missed_rounds[1]);
    if (r.on(1)) r.selectNext(RoundOutcome::Success);
    // A silent peer may stay authorized over BLE. Do not make a healthy
    // phone wait through every probe, or starve the returning peer.
    for (int i = 0; i < 4; ++i) {
        r.now += 240;
        r.selectNext(RoundOutcome::Success);
        assert(r.on(1));
        r.now += 500;
        r.selectNext(RoundOutcome::Timeout);
        assert(r.on(0));
    }
    for (int i = 0; i < 2; ++i) {
        r.now += 240;
        r.selectNext(RoundOutcome::Success);
        assert(r.on(0));
    }
    r.now += 240;
    r.selectNext(RoundOutcome::Success);
    assert(r.on(1));
    r.desired[0].occupied = false;
    r.rx_ok = false;
    r.selectNext(RoundOutcome::Success);
    assert(!r.active.occupied && !r.runtime_faulted);
    r.rx_ok = true;
    r.now += 100;
    r.selectNext(RoundOutcome::None);
    assert(r.on(1) && !r.runtime_faulted);
}
}}
int main() {
    rangelink::production::exercise();
    for (bool rx : {false, true})
        for (int failures : {0, 1, 2, 4})
            for (int first : {0, 1})
                for (int skew=0; skew<=500; skew+=10)
                    for (int phase : {0, 120, 240, 360, 480})
                        rangelink::production::reenter(rx, failures, first, skew, phase);
}
'''
        with tempfile.TemporaryDirectory(prefix="rangelink-uwb-switch-") as directory:
            root = pathlib.Path(directory)
            (root / "test.cpp").write_text(harness, encoding="utf-8")
            includes = ["-I" + str(p / "src") for p in lib.iterdir() if (p / "src").is_dir()]
            subprocess.run([
                "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", *includes, "-I" + str(ROOT / "protocol/generated/cpp"),
                str(root / "test.cpp"), str(lib / "rangelink_core/src/lease_scheduler.cpp"),
                "-o", str(root / "test"),
            ], check=True)
            subprocess.run([str(root / "test")], cwd=root, check=True)


if __name__ == "__main__":
    unittest.main()
