#include "rangelink_production/lan_tx_diagnostics.h"
#include <cassert>
#include <cstdio>
using rangelink::production::LanTxDiagnostics;
int main() {
    LanTxDiagnostics d;
    d.loop(1000, 995); d.loop(1100, 1000);
    assert(d.input_max_ms == 100 && d.loop_gap_max_ms == 100);
    d.begin(1100, 1000);
    ++d.gate;
    d.attempt(8500);
    d.result(-1, true, 7);
    d.attempt(8600);
    d.result(30, false, 50);
    d.result(70, false, 20);
    d.complete(8610); d.clear();
    assert(d.done == 1 && d.abandoned == 0 && d.bytes == 100);
    assert(d.gate == 1 && d.want == 1 && d.first_max_ms == 7400);
    assert(d.age_max_ms == 7510 && d.call_max_us == 50);
    assert(d.stamp_ms == 1000 && d.queued_ms == 1100);
    d.begin(9000, 9000); d.clear(); d.clear();
    assert(d.queued == 2 && d.abandoned == 1);
    d.begin(10000, 10000); d.attempt(10001); d.complete(10002);
    assert(d.done == 2 && d.age_max_ms == 7510);
    assert(LanTxDiagnostics::elapsed(1, 2) == 0);
    std::puts("LAN TX diagnostics: PASS (gate, WANT_IO, partial write, completion, abandonment, time units)");
}
