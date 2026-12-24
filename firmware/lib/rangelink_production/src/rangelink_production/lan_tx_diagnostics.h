#pragma once
#include <stdint.h>

namespace rangelink { namespace production {

// Integration-only counters. No payload, identity or clock-authority changes.
// All calls belong to the LAN owner; this is not shared with the radio task.
struct LanTxDiagnostics {
    uint64_t queued = 0, done = 0, abandoned = 0, gate = 0, want = 0, batch_acks = 0;
    uint64_t bytes = 0, first_max_ms = 0, age_max_ms = 0, call_max_us = 0;
    uint64_t input_max_ms = 0, loop_gap_max_ms = 0, last_loop_ms = 0;
    uint64_t queued_ms = 0, stamp_ms = 0;
    bool pending = false, attempted = false;

    static uint64_t elapsed(uint64_t now, uint64_t then) {
        return now >= then ? now - then : 0;
    }
    static void maximum(uint64_t &target, uint64_t value) {
        if (value > target) target = value;
    }
    void loop(uint64_t now, uint64_t input) {
        maximum(input_max_ms, elapsed(now, input));
        if (last_loop_ms) maximum(loop_gap_max_ms, elapsed(now, last_loop_ms));
        last_loop_ms = now;
    }
    void clear() {
        if (pending) ++abandoned;
        pending = attempted = false;
    }
    void begin(uint64_t now, uint64_t input) {
        clear(); ++queued; pending = true;
        queued_ms = now; stamp_ms = input;
    }
    void attempt(uint64_t now) {
        if (!pending || attempted) return;
        attempted = true;
        maximum(first_max_ms, elapsed(now, queued_ms));
    }
    void result(int64_t result, bool would_block, uint64_t duration_us) {
        maximum(call_max_us, duration_us);
        if (result > 0) bytes += static_cast<uint64_t>(result);
        if (would_block) ++want;
    }
    void complete(uint64_t now) {
        if (!pending) return;
        ++done; maximum(age_max_ms, elapsed(now, queued_ms));
        pending = false;
    }
};

}} // namespace rangelink::production
