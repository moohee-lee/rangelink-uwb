"""Execute the target LAN scheduler with a slow sink and deterministic clock."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_platform_lan_inbound_buffer import extract_block

ROOT = Path(__file__).resolve().parents[3]
LIB = ROOT / "firmware/lib"
LAN = LIB / "rangelink_production/src/platform_lan.cpp"


class TelemetryPipelineTests(unittest.TestCase):
    def test_format_opt_in_requires_current_authenticated_snapshot(self):
        source = LAN.read_text()
        request = extract_block(source, 'if (length >= 4 && memcmp(body, "RLT", 3)')
        for guard in ("body[3] >= '1' && body[3] <= '4'", "length != 26",
                      "ClientPhase::Authenticated", "!active_peer_authenticated",
                      "mandatory_snapshot_pending", "fixedBytesAreZero(active_session_nonce)",
                      "constantTimeEqual(body + 4", "migration_normal_lan_frozen"):
            self.assertIn(guard, request)
        self.assertNotIn("ranging_batch_enabled = true", request)
        completion = extract_block(source, "void onTxComplete(")
        self.assertIn("completed == TxKind::TelemetryBatchConfiguration", completion)
        self.assertIn("ranging_batch_enabled = true", completion)
        self.assertIn("ranging_batch_enabled = false", extract_block(source, "void closeClient("))

    def test_mailbox_copy_and_clear_share_the_producer_mutex(self):
        source = (LIB / "rangelink_production/src/platform_uwb.cpp").read_text()
        producer = extract_block(source, "void enqueueEvent(")
        publish = producer.index("events.publish(event)")
        self.assertLess(producer.index("portENTER_CRITICAL(&event_mux)"), publish)
        self.assertIn("portEXIT_CRITICAL(&event_mux)", producer[publish:])
        self.assertIn("runtime_faulted = true", producer[publish:])
        self.assertIn("run_requested = false", producer[publish:])
        consumer = extract_block(source, "bool ProductionUwbRadio::pollEvent(")
        self.assertIn("portENTER_CRITICAL(&impl_->event_mux);\n"
                      "        available = impl_->events.take(output);\n"
                      "        portEXIT_CRITICAL(&impl_->event_mux);", consumer)

    def test_target_scheduler_keeps_new_samples_while_old_bytes_are_in_flight(self):
        source = LAN.read_text()
        scheduler = extract_block(source, "bool scheduleSample()")
        builder = extract_block(source, "bool buildRangingBatch(")
        output = extract_block(source, "bool scheduleOutput(")
        pump = extract_block(source, "void pumpScheduledOutput(")
        self.assertIn("pumpScheduledOutput();", extract_block(source, "void runLoop("))
        ack = extract_block(source, 'if (length >= 4 && memcmp(body, "RLF4", 4)')
        counter = extract_block(source, "bool readPaddedCounter(")
        self.assertLess(output.index("tx_length != 0"), output.index("scheduleSample()"))
        harness = r'''
#include <cassert>
#include <cstring>
#include "rangelink_production/lan_serialization.h"
#include "rangelink_production/transient_telemetry.h"
using namespace rangelink;
using namespace rangelink::production;
namespace rangelink { namespace production {
void CryptoProvider::secureZero(void *p, size_t n) { memset(p, 0, n); }
bool CryptoProvider::constantTimeEqual(const uint8_t *a, const uint8_t *b, size_t n) {
    return memcmp(a, b, n) == 0;
}
bool fail_serialization = false;
LanStatus serializeRangingBatch(const LanOutboundEnvelope &,
    const LanSessionIdentityStrings &, const LanRangingBatchItem *items,
    size_t count, uint8_t *output, size_t capacity, size_t &length) {
    if (fail_serialization || capacity < 1 + count * sizeof(int32_t)) return LanStatus::ResourceLimit;
    output[0] = static_cast<uint8_t>(count);
    for (size_t i = 0; i < count; ++i)
        memcpy(output + 1 + i * sizeof(int32_t), &items[i].sample->distance_mm, sizeof(int32_t));
    length = 1 + count * sizeof(int32_t);
    return LanStatus::Ok;
}
}}
enum class TxKind { RangingSample };
enum class ClientPhase { Authenticated };
bool tls_available = true;
struct ScopedTlsRecordMemoryLease {
    bool held = tls_available;
    bool valid() const { return held; }
};
constexpr uint64_t kMessageLifetimeMs=30000, kHeartbeatIntervalMs=2000, kApplicationHelloTimeoutMs=10000;
COUNTER
struct Owner {
    ProductionUwbEvent latest_samples[8]{};
    PersistentRegistration records[8]{};
    bool sample_pending[8]{}, allowed[8]{true,true,true,true,true,true,true,true};
    uint64_t sample_sequence[8]{}, last_sample_stream_sent_ms=0, now_monotonic_ms=240;
    uint8_t next_sample_index=0, legacy_sample_mask=0;
    bool ranging_batch_enabled=true, closed=false;
    uint64_t pending_batch_sequence=0, last_heartbeat_ms=0, last_sent_board_revision=0, phase_started_ms=0;
    bool batch_ack_enabled=false, active_peer_authenticated=true;
    bool migration_v4_boundary_latched=false, migration_normal_lan_frozen=false;
    bool mandatory_snapshot_pending=false, force_snapshot=false;
    int socket_token=0, *tls=&socket_token;
    ClientPhase client_phase=ClientPhase::Authenticated;
    PersistentState storage{}, *state=&storage;
    core::FixedBytes<16> active_session_nonce{};
    static LanStatus encodeBase64UrlExact(const uint8_t *, size_t, char *out, size_t, size_t &n) {
        memcpy(out,"abcdefghijklmnopqrstuv",22); n=22; return LanStatus::Ok;
    }
    void acknowledge(const uint8_t *body, size_t length) { ACK_HANDLER }
    bool buildSnapshot(bool) { return true; }
    bool buildHeartbeat() { last_heartbeat_ms=now_monotonic_ms; return true; }
    LanSessionIdentityStrings session{};
    LanRecordIdentityStrings identity[8]{};
    uint8_t tx_buffer[8192]{};
    size_t tx_capacity=sizeof(tx_buffer), tx_length=0, batches=0;
    uint64_t envelope_sequence=0;
    bool currentRecordForEvent(const ProductionUwbEvent &e, const PersistentRegistration *&r, core::RequestId &) {
        r = &records[e.record_index]; return allowed[e.record_index];
    }
    bool ensureCachedRecordIdentity(uint8_t i, const PersistentRegistration &, const LanRecordIdentityStrings *&out) {
        out=&identity[i]; return true;
    }
    bool makeAuthenticatedEnvelope(LanMessageType type, void *, LanOutboundEnvelope &e) {
        e.type=type; e.sequence=++envelope_sequence; return true;
    }
    bool ensureCachedSessionIdentity(const LanOutboundEnvelope &, const LanSessionIdentityStrings *&out) {
        out=&session; return true;
    }
    bool beginTx(TxKind, const LanOutboundEnvelope &, size_t length) {
        if (tx_length) return false;
        tx_length=length; ++batches; return true;
    }
    size_t writes = 0;
    void writeQueuedFrame(const ScopedTlsRecordMemoryLease &lease) {
        if (lease.valid()) { assert(tx_length != 0); ++writes; tx_length = 0; }
    }
    PUMP_SCHEDULED
    void closeClient() { closed=true; tx_length=0; }
    bool buildRangingEvent(const ProductionUwbEvent &event) {
        tx_buffer[0]=1; memcpy(tx_buffer+1, &event.distance_mm, sizeof(int32_t));
        ++sample_sequence[event.record_index]; tx_length=5; return true;
    }
    void publish(uint8_t phone, int32_t distance, uint64_t at) {
        auto &e=latest_samples[phone]; e.record_index=phone;
        e.observed_monotonic_ms=at; e.distance_mm=distance; sample_pending[phone]=true;
    }
    int32_t distance(size_t i=0) { int32_t value; memcpy(&value, tx_buffer+1+i*4, 4); return value; }
    BUILDER
    SCHEDULER
    OUTPUT
};
int main() {
    Owner o;
    o.publish(0, 100, 240); o.publish(1, 200, 240);
    assert(o.scheduleSample() && o.tx_buffer[0]==2 && o.distance()==100 && o.distance(1)==200);
    uint8_t in_flight[9]; memcpy(in_flight, o.tx_buffer, 9);
    // The sink takes several writes; a fresh event arrives between them.
    o.publish(0, 101, 241);
    assert(memcmp(in_flight, o.tx_buffer, 9)==0 && o.sample_pending[0] && !o.sample_pending[1]);
    o.tx_length=0; o.now_monotonic_ms=479;
    assert(!o.scheduleSample() && o.sample_pending[0]);
    o.now_monotonic_ms=480;
    assert(o.scheduleSample() && o.tx_buffer[0]==1 && o.distance()==101);
    assert(o.sample_sequence[0]==2 && o.sample_sequence[1]==1 && o.envelope_sequence==2);
    o.tx_length=0; o.now_monotonic_ms=2000;
    o.publish(0, 102, 2000); o.publish(1, 201, 900);
    assert(o.scheduleSample() && o.tx_buffer[0]==1 && !o.sample_pending[1]);
    o.tx_length=0; o.now_monotonic_ms=5000; o.publish(0, 103, 5000);
    assert(o.scheduleSample() && o.batches==4); // no catch-up burst
    o.tx_length=0; assert(!o.scheduleSample());
    o.now_monotonic_ms=5240; o.publish(0, 104, 5240); o.publish(1, 202, 5240); o.allowed[0]=false;
    assert(o.scheduleSample() && o.tx_buffer[0]==1 && o.distance()==202);
    o.tx_length=0; o.now_monotonic_ms=5480; o.publish(1, 203, 5480);
    fail_serialization=true; assert(!o.scheduleSample() && o.closed && o.sample_sequence[1]==2);
    fail_serialization=false;
    Owner legacy; legacy.ranging_batch_enabled=false;
    legacy.publish(0, 300, 240); legacy.publish(1, 400, 240);
    assert(legacy.scheduleSample() && legacy.distance()==300);
    legacy.tx_length=0; legacy.now_monotonic_ms=241;
    assert(legacy.scheduleSample() && legacy.distance()==400);
    legacy.tx_length=0; legacy.publish(0, 301, 242); legacy.now_monotonic_ms=242;
    assert(!legacy.scheduleSample());
    legacy.now_monotonic_ms=480; assert(legacy.scheduleSample() && legacy.distance()==301);

    // On reconnect the Hub may take several seconds to apply the snapshot.
    // Keep heartbeats running, but never queue obsolete single-phone frames.
    Owner startup;
    startup.ranging_batch_enabled=false;
    startup.phase_started_ms=startup.last_sample_stream_sent_ms=startup.last_heartbeat_ms=40000;
    for (uint64_t t=42000; t<=46000; t+=2000) {
        startup.now_monotonic_ms=t;
        startup.publish(0, 110, t); startup.publish(1, 210, t);
        assert(startup.scheduleOutput(true) && startup.last_heartbeat_ms==t);
        assert(!startup.scheduleOutput(true) && startup.tx_length==0);
        assert(startup.sample_pending[0] && startup.sample_pending[1]);
    }
    Owner fallback=startup;
    fallback.last_heartbeat_ms=48000;
    fallback.now_monotonic_ms=49999; fallback.publish(0, 313, 49999);
    assert(!fallback.scheduleOutput(true));
    ++fallback.now_monotonic_ms;
    assert(fallback.scheduleOutput(true) && fallback.last_heartbeat_ms==50000);
    assert(fallback.scheduleOutput(true) && fallback.distance()==313 && !fallback.sample_pending[1]);
    startup.now_monotonic_ms=46210;
    startup.publish(0, 111, 46200); startup.publish(1, 211, 46205);
    startup.ranging_batch_enabled=startup.batch_ack_enabled=true;
    assert(startup.scheduleOutput(true) && startup.pending_batch_sequence==1);
    assert(startup.tx_buffer[0]==2 && startup.distance()==111 && startup.distance(1)==211);

    Owner gated;
    gated.batch_ack_enabled=true;
    gated.publish(0, 111, 240);
    assert(gated.scheduleOutput(true) && gated.pending_batch_sequence==1);
    gated.tx_length=0;
    gated.now_monotonic_ms=500; gated.publish(0, 112, 500);
    assert(!gated.scheduleOutput(true) && gated.sample_pending[0]);
    gated.now_monotonic_ms=2100; gated.publish(0, 113, 2100);
    assert(gated.scheduleOutput(false) && gated.last_heartbeat_ms==2100 && gated.batches==1);
    uint8_t ack[]="RLF4abcdefghijklmnopqrstuv00000000000000000001";
    gated.acknowledge(ack,sizeof(ack)-1);
    assert(!gated.closed && gated.pending_batch_sequence==0);
    assert(gated.scheduleOutput(true) && gated.distance()==113 && gated.pending_batch_sequence==2);
    gated.acknowledge(ack,sizeof(ack)-1); // old sequence
    assert(gated.closed && gated.pending_batch_sequence==2);
    gated.closed=false; gated.tx_length=0;
    gated.now_monotonic_ms+=kMessageLifetimeMs;
    assert(!gated.scheduleOutput(false) && gated.closed);
    Owner wrong;
    wrong.batch_ack_enabled=true; wrong.pending_batch_sequence=1;
    uint8_t wrong_ack[]="RLF4Zbcdefghijklmnopqrstuv00000000000000000001";
    wrong.acknowledge(wrong_ack,sizeof(wrong_ack)-1);
    assert(wrong.closed && wrong.pending_batch_sequence==1);

    // A long idle period can end at any phase of the old 240 ms polling tick.
    for (uint64_t phase=1; phase<=kRawSampleStreamIntervalMs; ++phase) {
        Owner returning;
        returning.batch_ack_enabled=true;
        returning.now_monotonic_ms=returning.last_heartbeat_ms=1800000;
        assert(!returning.scheduleOutput(true));
        returning.now_monotonic_ms+=phase;
        returning.publish(0, 123, returning.now_monotonic_ms);
        assert(returning.scheduleOutput(true) && returning.distance()==123);

        // Another phone must still respect both the ACK and the actual send interval.
        const auto first=returning.now_monotonic_ms;
        returning.tx_length=0;
        returning.publish(1, 456, ++returning.now_monotonic_ms);
        assert(!returning.scheduleOutput(true));
        returning.acknowledge(ack,sizeof(ack)-1);
        returning.now_monotonic_ms=first+kRawSampleStreamIntervalMs-1;
        assert(!returning.scheduleOutput(true));
        ++returning.now_monotonic_ms;
        assert(returning.scheduleOutput(true) && returning.distance()==456);
    }

    Owner rejected;
    rejected.batch_ack_enabled=true;
    rejected.allowed[0]=false;
    rejected.publish(0, 200, 240);
    assert(!rejected.scheduleOutput(true) && !rejected.sample_pending[0]);
    rejected.now_monotonic_ms=241;
    rejected.publish(1, 201, 241);
    assert(rejected.scheduleOutput(true) && rejected.distance()==201);

    // Two phones keep measuring while BLE reserves the TLS record workspace.
    Owner blocked;
    blocked.batch_ack_enabled = true;
    blocked.now_monotonic_ms = blocked.last_heartbeat_ms = 1000;
    tls_available = false;
    blocked.publish(0, 100, 1000); blocked.publish(1, 200, 1000);
    blocked.pumpScheduledOutput();
    assert(blocked.tx_length == 0 && blocked.pending_batch_sequence == 0 && blocked.envelope_sequence == 0);
    assert(blocked.sample_pending[0] && blocked.sample_pending[1] && blocked.writes == 0);
    blocked.now_monotonic_ms = 2400;
    blocked.publish(0, 130, 2390); blocked.publish(1, 270, 2395);
    tls_available = true;
    blocked.pumpScheduledOutput();
    assert(blocked.writes == 1 && blocked.batches == 1 && blocked.pending_batch_sequence == 1);
    assert(blocked.distance() == 130 && blocked.distance(1) == 270);
    assert(blocked.sample_sequence[0] == 1 && blocked.sample_sequence[1] == 1);

    // If only one phone keeps ranging, the other observation expires in its slot.
    blocked.acknowledge(ack, sizeof(ack)-1);
    blocked.now_monotonic_ms = blocked.last_heartbeat_ms = 3000;
    tls_available = false;
    blocked.publish(0, 140, 3000); blocked.publish(1, 280, 3000);
    blocked.pumpScheduledOutput();
    blocked.now_monotonic_ms = 4400;
    blocked.publish(0, 150, 4390);
    tls_available = true;
    blocked.pumpScheduledOutput();
    assert(blocked.writes == 2 && blocked.tx_buffer[0] == 1 && blocked.distance() == 150);
    assert(blocked.sample_sequence[0] == 2 && blocked.sample_sequence[1] == 1);

    uint64_t parsed=0;
    assert(!readPaddedCounter(reinterpret_cast<const uint8_t *>("18446744073709551616"),parsed));
    assert(readPaddedCounter(reinterpret_cast<const uint8_t *>("18446744073709551615"),parsed) && parsed==UINT64_MAX);
}
'''
        for key, body in (("PUMP_SCHEDULED", pump), ("BUILDER", builder), ("SCHEDULER", scheduler),
                          ("OUTPUT", output), ("COUNTER", counter), ("ACK_HANDLER", ack)):
            harness = harness.replace(key, body)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            (path / "test.cpp").write_text(harness)
            includes = ["-I" + str(lib / "src") for lib in LIB.iterdir() if (lib / "src").is_dir()]
            subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                            "-fsanitize=address,undefined", *includes,
                            "-I" + str(ROOT / "protocol/generated/cpp"), str(path / "test.cpp"),
                            "-o", str(path / "test")], check=True, capture_output=True)
            subprocess.run([str(path / "test")], check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
