local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. package.path
local config = require "config"
local prior, time = config.failure_diagnostics, os.time
local now, reads, lines = 1000, 0, {}
rawset(os, "time", function() reads = reads + 1; return now end)
package.loaded.log = {info=function(line) lines[#lines+1] = line end}
local metrics = require "runtime_metrics"
local function scope(id) return {parent_id=function() return id end} end
local a, b = scope("10000000-0000-4000-8000-000000000001"), scope("20000000-0000-4000-8000-000000000002")
config.failure_diagnostics = false
local before = reads
metrics.range(a, 1, 2, 100, 1200, 0, 1300)
metrics.range(a, 9)
assert(reads == before and #lines == 0)
config.failure_diagnostics = true
metrics.range(a, 1, 2, 100, 1200, 0, 1300)
metrics.range(a, 2, 2)
metrics.range(b, 8, 1, nil, -12)
for _ = 1, 100 do metrics.range(a, 8, 1, nil, 1200) end
assert(#lines == 0, "normal frames must not log individually")
now = 1030
metrics.range(a, 8, 1, nil, 1201)
assert(#lines == 1)
assert(lines[1]:find("counts=2,2,0,0,0,0,0,101", 1, true))
assert(lines[1]:find("times=100,1200,0,1300", 1, true))
assert(lines[1]:find("rx_gap=30000 pub_gap=-1 hb_lag=1201", 1, true))
metrics.range(b, 9)
assert(lines[2]:find("counts=0,0,0,0,0,0,0,1", 1, true))
assert(lines[2]:find("hb_lag=-12", 1, true))
metrics.range(a, 1, 1, 240, -3200, 120, 360)
metrics.range(a, 7)
metrics.range(a, 9)
assert(lines[3]:find("counts=3,2,0,0,0,0,1,101", 1, true))
assert(lines[3]:find("times=240,-3200,120,360 max_age=1300 max_queue=120", 1, true))
local transport = {_parent_id="10000000-0000-4000-8000-000000000001", _batch_applied="session",
  _batch_version=4, _diag_batch_acks=37, _transport_marker={transport_generation="2"}}
metrics.pipeline(transport, 1, 7400, 2048)
metrics.pipeline(transport, 2, 15)
metrics.pipeline(transport, 3, 10)
assert(#lines == 3)
now = 1061
metrics.pipeline(transport, 1, 2, 500)
assert(lines[4]:find("n=2,1,1 ms=7402,15,10 max_ms=7400,15,10 bytes=2548", 1, true))
assert(lines[5]:find("gen=2 version=4 acks=37", 1, true))
local function ack(sent, received, work, expired)
  transport._last_receive_ms = received
  metrics.cadence(transport, {sent_at_ms=tostring(sent), payload={samples={
    {measuredAtMs=tostring(sent - 6)}, {measuredAtMs=tostring(sent - 45)}}}},
    received + work, expired)
end
ack(1000, 2000, 60, false)
ack(1400, 4010, 12, true)
local expected = "gen=2 n=2 board_gap=400 hub_gap=2010 ack_to_rx=1950 rx_to_ack=12 source_max=45 expired=1"
assert(lines[6]:find(expected, 1, true))
ack(1600, 4500, 12, true)
ack(20000, 22000, 12, false)
transport._transport_marker.transport_generation = "3"
ack(21000, 23020, 12, true)
assert(#lines == 6)
config.failure_diagnostics = false
before = reads
metrics.pipeline(transport, 1, 8000, 9000)
ack(22000, 25100, 12, true)
assert(reads == before and #lines == 6)
config.failure_diagnostics = true
-- Capture the start of a one-to-two phone failure and retain it after
-- recovery. Summaries and refreshes must not advance the counters.
transport._diag_live, transport._hello_shift_ms = true, 4699
metrics.range(a, 8, 1, nil, 5205)
local function observe(received, count, expired)
  local sent = received - 6737
  local samples = {{measuredAtMs=tostring(sent - 352)}}
  if count == 2 then samples[2] = {measuredAtMs=tostring(sent - 25)} end
  transport._last_receive_ms = received
  metrics.cadence(transport, {sent_at_ms=tostring(sent), payload={samples=samples}},
    received + 10, expired == true, a, expired == "partial")
end
observe(30000, 1, false)
observe(31500, 2, true)
observe(33000, 2, true)
observe(33400, 1, false)
metrics.range(a, 9)
assert(lines[#lines-1]:find("gen=3 start=31500 last=33000 batches=2 prev=1 n=2 source_min=25 " ..
  "ack_to_rx=1490 lag=6737 hello=4699 hb_lag=5205", 1, true))
local count = #lines
metrics.range(b, 9)
assert(#lines == count + 1)
transport._transport_marker.transport_generation = "4"
transport._diag_live = false
observe(33500, 2, true)
metrics.range(a, 9)
assert(lines[#lines-1]:find("gen=4 start=33500 last=33500 batches=1 prev=0 n=2 source_min=25 " ..
  "ack_to_rx=-1 lag=6737 hello=4699 hb_lag=-1", 1, true))
transport._drift = {shift=4900}
observe(34500, 2, "partial")
observe(35500, 2, "partial")
metrics.range(a, 9)
assert(lines[#lines-1]:find("start=34500 last=35500 batches=2", 1, true))
assert(lines[#lines-1]:find("partial=1 tracked=4900", 1, true))
-- Telemetry behavior must survive a failed SDK logger or unavailable device.
package.loaded.log.info = function() error("unavailable") end
assert(pcall(metrics.range, a, 9))
now = 1100
assert(pcall(metrics.pipeline, transport, 1, 1, 1))
assert(pcall(metrics.range, {parent_id=function() error("deleted") end}, 9))
config.failure_diagnostics = prior
rawset(os, "time", time)
print("range metrics: PASS (off, bounded cadence, no-sample heartbeat, isolation, signed timing, logger failure)")
