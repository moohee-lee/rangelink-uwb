local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. package.path
local config = require "config"
local clock, time = os.clock, os.time
local mode = config.timing_diagnostics
local cpu, wall, reads, lines = 0, 1000, 0, {}
rawset(os, "clock", function() reads = reads + 1; return cpu end)
rawset(os, "time", function() return wall end)
package.loaded.log = {info = function(line) lines[#lines + 1] = line end}
local metrics = require "runtime_metrics"

config.timing_diagnostics = false
metrics.finish(1, metrics.start())
assert(reads == 0 and #lines == 0)
config.timing_diagnostics = true -- detailed timing does not enable CPU sampling
metrics.finish(1, metrics.start())
assert(reads == 0 and #lines == 0)

config.timing_diagnostics = "summary"
for _ = 1, 100 do
  for phase = 1, 3 do
    local started = metrics.start()
    cpu = cpu + 0.01
    metrics.finish(phase, started)
  end
end
assert(#lines == 0)
wall = 1030
local started = metrics.start()
cpu = cpu + 0.25
metrics.finish(2, started)
assert(#lines == 1)
assert(lines[1]:find("classify=1.000000/100 authority=1.250000/101 sdk=1.000000/100", 1, true))
wall = 1059
metrics.finish(1, metrics.start())
assert(#lines == 1)
wall = 1060
metrics.finish(1, metrics.start())
assert(#lines == 2 and lines[2]:find("classify=1.000000/102", 1, true))
config.timing_diagnostics = false
wall = 1100
local before = reads
metrics.finish(1, metrics.start())
assert(#lines == 2 and reads == before)
config.timing_diagnostics = mode
rawset(os, "clock", clock)
rawset(os, "time", time)
print("runtime metrics: PASS (off, detailed mode, interval, cumulative phase totals)")
