local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. package.path
package.loaded["cosock.socket"] = {gettime = function() error("unavailable") end}
local clock = require "runtime_clock"
local epoch = 1788696000
assert(clock.milliseconds(epoch + 0.123, epoch) == epoch * 1000 + 123)
assert(clock.milliseconds(epoch * 1000 + 987, epoch) == epoch * 1000 + 987)
for _, raw in ipairs({false, "123", 0/0, math.huge, -math.huge, 100, epoch - 10}) do
  assert(clock.milliseconds(raw, epoch) == epoch * 1000)
end
assert(clock.milliseconds(nil, epoch) == epoch * 1000)
local before = os.time() * 1000
local observed = clock.now_ms()
assert(observed >= before and observed <= os.time() * 1000 and observed % 1000 == 0)
print("Runtime clock units and fallback: PASS")
