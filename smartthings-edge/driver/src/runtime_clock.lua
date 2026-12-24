local socket = require "cosock.socket"
local clock = {}

-- The Edge st_socket reference documents milliseconds; LuaSocket-compatible
-- hosts return seconds. Calibrate against the wall epoch, never guess a unit
-- from a peer timestamp. Unsupported clocks retain the previous coarse clock.
function clock.milliseconds(raw, wall)
  local coarse = wall * 1000
  if type(raw) == "number" and raw == raw and raw ~= math.huge and raw ~= -math.huge then
    if math.abs(raw * 1000 - coarse) < 2000 then return math.floor(raw * 1000) end
    if math.abs(raw - coarse) < 2000 then return math.floor(raw) end
  end
  return coarse
end

function clock.now_ms()
  local wall = os.time()
  local ok, raw = pcall(socket.gettime)
  return clock.milliseconds(ok and raw or nil, wall)
end

return clock
