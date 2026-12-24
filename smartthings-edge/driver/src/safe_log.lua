local log = require "log"
local config = require "config"
local stores = setmetatable({}, {__mode = "k"})
local KEY = "rangelink_incidents_v1"

-- Only fixed diagnostic formats and internal runtime codes enter the journal.
-- No frame, registration, credential, exception text or device label is stored.
-- Nil requests a replay. Capture never throws into connection/recovery code.
return function(device, message, driver)
  if not config.failure_diagnostics then
    if message and not message:match("^RL ") then pcall(log.warn, message) end
    return
  end
  local emitted = false
  local ok = pcall(function()
    if driver then stores[device] = driver.datastore end
    local old = device:get_field(KEY) or {seq = 0, rows = {}}
    if not message then
      for _, row in ipairs(old.rows) do pcall(log.warn, "RL replay " .. row) end
      if old.rx then pcall(log.warn, "RL replay " .. old.rx) end
      pcall(log.warn, "RL replay end " .. device.id .. " " .. old.seq)
      return
    end
    if #message > 256 or not (message:match("^RL [a-z][a-z0-9_ =.-]+$")
        or message:match("^RangeLink runtime: [a-z][a-z0-9_]+$")) then return end
    local row = string.format("RL diag id=%s seq=%d utc=%d cpu=%.3f heap=%.1f %s",
      device.id, old.seq + 1, os.time(), os.clock(), collectgarbage("count"), message)
    -- Emit before attempting storage, so a storage failure is visible live too.
    pcall(log.warn, row)
    emitted = true
    -- SDK datastore tables are proxies: iterate before using the length operator.
    local rows = {}
    for _, item in ipairs(old.rows) do rows[#rows + 1] = item end
    if #rows >= 64 then table.remove(rows, 1) end
    rows[#rows + 1] = row
    local next_record = {seq = old.seq + 1, rows = rows, rx = old.rx}
    -- Keep the latest receive failure even if reconnect errors fill the ring.
    if message:match("^RL rx ") then next_record.rx = row end
    device:set_field(KEY, next_record, {persist = true})
    -- Explicit save on rare incidents; ordinary frames never write to flash.
    -- SDK acceptance is checked live and again by replay after reconnect.
    local store = assert(stores[device])
    assert(store:save() ~= false)
  end)
  if not ok then pcall(log.warn, "RL diagnostic persistence_failed") end
  if message and not emitted then pcall(log.warn, message) end
end
