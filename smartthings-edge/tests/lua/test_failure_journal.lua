local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. package.path
local config = require "config"
local previous = config.failure_diagnostics
local logs = {}
package.preload.log = function()
  return {warn = function(message) logs[#logs + 1] = message end}
end
local warn = require "safe_log"
local completed = 0
local function test(name, body)
  logs = {}
  local ok, err = pcall(body)
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end
local function copy(value)
  if type(value) ~= "table" then return value end
  local result = {}
  for key, item in pairs(value) do result[key] = copy(item) end
  return result
end
local function fixture(id, disk)
  local device = {id = id or "10000000-0000-4000-8000-000000000001", fields = copy(disk or {}), writes = 0}
  local store = {disk = copy(disk or {}), saves = 0}
  function device:get_field(key) return copy(self.fields[key]) end
  function device:set_field(key, value, options)
    assert(options.persist == true)
    if self.fail_write then error("storage unavailable") end
    self.writes = self.writes + 1
    self.fields[key] = copy(value)
  end
  function store:save()
    self.saves = self.saves + 1
    if self.fail_save then return false end
    self.disk = copy(device.fields)
  end
  return device, {datastore = store}, store
end
local function journal(device)
  return assert(device.fields.rangelink_incidents_v1)
end

test("disabled diagnostics do not store or emit diagnostic events", function()
  config.failure_diagnostics = false
  local device, driver, store = fixture()
  warn(device, "RL lifecycle init", driver)
  warn(device, nil, driver)
  assert(device.writes == 0 and store.saves == 0 and #logs == 0)
  warn(device, "RangeLink runtime: transport_inbound_timeout")
  assert(#logs == 1 and device.writes == 0)
end)
config.failure_diagnostics = true

test("saved receive evidence survives a fresh logger and device instance", function()
  local device, driver, store = fixture()
  warn(device, "RL lifecycle init", driver)
  warn(device, "RL rx wd=1 cause=closed gap=5005 late=5 hgap=5005 uptime=1234 gen=2")
  local evidence = assert(journal(device).rx)
  assert(store.saves == 2)
  package.loaded.safe_log = nil
  local restarted_logger = require "safe_log"
  local restarted, new_driver, new_store = fixture(device.id, store.disk)
  logs = {}
  restarted_logger(restarted, nil, new_driver)
  assert(table.concat(logs, "\n"):find(evidence, 1, true))
  assert(logs[#logs]:find("RL replay end " .. device.id .. " 2", 1, true))
  assert(new_store.saves == 0 and restarted.writes == 0)
end)

test("bounded history preserves the receive cause through a long reconnect storm", function()
  local device, driver = fixture()
  warn(device, "RL lifecycle init", driver)
  warn(device, "RL rx wd=1 cause=wantread gap=5000 late=0 hgap=5000 uptime=5678 gen=3")
  local first = journal(device).rx
  for _ = 1, 100 do warn(device, "RangeLink runtime: tls_handshake_failed") end
  assert(#journal(device).rows == 64)
  assert(journal(device).seq == 102 and journal(device).rx == first)
  logs = {}
  warn(device, nil)
  assert(table.concat(logs, "\n"):find(first, 1, true))
  assert(#logs == 66)
end)

test("datastore proxies without a length metamethod preserve the full bounded journal", function()
  local device, driver = fixture()
  local function proxy(value)
    if type(value) ~= "table" then return value end
    return setmetatable({}, {__index = function(_, key) return proxy(value[key]) end})
  end
  function device:get_field(key) return proxy(self.fields[key]) end
  warn(device, "RL lifecycle init", driver)
  for _ = 1, 70 do warn(device, "RL state ready") end
  assert(#journal(device).rows == 64 and journal(device).seq == 71)
  logs = {}
  warn(device, nil)
  assert(#logs == 65)
  assert(logs[1]:find("seq=8 ", 1, true))
  assert(logs[64]:find("seq=71 ", 1, true))
end)

test("arbitrary peer text and overlong messages are not persisted", function()
  local device, driver, store = fixture()
  warn(device, "RL lifecycle init", driver)
  warn(device, "arbitrary TOKEN_SECRET_123\npeer payload")
  warn(device, "RL " .. string.rep("x", 300))
  assert(journal(device).seq == 1 and store.saves == 1)
  assert(not table.concat(journal(device).rows):find("SECRET", 1, true))
end)

test("failed log output does not prevent durable storage", function()
  local device, driver, store = fixture()
  local logger = require "log"
  local original = logger.warn
  logger.warn = function() error("logger unavailable") end
  warn(device, "RL lifecycle init", driver)
  logger.warn = original
  assert(store.saves == 1 and journal(device).seq == 1)
end)

test("failed persistence is reported without throwing into recovery", function()
  local device, driver, store = fixture()
  store.fail_save = true
  assert(pcall(warn, device, "RL lifecycle init", driver))
  assert(next(store.disk) == nil)
  assert(logs[#logs] == "RL diagnostic persistence_failed")
  device.fail_write = true
  assert(pcall(warn, device, "RL state offline"))
  assert(logs[#logs] == "RL diagnostic persistence_failed")
end)

test("journals and explicit datastore flushes are isolated by parent", function()
  local a, da, sa = fixture()
  local b, db, sb = fixture("20000000-0000-4000-8000-000000000002")
  warn(a, "RL lifecycle init", da)
  warn(b, "RL lifecycle init", db)
  warn(a, "RL state ready")
  assert(journal(a).seq == 2 and journal(b).seq == 1)
  assert(sa.saves == 2 and sb.saves == 1)
  logs = {}
  warn(b, nil)
  assert(not table.concat(logs):find(a.id, 1, true))
end)
config.failure_diagnostics = previous
io.write(string.format("Failure journal tests passed: %d\n", completed))
