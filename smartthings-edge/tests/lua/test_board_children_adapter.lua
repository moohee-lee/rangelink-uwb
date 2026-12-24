local root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = root .. "/driver/src/?.lua;" .. root .. "/../protocol/generated/lua/?.lua;" .. package.path
local counter = 0
package.preload["st.utils"] = function() return {generate_uuid_v4 = function()
  counter = counter + 1
  return string.format("30000000-0000-4000-8000-%012d", counter)
end} end
local config = require "config"
package.preload.log = function() return {warn = function() end} end
local RANGE = config.namespace .. ".rangelinkPhoneRange"
local range = {ID = RANGE}
for _, name in ipairs({"distanceCentimeters", "distanceDisplay", "connectionState"}) do
  range[name] = setmetatable({}, {__call = function(_, value, options)
    return {attribute = name, capability = RANGE,
      value = type(value) == "table" and value.value or value,
      unit = type(value) == "table" and value.unit or nil,
      visibility = options and options.visibility}
  end})
end
local pairing = {ID = config.namespace .. ".pairingStatus"}
local pairing_created = 0
for _, name in ipairs({"pairingStatus", "safeDetail"}) do
  pairing[name] = function(value)
    pairing_created = pairing_created + 1
    return {attribute = name, value = value}
  end
end
package.loaded["st.capabilities"] = {[RANGE] = range, [pairing.ID] = pairing}
for _, name in ipairs({"eventing", "freshness", "state_store"}) do
  package.preload[name] = function() error("legacy runtime loaded") end
end
local adapter = require "board_children_adapter"
local phones = require "phone_devices"
local PARENT = "10000000-0000-4000-8000-000000000001"
local OTHER = "10000000-0000-4000-8000-000000000002"
local BOARD = "AAECAwQFBgcICQoLDA0ODw"
local function id(n) return string.format("20000000-0000-4000-8000-%012d", n) end
local count = 0
local function test(name, fn)
  local ok, err = pcall(fn); if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  count = count + 1
end
local function eq(a, b) assert(a == b, "expected " .. tostring(b) .. ", got " .. tostring(a)) end
local function child(key, parent)
  local c = {id = "child-" .. key, parent_device_id = parent or PARENT,
    parent_assigned_child_key = key, fields = {}, events = {}, latest = {}, updates = {},
    profile = {components = {main = {id = "main", capabilities = {[RANGE] = {id = RANGE}}}}}}
  function c:get_field(key_) return self.fields[key_] end
  function c:set_field(key_, value) self.fields[key_] = value end
  function c:emit_event(e) self.events[#self.events + 1] = e; self.latest[e.attribute] = e.value end
  function c:online() self.is_online = true end
  function c:offline() self.is_online = false end
  function c.supports_capability(_, cap) return cap == range end
  function c:try_update_metadata(value) self.updates[#self.updates + 1] = value; return true end
  c.thread = {events = {}}
  function c.thread:queue_event(fn) self.events[#self.events + 1] = fn end
  function c.thread:run_all() while #self.events > 0 do table.remove(self.events, 1)() end end
  return c
end
local function record(n, status)
  return {record_id = id(n), alias = "Phone " .. n, authorization_status = status or "approved",
    credential_generation = "3", status_generation = "4", board_revision = "5"}
end
local function fixture(records, parent_id)
  local p = {id = parent_id or PARENT, children = {}, fields = {}, events = {}, updates = {},
    profile = {components = {main = {id = "main", capabilities = {}}}}}
  function p:get_child_list() return self.children end
  function p:get_field(key) return self.fields[key] end
  function p:set_field(key, value) self.fields[key] = value end
  function p:try_update_metadata(value) self.updates[#self.updates + 1] = value; return true end
  function p:emit_event(e) self.events[#self.events + 1] = e end
  function p:online() self.is_online = true end
  function p:offline() self.is_online = false end
  local driver = {datastore = {}, created = {}, deleted = {}, requests = {}}
  function driver:try_create_device(metadata)
    self.created[#self.created + 1] = metadata
    return not self.fail_create
  end
  function driver:try_delete_device(child_id)
    self.deleted[#self.deleted + 1] = child_id
    return not self.fail_delete
  end
  function driver.get_device_info(_, child_id)
    for _, c in ipairs(p.children) do if c.id == child_id then return c end end
  end
  local scope = {actor = true, phase_value = "READY", binds = {}, unbinds = {}}
  function scope:assert_actor() return self.actor or nil end
  function scope.parent_id(_) return p.id end
  function scope:phase() return self.phase_value end
  function scope:bind_child(child_id, record_id) self.binds[child_id] = record_id; return true end
  function scope:unbind_child(child_id) self.binds[child_id] = nil; self.unbinds[child_id] = true; return true end
  local projection = {parent_id = p.id, board_id = BOARD, capsule_generation = "4",
    capsule_digest = string.rep("a", 64), snapshot_proof_digest = string.rep("b", 64),
    records = records or {record(1)}, tombstones = {}}
  function scope.registration_projection(_) return projection end
  local fx = {parent = p, driver = driver, scope = scope, projection = projection, now = 1000}
  function fx:restart()
    self.adapter = assert(adapter.new({driver = driver, parent = p, board_id = BOARD,
      now_ms = function() return self.now end,
      request_removal = function(intent) driver.requests[#driver.requests + 1] = intent; return true end}))
  end
  function fx:reconcile() return self.adapter:reconcile(scope) end
  function fx:materialize()
    for _, metadata in ipairs(driver.created) do
      local exists
      for _, c in ipairs(p.children) do
        if c.parent_assigned_child_key == metadata.parent_assigned_child_key then exists = true end
      end
      if not exists then p.children[#p.children + 1] = child(metadata.parent_assigned_child_key, p.id) end
    end
    assert(self:reconcile())
  end
  function fx:ready() assert(self:reconcile()); self:materialize(); return self.parent.children[1] end
  fx:restart(); return fx
end
local function telemetry(n, sequence, measured, distance, kind)
  return {parent_id = PARENT, board_id = BOARD, record_id = id(n or 1), message_id = id(20),
    credential_generation = "3", authorization_status = "approved", sequence = tostring(sequence or 1),
    measured_at_ms = tostring(measured or 1000), distance_mm = distance or 2401,
    quality = 90, message_type = kind or "ranging.sample"}
end

test("one two and eight phones persist each reconcile phase once", function()
  for _, size in ipairs({1, 2, 8}) do
    local rows = {}; for n = 1, size do rows[n] = record(n) end
    local fx = fixture(rows)
    local backing, writes, reads = {}, 0, 0
    fx.driver.datastore = setmetatable({}, {
      __index = backing, __newindex = function(_, key, value)
        backing[key] = value; writes = writes + 1
      end,
    })
    local read = phones.read
    phones.read = function(...) reads = reads + 1; return read(...) end
    local ok, err = pcall(function()
      assert(fx:reconcile()); eq(writes, 1); eq(reads, 3)
      eq(#fx.driver.created, size)
      writes, reads = 0, 0
      fx.now = fx.now + 6000; fx:materialize()
      eq(writes, 1); eq(reads, 3)
      writes, reads = 0, 0
      fx.now = fx.now + 6000; assert(fx:reconcile())
      eq(writes, 0); eq(reads, 2)
      writes, reads = 0, 0
      fx.now = fx.now + 6000; fx.projection.records = {}
      assert(fx:reconcile()); eq(writes, 1); eq(reads, 3)
      eq(#fx.driver.deleted, size)
    end)
    phones.read = read
    assert(ok, err)
  end
end)

test("bulk reservation observes deletion during device creation", function()
  local fx = fixture({record(1), record(2)})
  local create = fx.driver.try_create_device
  local removal
  function fx.driver:try_create_device(metadata)
    assert(phones.read(self, PARENT)[id(2)], "all reservations must be durable before SDK calls")
    removal = assert(phones.removed(self, child(id(2))))
    return create(self, metadata)
  end
  assert(fx:reconcile()); eq(#fx.driver.created, 1)
  eq(fx.driver.created[1].parent_assigned_child_key, id(1))
  eq(#fx.driver.requests, 1); eq(fx.driver.requests[1].intent_id, removal.intent_id)
  fx.driver.try_create_device = create
  fx:restart(); fx:materialize()
  eq(#fx.driver.created, 1)
  local saved = assert(phones.read(fx.driver, PARENT))
  assert(saved[id(2)].removed); eq(saved[id(2)].intent_id, removal.intent_id)
end)

test("deletion write acknowledgement loss still invalidates the owned bulk view", function()
  local fx = fixture({record(1), record(2)})
  local backing = {}
  fx.driver.datastore = setmetatable({}, {
    __index = backing, __newindex = function(_, key, value)
      backing[key] = value
      if value[id(2)] and value[id(2)].removed then error("write acknowledgement lost") end
    end,
  })
  local create = fx.driver.try_create_device
  function fx.driver:try_create_device(metadata)
    local result, err = phones.removed(self, child(id(2)))
    assert(not result); eq(err, "phone_device_store_write_failed")
    return create(self, metadata)
  end
  assert(fx:reconcile()); eq(#fx.driver.created, 1)
  assert(phones.read(fx.driver, PARENT)[id(2)].removed)
  eq(#fx.driver.requests, 1)
end)

test("bulk write and readback failure prevent device side effects", function()
  for _, failure in ipairs({"write", "readback"}) do
    local fx = fixture({record(1), record(2)})
    fx.driver.datastore = setmetatable({}, {__newindex = function()
      if failure == "write" then error("fixture write failure") end
    end})
    local ok, err = fx:reconcile()
    assert(not ok)
    eq(err, "phone_device_store_" .. failure .. "_failed")
    eq(#fx.driver.created, 0); eq(next(fx.scope.binds), nil)
  end
end)

test("partial creation retry keeps all intent IDs and other parents", function()
  local fx = fixture({record(1), record(2)})
  assert(phones.reconcile(fx.driver, OTHER, BOARD, {[id(8)] = true}, {[id(8)] = "other-child"}))
  local other = assert(phones.read(fx.driver, OTHER))[id(8)].intent_id
  local create = fx.driver.try_create_device
  function fx.driver:try_create_device(metadata)
    if metadata.parent_assigned_child_key == id(2) then return false end
    return create(self, metadata)
  end
  assert(not fx:reconcile()); eq(#fx.driver.created, 1)
  local before = assert(phones.read(fx.driver, PARENT))
  fx.parent.children = {child(id(1))}; fx.driver.try_create_device = create
  fx:restart(); assert(fx:reconcile()); eq(#fx.driver.created, 2)
  local after = assert(phones.read(fx.driver, PARENT))
  for n = 1, 2 do eq(after[id(n)].intent_id, before[id(n)].intent_id) end
  eq(assert(phones.read(fx.driver, OTHER))[id(8)].intent_id, other)
end)

test("parent constructs only changed attributes and retries failed emissions", function()
  local fx = fixture()
  local created = pairing_created
  for _ = 1, 100 do assert(fx.adapter:report_parent("READY", false, true)) end
  eq(pairing_created - created, 2); eq(#fx.parent.events, 2)
  assert(fx.parent.is_online)
  local emit = fx.parent.emit_event
  function fx.parent:emit_event(event)
    if event.attribute == "safeDetail" then error("temporary publish failure") end
    return emit(self, event)
  end
  assert(not fx.adapter:report_parent("COLD", false, false))
  eq(#fx.parent.events, 3)
  fx.parent.emit_event = emit
  assert(fx.adapter:report_parent("COLD", false, false))
  eq(#fx.parent.events, 4); eq(fx.parent.events[4].value, "Board unavailable")
  assert(not fx.parent.is_online)
  assert(fx.adapter:report_parent("READY", false, true))
  eq(#fx.parent.events, 6)
  fx.parent.emit_event = function() return false end
  assert(not fx.adapter:report_parent("IDENTITY_COLLISION", false, false))
  fx.parent.emit_event = emit
  assert(fx.adapter:report_parent("IDENTITY_COLLISION", false, false))
  eq(#fx.parent.events, 8); eq(fx.parent.events[7].value, "rejected")
end)

test("approved phones become separate devices with exact record bindings", function()
  local fx = fixture({record(1), record(2)}); fx:ready()
  eq(#fx.driver.created, 2); eq(#fx.parent.children, 2)
  for index, metadata in ipairs(fx.driver.created) do
    eq(metadata.type, "EDGE_CHILD"); eq(metadata.parent_device_id, PARENT)
    eq(metadata.parent_assigned_child_key, id(index)); eq(metadata.profile, "uwb-phone")
    eq(metadata.label, "Phone " .. index)
    local c = fx.parent.children[index]; eq(fx.scope.binds[c.id], id(index))
    eq(c.latest.connectionState, "stale"); eq(c.latest.distanceCentimeters, nil); assert(c.is_online)
  end
  eq(#fx.parent.events, 0)
end)
test("fresh traffic from one phone expires a silent peer without waiting for heartbeat", function()
  local fx = fixture({record(1), record(2)}); local first = fx:ready()
  local second = fx.parent.children[2]
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 1, 1000, 1200), 1000))
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(2, 1, 1100, 2300), 1100))
  -- Scope:telemetry_applied runs this preflight before authenticating each
  -- fresh packet. Another phone's traffic must not bypass local expiry.
  for sequence = 2, 7 do
    local now = 1000 + sequence * 1000
    eq(fx.adapter:expire_telemetry(fx.scope, now, tostring(now), true), "continue")
    assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, sequence, now, 1300), now))
  end
  eq(first.latest.connectionState, "connected")
  eq(second.latest.connectionState, "stale")
  eq(second.latest.distanceDisplay, "—")
  -- The numeric attribute is the last real measurement, never a fabricated 0.
  eq(second.latest.distanceCentimeters, 230)
end)
test("last received movement sample is published even when the stream then stops", function()
  local fx = fixture({record(1), record(2)}); local c = fx:ready()
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 1, 1000, 400), 1000))
  eq(c.latest.distanceCentimeters, 40)
  -- The board already shares a 500ms raw-sample budget across all phones.
  -- A second 1s per-phone gate used to retain this sample without publishing
  -- it, leaving the initial distance visible when no later frame followed.
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 2, 1600, 2300), 1600))
  eq(c.latest.distanceCentimeters, 230)
  eq(c.latest.distanceDisplay, "230.0 cm")
  assert(fx.adapter:expire_telemetry(fx.scope, 2200))
  eq(c.latest.distanceCentimeters, 230)
  eq(c.latest.connectionState, "connected")
end)
test("pending or unauthorized records cannot create ranging devices", function()
  local blocked = record(3); blocked.local_authorization_blocked = true
  local fx = fixture({record(1, "pending"), record(2, "rejected"), blocked})
  assert(fx:reconcile()); eq(#fx.driver.created, 0)
end)
test("asynchronous creation is deduplicated and retried after timeout", function()
  local fx = fixture(); assert(fx:reconcile()); assert(fx:reconcile()); eq(#fx.driver.created, 1)
  fx.now = 30999; assert(fx:reconcile()); eq(#fx.driver.created, 1)
  fx.now = 31000; assert(fx.adapter:expire_telemetry(fx.scope, fx.now)); eq(#fx.driver.created, 2)
end)

test("retired unmaterialized creations cannot grow or repeatedly reconcile", function()
  local fx = fixture({})
  for n = 1, 20 do
    fx.projection.records = {record(n)}
    assert(fx:reconcile())
    fx.projection.records = {}
    fx.projection.tombstones = {record(n, "revoked")}
    assert(fx:reconcile())
    eq(next(fx.adapter._creating), nil)
    fx.projection.tombstones = {}
  end
  local reconciles, original = 0, fx.adapter.reconcile
  fx.adapter.reconcile = function(self, ...)
    reconciles = reconciles + 1; return original(self, ...)
  end
  for n = 1, 10 do
    fx.now = 32000 + n * 2000
    assert(fx.adapter:expire_telemetry(fx.scope, fx.now))
  end
  eq(reconciles, 0)
end)

test("removed creation reservations stop SDK creation retries without losing intent", function()
  local fx = fixture(); assert(fx:reconcile())
  local intent = assert(phones.removed(fx.driver, child(id(1))))
  assert(fx:reconcile())
  eq(next(fx.adapter._creating), nil)
  fx.now = 61000; assert(fx:reconcile())
  eq(#fx.driver.created, 1)
  eq(assert(phones.read(fx.driver, PARENT))[id(1)].intent_id, intent.intent_id)
end)

test("delayed child deletion retains one request until bounded retry or completion", function()
  local fx = fixture(); local c = fx:ready()
  fx.projection.records = {}
  for _ = 1, 100 do assert(fx:reconcile()) end
  eq(#fx.driver.deleted, 1)
  fx.now = 30999; assert(fx:reconcile()); eq(#fx.driver.deleted, 1)
  fx.now = 31000; assert(fx:reconcile()); eq(#fx.driver.deleted, 2)
  fx.parent.children = {}; assert(fx:reconcile())
  eq(fx.adapter._deleting[c.id], nil)
end)

test("SDK failure retries a fresh value and a lost stale transition without new traffic", function()
  local fx = fixture(); local c = fx:ready()
  local original, fail = c.emit_event, "distanceCentimeters"
  function c:emit_event(event)
    if event.attribute == fail then fail = nil; error("temporarily unavailable") end
    original(self, event)
  end
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 1, 1000, 1010), 1000))
  eq(c.latest.connectionState, "stale"); eq(fx.adapter:next_expiry(), 1200)
  assert(fx.adapter:expire_telemetry(fx.scope, 1200))
  eq(c.latest.distanceCentimeters, 101); eq(c.latest.connectionState, "connected")
  fail = "connectionState"
  assert(fx.adapter:expire_telemetry(fx.scope, 6000))
  eq(fx.adapter:next_expiry(), 6500)
  assert(fx.adapter:expire_telemetry(fx.scope, 6500))
  eq(c.latest.connectionState, "stale"); eq(fx.adapter:next_expiry(), nil)
  fail = "distanceCentimeters"
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 2, 7000, 2020), 7900))
  assert(fx.adapter:expire_telemetry(fx.scope, 8100))
  eq(c.latest.distanceCentimeters, 101); eq(c.latest.connectionState, "stale")
  eq(fx.adapter:next_expiry(), nil)
end)

test("live distances skip history while state transitions remain visible", function()
  local fx = fixture(); local c = fx:ready()
  for n = 1, 10 do
    assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, n, 1000+n, 1000+n), 1000+n))
  end
  eq(c.latest.distanceCentimeters, 101)
  eq(c.latest.distanceDisplay, "101.0 cm")
  assert(fx.adapter:expire_telemetry(fx.scope, 7000))
  assert(fx.adapter:disconnect(fx.scope))
  local distances, states = 0, {}
  for _, event in ipairs(c.events) do
    if event.attribute == "connectionState" then
      assert(not event.visibility or event.visibility.displayed ~= false)
      assert(not event.visibility or event.visibility.ephemeral ~= true)
      states[#states + 1] = event.value
    else
      distances = distances + 1
      eq(event.visibility.displayed, false)
      eq(event.visibility.ephemeral, true)
      eq(event.visibility.non_archivable, true)
    end
  end
  assert(distances >= 20)
  eq(table.concat(states, ","), "stale,connected,stale,offline")
  local baseline = assert(adapter.new_baseline({driver=fx.driver}))
  c:set_field(phones.ACTIVE, false)
  assert(baseline:queue_offline(PARENT, c.id)); c.thread:run_all()
  local event = c.events[#c.events-1]
  eq(event.attribute, "distanceDisplay"); eq(event.visibility.displayed, false)
end)

test("connection attempts retain only state history and require a new measurement", function()
  local fx = fixture(); local c = fx:ready()
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(), 1000))
  eq(fx.adapter:next_expiry(), 6000)
  local prior = #c.events
  for _ = 1, 20 do assert(fx.adapter:report_parent("CONNECTING", false, true)) end
  eq(c.latest.connectionState, "connecting"); eq(c.latest.distanceDisplay, "—")
  eq(fx.adapter:next_expiry(), nil)
  eq(#c.events-prior, 2)
  assert(fx.adapter:report_parent("BACKOFF", false, true))
  eq(c.latest.connectionState, "offline")
  assert(fx.adapter:report_parent("HELLO_SENT", false, true))
  eq(c.latest.connectionState, "connecting")
  assert(fx:reconcile()); assert(fx.adapter:report_parent("READY", false, true))
  eq(c.latest.connectionState, "stale")
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 2, 2000, 2401), 2000))
  eq(c.latest.connectionState, "connected"); eq(fx.adapter:next_expiry(), 7000)
  assert(fx.adapter:expire_telemetry(fx.scope, 6999)); eq(c.latest.connectionState, "connected")
  assert(fx.adapter:expire_telemetry(fx.scope, 7000)); eq(c.latest.connectionState, "stale")
  eq(fx.adapter:next_expiry(), nil)
end)
test("existing child identities survive restart and display rename", function()
  local fx = fixture(); local c = fx:ready(); c.label = "User name"
  fx:restart()
  assert(fx.adapter:report_parent("CONNECTING", false, true))
  eq(c.latest.connectionState, "connecting"); eq(c.latest.distanceDisplay, "—")
  eq(next(fx.adapter._children), nil)
  eq(next(fx.adapter._records), nil)
  assert(fx:reconcile()); eq(#fx.driver.created, 1)
  eq(c.label, "User name"); eq(#c.updates, 0)
end)
test("cm distance retains millimetre precision signed zero and unit", function()
  local fx = fixture(); local c = fx:ready()
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(), 1000))
  eq(c.latest.distanceCentimeters, 240.1); eq(c.latest.distanceDisplay, "240.1 cm")
  eq(c.latest.connectionState, "connected")
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 2, 1600, -251), 1600))
  eq(c.latest.distanceCentimeters, -25.1)
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 3, 2200, 0), 2200))
  eq(c.latest.distanceCentimeters, 0)
  for _, e in ipairs(c.events) do if e.attribute == "distanceCentimeters" then eq(e.unit, "cm") end end
end)
test("distance frames use owned removal projection until store revision changes", function()
  local fx = fixture(); local c = fx:ready()
  local read, reads = phones.read, 0
  phones.read = function(...) reads = reads + 1; return read(...) end
  local ok, err = pcall(function()
    assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 1, 1000, 1010), 1000))
    assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 2, 1100, 2020), 1100))
    eq(reads, 0)
    local intent = assert(phones.removed(fx.driver, c))
    eq(intent.record_id, id(1))
    local after_removed = reads
    assert(after_removed >= 1)
    assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 3, 1200, 3030), 1200))
    eq(reads, after_removed + 1); eq(c.latest.distanceCentimeters, 202)
    assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 4, 1300, 4040), 1300))
    eq(reads, after_removed + 1); eq(c.latest.distanceCentimeters, 202)
  end)
  phones.read = read
  assert(ok, err)
end)
test("legacy presence cannot fabricate zero or extend freshness", function()
  local fx = fixture(); local c = fx:ready()
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(), 1000))
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 2, 1600, 0, "presence.changed"), 1600))
  eq(c.latest.distanceCentimeters, 240.1)
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 3, 2300, 2612), 2300))
  eq(c.latest.distanceCentimeters, 261.2)
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 4, 9000, 0, "presence.changed"), 9000))
  eq(c.latest.connectionState, "stale"); eq(c.latest.distanceDisplay, "—")
  eq(c.latest.distanceCentimeters, 261.2); eq(c.latest.presence, nil)
end)
test("two phones cannot overwrite each other's numeric distance", function()
  local fx = fixture({record(1), record(2)}); fx:ready()
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 1, 1000, 150), 1000))
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(2, 1, 1000, 3200), 1000))
  eq(fx.parent.children[1].latest.distanceCentimeters, 15)
  eq(fx.parent.children[2].latest.distanceCentimeters, 320)
end)
test("wrong parent generation record future invalid and replay are rejected", function()
  local fx = fixture(); local c = fx:ready()
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(), 1000))
  for key, value in pairs({parent_id = OTHER, credential_generation = "9", record_id = id(7),
      distance_mm = 99001, measured_at_ms = "9000", quality = 101}) do
    local event = telemetry(1, 2, 1500); event[key] = value
    assert(not fx.adapter:apply_telemetry(fx.scope, event, 1500))
  end
  assert(not fx.adapter:apply_telemetry(fx.scope, telemetry(), 1000))
  eq(c.latest.distanceCentimeters, 240.1)
end)
test("disconnect and stale never replace the last number with zero", function()
  local fx = fixture(); local c = fx:ready()
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(), 1000))
  assert(fx.adapter:expire_telemetry(fx.scope, 7000)); eq(c.latest.connectionState, "stale"); assert(c.is_online)
  assert(fx.adapter:disconnect(fx.scope)); eq(c.latest.connectionState, "offline"); assert(not c.is_online)
  eq(c.latest.distanceCentimeters, 240.1)
  assert(fx:reconcile()); eq(c.latest.connectionState, "stale"); assert(c.is_online)
end)
test("suspending freshness works outside READY and preserves the last number", function()
  local fx = fixture(); local c = fx:ready()
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(), 1000))
  fx.scope.phase_value = "BACKOFF"
  fx.scope.actor = false
  assert(not fx.adapter:disconnect(fx.scope, true))
  eq(c.latest.connectionState, "connected")
  fx.scope.actor = true
  assert(fx.adapter:disconnect(fx.scope, true))
  eq(c.latest.connectionState, "stale"); eq(c.latest.distanceDisplay, "—")
  eq(c.latest.distanceCentimeters, 240.1); assert(c.is_online)
  assert(next(fx.adapter._range) == nil)
  fx.scope.phase_value = "READY"
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 2, 1100, 2300), 1100))
  eq(c.latest.connectionState, "connected"); eq(c.latest.distanceCentimeters, 230)
end)
test("deleted phone persists intent and never reappears after restart", function()
  local fx = fixture({record(1), record(2)}); local c = fx:ready()
  local intent = assert(phones.removed(fx.driver, c))
  eq(intent.operation, "deleteRegistration"); eq(intent.record_id, id(1))
  local again = assert(phones.removed(fx.driver, c)); eq(again.intent_id, intent.intent_id)
  table.remove(fx.parent.children, 1)
  fx:restart(); assert(fx:reconcile()); eq(#fx.driver.created, 2)
  eq(#fx.driver.requests, 1); eq(fx.driver.requests[1].intent_id, intent.intent_id)
  fx.now = 7000; assert(fx.adapter:expire_telemetry(fx.scope, fx.now)); eq(#fx.driver.requests, 2)
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(1, 2, 7000, 0), 7000))
  eq(fx.parent.children[1].latest.distanceCentimeters, nil)
end)
test("removed SDK object is never touched while reporting a reconnect", function()
  local fx = fixture(); local c = fx:ready()
  assert(phones.removed(fx.driver, c))
  fx.parent.children = {}
  for key in pairs(c) do c[key] = nil end
  setmetatable(c, {__index = function() error("deleted SDK object accessed") end})
  fx.adapter:report_parent("BACKOFF", false, true)
  assert(not fx.parent.is_online)
  fx.now = 7000
  assert(fx.adapter:expire_telemetry(fx.scope, fx.now))
end)
test("reconcile releases a deleted SDK reference and delivers its removal", function()
  local fx = fixture({record(1), record(2)}); local c = fx:ready()
  local old_id = c.id
  local survivor = fx.parent.children[2]
  local intent = assert(phones.removed(fx.driver, c))
  table.remove(fx.parent.children, 1)
  for key in pairs(c) do c[key] = nil end
  setmetatable(c, {__index = function() error("deleted SDK object accessed") end})
  assert(fx:reconcile())
  eq(fx.scope.unbinds[old_id], true)
  eq(#fx.driver.requests, 1)
  eq(fx.driver.requests[1].intent_id, intent.intent_id)
  assert(fx.adapter:apply_telemetry(fx.scope, telemetry(2, 2, 1000, 1250), 1000))
  eq(survivor.latest.distanceCentimeters, 125)
  eq(survivor.latest.connectionState, "connected")
  fx.projection.records = {record(2)}
  assert(fx:reconcile())
  eq(phones.read(fx.driver, PARENT)[id(1)], nil)
end)
test("missing enumeration alone cannot unlink or recreate a known phone", function()
  local fx = fixture(); fx:ready(); fx.parent.children = {}
  fx:restart(); assert(fx:reconcile()); eq(#fx.driver.created, 1); eq(#fx.driver.requests, 0)
end)
test("deleted bindings are released after stale reporting and parent purge", function()
  for _, purge in ipairs({false, true}) do
    local fx = fixture(); local c = fx:ready(); local old_id = c.id
    assert(phones.removed(fx.driver, c)); fx.parent.children = {}
    for key in pairs(c) do c[key] = nil end
    setmetatable(c, {__index = function() error("deleted SDK object accessed") end})
    fx.adapter:report_parent("BACKOFF", false, true)
    if purge then assert(fx.adapter:purge(fx.scope))
    else assert(fx:reconcile()); eq(#fx.driver.requests, 1) end
    eq(fx.scope.unbinds[old_id], true)
  end
end)
test("deletion before added binding survives restart without recreation", function()
  local fx = fixture(); assert(fx:reconcile())
  local pending = assert(phones.read(fx.driver, PARENT))[id(1)]
  eq(pending.child_id, false)
  local created = child(id(1))
  local removal = assert(phones.removed(fx.driver, created))
  fx:restart(); assert(fx:reconcile())
  eq(#fx.driver.created, 1); eq(#fx.driver.requests, 1)
  eq(fx.driver.requests[1].intent_id, removal.intent_id)
end)
test("board confirmed deletion cleans the view without another delete intent", function()
  local fx = fixture(); local c = fx:ready(); fx.projection.records = {}
  assert(fx:reconcile()); eq(fx.driver.deleted[1], c.id)
  eq(phones.removed(fx.driver, c), false); eq(#fx.driver.requests, 0)
end)
test("cross parent duplicate mapping invalid projection and ninth phone fail closed", function()
  local fx = fixture(); fx.parent.children = {child(id(1), OTHER)}; assert(not fx:reconcile())
  fx.parent.children = {child(id(1)), child(id(1))}; assert(not fx:reconcile())
  fx.parent.children = {}; fx.projection.board_id = "bad"; assert(not fx:reconcile())
  fx.projection.board_id = BOARD; for n = 1, 9 do fx.projection.records[n] = record(n) end
  assert(not fx:reconcile()); eq(#fx.driver.created, 0)
end)
test("create and delete failures remain retryable", function()
  local fx = fixture(); fx.driver.fail_create = true; assert(not fx:reconcile())
  fx.driver.fail_create = false; local c = fx:ready(); fx.projection.records = {}
  fx.driver.fail_delete = true; assert(not fx:reconcile()); fx.driver.fail_delete = false
  assert(fx:reconcile()); eq(fx.driver.deleted[#fx.driver.deleted], c.id)
end)
test("bridge migrates away from list after child creation requests", function()
  local fx = fixture(); fx.parent.profile.components.main.capabilities[config.namespace .. ".rangelinkLinked1"] = {}
  assert(fx:reconcile()); eq(#fx.driver.created, 1); eq(fx.parent.updates[1].profile, "uwb-bridge")
end)
test("child first baseline is parent blind and cannot overwrite fresh projection", function()
  local fx = fixture(); local c = child(id(1)); fx.parent.children = {c}
  local baseline = assert(adapter.new_baseline({driver = fx.driver}))
  assert(baseline:queue_offline(PARENT, c.id)); eq(#c.events, 0)
  assert(fx:reconcile()); c.thread:run_all(); eq(c.latest.connectionState, "stale"); assert(c.is_online)
  c:set_field(phones.ACTIVE, nil); assert(baseline:queue_offline(PARENT, c.id)); c.thread:run_all()
  eq(c.latest.connectionState, "offline"); eq(c.latest.distanceCentimeters, nil)
  assert(not baseline:queue_offline(OTHER, c.id))
end)
test("purging parent clears owned deletion markers and keeps other parents isolated", function()
  local a, b = fixture(), fixture({record(2)}, OTHER); local c = a:ready(); b:ready()
  a.adapter._requested[c.id], a.adapter._child_online[c.id] = "profile", true
  a.adapter._deleting[c.id], a.adapter._creating[id(1)] = true, 1000
  assert(phones.removed(a.driver, c)); assert(a.adapter:purge(a.scope))
  eq(next(a.adapter._requested), nil); eq(next(a.adapter._child_online), nil)
  eq(next(a.adapter._deleting), nil); eq(next(a.adapter._creating), nil)
  eq(next(assert(phones.read(a.driver, PARENT))), nil)
  assert(next(assert(phones.read(b.driver, OTHER))))
end)
test("store corruption and foreign child deletion cannot grant unlink authority", function()
  local fx = fixture(); local c = fx:ready()
  local foreign = child(id(1)); foreign.id = "foreign"
  assert(not phones.removed(fx.driver, foreign)); eq(#fx.driver.requests, 0)
  local key = next(fx.driver.datastore); fx.driver.datastore[key] = {invalid = {}}
  assert(not fx:reconcile()); assert(not phones.removed(fx.driver, c))
end)
print("Phone child projection tests passed: " .. count)
