local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/driver/src/?/init.lua;" .. edge_root
    .. "/../protocol/generated/lua/?.lua;" .. package.path

local PARENT = "10000000-0000-4000-8000-000000000001"
local RECORD = "20000000-0000-4000-8000-000000000001"
local INTENT = "30000000-0000-4000-8000-000000000001"

package.preload["st.utils"] = function()
  return {generate_uuid_v4 = function() return INTENT end}
end
package.preload["st.device"] = function()
  return {NETWORK_TYPE_CHILD="DEVICE_EDGE_CHILD", NETWORK_TYPE_LAN="DEVICE_LAN"}
end

local calls = {}
local warnings = {}
local diagnostic_config = require "config"
local original_diagnostics = diagnostic_config.failure_diagnostics
-- Baseline assertions use the documented default; the enabled lifecycle and
-- replay integration is exercised separately below.
diagnostic_config.failure_diagnostics = false
package.preload.log = function()
  return {info=function() end, warn=function(message) warnings[#warnings + 1] = message end}
end
local runtime = {}
function runtime.submit_child_intent(_self, child_id, intent)
  calls[#calls + 1] = {kind = "intent", child_id = child_id, intent = intent}
  return true
end
function runtime.submit_parent_intent(_self, parent_id, intent)
  calls[#calls + 1] = {kind = "parent_intent", parent_id = parent_id, intent = intent}
  return true
end
function runtime.refresh_child(_self, child_id)
  calls[#calls + 1] = {kind = "refresh_child", child_id = child_id}
  return true
end
function runtime.refresh_parent(_self, parent_id, presentation_only)
  calls[#calls + 1] = {kind = "refresh_parent", parent_id = parent_id,
    presentation_only = presentation_only}
  return true
end
function runtime.child_init(_self, parent_id, child_id)
  calls[#calls + 1] = {kind = "child_init", parent_id = parent_id, child_id = child_id}
  return true
end
function runtime.parent_init(_self, parent_id, device)
  calls[#calls + 1] = {kind = "parent_init", parent_id = parent_id, device = device}
  return {}
end
function runtime.parent_added(_self, parent_id, device)
  calls[#calls + 1] = {kind = "parent_added", parent_id = parent_id, device = device}
  return {}
end
function runtime.purge_parent_inline(_self, parent_id, reason)
  calls[#calls + 1] = {kind = "purge", parent_id = parent_id, reason = reason}
  return true
end

package.loaded.production_runtime = {
  for_driver = function() return runtime end,
}
local management_capability = {ID = "__NAMESPACE__.rangelinkPhoneDirectory"}
function management_capability.unlinkRequest(value, options)
  return {value = value, options = options}
end
package.preload["st.capabilities"] = function()
  return {[management_capability.ID] = management_capability}
end

local commands = require "commands"
local lifecycle = require "lifecycle"
local phones = require "phone_devices"
local discovery_guard = require "domain.discovery_guard"

local completed = 0
local function test(name, body)
  calls = {}
  warnings = {}
  local ok, err = pcall(body)
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end
local function equal(actual, expected)
  assert(actual == expected,
    "expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

local function device(kind)
  local value = {
    id = kind == "child" and "child-a" or PARENT,
    type = kind == "child" and "EDGE_CHILD" or "LAN",
    parent_device_id = kind == "child" and PARENT or nil,
    parent_assigned_child_key = kind == "child" and RECORD or nil,
    log = {warn = function() end},
    parent_lookups = 0,
  }
  function value:get_parent_device()
    self.parent_lookups = self.parent_lookups + 1
    error("parent lookup is forbidden")
  end
  return value
end

test("SDK devices without a logger still report fixed failures", function()
  local old = runtime.parent_init
  runtime.parent_init = function() return nil, "runtime_adapter_create_failed" end
  local parent = device("parent")
  parent.log = nil
  assert(not lifecycle.init({}, parent))
  equal(warnings[1], "RangeLink parent runtime failed: runtime_adapter_create_failed")
  runtime.parent_init = old
  require("safe_log")({}, "fixed_test_error")
  equal(warnings[2], "fixed_test_error")
end)

test("existing parent refreshes its settings profile without touching child or registration state", function()
  local parent = device("parent")
  local updates, supported = 0, false
  function parent.supports_capability(_self, capability)
    assert(capability == management_capability)
    return supported
  end
  function parent.try_update_metadata(_self, metadata)
    assert(metadata.profile == require("config").bridge_profile)
    assert(next(metadata, "profile") == nil)
    updates = updates + 1
  end
  assert(lifecycle.init({}, parent)); equal(updates, 1)
  supported = true
  assert(lifecycle.init({}, parent)); equal(updates, 2)
  local child = device("child")
  child.try_update_metadata = function() error("child profile must remain actor-owned") end
  assert(lifecycle.init({}, child))
  for _, call in ipairs(calls) do assert(call.kind ~= "intent" and call.kind ~= "purge") end
end)

test("SDK empty and null-like parent IDs do not turn LAN parents into children", function()
  for _, missing in ipairs({"", false, {}}) do
    local parent = device("parent")
    parent.parent_device_id = missing
    assert(lifecycle.init({}, parent))
    equal(calls[#calls].kind, "parent_init")
    assert(commands.refresh({}, parent))
    equal(calls[#calls].kind, "refresh_parent")
    assert(lifecycle.info_changed({}, parent))
    equal(calls[#calls].kind, "refresh_parent")
  end
end)

test("SDK LAN hub parent reference and Edge child network types route separately", function()
  local parent = device("parent")
  parent.type = nil
  parent.network_type = "DEVICE_LAN"
  parent.parent_device_id = "40000000-0000-4000-8000-000000000001"
  assert(lifecycle.init({}, parent))
  equal(calls[#calls].kind, "parent_init")
  assert(commands.refresh({}, parent))
  equal(calls[#calls].kind, "refresh_parent")
  local child = device("child")
  child.type = nil
  child.network_type = "DEVICE_EDGE_CHILD"
  assert(lifecycle.init({}, child))
  equal(calls[#calls].kind, "child_init")
  assert(commands.refresh({}, child))
  equal(calls[#calls].kind, "refresh_child")
  equal(child.parent_lookups, 0)
end)

test("refresh routes by registered device identity without parent resolution", function()
  local child = device("child")
  local parent = device("parent")
  assert(commands.refresh({}, child))
  assert(commands.refresh({}, parent))
  equal(calls[1].kind, "refresh_child")
  equal(calls[2].kind, "refresh_parent")
  assert(calls[2].presentation_only, "Bridge UI refresh must preserve healthy TLS")
  equal(child.parent_lookups, 0)
end)

test("profile label and unchanged preference events only reconcile the presentation", function()
  local parent = device("parent")
  parent.preferences = {registrationPassword = "test-only-password", physicalClaimCode = "old-claim"}
  for _, previous in ipairs({
      {label = "previous name", preferences = parent.preferences},
      {profile = {id = "previous-profile"}, preferences = {
        registrationPassword = "test-only-password", physicalClaimCode = "old-claim"}},
  }) do
    assert(lifecycle.info_changed({}, parent, "infoChanged", {old_st_store = previous}))
    equal(calls[#calls].presentation_only, true)
  end
  parent.preferences = {}
  assert(lifecycle.info_changed({}, parent, "infoChanged", {old_st_store = {preferences = {}}}))
  equal(calls[#calls].presentation_only, true)
end)

test("actual connection preference edits and an unknown baseline retain authenticated refresh", function()
  local parent = device("parent")
  for _, key in ipairs({"registrationPassword", "physicalClaimCode"}) do
    for _, previous in ipairs({{}, {[key] = "old-test-value"}}) do
      parent.preferences = {[key] = "new-test-value"}
      assert(lifecycle.info_changed({}, parent, "infoChanged", {old_st_store = {preferences = previous}}))
      assert(not calls[#calls].presentation_only)
    end
    parent.preferences = {}
    assert(lifecycle.info_changed({}, parent, "infoChanged", {
      old_st_store = {preferences = {[key] = "old-test-value"}}}))
    assert(not calls[#calls].presentation_only)
  end
  assert(lifecycle.info_changed({}, parent, "infoChanged", {}))
  assert(not calls[#calls].presentation_only)
  local before = #calls
  assert(lifecycle.info_changed({}, device("child"), "infoChanged", {}))
  equal(#calls, before + 1)
  assert(calls[#calls].presentation_only)
end)

test("child lifecycle stays parent-blind and parent removal purges inline", function()
  local child = device("child")
  local parent = device("parent")
  assert(lifecycle.added({}, child))
  equal(calls[1].kind, "child_init")
  equal(calls[1].parent_id, PARENT)
  equal(child.parent_lookups, 0)
  assert(lifecycle.added({}, parent))
  assert(lifecycle.init({}, parent))
  equal(calls[2].kind, "parent_added")
  equal(calls[3].kind, "parent_init")
  assert(lifecycle.removed({}, parent))
  equal(calls[4].kind, "purge")
  equal(calls[4].reason, "parent_removed")
end)

test("removing a legacy child view never unlinks the phone", function()
  local child = device("child")
  assert(lifecycle.removed({datastore = {}}, child))
  equal(#calls, 0)
  equal(child.parent_lookups, 0)
end)

test("parent lifecycle clears creation backoff before immediate re-add", function()
  local board = "AAECAwQFBgcICQoLDA0ODw"
  local driver = {_uwb_discovery_guard = discovery_guard.new_state()}
  local parent = device("parent")
  parent.device_network_id = "uwb:" .. board
  for _, handler in ipairs({lifecycle.added, lifecycle.init, lifecycle.removed}) do
    assert(discovery_guard.mark_creating(driver._uwb_discovery_guard, board, 1000, 120000, 8))
    assert(handler(driver, parent))
    assert(not discovery_guard.is_creating(driver._uwb_discovery_guard, board, 1001))
  end
  local original = runtime.purge_parent_inline
  runtime.purge_parent_inline = function() return nil, "test_purge_interrupted" end
  assert(discovery_guard.mark_creating(driver._uwb_discovery_guard, board, 1000, 120000, 8))
  assert(not lifecycle.removed(driver, parent))
  assert(not discovery_guard.is_creating(driver._uwb_discovery_guard, board, 1001))
  runtime.purge_parent_inline = original
end)

test("owned child deletion queues exact unlink and retains it when parent is offline", function()
  local driver = {datastore = {}}
  local child = device("child")
  assert(phones.reconcile(driver, PARENT, "AAECAwQFBgcICQoLDA0ODw", {[RECORD] = true}, {[RECORD] = child.id}))
  assert(lifecycle.removed(driver, child))
  equal(#calls, 1); equal(calls[1].parent_id, PARENT)
  equal(calls[1].intent.operation, "deleteRegistration"); equal(calls[1].intent.record_id, RECORD)
  local first_id = calls[1].intent.intent_id
  local original = runtime.submit_parent_intent
  runtime.submit_parent_intent = function() return nil, "board_context_absent" end
  assert(lifecycle.removed(driver, child)); runtime.submit_parent_intent = original
  local saved = assert(phones.read(driver, PARENT))[RECORD]
  assert(saved.removed); equal(saved.intent_id, first_id); equal(child.parent_lookups, 0)
end)

test("foreign child cannot submit another owned phone's removal", function()
  local driver = {datastore = {}}; local child = device("child")
  assert(phones.reconcile(driver, PARENT, "AAECAwQFBgcICQoLDA0ODw", {[RECORD] = true}, {[RECORD] = "different-child"}))
  assert(not lifecycle.removed(driver, child)); equal(#calls, 0)
  assert(not assert(phones.read(driver, PARENT))[RECORD].removed)
end)

test("legacy unlink and threshold menu entry points are removed", function()
  assert(commands.unlink_phone == nil and commands.set_threshold == nil and commands.manage_phone == nil)
end)

test("enabled journal persists startup and replays through presentation-only refresh", function()
  diagnostic_config.failure_diagnostics = true
  local parent = device("parent")
  parent.fields = {}
  function parent:get_field(key) return self.fields[key] end
  function parent:set_field(key, value, options)
    assert(options.persist == true); self.fields[key] = value
  end
  local saves = 0
  local driver = {datastore = {save = function() saves = saves + 1 end}}
  assert(lifecycle.init(driver, parent))
  equal(saves, 1)
  assert(warnings[1]:find("RL lifecycle init", 1, true))
  assert(commands.refresh(driver, parent))
  equal(calls[#calls].kind, "refresh_parent")
  equal(calls[#calls].presentation_only, true)
  equal(saves, 1)
  assert(warnings[#warnings]:find("RL replay end " .. PARENT .. " 1", 1, true))
  local old = runtime.parent_init
  runtime.parent_init = function() return nil, "runtime_adapter_create_failed" end
  assert(not lifecycle.init(driver, parent))
  equal(warnings[#warnings], "RangeLink parent runtime failed: runtime_adapter_create_failed")
  runtime.parent_init = old
  diagnostic_config.failure_diagnostics = false
end)
diagnostic_config.failure_diagnostics = original_diagnostics
io.write(string.format("production handler tests passed: %d\n", completed))
