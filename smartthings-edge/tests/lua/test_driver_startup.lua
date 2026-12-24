local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
  .. "/../protocol/generated/lua/?.lua;" .. package.path
local config = require "config"
local callbacks = {}
for _, name in ipairs({"delete_phone", "refresh", "approve", "reject",
    "revoke", "delete_registration", "set_threshold", "manage_phone", "unlink_phone"}) do
  callbacks[name] = function() end
end
package.loaded.commands = callbacks
package.loaded.lifecycle = {}
package.loaded.production_runtime = {install = function() return true end}
package.loaded.discovery = {start = function() end, install_recovery = function() return true end}
local capabilities = {}
local function capability(name, command_names)
  local value = {ID = name, commands = {}}
  for _, command in ipairs(command_names) do value.commands[command] = {NAME = command} end
  capabilities[name] = value
  return value
end
capability("refresh", {"refresh"})
capability(config.namespace .. ".registrationControl", {"approve", "reject", "revoke", "deleteRegistration"})
capability(config.namespace .. ".registrationApproval", {"approve", "reject"})
capability(config.namespace .. ".registrationManagement", {"revoke", "deleteRegistration"})
capability(config.namespace .. ".rangingStatus", {"setThreshold"})
local management_id = config.namespace .. ".rangelinkPhoneDirectory"
package.loaded["st.capabilities"] = capabilities
local options, ran
package.loaded["st.driver"] = function(_, value)
  options = value
  return {run = function() ran = true end}
end
for _, updated in ipairs({false, true}) do
  capabilities[management_id] = updated
    and {ID = management_id, commands = {deletePhone = {NAME = "deletePhone"},
      unlinkPhone = {NAME = "unlinkPhone"}}} or nil
  ran = false
  assert(loadfile(edge_root .. "/driver/src/init.lua"))()
  assert(ran)
  local handlers = options.capability_handlers
  assert(handlers[config.namespace .. ".registrationControl"] == nil)
  assert(handlers[config.namespace .. ".rangingStatus"] == nil)
  assert(handlers[management_id] == nil)
  assert(handlers.refresh.refresh == callbacks.refresh)
  for index = 1, 8 do
    assert(handlers[config.namespace .. ".rangelinkLinked" .. index] == nil)
    assert(handlers[config.namespace .. ".rangelinkRequest" .. index] == nil)
  end
end
print("Driver startup with absent/available management metadata: PASS")
