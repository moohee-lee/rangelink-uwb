local production_runtime = require "production_runtime"
local phones = require "phone_devices"
local warn = require "safe_log"
local is_child = require "device_kind"

local commands = {}

function commands.refresh(driver, device)
  if not is_child(device) then warn(device, nil, driver) end
  local runtime = production_runtime.for_driver(driver)
  if not runtime then warn(device, "runtime_unavailable"); return nil end
  local refreshed, err
  if is_child(device) then refreshed, err = runtime:refresh_child(device.id)
  else refreshed, err = runtime:refresh_parent(device.id, true) end
  if not refreshed then warn(device, "refresh_failed: " .. tostring(err)); return nil end
  return true
end

function commands.on_child_removed(driver, child)
  if not is_child(child) then return nil end
  -- Persist the exact owned binding before trying to route through a parent
  -- that may not have started yet. READY reconciliation retries this request.
  local intent, err = phones.removed(driver, child)
  if intent == false then return true end
  if not intent then warn(child, err); return nil end
  local runtime = production_runtime.for_driver(driver)
  if runtime then runtime:submit_parent_intent(child.parent_device_id, intent) end
  return true
end

return commands
