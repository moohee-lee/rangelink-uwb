local commands = require "commands"
local production_runtime = require "production_runtime"
local warn = require "safe_log"
local is_child = require "device_kind"
local board_identity = require "domain.board_identity"
local discovery_guard = require "domain.discovery_guard"
local config = require "config"

local lifecycle = {}

local function clear_creation(driver, device)
  local board_id = board_identity.from_parent(device)
  if board_id then discovery_guard.clear_creating(driver._uwb_discovery_guard, board_id) end
end

local function runtime_for(driver, device)
  local runtime = production_runtime.for_driver(driver)
  if not runtime then warn(device, "RangeLink lifecycle: runtime unavailable") end
  return runtime
end

local function initialize(driver, device, added)
  local runtime = runtime_for(driver, device)
  if not runtime then return nil end
  if is_child(device) then
    local initialized, init_err = runtime:child_init(
      device.parent_device_id, device.id)
    if not initialized then
      warn(device, "RangeLink child baseline failed: " .. tostring(init_err))
      return nil
    end
    return true
  end
  warn(device, "RL lifecycle init", driver)
  -- SDK presence completes creation even if later runtime initialization fails.
  clear_creation(driver, device)
  local context, context_err
  if added then
    context, context_err = runtime:parent_added(device.id, device)
  else
    context, context_err = runtime:parent_init(device.id, device)
  end
  if not context then
    warn(device, "RangeLink parent runtime failed: " .. tostring(context_err))
    return nil
  end
  -- Rebind existing Bridges too: removed preferences must disappear after an
  -- upgrade without deleting the device or its pairing credentials.
  if type(device.try_update_metadata) == "function" then
    local ok, result = pcall(device.try_update_metadata, device, {profile = config.bridge_profile})
    if not ok or result == false then warn(device, "RangeLink parent profile update failed") end
  end
  return true
end

function lifecycle.init(driver, device)
  return initialize(driver, device, false)
end

function lifecycle.added(driver, device)
  return initialize(driver, device, true)
end

function lifecycle.removed(driver, device)
  local runtime = runtime_for(driver, device)
  if not runtime then return nil end
  if is_child(device) then
    return commands.on_child_removed(driver, device)
  end
  clear_creation(driver, device)
  local purged, purge_err = runtime:purge_parent_inline(
    device.id, "parent_removed")
  if not purged then
    warn(device, "RangeLink parent purge failed: " .. tostring(purge_err))
    return nil
  end
  return true
end

function lifecycle.info_changed(driver, device, _, args)
  if is_child(device) then
    local runtime = runtime_for(driver, device)
    if runtime then runtime:refresh_parent(device.parent_device_id, true) end
    return true
  end
  -- Profile/label updates only rebind the view. Reconnecting here would close
  -- the authenticated session that delivered the new phone profile.
  local old = args and args.old_st_store and args.old_st_store.preferences
  local current = device.preferences or {}
  local presentation_only = type(old) == "table"
      and old.registrationPassword == current.registrationPassword
      and old.physicalClaimCode == current.physicalClaimCode
  local runtime = runtime_for(driver, device)
  if not runtime then return nil end
  local refreshed, refresh_err = runtime:refresh_parent(device.id, presentation_only)
  if not refreshed then
    warn(device, "RangeLink parent refresh failed: " .. tostring(refresh_err))
    return nil
  end
  return true
end

return lifecycle
