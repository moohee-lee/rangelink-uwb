local capabilities = require "st.capabilities"
local Driver = require "st.driver"
local commands = require "commands"
local discovery = require "discovery"
local lifecycle = require "lifecycle"
local production_runtime = require "production_runtime"

local capability_handlers = {
  [capabilities.refresh.ID] = {[capabilities.refresh.commands.refresh.NAME] = commands.refresh},
}

local driver = Driver("uwb-presence-lan-bridge", {
  -- LAN receive/sleep must not serialize unrelated board device threads.
  shared_device_thread_enabled = false,
  discovery = discovery.start,
  lifecycle_handlers = {
    init = lifecycle.init,
    added = lifecycle.added,
    removed = lifecycle.removed,
    infoChanged = lifecycle.info_changed,
  },
  capability_handlers = capability_handlers,
})

assert(production_runtime.install(driver))
assert(discovery.install_recovery(driver))
driver:run()
