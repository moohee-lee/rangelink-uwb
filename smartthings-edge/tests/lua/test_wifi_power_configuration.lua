local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root .. "/../protocol/generated/lua/?.lua;" .. package.path
local config = require "wifi_power_configuration"
local session = "AAECAwQFBgcICQoLDA0ODw"
local defaults = assert(config.request({}, session))
assert(defaults == "RLP1" .. session .. string.char(0, 0, 50, 0, 60))
assert(config.request(nil, session) == defaults)
-- Hidden preferences can remain on existing devices. None may re-enable
-- periodic wakeups or prevent the migration to save-only mode.
for _, preferences in ipairs({
  {wifiPowerMode = "periodic", wifiPowerPeriodMinutes = 1, wifiPowerActiveSeconds = 5},
  {wifiPowerMode = "save"}, {wifiPowerMode = "invalid"},
  {wifiPowerPeriodMinutes = 1440, wifiPowerActiveSeconds = 3600},
  {wifiPowerPeriodMinutes = 0}, {wifiPowerPeriodMinutes = "50"},
  {wifiPowerActiveSeconds = -1}, {wifiPowerActiveSeconds = 1.5},
}) do assert(config.request(preferences, session) == defaults) end
local reply = "RLQ1" .. defaults:sub(5) .. string.char(1)
assert(config.reply(reply, defaults) == true)
local other_session = "RLP1AQECAwQFBgcICQoLDA0ODw" .. defaults:sub(27)
assert(not config.reply(reply, other_session))
local old_periodic = defaults:sub(1, 26) .. string.char(1, 0, 50, 0, 60)
assert(not config.reply(reply, old_periodic))
assert(not config.reply(reply:sub(1, 31) .. string.char(2), defaults))
assert(not config.reply(reply, nil))
assert(not config.reply(reply .. "x", defaults))
for length = 0, 31 do assert(not config.reply(reply:sub(1, length), defaults)) end
assert(config.reply(reply:sub(1, 31) .. string.char(0), defaults) == false)
assert(not config.request({}, "not-a-session"))
print("Wi-Fi power configuration: PASS (save-only migration, stale preferences, exact session ACK)")
