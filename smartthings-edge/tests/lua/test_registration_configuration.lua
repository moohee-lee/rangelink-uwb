local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root .. "/../protocol/generated/lua/?.lua;" .. package.path
local configuration = require "registration_configuration"
local session = "AAECAwQFBgcICQoLDA0ODw"
local body = assert(configuration.request("test-password", session))
assert(#body == 58 and body:sub(1, 26) == "RLE1" .. session)
local hex = body:sub(27):gsub(".", function(c) return string.format("%02x", c:byte()) end)
assert(hex == "8e2c43ace274ba80af2d9e12c7976925df81360774322ea033088d51c8d0c618")
assert(not body:find("test-password", 1, true))
for _, password in ipairs({"", "1234567", string.rep("x", 65), string.char(255) .. "password"}) do
  assert(not configuration.request(password, session))
end
assert(configuration.request(string.rep("가", 8), session))
assert(not configuration.request(string.rep("가", 22), session))
assert(not configuration.request("test-password", "not-a-session"))
local reply = "RLA1" .. session .. string.char(1)
assert(configuration.reply(reply, session).configured == true)
assert(configuration.reply(reply:sub(1, 26) .. string.char(0), session).configured == false)
for i = 0, 26 do assert(not configuration.reply(reply:sub(1, i), session)) end
assert(not configuration.reply(reply .. "x", session))
assert(not configuration.reply(reply:sub(1, 26) .. string.char(2), session))
assert(not configuration.reply(reply, "AQECAwQFBgcICQoLDA0ODw"))
print("Registration configuration framing: PASS")
