local sha256 = require "domain.sha256"
local board_identity = require "domain.board_identity"

local configuration = {}

function configuration.request(password, session)
  if type(password) ~= "string" or #password > 64
      or not board_identity.valid(session) then return nil end
  local ok, count = pcall(utf8.len, password)
  if not ok or not count or count < 8 then return nil end
  local key = sha256.uncached_hex("RangeLink registration v1\0" .. password)
    :gsub("..", function(byte) return string.char(tonumber(byte, 16)) end)
  return "RLE1" .. session .. key
end

function configuration.reply(body, session)
  if type(body) ~= "string" or #body ~= 27 or body:sub(1, 4) ~= "RLA1"
      or not board_identity.valid(session) or body:sub(5, 26) ~= session
      or (body:byte(27) ~= 0 and body:byte(27) ~= 1) then return nil end
  return {session_binding = session, configured = body:byte(27) == 1}
end

function configuration.emit(parent, status)
  local capability = require("st.capabilities")[require("config").namespace .. ".rangelinkPhoneDirectory"]
  if capability and capability.passwordStatus then
    parent:emit_event(capability.passwordStatus(status))
  end
end

return configuration
