local identity = require "domain.board_identity"
local config = {}
function config.request(_preferences, session)
  if not identity.valid(session) then return nil end
  -- Ignore legacy preferences: every board now uses modem sleep only.
  -- Dormant timing fields retain the existing wire format for older boards.
  return "RLP1" .. session .. string.char(0, 0, 50, 0, 60)
end
function config.reply(body, pending)
  if type(body) ~= "string" or #body ~= 32 or body:sub(1, 4) ~= "RLQ1"
      or type(pending) ~= "string" or #pending ~= 31
      or body:sub(5, 31) ~= pending:sub(5)
      or body:byte(32) > 1 then return nil end
  return body:byte(32) == 1
end
return config
