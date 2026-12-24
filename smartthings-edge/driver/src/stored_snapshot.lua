local canonical = require "domain.canonical"
local stored = {}

function stored.plain(datastore, value)
  if type(value) == "table" and getmetatable(value) ~= nil then
    -- Invoke the trusted SDK root's getter, never a method supplied by the
    -- stored value. The SDK's private registry rejects foreign proxies.
    local ok, plain = pcall(function()
      return datastore.get_serializable(value)
    end)
    if not ok or type(plain) ~= "table" then
      return nil, "stored_proxy_invalid"
    end
    value = plain
  end
  return value
end

function stored.snapshot(datastore, value)
  local plain, err = stored.plain(datastore, value)
  if err then return nil, err end
  return canonical.snapshot(plain)
end

return stored
