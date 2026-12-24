-- Test model of the documented Edge datastore boundary: assigning a table
-- transfers its contents into an SDK-owned proxy, including nested tables.
-- get_serializable is the only supported way to recover a plain snapshot.
local backing = setmetatable({}, {__mode = "k"})
local proxy_mt, convert
local function serialize(value)
  local data = assert(backing[value], "foreign datastore proxy")
  local plain = {}
  for key, item in pairs(data) do
    if type(item) == "table" then item = serialize(item) end
    plain[key] = item
  end
  return plain
end
proxy_mt = {
  __index = function(value, key)
    if key == "get_serializable" then return serialize end
    return backing[value][key]
  end,
  __newindex = function(value, key, item) backing[value][key] = convert(item) end,
  __pairs = function(value) return pairs(backing[value]) end,
}
convert = function(value)
  if type(value) ~= "table" then return value end
  if backing[value] then return value end
  assert(getmetatable(value) == nil, "foreign table metatable")
  local data = {}
  for key, item in pairs(value) do data[key] = convert(item) end
  for key in pairs(value) do value[key] = nil end
  backing[value] = data
  return setmetatable(value, proxy_mt)
end
return {init = function() return convert({}) end}
