local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. package.path
local snapshot = require("stored_snapshot").snapshot
local sdk = assert(loadfile(edge_root .. "/tests/fixtures/datastore_proxy.lua"))()
local completed = 0
local function test(name, body)
  local ok, err = pcall(body)
  assert(ok, name .. ": " .. tostring(err))
  completed = completed + 1
end

test("SDK-owned nested proxies become independent plain values", function()
  local root = sdk.init()
  local assigned = {nested = {value = "kept"}, flag = false}
  root.value = assigned
  assert(getmetatable(assigned) ~= nil and next(assigned) == nil)
  local plain = assert(snapshot(root, root.value))
  assert(getmetatable(plain) == nil and getmetatable(plain.nested) == nil)
  assert(plain.nested.value == "kept" and plain.flag == false)
  plain.nested.value = "changed"
  assert(root.value.nested.value == "kept")
end)

test("foreign proxy methods never run", function()
  local called = false
  local hostile = setmetatable({}, {__index = function()
    called = true
    return function() return {} end
  end})
  local plain, err = snapshot(sdk.init(), hostile)
  assert(plain == nil and err == "stored_proxy_invalid" and not called)
end)

test("a proxy without a trusted SDK getter fails closed", function()
  local value, err = snapshot({}, setmetatable({}, {}))
  assert(value == nil and err == "stored_proxy_invalid")
end)

test("malformed SDK getter results retain canonical validation", function()
  for _, bad in ipairs({false, setmetatable({}, {})}) do
    local root = {get_serializable = function() return bad end}
    local value, err = snapshot(root, setmetatable({}, {}))
    assert(value == nil and err ~= nil)
  end
end)

test("ordinary values preserve absence and reject nested metatables", function()
  assert(snapshot({}, nil) == nil)
  assert(snapshot({}, "scalar") == "scalar")
  local value, err = snapshot({}, {nested = setmetatable({}, {})})
  assert(value == nil and err == "canonical_metatable")
end)

test("canonical cycle rejection remains active", function()
  local cyclic = {}; cyclic.self = cyclic
  local value, err = snapshot({}, cyclic)
  assert(value == nil and err == "canonical_cycle")
end)

print("stored snapshot tests passed: " .. completed)
