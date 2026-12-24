local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. package.path
local canonical = require "domain.canonical"
local completed = 0
local function test(name, body)
  local ok, err = pcall(body)
  assert(ok, name .. ": " .. tostring(err))
  completed = completed + 1
end

local function compare(value, limits)
  local encoded = canonical.encode(value, limits)
  local copy, err = canonical.snapshot(value, limits)
  assert((encoded ~= nil) == (err == nil), "snapshot/encoder acceptance differs")
  if encoded then assert(canonical.encode(copy) == encoded) end
end

test("exact byte budgets match the independent encoder", function()
  local values = {false, true, 0, -17, 1.0, math.maxinteger, math.mininteger,
    "", "a\0\255z", {}, {a = false, [1] = 7, [23] = {text = "binary\0"}}}
  for _, value in ipairs(values) do
    local encoded = assert(canonical.encode(value))
    for bytes = 1, #encoded + 1 do compare(value, {max_bytes = bytes}) end
  end
  compare(nil, {max_bytes = 1}); compare(nil, {max_bytes = 2})
end)

test("decimal length boundaries preserve exact size limits", function()
  for _, length in ipairs({0, 9, 10, 99, 100, 999, 1000, 9999, 10000, 99999, 100000}) do
    local text = string.rep("x", length)
    for _, value in ipairs({text, {[text] = false}}) do
      local bytes = #assert(canonical.encode(value))
      compare(value, {max_bytes = bytes - 1})
      compare(value, {max_bytes = bytes})
    end
  end
  for _, count in ipairs({9, 10, 99, 100, 999, 1000}) do
    local value = {}
    for index = 1, count do value[index] = false end
    local bytes = #assert(canonical.encode(value))
    compare(value, {max_bytes = bytes - 1})
    compare(value, {max_bytes = bytes})
  end
end)

test("generated trees preserve values and byte/node/depth boundaries", function()
  local seed = 12941
  local function random(limit)
    seed = (seed * 48271) % 2147483647
    return seed % limit
  end
  local function value(depth)
    local kind = random(depth > 0 and 6 or 5)
    if kind == 0 then return false end
    if kind == 1 then return true end
    if kind == 2 then return random(1000) - 500 end
    if kind == 3 then return string.rep(string.char(random(256)), random(12)) end
    if kind == 4 then return {} end
    local output = {}
    for index = 1, 1 + random(5) do
      output[index % 2 == 0 and index or ("key" .. index)] = value(depth - 1)
    end
    return output
  end
  for _ = 1, 240 do
    local original = value(4)
    local bytes = #assert(canonical.encode(original))
    compare(original, {max_bytes = math.max(1, bytes - 1)})
    compare(original, {max_bytes = bytes})
    for limit = 1, 12 do compare(original, {max_nodes = limit}) end
    for limit = 0, 5 do compare(original, {max_depth = limit}) end
  end
end)

test("hostile values remain rejected without invoking table hooks", function()
  local function forbidden() error("table hook invoked") end
  local cycle = {}; cycle.self = cycle
  local hostile = setmetatable({}, {__index = forbidden, __pairs = forbidden,
    __len = forbidden, __metatable = false})
  for _, value in ipairs({cycle, hostile, {nested = hostile}, {fn = forbidden},
    {[false] = 1}, {[{}] = 1}, {[-1] = 1}, {value = 0 / 0},
    {value = math.huge}, {value = 0.5}, {value = 9007199254740992.0}}) do
    local encoded = canonical.encode(value)
    local _, err = canonical.snapshot(value)
    assert(encoded == nil and err ~= nil)
  end
end)

test("snapshots never retain mutable input tables or shared aliases", function()
  local child = {value = 1}
  local original = {a = child, b = child}
  local copy = assert(canonical.snapshot(original))
  assert(copy ~= original and copy.a ~= child and copy.b ~= child)
  assert(copy.a ~= copy.b)
  child.value = 2; copy.a.value = 3
  assert(copy.b.value == 1 and original.b.value == 2)
end)

test("equality compares every block and remainder with full binary values", function()
  for length = 0, 40 do
    local original = string.rep("\255", length)
    assert(canonical.equal(original, original))
    assert(not canonical.equal(original, original .. "\0"))
    for position = 1, length do
      local changed = original:sub(1, position - 1) .. "\127"
          .. original:sub(position + 1)
      assert(not canonical.equal(original, changed))
      assert(not canonical.equal(changed, original))
    end
  end
  assert(not canonical.equal(1, "1"))
  assert(canonical.equal({a = 1, b = false}, {b = false, a = 1}))
  assert(not canonical.equal({a = 1}, {b = 1}))
end)

test("native token sorting preserves exact typed canonical wire order", function()
  assert(canonical.encode({[1] = "one", ["1"] = "string", aa = false, long_field = true})
    == "t4:i1;s3:ones10:long_fieldb1;s1:1s6:strings2:aab0;;")
end)

print("canonical snapshot tests passed: " .. completed .. " (240 generated trees)")
