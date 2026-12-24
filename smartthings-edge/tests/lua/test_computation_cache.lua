local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. package.path
local cache = require "domain.computation_cache"
local canonical = require "domain.canonical"
local sha256 = require "domain.sha256"
local completed = 0
local function test(name, body)
  local ok, err = pcall(body)
  assert(ok, name .. ": " .. tostring(err))
  completed = completed + 1
end

test("reuse is limited to one protected dispatch", function()
  local calls = 0
  local compute = cache.wrap(function(value) calls = calls + 1; return value end,
    function(value) return value end)
  compute("a"); compute("a"); assert(calls == 2)
  assert(cache.run(function() compute("a"); compute("a"); assert(calls == 3) end))
  assert(cache.run(function() compute("a"); assert(calls == 4) end))
  compute("a"); assert(calls == 5)
end)

test("mutation and different identity arguments cannot reuse validation", function()
  local calls = 0
  local validate = canonical.memoize(function(value, expected)
    calls = calls + 1
    if value.board ~= expected or value.valid ~= true then return nil, "rejected" end
    return true
  end)
  assert(cache.run(function()
    local value = {board = "A", valid = true}
    assert(validate(value, "A")); assert(validate(value, "A")); assert(calls == 1)
    assert(not validate(value, "B"))
    value.valid = false; assert(not validate(value, "A"))
    value.valid = true; assert(validate(value, "A")); assert(calls == 3)
  end))
end)

test("owned input copies avoid encoding hits and detect nested mutations", function()
  local encode, encodings, calls = canonical.encode, 0, 0
  canonical.encode = function(...)
    encodings = encodings + 1
    return encode(...)
  end
  local compute = canonical.memoize(function() calls = calls + 1; return true end)
  local ok, err = cache.run(function()
    -- Binary input deliberately exercises the canonical key fallback.
    local value = {nested = {text = "\255", enabled = true}}
    assert(compute(value))
    local before = encodings
    assert(compute({nested = {enabled = true, text = "\255"}}))
    assert(calls == 1 and encodings == before,
      "an exact copied input must reuse without rebuilding a key")
    value.nested.enabled = false
    assert(compute(value)); assert(calls == 2)
    value.nested.extra = 7
    assert(compute(value)); assert(calls == 3)
    value.nested.extra = nil; value.nested.enabled = true
    assert(compute(value)); assert(calls == 3, "caller mutation changed retained input")
    value.nested = "\255"
    assert(compute(value)); assert(calls == 4)
  end)
  canonical.encode = encode
  assert(ok, err)
end)

test("copied-input hits reject hooks cycles and unsafe numeric aliases", function()
  local calls = 0
  local compute = canonical.memoize(function(value)
    calls = calls + 1
    if not canonical.snapshot(value) then return nil, "invalid" end
    return true
  end)
  assert(cache.run(function()
    assert(compute({nested = {value = 9007199254740992}}))
    assert(compute({nested = {value = 9007199254740992}})); assert(calls == 1)
    assert(not compute({nested = {value = 9007199254740992.0}}))
    local function forbidden() error("table hook invoked") end
    local hostile = setmetatable({value = 9007199254740992}, {
      __index = forbidden, __pairs = forbidden, __len = forbidden, __metatable = false,
    })
    assert(not compute({nested = hostile}))
    local cyclic = {}; cyclic.nested = cyclic
    assert(not compute(cyclic)); assert(calls == 4)
    assert(compute({nested = {value = 9007199254740992}})); assert(calls == 4)
  end))
end)

test("owned inputs use one representation and still obey the byte cap", function()
  local calls = 0
  local compute = canonical.memoize(function() calls = calls + 1; return true end)
  assert(cache.run(function()
    for i = 1, 6 do assert(compute(string.rep("\255", 40000) .. i)) end
    assert(calls == 6)
    for i = 1, 6 do assert(compute(string.rep("\255", 40000) .. i)) end
    assert(calls == 6, "owned inputs must not retain duplicate encoded keys")
    assert(compute(string.rep("\255", 40000) .. 7)); assert(calls == 7)
    assert(compute(string.rep("\255", 40000) .. 2)); assert(calls == 7)
    assert(compute(string.rep("\255", 40000) .. 1)); assert(calls == 8)
  end))
end)

test("copied input comparison agrees with canonical types and generated trees", function()
  local values = {false, true, {}, 0, -0.0, 1, 1.0, -1, math.maxinteger,
    math.maxinteger - 1, math.mininteger, "0", "i0", "b0", "n", "", "가나다",
    "é", "é", "\0\1\31\"\\", {1, hidden = "present"}, {[2] = "sparse"}}
  for value = 0, 255 do values[#values + 1] = string.char(value) end
  for i = 1, 1200 do
    values[#values + 1] = {a = i % 7, b = tostring(i % 9), c = i % 2 == 0,
      nested = {i % 11, "s" .. (i % 13), {text = string.char(i % 256)}}}
  end
  local calls = 0
  local compute = canonical.memoize(function() calls = calls + 1; return true end)
  for _, value in ipairs(values) do
    assert(cache.run(function()
      local first = {value = value}
      local copied = assert(canonical.snapshot(first))
      local before = calls
      assert(compute(first)); assert(compute(copied)); assert(calls == before + 1)
      copied.additional = true
      assert(compute(copied)); assert(calls == before + 2)
    end))
  end
  assert(cache.run(function()
    local before = calls
    compute(1); compute("1"); compute({1}); compute({["1"] = 1})
    assert(calls == before + 4)
  end))
end)

test("numeric aliases only reuse identical canonical representations", function()
  local compute = canonical.memoize(function(value) return canonical.encode(value) end)
  assert(cache.run(function()
    for _, value in ipairs({0, -0.0, 0.0, 1, 1.0, -1, -1.0,
        9007199254740992, 9007199254740992.0, math.maxinteger}) do
      local expected, expected_err = canonical.encode(value)
      local actual, actual_err = compute(value)
      assert(actual == expected and actual_err == expected_err)
    end
  end))
end)

test("nil arguments and successful return arity are preserved", function()
  local calls = 0
  local compute = canonical.memoize(function(...)
    calls = calls + 1
    if select("#", ...) == 1 then return true end
    return true, nil
  end)
  assert(cache.run(function()
    assert(table.pack(compute(nil)).n == 1)
    assert(table.pack(compute(nil)).n == 1)
    assert(table.pack(compute(nil, nil)).n == 2)
    assert(table.pack(compute(nil, nil)).n == 2)
    assert(calls == 2)
  end))
end)

test("exceptions release cached inputs before the next dispatch", function()
  local calls = 0
  local compute = cache.wrap(function() calls = calls + 1; return true end,
    function() return "same" end)
  local ok, err = cache.run(function() compute(); error("intentional") end)
  assert(not ok and string.find(err, "intentional", 1, true))
  assert(cache.run(function() compute(); assert(calls == 2) end))
end)

test("nested scopes preserve the outer cache", function()
  local calls = 0
  local compute = cache.wrap(function() calls = calls + 1; return true end,
    function() return "same" end)
  assert(cache.run(function()
    compute()
    assert(cache.run(function() compute() end))
    local ok = cache.run(function() compute(); error("nested") end)
    assert(not ok)
    compute(); assert(calls == 1)
  end))
end)

test("interleaved coroutines never share or resurrect another scope", function()
  local calls = 0
  local compute = cache.wrap(function() calls = calls + 1; return true end,
    function() return "same" end)
  local function body()
    assert(cache.run(function() compute(); coroutine.yield(); compute() end))
  end
  local one, two = coroutine.create(body), coroutine.create(body)
  assert(coroutine.resume(one)); assert(coroutine.resume(two)); assert(calls == 2)
  assert(coroutine.resume(one))
  assert(cache.run(function() compute() end)); assert(calls == 3)
  assert(coroutine.resume(two)); assert(calls == 3)
  assert(cache.run(function() compute() end)); assert(calls == 4)
end)

test("mutable results and failures are never retained", function()
  local calls = 0
  local compute = cache.wrap(function(value)
    calls = calls + 1
    if value == "error" then return nil, "failure" end
    return {}
  end, function(value) return value end)
  assert(cache.run(function()
    assert(compute("table") ~= compute("table"))
    assert(not compute("error")); assert(not compute("error")); assert(calls == 4)
  end))
end)

test("key size, total bytes, and entry count are bounded with correct fallback", function()
  local calls = 0
  local compute = cache.wrap(function() calls = calls + 1; return string.rep("x", 64) end,
    function(value) return value end)
  assert(cache.run(function()
    local large = string.rep("a", 65537)
    compute(large); compute(large); assert(calls == 2)
    for i = 1, 4 do compute(string.rep(tostring(i), 65536)) end
    local before = calls
    compute(string.rep("4", 65536)); assert(calls == before)
    compute(string.rep("1", 65536)); assert(calls == before + 1)
  end))
  assert(cache.run(function()
    for i = 1, 65 do compute(tostring(i)) end
    local before = calls
    compute("65"); assert(calls == before)
    compute("1"); assert(calls == before + 1)
  end))
end)

test("continuous unique frames cannot permanently starve repeated authority computations", function()
  local owner, hot_calls, frame_calls = {}, 0, 0
  local validate = canonical.memoize(function(value)
    hot_calls = hot_calls + 1
    if value.authorized ~= true then return nil, "denied" end
    return true
  end)
  local frame = cache.wrap(function(value) frame_calls = frame_calls + 1; return value end,
    function(value) return value end)
  assert(cache.run_owned(owner, true, function()
    for i = 1, 80 do frame("warmup" .. i) end
    return true
  end))
  for i = 1, 200 do
    assert(cache.run_owned(owner, true, function()
      frame("packet" .. i)
      return validate({authorized = true, board = "same exact authority bytes"})
    end))
  end
  assert(hot_calls == 1 and frame_calls == 280)
  local ok, allowed = cache.run_owned(owner, true, function()
    return validate({authorized = false, board = "same exact authority bytes"})
  end)
  assert(ok and not allowed and hot_calls == 2)
end)

test("eviction keeps namespaces distinct and refreshes recently used entries", function()
  local calls = {0, 0}
  local first = cache.wrap(function() calls[1] = calls[1] + 1; return "first" end,
    function(value) return value end)
  local second = cache.wrap(function() calls[2] = calls[2] + 1; return "second" end,
    function(value) return value end)
  assert(cache.run(function()
    assert(first("hot") == "first" and second("hot") == "second")
    for i = 1, 100 do
      first(tostring(i))
      assert(first("hot") == "first" and second("hot") == "second")
    end
    assert(calls[1] == 101 and calls[2] == 1)
  end))
end)

test("invalid key encodings preserve the original validation behavior", function()
  local calls = 0
  local compute = canonical.memoize(function() calls = calls + 1; return nil, "invalid" end)
  assert(cache.run(function()
    local hostile = setmetatable({}, {__index = function() error("must not run") end})
    local value, err = compute(hostile)
    assert(value == nil and err == "invalid" and calls == 1)
  end))
end)

test("SHA-256 stays exact for repeated and distinct inputs", function()
  assert(cache.run(function()
    for _ = 1, 3 do
      assert(sha256.hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
      assert(sha256.hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    end
  end))
end)

test("owned consecutive dispatches reuse pure bytes while reads and mutations stay visible", function()
  local owner, other, calls, reads = {}, {}, 0, 0
  local value = {board="A", valid=true}
  local validate = canonical.memoize(function(input)
    calls = calls + 1
    if not input.valid then return nil, "invalid" end
    return true
  end)
  local function dispatch()
    reads = reads + 1
    return validate(value)
  end
  assert(cache.run_owned(owner, true, dispatch))
  assert(cache.run_owned(owner, true, dispatch)); assert(reads == 2 and calls == 1)
  assert(cache.run_owned(other, true, dispatch)); assert(calls == 2)
  value.valid = false
  local ok, valid = cache.run_owned(owner, true, dispatch)
  assert(ok and not valid and calls == 3)
  value.valid = true
  assert(cache.run_owned(owner, true, dispatch)); assert(calls == 4)
  assert(cache.run_owned(owner, false, dispatch)); assert(calls == 5)
  assert(cache.run_owned(owner, true, dispatch)); assert(calls == 6)
  assert(not cache.run_owned(owner, true, function() dispatch(); error("intentional") end))
  assert(cache.run_owned(owner, true, dispatch)); assert(calls == 7)
end)

print("computation cache tests passed: " .. completed)
