local sha256 = require "domain.sha256"
local computation_cache = require "domain.computation_cache"

local canonical = {}

local DEFAULT_LIMITS = {
  max_depth = 24,
  max_nodes = 4096,
  max_bytes = 262144,
}

local function integer(value)
  return type(value) == "number" and value == math.floor(value)
      and value ~= math.huge and value ~= -math.huge
end

local function integer_text(value)
  if math.type and math.type(value) == "integer" then return tostring(value) end
  if math.abs(value) > 9007199254740991 then return nil end
  return string.format("%.0f", value)
end

local function append(state, value)
  state.bytes = state.bytes + #value
  if state.bytes > state.limits.max_bytes then return nil, "canonical_size_limit" end
  state.output[#state.output + 1] = value
  return true
end

local function key_token(key)
  if type(key) == "string" then return "s" .. tostring(#key) .. ":" .. key end
  if integer(key) and key >= 1 then return "i" .. tostring(key) .. ";" end
  return nil
end

local function encode_value(value, state, depth)
  if depth > state.limits.max_depth then return nil, "canonical_depth_limit" end
  state.nodes = state.nodes + 1
  if state.nodes > state.limits.max_nodes then return nil, "canonical_node_limit" end

  local kind = type(value)
  if kind == "nil" then return append(state, "n;") end
  if kind == "boolean" then return append(state, value and "b1;" or "b0;") end
  if kind == "string" then
    return append(state, "s" .. tostring(#value) .. ":" .. value)
  end
  if kind == "number" then
    if not integer(value) then return nil, "canonical_non_integer_number" end
    local text = integer_text(value)
    if not text then return nil, "canonical_unsafe_integer" end
    return append(state, "i" .. text .. ";")
  end
  if kind ~= "table" then return nil, "canonical_unsupported_type" end
  if getmetatable(value) ~= nil then return nil, "canonical_metatable" end
  if state.active[value] then return nil, "canonical_cycle" end

  local keys, key_by_token = {}, {}
  local key = next(value, nil)
  while key ~= nil do
    local token = key_token(key)
    if not token then return nil, "canonical_unsupported_key" end
    keys[#keys + 1] = token
    key_by_token[token] = key
    key = next(value, key)
  end
  table.sort(keys)

  state.active[value] = true
  local ok, err = append(state, "t" .. tostring(#keys) .. ":")
  if not ok then state.active[value] = nil; return nil, err end
  for _, token in ipairs(keys) do
    ok, err = append(state, token)
    if not ok then state.active[value] = nil; return nil, err end
    ok, err = encode_value(rawget(value, key_by_token[token]), state, depth + 1)
    if not ok then state.active[value] = nil; return nil, err end
  end
  state.active[value] = nil
  return append(state, ";")
end

function canonical.encode(value, limits)
  local state = {
    output = {}, active = {}, nodes = 0, bytes = 0,
    limits = limits and {
      max_depth = limits.max_depth or DEFAULT_LIMITS.max_depth,
      max_nodes = limits.max_nodes or DEFAULT_LIMITS.max_nodes,
      max_bytes = limits.max_bytes or DEFAULT_LIMITS.max_bytes,
    } or DEFAULT_LIMITS,
  }
  local ok, err = encode_value(value, state, 0)
  if not ok then return nil, err end
  return table.concat(state.output)
end

function canonical.digest(value, limits)
  local encoded, err = canonical.encode(value, limits)
  if not encoded then return nil, err end
  return sha256.hex(encoded)
end

local function length_digits(length)
  if length < 10 then return 1 end
  if length < 100 then return 2 end
  if length < 1000 then return 3 end
  if length < 10000 then return 4 end
  if length < 100000 then return 5 end
  return #tostring(length)
end

local function snapshot_add_bytes(state, amount)
  state.bytes = state.bytes + amount
  if state.bytes > state.limits.max_bytes then
    return nil, "canonical_size_limit"
  end
  return true
end

local function snapshot_value(value, state, depth)
  if depth > state.limits.max_depth then return nil, "canonical_depth_limit" end
  state.nodes = state.nodes + 1
  if state.nodes > state.limits.max_nodes then return nil, "canonical_node_limit" end

  local kind = type(value)
  if kind == "nil" then
    local ok, err = snapshot_add_bytes(state, 2)
    if not ok then return nil, err end
    return value
  end
  if kind == "boolean" then
    local ok, err = snapshot_add_bytes(state, 3)
    if not ok then return nil, err end
    return value
  end
  if kind == "string" then
    local ok, err = snapshot_add_bytes(
      state, 2 + length_digits(#value) + #value)
    if not ok then return nil, err end
    return value
  end
  if kind == "number" then
    if not integer(value) then return nil, "canonical_non_integer_number" end
    local number = integer_text(value)
    if not number then return nil, "canonical_unsafe_integer" end
    local ok, err = snapshot_add_bytes(state, 2 + #number)
    if not ok then return nil, err end
    return value
  end
  if kind ~= "table" then return nil, "canonical_unsupported_type" end
  -- Any metatable can change field lookup or enumeration between validation
  -- and use. A protected metatable is still non-nil and is rejected here.
  if getmetatable(value) ~= nil then return nil, "canonical_metatable" end
  if state.active[value] then return nil, "canonical_cycle" end

  state.active[value] = true
  local copy = {}
  local count = 0
  local key = next(value, nil)
  while key ~= nil do
    local token_size
    if type(key) == "string" then token_size = 2 + length_digits(#key) + #key
    elseif integer(key) and key >= 1 then token_size = 2 + #tostring(key) end
    if not token_size then
      state.active[value] = nil
      return nil, "canonical_unsupported_key"
    end
    local key_ok, key_err = snapshot_add_bytes(state, token_size)
    if not key_ok then state.active[value] = nil; return nil, key_err end
    local cloned, clone_err = snapshot_value(
      rawget(value, key), state, depth + 1)
    if clone_err then state.active[value] = nil; return nil, clone_err end
    -- Budgets for both the key and child were charged before the copy grows.
    copy[key] = cloned
    count = count + 1
    key = next(value, key)
  end
  state.active[value] = nil
  local table_ok, table_err = snapshot_add_bytes(
    state, 3 + length_digits(count))
  if not table_ok then return nil, table_err end
  return copy
end

-- Produces one bounded plain-table snapshot before any schema validation.
-- Unlike pairs-based cloning, this never invokes __pairs or __index and rejects
-- every metatable, including protected metatables.
function canonical.snapshot(value, limits)
  local resolved = limits and {
    max_depth = limits.max_depth or DEFAULT_LIMITS.max_depth,
    max_nodes = limits.max_nodes or DEFAULT_LIMITS.max_nodes,
    max_bytes = limits.max_bytes or DEFAULT_LIMITS.max_bytes,
  } or DEFAULT_LIMITS
  local copied, err = snapshot_value(value, {
    active = {}, nodes = 0, bytes = 0, limits = resolved,
  }, 0)
  if err then return nil, err end
  -- snapshot_value charges the exact canonical representation of every key,
  -- scalar and table delimiter while copying. A second encode/sort pass adds
  -- no validation; parity tests cover all three limits against the encoder.
  return copied
end

function canonical.clone(value)
  return canonical.snapshot(value)
end

function canonical.equal(left, right)
  local left_encoded, left_err = canonical.encode(left)
  if not left_encoded then return nil, left_err end
  local right_encoded, right_err = canonical.encode(right)
  if not right_encoded then return nil, right_err end
  if #left_encoded ~= #right_encoded then return false end
  local difference = 0
  -- Scan every byte regardless of the first mismatch, using native 64-bit
  -- loads to avoid eight interpreter iterations per full block.
  local blocks = #left_encoded - #left_encoded % 8
  for index = 1, blocks, 8 do
    difference = difference | (string.unpack("<I8", left_encoded, index)
        ~ string.unpack("<I8", right_encoded, index))
  end
  for index = blocks + 1, #left_encoded do
    difference = difference | (string.byte(left_encoded, index)
        ~ string.byte(right_encoded, index))
  end
  return difference == 0
end

-- Only pure computations with complete input bindings use this wrapper. The key
-- includes every argument's complete bytes and preserves nil argument slots.
local function same_snapshot(value, saved)
  local kind = type(value)
  if kind ~= type(saved) then return false end
  if kind ~= "table" then
    return value == saved and (kind ~= "number"
      or integer_text(value) == integer_text(saved))
  end
  if getmetatable(value) ~= nil then return false end
  local count = 0
  for key, child in next, saved do
    if not same_snapshot(rawget(value, key), child) then return false end
    count = count + 1
  end
  for _ in next, value do
    count = count - 1
    if count < 0 then return false end
  end
  return count == 0
end

function canonical.memoize(callback)
  return computation_cache.wrap(callback, function(...)
    return canonical.encode(table.pack(...))
  end, canonical.snapshot, same_snapshot)
end

-- Shared protected forms keep the storage adapters identical on invalid input.
function canonical.safe_snapshot(value)
  local ok, snapshot, snapshot_err = pcall(canonical.snapshot, value)
  if not ok or snapshot == nil or snapshot_err ~= nil then return nil end
  return snapshot
end

function canonical.exact_equal(left, right)
  if left == nil or right == nil then return left == right end
  local ok, equal = pcall(canonical.equal, left, right)
  return ok and equal == true
end

function canonical.exact_keys(value, allowed)
  if type(value) ~= "table" or getmetatable(value) ~= nil then return false end
  for key in pairs(value) do
    if type(key) ~= "string" or allowed[key] ~= true then return false end
  end
  return true
end

function canonical.is_digest(value)
  return type(value) == "string" and #value == 64
      and string.match(value, "^[0-9a-f]+$") ~= nil
end

return canonical
