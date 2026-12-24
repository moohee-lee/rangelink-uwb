local uint = {}

function uint.valid(value, maximum_digits)
  return type(value) == "string" and #value >= 1 and #value <= maximum_digits
      and string.match(value, "^%d+$") ~= nil
      and (#value == 1 or string.sub(value, 1, 1) ~= "0")
end

function uint.compare(left, right)
  if #left ~= #right then
    return #left < #right and -1 or 1
  end
  if left == right then
    return 0
  end
  return left < right and -1 or 1
end

function uint.increment(value)
  local carry = 1
  local output = {}
  for index = #value, 1, -1 do
    local digit = tonumber(string.sub(value, index, index)) + carry
    output[index] = tostring(digit % 10)
    carry = math.floor(digit / 10)
  end
  if carry == 1 then
    table.insert(output, 1, "1")
  end
  return table.concat(output)
end

local function multiply_add(value, multiplier, addition)
  local carry = addition
  local output = {}
  for index = #value, 1, -1 do
    local product = tonumber(string.sub(value, index, index)) * multiplier + carry
    output[index] = tostring(product % 10)
    carry = math.floor(product / 10)
  end
  while carry > 0 do
    table.insert(output, 1, tostring(carry % 10))
    carry = math.floor(carry / 10)
  end
  local encoded = table.concat(output)
  local stripped = string.gsub(encoded, "^0+", "")
  return stripped ~= "" and stripped or "0"
end

-- Exact unsigned big-endian conversion without passing through Lua numbers.
-- The eight-byte limit is the protocol's uint64 authority boundary.
function uint.from_be_bytes(value)
  if type(value) ~= "string" or #value < 1 or #value > 8 then return nil end
  local output = "0"
  for index = 1, #value do
    output = multiply_add(output, 256, string.byte(value, index))
  end
  return output
end

return uint
