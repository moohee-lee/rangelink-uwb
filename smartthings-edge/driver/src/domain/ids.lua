local ids = {}

local ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

local function base64url(raw)
  local output = {}
  local index = 1
  while index <= #raw do
    local first = string.byte(raw, index) or 0
    local second = string.byte(raw, index + 1)
    local third = string.byte(raw, index + 2)
    local combined = first * 65536 + (second or 0) * 256 + (third or 0)
    local first_index = math.floor(combined / 262144) % 64 + 1
    local second_index = math.floor(combined / 4096) % 64 + 1
    output[#output + 1] = string.sub(ALPHABET, first_index, first_index)
    output[#output + 1] = string.sub(ALPHABET, second_index, second_index)
    if second then
      output[#output + 1] = string.sub(ALPHABET, math.floor(combined / 64) % 64 + 1, math.floor(combined / 64) % 64 + 1)
    end
    if third then
      output[#output + 1] = string.sub(ALPHABET, combined % 64 + 1, combined % 64 + 1)
    end
    index = index + 3
  end
  return table.concat(output)
end

function ids.nonce_from_uuid(uuid)
  local hexadecimal = string.gsub(uuid, "-", "")
  assert(#hexadecimal == 32, "UUID must contain 16 bytes")
  local bytes = {}
  for index = 1, #hexadecimal, 2 do
    bytes[#bytes + 1] = string.char(tonumber(string.sub(hexadecimal, index, index + 1), 16))
  end
  return base64url(table.concat(bytes))
end

local function decimal_mul_add(value, multiplier, addend)
  local carry = addend
  local output = {}
  for index = #value, 1, -1 do
    local digit = tonumber(string.sub(value, index, index))
    local product = digit * multiplier + carry
    output[index] = tostring(product % 10)
    carry = math.floor(product / 10)
  end
  while carry > 0 do
    table.insert(output, 1, tostring(carry % 10))
    carry = math.floor(carry / 10)
  end
  local result = table.concat(output)
  result = string.gsub(result, "^0+", "")
  return result == "" and "0" or result
end

-- Uses the first 64 bits of a cryptographically generated UUIDv4 without
-- converting them through a Lua number (which would lose integer precision).
-- The UUID version nibble guarantees a nonzero result.
function ids.controller_epoch_from_uuid(uuid)
  if type(uuid) ~= "string"
      or string.match(uuid,
        "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-4%x%x%x%-[89aAbB]%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") == nil then
    return nil, "controller_epoch_uuid_invalid"
  end
  local hexadecimal = string.sub(uuid, 1, 8)
      .. string.sub(uuid, 10, 13) .. string.sub(uuid, 15, 18)
  local decimal = "0"
  for index = 1, #hexadecimal do
    local nibble = tonumber(string.sub(hexadecimal, index, index), 16)
    decimal = decimal_mul_add(decimal, 16, nibble)
  end
  if decimal == "0" then return nil, "controller_epoch_zero" end
  return decimal
end

return ids
