local generated = require "protocol_contract"
local operation_hash = require "domain.lan_operation_hash"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"

local transition_hash = {}
local LAN = generated.v2.lan

local FIELDS = {
  transition_id = true,
  pairing_credential_id = true,
  board_id = true,
  controller_epoch = true,
  controller_generation = true,
  board_epoch = true,
  key_id = true,
  credential_generation = true,
}

local function exact_keys(value, allowed)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if type(key) ~= "string" or allowed[key] ~= true then return false end
  end
  for key in pairs(allowed) do
    if value[key] == nil then return false end
  end
  return true
end

local function uuid_bytes(value)
  if type(value) ~= "string" or value ~= string.lower(value)
      or not string.match(value,
        "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") then
    return nil, "invalid_transition_id"
  end
  local hexadecimal = string.gsub(value, "-", "")
  local output = {}
  for index = 1, 32, 2 do
    output[#output + 1] = string.char(tonumber(
      string.sub(hexadecimal, index, index + 1), 16))
  end
  return table.concat(output)
end

local function decimal_bytes(value, byte_count, digits)
  if not uint.valid(value, digits) or value == "0" then
    return nil, "invalid_nonzero_uint"
  end
  local decimal = value
  local bytes = {}
  for output_index = byte_count, 1, -1 do
    local quotient = {}
    local remainder = 0
    for index = 1, #decimal do
      local accumulator = remainder * 10
          + tonumber(string.sub(decimal, index, index))
      local digit = math.floor(accumulator / 256)
      remainder = accumulator % 256
      if #quotient > 0 or digit ~= 0 then
        quotient[#quotient + 1] = tostring(digit)
      end
    end
    bytes[output_index] = string.char(remainder)
    decimal = #quotient == 0 and "0" or table.concat(quotient)
  end
  if decimal ~= "0" then return nil, "uint_overflow" end
  return table.concat(bytes)
end

local function raw_digest(hexadecimal)
  local output = {}
  for index = 1, #hexadecimal, 2 do
    output[#output + 1] = string.char(tonumber(
      string.sub(hexadecimal, index, index + 1), 16))
  end
  return table.concat(output)
end

function transition_hash.preimage(binding)
  if not exact_keys(binding, FIELDS) then
    return nil, "transition_binding_fields_invalid"
  end
  local transition_id, transition_err = uuid_bytes(binding.transition_id)
  if not transition_id then return nil, transition_err end
  local pairing, pairing_err = operation_hash.base64url_decode(
    binding.pairing_credential_id, 16)
  if not pairing then return nil, "pairing_credential_id_" .. pairing_err end
  local board, board_err = operation_hash.base64url_decode(binding.board_id, 16)
  if not board then return nil, "board_id_" .. board_err end
  local controller_epoch, controller_epoch_err = decimal_bytes(
    binding.controller_epoch, 8, 20)
  if not controller_epoch then return nil, "controller_epoch_" .. controller_epoch_err end
  local controller_generation, controller_generation_err = decimal_bytes(
    binding.controller_generation, 8, 20)
  if not controller_generation then
    return nil, "controller_generation_" .. controller_generation_err
  end
  local board_epoch, board_epoch_err = decimal_bytes(binding.board_epoch, 8, 20)
  if not board_epoch then return nil, "board_epoch_" .. board_epoch_err end
  local key_id, key_err = decimal_bytes(binding.key_id, 4, 10)
  if not key_id then return nil, "key_id_" .. key_err end
  local credential_generation, credential_err = decimal_bytes(
    binding.credential_generation, 4, 10)
  if not credential_generation then
    return nil, "credential_generation_" .. credential_err
  end
  return LAN.operation_hash_domain.upgrade_transition
      .. transition_id .. pairing .. board
      .. controller_epoch .. controller_generation .. board_epoch
      .. key_id .. credential_generation
      .. string.char(LAN.baseline_minor, LAN.current_minor)
end

function transition_hash.calculate(binding)
  local preimage, preimage_err = transition_hash.preimage(binding)
  if not preimage then return nil, preimage_err end
  local hexadecimal = sha256.hex(preimage)
  return operation_hash.base64url_encode(raw_digest(hexadecimal)), hexadecimal
end

return transition_hash
