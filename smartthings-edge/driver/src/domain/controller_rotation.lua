local canonical = require "domain.canonical"
local controller_challenge = require "domain.controller_challenge"
local operation_hash = require "domain.lan_operation_hash"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"
local protocol_contract = require "protocol_contract"

local rotation = {}
local LAN = protocol_contract.v2.lan

local function raw_digest(value)
  return (string.gsub(value, "..", function(byte)
    return string.char(tonumber(byte, 16))
  end))
end

local function uuid_bytes(value)
  if type(value) ~= "string" or value ~= string.lower(value)
      or string.match(value,
        "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-4%x%x%x%-[89ab]%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") == nil then
    return nil, "controller_rotation_id_invalid"
  end
  local hexadecimal = string.gsub(value, "-", "")
  local output = {}
  for index = 1, 32, 2 do
    output[#output + 1] = string.char(tonumber(
      string.sub(hexadecimal, index, index + 1), 16))
  end
  return table.concat(output)
end

local function decimal_bytes(value, bytes, digits)
  if not uint.valid(value, digits) or value == "0" then
    return nil, "controller_rotation_uint_invalid"
  end
  local output = {}
  local decimal = value
  for output_index = bytes, 1, -1 do
    local quotient, remainder = {}, 0
    for index = 1, #decimal do
      local current = remainder * 10
          + tonumber(string.sub(decimal, index, index))
      local digit = math.floor(current / 256)
      remainder = current % 256
      if #quotient > 0 or digit ~= 0 then
        quotient[#quotient + 1] = tostring(digit)
      end
    end
    output[output_index] = string.char(remainder)
    decimal = #quotient == 0 and "0" or table.concat(quotient)
  end
  if decimal ~= "0" then return nil, "controller_rotation_uint_overflow" end
  return table.concat(output)
end

local function increment(value, digits)
  local next_value = uint.increment(value)
  return next_value and uint.valid(next_value, digits) and next_value or nil
end

function rotation.plan(
    board_id, controller, rotation_id, candidate_credential_id,
    candidate_key_id, candidate_generation)
  local stable = canonical.snapshot(controller)
  if type(stable) ~= "table" or stable.credential_kind ~= "proof_key"
      or not uint.valid(stable.key_id, 10) or stable.key_id == "0"
      or not uint.valid(stable.generation, 10) or stable.generation == "0"
      or not uint.valid(stable.epoch, 20) or stable.epoch == "0"
      or not uint.valid(candidate_key_id, 10)
      or not uint.valid(candidate_generation, 10)
      or candidate_key_id == "0" or candidate_generation == "0"
      or candidate_generation ~= increment(stable.generation, 10) then
    return nil, "controller_rotation_plan_invalid"
  end
  local board = operation_hash.base64url_decode(board_id, 16)
  local active_credential = operation_hash.base64url_decode(
    stable.credential_id, 16)
  local active_key = operation_hash.base64url_decode(
    stable.credential_material, 32)
  local transaction = uuid_bytes(rotation_id)
  local candidate_credential = operation_hash.base64url_decode(
    candidate_credential_id, 16)
  local active_key_id = decimal_bytes(stable.key_id, 4, 10)
  local active_generation = decimal_bytes(stable.generation, 8, 20)
  local controller_epoch = decimal_bytes(stable.epoch, 8, 20)
  local candidate_key = decimal_bytes(candidate_key_id, 4, 10)
  local candidate_generation_bytes = decimal_bytes(
    candidate_generation, 8, 20)
  if not board or not active_credential or not active_key or not transaction
      or not candidate_credential or active_credential == candidate_credential
      or not active_key_id or not active_generation or not controller_epoch
      or not candidate_key or not candidate_generation_bytes
      or uint.compare(candidate_key_id, stable.key_id) <= 0 then
    return nil, "controller_rotation_plan_invalid"
  end
  local candidate_proof_key, proof_err =
    controller_challenge.derive_rotated_proof_key(active_key, {
      board_id = board,
      rotation_id = transaction,
      candidate_credential_id = candidate_credential,
      candidate_key_id = candidate_key_id,
      candidate_generation = candidate_generation,
    })
  if not candidate_proof_key then return nil, proof_err end
  local rotation_hash = raw_digest(sha256.hex(
    LAN.controller_rotation_hash_domain .. "\0"
      .. board .. controller_epoch .. transaction
      .. active_credential .. active_key_id .. active_generation
      .. candidate_credential .. candidate_key
      .. candidate_generation_bytes .. candidate_proof_key))
  return {
    rotation_id = rotation_id,
    rotation_hash = operation_hash.base64url_encode(rotation_hash),
    active = stable,
    candidate = {
      credential_id = candidate_credential_id,
      key_id = candidate_key_id,
      generation = candidate_generation,
      epoch = stable.epoch,
      credential_kind = "proof_key",
      credential_material = operation_hash.base64url_encode(
        candidate_proof_key),
    },
  }
end

function rotation.result_matches(plan, payload, expected_state)
  if type(plan) ~= "table" or type(payload) ~= "table"
      or payload.rotationId ~= plan.rotation_id
      or payload.rotationHash ~= plan.rotation_hash
      or payload.rotationState ~= expected_state then return false end
  local active = plan.active
  if expected_state == "COMMIT_REBOOT_REQUIRED"
      or expected_state == "FINALIZED" then
    active = plan.candidate
  end
  return payload.activeCredentialId == active.credential_id
      and payload.activeKeyId == active.key_id
      and payload.activeGeneration == active.generation
      and payload.rebootRequired ==
        (expected_state == "COMMIT_REBOOT_REQUIRED")
end

return rotation
