local sha256 = require "domain.sha256"
local uint = require "domain.uint"
local protocol_contract = require "protocol_contract"

local challenge = {}

challenge.PROOF_KEY_DOMAIN = protocol_contract.v2.lan.controller_proof_key_domain
challenge.REQUEST_TRANSCRIPT_DOMAIN =
  protocol_contract.v2.lan.controller_request_transcript_domain .. "\0"
challenge.PROOF_MARKER = protocol_contract.v2.lan.controller_proof_marker
challenge.PROOF_DOMAIN = protocol_contract.v2.lan.controller_challenge_proof_domain .. "\0"
challenge.ROTATED_PROOF_KEY_DOMAIN =
  protocol_contract.v2.lan.controller_rotated_proof_key_domain .. "\0"
challenge.MODE = protocol_contract.v2.lan.controller_challenge_mode

local function fixed(value, length)
  return type(value) == "string" and #value == length
end

local function nonzero(value)
  if type(value) ~= "string" or #value == 0 then return false end
  local aggregate = 0
  for index = 1, #value do aggregate = aggregate | string.byte(value, index) end
  return aggregate ~= 0
end

local function hex_bytes(value)
  return (string.gsub(value, "..", function(byte)
    return string.char(tonumber(byte, 16))
  end))
end

local function hmac_sha256(key, message)
  if #key > 64 then key = hex_bytes(sha256.hex(key)) end
  key = key .. string.rep("\0", 64 - #key)
  local inner, outer = {}, {}
  for index = 1, 64 do
    local byte = string.byte(key, index)
    inner[index] = string.char(byte ~ 0x36)
    outer[index] = string.char(byte ~ 0x5c)
  end
  local inner_digest = hex_bytes(sha256.hex(table.concat(inner) .. message))
  return hex_bytes(sha256.hex(table.concat(outer) .. inner_digest))
end

local function be(value, bytes)
  if not uint.valid(value, 20) then return nil end
  local output = {}
  local digits = value
  for output_index = bytes, 1, -1 do
    local quotient = {}
    local remainder = 0
    for index = 1, #digits do
      local current = remainder * 10 + tonumber(string.sub(digits, index, index))
      local digit = math.floor(current / 256)
      remainder = current % 256
      if digit ~= 0 or #quotient > 0 then quotient[#quotient + 1] = tostring(digit) end
    end
    output[output_index] = string.char(remainder)
    digits = #quotient == 0 and "0" or table.concat(quotient)
  end
  if digits ~= "0" then return nil end
  return table.concat(output)
end

function challenge.derive_proof_key(pairing_token, board_id, credential_id)
  if not fixed(pairing_token, 32) or not nonzero(pairing_token)
      or not fixed(board_id, 16) or not nonzero(board_id)
      or not fixed(credential_id, 16) or not nonzero(credential_id) then
    return nil, "controller_proof_key_input_invalid"
  end
  return hex_bytes(sha256.hex(challenge.PROOF_KEY_DOMAIN
    .. board_id .. credential_id .. pairing_token))
end

function challenge.derive_rotated_proof_key(active_proof_key, binding)
  if not fixed(active_proof_key, 32) or not nonzero(active_proof_key)
      or type(binding) ~= "table" or getmetatable(binding) ~= nil then
    return nil, "controller_rotation_key_input_invalid"
  end
  local expected = {
    board_id = true, rotation_id = true, candidate_credential_id = true,
    candidate_key_id = true, candidate_generation = true,
  }
  for key in pairs(binding) do
    if expected[key] ~= true then
      return nil, "controller_rotation_key_binding_invalid"
    end
  end
  local key_id = be(binding.candidate_key_id, 4)
  local generation = be(binding.candidate_generation, 8)
  if not fixed(binding.board_id, 16) or not nonzero(binding.board_id)
      or not fixed(binding.rotation_id, 16) or not nonzero(binding.rotation_id)
      or not fixed(binding.candidate_credential_id, 16)
      or not nonzero(binding.candidate_credential_id)
      or key_id == nil or binding.candidate_key_id == "0"
      or generation == nil or binding.candidate_generation == "0" then
    return nil, "controller_rotation_key_binding_invalid"
  end
  return hex_bytes(sha256.hex(challenge.ROTATED_PROOF_KEY_DOMAIN
    .. active_proof_key .. binding.board_id .. binding.rotation_id
    .. binding.candidate_credential_id .. key_id .. generation))
end

function challenge.request_transcript(wire_template)
  if type(wire_template) ~= "string" or #wire_template == 0
      or #wire_template > 4096 or #challenge.PROOF_MARKER ~= 43 then
    return nil, "controller_request_transcript_invalid"
  end
  local field = '"controllerProof":"' .. challenge.PROOF_MARKER .. '"'
  local start_at, end_at = string.find(wire_template, field, 1, true)
  local marker_at = string.find(wire_template, challenge.PROOF_MARKER, 1, true)
  local expected_marker_at = start_at and start_at + #'"controllerProof":"' or nil
  if not start_at or marker_at ~= expected_marker_at
      or string.find(wire_template, field, end_at + 1, true)
      or string.find(wire_template, challenge.PROOF_MARKER,
        marker_at + #challenge.PROOF_MARKER, true) then
    return nil, "controller_request_transcript_marker_invalid"
  end
  return hex_bytes(sha256.hex(
    challenge.REQUEST_TRANSCRIPT_DOMAIN .. wire_template))
end

function challenge.materialize_request(wire_template, encoded_proof)
  if type(encoded_proof) ~= "string" or #encoded_proof ~= 43
      or string.match(encoded_proof, "^[A-Za-z0-9_-]+$") == nil then
    return nil, "controller_proof_encoding_invalid"
  end
  local field = '"controllerProof":"' .. challenge.PROOF_MARKER .. '"'
  local start_at, end_at = string.find(wire_template, field, 1, true)
  if not start_at or string.find(wire_template, field, end_at + 1, true) then
    return nil, "controller_request_transcript_marker_invalid"
  end
  local value_offset = start_at + #'"controllerProof":"'
  return string.sub(wire_template, 1, value_offset - 1)
    .. encoded_proof
    .. string.sub(wire_template, value_offset + #challenge.PROOF_MARKER)
end

function challenge.compute(proof_key, binding)
  if not fixed(proof_key, 32) or not nonzero(proof_key)
      or type(binding) ~= "table" or getmetatable(binding) ~= nil then
    return nil, "controller_challenge_input_invalid"
  end
  local expected = {
    board_id = true, credential_id = true, key_id = true,
    board_epoch = true, credential_generation = true,
    session_nonce = true, message_id = true,
    tls_leaf_sha256 = true, request_transcript_sha256 = true,
  }
  for key in pairs(binding) do
    if expected[key] ~= true then return nil, "controller_challenge_binding_invalid" end
  end
  local key_id = be(binding.key_id, 4)
  local epoch = be(binding.board_epoch, 8)
  local generation = be(binding.credential_generation, 8)
  if not fixed(binding.board_id, 16) or not nonzero(binding.board_id)
      or not fixed(binding.credential_id, 16) or not nonzero(binding.credential_id)
      or key_id == nil or binding.key_id == "0"
      or epoch == nil or binding.board_epoch == "0"
      or generation == nil or binding.credential_generation == "0"
      or not fixed(binding.session_nonce, 16) or not nonzero(binding.session_nonce)
      or not fixed(binding.message_id, 16) or not nonzero(binding.message_id)
      or not fixed(binding.tls_leaf_sha256, 32) or not nonzero(binding.tls_leaf_sha256)
      or not fixed(binding.request_transcript_sha256, 32)
      or not nonzero(binding.request_transcript_sha256) then
    return nil, "controller_challenge_binding_invalid"
  end
  return hmac_sha256(proof_key, challenge.PROOF_DOMAIN
    .. string.char(challenge.MODE)
    .. binding.board_id .. binding.credential_id
    .. key_id .. epoch .. generation
    .. binding.session_nonce .. binding.message_id
    .. binding.tls_leaf_sha256 .. binding.request_transcript_sha256)
end

function challenge.constant_time_equal(left, right)
  if type(left) ~= "string" or type(right) ~= "string" then return false end
  local difference = #left ~ #right
  local maximum = math.max(#left, #right)
  for index = 1, maximum do
    difference = difference | ((string.byte(left, index) or 0)
      ~ (string.byte(right, index) or 0))
  end
  return difference == 0
end

return challenge
