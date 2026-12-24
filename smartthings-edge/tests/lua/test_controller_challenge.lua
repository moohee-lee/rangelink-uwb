local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;"
    .. edge_root .. "/driver/src/?/init.lua;"
    .. edge_root .. "/../protocol/generated/lua/?.lua;" .. package.path

local challenge = require "domain.controller_challenge"

local function bytes(seed, count)
  local value = {}
  for index = 0, count - 1 do value[#value + 1] = string.char(seed + index) end
  return table.concat(value)
end

local function hex(value)
  return (string.gsub(value, ".", function(byte)
    return string.format("%02x", string.byte(byte))
  end))
end

local token = bytes(0x00, 32)
local request_template =
  '{"payload":{"controllerProof":"' .. challenge.PROOF_MARKER .. '"}}'
local request_transcript = assert(challenge.request_transcript(request_template))
assert(hex(request_transcript) ==
  "7507033e1005ce825cd4ec17e28446ee82f40f5397ed7cf596ef9b10f6a723d2")
local binding = {
  board_id = bytes(0x10, 16),
  credential_id = bytes(0x20, 16),
  key_id = "16909060",
  board_epoch = "72623859790382856",
  credential_generation = "9",
  session_nonce = bytes(0x30, 16),
  message_id = bytes(0x50, 16),
  tls_leaf_sha256 = bytes(0x60, 32),
  request_transcript_sha256 = request_transcript,
}
local proof_key = assert(challenge.derive_proof_key(
  token, binding.board_id, binding.credential_id))
assert(hex(proof_key) ==
  "388a1d61c35136675f5e831eee8f0ace8eefbd61e611fba375018b830308f709")
local rotation_binding = {
  board_id = binding.board_id,
  rotation_id = bytes(0x70, 6) .. string.char(0x46, 0x77, 0xb8)
    .. bytes(0x79, 7),
  candidate_credential_id = bytes(0x80, 16),
  candidate_key_id = "16909061",
  candidate_generation = "10",
}
local rotated_key = assert(challenge.derive_rotated_proof_key(
  proof_key, rotation_binding))
assert(hex(rotated_key) ==
  "2d49d4a76f8ae53c900a8bfe1ea1d188007f05c257399bbfbcf14fd9c04cfa8f")
for _, field in ipairs({
    "board_id", "rotation_id", "candidate_credential_id",
  }) do
  local changed = {}
  for key, value in pairs(rotation_binding) do changed[key] = value end
  changed[field] = string.char(string.byte(changed[field]) ~ 1)
      .. string.sub(changed[field], 2)
  assert(assert(challenge.derive_rotated_proof_key(
    proof_key, changed)) ~= rotated_key)
end
local changed_active = string.char(string.byte(proof_key) ~ 1)
  .. string.sub(proof_key, 2)
assert(assert(challenge.derive_rotated_proof_key(
  changed_active, rotation_binding)) ~= rotated_key)
local proof = assert(challenge.compute(proof_key, binding))
assert(hex(proof) ==
  "6b17777e74c44eebc5561f11329a0075f34fce78b21d96cd5059e250b5df279b")
local materialized = assert(challenge.materialize_request(
  request_template, string.rep("A", 43)))
assert(materialized ==
  '{"payload":{"controllerProof":"' .. string.rep("A", 43) .. '"}}')
assert(challenge.request_transcript(
  request_template .. challenge.PROOF_MARKER) == nil)
assert(challenge.constant_time_equal(proof, proof))
assert(not challenge.constant_time_equal(proof, string.sub(proof, 1, 31)))

for _, field in ipairs({
    "board_id", "credential_id", "session_nonce", "message_id",
    "tls_leaf_sha256", "request_transcript_sha256",
}) do
  local changed = {}
  for key, value in pairs(binding) do changed[key] = value end
  changed[field] = string.char(string.byte(changed[field]) ~ 1)
      .. string.sub(changed[field], 2)
  assert(not challenge.constant_time_equal(
    assert(challenge.compute(proof_key, changed)), proof))
end

local invalid = {}
for key, value in pairs(binding) do invalid[key] = value end
invalid.attacker = true
assert(challenge.compute(proof_key, invalid) == nil)
invalid = {}
for key, value in pairs(binding) do invalid[key] = value end
invalid.board_epoch = "18446744073709551616"
assert(challenge.compute(proof_key, invalid) == nil)

io.write("controller challenge proof tests passed: 1\n")
