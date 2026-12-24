local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/driver/src/?/init.lua;" .. edge_root
    .. "/../protocol/generated/lua/?.lua;" .. package.path

local controller_rotation = require "domain.controller_rotation"
local operation_hash = require "domain.lan_operation_hash"

local function raw(value)
  return (string.gsub(value, "..", function(byte)
    return string.char(tonumber(byte, 16))
  end))
end

local function encoded(value)
  return operation_hash.base64url_encode(raw(value))
end

local board_id = encoded("101112131415161718191a1b1c1d1e1f")
local active_credential = encoded("202122232425262728292a2b2c2d2e2f")
local active_key = encoded(
  "388a1d61c35136675f5e831eee8f0ace8eefbd61e611fba375018b830308f709")
local candidate_credential = encoded("808182838485868788898a8b8c8d8e8f")
local plan = assert(controller_rotation.plan(board_id, {
  credential_id = active_credential,
  key_id = "16909060",
  generation = "9",
  epoch = "72623859790382856",
  credential_kind = "proof_key",
  credential_material = active_key,
}, "70717273-7475-4677-b879-7a7b7c7d7e7f",
  candidate_credential, "16909061", "10"))

assert(plan.candidate.credential_material == encoded(
  "2d49d4a76f8ae53c900a8bfe1ea1d188007f05c257399bbfbcf14fd9c04cfa8f"))
assert(plan.rotation_hash == encoded(
  "0781bff22200ea22f2f7c49d6e5a3e9bcc3600ef4b7b66dd0a8920b0383357b4"))
assert(controller_rotation.result_matches(plan, {
  rotationId = plan.rotation_id,
  rotationHash = plan.rotation_hash,
  activeCredentialId = plan.active.credential_id,
  activeKeyId = plan.active.key_id,
  activeGeneration = plan.active.generation,
  rotationState = "PREPARED",
  rebootRequired = false,
}, "PREPARED"))
assert(controller_rotation.result_matches(plan, {
  rotationId = plan.rotation_id,
  rotationHash = plan.rotation_hash,
  activeCredentialId = plan.candidate.credential_id,
  activeKeyId = plan.candidate.key_id,
  activeGeneration = plan.candidate.generation,
  rotationState = "COMMIT_REBOOT_REQUIRED",
  rebootRequired = true,
}, "COMMIT_REBOOT_REQUIRED"))
assert(not controller_rotation.result_matches(plan, {
  rotationId = plan.rotation_id,
  rotationHash = plan.rotation_hash,
  activeCredentialId = plan.active.credential_id,
  activeKeyId = plan.active.key_id,
  activeGeneration = plan.active.generation,
  rotationState = "COMMIT_REBOOT_REQUIRED",
  rebootRequired = true,
}, "COMMIT_REBOOT_REQUIRED"))
assert(controller_rotation.plan(
  board_id, plan.active, plan.rotation_id,
  active_credential, "16909061", "10") == nil)
assert(controller_rotation.plan(
  board_id, plan.active, plan.rotation_id,
  candidate_credential, "16909061", "11") == nil)

io.write("controller rotation domain tests passed: 1\n")
