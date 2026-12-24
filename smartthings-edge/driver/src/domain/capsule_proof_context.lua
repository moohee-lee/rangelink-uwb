local capsule_proof = require "domain.capsule_proof"
local controller_challenge = require "domain.controller_challenge"
local lan_operation_hash = require "domain.lan_operation_hash"

local context = {}

-- Proof authentication is derived from the durable predecessor capsule. A
-- configured validator is only an active-session optimization. The durable
-- predecessor is authoritative and always reconstructs the validator, so a
-- legitimate controller rotation cannot brick the same backend instance.
function context.for_predecessor(previous, _configured_validator)
  local controller = type(previous) == "table"
      and type(previous.body) == "table" and previous.body.controller or nil
  if type(controller) ~= "table" or next(controller) == nil then return nil end
  if controller.credential_kind == "legacy_token" then
    local token = lan_operation_hash.base64url_decode(
      controller.credential_material, 32)
    local board = lan_operation_hash.base64url_decode(previous.board_id, 16)
    local credential = lan_operation_hash.base64url_decode(
      controller.credential_id, 16)
    local proof_key, proof_key_err = controller_challenge.derive_proof_key(
      token, board, credential)
    if not proof_key then return nil, proof_key_err end
    local issuer, validator_or_err = capsule_proof.new_authority(
      controller.credential_id,
      lan_operation_hash.base64url_encode(proof_key),
      controller.generation,
      controller.credential_material)
    if not issuer then return nil, validator_or_err end
    return validator_or_err
  end
  if controller.credential_kind ~= "proof_key" then
    return nil, "proof_anchor_authority_kind_invalid"
  end
  local validator, validator_err = capsule_proof.validator_for_controller(controller)
  if not validator then return nil, validator_err end
  return validator
end

return context
