local canonical = require "domain.canonical"
local capsule_proof = require "domain.capsule_proof"
local capsule_schema = require "domain.capsule_schema"
local uint = require "domain.uint"

local rollback = {}

rollback.CLASSIFICATION = {
  CURRENT = "CURRENT",
  ADJACENT_SUCCESSOR = "ADJACENT_SUCCESSOR",
  ROLLBACK_DETECTED = "ROLLBACK_DETECTED",
  DIVERGENT = "DIVERGENT",
}

local function uint_value(value, maximum)
  return uint.valid(value, maximum or 20)
end

local function stable(value)
  return canonical.snapshot(value)
end

local function valid_anchor(anchor)
  return type(anchor) == "table"
      and capsule_schema.validate_capsule(anchor) == true
end

local function validate_new(
    validator, value, expected_type, anchor, intent, previous)
  local ok, validated, validate_err = pcall(
    capsule_proof.validate_new, validator, value, expected_type,
    anchor, intent, previous)
  if not ok or not validated then return nil, validate_err or "proof_invalid" end
  return validated
end

local function intent_snapshot(intent, expected_phase)
  local copy, snapshot_err = stable(intent)
  if not copy then return nil, snapshot_err end
  if capsule_schema.validate_intent(copy) ~= true then
    return nil, "invalid_capsule_intent"
  end
  if copy.recovery_phase ~= expected_phase then return nil, "intent_phase_invalid" end
  return copy
end

local function attempt_proof(value)
  local proof_value = capsule_proof.validate(value, capsule_proof.TYPE.ATTEMPT)
  if proof_value then return proof_value end
  return capsule_proof.validate(value, capsule_proof.TYPE.RETRY_ATTEMPT)
end

local function attempt_snapshot_authority_matches(
    anchor, attempted, validator, require_snapshot_predecessor)
  local authority = anchor.body.snapshot_authority
  if type(authority) ~= "table" then return false end
  local authentication = validate_new(
    validator, authority.authentication_proof,
    capsule_proof.TYPE.AUTHENTICATION, nil, nil, nil)
  if not authentication then return false end
  local snapshot = validate_new(
    validator, authority.snapshot_proof,
    capsule_proof.TYPE.SNAPSHOT, nil, nil, authentication)
  return snapshot ~= nil
      and capsule_proof.same_anchor(authentication, snapshot)
      and snapshot.previous_proof_digest == authentication.proof_digest
      and attempted.authentication_proof_digest == authentication.proof_digest
      and attempted.snapshot_proof_digest == snapshot.proof_digest
      and attempted.authentication_generation ==
        authentication.authentication_generation
      and attempted.snapshot_generation == snapshot.snapshot_generation
      and (not require_snapshot_predecessor
        or attempted.previous_proof_digest == snapshot.proof_digest)
end

local function receipt_core_matches(intent, receipt, attempt)
  return type(intent.operation_type) == "string"
      and type(intent.operation_hash) == "string"
      and receipt.operation_type == intent.operation_type
      and receipt.operation_hash == intent.operation_hash
      and receipt.attempt_proof_digest == attempt.proof_digest
      and receipt.attempt_generation == attempt.attempt_generation
      and receipt.application_request_digest == attempt.request_digest
      and receipt.previous_snapshot_generation == attempt.snapshot_generation
      and receipt.uncertain_authentication_proof_digest ==
        attempt.authentication_proof_digest
      and receipt.uncertain_session_binding_digest ==
        attempt.session_binding_digest
      and receipt.uncertain_session_binding_digest ~=
        receipt.recovery_session_binding_digest
      and uint.compare(receipt.authentication_generation,
        attempt.authentication_generation) > 0
      and uint.compare(receipt.snapshot_generation,
        attempt.snapshot_generation) > 0
end

function rollback.classify(previous, candidate, proof_validator)
  local stable_previous, previous_snapshot_err = stable(previous)
  if not stable_previous then return nil, previous_snapshot_err end
  local stable_candidate, candidate_snapshot_err = stable(candidate)
  if not stable_candidate then return nil, candidate_snapshot_err end
  local previous_valid, previous_err = capsule_schema.validate_capsule(stable_previous)
  if not previous_valid then return nil, previous_err end
  local candidate_valid, candidate_err = capsule_schema.validate_capsule(
    stable_candidate, stable_previous.board_id, stable_previous.parent_id)
  if not candidate_valid then return nil, candidate_err end
  if stable_candidate.digest == stable_previous.digest then
    return rollback.CLASSIFICATION.CURRENT
  end
  if stable_candidate.generation == uint.increment(stable_previous.generation)
      and stable_candidate.predecessor_digest == stable_previous.digest then
    local semantic, semantic_err = capsule_schema.validate_adjacency(
      stable_previous, stable_candidate, proof_validator)
    if not semantic then return nil, semantic_err end
    return rollback.CLASSIFICATION.ADJACENT_SUCCESSOR
  end
  if uint.compare(stable_candidate.generation, stable_previous.generation) <= 0 then
    return rollback.CLASSIFICATION.ROLLBACK_DETECTED
  end
  return rollback.CLASSIFICATION.DIVERGENT
end

function rollback.admit_package(capsule, descriptor)
  local stable_capsule, capsule_snapshot_err = stable(capsule)
  if not stable_capsule then return nil, capsule_snapshot_err end
  local valid, capsule_err = capsule_schema.validate_capsule(stable_capsule)
  if not valid then return nil, capsule_err end
  local stable_descriptor, descriptor_err = stable(descriptor)
  if not stable_descriptor then return nil, descriptor_err end
  descriptor = stable_descriptor
  if type(descriptor) ~= "table"
      or type(descriptor.minimum_readable_schema) ~= "number"
      or type(descriptor.maximum_readable_schema) ~= "number"
      or descriptor.minimum_readable_schema ~= math.floor(descriptor.minimum_readable_schema)
      or descriptor.maximum_readable_schema ~= math.floor(descriptor.maximum_readable_schema)
      or descriptor.minimum_readable_schema > capsule_schema.VERSION
      or descriptor.maximum_readable_schema < capsule_schema.VERSION
      or descriptor.writer_schema ~= capsule_schema.VERSION then
    return nil, "forward_package_not_v5_capable"
  end
  if descriptor.preserves_generation_chain ~= true
      or descriptor.preserves_tombstones ~= true
      or descriptor.preserves_credential_retirement ~= true then
    return nil, "forward_package_invariant_missing"
  end
  if not uint_value(descriptor.behavior_generation, 20)
      or uint.compare(descriptor.behavior_generation,
        stable_capsule.body.rollback.behavior_floor) < 0 then
    return nil, "forward_package_behavior_rollback"
  end
  return true
end

function rollback.raise_behavior_floor(body, generation)
  if not uint_value(generation, 20) then return nil, "invalid_behavior_generation" end
  local copy, snapshot_err = stable(body)
  if not copy then return nil, snapshot_err end
  if type(copy) ~= "table" or type(copy.rollback) ~= "table"
      or not uint_value(copy.rollback.behavior_floor, 20) then
    return nil, "invalid_rollback_policy"
  end
  if uint.compare(generation, copy.rollback.behavior_floor) < 0 then
    return nil, "behavior_floor_cannot_decrease"
  end
  copy.rollback.behavior_floor = generation
  return copy
end

function rollback.mark_attempt_uncertain(anchor, intent, attempt, validator)
  if not valid_anchor(anchor) then return nil, "invalid_anchor_capsule" end
  local copy, intent_err = intent_snapshot(intent, capsule_schema.INTENT_PHASE.PENDING)
  if not copy or copy.proof ~= nil then return nil, intent_err or "intent_not_pending" end
  local validated, proof_err = validate_new(
    validator, attempt, capsule_proof.TYPE.ATTEMPT, anchor, copy, nil)
  if not validated then return nil, proof_err end
  if not attempt_snapshot_authority_matches(
      anchor, validated, validator, true) then
    return nil, "attempt_snapshot_authority_mismatch"
  end
  if validated.outbound_epoch ~= anchor.body.control.outbound_epoch
      or validated.reserved_sequence ~= uint.increment(
        anchor.body.control.last_reserved_sequence) then
    return nil, "attempt_replay_reservation_mismatch"
  end
  if validated.previous_proof_digest ~= validated.snapshot_proof_digest then
    return nil, "attempt_snapshot_chain_mismatch"
  end
  copy.recovery_phase = capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
  copy.proof = validated
  return copy
end

function rollback.checkpoint_result(anchor, intent, result, validator)
  if not valid_anchor(anchor) then return nil, "invalid_anchor_capsule" end
  local copy, intent_err = intent_snapshot(
    intent, capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN)
  if not copy or type(copy.proof) ~= "table" then
    return nil, intent_err or "intent_not_checkpointable"
  end
  local attempt = attempt_proof(copy.proof)
  if not attempt then return nil, "attempt_proof_invalid" end
  local validated, proof_err = validate_new(
    validator, result, capsule_proof.TYPE.RESULT, anchor, copy, attempt)
  if not validated then return nil, proof_err end
  if validated.attempt_proof_digest ~= attempt.proof_digest
      or validated.authentication_proof_digest ~=
        attempt.authentication_proof_digest
      or validated.authentication_generation ~= attempt.authentication_generation
      or validated.snapshot_generation ~= attempt.snapshot_generation
      or validated.attempt_generation ~= attempt.attempt_generation
      or validated.request_digest ~= attempt.request_digest then
    return nil, "result_attempt_mismatch"
  end
  if copy.operation == "setThreshold" then
    if validated.threshold_mm ~= copy.arguments.threshold_mm then
      return nil, "result_threshold_mismatch"
    end
  elseif validated.threshold_mm ~= nil then
    return nil, "unexpected_result_threshold"
  end
  copy.recovery_phase = capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED
  copy.proof = validated
  return copy
end

function rollback.authorize_retry_from_receipt(
    anchor, intent, receipt, validator)
  if not valid_anchor(anchor) then return nil, "invalid_anchor_capsule" end
  local copy, intent_err = intent_snapshot(
    intent, capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN)
  if not copy or type(copy.proof) ~= "table" then
    return nil, intent_err or "intent_not_reconcilable"
  end
  local attempt = attempt_proof(copy.proof)
  if not attempt then return nil, "attempt_proof_invalid" end
  local validated, proof_err = validate_new(
    validator, receipt, capsule_proof.TYPE.RECEIPT,
    anchor, copy, attempt)
  if not validated then return nil, proof_err end
  if validated.disposition ~= "notApplied"
      or not receipt_core_matches(copy, validated, attempt) then
    return nil, "receipt_retry_binding_mismatch"
  end
  copy.recovery_phase = capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED
  copy.proof = validated
  return copy
end

function rollback.mark_retry_attempt_uncertain(
    anchor, intent, retry_attempt, validator)
  if not valid_anchor(anchor) then return nil, "invalid_anchor_capsule" end
  local copy, intent_err = intent_snapshot(
    intent, capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED)
  if not copy or type(copy.proof) ~= "table" then
    return nil, intent_err or "retry_not_authorized"
  end
  local receipt = capsule_proof.validate(copy.proof, capsule_proof.TYPE.RECEIPT)
  if not receipt then return nil, "receipt_proof_invalid" end
  local validated, proof_err = validate_new(
    validator, retry_attempt, capsule_proof.TYPE.RETRY_ATTEMPT,
    anchor, copy, receipt)
  if not validated then return nil, proof_err end
  if not attempt_snapshot_authority_matches(
      anchor, validated, validator, false) then
    return nil, "retry_attempt_snapshot_authority_mismatch"
  end
  if validated.receipt_proof_digest ~= receipt.proof_digest
      or validated.operation_type ~= copy.operation_type
      or validated.operation_hash ~= copy.operation_hash
      or validated.authentication_proof_digest ~=
        receipt.recovery_authentication_proof_digest
      or validated.snapshot_proof_digest ~= receipt.snapshot_proof_digest
      or validated.session_binding_digest ~=
        receipt.recovery_session_binding_digest
      or validated.receipt_epoch ~= receipt.receipt_epoch
      or validated.receipt_generation ~= receipt.receipt_generation
      or validated.attempt_generation ~= uint.increment(
        receipt.attempt_generation)
      or validated.outbound_epoch ~= anchor.body.control.outbound_epoch
      or validated.reserved_sequence ~= uint.increment(
        anchor.body.control.last_reserved_sequence)
      or validated.request_digest == receipt.application_request_digest then
    return nil, "retry_attempt_binding_mismatch"
  end
  copy.recovery_phase = capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
  copy.proof = validated
  return copy
end

function rollback.confirm_applied_from_receipt(
    anchor, intent, confirmation, validator)
  if not valid_anchor(anchor) then return nil, "invalid_anchor_capsule" end
  local copy, intent_err = intent_snapshot(
    intent, capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN)
  if not copy or type(copy.proof) ~= "table" then
    return nil, intent_err or "intent_not_reconcilable"
  end
  local attempt = attempt_proof(copy.proof)
  if not attempt then return nil, "attempt_proof_invalid" end
  local validated, proof_err = validate_new(
    validator, confirmation,
    capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION,
    anchor, copy, attempt)
  if not validated then return nil, proof_err end
  if validated.disposition ~= "applied"
      or not receipt_core_matches(copy, validated, attempt) then
    return nil, "receipt_applied_binding_mismatch"
  end
  if copy.operation == "setThreshold" then
    if validated.observed_threshold_mm ~= copy.arguments.threshold_mm then
      return nil, "receipt_applied_threshold_mismatch"
    end
  elseif validated.observed_threshold_mm ~= nil then
    return nil, "unexpected_receipt_applied_threshold"
  end
  copy.recovery_phase = capsule_schema.INTENT_PHASE.CONFIRMED
  copy.proof = validated
  return copy
end

function rollback.mark_transport_closed(anchor, intent, closed, validator)
  if not valid_anchor(anchor) then return nil, "invalid_anchor_capsule" end
  local copy, intent_err = intent_snapshot(
    intent, capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED)
  if not copy or type(copy.proof) ~= "table" then
    return nil, intent_err or "result_not_checkpointed"
  end
  local result = capsule_proof.validate(copy.proof, capsule_proof.TYPE.RESULT)
  if not result then return nil, "result_proof_invalid" end
  local validated, proof_err = validate_new(
    validator, closed, capsule_proof.TYPE.TRANSPORT_CLOSED,
    anchor, copy, result)
  if not validated then return nil, proof_err end
  for _, key in ipairs({
    "attempt_proof_digest", "authentication_proof_digest",
    "authentication_generation", "snapshot_generation", "result_state", "board_revision",
    "policy_revision", "status_generation", "credential_generation",
    "threshold_mm", "request_digest",
  }) do
    if validated[key] ~= result[key] then
      return nil, "transport_close_result_mismatch"
    end
  end
  if validated.result_proof_digest ~= result.proof_digest then
    return nil, "transport_close_result_mismatch"
  end
  if validated.close_generation ~= result.attempt_generation then
    return nil, "transport_close_attempt_generation_mismatch"
  end
  copy.recovery_phase = capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED
  copy.proof = validated
  return copy
end

function rollback.confirm_from_adjacent_snapshot(
    anchor, intent, confirmation, validator)
  if not valid_anchor(anchor) then return nil, "invalid_anchor_capsule" end
  local direct = intent.recovery_phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED
  local copy, intent_err = intent_snapshot(intent, direct and capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED
    or capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED)
  if not copy or type(copy.proof) ~= "table" then
    return nil, intent_err or "transport_not_closed_after_checkpoint"
  end
  local closed = capsule_proof.validate(
    copy.proof, direct and capsule_proof.TYPE.RESULT or capsule_proof.TYPE.TRANSPORT_CLOSED)
  if not closed then return nil, "transport_close_proof_invalid" end
  local validated, proof_err = validate_new(
    validator, confirmation, direct and capsule_proof.TYPE.RESULT_CONFIRMATION or capsule_proof.TYPE.CONFIRMATION,
    anchor, copy, closed)
  if not validated then return nil, proof_err end
  if (not direct and validated.transport_close_proof_digest ~= closed.proof_digest)
      or (direct and (copy.operation ~= "deleteRegistration"
        or validated.result_payload_digest ~= closed.result_payload_digest))
      or validated.result_proof_digest ~= (direct and closed.proof_digest or closed.result_proof_digest)
      or validated.attempt_proof_digest ~= closed.attempt_proof_digest
      or validated.observed_result_state ~= closed.result_state
      or validated.previous_snapshot_generation ~= closed.snapshot_generation then
    return nil, "confirmation_chain_mismatch"
  end
  if uint.compare(validated.authentication_generation,
      closed.authentication_generation) <= 0 then
    return nil, "confirmation_requires_new_authentication"
  end
  if uint.compare(validated.snapshot_generation,
      closed.snapshot_generation) <= 0 then
    return nil, "confirmation_requires_new_snapshot"
  end
  if uint.compare(validated.confirmed_board_revision, closed.board_revision) < 0
      or uint.compare(validated.confirmed_policy_revision,
        closed.policy_revision) < 0
      or uint.compare(validated.observed_status_generation,
        closed.status_generation) < 0
      or (closed.credential_generation ~= nil
        and (validated.observed_credential_generation == nil
          or uint.compare(validated.observed_credential_generation,
            closed.credential_generation) < 0)) then
    return nil, "confirmation_snapshot_precedes_result"
  end
  if copy.operation == "setThreshold" then
    if validated.observed_threshold_mm ~= copy.arguments.threshold_mm
        or closed.threshold_mm ~= copy.arguments.threshold_mm then
      return nil, "confirmation_threshold_mismatch"
    end
  elseif validated.observed_threshold_mm ~= nil then
    return nil, "unexpected_confirmation_threshold"
  end
  copy.recovery_phase = capsule_schema.INTENT_PHASE.CONFIRMED
  copy.proof = validated
  return copy
end

return rollback
