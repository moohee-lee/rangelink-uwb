local board_identity = require "domain.board_identity"
local canonical = require "domain.canonical"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"

local proof = {}
local VALIDATORS = setmetatable({}, {__mode = "k"})
local VALIDATOR_AUTHORITY = setmetatable({}, {__mode = "k"})

proof.VERSION = 1
proof.ZERO_DIGEST = string.rep("0", 64)
proof.TYPE = {
  AUTHENTICATION = "AuthenticationProof",
  SNAPSHOT = "SnapshotProof",
  ATTEMPT = "AttemptProof",
  RESULT = "ResultProof",
  TRANSPORT_CLOSED = "TransportClosedProof",
  CONFIRMATION = "ConfirmationProof",
  RESULT_CONFIRMATION = "ResultConfirmationProof",
  RECEIPT = "ReceiptProof",
  RETRY_ATTEMPT = "RetryAttemptProof",
  RECEIPT_APPLIED_CONFIRMATION = "ReceiptAppliedConfirmationProof",
  CANCELLATION = "OwnerCancellationProof",
  MIGRATION = "MigrationProof",
  LAN_CONTROL = "LanControlProof",
}

proof.EXPECTED_RESULT = {
  approve = "approved",
  reject = "rejected",
  revoke = "revoked",
  deleteRegistration = "deleted",
  setThreshold = "thresholdApplied",
}

local OPERATIONS = {
  approve = true, reject = true, revoke = true, deleteRegistration = true,
  setThreshold = true,
}
local OPERATION_TYPE = {
  approve = "registration.decision", reject = "registration.decision",
  revoke = "registration.decision", deleteRegistration = "registration.decision",
  setThreshold = "threshold.set",
}

local function exact_keys(value, allowed)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if type(key) ~= "string" or allowed[key] ~= true then return false end
  end
  return true
end

local function uuid(value)
  return type(value) == "string" and value == string.lower(value)
      and string.match(value,
        "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end

local function parent_id(value)
  return uuid(value)
end

local digest = canonical.is_digest

local function encoded_id(value, length, finals)
  return type(value) == "string" and #value == length
      and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
      and string.find(finals, string.sub(value, -1), 1, true) ~= nil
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
  return sha256.hex(table.concat(outer) .. inner_digest)
end

local function constant_time_equal(left, right)
  if type(left) ~= "string" or type(right) ~= "string" then return false end
  local difference = #left ~ #right
  local maximum = math.max(#left, #right)
  for index = 1, maximum do
    difference = difference | ((string.byte(left, index) or 0)
      ~ (string.byte(right, index) or 0))
  end
  return difference == 0
end

local function authority_message(value)
  return "RangeLink:capsule-proof:v1\0"
      .. value.authority_credential_id .. "\0"
      .. value.authority_generation .. "\0"
      .. value.proof_digest
end

local function uint_string(value, maximum)
  return uint.valid(value, maximum or 20)
end

local function integer(value, minimum, maximum)
  return type(value) == "number" and value == math.floor(value)
      and value >= minimum and value <= maximum
end

local COMMON = {
  proof_type = true, proof_version = true, board_id = true, parent_id = true,
  capsule_generation = true, capsule_digest = true,
  authority_credential_id = true, authority_generation = true,
  proof_digest = true, authority_mac = true,
}
local INTENT = {
  intent_id = true, record_id = true, operation = true, arguments_digest = true,
}

local function fields(...)
  local result = {}
  for _, source in ipairs({...}) do
    for key in pairs(source) do result[key] = true end
  end
  return result
end

local AUTHENTICATION_FIELDS = fields(COMMON, {
  authentication_generation = true, controller_generation = true,
  board_epoch = true, session_binding_digest = true,
})
local SNAPSHOT_FIELDS = fields(COMMON, {
  previous_proof_digest = true, authentication_proof_digest = true,
  authentication_generation = true,
  snapshot_generation = true, snapshot_payload_digest = true,
  board_revision = true, policy_revision = true,
})
local ATTEMPT_FIELDS = fields(COMMON, INTENT, {
  previous_proof_digest = true, authentication_proof_digest = true,
  snapshot_proof_digest = true, authentication_generation = true,
  snapshot_generation = true, attempt_generation = true, request_digest = true,
  outbound_epoch = true, reserved_sequence = true,
  session_binding_digest = true,
})
local RESULT_FIELDS = fields(COMMON, INTENT, {
  previous_proof_digest = true, attempt_proof_digest = true,
  authentication_proof_digest = true, authentication_generation = true,
  snapshot_generation = true, attempt_generation = true, request_digest = true,
  result_payload_digest = true, result_state = true, board_revision = true,
  policy_revision = true, status_generation = true,
  credential_generation = true, threshold_mm = true,
})
local TRANSPORT_FIELDS = fields(COMMON, INTENT, {
  previous_proof_digest = true, attempt_proof_digest = true,
  result_proof_digest = true, close_generation = true,
  request_digest = true,
  authentication_proof_digest = true, authentication_generation = true,
  snapshot_generation = true,
  result_state = true, board_revision = true, policy_revision = true,
  status_generation = true, credential_generation = true, threshold_mm = true,
})
local CONFIRMATION_FIELDS = fields(COMMON, INTENT, {
  previous_proof_digest = true, attempt_proof_digest = true,
  result_proof_digest = true, transport_close_proof_digest = true,
  authentication_proof_digest = true, snapshot_proof_digest = true,
  authentication_generation = true, previous_snapshot_generation = true,
  snapshot_generation = true,
  observed_result_state = true, observed_status_generation = true,
  observed_credential_generation = true, observed_threshold_mm = true,
  confirmed_board_revision = true, confirmed_policy_revision = true,
})
local RESULT_CONFIRMATION_FIELDS = fields(CONFIRMATION_FIELDS, {
  result_payload_digest = true, snapshot_envelope_digest = true,
})
RESULT_CONFIRMATION_FIELDS.transport_close_proof_digest = nil
local RECEIPT_COMMON_FIELDS = fields(COMMON, INTENT, {
  previous_proof_digest = true, attempt_proof_digest = true,
  uncertain_authentication_proof_digest = true,
  recovery_authentication_proof_digest = true,
  snapshot_proof_digest = true, authentication_generation = true,
  previous_snapshot_generation = true, snapshot_generation = true,
  attempt_generation = true,
  uncertain_session_binding_digest = true,
  recovery_session_binding_digest = true,
  hello_request_digest = true, hello_result_digest = true,
  application_request_digest = true, snapshot_envelope_digest = true,
  operation_type = true, operation_hash = true,
  receipt_epoch = true, receipt_generation = true, disposition = true,
  pre_mutation_subject_digest = true,
})
local RECEIPT_FIELDS = fields(RECEIPT_COMMON_FIELDS)
local RETRY_ATTEMPT_FIELDS = fields(COMMON, INTENT, {
  previous_proof_digest = true, receipt_proof_digest = true,
  authentication_proof_digest = true, snapshot_proof_digest = true,
  authentication_generation = true, snapshot_generation = true,
  attempt_generation = true, request_digest = true,
  operation_type = true, operation_hash = true,
  outbound_epoch = true, reserved_sequence = true,
  session_binding_digest = true,
  receipt_epoch = true, receipt_generation = true,
})
local RECEIPT_APPLIED_CONFIRMATION_FIELDS = fields(RECEIPT_COMMON_FIELDS, {
  observed_subject_digest = true, observed_result_state = true,
  observed_status_generation = true,
  observed_credential_generation = true, observed_threshold_mm = true,
  confirmed_board_revision = true, confirmed_policy_revision = true,
})
local MIGRATION_FIELDS = fields(COMMON, {
  previous_proof_digest = true, source_schema = true, source_digest = true,
  projection_digest = true, authentication_proof_digest = true,
  authentication_generation = true, snapshot_proof_digest = true,
  snapshot_generation = true,
})
local LAN_CONTROL_FIELDS = fields(COMMON, {
  request_message_id = true, result_message_id = true,
  request_digest = true, result_digest = true,
  session_binding_digest = true,
  transition_id = true, transition_hash = true,
  controller_epoch = true, controller_generation = true,
  receipt_epoch = true, target_minor = true, transition_state = true,
})

local TYPE_FIELDS = {
  [proof.TYPE.AUTHENTICATION] = AUTHENTICATION_FIELDS,
  [proof.TYPE.SNAPSHOT] = SNAPSHOT_FIELDS,
  [proof.TYPE.ATTEMPT] = ATTEMPT_FIELDS,
  [proof.TYPE.RESULT] = RESULT_FIELDS,
  [proof.TYPE.TRANSPORT_CLOSED] = TRANSPORT_FIELDS,
  [proof.TYPE.CONFIRMATION] = CONFIRMATION_FIELDS,
  [proof.TYPE.RESULT_CONFIRMATION] = RESULT_CONFIRMATION_FIELDS,
  [proof.TYPE.RECEIPT] = RECEIPT_FIELDS,
  [proof.TYPE.CANCELLATION] = fields(RECEIPT_COMMON_FIELDS, {
    cancellation_request_digest = true,
  }),
  [proof.TYPE.RETRY_ATTEMPT] = RETRY_ATTEMPT_FIELDS,
  [proof.TYPE.RECEIPT_APPLIED_CONFIRMATION] =
    RECEIPT_APPLIED_CONFIRMATION_FIELDS,
  [proof.TYPE.MIGRATION] = MIGRATION_FIELDS,
  [proof.TYPE.LAN_CONTROL] = LAN_CONTROL_FIELDS,
}

local function common_valid(value)
  return value.proof_version == proof.VERSION
      and board_identity.valid(value.board_id)
      and parent_id(value.parent_id)
      and uint_string(value.capsule_generation, 20)
      and digest(value.capsule_digest)
      and encoded_id(value.authority_credential_id, 22, "AQgw")
      and uint_string(value.authority_generation, 10)
end

local function intent_valid(value)
  return uuid(value.intent_id) and uuid(value.record_id)
      and OPERATIONS[value.operation] == true and digest(value.arguments_digest)
end

local function result_union_valid(value, observed)
  local state_key = observed and "observed_result_state" or "result_state"
  local credential_key = observed and "observed_credential_generation"
    or "credential_generation"
  local threshold_key = observed and "observed_threshold_mm" or "threshold_mm"
  if value[state_key] ~= proof.EXPECTED_RESULT[value.operation] then return false end
  if value.operation == "setThreshold" then
    return value[credential_key] == nil
        and integer(value[threshold_key], 100, 30000)
  end
  return uint_string(value[credential_key], 10)
      and value[threshold_key] == nil
end

local function typed_operation_valid(value)
  return value.operation_type == OPERATION_TYPE[value.operation]
      and encoded_id(value.operation_hash, 43, "AEIMQUYcgkosw048")
end

local function receipt_common_valid(value)
  return intent_valid(value)
      and digest(value.previous_proof_digest)
      and value.previous_proof_digest == value.attempt_proof_digest
      and digest(value.attempt_proof_digest)
      and digest(value.uncertain_authentication_proof_digest)
      and digest(value.recovery_authentication_proof_digest)
      and digest(value.snapshot_proof_digest)
      and uint_string(value.authentication_generation, 20)
      and uint_string(value.previous_snapshot_generation, 20)
      and uint_string(value.snapshot_generation, 20)
      and uint_string(value.attempt_generation, 20)
      and digest(value.uncertain_session_binding_digest)
      and digest(value.recovery_session_binding_digest)
      and value.uncertain_session_binding_digest ~=
        value.recovery_session_binding_digest
      and digest(value.hello_request_digest)
      and digest(value.hello_result_digest)
      and digest(value.application_request_digest)
      and digest(value.snapshot_envelope_digest)
      and typed_operation_valid(value)
      and uint_string(value.receipt_epoch, 20) and value.receipt_epoch ~= "0"
      and uint_string(value.receipt_generation, 20)
      and digest(value.pre_mutation_subject_digest)
end

local function shape_valid(value)
  local allowed = TYPE_FIELDS[value.proof_type]
  if not allowed or not exact_keys(value, allowed) or not common_valid(value) then
    return false
  end
  if value.proof_type == proof.TYPE.AUTHENTICATION then
    return uint_string(value.authentication_generation, 20)
        and uint_string(value.controller_generation, 10)
        and uint_string(value.board_epoch, 20)
        and digest(value.session_binding_digest)
  end
  if value.proof_type == proof.TYPE.SNAPSHOT then
    return digest(value.previous_proof_digest)
        and value.previous_proof_digest == value.authentication_proof_digest
        and digest(value.authentication_proof_digest)
        and uint_string(value.authentication_generation, 20)
        and uint_string(value.snapshot_generation, 20)
        and digest(value.snapshot_payload_digest)
        and uint_string(value.board_revision, 20)
        and uint_string(value.policy_revision, 20)
  end
  if value.proof_type == proof.TYPE.ATTEMPT then
    return intent_valid(value) and digest(value.previous_proof_digest)
        and digest(value.authentication_proof_digest)
        and digest(value.snapshot_proof_digest)
        and value.previous_proof_digest == value.snapshot_proof_digest
        and uint_string(value.authentication_generation, 20)
        and uint_string(value.snapshot_generation, 20)
        and uint_string(value.attempt_generation, 20)
        and digest(value.request_digest)
        and uint_string(value.outbound_epoch, 20)
        and uint_string(value.reserved_sequence, 20)
        and digest(value.session_binding_digest)
  end
  if value.proof_type == proof.TYPE.RESULT then
    return intent_valid(value) and digest(value.previous_proof_digest)
        and value.previous_proof_digest == value.attempt_proof_digest
        and digest(value.attempt_proof_digest)
        and digest(value.authentication_proof_digest)
        and uint_string(value.authentication_generation, 20)
        and uint_string(value.snapshot_generation, 20)
        and uint_string(value.attempt_generation, 20)
        and digest(value.request_digest)
        and digest(value.result_payload_digest)
        and uint_string(value.board_revision, 20)
        and uint_string(value.policy_revision, 20)
        and uint_string(value.status_generation, 20)
        and result_union_valid(value, false)
  end
  if value.proof_type == proof.TYPE.TRANSPORT_CLOSED then
    return intent_valid(value) and digest(value.previous_proof_digest)
        and value.previous_proof_digest == value.result_proof_digest
        and digest(value.attempt_proof_digest)
        and digest(value.result_proof_digest)
        and uint_string(value.close_generation, 20)
        and digest(value.request_digest)
        and digest(value.authentication_proof_digest)
        and uint_string(value.authentication_generation, 20)
        and uint_string(value.snapshot_generation, 20)
        and uint_string(value.board_revision, 20)
        and uint_string(value.policy_revision, 20)
        and uint_string(value.status_generation, 20)
        and result_union_valid(value, false)
  end
  if value.proof_type == proof.TYPE.CONFIRMATION or value.proof_type == proof.TYPE.RESULT_CONFIRMATION then
    local direct = value.proof_type == proof.TYPE.RESULT_CONFIRMATION
    return intent_valid(value) and digest(value.previous_proof_digest)
        and value.previous_proof_digest == (direct and value.result_proof_digest or value.transport_close_proof_digest)
        and (not direct or (value.operation == "deleteRegistration" and digest(value.result_payload_digest)
          and digest(value.snapshot_envelope_digest)))
        and digest(value.attempt_proof_digest)
        and digest(value.result_proof_digest)
        and (direct or digest(value.transport_close_proof_digest))
        and digest(value.authentication_proof_digest)
        and digest(value.snapshot_proof_digest)
        and uint_string(value.authentication_generation, 20)
        and uint_string(value.previous_snapshot_generation, 20)
        and uint_string(value.snapshot_generation, 20)
        and uint_string(value.observed_status_generation, 20)
        and uint_string(value.confirmed_board_revision, 20)
        and uint_string(value.confirmed_policy_revision, 20)
        and result_union_valid(value, true)
  end
  if value.proof_type == proof.TYPE.RECEIPT then
    return receipt_common_valid(value) and value.disposition == "notApplied"
  end
  if value.proof_type == proof.TYPE.CANCELLATION then
    return receipt_common_valid(value) and value.disposition == "cancelled"
        and (value.operation == "revoke" or value.operation == "setThreshold"
          or value.operation == "deleteRegistration")
        and digest(value.cancellation_request_digest)
  end
  if value.proof_type == proof.TYPE.RETRY_ATTEMPT then
    return intent_valid(value) and digest(value.previous_proof_digest)
        and value.previous_proof_digest == value.receipt_proof_digest
        and digest(value.receipt_proof_digest)
        and digest(value.authentication_proof_digest)
        and digest(value.snapshot_proof_digest)
        and uint_string(value.authentication_generation, 20)
        and uint_string(value.snapshot_generation, 20)
        and uint_string(value.attempt_generation, 20)
        and digest(value.request_digest)
        and uint_string(value.outbound_epoch, 20)
        and uint_string(value.reserved_sequence, 20)
        and typed_operation_valid(value)
        and digest(value.session_binding_digest)
        and uint_string(value.receipt_epoch, 20) and value.receipt_epoch ~= "0"
        and uint_string(value.receipt_generation, 20)
  end
  if value.proof_type == proof.TYPE.RECEIPT_APPLIED_CONFIRMATION then
    return receipt_common_valid(value) and value.disposition == "applied"
        and digest(value.observed_subject_digest)
        and uint_string(value.observed_status_generation, 20)
        and uint_string(value.confirmed_board_revision, 20)
        and uint_string(value.confirmed_policy_revision, 20)
        and result_union_valid(value, true)
  end
  if value.proof_type == proof.TYPE.MIGRATION then
    return digest(value.previous_proof_digest)
        and value.previous_proof_digest == value.snapshot_proof_digest
        and (value.source_schema == 2 or value.source_schema == 3
          or value.source_schema == 4)
        and digest(value.source_digest) and digest(value.projection_digest)
        and digest(value.authentication_proof_digest)
        and uint_string(value.authentication_generation, 20)
        and digest(value.snapshot_proof_digest)
        and uint_string(value.snapshot_generation, 20)
  end
  if value.proof_type == proof.TYPE.LAN_CONTROL then
    return uuid(value.request_message_id) and uuid(value.result_message_id)
        and digest(value.request_digest) and digest(value.result_digest)
        and digest(value.session_binding_digest)
        and uuid(value.transition_id)
        and encoded_id(value.transition_hash, 43, "AEIMQUYcgkosw048")
        and uint_string(value.controller_epoch, 20)
        and value.controller_epoch ~= "0"
        and uint_string(value.controller_generation, 20)
        and value.controller_generation ~= "0"
        and uint_string(value.receipt_epoch, 20)
        and value.receipt_epoch ~= "0"
        and integer(value.target_minor, 1, 255)
        and (value.transition_state == "PREPARED_TARGET"
          or value.transition_state == "ACTIVE_TARGET")
  end
  return false
end

local function digest_without_self(value)
  local unsigned, snapshot_err = canonical.snapshot(value)
  if not unsigned then return nil, snapshot_err end
  unsigned.proof_digest = nil
  unsigned.authority_mac = nil
  return canonical.digest(unsigned)
end

local function seal(unsigned, credential_id, credential_material, generation)
  local stable, snapshot_err = canonical.snapshot(unsigned)
  if not stable then return nil, snapshot_err end
  if stable.proof_digest ~= nil or stable.authority_mac ~= nil
      or stable.authority_credential_id ~= nil
      or stable.authority_generation ~= nil then
    return nil, "invalid_proof_shape"
  end
  stable.authority_credential_id = credential_id
  stable.authority_generation = generation
  if not shape_valid(stable) then
    return nil, "invalid_proof_shape"
  end
  local calculated, digest_err = canonical.digest(stable)
  if not calculated then return nil, digest_err end
  stable.proof_digest = calculated
  stable.authority_mac = hmac_sha256(
    credential_material, authority_message(stable))
  return stable
end

function proof.validate(value, expected_type)
  local stable, snapshot_err = canonical.snapshot(value)
  if not stable then return nil, snapshot_err end
  if type(stable) ~= "table" then return nil, "invalid_proof_shape" end
  if expected_type ~= nil and stable.proof_type ~= expected_type then
    return nil, "proof_type_mismatch"
  end
  if not digest(stable.proof_digest) or not digest(stable.authority_mac)
      or not shape_valid(stable) then
    return nil, "invalid_proof_shape"
  end
  local calculated, digest_err = digest_without_self(stable)
  if not calculated then return nil, digest_err end
  if calculated ~= stable.proof_digest then return nil, "proof_digest_mismatch" end
  return stable
end

function proof.arguments_digest(operation, arguments)
  if not OPERATIONS[operation] or type(arguments) ~= "table" then
    return nil, "invalid_intent_arguments"
  end
  local stable, snapshot_err = canonical.snapshot(arguments)
  if not stable then return nil, snapshot_err end
  if operation == "setThreshold" then
    if not exact_keys(stable, {threshold_mm = true})
        or not integer(stable.threshold_mm, 100, 30000) then
      return nil, "invalid_intent_arguments"
    end
  elseif next(stable) ~= nil then
    return nil, "invalid_intent_arguments"
  end
  return canonical.digest({operation = operation, arguments = stable})
end

function proof.matches_intent(value, intent)
  local stable = proof.validate(value)
  local stable_intent = canonical.snapshot(intent)
  if not stable or type(stable_intent) ~= "table" then return false end
  return stable.intent_id == stable_intent.intent_id
      and stable.record_id == stable_intent.record_id
      and stable.operation == stable_intent.operation
      and stable.arguments_digest == stable_intent.arguments_digest
end

function proof.matches_anchor(value, capsule)
  local stable = proof.validate(value)
  local stable_capsule = canonical.snapshot(capsule)
  return stable ~= nil and type(stable_capsule) == "table"
      and stable.board_id == stable_capsule.board_id
      and stable.parent_id == stable_capsule.parent_id
      and stable.capsule_generation == stable_capsule.generation
      and stable.capsule_digest == stable_capsule.digest
end

function proof.same_anchor(left, right)
  local stable_left = proof.validate(left)
  local stable_right = proof.validate(right)
  return stable_left ~= nil and stable_right ~= nil
      and stable_left.board_id == stable_right.board_id
      and stable_left.parent_id == stable_right.parent_id
      and stable_left.capsule_generation == stable_right.capsule_generation
      and stable_left.capsule_digest == stable_right.capsule_digest
end

local function validate_authenticated(
    value, expected_type, credential_id, credential_material, generation)
  local stable, validate_err = proof.validate(value, expected_type)
  if not stable then return nil, validate_err end
  if stable.authority_credential_id ~= credential_id
      or stable.authority_generation ~= generation then
    return nil, "proof_authority_mismatch"
  end
  local expected_mac = hmac_sha256(
    credential_material, authority_message(stable))
  if not constant_time_equal(stable.authority_mac, expected_mac) then
    return nil, "proof_authenticator_mismatch"
  end
  return stable
end

local function validate_new_binding(
    value, expected_type, anchor, intent, previous,
    credential_id, credential_material, generation, anchor_material)
  local stable, validate_err = validate_authenticated(
    value, expected_type, credential_id, credential_material, generation)
  if not stable then return nil, validate_err end
  if anchor ~= nil and not proof.matches_anchor(stable, anchor) then
    return nil, "proof_anchor_mismatch"
  end
  if anchor ~= nil then
    local stable_anchor = canonical.snapshot(anchor)
    local controller = type(stable_anchor) == "table"
        and type(stable_anchor.body) == "table"
        and stable_anchor.body.controller or nil
    if type(controller) ~= "table" or next(controller) == nil then
      return nil, "proof_anchor_authority_absent"
    end
    if controller.credential_id ~= credential_id
        or controller.generation ~= generation
        or (not constant_time_equal(
              controller.credential_material, credential_material)
          and (anchor_material == nil or not constant_time_equal(
              controller.credential_material, anchor_material))) then
      return nil, "proof_anchor_authority_mismatch"
    end
  end
  if intent ~= nil and not proof.matches_intent(stable, intent) then
    return nil, "proof_intent_mismatch"
  end
  if previous ~= nil then
    local previous_stable = proof.validate(previous)
    if not previous_stable
        or stable.previous_proof_digest ~= previous_stable.proof_digest then
      return nil, "proof_chain_mismatch"
    end
  end
  return true
end

-- Reconstructed validators may share only this deterministic computation.
-- Complete proof inputs AND all current credential bytes form its key; the
-- opaque live-validator registry and method are still checked on every call.
validate_new_binding = canonical.memoize(validate_new_binding)

-- The authority is deterministic and board-scoped: constructing a fresh
-- validator with the same predecessor controller credential verifies durable
-- proofs after restart. The secret never enters the proof; only its credential
-- ID/generation and an HMAC tag do.
function proof.new_authority(
    credential_id, credential_material, generation, anchor_material)
  if not encoded_id(credential_id, 22, "AQgw")
      or not encoded_id(credential_material, 43, "AEIMQUYcgkosw048")
      or not uint_string(generation, 10)
      or (anchor_material ~= nil
        and not encoded_id(anchor_material, 43, "AEIMQUYcgkosw048")) then
    return nil, "invalid_proof_authority"
  end
  local issuer = {}
  local validator = {}

  local function issue(unsigned, expected_type)
    if type(unsigned) ~= "table" or unsigned.proof_type ~= expected_type then
      return nil, "proof_type_mismatch"
    end
    return seal(unsigned, credential_id, credential_material, generation)
  end

  local function dependency(value, expected_type)
    return validate_authenticated(
      value, expected_type, credential_id, credential_material, generation)
  end

  local function attempt_dependency(value)
    local attempted = dependency(value, proof.TYPE.ATTEMPT)
    if attempted then return attempted end
    return dependency(value, proof.TYPE.RETRY_ATTEMPT)
  end

  function issuer.issue_authentication(_, unsigned)
    return issue(unsigned, proof.TYPE.AUTHENTICATION)
  end

  function issuer.issue_snapshot(_, unsigned, authentication)
    local authenticated = dependency(authentication, proof.TYPE.AUTHENTICATION)
    if not authenticated then return nil, "proof_dependency_invalid" end
    local sealed, seal_err = issue(unsigned, proof.TYPE.SNAPSHOT)
    if not sealed then return nil, seal_err end
    if not proof.same_anchor(sealed, authenticated)
        or sealed.previous_proof_digest ~= authenticated.proof_digest
        or sealed.authentication_proof_digest ~= authenticated.proof_digest
        or sealed.authentication_generation ~=
          authenticated.authentication_generation then
      return nil, "proof_dependency_mismatch"
    end
    return sealed
  end

  function issuer.issue_attempt(_, unsigned, authentication, snapshot)
    local authenticated = dependency(authentication, proof.TYPE.AUTHENTICATION)
    local snapshotted = dependency(snapshot, proof.TYPE.SNAPSHOT)
    if not authenticated or not snapshotted then
      return nil, "proof_dependency_invalid"
    end
    local sealed, seal_err = issue(unsigned, proof.TYPE.ATTEMPT)
    if not sealed then return nil, seal_err end
    if not proof.same_anchor(authenticated, snapshotted)
        or snapshotted.previous_proof_digest ~= authenticated.proof_digest
        or sealed.authentication_proof_digest ~= authenticated.proof_digest
        or sealed.snapshot_proof_digest ~= snapshotted.proof_digest
        or sealed.previous_proof_digest ~= snapshotted.proof_digest
        or sealed.authentication_generation ~=
          authenticated.authentication_generation
        or sealed.snapshot_generation ~= snapshotted.snapshot_generation then
      return nil, "proof_dependency_mismatch"
    end
    if sealed.session_binding_digest ~= authenticated.session_binding_digest then
      return nil, "proof_dependency_mismatch"
    end
    return sealed
  end

  function issuer.issue_result(_, unsigned, attempt)
    local attempted = attempt_dependency(attempt)
    if not attempted then return nil, "proof_dependency_invalid" end
    local sealed, seal_err = issue(unsigned, proof.TYPE.RESULT)
    if not sealed then return nil, seal_err end
    if sealed.previous_proof_digest ~= attempted.proof_digest
        or sealed.attempt_proof_digest ~= attempted.proof_digest
        or sealed.authentication_proof_digest ~=
          attempted.authentication_proof_digest
        or sealed.authentication_generation ~= attempted.authentication_generation
        or sealed.snapshot_generation ~= attempted.snapshot_generation
        or sealed.attempt_generation ~= attempted.attempt_generation
        or sealed.request_digest ~= attempted.request_digest then
      return nil, "proof_dependency_mismatch"
    end
    return sealed
  end

  function issuer.issue_transport_closed(_, unsigned, result)
    local resulted = dependency(result, proof.TYPE.RESULT)
    if not resulted then return nil, "proof_dependency_invalid" end
    local sealed, seal_err = issue(unsigned, proof.TYPE.TRANSPORT_CLOSED)
    if not sealed then return nil, seal_err end
    for _, key in ipairs({
      "attempt_proof_digest", "authentication_proof_digest",
      "authentication_generation", "snapshot_generation", "result_state",
      "board_revision", "policy_revision", "status_generation",
      "credential_generation", "threshold_mm", "request_digest",
    }) do
      if sealed[key] ~= resulted[key] then
        return nil, "proof_dependency_mismatch"
      end
    end
    if sealed.previous_proof_digest ~= resulted.proof_digest
        or sealed.result_proof_digest ~= resulted.proof_digest
        or sealed.close_generation ~= resulted.attempt_generation then
      return nil, "proof_dependency_mismatch"
    end
    return sealed
  end

  function issuer.issue_confirmation(
      _, unsigned, closed, authentication, snapshot)
    local direct = unsigned.proof_type == proof.TYPE.RESULT_CONFIRMATION
    local closed_proof = dependency(closed, direct and proof.TYPE.RESULT or proof.TYPE.TRANSPORT_CLOSED)
    local authenticated = dependency(authentication, proof.TYPE.AUTHENTICATION)
    local snapshotted = dependency(snapshot, proof.TYPE.SNAPSHOT)
    if not closed_proof or not authenticated or not snapshotted then
      return nil, "proof_dependency_invalid"
    end
    local sealed, seal_err = issue(unsigned, direct and proof.TYPE.RESULT_CONFIRMATION or proof.TYPE.CONFIRMATION)
    if not sealed then return nil, seal_err end
    if not proof.same_anchor(authenticated, snapshotted)
        or not proof.same_anchor(sealed, snapshotted)
        or snapshotted.previous_proof_digest ~= authenticated.proof_digest
        or sealed.previous_proof_digest ~= closed_proof.proof_digest
        or (not direct and sealed.transport_close_proof_digest ~= closed_proof.proof_digest)
        or (direct and sealed.result_payload_digest ~= closed_proof.result_payload_digest)
        or sealed.result_proof_digest ~= (direct and closed_proof.proof_digest or closed_proof.result_proof_digest)
        or sealed.attempt_proof_digest ~= closed_proof.attempt_proof_digest
        or sealed.authentication_proof_digest ~= authenticated.proof_digest
        or sealed.snapshot_proof_digest ~= snapshotted.proof_digest
        or sealed.authentication_generation ~=
          authenticated.authentication_generation
        or sealed.previous_snapshot_generation ~=
          closed_proof.snapshot_generation
        or sealed.snapshot_generation ~= snapshotted.snapshot_generation
        or sealed.confirmed_board_revision ~= snapshotted.board_revision
        or sealed.confirmed_policy_revision ~= snapshotted.policy_revision then
      return nil, "proof_dependency_mismatch"
    end
    return sealed
  end

  local function issue_receipt_evidence(
      unsigned, expected_type, attempt, uncertain_authentication,
      recovery_authentication, snapshot)
    local attempted = attempt_dependency(attempt)
    local uncertain = uncertain_authentication ~= nil and dependency(
      uncertain_authentication, proof.TYPE.AUTHENTICATION) or nil
    local recovery = dependency(
      recovery_authentication, proof.TYPE.AUTHENTICATION)
    local snapshotted = dependency(snapshot, proof.TYPE.SNAPSHOT)
    if not attempted or not recovery or not snapshotted then
      return nil, "proof_dependency_invalid"
    end
    local sealed, seal_err = issue(unsigned, expected_type)
    if not sealed then return nil, seal_err end
    if not proof.matches_intent(sealed, attempted)
        or sealed.uncertain_authentication_proof_digest ~=
          attempted.authentication_proof_digest
        or sealed.previous_proof_digest ~= attempted.proof_digest
        or sealed.attempt_proof_digest ~= attempted.proof_digest
        or sealed.recovery_authentication_proof_digest ~= recovery.proof_digest
        or sealed.snapshot_proof_digest ~= snapshotted.proof_digest
        or sealed.authentication_generation ~= recovery.authentication_generation
        or sealed.previous_snapshot_generation ~= attempted.snapshot_generation
        or sealed.snapshot_generation ~= snapshotted.snapshot_generation
        or sealed.attempt_generation ~= attempted.attempt_generation
        or sealed.uncertain_session_binding_digest ~=
          attempted.session_binding_digest
        or sealed.recovery_session_binding_digest ~=
          recovery.session_binding_digest
        or sealed.uncertain_session_binding_digest ==
          sealed.recovery_session_binding_digest
        or sealed.application_request_digest ~= attempted.request_digest
        or sealed.receipt_epoch ~= recovery.board_epoch
        or not proof.same_anchor(recovery, snapshotted)
        or not proof.same_anchor(sealed, snapshotted)
        or snapshotted.previous_proof_digest ~= recovery.proof_digest
        or uint.compare(recovery.authentication_generation,
          attempted.authentication_generation) <= 0
        or uint.compare(snapshotted.snapshot_generation,
          attempted.snapshot_generation) <= 0 then
      return nil, "proof_dependency_mismatch"
    end
    if uncertain ~= nil and (uncertain.proof_digest ~=
          attempted.authentication_proof_digest
        or uncertain.session_binding_digest ~= attempted.session_binding_digest) then
      return nil, "proof_dependency_mismatch"
    end
    return sealed
  end

  function issuer.issue_receipt(
      _, unsigned, attempt, uncertain_authentication,
      recovery_authentication, snapshot)
    return issue_receipt_evidence(
      unsigned, proof.TYPE.RECEIPT, attempt, uncertain_authentication,
      recovery_authentication, snapshot)
  end

  -- Owner cancellation is a distinct local decision. It never asserts that
  -- the board produced a notApplied receipt, and cannot authorize a retry.
  function issuer.issue_cancellation(_, unsigned, attempt, authentication, snapshot)
    return issue_receipt_evidence(
      unsigned, proof.TYPE.CANCELLATION, attempt, nil, authentication, snapshot)
  end

  function issuer.issue_retry_attempt(_, unsigned, receipt)
    local received = dependency(receipt, proof.TYPE.RECEIPT)
    if not received then return nil, "proof_dependency_invalid" end
    local sealed, seal_err = issue(unsigned, proof.TYPE.RETRY_ATTEMPT)
    if not sealed then return nil, seal_err end
    if not proof.matches_intent(sealed, received)
        or sealed.previous_proof_digest ~= received.proof_digest
        or sealed.receipt_proof_digest ~= received.proof_digest
        or sealed.authentication_proof_digest ~=
          received.recovery_authentication_proof_digest
        or sealed.snapshot_proof_digest ~= received.snapshot_proof_digest
        or sealed.authentication_generation ~= received.authentication_generation
        or sealed.snapshot_generation ~= received.snapshot_generation
        or sealed.session_binding_digest ~=
          received.recovery_session_binding_digest
        or sealed.receipt_epoch ~= received.receipt_epoch
        or sealed.receipt_generation ~= received.receipt_generation
        or sealed.operation_type ~= received.operation_type
        or sealed.operation_hash ~= received.operation_hash
        or sealed.attempt_generation ~= uint.increment(
          received.attempt_generation)
        or sealed.request_digest == received.application_request_digest then
      return nil, "proof_dependency_mismatch"
    end
    return sealed
  end

  function issuer.issue_receipt_applied_confirmation(
      _, unsigned, attempt, uncertain_authentication,
      recovery_authentication, snapshot)
    return issue_receipt_evidence(
      unsigned, proof.TYPE.RECEIPT_APPLIED_CONFIRMATION,
      attempt, uncertain_authentication, recovery_authentication, snapshot)
  end

  function issuer.issue_migration(_, unsigned, authentication, snapshot)
    local authenticated = dependency(authentication, proof.TYPE.AUTHENTICATION)
    local snapshotted = dependency(snapshot, proof.TYPE.SNAPSHOT)
    if not authenticated or not snapshotted then
      return nil, "proof_dependency_invalid"
    end
    local sealed, seal_err = issue(unsigned, proof.TYPE.MIGRATION)
    if not sealed then return nil, seal_err end
    if not proof.same_anchor(authenticated, snapshotted)
        or not proof.same_anchor(sealed, snapshotted)
        or snapshotted.previous_proof_digest ~= authenticated.proof_digest
        or sealed.previous_proof_digest ~= snapshotted.proof_digest
        or sealed.authentication_proof_digest ~= authenticated.proof_digest
        or sealed.authentication_generation ~=
          authenticated.authentication_generation
        or sealed.snapshot_proof_digest ~= snapshotted.proof_digest
        or sealed.snapshot_generation ~= snapshotted.snapshot_generation then
      return nil, "proof_dependency_mismatch"
    end
    return sealed
  end

  function issuer.issue_lan_control(_, unsigned)
    return issue(unsigned, proof.TYPE.LAN_CONTROL)
  end

  function validator.validate_new(_, value, expected_type, anchor, intent, previous)
    local valid, err = validate_new_binding(
      value, expected_type, anchor, intent, previous,
      credential_id, credential_material, generation, anchor_material)
    if not valid then return nil, err end
    return canonical.snapshot(value)
  end

  VALIDATORS[validator] = true
  VALIDATOR_AUTHORITY[validator] = {
    credential_id = credential_id,
    generation = generation,
    material_sha256 = sha256.hex(credential_material),
    anchor_material_sha256 = anchor_material ~= nil
      and sha256.hex(anchor_material) or nil,
  }
  return issuer, validator
end

function proof.validator_matches_authority(
    validator, credential_id, credential_material, generation)
  if type(validator) ~= "table" then return false end
  local authority = VALIDATOR_AUTHORITY[validator]
  if authority == nil or not encoded_id(credential_id, 22, "AQgw")
      or not encoded_id(credential_material, 43, "AEIMQUYcgkosw048")
      or not uint_string(generation, 10) then return false end
  return authority.credential_id == credential_id
      and authority.generation == generation
      and (constant_time_equal(
            authority.material_sha256, sha256.hex(credential_material))
        or (authority.anchor_material_sha256 ~= nil and constant_time_equal(
            authority.anchor_material_sha256, sha256.hex(credential_material))))
end

function proof.validator_for_controller(controller)
  local stable = canonical.snapshot(controller)
  if type(stable) ~= "table" or next(stable) == nil then
    return nil, "proof_anchor_authority_absent"
  end
  local issuer, validator = proof.new_authority(
    stable.credential_id, stable.credential_material, stable.generation)
  if not issuer then return nil, validator end
  return validator
end

function proof.validate_new(
    validator, value, expected_type, anchor, intent, previous)
  if type(validator) ~= "table" or VALIDATORS[validator] ~= true then
    return nil, "proof_validator_required"
  end
  return validator:validate_new(
    value, expected_type, anchor, intent, previous)
end

return proof
