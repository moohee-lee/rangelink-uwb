local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;"
    .. edge_root .. "/driver/src/?/init.lua;" .. package.path
package.path = edge_root .. "/../protocol/generated/lua/?.lua;" .. package.path

local board_phase = require "domain.board_phase"
local canonical = require "domain.canonical"
local capsule_proof = require "domain.capsule_proof"
local capsule_schema = require "domain.capsule_schema"
local capsule_store = require "domain.capsule_store"
local forward_rollback = require "domain.forward_rollback"
local lan_operation_hash = require "domain.lan_operation_hash"
local legacy_state_reader = require "domain.legacy_state_reader"

-- Production identities are non-zero 128-bit values.  Keep the lexicographic
-- A/B ordering used by the isolation tests without relying on the forbidden
-- all-zero base64url encoding.
local BOARD_A = "AAAAAAAAAAAAAAAAAAAAAQ"
local BOARD_B = "BBBBBBBBBBBBBBBBBBBBBA"
local BOARD_C = "CCCCCCCCCCCCCCCCCCCCCA"
local PARENT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
local PARENT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
local RECORD_A = "11111111-1111-4111-8111-111111111111"
local RECORD_B = "22222222-2222-4222-8222-222222222222"
local INTENT_A = "33333333-3333-4333-8333-333333333333"
local INTENT_B = "44444444-4444-4444-8444-444444444444"
local SECRET_A = string.rep("T", 42) .. "A"
local ATTACKER_SECRET = string.rep("U", 42) .. "A"
local production_body

local completed = 0

local function test(name, body)
  local ok, err = require("domain.computation_cache").run(body)
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end

local function equal(actual, expected)
  assert(actual == expected,
    "expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

local function clone(value)
  local copy, err = canonical.clone(value)
  assert(copy, err)
  return copy
end

local function tag_digest(tag)
  return assert(canonical.digest({tag = tag}))
end

local function unsigned_proof(value)
  local copy = clone(value)
  copy.authority_credential_id = nil
  copy.authority_generation = nil
  copy.proof_digest = nil
  copy.authority_mac = nil
  return copy
end

local function new_proof_authority(secret, credential_id, generation)
  local issuer, validator = capsule_proof.new_authority(
    credential_id or BOARD_C, secret or SECRET_A, generation or "7")
  assert(issuer, validator)
  return issuer, validator
end

local function proof_common(anchor, proof_type)
  return {
    proof_type = proof_type,
    proof_version = capsule_proof.VERSION,
    board_id = anchor.board_id,
    parent_id = anchor.parent_id,
    capsule_generation = anchor.generation,
    capsule_digest = anchor.digest,
  }
end

local function intent_proof_common(anchor, proof_type, intent)
  local value = proof_common(anchor, proof_type)
  value.intent_id = intent.intent_id
  value.record_id = intent.record_id
  value.operation = intent.operation
  value.arguments_digest = intent.arguments_digest
  return value
end

local function issue_authentication(issuer, anchor, generation, tag, projected_body)
  local value = proof_common(anchor, capsule_proof.TYPE.AUTHENTICATION)
  value.authentication_generation = generation
  projected_body = projected_body or anchor.body
  value.controller_generation = next(projected_body.controller) == nil
      and "0" or projected_body.controller.generation
  value.board_epoch = next(projected_body.controller) == nil
      and projected_body.control.inbound_epoch or projected_body.controller.epoch
  value.session_binding_digest = tag_digest(tag or ("auth-" .. generation))
  return assert(issuer:issue_authentication(value))
end

local function issue_snapshot(
    issuer, anchor, authentication, generation, board_revision,
    policy_revision, tag, payload_digest)
  local value = proof_common(anchor, capsule_proof.TYPE.SNAPSHOT)
  value.previous_proof_digest = authentication.proof_digest
  value.authentication_proof_digest = authentication.proof_digest
  value.authentication_generation = authentication.authentication_generation
  value.snapshot_generation = generation
  value.snapshot_payload_digest = payload_digest
      or tag_digest(tag or ("snapshot-" .. generation))
  value.board_revision = board_revision or anchor.body.control.last_board_revision
  value.policy_revision = policy_revision or anchor.body.control.last_policy_revision
  return assert(issuer:issue_snapshot(value, authentication))
end

local function authorize_snapshot(issuer, anchor, body, authentication_generation, tag)
  local candidate = clone(body)
  candidate.snapshot_authority = nil
  local projection_digest = assert(
    capsule_schema.snapshot_projection_digest(candidate))
  local authentication = issue_authentication(
    issuer, anchor, authentication_generation or "8",
    (tag or "authority") .. "-authentication", candidate)
  local snapshot = issue_snapshot(
    issuer, anchor, authentication, candidate.control.snapshot_generation,
    candidate.control.last_board_revision,
    candidate.control.last_policy_revision,
    (tag or "authority") .. "-snapshot", projection_digest)
  candidate.snapshot_authority = {
    authentication_proof = authentication,
    snapshot_proof = snapshot,
  }
  return candidate, authentication, snapshot
end

local function commit_snapshot_authority(
    issuer, validator, anchor, authentication_generation,
    snapshot_generation, board_revision, policy_revision, tag)
  local body = clone(anchor.body)
  body.control.snapshot_generation = snapshot_generation
  body.control.last_board_revision = board_revision
  body.control.last_policy_revision = policy_revision
  local authorized, authentication, snapshot = authorize_snapshot(
    issuer, anchor, body, authentication_generation, tag)
  return assert(capsule_schema.successor(anchor, authorized, validator)),
    authentication, snapshot
end

local function issue_attempt(
    issuer, anchor, intent, authentication, snapshot, generation, tag)
  local value = intent_proof_common(anchor, capsule_proof.TYPE.ATTEMPT, intent)
  value.previous_proof_digest = snapshot.proof_digest
  value.authentication_proof_digest = authentication.proof_digest
  value.snapshot_proof_digest = snapshot.proof_digest
  value.authentication_generation = authentication.authentication_generation
  value.snapshot_generation = snapshot.snapshot_generation
  value.attempt_generation = generation or "1"
  value.request_digest = tag_digest(tag or "request")
  value.outbound_epoch = anchor.body.control.outbound_epoch
  value.reserved_sequence = tostring(
    tonumber(anchor.body.control.last_reserved_sequence) + 1)
  value.session_binding_digest = authentication.session_binding_digest
  return assert(issuer:issue_attempt(value, authentication, snapshot))
end

local function issue_result(issuer, anchor, intent, attempt, overrides)
  overrides = overrides or {}
  local value = intent_proof_common(anchor, capsule_proof.TYPE.RESULT, intent)
  value.previous_proof_digest = attempt.proof_digest
  value.attempt_proof_digest = attempt.proof_digest
  value.authentication_proof_digest = attempt.authentication_proof_digest
  value.authentication_generation = attempt.authentication_generation
  value.snapshot_generation = attempt.snapshot_generation
  value.attempt_generation = attempt.attempt_generation
  value.request_digest = attempt.request_digest
  value.result_payload_digest = tag_digest(overrides.tag or "result")
  value.result_state = overrides.result_state
      or capsule_proof.EXPECTED_RESULT[intent.operation]
  value.board_revision = overrides.board_revision or "11"
  value.policy_revision = overrides.policy_revision or "5"
  value.status_generation = overrides.status_generation or "3"
  if intent.operation == "setThreshold" then
    value.threshold_mm = overrides.threshold_mm or intent.arguments.threshold_mm
  else
    value.credential_generation = overrides.credential_generation or "2"
  end
  return assert(issuer:issue_result(value, attempt))
end

local function issue_close(issuer, anchor, intent, result, generation)
  local value = intent_proof_common(
    anchor, capsule_proof.TYPE.TRANSPORT_CLOSED, intent)
  value.previous_proof_digest = result.proof_digest
  value.attempt_proof_digest = result.attempt_proof_digest
  value.result_proof_digest = result.proof_digest
  value.close_generation = generation or "1"
  value.request_digest = result.request_digest
  for _, key in ipairs({
    "authentication_proof_digest", "authentication_generation", "result_state",
    "snapshot_generation", "board_revision", "policy_revision", "status_generation",
    "credential_generation", "threshold_mm",
  }) do value[key] = result[key] end
  return assert(issuer:issue_transport_closed(value, result))
end

local function issue_confirmation(
    issuer, anchor, intent, closed, authentication, snapshot, overrides)
  overrides = overrides or {}
  local value = intent_proof_common(
    anchor, capsule_proof.TYPE.CONFIRMATION, intent)
  value.previous_proof_digest = closed.proof_digest
  value.attempt_proof_digest = closed.attempt_proof_digest
  value.result_proof_digest = closed.result_proof_digest
  value.transport_close_proof_digest = closed.proof_digest
  value.authentication_proof_digest = authentication.proof_digest
  value.snapshot_proof_digest = snapshot.proof_digest
  value.authentication_generation = authentication.authentication_generation
  value.previous_snapshot_generation = closed.snapshot_generation
  value.snapshot_generation = snapshot.snapshot_generation
  value.observed_result_state = closed.result_state
  value.observed_status_generation = overrides.status_generation
      or closed.status_generation
  value.confirmed_board_revision = overrides.board_revision
      or closed.board_revision
  value.confirmed_policy_revision = overrides.policy_revision
      or closed.policy_revision
  if intent.operation == "setThreshold" then
    value.observed_threshold_mm = overrides.threshold_mm or closed.threshold_mm
  else
    value.observed_credential_generation = overrides.credential_generation
      or closed.credential_generation
  end
  return assert(issuer:issue_confirmation(
    value, closed, authentication, snapshot))
end

local function issue_receipt_evidence(
    issuer, anchor, intent, attempt, uncertain_authentication,
    recovery_authentication, snapshot, disposition, overrides)
  overrides = overrides or {}
  local proof_type = disposition == "applied"
      and capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION
      or capsule_proof.TYPE.RECEIPT
  local value = intent_proof_common(anchor, proof_type, intent)
  value.previous_proof_digest = attempt.proof_digest
  value.attempt_proof_digest = attempt.proof_digest
  value.uncertain_authentication_proof_digest =
    uncertain_authentication.proof_digest
  value.recovery_authentication_proof_digest =
    recovery_authentication.proof_digest
  value.snapshot_proof_digest = snapshot.proof_digest
  value.authentication_generation =
    recovery_authentication.authentication_generation
  value.previous_snapshot_generation = attempt.snapshot_generation
  value.snapshot_generation = snapshot.snapshot_generation
  value.attempt_generation = attempt.attempt_generation
  value.uncertain_session_binding_digest =
    uncertain_authentication.session_binding_digest
  value.recovery_session_binding_digest =
    recovery_authentication.session_binding_digest
  value.hello_request_digest = tag_digest(overrides.hello_request or "receipt-hello-request")
  value.hello_result_digest = tag_digest(overrides.hello_result or "receipt-hello-result")
  value.application_request_digest = attempt.request_digest
  value.snapshot_envelope_digest = tag_digest(
    overrides.snapshot_envelope or "receipt-snapshot-envelope")
  value.operation_type = intent.operation_type
  value.operation_hash = intent.operation_hash
  value.receipt_epoch = recovery_authentication.board_epoch
  value.receipt_generation = overrides.receipt_generation or "1"
  value.disposition = disposition
  value.pre_mutation_subject_digest = assert(canonical.digest(
    anchor.body.records[intent.record_id]
      or anchor.body.tombstones[intent.record_id]))
  if disposition == "applied" then
    value.observed_subject_digest = overrides.observed_subject_digest
    value.observed_result_state = capsule_proof.EXPECTED_RESULT[intent.operation]
    value.observed_status_generation = overrides.status_generation or "4"
    value.confirmed_board_revision = overrides.board_revision or "12"
    value.confirmed_policy_revision = overrides.policy_revision or "6"
    if intent.operation == "setThreshold" then
      value.observed_threshold_mm = overrides.threshold_mm
          or intent.arguments.threshold_mm
    else
      value.observed_credential_generation = overrides.credential_generation or "3"
    end
    return assert(issuer:issue_receipt_applied_confirmation(
      value, attempt, uncertain_authentication,
      recovery_authentication, snapshot))
  end
  return assert(issuer:issue_receipt(
    value, attempt, uncertain_authentication,
    recovery_authentication, snapshot))
end

local function issue_retry_attempt(issuer, anchor, intent, receipt, tag, generation)
  local value = intent_proof_common(
    anchor, capsule_proof.TYPE.RETRY_ATTEMPT, intent)
  value.previous_proof_digest = receipt.proof_digest
  value.receipt_proof_digest = receipt.proof_digest
  value.authentication_proof_digest =
    receipt.recovery_authentication_proof_digest
  value.snapshot_proof_digest = receipt.snapshot_proof_digest
  value.authentication_generation = receipt.authentication_generation
  value.snapshot_generation = receipt.snapshot_generation
  value.attempt_generation = generation or tostring(
    tonumber(receipt.attempt_generation) + 1)
  value.request_digest = tag_digest(tag or "retry-application-request")
  value.outbound_epoch = anchor.body.control.outbound_epoch
  value.reserved_sequence = tostring(
    tonumber(anchor.body.control.last_reserved_sequence) + 1)
  value.operation_type = receipt.operation_type
  value.operation_hash = receipt.operation_hash
  value.session_binding_digest = receipt.recovery_session_binding_digest
  value.receipt_epoch = receipt.receipt_epoch
  value.receipt_generation = receipt.receipt_generation
  return assert(issuer:issue_retry_attempt(value, receipt))
end

local function issue_migration(
    issuer, anchor, authentication, snapshot, migration, overrides)
  overrides = overrides or {}
  local value = proof_common(anchor, capsule_proof.TYPE.MIGRATION)
  value.previous_proof_digest = snapshot.proof_digest
  value.source_schema = overrides.source_schema or migration.source_schema
  value.source_digest = overrides.source_digest or migration.source_digest
  value.projection_digest = overrides.projection_digest or migration.projection_digest
  value.authentication_proof_digest = authentication.proof_digest
  value.authentication_generation = authentication.authentication_generation
  value.snapshot_proof_digest = snapshot.proof_digest
  value.snapshot_generation = snapshot.snapshot_generation
  return assert(issuer:issue_migration(value, authentication, snapshot))
end

local function capsule_with_intent(operation, arguments, intent_id, record_id)
  local body = production_body(BOARD_A)
  local intent = assert(capsule_schema.new_intent(
    intent_id or INTENT_A, record_id or RECORD_A, operation,
    arguments or {}, "1"))
  body.intents[intent.intent_id] = intent
  return assert(capsule_schema.genesis(BOARD_A, PARENT_A, body)), intent
end

local function advance_intent(
    anchor, intent, validator, authentication, snapshot)
  local body = clone(anchor.body)
  body.intents[intent.intent_id] = clone(intent)
  if intent.recovery_phase == capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
      and type(intent.proof) == "table"
      and (intent.proof.proof_type == capsule_proof.TYPE.ATTEMPT
        or intent.proof.proof_type == capsule_proof.TYPE.RETRY_ATTEMPT) then
    body.control.last_reserved_sequence = intent.proof.reserved_sequence
  end
  if authentication ~= nil or snapshot ~= nil then
    body.control.snapshot_generation = snapshot.snapshot_generation
    body.control.last_board_revision = snapshot.board_revision
    body.control.last_policy_revision = snapshot.policy_revision
    body.snapshot_authority = {
      authentication_proof = clone(authentication),
      snapshot_proof = clone(snapshot),
    }
  end
  return assert(capsule_schema.successor(anchor, body, validator))
end

local function confirmation_projection_digest(
    anchor, intent, snapshot_generation, board_revision, policy_revision)
  local body = clone(anchor.body)
  local projected = clone(intent)
  projected.recovery_phase = capsule_schema.INTENT_PHASE.CONFIRMED
  body.intents[projected.intent_id] = projected
  body.control.snapshot_generation = snapshot_generation
  body.control.last_board_revision = board_revision
  body.control.last_policy_revision = policy_revision
  return assert(capsule_schema.snapshot_projection_digest(body))
end

local function seal_outer_adjacent(previous, body)
  local generation = tostring(tonumber(previous.generation) + 1)
  return assert(capsule_schema.seal_capsule({
    schema_version = capsule_schema.VERSION,
    board_id = previous.board_id,
    parent_id = previous.parent_id,
    generation = generation,
    predecessor_digest = previous.digest,
    body = body,
  }))
end

local function assert_semantic_rejected(previous, body, label)
  local candidate = seal_outer_adjacent(previous, body)
  local valid = capsule_schema.validate_adjacency(previous, candidate)
  assert(not valid, "semantic rollback accepted: " .. label)
  local built = capsule_schema.successor(previous, body)
  assert(not built, "successor constructed semantic rollback: " .. label)
  local classified = forward_rollback.classify(previous, candidate)
  assert(not classified, "rollback classifier admitted semantic rollback: " .. label)
end

local function assert_exact_proof(value)
  assert(capsule_proof.validate(value, value.proof_type))
  local malformed = clone(value)
  malformed.unexpected = true
  assert(capsule_proof.validate(malformed) == nil)
  malformed = clone(value)
  malformed.board_id = nil
  assert(capsule_proof.validate(malformed) == nil)
  malformed = clone(value)
  malformed.proof_digest = string.rep("0", 64)
  assert(capsule_proof.validate(malformed) == nil)
end

production_body = function(board_id, secret)
  local body = capsule_schema.new_body(board_id)
  body.controller = {
    credential_id = BOARD_C,
    key_id = "1",
    generation = "7",
    epoch = "9",
    credential_kind = "legacy_token",
    credential_material = secret or SECRET_A,
  }
  body.identity.pin_sha256 = string.rep("a", 64)
  body.records[RECORD_A] = {
    record_id = RECORD_A,
    registration_id = BOARD_B,
    device_id = BOARD_C,
    fingerprint = string.rep("F", 42) .. "A",
    alias = "phone",
    authorization_status = "approved",
    status_generation = "3",
    credential_generation = "2",
    board_revision = "11",
    policy_revision = "5",
    threshold_mm = 1500,
  }
  return body
end

test("controller token hardens once to its exact derived proof key", function()
  local body = production_body(BOARD_B)
  local anchor = assert(capsule_schema.genesis(BOARD_B, PARENT_B, body))
  local hardened = clone(anchor.body)
  hardened.controller = assert(capsule_schema.harden_controller_credential(
    anchor.body.controller, BOARD_B))
  equal(hardened.controller.credential_kind, "proof_key")
  assert(hardened.controller.credential_material ~= SECRET_A)
  local successor = assert(capsule_schema.successor(anchor, hardened))
  assert(capsule_schema.validate_adjacency(anchor, successor))

  -- A retained pure hardening result must not admit an unrelated record
  -- change in a later candidate with the same adjacent generation.
  local changed_record = clone(hardened)
  changed_record.records[RECORD_A].threshold_mm = 1600
  assert(capsule_schema.successor(anchor, changed_record) == nil)
  assert(capsule_schema.validate_adjacency(anchor, successor))

  local idempotent = assert(capsule_schema.harden_controller_credential(
    successor.body.controller, BOARD_B))
  assert(canonical.equal(idempotent, successor.body.controller))

  local attacker = clone(hardened)
  attacker.controller.credential_material = ATTACKER_SECRET
  assert(capsule_schema.successor(anchor, attacker) == nil)

  local rebound = clone(hardened)
  rebound.controller = assert(capsule_schema.harden_controller_credential(
    anchor.body.controller, BOARD_C))
  assert(capsule_schema.successor(anchor, rebound) == nil)

  local downgraded = clone(successor.body)
  downgraded.controller = clone(anchor.body.controller)
  assert(capsule_schema.successor(successor, downgraded) == nil)
end)

test("snapshot projection digest follows nested mutations across cached reads", function()
  local body = production_body(BOARD_B)
  local original = assert(capsule_schema.snapshot_projection_digest(body))
  equal(capsule_schema.snapshot_projection_digest(clone(body)), original)
  body.records[RECORD_A].threshold_mm = 1600
  local changed = assert(capsule_schema.snapshot_projection_digest(body))
  assert(changed ~= original)
  body.records[RECORD_A].threshold_mm = 1500
  equal(capsule_schema.snapshot_projection_digest(body), original)
end)

local function new_backend()
  local backend = {capsules = {}, index = nil}
  function backend:read_capsule(parent_id)
    return self.capsules[parent_id]
  end
  function backend:write_capsule(parent_id, value, expected_digest)
    local current = self.capsules[parent_id]
    if current == nil then
      if expected_digest ~= nil or value.generation ~= "0"
          or value.predecessor_digest ~= capsule_schema.ZERO_DIGEST then
        return false
      end
    elseif current.digest ~= expected_digest
        or capsule_schema.validate_adjacency(current, value) ~= true then
      return false
    end
    self.capsules[parent_id] = value
    if self.mutate_capsule_after_write then
      self:mutate_capsule_after_write(parent_id, value)
    end
    return true
  end
  function backend:read_index()
    return self.index
  end
  function backend:write_index_entry(value, expected_digest)
    local current_digest = self.index and self.index.digest or nil
    if current_digest ~= expected_digest then return nil end
    local entries = self.index and clone(self.index.entries) or {}
    entries[value.board_id] = clone(value)
    local next_index
    if self.index then
      next_index = capsule_schema.index_successor(self.index, entries)
    else
      next_index = capsule_schema.index_genesis(entries)
    end
    if not next_index then return nil end
    self.index = next_index
    if self.mutate_index_after_write then
      self:mutate_index_after_write(next_index)
    end
    return next_index
  end
  return backend
end

test("canonical encoding is deterministic, typed, bounded, and mutation-sensitive", function()
  local first = {z = "last", a = {two = 2, one = 1}, [2] = false, [1] = true}
  local second = {[1] = true, a = {one = 1, two = 2}, z = "last", [2] = false}
  local encoded = assert(canonical.encode(first))
  equal(encoded, assert(canonical.encode(second)))
  equal(assert(canonical.digest(first)), assert(canonical.digest(second)))
  second.a.two = 3
  assert(canonical.digest(first) ~= canonical.digest(second))
  assert(canonical.encode({value = 1.5}) == nil)
  equal(assert(canonical.encode({value = 1})),
    assert(canonical.encode({value = 1.0})))
  local cycle = {}; cycle.self = cycle
  local _, cycle_err = canonical.encode(cycle)
  equal(cycle_err, "canonical_cycle")
  assert(canonical.encode({nested = {value = 1}}, {max_depth = 1}) == nil)
end)

test("proof authority MAC matches the standard HMAC-SHA256 vector and survives restart", function()
  assert(capsule_proof.new_authority() == nil)
  local issuer = new_proof_authority()
  local authentication = assert(issuer:issue_authentication({
    proof_type = capsule_proof.TYPE.AUTHENTICATION,
    proof_version = 1,
    board_id = BOARD_A,
    parent_id = PARENT_A,
    capsule_generation = "0",
    capsule_digest = string.rep("a", 64),
    authentication_generation = "8",
    controller_generation = "7",
    board_epoch = "9",
    session_binding_digest = string.rep("b", 64),
  }))
  equal(authentication.proof_digest,
    "ce22d2fe85ef4c9d6a46b3719d3245772fbf213ce3e42095e281fea2ca60a177")
  equal(authentication.authority_mac,
    "19c23eac4eb43a241e02fb708e0588bb8eb97ad73be01fad32231986fabc7b63")
  local _, restart_validator = new_proof_authority()
  assert(capsule_proof.validate_new(
    restart_validator, authentication,
    capsule_proof.TYPE.AUTHENTICATION, nil, nil, nil))
  local copied = assert(capsule_proof.validate_new(
    restart_validator, authentication, capsule_proof.TYPE.AUTHENTICATION))
  copied.authority_mac = string.rep("0", 64)
  equal(assert(capsule_proof.validate_new(
    restart_validator, authentication, capsule_proof.TYPE.AUTHENTICATION)).authority_mac,
    authentication.authority_mac)
  local changed = clone(authentication)
  changed.authority_mac = string.rep("0", 64)
  assert(capsule_proof.validate_new(
    restart_validator, changed, capsule_proof.TYPE.AUTHENTICATION) == nil)
  local _, wrong_key = new_proof_authority(ATTACKER_SECRET)
  assert(capsule_proof.validate_new(
    wrong_key, authentication, capsule_proof.TYPE.AUTHENTICATION) == nil)
  assert(capsule_proof.validate_new({validate_new = restart_validator.validate_new},
    authentication, capsule_proof.TYPE.AUTHENTICATION) == nil)
end)

test("reconstructed proof validators share computation only with exact credential bindings", function()
  local anchor = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, production_body(BOARD_A)))
  local issuer, first = assert(capsule_proof.new_authority(
    BOARD_C, ATTACKER_SECRET, "7", SECRET_A))
  local authentication = issue_authentication(issuer, anchor, "8", "bound-cache")
  local validate, calls = capsule_proof.validate, 0
  capsule_proof.validate = function(...)
    calls = calls + 1
    return validate(...)
  end
  local ok, err = pcall(function()
    assert(capsule_proof.validate_new(
      first, authentication, capsule_proof.TYPE.AUTHENTICATION, anchor))
    calls = 0
    local _, fresh = assert(capsule_proof.new_authority(
      BOARD_C, ATTACKER_SECRET, "7", SECRET_A))
    assert(capsule_proof.validate_new(
      fresh, authentication, capsule_proof.TYPE.AUTHENTICATION, clone(anchor)))
    equal(calls, 0)
    -- Dropping the alternative predecessor material changes authorization
    -- even though the proof, main key, ID and generation are all identical.
    local _, no_predecessor_key = assert(capsule_proof.new_authority(
      BOARD_C, ATTACKER_SECRET, "7"))
    assert(capsule_proof.validate_new(no_predecessor_key, authentication,
      capsule_proof.TYPE.AUTHENTICATION, anchor) == nil)
    local _, advanced = assert(capsule_proof.new_authority(
      BOARD_C, ATTACKER_SECRET, "8", SECRET_A))
    assert(capsule_proof.validate_new(advanced, authentication,
      capsule_proof.TYPE.AUTHENTICATION, anchor) == nil)
  end)
  capsule_proof.validate = validate
  assert(ok, err)
end)

test("board phase is explicit and invalidating callbacks are generation-bound", function()
  local state = board_phase.initial()
  equal(state.name, board_phase.NAME.COLD)
  local marker = board_phase.capture(state)
  state = assert(board_phase.transition(state, board_phase.NAME.IDENTITY_COLLISION))
  equal(state.generation, 1)
  assert(not board_phase.matches(state, marker))
  assert(board_phase.terminal(state))
  assert(board_phase.transition(state, board_phase.NAME.READY) == nil)

  state = board_phase.initial()
  state = assert(board_phase.transition(state, board_phase.NAME.OFFLINE))
  state = assert(board_phase.transition(state, board_phase.NAME.VERIFYING))
  state = assert(board_phase.transition(state, board_phase.NAME.CONNECTING))
  state = assert(board_phase.transition(state, board_phase.NAME.HELLO_SENT))
  state = assert(board_phase.transition(state, board_phase.NAME.AWAITING_SNAPSHOT))
  state = assert(board_phase.transition(state, board_phase.NAME.READY))
  assert(board_phase.application_ready(state))
  state = assert(board_phase.transition(state, board_phase.NAME.BACKOFF))
  assert(not board_phase.application_ready(state))
end)

test("per-parent capsule preserves controller material but global index is secret-free", function()
  local capsule = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, production_body(BOARD_A)))
  assert(capsule_schema.validate_capsule(capsule, BOARD_A, PARENT_A))
  equal(capsule.body.controller.credential_material, SECRET_A)

  local unsafe_index = {
    schema_version = 5,
    generation = "0",
    predecessor_digest = capsule_schema.ZERO_DIGEST,
    entries = {[BOARD_A] = {
      board_id = BOARD_A,
      parent_id = PARENT_A,
      capsule_generation = "0",
      capsule_digest = capsule.digest,
      state = "ACTIVE",
      migration_phase = "ABSENT",
      credential_material = SECRET_A,
    }},
  }
  local rejected, err = capsule_schema.seal_index(unsafe_index)
  assert(rejected == nil)
  assert(not string.find(tostring(err), SECRET_A, 1, true))

  unsafe_index.entries[BOARD_A].credential_material = nil
  unsafe_index.entries[BOARD_B] = {
    board_id = BOARD_B,
    parent_id = PARENT_A,
    capsule_generation = "0",
    capsule_digest = string.rep("b", 64),
    state = "ACTIVE",
    migration_phase = "ABSENT",
  }
  rejected, err = capsule_schema.seal_index(unsafe_index)
  assert(not rejected); equal(err, "duplicate_index_parent")
end)

test("secret-free index entries are immutable after PURGED and never roll back", function()
  local purged_entry = {
    board_id = BOARD_A,
    parent_id = PARENT_A,
    capsule_generation = "4",
    capsule_digest = string.rep("a", 64),
    state = "PURGED",
    migration_phase = "QUARANTINED",
  }
  local previous = assert(capsule_schema.index_genesis({
    [BOARD_A] = purged_entry,
  }))
  local entries = clone(previous.entries)
  entries[BOARD_A].capsule_generation = "5"
  entries[BOARD_A].capsule_digest = string.rep("b", 64)
  entries[BOARD_A].state = "ACTIVE"
  entries[BOARD_A].migration_phase = "VALIDATED"
  assert(capsule_schema.index_successor(previous, entries) == nil)
  local forged = assert(capsule_schema.seal_index({
    schema_version = capsule_schema.VERSION,
    generation = "1",
    predecessor_digest = previous.digest,
    entries = entries,
  }))
  assert(capsule_schema.validate_index_successor(previous, forged) == nil)

  entries = clone(previous.entries)
  entries[BOARD_B] = {
    board_id = BOARD_B,
    parent_id = PARENT_B,
    capsule_generation = "0",
    capsule_digest = string.rep("c", 64),
    state = "ACTIVE",
    migration_phase = "ABSENT",
  }
  local added = assert(capsule_schema.index_successor(previous, entries))
  assert(capsule_schema.validate_index_successor(previous, added))
  equal(added.entries[BOARD_A].state, "PURGED")

  entries = clone(added.entries)
  entries[BOARD_B].parent_id = PARENT_A
  entries[BOARD_B].capsule_generation = "1"
  entries[BOARD_B].capsule_digest = string.rep("d", 64)
  assert(capsule_schema.index_successor(added, entries) == nil)
end)

test("capsule schema denies every transient telemetry and wire field", function()
  local forbidden = {
    "socket", "session_nonce", "challengeNonce", "endpoint", "verified_endpoint",
    "connected", "fresh", "present", "distance_meters", "ranging_quality",
    "sample_time_ms", "timer", "deadline", "last_emitted", "raw_envelope",
    "application_payload", "message_id", "session_key",
  }
  for _, key in ipairs(forbidden) do
    local body = production_body(BOARD_A)
    body[key] = key == "connected" and true or "sensitive-runtime-value"
    local capsule, err = capsule_schema.genesis(BOARD_A, PARENT_A, body)
    assert(capsule == nil, "unexpectedly persisted " .. key)
    equal(err, "forbidden_transient_field")
  end
end)

test("self digest and strict shape fail closed without reflecting values", function()
  local capsule = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, production_body(BOARD_A)))
  local corrupted = clone(capsule)
  corrupted.body.control.last_board_revision = "12"
  local ok, err = capsule_schema.validate_capsule(corrupted, BOARD_A, PARENT_A)
  assert(not ok); equal(err, "capsule_digest_mismatch")

  corrupted = clone(capsule)
  corrupted.body.unexpected = SECRET_A
  ok, err = capsule_schema.validate_capsule(corrupted, BOARD_A, PARENT_A)
  assert(not ok)
  assert(not string.find(tostring(err), SECRET_A, 1, true))
end)

test("capsule bounds count records plus tombstones and allow one live intent per record", function()
  local body = production_body(BOARD_A)
  local template = clone(body.records[RECORD_A])
  body.records = {}
  for index = 1, 8 do
    local record_id = string.format("%08d-1111-4111-8111-111111111111", index)
    local record = clone(template)
    record.record_id = record_id
    body.records[record_id] = record
  end
  assert(capsule_schema.genesis(BOARD_A, PARENT_A, body))
  local ninth_id = "99999999-1111-4111-8111-111111111111"
  body.tombstones[ninth_id] = {
    record_id = ninth_id,
    operation = "revoke",
    board_state = "revoked",
    tombstone_generation = "1",
  }
  local rejected, err = capsule_schema.genesis(BOARD_A, PARENT_A, body)
  assert(not rejected); equal(err, "capsule_subject_limit")

  body = production_body(BOARD_A)
  body.intents[INTENT_A] = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "approve", {}, "1"))
  body.intents[INTENT_B] = assert(capsule_schema.new_intent(
    INTENT_B, RECORD_A, "approve", {}, "2"))
  rejected, err = capsule_schema.genesis(BOARD_A, PARENT_A, body)
  assert(not rejected); equal(err, "multiple_live_intents_for_record")
end)

test("capsule successors require exact generation and predecessor adjacency", function()
  local first = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, production_body(BOARD_A)))
  local issuer, validator = new_proof_authority()
  local next_body = clone(first.body)
  next_body.control.last_board_revision = "12"
  next_body.control.snapshot_generation = "1"
  next_body = authorize_snapshot(issuer, first, next_body, "8", "successor")
  local second = assert(capsule_schema.successor(first, next_body, validator))
  equal(second.generation, "1")
  equal(second.predecessor_digest, first.digest)
  assert(capsule_schema.validate_adjacency(first, second, validator))

  local divergent = clone(second)
  divergent.predecessor_digest = string.rep("b", 64)
  divergent.digest = nil
  divergent = assert(capsule_schema.seal_capsule(divergent))
  local ok, err = capsule_schema.validate_adjacency(first, divergent)
  assert(not ok); equal(err, "capsule_not_adjacent")
end)

test("semantic adjacency rejects every monotonic rollback behind a valid envelope", function()
  local body = production_body(BOARD_A)
  local initial_lan_version = body.control.lan_version
  body.control = {
    inbound_epoch = "9", last_inbound_sequence = "10",
    outbound_epoch = "9", last_reserved_sequence = "10",
    last_board_revision = "11", last_policy_revision = "5",
    snapshot_generation = "3",
    lan_version = initial_lan_version,
  }
  body.rollback.behavior_floor = "4"
  local previous = assert(capsule_schema.genesis(BOARD_A, PARENT_A, body))
  local vectors = {
    {"identity", function(value) value.identity.pin_sha256 = string.rep("b", 64) end},
    {"controller generation", function(value) value.controller.generation = "6" end},
    {"controller epoch", function(value)
      value.controller.generation = "8"; value.controller.epoch = "8"
    end},
    {"inbound sequence", function(value) value.control.last_inbound_sequence = "9" end},
    {"outbound sequence", function(value) value.control.last_reserved_sequence = "9" end},
    {"board revision", function(value) value.control.last_board_revision = "10" end},
    {"policy revision", function(value) value.control.last_policy_revision = "4" end},
    {"snapshot generation", function(value) value.control.snapshot_generation = "2" end},
    {"behavior floor", function(value) value.rollback.behavior_floor = "3" end},
    {"record identity", function(value) value.records[RECORD_A].device_id = BOARD_B end},
    {"record status", function(value)
      value.records[RECORD_A].authorization_status = "pending"
    end},
    {"record status generation", function(value)
      value.records[RECORD_A].status_generation = "2"
    end},
    {"record credential generation", function(value)
      value.records[RECORD_A].credential_generation = "1"
    end},
    {"record board revision", function(value)
      value.records[RECORD_A].board_revision = "10"
    end},
    {"record policy revision", function(value)
      value.records[RECORD_A].policy_revision = "4"
    end},
  }
  for _, vector in ipairs(vectors) do
    local candidate_body = clone(previous.body)
    vector[2](candidate_body)
    assert_semantic_rejected(previous, candidate_body, vector[1])
  end
end)

test("authoritative data needs snapshot proof and controller generation needs rotation", function()
  local previous = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, production_body(BOARD_A)))
  local proofless = {
    {"controller rotation", function(body)
      body.controller.generation = "8"
      body.controller.credential_material = string.rep("U", 42) .. "A"
    end},
    {"control advance", function(body)
      body.control.last_board_revision = "12"
      body.control.snapshot_generation = "1"
    end},
    {"record alias", function(body) body.records[RECORD_A].alias = "changed" end},
    {"record authorization", function(body)
      body.records[RECORD_A].authorization_status = "revoked"
      body.records[RECORD_A].status_generation = "4"
      body.records[RECORD_A].board_revision = "12"
    end},
    {"record addition", function(body)
      local record = clone(body.records[RECORD_A])
      record.record_id = RECORD_B
      body.records[RECORD_B] = record
    end},
  }
  for _, vector in ipairs(proofless) do
    local body = clone(previous.body)
    vector[2](body)
    assert_semantic_rejected(previous, body, vector[1])
  end
  local empty = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, capsule_schema.new_body(BOARD_A)))
  local established = clone(empty.body)
  established.controller = clone(previous.body.controller)
  assert_semantic_rejected(empty, established, "proofless controller establishment")
  established.control.snapshot_generation = "1"
  local bootstrap_issuer, bootstrap_validator = new_proof_authority()
  established = authorize_snapshot(
    bootstrap_issuer, empty, established, "8", "forged-bootstrap")
  local bootstrap, bootstrap_err = capsule_schema.successor(
    empty, established, bootstrap_validator)
  assert(not bootstrap); equal(bootstrap_err, "snapshot_authentication_proof_invalid")

  local issuer, validator = new_proof_authority()
  local changed = clone(previous.body)
  changed.control.last_board_revision = "12"
  changed.control.last_policy_revision = "6"
  changed.control.snapshot_generation = "1"
  changed.records[RECORD_A].alias = "authenticated alias"
  changed.records[RECORD_A].board_revision = "12"
  changed.records[RECORD_A].policy_revision = "6"
  changed = authorize_snapshot(issuer, previous, changed, "8", "multi-field")
  assert(capsule_schema.successor(previous, changed) == nil)
  local accepted = assert(capsule_schema.successor(previous, changed, validator))
  assert(capsule_schema.validate_adjacency(previous, accepted, validator))

  -- Repeated identical capsule bytes must still consult the live authority
  -- whenever the transition introduces proofs. Revoking that authority after
  -- warming structural caches cannot turn the earlier success into permission.
  local validate_new, proof_calls = validator.validate_new, 0
  validator.validate_new = function(self, ...)
    proof_calls = proof_calls + 1
    return validate_new(self, ...)
  end
  assert(capsule_schema.validate_adjacency(previous, accepted, validator))
  assert(proof_calls >= 2)
  validator.validate_new = function() return nil, "authority_revoked" end
  assert(capsule_schema.validate_adjacency(previous, accepted, validator) == nil)
  validator.validate_new = validate_new
  assert(capsule_schema.validate_adjacency(previous, accepted, validator))

  local tampered = clone(changed)
  tampered.records[RECORD_A].alias = "post-proof tamper"
  local rejected, err = capsule_schema.successor(previous, tampered, validator)
  assert(not rejected); equal(err, "snapshot_projection_mismatch")

  local attacker_issuer = new_proof_authority(ATTACKER_SECRET)
  local attacker_body = clone(previous.body)
  attacker_body.control.last_board_revision = "12"
  attacker_body.control.snapshot_generation = "1"
  attacker_body = authorize_snapshot(
    attacker_issuer, previous, attacker_body, "8", "attacker")
  rejected, err = capsule_schema.successor(previous, attacker_body, validator)
  assert(not rejected); equal(err, "snapshot_authentication_proof_invalid")

  local retained = clone(accepted.body)
  retained.rollback.behavior_floor = "1"
  local maintenance = assert(capsule_schema.successor(accepted, retained))
  local erased = clone(maintenance.body)
  erased.snapshot_authority = nil
  rejected, err = capsule_schema.successor(maintenance, erased)
  assert(not rejected); equal(err, "snapshot_authority_removed")
end)

test("only authenticated newer snapshots can retire completed deleted records", function()
  local issuer, validator = new_proof_authority()
  local function anchor(state)
    local body = production_body(BOARD_A)
    -- Match a previously observed complete snapshot, including its revision
    -- floor; production_body alone is an unverified bootstrap fixture.
    body.control.last_board_revision = "11"
    body.control.last_policy_revision = "5"
    body.records[RECORD_A] = nil
    body.tombstones[RECORD_A] = {record_id = RECORD_A,
      operation = state == "deleted" and "deleteRegistration" or "revoke",
      acknowledged_revision = "11", board_state = state, board_revision = "11",
      tombstone_generation = "3", credential_generation = "2"}
    return assert(capsule_schema.genesis(BOARD_A, PARENT_A, body))
  end
  local previous = anchor("deleted")
  local retired = clone(previous.body)
  retired.tombstones[RECORD_A] = nil
  retired.control.last_board_revision = "12"
  retired.control.last_policy_revision = "6"
  retired.control.snapshot_generation = "1"
  assert(not capsule_schema.successor(previous, retired, validator))
  local authorized = authorize_snapshot(issuer, previous, retired, "8", "retire-deleted")
  local next_capsule = assert(capsule_schema.successor(previous, authorized, validator))
  assert(capsule_schema.validate_adjacency(previous, next_capsule, validator))
  assert(next(next_capsule.body.tombstones) == nil)
  for _, mutation in ipairs({
    function(body) body.control.last_board_revision = "11" end,
    function(body) body.records[RECORD_A] = clone(production_body(BOARD_A).records[RECORD_A]) end,
    function(body)
      body.intents[INTENT_A] = assert(capsule_schema.new_intent(
        INTENT_A, RECORD_A, "deleteRegistration", {}, "100"))
    end,
  }) do
    local body = clone(retired)
    mutation(body)
    body = authorize_snapshot(issuer, previous, body, "8", "invalid-retirement")
    assert(not capsule_schema.successor(previous, body, validator))
  end
  local revoked = anchor("revoked")
  local body = clone(revoked.body)
  body.tombstones = {}; body.control.last_board_revision = "12"; body.control.snapshot_generation = "1"
  body = authorize_snapshot(issuer, revoked, body, "8", "revoked-not-deleted")
  assert(not capsule_schema.successor(revoked, body, validator))
end)

test("authenticated revoke tombstone may advance to a new delete intent without resurrection", function()
  local body = production_body(BOARD_A)
  body.records[RECORD_A] = nil
  body.tombstones[RECORD_A] = {
    record_id = RECORD_A,
    operation = "revoke",
    intent_id = INTENT_A,
    acknowledged_revision = "11",
    board_state = "revoked",
    board_revision = "11",
    tombstone_generation = "1",
    credential_generation = "2",
  }
  local previous = assert(capsule_schema.genesis(BOARD_A, PARENT_A, body))
  local candidate = clone(previous.body)
  candidate.tombstones[RECORD_A] = {
    record_id = RECORD_A,
    operation = "deleteRegistration",
    intent_id = INTENT_B,
    acknowledged_revision = "12",
    board_state = "deleted",
    board_revision = "12",
    tombstone_generation = "2",
    credential_generation = "2",
  }
  candidate.control.last_board_revision = "12"
  candidate.control.snapshot_generation = "1"
  local issuer, validator = new_proof_authority()
  candidate = authorize_snapshot(issuer, previous, candidate, "8", "delete-tombstone")
  assert(capsule_schema.successor(previous, candidate, validator))
end)

test("authenticated terminal snapshots retire or supersede incompatible live intents", function()
  local body = production_body(BOARD_A)
  body.intents[INTENT_A] = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "setThreshold", {threshold_mm = 1500}, "1"))
  local previous = assert(capsule_schema.genesis(BOARD_A, PARENT_A, body))
  local issuer, validator = new_proof_authority()

  local incompatible = clone(previous.body)
  incompatible.intents[INTENT_A] = nil
  incompatible.records[RECORD_A].authorization_status = "revoked"
  incompatible.records[RECORD_A].status_generation = "4"
  incompatible.records[RECORD_A].board_revision = "12"
  incompatible.control.last_board_revision = "12"
  incompatible.control.snapshot_generation = "1"
  incompatible = authorize_snapshot(
    issuer, previous, incompatible, "8", "terminal-retirement")
  assert(capsule_schema.successor(previous, incompatible, validator))

  local still_compatible = clone(previous.body)
  still_compatible.intents[INTENT_A] = nil
  still_compatible.control.snapshot_generation = "1"
  still_compatible = authorize_snapshot(
    issuer, previous, still_compatible, "8", "invalid-retirement")
  local rejected, err = capsule_schema.successor(
    previous, still_compatible, validator)
  assert(not rejected); equal(err, "intent_transition_invalid")

  body = production_body(BOARD_A)
  body.records[RECORD_A] = nil
  body.tombstones[RECORD_A] = {
    record_id = RECORD_A, operation = "revoke", intent_id = INTENT_A,
    acknowledged_revision = "11", board_state = "revoked",
    board_revision = "11", tombstone_generation = "1",
    credential_generation = "2",
  }
  body.intents[INTENT_A] = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "revoke", {}, "1"))
  previous = assert(capsule_schema.genesis(BOARD_A, PARENT_A, body))
  issuer, validator = new_proof_authority()
  local same_revoke = clone(previous.body)
  same_revoke.intents[INTENT_A] = nil
  same_revoke.control.snapshot_generation = "1"
  same_revoke = authorize_snapshot(
    issuer, previous, same_revoke, "8", "revoke-is-not-cancellation")
  rejected, err = capsule_schema.successor(
    previous, same_revoke, validator)
  assert(not rejected); equal(err, "intent_transition_invalid")

  local upgraded = clone(previous.body)
  upgraded.intents[INTENT_A] = nil
  upgraded.intents[INTENT_B] = assert(capsule_schema.new_intent(
    INTENT_B, RECORD_A, "deleteRegistration", {}, "2"))
  upgraded.tombstones[RECORD_A] = {
    record_id = RECORD_A, operation = "deleteRegistration", intent_id = INTENT_B,
    acknowledged_revision = "12", board_state = "deleted",
    board_revision = "12", tombstone_generation = "2",
    credential_generation = "2",
  }
  upgraded.control.last_board_revision = "12"
  upgraded.control.snapshot_generation = "1"
  upgraded = authorize_snapshot(
    issuer, previous, upgraded, "8", "delete-supersedes-revoke")
  assert(capsule_schema.successor(previous, upgraded, validator))

  body = clone(upgraded)
  body.snapshot_authority = nil
  body.intents[INTENT_B] = assert(capsule_schema.new_intent(
    INTENT_B, RECORD_A, "deleteRegistration", {}, "2"))
  body.control.snapshot_generation = "0"
  previous = assert(capsule_schema.genesis(BOARD_A, PARENT_A, body))
  local same_delete = clone(previous.body)
  same_delete.intents[INTENT_B] = nil
  same_delete.control.snapshot_generation = "1"
  issuer, validator = new_proof_authority()
  same_delete = authorize_snapshot(
    issuer, previous, same_delete, "8", "delete-is-not-cancellation")
  rejected, err = capsule_schema.successor(previous, same_delete, validator)
  assert(not rejected); equal(err, "intent_transition_invalid")
end)

test("migration, tombstone, lifecycle, and purge transitions cannot resurrect authority", function()
  local quarantined_body = production_body(BOARD_A)
  quarantined_body.migration = {phase = "QUARANTINED", reason_code = "invalid_source"}
  local quarantined = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, quarantined_body))
  local migration_reset = clone(quarantined.body)
  migration_reset.migration = {phase = "ABSENT"}
  assert_semantic_rejected(quarantined, migration_reset, "migration reset")
  local quarantined_intent = clone(quarantined.body)
  quarantined_intent.intents[INTENT_A] = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "approve", {}, "1"))
  assert_semantic_rejected(
    quarantined, quarantined_intent, "quarantined command injection")

  local tombstone_body = production_body(BOARD_A)
  tombstone_body.records[RECORD_A] = nil
  tombstone_body.tombstones[RECORD_A] = {
    record_id = RECORD_A,
    operation = "deleteRegistration",
    intent_id = INTENT_A,
    acknowledged_revision = "11",
    board_state = "deleted",
    board_revision = "11",
    tombstone_generation = "1",
    credential_generation = "2",
  }
  local tombstoned = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, tombstone_body))
  local tombstone_approve = clone(tombstoned.body)
  tombstone_approve.intents[INTENT_B] = assert(capsule_schema.new_intent(
    INTENT_B, RECORD_A, "approve", {}, "1"))
  local invalid_intent, invalid_intent_err = capsule_schema.successor(
    tombstoned, tombstone_approve)
  assert(not invalid_intent)
  equal(invalid_intent_err, "intent_tombstone_operation_invalid")
  local deleted_tombstone = clone(tombstoned.body)
  deleted_tombstone.tombstones[RECORD_A] = nil
  assert_semantic_rejected(tombstoned, deleted_tombstone, "tombstone deletion")
  local resurrected_record = clone(tombstoned.body)
  resurrected_record.tombstones[RECORD_A] = nil
  resurrected_record.records[RECORD_A] = production_body(BOARD_A).records[RECORD_A]
  assert_semantic_rejected(tombstoned, resurrected_record, "record resurrection")

  local active = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, production_body(BOARD_A)))
  local entering_stop = assert(capsule_schema.stopping_body(active.body))
  entering_stop.intents[INTENT_A] = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "approve", {}, "1"))
  assert_semantic_rejected(active, entering_stop, "ACTIVE to STOPPING command injection")
  local entering_quarantine = clone(active.body)
  entering_quarantine.migration = {
    phase = "QUARANTINED", reason_code = "transport_proof_invalid",
  }
  entering_quarantine.intents[INTENT_A] = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "approve", {}, "1"))
  assert_semantic_rejected(
    active, entering_quarantine, "ABSENT to QUARANTINED command injection")
  local skipped_stop = capsule_schema.purged_body(
    assert(capsule_schema.stopping_body(active.body)))
  assert_semantic_rejected(active, assert(skipped_stop), "ACTIVE to PURGED")

  local stopping = assert(capsule_schema.successor(
    active, assert(capsule_schema.stopping_body(active.body))))
  local stopping_intent = clone(stopping.body)
  stopping_intent.intents[INTENT_A] = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "approve", {}, "1"))
  assert_semantic_rejected(stopping, stopping_intent, "STOPPING command injection")
  local purged_body = assert(capsule_schema.purged_body(stopping.body))
  local purged = assert(capsule_schema.successor(stopping, purged_body))
  assert(next(purged.body.controller) == nil)
  assert(next(purged.body.records) == nil and next(purged.body.intents) == nil)
  assert(next(purged.body.tombstones) == nil)
  assert(purged.body.identity.pin_sha256 == nil)
  assert(purged.body.identity.legacy_forbidden == true)
  assert(capsule_schema.successor(purged, capsule_schema.new_body(BOARD_A)) == nil)
  assert(capsule_schema.genesis(BOARD_A, PARENT_A, purged.body) == nil)
end)

test("forward rollback classifies replay, rollback, and divergent chains", function()
  local first = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, production_body(BOARD_A)))
  local issuer, validator = new_proof_authority()
  local next_body = clone(first.body)
  next_body.control.last_board_revision = "12"
  next_body.control.snapshot_generation = "1"
  next_body = authorize_snapshot(issuer, first, next_body, "8", "classify-one")
  local second = assert(capsule_schema.successor(first, next_body, validator))
  equal(assert(forward_rollback.classify(first, clone(first))), "CURRENT")
  equal(assert(forward_rollback.classify(first, second, validator)),
    "ADJACENT_SUCCESSOR")
  equal(assert(forward_rollback.classify(second, first)), "ROLLBACK_DETECTED")

  local gap_body = clone(second.body)
  gap_body.control.last_board_revision = "13"
  gap_body.control.snapshot_generation = "2"
  gap_body = authorize_snapshot(issuer, second, gap_body, "9", "classify-two")
  local third = assert(capsule_schema.successor(second, gap_body, validator))
  equal(assert(forward_rollback.classify(first, third)), "DIVERGENT")
end)

test("only v5-aware invariant-preserving forward packages are admitted", function()
  local capsule = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, production_body(BOARD_A)))
  local descriptor = {
    minimum_readable_schema = 2,
    maximum_readable_schema = 5,
    writer_schema = 5,
    behavior_generation = "0",
    preserves_generation_chain = true,
    preserves_tombstones = true,
    preserves_credential_retirement = true,
  }
  assert(forward_rollback.admit_package(capsule, descriptor))
  descriptor.maximum_readable_schema = 4
  local ok, err = forward_rollback.admit_package(capsule, descriptor)
  assert(not ok); equal(err, "forward_package_not_v5_capable")
  descriptor.maximum_readable_schema = 5
  descriptor.preserves_tombstones = false
  ok, err = forward_rollback.admit_package(capsule, descriptor)
  assert(not ok); equal(err, "forward_package_invariant_missing")

  local raised = assert(forward_rollback.raise_behavior_floor(capsule.body, "9"))
  local raised_capsule = assert(capsule_schema.successor(capsule, raised))
  descriptor.preserves_tombstones = true
  descriptor.behavior_generation = "8"
  ok, err = forward_rollback.admit_package(raised_capsule, descriptor)
  assert(not ok); equal(err, "forward_package_behavior_rollback")
end)

local function legacy_state(version, board_id)
  return {
    schema_version = version,
    board_id = board_id,
    pairing_credential_id = BOARD_C,
    pairing_key_id = "1",
    pairing_token = SECRET_A,
    current_credential_generation = version == 2 and 7 or nil,
    pairing_credential_generation = version == 3 and 7 or nil,
    board = {
      epoch = "9", last_sequence = "10", last_revision = "11",
      last_policy_revision = "5",
    },
    outbound_epoch = "9",
    outbound_sequence = "4",
    records = {[RECORD_A] = {
      record_id = RECORD_A,
      registration_id = BOARD_B,
      device_id = BOARD_C,
      fingerprint = string.rep("F", 42) .. "A",
      alias = "phone",
      authorization_status = "approved",
      status_generation = "3",
      credential_generation = 2,
      board_revision = "11",
      policy_revision = "5",
      threshold_meters = 1.5,
      connected = true,
      distance_meters = 2.25,
      ranging_quality = 90,
      sample_time_ms = 1000,
      current_credential_generation = 99,
    }},
    pending_requests = {[RECORD_A] = {
      request_id = INTENT_A,
      record_id = RECORD_A,
      operation = "approve",
      arguments = {},
      created_at_ms = 100,
      status = "pending",
      last_message_id = "must-not-copy",
    }},
    tombstones = {},
    last_emitted = {child = {distanceMeters = 2.25}},
    endpoint = {address = "192.0.2.1", port = 443},
    active_session_nonce = "must-not-copy",
  }
end

local function bind_legacy_application(request)
  local payload
  local message_type
  if request.operation == "setThreshold" then
    message_type = "threshold.set"
    payload = {
      recordId = request.record_id,
      requestId = request.request_id,
      registrationId = BOARD_B,
      deviceId = BOARD_C,
      thresholdMm = math.floor(request.arguments.meters * 1000 + 0.5),
      expectedStatusGeneration = "3",
      policyRevision = "5",
    }
  else
    message_type = "registration.decision"
    payload = {
      recordId = request.record_id,
      decisionId = request.request_id,
      registrationId = BOARD_B,
      deviceId = BOARD_C,
      action = request.operation == "deleteRegistration"
          and "delete" or request.operation,
      expectedStatusGeneration = "3",
      policyRevision = "5",
    }
  end
  request.application_message_type = message_type
  request.application_payload = payload
  request.operation_type = message_type
  request.operation_hash = assert(lan_operation_hash.calculate(payload))
  return request.operation_hash
end

local function terminal_legacy_state(operation, status)
  operation = operation or "revoke"
  status = status or "pending"
  local legacy = legacy_state(3, BOARD_A)
  local request = legacy.pending_requests[RECORD_A]
  request.operation = operation
  request.status = status
  legacy.records[RECORD_A].local_authorization_blocked = true
  legacy.tombstones[RECORD_A] = {
    operation = operation,
    request = request,
  }
  if status == "acknowledged" then
    local expected = operation == "deleteRegistration" and "deleted" or "revoked"
    request.acknowledged_revision = "12"
    request.result_status_generation = "4"
    request.result_credential_generation = "3"
    request.result_board_revision = "12"
    request.result_policy_revision = "6"
    local record = legacy.records[RECORD_A]
    record.authorization_status = expected
    record.status_generation = "4"
    record.credential_generation = "3"
    record.board_revision = "12"
    record.policy_revision = "6"
    legacy.board.last_revision = "12"
    legacy.board.last_policy_revision = "6"
    local tombstone = legacy.tombstones[RECORD_A]
    tombstone.acknowledged_revision = "12"
    tombstone.board_state = expected
    tombstone.board_revision = "12"
    tombstone.tombstone_generation = "4"
    tombstone.credential_generation = "3"
    tombstone.revoked_at_ms = "1200"
    tombstone.reason_code = expected
  end
  return legacy
end

test("v2 migration copies exact durable authority and strips transient state", function()
  local legacy = legacy_state(2, BOARD_A)
  local original_token = legacy.pairing_token
  local original_distance = legacy.records[RECORD_A].distance_meters
  local migrated = legacy_state_reader.read(legacy, BOARD_A)
  equal(migrated.status, "COPIED_UNVERIFIED")
  assert(capsule_schema.validate_body(migrated.body, BOARD_A))
  equal(migrated.body.controller.credential_material, SECRET_A)
  equal(migrated.body.controller.generation, "7")
  equal(migrated.body.records[RECORD_A].threshold_mm, 1500)
  assert(migrated.body.records[RECORD_A].distance_meters == nil)
  assert(migrated.body.records[RECORD_A].connected == nil)
  assert(migrated.body.intents[INTENT_A].last_message_id == nil)
  assert(migrated.body.last_emitted == nil and migrated.body.endpoint == nil)
  equal(legacy.pairing_token, original_token)
  equal(legacy.records[RECORD_A].distance_meters, original_distance)
end)

test("v3 missing or mismatched identity is quarantined without caller inference", function()
  local missing = legacy_state(3, BOARD_A)
  missing.board_id = nil
  local result = legacy_state_reader.read(missing, BOARD_A)
  equal(result.status, "QUARANTINED")
  equal(result.diagnostic.reason_code, "legacy_board_identity_missing_or_invalid")
  assert(capsule_schema.validate_body(result.body, BOARD_A))
  assert(next(result.body.controller) == nil)
  assert(not string.find(assert(canonical.encode(result.diagnostic)), SECRET_A, 1, true))

  local mismatch = legacy_state(3, BOARD_B)
  result = legacy_state_reader.read(mismatch, BOARD_A)
  equal(result.status, "QUARANTINED")
  equal(result.diagnostic.reason_code, "legacy_board_identity_mismatch")
  assert(next(result.body.records) == nil and next(result.body.controller) == nil)
end)

test("v4 migration selects only exact key plus embedded board identity", function()
  local first = legacy_state(3, BOARD_A)
  local second = legacy_state(3, BOARD_B)
  second.pairing_token = string.rep("U", 42) .. "A"
  local root = {schema_version = 4, boards = {[BOARD_A] = first, [BOARD_B] = second}}
  local migrated = legacy_state_reader.read(root, BOARD_A)
  equal(migrated.status, "COPIED_UNVERIFIED")
  equal(migrated.body.controller.credential_material, SECRET_A)
  equal(second.pairing_token, string.rep("U", 42) .. "A")

  root.boards[BOARD_A].board_id = BOARD_B
  migrated = legacy_state_reader.read(root, BOARD_A)
  equal(migrated.status, "QUARANTINED")
  equal(migrated.diagnostic.reason_code, "legacy_board_identity_mismatch")
end)

test("schema 4 snapshots only the selected row and isolates corrupt siblings", function()
  local first = legacy_state(3, BOARD_A)
  local cyclic = legacy_state(3, BOARD_B)
  cyclic.cycle = cyclic
  local root = {schema_version = 4, boards = {
    [BOARD_A] = first,
    [BOARD_B] = cyclic,
  }}
  local migrated = legacy_state_reader.read(root, BOARD_A)
  equal(migrated.status, "COPIED_UNVERIFIED")
  equal(migrated.body.identity.board_id, BOARD_A)
  local corrupt = legacy_state_reader.read(root, BOARD_B)
  equal(corrupt.status, "QUARANTINED")
  equal(corrupt.diagnostic.reason_code, "legacy_cycle")

  local oversized = legacy_state(3, BOARD_B)
  for index = 1, 4100 do oversized["oversized_" .. tostring(index)] = {} end
  root.boards[BOARD_B] = oversized
  migrated = legacy_state_reader.read(root, BOARD_A)
  equal(migrated.status, "COPIED_UNVERIFIED")
  corrupt = legacy_state_reader.read(root, BOARD_B)
  equal(corrupt.status, "QUARANTINED")
  equal(corrupt.diagnostic.reason_code, "legacy_node_limit")

  local sibling_index_called = false
  root.boards[BOARD_B] = setmetatable({}, {
    __index = function() sibling_index_called = true; error("must not execute") end,
  })
  migrated = legacy_state_reader.read(root, BOARD_A)
  equal(migrated.status, "COPIED_UNVERIFIED")
  assert(not sibling_index_called)
end)

test("valid schema 2 3 and shared schema 4 sources remain compatible", function()
  for _, version in ipairs({2, 3, 4}) do
    local source_version = version == 4 and 3 or version
    local source = legacy_state(source_version, BOARD_A)
    local root = version == 4
        and {schema_version = 4, boards = {[BOARD_A] = source}} or source
    local migrated = legacy_state_reader.read(root, BOARD_A)
    equal(migrated.status, "COPIED_UNVERIFIED")
    equal(migrated.body.migration.source_schema, version)
    assert(capsule_schema.validate_body(migrated.body, BOARD_A))
  end
end)

test("requests.ensure terminal overlap projects to one privacy-safe v5 subject", function()
  for _, operation in ipairs({"revoke", "deleteRegistration"}) do
    local pending = terminal_legacy_state(operation, "pending")
    local result = legacy_state_reader.read(pending, BOARD_A)
    equal(result.status, "COPIED_UNVERIFIED")
    assert(result.body.records[RECORD_A] == nil)
    equal(result.body.tombstones[RECORD_A].operation, operation)
    equal(result.body.tombstones[RECORD_A].intent_id, INTENT_A)
    equal(result.body.intents[INTENT_A].recovery_phase, "PENDING")
    equal(result.body.intents[INTENT_A].record_id, RECORD_A)
    assert(pending.records[RECORD_A] ~= nil)
    assert(capsule_schema.validate_body(result.body, BOARD_A))

    local acknowledged = terminal_legacy_state(operation, "acknowledged")
    result = legacy_state_reader.read(acknowledged, BOARD_A)
    equal(result.status, "COPIED_UNVERIFIED")
    assert(result.body.records[RECORD_A] == nil)
    assert(result.body.intents[INTENT_A] == nil)
    equal(result.body.tombstones[RECORD_A].board_state,
      operation == "deleteRegistration" and "deleted" or "revoked")
    equal(result.body.tombstones[RECORD_A].acknowledged_revision, "12")
    assert(acknowledged.records[RECORD_A] ~= nil)
    assert(capsule_schema.validate_body(result.body, BOARD_A))
  end

  local reject = legacy_state(3, BOARD_A)
  reject.pending_requests[RECORD_A].operation = "reject"
  reject.records[RECORD_A].authorization_status = "pending"
  reject.records[RECORD_A].local_authorization_blocked = nil
  local rejected = legacy_state_reader.read(reject, BOARD_A)
  equal(rejected.status, "COPIED_UNVERIFIED")
  assert(rejected.body.records[RECORD_A].local_authorization_blocked)
end)

test("legacy corruption quarantines one board instead of inventing defaults", function()
  local legacy = legacy_state(3, BOARD_A)
  legacy.records[RECORD_A].status_generation = "not-a-generation"
  local result = legacy_state_reader.read(legacy, BOARD_A)
  equal(result.status, "QUARANTINED")
  equal(result.diagnostic.reason_code, "legacy_projection_invalid")
  assert(next(result.body.records) == nil)
end)

test("legacy unauthenticated results downgrade to pending and invalid thresholds quarantine", function()
  local legacy = legacy_state(3, BOARD_A)
  local request = legacy.pending_requests[RECORD_A]
  request.status = "resultReceived"
  request.result_board_revision = "999"
  request.result_status_generation = "999"
  local result = legacy_state_reader.read(legacy, BOARD_A)
  equal(result.status, "COPIED_UNVERIFIED")
  equal(result.body.intents[INTENT_A].recovery_phase, "PENDING")
  assert(result.body.intents[INTENT_A].proof == nil)

  legacy = legacy_state(3, BOARD_A)
  legacy.records[RECORD_A].threshold_meters = 0.0996
  result = legacy_state_reader.read(legacy, BOARD_A)
  equal(result.status, "QUARANTINED")
  equal(result.diagnostic.reason_code, "legacy_state_shape_invalid")

  legacy = legacy_state(3, BOARD_A)
  request = legacy.pending_requests[RECORD_A]
  request.operation = "setThreshold"
  request.arguments = {meters = 30.0004}
  result = legacy_state_reader.read(legacy, BOARD_A)
  equal(result.status, "QUARANTINED")
  equal(result.diagnostic.reason_code, "legacy_state_shape_invalid")
end)

test("all four unresolved legacy statuses survive only as safe pending intents", function()
  for _, status in ipairs({
    "pending", "resultReceived", "attemptUncertain", "retryAuthorized",
  }) do
    local legacy = legacy_state(3, BOARD_A)
    local request = legacy.pending_requests[RECORD_A]
    request.status = status
    local operation_hash = bind_legacy_application(request)
    local result = legacy_state_reader.read(legacy, BOARD_A)
    equal(result.status, "COPIED_UNVERIFIED")
    local intent = result.body.intents[INTENT_A]
    equal(intent.recovery_phase, "PENDING")
    equal(intent.operation_type, "registration.decision")
    equal(intent.operation_hash, operation_hash)
    assert(intent.proof == nil)
  end
end)

test("acknowledged legacy requests require the exact applied record or tombstone", function()
  local approve = legacy_state(3, BOARD_A)
  approve.pending_requests[RECORD_A].status = "acknowledged"
  approve.pending_requests[RECORD_A].acknowledged_revision = "11"
  local result = legacy_state_reader.read(approve, BOARD_A)
  equal(result.status, "COPIED_UNVERIFIED")
  assert(result.body.intents[INTENT_A] == nil)
  equal(result.body.records[RECORD_A].authorization_status, "approved")

  local threshold = legacy_state(3, BOARD_A)
  local threshold_request = threshold.pending_requests[RECORD_A]
  threshold_request.operation = "setThreshold"
  threshold_request.arguments = {meters = 1.5}
  threshold_request.status = "acknowledged"
  threshold_request.acknowledged_revision = "11"
  result = legacy_state_reader.read(threshold, BOARD_A)
  equal(result.status, "COPIED_UNVERIFIED")
  assert(result.body.intents[INTENT_A] == nil)
  equal(result.body.records[RECORD_A].threshold_mm, 1500)

  local invalid = {}
  invalid[#invalid + 1] = function(value)
    value.pending_requests[RECORD_A].acknowledged_revision = nil
  end
  invalid[#invalid + 1] = function(value)
    value.records[RECORD_A].authorization_status = "pending"
  end
  invalid[#invalid + 1] = function(value)
    local request = value.pending_requests[RECORD_A]
    request.operation = "setThreshold"
    request.arguments = {meters = 2.0}
  end
  invalid[#invalid + 1] = function(value)
    value.pending_requests[RECORD_A].result_board_revision = "11"
  end
  for _, mutate in ipairs(invalid) do
    local legacy = legacy_state(3, BOARD_A)
    local request = legacy.pending_requests[RECORD_A]
    request.status = "acknowledged"
    request.acknowledged_revision = "11"
    mutate(legacy)
    result = legacy_state_reader.read(legacy, BOARD_A)
    equal(result.status, "QUARANTINED")
    equal(result.diagnostic.reason_code, "legacy_state_shape_invalid")
  end

  local terminal = terminal_legacy_state("revoke", "acknowledged")
  terminal.tombstones[RECORD_A].board_state = nil
  result = legacy_state_reader.read(terminal, BOARD_A)
  equal(result.status, "QUARANTINED")
  equal(result.diagnostic.reason_code, "legacy_state_shape_invalid")

  terminal = terminal_legacy_state("revoke", "acknowledged")
  terminal.pending_requests[RECORD_A].result_credential_generation = "4"
  result = legacy_state_reader.read(terminal, BOARD_A)
  equal(result.status, "QUARANTINED")
  equal(result.diagnostic.reason_code, "legacy_state_shape_invalid")
end)

test("unknown status and partial or inconsistent typed legacy state quarantine", function()
  local cases = {}
  cases[#cases + 1] = function(request) request.status = "unknownLiveState" end
  cases[#cases + 1] = function(request)
    request.application_payload = {secret = "partial"}
  end
  cases[#cases + 1] = function(request)
    request.status = "attemptUncertain"
  end
  cases[#cases + 1] = function(request)
    request.status = "retryAuthorized"
    bind_legacy_application(request)
    request.operation_hash = ATTACKER_SECRET
  end
  cases[#cases + 1] = function(request)
    bind_legacy_application(request)
    request.application_payload.recordId = RECORD_B
    request.operation_hash = assert(lan_operation_hash.calculate(
      request.application_payload))
  end
  for _, mutate in ipairs(cases) do
    local legacy = legacy_state(3, BOARD_A)
    mutate(legacy.pending_requests[RECORD_A])
    local result = legacy_state_reader.read(legacy, BOARD_A)
    equal(result.status, "QUARANTINED")
    equal(result.diagnostic.reason_code, "legacy_state_shape_invalid")
    assert(next(result.body.intents) == nil)
  end
end)

test("legacy controller credentials are all-or-nothing and mutually exclusive", function()
  local proof = legacy_state(3, BOARD_A)
  proof.pairing_token = nil
  proof.pairing_proof_key = SECRET_A
  local result = legacy_state_reader.read(proof, BOARD_A)
  equal(result.status, "COPIED_UNVERIFIED")
  equal(result.body.controller.credential_kind, "proof_key")

  local unpaired = legacy_state(3, BOARD_A)
  unpaired.pairing_token = nil
  unpaired.pairing_credential_id = nil
  unpaired.pairing_key_id = nil
  unpaired.pairing_credential_generation = nil
  unpaired.current_credential_generation = nil
  result = legacy_state_reader.read(unpaired, BOARD_A)
  equal(result.status, "COPIED_UNVERIFIED")
  assert(next(result.body.controller) == nil)

  local mutations = {
    function(value) value.pairing_token = nil end,
    function(value) value.pairing_credential_id = nil end,
    function(value) value.pairing_key_id = nil end,
    function(value) value.pairing_credential_generation = nil end,
    function(value) value.pairing_proof_key = ATTACKER_SECRET end,
    function(value) value.current_credential_generation = "8" end,
  }
  for _, mutate in ipairs(mutations) do
    local partial = legacy_state(3, BOARD_A)
    mutate(partial)
    result = legacy_state_reader.read(partial, BOARD_A)
    equal(result.status, "QUARANTINED")
    equal(result.diagnostic.reason_code, "legacy_state_shape_invalid")
    assert(next(result.body.controller) == nil)
  end
end)

test("legacy request and tombstone identifiers cannot be retargeted", function()
  local valid = terminal_legacy_state()
  local result = legacy_state_reader.read(valid, BOARD_A)
  equal(result.status, "COPIED_UNVERIFIED")
  equal(result.body.tombstones[RECORD_A].intent_id, INTENT_A)
  equal(result.body.intents[INTENT_A].record_id, RECORD_A)

  local mutations = {
    function(value)
      value.pending_requests[RECORD_A].record_id = RECORD_B
    end,
    function(value)
      value.tombstones[RECORD_A].record_id = RECORD_B
    end,
    function(value)
      value.tombstones[RECORD_A].request.record_id = RECORD_B
    end,
    function(value)
      value.tombstones[RECORD_A].operation = "deleteRegistration"
    end,
    function(value)
      value.tombstones[RECORD_A].intent_id = INTENT_B
    end,
    function(value)
      value.tombstones[RECORD_A].request.intent_id = INTENT_B
    end,
    function(value)
      local detached = clone(value.tombstones[RECORD_A].request)
      detached.request_id = INTENT_B
      detached.intent_id = nil
      value.tombstones[RECORD_A].intent_id = nil
      value.tombstones[RECORD_A].request = detached
    end,
    function(value)
      local detached = clone(value.tombstones[RECORD_A].request)
      detached.record_id = RECORD_B
      value.tombstones[RECORD_A].request = detached
    end,
    function(value)
      value.tombstones[RECORD_A].request = nil
    end,
    function(value)
      value.pending_requests[RECORD_A] = nil
    end,
    function(value)
      value.tombstones[RECORD_A] = nil
    end,
    function(value)
      value.tombstones[RECORD_A].acknowledged_revision = "11"
    end,
  }
  for _, mutate in ipairs(mutations) do
    local legacy = terminal_legacy_state()
    mutate(legacy)
    result = legacy_state_reader.read(legacy, BOARD_A)
    equal(result.status, "QUARANTINED")
    equal(result.diagnostic.reason_code, "legacy_state_shape_invalid")
    assert(next(result.body.tombstones) == nil)
  end
end)

test("legacy and lifecycle public boundaries reject hostile tables without throwing", function()
  local pairs_called = false
  local hostile = setmetatable({}, {
    __metatable = "locked",
    __pairs = function() pairs_called = true; error("must not execute") end,
  })
  local ok, result = pcall(legacy_state_reader.read, hostile, BOARD_A)
  assert(ok); equal(result.status, "QUARANTINED")
  equal(result.diagnostic.reason_code, "legacy_metatable")
  assert(not pairs_called)

  local deep = {schema_version = 3, board_id = BOARD_A}
  local cursor = deep
  for _ = 1, 26 do cursor.child = {}; cursor = cursor.child end
  result = legacy_state_reader.read(deep, BOARD_A)
  equal(result.status, "QUARANTINED")
  equal(result.diagnostic.reason_code, "legacy_depth_limit")

  ok, result = pcall(capsule_schema.stopping_body, {})
  assert(ok and result == nil)
  ok, result = pcall(capsule_schema.purged_body, {})
  assert(ok and result == nil)

  for _, scalar in ipairs({true, 1, "scalar"}) do
    for _, callable in ipairs({
      capsule_proof.validate,
      capsule_proof.matches_intent,
      capsule_proof.matches_anchor,
      capsule_proof.same_anchor,
      capsule_proof.validator_for_controller,
      capsule_schema.snapshot_projection_digest,
      capsule_schema.validate_intent,
      capsule_schema.stopping_body,
      capsule_schema.purged_body,
    }) do
      ok = pcall(callable, scalar, scalar)
      assert(ok)
    end
    assert(pcall(forward_rollback.admit_package, scalar, scalar))
    assert(pcall(forward_rollback.raise_behavior_floor, scalar, "1"))
    assert(pcall(capsule_proof.validator_matches_authority,
      scalar, scalar, scalar, scalar))
  end

  local legacy = legacy_state(3, BOARD_A)
  legacy.tombstones[RECORD_B] = {request = true}
  result = legacy_state_reader.read(legacy, BOARD_A)
  equal(result.status, "QUARANTINED")
  equal(result.diagnostic.reason_code, "legacy_state_shape_invalid")
end)

test("migration promotion requires typed anchor-bound authentication and snapshot proofs", function()
  local result = legacy_state_reader.read(legacy_state(3, BOARD_A), BOARD_A)
  local anchor = assert(capsule_schema.genesis(BOARD_A, PARENT_A, result.body))
  local issuer, validator = new_proof_authority()
  local authentication = issue_authentication(issuer, anchor, "8", "migration-auth")
  local validation_projection = clone(anchor.body)
  validation_projection.migration.phase = "VALIDATED"
  validation_projection.control.snapshot_generation = "1"
  local validation_projection_digest = assert(
    capsule_schema.snapshot_projection_digest(validation_projection))
  local snapshot = issue_snapshot(
    issuer, anchor, authentication, "1", "11", "5", "migration-snapshot",
    validation_projection_digest)
  local migration = issue_migration(
    issuer, anchor, authentication, snapshot, result.body.migration)
  assert_exact_proof(authentication)
  assert_exact_proof(snapshot)
  assert_exact_proof(migration)

  local false_authentication_fields = proof_common(
    anchor, capsule_proof.TYPE.AUTHENTICATION)
  false_authentication_fields.authentication_generation = "9"
  false_authentication_fields.controller_generation = "999"
  false_authentication_fields.board_epoch = "999"
  false_authentication_fields.session_binding_digest = tag_digest("false-auth")
  local false_authentication = assert(
    issuer:issue_authentication(false_authentication_fields))
  local false_snapshot = issue_snapshot(
    issuer, anchor, false_authentication, "999", "999", "999",
    "false-snapshot")
  local false_migration = issue_migration(
    issuer, anchor, false_authentication, false_snapshot, result.body.migration)
  local false_promotion, false_err = legacy_state_reader.mark_validated(
    anchor, false_authentication, false_snapshot, false_migration, validator)
  assert(not false_promotion)
  equal(false_err, "migration_authentication_controller_mismatch")

  local inflated_snapshot = issue_snapshot(
    issuer, anchor, authentication, "999", "999", "999",
    "inflated-snapshot")
  local inflated_migration = issue_migration(
    issuer, anchor, authentication, inflated_snapshot, result.body.migration)
  false_promotion, false_err = legacy_state_reader.mark_validated(
    anchor, authentication, inflated_snapshot, inflated_migration, validator)
  assert(not false_promotion)
  equal(false_err, "migration_snapshot_projection_mismatch")

  assert(capsule_proof.seal == nil)
  local untrusted_issuer = new_proof_authority(ATTACKER_SECRET)
  local untrusted_authentication = issue_authentication(
    untrusted_issuer, anchor, "8", "untrusted-migration-auth")
  local untrusted_snapshot = issue_snapshot(
    untrusted_issuer, anchor, untrusted_authentication,
    "1", "11", "5", "untrusted-migration-snapshot",
    validation_projection_digest)
  local self_asserted = issue_migration(
    untrusted_issuer, anchor, untrusted_authentication, untrusted_snapshot,
    result.body.migration, {source_digest = tag_digest("self-asserted-source")})
  assert(legacy_state_reader.mark_validated(
    anchor, authentication, snapshot, self_asserted, validator) == nil)

  local changed_body = clone(anchor.body)
  changed_body.records[RECORD_A].alias = "transplanted projection"
  local changed_anchor = assert(capsule_schema.genesis(
    BOARD_A, PARENT_A, changed_body))
  local changed, changed_err = legacy_state_reader.mark_validated(
    changed_anchor, authentication, snapshot, migration, validator)
  assert(not changed); equal(changed_err, "migration_projection_changed")

  local other_parent_anchor = assert(capsule_schema.genesis(
    BOARD_A, PARENT_B, result.body))
  changed, changed_err = legacy_state_reader.mark_validated(
    other_parent_anchor, authentication, snapshot, migration, validator)
  assert(not changed); equal(changed_err, "proof_anchor_mismatch")

  local validated = assert(legacy_state_reader.mark_validated(
    anchor, authentication, snapshot, migration, validator))
  equal(validated.migration.phase, "VALIDATED")
  equal(result.body.migration.phase, "COPIED_UNVERIFIED")
  local promoted = assert(capsule_schema.successor(anchor, validated, validator))
  assert(capsule_schema.validate_adjacency(anchor, promoted, validator))
end)

test("typed proofs reject malformed, self-issued, and cross-context transplantation", function()
  local anchor = capsule_with_intent("approve", {})
  local issuer, validator = new_proof_authority()
  local authentication, snapshot
  anchor, authentication, snapshot = commit_snapshot_authority(
    issuer, validator, anchor, "7", "1", "11", "5", "proof")
  local intent = anchor.body.intents[INTENT_A]
  local attempt = issue_attempt(
    issuer, anchor, intent, authentication, snapshot, "1", "proof-attempt")
  assert_exact_proof(attempt)
  assert(issuer.issue == nil)
  local nonexistent_dependencies = clone(attempt)
  nonexistent_dependencies.authority_credential_id = nil
  nonexistent_dependencies.authority_generation = nil
  nonexistent_dependencies.proof_digest = nil
  nonexistent_dependencies.authority_mac = nil
  nonexistent_dependencies.authentication_proof_digest = string.rep("0", 64)
  nonexistent_dependencies.snapshot_proof_digest = string.rep("1", 64)
  nonexistent_dependencies.previous_proof_digest = string.rep("1", 64)
  assert(issuer:issue_attempt(
    nonexistent_dependencies, authentication, snapshot) == nil)

  local malformed = clone(attempt)
  malformed.unexpected = true
  assert(capsule_proof.validate(malformed) == nil)
  malformed = clone(attempt)
  malformed.request_digest = nil
  assert(capsule_proof.validate(malformed) == nil)
  malformed = clone(attempt)
  malformed.proof_version = 2
  assert(capsule_proof.validate(malformed) == nil)
  malformed = clone(attempt)
  malformed.request_digest = tag_digest("tampered-request")
  assert(capsule_proof.validate(malformed) == nil)
  malformed = clone(attempt)
  malformed.reserved_sequence = nil
  assert(capsule_proof.validate(malformed) == nil)

  local skipped_reservation = unsigned_proof(attempt)
  skipped_reservation.reserved_sequence = tostring(
    tonumber(attempt.reserved_sequence) + 1)
  skipped_reservation = assert(issuer:issue_attempt(
    skipped_reservation, authentication, snapshot))
  local accepted, err = forward_rollback.mark_attempt_uncertain(
    anchor, intent, skipped_reservation, validator)
  assert(not accepted); equal(err, "attempt_replay_reservation_mismatch")
  local foreign_epoch = unsigned_proof(attempt)
  foreign_epoch.outbound_epoch = "99"
  foreign_epoch = assert(issuer:issue_attempt(
    foreign_epoch, authentication, snapshot))
  accepted, err = forward_rollback.mark_attempt_uncertain(
    anchor, intent, foreign_epoch, validator)
  assert(not accepted); equal(err, "attempt_replay_reservation_mismatch")

  local synthetic_authentication = issue_authentication(
    issuer, anchor, "8", "synthetic-local-authentication")
  local synthetic_snapshot = issue_snapshot(
    issuer, anchor, synthetic_authentication, "2", "11", "5",
    "synthetic-local-snapshot")
  local synthetic_attempt = issue_attempt(
    issuer, anchor, intent, synthetic_authentication, synthetic_snapshot,
    "1", "synthetic-local-request")
  accepted, err = forward_rollback.mark_attempt_uncertain(
    anchor, intent, synthetic_attempt, validator)
  assert(not accepted); equal(err, "attempt_snapshot_authority_mismatch")

  local pairs_called = false
  malformed = setmetatable(clone(attempt), {
    __pairs = function() pairs_called = true; return next, {}, nil end,
  })
  local stable, stable_err = capsule_proof.validate(malformed)
  assert(not stable); equal(stable_err, "canonical_metatable")
  assert(not pairs_called)
  malformed = clone(attempt)
  setmetatable(malformed, {__metatable = "locked"})
  stable, stable_err = capsule_proof.validate(malformed)
  assert(not stable); equal(stable_err, "canonical_metatable")

  local untrusted_issuer = new_proof_authority(ATTACKER_SECRET)
  local untrusted_authentication = issue_authentication(
    untrusted_issuer, anchor, "7", "untrusted-intent-auth")
  local untrusted_snapshot = issue_snapshot(
    untrusted_issuer, anchor, untrusted_authentication,
    "1", "11", "5", "untrusted-intent-snapshot")
  local unissued = issue_attempt(
    untrusted_issuer, anchor, intent, untrusted_authentication,
    untrusted_snapshot,
    "2", "unissued-request")
  accepted, err = forward_rollback.mark_attempt_uncertain(
    anchor, intent, unissued, validator)
  assert(not accepted); equal(err, "proof_authenticator_mismatch")
  local recomputed_without_secret = clone(attempt)
  recomputed_without_secret.request_digest = tag_digest("offline-forgery")
  local retained_mac = recomputed_without_secret.authority_mac
  recomputed_without_secret.proof_digest = nil
  recomputed_without_secret.authority_mac = nil
  recomputed_without_secret.proof_digest = assert(
    canonical.digest(recomputed_without_secret))
  recomputed_without_secret.authority_mac = retained_mac
  assert(capsule_proof.validate(recomputed_without_secret))
  accepted, err = forward_rollback.mark_attempt_uncertain(
    anchor, intent, recomputed_without_secret, validator)
  assert(not accepted); equal(err, "proof_authenticator_mismatch")
  local fake_validator = {
    validate_new = function() return clone(attempt) end,
  }
  accepted, err = forward_rollback.mark_attempt_uncertain(
    anchor, intent, attempt, fake_validator)
  assert(not accepted); equal(err, "proof_validator_required")

  local other_intent = assert(capsule_schema.new_intent(
    INTENT_B, RECORD_A, "approve", {}, "2"))
  accepted, err = forward_rollback.mark_attempt_uncertain(
    anchor, other_intent, attempt, validator)
  assert(not accepted); equal(err, "proof_intent_mismatch")

  local body_b = production_body(BOARD_B)
  local intent_b = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "approve", {}, "1"))
  body_b.intents[INTENT_A] = intent_b
  local anchor_b = assert(capsule_schema.genesis(BOARD_B, PARENT_B, body_b))
  accepted, err = forward_rollback.mark_attempt_uncertain(
    anchor_b, intent_b, attempt, validator)
  assert(not accepted); equal(err, "proof_anchor_mismatch")

  local removed_pending = clone(anchor.body)
  removed_pending.intents[INTENT_A] = nil
  assert_semantic_rejected(anchor, removed_pending, "pending intent removal")
  local changed_pending = clone(anchor.body)
  changed_pending.intents[INTENT_A].created_order = "2"
  assert_semantic_rejected(anchor, changed_pending, "pending intent mutation")
  local skipped_result = issue_result(
    issuer, anchor, intent, attempt, {tag = "skipped-result"})
  local skipped_body = clone(anchor.body)
  skipped_body.intents[INTENT_A].recovery_phase = "RESULT_CHECKPOINTED"
  skipped_body.intents[INTENT_A].proof = skipped_result
  assert_semantic_rejected(anchor, skipped_body, "PENDING direct result")

  local attempted = assert(forward_rollback.mark_attempt_uncertain(
    anchor, intent, attempt, validator))
  local skipped_attempt_floor = clone(anchor.body)
  skipped_attempt_floor.intents[INTENT_A] = clone(attempted)
  skipped_attempt_floor.control.last_reserved_sequence = tostring(
    tonumber(attempt.reserved_sequence) + 1)
  assert_semantic_rejected(
    anchor, skipped_attempt_floor, "attempt reservation skipped replay floor")
  local result_anchor = advance_intent(anchor, attempted, validator)
  assert(capsule_schema.validate_capsule(result_anchor))
  assert(capsule_schema.validate_adjacency(anchor, result_anchor) == nil)
  assert(capsule_proof.validator_matches_authority(
    validator, BOARD_C, SECRET_A, "7"))
  assert(not capsule_proof.validator_matches_authority(
    validator, BOARD_C, ATTACKER_SECRET, "7"))
  local restart_validator = assert(capsule_proof.validator_for_controller(
    anchor.body.controller))
  assert(capsule_schema.validate_adjacency(
    anchor, result_anchor, restart_validator))
  local _, unrelated_validator = new_proof_authority(ATTACKER_SECRET)
  assert(capsule_schema.validate_adjacency(
    anchor, result_anchor, unrelated_validator) == nil)
  assert(capsule_schema.validate_adjacency(anchor, result_anchor, validator))
  local second_attempt = issue_attempt(
    issuer, anchor, intent, authentication, snapshot, "2", "other-attempt")
  local transplanted = issue_result(
    issuer, result_anchor, attempted, second_attempt, {tag = "transplanted-result"})
  accepted, err = forward_rollback.checkpoint_result(
    result_anchor, attempted, transplanted, validator)
  assert(not accepted); equal(err, "proof_chain_mismatch")
end)

test("threshold result and confirmation proofs bind the exact requested millimetres", function()
  assert(capsule_schema.new_intent(INTENT_A, RECORD_A,
    "setThreshold", {threshold_mm = 99}, "1") == nil)
  assert(capsule_schema.new_intent(INTENT_A, RECORD_A,
    "setThreshold", {threshold_mm = 100}, "1"))
  assert(capsule_schema.new_intent(INTENT_A, RECORD_A,
    "setThreshold", {threshold_mm = 30000}, "1"))
  assert(capsule_schema.new_intent(INTENT_A, RECORD_A,
    "setThreshold", {threshold_mm = 30001}, "1") == nil)
  for _, status in ipairs({"pending", "rejected", "expired", "revoked", "deleted"}) do
    local invalid_body = production_body(BOARD_A)
    invalid_body.records[RECORD_A].authorization_status = status
    invalid_body.intents[INTENT_A] = assert(capsule_schema.new_intent(
      INTENT_A, RECORD_A, "setThreshold", {threshold_mm = 1500}, "1"))
    local invalid, invalid_err = capsule_schema.genesis(
      BOARD_A, PARENT_A, invalid_body)
    assert(not invalid)
    equal(invalid_err, "threshold_intent_requires_approved_record")
  end

  local anchor = capsule_with_intent(
    "setThreshold", {threshold_mm = 1500})
  local issuer, validator = new_proof_authority()
  local authentication, snapshot
  anchor, authentication, snapshot = commit_snapshot_authority(
    issuer, validator, anchor, "7", "1", "11", "5", "threshold")
  local intent = anchor.body.intents[INTENT_A]
  local attempt = issue_attempt(
    issuer, anchor, intent, authentication, snapshot, "1", "threshold-request")
  local attempted = assert(forward_rollback.mark_attempt_uncertain(
    anchor, intent, attempt, validator))
  anchor = advance_intent(anchor, attempted, validator)

  local mismatch = issue_result(
    issuer, anchor, attempted, attempt, {threshold_mm = 1600, tag = "wrong-threshold"})
  local checkpointed, err = forward_rollback.checkpoint_result(
    anchor, attempted, mismatch, validator)
  assert(not checkpointed); equal(err, "result_threshold_mismatch")
  local result = issue_result(issuer, anchor, attempted, attempt)
  checkpointed = assert(forward_rollback.checkpoint_result(
    anchor, attempted, result, validator))
  anchor = advance_intent(anchor, checkpointed, validator)

  local close = issue_close(issuer, anchor, checkpointed, result, "1")
  local closed = assert(forward_rollback.mark_transport_closed(
    anchor, checkpointed, close, validator))
  anchor = advance_intent(anchor, closed, validator)
  local fresh_auth = issue_authentication(issuer, anchor, "8", "threshold-fresh-auth")
  local projection_digest = confirmation_projection_digest(
    anchor, closed, "2", "11", "5")
  local fresh_snapshot = issue_snapshot(
    issuer, anchor, fresh_auth, "2", "11", "5", "threshold-fresh-snapshot",
    projection_digest)
  local wrong_confirmation = issue_confirmation(
    issuer, anchor, closed, close, fresh_auth, fresh_snapshot,
    {threshold_mm = 1600})
  local confirmed
  confirmed, err = forward_rollback.confirm_from_adjacent_snapshot(
    anchor, closed, wrong_confirmation, validator)
  assert(not confirmed); equal(err, "confirmation_threshold_mismatch")
  local confirmation = issue_confirmation(
    issuer, anchor, closed, close, fresh_auth, fresh_snapshot)
  confirmed = assert(forward_rollback.confirm_from_adjacent_snapshot(
    anchor, closed, confirmation, validator))
  equal(confirmed.proof.observed_threshold_mm, 1500)
  assert(advance_intent(
    anchor, confirmed, validator, fresh_auth, fresh_snapshot))
end)

test("confirmation cannot persist while its durable record contradicts the snapshot", function()
  local body = production_body(BOARD_A)
  body.records[RECORD_A].authorization_status = "pending"
  body.records[RECORD_A].status_generation = "1"
  body.records[RECORD_A].credential_generation = "1"
  body.records[RECORD_A].board_revision = "1"
  body.records[RECORD_A].policy_revision = "1"
  body.control.last_board_revision = "1"
  body.control.last_policy_revision = "1"
  local intent = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "approve", {}, "1"))
  body.intents[INTENT_A] = intent
  local anchor = assert(capsule_schema.genesis(BOARD_A, PARENT_A, body))
  local issuer, validator = new_proof_authority()
  local authentication, snapshot
  anchor, authentication, snapshot = commit_snapshot_authority(
    issuer, validator, anchor, "7", "1", "1", "1", "pending")
  intent = anchor.body.intents[INTENT_A]
  local attempt = issue_attempt(
    issuer, anchor, intent, authentication, snapshot, "1", "pending-request")
  local attempted = assert(forward_rollback.mark_attempt_uncertain(
    anchor, intent, attempt, validator))
  anchor = advance_intent(anchor, attempted, validator)
  local result = issue_result(issuer, anchor, attempted, attempt, {
    board_revision = "1", policy_revision = "1",
    status_generation = "1", credential_generation = "1",
  })
  local checkpointed = assert(forward_rollback.checkpoint_result(
    anchor, attempted, result, validator))
  anchor = advance_intent(anchor, checkpointed, validator)
  local close = issue_close(issuer, anchor, checkpointed, result, "1")
  local closed = assert(forward_rollback.mark_transport_closed(
    anchor, checkpointed, close, validator))
  anchor = advance_intent(anchor, closed, validator)

  local fresh_authentication = issue_authentication(
    issuer, anchor, "8", "contradiction-auth")
  local projection_digest = confirmation_projection_digest(
    anchor, closed, "2", "1", "1")
  local fresh_snapshot = issue_snapshot(
    issuer, anchor, fresh_authentication, "2", "1", "1",
    "contradiction-snapshot", projection_digest)
  local confirmation = issue_confirmation(
    issuer, anchor, closed, close, fresh_authentication, fresh_snapshot)
  local confirmed = assert(forward_rollback.confirm_from_adjacent_snapshot(
    anchor, closed, confirmation, validator))
  local candidate = clone(anchor.body)
  candidate.intents[INTENT_A] = confirmed
  candidate.control.snapshot_generation = "2"
  candidate.snapshot_authority = {
    authentication_proof = fresh_authentication,
    snapshot_proof = fresh_snapshot,
  }
  local rejected, err = capsule_schema.successor(anchor, candidate, validator)
  assert(not rejected); equal(err, "intent_transition_invalid")
end)

test("store exposes capsule and index readback phases with no atomicity claim", function()
  local backend = new_backend()
  local persistence = capsule_store.new(backend)
  local staged = assert(persistence:stage(
    PARENT_A, BOARD_A, nil, production_body(BOARD_A)))
  equal(staged.phase, "CAPSULE_WRITTEN_UNVERIFIED")
  assert(capsule_store.DURABILITY.atomic_commit_assumed == false)
  assert(capsule_store.DURABILITY.encrypted_at_rest_assumed == false)

  local capsule_verified = assert(persistence:verify_capsule(staged))
  equal(capsule_verified.phase, "CAPSULE_READBACK_VERIFIED")
  local indexed = assert(persistence:publish_index(capsule_verified))
  equal(indexed.phase, "INDEX_WRITTEN_UNVERIFIED")
  local complete = assert(persistence:verify_index(indexed))
  equal(complete.phase, "COMMIT_READBACK_VERIFIED")
  equal(complete.durability_caveat,
    "smartthings_parent_persistence_atomicity_and_encryption_unproven")
  assert(capsule_schema.validate_index(backend.index))
  local index_bytes = assert(canonical.encode(backend.index))
  assert(not string.find(index_bytes, SECRET_A, 1, true))
  equal(persistence:recover(PARENT_A, BOARD_A).status, "VERIFIED")
end)

test("cut after capsule write resumes only as an unindexed verified successor", function()
  local backend = new_backend()
  local persistence = capsule_store.new(backend)
  assert(persistence:stage(PARENT_A, BOARD_A, nil, production_body(BOARD_A)))
  local recovered = persistence:recover(PARENT_A, BOARD_A)
  equal(recovered.status, "UNINDEXED_SUCCESSOR")
  equal(recovered.reason_code, "genesis_requires_index_readback")
  local indexed = assert(persistence:publish_index(recovered.resume_receipt))
  assert(persistence:verify_index(indexed))
  equal(persistence:recover(PARENT_A, BOARD_A).status, "VERIFIED")
end)

test("cut after index write is recovered by self-digest and exact entry binding", function()
  local backend = new_backend()
  local persistence = capsule_store.new(backend)
  local staged = assert(persistence:stage(
    PARENT_A, BOARD_A, nil, production_body(BOARD_A)))
  local verified = assert(persistence:verify_capsule(staged))
  assert(persistence:publish_index(verified))
  equal(persistence:recover(PARENT_A, BOARD_A).status, "VERIFIED")
end)

test("successor cut rolls forward only when predecessor is exactly indexed", function()
  local backend = new_backend()
  local persistence = capsule_store.new(backend)
  assert(persistence:save_with_readback(
    PARENT_A, BOARD_A, nil, production_body(BOARD_A)))
  local first = assert(persistence:read_capsule(PARENT_A, BOARD_A))
  local next_body = clone(first.body)
  next_body.rollback.behavior_floor = "1"
  assert(persistence:stage(PARENT_A, BOARD_A, first, next_body))
  local recovered = persistence:recover(PARENT_A, BOARD_A)
  equal(recovered.status, "UNINDEXED_SUCCESSOR")
  equal(recovered.predecessor_digest, first.digest)
  local indexed = assert(persistence:publish_index(recovered.resume_receipt))
  assert(persistence:verify_index(indexed))
  equal(persistence:recover(PARENT_A, BOARD_A).status, "VERIFIED")
end)

test("rollback, torn capsule, missing capsule, and index corruption fail closed", function()
  local backend = new_backend()
  local persistence = capsule_store.new(backend)
  assert(persistence:save_with_readback(
    PARENT_A, BOARD_A, nil, production_body(BOARD_A)))
  local first = clone(backend.capsules[PARENT_A])
  local next_body = clone(first.body)
  next_body.rollback.behavior_floor = "1"
  assert(persistence:save_with_readback(PARENT_A, BOARD_A, first, next_body))

  local second = clone(backend.capsules[PARENT_A])
  backend.capsules[PARENT_A] = first
  equal(persistence:recover(PARENT_A, BOARD_A).status, "ROLLBACK_DETECTED")
  backend.capsules[PARENT_A] = second
  backend.capsules[PARENT_A].body.control.last_board_revision = "13"
  equal(persistence:recover(PARENT_A, BOARD_A).status, "QUARANTINED")

  backend.capsules[PARENT_A] = nil
  local missing = persistence:recover(PARENT_A, BOARD_A)
  equal(missing.status, "QUARANTINED")
  equal(missing.reason_code, "indexed_capsule_missing")

  backend.capsules[PARENT_A] = second
  backend.index.digest = string.rep("0", 64)
  equal(persistence:recover(PARENT_A, BOARD_A).status, "QUARANTINED")
end)

test("readback detects backend mutation and never promotes the index", function()
  local backend = new_backend()
  function backend:mutate_capsule_after_write(parent_id)
    self.capsules[parent_id].body.control.last_board_revision = "999"
  end
  local persistence = capsule_store.new(backend)
  local staged = assert(persistence:stage(
    PARENT_A, BOARD_A, nil, production_body(BOARD_A)))
  local verified, err = persistence:verify_capsule(staged)
  assert(not verified); equal(err, "capsule_digest_mismatch")
  assert(backend.index == nil)
end)

test("two boards update a secret-free index without cross-board rewrite", function()
  local backend = new_backend()
  local persistence = capsule_store.new(backend)
  assert(persistence:save_with_readback(
    PARENT_A, BOARD_A, nil, production_body(BOARD_A, SECRET_A)))
  local first_digest = backend.index.entries[BOARD_A].capsule_digest
  local secret_b = string.rep("U", 42) .. "A"
  local body_b = production_body(BOARD_B, secret_b)
  body_b.records[RECORD_B] = body_b.records[RECORD_A]
  body_b.records[RECORD_A] = nil
  body_b.records[RECORD_B].record_id = RECORD_B
  assert(persistence:save_with_readback(PARENT_B, BOARD_B, nil, body_b))
  equal(backend.index.entries[BOARD_A].capsule_digest, first_digest)
  assert(backend.index.entries[BOARD_B])
  local index_bytes = assert(canonical.encode(backend.index))
  assert(not string.find(index_bytes, SECRET_A, 1, true))
  assert(not string.find(index_bytes, secret_b, 1, true))
end)

test("result recovery follows every typed proof phase before confirmation", function()
  local anchor = capsule_with_intent("approve", {})
  local issuer, validator = new_proof_authority()
  local authentication, snapshot
  anchor, authentication, snapshot = commit_snapshot_authority(
    issuer, validator, anchor, "7", "1", "11", "5", "intent")
  local intent = anchor.body.intents[INTENT_A]
  local attempt = issue_attempt(
    issuer, anchor, intent, authentication, snapshot, "1", "approve-request")

  local direct, direct_err = forward_rollback.checkpoint_result(
    anchor, intent, attempt, validator)
  assert(not direct); equal(direct_err, "intent_phase_invalid")
  local attempted = assert(forward_rollback.mark_attempt_uncertain(
    anchor, intent, attempt, validator))
  equal(attempted.recovery_phase, "ATTEMPT_UNCERTAIN")
  anchor = advance_intent(anchor, attempted, validator)

  local result = issue_result(issuer, anchor, attempted, attempt)
  assert_exact_proof(result)
  local missing_attempt_generation = unsigned_proof(result)
  missing_attempt_generation.attempt_generation = nil
  assert(issuer:issue_result(missing_attempt_generation, attempt) == nil)
  local missing_result_request = unsigned_proof(result)
  missing_result_request.request_digest = nil
  assert(issuer:issue_result(missing_result_request, attempt) == nil)
  local wrong_result_request = unsigned_proof(result)
  wrong_result_request.request_digest = tag_digest("other-result-request")
  assert(issuer:issue_result(wrong_result_request, attempt) == nil)
  local wrong_attempt_generation = unsigned_proof(result)
  wrong_attempt_generation.attempt_generation = "2"
  assert(issuer:issue_result(wrong_attempt_generation, attempt) == nil)
  local checkpointed = assert(forward_rollback.checkpoint_result(
    anchor, attempted, result, validator))
  equal(checkpointed.recovery_phase, "RESULT_CHECKPOINTED")
  assert(checkpointed.proof.proof_digest)
  anchor = advance_intent(anchor, checkpointed, validator)

  local close = issue_close(issuer, anchor, checkpointed, result, "1")
  assert_exact_proof(close)
  local wrong_close_generation = unsigned_proof(close)
  wrong_close_generation.close_generation = "2"
  assert(issuer:issue_transport_closed(wrong_close_generation, result) == nil)
  local missing_close_request = unsigned_proof(close)
  missing_close_request.request_digest = nil
  assert(issuer:issue_transport_closed(missing_close_request, result) == nil)
  local wrong_close_request = unsigned_proof(close)
  wrong_close_request.request_digest = tag_digest("other-close-request")
  assert(issuer:issue_transport_closed(wrong_close_request, result) == nil)
  local closed = assert(forward_rollback.mark_transport_closed(
    anchor, checkpointed, close, validator))
  anchor = advance_intent(anchor, closed, validator)

  local stale_authentication = issue_authentication(
    issuer, anchor, "7", "stale-confirmation-auth")
  local stale_snapshot = issue_snapshot(
    issuer, anchor, stale_authentication, "2", "11", "5", "stale-confirmation")
  local stale_confirmation = issue_confirmation(
    issuer, anchor, closed, close, stale_authentication, stale_snapshot)
  local confirmed, err = forward_rollback.confirm_from_adjacent_snapshot(
    anchor, closed, stale_confirmation, validator)
  assert(not confirmed); equal(err, "confirmation_requires_new_authentication")

  local fresh_authentication = issue_authentication(
    issuer, anchor, "8", "fresh-confirmation-auth")
  local nonadjacent_snapshot = issue_snapshot(
    issuer, anchor, fresh_authentication, "1", "11", "5",
    "nonadjacent-confirmation")
  local nonadjacent_confirmation = issue_confirmation(
    issuer, anchor, closed, close, fresh_authentication, nonadjacent_snapshot)
  confirmed, err = forward_rollback.confirm_from_adjacent_snapshot(
    anchor, closed, nonadjacent_confirmation, validator)
  assert(not confirmed); equal(err, "confirmation_requires_new_snapshot")
  local projection_digest = confirmation_projection_digest(
    anchor, closed, "2", "11", "5")
  local fresh_snapshot = issue_snapshot(
    issuer, anchor, fresh_authentication, "2", "11", "5", "fresh-confirmation",
    projection_digest)
  local confirmation = issue_confirmation(
    issuer, anchor, closed, close, fresh_authentication, fresh_snapshot)
  assert_exact_proof(confirmation)
  confirmed = assert(forward_rollback.confirm_from_adjacent_snapshot(
    anchor, closed, confirmation, validator))
  equal(confirmed.recovery_phase, "CONFIRMED")
  anchor = advance_intent(
    anchor, confirmed, validator, fresh_authentication, fresh_snapshot)
  assert(capsule_schema.validate_capsule(anchor))
  local backward_body = clone(anchor.body)
  backward_body.intents[INTENT_A] = clone(closed)
  assert_semantic_rejected(anchor, backward_body, "CONFIRMED phase rollback")
  local retired_body = clone(anchor.body)
  retired_body.intents[INTENT_A] = nil
  assert(capsule_schema.successor(anchor, retired_body))
  equal(intent.recovery_phase, "PENDING")
end)

test("notApplied receipt alone authorizes a typed new-session retry attempt", function()
  local operation_hash = string.rep("H", 42) .. "A"
  local body = production_body(BOARD_A)
  local intent = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "setThreshold", {threshold_mm = 1700}, "1"))
  intent = assert(capsule_schema.bind_operation_hash(
    intent, "threshold.set", operation_hash))
  body.intents[INTENT_A] = intent
  local anchor = assert(capsule_schema.genesis(BOARD_A, PARENT_A, body))
  local issuer, validator = new_proof_authority()
  local uncertain_authentication, uncertain_snapshot
  anchor, uncertain_authentication, uncertain_snapshot =
    commit_snapshot_authority(
      issuer, validator, anchor, "7", "1", "11", "5", "uncertain")
  intent = anchor.body.intents[INTENT_A]
  local attempt = issue_attempt(
    issuer, anchor, intent, uncertain_authentication, uncertain_snapshot,
    "1", "uncertain-application-request")
  local attempted = assert(forward_rollback.mark_attempt_uncertain(
    anchor, intent, attempt, validator))
  anchor = advance_intent(anchor, attempted, validator)

  local projected = clone(anchor.body)
  projected.intents[INTENT_A].recovery_phase =
    capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED
  projected.control.snapshot_generation = "2"
  projected.control.last_board_revision = "11"
  projected.control.last_policy_revision = "5"
  local projection_digest = assert(
    capsule_schema.snapshot_projection_digest(projected))
  local recovery_authentication = issue_authentication(
    issuer, anchor, "8", "recovery-session")
  local recovery_snapshot = issue_snapshot(
    issuer, anchor, recovery_authentication, "2", "11", "5",
    "recovery-snapshot", projection_digest)
  local receipt = issue_receipt_evidence(
    issuer, anchor, attempted, attempt, uncertain_authentication,
    recovery_authentication, recovery_snapshot, "notApplied")
  assert_exact_proof(receipt)
  local authorized = assert(forward_rollback.authorize_retry_from_receipt(
    anchor, attempted, receipt, validator))
  equal(authorized.recovery_phase, "RETRY_AUTHORIZED")
  local retry_anchor = advance_intent(
    anchor, authorized, validator, recovery_authentication, recovery_snapshot)

  local retry = issue_retry_attempt(
    issuer, retry_anchor, authorized, receipt, "new-session-retry", "2")
  assert_exact_proof(retry)
  local retried = assert(forward_rollback.mark_retry_attempt_uncertain(
    retry_anchor, authorized, retry, validator))
  equal(retried.recovery_phase, "ATTEMPT_UNCERTAIN")
  local retried_anchor = advance_intent(retry_anchor, retried, validator)
  assert(capsule_schema.validate_adjacency(retry_anchor, retried_anchor, validator))
  local retry_result = issue_result(
    issuer, retried_anchor, retried, retry, {
      threshold_mm = 1700, tag = "retry-result",
    })
  local retry_checkpoint = assert(forward_rollback.checkpoint_result(
    retried_anchor, retried, retry_result, validator))
  equal(retry_checkpoint.recovery_phase, "RESULT_CHECKPOINTED")
  assert(advance_intent(retried_anchor, retry_checkpoint, validator))

  local same_generation = unsigned_proof(retry)
  same_generation.attempt_generation = "1"
  assert(issuer:issue_retry_attempt(same_generation, receipt) == nil)
  local old_session_retry = unsigned_proof(retry)
  old_session_retry.session_binding_digest =
    receipt.uncertain_session_binding_digest
  assert(issuer:issue_retry_attempt(old_session_retry, receipt) == nil)
  local tampered_hash = clone(receipt)
  tampered_hash.operation_hash = string.rep("I", 42) .. "A"
  assert(capsule_proof.validate(tampered_hash) == nil)
  local other_intent = assert(capsule_schema.new_intent(
    INTENT_B, RECORD_A, "setThreshold", {threshold_mm = 1700}, "2"))
  other_intent = assert(capsule_schema.bind_operation_hash(
    other_intent, "threshold.set", operation_hash))
  local accepted, err = forward_rollback.authorize_retry_from_receipt(
    anchor, other_intent, receipt, validator)
  assert(not accepted); equal(err, "intent_phase_invalid")

  local same_session_authentication = issue_authentication(
    issuer, anchor, "8", "uncertain-authentication")
  local same_session_snapshot = issue_snapshot(
    issuer, anchor, same_session_authentication, "2", "11", "5",
    "same-session-snapshot", projection_digest)
  local same_session_receipt = unsigned_proof(receipt)
  same_session_receipt.recovery_authentication_proof_digest =
    same_session_authentication.proof_digest
  same_session_receipt.snapshot_proof_digest =
    same_session_snapshot.proof_digest
  same_session_receipt.recovery_session_binding_digest =
    same_session_authentication.session_binding_digest
  assert(issuer:issue_receipt(
    same_session_receipt, attempt, uncertain_authentication,
    same_session_authentication, same_session_snapshot) == nil)

  local skipped = clone(anchor.body)
  skipped.intents[INTENT_A] = clone(retried)
  assert_semantic_rejected(anchor, skipped,
    "ATTEMPT_UNCERTAIN cannot skip receipt authorization")
end)

test("applied receipt confirms atomically from a fresh adjacent snapshot", function()
  local operation_hash = string.rep("J", 42) .. "A"
  local body = production_body(BOARD_A)
  local intent = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "setThreshold", {threshold_mm = 1700}, "1"))
  intent = assert(capsule_schema.bind_operation_hash(
    intent, "threshold.set", operation_hash))
  body.intents[INTENT_A] = intent
  local anchor = assert(capsule_schema.genesis(BOARD_A, PARENT_A, body))
  local issuer, validator = new_proof_authority()
  local uncertain_authentication, uncertain_snapshot
  anchor, uncertain_authentication, uncertain_snapshot =
    commit_snapshot_authority(
      issuer, validator, anchor, "7", "1", "11", "5",
      "applied-uncertain")
  intent = anchor.body.intents[INTENT_A]
  local attempt = issue_attempt(
    issuer, anchor, intent, uncertain_authentication, uncertain_snapshot,
    "1", "applied-application-request")
  local attempted = assert(forward_rollback.mark_attempt_uncertain(
    anchor, intent, attempt, validator))
  anchor = advance_intent(anchor, attempted, validator)

  local projected = clone(anchor.body)
  projected.intents[INTENT_A].recovery_phase =
    capsule_schema.INTENT_PHASE.CONFIRMED
  projected.records[RECORD_A].threshold_mm = 1700
  projected.records[RECORD_A].status_generation = "4"
  projected.records[RECORD_A].board_revision = "12"
  projected.records[RECORD_A].policy_revision = "6"
  projected.control.snapshot_generation = "2"
  projected.control.last_board_revision = "12"
  projected.control.last_policy_revision = "6"
  local projection_digest = assert(
    capsule_schema.snapshot_projection_digest(projected))
  local recovery_authentication = issue_authentication(
    issuer, anchor, "8", "applied-recovery-session")
  local recovery_snapshot = issue_snapshot(
    issuer, anchor, recovery_authentication, "2", "12", "6",
    "applied-recovery-snapshot", projection_digest)
  local observed_subject_digest = assert(canonical.digest(
    projected.records[RECORD_A]))
  local confirmation = issue_receipt_evidence(
    issuer, anchor, attempted, attempt, uncertain_authentication,
    recovery_authentication, recovery_snapshot, "applied", {
      observed_subject_digest = observed_subject_digest,
      threshold_mm = 1700, status_generation = "4",
      board_revision = "12", policy_revision = "6",
    })
  assert_exact_proof(confirmation)
  local confirmed = assert(forward_rollback.confirm_applied_from_receipt(
    anchor, attempted, confirmation, validator))
  equal(confirmed.recovery_phase, "CONFIRMED")
  projected.intents[INTENT_A] = confirmed
  projected.snapshot_authority = {
    authentication_proof = recovery_authentication,
    snapshot_proof = recovery_snapshot,
  }
  local confirmed_anchor = assert(capsule_schema.successor(
    anchor, projected, validator))
  assert(capsule_schema.validate_adjacency(
    anchor, confirmed_anchor, validator))

  local wrong_subject = clone(confirmation)
  wrong_subject.observed_subject_digest = tag_digest("other-subject")
  wrong_subject = assert(issuer:issue_receipt_applied_confirmation(
    unsigned_proof(wrong_subject), attempt, uncertain_authentication,
    recovery_authentication, recovery_snapshot))
  local wrong_intent = assert(forward_rollback.confirm_applied_from_receipt(
    anchor, attempted, wrong_subject, validator))
  local wrong_body = clone(projected)
  wrong_body.intents[INTENT_A] = wrong_intent
  assert_semantic_rejected(anchor, wrong_body,
    "applied receipt cannot transplant another observed subject")

  local conflict = unsigned_proof(confirmation)
  conflict.proof_type = capsule_proof.TYPE.RECEIPT
  conflict.disposition = "conflict"
  conflict.observed_subject_digest = nil
  conflict.observed_result_state = nil
  conflict.observed_status_generation = nil
  conflict.observed_threshold_mm = nil
  conflict.confirmed_board_revision = nil
  conflict.confirmed_policy_revision = nil
  assert(issuer:issue_receipt(
    conflict, attempt, uncertain_authentication,
    recovery_authentication, recovery_snapshot) == nil)

  local body_b = production_body(BOARD_B)
  local intent_b = assert(capsule_schema.new_intent(
    INTENT_A, RECORD_A, "setThreshold", {threshold_mm = 1700}, "1"))
  intent_b = assert(capsule_schema.bind_operation_hash(
    intent_b, "threshold.set", operation_hash))
  body_b.intents[INTENT_A] = intent_b
  local anchor_b = assert(capsule_schema.genesis(BOARD_B, PARENT_B, body_b))
  local authentication_b, snapshot_b
  anchor_b, authentication_b, snapshot_b = commit_snapshot_authority(
    issuer, validator, anchor_b, "7", "1", "11", "5",
    "other-board-uncertain")
  intent_b = anchor_b.body.intents[INTENT_A]
  local attempt_b = issue_attempt(
    issuer, anchor_b, intent_b, authentication_b, snapshot_b,
    "1", "other-board-application-request")
  local attempted_b = assert(forward_rollback.mark_attempt_uncertain(
    anchor_b, intent_b, attempt_b, validator))
  anchor_b = advance_intent(anchor_b, attempted_b, validator)
  local accepted, err = forward_rollback.confirm_applied_from_receipt(
    anchor_b, attempted_b, confirmation, validator)
  assert(not accepted); equal(err, "proof_anchor_mismatch")
end)

print("capsule core Lua tests passed: " .. tostring(completed))
