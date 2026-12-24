local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/driver/src/?/init.lua;" .. edge_root
    .. "/../protocol/generated/lua/?.lua;" .. package.path

local board_runtime = require "board_runtime"
local canonical = require "domain.canonical"
local capsule_proof = require "domain.capsule_proof"
local capsule_schema = require "domain.capsule_schema"
local capsule_terminal = require "domain.capsule_terminal"
local forward_rollback = require "domain.forward_rollback"
local sha256 = require "domain.sha256"

local completed = 0

local function test(name, body)
  local ok, err = pcall(body)
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end

local function equal(actual, expected)
  assert(actual == expected, "expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

local function contains_value(root, needle, visited)
  if root == needle then return true end
  if type(root) ~= "table" then return false end
  visited = visited or {}
  if visited[root] then return false end
  visited[root] = true
  for key, value in pairs(root) do
    if contains_value(key, needle, visited)
        or contains_value(value, needle, visited) then
      return true
    end
  end
  return false
end

local function assert_capsule_authority_scrubbed(context, credential_material, proof_mac)
  assert(context._runtime.capsule == nil)
  assert(not contains_value(context._runtime, credential_material))
  assert(not contains_value(context._runtime, proof_mac))
end

local PARENT = "20000000-0000-4000-8000-000000000001"
local BOARD = "AAAAAAAAAAAAAAAAAAAAAA"
local BOARD_B = "BBBBBBBBBBBBBBBBBBBBBA"
local PROOF = {valid = true}
local PROOF_CREDENTIAL_ID = "CCCCCCCCCCCCCCCCCCCCCA"
local PROOF_MATERIAL = string.rep("T", 42) .. "A"
local TLS_LEAF_SHA256 = string.rep("a", 64)

local next_id = 1
local function uuid()
  local value = string.format("30000000-0000-4000-8000-%012x", next_id)
  next_id = next_id + 1
  return value
end

local function commit_digest(sequence)
  return string.format("%064x", sequence)
end

local function logical_intent(intent_id, record_id, order)
  return {
    intent_id = intent_id or uuid(),
    record_id = record_id or uuid(),
    operation = "approve",
    arguments = {},
    created_order = tostring(order or next_id),
  }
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

local function typed_attempt_capsule(intent_id, record_id)
  local body = capsule_schema.new_body(BOARD)
  body.controller = {
    credential_id = PROOF_CREDENTIAL_ID,
    key_id = "1",
    generation = "7",
    epoch = "9",
    credential_kind = "legacy_token",
    credential_material = PROOF_MATERIAL,
  }
  body.records[record_id] = {
    record_id = record_id,
    authorization_status = "approved",
    status_generation = "3",
    credential_generation = "2",
    board_revision = "11",
    policy_revision = "5",
  }
  local intent = assert(capsule_schema.new_intent(
    intent_id, record_id, "approve", {}, "1",
    "registration.decision", string.rep("A", 42) .. "E"))
  body.intents[intent_id] = intent
  local anchor = assert(capsule_schema.genesis(BOARD, PARENT, body))
  local issuer, validator = capsule_proof.new_authority(
    PROOF_CREDENTIAL_ID, PROOF_MATERIAL, "7")
  assert(issuer, validator)

  local authentication = proof_common(anchor, capsule_proof.TYPE.AUTHENTICATION)
  authentication.authentication_generation = "1"
  authentication.controller_generation = "7"
  authentication.board_epoch = "9"
  authentication.session_binding_digest = assert(canonical.digest({tag = "session"}))
  authentication = assert(issuer:issue_authentication(authentication))

  local snapshot = proof_common(anchor, capsule_proof.TYPE.SNAPSHOT)
  snapshot.previous_proof_digest = authentication.proof_digest
  snapshot.authentication_proof_digest = authentication.proof_digest
  snapshot.authentication_generation = authentication.authentication_generation
  snapshot.snapshot_generation = "1"
  local snapshot_body = assert(canonical.snapshot(anchor.body))
  snapshot_body.control.snapshot_generation = "1"
  snapshot_body.control.last_board_revision = "11"
  snapshot_body.control.last_policy_revision = "5"
  snapshot.snapshot_payload_digest = assert(
    capsule_schema.snapshot_projection_digest(snapshot_body))
  snapshot.board_revision = "11"
  snapshot.policy_revision = "5"
  snapshot = assert(issuer:issue_snapshot(snapshot, authentication))
  snapshot_body.snapshot_authority = {
    authentication_proof = authentication,
    snapshot_proof = snapshot,
  }
  anchor = assert(capsule_schema.successor(anchor, snapshot_body, validator))
  intent = anchor.body.intents[intent_id]

  local attempt = proof_common(anchor, capsule_proof.TYPE.ATTEMPT)
  attempt.intent_id = intent_id
  attempt.record_id = record_id
  attempt.operation = "approve"
  attempt.arguments_digest = intent.arguments_digest
  attempt.previous_proof_digest = snapshot.proof_digest
  attempt.authentication_proof_digest = authentication.proof_digest
  attempt.snapshot_proof_digest = snapshot.proof_digest
  attempt.authentication_generation = authentication.authentication_generation
  attempt.snapshot_generation = snapshot.snapshot_generation
  attempt.attempt_generation = "1"
  attempt.request_digest = assert(canonical.digest({tag = "request"}))
  attempt.outbound_epoch = body.control.outbound_epoch
  attempt.reserved_sequence = "1"
  attempt.session_binding_digest = authentication.session_binding_digest
  attempt = assert(issuer:issue_attempt(attempt, authentication, snapshot))
  local uncertain = assert(forward_rollback.mark_attempt_uncertain(
    anchor, intent, attempt, validator))
  local next_body = assert(canonical.snapshot(anchor.body))
  next_body.intents[intent_id] = uncertain
  next_body.control.last_reserved_sequence = attempt.reserved_sequence
  return assert(capsule_schema.successor(anchor, next_body, validator)), validator
end

local function typed_recovery_capsule(intent_id, record_id, target_phase)
  local current, validator = typed_attempt_capsule(intent_id, record_id)
  local issuer = assert(capsule_proof.new_authority(
    PROOF_CREDENTIAL_ID, PROOF_MATERIAL, "7"))
  local attempted = current.body.intents[intent_id]
  local attempt = attempted.proof
  local result = proof_common(current, capsule_proof.TYPE.RESULT)
  result.intent_id = intent_id
  result.record_id = record_id
  result.operation = attempted.operation
  result.arguments_digest = attempted.arguments_digest
  result.previous_proof_digest = attempt.proof_digest
  result.attempt_proof_digest = attempt.proof_digest
  result.authentication_proof_digest = attempt.authentication_proof_digest
  result.authentication_generation = attempt.authentication_generation
  result.snapshot_generation = attempt.snapshot_generation
  result.attempt_generation = attempt.attempt_generation
  result.request_digest = attempt.request_digest
  result.result_payload_digest = assert(canonical.digest({tag = "restart-result"}))
  result.result_state = capsule_proof.EXPECTED_RESULT[attempted.operation]
  result.board_revision = "11"
  result.policy_revision = "5"
  result.status_generation = "3"
  result.credential_generation = "2"
  result = assert(issuer:issue_result(result, attempt))
  local checkpointed = assert(forward_rollback.checkpoint_result(
    current, attempted, result, validator))
  local body = assert(canonical.snapshot(current.body))
  body.intents[intent_id] = checkpointed
  current = assert(capsule_schema.successor(current, body, validator))
  if target_phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED then
    return current
  end
  local closed = proof_common(current, capsule_proof.TYPE.TRANSPORT_CLOSED)
  closed.intent_id = intent_id
  closed.record_id = record_id
  closed.operation = checkpointed.operation
  closed.arguments_digest = checkpointed.arguments_digest
  closed.previous_proof_digest = result.proof_digest
  closed.attempt_proof_digest = result.attempt_proof_digest
  closed.result_proof_digest = result.proof_digest
  closed.close_generation = result.attempt_generation
  closed.request_digest = result.request_digest
  for _, key in ipairs({
      "authentication_proof_digest", "authentication_generation",
      "snapshot_generation", "result_state", "board_revision",
      "policy_revision", "status_generation", "credential_generation",
      "threshold_mm",
    }) do closed[key] = result[key] end
  closed = assert(issuer:issue_transport_closed(closed, result))
  local transported = assert(forward_rollback.mark_transport_closed(
    current, checkpointed, closed, validator))
  body = assert(canonical.snapshot(current.body))
  body.intents[intent_id] = transported
  return assert(capsule_schema.successor(current, body, validator))
end

local function fake_thread(log)
  local thread = {events = {}, next_timer = 0}
  function thread:queue_event(callback)
    self.events[#self.events + 1] = callback
    return #self.events
  end
  function thread:run_next()
    local event = table.remove(self.events, 1)
    if event then event() end
    return event ~= nil
  end
  function thread:run_all()
    while self:run_next() do end
  end
  function thread.cancel_timer(_, handle)
    log[#log + 1] = "timer.cancel"
    return handle
  end
  function thread:call_with_delay(_seconds, callback)
    self.next_timer = self.next_timer + 1
    local handle = {id = self.next_timer, callback = callback}
    log[#log + 1] = "timer.schedule"
    return handle
  end
  function thread.unregister_socket(_, handle)
    log[#log + 1] = "socket.unregister"
    return handle
  end
  return thread
end

local function fill_transport(transport)
  if type(transport.start) ~= "function" then
    function transport.start() return true end
  end
  if type(transport.observe_candidate) ~= "function" then
    function transport.observe_candidate() return true end
  end
  if type(transport.refresh) ~= "function" then
    function transport.refresh() return true end
  end
  if type(transport.propose_request) ~= "function" then
    function transport.propose_request(_, _scope, intent)
      return {
        kind = "REQUEST_PROPOSAL", intent_id = intent.intent_id,
        record_id = intent.record_id, message_id = intent.intent_id,
        sent_at_ms = "1", expires_at_ms = "2",
      }
    end
  end
  if type(transport.submit_exact) ~= "function" then
    function transport.submit_exact(_, scope, _, marker)
      return scope:application_write_allowed(marker)
    end
  end
  if type(transport.handle_event) ~= "function" then
    function transport.handle_event() return true end
  end
  if type(transport.stop) ~= "function" then
    function transport.stop() return true end
  end
  if type(transport.close_socket) ~= "function" then
    function transport.close_socket() return true end
  end
  return transport
end

local function mutable_capsule(parent_id, board_id, log, initial)
  local body = capsule_schema.new_body(board_id)
  body.controller = {
    credential_id = PROOF_CREDENTIAL_ID, key_id = "1", generation = "7", epoch = "9",
    credential_kind = "legacy_token", credential_material = PROOF_MATERIAL,
  }
  local first = initial or assert(capsule_schema.genesis(board_id, parent_id, body))
  local controller = first.body.controller
  local issuer = next(controller) ~= nil and assert(capsule_proof.new_authority(
    controller.credential_id, controller.credential_material, controller.generation)) or nil
  local adapter = {
    generation = tonumber(first.generation),
    records = {},
    committed = {
      board_id = board_id, parent_id = parent_id,
      lifecycle_state = first.body.lifecycle.state,
      capsule_generation = first.generation, capsule_digest = first.digest,
    },
    terminal = nil,
    logical = {},
    proofs = {},
    auth_counter = 0,
  }

  local function commit(self, lifecycle_state, fields)
    local value = {
      board_id = board_id,
      parent_id = parent_id,
      lifecycle_state = lifecycle_state,
      capsule_generation = tostring(self.generation),
      capsule_digest = commit_digest(self.generation),
    }
    for key, item in pairs(fields or {}) do value[key] = item end
    self.committed = value
    return value
  end

  local function projected_intents()
    local result = {}
    for _, intent in pairs(first.body.intents) do
      if intent.recovery_phase ~= "CONFIRMED" then
        local proof = intent.proof
        local proof_type = proof and proof.proof_type
        local attempt_proof_digest = proof and (
          (proof_type == capsule_proof.TYPE.ATTEMPT
            or proof_type == capsule_proof.TYPE.RETRY_ATTEMPT)
            and proof.proof_digest or proof.attempt_proof_digest) or false
        local result_proof_digest = proof and (
          proof_type == capsule_proof.TYPE.RESULT and proof.proof_digest
            or proof.result_proof_digest) or false
        local transport_close_proof_digest = proof and (
          proof_type == capsule_proof.TYPE.TRANSPORT_CLOSED and proof.proof_digest
            or proof.transport_close_proof_digest) or false
        result[#result + 1] = {
          intent_id = intent.intent_id, record_id = intent.record_id,
          operation = intent.operation, arguments = intent.arguments,
          created_order = intent.created_order, recovery_phase = intent.recovery_phase,
          operation_type = intent.operation_type or false,
          operation_hash = intent.operation_hash or false,
          proof_digest = proof and proof.proof_digest or false,
          attempt_proof_digest = attempt_proof_digest or false,
          result_proof_digest = result_proof_digest or false,
          transport_close_proof_digest = transport_close_proof_digest or false,
          attempt_generation = proof
              and (proof.attempt_generation or proof.close_generation) or false,
          request_digest = proof and (proof.request_digest
            or proof.application_request_digest) or false,
        }
      end
    end
    table.sort(result, function(left, right)
      if #left.created_order ~= #right.created_order then
        return #left.created_order < #right.created_order
      end
      if left.created_order ~= right.created_order then
        return left.created_order < right.created_order
      end
      return left.intent_id < right.intent_id
    end)
    return result
  end

  local function active_projection(kind, extras)
    local value = {
      kind = kind, board_id = board_id, parent_id = parent_id,
      capsule_generation = first.generation, capsule_digest = first.digest,
      lifecycle_state = first.body.lifecycle.state,
      migration_phase = first.body.migration.phase, intents = projected_intents(),
      identity_pin_sha256 = TLS_LEAF_SHA256,
    }
    for key, item in pairs(extras or {}) do value[key] = item end
    return value
  end

  local function proof_anchor(marker, proof_type)
    return {
      proof_type = proof_type, proof_version = capsule_proof.VERSION,
      board_id = board_id, parent_id = parent_id,
      capsule_generation = marker.capsule_generation,
      capsule_digest = marker.capsule_digest,
    }
  end

  function adapter:inspect_and_recover()
    log[#log + 1] = "capsule.inspect"
    if self.terminal then return {kind = "PURGED", terminal = self.terminal} end
    if first.body.lifecycle.state == "PURGED" then
      return {kind = "PURGED", terminal = assert(self.terminal)}
    end
    if first.body.lifecycle.state == "STOPPING" then
      return active_projection("PURGE_RESUME", {recovery_status = "STOPPING"})
    end
    if first.body.migration.phase == "QUARANTINED" then
      return active_projection("QUARANTINED", {reason_code = "durable_quarantine"})
    end
    return active_projection("ACTIVE")
  end
  function adapter:enqueue_intent(_scope, intent)
    log[#log + 1] = "capsule.enqueue:" .. intent.intent_id
    self.last_enqueued = assert(canonical.snapshot(intent))
    self.logical[intent.intent_id] = assert(canonical.snapshot(intent))
    self.generation = self.generation + 1
    self.records[intent.intent_id] = intent.record_id
    local intent_id = intent.intent_id
    local record_id = intent.record_id
    intent.arguments.adapter_mutation = true
    local value = commit(self, "ACTIVE", {
      intent_id = intent_id,
      record_id = record_id,
      intent_phase = "PENDING",
    })
    return {
      intent_id = intent_id,
      record_id = record_id,
      recovery_phase = "PENDING",
      capsule_generation = value.capsule_generation,
      capsule_digest = value.capsule_digest,
    }
  end
  function adapter:prepare_hello(_scope, proposal, marker)
    local encoded = '{"type":"hello.request"}'
    self.committed = {
      board_id = board_id, parent_id = parent_id, lifecycle_state = "ACTIVE",
      capsule_generation = marker.capsule_generation,
      capsule_digest = marker.capsule_digest,
    }
    return {
      kind = "HELLO_COMMITTED", board_id = board_id, parent_id = parent_id,
      capsule_generation = marker.capsule_generation,
      capsule_digest = marker.capsule_digest,
      hello_kind = "baseline", protocol_minor = 0,
      pairing_credential_id = controller.credential_id,
      sent_at_ms = proposal.sent_at_ms,
      message_id = proposal.message_id, sequence = "0", epoch = controller.epoch,
      session_binding = proposal.session_nonce,
      socket_marker = proposal.socket_marker,
      transport_generation = proposal.transport_generation,
      request_digest = sha256.hex(encoded), exact_request = encoded,
    }
  end
  function adapter.verify_checkpoint()
    return true
  end
  function adapter:authenticate_board(_scope, _evidence, marker)
    if not issuer then return nil, "proof_authority_absent" end
    local value = proof_anchor(marker, capsule_proof.TYPE.AUTHENTICATION)
    self.auth_counter = self.auth_counter + 1
    value.authentication_generation = tostring(self.auth_counter)
    value.controller_generation = controller.generation
    value.board_epoch = controller.epoch
    value.session_binding_digest = assert(canonical.digest({session = marker.session_binding}))
    self.authentication = assert(issuer:issue_authentication(value))
    return {
      kind = "BOARD_AUTHENTICATED", board_id = board_id, parent_id = parent_id,
      capsule_generation = marker.capsule_generation,
      capsule_digest = marker.capsule_digest,
      session_binding = marker.session_binding, socket_marker = marker.socket_marker,
      transport_generation = marker.transport_generation,
      authentication_proof = self.authentication,
    }
  end
  function adapter.apply_control_result() return nil end
  function adapter:apply_snapshot(_scope, _evidence, marker)
    local value = proof_anchor(marker, capsule_proof.TYPE.SNAPSHOT)
    value.previous_proof_digest = self.authentication.proof_digest
    value.authentication_proof_digest = self.authentication.proof_digest
    value.authentication_generation = self.authentication.authentication_generation
    value.snapshot_generation = tostring(self.auth_counter)
    value.snapshot_payload_digest = assert(canonical.digest({snapshot = "runtime"}))
    value.board_revision = (self.confirm_closed or self.receipt_not_applied) and "3" or "1"
    value.policy_revision = (self.confirm_closed or self.receipt_not_applied) and "3" or "1"
    local snapshot = assert(issuer:issue_snapshot(value, self.authentication))
    local transitions = {}
    for intent_id, chain in pairs(self.proofs) do
      local intent = self.logical[intent_id]
      if chain.closed and self.confirm_closed then
        local confirmation = proof_anchor(marker, capsule_proof.TYPE.CONFIRMATION)
        confirmation.intent_id = intent_id
        confirmation.record_id = intent.record_id
        confirmation.operation = intent.operation
        confirmation.arguments_digest = chain.closed.arguments_digest
        confirmation.previous_proof_digest = chain.closed.proof_digest
        confirmation.attempt_proof_digest = chain.closed.attempt_proof_digest
        confirmation.result_proof_digest = chain.closed.result_proof_digest
        confirmation.transport_close_proof_digest = chain.closed.proof_digest
        confirmation.authentication_proof_digest = self.authentication.proof_digest
        confirmation.snapshot_proof_digest = snapshot.proof_digest
        confirmation.authentication_generation = self.authentication.authentication_generation
        confirmation.previous_snapshot_generation = chain.closed.snapshot_generation
        confirmation.snapshot_generation = snapshot.snapshot_generation
        confirmation.observed_result_state = chain.closed.result_state
        confirmation.observed_status_generation = chain.closed.status_generation
        confirmation.confirmed_board_revision = "3"
        confirmation.confirmed_policy_revision = "3"
        if intent.operation == "setThreshold" then
          confirmation.observed_threshold_mm = chain.closed.threshold_mm
        else
          confirmation.observed_credential_generation = chain.closed.credential_generation
        end
        confirmation = assert(issuer:issue_confirmation(
          confirmation, chain.closed, self.authentication, snapshot))
        transitions[#transitions + 1] = {
          intent_id = intent_id, record_id = intent.record_id,
          recovery_phase = "CONFIRMED", proof = confirmation,
        }
      elseif chain.attempt and self.receipt_not_applied then
        local receipt = proof_anchor(marker, capsule_proof.TYPE.RECEIPT)
        receipt.intent_id = intent_id
        receipt.record_id = intent.record_id
        receipt.operation = intent.operation
        receipt.arguments_digest = chain.attempt.arguments_digest
        receipt.previous_proof_digest = chain.attempt.proof_digest
        receipt.attempt_proof_digest = chain.attempt.proof_digest
        receipt.uncertain_authentication_proof_digest =
          chain.attempt_authentication.proof_digest
        receipt.recovery_authentication_proof_digest = self.authentication.proof_digest
        receipt.snapshot_proof_digest = snapshot.proof_digest
        receipt.authentication_generation = self.authentication.authentication_generation
        receipt.previous_snapshot_generation = chain.attempt.snapshot_generation
        receipt.snapshot_generation = snapshot.snapshot_generation
        receipt.attempt_generation = chain.attempt.attempt_generation
        receipt.uncertain_session_binding_digest =
          chain.attempt_authentication.session_binding_digest
        receipt.recovery_session_binding_digest = self.authentication.session_binding_digest
        receipt.hello_request_digest = assert(canonical.digest({hello = "request"}))
        receipt.hello_result_digest = assert(canonical.digest({hello = "result"}))
        receipt.application_request_digest = chain.attempt.request_digest
        receipt.snapshot_envelope_digest = assert(canonical.digest({snapshot = "envelope"}))
        receipt.operation_type = intent.operation_type
        receipt.operation_hash = intent.operation_hash
        receipt.receipt_epoch = self.authentication.board_epoch
        receipt.receipt_generation = "1"
        receipt.disposition = "notApplied"
        receipt.pre_mutation_subject_digest = assert(canonical.digest({record = intent.record_id}))
        receipt = assert(issuer:issue_receipt(
          receipt, chain.attempt, chain.attempt_authentication,
          self.authentication, snapshot))
        chain.receipt = receipt
        transitions[#transitions + 1] = {
          intent_id = intent_id, record_id = intent.record_id,
          recovery_phase = "RETRY_AUTHORIZED", proof = receipt,
        }
      end
    end
    local retired_intent_ids = {}
    for _, transition in ipairs(transitions) do
      if transition.recovery_phase == "CONFIRMED" then
        retired_intent_ids[#retired_intent_ids + 1] = transition.intent_id
      end
    end
    table.sort(retired_intent_ids)
    self.generation = self.generation + 1
    local committed = commit(self, "ACTIVE", {
      authentication_proof_digest = self.authentication.proof_digest,
      snapshot_proof_digest = snapshot.proof_digest,
      migration_phase = first.body.migration.phase,
      retired_intent_ids = retired_intent_ids,
    })
    return {
      kind = "SNAPSHOT_APPLIED", board_id = board_id, parent_id = parent_id,
      capsule_generation = committed.capsule_generation,
      capsule_digest = committed.capsule_digest,
      migration_phase = first.body.migration.phase,
      authentication_proof = self.authentication, snapshot_proof = snapshot,
      intent_transitions = transitions,
      retired_intent_ids = retired_intent_ids,
    }
  end
  function adapter:prepare_attempt(_scope, intent, request, marker)
    log[#log + 1] = "capsule.attempt:" .. intent.intent_id
    local proposal = request
    local encoded = '{"intent_id":"' .. intent.intent_id
        .. '","message_id":"' .. proposal.message_id
        .. '","session":"' .. marker.session_binding .. '"}'
    request = {
      request_digest = sha256.hex(encoded),
      operation_type = intent.operation == "setThreshold"
          and "threshold.set" or "registration.decision",
      operation_hash = string.rep("A", 42) .. "E",
      message_id = proposal.message_id, sequence = "1", epoch = "9",
      exact_request = encoded,
    }
    self.logical[intent.intent_id].operation_type = request.operation_type
    self.logical[intent.intent_id].operation_hash = request.operation_hash
    if not issuer then return nil, "proof_authority_absent" end
    local chain = self.proofs[intent.intent_id]
    local attempt
    local authentication
    local snapshot
    if chain and chain.receipt then
      local receipt = chain.receipt
      local retry = proof_anchor(marker, capsule_proof.TYPE.RETRY_ATTEMPT)
      retry.intent_id = intent.intent_id
      retry.record_id = intent.record_id
      retry.operation = intent.operation
      retry.arguments_digest = receipt.arguments_digest
      retry.previous_proof_digest = receipt.proof_digest
      retry.receipt_proof_digest = receipt.proof_digest
      retry.authentication_proof_digest = receipt.recovery_authentication_proof_digest
      retry.snapshot_proof_digest = receipt.snapshot_proof_digest
      retry.authentication_generation = receipt.authentication_generation
      retry.snapshot_generation = receipt.snapshot_generation
      retry.attempt_generation = tostring(tonumber(receipt.attempt_generation) + 1)
      retry.request_digest = request.request_digest
      retry.outbound_epoch = request.epoch
      retry.reserved_sequence = request.sequence
      retry.operation_type = receipt.operation_type
      retry.operation_hash = receipt.operation_hash
      retry.session_binding_digest = receipt.recovery_session_binding_digest
      retry.receipt_epoch = receipt.receipt_epoch
      retry.receipt_generation = receipt.receipt_generation
      attempt = assert(issuer:issue_retry_attempt(retry, receipt))
    else
      local auth_value = proof_anchor(marker, capsule_proof.TYPE.AUTHENTICATION)
      self.auth_counter = self.auth_counter + 1
      auth_value.authentication_generation = tostring(self.auth_counter)
      auth_value.controller_generation = controller.generation
      auth_value.board_epoch = controller.epoch
      auth_value.session_binding_digest = assert(canonical.digest({session = marker.session_binding}))
      authentication = assert(issuer:issue_authentication(auth_value))
      local snapshot_value = proof_anchor(marker, capsule_proof.TYPE.SNAPSHOT)
      snapshot_value.previous_proof_digest = authentication.proof_digest
      snapshot_value.authentication_proof_digest = authentication.proof_digest
      snapshot_value.authentication_generation = authentication.authentication_generation
      snapshot_value.snapshot_generation = "2"
      snapshot_value.snapshot_payload_digest = assert(canonical.digest({snapshot = "attempt"}))
      snapshot_value.board_revision = "1"
      snapshot_value.policy_revision = "1"
      snapshot = assert(issuer:issue_snapshot(snapshot_value, authentication))
      local attempt_value = proof_anchor(marker, capsule_proof.TYPE.ATTEMPT)
      attempt_value.intent_id = intent.intent_id
      attempt_value.record_id = intent.record_id
      attempt_value.operation = intent.operation
      attempt_value.arguments_digest = assert(capsule_proof.arguments_digest(
        intent.operation, intent.arguments))
      attempt_value.previous_proof_digest = snapshot.proof_digest
      attempt_value.authentication_proof_digest = authentication.proof_digest
      attempt_value.snapshot_proof_digest = snapshot.proof_digest
      attempt_value.authentication_generation = authentication.authentication_generation
      attempt_value.snapshot_generation = snapshot.snapshot_generation
      attempt_value.attempt_generation = "1"
      attempt_value.request_digest = request.request_digest
      attempt_value.outbound_epoch = request.epoch
      attempt_value.reserved_sequence = request.sequence
      attempt_value.session_binding_digest = authentication.session_binding_digest
      attempt = assert(issuer:issue_attempt(attempt_value, authentication, snapshot))
    end
    self.proofs[intent.intent_id] = {
      attempt = attempt, attempt_authentication = authentication,
      attempt_snapshot = snapshot, receipt = chain and chain.receipt or nil,
    }
    self.generation = self.generation + 1
    local value = commit(self, "ACTIVE", {
      intent_id = intent.intent_id,
      record_id = intent.record_id,
      intent_phase = "ATTEMPT_UNCERTAIN",
      attempt_proof_digest = attempt.proof_digest,
      proof_digest = attempt.proof_digest,
      request_digest = request.request_digest,
      operation_type = request.operation_type,
      operation_hash = request.operation_hash,
      message_id = request.message_id,
      sequence = request.sequence,
      epoch = request.epoch,
      attempt_generation = attempt.attempt_generation,
      session_binding = marker.session_binding,
    })
    return {
      kind = "ATTEMPT_COMMITTED",
      intent_id = intent.intent_id,
      record_id = intent.record_id,
      recovery_phase = "ATTEMPT_UNCERTAIN",
      capsule_generation = value.capsule_generation,
      capsule_digest = value.capsule_digest,
      attempt_proof_digest = value.attempt_proof_digest,
      attempt_proof = attempt,
      attempt_generation = attempt.attempt_generation,
      request_digest = request.request_digest,
      operation_type = request.operation_type,
      operation_hash = request.operation_hash,
      message_id = request.message_id,
      sequence = request.sequence,
      epoch = request.epoch,
      session_binding = marker.session_binding,
      socket_marker = marker.socket_marker,
      exact_request = request.exact_request,
    }
  end

  local function issue_foreign_attempt(intent, marker, prior)
    local authentication = proof_anchor(marker, capsule_proof.TYPE.AUTHENTICATION)
    adapter.auth_counter = adapter.auth_counter + 1
    authentication.authentication_generation = tostring(adapter.auth_counter + 100)
    authentication.controller_generation = controller.generation
    authentication.board_epoch = controller.epoch
    authentication.session_binding_digest = assert(canonical.digest({
      session = "foreign:" .. intent.intent_id,
    }))
    local issued, issue_err = issuer:issue_authentication(authentication)
    if not issued then return nil, issue_err end
    authentication = issued

    local snapshot = proof_anchor(marker, capsule_proof.TYPE.SNAPSHOT)
    snapshot.previous_proof_digest = authentication.proof_digest
    snapshot.authentication_proof_digest = authentication.proof_digest
    snapshot.authentication_generation = authentication.authentication_generation
    snapshot.snapshot_generation = tostring(100 + adapter.auth_counter)
    snapshot.snapshot_payload_digest = assert(canonical.digest({
      snapshot = "foreign:" .. intent.intent_id,
    }))
    snapshot.board_revision = "3"
    snapshot.policy_revision = "3"
    issued, issue_err = issuer:issue_snapshot(snapshot, authentication)
    if not issued then return nil, issue_err end
    snapshot = issued

    local attempted = proof_anchor(marker, capsule_proof.TYPE.ATTEMPT)
    attempted.intent_id = intent.intent_id
    attempted.record_id = intent.record_id
    attempted.operation = intent.operation
    attempted.arguments_digest = assert(capsule_proof.arguments_digest(
      intent.operation, intent.arguments))
    attempted.previous_proof_digest = snapshot.proof_digest
    attempted.authentication_proof_digest = authentication.proof_digest
    attempted.snapshot_proof_digest = snapshot.proof_digest
    attempted.authentication_generation = authentication.authentication_generation
    attempted.snapshot_generation = snapshot.snapshot_generation
    attempted.attempt_generation = tostring(tonumber(prior.attempt_generation) + 1)
    attempted.request_digest = sha256.hex("foreign-request:" .. intent.intent_id)
    attempted.outbound_epoch = marker.outbound_epoch or "9"
    attempted.reserved_sequence = marker.reserved_sequence or "1"
    attempted.session_binding_digest = authentication.session_binding_digest
    return issuer:issue_attempt(attempted, authentication, snapshot)
  end

  local function issue_result_for(intent, marker, attempted, variant)
    local value = proof_anchor(marker, capsule_proof.TYPE.RESULT)
    value.intent_id = intent.intent_id
    value.record_id = intent.record_id
    value.operation = variant == "foreign_logical" and "reject" or intent.operation
    value.arguments_digest = assert(capsule_proof.arguments_digest(
      value.operation, variant == "foreign_logical" and {}
        or intent.arguments))
    value.previous_proof_digest = attempted.proof_digest
    value.attempt_proof_digest = attempted.proof_digest
    value.authentication_proof_digest = attempted.authentication_proof_digest
    value.authentication_generation = attempted.authentication_generation
    value.snapshot_generation = attempted.snapshot_generation
    value.attempt_generation = attempted.attempt_generation
    value.request_digest = attempted.request_digest
    value.result_payload_digest = assert(canonical.digest({
      result = intent.intent_id, variant = variant or "current",
    }))
    value.result_state = capsule_proof.EXPECTED_RESULT[value.operation]
    value.board_revision = variant == "foreign_result" and "3" or "2"
    value.policy_revision = variant == "foreign_result" and "3" or "2"
    value.status_generation = variant == "foreign_result" and "3" or "2"
    if value.operation == "setThreshold" then
      value.threshold_mm = intent.arguments.threshold_mm
    else
      value.credential_generation = "2"
    end
    return issuer:issue_result(value, attempted)
  end

  local function checkpoint_binding(intent, attempted)
    return {
      attempt_proof_digest = attempted.proof_digest,
      attempt_generation = attempted.attempt_generation,
      request_digest = attempted.request_digest,
      operation_type = intent.operation_type,
      operation_hash = intent.operation_hash,
    }
  end

  function adapter:checkpoint_result(_scope, intent_id, _evidence, marker)
    local intent = assert(self.logical[intent_id])
    local chain = assert(self.proofs[intent_id])
    local attempted = chain.attempt
    if self.result_foreign_attempt then
      local foreign_err
      attempted, foreign_err = issue_foreign_attempt(intent, marker, chain.attempt)
      if not attempted then return nil, foreign_err end
    end
    local result, result_err = issue_result_for(
      intent, marker, attempted,
      self.result_foreign_logical and "foreign_logical" or nil)
    if not result then return nil, result_err end
    chain.result = result
    local binding = checkpoint_binding(intent, chain.attempt)
    self.generation = self.generation + 1
    local committed = commit(self, "ACTIVE", {
      intent_id = intent_id, record_id = intent.record_id,
      intent_phase = "RESULT_CHECKPOINTED", proof_digest = result.proof_digest,
      attempt_proof_digest = binding.attempt_proof_digest,
      attempt_generation = binding.attempt_generation,
      request_digest = binding.request_digest,
      operation_type = binding.operation_type,
      operation_hash = binding.operation_hash,
    })
    local descriptor = {
      kind = "RESULT_CHECKPOINTED", intent_id = intent_id,
      record_id = intent.record_id, recovery_phase = "RESULT_CHECKPOINTED",
      capsule_generation = committed.capsule_generation,
      capsule_digest = committed.capsule_digest, proof = result,
      attempt_proof_digest = binding.attempt_proof_digest,
      attempt_generation = binding.attempt_generation,
      request_digest = binding.request_digest,
      operation_type = binding.operation_type,
      operation_hash = binding.operation_hash,
    }
    if type(self.result_descriptor_mutator) == "function" then
      self.result_descriptor_mutator(descriptor)
    end
    return descriptor
  end
  function adapter:checkpoint_transport_closed(_scope, intent_id, _evidence, marker)
    local intent = assert(self.logical[intent_id])
    local chain = assert(self.proofs[intent_id])
    local result = assert(chain.result)
    if self.close_foreign_attempt then
      local attempted, foreign_err = issue_foreign_attempt(intent, marker, chain.attempt)
      if not attempted then return nil, foreign_err end
      result, foreign_err = issue_result_for(
        intent, marker, attempted, "foreign_result")
      if not result then return nil, foreign_err end
    elseif self.close_foreign_result then
      local foreign_err
      result, foreign_err = issue_result_for(
        intent, marker, chain.attempt, "foreign_result")
      if not result then return nil, foreign_err end
    end
    local value = proof_anchor(marker, capsule_proof.TYPE.TRANSPORT_CLOSED)
    value.intent_id = intent_id
    value.record_id = intent.record_id
    value.operation = intent.operation
    value.arguments_digest = result.arguments_digest
    value.previous_proof_digest = result.proof_digest
    value.attempt_proof_digest = result.attempt_proof_digest
    value.result_proof_digest = result.proof_digest
    value.close_generation = result.attempt_generation
    value.request_digest = result.request_digest
    for _, key in ipairs({
      "authentication_proof_digest", "authentication_generation",
      "snapshot_generation", "result_state", "board_revision", "policy_revision",
      "status_generation", "credential_generation", "threshold_mm",
    }) do value[key] = result[key] end
    local closed = assert(issuer:issue_transport_closed(value, result))
    chain.closed = closed
    local binding = checkpoint_binding(intent, chain.attempt)
    self.generation = self.generation + 1
    local committed = commit(self, "ACTIVE", {
      intent_id = intent_id, record_id = intent.record_id,
      intent_phase = "TRANSPORT_CLOSED", proof_digest = closed.proof_digest,
      attempt_proof_digest = binding.attempt_proof_digest,
      result_proof_digest = chain.result.proof_digest,
      attempt_generation = binding.attempt_generation,
      close_generation = binding.attempt_generation,
      request_digest = binding.request_digest,
      operation_type = binding.operation_type,
      operation_hash = binding.operation_hash,
    })
    return {
      kind = "TRANSPORT_CLOSED", intent_id = intent_id,
      record_id = intent.record_id, recovery_phase = "TRANSPORT_CLOSED",
      capsule_generation = committed.capsule_generation,
      capsule_digest = committed.capsule_digest, proof = closed,
      attempt_proof_digest = binding.attempt_proof_digest,
      attempt_generation = binding.attempt_generation,
      request_digest = binding.request_digest,
      operation_type = binding.operation_type,
      operation_hash = binding.operation_hash,
    }
  end
  function adapter:quarantine(_scope, marker)
    self.generation = self.generation + 1
    local value = commit(self, "ACTIVE", {quarantined = true})
    return {
      board_id = marker.board_id,
      parent_id = marker.parent_id,
      lifecycle_state = "ACTIVE",
      quarantined = true,
      capsule_generation = value.capsule_generation,
      capsule_digest = value.capsule_digest,
    }
  end
  function adapter:begin_purge(_scope, marker)
    log[#log + 1] = "capsule.begin"
    self.generation = self.generation + 1
    local value = commit(self, "STOPPING")
    return {
      board_id = marker.board_id,
      parent_id = marker.parent_id,
      lifecycle_state = "STOPPING",
      capsule_generation = value.capsule_generation,
      capsule_digest = value.capsule_digest,
    }
  end
  function adapter:finish_purge(_scope, _marker)
    log[#log + 1] = "capsule.finish"
    local index = assert(capsule_schema.index_genesis({
      [board_id] = {
        board_id = board_id, parent_id = parent_id,
        capsule_generation = tostring(self.generation + 1),
        capsule_digest = commit_digest(self.generation + 2000),
        state = "PURGED", migration_phase = "QUARANTINED",
      },
    }))
    self.terminal = assert(capsule_terminal.make(index, board_id))
    return self.terminal
  end
  function adapter:read_committed(_scope, request)
    self.last_read_request = assert(canonical.snapshot(request))
    return self.committed
  end
  function adapter:read_terminal()
    return self.terminal
  end
  return adapter
end

local function new_runtime(options)
  options = options or {}
  local log = options.log or {}
  local thread = options.thread or fake_thread(log)
  local capsule = options.capsule
      or mutable_capsule(PARENT, BOARD, log, options.initial_capsule)
  local transport = fill_transport(options.transport or {})
  local children = options.children or {
    reconcile = function() return true end,
    purge = function() return true end,
  }
  if children.reconcile == nil then
    function children.reconcile() return true end
  end
  local expected_board_id = options.expected_board_id
  if expected_board_id == nil then expected_board_id = BOARD end
  if expected_board_id == false then expected_board_id = nil end
  local factory = {}
  function factory.create(_, parent_id)
    assert(parent_id == PARENT)
    return {
      expected_board_id = expected_board_id,
      thread = thread,
      transport = transport,
      capsule = capsule,
      children = children,
      on_error = options.on_error,
    }
  end
  local owner = assert(board_runtime.for_driver({}, {
    adapter_factory = factory,
    child_baseline = {queue_offline = function() return true end},
    verify_board_binding = function(_context, board_id, proof)
      return board_id == BOARD and proof == PROOF
    end,
  }))
  local context = assert(owner:parent_init(PARENT, {}))
  return owner, context, thread, capsule, transport, log
end

test("typed ingress copies payload, queues first, and drops old bindings", function()
  local log = {}
  local markers = {}
  local starts = 0
  local delivered = {}
  local transport = {}
  function transport.start(_, scope)
    starts = starts + 1
    assert(scope:bind_transport("session-" .. starts, "socket-" .. starts))
    markers[starts] = assert(scope:capture_transport_marker())
    return true
  end
  function transport.handle_event(_, _, kind, payload)
    delivered[#delivered + 1] = kind .. ":" .. payload.nested.value
    payload.nested.value = "adapter-mutated-copy"
    return true
  end
  function transport.stop() return true end
  local owner, context, thread = new_runtime({log = log, transport = transport})
  thread:run_all()

  local source = {nested = {value = "original"}}
  assert(owner:post_transport_event(PARENT, markers[1], "TIMER_FIRED", source))
  equal(#delivered, 0)
  source.nested.value = "caller-mutated"
  thread:run_all()
  equal(delivered[1], "TIMER_FIRED:original")
  equal(source.nested.value, "caller-mutated")

  assert(context:stop()); thread:run_all()
  assert(context:start()); thread:run_all()
  assert(markers[2])
  assert(owner:post_transport_event(
    PARENT, markers[1], "TIMER_FIRED", {nested = {value = "stale"}}))
  assert(owner:post_transport_event(
    PARENT, markers[2], "TIMER_FIRED", {nested = {value = "current"}}))
  thread:run_all()
  equal(#delivered, 2)
  equal(delivered[2], "TIMER_FIRED:current")
  equal(context._runtime.stale_transport_events, 1)
end)

test("typed ingress rejects unknown, cyclic, and oversized payloads", function()
  local marker
  local delivered = 0
  local transport = {}
  function transport.start(_, scope)
    assert(scope:bind_transport("bounded-session", "bounded-socket"))
    marker = assert(scope:capture_transport_marker())
    return true
  end
  function transport.handle_event()
    delivered = delivered + 1
    return true
  end
  local owner, context, thread = new_runtime({transport = transport})
  thread:run_all()
  local value, err = owner:post_transport_event(PARENT, marker, "unknown", {})
  assert(value == nil); equal(err, "invalid_transport_event_kind")
  local cyclic = {}
  cyclic.self = cyclic
  value, err = owner:post_transport_event(PARENT, marker, "TIMER_FIRED", cyclic)
  assert(value == nil); equal(err, "cyclic_table")
  local oversized = {}
  for index = 1, 400 do oversized[index] = true end
  value, err = owner:post_transport_event(PARENT, marker, "TIMER_FIRED", oversized)
  assert(value == nil); equal(err, "table_too_large")
  for index = 1, 32 do
    assert(owner:post_transport_event(PARENT, marker, "TIMER_FIRED", {index = index}))
  end
  value, err = owner:post_transport_event(PARENT, marker, "TIMER_FIRED", {index = 33})
  assert(value == nil); equal(err, "transport_event_capacity_reached")
  assert(context:purge("parent_removed"))
  value, err = owner:post_transport_event(PARENT, marker, "TIMER_FIRED", {index = 34})
  assert(value == nil); equal(err, "board_context_stopping")
  thread:run_all()
  equal(context._runtime.pending_transport_events, 0)
  equal(context._runtime.phase_state.name, "PURGED")
  equal(delivered, 0)
end)

test("typed snapshot wrapper budget admits protocol maximum with bounded overhead", function()
  local marker
  local delivered = 0
  local transport = {}
  function transport.start(_, scope)
    assert(scope:bind_transport("snapshot-budget-session", "snapshot-budget-socket"))
    marker = assert(scope:capture_transport_marker())
    return true
  end
  function transport.handle_event()
    delivered = delivered + 1
    return true
  end
  local owner, _, thread = new_runtime({transport = transport})
  thread:run_all()

  -- Protocol minor 1 permits at most 320 frame nodes. The typed evidence adds
  -- exactly the outer payload table and its digest value: 322 nodes total.
  local frame = {}
  for index = 1, 319 do frame[index] = true end
  assert(owner:post_transport_event(PARENT, marker, "SNAPSHOT_RECEIVED", {
    snapshot = frame,
    snapshot_envelope_digest = string.rep("a", 64),
  }))
  thread:run_all()
  equal(delivered, 1)

  local oversized_frame = {}
  for index = 1, 382 do oversized_frame[index] = true end
  local value, err = owner:post_transport_event(
    PARENT, marker, "SNAPSHOT_RECEIVED", {
      snapshot = oversized_frame,
      snapshot_envelope_digest = string.rep("b", 64),
    })
  assert(value == nil); equal(err, "table_too_large")

  local deepest = {}
  local cursor = deepest
  for _ = 1, 8 do cursor.next = {}; cursor = cursor.next end
  assert(owner:post_transport_event(PARENT, marker, "SNAPSHOT_RECEIVED", {
    snapshot = deepest,
    snapshot_envelope_digest = string.rep("c", 64),
  }))

  local too_deep = {}
  cursor = too_deep
  for _ = 1, 10 do cursor.next = {}; cursor = cursor.next end
  value, err = owner:post_transport_event(PARENT, marker, "SNAPSHOT_RECEIVED", {
    snapshot = too_deep,
    snapshot_envelope_digest = string.rep("d", 64),
  })
  assert(value == nil); equal(err, "table_too_deep")
end)

test("attempt proof is durable before one generation-bound write", function()
  local log = {}
  local captured_marker
  local captured_payload
  local writes = 0
  local ready_hints = 0
  local transport = {}
  function transport.start() return true end
  function transport.observe_candidate(self, scope, candidate)
    if scope:phase() == "READY" then
      ready_hints = ready_hints + 1
      candidate.host = "adapter-mutated-hint"
      return true
    end
    self.verified_socket = self.verified_socket or {}
    candidate.tls_leaf_sha256 = TLS_LEAF_SHA256
    assert(scope:track_socket(self.verified_socket))
    assert(scope:bind_verified_board(
      candidate.board_id, PROOF, self.verified_socket, candidate))
    assert(scope:transition("CONNECTING"))
    assert(scope:bind_transport(BOARD_B, "write-socket"))
    local marker = assert(scope:capture_transport_marker())
    assert(scope:prepare_hello({
      message_id = PARENT, session_nonce = BOARD_B,
      sent_at_ms = "1", expires_at_ms = "2",
      socket_marker = "write-socket",
      transport_generation = marker.transport_generation,
      tls_leaf_sha256 = TLS_LEAF_SHA256,
    }))
    assert(scope:transition("HELLO_SENT"))
    return true
  end
  function transport.refresh(_, scope)
    if scope:phase() == "READY" then return true end
    log[#log + 1] = "snapshot.ready"
    assert(scope:board_authenticated({hello = "authenticated"}))
    return scope:snapshot_applied({snapshot = "adjacent"})
  end
  function transport.submit_exact(_, scope, intent, marker)
    captured_marker = marker
    captured_payload = intent
    log[#log + 1] = "write.gate"
    assert(scope:application_write_allowed(marker))
    log[#log + 1] = "socket.write:" .. marker.intent_id
    writes = writes + 1
    return true
  end
  local _, context, thread = new_runtime({log = log, transport = transport})
  thread:run_all()
  assert(context:observeCandidate({
    board_id = BOARD, host = "192.0.2.50", port = 51837,
  }))
  thread:run_all()
  local intent = logical_intent()
  intent.board_id = BOARD
  assert(context:submitIntent(intent))
  assert(context:refresh())
  thread:run_all()

  local flattened = table.concat(log, ",")
  local attempt_at = assert(string.find(flattened, "capsule.attempt:", 1, true))
  local gate_at = assert(string.find(flattened, "write.gate", 1, true))
  local write_at = assert(string.find(flattened, "socket.write:", 1, true))
  assert(attempt_at < gate_at and gate_at < write_at)
  equal(writes, 1)
  equal(captured_marker.actor_generation, context._runtime.phase_state.generation)
  equal(captured_marker.verified_board_id, BOARD)
  equal(captured_marker.intent_id, intent.intent_id)
  assert(#captured_marker.capsule_digest == 64)
  assert(#captured_marker.attempt_proof_digest == 64)
  equal(captured_marker.session_binding, BOARD_B)
  equal(captured_marker.socket_marker, "write-socket")
  assert(type(captured_payload) == "string")
  equal(sha256.hex(captured_payload), captured_marker.request_digest)
  assert(captured_marker.operation_hash ~= nil)
  assert(captured_marker.request_digest ~= nil)
  equal(captured_marker.attempt_generation, "1")
  assert(context._runtime.intents[intent.intent_id].payload.board_id == nil)
  assert(context._capsule.last_enqueued.board_id == nil)
  assert(context._runtime.intents[intent.intent_id].payload.arguments.adapter_mutation == nil)
  assert(context._runtime.intents[intent.intent_id].payload.arguments.transport_mutation == nil)

  assert(context:refresh()); thread:run_all()
  equal(writes, 1)
  local later_hint = {
    board_id = BOARD, host = "192.0.2.51", port = 51837,
  }
  assert(context:observeCandidate(later_hint))
  later_hint.host = "caller-mutated-hint"
  thread:run_all()
  equal(ready_hints, 1)
  assert(context._runtime.phase_state.name == "READY",
    tostring(context._transport.last_error or context._runtime.phase_state.name))
  equal(context._runtime.session_binding, BOARD_B)
end)

test("capsule restart restores live intents in durable total order", function()
  local ids = {
    "40000000-0000-4000-8000-000000000003",
    "40000000-0000-4000-8000-000000000001",
    "40000000-0000-4000-8000-000000000002",
  }
  local records = {
    "50000000-0000-4000-8000-000000000001",
    "50000000-0000-4000-8000-000000000002",
    "50000000-0000-4000-8000-000000000003",
  }
  local orders = {"10", "2", "2"}
  local body = capsule_schema.new_body(BOARD)
  for index, record_id in ipairs(records) do
    body.records[record_id] = {
      record_id = record_id,
      authorization_status = "pending",
      status_generation = "0",
      credential_generation = "0",
      board_revision = "0",
      policy_revision = "0",
    }
    body.intents[ids[index]] = assert(capsule_schema.new_intent(
      ids[index], record_id, "approve", {}, orders[index],
      "registration.decision", string.rep("A", 42) .. "E"
    ))
  end
  local initial = assert(capsule_schema.genesis(BOARD, PARENT, body))
  local failures = {}
  local _, context, thread, capsule = new_runtime({
    initial_capsule = initial,
    on_error = function(code) failures[#failures + 1] = code end,
  })
  thread:run_all()
  equal(table.concat(context._runtime.intent_order, ","),
    table.concat({ids[2], ids[3], ids[1]}, ","))
  for index, record_id in ipairs(records) do
    equal(context._runtime.live_intent_by_record[record_id], ids[index])
  end
  assert(context:submitIntent(logical_intent(ids[2], records[2], 2)))
  thread:run_all()
  equal(capsule.generation, 0)
  local changed = logical_intent(ids[2], records[2], 2)
  changed.arguments = {changed = true}
  assert(context:submitIntent(changed)); thread:run_all()
  equal(failures[1], "logical_intent_id_collision")
  equal(context._runtime.phase_state.name, "BACKOFF")
end)

test("typed ATTEMPT restart keeps routing metadata out of logical identity", function()
  local intent_id = "60000000-0000-4000-8000-000000000001"
  local record_id = "60000000-0000-4000-8000-000000000002"
  local failures = {}
  local initial = typed_attempt_capsule(intent_id, record_id)
  local credential_material = initial.body.controller.credential_material
  local proof_mac = initial.body.intents[intent_id].proof.authority_mac
  local _, context, thread, capsule = new_runtime({
    initial_capsule = initial,
    on_error = function(code) failures[#failures + 1] = code end,
  })
  thread:run_all()
  assert_capsule_authority_scrubbed(context, credential_material, proof_mac)
  local restored = context._runtime.intents[intent_id]
  equal(restored.recovery_phase, "ATTEMPT_UNCERTAIN")
  assert(restored.payload.operation_type == nil)
  assert(restored.payload.operation_hash == nil)
  assert(restored.payload.proof == nil)
  assert(restored.payload.recovery_phase == nil)
  assert(restored.payload.board_id == nil)

  local original = logical_intent(intent_id, record_id, 1)
  original.board_id = BOARD
  assert(context:submitIntent(original)); thread:run_all()
  equal(capsule.generation, tonumber(initial.generation))
  local changed = logical_intent(intent_id, record_id, 1)
  changed.arguments = {changed = true}
  assert(context:submitIntent(changed)); thread:run_all()
  equal(failures[1], "logical_intent_id_collision")
end)

test("RESULT and TRANSPORT_CLOSED restart restore durable request chain", function()
  for _, phase in ipairs({
      capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED,
      capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED,
    }) do
    local intent_id = phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED
        and "60500000-0000-4000-8000-000000000001"
        or "60500000-0000-4000-8000-000000000002"
    local record_id = phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED
        and "60600000-0000-4000-8000-000000000001"
        or "60600000-0000-4000-8000-000000000002"
    local initial = typed_recovery_capsule(intent_id, record_id, phase)
    local proof = initial.body.intents[intent_id].proof
    local _, context, thread = new_runtime({initial_capsule = initial})
    thread:run_all()
    local restored = assert(context._runtime.intents[intent_id])
    equal(restored.recovery_phase, phase)
    equal(restored.request_digest, proof.request_digest)
    equal(restored.attempt_generation,
      proof.attempt_generation or proof.close_generation)
    equal(restored.attempt_proof_digest, proof.attempt_proof_digest)
    if phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED then
      equal(restored.result_proof_digest, proof.proof_digest)
      assert(restored.transport_close_proof_digest == nil)
    else
      equal(restored.result_proof_digest, proof.result_proof_digest)
      equal(restored.transport_close_proof_digest, proof.proof_digest)
    end
  end
end)

test("QUARANTINED restore scrubs capsule authority and keeps logical intent", function()
  local intent_id = "61000000-0000-4000-8000-000000000001"
  local record_id = "61000000-0000-4000-8000-000000000002"
  local active, validator = typed_attempt_capsule(intent_id, record_id)
  local credential_material = active.body.controller.credential_material
  local proof_mac = active.body.intents[intent_id].proof.authority_mac
  local body = assert(canonical.snapshot(active.body))
  body.migration = {
    phase = capsule_schema.MIGRATION_PHASE.QUARANTINED,
    reason_code = "secret_retention_test",
  }
  local quarantined = assert(capsule_schema.successor(active, body, validator))
  local _, context, thread = new_runtime({initial_capsule = quarantined})
  thread:run_all()

  equal(context._runtime.phase_state.name, "IDENTITY_COLLISION")
  assert(context._runtime.quarantine_complete)
  assert_capsule_authority_scrubbed(context, credential_material, proof_mac)
  local restored = assert(context._runtime.intents[intent_id])
  equal(restored.payload.intent_id, intent_id)
  equal(restored.payload.record_id, record_id)
  equal(restored.payload.operation, "approve")
  assert(restored.payload.proof == nil)
end)

test("STOPPING and PURGED restore paths never retain capsule authority", function()
  local intent_id = "62000000-0000-4000-8000-000000000001"
  local record_id = "62000000-0000-4000-8000-000000000002"
  local active, validator = typed_attempt_capsule(intent_id, record_id)
  local credential_material = active.body.controller.credential_material
  local proof_mac = active.body.intents[intent_id].proof.authority_mac
  local stopping_body = assert(capsule_schema.stopping_body(active.body))
  local stopping = assert(capsule_schema.successor(active, stopping_body, validator))

  local cleanup_allowed = false
  local children = {}
  function children.purge() return cleanup_allowed end
  local _, stopping_context, stopping_thread = new_runtime({
    initial_capsule = stopping,
    children = children,
  })
  stopping_thread:run_all()
  equal(stopping_context._runtime.phase_state.name, "STOPPING")
  assert_capsule_authority_scrubbed(
    stopping_context, credential_material, proof_mac)

  cleanup_allowed = true
  assert(stopping_context:purge("parent_removed"))
  stopping_thread:run_all()
  equal(stopping_context._runtime.phase_state.name, "PURGED")
  assert_capsule_authority_scrubbed(
    stopping_context, credential_material, proof_mac)

  local purged_body = assert(capsule_schema.purged_body(stopping.body))
  local purged = assert(capsule_schema.successor(stopping, purged_body, validator))
  local _, purged_context, purged_thread, purged_adapter = new_runtime({
    initial_capsule = purged,
  })
  local terminal_index = assert(capsule_schema.index_genesis({
    [BOARD] = {
      board_id = BOARD, parent_id = PARENT,
      capsule_generation = purged.generation, capsule_digest = purged.digest,
      state = "PURGED", migration_phase = "QUARANTINED",
    },
  }))
  purged_adapter.terminal = assert(capsule_terminal.make(terminal_index, BOARD))
  purged_thread:run_all()
  equal(purged_context._runtime.phase_state.name, "PURGED")
  assert_capsule_authority_scrubbed(
    purged_context, credential_material, proof_mac)
end)

test("attempt write is blocked when committed readback is stale", function()
  local writes = 0
  local failures = {}
  local transport = {}
  function transport.observe_candidate(self, scope, candidate)
    self.verified_socket = self.verified_socket or {}
    candidate.tls_leaf_sha256 = TLS_LEAF_SHA256
    assert(scope:track_socket(self.verified_socket))
    assert(scope:bind_verified_board(
      candidate.board_id, PROOF, self.verified_socket, candidate))
    assert(scope:transition("CONNECTING"))
    assert(scope:bind_transport(BOARD_B, "readback-socket"))
    local marker = assert(scope:capture_transport_marker())
    assert(scope:prepare_hello({
      message_id = PARENT, session_nonce = BOARD_B,
      sent_at_ms = "1", expires_at_ms = "2",
      socket_marker = "readback-socket",
      transport_generation = marker.transport_generation,
      tls_leaf_sha256 = TLS_LEAF_SHA256,
    }))
    assert(scope:transition("HELLO_SENT"))
    return true
  end
  function transport.refresh(_, scope)
    assert(scope:board_authenticated({hello = "authenticated"}))
    return scope:snapshot_applied({snapshot = "adjacent"})
  end
  function transport.submit_exact(_, scope, _, marker)
    writes = writes + 1
    return scope:application_write_allowed(marker)
  end
  local _, context, thread, capsule = new_runtime({
    transport = transport,
    on_error = function(code)
      failures[#failures + 1] = code
      transport.last_error = code
    end,
  })
  thread:run_all()
  local original_read = capsule.read_committed
  local first_readback
  local reads = 0
  function capsule:read_committed(scope, expected)
    reads = reads + 1
    local value = original_read(self, scope, expected)
    if reads == 1 then first_readback = value; return value end
    return first_readback
  end
  assert(context:observeCandidate({
    board_id = BOARD, host = "192.0.2.70", port = 51837,
  }))
  thread:run_all()
  assert(context:submitIntent(logical_intent()))
  assert(context:refresh())
  thread:run_all()
  equal(writes, 0)
  equal(failures[1], "capsule_commit_readback_mismatch")
  equal(context._runtime.phase_state.name, "BACKOFF")
end)

test("one live intent per record and eight per board reject locally", function()
  local failures = {}
  local _, context, thread, capsule = new_runtime({
    on_error = function(code) failures[#failures + 1] = code end,
  })
  thread:run_all()
  local first_record = uuid()
  assert(context:submitIntent(logical_intent(uuid(), first_record, 1)))
  assert(context:submitIntent(logical_intent(uuid(), first_record, 2)))
  thread:run_all()
  equal(failures[1], "logical_intent_record_busy")
  equal(#context._runtime.intent_order, 1)
  equal(context._runtime.phase_state.name, "OFFLINE")

  for order = 2, 8 do
    assert(context:submitIntent(logical_intent(uuid(), uuid(), order)))
  end
  thread:run_all()
  equal(#context._runtime.intent_order, 8)
  assert(context:submitIntent(logical_intent(uuid(), uuid(), 9)))
  thread:run_all()
  equal(failures[2], "logical_intent_capacity_reached")
  equal(#context._runtime.intent_order, 8)
  local persisted = 0
  for _ in pairs(capsule.records) do persisted = persisted + 1 end
  equal(persisted, 8)
  equal(context._runtime.phase_state.name, "OFFLINE")
end)

test("durable STOPPING precedes handles and child cascade precedes terminal", function()
  local log = {}
  local timer = {}
  local socket = {}
  local transport = {}
  function transport.start(_, scope)
    assert(scope:track_timer(timer))
    assert(scope:track_socket(socket))
    return true
  end
  function transport.close_socket()
    log[#log + 1] = "socket.close"
    return true
  end
  function transport.stop()
    log[#log + 1] = "transport.stop"
    return true
  end
  local children = {}
  function children.purge()
    log[#log + 1] = "children.purge"
    return true
  end
  local _, context, thread = new_runtime({
    log = log,
    thread = fake_thread(log),
    transport = transport,
    children = children,
  })
  thread:run_all()
  assert(context:purge("parent_removed")); thread:run_all()
  equal(context._runtime.phase_state.name, "PURGED")

  local positions = {}
  for index, item in ipairs(log) do positions[item] = positions[item] or index end
  assert(positions["capsule.begin"] < positions["timer.cancel"])
  assert(positions["socket.unregister"] == nil)
  assert(positions["capsule.begin"] < positions["socket.close"])
  assert(positions["capsule.begin"] < positions["children.purge"])
  assert(positions["children.purge"] < positions["capsule.finish"])
end)

test("restart from durable STOPPING resumes cleanup without a second begin", function()
  local active = assert(capsule_schema.genesis(
    BOARD, PARENT, capsule_schema.new_body(BOARD)))
  local stopping = assert(capsule_schema.successor(
    active, assert(capsule_schema.stopping_body(active.body))))
  local log = {}
  local children = {}
  function children.purge()
    log[#log + 1] = "children.resume"
    return true
  end
  local transport = {}
  function transport.stop()
    log[#log + 1] = "transport.resume"
    return true
  end
  local _, context, thread = new_runtime({
    log = log,
    initial_capsule = stopping,
    transport = transport,
    children = children,
  })
  thread:run_all()
  equal(context._runtime.phase_state.name, "PURGED")
  local flattened = table.concat(log, ",")
  assert(not string.find(flattened, "capsule.begin", 1, true))
  local child_at = assert(string.find(flattened, "children.resume", 1, true))
  local finish_at = assert(string.find(flattened, "capsule.finish", 1, true))
  assert(child_at < finish_at)
end)

local function purged_capsule()
  local active = assert(capsule_schema.genesis(
    BOARD, PARENT, capsule_schema.new_body(BOARD)))
  local stopping = assert(capsule_schema.successor(
    active, assert(capsule_schema.stopping_body(active.body))))
  return assert(capsule_schema.successor(
    stopping, assert(capsule_schema.purged_body(stopping.body))))
end

local function terminal_record(actor_generation)
  local index = assert(capsule_schema.index_genesis({
    [BOARD] = {
      board_id = BOARD, parent_id = PARENT,
      capsule_generation = tostring(actor_generation or 7),
      capsule_digest = string.rep("d", 64), state = "PURGED",
      migration_phase = "QUARANTINED",
    },
  }))
  return assert(capsule_terminal.make(index, BOARD))
end

test("PURGED capsule recovers only through fresh terminal readback", function()
  local owner, context, thread, capsule = new_runtime({
    initial_capsule = purged_capsule(),
  })
  capsule.terminal = terminal_record()
  thread:run_all()
  equal(context._runtime.phase_state.name, "PURGED")
  assert(context._runtime.registry_removed)
  assert(context._runtime.owner_cleanup_complete)
  assert(owner:context_for_parent(PARENT) == nil)
end)

test("terminal-only recovery closes finish-commit crash window", function()
  local owner, context, thread, capsule = new_runtime()
  capsule.terminal = terminal_record(9)
  function capsule:inspect_and_recover()
    return {kind = "PURGED", terminal = self.terminal}
  end
  thread:run_all()
  equal(context._runtime.phase_state.name, "PURGED")
  assert(owner:context_for_parent(PARENT) == nil)
end)

test("invalid terminal outcome is quarantined and never treated as fresh or purge", function()
  local candidate_calls = 0
  local transport = {}
  function transport.observe_candidate()
    candidate_calls = candidate_calls + 1
    return true
  end
  local owner, context, thread, capsule = new_runtime({
    initial_capsule = purged_capsule(),
    transport = transport,
  })
  local invalid = terminal_record()
  invalid.latch_digest = "not-a-digest"
  capsule.terminal = invalid
  thread:run_all()
  equal(context._runtime.phase_state.name, "IDENTITY_COLLISION")
  assert(context._runtime.quarantine_complete)
  equal(owner:context_for_parent(PARENT), context)
  assert(not context._runtime.registry_removed)
  assert(context:observeCandidate({
    board_id = BOARD, host = "192.0.2.90", port = 51837,
  }))
  assert(context:submitIntent(logical_intent()))
  assert(context:refresh())
  thread:run_all()
  equal(candidate_calls, 0)
  assert(owner:terminal_for_parent(PARENT) == nil)
end)

test("terminal recovery cannot remove an ABA owner replacement", function()
  local owner, context, thread, capsule = new_runtime({
    initial_capsule = purged_capsule(),
  })
  capsule.terminal = terminal_record(11)
  local replacement = {}
  owner._contexts[PARENT] = replacement
  thread:run_all()
  equal(context._runtime.phase_state.name, "PURGED")
  assert(context._runtime.registry_removed)
  assert(not context._runtime.owner_cleanup_complete)
  equal(owner._contexts[PARENT], replacement)
end)

test("public events queued behind invalidating stop are discarded", function()
  local refreshes = 0
  local transport = {}
  function transport.start() return true end
  function transport.observe_candidate(_, scope)
    assert(scope:transition("CONNECTING"))
    return true
  end
  function transport.refresh()
    refreshes = refreshes + 1
    return true
  end
  function transport.stop() return true end
  local _, context, thread = new_runtime({transport = transport})
  thread:run_all()
  assert(context:observeCandidate({
    board_id = BOARD, host = "192.0.2.60", port = 51837,
  }))
  thread:run_all()
  equal(context._runtime.phase_state.name, "CONNECTING")
  assert(context:refresh())
  assert(context:stop())
  local accepted, reject_err = context:refresh()
  assert(accepted == nil); equal(reject_err, "board_context_stopping")
  thread:run_all()
  equal(refreshes, 0)
  equal(context._runtime.stale_public_events, 1)
end)

test("start and benign phase transitions do not discard accepted public work", function()
  local _, context, thread, capsule = new_runtime()
  local intent = logical_intent()
  assert(context:observeCandidate({
    board_id = BOARD, host = "192.0.2.80", port = 51837,
  }))
  assert(context:submitIntent(intent))
  assert(context:refresh())
  thread:run_all()
  equal(context._runtime.stale_public_events, 0)
  equal(capsule.records[intent.intent_id], intent.record_id)
  assert(next(context._runtime.candidates) ~= nil)
  equal(context._runtime.phase_state.name, "VERIFYING")
end)

test("deferred routing assertion is checked after start loads capsule authority", function()
  local wrong_failures = {}
  local _, wrong_context, wrong_thread, wrong_capsule = new_runtime({
    expected_board_id = false,
    on_error = function(code) wrong_failures[#wrong_failures + 1] = code end,
  })
  local wrong = logical_intent()
  wrong.board_id = BOARD_B
  assert(wrong_context:submitIntent(wrong))
  wrong_thread:run_all()
  equal(wrong_failures[1], "intent_board_identity_mismatch")
  assert(next(wrong_capsule.records) == nil)

  local log = {}
  local _, right_context, right_thread, right_capsule = new_runtime({
    expected_board_id = false,
    log = log,
  })
  local right = logical_intent()
  right.board_id = BOARD
  assert(right_context:submitIntent(right))
  right_thread:run_all()
  equal(right_capsule.records[right.intent_id], right.record_id)
  local flattened = table.concat(log, ",")
  local load_at = assert(string.find(flattened, "capsule.inspect", 1, true))
  local enqueue_at = assert(string.find(flattened, "capsule.enqueue:", 1, true))
  assert(load_at < enqueue_at)
  assert(right_capsule.last_enqueued.board_id == nil)
end)

test("public queue is bounded and purge bypasses then drains the lane", function()
  local refreshes = 0
  local transport = {}
  function transport.refresh()
    refreshes = refreshes + 1
    return true
  end
  local _, context, thread = new_runtime({transport = transport})
  thread:run_all()
  for _ = 1, 32 do assert(context:refresh()) end
  local queued, queue_err = context:refresh()
  assert(queued == nil); equal(queue_err, "public_event_capacity_reached")
  assert(context:purge("parent_removed"))
  thread:run_all()
  equal(refreshes, 0)
  equal(context._runtime.pending_public_events, 0)
  equal(context._runtime.phase_state.name, "PURGED")
end)

test("fresh absence is claim-required and hostile bootstrap fields quarantine", function()
  local starts = 0
  local failures = {}
  local transport = {start = function() starts = starts + 1; return true end}
  local _, context, thread, capsule = new_runtime({
    transport = transport,
    on_error = function(code) failures[#failures + 1] = code end,
  })
  function capsule.inspect_and_recover()
    return {kind = "FRESH_ABSENT", board_id = BOARD, parent_id = PARENT}
  end
  thread:run_all()
  equal(context._runtime.phase_state.name, "OFFLINE")
  assert(context._runtime.claim_required)
  -- Fresh parents start only the candidate observer.  The claim secret remains
  -- gated until a CA/SAN-verified, QR-pinned TLS leaf reaches the actor.
  equal(starts, 1)
  assert(context:submitIntent(logical_intent())); thread:run_all()
  equal(failures[1], "board_claim_required")
  assert(next(capsule.records) == nil)

  local _, hostile, hostile_thread, hostile_capsule = new_runtime()
  function hostile_capsule.inspect_and_recover()
    return {
      kind = "ACTIVE", board_id = BOARD, parent_id = PARENT,
      capsule_generation = "0", capsule_digest = string.rep("a", 64),
      lifecycle_state = "ACTIVE", migration_phase = "ABSENT", intents = {},
      credential_material = PROOF_MATERIAL,
    }
  end
  hostile_thread:run_all()
  equal(hostile._runtime.phase_state.name, "IDENTITY_COLLISION")
  assert(hostile._runtime.quarantine_complete)
  assert(not contains_value(hostile._runtime, PROOF_MATERIAL))
end)

local function recovery_transport(markers, writes)
  local transport = {session = 0}
  function transport.start() return true end
  function transport.observe_candidate(self, scope, candidate)
    if scope:phase() == "READY" then return true end
    self.session = self.session + 1
    self.active_socket = {}
    candidate.tls_leaf_sha256 = TLS_LEAF_SHA256
    assert(scope:track_socket(self.active_socket))
    assert(scope:bind_verified_board(
      candidate.board_id, PROOF, self.active_socket, candidate))
    assert(scope:transition("CONNECTING"))
    local session_binding = string.rep(
      string.char(65 + self.session), 21) .. "A"
    local socket_marker = "recovery-socket-" .. self.session
    assert(scope:bind_transport(session_binding, socket_marker))
    assert(scope:prepare_hello({
      message_id = PARENT, session_nonce = session_binding,
      sent_at_ms = tostring(self.session),
      expires_at_ms = tostring(self.session + 10),
      socket_marker = socket_marker,
      transport_generation = self.session,
      tls_leaf_sha256 = TLS_LEAF_SHA256,
    }))
    assert(scope:transition("HELLO_SENT"))
    markers[self.session] = assert(scope:capture_transport_marker())
    return true
  end
  function transport.refresh(_, scope)
    if scope:phase() == "READY" then return true end
    assert(scope:board_authenticated({hello = "authenticated"}))
    return scope:snapshot_applied({snapshot = "adjacent"})
  end
  function transport.submit_exact(_, scope, exact_request, marker)
    assert(scope:application_write_allowed(marker))
    equal(sha256.hex(exact_request), marker.request_digest)
    writes[#writes + 1] = marker.request_digest
    return true
  end
  function transport.handle_event(self, scope, kind, payload)
    if kind == "RESULT_RECEIVED" then
      return scope:checkpoint_result(payload.intent_id, {
        message_id = payload.message_id,
        result_payload_digest = payload.result_payload_digest,
      })
    end
    if kind == "TRANSPORT_CLOSED" then
      assert(scope:untrack_socket(self.active_socket))
      self.active_socket = nil
      return scope:checkpoint_transport_closed(payload.intent_id, {
        message_id = payload.message_id,
        close_generation = payload.close_generation,
        request_digest = payload.request_digest,
        close_event_digest = payload.close_event_digest,
      })
    end
    return true
  end
  return transport
end

local function connect_ready(context, thread)
  assert(context:observeCandidate({
    board_id = BOARD, host = "192.0.2.101", port = 51837,
  }))
  thread:run_all()
  assert(context:refresh()); thread:run_all()
  assert(context._runtime.phase_state.name == "READY",
    tostring(context._transport.last_error or context._runtime.phase_state.name))
end

local function result_event(context, intent)
  return {
    intent_id = intent.intent_id,
    message_id = assert(context._runtime.active_message_id),
    result_payload_digest = string.rep("a", 64),
  }
end

local function close_event(context, intent)
  local message_id = assert(context._runtime.active_message_id)
  local in_flight = assert(context._runtime.in_flight_by_message[message_id])
  return {
    intent_id = intent.intent_id,
    message_id = message_id,
    close_generation = in_flight.attempt_generation,
    request_digest = in_flight.request_digest,
    close_event_digest = assert(canonical.digest({
      kind = "TRANSPORT_CLOSED", board_id = BOARD, parent_id = PARENT,
      session_binding = in_flight.session_binding,
      socket_marker = in_flight.socket_marker,
      transport_generation = in_flight.transport_generation,
      message_id = message_id, intent_id = intent.intent_id,
      record_id = intent.record_id,
      attempt_generation = in_flight.attempt_generation,
      request_digest = in_flight.request_digest,
    })),
  }
end

test("prepared request type is bound to the logical operation", function()
  local markers, failures, writes = {}, {}, {}
  local transport = recovery_transport(markers, writes)
  function transport.propose_request(_, _scope, intent)
    return {
      kind = "REQUEST_PROPOSAL", intent_id = intent.intent_id,
      record_id = intent.record_id, message_id = intent.intent_id,
      sent_at_ms = "1", expires_at_ms = "2", sequence = "1",
    }
  end
  local _, context, thread = new_runtime({
    transport = transport,
    on_error = function(code) failures[#failures + 1] = code end,
  })
  thread:run_all()
  connect_ready(context, thread)
  assert(context:submitIntent(logical_intent())); thread:run_all()
  equal(failures[1], "invalid_request_proposal")
  equal(#writes, 0)
end)

test("result close and fresh snapshot confirmation follow every durable phase", function()
  local markers, writes = {}, {}
  local transport = recovery_transport(markers, writes)
  local owner, context, thread, capsule = new_runtime({
    transport = transport,
    on_error = function(code) transport.last_error = code end,
  })
  thread:run_all()
  connect_ready(context, thread)
  local intent = logical_intent()
  assert(context:submitIntent(intent)); thread:run_all()
  equal(context._runtime.intents[intent.intent_id].recovery_phase, "ATTEMPT_UNCERTAIN")
  equal(#writes, 1)

  assert(owner:post_transport_event(
    PARENT, markers[1], "RESULT_RECEIVED", result_event(context, intent)))
  thread:run_all()
  local checkpointed = assert(context._runtime.intents[intent.intent_id])
  equal(checkpointed.recovery_phase, "RESULT_CHECKPOINTED")
  equal(capsule.last_read_request.proof_digest, checkpointed.proof_digest)
  equal(capsule.last_read_request.attempt_proof_digest,
    checkpointed.attempt_proof_digest)
  equal(capsule.last_read_request.attempt_generation,
    checkpointed.attempt_generation)
  equal(capsule.last_read_request.request_digest, checkpointed.request_digest)
  equal(capsule.last_read_request.operation_hash, checkpointed.operation_hash)
  assert(owner:post_transport_event(
    PARENT, markers[1], "TRANSPORT_CLOSED", close_event(context, intent)))
  thread:run_all()
  local closed = assert(context._runtime.intents[intent.intent_id])
  equal(closed.recovery_phase, "TRANSPORT_CLOSED")
  equal(capsule.last_read_request.proof_digest, closed.proof_digest)
  equal(capsule.last_read_request.attempt_proof_digest,
    closed.attempt_proof_digest)
  equal(capsule.last_read_request.result_proof_digest,
    closed.result_proof_digest)
  equal(capsule.last_read_request.attempt_generation,
    closed.attempt_generation)
  equal(capsule.last_read_request.request_digest, closed.request_digest)
  equal(capsule.last_read_request.operation_hash, closed.operation_hash)

  capsule.confirm_closed = true
  assert(context:stop()); thread:run_all()
  assert(context:start()); thread:run_all()
  connect_ready(context, thread)
  assert(context._runtime.intents[intent.intent_id] == nil)
  equal(#writes, 1)
  local stale = owner:post_transport_event(PARENT, markers[1], "TIMER_FIRED", {})
  assert(stale); thread:run_all()
  assert(context._runtime.stale_transport_events >= 1)
end)

test("result checkpoint rejects foreign proof and typed request bindings", function()
  local descriptor_attacks = {
    attempt_proof_digest = string.rep("f", 64),
    attempt_generation = "2",
    request_digest = string.rep("e", 64),
    operation_type = "threshold.set",
    operation_hash = string.rep("B", 42) .. "E",
  }
  for field, replacement in pairs(descriptor_attacks) do
    local markers, failures = {}, {}
    local transport = recovery_transport(markers, {})
    local owner, context, thread, capsule = new_runtime({
      transport = transport,
      on_error = function(code) failures[#failures + 1] = code end,
    })
    thread:run_all()
    connect_ready(context, thread)
    local intent = logical_intent()
    assert(context:submitIntent(intent)); thread:run_all()
    capsule.result_descriptor_mutator = function(descriptor)
      descriptor[field] = replacement
    end
    assert(owner:post_transport_event(
      PARENT, markers[1], "RESULT_RECEIVED", result_event(context, intent)))
    thread:run_all()
    equal(failures[1], "invalid_intent_checkpoint_descriptor")
    equal(context._runtime.intents[intent.intent_id].recovery_phase,
      "ATTEMPT_UNCERTAIN")
  end

  for flag, expected in pairs({
      result_foreign_logical = "invalid_intent_checkpoint_descriptor",
      result_foreign_attempt = "result_attempt_proof_mismatch",
    }) do
    local markers, failures = {}, {}
    local transport = recovery_transport(markers, {})
    local owner, context, thread, capsule = new_runtime({
      transport = transport,
      on_error = function(code) failures[#failures + 1] = code end,
    })
    thread:run_all()
    connect_ready(context, thread)
    local intent = logical_intent()
    assert(context:submitIntent(intent)); thread:run_all()
    capsule[flag] = true
    assert(owner:post_transport_event(
      PARENT, markers[1], "RESULT_RECEIVED", result_event(context, intent)))
    thread:run_all()
    equal(failures[1], expected)
    equal(context._runtime.intents[intent.intent_id].recovery_phase,
      "ATTEMPT_UNCERTAIN")
  end

  local markers, failures = {}, {}
  local transport = recovery_transport(markers, {})
  local owner, context, thread, capsule = new_runtime({
    transport = transport,
    on_error = function(code) failures[#failures + 1] = code end,
  })
  thread:run_all()
  connect_ready(context, thread)
  local intent = logical_intent()
  assert(context:submitIntent(intent)); thread:run_all()
  context._runtime.intents[intent.intent_id].attempt_generation = "2"
  capsule.result_descriptor_mutator = function(descriptor)
    descriptor.attempt_generation = "2"
  end
  assert(owner:post_transport_event(
    PARENT, markers[1], "RESULT_RECEIVED", result_event(context, intent)))
  thread:run_all()
  equal(failures[1], "in_flight_checkpoint_binding_invalid")
  equal(context._runtime.intents[intent.intent_id].recovery_phase,
    "ATTEMPT_UNCERTAIN")
end)

test("transport close rejects foreign attempt and result proof chains", function()
  for flag, expected in pairs({
      close_foreign_attempt = "transport_close_attempt_proof_mismatch",
      close_foreign_result = "transport_close_result_proof_mismatch",
    }) do
    local markers, failures = {}, {}
    local transport = recovery_transport(markers, {})
    local owner, context, thread, capsule = new_runtime({
      transport = transport,
      on_error = function(code) failures[#failures + 1] = code end,
    })
    thread:run_all()
    connect_ready(context, thread)
    local intent = logical_intent()
    assert(context:submitIntent(intent)); thread:run_all()
    assert(owner:post_transport_event(
      PARENT, markers[1], "RESULT_RECEIVED", result_event(context, intent)))
    thread:run_all()
    equal(context._runtime.intents[intent.intent_id].recovery_phase,
      "RESULT_CHECKPOINTED")
    capsule[flag] = true
    assert(owner:post_transport_event(
      PARENT, markers[1], "TRANSPORT_CLOSED", close_event(context, intent)))
    thread:run_all()
    equal(failures[1], expected)
    equal(context._runtime.intents[intent.intent_id].recovery_phase,
      "RESULT_CHECKPOINTED")
  end
end)

test("notApplied receipt alone authorizes one different new-session request", function()
  local markers, writes = {}, {}
  local transport = recovery_transport(markers, writes)
  local _, context, thread, capsule = new_runtime({
    transport = transport,
    on_error = function(code) transport.last_error = code end,
  })
  thread:run_all()
  connect_ready(context, thread)
  local intent = logical_intent()
  assert(context:submitIntent(intent)); thread:run_all()
  local first_digest = writes[1]
  capsule.receipt_not_applied = true

  assert(context:stop()); thread:run_all()
  assert(context:start()); thread:run_all()
  connect_ready(context, thread)
  local runtime_intent = assert(context._runtime.intents[intent.intent_id])
  equal(runtime_intent.recovery_phase, "ATTEMPT_UNCERTAIN")
  equal(runtime_intent.attempt_generation, "2")
  equal(#writes, 2)
  assert(writes[2] ~= first_digest)
end)

io.write(string.format("Runtime ingress tests passed: %d\n", completed))
