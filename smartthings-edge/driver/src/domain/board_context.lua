local board_identity = require "domain.board_identity"
local board_phase = require "domain.board_phase"
local canonical = require "domain.canonical"
local computation_cache = require "domain.computation_cache"
local metrics = require "runtime_metrics"
local capsule_proof = require "domain.capsule_proof"
local capsule_schema = require "domain.capsule_schema"
local capsule_terminal = require "domain.capsule_terminal"
local sha256 = require "domain.sha256"
local tls_identity_rotation = require "domain.tls_identity_rotation"
local uint = require "domain.uint"
local floor = math.floor

local board_context = {}

-- Construction dependencies are deliberately instance scoped:
--   thread: queue_event/cancel_timer/unregister_socket
--   transport: start/observe_candidate/refresh/propose_request/submit_exact/
--              handle_event/stop/close_socket
--   capsule: inspect_and_recover/enqueue_intent/prepare_hello/prepare_attempt/
--            authenticate_board/apply_snapshot/checkpoint_result/
--            checkpoint_transport_closed/quarantine/begin_purge/finish_purge/
--            verify_checkpoint/read_committed/read_terminal
--   children: purge
-- Adapter callbacks execute only while the parent actor is dispatching and must
-- return a truthy value. A transport submit callback receives a generation marker
-- and must call scope:application_write_allowed(marker) immediately before write.
-- Capsule mutation callbacks return readback-verified, forward generation/digest
-- descriptors. prepare_attempt additionally proves ATTEMPT_UNCERTAIN and binds
-- the proof to the current session; begin_purge and finish_purge are the durable
-- STOPPING and terminal halves of deletion. Production adapters are wired later.

local Context = {}
Context.__index = Context

local Scope = {}
Scope.__index = Scope

local next_incarnation = 0

-- Protocol frames remain semantically capped at depth 8 / 320 nodes. Actor
-- evidence wraps a validated frame with a digest and event descriptor, so the
-- bounded transport copy needs a small, fixed wrapper allowance.
local MAX_COPY_DEPTH = 10
local MAX_COPY_NODES = 384
local MAX_STRING_BYTES = 4096
local MAX_COPY_BYTES = 32768
local MAX_CAPSULE_COPY_DEPTH = 24
local MAX_CAPSULE_COPY_NODES = 2048
local MAX_CAPSULE_COPY_BYTES = 131072
local MAX_PENDING_TRANSPORT_EVENTS = 32
local MAX_PENDING_PUBLIC_EVENTS = 32
local DEFAULT_CANDIDATE_TTL_MS = 60000
local DEFAULT_BACKOFF_MS = 2000
local MAX_BACKOFF_MS = 120000

local TRANSPORT_EVENT = {
  TLS_ESTABLISHED = true,
  CLAIM_RECEIVED = true,
  CONTROL_RESULT_RECEIVED = true,
  BOARD_AUTHENTICATED = true,
  SNAPSHOT_RECEIVED = true,
  REGISTRATION_CONFIGURED = true,
  WIFI_POWER_CONFIGURED = true,
  TELEMETRY_BATCH_CONFIGURED = true,
  RECEIPT_ACKNOWLEDGED = true,
  TELEMETRY_RECEIVED = true,
  HEARTBEAT_RECEIVED = true,
  RESULT_RECEIVED = true,
  ROTATION_RESULT_RECEIVED = true,
  TLS_ROTATION_RESULT_RECEIVED = true,
  TRANSPORT_CLOSED = true,
  TRANSPORT_FAILED = true,
  TIMER_FIRED = true,
}

local LOAD_KIND = {
  ACTIVE = true,
  FRESH_ABSENT = true,
  PURGE_RESUME = true,
  PURGED = true,
  QUARANTINED = true,
  ROLLBACK_DETECTED = true,
}

local ATTEMPTABLE_PHASE = {
  [capsule_schema.INTENT_PHASE.PENDING] = true,
  [capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED] = true,
}

local valid_logical_intent
local schedule_backoff

local ADAPTER_PHASE = {
  [board_phase.NAME.CONNECTING] = true,
  [board_phase.NAME.CLAIMING] = true,
  [board_phase.NAME.HELLO_SENT] = true,
  [board_phase.NAME.AWAITING_SNAPSHOT] = true,
}

local function valid_identifier(value, maximum)
  return type(value) == "string" and #value > 0 and #value <= maximum
end

local function has_methods(value, methods)
  if type(value) ~= "table" then return false end
  for _, method in ipairs(methods) do
    if type(value[method]) ~= "function" then return false end
  end
  return true
end

local function finite_number(value)
  return type(value) == "number" and value == value
      and value ~= math.huge and value ~= -math.huge
end

local digest = canonical.is_digest

local function uint_string(value)
  return uint.valid(value, 20)
end

local function operation_digest(value)
  return type(value) == "string" and #value == 43
      and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
      and string.find("AEIMQUYcgkosw048", string.sub(value, -1), 1, true) ~= nil
end

local function operation_type_for(operation)
  if operation == "setThreshold" then return "threshold.set" end
  if operation == "approve" or operation == "reject" or operation == "revoke"
      or operation == "deleteRegistration" then
    return "registration.decision"
  end
  return nil
end

local function bounded_copy(value, seen, budget, depth)
  budget.count = budget.count + 1
  if budget.count > budget.max_nodes then return nil, "table_too_large" end
  local value_type = type(value)
  if value_type == "nil" or value_type == "boolean" then
    return value
  end
  if value_type == "number" then
    if not finite_number(value) then return nil, "non_finite_number" end
    return value
  end
  if value_type == "string" then
    if #value > budget.max_string_bytes then return nil, "string_too_long" end
    budget.bytes = budget.bytes + #value
    if budget.bytes > budget.max_bytes then return nil, "payload_too_large" end
    return value
  end
  if value_type ~= "table" then return nil, "unsupported_value_type" end
  if depth >= budget.max_depth then return nil, "table_too_deep" end
  if seen[value] then return nil, "cyclic_table" end

  seen[value] = true
  local copy = {}
  for key, item in next, value do
    local key_type = type(key)
    if key_type ~= "string" and key_type ~= "number" then
      seen[value] = nil
      return nil, "unsupported_table_key"
    end
    if key_type == "number" and (not finite_number(key) or key ~= floor(key) or key < 1) then
      seen[value] = nil
      return nil, "unsupported_table_key"
    end
    if key_type == "string" and #key > 128 then
      seen[value] = nil
      return nil, "table_key_too_long"
    end
    if key_type == "string" then
      budget.bytes = budget.bytes + #key
      if budget.bytes > budget.max_bytes then
        seen[value] = nil
        return nil, "payload_too_large"
      end
    end
    local copied, err = bounded_copy(item, seen, budget, depth + 1)
    if err then
      seen[value] = nil
      return nil, err
    end
    copy[key] = copied
  end
  seen[value] = nil
  return copy
end

local function payload_equal(left, right, visited)
  if type(left) ~= type(right) then return false end
  if type(left) ~= "table" then return left == right end
  visited = visited or {}
  if visited[left] then return visited[left] == right end
  visited[left] = right
  for key, value in pairs(left) do
    if not payload_equal(value, right[key], visited) then return false end
  end
  for key in pairs(right) do
    if left[key] == nil then return false end
  end
  return true
end

local function copy_payload(value)
  return bounded_copy(value, {}, {
    count = 0,
    bytes = 0,
    max_depth = MAX_COPY_DEPTH,
    max_nodes = MAX_COPY_NODES,
    max_string_bytes = MAX_STRING_BYTES,
    max_bytes = MAX_COPY_BYTES,
  }, 0)
end

local function copy_capsule(value)
  return bounded_copy(value, {}, {
    count = 0,
    bytes = 0,
    max_depth = MAX_CAPSULE_COPY_DEPTH,
    max_nodes = MAX_CAPSULE_COPY_NODES,
    max_string_bytes = MAX_STRING_BYTES,
    max_bytes = MAX_CAPSULE_COPY_BYTES,
  }, 0)
end

local function logical_projection(intent)
  if type(intent) ~= "table" then return nil, "invalid_logical_intent" end
  local arguments, copy_err = copy_payload(intent.arguments)
  if not arguments then return nil, copy_err end
  local projected = {
    intent_id = intent.intent_id,
    record_id = intent.record_id,
    operation = intent.operation,
    arguments = arguments,
    created_order = intent.created_order,
  }
  return projected
end

local function scrub_table(value, visited)
  if type(value) ~= "table" or visited[value] then return end
  visited[value] = true
  local keys = {}
  for key in pairs(value) do keys[#keys + 1] = key end
  for _, key in ipairs(keys) do
    local item = value[key]
    if type(item) == "table" then scrub_table(item, visited) end
    value[key] = nil
  end
end

local function exact_keys(value, allowed)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if type(key) ~= "string" or allowed[key] ~= true then return false end
  end
  return true
end

local function stable_order(left, right)
  local left_order = left.payload.created_order
  local right_order = right.payload.created_order
  if #left_order ~= #right_order then return #left_order < #right_order end
  return left.payload.intent_id < right.payload.intent_id
end

local function marker_equal(left, right)
  if type(left) ~= "table" or type(right) ~= "table" then return false end
  for _, key in ipairs({
    "context_incarnation", "actor_generation", "verified_board_id", "capsule_generation",
    "capsule_digest", "intent_id", "attempt_proof_digest", "attempt_generation",
    "request_digest", "operation_hash", "message_id", "sequence", "epoch",
    "session_binding", "socket_marker", "transport_generation",
  }) do
    if left[key] ~= right[key] then return false end
  end
  return true
end

local function rotation_marker_equal(left, right)
  if type(left) ~= "table" or type(right) ~= "table" then return false end
  for _, key in ipairs({
    "context_incarnation", "actor_generation", "verified_board_id",
    "capsule_generation", "capsule_digest", "rotation_phase",
    "rotation_id", "rotation_hash", "attempt_generation",
    "request_digest", "message_id", "sequence", "epoch",
    "session_binding", "socket_marker", "transport_generation",
  }) do
    if left[key] ~= right[key] then return false end
  end
  return true
end

local function tls_rotation_marker_equal(left, right)
  if type(left) ~= "table" or type(right) ~= "table" then return false end
  for _, key in ipairs({
    "context_incarnation", "actor_generation", "verified_board_id",
    "tls_leaf_sha256", "capsule_generation", "capsule_digest", "stage",
    "rotation_id", "rotation_hash", "request_digest", "message_id",
    "sequence", "epoch", "session_binding", "socket_marker",
    "transport_generation",
  }) do
    if left[key] ~= right[key] then return false end
  end
  return true
end

local function update_capsule_descriptor(context, value)
  if type(value) ~= "table" or not uint_string(value.capsule_generation)
      or not digest(value.capsule_digest) then
    return nil, "invalid_capsule_commit_descriptor"
  end
  if context._runtime.capsule_generation
      and uint.compare(value.capsule_generation, context._runtime.capsule_generation) <= 0 then
    return nil, "capsule_commit_not_forward"
  end
  context._runtime.capsule_generation = value.capsule_generation
  context._runtime.capsule_digest = value.capsule_digest
  if type(context._runtime.capsule) == "table" then
    scrub_table(context._runtime.capsule, {})
    context._runtime.capsule = nil
  end
  return true
end

local function capsule_descriptor(context)
  if not uint_string(context._runtime.capsule_generation)
      or not digest(context._runtime.capsule_digest) then
    return nil, "capsule_commit_descriptor_unavailable"
  end
  return {
    capsule_generation = context._runtime.capsule_generation,
    capsule_digest = context._runtime.capsule_digest,
  }
end

local safe_adapter_call

local function read_committed(context, descriptor, expected)
  if type(descriptor) ~= "table" or not uint_string(descriptor.capsule_generation)
      or not digest(descriptor.capsule_digest) then
    return nil, "invalid_capsule_commit_descriptor"
  end
  if context._runtime.capsule_generation
      and uint.compare(
        descriptor.capsule_generation, context._runtime.capsule_generation) <= 0 then
    return nil, "capsule_commit_not_forward"
  end
  local request = {
    board_id = context._runtime.capsule_board_id or context._expected_board_id,
    parent_id = context._parent_id,
    capsule_generation = descriptor.capsule_generation,
    capsule_digest = descriptor.capsule_digest,
  }
  for key, value in pairs(expected or {}) do request[key] = value end
  local value, read_err = safe_adapter_call(
    context._capsule, "read_committed", context._scope, assert(copy_payload(request))
  )
  if not value then return nil, read_err or "capsule_commit_readback_failed" end
  local stable, copy_err = copy_payload(value)
  if not stable then return nil, copy_err end
  local allowed = {
    board_id = true,
    parent_id = true,
    capsule_generation = true,
    capsule_digest = true,
    lifecycle_state = true,
    intent_id = true,
    record_id = true,
    intent_phase = true,
    attempt_proof_digest = true,
    proof_digest = true,
    authentication_proof_digest = true,
    snapshot_proof_digest = true,
    result_proof_digest = true,
    transport_close_proof_digest = true,
    request_digest = true,
    operation_hash = true,
    operation_type = true,
    message_id = true,
    sequence = true,
    epoch = true,
    attempt_generation = true,
    close_generation = true,
    migration_phase = true,
    session_binding = true,
    quarantined = true,
    retired_intent_ids = true, receipt_ack = true,
  }
  if not exact_keys(stable, allowed)
      or stable.board_id ~= request.board_id
      or stable.parent_id ~= request.parent_id
      or stable.capsule_generation ~= request.capsule_generation
      or stable.capsule_digest ~= request.capsule_digest
      or (stable.lifecycle_state ~= "ACTIVE" and stable.lifecycle_state ~= "STOPPING") then
    return nil, "capsule_commit_readback_mismatch"
  end
  for key, expected_value in pairs(expected or {}) do
    local matches = type(expected_value) == "table"
        and payload_equal(stable[key], expected_value)
        or stable[key] == expected_value
    if not matches then return nil, "capsule_commit_readback_mismatch" end
  end
  local updated, update_err = update_capsule_descriptor(context, stable)
  if not updated then return nil, update_err end
  return stable
end

local function verify_checkpoint(context, descriptor, expected)
  local verified, verify_err = safe_adapter_call(
    context._capsule, "verify_checkpoint", context._scope,
    assert(copy_capsule(descriptor)), assert(copy_payload(expected)))
  if verified ~= true then
    return nil, verify_err or "capsule_checkpoint_verification_failed"
  end
  return true
end

local function read_hello_committed(context, descriptor, anchor)
  if type(descriptor) ~= "table" or type(anchor) ~= "table" then
    return nil, "invalid_hello_commit_descriptor"
  end
  local relation = uint.compare(
    descriptor.capsule_generation, anchor.capsule_generation)
  if relation == 0 then
    if descriptor.capsule_digest ~= anchor.capsule_digest then
      return nil, "hello_same_generation_digest_mismatch"
    end
  elseif relation == 1 then
    if descriptor.capsule_generation ~= uint.increment(anchor.capsule_generation) then
      return nil, "hello_commit_not_adjacent"
    end
  else
    return nil, "hello_commit_not_same_or_adjacent"
  end
  local readback, read_err = safe_adapter_call(
    context._capsule, "read_committed", context._scope, {
      board_id = context._runtime.capsule_board_id or context._expected_board_id,
      parent_id = context._parent_id,
      capsule_generation = descriptor.capsule_generation,
      capsule_digest = descriptor.capsule_digest,
      lifecycle_state = "ACTIVE",
    })
  if not readback then return nil, read_err or "hello_commit_readback_failed" end
  local stable, copy_err = copy_payload(readback)
  if not stable then return nil, copy_err end
  if not exact_keys(stable, {
      board_id = true, parent_id = true, capsule_generation = true,
      capsule_digest = true, lifecycle_state = true,
    }) or stable.board_id ~= (context._runtime.capsule_board_id
        or context._expected_board_id)
      or stable.parent_id ~= context._parent_id
      or stable.capsule_generation ~= descriptor.capsule_generation
      or stable.capsule_digest ~= descriptor.capsule_digest
      or stable.lifecycle_state ~= "ACTIVE" then
    return nil, "hello_commit_readback_mismatch"
  end
  if relation == 1 then
    local adopted, adopt_err = update_capsule_descriptor(context, stable)
    if not adopted then return nil, adopt_err end
  end
  return stable
end

local function validate_terminal(value, expected_board_id, expected_parent_id)
  local stable, terminal_err = capsule_terminal.validate(
    value, expected_board_id, expected_parent_id)
  if not stable then return nil, terminal_err or "purge_terminal_readback_mismatch" end
  return stable
end

local function read_terminal(context, expected)
  local value, read_err = safe_adapter_call(
    context._capsule, "read_terminal", context._scope, assert(copy_payload(expected))
  )
  if not value then return nil, read_err or "purge_terminal_readback_failed" end
  local stable, terminal_err = validate_terminal(
    value, expected.board_id, expected.parent_id)
  if not stable then return nil, terminal_err end
  for key, expected_value in pairs(expected) do
    if stable[key] ~= expected_value then return nil, "purge_terminal_readback_mismatch" end
  end
  return stable
end

safe_adapter_call = function(adapter, method, ...)
  local callback = adapter and adapter[method]
  if type(callback) ~= "function" then return nil, "adapter_method_missing_" .. method end
  local ok, first, second = pcall(callback, adapter, ...)
  if not ok then return nil, "adapter_failure" end
  if first == nil or first == false then
    return nil, type(second) == "string" and second or "adapter_rejected"
  end
  return first
end

local function phase_name(context)
  return context._runtime.phase_state.name
end

local function actor_now_ms(context)
  local ok, value = pcall(context._now_ms)
  if not ok or not finite_number(value) or value < 0 then
    return nil, "actor_clock_unavailable"
  end
  value = floor(value)
  if value < context._runtime.last_now_ms then value = context._runtime.last_now_ms end
  context._runtime.last_now_ms = value
  return value
end

local function generation(context)
  return context._runtime.phase_state.generation
end

local function invalidate_public_events(context)
  context._runtime.public_epoch = context._runtime.public_epoch + 1
end

local function transition(context, target)
  if phase_name(context) == target then return true end
  local next_state, err = board_phase.transition(context._runtime.phase_state, target)
  if not next_state then return nil, err end
  context._runtime.phase_state = next_state
  return true
end

local function ensure_dispatch(scope)
  if not scope._context._dispatching then
    return nil, "actor_scope_outside_parent_thread"
  end
  return true
end

function Scope:assert_actor()
  return ensure_dispatch(self)
end

function Scope:generation()
  return generation(self._context)
end

function Scope:phase()
  return phase_name(self._context)
end

function Scope:parent_id()
  return self._context._parent_id
end

function Scope:expected_board_id()
  return self._context._expected_board_id
end

function Scope:claim_required()
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  return self._context._runtime.claim_required == true
end

function Scope:capture_generation()
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  return {
    generation = generation(self._context),
    board_id = self._context._runtime.verified_board_id,
  }
end

function Scope:bind_transport(session_binding, socket_marker)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  if not valid_identifier(session_binding, 128) then
    return nil, "invalid_transport_session_binding"
  end
  if not valid_identifier(socket_marker, 128) then
    return nil, "invalid_transport_socket_marker"
  end
  local context = self._context
  if phase_name(context) == board_phase.NAME.STOPPING
      or board_phase.terminal(context._runtime.phase_state) then
    return nil, "board_context_stopping"
  end
  if context._runtime.session_binding ~= nil or context._runtime.socket_marker ~= nil then
    return nil, "transport_already_bound"
  end
  context._runtime.session_binding = session_binding
  context._runtime.socket_marker = socket_marker
  context._runtime.transport_generation = context._runtime.transport_generation + 1
  context._runtime.authentication = nil
  context._runtime.snapshot = nil
  context._runtime.snapshot_ready = false
  context._runtime.active_claim_marker = nil
  context._runtime.claim_gate_checked = false
  context._runtime.active_handshake_marker = nil
  context._runtime.handshake_gate_checked = false
  context._runtime.hello_binding = nil
  return true
end

function Scope:capture_transport_marker()
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if not valid_identifier(context._runtime.session_binding, 128)
      or not valid_identifier(context._runtime.socket_marker, 128) then
    return nil, "transport_binding_unavailable"
  end
  return {
    context_incarnation = context._incarnation_id,
    actor_generation = generation(context),
    transport_generation = context._runtime.transport_generation,
    session_binding = context._runtime.session_binding,
    socket_marker = context._runtime.socket_marker,
  }
end

local HELLO_PROPOSAL_FIELDS = {
  message_id = true, session_nonce = true, sent_at_ms = true,
  expires_at_ms = true, socket_marker = true, transport_generation = true,
  tls_leaf_sha256 = true,
}

local CLAIM_PROPOSAL_FIELDS = {
  message_id = true, session_nonce = true, sent_at_ms = true,
  expires_at_ms = true, socket_marker = true, transport_generation = true,
  tls_leaf_sha256 = true,
}

local CLAIM_DESCRIPTOR_FIELDS = {
  kind = true, board_id = true, parent_id = true,
  pairing_credential_id = true, message_id = true,
  session_binding = true, socket_marker = true, transport_generation = true,
  tls_leaf_sha256 = true, request_digest = true, exact_request = true,
}

local CLAIM_MARKER_FIELDS = {
  context_incarnation = true, actor_generation = true,
  verified_board_id = true, tls_leaf_sha256 = true,
  session_binding = true, socket_marker = true, transport_generation = true,
  request_digest = true, claim_message_id = true,
}

function Scope:prepare_claim(proposal)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  local stable_proposal, proposal_err = copy_payload(proposal)
  if not stable_proposal or not exact_keys(stable_proposal, CLAIM_PROPOSAL_FIELDS)
      or not capsule_schema.valid_parent_id(stable_proposal.message_id)
      or not board_identity.valid(stable_proposal.session_nonce)
      or not uint_string(stable_proposal.sent_at_ms)
      or not uint_string(stable_proposal.expires_at_ms)
      or uint.compare(stable_proposal.expires_at_ms,
        stable_proposal.sent_at_ms) <= 0
      or not valid_identifier(stable_proposal.socket_marker, 128)
      or type(stable_proposal.transport_generation) ~= "number"
      or stable_proposal.transport_generation ~= floor(
        stable_proposal.transport_generation)
      or stable_proposal.transport_generation < 1
      or not digest(stable_proposal.tls_leaf_sha256) then
    return nil, proposal_err or "claim_proposal_invalid"
  end
  if phase_name(context) ~= board_phase.NAME.CONNECTING
      or context._runtime.claim_required ~= true
      or context._runtime.capsule_generation ~= nil
      or context._runtime.capsule_digest ~= nil
      or context._runtime.verified_board_id ~= context._runtime.capsule_board_id
      or context._runtime.verified_tls_leaf_sha256
        ~= stable_proposal.tls_leaf_sha256
      or stable_proposal.session_nonce ~= context._runtime.session_binding
      or stable_proposal.socket_marker ~= context._runtime.socket_marker
      or stable_proposal.transport_generation
        ~= context._runtime.transport_generation then
    return nil, "claim_actor_binding_invalid"
  end
  local prepared, prepare_err = safe_adapter_call(
    context._capsule, "prepare_claim", self,
    assert(copy_payload(stable_proposal)))
  if not prepared then return nil, prepare_err or "claim_prepare_failed" end
  local stable, copy_err = copy_capsule(prepared)
  if not stable or not exact_keys(stable, CLAIM_DESCRIPTOR_FIELDS)
      or stable.kind ~= "CLAIM_PREPARED"
      or stable.board_id ~= context._runtime.capsule_board_id
      or stable.parent_id ~= context._parent_id
      or not board_identity.valid(stable.pairing_credential_id)
      or stable.message_id ~= stable_proposal.message_id
      or stable.session_binding ~= context._runtime.session_binding
      or stable.socket_marker ~= context._runtime.socket_marker
      or stable.transport_generation ~= context._runtime.transport_generation
      or stable.tls_leaf_sha256 ~= context._runtime.verified_tls_leaf_sha256
      or not digest(stable.request_digest)
      or type(stable.exact_request) ~= "string"
      or sha256.hex(stable.exact_request) ~= stable.request_digest then
    scrub_table(stable or {}, {})
    return nil, copy_err or "invalid_claim_descriptor"
  end
  local marker = {
    context_incarnation = context._incarnation_id,
    actor_generation = generation(context),
    verified_board_id = context._runtime.verified_board_id,
    tls_leaf_sha256 = context._runtime.verified_tls_leaf_sha256,
    session_binding = context._runtime.session_binding,
    socket_marker = context._runtime.socket_marker,
    transport_generation = context._runtime.transport_generation,
    request_digest = stable.request_digest,
    claim_message_id = stable.message_id,
  }
  context._runtime.active_claim_marker = assert(copy_payload(marker))
  context._runtime.claim_gate_checked = false
  return stable
end

function Scope:claim_write_allowed(marker)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  local stable, copy_err = copy_payload(marker)
  if not stable or not exact_keys(stable, CLAIM_MARKER_FIELDS)
      or not payload_equal(stable, context._runtime.active_claim_marker) then
    return nil, copy_err or "claim_write_marker_mismatch"
  end
  if context._runtime.claim_gate_checked then
    return nil, "claim_write_gate_already_checked"
  end
  if phase_name(context) ~= board_phase.NAME.CLAIMING
      or context._runtime.claim_required ~= true
      or stable.context_incarnation ~= context._incarnation_id
      or stable.actor_generation ~= generation(context)
      or stable.verified_board_id ~= context._runtime.verified_board_id
      or stable.tls_leaf_sha256 ~= context._runtime.verified_tls_leaf_sha256
      or stable.session_binding ~= context._runtime.session_binding
      or stable.socket_marker ~= context._runtime.socket_marker
      or stable.transport_generation ~= context._runtime.transport_generation then
    return nil, "stale_claim_binding"
  end
  if context._registry:is_quarantined(context) then
    return nil, "board_context_quarantined"
  end
  context._runtime.claim_gate_checked = true
  return true
end

local HELLO_DESCRIPTOR_FIELDS = {
  kind = true, board_id = true, parent_id = true,
  capsule_generation = true, capsule_digest = true,
  hello_kind = true, protocol_minor = true,
  pairing_credential_id = true, message_id = true, sent_at_ms = true,
  sequence = true, epoch = true, session_binding = true,
  socket_marker = true, transport_generation = true,
  request_digest = true, exact_request = true,
}

local HANDSHAKE_MARKER_FIELDS = {
  context_incarnation = true, actor_generation = true,
  verified_board_id = true, capsule_generation = true,
  capsule_digest = true, session_binding = true, socket_marker = true,
  transport_generation = true, request_digest = true,
  hello_message_id = true, tls_leaf_sha256 = true,
}

-- This pin is preparation input only; the live peer must match it at write.
function Scope:handshake_tls_leaf(replay_requested)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  local runtime = context._runtime
  -- Validate the stored head before the protocol timestamps are minted. Pure
  -- results can be reused within this dispatch; later storage reads remain fresh.
  local checked, check_err = safe_adapter_call(context._capsule, "read_committed", self, {
    board_id = runtime.capsule_board_id, parent_id = context._parent_id,
    capsule_generation = runtime.capsule_generation, capsule_digest = runtime.capsule_digest,
    hello_replay_requested = replay_requested == true or nil,
  })
  if not checked then return nil, check_err end
  local pin = runtime.identity_pin_sha256
  if runtime.tls_rotation_phase == "ProbeNew"
      or runtime.tls_rotation_phase == "NewAuthenticated" then
    pin = runtime.tls_rotation_candidate_pin_sha256
  end
  if not digest(pin) then return nil, "hello_tls_pin_unavailable" end
  if replay_requested == true then
    return {tls_leaf_sha256 = pin, hello_replay = checked.hello_replay}
  end
  return pin
end

function Scope:prepare_hello(proposal)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  local stable_proposal, proposal_err = copy_payload(proposal)
  if not stable_proposal or not exact_keys(stable_proposal, HELLO_PROPOSAL_FIELDS)
      or not capsule_schema.valid_parent_id(stable_proposal.message_id)
      or not board_identity.valid(stable_proposal.session_nonce)
      or not uint_string(stable_proposal.sent_at_ms)
      or not uint_string(stable_proposal.expires_at_ms)
      or uint.compare(stable_proposal.expires_at_ms,
        stable_proposal.sent_at_ms) <= 0
      or not valid_identifier(stable_proposal.socket_marker, 128)
      or type(stable_proposal.transport_generation) ~= "number"
      or stable_proposal.transport_generation ~= floor(
        stable_proposal.transport_generation)
      or stable_proposal.transport_generation < 1 then
    return nil, proposal_err or "hello_proposal_invalid"
  end
  if phase_name(context) ~= board_phase.NAME.CONNECTING
      or not board_identity.valid(context._runtime.capsule_board_id)
      or stable_proposal.session_nonce ~= context._runtime.session_binding
      or stable_proposal.socket_marker ~= context._runtime.socket_marker
      or stable_proposal.transport_generation ~= context._runtime.transport_generation then
    return nil, "hello_actor_binding_invalid"
  end
  if not digest(stable_proposal.tls_leaf_sha256)
      or stable_proposal.tls_leaf_sha256 ~= self:handshake_tls_leaf() then
    return nil, "hello_tls_leaf_binding_invalid"
  end
  local current, descriptor_err = capsule_descriptor(context)
  if not current then return nil, descriptor_err end
  local committed, commit_err = safe_adapter_call(
    context._capsule, "prepare_hello", self,
    assert(copy_payload(stable_proposal)), {
      board_id = context._runtime.capsule_board_id,
      parent_id = context._parent_id,
      capsule_generation = current.capsule_generation,
      capsule_digest = current.capsule_digest,
    })
  if not committed then return nil, commit_err or "hello_prepare_failed" end
  local stable, copy_err = copy_capsule(committed)
  if not stable then return nil, copy_err end
  if not exact_keys(stable, HELLO_DESCRIPTOR_FIELDS)
      or stable.kind ~= "HELLO_COMMITTED"
      or stable.board_id ~= context._runtime.capsule_board_id
      or stable.parent_id ~= context._parent_id
      or not uint_string(stable.capsule_generation)
      or not digest(stable.capsule_digest)
      or not valid_identifier(stable.hello_kind, 32)
      or (stable.protocol_minor ~= 0 and stable.protocol_minor ~= 1)
      or not board_identity.valid(stable.pairing_credential_id)
      or stable.message_id ~= stable_proposal.message_id
      or stable.sent_at_ms ~= stable_proposal.sent_at_ms
      or not uint_string(stable.sequence) or not uint_string(stable.epoch)
      or stable.session_binding ~= context._runtime.session_binding
      or stable.socket_marker ~= context._runtime.socket_marker
      or stable.transport_generation ~= context._runtime.transport_generation
      or not digest(stable.request_digest)
      or type(stable.exact_request) ~= "string"
      or sha256.hex(stable.exact_request) ~= stable.request_digest then
    scrub_table(stable, {})
    return nil, "invalid_hello_commit_descriptor"
  end
  local readback, readback_err = read_hello_committed(context, stable, current)
  if not readback then
    scrub_table(stable, {})
    return nil, readback_err
  end
  local marker = {
    context_incarnation = context._incarnation_id,
    actor_generation = generation(context),
    verified_board_id = context._runtime.capsule_board_id,
    tls_leaf_sha256 = stable_proposal.tls_leaf_sha256,
    capsule_generation = context._runtime.capsule_generation,
    capsule_digest = context._runtime.capsule_digest,
    session_binding = context._runtime.session_binding,
    socket_marker = context._runtime.socket_marker,
    transport_generation = context._runtime.transport_generation,
    request_digest = stable.request_digest,
    hello_message_id = stable.message_id,
  }
  context._runtime.active_handshake_marker = assert(copy_payload(marker))
  context._runtime.handshake_gate_checked = false
  context._runtime.hello_binding = assert(copy_payload(marker))
  return stable
end

function Scope:handshake_write_allowed(marker)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  local stable, copy_err = copy_payload(marker)
  if not stable or not exact_keys(stable, HANDSHAKE_MARKER_FIELDS)
      or not payload_equal(stable, context._runtime.active_handshake_marker) then
    return nil, copy_err or "handshake_write_marker_mismatch"
  end
  if context._runtime.handshake_gate_checked then
    return nil, "handshake_write_gate_already_checked"
  end
  if phase_name(context) ~= board_phase.NAME.HELLO_SENT
      or stable.context_incarnation ~= context._incarnation_id
      or stable.actor_generation ~= generation(context)
      or stable.verified_board_id ~= context._runtime.verified_board_id
      or stable.tls_leaf_sha256 ~= context._runtime.verified_tls_leaf_sha256
      or stable.capsule_generation ~= context._runtime.capsule_generation
      or stable.capsule_digest ~= context._runtime.capsule_digest
      or stable.session_binding ~= context._runtime.session_binding
      or stable.socket_marker ~= context._runtime.socket_marker
      or stable.transport_generation ~= context._runtime.transport_generation
      or type(context._runtime.hello_binding) ~= "table"
      or stable.request_digest ~= context._runtime.hello_binding.request_digest
      or stable.hello_message_id ~= context._runtime.hello_binding.hello_message_id then
    return nil, "stale_handshake_binding"
  end
  local readback, read_err = read_hello_committed(context, stable, stable)
  if not readback then return nil, read_err end
  if context._registry:is_quarantined(context) then
    return nil, "board_context_quarantined"
  end
  context._runtime.handshake_gate_checked = true
  return true
end

-- A transport adapter must re-check this immediately before every application
-- socket write, including after any yielding operation. The registry latch makes
-- a verified duplicate identity fail closed before its quarantine event runs.
function Scope:application_write_allowed(marker)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if not marker_equal(marker, context._runtime.active_write_marker) then
    return nil, "application_write_marker_mismatch"
  end
  if context._runtime.write_gate_checked then
    return nil, "application_write_gate_already_checked"
  end
  if marker.actor_generation ~= generation(context)
      or marker.transport_generation ~= context._runtime.transport_generation
      or marker.context_incarnation ~= context._incarnation_id
      or marker.verified_board_id ~= context._runtime.verified_board_id then
    return nil, "stale_board_actor_generation"
  end
  if marker.capsule_generation ~= context._runtime.capsule_generation
      or marker.capsule_digest ~= context._runtime.capsule_digest then
    return nil, "stale_capsule_commit"
  end
  local intent = context._runtime.intents[marker.intent_id]
  if not intent or intent.recovery_phase ~= capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
      or intent.attempt_proof_digest ~= marker.attempt_proof_digest
      or intent.attempt_generation ~= marker.attempt_generation
      or intent.request_digest ~= marker.request_digest
      or intent.operation_hash ~= marker.operation_hash then
    return nil, "attempt_proof_mismatch"
  end
  local in_flight = context._runtime.in_flight_by_message[marker.message_id]
  if context._runtime.active_message_id ~= marker.message_id
      or type(in_flight) ~= "table"
      or not marker_equal(marker, in_flight.marker)
      or in_flight.sequence ~= marker.sequence
      or in_flight.epoch ~= marker.epoch then
    return nil, "in_flight_request_mismatch"
  end
  if marker.session_binding ~= context._runtime.session_binding
      or marker.socket_marker ~= context._runtime.socket_marker then
    return nil, "stale_transport_binding"
  end
  if not board_phase.application_ready(context._runtime.phase_state)
      or not context._runtime.snapshot_ready then
    return nil, "authenticated_snapshot_required"
  end
  if context._registry:is_quarantined(context) then
    return nil, "board_context_quarantined"
  end
  context._runtime.write_gate_checked = true
  return true
end

function Scope:controller_rotation_write_allowed(marker)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if not rotation_marker_equal(
      marker, context._runtime.active_rotation_marker) then
    return nil, "controller_rotation_write_marker_mismatch"
  end
  if context._runtime.rotation_write_gate_checked then
    return nil, "controller_rotation_write_gate_already_checked"
  end
  if marker.actor_generation ~= generation(context)
      or marker.transport_generation ~= context._runtime.transport_generation
      or marker.context_incarnation ~= context._incarnation_id
      or marker.verified_board_id ~= context._runtime.verified_board_id
      or marker.capsule_generation ~= context._runtime.capsule_generation
      or marker.capsule_digest ~= context._runtime.capsule_digest
      or marker.session_binding ~= context._runtime.session_binding
      or marker.socket_marker ~= context._runtime.socket_marker
      or not board_phase.application_ready(context._runtime.phase_state)
      or not context._runtime.snapshot_ready
      or context._runtime.active_message_id ~= nil then
    return nil, "controller_rotation_write_authority_stale"
  end
  if context._registry:is_quarantined(context) then
    return nil, "board_context_quarantined"
  end
  context._runtime.rotation_write_gate_checked = true
  return true
end

function Scope:tls_identity_rotation_write_allowed(marker)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if not tls_rotation_marker_equal(
      marker, context._runtime.active_tls_rotation_marker) then
    return nil, "tls_identity_rotation_write_marker_mismatch"
  end
  if context._runtime.tls_rotation_write_gate_checked then
    return nil, "tls_identity_rotation_write_gate_already_checked"
  end
  if marker.actor_generation ~= generation(context)
      or marker.transport_generation ~= context._runtime.transport_generation
      or marker.context_incarnation ~= context._incarnation_id
      or marker.verified_board_id ~= context._runtime.verified_board_id
      or marker.tls_leaf_sha256 ~= context._runtime.verified_tls_leaf_sha256
      or marker.capsule_generation ~= context._runtime.capsule_generation
      or marker.capsule_digest ~= context._runtime.capsule_digest
      or marker.session_binding ~= context._runtime.session_binding
      or marker.socket_marker ~= context._runtime.socket_marker
      or not board_phase.application_ready(context._runtime.phase_state)
      or not context._runtime.snapshot_ready
      or context._runtime.active_message_id ~= nil
      or context._runtime.active_rotation_marker ~= nil then
    return nil, "tls_identity_rotation_write_authority_stale"
  end
  if context._registry:is_quarantined(context) then
    return nil, "board_context_quarantined"
  end
  context._runtime.tls_rotation_write_gate_checked = true
  return true
end

function Scope:track_timer(handle)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  if handle == nil then return nil, "invalid_timer_handle" end
  self._context._runtime.timers[handle] = true
  return true
end

function Scope:untrack_timer(handle)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  self._context._runtime.timers[handle] = nil
  return true
end

function Scope:track_socket(handle)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  if handle == nil then return nil, "invalid_socket_handle" end
  self._context._runtime.sockets[handle] = true
  return true
end

function Scope:untrack_socket(handle)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  self._context._runtime.sockets[handle] = nil
  return true
end

function Scope:replace_session(session)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local copied, copy_err = copy_payload(session or {})
  if not copied then return nil, copy_err end
  local shift = copied.clock_shift_ms
  if shift ~= nil and (not finite_number(shift) or shift < 0
      or shift > 30000 or shift ~= floor(shift)) then
    return nil, "session_clock_shift_invalid"
  end
  scrub_table(self._context._runtime.session, {})
  self._context._runtime.session = copied
  return true
end

function Scope:bind_verified_board(board_id, proof, socket, endpoint)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  if socket == nil or self._context._runtime.sockets[socket] ~= true then
    return nil, "verified_board_socket_not_tracked"
  end
  local stable_endpoint, endpoint_err = copy_payload(endpoint)
  if not stable_endpoint or type(stable_endpoint) ~= "table"
      or stable_endpoint.board_id ~= board_id then
    return nil, endpoint_err or "verified_board_endpoint_invalid"
  end
  if stable_endpoint.tls_leaf_sha256 ~= nil
      and not digest(stable_endpoint.tls_leaf_sha256) then
    return nil, "verified_board_tls_leaf_invalid"
  end
  if self._context._expected_board_id and board_id ~= self._context._expected_board_id then
    return nil, "verified_board_identity_mismatch"
  end
  if self._context._runtime.capsule_board_id
      and board_id ~= self._context._runtime.capsule_board_id then
    return nil, "verified_board_identity_mismatch"
  end
  local bound, bind_err = self._context._registry:bind_verified_board(
    self._context, board_id, proof, socket, stable_endpoint
  )
  if not bound then return nil, bind_err end
  local pinned = self._context._runtime.identity_pin_sha256
  if pinned ~= nil and stable_endpoint.tls_leaf_sha256 ~= pinned then
    local candidate_allowed =
      (self._context._runtime.tls_rotation_phase == "ProbeNew"
        or self._context._runtime.tls_rotation_phase == "NewAuthenticated")
      and digest(self._context._runtime.tls_rotation_candidate_pin_sha256)
      and stable_endpoint.tls_leaf_sha256 ==
        self._context._runtime.tls_rotation_candidate_pin_sha256
    if not candidate_allowed then
      self._context._registry:quarantine_context(
        self._context, "verified_board_tls_pin_changed")
      return nil, "verified_board_tls_pin_mismatch"
    end
    self._context._runtime.tls_probe_authenticated =
      self._context._runtime.tls_rotation_phase == "ProbeNew"
  end
  self._context._runtime.verified_board_id = board_id
  self._context._runtime.verified_tls_leaf_sha256 =
    stable_endpoint.tls_leaf_sha256
  return true
end

local CLAIM_COMMIT_FIELDS = {
  kind = true, board_id = true, parent_id = true,
  capsule_generation = true, capsule_digest = true,
  lifecycle_state = true, migration_phase = true,
  tls_leaf_sha256 = true,
}

function Scope:claim_applied(evidence)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if phase_name(context) ~= board_phase.NAME.CLAIMING
      or context._runtime.claim_required ~= true
      or context._runtime.capsule_generation ~= nil
      or context._runtime.capsule_digest ~= nil
      or not digest(context._runtime.verified_tls_leaf_sha256) then
    return nil, "claim_apply_actor_binding_invalid"
  end
  local stable_evidence, evidence_err = copy_payload(evidence)
  if not stable_evidence then return nil, evidence_err end
  local applied, apply_err = safe_adapter_call(
    context._capsule, "apply_claim", self, stable_evidence)
  if not applied then return nil, apply_err or "claim_apply_failed" end
  local stable, copy_err = copy_payload(applied)
  if not stable or not exact_keys(stable, CLAIM_COMMIT_FIELDS)
      or stable.kind ~= "CLAIM_COMMITTED"
      or stable.board_id ~= context._runtime.capsule_board_id
      or stable.parent_id ~= context._parent_id
      or not uint_string(stable.capsule_generation)
      or not digest(stable.capsule_digest)
      or stable.lifecycle_state ~= "ACTIVE"
      or stable.migration_phase ~= capsule_schema.MIGRATION_PHASE.ABSENT
      or stable.tls_leaf_sha256 ~= context._runtime.verified_tls_leaf_sha256 then
    return nil, copy_err or "claim_commit_descriptor_invalid"
  end
  local readback, readback_err = read_committed(context, stable, {
    lifecycle_state = "ACTIVE",
    migration_phase = capsule_schema.MIGRATION_PHASE.ABSENT,
  })
  if not readback then return nil, readback_err end
  context._runtime.capsule_loaded = true
  context._runtime.load_kind = "ACTIVE"
  context._runtime.loaded_lifecycle_state = "ACTIVE"
  context._runtime.migration_phase = capsule_schema.MIGRATION_PHASE.ABSENT
  context._runtime.identity_pin_sha256 = stable.tls_leaf_sha256
  context._runtime.claim_required = false
  return stable
end

function Scope:finish_claim_transport()
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if phase_name(context) ~= board_phase.NAME.CLAIMING
      or context._runtime.claim_required
      or not uint_string(context._runtime.capsule_generation)
      or not digest(context._runtime.capsule_digest)
      or next(context._runtime.sockets) ~= nil then
    return nil, "claim_transport_close_postcondition_failed"
  end
  scrub_table(context._runtime.session, {})
  context._runtime.session = {}
  context._runtime.session_binding = nil
  context._runtime.socket_marker = nil
  context._runtime.active_claim_marker = nil
  context._runtime.claim_gate_checked = false
  context._runtime.active_handshake_marker = nil
  context._runtime.handshake_gate_checked = false
  context._runtime.verified_tls_leaf_sha256 = nil
  local transitioned, transition_err = transition(context, board_phase.NAME.OFFLINE)
  if not transitioned then return nil, transition_err end
  return true
end

function Scope:transition(target)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  if not ADAPTER_PHASE[target] then return nil, "actor_phase_transition_reserved" end
  local context = self._context
  local changed, transition_err = transition(context, target)
  if changed and target == board_phase.NAME.CONNECTING
      and type(context._children.report_parent) == "function" then
    pcall(context._children.report_parent, context._children, target,
      context._runtime.claim_required, context._runtime.capsule_generation ~= nil)
  end
  return changed, transition_err
end

function Scope:bind_child(child_id, record_id)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  if not board_phase.application_ready(self._context._runtime.phase_state)
      or not self._context._runtime.snapshot_ready then
    return nil, "authenticated_snapshot_required"
  end
  return self._context._registry:bind_child(self._context, child_id, record_id)
end

function Scope:unbind_child(child_id)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  return self._context._registry:unbind_child(self._context, child_id)
end

function Scope:registration_projection()
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if not board_phase.application_ready(context._runtime.phase_state)
      or not context._runtime.snapshot_ready
      or type(context._runtime.snapshot) ~= "table" then
    return nil, "authenticated_snapshot_required"
  end
  local current, descriptor_err = capsule_descriptor(context)
  if not current then return nil, descriptor_err end
  return safe_adapter_call(
    context._capsule, "registration_projection", self, {
      board_id = context._runtime.capsule_board_id,
      parent_id = context._parent_id,
      capsule_generation = current.capsule_generation,
      capsule_digest = current.capsule_digest,
      snapshot_proof_digest = context._runtime.snapshot.proof_digest,
    })
end

local function peer_time(value, shift)
  local measured = uint.valid(value, 20) and tonumber(value)
  if not measured or measured > 2^53 - 1 then return value end
  return tostring(math.max(0, measured + shift))
end

local function expired_batch(payload, now_ms, shift)
  local samples = type(payload) == "table" and payload.samples
  if type(samples) ~= "table" or #samples < 1 or #samples > 8 then return false end
  for _, sample in ipairs(samples) do
    local value = peer_time(type(sample) == "table" and sample.measuredAtMs, shift)
    local measured = tonumber(value)
    if not uint.valid(value, 20) or measured > 9007199254740991
        or now_ms - measured <= require("config").sample_age_ms then return false end
  end
  -- The cheap timestamp scan avoids extra schema work for ordinary fresh
  -- batches. Only structurally valid all-old frames take this discard path.
  return require("domain.schema").validate("ranging.batch", payload)
end

local function expired_range_outcome(context)
  local runtime = context._runtime
  if runtime.active_message_id or runtime.registration_configuration_pending
      or runtime.active_rotation_marker or runtime.active_tls_rotation_marker
      or runtime.rotation_requested or runtime.tls_rotation_requested then return true end
  return "expired"
end

function Scope:telemetry_applied(evidence, received_at_ms, previous_ack_ms, tracked_shift)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if phase_name(context) ~= board_phase.NAME.READY
      or not context._runtime.snapshot_ready
      or type(context._runtime.snapshot) ~= "table" then
    return nil, "authenticated_snapshot_required"
  end
  local now_ms, clock_err = actor_now_ms(context)
  if not now_ms then return nil, clock_err end
  -- Older boards may send an occupancy transition with no measurement and
  -- a placeholder zero. It must never publish distance or refresh freshness.
  if evidence.message_type == "presence.changed" then
    return safe_adapter_call(context._children, "expire_telemetry", self, now_ms)
  end
  -- V4 cannot stamp this batch until the board receives the preceding ACK.
  -- Bound the envelope between that local write start and read completion.
  -- Each member still carries its entire pre-send age and actor delay.
  local batch = evidence.message_type == "ranging.batch"
  local sent = tonumber(evidence.sent_at_ms)
  local shift = math.min(tracked_shift or context._runtime.session.clock_shift_ms or 0,
    math.min(received_at_ms, now_ms) - sent)
  if batch and previous_ack_ms and previous_ack_ms <= math.min(received_at_ms, now_ms) then
    shift = math.max(shift, previous_ack_ms - sent)
  end
  -- The transport already checked the TLS/session binding and adjacent
  -- sequence. Discard obsolete samples before durable authority work so
  -- backlog cannot starve fresh samples. This path only expires prior state;
  -- every sample that may publish still requires full authorization below.
  if require("config").failure_diagnostics then
    pcall(function()
      for _, sample in ipairs(batch and evidence.payload.samples or {evidence.payload}) do
        local measured = tonumber(sample.measuredAtMs)
        metrics.range(self, 1, 1, sent-measured, received_at_ms-sent,
          now_ms-received_at_ms, now_ms-measured-shift)
      end
    end)
  end
  if batch and expired_batch(evidence.payload, now_ms, shift) then
    metrics.range(self, 2, #evidence.payload.samples)
    local ok_expiry, expiry_err = safe_adapter_call(context._children, "expire_telemetry", self, now_ms)
    if not ok_expiry then return nil, expiry_err end
    return expired_range_outcome(context)
  end
  if not batch then
    local expired, expiry_err = safe_adapter_call(
      context._children, "expire_telemetry", self, now_ms,
      peer_time(type(evidence.payload) == "table"
        and evidence.payload.measuredAtMs or false, shift), true)
    if expired == nil then return nil, expiry_err end
    if expired == true then
      metrics.range(self, 2)
      return expired_range_outcome(context)
    end
  end
  local current, descriptor_err = capsule_descriptor(context)
  if not current then return nil, descriptor_err end
  local authorization_started = metrics.start()
  local authorized, authorize_err = safe_adapter_call(
    context._capsule, "authorize_telemetry", self,
    assert(copy_payload(evidence)), {
      board_id = context._runtime.capsule_board_id,
      parent_id = context._parent_id,
      capsule_generation = current.capsule_generation,
      capsule_digest = current.capsule_digest,
      snapshot_proof_digest = context._runtime.snapshot.proof_digest,
    })
  metrics.finish(2, authorization_started)
  if not authorized then metrics.range(self, 3); return nil, authorize_err end
  -- Authorize the original evidence before projecting a timestamp for display.
  local samples = batch and authorized.samples or {authorized}
  if type(samples) ~= "table" then return nil, "batch_authorization_invalid" end
  if batch then metrics.range(self, 3, #evidence.payload.samples - #samples) end
  -- A slow SDK emission can consume the deadline of the next phone.
  -- Start after the last first-served record, even if wire order changes.
  -- Each emission must still be fresh after authorization and prior calls.
  local n, first, dropped = #samples, 1, 0
  if n > 1 then
    for i, item in ipairs(samples) do
      if item.record_id and item.record_id == context._runtime.first_phone then first = i%n+1 end
    end
    context._runtime.first_phone = samples[first].record_id
  end
  for i = 0, n-1 do
    local event = samples[(first+i-1)%n+1]
    event.measured_at_ms = peer_time(event.measured_at_ms, shift)
    now_ms, clock_err = actor_now_ms(context)
    if not now_ms then return nil, clock_err end
    local expired, expiry_err = safe_adapter_call(context._children, "expire_telemetry",
      self, now_ms, event.measured_at_ms, true)
    if expired == nil then return nil, expiry_err end
    if expired == true then metrics.range(self, 2); dropped = dropped+1 end
    if expired ~= true then
      local applied, apply_err = safe_adapter_call(context._children, "apply_telemetry",
        self, assert(copy_payload(event)), now_ms)
      if not applied then return nil, apply_err end
    end
  end
  if #samples == 0 then return safe_adapter_call(context._children, "expire_telemetry", self, now_ms) end
  if dropped == n then return expired_range_outcome(context) end
  if dropped > 0 then return "partial" end
  return true
end

function Scope:heartbeat_applied(evidence, received_at_ms)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if phase_name(context) ~= board_phase.NAME.READY
      or not context._runtime.snapshot_ready
      or type(evidence) ~= "table" or evidence.message_type ~= "heartbeat" then
    return nil, "authenticated_snapshot_required"
  end
  local now_ms, clock_err = actor_now_ms(context)
  if not now_ms then return nil, clock_err end
  metrics.range(self, 8, 1, nil,
    (received_at_ms or now_ms) - tonumber(evidence.sent_at_ms or now_ms))
  return safe_adapter_call(
    context._children, "expire_telemetry", self, now_ms)
end

local function restore_projection(context, loaded)
  local stable, copy_err = copy_payload(loaded)
  if not stable then return nil, copy_err end
  if stable.identity_pin_sha256 == nil then stable.identity_pin_sha256 = false end
  local function reject_restore(code)
    scrub_table(stable, {})
    return nil, code
  end
  if not exact_keys(stable, {
      board_id = true, parent_id = true, capsule_generation = true,
      capsule_digest = true, lifecycle_state = true, migration_phase = true,
      identity_pin_sha256 = true, intents = true,
    }) or not board_identity.valid(stable.board_id)
      or (context._expected_board_id
        and stable.board_id ~= context._expected_board_id)
      or stable.parent_id ~= context._parent_id
      or not uint_string(stable.capsule_generation)
      or not digest(stable.capsule_digest)
      or (stable.lifecycle_state ~= "ACTIVE" and stable.lifecycle_state ~= "STOPPING")
      or not capsule_schema.MIGRATION_PHASE[stable.migration_phase]
      or (stable.identity_pin_sha256 ~= nil
        and stable.identity_pin_sha256 ~= false
        and not digest(stable.identity_pin_sha256))
      or type(stable.intents) ~= "table" then
    return reject_restore("capsule_projection_invalid")
  end
  local restored = {}
  local live_by_record = {}
  local seen_intents = {}
  for _, intent in ipairs(stable.intents) do
    local intent_id = type(intent) == "table" and intent.intent_id or nil
    if not exact_keys(intent, {
        intent_id = true, record_id = true, operation = true, arguments = true,
        created_order = true, recovery_phase = true, operation_type = true,
        operation_hash = true, proof_digest = true, attempt_generation = true,
        request_digest = true, attempt_proof_digest = true,
        result_proof_digest = true, transport_close_proof_digest = true,
      }) or not valid_logical_intent(intent) or seen_intents[intent_id]
        or intent.recovery_phase == capsule_schema.INTENT_PHASE.CONFIRMED
        or not capsule_schema.INTENT_PHASE[intent.recovery_phase]
        or (intent.operation_type ~= false
          and intent.operation_type ~= "registration.decision"
          and intent.operation_type ~= "threshold.set")
        or (intent.operation_hash ~= false and not operation_digest(intent.operation_hash))
        or (intent.proof_digest ~= false and not digest(intent.proof_digest))
        or (intent.attempt_proof_digest ~= false
          and not digest(intent.attempt_proof_digest))
        or (intent.result_proof_digest ~= false
          and not digest(intent.result_proof_digest))
        or (intent.transport_close_proof_digest ~= false
          and not digest(intent.transport_close_proof_digest))
        or (intent.attempt_generation ~= false
          and not uint_string(intent.attempt_generation))
        or (intent.request_digest ~= false and not digest(intent.request_digest)) then
      return reject_restore("capsule_intent_projection_invalid")
    end
    seen_intents[intent_id] = true
    local pending = intent.recovery_phase == capsule_schema.INTENT_PHASE.PENDING
    if pending ~= (intent.proof_digest == false)
        or pending ~= (intent.attempt_generation == false)
        or pending ~= (intent.request_digest == false)
        or (pending and (intent.attempt_proof_digest ~= false
          or intent.result_proof_digest ~= false
          or intent.transport_close_proof_digest ~= false))
        or ((intent.operation_type == false) ~= (intent.operation_hash == false)) then
      return reject_restore("capsule_intent_projection_invalid")
    end
    local phase = intent.recovery_phase
    if not pending then
      local attempt_phase = phase == capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
      local result_phase = phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED
      local close_phase = phase == capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED
      local retry_phase = phase == capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED
      if intent.attempt_proof_digest == false
          or (attempt_phase and intent.attempt_proof_digest ~= intent.proof_digest)
          or (result_phase and (intent.result_proof_digest ~= intent.proof_digest
            or intent.transport_close_proof_digest ~= false))
          or (close_phase and (intent.result_proof_digest == false
            or intent.transport_close_proof_digest ~= intent.proof_digest))
          or (retry_phase and (intent.result_proof_digest ~= false
            or intent.transport_close_proof_digest ~= false)) then
        return reject_restore("capsule_intent_projection_invalid")
      end
    end
    if live_by_record[intent.record_id] then
      return reject_restore("multiple_live_intents_for_record")
    end
    local payload, payload_err = logical_projection(intent)
    if not payload then return reject_restore(payload_err) end
    restored[#restored + 1] = {
      payload = payload,
      recovery_phase = intent.recovery_phase,
      proof_digest = intent.proof_digest ~= false and intent.proof_digest or nil,
      attempt_proof_digest = intent.attempt_proof_digest ~= false
          and intent.attempt_proof_digest or nil,
      result_proof_digest = intent.result_proof_digest ~= false
          and intent.result_proof_digest or nil,
      transport_close_proof_digest = intent.transport_close_proof_digest ~= false
          and intent.transport_close_proof_digest or nil,
      operation_type = intent.operation_type ~= false and intent.operation_type or nil,
      operation_hash = intent.operation_hash ~= false and intent.operation_hash or nil,
      attempt_generation = intent.attempt_generation ~= false
          and intent.attempt_generation or nil,
      request_digest = intent.request_digest ~= false and intent.request_digest or nil,
      dispatched = intent.recovery_phase == capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN,
    }
    live_by_record[intent.record_id] = intent_id
  end
  for key in pairs(stable.intents) do
    if type(key) ~= "number" or key ~= floor(key)
        or key < 1 or key > #stable.intents then
      return reject_restore("capsule_intent_projection_invalid")
    end
  end
  if #restored > context._max_intents then
    return reject_restore("logical_intent_capacity_reached")
  end
  table.sort(restored, stable_order)
  for index, entry in ipairs(restored) do
    if stable.intents[index].intent_id ~= entry.payload.intent_id then
      return reject_restore("capsule_intent_projection_order_invalid")
    end
  end

  local capsule_generation = stable.capsule_generation
  local capsule_digest = stable.capsule_digest
  local capsule_board_id = stable.board_id
  local lifecycle_state = stable.lifecycle_state
  local migration_phase = stable.migration_phase
  local identity_pin_sha256 = stable.identity_pin_sha256 ~= false
      and stable.identity_pin_sha256 or nil
  local durable_quarantined =
      migration_phase == capsule_schema.MIGRATION_PHASE.QUARANTINED
  scrub_table(stable, {})

  context._runtime.intents = {}
  context._runtime.intent_order = {}
  context._runtime.live_intent_by_record = live_by_record
  for _, entry in ipairs(restored) do
    local intent_id = entry.payload.intent_id
    context._runtime.intents[intent_id] = entry
    context._runtime.intent_order[#context._runtime.intent_order + 1] = intent_id
  end
  context._runtime.capsule = nil
  context._runtime.capsule_generation = capsule_generation
  context._runtime.capsule_digest = capsule_digest
  context._runtime.capsule_board_id = capsule_board_id
  context._runtime.loaded_lifecycle_state = lifecycle_state
  context._runtime.migration_phase = migration_phase
  context._runtime.identity_pin_sha256 = identity_pin_sha256
  context._runtime.purge_started = lifecycle_state ~= "ACTIVE"
  context._runtime.durable_quarantined = durable_quarantined
  context._runtime.quarantine_complete = context._runtime.durable_quarantined
  return lifecycle_state
end

local function proof_for(value, proof_type)
  local stable, proof_err = capsule_proof.validate(value, proof_type)
  if not stable then return nil, proof_err or "capsule_proof_invalid" end
  return stable
end

local function proof_anchor_matches(context, value, generation_value, digest_value)
  return value.board_id == context._runtime.capsule_board_id
      and value.parent_id == context._parent_id
      and value.capsule_generation == generation_value
      and value.capsule_digest == digest_value
end

local function validate_request_proposal(intent, value)
  if not exact_keys(value, {
      kind = true, intent_id = true, record_id = true, message_id = true,
      sent_at_ms = true, expires_at_ms = true,
    }) or value.kind ~= "REQUEST_PROPOSAL"
      or value.intent_id ~= intent.payload.intent_id
      or value.record_id ~= intent.payload.record_id
      or not capsule_schema.valid_parent_id(value.message_id)
      or not uint_string(value.sent_at_ms) or not uint_string(value.expires_at_ms)
      or uint.compare(value.expires_at_ms, value.sent_at_ms) <= 0 then
    return nil, "invalid_request_proposal"
  end
  return true
end

local function validate_attempt_result(context, intent, value, request, anchor)
  local allowed = {
    kind = true,
    intent_id = true,
    record_id = true,
    recovery_phase = true,
    capsule_generation = true,
    capsule_digest = true,
    attempt_proof_digest = true,
    attempt_proof = true,
    attempt_generation = true,
    request_digest = true,
    operation_type = true,
    operation_hash = true,
    message_id = true,
    sequence = true,
    epoch = true,
    session_binding = true,
    socket_marker = true,
    exact_request = true,
  }
  local expected_type = intent.recovery_phase == capsule_schema.INTENT_PHASE.PENDING
      and capsule_proof.TYPE.ATTEMPT or capsule_proof.TYPE.RETRY_ATTEMPT
  local attempted = type(value) == "table"
      and proof_for(value.attempt_proof, expected_type) or nil
  if not exact_keys(value, allowed) or value.kind ~= "ATTEMPT_COMMITTED"
      or value.intent_id ~= intent.payload.intent_id
      or value.record_id ~= intent.payload.record_id
      or value.recovery_phase ~= capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
      or not uint_string(value.capsule_generation)
      or not digest(value.capsule_digest)
      or not digest(value.attempt_proof_digest)
      or not uint_string(value.attempt_generation)
      or not digest(value.request_digest)
      or value.operation_type ~= operation_type_for(intent.payload.operation)
      or not operation_digest(value.operation_hash)
      or value.message_id ~= request.message_id
      or not uint_string(value.sequence)
      or not uint_string(value.epoch)
      or value.session_binding ~= context._runtime.session_binding
      or value.socket_marker ~= context._runtime.socket_marker
      or type(value.exact_request) ~= "string"
      or sha256.hex(value.exact_request) ~= value.request_digest
      or not attempted or attempted.proof_digest ~= value.attempt_proof_digest
      or attempted.intent_id ~= value.intent_id
      or attempted.record_id ~= value.record_id
      or attempted.request_digest ~= value.request_digest
      or attempted.attempt_generation ~= value.attempt_generation
      or attempted.outbound_epoch ~= value.epoch
      or attempted.reserved_sequence ~= value.sequence
      or not proof_anchor_matches(context, attempted,
        anchor.capsule_generation, anchor.capsule_digest) then
    return nil, "invalid_attempt_commit_descriptor"
  end
  return attempted
end

local ROTATION_PHASE_STAGE = {
  PREPARE_UNCERTAIN = "prepare",
  BOARD_PREPARED = "prove",
  PROVE_UNCERTAIN = "prove",
  NEW_PROVEN = "commit",
  COMMIT_UNCERTAIN = "commit",
}

local function drain_controller_rotation(context)
  if not board_phase.application_ready(context._runtime.phase_state)
      or not context._runtime.snapshot_ready then return true, false end
  if context._runtime.active_rotation_marker ~= nil then return true, true end
  if context._runtime.active_message_id ~= nil then return true, false end
  local status, status_err = safe_adapter_call(
    context._capsule, "controller_rotation_status", context._scope)
  if not status then return nil, status_err end
  if type(status) ~= "table"
      or not uint_string(status.capsule_generation)
      or not digest(status.capsule_digest) then
    return nil, "controller_rotation_status_invalid"
  end
  if status.capsule_generation ~= context._runtime.capsule_generation
      or status.capsule_digest ~= context._runtime.capsule_digest then
    return nil, "controller_rotation_status_stale"
  end
  if status.phase == false then
    if context._runtime.rotation_finalization_pending then
      context._runtime.rotation_finalization_pending = false
      context._runtime.rotation_requested = false
      return true, false
    end
    if not context._runtime.rotation_requested then return true, false end
  elseif status.phase == "FINALIZE_PENDING" then
    context._runtime.rotation_requested = true
    context._runtime.rotation_finalization_pending = true
    return true, true
  else
    context._runtime.rotation_requested = true
  end
  local stage = status.phase == false and "prepare"
      or ROTATION_PHASE_STAGE[status.phase]
  if stage == nil then return nil, "controller_rotation_phase_invalid" end
  local proposal, proposal_err = safe_adapter_call(
    context._transport, "propose_controller_rotation",
    context._scope, stage)
  if not proposal then return nil, proposal_err end
  local anchor, anchor_err = capsule_descriptor(context)
  if not anchor then return nil, anchor_err end
  local capsule_marker = {
    context_incarnation = context._incarnation_id,
    actor_generation = generation(context),
    verified_board_id = context._runtime.verified_board_id,
    capsule_generation = anchor.capsule_generation,
    capsule_digest = anchor.capsule_digest,
    session_binding = context._runtime.session_binding,
    socket_marker = context._runtime.socket_marker,
    transport_generation = context._runtime.transport_generation,
  }
  local prepared, prepare_err = safe_adapter_call(
    context._capsule, "prepare_controller_rotation", context._scope,
    stage, assert(copy_payload(proposal)),
    assert(copy_payload(capsule_marker)))
  if not prepared then return nil, prepare_err end
  local stable, copy_err = copy_capsule(prepared)
  if not stable or not exact_keys(stable, {
      kind = true, board_id = true, parent_id = true,
      capsule_generation = true, capsule_digest = true,
      rotation_phase = true, rotation_id = true, rotation_hash = true,
      attempt_generation = true, message_id = true, sequence = true,
      epoch = true, request_digest = true, exact_request = true,
    }) or stable.kind ~= "CONTROLLER_ROTATION_ATTEMPT_COMMITTED"
      or stable.board_id ~= context._runtime.capsule_board_id
      or stable.parent_id ~= context._parent_id
      or not uint_string(stable.capsule_generation)
      or not digest(stable.capsule_digest)
      or stable.rotation_phase ~= string.upper(stage) .. "_UNCERTAIN"
      or not capsule_schema.valid_parent_id(stable.rotation_id)
      or not operation_digest(stable.rotation_hash)
      or not uint_string(stable.attempt_generation)
      or not capsule_schema.valid_parent_id(stable.message_id)
      or not uint_string(stable.sequence) or not uint_string(stable.epoch)
      or not digest(stable.request_digest)
      or type(stable.exact_request) ~= "string"
      or sha256.hex(stable.exact_request) ~= stable.request_digest then
    return nil, copy_err or "controller_rotation_attempt_descriptor_invalid"
  end
  local committed, commit_err = read_committed(context, stable, {
    lifecycle_state = "ACTIVE",
  })
  if not committed then return nil, commit_err end
  local marker = {
    context_incarnation = context._incarnation_id,
    actor_generation = generation(context),
    verified_board_id = context._runtime.verified_board_id,
    capsule_generation = context._runtime.capsule_generation,
    capsule_digest = context._runtime.capsule_digest,
    rotation_phase = stable.rotation_phase,
    rotation_id = stable.rotation_id,
    rotation_hash = stable.rotation_hash,
    attempt_generation = stable.attempt_generation,
    request_digest = stable.request_digest,
    message_id = stable.message_id,
    sequence = stable.sequence,
    epoch = stable.epoch,
    session_binding = context._runtime.session_binding,
    socket_marker = context._runtime.socket_marker,
    transport_generation = context._runtime.transport_generation,
  }
  context._runtime.active_rotation_marker = assert(copy_payload(marker))
  context._runtime.rotation_write_gate_checked = false
  local sent = safe_adapter_call(
    context._transport, "submit_controller_rotation_exact",
    context._scope, stable.exact_request, marker)
  local gated = context._runtime.rotation_write_gate_checked
  context._runtime.rotation_write_gate_checked = false
  if not sent then
    context._runtime.active_rotation_marker = nil
    return nil, "controller_rotation_transport_rejected"
  end
  if not gated then return nil, "controller_rotation_write_gate_not_checked" end
  return true, true
end

local TLS_ROTATION_PHASE_STAGE = {
  StagedNew = "probe",
  NewAuthenticated = "activate",
  GraceOld = "finalize",
}

local function clear_tls_rotation_deadline_timer(context)
  local handle = context._runtime.tls_rotation_deadline_timer
  if handle == nil then return true end
  local scheduler = context._scheduler or context._thread
  local callback = type(scheduler) == "table" and scheduler.cancel_timer or nil
  if type(callback) ~= "function" then
    return nil, "tls_identity_rotation_timer_cancel_failed"
  end
  local ok, cancelled = pcall(callback, scheduler, handle)
  if not ok or cancelled == nil or cancelled == false then
    return nil, "tls_identity_rotation_timer_cancel_failed"
  end
  context._runtime.timers[handle] = nil
  context._runtime.tls_rotation_deadline_timer = nil
  context._runtime.tls_rotation_deadline_epoch_ms = nil
  return true
end

local function schedule_tls_rotation_deadline(context, deadline_epoch_ms, now_ms)
  if context._runtime.tls_rotation_deadline_timer ~= nil then
    if context._runtime.tls_rotation_deadline_epoch_ms == deadline_epoch_ms then
      return true
    end
    local cleared, clear_err = clear_tls_rotation_deadline_timer(context)
    if not cleared then return nil, clear_err end
  end
  local deadline = tonumber(deadline_epoch_ms)
  if not finite_number(deadline) or deadline ~= floor(deadline)
      or deadline <= now_ms then
    return nil, "tls_identity_rotation_timer_deadline_invalid"
  end
  local scheduler = context._scheduler or context._thread
  if type(scheduler) ~= "table"
      or type(scheduler.call_with_delay) ~= "function" then
    return nil, "tls_identity_rotation_timer_unavailable"
  end
  local actor_generation = generation(context)
  local incarnation = context._incarnation_id
  local public_epoch = context._runtime.public_epoch
  local handle
  local call_ok, result = pcall(
    scheduler.call_with_delay, scheduler, (deadline - now_ms) / 1000,
    function()
      if context._runtime.tls_rotation_deadline_timer ~= handle then return end
      context._runtime.timers[handle] = nil
      context._runtime.tls_rotation_deadline_timer = nil
      context._runtime.tls_rotation_deadline_epoch_ms = nil
      context:_dispatch({
        kind = "tls_rotation_deadline",
        context_incarnation = incarnation,
        actor_generation = actor_generation,
        public_epoch = public_epoch,
      })
    end)
  if not call_ok or result == nil or result == false then
    return nil, "tls_identity_rotation_timer_schedule_failed"
  end
  handle = result
  context._runtime.timers[handle] = true
  context._runtime.tls_rotation_deadline_timer = handle
  context._runtime.tls_rotation_deadline_epoch_ms = deadline_epoch_ms
  return true
end

local function tls_rotation_command(context, stage)
  if stage == "stage" then
    local command, command_err = copy_capsule(
      context._runtime.tls_rotation_command)
    if not command then
      return nil, command_err or "tls_identity_rotation_command_missing"
    end
    return command
  end
  if stage == "finalize" then return {} end
  local now_ms, clock_err = actor_now_ms(context)
  if not now_ms then return nil, clock_err end
  local duration = stage == "probe"
      and tls_identity_rotation.maximum_probe_window_ms()
      or tls_identity_rotation.old_identity_grace_ms()
  if not finite_number(duration) or duration < 1
      or now_ms > 9007199254740991 - duration then
    return nil, "tls_identity_rotation_deadline_overflow"
  end
  return {deadline_epoch_ms = string.format("%.0f", now_ms + duration)}
end

local function validate_tls_rotation_status(context, status)
  if type(status) ~= "table"
      or not uint_string(status.capsule_generation)
      or not digest(status.capsule_digest)
      or status.capsule_generation ~= context._runtime.capsule_generation
      or status.capsule_digest ~= context._runtime.capsule_digest then
    return nil, "tls_identity_rotation_status_invalid"
  end
  if status.phase == false then return true end
  if not tls_identity_rotation.PHASE[status.phase]
      or not capsule_schema.valid_parent_id(status.rotation_id)
      or not digest(status.rotation_hash)
      or type(status.candidate) ~= "table"
      or not digest(status.candidate.certificate_sha256)
      or status.attempt == nil then
    return nil, "tls_identity_rotation_status_invalid"
  end
  if status.attempt ~= false then
    local attempt = status.attempt
    if type(attempt) ~= "table"
        or not (attempt.kind == "stage" or attempt.kind == "probe"
          or attempt.kind == "activate" or attempt.kind == "finalize")
        or not capsule_schema.valid_parent_id(attempt.message_id)
        or not digest(attempt.request_digest)
        or type(attempt.exact_request) ~= "string"
        or sha256.hex(attempt.exact_request) ~= attempt.request_digest then
      return nil, "tls_identity_rotation_attempt_invalid"
    end
  end
  return true
end

local function drain_tls_identity_rotation(context)
  if not board_phase.application_ready(context._runtime.phase_state)
      or not context._runtime.snapshot_ready then return true, false end
  if context._runtime.active_tls_rotation_marker ~= nil then return true, true end
  if context._runtime.active_rotation_marker ~= nil
      or context._runtime.active_message_id ~= nil then return true, false end
  if type(context._capsule.tls_identity_rotation_status) ~= "function" then
    if context._runtime.tls_rotation_requested then
      return nil, "tls_identity_rotation_capsule_unavailable"
    end
    return true, false
  end
  if type(context._transport.propose_tls_identity_rotation) ~= "function"
      or type(context._transport.submit_tls_identity_rotation_exact) ~= "function" then
    if context._runtime.tls_rotation_requested then
      return nil, "tls_identity_rotation_transport_unavailable"
    end
    return true, false
  end
  local status, status_err = safe_adapter_call(
    context._capsule, "tls_identity_rotation_status", context._scope)
  if not status then return nil, status_err end
  local status_ok, validation_err = validate_tls_rotation_status(context, status)
  if not status_ok then return nil, validation_err end
  context._runtime.tls_rotation_phase = status.phase
  context._runtime.tls_rotation_candidate_pin_sha256 =
    type(status.candidate) == "table"
      and status.candidate.certificate_sha256 or nil

  if status.phase == false then
    if not context._runtime.tls_rotation_requested then return true, false end
  else
    context._runtime.tls_rotation_requested = true
  end
  local attempt = status.attempt
  if status.phase == "ProbeNew" and attempt == false then return true, true end
  if status.phase == "GraceOld" and attempt == false then
    local now_ms, clock_err = actor_now_ms(context)
    if not now_ms then return nil, clock_err end
    if not uint_string(status.grace_deadline_epoch_ms) then
      return nil, "tls_identity_rotation_grace_deadline_invalid"
    end
    if uint.compare(tostring(now_ms), status.grace_deadline_epoch_ms) < 0 then
      local scheduled, schedule_err = schedule_tls_rotation_deadline(
        context, status.grace_deadline_epoch_ms, now_ms)
      if not scheduled then return nil, schedule_err end
      return true, true
    end
    if context._runtime.tls_rotation_deadline_timer ~= nil then
      local cleared, clear_err = clear_tls_rotation_deadline_timer(context)
      if not cleared then return nil, clear_err end
    end
  end
  if status.phase == "Finalized" then
    local finished, finish_err = safe_adapter_call(
      context._capsule, "finish_tls_identity_rotation", context._scope, false)
    if not finished then return nil, finish_err end
    local stable, copy_err = copy_payload(finished)
    if not stable or stable.phase ~= false
        or not uint_string(stable.capsule_generation)
        or not digest(stable.capsule_digest) then
      return nil, copy_err or "tls_identity_rotation_finish_invalid"
    end
    local committed, commit_err = read_committed(context, stable, {
      lifecycle_state = "ACTIVE",
    })
    if not committed then return nil, commit_err end
    context._runtime.tls_rotation_phase = false
    context._runtime.tls_rotation_candidate_pin_sha256 = nil
    context._runtime.tls_rotation_requested = false
    context._runtime.tls_rotation_command = nil
    if context._runtime.tls_rotation_deadline_timer ~= nil then
      local cleared, clear_err = clear_tls_rotation_deadline_timer(context)
      if not cleared then return nil, clear_err end
    end
    return true, false
  end

  local stage = status.phase == false and "stage"
      or TLS_ROTATION_PHASE_STAGE[status.phase]
  local stable
  if type(attempt) == "table" then
    stage = attempt.kind
    if type(context._capsule.retry_tls_identity_rotation_attempt) ~= "function" then
      return nil, "tls_identity_rotation_retry_unavailable"
    end
    local proposal, proposal_err = safe_adapter_call(
      context._transport, "propose_tls_identity_rotation",
      context._scope, stage)
    if not proposal then return nil, proposal_err end
    local anchor, anchor_err = capsule_descriptor(context)
    if not anchor then return nil, anchor_err end
    local prepared, prepare_err = safe_adapter_call(
      context._capsule, "retry_tls_identity_rotation_attempt",
      context._scope, assert(copy_payload(proposal)), {
        context_incarnation = context._incarnation_id,
        actor_generation = generation(context),
        verified_board_id = context._runtime.verified_board_id,
        tls_leaf_sha256 = context._runtime.verified_tls_leaf_sha256,
        capsule_generation = anchor.capsule_generation,
        capsule_digest = anchor.capsule_digest,
        session_binding = context._runtime.session_binding,
        socket_marker = context._runtime.socket_marker,
        transport_generation = context._runtime.transport_generation,
      })
    if not prepared then return nil, prepare_err end
    stable = copy_capsule(prepared)
  else
    if stage == nil then return nil, "tls_identity_rotation_phase_invalid" end
    local proposal, proposal_err = safe_adapter_call(
      context._transport, "propose_tls_identity_rotation",
      context._scope, stage)
    if not proposal then return nil, proposal_err end
    local command, command_err = tls_rotation_command(context, stage)
    if not command then return nil, command_err end
    local anchor, anchor_err = capsule_descriptor(context)
    if not anchor then return nil, anchor_err end
    local prepared, prepare_err = safe_adapter_call(
      context._capsule, "prepare_tls_identity_rotation_attempt",
      context._scope, stage, assert(copy_payload(proposal)), command, {
        context_incarnation = context._incarnation_id,
        actor_generation = generation(context),
        verified_board_id = context._runtime.verified_board_id,
        tls_leaf_sha256 = context._runtime.verified_tls_leaf_sha256,
        capsule_generation = anchor.capsule_generation,
        capsule_digest = anchor.capsule_digest,
        session_binding = context._runtime.session_binding,
        socket_marker = context._runtime.socket_marker,
        transport_generation = context._runtime.transport_generation,
      })
    if not prepared then return nil, prepare_err end
    stable = copy_capsule(prepared)
    if stage == "stage" then context._runtime.tls_rotation_command = nil end
  end
  if not stable or not exact_keys(stable, {
      kind = true, board_id = true, parent_id = true,
      capsule_generation = true, capsule_digest = true, stage = true,
      rotation_id = true, rotation_hash = true, message_id = true,
      sequence = true, epoch = true, request_digest = true,
      exact_request = true,
    }) or stable.kind ~= "TLS_ROTATION_ATTEMPT_COMMITTED"
      or stable.board_id ~= context._runtime.capsule_board_id
      or stable.parent_id ~= context._parent_id
      or not uint_string(stable.capsule_generation)
      or not digest(stable.capsule_digest)
      or stable.stage ~= stage
      or not capsule_schema.valid_parent_id(stable.rotation_id)
      or not digest(stable.rotation_hash)
      or not capsule_schema.valid_parent_id(stable.message_id)
      or not digest(stable.request_digest)
      or type(stable.exact_request) ~= "string"
      or sha256.hex(stable.exact_request) ~= stable.request_digest then
    return nil, "tls_identity_rotation_attempt_descriptor_invalid"
  end
  local committed, commit_err = read_committed(context, stable, {
    lifecycle_state = "ACTIVE",
  })
  if not committed then return nil, commit_err end
  local marker = {
    context_incarnation = context._incarnation_id,
    actor_generation = generation(context),
    verified_board_id = context._runtime.verified_board_id,
    tls_leaf_sha256 = context._runtime.verified_tls_leaf_sha256,
    capsule_generation = context._runtime.capsule_generation,
    capsule_digest = context._runtime.capsule_digest,
    stage = stable.stage,
    rotation_id = stable.rotation_id,
    rotation_hash = stable.rotation_hash,
    request_digest = stable.request_digest,
    message_id = stable.message_id,
    sequence = stable.sequence,
    epoch = stable.epoch,
    session_binding = context._runtime.session_binding,
    socket_marker = context._runtime.socket_marker,
    transport_generation = context._runtime.transport_generation,
  }
  context._runtime.active_tls_rotation_marker = assert(copy_payload(marker))
  context._runtime.tls_rotation_write_gate_checked = false
  local sent = safe_adapter_call(
    context._transport, "submit_tls_identity_rotation_exact",
    context._scope, stable.exact_request, marker)
  local gated = context._runtime.tls_rotation_write_gate_checked
  context._runtime.tls_rotation_write_gate_checked = false
  if not sent then
    context._runtime.active_tls_rotation_marker = nil
    return nil, "tls_identity_rotation_transport_rejected"
  end
  if not gated then return nil, "tls_identity_rotation_write_gate_not_checked" end
  return true, true
end

local function drain_ready_intents(context)
  if context._runtime.registration_configuration_pending then return true end
  if not board_phase.application_ready(context._runtime.phase_state)
      or not context._runtime.snapshot_ready then
    return true
  end
  if not valid_identifier(context._runtime.session_binding, 128)
      or not valid_identifier(context._runtime.socket_marker, 128) then
    return nil, "transport_binding_unavailable"
  end
  if context._runtime.active_message_id ~= nil then return true end
  if context._runtime.rotation_requested
      or context._runtime.active_rotation_marker ~= nil
      or context._runtime.tls_rotation_requested
      or context._runtime.active_tls_rotation_marker ~= nil then return true end
  for _, intent_id in ipairs(context._runtime.intent_order) do
    local intent = context._runtime.intents[intent_id]
    if intent and not intent.dispatched and ATTEMPTABLE_PHASE[intent.recovery_phase] then
      local logical_intent, copy_err = copy_payload(intent.payload)
      if not logical_intent then return nil, copy_err end
      local current, descriptor_err = capsule_descriptor(context)
      if not current then return nil, descriptor_err end
      current.actor_generation = generation(context)
      current.context_incarnation = context._incarnation_id
      current.verified_board_id = context._runtime.verified_board_id
      current.session_binding = context._runtime.session_binding
      current.socket_marker = context._runtime.socket_marker
      current.transport_generation = context._runtime.transport_generation
      local request, request_err = safe_adapter_call(
        context._transport, "propose_request", context._scope,
        assert(copy_payload(logical_intent))
      )
      if not request then return nil, request_err or "request_proposal_failed" end
      local request_copy, request_copy_err = copy_payload(request)
      if not request_copy then return nil, request_copy_err end
      local request_ok, request_validation_err = validate_request_proposal(
        intent, request_copy)
      if not request_ok then return nil, request_validation_err end
      local prepared, prepare_err = safe_adapter_call(
        context._capsule, "prepare_attempt", context._scope,
        logical_intent, assert(copy_payload(request_copy)), assert(copy_payload(current))
      )
      if not prepared then return nil, prepare_err or "attempt_commit_failed" end
      local prepared_copy, prepared_copy_err = copy_payload(prepared)
      if not prepared_copy then return nil, prepared_copy_err end
      local attempt, prepared_err = validate_attempt_result(
        context, intent, prepared_copy, request_copy, current)
      if not attempt then return nil, prepared_err end
      local expected_type = intent.recovery_phase == capsule_schema.INTENT_PHASE.PENDING
          and capsule_proof.TYPE.ATTEMPT or capsule_proof.TYPE.RETRY_ATTEMPT
      local verified, verify_err = verify_checkpoint(context, prepared_copy, {
        proof_type = expected_type,
        descriptor_kind = "ATTEMPT_COMMITTED",
        board_id = context._runtime.capsule_board_id,
        parent_id = context._parent_id,
        anchor_generation = current.capsule_generation,
        anchor_digest = current.capsule_digest,
        committed_generation = prepared_copy.capsule_generation,
        committed_digest = prepared_copy.capsule_digest,
        intent_id = intent_id,
        record_id = intent.payload.record_id,
        proof_digest = prepared_copy.attempt_proof_digest,
        attempt_generation = prepared_copy.attempt_generation,
        request_digest = prepared_copy.request_digest,
      })
      if not verified then return nil, verify_err end
      local committed, commit_err = read_committed(context, prepared_copy, {
        lifecycle_state = "ACTIVE",
        intent_id = intent_id,
        record_id = intent.payload.record_id,
        intent_phase = capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN,
        attempt_proof_digest = prepared_copy.attempt_proof_digest,
        proof_digest = prepared_copy.attempt_proof_digest,
        request_digest = prepared_copy.request_digest,
        operation_type = prepared_copy.operation_type,
        operation_hash = prepared_copy.operation_hash,
        attempt_generation = prepared_copy.attempt_generation,
        session_binding = context._runtime.session_binding,
        sequence = prepared_copy.sequence,
        epoch = prepared_copy.epoch,
      })
      if not committed then return nil, commit_err end

      intent.recovery_phase = capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
      intent.attempt_proof_digest = prepared_copy.attempt_proof_digest
      intent.proof_digest = attempt.proof_digest
      intent.attempt_generation = prepared_copy.attempt_generation
      intent.request_digest = prepared_copy.request_digest
      intent.operation_type = prepared_copy.operation_type
      intent.operation_hash = prepared_copy.operation_hash
      local marker = {
        context_incarnation = context._incarnation_id,
        actor_generation = generation(context),
        verified_board_id = context._runtime.verified_board_id,
        capsule_generation = context._runtime.capsule_generation,
        capsule_digest = context._runtime.capsule_digest,
        intent_id = intent_id,
        attempt_proof_digest = intent.attempt_proof_digest,
        attempt_generation = intent.attempt_generation,
        request_digest = intent.request_digest,
        operation_hash = intent.operation_hash,
        message_id = prepared_copy.message_id,
        sequence = prepared_copy.sequence,
        epoch = prepared_copy.epoch,
        session_binding = context._runtime.session_binding,
        socket_marker = context._runtime.socket_marker,
        transport_generation = context._runtime.transport_generation,
      }
      local in_flight = {
        intent_id = intent_id,
        record_id = intent.payload.record_id,
        attempt_proof_digest = intent.attempt_proof_digest,
        attempt_generation = intent.attempt_generation,
        request_digest = intent.request_digest,
        operation_hash = intent.operation_hash,
        message_id = prepared_copy.message_id,
        sequence = prepared_copy.sequence,
        epoch = prepared_copy.epoch,
        session_binding = context._runtime.session_binding,
        socket_marker = context._runtime.socket_marker,
        transport_generation = context._runtime.transport_generation,
        marker = assert(copy_payload(marker)),
        result_checkpointed = false,
      }
      context._runtime.in_flight_by_message[prepared_copy.message_id] = in_flight
      context._runtime.active_message_id = prepared_copy.message_id
      context._runtime.active_write_marker = assert(copy_payload(marker))
      context._runtime.write_gate_checked = false
      local transport_payload, transport_copy_err = copy_payload(
        prepared_copy.exact_request)
      if not transport_payload then return nil, transport_copy_err end
      local dispatched = safe_adapter_call(
        context._transport, "submit_exact", context._scope, transport_payload, marker
      )
      local gate_checked = context._runtime.write_gate_checked
      context._runtime.active_write_marker = nil
      context._runtime.write_gate_checked = false
      if not dispatched then return nil, "transport_intent_rejected" end
      if not gate_checked then return nil, "transport_write_gate_not_checked" end
      intent.dispatched = true
      -- At most one application request may be sent on this authenticated TLS
      -- session. Remaining intents stay durable PENDING until a fresh snapshot.
      return true
    end
  end
  return true
end

function Scope:registration_configuration_applied()
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if phase_name(context) ~= board_phase.NAME.READY
      or not context._runtime.snapshot_ready
      or not context._runtime.registration_configuration_pending then
    return nil, "registration_configuration_not_pending"
  end
  context._runtime.registration_configuration_pending = false
  return drain_ready_intents(context)
end

function Scope:control_result_applied(evidence)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if phase_name(context) ~= board_phase.NAME.HELLO_SENT
      or type(context._runtime.hello_binding) ~= "table"
      or not digest(context._runtime.hello_binding.request_digest) then
    return nil, "control_result_out_of_phase"
  end
  local current, descriptor_err = capsule_descriptor(context)
  if not current then return nil, descriptor_err end
  local applied, apply_err = safe_adapter_call(
    context._capsule, "apply_control_result", self,
    assert(copy_payload(evidence)), {
      board_id = context._runtime.capsule_board_id,
      parent_id = context._parent_id,
      capsule_generation = current.capsule_generation,
      capsule_digest = current.capsule_digest,
      session_binding = context._runtime.session_binding,
      socket_marker = context._runtime.socket_marker,
      transport_generation = context._runtime.transport_generation,
      hello_message_id = context._runtime.hello_binding.hello_message_id,
      hello_request_digest = context._runtime.hello_binding.request_digest,
    })
  if not applied then return nil, apply_err end
  local stable, copy_err = copy_payload(applied)
  if not stable or not exact_keys(stable, {
      kind = true, board_id = true, parent_id = true,
      capsule_generation = true, capsule_digest = true,
      transition_state = true, reconnect_required = true,
    }) or stable.kind ~= "CONTROL_RESULT_APPLIED"
      or stable.board_id ~= context._runtime.capsule_board_id
      or stable.parent_id ~= context._parent_id
      or stable.reconnect_required ~= true
      or (stable.transition_state ~= "PREPARED_TARGET"
        and stable.transition_state ~= "ACTIVE_TARGET") then
    return nil, copy_err or "invalid_control_result_descriptor"
  end
  local committed, commit_err = read_committed(context, stable, {
    lifecycle_state = "ACTIVE",
  })
  if not committed then return nil, commit_err end
  context._runtime.active_handshake_marker = nil
  context._runtime.handshake_gate_checked = false
  return stable
end

function Scope:finish_control_transport()
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if phase_name(context) ~= board_phase.NAME.HELLO_SENT
      or next(context._runtime.sockets) ~= nil
      or not uint_string(context._runtime.capsule_generation)
      or not digest(context._runtime.capsule_digest) then
    return nil, "control_transport_close_postcondition_failed"
  end
  scrub_table(context._runtime.session, {})
  context._runtime.session = {}
  context._runtime.session_binding = nil
  context._runtime.socket_marker = nil
  context._runtime.active_handshake_marker = nil
  context._runtime.handshake_gate_checked = false
  if type(context._runtime.hello_binding) == "table" then
    scrub_table(context._runtime.hello_binding, {})
  end
  context._runtime.hello_binding = nil
  context._runtime.verified_tls_leaf_sha256 = nil
  return transition(context, board_phase.NAME.OFFLINE)
end

function Scope:board_authenticated(evidence)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if not context._runtime.verified_board_id then
    return nil, "verified_board_identity_required"
  end
  if not valid_identifier(context._runtime.session_binding, 128)
      or not valid_identifier(context._runtime.socket_marker, 128) then
    return nil, "transport_binding_unavailable"
  end
  if phase_name(context) ~= board_phase.NAME.HELLO_SENT then
    return nil, "board_authentication_out_of_phase"
  end
  if type(context._runtime.hello_binding) ~= "table"
      or not digest(context._runtime.hello_binding.request_digest)
      or not capsule_schema.valid_parent_id(
        context._runtime.hello_binding.hello_message_id) then
    return nil, "hello_binding_unavailable"
  end
  local current, descriptor_err = capsule_descriptor(context)
  if not current then return nil, descriptor_err end
  local authenticated, auth_err = safe_adapter_call(
    context._capsule, "authenticate_board", self,
    assert(copy_payload(evidence)), {
      board_id = context._runtime.capsule_board_id,
      parent_id = context._parent_id,
      capsule_generation = current.capsule_generation,
      capsule_digest = current.capsule_digest,
      session_binding = context._runtime.session_binding,
      socket_marker = context._runtime.socket_marker,
      transport_generation = context._runtime.transport_generation,
      hello_message_id = context._runtime.hello_binding.hello_message_id,
      hello_request_digest = context._runtime.hello_binding.request_digest,
    })
  if not authenticated then return nil, auth_err end
  local stable, copy_err = copy_payload(authenticated)
  if not stable then return nil, copy_err end
  local proof = type(stable) == "table"
      and proof_for(stable.authentication_proof, capsule_proof.TYPE.AUTHENTICATION) or nil
  if not exact_keys(stable, {
      kind = true, board_id = true, parent_id = true,
      capsule_generation = true, capsule_digest = true,
      session_binding = true, socket_marker = true, transport_generation = true,
      authentication_proof = true,
      controller_rotation_promoted = true,
    }) or stable.kind ~= "BOARD_AUTHENTICATED"
      or stable.board_id ~= context._runtime.capsule_board_id
      or stable.parent_id ~= context._parent_id
      or (stable.controller_rotation_promoted ~= nil
        and stable.controller_rotation_promoted ~= true)
      or stable.session_binding ~= context._runtime.session_binding
      or stable.socket_marker ~= context._runtime.socket_marker
      or stable.transport_generation ~= context._runtime.transport_generation
      or not proof or not proof_anchor_matches(context, proof,
        stable.capsule_generation, stable.capsule_digest) then
    return nil, "invalid_board_authenticated_descriptor"
  end
  local promoted = stable.controller_rotation_promoted == true
  if promoted then
    if stable.capsule_generation ~= uint.increment(current.capsule_generation)
        or stable.capsule_digest == current.capsule_digest then
      return nil, "controller_rotation_promotion_not_adjacent"
    end
    local adopted, adopt_err = read_committed(context, stable, {
      lifecycle_state = "ACTIVE",
    })
    if not adopted then return nil, adopt_err end
    context._runtime.rotation_requested = true
    context._runtime.rotation_finalization_pending = true
  elseif stable.capsule_generation ~= current.capsule_generation
      or stable.capsule_digest ~= current.capsule_digest then
    return nil, "board_authentication_capsule_changed"
  end
  local verified, verify_err = verify_checkpoint(context, stable, {
    proof_type = capsule_proof.TYPE.AUTHENTICATION,
    descriptor_kind = "BOARD_AUTHENTICATED",
    board_id = context._runtime.capsule_board_id,
    parent_id = context._parent_id,
    anchor_generation = stable.capsule_generation,
    anchor_digest = stable.capsule_digest,
    committed_generation = stable.capsule_generation,
    committed_digest = stable.capsule_digest,
    proof_digest = proof.proof_digest,
  })
  if not verified then return nil, verify_err end
  context._runtime.authentication = {
    proof_digest = proof.proof_digest,
    authentication_generation = proof.authentication_generation,
    capsule_generation = proof.capsule_generation,
    capsule_digest = proof.capsule_digest,
  }
  context._runtime.active_handshake_marker = nil
  context._runtime.handshake_gate_checked = false
  context._runtime.active_claim_marker = nil
  context._runtime.claim_gate_checked = false
  -- Keep the certificate evidence for the remainder of this authenticated
  -- transport.  The authoritative snapshot commit binds its proof to the
  -- exact leaf that authenticated the hello exchange; transport teardown is
  -- responsible for clearing the value.
  return transition(context, board_phase.NAME.AWAITING_SNAPSHOT)
end

local function remove_runtime_intent(context, intent_id)
  local intent = context._runtime.intents[intent_id]
  if not intent then return end
  context._runtime.intents[intent_id] = nil
  context._runtime.live_intent_by_record[intent.payload.record_id] = nil
  for index, queued_id in ipairs(context._runtime.intent_order) do
    if queued_id == intent_id then table.remove(context._runtime.intent_order, index); break end
  end
  scrub_table(intent, {})
end

local function validate_retired_intent_ids(context, value)
  if type(value) ~= "table" or #value > context._max_intents then
    return nil, "snapshot_retired_intents_invalid"
  end
  local set = {}
  local previous
  for _, intent_id in ipairs(value) do
    if not capsule_schema.valid_parent_id(intent_id) or set[intent_id]
        or (previous ~= nil and intent_id <= previous) then
      return nil, "snapshot_retired_intents_invalid"
    end
    set[intent_id] = true
    previous = intent_id
  end
  for key in pairs(value) do
    if type(key) ~= "number" or key ~= floor(key)
        or key < 1 or key > #value then
      return nil, "snapshot_retired_intents_invalid"
    end
  end
  return set
end

local function apply_snapshot_transitions(context, transitions, retired_intent_ids)
  if type(transitions) ~= "table" or #transitions > context._max_intents then
    return nil, "snapshot_intent_transitions_invalid"
  end
  local retired, retired_err = validate_retired_intent_ids(
    context, retired_intent_ids)
  if not retired then return nil, retired_err end
  local seen = {}
  local actions = {}
  for _, transition_value in ipairs(transitions) do
    if not exact_keys(transition_value, {
        intent_id = true, record_id = true, recovery_phase = true, proof = true,
      }) or seen[transition_value.intent_id] then
      return nil, "snapshot_intent_transitions_invalid"
    end
    seen[transition_value.intent_id] = true
    local intent = context._runtime.intents[transition_value.intent_id]
    local proof = capsule_proof.validate(transition_value.proof)
    if not intent or intent.payload.record_id ~= transition_value.record_id or not proof
        or proof.intent_id ~= transition_value.intent_id
        or proof.record_id ~= transition_value.record_id then
      return nil, "snapshot_intent_transition_mismatch"
    end
    local phase = transition_value.recovery_phase
    if phase == capsule_schema.INTENT_PHASE.CONFIRMED
        or phase == capsule_schema.INTENT_PHASE.CANCELLED then
      if phase == capsule_schema.INTENT_PHASE.CANCELLED then
        if proof.proof_type ~= capsule_proof.TYPE.CANCELLATION
            or (intent.payload.operation ~= "revoke"
              and intent.payload.operation ~= "setThreshold"
              and intent.payload.operation ~= "deleteRegistration") then
          return nil, "snapshot_cancellation_proof_invalid"
        end
      elseif proof.proof_type ~= capsule_proof.TYPE.CONFIRMATION
          and proof.proof_type ~= capsule_proof.TYPE.RESULT_CONFIRMATION
          and proof.proof_type ~= capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION then
        return nil, "snapshot_confirmation_proof_invalid"
      end
      if not retired[transition_value.intent_id] then
        return nil, "snapshot_confirmation_not_durably_retired"
      end
      actions[#actions + 1] = {
        kind = "retire", intent_id = transition_value.intent_id,
      }
    elseif phase == capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED then
      if proof.proof_type ~= capsule_proof.TYPE.RECEIPT then
        return nil, "snapshot_retry_proof_invalid"
      end
      if retired[transition_value.intent_id] then
        return nil, "snapshot_retry_unexpectedly_retired"
      end
      actions[#actions + 1] = {
        kind = "retry", intent = intent, proof_digest = proof.proof_digest,
      }
    else
      return nil, "snapshot_intent_transition_invalid"
    end
  end
  for intent_id in pairs(retired) do
    local action = seen[intent_id]
    if not action then return nil, "snapshot_retirement_transition_missing" end
    local matched = false
    for _, candidate in ipairs(actions) do
      if candidate.kind == "retire" and candidate.intent_id == intent_id then
        matched = true
        break
      end
    end
    if not matched then return nil, "snapshot_retirement_transition_missing" end
  end
  -- Runtime state changes only after every proof/transition and every durable
  -- absence witness above has been validated as one complete batch.
  for _, action in ipairs(actions) do
    if action.kind == "retire" then
      remove_runtime_intent(context, action.intent_id)
    else
      action.intent.recovery_phase = capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED
      action.intent.proof_digest = action.proof_digest
      action.intent.attempt_proof_digest = nil
      action.intent.dispatched = false
    end
  end
  return true
end

function Scope:snapshot_applied(evidence)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  local live = phase_name(context) == board_phase.NAME.READY
  local active = context._runtime.active_message_id
    and context._runtime.in_flight_by_message[context._runtime.active_message_id]
  local following_result = active and active.await_snapshot == true
  if (not live and phase_name(context) ~= board_phase.NAME.AWAITING_SNAPSHOT)
      or (live and ((not following_result and (not context._runtime.snapshot_ready
        or context._runtime.active_message_id ~= nil))
        or context._runtime.active_rotation_marker ~= nil
        or context._runtime.active_tls_rotation_marker ~= nil))
      or type(context._runtime.authentication) ~= "table" then
    return nil, "authoritative_snapshot_out_of_phase"
  end
  local current, descriptor_err = capsule_descriptor(context)
  if not current then return nil, descriptor_err end
  local applied, apply_err = safe_adapter_call(
    context._capsule, "apply_snapshot", self, assert(copy_payload(evidence)), {
      board_id = context._runtime.capsule_board_id,
      parent_id = context._parent_id,
      capsule_generation = current.capsule_generation,
      capsule_digest = current.capsule_digest,
      session_binding = context._runtime.session_binding,
      socket_marker = context._runtime.socket_marker,
      transport_generation = context._runtime.transport_generation,
      authentication_proof_digest = context._runtime.authentication.proof_digest,
      verified_tls_leaf_sha256 = context._runtime.verified_tls_leaf_sha256,
    })
  if not applied then return nil, apply_err end
  local stable, copy_err = copy_capsule(applied)
  if not stable then return nil, copy_err end
  local authentication = type(stable) == "table" and proof_for(
    stable.authentication_proof, capsule_proof.TYPE.AUTHENTICATION) or nil
  local snapshot = type(stable) == "table" and proof_for(
    stable.snapshot_proof, capsule_proof.TYPE.SNAPSHOT) or nil
  if not exact_keys(stable, {
      kind = true, board_id = true, parent_id = true,
      capsule_generation = true, capsule_digest = true,
      migration_phase = true, authentication_proof = true,
      snapshot_proof = true, intent_transitions = true,
      retired_intent_ids = true, receipt_ack = true,
    }) or stable.kind ~= "SNAPSHOT_APPLIED"
      or stable.board_id ~= context._runtime.capsule_board_id
      or stable.parent_id ~= context._parent_id
      or not uint_string(stable.capsule_generation) or not digest(stable.capsule_digest)
      or not capsule_schema.MIGRATION_PHASE[stable.migration_phase]
      or type(stable.retired_intent_ids) ~= "table"
      or not authentication or not snapshot
      or (not live and authentication.proof_digest ~= context._runtime.authentication.proof_digest)
      or (live and authentication.authentication_generation ~=
        uint.increment(context._runtime.authentication.authentication_generation))
      or snapshot.previous_proof_digest ~= authentication.proof_digest
      or snapshot.authentication_proof_digest ~= authentication.proof_digest
      or not proof_anchor_matches(context, authentication,
        current.capsule_generation, current.capsule_digest)
      or not proof_anchor_matches(context, snapshot,
        current.capsule_generation, current.capsule_digest) then
    return nil, "invalid_snapshot_applied_descriptor"
  end
  if context._runtime.migration_phase == capsule_schema.MIGRATION_PHASE.COPIED_UNVERIFIED
      and stable.migration_phase ~= capsule_schema.MIGRATION_PHASE.VALIDATED then
    return nil, "copied_migration_not_validated"
  end
  local verified, verify_err = verify_checkpoint(context, stable, {
    proof_type = capsule_proof.TYPE.SNAPSHOT,
    descriptor_kind = "SNAPSHOT_APPLIED",
    board_id = context._runtime.capsule_board_id,
    parent_id = context._parent_id,
    anchor_generation = current.capsule_generation,
    anchor_digest = current.capsule_digest,
    committed_generation = stable.capsule_generation,
    committed_digest = stable.capsule_digest,
    proof_digest = snapshot.proof_digest,
  })
  if not verified then return nil, verify_err end
  local committed, commit_err = read_committed(context, stable, {
    lifecycle_state = "ACTIVE",
    authentication_proof_digest = authentication.proof_digest,
    snapshot_proof_digest = snapshot.proof_digest,
    migration_phase = stable.migration_phase,
    retired_intent_ids = stable.retired_intent_ids, receipt_ack = stable.receipt_ack,
  })
  if not committed then return nil, commit_err end
  local transitions_ok, transitions_err = apply_snapshot_transitions(
    context, stable.intent_transitions, stable.retired_intent_ids)
  if not transitions_ok then return nil, transitions_err end
  if following_result then
    if context._runtime.intents[active.intent_id] ~= nil then return nil, "result_confirmation_incomplete" end
    context._runtime.in_flight_by_message[active.message_id] = nil
    context._runtime.active_message_id = nil
    scrub_table(active, {})
  end
  context._runtime.authentication = {
    proof_digest = authentication.proof_digest,
    authentication_generation = authentication.authentication_generation,
    capsule_generation = authentication.capsule_generation,
    capsule_digest = authentication.capsule_digest,
  }
  context._runtime.snapshot = {
    proof_digest = snapshot.proof_digest,
    snapshot_generation = snapshot.snapshot_generation,
    capsule_generation = snapshot.capsule_generation,
    capsule_digest = snapshot.capsule_digest,
  }
  context._runtime.migration_phase = stable.migration_phase
  context._runtime.snapshot_ready = true
  if type(context._capsule.tls_identity_rotation_status) == "function" then
    local tls_status, tls_status_err = safe_adapter_call(
      context._capsule, "tls_identity_rotation_status", self)
    if not tls_status then return nil, tls_status_err end
    context._runtime.tls_rotation_phase = tls_status.phase
    context._runtime.tls_rotation_candidate_pin_sha256 =
      type(tls_status.candidate) == "table"
        and tls_status.candidate.certificate_sha256 or nil
    if tls_status.phase ~= false then
      context._runtime.tls_rotation_requested = true
    end
  end
  if not live then
    local transitioned, transition_err = transition(context, board_phase.NAME.READY)
    if not transitioned then return nil, transition_err end
  end
  local reconciled, reconcile_err = safe_adapter_call(
    context._children, "reconcile", context._scope)
  if not reconciled then return nil, reconcile_err or "child_reconcile_failed" end
  context._runtime.backoff_delay_ms = DEFAULT_BACKOFF_MS
  if context._runtime.rotation_requested then
    local rotation_ok, rotation_active = drain_controller_rotation(context)
    if not rotation_ok then return nil, rotation_active end
    if rotation_active then return true end
  end
  if context._runtime.tls_rotation_requested then
    local tls_ok, tls_active = drain_tls_identity_rotation(context)
    if not tls_ok then return nil, tls_active end
    if tls_active then return true end
  end
  context._runtime.registration_configuration_pending = false
  if type(context._transport.sync_registration_configuration) == "function" then
    local result, configuration_err = safe_adapter_call(
      context._transport, "sync_registration_configuration", self, stable.receipt_ack)
    if not result then return nil, configuration_err end
    if result == "pending" then
      context._runtime.registration_configuration_pending = true
      return true
    end
  end
  return drain_ready_intents(context)
end

function Scope:controller_rotation_result_applied(evidence)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  local active = context._runtime.active_rotation_marker
  if not board_phase.application_ready(context._runtime.phase_state)
      or not context._runtime.snapshot_ready or type(active) ~= "table"
      or type(evidence) ~= "table"
      or evidence.message_id ~= active.message_id
      or string.upper(tostring(evidence.stage)) .. "_UNCERTAIN" ~=
        active.rotation_phase then
    return nil, "controller_rotation_result_out_of_phase"
  end
  local current, descriptor_err = capsule_descriptor(context)
  if not current then return nil, descriptor_err end
  local applied, apply_err = safe_adapter_call(
    context._capsule, "apply_controller_rotation_result", self,
    assert(copy_payload(evidence)), {
      context_incarnation = context._incarnation_id,
      actor_generation = generation(context),
      verified_board_id = context._runtime.verified_board_id,
      capsule_generation = current.capsule_generation,
      capsule_digest = current.capsule_digest,
      session_binding = context._runtime.session_binding,
      socket_marker = context._runtime.socket_marker,
      transport_generation = context._runtime.transport_generation,
    })
  if not applied then return nil, apply_err end
  local stable, copy_err = copy_capsule(applied)
  if not stable or not exact_keys(stable, {
      kind = true, board_id = true, parent_id = true,
      capsule_generation = true, capsule_digest = true,
      rotation_phase = true, rotation_id = true, rotation_hash = true,
      reboot_required = true,
    }) or stable.kind ~= "CONTROLLER_ROTATION_RESULT_APPLIED"
      or stable.board_id ~= context._runtime.capsule_board_id
      or stable.parent_id ~= context._parent_id
      or not uint_string(stable.capsule_generation)
      or not digest(stable.capsule_digest)
      or stable.rotation_id ~= active.rotation_id
      or stable.rotation_hash ~= active.rotation_hash
      or type(stable.reboot_required) ~= "boolean" then
    return nil, copy_err or "controller_rotation_result_descriptor_invalid"
  end
  local committed, commit_err = read_committed(context, stable, {
    lifecycle_state = "ACTIVE",
  })
  if not committed then return nil, commit_err end
  context._runtime.active_rotation_marker = nil
  context._runtime.rotation_write_gate_checked = false
  context._runtime.rotation_requested = true
  if stable.reboot_required then
    context._runtime.snapshot_ready = false
    context._runtime.rotation_finalization_pending = true
    return stable
  end
  local drained, drain_err = drain_controller_rotation(context)
  if not drained then return nil, drain_err end
  return stable
end

function Scope:tls_identity_rotation_result_applied(evidence)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  local active = context._runtime.active_tls_rotation_marker
  if not board_phase.application_ready(context._runtime.phase_state)
      or not context._runtime.snapshot_ready or type(active) ~= "table"
      or type(evidence) ~= "table"
      or evidence.message_id ~= active.message_id
      or evidence.stage ~= active.stage then
    return nil, "tls_identity_rotation_result_out_of_phase"
  end
  local current, descriptor_err = capsule_descriptor(context)
  if not current then return nil, descriptor_err end
  local applied, apply_err = safe_adapter_call(
    context._capsule, "apply_tls_identity_rotation_result", self,
    assert(copy_payload(evidence)), {
      context_incarnation = context._incarnation_id,
      actor_generation = generation(context),
      verified_board_id = context._runtime.verified_board_id,
      tls_leaf_sha256 = context._runtime.verified_tls_leaf_sha256,
      capsule_generation = current.capsule_generation,
      capsule_digest = current.capsule_digest,
      session_binding = context._runtime.session_binding,
      socket_marker = context._runtime.socket_marker,
      transport_generation = context._runtime.transport_generation,
    })
  if not applied then return nil, apply_err end
  local stable, copy_err = copy_capsule(applied)
  if not stable or not exact_keys(stable, {
      kind = true, board_id = true, parent_id = true,
      capsule_generation = true, capsule_digest = true, stage = true,
      rotation_phase = true, rotation_id = true, rotation_hash = true,
      reboot_required = true,
    }) or stable.kind ~= "TLS_ROTATION_RESULT_APPLIED"
      or stable.board_id ~= context._runtime.capsule_board_id
      or stable.parent_id ~= context._parent_id
      or not uint_string(stable.capsule_generation)
      or not digest(stable.capsule_digest)
      or stable.stage ~= active.stage
      or not tls_identity_rotation.PHASE[stable.rotation_phase]
      or stable.rotation_id ~= active.rotation_id
      or stable.rotation_hash ~= active.rotation_hash
      or type(stable.reboot_required) ~= "boolean" then
    return nil, copy_err or "tls_identity_rotation_result_descriptor_invalid"
  end
  local committed, commit_err = read_committed(context, stable, {
    lifecycle_state = "ACTIVE",
  })
  if not committed then return nil, commit_err end
  context._runtime.active_tls_rotation_marker = nil
  context._runtime.tls_rotation_write_gate_checked = false
  context._runtime.tls_rotation_requested = true
  context._runtime.tls_rotation_phase = stable.rotation_phase
  if stable.stage == "activate" then
    context._runtime.identity_pin_sha256 =
      context._runtime.tls_rotation_candidate_pin_sha256
  end
  if stable.reboot_required then
    context._runtime.snapshot_ready = false
    return stable
  end
  local drained, drain_err = drain_tls_identity_rotation(context)
  if not drained then return nil, drain_err end
  return stable
end

function Scope:finish_controller_rotation_transport()
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if phase_name(context) ~= board_phase.NAME.READY
      or next(context._runtime.sockets) ~= nil
      or context._runtime.active_rotation_marker ~= nil then
    return nil, "controller_rotation_close_postcondition_failed"
  end
  scrub_table(context._runtime.session, {})
  context._runtime.session = {}
  context._runtime.session_binding = nil
  context._runtime.socket_marker = nil
  context._runtime.authentication = nil
  context._runtime.snapshot = nil
  context._runtime.snapshot_ready = false
  context._runtime.verified_tls_leaf_sha256 = nil
  if type(context._runtime.hello_binding) == "table" then
    scrub_table(context._runtime.hello_binding, {})
  end
  context._runtime.hello_binding = nil
  return transition(context, board_phase.NAME.OFFLINE)
end

function Scope:finish_tls_identity_rotation_transport()
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  if phase_name(context) ~= board_phase.NAME.READY
      or next(context._runtime.sockets) ~= nil
      or context._runtime.active_tls_rotation_marker ~= nil then
    return nil, "tls_identity_rotation_close_postcondition_failed"
  end
  scrub_table(context._runtime.session, {})
  context._runtime.session = {}
  context._runtime.session_binding = nil
  context._runtime.socket_marker = nil
  context._runtime.authentication = nil
  context._runtime.snapshot = nil
  context._runtime.snapshot_ready = false
  context._runtime.verified_tls_leaf_sha256 = nil
  context._runtime.tls_probe_authenticated = false
  if type(context._runtime.hello_binding) == "table" then
    scrub_table(context._runtime.hello_binding, {})
  end
  context._runtime.hello_binding = nil
  return transition(context, board_phase.NAME.OFFLINE)
end

local function checkpoint_intent_phase(context, intent_id, evidence, method,
    expected_phase, proof_type, next_phase)
  local intent = context._runtime.intents[intent_id]
  if not intent or intent.recovery_phase ~= expected_phase
      or not digest(intent.proof_digest) then
    return nil, "intent_recovery_phase_invalid"
  end
  local arguments_digest, arguments_err = capsule_proof.arguments_digest(
    intent.payload.operation, intent.payload.arguments)
  if not arguments_digest
      or not digest(intent.attempt_proof_digest)
      or not uint_string(intent.attempt_generation)
      or not digest(intent.request_digest)
      or intent.operation_type ~= operation_type_for(intent.payload.operation)
      or not operation_digest(intent.operation_hash)
      or (proof_type == capsule_proof.TYPE.TRANSPORT_CLOSED
        and not digest(intent.result_proof_digest)) then
    return nil, arguments_err or "intent_checkpoint_runtime_binding_invalid"
  end
  local evidence_copy, evidence_err = copy_payload(evidence)
  local message_id = type(evidence_copy) == "table" and evidence_copy.message_id or nil
  local in_flight = type(message_id) == "string"
      and context._runtime.in_flight_by_message[message_id] or nil
  if not evidence_copy or not capsule_schema.valid_parent_id(message_id)
      or context._runtime.active_message_id ~= message_id
      or type(in_flight) ~= "table"
      or in_flight.intent_id ~= intent_id
      or in_flight.record_id ~= intent.payload.record_id
      or in_flight.attempt_proof_digest ~= intent.attempt_proof_digest
      or in_flight.attempt_generation ~= intent.attempt_generation
      or in_flight.request_digest ~= intent.request_digest
      or in_flight.operation_hash ~= intent.operation_hash
      or in_flight.session_binding ~= context._runtime.session_binding
      or in_flight.socket_marker ~= context._runtime.socket_marker
      or in_flight.transport_generation ~= context._runtime.transport_generation then
    return nil, evidence_err or "in_flight_checkpoint_binding_invalid"
  end
  if proof_type == capsule_proof.TYPE.RESULT and in_flight.result_checkpointed then
    return nil, "result_already_checkpointed"
  end
  if proof_type == capsule_proof.TYPE.TRANSPORT_CLOSED
      and not in_flight.result_checkpointed then
    return nil, "result_checkpoint_required_before_close"
  end
  local current, descriptor_err = capsule_descriptor(context)
  if not current then return nil, descriptor_err end
  current.intent_id = intent_id
  current.record_id = intent.payload.record_id
  current.previous_proof_digest = intent.proof_digest
  current.attempt_generation = intent.attempt_generation
  current.request_digest = intent.request_digest
  current.operation_hash = intent.operation_hash
  current.message_id = message_id
  current.session_binding = context._runtime.session_binding
  current.socket_marker = context._runtime.socket_marker
  current.transport_generation = context._runtime.transport_generation
  local value, method_err = safe_adapter_call(
    context._capsule, method, context._scope, intent_id,
    evidence_copy, assert(copy_payload(current)))
  if not value then return nil, method_err end
  local stable, copy_err = copy_payload(value)
  if not stable then return nil, copy_err end
  local proof = type(stable) == "table" and proof_for(stable.proof, proof_type) or nil
  if not exact_keys(stable, {
      kind = true, intent_id = true, record_id = true, recovery_phase = true,
      capsule_generation = true, capsule_digest = true, proof = true,
      attempt_proof_digest = true, attempt_generation = true,
      request_digest = true, operation_type = true, operation_hash = true,
    }) or stable.kind ~= next_phase
      or stable.intent_id ~= intent_id or stable.record_id ~= intent.payload.record_id
      or stable.recovery_phase ~= next_phase or not proof
      or stable.attempt_proof_digest ~= intent.attempt_proof_digest
      or stable.attempt_generation ~= intent.attempt_generation
      or stable.request_digest ~= intent.request_digest
      or stable.operation_type ~= intent.operation_type
      or stable.operation_hash ~= intent.operation_hash
      or proof.intent_id ~= intent_id or proof.record_id ~= intent.payload.record_id
      or proof.operation ~= intent.payload.operation
      or proof.arguments_digest ~= arguments_digest
      or not proof_anchor_matches(context, proof,
        current.capsule_generation, current.capsule_digest) then
    return nil, "invalid_intent_checkpoint_descriptor"
  end
  if proof_type == capsule_proof.TYPE.RESULT then
    if proof.attempt_proof_digest ~= intent.attempt_proof_digest
        or proof.attempt_proof_digest ~= intent.proof_digest then
      return nil, "result_attempt_proof_mismatch"
    end
    if proof.attempt_generation ~= intent.attempt_generation then
      return nil, "result_attempt_generation_mismatch"
    end
    if proof.request_digest ~= intent.request_digest then
      return nil, "result_request_digest_mismatch"
    end
  end
  if proof_type == capsule_proof.TYPE.TRANSPORT_CLOSED then
    if proof.attempt_proof_digest ~= intent.attempt_proof_digest then
      return nil, "transport_close_attempt_proof_mismatch"
    end
    if proof.result_proof_digest ~= intent.result_proof_digest
        or proof.result_proof_digest ~= intent.proof_digest then
      return nil, "transport_close_result_proof_mismatch"
    end
    if proof.close_generation ~= intent.attempt_generation then
      return nil, "transport_close_generation_mismatch"
    end
    if proof.request_digest ~= intent.request_digest then
      return nil, "transport_close_request_digest_mismatch"
    end
  end
  local verified, verify_err = verify_checkpoint(context, stable, {
    proof_type = proof_type,
    descriptor_kind = next_phase,
    board_id = context._runtime.capsule_board_id,
    parent_id = context._parent_id,
    anchor_generation = current.capsule_generation,
    anchor_digest = current.capsule_digest,
    committed_generation = stable.capsule_generation,
    committed_digest = stable.capsule_digest,
    intent_id = intent_id,
    record_id = intent.payload.record_id,
    proof_digest = proof.proof_digest,
    attempt_generation = intent.attempt_generation,
    request_digest = intent.request_digest,
  })
  if not verified then return nil, verify_err end
  local expected = {
    lifecycle_state = "ACTIVE", intent_id = intent_id,
    record_id = intent.payload.record_id, intent_phase = next_phase,
    proof_digest = proof.proof_digest,
    attempt_proof_digest = intent.attempt_proof_digest,
    attempt_generation = intent.attempt_generation,
    request_digest = intent.request_digest,
    operation_type = intent.operation_type,
    operation_hash = intent.operation_hash,
  }
  if proof_type == capsule_proof.TYPE.TRANSPORT_CLOSED then
    expected.result_proof_digest = intent.result_proof_digest
    expected.close_generation = intent.attempt_generation
  end
  local committed, commit_err = read_committed(context, stable, expected)
  if not committed then return nil, commit_err end
  intent.recovery_phase = next_phase
  intent.proof_digest = proof.proof_digest
  if next_phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED then
    intent.result_proof_digest = proof.proof_digest
  else
    intent.transport_close_proof_digest = proof.proof_digest
  end
  return proof, in_flight
end

function Scope:checkpoint_result(intent_id, evidence, continue_session)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  if not board_phase.application_ready(self._context._runtime.phase_state) then
    return nil, "authenticated_snapshot_required"
  end
  local context = self._context
  local proof, in_flight = checkpoint_intent_phase(
    context, intent_id, evidence, "checkpoint_result",
    capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN,
    capsule_proof.TYPE.RESULT, capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED)
  if not proof then return nil, in_flight end
  in_flight.result_checkpointed = true
  in_flight.result_proof_digest = proof.proof_digest
  -- Keep commands blocked until the correlated snapshot proves deletion, or
  -- until the legacy physical-close/recovery path completes.
  local continuous = continue_session == true
    and context._runtime.intents[intent_id].payload.operation == "deleteRegistration"
  in_flight.await_snapshot = continuous
  context._runtime.snapshot_ready = false
  return {
    kind = continuous and "RESULT_COMMITTED_SNAPSHOT_REQUIRED" or "RESULT_COMMITTED_CLOSE_REQUIRED",
    board_id = context._runtime.capsule_board_id,
    parent_id = context._parent_id,
    session_binding = in_flight.session_binding,
    socket_marker = in_flight.socket_marker,
    transport_generation = in_flight.transport_generation,
    message_id = in_flight.message_id,
    intent_id = in_flight.intent_id,
    record_id = in_flight.record_id,
    attempt_generation = in_flight.attempt_generation,
    request_digest = in_flight.request_digest,
  }
end

function Scope:checkpoint_transport_closed(intent_id, evidence)
  local ok, err = ensure_dispatch(self)
  if not ok then return nil, err end
  local context = self._context
  local stable, copy_err = copy_payload(evidence)
  local in_flight = type(stable) == "table" and type(stable.message_id) == "string"
      and context._runtime.in_flight_by_message[stable.message_id] or nil
  if not stable or not exact_keys(stable, {
      message_id = true, close_generation = true,
      request_digest = true, close_event_digest = true,
    }) or type(in_flight) ~= "table"
      or stable.close_generation ~= in_flight.attempt_generation
      or stable.request_digest ~= in_flight.request_digest
      or stable.close_event_digest ~= canonical.digest({
        kind = "TRANSPORT_CLOSED",
        board_id = context._runtime.capsule_board_id,
        parent_id = context._parent_id,
        session_binding = in_flight.session_binding,
        socket_marker = in_flight.socket_marker,
        transport_generation = in_flight.transport_generation,
        message_id = in_flight.message_id,
        intent_id = in_flight.intent_id,
        record_id = in_flight.record_id,
        attempt_generation = in_flight.attempt_generation,
        request_digest = in_flight.request_digest,
      }) then
    return nil, copy_err or "transport_close_event_binding_invalid"
  end
  if next(context._runtime.sockets) ~= nil then
    return nil, "transport_socket_still_tracked"
  end
  local closed, checkpoint_err = checkpoint_intent_phase(
    context, intent_id, evidence, "checkpoint_transport_closed",
    capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED,
    capsule_proof.TYPE.TRANSPORT_CLOSED,
    capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED)
  if not closed then return nil, checkpoint_err end
  context._runtime.in_flight_by_message[stable.message_id] = nil
  context._runtime.active_message_id = nil
  scrub_table(in_flight, {})
  scrub_table(context._runtime.session, {})
  context._runtime.session = {}
  context._runtime.session_binding = nil
  context._runtime.socket_marker = nil
  context._runtime.active_write_marker = nil
  context._runtime.write_gate_checked = false
  context._runtime.active_rotation_marker = nil
  context._runtime.rotation_write_gate_checked = false
  context._runtime.active_tls_rotation_marker = nil
  context._runtime.tls_rotation_write_gate_checked = false
  context._runtime.active_handshake_marker = nil
  context._runtime.handshake_gate_checked = false
  if type(context._runtime.hello_binding) == "table" then
    scrub_table(context._runtime.hello_binding, {})
  end
  context._runtime.hello_binding = nil
  if type(context._runtime.authentication) == "table" then
    scrub_table(context._runtime.authentication, {})
  end
  if type(context._runtime.snapshot) == "table" then
    scrub_table(context._runtime.snapshot, {})
  end
  context._runtime.authentication = nil
  context._runtime.snapshot = nil
  context._runtime.snapshot_ready = false
  local transitioned, transition_err = transition(context, board_phase.NAME.BACKOFF)
  if not transitioned then return nil, transition_err end
  local scheduled, schedule_err = schedule_backoff(context)
  if not scheduled then return nil, schedule_err end
  if next(context._runtime.sockets) ~= nil
      or context._runtime.snapshot_ready
      or phase_name(context) == board_phase.NAME.READY
      or context._runtime.backoff_timer == nil then
    return nil, "transport_close_postcondition_failed"
  end
  return true
end

local function queue_on_parent(context, event)
  context._runtime.pending_presentation_refresh = nil
  local ok, result = pcall(function()
    return context._thread:queue_event(function()
      context:_dispatch(event)
    end)
  end)
  if not ok then return nil, "parent_thread_queue_failed" end
  return result == nil and true or result
end

local function cancel_runtime_handles(context)
  -- Invalidate queued expiry callbacks before cancelling their SDK handles.
  context._runtime.measurement_timer, context._runtime.measurement_due = nil, nil
  -- Invalidate displayed freshness before any synchronous reconnect work.
  if type(context._children.disconnect) == "function" then
    local cleared = safe_adapter_call(context._children, "disconnect", context._scope, true)
    if not cleared then context._runtime.cleanup_error = true end
  end
  local timers = {}
  for timer in pairs(context._runtime.timers) do timers[#timers + 1] = timer end
  for _, timer in ipairs(timers) do
    local call_ok, cancelled
    if context._scheduler and type(context._scheduler.cancel_timer) == "function" then
      call_ok, cancelled = pcall(
        context._scheduler.cancel_timer, context._scheduler, timer)
    elseif type(context._thread.cancel_timer) == "function" then
      call_ok, cancelled = pcall(
        context._thread.cancel_timer, context._thread, timer)
    else
      call_ok, cancelled = nil, nil
    end
    if call_ok and cancelled ~= nil and cancelled ~= false then
      context._runtime.timers[timer] = nil
    else
      context._runtime.cleanup_error = true
    end
  end

  local sockets = {}
  for socket in pairs(context._runtime.sockets) do sockets[#sockets + 1] = socket end
  for _, socket in ipairs(sockets) do
    -- The transport owns the register/unregister/physical-close sequence.
    -- Calling thread:unregister_socket here as well creates a second platform
    -- unregister with adapter state still armed.
    local closed = safe_adapter_call(
      context._transport, "close_socket", context._scope, socket)
    if closed then
      context._runtime.sockets[socket] = nil
    else
      context._runtime.cleanup_error = true
    end
  end
  scrub_table(context._runtime.session, {})
  context._runtime.session = {}
  context._runtime.session_binding = nil
  context._runtime.socket_marker = nil
  context._runtime.active_write_marker = nil
  context._runtime.write_gate_checked = false
  context._runtime.active_rotation_marker = nil
  context._runtime.rotation_write_gate_checked = false
  context._runtime.active_tls_rotation_marker = nil
  context._runtime.tls_rotation_write_gate_checked = false
  context._runtime.active_handshake_marker = nil
  context._runtime.handshake_gate_checked = false
  if type(context._runtime.hello_binding) == "table" then
    scrub_table(context._runtime.hello_binding, {})
  end
  context._runtime.hello_binding = nil
  for message_id, in_flight in pairs(context._runtime.in_flight_by_message) do
    scrub_table(in_flight, {})
    context._runtime.in_flight_by_message[message_id] = nil
  end
  context._runtime.active_message_id = nil
  if type(context._runtime.authentication) == "table" then
    scrub_table(context._runtime.authentication, {})
  end
  if type(context._runtime.snapshot) == "table" then
    scrub_table(context._runtime.snapshot, {})
  end
  context._runtime.authentication = nil
  context._runtime.snapshot = nil
  context._runtime.snapshot_ready = false
  if context._runtime.backoff_timer ~= nil
      and context._runtime.timers[context._runtime.backoff_timer] == nil then
    context._runtime.backoff_timer = nil
  end
  if context._runtime.tls_rotation_deadline_timer ~= nil
      and context._runtime.timers[
        context._runtime.tls_rotation_deadline_timer] == nil then
    context._runtime.tls_rotation_deadline_timer = nil
    context._runtime.tls_rotation_deadline_epoch_ms = nil
  end
end

schedule_backoff = function(context)
  if context._runtime.backoff_timer ~= nil
      or context._runtime.purge_requested or context._runtime.stop_requested then
    return true
  end
  local scheduler = context._scheduler or context._thread
  if type(scheduler) ~= "table" or type(scheduler.call_with_delay) ~= "function" then
    return nil, "backoff_scheduler_unavailable"
  end
  local ceiling_ms = math.max(DEFAULT_BACKOFF_MS, math.min(
    context._runtime.backoff_delay_ms or DEFAULT_BACKOFF_MS, MAX_BACKOFF_MS))
  local jitter_ok, delay_ms = pcall(
    context._jitter_ms, DEFAULT_BACKOFF_MS, ceiling_ms)
  if not jitter_ok or not finite_number(delay_ms)
      or delay_ms ~= floor(delay_ms)
      or delay_ms < DEFAULT_BACKOFF_MS or delay_ms > ceiling_ms then
    return nil, "backoff_jitter_invalid"
  end
  local actor_generation = generation(context)
  local incarnation = context._incarnation_id
  local handle
  local call_ok, result = pcall(
    scheduler.call_with_delay, scheduler, delay_ms / 1000, function()
      if context._runtime.backoff_timer ~= handle then return end
      context._runtime.timers[handle] = nil
      context._runtime.backoff_timer = nil
      context:_dispatch({
        kind = "backoff_wakeup",
        context_incarnation = incarnation,
        actor_generation = actor_generation,
      })
    end
  )
  if not call_ok or result == nil or result == false then
    return nil, "backoff_schedule_failed"
  end
  handle = result
  context._runtime.timers[handle] = true
  context._runtime.backoff_timer = handle
  context._runtime.backoff_delay_ms = math.min(ceiling_ms * 2, MAX_BACKOFF_MS)
  return true
end

local function clear_runtime_payloads(context, clear_intents)
  scrub_table(context._runtime.candidates, {})
  context._runtime.candidates = {}
  context._runtime.candidate_order = {}
  if clear_intents then
    for _, intent in pairs(context._runtime.intents) do scrub_table(intent, {}) end
    context._runtime.intents = {}
    context._runtime.intent_order = {}
    context._runtime.live_intent_by_record = {}
  end
end

local function actor_failure(context, code)
  invalidate_public_events(context)
  local current = phase_name(context)
  if current == board_phase.NAME.COLD then
    transition(context, board_phase.NAME.OFFLINE)
    transition(context, board_phase.NAME.BACKOFF)
  elseif board_phase.can_transition(current, board_phase.NAME.BACKOFF) then
    transition(context, board_phase.NAME.BACKOFF)
  end
  cancel_runtime_handles(context)
  local scheduled, schedule_err = schedule_backoff(context)
  if type(context._on_error) == "function" then pcall(context._on_error, code) end
  if not scheduled and type(context._on_error) == "function" then
    pcall(context._on_error, schedule_err)
  end
end

local finish_terminal_owner_cleanup

local function projection_from_outcome(outcome)
  return {
    board_id = outcome.board_id,
    parent_id = outcome.parent_id,
    capsule_generation = outcome.capsule_generation,
    capsule_digest = outcome.capsule_digest,
    lifecycle_state = outcome.lifecycle_state,
    migration_phase = outcome.migration_phase,
    identity_pin_sha256 = outcome.identity_pin_sha256,
    intents = outcome.intents,
  }
end

local function inspect_capsule(context)
  local outcome, inspect_err = safe_adapter_call(
    context._capsule, "inspect_and_recover", context._scope)
  if not outcome then return nil, inspect_err end
  local stable, copy_err = copy_capsule(outcome)
  if not stable then return nil, copy_err end
  if type(stable) ~= "table" or LOAD_KIND[stable.kind] ~= true then
    return nil, "capsule_load_outcome_invalid"
  end
  if stable.kind == "FRESH_ABSENT" then
    if not exact_keys(stable, {kind = true, board_id = true, parent_id = true})
        or not board_identity.valid(stable.board_id)
        or (context._expected_board_id
          and stable.board_id ~= context._expected_board_id)
        or stable.parent_id ~= context._parent_id then
      return nil, "capsule_load_outcome_invalid"
    end
    return stable
  end
  if stable.kind == "PURGED" then
    if not exact_keys(stable, {kind = true, terminal = true}) then
      return nil, "capsule_load_outcome_invalid"
    end
    local terminal, terminal_err = validate_terminal(
      stable.terminal, context._expected_board_id, context._parent_id)
    if not terminal then return nil, terminal_err end
    stable.terminal = terminal
    return stable
  end
  if stable.kind == "ROLLBACK_DETECTED" then
    if not exact_keys(stable, {
        kind = true, board_id = true, parent_id = true, reason_code = true,
      }) or not board_identity.valid(stable.board_id)
        or (context._expected_board_id
          and stable.board_id ~= context._expected_board_id)
        or stable.parent_id ~= context._parent_id
        or not valid_identifier(stable.reason_code, 128) then
      return nil, "capsule_load_outcome_invalid"
    end
    return stable
  end
  local allowed = {
    kind = true, board_id = true, parent_id = true,
    capsule_generation = true, capsule_digest = true,
    lifecycle_state = true, migration_phase = true,
    identity_pin_sha256 = true, intents = true,
  }
  if stable.kind == "PURGE_RESUME" then allowed.recovery_status = true end
  if stable.kind == "QUARANTINED" then allowed.reason_code = true end
  if not exact_keys(stable, allowed)
      or not board_identity.valid(stable.board_id)
      or (context._expected_board_id
        and stable.board_id ~= context._expected_board_id)
      or stable.parent_id ~= context._parent_id
      or not uint_string(stable.capsule_generation)
      or not digest(stable.capsule_digest)
      or (stable.identity_pin_sha256 ~= nil
        and stable.identity_pin_sha256 ~= false
        and not digest(stable.identity_pin_sha256))
      or type(stable.intents) ~= "table"
      or (stable.kind == "ACTIVE" and stable.lifecycle_state ~= "ACTIVE")
      or (stable.kind == "PURGE_RESUME"
        and (stable.lifecycle_state ~= "STOPPING"
          or (stable.recovery_status ~= "STOPPING"
            and stable.recovery_status ~= "PURGE_PENDING"
            and stable.recovery_status ~= "HELD")))
      or (stable.kind == "QUARANTINED"
        and (stable.migration_phase ~= capsule_schema.MIGRATION_PHASE.QUARANTINED
          or not valid_identifier(stable.reason_code, 128))) then
    return nil, "capsule_load_outcome_invalid"
  end
  if stable.identity_pin_sha256 == nil then stable.identity_pin_sha256 = false end
  return stable
end

local function enter_terminal_recovery(context, board_id)
  if not board_identity.valid(board_id) then
    return nil, "purge_board_identity_unavailable"
  end
  if not context._runtime.terminal_recovery_pending then
    invalidate_public_events(context)
    context._runtime.terminal_recovery_pending = true
    context._runtime.purge_requested = true
    context._runtime.stopping = true
  end
  context._runtime.capsule_board_id = board_id
  if phase_name(context) ~= board_phase.NAME.STOPPING then
    local stopping, stop_err = transition(context, board_phase.NAME.STOPPING)
    if not stopping then return nil, stop_err end
  end
  local fenced, fence_err = context._registry:mark_stopping(context)
  if not fenced then return nil, fence_err or "registry_stop_fence_failed" end
  cancel_runtime_handles(context)
  return true
end

local function recover_purged_terminal(context, terminal)
  if phase_name(context) ~= board_phase.NAME.STOPPING then
    local stopping, stop_err = transition(context, board_phase.NAME.STOPPING)
    if not stopping then return nil, stop_err end
  end
  local final_state, transition_err = board_phase.transition(
    context._runtime.phase_state, board_phase.NAME.PURGED)
  if not final_state then return nil, transition_err end
  cancel_runtime_handles(context)
  clear_runtime_payloads(context, true)
  context._runtime.phase_state = final_state
  context._runtime.terminal_marker = terminal
  context._runtime.stopping = false
  context._runtime.purge_requested = true
  context._runtime.purge_started = true
  context._runtime.purge_complete = true
  context._runtime.terminal_recovery_pending = false
  if type(context._runtime.capsule) == "table" then
    scrub_table(context._runtime.capsule, {})
  end
  context._runtime.capsule = nil
  context._runtime.capsule_loaded = false
  context._runtime.capsule_generation = nil
  context._runtime.capsule_digest = nil
  context._runtime.capsule_board_id = terminal.board_id
  context._runtime.verified_board_id = nil
  context._runtime.verified_tls_leaf_sha256 = nil
  context._runtime.identity_pin_sha256 = nil
  return finish_terminal_owner_cleanup(context)
end

function Context:_handle_start()
  local current = phase_name(self)
  if current ~= board_phase.NAME.COLD and current ~= board_phase.NAME.OFFLINE
      and current ~= board_phase.NAME.BACKOFF then
    return true
  end
  if not self._runtime.capsule_loaded then
    local outcome, inspect_err = inspect_capsule(self)
    if not outcome then
      self._runtime.capsule_loaded = true
      self._runtime.durable_quarantined = true
      self._runtime.quarantine_complete = true
      self._runtime.quarantine_reason = inspect_err
      self._runtime.capsule_board_id = self._expected_board_id
      local transitioned, transition_err = transition(
        self, board_phase.NAME.IDENTITY_COLLISION)
      if not transitioned then return nil, transition_err end
      local latched, latch_err = self._registry:quarantine_context(
        self, "capsule_bootstrap_invalid")
      if not latched then return nil, latch_err end
      cancel_runtime_handles(self)
      return true
    end
    self._runtime.load_kind = outcome.kind
    if outcome.kind == "FRESH_ABSENT" then
      self._runtime.capsule_loaded = true
      self._runtime.claim_required = true
      self._runtime.capsule_board_id = outcome.board_id
      if current == board_phase.NAME.COLD or current == board_phase.NAME.BACKOFF then
        local transitioned, transition_err = transition(self, board_phase.NAME.OFFLINE)
        if not transitioned then return nil, transition_err end
      end
      local started, start_err = safe_adapter_call(
        self._transport, "start", self._scope)
      if not started then return nil, start_err end
      self._runtime.backoff_delay_ms = DEFAULT_BACKOFF_MS
      return true
    end
    if outcome.kind == "PURGED" then
      local fenced, fence_err = enter_terminal_recovery(
        self, outcome.terminal.board_id)
      if not fenced then return nil, fence_err end
      return recover_purged_terminal(self, outcome.terminal)
    end
    if outcome.kind == "QUARANTINED" or outcome.kind == "ROLLBACK_DETECTED" then
      self._runtime.capsule_loaded = true
      self._runtime.durable_quarantined = true
      self._runtime.quarantine_complete = true
      self._runtime.quarantine_reason = outcome.reason_code
      if outcome.kind == "QUARANTINED" then
        local lifecycle_state, restore_err = restore_projection(
          self, projection_from_outcome(outcome))
        if not lifecycle_state then return nil, restore_err end
      else
        self._runtime.capsule_board_id = outcome.board_id
      end
      self._runtime.durable_quarantined = true
      self._runtime.quarantine_complete = true
      local transitioned, transition_err = transition(
        self, board_phase.NAME.IDENTITY_COLLISION)
      if not transitioned then return nil, transition_err end
      local latched, latch_err = self._registry:quarantine_context(
        self, outcome.kind == "ROLLBACK_DETECTED"
          and "capsule_rollback_detected" or "durable_capsule_quarantine")
      if not latched then return nil, latch_err end
      cancel_runtime_handles(self)
      return true
    end
    local lifecycle_state, restore_err = restore_projection(
      self, projection_from_outcome(outcome))
    if not lifecycle_state then return nil, restore_err end
    self._runtime.capsule_loaded = true
    if type(self._capsule.controller_rotation_status) == "function" then
      local rotation_status, rotation_status_err = safe_adapter_call(
        self._capsule, "controller_rotation_status", self._scope)
      if not rotation_status then return nil, rotation_status_err end
      if rotation_status.phase ~= false then
        self._runtime.rotation_requested = true
        self._runtime.rotation_finalization_pending =
          rotation_status.phase == "FINALIZE_PENDING"
      end
    end
    if type(self._capsule.tls_identity_rotation_status) == "function" then
      local tls_status, tls_status_err = safe_adapter_call(
        self._capsule, "tls_identity_rotation_status", self._scope)
      if not tls_status then return nil, tls_status_err end
      self._runtime.tls_rotation_phase = tls_status.phase
      self._runtime.tls_rotation_candidate_pin_sha256 =
        type(tls_status.candidate) == "table"
          and tls_status.candidate.certificate_sha256 or nil
      self._runtime.tls_rotation_requested = tls_status.phase ~= false
    end
    if outcome.kind == "PURGE_RESUME" then
      if lifecycle_state ~= "STOPPING" then
        return nil, "purge_resume_capsule_not_stopping"
      end
      local transitioned, transition_err = transition(self, board_phase.NAME.STOPPING)
      if not transitioned then return nil, transition_err end
      self._runtime.stopping = true
      self._runtime.purge_started = true
      return self:_handle_purge("resume_stopping")
    end
    if lifecycle_state == "PURGED" then
      return nil, "active_load_returned_purged_capsule"
    end
    if self._runtime.durable_quarantined then
      local transitioned, transition_err = transition(
        self, board_phase.NAME.IDENTITY_COLLISION)
      if not transitioned then return nil, transition_err end
      self._registry:quarantine_context(self, "durable_capsule_quarantine")
      cancel_runtime_handles(self)
      return true
    end
    if lifecycle_state == "STOPPING" then return nil, "active_load_returned_stopping_capsule" end
  end
  if current == board_phase.NAME.COLD or current == board_phase.NAME.BACKOFF then
    local transitioned, transition_err = transition(self, board_phase.NAME.OFFLINE)
    if not transitioned then return nil, transition_err end
  end
  local started, err = safe_adapter_call(self._transport, "start", self._scope)
  if not started then return nil, err end
  self._runtime.backoff_delay_ms = DEFAULT_BACKOFF_MS
  return true
end

function Context:_handle_backoff_wakeup(event)
  if event.context_incarnation ~= self._incarnation_id
      or event.actor_generation ~= generation(self)
      or phase_name(self) ~= board_phase.NAME.BACKOFF then
    return true
  end
  return self:_handle_start()
end

function Context:_handle_tls_rotation_deadline(event)
  if event.context_incarnation ~= self._incarnation_id
      or event.actor_generation ~= generation(self) then
    return true
  end
  local drained, drain_err = drain_tls_identity_rotation(self)
  if not drained then return nil, drain_err end
  return true
end

local function candidate_key(candidate)
  local host = candidate.host or candidate.address or candidate.ip
  local port = candidate.port
  if not valid_identifier(host, 255) or type(port) ~= "number" or port ~= floor(port)
      or port < 1 or port > 65535 then
    return nil
  end
  return host .. ":" .. tostring(port)
end

local function prune_candidates(context, now_ms)
  local retained = {}
  for _, key in ipairs(context._runtime.candidate_order) do
    local observation = context._runtime.candidates[key]
    if observation and now_ms - observation.observed_at_ms <= context._candidate_ttl_ms then
      retained[#retained + 1] = key
    else
      context._runtime.candidates[key] = nil
    end
  end
  context._runtime.candidate_order = retained
end

local LOGICAL_OPERATION = {
  approve = true,
  reject = true,
  revoke = true,
  deleteRegistration = true,
  setThreshold = true,
}

valid_logical_intent = function(intent)
  return type(intent) == "table"
      and capsule_schema.valid_parent_id(intent.intent_id)
      and capsule_schema.valid_parent_id(intent.record_id)
      and LOGICAL_OPERATION[intent.operation] == true
      and type(intent.arguments) == "table"
      and uint_string(intent.created_order)
end

local function validate_enqueue_result(intent, value)
  local allowed = {
    intent_id = true,
    record_id = true,
    recovery_phase = true,
    capsule_generation = true,
    capsule_digest = true,
  }
  return exact_keys(value, allowed)
      and value.intent_id == intent.intent_id
      and value.record_id == intent.record_id
      and value.recovery_phase == capsule_schema.INTENT_PHASE.PENDING
      and uint_string(value.capsule_generation)
      and digest(value.capsule_digest)
end

function Context:_handle_candidate(candidate)
  if phase_name(self) == board_phase.NAME.COLD then return nil, "board_context_not_started" end
  local key = candidate_key(candidate)
  if not key then return nil, "invalid_candidate_endpoint" end
  local now_ms, clock_err = actor_now_ms(self)
  if not now_ms then return nil, clock_err end
  prune_candidates(self, now_ms)

  if self._runtime.candidates[key] then
    for index, observed_key in ipairs(self._runtime.candidate_order) do
      if observed_key == key then table.remove(self._runtime.candidate_order, index); break end
    end
  elseif #self._runtime.candidate_order >= self._max_candidates then
    local expired = table.remove(self._runtime.candidate_order, 1)
    self._runtime.candidates[expired] = nil
  end
  local retained, retained_err = copy_payload(candidate)
  if not retained then return nil, retained_err end
  self._runtime.candidate_order[#self._runtime.candidate_order + 1] = key
  self._runtime.candidates[key] = {candidate = retained, observed_at_ms = now_ms}
  local current = phase_name(self)
  -- Discovery is only an endpoint hint. A READY actor forwards a copy so the
  -- adapter can retain a later failover candidate, but never changes phase,
  -- snapshot authority, or the active transport binding here.
  if current == board_phase.NAME.OFFLINE or current == board_phase.NAME.BACKOFF then
    local transitioned, transition_err = transition(self, board_phase.NAME.VERIFYING)
    if not transitioned then return nil, transition_err end
  end
  local adapter_candidate, adapter_copy_err = copy_payload(candidate)
  if not adapter_candidate then return nil, adapter_copy_err end
  local observed, err = safe_adapter_call(
    self._transport, "observe_candidate", self._scope, adapter_candidate
  )
  if not observed then return nil, err end
  return true
end

local function validate_intent_routing(context, asserted_board_id)
  local authority
  local function include(board_id)
    if board_id ~= nil then
      if not board_identity.valid(board_id) then return nil, "board_authority_invalid" end
      if authority and authority ~= board_id then return nil, "board_authority_conflict" end
      authority = board_id
    end
    return true
  end
  for _, source in ipairs({"_expected_board_id", "capsule_board_id", "verified_board_id"}) do
    local board_id = source == "_expected_board_id" and context[source]
        or context._runtime[source]
    local included, include_err = include(board_id)
    if not included then return nil, include_err end
  end
  if not authority then return nil, "board_authority_unavailable" end
  if asserted_board_id ~= nil and asserted_board_id ~= authority then
    return nil, "intent_board_identity_mismatch"
  end
  return true
end

function Context:_handle_intent(intent, asserted_board_id)
  if self._runtime.claim_required then return nil, "board_claim_required" end
  local routed, route_err = validate_intent_routing(self, asserted_board_id)
  if not routed then return nil, route_err end
  local intent_id = intent.intent_id
  local existing = self._runtime.intents[intent_id]
  if existing then
    if payload_equal(existing.payload, intent) then return true end
    return nil, "logical_intent_id_collision"
  end
  if #self._runtime.intent_order >= self._max_intents then
    return nil, "logical_intent_capacity_reached"
  end
  local live_intent_id = self._runtime.live_intent_by_record[intent.record_id]
  if live_intent_id and live_intent_id ~= intent_id then
    return nil, "logical_intent_record_busy"
  end

  local persisted_intent, copy_err = copy_payload(intent)
  if not persisted_intent then return nil, copy_err end
  local persisted, err = safe_adapter_call(
    self._capsule, "enqueue_intent", self._scope, persisted_intent
  )
  if not persisted then return nil, err end
  local persisted_copy, persisted_copy_err = copy_payload(persisted)
  if not persisted_copy then return nil, persisted_copy_err end
  if not validate_enqueue_result(intent, persisted_copy) then
    return nil, "invalid_intent_enqueue_descriptor"
  end
  local committed, commit_err = read_committed(self, persisted_copy, {
    lifecycle_state = "ACTIVE",
    intent_id = intent_id,
    record_id = intent.record_id,
    intent_phase = capsule_schema.INTENT_PHASE.PENDING,
  })
  if not committed then return nil, commit_err end
  self._runtime.intents[intent_id] = {
    payload = intent,
    recovery_phase = capsule_schema.INTENT_PHASE.PENDING,
    dispatched = false,
  }
  self._runtime.intent_order[#self._runtime.intent_order + 1] = intent_id
  self._runtime.live_intent_by_record[intent.record_id] = intent_id
  return drain_ready_intents(self)
end

function Context:_handle_refresh(presentation_only)
  metrics.range(self._scope, 9)
  if presentation_only and phase_name(self) == board_phase.NAME.READY then
    local ok, err = safe_adapter_call(self._children, "reconcile", self._scope)
    if not ok then return nil, err end
    if type(self._transport.sync_wifi_power) == "function" then
      local result, sync_err = safe_adapter_call(self._transport, "sync_wifi_power", self._scope)
      if not result then return nil, sync_err end
      if result == "pending" then self._runtime.registration_configuration_pending = true end
    end
    return true
  end
  if phase_name(self) == board_phase.NAME.COLD then return nil, "board_context_not_started" end
  local now_ms, clock_err = actor_now_ms(self)
  if not now_ms then return nil, clock_err end
  prune_candidates(self, now_ms)
  local refreshed, err = safe_adapter_call(self._transport, "refresh", self._scope)
  if not refreshed then return nil, err end
  if self._runtime.rotation_requested then
    local rotation_ok, rotation_active = drain_controller_rotation(self)
    if not rotation_ok then return nil, rotation_active end
    if rotation_active then return true end
  end
  if self._runtime.tls_rotation_requested then
    local tls_ok, tls_active = drain_tls_identity_rotation(self)
    if not tls_ok then return nil, tls_active end
    if tls_active then return true end
  end
  return drain_ready_intents(self)
end

function Context:_handle_controller_rotation(asserted_board_id)
  if self._runtime.claim_required then return nil, "board_claim_required" end
  local routed, route_err = validate_intent_routing(
    self, asserted_board_id)
  if not routed then return nil, route_err end
  if next(self._runtime.intents) ~= nil
      or self._runtime.active_message_id ~= nil
      or self._runtime.tls_rotation_requested
      or self._runtime.active_tls_rotation_marker ~= nil then
    return nil, "controller_rotation_application_busy"
  end
  self._runtime.rotation_requested = true
  self._runtime.rotation_finalization_pending = false
  local drained, drain_err = drain_controller_rotation(self)
  if not drained then return nil, drain_err end
  return true
end

function Context:_handle_tls_identity_rotation(command, asserted_board_id)
  if self._runtime.claim_required then return nil, "board_claim_required" end
  local routed, route_err = validate_intent_routing(self, asserted_board_id)
  if not routed then return nil, route_err end
  if next(self._runtime.intents) ~= nil
      or self._runtime.active_message_id ~= nil
      or self._runtime.rotation_requested
      or self._runtime.active_rotation_marker ~= nil
      or self._runtime.tls_rotation_requested
      or self._runtime.active_tls_rotation_marker ~= nil then
    return nil, "tls_identity_rotation_application_busy"
  end
  local stable, copy_err = copy_capsule(command)
  if not stable or not exact_keys(stable, {plan = true, package = true})
      or type(stable.plan) ~= "table" or type(stable.package) ~= "table" then
    return nil, copy_err or "tls_identity_rotation_command_invalid"
  end
  self._runtime.tls_rotation_command = stable
  self._runtime.tls_rotation_requested = true
  local drained, drain_err = drain_tls_identity_rotation(self)
  if not drained then
    self._runtime.tls_rotation_requested = false
    self._runtime.tls_rotation_command = nil
    return nil, drain_err
  end
  return true
end

local function reconnect_candidate(context, missing_reason)
  if context._registry:is_quarantined(context) then return true end
  local key = context._runtime.candidate_order[#context._runtime.candidate_order]
  local retained = key and context._runtime.candidates[key] or nil
  local candidate, err = copy_payload(type(retained) == "table" and retained.candidate or nil)
  if not candidate then return nil, err or missing_reason end
  return context:_handle_candidate(candidate)
end

function Context:_handle_transport_event(event)
  if event.context_incarnation ~= self._incarnation_id
      or event.actor_generation ~= generation(self)
      or event.transport_generation ~= self._runtime.transport_generation
      or event.session_binding ~= self._runtime.session_binding
      or event.socket_marker ~= self._runtime.socket_marker then
    self._runtime.stale_transport_events = self._runtime.stale_transport_events + 1
    return true
  end
  local adapter_payload, copy_err = copy_payload(event.payload)
  if not adapter_payload then return nil, copy_err end
  local marker = {
    context_incarnation = event.context_incarnation,
    actor_generation = event.actor_generation,
    transport_generation = event.transport_generation,
    session_binding = event.session_binding,
    socket_marker = event.socket_marker,
  }
  local handled, handle_err = safe_adapter_call(
    self._transport, "handle_event", self._scope,
    event.transport_kind, adapter_payload, marker
  )
  if not handled then
    if event.transport_kind == "TRANSPORT_FAILED" then
      local disconnected, disconnect_err = safe_adapter_call(
        self._children, "disconnect", self._scope)
      if not disconnected then return nil, disconnect_err end
    end
    return nil, handle_err or "transport_event_rejected"
  end
  if event.transport_kind == "CLAIM_RECEIVED" or event.transport_kind == "CONTROL_RESULT_RECEIVED" then
    local claim = event.transport_kind == "CLAIM_RECEIVED"
    if (claim and self._runtime.claim_required) or phase_name(self) ~= board_phase.NAME.OFFLINE
        or not uint_string(self._runtime.capsule_generation)
        or not digest(self._runtime.capsule_digest)
        or next(self._runtime.sockets) ~= nil then
      return nil, claim and "claim_event_not_committed" or "control_result_event_not_committed"
    end
    return reconnect_candidate(self, claim and "claim_reconnect_candidate_absent"
      or "control_reconnect_candidate_absent")
  end
  if event.transport_kind == "BOARD_AUTHENTICATED"
      and (phase_name(self) ~= board_phase.NAME.AWAITING_SNAPSHOT
        or type(self._runtime.authentication) ~= "table") then
    return nil, "board_authenticated_event_not_checkpointed"
  end
  if event.transport_kind == "SNAPSHOT_RECEIVED"
      and (phase_name(self) ~= board_phase.NAME.READY
        or not self._runtime.snapshot_ready) then
    return nil, "snapshot_event_not_applied"
  end
  if (event.transport_kind == "TELEMETRY_RECEIVED"
      or event.transport_kind == "HEARTBEAT_RECEIVED")
      and (phase_name(self) ~= board_phase.NAME.READY
        or not self._runtime.snapshot_ready) then
    return nil, "telemetry_event_not_applied"
  end
  if event.transport_kind == "RESULT_RECEIVED" then
    local intent_id = event.payload.intent_id
    local message_id = event.payload.message_id
    local intent = type(intent_id) == "string" and self._runtime.intents[intent_id] or nil
    if not intent
        or intent.recovery_phase ~= capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED
        or self._runtime.active_message_id ~= message_id
        or self._runtime.snapshot_ready then
      return nil, "result_event_not_checkpointed"
    end
  end
  if event.transport_kind == "TRANSPORT_CLOSED" then
    local intent_id = event.payload.intent_id
    local intent = type(intent_id) == "string" and self._runtime.intents[intent_id] or nil
    if not intent
        or intent.recovery_phase ~= capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED then
      return nil, "transport_close_event_not_checkpointed"
    end
    if self._runtime.active_message_id ~= nil
        or next(self._runtime.sockets) ~= nil
        or self._runtime.snapshot_ready
        or phase_name(self) == board_phase.NAME.READY
        or self._runtime.backoff_timer == nil then
      return nil, "transport_close_postcondition_failed"
    end
  end
  return true
end

function Context:_handle_stop()
  local current = phase_name(self)
  if current == board_phase.NAME.PURGED or current == board_phase.NAME.STOPPING
      or current == board_phase.NAME.IDENTITY_COLLISION then
    self._runtime.stop_requested = false
    return true
  end
  cancel_runtime_handles(self)
  clear_runtime_payloads(self, false)
  local stopped = safe_adapter_call(self._transport, "stop", self._scope)
  if not stopped then self._runtime.cleanup_error = true end
  if current == board_phase.NAME.COLD then
    transition(self, board_phase.NAME.OFFLINE)
  elseif current ~= board_phase.NAME.OFFLINE then
    local transitioned, transition_err = transition(self, board_phase.NAME.OFFLINE)
    if not transitioned then return nil, transition_err end
  end
  self._runtime.stop_requested = false
  return true
end

function Context:_handle_quarantine(reason)
  if phase_name(self) == board_phase.NAME.PURGED then return true end
  if self._runtime.quarantine_complete then return true end
  if phase_name(self) ~= board_phase.NAME.IDENTITY_COLLISION then
    invalidate_public_events(self)
    local transitioned, transition_err = transition(self, board_phase.NAME.IDENTITY_COLLISION)
    if not transitioned then return nil, transition_err end
  end
  cancel_runtime_handles(self)
  clear_runtime_payloads(self, true)
  if not self._runtime.capsule_loaded then
    local outcome, load_err = inspect_capsule(self)
    if not outcome then return nil, load_err end
    if outcome.kind ~= "ACTIVE" and outcome.kind ~= "QUARANTINED" then
      return nil, "quarantine_capsule_authority_unavailable"
    end
    local lifecycle_state, restore_err = restore_projection(
      self, projection_from_outcome(outcome))
    if not lifecycle_state then return nil, restore_err end
    self._runtime.capsule_loaded = true
    if self._runtime.quarantine_complete then return true end
  end
  clear_runtime_payloads(self, true)
  local board_id = self._runtime.capsule_board_id or self._expected_board_id
  local current, descriptor_err = capsule_descriptor(self)
  if not board_identity.valid(board_id) or not current then
    return nil, descriptor_err or "quarantine_board_identity_unavailable"
  end
  local marker = {
    actor_generation = generation(self),
    board_id = board_id,
    parent_id = self._parent_id,
    reason = reason,
    capsule_generation = current.capsule_generation,
    capsule_digest = current.capsule_digest,
  }
  local quarantined = safe_adapter_call(
    self._capsule, "quarantine", self._scope, assert(copy_payload(marker))
  )
  if not quarantined then
    self._runtime.cleanup_error = true
    return nil, "capsule_quarantine_failed"
  end
  local stable, copy_err = copy_payload(quarantined)
  if not stable then return nil, copy_err end
  if not exact_keys(stable, {
      board_id = true,
      parent_id = true,
      lifecycle_state = true,
      quarantined = true,
      capsule_generation = true,
      capsule_digest = true,
    }) or stable.board_id ~= board_id or stable.parent_id ~= self._parent_id
      or stable.lifecycle_state ~= "ACTIVE" or stable.quarantined ~= true then
    return nil, "invalid_quarantine_commit_descriptor"
  end
  local committed, commit_err = read_committed(self, stable, {
    lifecycle_state = "ACTIVE",
    quarantined = true,
  })
  if not committed then return nil, commit_err end
  self._runtime.durable_quarantined = true
  self._runtime.quarantine_complete = true
  return true
end

finish_terminal_owner_cleanup = function(context)
  if not context._runtime.registry_removed then
    local removed, remove_err = context._registry:remove(context)
    if not removed then return nil, remove_err or "registry_remove_failed" end
    context._runtime.registry_removed = true
  end
  if context._runtime.owner_cleanup_complete then return true end
  if type(context._on_terminal) == "function" then
    local terminal = assert(copy_payload(context._runtime.terminal_marker))
    local ok, cleaned = pcall(
      context._on_terminal, context, context._parent_id, terminal)
    if not ok or cleaned == nil or cleaned == false then
      return nil, "terminal_owner_cleanup_failed"
    end
  end
  context._runtime.owner_cleanup_complete = true
  return true
end

function Context:_handle_purge(reason)
  if self._runtime.purge_complete then return finish_terminal_owner_cleanup(self) end
  if self._runtime.terminal_recovery_pending then
    local terminal, terminal_err = read_terminal(self, {
      board_id = self._runtime.capsule_board_id or self._expected_board_id,
      parent_id = self._parent_id,
      state = "PURGED",
    })
    if not terminal then return nil, terminal_err end
    return recover_purged_terminal(self, terminal)
  end
  if not self._runtime.capsule_loaded then
    local outcome, load_err = inspect_capsule(self)
    if not outcome then return nil, load_err end
    if outcome.kind == "PURGED" then
      local fenced, fence_err = enter_terminal_recovery(
        self, outcome.terminal.board_id)
      if not fenced then return nil, fence_err end
      return recover_purged_terminal(self, outcome.terminal)
    end
    if outcome.kind ~= "ACTIVE" and outcome.kind ~= "PURGE_RESUME"
        and outcome.kind ~= "QUARANTINED" then
      return nil, "purge_capsule_authority_unavailable"
    end
    local lifecycle_state, restore_err = restore_projection(
      self, projection_from_outcome(outcome))
    if not lifecycle_state then return nil, restore_err end
    self._runtime.capsule_loaded = true
  end
  if phase_name(self) ~= board_phase.NAME.STOPPING then
    local transitioned, transition_err = transition(self, board_phase.NAME.STOPPING)
    if not transitioned then return nil, transition_err end
  end
  self._runtime.stopping = true

  local board_id = self._runtime.capsule_board_id or self._expected_board_id
  if not board_identity.valid(board_id) then return nil, "purge_board_identity_unavailable" end
  if not self._runtime.purge_started then
    local current, descriptor_err = capsule_descriptor(self)
    if not current then return nil, descriptor_err end
    local begin_marker = {
      actor_generation = generation(self),
      board_id = board_id,
      parent_id = self._parent_id,
      reason = reason,
      capsule_generation = current.capsule_generation,
      capsule_digest = current.capsule_digest,
    }
    local begun, begin_err = safe_adapter_call(
      self._capsule, "begin_purge", self._scope, assert(copy_payload(begin_marker))
    )
    if not begun then return nil, begin_err or "purge_begin_failed" end
    local begun_copy, copy_err = copy_payload(begun)
    if not begun_copy then return nil, copy_err end
    if not exact_keys(begun_copy, {
        board_id = true,
        parent_id = true,
        lifecycle_state = true,
        capsule_generation = true,
        capsule_digest = true,
      }) or begun_copy.board_id ~= board_id
        or begun_copy.parent_id ~= self._parent_id
        or begun_copy.lifecycle_state ~= "STOPPING" then
      return nil, "invalid_purge_begin_descriptor"
    end
    local committed, commit_err = read_committed(self, begun_copy, {
      lifecycle_state = "STOPPING",
    })
    if not committed then return nil, commit_err end
    self._runtime.purge_started = true
  end

  local registry_stopping = self._registry:mark_stopping(self)
  if not registry_stopping then return nil, "registry_stop_fence_failed" end
  self._runtime.cleanup_error = false

  cancel_runtime_handles(self)
  clear_runtime_payloads(self, true)
  local transport_ok = safe_adapter_call(self._transport, "stop", self._scope)
  if not transport_ok then self._runtime.cleanup_error = true end

  local cascade_ok = safe_adapter_call(
    self._children, "purge", self._scope, generation(self)
  )
  if not transport_ok or not cascade_ok or self._runtime.cleanup_error then
    return nil, "purge_cleanup_pending"
  end

  local current, descriptor_err = capsule_descriptor(self)
  if not current then return nil, descriptor_err end
  local finish_marker = {
    actor_generation = generation(self),
    board_id = board_id,
    parent_id = self._parent_id,
    reason = reason,
    capsule_generation = current.capsule_generation,
    capsule_digest = current.capsule_digest,
  }
  local finished, finish_err = safe_adapter_call(
    self._capsule, "finish_purge", self._scope, assert(copy_payload(finish_marker))
  )
  if not finished then return nil, finish_err or "purge_finish_failed" end
  local terminal, terminal_err = copy_payload(finished)
  if not terminal then return nil, terminal_err end
  terminal, terminal_err = validate_terminal(terminal, board_id, self._parent_id)
  if not terminal then return nil, terminal_err or "invalid_purge_terminal_descriptor" end
  local terminal_readback, readback_err = read_terminal(self, terminal)
  if not terminal_readback then return nil, readback_err end
  terminal = terminal_readback

  local final_state, transition_err = board_phase.transition(
    self._runtime.phase_state, board_phase.NAME.PURGED
  )
  if not final_state then return nil, transition_err end
  self._runtime.phase_state = final_state
  self._runtime.terminal_marker = terminal
  self._runtime.stopping = false
  self._runtime.purge_complete = true
  if type(self._runtime.capsule) == "table" then scrub_table(self._runtime.capsule, {}) end
  self._runtime.capsule = nil
  self._runtime.capsule_loaded = false
  self._runtime.capsule_generation = nil
  self._runtime.capsule_digest = nil
  self._runtime.verified_board_id = nil
  self._runtime.verified_tls_leaf_sha256 = nil
  self._runtime.identity_pin_sha256 = nil
  return finish_terminal_owner_cleanup(self)
end

local function report_parent(context)
  local callback = context._children.report_parent
  if type(callback) == "function" then
    -- Presentation receives only a state projection, never capsule authority.
    pcall(callback, context._children, phase_name(context),
      context._runtime.claim_required,
      context._runtime.capsule_generation ~= nil)
  end
end

local function schedule_measurement_expiry(context)
  local runtime, children = context._runtime, context._children
  if phase_name(context) ~= board_phase.NAME.READY
      or type(children.next_expiry) ~= "function" then return true end
  local due = children:next_expiry()
  local handle = runtime.measurement_timer
  -- An earlier timer can wake and follow a moving deadline; normal samples
  -- never create/cancel a timer each time they update their timestamp.
  if handle and due and runtime.measurement_due <= due then return true end
  local scheduler = context._scheduler or context._thread
  if handle then
    runtime.measurement_timer, runtime.measurement_due = nil, nil
    runtime.timers[handle] = nil
    scheduler:cancel_timer(handle)
  end
  if not due then return true end
  local now_ms, err = actor_now_ms(context)
  if not now_ms then return nil, err end
  local public_epoch = runtime.public_epoch
  handle = scheduler:call_with_delay(math.max(0.001, (due-now_ms)/1000), function()
    if runtime.measurement_timer ~= handle then return end
    runtime.timers[handle] = nil
    runtime.measurement_timer, runtime.measurement_due = nil, nil
    context:_dispatch({kind="measurement_expiry", public_epoch=public_epoch})
  end, "uwb-measurement")
  if not handle then return nil, "measurement_timer_schedule_failed" end
  runtime.measurement_timer, runtime.measurement_due = handle, due
  runtime.timers[handle] = true
  return true
end

function Context:_dispatch(event)
  if event.kind == "stop" then self._runtime.stop_event_pending = false end
  if event.kind == "purge" then self._runtime.purge_event_pending = false end
  if self._runtime.purge_complete and event.kind ~= "purge" then return end
  if self._runtime.purge_requested and event.kind ~= "purge"
      and event.kind ~= "quarantine" then
    return
  end
  if event.kind ~= "purge" and event.kind ~= "quarantine"
      and event.kind ~= "transport_event"
      and event.kind ~= "backoff_wakeup"
      and event.public_epoch ~= self._runtime.public_epoch then
    self._runtime.stale_public_events = self._runtime.stale_public_events + 1
    return
  end
  if phase_name(self) == board_phase.NAME.STOPPING and event.kind ~= "purge"
      and event.kind ~= "quarantine" then
    return
  end
  if event.kind ~= "quarantine" and event.kind ~= "purge" then
    local quarantined = self._registry:is_quarantined(self)
    if quarantined then return end
  end
  self._dispatching = true
  local refresh_started = event.kind == "refresh" and require("config").timing_diagnostics == true
    and actor_now_ms(self)
  -- The first snapshot enters READY during this dispatch. Preserve its
  -- exact-input pure computations for the first batch as well as later ones.
  -- Storage, deadlines and authority are still checked for every frame.
  local phase = phase_name(self)
  local reuse = phase == board_phase.NAME.AWAITING_SNAPSHOT
      and event.kind == "transport_event" and event.transport_kind == "SNAPSHOT_RECEIVED"
    or phase == board_phase.NAME.READY and (event.kind == "transport_event" or event.kind == "candidate"
      or event.kind == "measurement_expiry"
      or event.kind == "refresh" and event.payload == true)
  local ok, result, err = computation_cache.run_owned(self, reuse, function()
    if event.kind == "start" then return self:_handle_start() end
    if event.kind == "candidate" then return self:_handle_candidate(event.payload) end
    if event.kind == "intent" then
      return self:_handle_intent(event.payload, event.asserted_board_id)
    end
    if event.kind == "refresh" then return self:_handle_refresh(event.payload) end
    if event.kind == "rotate_controller" then
      return self:_handle_controller_rotation(event.asserted_board_id)
    end
    if event.kind == "rotate_tls_identity" then
      return self:_handle_tls_identity_rotation(
        event.payload, event.asserted_board_id)
    end
    if event.kind == "transport_event" then
      return self:_handle_transport_event(event)
    end
    if event.kind == "backoff_wakeup" then
      return self:_handle_backoff_wakeup(event)
    end
    if event.kind == "tls_rotation_deadline" then
      return self:_handle_tls_rotation_deadline(event)
    end
    if event.kind == "measurement_expiry" then
      local now_ms, clock_err = actor_now_ms(self)
      if not now_ms then return nil, clock_err end
      return safe_adapter_call(self._children, "expire_telemetry", self._scope, now_ms)
    end
    if event.kind == "stop" then return self:_handle_stop() end
    if event.kind == "quarantine" then return self:_handle_quarantine(event.reason) end
    if event.kind == "purge" then return self:_handle_purge(event.reason) end
    return nil, "unknown_actor_event"
  end)
  if refresh_started then
    pcall(function()
      require("log").info(string.format("RL refresh presentation=%s start=%d end=%d ok=%s",
        tostring(event.payload == true), refresh_started, actor_now_ms(self), tostring(ok and not not result)))
    end)
  end
  if ok and result then
    local scheduled, expiry_ok, expiry_err = pcall(schedule_measurement_expiry, self)
    if not scheduled or not expiry_ok then
      ok, result, err = true, nil, expiry_err or "measurement_timer_schedule_failed"
    end
  end
  if not ok or not result then
    local failure = not ok and "actor_callback_failed" or err or "actor_event_rejected"
    local command_rejection = event.kind == "intent" and (
      err == "logical_intent_capacity_reached"
        or err == "logical_intent_record_busy"
        or err == "board_claim_required"
        or err == "intent_board_identity_mismatch"
        or err == "board_authority_unavailable"
        or err == "board_authority_conflict"
        or err == "board_authority_invalid"
    )
    if command_rejection then
      if type(self._on_error) == "function" then pcall(self._on_error, err) end
    elseif event.kind ~= "purge" and event.kind ~= "quarantine" then
      actor_failure(self, failure)
    elseif type(self._on_error) == "function" then
      pcall(self._on_error, failure)
    end
    self._dispatching = false
    report_parent(self)
    return nil, failure
  end
  self._dispatching = false
  report_parent(self)
  return result
end

local TRANSPORT_MARKER_KEYS = {
    context_incarnation = true,
    actor_generation = true,
    transport_generation = true,
    session_binding = true,
    socket_marker = true,
}

function Context:_post_transport_event(marker, transport_kind, payload)
  if self._runtime.purge_requested or self._runtime.purge_complete then
    return nil, "board_context_stopping"
  end

  if not exact_keys(marker, TRANSPORT_MARKER_KEYS)
      or type(marker.actor_generation) ~= "number"
      or marker.actor_generation ~= floor(marker.actor_generation)
      or marker.actor_generation < 0
      or type(marker.transport_generation) ~= "number"
      or marker.transport_generation ~= floor(marker.transport_generation)
      or marker.transport_generation < 1
      or not valid_identifier(marker.context_incarnation, 128)
      or not valid_identifier(marker.session_binding, 128)
      or not valid_identifier(marker.socket_marker, 128) then
    return nil, "invalid_transport_event_marker"
  end
  if TRANSPORT_EVENT[transport_kind] ~= true then
    return nil, "invalid_transport_event_kind"
  end
  if type(payload) ~= "table" then return nil, "invalid_transport_event_payload" end
  local copied, copy_err = copy_payload(payload)
  if not copied then return nil, copy_err end
  if self._runtime.pending_transport_events >= MAX_PENDING_TRANSPORT_EVENTS then
    return nil, "transport_event_capacity_reached"
  end
  local event = {
    kind = "transport_event",
    context_incarnation = marker.context_incarnation,
    actor_generation = marker.actor_generation,
    transport_generation = marker.transport_generation,
    session_binding = marker.session_binding,
    socket_marker = marker.socket_marker,
    transport_kind = transport_kind,
    payload = copied,
  }
  self._runtime.pending_transport_events = self._runtime.pending_transport_events + 1
  self._runtime.pending_presentation_refresh = nil
  local call_ok, result = pcall(function()
    return self._thread:queue_event(function()
      self._runtime.pending_transport_events =
          math.max(0, self._runtime.pending_transport_events - 1)
      self:_dispatch(event)
    end)
  end)
  if not call_ok or result == false then
    self._runtime.pending_transport_events =
        math.max(0, self._runtime.pending_transport_events - 1)
    return nil, "parent_thread_queue_failed"
  end
  return result == nil and true or result
end

local function queue_public(context, kind, payload, reason, asserted_board_id)
  local runtime = context._runtime
  if runtime.purge_complete and kind ~= "purge" then
    return nil, "board_context_purged"
  end
  if runtime.purge_requested and kind ~= "purge" then
    return nil, "board_context_stopping"
  end
  if runtime.stop_requested and kind ~= "stop" then
    return nil, "board_context_stopping"
  end
  local pending_field
  if kind == "refresh" and payload == true and phase_name(context) == board_phase.NAME.READY then
    pending_field = "pending_presentation_refresh"
  else
    -- A refresh after intervening work must see its result.
    runtime.pending_presentation_refresh = nil
    if kind == "candidate" then pending_field = "pending_candidate" end
  end
  local pending = pending_field and runtime[pending_field]
  if pending and pending.public_epoch == runtime.public_epoch then
    pending.payload = payload
    return true
  end
  local event = {
    kind = kind,
    payload = payload,
    reason = reason,
    asserted_board_id = asserted_board_id,
    public_epoch = runtime.public_epoch,
  }
  if kind == "purge" then return queue_on_parent(context, event) end
  if runtime.pending_public_events >= MAX_PENDING_PUBLIC_EVENTS then
    return nil, "public_event_capacity_reached"
  end
  if pending_field then runtime[pending_field] = event end
  runtime.pending_public_events = runtime.pending_public_events + 1
  local call_ok, result = pcall(function()
    return context._thread:queue_event(function()
      runtime.pending_public_events =
          math.max(0, runtime.pending_public_events - 1)
      if pending_field and runtime[pending_field] == event then runtime[pending_field] = nil end
      context:_dispatch(event)
    end)
  end)
  if not call_ok or result == false then
    if pending_field and runtime[pending_field] == event then runtime[pending_field] = nil end
    runtime.pending_public_events =
        math.max(0, runtime.pending_public_events - 1)
    return nil, "parent_thread_queue_failed"
  end
  return result == nil and true or result
end

local function owner_inline_purge(context, reason)
  if reason ~= "parent_removed" then return nil, "inline_purge_reason_invalid" end
  if context._dispatching then return nil, "inline_purge_actor_busy" end
  if context._runtime.purge_complete and context._runtime.owner_cleanup_complete then
    return true
  end
  if not context._runtime.purge_requested then invalidate_public_events(context) end
  context._runtime.purge_requested = true
  context._runtime.purge_event_pending = true
  local purged, purge_err = context:_dispatch({
    kind = "purge",
    reason = "parent_removed",
  })
  if not purged then return nil, purge_err or "synchronous_purge_failed" end
  if not context._runtime.purge_complete
      or not context._runtime.owner_cleanup_complete then
    return nil, "synchronous_purge_incomplete"
  end
  return true
end

function board_context.new(options)
  options = options or {}
  local parent_id = options.parent_id
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local thread = options.thread
  if type(thread) ~= "table" or type(thread.queue_event) ~= "function" then
    return nil, "parent_thread_queue_unavailable"
  end
  if type(options.registry) ~= "table" then return nil, "board_registry_required" end
  if not has_methods(options.registry, {
    "register", "bind_verified_board", "bind_child", "unbind_child",
    "is_quarantined", "quarantine_context", "retry_quarantine",
    "mark_stopping", "remove",
  }) then
    return nil, "board_registry_contract_incomplete"
  end
  if not has_methods(options.transport, {
    "start", "observe_candidate", "refresh", "propose_request",
    "submit_exact", "handle_event", "stop", "close_socket",
  }) then
    return nil, "board_transport_contract_incomplete"
  end
  if not has_methods(options.capsule, {
    "inspect_and_recover", "enqueue_intent", "prepare_hello", "prepare_attempt",
    "apply_control_result", "authenticate_board", "apply_snapshot", "checkpoint_result",
    "checkpoint_transport_closed", "quarantine", "begin_purge",
    "finish_purge", "verify_checkpoint", "read_committed", "read_terminal",
  }) then
    return nil, "board_capsule_contract_incomplete"
  end
  if not has_methods(options.children, {"reconcile", "purge"}) then
    return nil, "board_child_lifecycle_contract_incomplete"
  end
  if options.expected_board_id ~= nil and not board_identity.valid(options.expected_board_id) then
    return nil, "invalid_expected_board_identity"
  end
  if options.max_candidates ~= nil and (not finite_number(options.max_candidates)
      or options.max_candidates ~= floor(options.max_candidates)
      or options.max_candidates < 1 or options.max_candidates > 64) then
    return nil, "invalid_candidate_capacity"
  end
  if options.candidate_ttl_ms ~= nil and (not finite_number(options.candidate_ttl_ms)
      or options.candidate_ttl_ms ~= floor(options.candidate_ttl_ms)
      or options.candidate_ttl_ms < 1000 or options.candidate_ttl_ms > 600000) then
    return nil, "invalid_candidate_ttl"
  end
  if options.now_ms ~= nil and type(options.now_ms) ~= "function" then
    return nil, "invalid_actor_clock"
  end
  if options.jitter_ms ~= nil and type(options.jitter_ms) ~= "function" then
    return nil, "invalid_backoff_jitter"
  end
  if options.on_terminal ~= nil and type(options.on_terminal) ~= "function" then
    return nil, "invalid_terminal_callback"
  end
  if options.max_intents ~= nil and (not finite_number(options.max_intents)
      or options.max_intents ~= floor(options.max_intents)
      or options.max_intents < 1 or options.max_intents > 8) then
    return nil, "invalid_intent_capacity"
  end

  next_incarnation = next_incarnation + 1
  local incarnation_id = options.incarnation_id
      or (parent_id .. ":" .. tostring(next_incarnation))
  if not valid_identifier(incarnation_id, 128) then
    return nil, "invalid_context_incarnation"
  end

  local context = setmetatable({
    _parent_id = parent_id,
    _incarnation_id = incarnation_id,
    _expected_board_id = options.expected_board_id,
    _thread = thread,
    _registry = options.registry,
    _scheduler = options.scheduler,
    _transport = options.transport,
    _capsule = options.capsule,
    _children = options.children,
    _on_error = options.on_error,
    _on_terminal = options.on_terminal,
    _max_candidates = options.max_candidates or 8,
    _candidate_ttl_ms = options.candidate_ttl_ms or DEFAULT_CANDIDATE_TTL_MS,
    _max_intents = options.max_intents or 8,
    _now_ms = options.now_ms or function() return os.time() * 1000 end,
    _jitter_ms = options.jitter_ms or function(_, maximum) return maximum end,
    _dispatching = false,
    _runtime = {
      phase_state = board_phase.initial(),
      timers = {},
      sockets = {},
      session = {},
      candidates = {},
      candidate_order = {},
      intents = {},
      intent_order = {},
      live_intent_by_record = {},
      capsule = nil,
      capsule_loaded = false,
      capsule_generation = nil,
      capsule_digest = nil,
      capsule_board_id = nil,
      loaded_lifecycle_state = nil,
      load_kind = nil,
      migration_phase = nil,
      claim_required = false,
      identity_pin_sha256 = nil,
      snapshot_ready = false,
      authentication = nil,
      snapshot = nil,
      session_binding = nil,
      socket_marker = nil,
      transport_generation = 0,
      verified_tls_leaf_sha256 = nil,
      active_claim_marker = nil,
      claim_gate_checked = false,
      active_handshake_marker = nil,
      handshake_gate_checked = false,
      hello_binding = nil,
      active_write_marker = nil,
      write_gate_checked = false,
      rotation_requested = false,
      rotation_finalization_pending = false,
      active_rotation_marker = nil,
      rotation_write_gate_checked = false,
      tls_rotation_phase = false,
      tls_rotation_candidate_pin_sha256 = nil,
      tls_probe_authenticated = false,
      tls_rotation_requested = false,
      tls_rotation_command = nil,
      active_tls_rotation_marker = nil,
      tls_rotation_write_gate_checked = false,
      tls_rotation_deadline_timer = nil,
      tls_rotation_deadline_epoch_ms = nil,
      in_flight_by_message = {},
      active_message_id = nil,
      stale_transport_events = 0,
      stale_public_events = 0,
      public_epoch = 0,
      pending_transport_events = 0,
      pending_public_events = 0,
      purge_requested = false,
      purge_event_pending = false,
      stop_requested = false,
      stop_event_pending = false,
      durable_quarantined = false,
      quarantine_complete = false,
      registry_removed = false,
      owner_cleanup_complete = false,
      terminal_recovery_pending = false,
      stopping = false,
      purge_started = false,
      purge_complete = false,
      cleanup_error = false,
      last_now_ms = 0,
    },
  }, Context)
  context._scope = setmetatable({_context = context}, Scope)

  local registered, register_err = options.registry:register(
    context,
    parent_id,
    function(reason)
      return queue_on_parent(context, {
        kind = "quarantine",
        reason = reason,
        generation = generation(context),
      })
    end
  )
  if not registered then return nil, register_err end
  local inline_purge_capability = function(reason)
    return owner_inline_purge(context, reason)
  end
  return context, inline_purge_capability
end

-- A scheduling hint only; never substitutes for actor-owned admission checks.
function Context:is_ready()
  return phase_name(self) == board_phase.NAME.READY
end

function Context:start()
  return queue_public(self, "start")
end

function Context:observeCandidate(candidate)
  if type(candidate) ~= "table" then return nil, "invalid_candidate" end
  local copied, err = copy_payload(candidate)
  if not copied then return nil, err end
  if not board_identity.valid(copied.board_id) then return nil, "invalid_candidate_board_identity" end
  if self._expected_board_id and copied.board_id ~= self._expected_board_id then
    return nil, "candidate_board_identity_mismatch"
  end
  return queue_public(self, "candidate", copied)
end

function Context:submitIntent(intent)
  if type(intent) ~= "table" then return nil, "invalid_logical_intent" end
  local copied, err = copy_payload(intent)
  if not copied then return nil, err end
  if not valid_logical_intent(copied) then return nil, "invalid_logical_intent" end
  local asserted_board_id = copied.board_id
  if asserted_board_id ~= nil then
    if not board_identity.valid(asserted_board_id) then
      return nil, "invalid_intent_board_identity"
    end
    if self._expected_board_id and asserted_board_id ~= self._expected_board_id then
      return nil, "intent_board_identity_mismatch"
    end
  end
  local projected, projection_err = logical_projection(copied)
  if not projected then return nil, projection_err end
  return queue_public(self, "intent", projected, nil, asserted_board_id)
end

function Context:refresh(presentation_only)
  return queue_public(self, "refresh", presentation_only == true)
end

function Context:rotateController(asserted_board_id)
  if asserted_board_id ~= nil then
    if not board_identity.valid(asserted_board_id) then
      return nil, "invalid_rotation_board_identity"
    end
    if self._expected_board_id
        and asserted_board_id ~= self._expected_board_id then
      return nil, "rotation_board_identity_mismatch"
    end
  end
  return queue_public(
    self, "rotate_controller", nil, nil, asserted_board_id)
end

function Context:rotateTlsIdentity(command, asserted_board_id)
  if type(command) ~= "table" then
    return nil, "invalid_tls_identity_rotation_command"
  end
  if asserted_board_id ~= nil then
    if not board_identity.valid(asserted_board_id) then
      return nil, "invalid_tls_identity_rotation_board_identity"
    end
    if self._expected_board_id
        and asserted_board_id ~= self._expected_board_id then
      return nil, "tls_identity_rotation_board_identity_mismatch"
    end
  end
  local stable, copy_err = copy_capsule(command)
  if not stable then return nil, copy_err end
  return queue_public(
    self, "rotate_tls_identity", stable, nil, asserted_board_id)
end

function Context:stop()
  if self._runtime.purge_requested or self._runtime.purge_complete then
    return nil, "board_context_stopping"
  end
  if self._runtime.stop_event_pending then return true end
  if not self._runtime.stop_requested then
    self._runtime.stop_requested = true
    invalidate_public_events(self)
  end
  self._runtime.stop_event_pending = true
  local queued, queue_err = queue_public(self, "stop")
  if not queued then self._runtime.stop_event_pending = false end
  return queued, queue_err
end

function Context:purge(reason)
  if self._runtime.purge_complete and self._runtime.owner_cleanup_complete then
    return true
  end
  if self._runtime.purge_event_pending then return true end
  local safe_reason = reason == "parent_removed" and reason or "explicit_purge"
  local prior_purge_requested = self._runtime.purge_requested
  if not prior_purge_requested then invalidate_public_events(self) end
  self._runtime.purge_requested = true
  self._runtime.purge_event_pending = true
  local queued, queue_err = queue_public(self, "purge", nil, safe_reason)
  if not queued then
    self._runtime.purge_requested = prior_purge_requested
        or self._runtime.terminal_recovery_pending
    self._runtime.purge_event_pending = false
  end
  return queued, queue_err
end

return board_context
