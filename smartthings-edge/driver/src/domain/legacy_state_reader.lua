local board_identity = require "domain.board_identity"
local canonical = require "domain.canonical"
local capsule_proof = require "domain.capsule_proof"
local capsule_schema = require "domain.capsule_schema"
local lan_operation_hash = require "domain.lan_operation_hash"
local lan_version = require "domain.lan_version"
local uint = require "domain.uint"

local reader = {}

local LEGACY_LIMITS = {max_depth = 24, max_nodes = 4096, max_bytes = 262144}

-- Legacy schema 2/3/4 persisted metre values as finite floating-point numbers,
-- so canonical.snapshot cannot be used at this read boundary. Take one bounded
-- plain-table snapshot with the same metatable/cycle/key protections while
-- admitting finite numbers; all values copied into v5 are normalized below.
local function legacy_snapshot_value(value, state, depth)
  if depth > LEGACY_LIMITS.max_depth then return nil, "legacy_depth_limit" end
  state.nodes = state.nodes + 1
  if state.nodes > LEGACY_LIMITS.max_nodes then return nil, "legacy_node_limit" end
  local kind = type(value)
  if kind == "nil" or kind == "boolean" then
    state.bytes = state.bytes + 3
    if state.bytes > LEGACY_LIMITS.max_bytes then return nil, "legacy_size_limit" end
    return value
  end
  if kind == "string" then
    state.bytes = state.bytes + #value + 16
    if state.bytes > LEGACY_LIMITS.max_bytes then return nil, "legacy_size_limit" end
    return value
  end
  if kind == "number" then
    if value ~= value or value == math.huge or value == -math.huge then
      return nil, "legacy_non_finite_number"
    end
    state.bytes = state.bytes + 32
    if state.bytes > LEGACY_LIMITS.max_bytes then return nil, "legacy_size_limit" end
    return value
  end
  if kind ~= "table" then return nil, "legacy_unsupported_type" end
  if getmetatable(value) ~= nil then return nil, "legacy_metatable" end
  if state.active[value] then return nil, "legacy_cycle" end
  state.active[value] = true
  local copy = {}
  local key = next(value, nil)
  while key ~= nil do
    if type(key) ~= "string"
        and not (type(key) == "number" and key == math.floor(key) and key >= 1) then
      state.active[value] = nil
      return nil, "legacy_unsupported_key"
    end
    state.bytes = state.bytes + (type(key) == "string" and #key or 16)
    if state.bytes > LEGACY_LIMITS.max_bytes then
      state.active[value] = nil
      return nil, "legacy_size_limit"
    end
    local child, child_err = legacy_snapshot_value(
      rawget(value, key), state, depth + 1)
    if child_err then state.active[value] = nil; return nil, child_err end
    copy[key] = child
    key = next(value, key)
  end
  state.active[value] = nil
  return copy
end

local function legacy_snapshot(value)
  return legacy_snapshot_value(value, {active = {}, nodes = 0, bytes = 0}, 0)
end

-- This module is deliberately projection-only. It neither receives a driver
-- nor exposes a commit API, so schema 2/3/4 remain read-only migration sources.
-- Missing identity is never inferred from initialization order or parent count.

local function safe_uint(value, maximum, default)
  if value == nil then return default end
  if type(value) == "number" then
    if value < 0 or value ~= math.floor(value) then return nil end
    value = tostring(value)
  end
  if not uint.valid(value, maximum or 20) then return nil end
  return value
end

local function quarantine(board_id, source_schema, reason_code, stored_board_id)
  local body = capsule_schema.new_body(board_id)
  local migration = {
    phase = capsule_schema.MIGRATION_PHASE.QUARANTINED,
    reason_code = reason_code,
  }
  if source_schema == 2 or source_schema == 3 or source_schema == 4 then
    migration.source_schema = source_schema
  end
  body.migration = migration
  return {
    status = capsule_schema.MIGRATION_PHASE.QUARANTINED,
    body = body,
    diagnostic = {
      reason_code = reason_code,
      source_schema = source_schema,
      stored_board_id = stored_board_id,
    },
  }
end

local function validate_selected_source(source, source_schema, board_id)
  if source_schema == 4 and source.schema_version ~= 3 then
    return nil, source_schema, "legacy_board_entry_schema_invalid", source.board_id
  end
  if not board_identity.valid(source.board_id) then
    return nil, source_schema, "legacy_board_identity_missing_or_invalid", source.board_id
  end
  if source.board_id ~= board_id then
    return nil, source_schema, "legacy_board_identity_mismatch", source.board_id
  end
  return source, source_schema
end

local function select_source(root, board_id)
  if type(root) ~= "table" then return nil, nil, "legacy_root_not_table" end
  if getmetatable(root) ~= nil then return nil, nil, "legacy_metatable" end
  local version = rawget(root, "schema_version")
  if version == 2 or version == 3 then
    -- Schema 2/3 is a single-board object, so the complete legacy root is the
    -- isolation unit and must be copied before any field is trusted.
    local stable, snapshot_err = legacy_snapshot(root)
    if not stable then return nil, version, snapshot_err end
    return validate_selected_source(stable, version, board_id)
  end
  if version ~= 4 then
    return nil, version, "unsupported_legacy_schema"
  end
  -- Schema 4 is a shared multi-board container. Do not walk it: a corrupt,
  -- cyclic, or oversized sibling must not quarantine the selected board.
  local boards = rawget(root, "boards")
  if type(boards) ~= "table" then
    return nil, version, "unsupported_legacy_schema"
  end
  if getmetatable(boards) ~= nil then
    return nil, version, "legacy_metatable"
  end
  local source = rawget(boards, board_id)
  if type(source) ~= "table" then return nil, version, "legacy_board_entry_absent" end
  local stable, snapshot_err = legacy_snapshot(source)
  if not stable then return nil, version, snapshot_err end
  return validate_selected_source(stable, version, board_id)
end

local function copy_identity(source, body)
  for _, field in ipairs({"pin_sha256", "factory_record_sha256", "tls_spki_sha256"}) do
    local legacy_field = field == "pin_sha256" and "identity_pin_sha256" or field
    if source[legacy_field] ~= nil then body.identity[field] = source[legacy_field] end
  end
  if source.legacy_forbidden ~= nil then
    if type(source.legacy_forbidden) ~= "boolean" then return nil end
    body.identity.legacy_forbidden = source.legacy_forbidden
  end
  return true
end

local function copy_controller(source, body)
  local token_present = source.pairing_token ~= nil
  local proof_present = source.pairing_proof_key ~= nil
  local tuple_present = token_present or proof_present
      or source.pairing_credential_id ~= nil or source.pairing_key_id ~= nil
      or source.pairing_credential_generation ~= nil
      or source.current_credential_generation ~= nil
  if not tuple_present then return true end
  if token_present == proof_present then return nil end

  local pairing_generation = safe_uint(source.pairing_credential_generation, 10)
  local current_generation = safe_uint(source.current_credential_generation, 10)
  if source.pairing_credential_generation ~= nil and not pairing_generation then return nil end
  if source.current_credential_generation ~= nil and not current_generation then return nil end
  if pairing_generation and current_generation
      and pairing_generation ~= current_generation then return nil end
  local generation = pairing_generation or current_generation
  local epoch = safe_uint(type(source.board) == "table" and source.board.epoch, 20)
  local key_id = safe_uint(source.pairing_key_id, 10)
  local material = token_present and source.pairing_token or source.pairing_proof_key
  if not board_identity.valid(source.pairing_credential_id)
      or type(material) ~= "string" or not generation or not epoch or not key_id then
    return nil
  end
  body.controller = {
    credential_id = source.pairing_credential_id,
    key_id = key_id,
    generation = generation,
    epoch = epoch,
    credential_kind = proof_present and "proof_key" or "legacy_token",
    credential_material = material,
  }
  return true
end

local function copy_control(source, body)
  local board = source.board
  if type(board) ~= "table" then return nil end
  local values = {
    inbound_epoch = safe_uint(board.epoch, 20, "0"),
    last_inbound_sequence = safe_uint(board.last_sequence, 20, "0"),
    outbound_epoch = safe_uint(source.outbound_epoch, 20, "0"),
    last_reserved_sequence = safe_uint(source.outbound_sequence, 20, "0"),
    last_board_revision = safe_uint(board.last_revision, 20, "0"),
    last_policy_revision = safe_uint(board.last_policy_revision, 20, "0"),
    snapshot_generation = safe_uint(source.snapshot_generation, 20, "0"),
    -- Legacy LAN journals are not capsule-authenticated authority. Migration
    -- deliberately resets negotiation and requires a new authenticated exact
    -- legacy compatibility exchange before any upgrade probe.
    lan_version = body.control.lan_version,
  }
  for key, value in pairs(values) do
    if key ~= "lan_version" and value == nil then return nil end
  end
  body.control = values
  return true
end

local function copy_record(record, record_id)
  if type(record) ~= "table" or record.record_id ~= record_id then return nil end
  local copied = {
    record_id = record_id,
    registration_id = record.registration_id,
    device_id = record.device_id,
    fingerprint = record.fingerprint,
    alias = record.alias,
    authorization_status = record.authorization_status,
    status_generation = safe_uint(record.status_generation, 20, "0"),
    credential_generation = safe_uint(record.credential_generation, 10, "0"),
    board_revision = safe_uint(record.board_revision, 20, "0"),
    policy_revision = safe_uint(record.policy_revision, 20, "0"),
  }
  if record.threshold_meters ~= nil then
    if type(record.threshold_meters) ~= "number"
        or record.threshold_meters < 0.1 or record.threshold_meters > 30 then
      return nil
    end
    copied.threshold_mm = math.floor(record.threshold_meters * 1000 + 0.5)
  end
  if record.local_authorization_blocked ~= nil then
    copied.local_authorization_blocked = record.local_authorization_blocked
  end
  if record.capabilities_digest ~= nil then copied.capabilities_digest = record.capabilities_digest end
  return copied
end

local function copy_records(source, body)
  if type(source.records) ~= "table" then return nil end
  local count = 0
  for record_id, record in pairs(source.records) do
    count = count + 1
    if count > 8 then return nil end
    local copied = copy_record(record, record_id)
    if not copied then return nil end
    body.records[record_id] = copied
  end
  return true
end

local LIVE_STATUS = {
  pending = true,
  resultReceived = true,
  attemptUncertain = true,
  retryAuthorized = true,
}

local REQUIRES_TYPED_BINDING = {
  attemptUncertain = true,
  retryAuthorized = true,
}

local DECISION_ACTION = {
  approve = "approve",
  reject = "reject",
  revoke = "revoke",
  deleteRegistration = "delete",
}

local function typed_application_binding(
    request, record_id, operation, arguments, record)
  local has_payload = request.application_payload ~= nil
  local has_type = request.application_message_type ~= nil
  local has_hash = request.operation_hash ~= nil
  local has_operation_type = request.operation_type ~= nil
  local has_any = has_payload or has_type or has_hash or has_operation_type
  if not has_any then
    if REQUIRES_TYPED_BINDING[request.status] then return nil end
    return false
  end
  if not has_payload or not has_type or not has_hash then return nil end

  local calculated_hash, calculated_type, operation_id =
    lan_operation_hash.calculate(request.application_payload)
  if not calculated_hash or calculated_hash ~= request.operation_hash
      or calculated_type ~= request.application_message_type
      or operation_id ~= request.request_id
      or request.application_payload.recordId ~= record_id
      or type(record) ~= "table"
      or request.application_payload.registrationId ~= record.registration_id
      or request.application_payload.deviceId ~= record.device_id
      or (has_operation_type and request.operation_type ~= calculated_type) then
    return nil
  end
  if operation == "setThreshold" then
    if calculated_type ~= "threshold.set"
        or request.application_payload.thresholdMm ~= arguments.threshold_mm then
      return nil
    end
  elseif calculated_type ~= "registration.decision"
      or request.application_payload.action ~= DECISION_ACTION[operation] then
    return nil
  end
  return {
    operation_type = calculated_type,
    operation_hash = calculated_hash,
  }
end

local function normalize_request(request, fallback_record_id, record)
  if type(request) ~= "table" then return nil end
  if request.record_id ~= nil and request.record_id ~= fallback_record_id then return nil end
  if not LIVE_STATUS[request.status] and request.status ~= "acknowledged" then return nil end
  local intent_id = request.request_id
  local record_id = fallback_record_id
  local operation = request.operation
  if not capsule_schema.valid_parent_id(intent_id)
      or not capsule_schema.valid_parent_id(record_id)
      or (operation ~= "setThreshold" and DECISION_ACTION[operation] == nil) then
    return nil
  end
  local arguments = {}
  if operation == "setThreshold" then
    if type(request.arguments) ~= "table" then return nil end
    for key in pairs(request.arguments) do
      if key ~= "meters" then return nil end
    end
    local meters = request.arguments.meters
    if type(meters) ~= "number" or meters < 0.1 or meters > 30 then return nil end
    arguments.threshold_mm = math.floor(meters * 1000 + 0.5)
  elseif request.arguments ~= nil then
    if type(request.arguments) ~= "table" or next(request.arguments) ~= nil then return nil end
  end
  -- Legacy status bytes are not capsule-authenticated proofs. All unresolved
  -- statuses are deliberately reduced to PENDING; typed payload state, when
  -- present (and always for uncertain/retry states), must bind exactly before
  -- its operation hash is retained.
  local binding = typed_application_binding(
    request, record_id, operation, arguments, record)
  if binding == nil then return nil end
  local created_order = safe_uint(request.created_at_ms, 20, "0")
  if not created_order then return nil end
  return {
    request = request,
    intent_id = intent_id,
    record_id = record_id,
    operation = operation,
    arguments = arguments,
    created_order = created_order,
    status = request.status,
    operation_type = binding and binding.operation_type or nil,
    operation_hash = binding and binding.operation_hash or nil,
    record = record,
  }
end

local function copy_intent(request, fallback_record_id, record)
  local normalized = normalize_request(request, fallback_record_id, record)
  if not normalized then return nil end
  if normalized.status == "acknowledged" then
    return false, "acknowledged", normalized
  end
  local intent = capsule_schema.new_intent(
    normalized.intent_id, normalized.record_id, normalized.operation,
    normalized.arguments, normalized.created_order,
    normalized.operation_type, normalized.operation_hash)
  if not intent then return nil end
  return intent, nil, normalized
end

local function copy_intents(source, body)
  if type(source.pending_requests) ~= "table" then return nil end
  local count = 0
  local live_records = {}
  local normalized_requests = {}
  for fallback_record_id, request in pairs(source.pending_requests) do
    count = count + 1
    if count > 8 then return nil end
    local copied, status, normalized = copy_intent(
      request, fallback_record_id, body.records[fallback_record_id])
    if not normalized or normalized_requests[fallback_record_id] then return nil end
    normalized_requests[fallback_record_id] = normalized
    if copied then
      if body.intents[copied.intent_id]
          or live_records[copied.record_id] then return nil end
      body.intents[copied.intent_id] = copied
      live_records[copied.record_id] = copied.intent_id
      if copied.operation == "reject" and body.records[copied.record_id] then
        -- The legacy command path blocks ranging before transport. Preserve
        -- that fail-closed privacy state even when the old record omitted the
        -- derived marker; terminal operations remove the record below.
        body.records[copied.record_id].local_authorization_blocked = true
      end
    elseif status ~= "acknowledged" then
      return nil
    end
  end
  return normalized_requests
end

local OPTIONAL_TOMBSTONE_UINT = {
  acknowledged_revision = 20,
  board_revision = 20,
  tombstone_generation = 20,
  credential_generation = 20,
  revoked_at_ms = 20,
}

local function copy_tombstone(value, record_id)
  if type(value) ~= "table" then return nil end
  local request = value.request
  if request ~= nil and type(request) ~= "table" then return nil end
  if value.record_id ~= nil and value.record_id ~= record_id then return nil end
  if request and request.record_id ~= nil and request.record_id ~= record_id then return nil end
  if value.operation ~= nil and request and request.operation ~= nil
      and value.operation ~= request.operation then return nil end
  local request_intent_id = request and (request.request_id or request.intent_id)
  if request and request.request_id ~= nil and request.intent_id ~= nil
      and request.request_id ~= request.intent_id then return nil end
  local tombstone_intent_id = value.intent_id or value.request_id
  if value.intent_id ~= nil and value.request_id ~= nil
      and value.intent_id ~= value.request_id then return nil end
  if tombstone_intent_id ~= nil and request_intent_id ~= nil
      and tombstone_intent_id ~= request_intent_id then return nil end
  local operation = value.operation or (request and request.operation)
  local normalized_uints = {}
  for field, maximum in pairs(OPTIONAL_TOMBSTONE_UINT) do
    normalized_uints[field] = safe_uint(value[field], maximum)
    if value[field] ~= nil and normalized_uints[field] == nil then return nil end
  end
  local copied = {
    record_id = record_id,
    operation = operation,
    intent_id = tombstone_intent_id or request_intent_id,
    acknowledged_revision = normalized_uints.acknowledged_revision,
    board_state = value.board_state,
    board_revision = normalized_uints.board_revision,
    tombstone_generation = normalized_uints.tombstone_generation,
    credential_generation = normalized_uints.credential_generation,
    revoked_at_ms = normalized_uints.revoked_at_ms,
    reason_code = value.reason_code,
  }
  return copied
end

local REQUEST_LINK_FIELDS = {
  "acknowledged_revision", "result_status_generation",
  "result_credential_generation", "result_board_revision",
  "result_policy_revision", "result_threshold_mm", "last_message_id",
  "last_sequence", "attempt_generation", "attempt_session_nonce",
  "retry_after_session_nonce",
}

local function same_normalized_request(left, right)
  if left.intent_id ~= right.intent_id or left.record_id ~= right.record_id
      or left.operation ~= right.operation or left.status ~= right.status
      or left.created_order ~= right.created_order
      or left.operation_type ~= right.operation_type
      or left.operation_hash ~= right.operation_hash
      or left.arguments.threshold_mm ~= right.arguments.threshold_mm then
    return false
  end
  for _, field in ipairs(REQUEST_LINK_FIELDS) do
    if left.request[field] ~= right.request[field] then return false end
  end
  return true
end

local function terminal_state(operation)
  if operation == "revoke" then return "revoked" end
  if operation == "deleteRegistration" then return "deleted" end
end

local NONTERMINAL_RESULT = {
  approve = "approved",
  reject = "rejected",
}

local function authoritative_tombstone(tombstone, require_acknowledgement)
  local expected_state = terminal_state(tombstone.operation)
  if not expected_state or tombstone.board_state ~= expected_state
      or not tombstone.board_revision or not tombstone.tombstone_generation
      or not tombstone.credential_generation or not tombstone.revoked_at_ms
      or type(tombstone.reason_code) ~= "string"
      or #tombstone.reason_code > 64 then
    return nil
  end
  if require_acknowledgement and not tombstone.acknowledged_revision then return nil end
  if tombstone.acknowledged_revision
      and uint.compare(tombstone.board_revision,
        tombstone.acknowledged_revision) < 0 then
    return nil
  end
  return true
end

local function validate_acknowledged_result(
    normalized, body, acknowledged, record, tombstone)
  local request = normalized.request
  local result_fields
  if normalized.operation == "setThreshold" then
    result_fields = {
      "result_status_generation", "result_board_revision",
      "result_policy_revision", "result_threshold_mm",
    }
  else
    result_fields = {
      "result_status_generation", "result_credential_generation",
      "result_board_revision", "result_policy_revision",
    }
  end
  local present = 0
  for _, field in ipairs(result_fields) do
    if request[field] ~= nil then present = present + 1 end
  end
  if present == 0 then return true end
  if present ~= #result_fields then return nil end

  local result_status = safe_uint(request.result_status_generation, 20)
  local result_board = safe_uint(request.result_board_revision, 20)
  local result_policy = safe_uint(request.result_policy_revision, 20)
  if not result_status or not result_board or not result_policy
      or uint.compare(acknowledged, result_board) < 0
      or uint.compare(body.control.last_policy_revision, result_policy) < 0 then
    return nil
  end
  if record and (uint.compare(record.status_generation, result_status) < 0
      or uint.compare(record.board_revision, result_board) < 0
      or uint.compare(record.policy_revision, result_policy) < 0) then
    return nil
  end
  if tombstone and uint.compare(tombstone.board_revision, result_board) < 0 then
    return nil
  end
  if normalized.operation == "setThreshold" then
    return type(request.result_threshold_mm) == "number"
        and request.result_threshold_mm == normalized.arguments.threshold_mm
        and record ~= nil and record.threshold_mm == request.result_threshold_mm
  end
  local result_credential = safe_uint(request.result_credential_generation, 10)
  return result_credential ~= nil
      and (not record
        or uint.compare(record.credential_generation, result_credential) >= 0)
      and (not tombstone
        or uint.compare(tombstone.credential_generation, result_credential) >= 0)
end

local function validate_acknowledged(normalized, body)
  if normalized.status ~= "acknowledged" then return true end
  local expected_terminal = terminal_state(normalized.operation)
  if expected_terminal then
    local tombstone = body.tombstones[normalized.record_id]
    if not tombstone or tombstone.intent_id ~= normalized.intent_id
        or tombstone.operation ~= normalized.operation
        or not authoritative_tombstone(tombstone, true)
        or safe_uint(normalized.request.acknowledged_revision, 20)
          ~= tombstone.acknowledged_revision then
      return nil
    end
    local record = normalized.record
    if record and record.authorization_status ~= expected_terminal then return nil end
    return validate_acknowledged_result(
      normalized, body, tombstone.acknowledged_revision, record, tombstone)
  end

  local record = body.records[normalized.record_id]
  if not record then return nil end
  if normalized.operation == "setThreshold" then
    if record.authorization_status ~= "approved"
        or record.threshold_mm ~= normalized.arguments.threshold_mm then return nil end
  elseif record.authorization_status ~= NONTERMINAL_RESULT[normalized.operation] then
    return nil
  end
  local acknowledged = safe_uint(normalized.request.acknowledged_revision, 20)
  if not acknowledged or uint.compare(record.board_revision, acknowledged) < 0 then return nil end
  return validate_acknowledged_result(
    normalized, body, acknowledged, record, nil)
end

local function copy_tombstones(source, body, normalized_requests)
  if type(source.tombstones) ~= "table" then return nil end
  local count = 0
  for record_id, value in pairs(source.tombstones) do
    count = count + 1
    if count > 8 then return nil end
    local copied = copy_tombstone(value, record_id)
    if not copied then return nil end
    local normalized = normalized_requests[record_id]
    if value.request ~= nil then
      if not normalized then return nil end
      local nested = normalize_request(
        value.request, record_id, body.records[record_id])
      if not nested or not same_normalized_request(normalized, nested) then return nil end
    elseif normalized then
      return nil
    end
    if normalized then
      if not terminal_state(normalized.operation)
          or copied.operation ~= normalized.operation
          or copied.intent_id ~= normalized.intent_id then return nil end
      if normalized.status ~= "acknowledged"
          and copied.acknowledged_revision ~= nil then return nil end
      local intent = body.intents[normalized.intent_id]
      if normalized.status ~= "acknowledged"
          and (not intent or intent.record_id ~= record_id
            or intent.operation ~= copied.operation) then return nil end
    elseif copied.intent_id ~= nil or not authoritative_tombstone(copied, true) then
      return nil
    end
    body.tombstones[record_id] = copied
    -- Legacy requests.ensure deliberately retained the record beside its
    -- terminal tombstone. V5 uses one subject slot: the tombstone wins and
    -- removes all ranging/alias material while retaining the exact intent.
    body.records[record_id] = nil
  end
  for record_id, normalized in pairs(normalized_requests) do
    local has_tombstone = body.tombstones[record_id] ~= nil
    if (terminal_state(normalized.operation) ~= nil) ~= has_tombstone then return nil end
    if not validate_acknowledged(normalized, body) then return nil end
  end
  return true
end

function reader.read(root, board_id)
  assert(board_identity.valid(board_id), "valid board identity required")
  local source, source_schema, reason, stored_board_id = select_source(
    root, board_id)
  if not source then return quarantine(board_id, source_schema, reason, stored_board_id) end

  local body = capsule_schema.new_body(board_id)
  local copied = copy_identity(source, body) and copy_controller(source, body)
      and copy_control(source, body) and copy_records(source, body)
  local normalized_requests
  if copied then
    normalized_requests = copy_intents(source, body)
    copied = normalized_requests ~= nil
  end
  if copied then copied = copy_tombstones(source, body, normalized_requests) end
  if not copied then
    return quarantine(board_id, source_schema, "legacy_state_shape_invalid", source.board_id)
  end
  -- Canonical v5 deliberately rejects non-integer numbers, while legacy rows
  -- legitimately contain floating-point telemetry and metre thresholds. Bind
  -- the migration to the exact normalized durable projection (and its source
  -- schema) instead of either accepting non-canonical bytes or hashing
  -- transient legacy state that is intentionally discarded.
  local source_digest, digest_err = canonical.digest({
    source_schema = source_schema,
    durable_projection = body,
  })
  if not source_digest then
    return quarantine(board_id, source_schema,
      digest_err or "legacy_source_digest_failed", source.board_id)
  end
  body.migration = {
    phase = capsule_schema.MIGRATION_PHASE.COPIED_UNVERIFIED,
    source_schema = source_schema,
    source_digest = source_digest,
  }
  local projection_digest, projection_err =
    capsule_schema.copied_migration_projection_digest(body)
  if not projection_digest then
    return quarantine(board_id, source_schema,
      projection_err or "legacy_projection_digest_failed", source.board_id)
  end
  body.migration.projection_digest = projection_digest
  local valid = capsule_schema.validate_body(body, board_id)
  if not valid then
    return quarantine(board_id, source_schema, "legacy_projection_invalid", source.board_id)
  end
  return {
    status = capsule_schema.MIGRATION_PHASE.COPIED_UNVERIFIED,
    body = body,
    diagnostic = {
      reason_code = "copy_requires_identity_and_snapshot_validation",
      source_schema = source_schema,
      stored_board_id = source.board_id,
    },
  }
end

local function copied_projection_digest(body)
  return capsule_schema.copied_migration_projection_digest(body)
end

local function validate_new(
    validator, value, expected_type, anchor, previous)
  local ok, validated, validate_err = pcall(
    capsule_proof.validate_new, validator, value, expected_type,
    anchor, nil, previous)
  if not ok or not validated then return nil, validate_err or "proof_invalid" end
  return validated
end

function reader.mark_validated(
    anchor, authentication, snapshot, migration, validator, inbound_floor)
  local stable_anchor, anchor_err = canonical.snapshot(anchor)
  if not stable_anchor then return nil, anchor_err end
  local anchor_valid, capsule_err = capsule_schema.validate_capsule(stable_anchor)
  if not anchor_valid then return nil, capsule_err end
  local copy = canonical.snapshot(stable_anchor.body)
  if copy.migration.phase ~= capsule_schema.MIGRATION_PHASE.COPIED_UNVERIFIED then
    return nil, "migration_not_copied_unverified"
  end
  local projection_digest, projection_err = copied_projection_digest(copy)
  if not projection_digest then return nil, projection_err end
  if projection_digest ~= copy.migration.projection_digest then
    return nil, "migration_projection_changed"
  end

  local authenticated, authentication_err = validate_new(
    validator, authentication, capsule_proof.TYPE.AUTHENTICATION,
    stable_anchor, nil)
  if not authenticated then return nil, authentication_err end
  if next(stable_anchor.body.controller) == nil
      or authenticated.controller_generation ~=
        stable_anchor.body.controller.generation
      or authenticated.board_epoch ~= stable_anchor.body.controller.epoch then
    return nil, "migration_authentication_controller_mismatch"
  end
  local snapshotted, snapshot_err = validate_new(
    validator, snapshot, capsule_proof.TYPE.SNAPSHOT,
    stable_anchor, authenticated)
  if not snapshotted then return nil, snapshot_err end
  if snapshotted.authentication_proof_digest ~= authenticated.proof_digest
      or snapshotted.authentication_generation ~=
        authenticated.authentication_generation then
    return nil, "migration_snapshot_authentication_mismatch"
  end
  local validated, migration_err = validate_new(
    validator, migration, capsule_proof.TYPE.MIGRATION,
    stable_anchor, snapshotted)
  if not validated then return nil, migration_err end
  if validated.source_schema ~= copy.migration.source_schema
      or validated.source_digest ~= copy.migration.source_digest
      or validated.projection_digest ~= copy.migration.projection_digest
      or validated.authentication_proof_digest ~= authenticated.proof_digest
      or validated.authentication_generation ~= authenticated.authentication_generation
      or validated.snapshot_proof_digest ~= snapshotted.proof_digest
      or validated.snapshot_generation ~= snapshotted.snapshot_generation then
    return nil, "migration_proof_binding_mismatch"
  end
  copy.migration.phase = capsule_schema.MIGRATION_PHASE.VALIDATED
  copy.migration.authentication_proof = authenticated
  copy.migration.snapshot_proof = snapshotted
  copy.migration.validation_proof = validated
  if inbound_floor ~= nil then
    local stable_floor, floor_err = canonical.snapshot(inbound_floor)
    if not stable_floor then return nil, floor_err end
    local floor_keys = 0
    for key in pairs(stable_floor) do
      if key ~= "inbound_epoch" and key ~= "last_inbound_sequence"
          and key ~= "completed_lan_version" then
        return nil, "migration_inbound_floor_invalid"
      end
      floor_keys = floor_keys + 1
    end
    if floor_keys ~= 3
        or stable_floor.inbound_epoch ~= copy.control.inbound_epoch
        or stable_floor.last_inbound_sequence ~= uint.increment(
          uint.increment(copy.control.last_inbound_sequence)) then
      return nil, "migration_inbound_floor_invalid"
    end
    local expected_lan = lan_version.establish_compatibility(
      copy.control.lan_version)
    local completed_matches = expected_lan and canonical.equal(
      expected_lan, stable_floor.completed_lan_version)
    if expected_lan and not completed_matches
        and stable_floor.completed_lan_version.controller_identity_initialized == true then
      local initialized = lan_version.initialize_controller_identity(
        expected_lan, stable_floor.completed_lan_version.controller_epoch)
      completed_matches = initialized and canonical.equal(
        initialized, stable_floor.completed_lan_version)
    end
    if not completed_matches then
      return nil, "migration_lan_completion_invalid"
    end
    copy.control.inbound_epoch = stable_floor.inbound_epoch
    copy.control.last_inbound_sequence = stable_floor.last_inbound_sequence
    copy.control.lan_version = stable_floor.completed_lan_version
  end
  if uint.compare(snapshotted.snapshot_generation,
      copy.control.snapshot_generation) < 0 then
    return nil, "migration_snapshot_generation_rollback"
  end
  copy.control.snapshot_generation = snapshotted.snapshot_generation
  if uint.compare(snapshotted.board_revision,
      copy.control.last_board_revision) > 0 then
    copy.control.last_board_revision = snapshotted.board_revision
  end
  if uint.compare(snapshotted.policy_revision,
      copy.control.last_policy_revision) > 0 then
    copy.control.last_policy_revision = snapshotted.policy_revision
  end
  local snapshot_projection, snapshot_projection_err =
    capsule_schema.snapshot_projection_digest(copy)
  if not snapshot_projection then return nil, snapshot_projection_err end
  if snapshotted.snapshot_payload_digest ~= snapshot_projection then
    return nil, "migration_snapshot_projection_mismatch"
  end
  local valid, err = capsule_schema.validate_body(copy, copy.identity.board_id)
  if not valid then return nil, err end
  return copy
end

return reader
