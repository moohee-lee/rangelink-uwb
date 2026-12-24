local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;"
    .. edge_root .. "/driver/src/?/init.lua;"
    .. edge_root .. "/../protocol/generated/lua/?.lua;" .. package.path

package.loaded.log = package.loaded.log or {warn = function() end}

local board_capsule_adapter = require "board_capsule_adapter"
local board_capsule_index = require "board_capsule_index"
local canonical = require "domain.canonical"
local capsule_proof = require "domain.capsule_proof"
local capsule_schema = require "domain.capsule_schema"
local controller_challenge = require "domain.controller_challenge"
local ids = require "domain.ids"
local lan_operation_hash = require "domain.lan_operation_hash"
local lan_transition_hash = require "domain.lan_transition_hash"
local lan_version = require "domain.lan_version"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"

local BOARD_A = "AAAAAAAAAAAAAAAAAAAAAQ"
local BOARD_B = "BBBBBBBBBBBBBBBBBBBBBA"
local BOARD_C = "CCCCCCCCCCCCCCCCCCCCCA"
local PARENT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
local PARENT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
local RECORD_A = "11111111-1111-4111-8111-111111111111"
local RECORD_B = "22222222-2222-4222-8222-222222222222"
local INTENT_A = "33333333-3333-4333-8333-333333333333"
local INTENT_B = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
local HELLO_REQUEST_ID = "44444444-4444-4444-8444-444444444444"
local HELLO_RESULT_ID = "55555555-5555-4555-8555-555555555555"
local SNAPSHOT_ID = "66666666-6666-4666-8666-666666666666"
local APPLICATION_ID = "77777777-7777-4777-8777-777777777777"
local RESULT_ID = "88888888-8888-4888-8888-888888888888"
local SECRET_A = string.rep("S", 42) .. "A"
local SECRET_B = string.rep("T", 42) .. "A"
local TLS_LEAF_SHA256 = string.rep("a", 64)

local replacement_counter = 0
package.preload["st.utils"] = function() return {generate_uuid_v4 = function()
  replacement_counter = replacement_counter + 1
  return string.format("70000000-0000-4000-8000-%012d", replacement_counter)
end} end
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
  if value == nil then return nil end
  return assert(canonical.snapshot(value))
end

local function fake_driver(seed)
  local state = {
    backing = seed or {}, reads = {}, writes = {},
    drop_next_write = false, throw_after_write = false,
  }
  local datastore = setmetatable({}, {
    __index = function(_, key)
      state.reads[#state.reads + 1] = key
      return state.backing[key]
    end,
    __newindex = function(_, key, value)
      state.writes[#state.writes + 1] = key
      if state.drop_next_write then
        state.drop_next_write = false
      else
        state.backing[key] = clone(value)
      end
      if state.throw_after_write then error("injected datastore cut") end
    end,
  })
  return {datastore = datastore}, state
end

local function fake_parent(parent_id, board_id, fields)
  local parent = {
    id = parent_id,
    device_network_id = "uwb:" .. board_id,
    fields = fields or {},
    throw_after_write = false,
    drop_next_write = false,
    write_count = 0,
    drop_on_write_number = nil,
  }
  function parent:get_field(key) return self.fields[key] end
  function parent:set_field(key, value, options)
    assert(type(options) == "table" and options.persist == true)
    self.write_count = self.write_count + 1
    if self.drop_next_write or self.drop_on_write_number == self.write_count then
      self.drop_next_write = false
    else
      self.fields[key] = clone(value)
    end
    if self.throw_after_write then error("injected parent cut") end
    return true
  end
  return parent
end

local function actor_scope(parent_id, board_id)
  return {
    assert_actor = function() return true end,
    parent_id = function() return parent_id end,
    expected_board_id = function() return board_id end,
  }
end

local function json_quote(value)
  value = string.gsub(value, "\\", "\\\\")
  value = string.gsub(value, '"', '\\"')
  return '"' .. value .. '"'
end

local function json_encode(value)
  local kind = type(value)
  if kind == "string" then return json_quote(value) end
  if kind == "number" or kind == "boolean" then return tostring(value) end
  assert(kind == "table")
  local length, array = #value, true
  for key in pairs(value) do
    if type(key) ~= "number" or key < 1 or key > length
        or key ~= math.floor(key) then array = false; break end
  end
  local output = {}
  if array then
    for index = 1, length do output[index] = json_encode(value[index]) end
    return "[" .. table.concat(output, ",") .. "]"
  end
  local keys = {}
  for key in pairs(value) do keys[#keys + 1] = key end
  table.sort(keys)
  for _, key in ipairs(keys) do
    output[#output + 1] = json_quote(key) .. ":" .. json_encode(value[key])
  end
  return "{" .. table.concat(output, ",") .. "}"
end

local function new_adapter(board_id, parent_id, driver, parent, shared_wire_values)
  driver = driver or fake_driver()
  parent = parent or fake_parent(parent_id, board_id)
  local wire_values = shared_wire_values or {}
  local function encode(value)
    local encoded = json_encode(value)
    wire_values[encoded] = clone(value)
    return encoded
  end
  local function decode(encoded)
    local value = wire_values[encoded]
    if value == nil then error("unknown test wire") end
    return clone(value)
  end
  return assert(board_capsule_adapter.new({
    driver = driver, parent = parent, expected_board_id = board_id,
    encode_json = encode, decode_json = decode,
  })), driver, parent, actor_scope(parent_id, board_id), wire_values
end

local function fixture_wire(wire_values, label, value)
  local encoded = "{" .. json_quote(label) .. ":true}"
  wire_values[encoded] = clone(value)
  return encoded
end

local function production_body(board_id, status, secret)
  local body = capsule_schema.new_body(board_id)
  body.controller = {
    credential_id = BOARD_C,
    key_id = "1",
    generation = "1",
    epoch = "9",
    credential_kind = "proof_key",
    credential_material = secret or SECRET_A,
  }
  body.identity.pin_sha256 = TLS_LEAF_SHA256
  body.records[RECORD_A] = {
    record_id = RECORD_A,
    registration_id = BOARD_B,
    device_id = BOARD_C,
    fingerprint = string.rep("F", 42) .. "A",
    alias = "private phone alias",
    authorization_status = status or "approved",
    status_generation = "3",
    credential_generation = "2",
    board_revision = "11",
    policy_revision = "5",
    threshold_mm = 1500,
  }
  body.control.last_board_revision = "11"
  body.control.last_policy_revision = "5"
  body.control.inbound_epoch = "9"
  body.control.last_inbound_sequence = "9"
  body.control.outbound_epoch = "9"
  return body
end

local function target_lan_state(board_id)
  local state = lan_version.new()
  state.controller_epoch = "5"
  state.controller_generation = "1"
  state.controller_identity_initialized = true
  local wire = '{"controllerProof":"' .. SECRET_A .. '","hello":"compat"}'
  local offset = assert(string.find(wire, SECRET_A, 1, true))
  local template = string.sub(wire, 1, offset - 1)
      .. lan_version.CONTROLLER_PROOF_MARKER
      .. string.sub(wire, offset + #SECRET_A)
  state = assert(lan_version.reserve_application_hello(state, {
    wire_template = template, wire_template_sha256 = sha256.hex(template),
    wire_sha256 = sha256.hex(wire), wire_length = tostring(#wire),
    token_value_offset = offset, pairing_credential_id = BOARD_C,
    credential_generation = "1", sequence = "1",
    message_id = HELLO_REQUEST_ID, session_nonce = BOARD_B,
    sent_at_ms = "1", expires_at_ms = "2", kind = "compatibility",
    protocol_minor = 0, transition_generation = "1",
  }, false))
  state = assert(lan_version.establish_compatibility(state))
  local descriptor = {
    transition_id = "99999999-9999-4999-8999-999999999999",
    transition_hash = "pending", controller_epoch = "5",
    controller_generation = "2", board_id = board_id,
    pairing_credential_id = BOARD_C, key_id = "1", board_epoch = "9",
    credential_generation = "1", target_minor = 1,
  }
  descriptor.transition_hash = assert(lan_transition_hash.calculate({
    transition_id = descriptor.transition_id,
    pairing_credential_id = descriptor.pairing_credential_id,
    board_id = descriptor.board_id,
    controller_epoch = descriptor.controller_epoch,
    controller_generation = descriptor.controller_generation,
    board_epoch = descriptor.board_epoch, key_id = descriptor.key_id,
    credential_generation = descriptor.credential_generation,
  }))
  state = assert(lan_version.reserve_upgrade_transition(
    state, false, descriptor))
  state = assert(lan_version.prepare_target(state, "9", "9", descriptor))
  state = assert(lan_version.reserve_target_commit(state))
  state = assert(lan_version.commit_target(state, "9", descriptor))
  local target_envelope = {
    protocol = {major = 2, minor = 1}, type = "hello.request",
    messageId = "99999999-9999-4999-8999-999999999999", boardId = board_id,
    pairingCredentialId = BOARD_C, keyId = "1", epoch = "9",
    sequence = "2", sessionNonce = BOARD_C,
    sentAtMs = "3", expiresAtMs = "4",
    payload = {
      pairingCredentialId = BOARD_C, controllerProof = string.rep("A", 43),
      challengeNonce = BOARD_C,
      supportedProtocol = {major = 2, baselineMinor = 0, maxMinor = 1},
      receiptEpoch = "9", acknowledgedReceiptGeneration = "0",
      reconcileIntents = {},
    },
  }
  local placeholder_wire = json_encode(target_envelope)
  local target_offset = assert(string.find(
    placeholder_wire, target_envelope.payload.controllerProof, 1, true))
  local target_template = string.sub(
    placeholder_wire, 1, target_offset - 1)
      .. lan_version.CONTROLLER_PROOF_MARKER
      .. string.sub(placeholder_wire,
        target_offset + #target_envelope.payload.controllerProof)
  local target_proof = assert(controller_challenge.compute(
    assert(lan_operation_hash.base64url_decode(SECRET_A, 32)), {
      board_id = assert(lan_operation_hash.base64url_decode(board_id, 16)),
      credential_id = assert(lan_operation_hash.base64url_decode(BOARD_C, 16)),
      key_id = "1", board_epoch = "9", credential_generation = "1",
      session_nonce = assert(lan_operation_hash.base64url_decode(BOARD_C, 16)),
      message_id = assert(lan_operation_hash.base64url_decode(
        ids.nonce_from_uuid(target_envelope.messageId), 16)),
      tls_leaf_sha256 = string.rep("\170", 32),
      request_transcript_sha256 = assert(
        controller_challenge.request_transcript(target_template)),
    }))
  local target_wire = assert(controller_challenge.materialize_request(
    target_template, lan_operation_hash.base64url_encode(target_proof)))
  local transition_generation = tostring(tonumber(state.transition_generation) + 1)
  return assert(lan_version.reserve_application_hello(state, {
    wire_template = target_template,
    wire_template_sha256 = sha256.hex(target_template),
    wire_sha256 = sha256.hex(target_wire),
    wire_length = tostring(#target_wire), token_value_offset = target_offset,
    pairing_credential_id = BOARD_C, credential_generation = "1",
    sequence = "2", message_id = "99999999-9999-4999-8999-999999999999",
    session_nonce = BOARD_C, sent_at_ms = "3", expires_at_ms = "4",
    kind = "target", protocol_minor = 1,
    transition_generation = transition_generation,
  }, false))
end

local function seed(adapter_value, body)
  assert(adapter_value._store:save_with_readback(
    adapter_value._parent_id, adapter_value._board_id, nil, body))
  return assert(adapter_value._store:read_capsule(
    adapter_value._parent_id, adapter_value._board_id))
end

local function transport_marker(capsule, session, socket, generation)
  return {
    board_id = capsule.board_id,
    parent_id = capsule.parent_id,
    capsule_generation = capsule.generation,
    capsule_digest = capsule.digest,
    session_binding = session or "session-a",
    socket_marker = socket or "socket-a",
    transport_generation = generation or 1,
  }
end

local function registration_snapshot(record)
  return {
    recordId = record.record_id,
    registrationId = record.registration_id,
    deviceId = record.device_id,
    fingerprint = record.fingerprint,
    alias = record.alias,
    aliasValidated = true,
    state = record.authorization_status,
    statusGeneration = record.status_generation,
    credentialGeneration = record.credential_generation,
    boardRevision = record.board_revision,
    policyRevision = record.policy_revision,
    thresholdMm = record.threshold_mm,
    updatedAtMs = "100",
  }
end

local function hello_result_envelope(capsule, session_binding, sequence, minor)
  local payload = {
    pairingCredentialId = capsule.body.controller.credential_id,
    challengeNonce = session_binding,
    pairingAuthenticated = true,
    boardEpoch = capsule.body.controller.epoch,
    boardRevision = capsule.body.control.last_board_revision,
    credentialGeneration = capsule.body.controller.generation,
    supportedProtocol = minor == 1
        and {major = 2, baselineMinor = 0, maxMinor = 1}
        or {major = 2, minor = 0},
  }
  if minor == 1 then
    payload.selectedProtocol = {major = 2, minor = 1}
    payload.receiptEpoch = capsule.body.controller.epoch
  end
  return {
    protocol = {major = 2, minor = minor or 0},
    type = "hello.result", messageId = HELLO_RESULT_ID,
    correlationId = HELLO_REQUEST_ID, boardId = capsule.board_id,
    pairingCredentialId = capsule.body.controller.credential_id,
    keyId = capsule.body.controller.key_id,
    epoch = capsule.body.controller.epoch, sequence = sequence or "10",
    sessionNonce = session_binding, sentAtMs = "100", expiresAtMs = "200",
    payload = payload,
  }
end

local function snapshot_envelope(capsule, session_binding, options)
  options = options or {}
  local payload = {
    boardRevision = options.board_revision
        or capsule.body.control.last_board_revision,
    policyRevision = options.policy_revision
        or capsule.body.control.last_policy_revision,
    registrations = options.registrations
        or {registration_snapshot(capsule.body.records[RECORD_A])},
    revocationTombstones = options.tombstones or {},
  }
  local minor = options.minor or 0
  if minor == 1 then
    payload.receiptEpoch = options.receipt_epoch or capsule.body.controller.epoch
    payload.receiptGeneration = options.receipt_generation or "1"
    payload.intentReceipts = options.intent_receipts or {}
  end
  return {
    protocol = {major = 2, minor = minor}, type = "snapshot",
    messageId = SNAPSHOT_ID, correlationId = HELLO_RESULT_ID,
    boardId = capsule.board_id,
    pairingCredentialId = capsule.body.controller.credential_id,
    keyId = capsule.body.controller.key_id,
    epoch = capsule.body.controller.epoch,
    sequence = options.sequence or "11",
    sessionNonce = session_binding,
    sentAtMs = "110", expiresAtMs = "210", payload = payload,
  }
end

local function authenticate_and_snapshot(
    adapter_value, scope, capsule, wire_values, minor, registrations)
  minor = minor or 0
  local proposal = {
    message_id = HELLO_REQUEST_ID, session_nonce = BOARD_B,
    sent_at_ms = "1000", expires_at_ms = "1100",
    socket_marker = "socket-a", transport_generation = 1,
    tls_leaf_sha256 = TLS_LEAF_SHA256,
  }
  local hello_request = assert(adapter_value:prepare_hello(scope, proposal, {
    board_id = capsule.board_id, parent_id = capsule.parent_id,
    capsule_generation = capsule.generation, capsule_digest = capsule.digest,
  }))
  capsule = assert(adapter_value._store:read_capsule(
    capsule.parent_id, capsule.board_id))
  local marker = transport_marker(capsule, BOARD_B)
  local hello = hello_result_envelope(
    capsule, marker.session_binding, "10", minor)
  local hello_wire = fixture_wire(wire_values, "hello-result", hello)
  local hello_request_digest = hello_request.request_digest
  marker.hello_message_id = HELLO_REQUEST_ID
  marker.hello_request_digest = hello_request_digest
  local authenticated = assert(adapter_value:authenticate_board(scope, {
    hello_request_digest = hello_request_digest,
    hello_result_digest = sha256.hex(hello_wire),
    exact_hello_result = hello_wire,
  }, marker))
  local observed = snapshot_envelope(
    capsule, marker.session_binding, {
      minor = minor, registrations = registrations,
    })
  marker.authentication_proof_digest =
    authenticated.authentication_proof.proof_digest
  marker.hello_message_id = nil
  marker.hello_request_digest = nil
  marker.verified_tls_leaf_sha256 = TLS_LEAF_SHA256
  local applied = assert(adapter_value:apply_snapshot(scope, {
    snapshot = observed,
    snapshot_envelope_digest = assert(canonical.digest(observed)),
  }, marker))
  return applied
end

local function authenticate_only(
    adapter_value, scope, capsule, wire_values, session_binding,
    _authentication_generation, sequence, minor, label)
  local marker = transport_marker(
    capsule, session_binding, "socket-recovery", 2)
  local proposal = {
    message_id = HELLO_REQUEST_ID, session_nonce = session_binding,
    sent_at_ms = tostring(2000 + tonumber(sequence)),
    expires_at_ms = tostring(2100 + tonumber(sequence)),
    socket_marker = marker.socket_marker,
    transport_generation = marker.transport_generation,
    tls_leaf_sha256 = TLS_LEAF_SHA256,
  }
  local hello_request = assert(adapter_value:prepare_hello(scope, proposal, {
    board_id = capsule.board_id, parent_id = capsule.parent_id,
    capsule_generation = capsule.generation, capsule_digest = capsule.digest,
  }))
  capsule = assert(adapter_value._store:read_capsule(
    capsule.parent_id, capsule.board_id))
  marker.capsule_generation = capsule.generation
  marker.capsule_digest = capsule.digest
  local hello = hello_result_envelope(
    capsule, session_binding, sequence, minor)
  local hello_wire = fixture_wire(wire_values, label or "recovery-hello", hello)
  local hello_request_digest = hello_request.request_digest
  marker.hello_message_id = HELLO_REQUEST_ID
  marker.hello_request_digest = hello_request_digest
  local authenticated = assert(adapter_value:authenticate_board(scope, {
    hello_request_digest = hello_request_digest,
    hello_result_digest = sha256.hex(hello_wire),
    exact_hello_result = hello_wire,
  }, marker))
  marker.authentication_proof_digest =
    authenticated.authentication_proof.proof_digest
  marker.hello_message_id = nil
  marker.hello_request_digest = nil
  marker.verified_tls_leaf_sha256 = TLS_LEAF_SHA256
  return authenticated, marker
end

local function attempt_marker(capsule)
  return {
    actor_generation = 0, context_incarnation = "incarnation-a",
    verified_board_id = capsule.board_id,
    capsule_generation = capsule.generation,
    capsule_digest = capsule.digest,
    session_binding = BOARD_B,
    socket_marker = "socket-a", transport_generation = 1,
  }
end

local function prepare_request(_wire_values, _capsule, intent, _payload, message_id)
  return {
    kind = "REQUEST_PROPOSAL", intent_id = intent.intent_id,
    record_id = intent.record_id, message_id = message_id or APPLICATION_ID,
    sent_at_ms = "120", expires_at_ms = "220",
  }
end

local function checkpoint_marker(capsule, intent, attempted, previous_digest)
  return {
    capsule_generation = capsule.generation,
    capsule_digest = capsule.digest,
    intent_id = intent.intent_id,
    record_id = intent.record_id,
    previous_proof_digest = previous_digest or intent.proof.proof_digest,
    attempt_generation = attempted.attempt_generation,
    request_digest = attempted.request_digest,
    operation_hash = intent.operation_hash,
    message_id = attempted.message_id,
    session_binding = BOARD_B,
    socket_marker = "socket-a",
    transport_generation = 1,
  }
end

local function close_evidence(capsule, intent, attempted, previous_digest)
  local marker = checkpoint_marker(
    capsule, intent, attempted, previous_digest)
  return {
    message_id = attempted.message_id,
    close_generation = attempted.attempt_generation,
    request_digest = attempted.request_digest,
    close_event_digest = assert(canonical.digest({
      kind = "TRANSPORT_CLOSED",
      board_id = capsule.board_id,
      parent_id = capsule.parent_id,
      session_binding = marker.session_binding,
      socket_marker = marker.socket_marker,
      transport_generation = marker.transport_generation,
      message_id = attempted.message_id,
      intent_id = intent.intent_id,
      record_id = intent.record_id,
      attempt_generation = attempted.attempt_generation,
      request_digest = attempted.request_digest,
    })),
  }, marker
end

local function receipt_marker(capsule, intent, attempted, authenticated, marker)
  local value = checkpoint_marker(capsule, intent, attempted)
  value.message_id = nil
  value.session_binding = marker.session_binding
  value.socket_marker = marker.socket_marker
  value.transport_generation = marker.transport_generation
  value.authentication_proof_digest =
    authenticated.authentication_proof.proof_digest
  return value
end

local function result_envelope(capsule, attempted, payload)
  return {
    protocol = {major = 2, minor = assert(lan_version.expected_minor(
      capsule.body.control.lan_version))}, type = "threshold.result",
    messageId = RESULT_ID, correlationId = attempted.message_id,
    boardId = capsule.board_id,
    pairingCredentialId = capsule.body.controller.credential_id,
    keyId = capsule.body.controller.key_id,
    epoch = capsule.body.controller.epoch, sequence = "12",
    sessionNonce = BOARD_B, sentAtMs = "130", expiresAtMs = "230",
    payload = payload,
  }
end

local function enqueue_threshold_attempt(value, scope, wire_values)
  local logical = {intent_id = INTENT_A, record_id = RECORD_A,
    operation = "setThreshold", arguments = {threshold_mm = 1700},
    created_order = "1"}
  assert(value:enqueue_intent(scope, logical))
  local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local intent = current.body.intents[INTENT_A]
  local payload = {recordId = RECORD_A, requestId = INTENT_A,
    registrationId = BOARD_B, deviceId = BOARD_C, thresholdMm = 1700,
    expectedStatusGeneration = "3", policyRevision = "5"}
  local attempted = assert(value:prepare_attempt(
    scope, logical, prepare_request(wire_values, current, intent, payload),
    attempt_marker(current)))
  return logical, attempted,
    assert(value._store:read_capsule(PARENT_A, BOARD_A))
end

local function legacy_state(board_id)
  return {
    schema_version = 3,
    board_id = board_id,
    pairing_credential_id = BOARD_C,
    pairing_key_id = "1",
    pairing_token = SECRET_A,
    pairing_credential_generation = 1,
    board = {epoch = "9", last_sequence = "10", last_revision = "11",
      last_policy_revision = "5"},
    outbound_epoch = "9",
    outbound_sequence = "4",
    identity_pin_sha256 = TLS_LEAF_SHA256,
    records = {[RECORD_A] = {
      record_id = RECORD_A, registration_id = BOARD_B, device_id = BOARD_C,
      fingerprint = string.rep("F", 42) .. "A", alias = "legacy private alias",
      authorization_status = "approved", status_generation = "3",
      credential_generation = 2, board_revision = "11", policy_revision = "5",
      threshold_meters = 1.5,
    }},
    pending_requests = {}, tombstones = {},
  }
end

test("fresh absence is explicit and reads only the exact legacy key", function()
  local driver, state = fake_driver()
  local value, _, _, scope = new_adapter(
    BOARD_A, PARENT_A, driver, fake_parent(PARENT_A, BOARD_A))
  local outcome = assert(value:inspect_and_recover(scope))
  equal(outcome.kind, "FRESH_ABSENT")
  equal(outcome.board_id, BOARD_A)
  equal(outcome.parent_id, PARENT_A)
  local legacy_reads = 0
  for _, key in ipairs(state.reads) do
    if key == board_capsule_adapter.LEGACY_KEY then legacy_reads = legacy_reads + 1 end
  end
  equal(legacy_reads, 1)
  assert(next(value._parent.fields) == nil)
end)

test("production construction accepts only the driver-owned shared index", function()
  local driver = fake_driver()
  local parent = fake_parent(PARENT_A, BOARD_A)
  local index = assert(board_capsule_index.new(driver))
  assert(board_capsule_adapter.new({
    driver = driver, parent = parent, expected_board_id = BOARD_A,
    index = index, encode_json = json_encode, decode_json = function() return {} end,
  }))
  local value, err = board_capsule_adapter.new({
    driver = driver, parent = parent, expected_board_id = BOARD_A,
    index = {}, encode_json = json_encode, decode_json = function() return {} end,
  })
  assert(value == nil); equal(err, "capsule_adapter_index_mismatch")
end)

test("legacy import commits once and exports no controller secret or PII", function()
  local driver, state = fake_driver({
    [board_capsule_adapter.LEGACY_KEY] = legacy_state(BOARD_A),
  })
  local parent = fake_parent(PARENT_A, BOARD_A)
  local value, _, _, scope = new_adapter(BOARD_A, PARENT_A, driver, parent)
  local outcome = assert(value:inspect_and_recover(scope))
  equal(outcome.kind, "ACTIVE")
  equal(outcome.migration_phase, capsule_schema.MIGRATION_PHASE.COPIED_UNVERIFIED)
  equal(#outcome.intents, 0)
  local encoded = assert(canonical.encode(outcome))
  for _, forbidden in ipairs({SECRET_A, "credential_material", "authority_mac",
      "legacy private alias", "fingerprint"}) do
    assert(not string.find(encoded, forbidden, 1, true), forbidden)
  end
  local writes = #state.writes
  local restarted = assert(board_capsule_adapter.new({
    driver = driver, parent = parent, expected_board_id = BOARD_A,
  }))
  equal(assert(restarted:inspect_and_recover(scope)).capsule_digest,
    outcome.capsule_digest)
  equal(#state.writes, writes)
end)

test("legacy validation advances only the exact first snapshot inbound floor", function()
  local driver = fake_driver({
    [board_capsule_adapter.LEGACY_KEY] = legacy_state(BOARD_A),
  })
  local value, _, _, scope, wire_values = new_adapter(
    BOARD_A, PARENT_A, driver, fake_parent(PARENT_A, BOARD_A))
  equal(assert(value:inspect_and_recover(scope)).kind, "ACTIVE")
  local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local authenticated, marker = authenticate_only(
    value, scope, current, wire_values, BOARD_B, "1", "11", 0,
    "legacy-validation")
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local observed = snapshot_envelope(current, BOARD_B, {sequence = "12"})
  local skipped = snapshot_envelope(current, BOARD_B, {sequence = "13"})
  local rejected, rejected_err = value:apply_snapshot(scope, {
    snapshot = skipped,
    snapshot_envelope_digest = assert(canonical.digest(skipped)),
  }, marker)
  assert(not rejected)
  equal(rejected_err, "snapshot_envelope_binding_mismatch")
  equal(assert(value._store:read_capsule(PARENT_A, BOARD_A)).digest,
    current.digest)
  local applied, err = value:apply_snapshot(scope, {
    snapshot = observed,
    snapshot_envelope_digest = assert(canonical.digest(observed)),
  }, marker)
  assert(applied, err)
  equal(applied.migration_phase, capsule_schema.MIGRATION_PHASE.VALIDATED)
  local committed = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(committed.body.control.last_inbound_sequence, "12")
  equal(committed.body.migration.phase, capsule_schema.MIGRATION_PHASE.VALIDATED)
  assert(committed.digest ~= current.digest)
  equal(authenticated.capsule_digest, current.digest)
end)

test("schema4 foreign-only inventory is exact fresh absence", function()
  local foreign_touched = false
  local foreign = setmetatable({}, {
    __pairs = function()
      foreign_touched = true
      error("foreign row must not be traversed")
    end,
  })
  local driver = fake_driver({
    [board_capsule_adapter.LEGACY_KEY] = {
      schema_version = 4,
      boards = {[BOARD_B] = foreign},
    },
  })
  local value, _, _, scope = new_adapter(
    BOARD_A, PARENT_A, driver, fake_parent(PARENT_A, BOARD_A))
  local outcome = assert(value:inspect_and_recover(scope))
  equal(outcome.kind, "FRESH_ABSENT")
  assert(not foreign_touched)
  assert(next(value._parent.fields) == nil)
end)

test("schema3 stored board mismatch is durably quarantined", function()
  local driver = fake_driver({
    [board_capsule_adapter.LEGACY_KEY] = legacy_state(BOARD_B),
  })
  local value, _, _, scope = new_adapter(
    BOARD_A, PARENT_A, driver, fake_parent(PARENT_A, BOARD_A))
  local outcome = assert(value:inspect_and_recover(scope))
  equal(outcome.kind, "QUARANTINED")
  equal(outcome.migration_phase, capsule_schema.MIGRATION_PHASE.QUARANTINED)
  equal(outcome.reason_code, "index_entry_quarantined")
  local persisted = assert(value._store:read_quarantined_capsule_for_recovery(
    PARENT_A, BOARD_A))
  equal(persisted.body.migration.reason_code, "legacy_board_identity_mismatch")
end)

test("batch reads current authority once and authorizes each phone independently", function()
  local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local body = production_body(BOARD_A)
  body.records[RECORD_B] = clone(body.records[RECORD_A])
  body.records[RECORD_B].record_id = RECORD_B
  body.records[RECORD_B].registration_id = BOARD_C
  body.records[RECORD_B].device_id = BOARD_B
  local current = seed(value, body)
  authenticate_and_snapshot(value, scope, current, wire_values, 0, {
    registration_snapshot(body.records[RECORD_A]), registration_snapshot(body.records[RECORD_B]),
  })
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local marker = {
    board_id=BOARD_A, parent_id=PARENT_A,
    capsule_generation=current.generation, capsule_digest=current.digest,
    snapshot_proof_digest=current.body.snapshot_authority.snapshot_proof.proof_digest,
  }
  local evidence = {
    message_type="ranging.batch", message_id=APPLICATION_ID,
    epoch="9", sequence="12", sent_at_ms="300", payload={samples={}},
  }
  for i, id in ipairs({RECORD_A, RECORD_B}) do
    local record = current.body.records[id]
    evidence.payload.samples[i] = {
      recordId=id, registrationId=record.registration_id, deviceId=record.device_id,
      credentialGeneration=record.credential_generation, statusGeneration=record.status_generation,
      boardRevision=record.board_revision, policyRevision=record.policy_revision,
      sampleSequence=tostring(i), distanceMm=1000*i, quality=90, qualityValid=true,
      securityMode="productionProvisionedSts", authenticated=true, measuredAtMs=tostring(100*i),
    }
  end
  local reads, read = 0, value._store.read_exact_authority
  function value._store:read_exact_authority(...)
    reads = reads + 1; return read(self, ...)
  end
  local function apply()
    evidence.payload_encoding = assert(canonical.encode(evidence.payload))
    return value:authorize_telemetry(scope, evidence, marker)
  end
  local result = assert(apply())
  equal(reads, 1); equal(#result.samples, 2)
  equal(result.samples[1].record_id, RECORD_A); equal(result.samples[2].record_id, RECORD_B)
  equal(result.samples[1].measured_at_ms, "100"); equal(result.samples[2].measured_at_ms, "200")
  equal(result.samples[1].sequence, "12"); equal(result.samples[2].sequence, "12")
  evidence.payload.samples[1].statusGeneration = "2"
  result = assert(apply())
  equal(reads, 2); equal(#result.samples, 1); equal(result.samples[1].record_id, RECORD_B)
  evidence.payload.samples[1] = clone(evidence.payload.samples[2])
  assert(not apply()) -- duplicates never partially publish
  evidence.payload.samples[1].recordId = RECORD_A
  evidence.payload.samples[1].authenticated = false
  assert(not apply())
end)

test("prepare hello atomically reserves refreshes and restarts byte-identically", function()
  local value, driver, parent, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local current = seed(value, production_body(BOARD_A))
  local proposal = {
    message_id = HELLO_REQUEST_ID, session_nonce = BOARD_B,
    sent_at_ms = "100", expires_at_ms = "200",
    socket_marker = "socket-a", transport_generation = 1,
    tls_leaf_sha256 = TLS_LEAF_SHA256,
  }
  local prepared, prepare_err = value:prepare_hello(scope, proposal, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = current.generation, capsule_digest = current.digest,
  })
  assert(prepared, prepare_err)
  equal(prepared.sequence, "1")
  local committed = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(committed.body.control.last_reserved_sequence, "1")
  equal(committed.body.control.lan_version.application_journal.sequence, "1")
  equal(prepared.exact_request, assert(lan_version.materialize_application_hello(
    committed.body.control.lan_version.application_journal,
    committed.board_id, committed.body.controller.key_id,
    committed.body.controller.epoch,
    committed.body.controller.credential_id,
    committed.body.controller.generation,
    committed.body.controller.credential_material,
    committed.body.identity.pin_sha256)))

  local journal_only = clone(committed.body)
  journal_only.control.last_reserved_sequence =
    current.body.control.last_reserved_sequence
  assert(capsule_schema.successor(current, journal_only) == nil)
  local floor_only = clone(current.body)
  floor_only.control.last_reserved_sequence = "1"
  assert(capsule_schema.successor(current, floor_only) == nil)
  local skipped_floor = clone(committed.body)
  skipped_floor.control.last_reserved_sequence = "2"
  assert(capsule_schema.successor(current, skipped_floor) == nil)
  local mismatched_journal = clone(committed.body.control.lan_version.application_journal)
  mismatched_journal.sequence = "2"
  local mismatched_body = clone(current.body)
  mismatched_body.control.last_reserved_sequence = "1"
  mismatched_body.control.lan_version = assert(
    lan_version.reserve_application_hello(
      current.body.control.lan_version, mismatched_journal, false))
  assert(capsule_schema.successor(current, mismatched_body) == nil)
  local changed_sibling = clone(committed.body)
  changed_sibling.control.last_board_revision = "12"
  assert(capsule_schema.successor(current, changed_sibling) == nil)

  local restarted = new_adapter(
    BOARD_A, PARENT_A, driver, parent, wire_values)
  local recovered = assert(restarted:inspect_and_recover(scope))
  local replayed = assert(restarted:prepare_hello(scope, proposal, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = recovered.capsule_generation,
    capsule_digest = recovered.capsule_digest,
  }))
  equal(replayed.exact_request, prepared.exact_request)
  equal(replayed.request_digest, prepared.request_digest)
  equal(replayed.sequence, "1")

  local refreshed = assert(restarted:prepare_hello(scope, {
    message_id = "99999999-9999-4999-8999-999999999999",
    session_nonce = BOARD_C, sent_at_ms = "201", expires_at_ms = "301",
    socket_marker = "socket-b", transport_generation = 2,
    tls_leaf_sha256 = TLS_LEAF_SHA256,
  }, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = recovered.capsule_generation,
    capsule_digest = recovered.capsule_digest,
  }))
  equal(refreshed.sequence, "2")
  assert(refreshed.exact_request ~= prepared.exact_request)
  committed = assert(restarted._store:read_capsule(PARENT_A, BOARD_A))
  equal(committed.body.control.last_reserved_sequence, "2")
  equal(committed.body.control.lan_version.application_journal.sequence, "2")

  local replay_restart = new_adapter(
    BOARD_A, PARENT_A, driver, parent, wire_values)
  local replay_outcome = assert(replay_restart:inspect_and_recover(scope))
  local replay_refresh = assert(replay_restart:prepare_hello(scope, {
    message_id = "99999999-9999-4999-8999-999999999999",
    session_nonce = BOARD_C, sent_at_ms = "201", expires_at_ms = "301",
    socket_marker = "socket-b", transport_generation = 2,
    tls_leaf_sha256 = TLS_LEAF_SHA256,
  }, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = replay_outcome.capsule_generation,
    capsule_digest = replay_outcome.capsule_digest,
  }))
  equal(replay_refresh.exact_request, refreshed.exact_request)
  equal(replay_refresh.request_digest, refreshed.request_digest)

  local rejected, err = value:prepare_hello(
    actor_scope(PARENT_B, BOARD_B), proposal, {
      board_id = BOARD_A, parent_id = PARENT_A,
      capsule_generation = committed.generation, capsule_digest = committed.digest,
    })
  assert(not rejected)
  equal(err, "capsule_actor_parent_mismatch")
end)

test("correlated hello catches up the result floor but never admits replay or snapshot gaps", function()
  for _, scenario in ipairs({
    {sequence = "8", allowed = false}, {sequence = "9", allowed = false},
    {sequence = "10", allowed = true}, {sequence = "13", allowed = true},
    {sequence = "13", correlation = PARENT_B, allowed = false},
  }) do
    local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
    local current = seed(value, production_body(BOARD_A))
    local request = assert(value:prepare_hello(scope, {
      message_id = HELLO_REQUEST_ID, session_nonce = BOARD_B,
      sent_at_ms = "1000", expires_at_ms = "1100",
      socket_marker = "socket-a", transport_generation = 1,
      tls_leaf_sha256 = TLS_LEAF_SHA256,
    }, {board_id = BOARD_A, parent_id = PARENT_A,
      capsule_generation = current.generation, capsule_digest = current.digest}))
    current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    local marker = transport_marker(current, BOARD_B)
    marker.hello_message_id = HELLO_REQUEST_ID
    marker.hello_request_digest = request.request_digest
    local hello = hello_result_envelope(current, BOARD_B, scenario.sequence, 0)
    hello.correlationId = scenario.correlation or HELLO_REQUEST_ID
    local raw = fixture_wire(wire_values, "hello-catch-up", hello)
    local authenticated = value:authenticate_board(scope, {
      hello_request_digest = request.request_digest,
      hello_result_digest = sha256.hex(raw), exact_hello_result = raw,
    }, marker)
    equal(authenticated ~= nil, scenario.allowed)
    if authenticated then
      marker.authentication_proof_digest = authenticated.authentication_proof.proof_digest
      marker.hello_message_id = nil; marker.hello_request_digest = nil
      marker.verified_tls_leaf_sha256 = TLS_LEAF_SHA256
      local observed = snapshot_envelope(current, BOARD_B, {
        sequence = uint.increment(uint.increment(scenario.sequence)),
      })
      assert(not value:apply_snapshot(scope, {snapshot = observed,
        snapshot_envelope_digest = assert(canonical.digest(observed))}, marker))
    end
  end
end)

test("actor control results durably prepare and activate LAN target", function()
  local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local body = production_body(BOARD_A)
  local state = assert(lan_version.initialize_controller_identity(
    body.control.lan_version, "5"))
  local compatibility_wire = '{"controllerProof":"' .. SECRET_A .. '"}'
  local compatibility_offset = assert(string.find(
    compatibility_wire, SECRET_A, 1, true))
  local compatibility_template = string.sub(
    compatibility_wire, 1, compatibility_offset - 1)
      .. lan_version.CONTROLLER_PROOF_MARKER
      .. string.sub(compatibility_wire, compatibility_offset + #SECRET_A)
  state = assert(lan_version.reserve_application_hello(state, {
    wire_template = compatibility_template,
    wire_template_sha256 = sha256.hex(compatibility_template),
    wire_sha256 = sha256.hex(compatibility_wire),
    wire_length = tostring(#compatibility_wire),
    token_value_offset = compatibility_offset,
    pairing_credential_id = BOARD_C, credential_generation = "1",
    sequence = "1", message_id = HELLO_REQUEST_ID,
    session_nonce = BOARD_B, sent_at_ms = "1", expires_at_ms = "2",
    kind = "compatibility", protocol_minor = 0,
    transition_generation = uint.increment(state.transition_generation),
  }, false))
  state = assert(lan_version.establish_compatibility(state))
  body.control.lan_version = state
  local current = seed(value, body)

  local proposal = {
    message_id = HELLO_REQUEST_ID, session_nonce = BOARD_B,
    sent_at_ms = "100", expires_at_ms = "200",
    socket_marker = "control-probe", transport_generation = 1,
    tls_leaf_sha256 = TLS_LEAF_SHA256,
  }
  local prepared = assert(value:prepare_hello(scope, proposal, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = current.generation, capsule_digest = current.digest,
  }))
  equal(prepared.hello_kind, "control_probe")
  equal(prepared.protocol_minor, 0)
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local descriptor = current.body.control.lan_version.transition_descriptor

  local function result_for(request, capsule, transition_state, minor, tag)
    local result = hello_result_envelope(
      capsule, request.session_binding, "0", minor)
    result.messageId = tag
    result.correlationId = request.message_id
    result.payload.supportedProtocol = {
      major = 2, baselineMinor = 0, maxMinor = 1,
    }
    result.payload.selectedProtocol = {major = 2, minor = 1}
    result.payload.receiptEpoch = capsule.body.controller.epoch
    result.payload.transitionId = descriptor.transition_id
    result.payload.transitionHash = descriptor.transition_hash
    result.payload.controllerEpoch = descriptor.controller_epoch
    result.payload.controllerGeneration = descriptor.controller_generation
    result.payload.credentialGeneration = descriptor.credential_generation
    result.payload.transitionState = transition_state
    return result
  end

  local probe_result = result_for(
    prepared, current, "PREPARED_TARGET", 0,
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
  local probe_wire = fixture_wire(wire_values, "probe-result", probe_result)
  local probe_marker = transport_marker(
    current, proposal.session_nonce, proposal.socket_marker,
    proposal.transport_generation)
  probe_marker.hello_message_id = prepared.message_id
  probe_marker.hello_request_digest = prepared.request_digest
  local applied = assert(value:apply_control_result(scope, {
    hello_request_digest = prepared.request_digest,
    hello_result_digest = sha256.hex(probe_wire),
    exact_hello_result = probe_wire,
  }, probe_marker))
  equal(applied.transition_state, "PREPARED_TARGET")

  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local commit_proposal = {
    message_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    session_nonce = BOARD_C, sent_at_ms = "201", expires_at_ms = "301",
    socket_marker = "control-commit", transport_generation = 2,
    tls_leaf_sha256 = TLS_LEAF_SHA256,
  }
  local committing = assert(value:prepare_hello(scope, commit_proposal, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = current.generation, capsule_digest = current.digest,
  }))
  equal(committing.hello_kind, "control_commit")
  equal(committing.protocol_minor, 1)
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local commit_result = result_for(
    committing, current, "ACTIVE_TARGET", 1,
    "cccccccc-cccc-4ccc-8ccc-cccccccccccc")
  local commit_wire = fixture_wire(wire_values, "commit-result", commit_result)
  local commit_marker = transport_marker(
    current, commit_proposal.session_nonce, commit_proposal.socket_marker,
    commit_proposal.transport_generation)
  commit_marker.hello_message_id = committing.message_id
  commit_marker.hello_request_digest = committing.request_digest
  applied = assert(value:apply_control_result(scope, {
    hello_request_digest = committing.request_digest,
    hello_result_digest = sha256.hex(commit_wire),
    exact_hello_result = commit_wire,
  }, commit_marker))
  equal(applied.transition_state, "ACTIVE_TARGET")
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(current.body.control.lan_version.transition_state, "ACTIVE_TARGET")
  equal(current.body.control.lan_version.commit_intent, true)
end)

test("live snapshots renew authority on one session without acknowledging receipts", function()
  for minor = 0, 1 do
    local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
    local body = production_body(BOARD_A)
    if minor == 1 then
      body.control.lan_version = target_lan_state(BOARD_A)
      body.control.last_reserved_sequence = "2"
    end
    local initial = seed(value, body)
    local applied = authenticate_and_snapshot(value, scope, initial, wire_values, minor)
    for step = 1, 2 do
      local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
      local marker = transport_marker(current, BOARD_B, "socket-a", 1)
      marker.authentication_proof_digest = applied.authentication_proof.proof_digest
      marker.verified_tls_leaf_sha256 = TLS_LEAF_SHA256
      local live = snapshot_envelope(current, BOARD_B, {
        minor = minor, sequence = tostring(11 + step), board_revision = tostring(11 + step),
        receipt_generation = current.body.control.lan_version.acknowledged_receipt_generation,
      })
      live.correlationId = nil
      live.messageId = string.format("80000000-0000-4000-8000-%012d", step)
      for _, mutate in ipairs({
        function(v) v.sequence = current.body.control.last_inbound_sequence end,
        function(v) v.payload.boardRevision = current.body.control.last_board_revision end,
        function(v) v.sessionNonce = BOARD_C end,
        function(v) v.keyId = "9" end,
      }) do
        local invalid = clone(live); mutate(invalid)
        assert(not value:apply_snapshot(scope, {snapshot = invalid,
          snapshot_envelope_digest = assert(canonical.digest(invalid))}, marker))
        equal(assert(value._store:read_capsule(PARENT_A, BOARD_A)).digest, current.digest)
      end
      if minor == 1 then
        local invalid = clone(live); invalid.payload.receiptGeneration = "999"
        assert(not value:apply_snapshot(scope, {snapshot = invalid,
          snapshot_envelope_digest = assert(canonical.digest(invalid))}, marker))
        equal(assert(value._store:read_capsule(PARENT_A, BOARD_A)).digest, current.digest)
      end
      applied = assert(value:apply_snapshot(scope, {snapshot = live,
        snapshot_envelope_digest = assert(canonical.digest(live))}, marker))
      local after = assert(value._store:read_capsule(PARENT_A, BOARD_A))
      equal(after.body.control.last_inbound_sequence, live.sequence)
      equal(after.body.control.last_board_revision, live.payload.boardRevision)
      equal(applied.authentication_proof.authentication_generation, tostring(step + 1))
      equal(after.body.control.lan_version.acknowledged_receipt_generation,
        current.body.control.lan_version.acknowledged_receipt_generation)
    end
    assert(value:enqueue_intent(scope, {intent_id = INTENT_A, record_id = RECORD_A,
      operation = "setThreshold", arguments = {threshold_mm = 1700}, created_order = "1"}))
    local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    local marker = transport_marker(current, BOARD_B, "socket-a", 1)
    marker.authentication_proof_digest = applied.authentication_proof.proof_digest
    marker.verified_tls_leaf_sha256 = TLS_LEAF_SHA256
    local live = snapshot_envelope(current, BOARD_B, {minor = minor, sequence = "14", board_revision = "14",
      receipt_generation = current.body.control.lan_version.acknowledged_receipt_generation})
    live.correlationId = nil
    assert(not value:apply_snapshot(scope, {snapshot = live,
      snapshot_envelope_digest = assert(canonical.digest(live))}, marker))
    equal(assert(value._store:read_capsule(PARENT_A, BOARD_A)).digest, current.digest)
  end
end)

test("typed auth snapshot enqueue and attempt have exact durable readback", function()
  local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local initial = seed(value, production_body(BOARD_A))
  local applied = authenticate_and_snapshot(value, scope, initial, wire_values)
  local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(applied.capsule_digest, current.digest)

  local logical = {intent_id = INTENT_A, record_id = RECORD_A,
    operation = "setThreshold", arguments = {threshold_mm = 1700},
    created_order = "1"}
  local enqueued = assert(value:enqueue_intent(scope, logical))
  local enqueued_read = assert(value:read_committed(scope, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = enqueued.capsule_generation,
    capsule_digest = enqueued.capsule_digest,
    lifecycle_state = "ACTIVE", intent_id = INTENT_A, record_id = RECORD_A,
    intent_phase = capsule_schema.INTENT_PHASE.PENDING,
  }))
  equal(enqueued_read.intent_phase, capsule_schema.INTENT_PHASE.PENDING)
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local persisted_intent = current.body.intents[INTENT_A]
  local actual_snapshot_authority = clone(current.body.snapshot_authority)
  local actual_snapshot_generation = current.body.control.snapshot_generation
  local request_body = {
    recordId = RECORD_A, requestId = INTENT_A,
    registrationId = BOARD_B, deviceId = BOARD_C, thresholdMm = 1700,
    expectedStatusGeneration = "3", policyRevision = "5",
  }
  local prepared = prepare_request(
    wire_values, current, persisted_intent, request_body)
  local marker = attempt_marker(current)
  local attempted = assert(value:prepare_attempt(
    scope, logical, prepared, marker))
  equal(attempted.recovery_phase, capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN)
  equal(attempted.request_digest, sha256.hex(attempted.exact_request))
  equal(attempted.attempt_proof.authentication_proof_digest,
    actual_snapshot_authority.authentication_proof.proof_digest)
  equal(attempted.attempt_proof.snapshot_proof_digest,
    actual_snapshot_authority.snapshot_proof.proof_digest)
  equal(attempted.attempt_proof.outbound_epoch,
    current.body.control.outbound_epoch)
  equal(attempted.attempt_proof.reserved_sequence,
    tostring(tonumber(current.body.control.last_reserved_sequence) + 1))
  local attempted_capsule = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  assert(canonical.equal(
    attempted_capsule.body.snapshot_authority, actual_snapshot_authority))
  equal(attempted_capsule.body.control.snapshot_generation,
    actual_snapshot_generation)
  local readback = assert(value:read_committed(scope, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = attempted.capsule_generation,
    capsule_digest = attempted.capsule_digest,
    lifecycle_state = "ACTIVE", intent_id = INTENT_A, record_id = RECORD_A,
    intent_phase = capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN,
    attempt_proof_digest = attempted.attempt_proof_digest,
    proof_digest = attempted.attempt_proof_digest,
    request_digest = attempted.request_digest,
    operation_type = attempted.operation_type,
    operation_hash = attempted.operation_hash,
    attempt_generation = attempted.attempt_generation,
    session_binding = BOARD_B,
  }))
  equal(readback.proof_digest, attempted.attempt_proof_digest)

  local leaked = assert(canonical.encode(assert(value:inspect_and_recover(scope))))
  assert(not string.find(leaked, SECRET_A, 1, true))
  assert(not string.find(leaked, "authority_mac", 1, true))

  -- Repeated authentication must retain the unresolved attempt's session,
  -- while obsolete authentication proofs cannot accumulate on reconnect.
  local attempt_digest = attempted.attempt_proof_digest
  equal(value._session_by_proof[attempt_digest], BOARD_B)
  local previous_auth
  for n = 1, 6 do
    current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    local session = string.rep(string.char(65 + n), 21) .. "A"
    local authenticated = authenticate_only(value, scope, current, wire_values,
      session, tostring(n + 1), tostring(20 + n), 0, "bounded-auth-" .. n)
    local auth_digest = authenticated.authentication_proof.proof_digest
    equal(value._session_by_proof[attempt_digest], BOARD_B)
    equal(value._session_by_proof[auth_digest], session)
    if previous_auth then equal(value._session_by_proof[previous_auth], nil) end
    local entries = 0; for _ in pairs(value._session_by_proof) do entries = entries + 1 end
    assert(entries <= 3)
    previous_auth = auth_digest
  end
end)

test("attempt cannot synthesize board authority without an actual snapshot", function()
  local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  seed(value, production_body(BOARD_A))
  local logical = {intent_id = INTENT_A, record_id = RECORD_A,
    operation = "setThreshold", arguments = {threshold_mm = 1700},
    created_order = "1"}
  assert(value:enqueue_intent(scope, logical))
  local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local intent = current.body.intents[INTENT_A]
  local payload = {recordId = RECORD_A, requestId = INTENT_A,
    registrationId = BOARD_B, deviceId = BOARD_C, thresholdMm = 1700,
    expectedStatusGeneration = "3", policyRevision = "5"}
  local prepared = prepare_request(wire_values, current, intent, payload)
  local attempted, err = value:prepare_attempt(
    scope, logical, prepared, attempt_marker(current))
  assert(not attempted)
  equal(err, "attempt_authenticated_snapshot_required")
  local unchanged = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(unchanged.digest, current.digest)
  equal(unchanged.body.control.last_reserved_sequence,
    current.body.control.last_reserved_sequence)
  assert(unchanged.body.snapshot_authority == nil)
end)

test("enqueue survives slot write acknowledgement loss and remains idempotent", function()
  local driver = fake_driver()
  local parent = fake_parent(PARENT_A, BOARD_A)
  local value, _, _, scope = new_adapter(
    BOARD_A, PARENT_A, driver, parent)
  seed(value, production_body(BOARD_A))
  local logical = {intent_id = INTENT_A, record_id = RECORD_A,
    operation = "setThreshold", arguments = {threshold_mm = 1700},
    created_order = "1"}
  parent.throw_after_write = true
  local first, first_err = value:enqueue_intent(scope, logical)
  parent.throw_after_write = false
  if not first then
    assert(first_err)
    assert(value:inspect_and_recover(scope))
    local recovered = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    first = {
      capsule_generation = recovered.generation,
      capsule_digest = recovered.digest,
    }
  end
  local before = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(before.body.intents[INTENT_A].recovery_phase,
    capsule_schema.INTENT_PHASE.PENDING)
  local repeated = assert(value:enqueue_intent(scope, logical))
  equal(repeated.capsule_generation, before.generation)
  equal(repeated.capsule_digest, before.digest)
  equal(first.capsule_digest, before.digest)
end)

test("raw result and transport close are internally issued and generation bound", function()
  local value, driver, parent, scope, wire_values = new_adapter(
    BOARD_A, PARENT_A)
  local initial = seed(value, production_body(BOARD_A))
  authenticate_and_snapshot(value, scope, initial, wire_values)
  local logical = {intent_id = INTENT_A, record_id = RECORD_A,
    operation = "setThreshold", arguments = {threshold_mm = 1700},
    created_order = "1"}
  assert(value:enqueue_intent(scope, logical))
  local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local intent = current.body.intents[INTENT_A]
  local request_body = {recordId = RECORD_A, requestId = INTENT_A,
    registrationId = BOARD_B, deviceId = BOARD_C, thresholdMm = 1700,
    expectedStatusGeneration = "3", policyRevision = "5"}
  local attempted = assert(value:prepare_attempt(
    scope, logical, prepare_request(wire_values, current, intent, request_body),
    attempt_marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  intent = current.body.intents[INTENT_A]
  local result_payload = {
    recordId = RECORD_A, requestId = INTENT_A,
    registrationId = BOARD_B, deviceId = BOARD_C,
    thresholdMm = 1700, statusGeneration = "4",
    boardRevision = "11", policyRevision = "5",
  }
  local result_message = result_envelope(current, attempted, result_payload)
  local result_wire = fixture_wire(wire_values, "threshold-result", result_message)
  local checkpointed = assert(value:checkpoint_result(
    scope, INTENT_A, {
      message_id = attempted.message_id,
      exact_result = result_wire,
      result_payload_digest = sha256.hex(result_wire),
    }, checkpoint_marker(current, intent, attempted)))
  equal(checkpointed.proof.attempt_generation, attempted.attempt_generation)
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  intent = current.body.intents[INTENT_A]
  local restarted = assert(board_capsule_adapter.new({
    driver = driver, parent = parent, expected_board_id = BOARD_A,
  }))
  local recovery = assert(restarted:inspect_and_recover(scope))
  equal(recovery.intents[1].recovery_phase,
    capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED)
  equal(recovery.intents[1].request_digest, attempted.request_digest)
  local durable = assert(restarted:read_committed(scope, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = current.generation, capsule_digest = current.digest,
    lifecycle_state = "ACTIVE", intent_id = INTENT_A, record_id = RECORD_A,
    intent_phase = capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED,
    request_digest = attempted.request_digest,
  }))
  equal(durable.request_digest, attempted.request_digest)
  local before_close = current.digest
  local wrong_marker = checkpoint_marker(
    current, intent, attempted, checkpointed.proof.proof_digest)
  wrong_marker.attempt_generation = "2"
  local wrong_close = close_evidence(
    current, intent, attempted, checkpointed.proof.proof_digest)
  wrong_close.close_generation = "2"
  local rejected, err = restarted:checkpoint_transport_closed(
    scope, INTENT_A, wrong_close, wrong_marker)
  assert(not rejected)
  equal(err, "intent_checkpoint_attempt_generation_mismatch")
  equal(assert(value._store:read_capsule(PARENT_A, BOARD_A)).digest, before_close)
  local close, close_marker = close_evidence(
    current, intent, attempted, checkpointed.proof.proof_digest)
  local closed = assert(restarted:checkpoint_transport_closed(
    scope, INTENT_A, close, close_marker))
  equal(closed.recovery_phase, capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED)
  equal(closed.proof.close_generation, attempted.attempt_generation)
  equal(closed.proof.request_digest, attempted.request_digest)
  local close_restart = assert(board_capsule_adapter.new({
    driver = driver, parent = parent, expected_board_id = BOARD_A,
  }))
  local close_recovery = assert(close_restart:inspect_and_recover(scope))
  equal(close_recovery.intents[1].recovery_phase,
    capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED)
  equal(close_recovery.intents[1].attempt_generation,
    attempted.attempt_generation)
  equal(close_recovery.intents[1].request_digest, attempted.request_digest)

  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local authenticated, fresh_marker = authenticate_only(
    value, scope, current, wire_values, BOARD_C, "2", "12", 0,
    "close-confirmation")
  local record = registration_snapshot(current.body.records[RECORD_A])
  record.thresholdMm = 1700
  record.statusGeneration = "4"
  record.boardRevision = "12"
  record.policyRevision = "6"
  local observed = snapshot_envelope(current, BOARD_C, {
    sequence = "13", board_revision = "12", policy_revision = "6",
    registrations = {record},
  })
  local confirmed = assert(value:apply_snapshot(scope, {
    snapshot = observed,
    snapshot_envelope_digest = assert(canonical.digest(observed)),
  }, fresh_marker))
  equal(authenticated.authentication_proof.authentication_generation, "2")
  equal(#confirmed.intent_transitions, 1)
  equal(confirmed.intent_transitions[1].recovery_phase,
    capsule_schema.INTENT_PHASE.CONFIRMED)
  equal(#confirmed.retired_intent_ids, 1)
  equal(confirmed.retired_intent_ids[1], INTENT_A)
  local retired = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  assert(retired.body.intents[INTENT_A] == nil)
  equal(retired.generation, confirmed.capsule_generation)
  equal(retired.digest, confirmed.capsule_digest)
  local final_restart = assert(board_capsule_adapter.new({
    driver = driver, parent = parent, expected_board_id = BOARD_A,
  }))
  equal(#assert(final_restart:inspect_and_recover(scope)).intents, 0)
end)

test("notApplied receipt is issued internally and authorizes one retry", function()
  local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local body = production_body(BOARD_A)
  body.control.lan_version = target_lan_state(BOARD_A)
  body.control.last_reserved_sequence = "2"
  local initial = seed(value, body)
  authenticate_and_snapshot(value, scope, initial, wire_values, 1)
  local _, attempted, current = enqueue_threshold_attempt(
    value, scope, wire_values)
  local authenticated, auth_marker = authenticate_only(
    value, scope, current, wire_values, BOARD_C, "3", "12", 1,
    "receipt-recovery")
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local intent = current.body.intents[INTENT_A]
  local observed = snapshot_envelope(current, BOARD_C, {
    minor = 1, sequence = "13", receipt_generation = "1",
    intent_receipts = {{
      operationType = intent.operation_type,
      operationId = intent.intent_id,
      operationHash = intent.operation_hash,
      disposition = "notApplied",
    }},
  })
  local checkpointed = assert(value:checkpoint_receipt_not_applied(
    scope, INTENT_A, {
      snapshot = observed,
      snapshot_envelope_digest = assert(canonical.digest(observed)),
      snapshot_generation = "2",
    }, receipt_marker(current, intent, attempted, authenticated, auth_marker)))
  equal(checkpointed.recovery_phase,
    capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED)
  equal(checkpointed.proof.proof_type, capsule_proof.TYPE.RECEIPT)
  local durable = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(durable.body.control.lan_version.acknowledged_receipt_generation, "1")
  equal(durable.body.control.lan_version.application_journal, false)
  local outcome = assert(value:inspect_and_recover(scope))
  equal(outcome.intents[1].recovery_phase,
    capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED)
  local encoded = assert(canonical.encode(outcome))
  assert(not string.find(encoded, "authority_mac", 1, true))
  assert(not string.find(encoded, SECRET_A, 1, true))
end)

test("applied receipt is confirmed then durably retired before return", function()
  local value, driver, parent, scope, wire_values = new_adapter(
    BOARD_A, PARENT_A)
  local body = production_body(BOARD_A)
  body.control.lan_version = target_lan_state(BOARD_A)
  body.control.last_reserved_sequence = "2"
  local initial = seed(value, body)
  authenticate_and_snapshot(value, scope, initial, wire_values, 1)
  local _, attempted, current = enqueue_threshold_attempt(
    value, scope, wire_values)
  local authenticated, auth_marker = authenticate_only(
    value, scope, current, wire_values, BOARD_C, "3", "12", 1,
    "applied-recovery")
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local intent = current.body.intents[INTENT_A]
  local record = registration_snapshot(current.body.records[RECORD_A])
  record.thresholdMm = 1700
  record.statusGeneration = "4"
  record.boardRevision = "12"
  record.policyRevision = "6"
  local observed = snapshot_envelope(current, BOARD_C, {
    minor = 1, sequence = "13", receipt_generation = "1",
    board_revision = "12", policy_revision = "6",
    registrations = {record}, intent_receipts = {{
      operationType = intent.operation_type,
      operationId = intent.intent_id,
      operationHash = intent.operation_hash,
      disposition = "applied",
    }},
  })
  local checkpointed = assert(value:checkpoint_receipt_applied(
    scope, INTENT_A, {
      snapshot = observed,
      snapshot_envelope_digest = assert(canonical.digest(observed)),
      snapshot_generation = "2",
    }, receipt_marker(current, intent, attempted, authenticated, auth_marker)))
  equal(checkpointed.recovery_phase, capsule_schema.INTENT_PHASE.CONFIRMED)
  equal(checkpointed.proof.proof_type,
    capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION)
  equal(#checkpointed.retired_intent_ids, 1)
  equal(checkpointed.retired_intent_ids[1], INTENT_A)
  local committed = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(committed.body.records[RECORD_A].threshold_mm, 1700)
  assert(committed.body.intents[INTENT_A] == nil)
  equal(committed.generation, checkpointed.capsule_generation)
  equal(committed.digest, checkpointed.capsule_digest)
  local restarted = assert(board_capsule_adapter.new({
    driver = driver, parent = parent, expected_board_id = BOARD_A,
  }))
  local recovery = assert(restarted:inspect_and_recover(scope))
  equal(#recovery.intents, 0)
  equal(recovery.capsule_digest, committed.digest)
  local repeated = assert(restarted:inspect_and_recover(scope))
  equal(repeated.capsule_generation, recovery.capsule_generation)
  equal(repeated.capsule_digest, recovery.capsule_digest)
end)

test("lost approval result is recovered from its applied receipt", function()
  for _, revisions in ipairs({
    {board = "12", policy = "12", record_board = "12", record_policy = "5", valid = true},
    {board = "13", policy = "13", record_board = "12", record_policy = "5", valid = true},
    {board = "12", policy = "12", record_board = "13", record_policy = "5", valid = false},
    {board = "12", policy = "12", record_board = "12", record_policy = "13", valid = false},
  }) do
  local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local body = production_body(BOARD_A, "pending")
  body.records[RECORD_A].credential_generation = "0"
  body.records[RECORD_A].status_generation = "1"
  body.control.lan_version = target_lan_state(BOARD_A)
  body.control.last_reserved_sequence = "2"
  local initial = seed(value, body)
  authenticate_and_snapshot(value, scope, initial, wire_values, 1, {
    registration_snapshot(body.records[RECORD_A]),
  })
  local logical = {intent_id = INTENT_A, record_id = RECORD_A,
    operation = "approve", arguments = {}, created_order = "1"}
  assert(value:enqueue_intent(scope, logical))
  local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  assert(value:prepare_attempt(scope, logical,
    prepare_request(wire_values, current, current.body.intents[INTENT_A], {}),
    attempt_marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local _, marker = authenticate_only(value, scope, current, wire_values,
    BOARD_C, "2", "12", 1, "approval-recovery")
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local record = registration_snapshot(current.body.records[RECORD_A])
  record.state = "approved"
  record.statusGeneration = "2"
  record.credentialGeneration = "1"
  record.boardRevision = revisions.record_board
  record.policyRevision = revisions.record_policy
  local intent = current.body.intents[INTENT_A]
  local observed = snapshot_envelope(current, BOARD_C, {
    minor = 1, sequence = "13", receipt_generation = "1", board_revision = revisions.board,
    policy_revision = revisions.policy,
    registrations = {record}, intent_receipts = {{
      operationType = intent.operation_type, operationId = INTENT_A,
      operationHash = intent.operation_hash, disposition = "applied",
    }},
  })
  local applied, err = value:apply_snapshot(scope, {
    snapshot = observed, snapshot_envelope_digest = assert(canonical.digest(observed)),
  }, marker)
  if not revisions.valid then
    assert(applied == nil)
    equal(err, "intent_transition_invalid")
    local unchanged = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    equal(unchanged.digest, current.digest)
    equal(unchanged.body.records[RECORD_A].authorization_status, "pending")
  else
  assert(applied, err)
  local committed = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(committed.body.records[RECORD_A].authorization_status, "approved")
  equal(committed.body.records[RECORD_A].credential_generation, "1")
  assert(committed.body.intents[INTENT_A] == nil)
  equal(applied.retired_intent_ids[1], INTENT_A)
  end
  end
end)

test("one target snapshot atomically reconciles a mixed multi-intent receipt batch", function()
  for _, known_a in ipairs({false, true}) do
  local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local body = production_body(BOARD_A)
  body.records[RECORD_B] = clone(body.records[RECORD_A])
  body.records[RECORD_B].record_id = RECORD_B
  body.records[RECORD_B].registration_id = BOARD_A
  body.records[RECORD_B].device_id = BOARD_B
  body.records[RECORD_B].fingerprint = string.rep("G", 42) .. "A"
  body.records[RECORD_B].alias = "second private alias"
  body.control.lan_version = target_lan_state(BOARD_A)
  body.control.last_reserved_sequence = "2"
  local initial = seed(value, body)
  authenticate_and_snapshot(value, scope, initial, wire_values, 1, {
    registration_snapshot(body.records[RECORD_A]),
    registration_snapshot(body.records[RECORD_B]),
  })
  local logical_a = {intent_id = INTENT_A, record_id = RECORD_A,
    operation = "setThreshold", arguments = {threshold_mm = 1700},
    created_order = "1"}
  local logical_b = {intent_id = INTENT_B, record_id = RECORD_B,
    operation = "setThreshold", arguments = {threshold_mm = 1800},
    created_order = "2"}
  assert(value:enqueue_intent(scope, logical_a))
  assert(value:enqueue_intent(scope, logical_b))
  local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local attempt_a = assert(value:prepare_attempt(scope, logical_a,
    prepare_request(wire_values, current, current.body.intents[INTENT_A], {}),
    attempt_marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local attempt_b = assert(value:prepare_attempt(scope, logical_b,
    prepare_request(wire_values, current, current.body.intents[INTENT_B], {},
      "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"), attempt_marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  if known_a then
    local intent = current.body.intents[INTENT_A]
    local result = result_envelope(current, attempt_a, {
      recordId = RECORD_A, requestId = INTENT_A, registrationId = BOARD_B, deviceId = BOARD_C,
      thresholdMm = 1700, statusGeneration = "4", boardRevision = "12", policyRevision = "6",
    })
    local wire = fixture_wire(wire_values, "batch-known-result", result)
    assert(value:checkpoint_result(scope, INTENT_A, {
      message_id = attempt_a.message_id, exact_result = wire, result_payload_digest = sha256.hex(wire),
    }, checkpoint_marker(current, intent, attempt_a)))
    current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    intent = current.body.intents[INTENT_A]
    local close, close_marker = close_evidence(current, intent, attempt_a, intent.proof.proof_digest)
    assert(value:checkpoint_transport_closed(scope, INTENT_A, close, close_marker))
    current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  end
  local _, marker = authenticate_only(
    value, scope, current, wire_values, BOARD_C, "2", known_a and "13" or "12", 1,
    "batch-recovery")
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local record_a = registration_snapshot(current.body.records[RECORD_A])
  record_a.thresholdMm = 1700
  record_a.statusGeneration = "4"
  record_a.boardRevision = "12"
  record_a.policyRevision = "6"
  local record_b = registration_snapshot(current.body.records[RECORD_B])
  local observed = snapshot_envelope(current, BOARD_C, {
    minor = 1, sequence = known_a and "14" or "13", receipt_generation = "1",
    board_revision = "12", policy_revision = "6",
    registrations = {record_a, record_b},
    intent_receipts = {
      {operationType = current.body.intents[INTENT_A].operation_type,
        operationId = INTENT_A,
        operationHash = current.body.intents[INTENT_A].operation_hash,
        disposition = "applied"},
      {operationType = current.body.intents[INTENT_B].operation_type,
        operationId = INTENT_B,
        operationHash = current.body.intents[INTENT_B].operation_hash,
        disposition = "notApplied"},
    },
  })
  local applied = assert(value:apply_snapshot(scope, {
    snapshot = observed,
    snapshot_envelope_digest = assert(canonical.digest(observed)),
  }, marker))
  equal(#applied.intent_transitions, 2)
  equal(#applied.retired_intent_ids, 1)
  equal(applied.retired_intent_ids[1], INTENT_A)
  local committed = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  assert(committed.body.intents[INTENT_A] == nil)
  equal(committed.body.intents[INTENT_B].recovery_phase,
    capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED)
  equal(committed.body.intents[INTENT_B].proof.attempt_generation,
    attempt_b.attempt_generation)
  equal(committed.body.records[RECORD_A].threshold_mm, 1700)
  equal(committed.body.records[RECORD_B].threshold_mm, 1500)
  assert(attempt_a.request_digest ~= attempt_b.request_digest)
  end
end)

test("restart retires a confirmation left by a torn retirement slot", function()
  local value, driver, parent, scope, wire_values = new_adapter(
    BOARD_A, PARENT_A)
  local initial = seed(value, production_body(BOARD_A))
  authenticate_and_snapshot(value, scope, initial, wire_values)
  local logical, attempted, current = enqueue_threshold_attempt(
    value, scope, wire_values)
  local intent = current.body.intents[INTENT_A]
  local result_payload = {recordId = RECORD_A, requestId = INTENT_A,
    registrationId = BOARD_B, deviceId = BOARD_C, thresholdMm = 1700,
    statusGeneration = "4", boardRevision = "11", policyRevision = "5"}
  local result_message = result_envelope(current, attempted, result_payload)
  local result_wire = fixture_wire(
    wire_values, "torn-retirement-result", result_message)
  assert(value:checkpoint_result(scope, INTENT_A, {
    message_id = attempted.message_id,
    exact_result = result_wire,
    result_payload_digest = sha256.hex(result_wire),
  }, checkpoint_marker(current, intent, attempted)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  intent = current.body.intents[INTENT_A]
  local torn_close, torn_marker = close_evidence(
    current, intent, attempted, intent.proof.proof_digest)
  assert(value:checkpoint_transport_closed(
    scope, INTENT_A, torn_close, torn_marker))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local authenticated, fresh_marker = authenticate_only(
    value, scope, current, wire_values, BOARD_C, "2", "12", 0,
    "torn-retirement-confirmation")
  local record = registration_snapshot(current.body.records[RECORD_A])
  record.thresholdMm = 1700
  record.statusGeneration = "4"
  record.boardRevision = "12"
  record.policyRevision = "6"
  local observed = snapshot_envelope(current, BOARD_C, {
    sequence = "13", board_revision = "12", policy_revision = "6",
    registrations = {record},
  })
  parent.drop_on_write_number = parent.write_count + 2
  local applied, apply_err = value:apply_snapshot(scope, {
    snapshot = observed,
    snapshot_envelope_digest = assert(canonical.digest(observed)),
  }, fresh_marker)
  assert(not applied and apply_err)
  parent.drop_on_write_number = nil
  local confirmation = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local confirmed_intent = assert(confirmation.body.intents[INTENT_A])
  equal(confirmed_intent.recovery_phase, capsule_schema.INTENT_PHASE.CONFIRMED)
  equal(confirmed_intent.proof.proof_type, capsule_proof.TYPE.CONFIRMATION)
  local marker = {
    capsule_generation = confirmation.generation,
    capsule_digest = confirmation.digest,
    intent_id = INTENT_A, record_id = RECORD_A,
    previous_proof_digest = confirmed_intent.proof.proof_digest,
    attempt_generation = attempted.attempt_generation,
    request_digest = attempted.request_digest,
    operation_hash = confirmed_intent.operation_hash,
  }
  local stale_marker = clone(marker)
  stale_marker.capsule_generation = tostring(
    tonumber(confirmation.generation) - 1)
  local stale, stale_err = value:retire_confirmed_intent(
    scope, INTENT_A, stale_marker)
  assert(not stale)
  equal(stale_err, "confirmed_retirement_marker_stale")
  equal(assert(value._store:read_capsule(PARENT_A, BOARD_A)).digest,
    confirmation.digest)

  local restarted = assert(board_capsule_adapter.new({
    driver = driver, parent = parent, expected_board_id = BOARD_A,
  }))
  local recovered = assert(restarted:inspect_and_recover(scope))
  equal(#recovered.intents, 0)
  local retired = assert(restarted._store:read_capsule(PARENT_A, BOARD_A))
  assert(retired.body.intents[INTENT_A] == nil)
  equal(retired.generation, tostring(tonumber(confirmation.generation) + 1))
  local idempotent = assert(restarted:retire_confirmed_intent(
    scope, INTENT_A, marker))
  assert(idempotent.already_absent)
  equal(idempotent.capsule_digest, retired.digest)
  local repeated = assert(restarted:inspect_and_recover(scope))
  equal(repeated.capsule_digest, retired.digest)
  equal(logical.intent_id, INTENT_A)
  equal(authenticated.authentication_proof.authentication_generation, "2")
end)

test("restart completes partial multi-intent confirmation retirement", function()
  local value, driver, parent, scope, wire_values = new_adapter(
    BOARD_A, PARENT_A)
  local body = production_body(BOARD_A)
  body.records[RECORD_B] = clone(body.records[RECORD_A])
  body.records[RECORD_B].record_id = RECORD_B
  body.records[RECORD_B].registration_id = BOARD_A
  body.records[RECORD_B].device_id = BOARD_B
  body.records[RECORD_B].fingerprint = string.rep("G", 42) .. "A"
  body.records[RECORD_B].alias = "second private alias"
  local initial = seed(value, body)
  authenticate_and_snapshot(value, scope, initial, wire_values, 0, {
    registration_snapshot(body.records[RECORD_A]),
    registration_snapshot(body.records[RECORD_B]),
  })
  local logical_a = {intent_id = INTENT_A, record_id = RECORD_A,
    operation = "setThreshold", arguments = {threshold_mm = 1700},
    created_order = "1"}
  local logical_b = {intent_id = INTENT_B, record_id = RECORD_B,
    operation = "setThreshold", arguments = {threshold_mm = 1800},
    created_order = "2"}
  assert(value:enqueue_intent(scope, logical_a))
  assert(value:enqueue_intent(scope, logical_b))
  local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local intent_a = current.body.intents[INTENT_A]
  local attempted_a = assert(value:prepare_attempt(
    scope, logical_a, prepare_request(wire_values, current, intent_a, {
      recordId = RECORD_A, requestId = INTENT_A,
      registrationId = BOARD_B, deviceId = BOARD_C, thresholdMm = 1700,
      expectedStatusGeneration = "3", policyRevision = "5",
    }), attempt_marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local intent_b = current.body.intents[INTENT_B]
  local attempted_b = assert(value:prepare_attempt(
    scope, logical_b, prepare_request(wire_values, current, intent_b, {
      recordId = RECORD_B, requestId = INTENT_B,
      registrationId = BOARD_A, deviceId = BOARD_B, thresholdMm = 1800,
      expectedStatusGeneration = "3", policyRevision = "5",
    }, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"), attempt_marker(current)))

  local function result_and_close(intent_id, attempted, threshold, label)
    local capsule = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    local intent = capsule.body.intents[intent_id]
    local record = capsule.body.records[intent.record_id]
    local result = result_envelope(capsule, attempted, {
      recordId = intent.record_id, requestId = intent_id,
      registrationId = record.registration_id, deviceId = record.device_id,
      thresholdMm = threshold, statusGeneration = "4",
      boardRevision = "11", policyRevision = "5",
    })
    local wire = fixture_wire(wire_values, label .. "-result", result)
    assert(value:checkpoint_result(scope, intent_id, {
      message_id = attempted.message_id,
      exact_result = wire, result_payload_digest = sha256.hex(wire),
    }, checkpoint_marker(capsule, intent, attempted)))
    capsule = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    intent = capsule.body.intents[intent_id]
    local close, marker = close_evidence(
      capsule, intent, attempted, intent.proof.proof_digest)
    assert(value:checkpoint_transport_closed(
      scope, intent_id, close, marker))
  end
  result_and_close(INTENT_A, attempted_a, 1700, "multi-a")
  result_and_close(INTENT_B, attempted_b, 1800, "multi-b")
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local _, fresh_marker = authenticate_only(
    value, scope, current, wire_values, BOARD_C, "2", "12", 0,
    "multi-confirmation")
  local record_a = registration_snapshot(current.body.records[RECORD_A])
  record_a.thresholdMm = 1700
  record_a.statusGeneration = "4"
  record_a.boardRevision = "12"
  record_a.policyRevision = "6"
  local record_b = registration_snapshot(current.body.records[RECORD_B])
  record_b.thresholdMm = 1800
  record_b.statusGeneration = "4"
  record_b.boardRevision = "12"
  record_b.policyRevision = "6"
  local observed = snapshot_envelope(current, BOARD_C, {
    sequence = "13", board_revision = "12", policy_revision = "6",
    registrations = {record_a, record_b},
  })
  parent.drop_on_write_number = parent.write_count + 3
  local applied, apply_err = value:apply_snapshot(scope, {
    snapshot = observed,
    snapshot_envelope_digest = assert(canonical.digest(observed)),
  }, fresh_marker)
  assert(not applied and apply_err)
  parent.drop_on_write_number = nil
  local partial = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  assert(partial.body.intents[INTENT_A] == nil)
  equal(partial.body.intents[INTENT_B].recovery_phase,
    capsule_schema.INTENT_PHASE.CONFIRMED)
  local restarted = assert(board_capsule_adapter.new({
    driver = driver, parent = parent, expected_board_id = BOARD_A,
  }))
  local recovered = assert(restarted:inspect_and_recover(scope))
  equal(#recovered.intents, 0)
  local final = assert(restarted._store:read_capsule(PARENT_A, BOARD_A))
  assert(final.body.intents[INTENT_A] == nil)
  assert(final.body.intents[INTENT_B] == nil)
  equal(final.generation, tostring(tonumber(partial.generation) + 1))
end)

test("delete result and correlated snapshot confirm on the same session without a close proof", function()
  for minor = 0, 1 do
    local value, _, _, scope, wires = new_adapter(BOARD_A, PARENT_A)
    local body = production_body(BOARD_A, "approved")
    if minor == 1 then body.control.lan_version = target_lan_state(BOARD_A)
      body.control.last_reserved_sequence = "2" end
    local initial = seed(value, body)
    local ready = authenticate_and_snapshot(value, scope, initial, wires, minor)
    local logical = {intent_id=INTENT_A, record_id=RECORD_A,
      operation="deleteRegistration", arguments={}, created_order="1"}
    assert(value:enqueue_intent(scope, logical))
    local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    local attempted = assert(value:prepare_attempt(scope, logical,
      prepare_request(wires, current, current.body.intents[INTENT_A], {}), attempt_marker(current)))
    current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    local result = result_envelope(current, attempted, {recordId=RECORD_A, decisionId=INTENT_A,
      registrationId=BOARD_B, deviceId=BOARD_C, state="deleted", credentialGeneration="2",
      statusGeneration="4", boardRevision="11", policyRevision="6"})
    result.type = "registration.result"
    local raw = fixture_wire(wires, "direct-delete-result", result)
    assert(value:checkpoint_result(scope, INTENT_A, {message_id=attempted.message_id,
      exact_result=raw, result_payload_digest=sha256.hex(raw)},
      checkpoint_marker(current, current.body.intents[INTENT_A], attempted)))
    current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    local marker = transport_marker(current, BOARD_B)
    marker.authentication_proof_digest = ready.authentication_proof.proof_digest
    marker.verified_tls_leaf_sha256 = TLS_LEAF_SHA256
    local observed = snapshot_envelope(current, result.sessionNonce, {minor=minor,
      sequence=tostring(tonumber(result.sequence)+1), receipt_generation="2", board_revision="11", policy_revision="6",
      registrations={}, tombstones={{recordId=RECORD_A, registrationId=BOARD_B, deviceId=BOARD_C,
        state="deleted", tombstoneGeneration="4", credentialGeneration="2", boardRevision="11",
        revokedAtMs="100", reasonCode="user_deleted"}}})
    observed.correlationId = result.messageId
    for _, mutate in ipairs({
      function(v) v.correlationId = HELLO_RESULT_ID end,
      function(v) v.sequence = tostring(tonumber(result.sequence)+2) end,
      function(v) v.sessionNonce = BOARD_C end,
      function(v) v.payload.revocationTombstones = {} end,
      function(v) v.payload.revocationTombstones[1].state = "revoked" end,
      function(v) v.payload.revocationTombstones[1].credentialGeneration = "1" end,
      function(v) if minor == 1 then v.payload.receiptGeneration = "3" else v.epoch = "999" end end,
    }) do
      local bad = clone(observed); mutate(bad)
      assert(not value:apply_snapshot(scope, {snapshot=bad,
        snapshot_envelope_digest=assert(canonical.digest(bad))}, marker))
      equal(assert(value._store:read_capsule(PARENT_A, BOARD_A)).digest, current.digest)
    end
    local applied = assert(value:apply_snapshot(scope, {snapshot=observed,
      snapshot_envelope_digest=assert(canonical.digest(observed))}, marker))
    local confirmation = applied.intent_transitions[1].proof
    equal(confirmation.proof_type, capsule_proof.TYPE.RESULT_CONFIRMATION)
    assert(confirmation.transport_close_proof_digest == nil)
    equal(confirmation.result_payload_digest, sha256.hex(raw))
    local final = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    assert(final.body.intents[INTENT_A] == nil)
    equal(final.body.tombstones[RECORD_A].board_state, "deleted")
    if minor == 1 then
      equal(final.body.control.lan_version.acknowledged_receipt_generation, "2")
      equal(applied.receipt_ack.generation, "2")
    else assert(applied.receipt_ack == nil) end
  end
end)

test("successful LAN 2.1 results remain receipt-covered until adjacent snapshot confirmation", function()
  for _, case in ipairs({{"setThreshold"}, {"approve"}, {"deleteRegistration"}, {"deleteRegistration", true}}) do
  local operation, interrupted = case[1], case[2]
  local value, driver, parent, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local body = production_body(BOARD_A, operation == "approve" and "pending" or "approved")
  body.control.lan_version = target_lan_state(BOARD_A)
  body.control.last_reserved_sequence = "2"
  local initial = seed(value, body)
  authenticate_and_snapshot(value, scope, initial, wire_values, 1)
  local logical = {intent_id = INTENT_A, record_id = RECORD_A,
    operation = operation, arguments = operation == "setThreshold" and {threshold_mm = 1700} or {},
    created_order = "1"}
  assert(value:enqueue_intent(scope, logical))
  local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local intent = current.body.intents[INTENT_A]
  local attempted = assert(value:prepare_attempt(scope, logical,
    prepare_request(wire_values, current, intent, {}), attempt_marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  intent = current.body.intents[INTENT_A]
  local result = result_envelope(current, attempted, {
    recordId = RECORD_A, requestId = INTENT_A, registrationId = BOARD_B, deviceId = BOARD_C,
    thresholdMm = 1700, statusGeneration = "4", boardRevision = "11", policyRevision = "6",
  })
  if operation ~= "setThreshold" then
    result.type = "registration.result"
    result.payload.requestId = nil; result.payload.thresholdMm = nil
    result.payload.decisionId = INTENT_A; result.payload.credentialGeneration = "2"
    result.payload.state = operation == "approve" and "approved" or "deleted"
  end
  local wire = fixture_wire(wire_values, "known-target-result", result)
  assert(value:checkpoint_result(scope, INTENT_A, {
    message_id = attempted.message_id, exact_result = wire, result_payload_digest = sha256.hex(wire),
  }, checkpoint_marker(current, intent, attempted)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  intent = current.body.intents[INTENT_A]
  if interrupted then
    value = new_adapter(BOARD_A, PARENT_A, driver, parent, wire_values)
    assert(value:inspect_and_recover(scope))
    equal(current.body.intents[INTENT_A].recovery_phase, capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED)
  else
    local close, close_marker = close_evidence(current, intent, attempted, intent.proof.proof_digest)
    assert(value:checkpoint_transport_closed(scope, INTENT_A, close, close_marker))
    current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    equal(current.body.intents[INTENT_A].recovery_phase, capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED)
  end
  local _, marker = authenticate_only(value, scope, current, wire_values,
    BOARD_C, "2", "13", 1, "known-target-recovery")
  local hello = value._hello_by_session[BOARD_C].request.payload
  equal(#hello.reconcileIntents, 1)
  equal(hello.reconcileIntents[1].operationId, INTENT_A)
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  intent = current.body.intents[INTENT_A]
  local record = registration_snapshot(current.body.records[RECORD_A])
  record.thresholdMm = 1700; record.statusGeneration = "4"
  record.boardRevision = "11"; record.policyRevision = "6"
  record.state = "approved"; record.credentialGeneration = "2"
  local registrations, tombstones = {record}, {}
  if operation == "deleteRegistration" then
    registrations = {}
    tombstones = {{recordId = RECORD_A, registrationId = BOARD_B, deviceId = BOARD_C,
      state = "deleted", tombstoneGeneration = "4", credentialGeneration = "2",
      boardRevision = "11", revokedAtMs = "100", reasonCode = "user_deleted"}}
  end
  local observed = snapshot_envelope(current, BOARD_C, {
    minor = 1, sequence = "14", receipt_generation = "2",
    board_revision = "11", policy_revision = "6", registrations = registrations,
    tombstones = tombstones,
    intent_receipts = {{operationType = intent.operation_type, operationId = INTENT_A,
      operationHash = intent.operation_hash, disposition = "applied"}},
  })
  for _, disposition in ipairs({"notApplied", "conflict"}) do
    local invalid = clone(observed); invalid.payload.intentReceipts[1].disposition = disposition
    assert(not value:apply_snapshot(scope, {
      snapshot = invalid, snapshot_envelope_digest = assert(canonical.digest(invalid)),
    }, marker))
    equal(assert(value._store:read_capsule(PARENT_A, BOARD_A)).digest, current.digest)
  end
  for _, mutation in ipairs({
    function(invalid) invalid.payload.intentReceipts[1].operationHash = string.rep("A", 43) end,
    function(invalid)
      if operation == "deleteRegistration" then
        invalid.payload.revocationTombstones[1].tombstoneGeneration = "3"
      else invalid.payload.registrations[1].statusGeneration = "3" end
    end,
  }) do
    local invalid = clone(observed); mutation(invalid)
    assert(not value:apply_snapshot(scope, {
      snapshot = invalid, snapshot_envelope_digest = assert(canonical.digest(invalid)),
    }, marker))
    equal(assert(value._store:read_capsule(PARENT_A, BOARD_A)).digest, current.digest)
  end
  local applied = assert(value:apply_snapshot(scope, {
    snapshot = observed, snapshot_envelope_digest = assert(canonical.digest(observed)),
  }, marker))
  local final = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  assert(final.body.intents[INTENT_A] == nil)
  equal(final.body.control.lan_version.acknowledged_receipt_generation, "2")
  if operation == "deleteRegistration" then
    assert(final.body.records[RECORD_A] == nil)
    equal(final.body.tombstones[RECORD_A].board_state, "deleted")
  else
    equal(final.body.records[RECORD_A].authorization_status, "approved")
    equal(final.body.records[RECORD_A].threshold_mm, 1700)
  end
  equal(applied.intent_transitions[1].recovery_phase, capsule_schema.INTENT_PHASE.CONFIRMED)
  end
end)

test("quarantine stays secret-free and only split purge can terminalize it", function()
  local value, _, parent, scope = new_adapter(BOARD_A, PARENT_A)
  local current = seed(value, production_body(BOARD_A))
  local quarantined = assert(value:quarantine(scope, {
    actor_generation = 2, board_id = BOARD_A, parent_id = PARENT_A,
    reason = "Duplicate identity!", capsule_generation = current.generation,
    capsule_digest = current.digest,
  }))
  assert(quarantined.quarantined)
  local outcome = assert(value:inspect_and_recover(scope))
  equal(outcome.kind, "QUARANTINED")
  local encoded = assert(canonical.encode(outcome))
  assert(not string.find(encoded, SECRET_A, 1, true))
  parent.throw_after_write = true
  local begun, err = value:begin_purge(scope, {
    actor_generation = 3, board_id = BOARD_A, parent_id = PARENT_A,
    reason = "remove", capsule_generation = quarantined.capsule_generation,
    capsule_digest = quarantined.capsule_digest,
  })
  assert(not begun); equal(err, "slot_write_failed")
  parent.throw_after_write = false
  begun = assert(value:begin_purge(scope, {
    actor_generation = 3, board_id = BOARD_A, parent_id = PARENT_A,
    reason = "remove", capsule_generation = quarantined.capsule_generation,
    capsule_digest = quarantined.capsule_digest,
  }))
  equal(begun.lifecycle_state, "STOPPING")
  local resume = assert(value:inspect_and_recover(scope))
  equal(resume.kind, "PURGE_RESUME")
  equal(resume.capsule_digest, begun.capsule_digest)
  local terminal = assert(value:finish_purge(scope, {
    actor_generation = 3, board_id = BOARD_A, parent_id = PARENT_A,
    reason = "remove", capsule_generation = begun.capsule_generation,
    capsule_digest = begun.capsule_digest,
  }))
  equal(terminal.state, "PURGED")
  equal(assert(value:inspect_and_recover(scope)).kind, "PURGED")
  equal(assert(value:read_terminal(scope, terminal)).latch_digest,
    terminal.latch_digest)
end)

test("controller rotation stages derived key and promotes only after commit result", function()
  local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local body = production_body(BOARD_A)
  body.control.lan_version = target_lan_state(BOARD_A)
  body.control.last_reserved_sequence = "2"
  local current = seed(value, body)
  local function marker(capsule)
    return {
      actor_generation = 1,
      context_incarnation = PARENT_B,
      verified_board_id = BOARD_A,
      capsule_generation = capsule.generation,
      capsule_digest = capsule.digest,
      session_binding = BOARD_B,
      socket_marker = "rotation-socket",
      transport_generation = 1,
    }
  end
  local function proposal(stage, message_id)
    return {
      kind = "ROTATION_PROPOSAL", stage = stage,
      message_id = message_id, sent_at_ms = "100",
      expires_at_ms = "200",
      rotation_id = stage == "prepare" and APPLICATION_ID or false,
      candidate_credential_id = stage == "prepare" and BOARD_B or false,
    }
  end
  local function result_for(stage, attempt, state, active, reboot)
    local result = {
      protocol = {major = 2, minor = 1},
      type = "controller.rotate." .. stage .. ".result",
      messageId = RESULT_ID,
      correlationId = attempt.message_id,
      boardId = BOARD_A,
      pairingCredentialId = current.body.controller.credential_id,
      keyId = current.body.controller.key_id,
      epoch = current.body.controller.epoch,
      sequence = tostring(100 + tonumber(attempt.attempt_generation)),
      sessionNonce = BOARD_B,
      sentAtMs = "101", expiresAtMs = "201",
      payload = {
        rotationId = attempt.rotation_id,
        rotationHash = attempt.rotation_hash,
        activeCredentialId = active.credential_id,
        activeKeyId = active.key_id,
        activeGeneration = active.generation,
        rotationState = state,
        rebootRequired = reboot,
      },
    }
    local exact = fixture_wire(
      wire_values, "rotation_" .. stage .. "_result", result)
    return {
      exact_result = exact,
      result_payload_digest = sha256.hex(exact),
      stage = stage,
      message_id = attempt.message_id,
    }
  end

  local prepare = assert(value:prepare_controller_rotation(
    scope, "prepare", proposal("prepare", HELLO_REQUEST_ID),
    marker(current)))
  assert(not string.find(prepare.exact_request, SECRET_A, 1, true))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local transaction = current.body.controller_rotation
  equal(transaction.phase, "PREPARE_UNCERTAIN")
  assert(transaction.candidate.credential_material ~= SECRET_A)
  local applied = assert(value:apply_controller_rotation_result(
    scope, result_for("prepare", prepare, "PREPARED",
      transaction.retiring, false), marker(current)))
  equal(applied.rotation_phase, "BOARD_PREPARED")

  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local prove = assert(value:prepare_controller_rotation(
    scope, "prove", proposal("prove", SNAPSHOT_ID), marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  transaction = current.body.controller_rotation
  applied = assert(value:apply_controller_rotation_result(
    scope, result_for("prove", prove, "NEW_PROVEN",
      transaction.retiring, false), marker(current)))
  equal(applied.rotation_phase, "NEW_PROVEN")

  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local commit = assert(value:prepare_controller_rotation(
    scope, "commit", proposal("commit", APPLICATION_ID), marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  transaction = current.body.controller_rotation
  local old_controller = clone(current.body.controller)
  applied = assert(value:apply_controller_rotation_result(
    scope, result_for("commit", commit, "COMMIT_REBOOT_REQUIRED",
      transaction.candidate, true), marker(current)))
  assert(applied.reboot_required)
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(current.body.controller_rotation.phase, "FINALIZE_PENDING")
  assert(canonical.equal(
    current.body.controller, current.body.controller_rotation.candidate))
  assert(not canonical.equal(current.body.controller, old_controller))
end)

test("lost controller commit result alternates authorities and finalizes by candidate snapshot", function()
  local value, driver, parent, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local body = production_body(BOARD_A)
  body.control.lan_version = target_lan_state(BOARD_A)
  body.control.last_reserved_sequence = "2"
  local current = seed(value, body)
  local function marker(capsule, session, socket, transport_generation)
    return {
      actor_generation = 1,
      context_incarnation = PARENT_B,
      verified_board_id = BOARD_A,
      capsule_generation = capsule.generation,
      capsule_digest = capsule.digest,
      session_binding = session or BOARD_B,
      socket_marker = socket or "rotation-socket",
      transport_generation = transport_generation or 1,
    }
  end
  local function proposal(stage, message_id)
    return {
      kind = "ROTATION_PROPOSAL", stage = stage,
      message_id = message_id, sent_at_ms = "100",
      expires_at_ms = "200",
      rotation_id = stage == "prepare" and APPLICATION_ID or false,
      candidate_credential_id = stage == "prepare" and BOARD_B or false,
    }
  end
  local function result_for(stage, attempt, state, active)
    local result = {
      protocol = {major = 2, minor = 1},
      type = "controller.rotate." .. stage .. ".result",
      messageId = RESULT_ID,
      correlationId = attempt.message_id,
      boardId = BOARD_A,
      pairingCredentialId = current.body.controller.credential_id,
      keyId = current.body.controller.key_id,
      epoch = current.body.controller.epoch,
      sequence = tostring(100 + tonumber(attempt.attempt_generation)),
      sessionNonce = BOARD_B,
      sentAtMs = "101", expiresAtMs = "201",
      payload = {
        rotationId = attempt.rotation_id,
        rotationHash = attempt.rotation_hash,
        activeCredentialId = active.credential_id,
        activeKeyId = active.key_id,
        activeGeneration = active.generation,
        rotationState = state,
        rebootRequired = false,
      },
    }
    local exact = fixture_wire(
      wire_values, "ambiguous-rotation-" .. stage, result)
    return {
      exact_result = exact,
      result_payload_digest = sha256.hex(exact),
      stage = stage,
      message_id = attempt.message_id,
    }
  end

  local prepare = assert(value:prepare_controller_rotation(
    scope, "prepare", proposal("prepare", HELLO_REQUEST_ID), marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  assert(value:apply_controller_rotation_result(
    scope, result_for("prepare", prepare, "PREPARED",
      current.body.controller_rotation.retiring), marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local prove = assert(value:prepare_controller_rotation(
    scope, "prove", proposal("prove", SNAPSHOT_ID), marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  assert(value:apply_controller_rotation_result(
    scope, result_for("prove", prove, "NEW_PROVEN",
      current.body.controller_rotation.retiring), marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  assert(value:prepare_controller_rotation(
    scope, "commit", proposal("commit", APPLICATION_ID), marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(current.body.controller_rotation.phase, "COMMIT_UNCERTAIN")
  local retiring = clone(current.body.controller_rotation.retiring)
  local candidate = clone(current.body.controller_rotation.candidate)
  assert(canonical.equal(current.body.controller, retiring))

  -- A lost commit result leaves the board outcome ambiguous. A fresh adapter
  -- probes candidate first, then the retiring authority only after the first
  -- durable hello journal expires. Neither authority is silently promoted.
  local restarted = new_adapter(
    BOARD_A, PARENT_A, driver, parent, wire_values)
  assert(restarted:inspect_and_recover(scope))
  local candidate_probe = assert(restarted:prepare_hello(scope, {
    message_id = "99999999-9999-4999-8999-999999999991",
    session_nonce = BOARD_A, sent_at_ms = "1000", expires_at_ms = "1100",
    socket_marker = "candidate-probe", transport_generation = 2,
    tls_leaf_sha256 = TLS_LEAF_SHA256,
  }, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = current.generation, capsule_digest = current.digest,
  }))
  equal(candidate_probe.pairing_credential_id, candidate.credential_id)
  current = assert(restarted._store:read_capsule(PARENT_A, BOARD_A))
  local retiring_probe = assert(restarted:prepare_hello(scope, {
    message_id = "99999999-9999-4999-8999-999999999992",
    session_nonce = BOARD_C, sent_at_ms = "1101", expires_at_ms = "1201",
    socket_marker = "retiring-probe", transport_generation = 3,
    tls_leaf_sha256 = TLS_LEAF_SHA256,
  }, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = current.generation, capsule_digest = current.digest,
  }))
  equal(retiring_probe.pairing_credential_id, retiring.credential_id)
  current = assert(restarted._store:read_capsule(PARENT_A, BOARD_A))
  equal(current.body.controller_rotation.phase, "COMMIT_UNCERTAIN")
  assert(canonical.equal(current.body.controller, retiring))

  -- Restarting after an unanswered retiring probe begins with candidate again.
  -- Only a candidate-authenticated hello and its adjacent snapshot may retire
  -- the old material.
  restarted = new_adapter(BOARD_A, PARENT_A, driver, parent, wire_values)
  assert(restarted:inspect_and_recover(scope))
  local final_session = BOARD_B
  local final_socket = "candidate-final"
  local final_generation = 4
  local final_probe = assert(restarted:prepare_hello(scope, {
    message_id = "99999999-9999-4999-8999-999999999993",
    session_nonce = final_session, sent_at_ms = "1202", expires_at_ms = "1302",
    socket_marker = final_socket, transport_generation = final_generation,
    tls_leaf_sha256 = TLS_LEAF_SHA256,
  }, {
    board_id = BOARD_A, parent_id = PARENT_A,
    capsule_generation = current.generation, capsule_digest = current.digest,
  }))
  equal(final_probe.pairing_credential_id, candidate.credential_id)
  current = assert(restarted._store:read_capsule(PARENT_A, BOARD_A))
  local hello = hello_result_envelope(current, final_session, "10", 1)
  hello.correlationId = final_probe.message_id
  hello.pairingCredentialId = candidate.credential_id
  hello.keyId = candidate.key_id
  hello.epoch = candidate.epoch
  hello.payload.pairingCredentialId = candidate.credential_id
  hello.payload.boardEpoch = candidate.epoch
  hello.payload.credentialGeneration = candidate.generation
  local hello_wire = fixture_wire(wire_values, "candidate-final-result", hello)
  local auth_marker = transport_marker(
    current, final_session, final_socket, final_generation)
  auth_marker.hello_message_id = final_probe.message_id
  auth_marker.hello_request_digest = final_probe.request_digest
  local authenticated = assert(restarted:authenticate_board(scope, {
    hello_request_digest = final_probe.request_digest,
    hello_result_digest = sha256.hex(hello_wire),
    exact_hello_result = hello_wire,
  }, auth_marker))
  assert(authenticated.controller_rotation_promoted)
  current = assert(restarted._store:read_capsule(PARENT_A, BOARD_A))
  equal(current.body.controller_rotation.phase, "FINALIZE_PENDING")
  assert(canonical.equal(current.body.controller, candidate))

  auth_marker.capsule_generation = authenticated.capsule_generation
  auth_marker.capsule_digest = authenticated.capsule_digest
  auth_marker.authentication_proof_digest =
    authenticated.authentication_proof.proof_digest
  auth_marker.hello_message_id = nil
  auth_marker.hello_request_digest = nil
  auth_marker.verified_tls_leaf_sha256 = TLS_LEAF_SHA256
  local observed = snapshot_envelope(current, final_session, {
    minor = 1, sequence = "11",
  })
  assert(restarted:apply_snapshot(scope, {
    snapshot = observed,
    snapshot_envelope_digest = assert(canonical.digest(observed)),
  }, auth_marker))
  current = assert(restarted._store:read_capsule(PARENT_A, BOARD_A))
  assert(current.body.controller_rotation == false)
  assert(canonical.equal(current.body.controller, candidate))
  assert(not string.find(assert(canonical.encode(current)),
    retiring.credential_material, 1, true))
end)

test("TLS rotation precommits dual pin and replaces ambiguous attempts", function()
  local value, _, _, scope, wire_values = new_adapter(BOARD_A, PARENT_A)
  local body = production_body(BOARD_A)
  body.control.lan_version = target_lan_state(BOARD_A)
  body.control.last_reserved_sequence = "2"
  body.identity.tls_spki_sha256 = TLS_LEAF_SHA256
  local current = seed(value, body)
  local rotation_id = "12121212-1212-4212-8212-121212121212"
  local rotation_hash = string.rep("c", 64)
  local candidate_pin = string.rep("b", 64)
  local candidate_spki = string.rep("d", 64)
  local function b64(byte, count)
    return lan_operation_hash.base64url_encode(string.rep(byte, count))
  end
  local active = {
    generation = "1", certificate_sha256 = TLS_LEAF_SHA256,
    spki_sha256 = TLS_LEAF_SHA256,
    not_before_epoch_ms = "1600000000000",
    not_after_epoch_ms = "1800000000000",
  }
  local candidate = {
    generation = "2", certificate_sha256 = candidate_pin,
    spki_sha256 = candidate_spki,
    not_before_epoch_ms = "1704067200000",
    not_after_epoch_ms = "1800000000000",
  }
  local package = {
    fromGeneration = "1", candidateGeneration = "2",
    candidateCertificateSha256 = b64(string.char(0xbb), 32),
    candidateSpkiSha256 = b64(string.char(0xdd), 32),
    candidatePrivateKeySha256 = b64(string.char(0xee), 32),
    candidateNotBeforeEpochMs = candidate.not_before_epoch_ms,
    candidateNotAfterEpochMs = candidate.not_after_epoch_ms,
    activationNotBeforeEpochMs = candidate.not_before_epoch_ms,
    activationNotAfterEpochMs = "1790000000000",
    vendorSignature = b64(string.char(0x11), 64),
    certificateDer = b64(string.char(0x30), 256),
    senderEphemeralPublicKey = b64(string.char(0x04), 65),
    wrapNonce = b64(string.char(0x22), 12),
    encryptedPrivateKey = b64(string.char(0x33), 121),
    authenticationTag = b64(string.char(0x44), 16),
  }
  local function marker(capsule, session, socket, generation, tls_pin)
    return {
      actor_generation = 1, context_incarnation = PARENT_B,
      verified_board_id = BOARD_A,
      tls_leaf_sha256 = tls_pin or TLS_LEAF_SHA256,
      capsule_generation = capsule.generation,
      capsule_digest = capsule.digest,
      session_binding = session or BOARD_B,
      socket_marker = socket or "tls-rotation-socket",
      transport_generation = generation or 1,
    }
  end
  local function proposal(stage, message_id, sent)
    return {
      kind = "TLS_ROTATION_PROPOSAL", stage = stage,
      message_id = message_id, sent_at_ms = sent or "100",
      expires_at_ms = tostring(tonumber(sent or "100") + 100),
    }
  end
  local function result(stage, attempt, session, state, active_generation)
    local response = {
      protocol = {major = 2, minor = 1},
      type = "tls.rotate." .. stage .. ".result",
      messageId = RESULT_ID, correlationId = attempt.message_id,
      boardId = BOARD_A, pairingCredentialId = BOARD_C,
      keyId = "1", epoch = "9", sequence = "90",
      sessionNonce = session, sentAtMs = "101", expiresAtMs = "201",
      payload = {
        rotationId = rotation_id,
        rotationHash = b64(string.char(0xcc), 32),
        activeGeneration = active_generation,
        candidateGeneration = "2",
        candidateCertificateSha256 = package.candidateCertificateSha256,
        candidateSpkiSha256 = package.candidateSpkiSha256,
        rotationState = state,
        rebootRequired = stage == "probe" or stage == "activate",
      },
    }
    local exact = fixture_wire(
      wire_values, "tls_" .. stage .. "_" .. attempt.message_id, response)
    return {
      exact_result = exact, result_payload_digest = sha256.hex(exact),
      stage = stage, message_id = attempt.message_id,
    }
  end

  local staged = assert(value:prepare_tls_identity_rotation_attempt(
    scope, "stage", proposal("stage", HELLO_REQUEST_ID), {
      plan = {rotation_id = rotation_id, rotation_hash = rotation_hash,
        active = active, candidate = candidate},
      package = package,
    }, marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(current.body.tls_rotation.phase, "StagedNew")
  equal(current.body.tls_rotation.attempt.generation, "1")
  assert(value:apply_tls_identity_rotation_result(
    scope, result("stage", staged, BOARD_B, "STAGED_NEW", "1"),
    marker(current)))

  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  local probed = assert(value:prepare_tls_identity_rotation_attempt(
    scope, "probe", proposal("probe", SNAPSHOT_ID, "300"),
    {deadline_epoch_ms = "1704067500000"}, marker(current)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(current.body.tls_rotation.phase, "ProbeNew")
  equal(current.body.identity.pin_sha256, TLS_LEAF_SHA256)
  local retried = assert(value:retry_tls_identity_rotation_attempt(
    scope, proposal("probe", APPLICATION_ID, "400"),
    marker(current, BOARD_C, "tls-retry-socket", 2)))
  assert(retried.exact_request ~= probed.exact_request)
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(current.body.tls_rotation.attempt.generation, "2")
  assert(value:apply_tls_identity_rotation_result(
    scope, result("probe", retried, BOARD_C, "PROBE_NEW", "1"),
    marker(current, BOARD_C, "tls-retry-socket", 2)))

  assert(value:advance_tls_identity_rotation(
    scope, "ProbeNew", "NewAuthenticated"))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  assert(value:prepare_tls_identity_rotation_attempt(
    scope, "activate", proposal("activate", RESULT_ID, "500"),
    {deadline_epoch_ms = "1704672000000"},
    marker(current, BOARD_C, "tls-candidate-socket", 3, candidate_pin)))
  current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
  equal(current.body.tls_rotation.phase, "GraceOld")
  equal(current.body.identity.pin_sha256, candidate_pin)
  equal(current.body.identity.tls_spki_sha256, candidate_spki)
end)

test("shared index never rewrites the foreign board row", function()
  local driver = fake_driver()
  local first, _, _, first_scope = new_adapter(
    BOARD_A, PARENT_A, driver, fake_parent(PARENT_A, BOARD_A))
  local second, _, _, second_scope = new_adapter(
    BOARD_B, PARENT_B, driver, fake_parent(PARENT_B, BOARD_B))
  seed(first, production_body(BOARD_A, "approved", SECRET_A))
  seed(second, production_body(BOARD_B, "approved", SECRET_B))
  local before = clone(first._index:read_index().entries[BOARD_B])
  local current = assert(first._store:read_capsule(PARENT_A, BOARD_A))
  assert(first:quarantine(first_scope, {actor_generation = 1,
    board_id = BOARD_A, parent_id = PARENT_A, reason = "collision",
    capsule_generation = current.generation, capsule_digest = current.digest}))
  assert(canonical.equal(first._index:read_index().entries[BOARD_B], before))
  equal(assert(second:inspect_and_recover(second_scope)).kind, "ACTIVE")
end)


test("owner cancellation preserves approval and never becomes a retry receipt", function()
  local config = require "config"
  local previous_plan, previous_diagnostics = config.owner_cancellation, config.timing_diagnostics
  config.timing_diagnostics = false
  for _, operation in ipairs({"revoke", "setThreshold", "deleteRegistration"}) do
  local scenarios = {"cancel", "sdk-proxy", "no-plan", "diagnostics", "wrong-board", "wrong-time", "wrong-phone",
    "changed-generation", "changed-credential", "changed-policy", "changed-threshold",
    "wrong-operation", "archive-drop", "wrong-receipt-hash", "applied"}
  for _, scenario in ipairs(scenarios) do
    config.timing_diagnostics = scenario == "diagnostics"
    local sdk_driver, sdk_parent
    if scenario == "sdk-proxy" then
      local sdk = assert(loadfile(edge_root .. "/tests/fixtures/datastore_proxy.lua"))()
      local root = sdk.init()
      root.parent_fields = {}
      sdk_driver = {datastore = root}
      sdk_parent = fake_parent(PARENT_A, BOARD_A, root.parent_fields)
    end
    local value, driver, parent, scope, wire_values = new_adapter(BOARD_A, PARENT_A, sdk_driver, sdk_parent)
    local body = production_body(BOARD_A)
    body.control.lan_version = target_lan_state(BOARD_A)
    body.control.last_reserved_sequence = "2"
    local initial = seed(value, body)
    authenticate_and_snapshot(value, scope, initial, wire_values, 1)
    local logical = {intent_id = INTENT_A, record_id = RECORD_A,
      operation = operation, arguments = operation == "setThreshold" and {threshold_mm = 100} or {},
      created_order = "1700000000000"}
    assert(value:enqueue_intent(scope, logical))
    local current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    assert(value:prepare_attempt(scope, logical,
      prepare_request(wire_values, current, current.body.intents[INTENT_A], {}),
      attempt_marker(current)))
    current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    local _, marker = authenticate_only(value, scope, current, wire_values,
      BOARD_C, "2", "12", 1, "owner-cancellation")
    current = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    local original = clone(current.body.records[RECORD_A])
    local raw = assert(lan_operation_hash.base64url_decode(original.fingerprint, 32))
    local code = (raw:sub(1, 6):gsub(".", function(byte) return string.format("%02x", byte:byte()) end))
    config.owner_cancellation = {BOARD_A, logical.created_order, code, operation}
    if scenario == "no-plan" or scenario == "diagnostics" then config.owner_cancellation = false end
    if scenario == "wrong-board" then config.owner_cancellation[1] = BOARD_B end
    if scenario == "wrong-time" then config.owner_cancellation[2] = "1700000000001" end
    if scenario == "wrong-phone" then config.owner_cancellation[3] = "000000000000" end
    if scenario == "wrong-operation" then
      config.owner_cancellation[4] = operation == "revoke" and "setThreshold" or "revoke"
    end
    local intent = current.body.intents[INTENT_A]
    local record = registration_snapshot(original)
    if scenario == "changed-generation" then record.statusGeneration = "4" end
    if scenario == "changed-credential" then record.credentialGeneration = "3" end
    if scenario == "changed-policy" then record.policyRevision = tostring(tonumber(record.policyRevision) + 1) end
    if scenario == "changed-threshold" then record.thresholdMm = record.thresholdMm + 1 end
    local observed = snapshot_envelope(current, BOARD_C, {
      minor = 1, sequence = "13", receipt_generation = "1", registrations = {record},
      intent_receipts = {{operationType = intent.operation_type, operationId = INTENT_A,
        operationHash = scenario == "wrong-receipt-hash" and string.rep("A", 43) or intent.operation_hash,
        disposition = scenario == "applied" and "applied" or "conflict"}},
    })
    if scenario == "archive-drop" then parent.drop_next_write = true end
    local cut = tonumber(scenario:match("^cut(%d+)$"))
    local writes, injected = 0, false
    local original_parent_write = parent.set_field
    local datastore_meta = getmetatable(driver.datastore)
    local original_index_write = datastore_meta.__newindex
    local function admit_write()
      writes = writes + 1
      if cut == writes then injected = true; return false end
      return true
    end
    parent.set_field = function(...)
      if admit_write() then return original_parent_write(...) end
    end
    datastore_meta.__newindex = function(...)
      if admit_write() then return original_index_write(...) end
    end
    local applied, err = value:apply_snapshot(scope, {
      snapshot = observed, snapshot_envelope_digest = assert(canonical.digest(observed)),
    }, marker)
    parent.set_field = original_parent_write
    datastore_meta.__newindex = original_index_write
    if scenario == "cancel" then
      assert(writes >= 3, operation .. ": " .. tostring(err))
      for position = 1, writes do scenarios[#scenarios + 1] = "cut" .. position end
    end
    if cut then
      assert(injected, "failure position was not reached")
      local restarted = new_adapter(BOARD_A, PARENT_A, driver, parent, wire_values)
      local recovered, recovery_err = restarted:inspect_and_recover(scope)
      assert(recovered, recovery_err)
      local durable = assert(restarted._store:read_capsule(PARENT_A, BOARD_A))
      assert(canonical.equal(durable.body.records[RECORD_A], original))
      local remaining = durable.body.intents[INTENT_A]
      assert(remaining == nil or remaining.recovery_phase == "ATTEMPT_UNCERTAIN")
      if remaining == nil then
        assert(parent.fields.rangelink_cancelled_requests_v1[INTENT_A])
        equal(#recovered.intents, 0)
      end
    else
    local durable = assert(value._store:read_capsule(PARENT_A, BOARD_A))
    assert(canonical.equal(durable.body.records[RECORD_A], original))
    if scenario ~= "cancel" and scenario ~= "sdk-proxy" then
      assert(applied == nil, scenario)
      equal(durable.digest, current.digest)
      equal(durable.body.intents[INTENT_A].recovery_phase, "ATTEMPT_UNCERTAIN")
    else
      assert(applied, err)
      equal(applied.intent_transitions[1].recovery_phase, "CANCELLED")
      assert(durable.body.intents[INTENT_A] == nil)
      assert(getmetatable(applied.intent_transitions[1].proof) == nil)
      local archived = assert(value._index:snapshot_stored(
        parent.fields.rangelink_cancelled_requests_v1))[INTENT_A]
      assert(capsule_proof.validate(archived, capsule_proof.TYPE.CANCELLATION))
      assert(capsule_proof.validate(archived, capsule_proof.TYPE.RECEIPT) == nil)
      equal(archived.disposition, "cancelled")
      equal(archived.application_request_digest, intent.proof.request_digest)
      if operation == "deleteRegistration" then
        local phones = require "phone_devices"
        driver.datastore["rangelink_phone_devices_v1." .. PARENT_A] = {
          [RECORD_A] = {board_id = BOARD_A, child_id = "removed-child", intent_id = INTENT_A,
            created_order = logical.created_order, removed = true},
        }
        local replaced = assert(phones.reconcile(driver, PARENT_A, BOARD_A,
          {[RECORD_A] = true}, {[RECORD_A] = false}, parent))[RECORD_A]
        assert(replaced.removed and replaced.child_id == "removed-child")
        assert(replaced.intent_id ~= INTENT_A)
        equal(phones.intent(RECORD_A, replaced).operation, "deleteRegistration")
        local again = assert(phones.reconcile(driver, PARENT_A, BOARD_A,
          {[RECORD_A] = true}, {[RECORD_A] = false}, parent))[RECORD_A]
        equal(again.intent_id, replaced.intent_id)
      end
      if scenario == "cancel" then
        -- Consume the actual durable cancellation through the actor boundary,
        -- not only through the capsule adapter that produced it.
        local transport = {}
        for _, method in ipairs({"start", "observe_candidate", "refresh", "propose_request",
            "submit_exact", "handle_event", "stop", "close_socket"}) do
          transport[method] = function() return true end
        end
        local context = assert(require("domain.board_context").new({
          parent_id = PARENT_A, expected_board_id = BOARD_A,
          thread = {queue_event = function() return true end},
          registry = require("domain.board_registry").new(),
          transport = transport, capsule = value,
          children = {reconcile = function() return true end, purge = function() return true end},
        }))
        local runtime = context._runtime
        runtime.phase_state = {name = "AWAITING_SNAPSHOT", generation = 1}
        runtime.capsule_board_id = BOARD_A
        runtime.capsule_generation = current.generation
        runtime.capsule_digest = current.digest
        runtime.authentication = clone(applied.authentication_proof)
        runtime.migration_phase = current.body.migration.phase
        runtime.session_binding = marker.session_binding
        runtime.socket_marker = marker.socket_marker
        runtime.transport_generation = marker.transport_generation
        runtime.intents[INTENT_A] = {payload = clone(logical), recovery_phase = "ATTEMPT_UNCERTAIN"}
        runtime.intent_order = {INTENT_A}
        runtime.live_intent_by_record[RECORD_A] = INTENT_A
        context._dispatching = true
        local original_apply = value.apply_snapshot
        value.apply_snapshot = function() return clone(applied) end
        local consumed, consume_err = context._scope:snapshot_applied({})
        value.apply_snapshot = original_apply
        assert(consumed, consume_err)
        equal(runtime.phase_state.name, "READY")
        assert(runtime.snapshot_ready and next(runtime.intents) == nil)
        assert(next(runtime.live_intent_by_record) == nil and #runtime.intent_order == 0)
      end
      local restored = new_adapter(BOARD_A, PARENT_A, driver, parent, wire_values)
      equal(#assert(restored:inspect_and_recover(scope)).intents, 0)
    end
    end
  end
  end
  config.owner_cancellation, config.timing_diagnostics = previous_plan, previous_diagnostics
end)

print("board capsule adapter Lua tests passed: " .. tostring(completed))
