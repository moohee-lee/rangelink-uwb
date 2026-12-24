local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;"
    .. edge_root .. "/driver/src/?/init.lua;"
    .. edge_root .. "/../protocol/generated/lua/?.lua;" .. package.path

local canonical = require "domain.canonical"
local controller_challenge = require "domain.controller_challenge"
local frame = require "domain.frame"
local capsule_schema = require "domain.capsule_schema"
local ids = require "domain.ids"
local lan_operation_hash = require "domain.lan_operation_hash"
local lan_reconciliation = require "domain.lan_reconciliation"
local lan_transition_hash = require "domain.lan_transition_hash"
local lan_version = require "domain.lan_version"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"

local completed = 0
local function test(name, body)
  local ok, err = pcall(body)
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end
local function equal(actual, expected)
  assert(actual == expected,
    "expected " .. tostring(expected) .. ", got " .. tostring(actual))
end
local function clone(value) return assert(canonical.snapshot(value)) end

local BOARD = "AAECAwQFBgcICQoLDA0ODw"
local PAIRING = "EBESExQVFhcYGRobHB0eHw"
local TOKEN = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"
local SESSION = "QEFCQ0RFRkdISUpLTE1OTw"
local RECORD_A = "11111111-1111-4111-8111-111111111111"
local RECORD_B = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
local DECISION = "22222222-2222-4222-8222-222222222222"
local THRESHOLD = "33333333-3333-4333-8333-333333333333"
local REG_A = "AQIDBAUGBwgJCgsMDQ4PEA"
local DEV_A = "ISIjJCUmJygpKissLS4vMA"
local REG_B = "MTIzNDU2Nzg5Ojs8PT4_QA"
local DEV_B = "QUJDREVGR0hJSktMTU5PUA"
local RANGE = {major = 2, baselineMinor = 0, maxMinor = 1}
local TLS_LEAF_SHA256 = string.rep("ab", 32)

test("uint64 big-endian conversion is exact", function()
  equal(uint.from_be_bytes(string.rep("\255", 8)), "18446744073709551615")
  equal(uint.from_be_bytes("\1\2\3\4\5\6\7\8"), "72623859790382856")
  equal(uint.from_be_bytes(string.rep("\0", 8)), "0")
  assert(uint.from_be_bytes(string.rep("\1", 9)) == nil)
end)

local function application_journal(
    sequence, generation, kind, minor, tag, sent_at, expires_at)
  local message_id = generation == "3"
      and "88888888-8888-4888-8888-888888888888"
      or "77777777-7777-4777-8777-777777777777"
  local session_nonce = generation == "3"
      and "UVFSU1RVVldYWVpbXF1eXw" or SESSION
  local template = '{"controllerProof":"'
      .. lan_version.CONTROLLER_PROOF_MARKER .. '","hello":"'
      .. (tag or "one") .. '"}'
  local proof_offset = assert(string.find(
    template, lan_version.CONTROLLER_PROOF_MARKER, 1, true))
  local proof = assert(controller_challenge.compute(
    assert(lan_operation_hash.base64url_decode(TOKEN, 32)), {
      board_id = assert(lan_operation_hash.base64url_decode(BOARD, 16)),
      credential_id = assert(lan_operation_hash.base64url_decode(PAIRING, 16)),
      key_id = "3", board_epoch = "9", credential_generation = "7",
      session_nonce = assert(lan_operation_hash.base64url_decode(
        session_nonce, 16)),
      message_id = assert(lan_operation_hash.base64url_decode(
        ids.nonce_from_uuid(message_id), 16)),
      tls_leaf_sha256 = string.rep("\171", 32),
      request_transcript_sha256 = assert(
        controller_challenge.request_transcript(template)),
    }))
  local encoded_proof = lan_operation_hash.base64url_encode(proof)
  local body = assert(controller_challenge.materialize_request(
    template, encoded_proof))
  return {
    wire_template = template,
    wire_template_sha256 = sha256.hex(template),
    wire_sha256 = sha256.hex(body), wire_length = tostring(#body),
    token_value_offset = proof_offset,
    pairing_credential_id = PAIRING, credential_generation = "7",
    sequence = sequence or "1",
    message_id = message_id,
    session_nonce = session_nonce,
    sent_at_ms = sent_at or "1000", expires_at_ms = expires_at or "2000",
    transition_generation = generation or "2",
    kind = kind or "baseline", protocol_minor = minor or 0,
  }
end

local function transition_descriptor(
    controller_generation, transition_id, controller_epoch)
  local value = {
    transition_id = transition_id
        or "44444444-4444-4444-8444-444444444444",
    transition_hash = "pending",
    controller_epoch = controller_epoch or "5",
    controller_generation = controller_generation or "2",
    board_id = BOARD, pairing_credential_id = PAIRING,
    key_id = "3", board_epoch = "9", credential_generation = "7",
    target_minor = 1,
  }
  value.transition_hash = assert(lan_transition_hash.calculate({
    transition_id = value.transition_id,
    pairing_credential_id = value.pairing_credential_id,
    board_id = value.board_id,
    controller_epoch = value.controller_epoch,
    controller_generation = value.controller_generation,
    board_epoch = value.board_epoch,
    key_id = value.key_id,
    credential_generation = value.credential_generation,
  }))
  return value
end

local function application_result_journal(request, generation, sequence)
  return {
    body_sha256 = sha256.hex("hello-result-" .. tostring(sequence or "1")),
    message_id = "99999999-9999-4999-8999-999999999999",
    correlation_id = request.message_id,
    sequence = sequence or "1",
    session_nonce = request.session_nonce,
    epoch = "9", protocol_minor = request.protocol_minor,
    transition_generation = generation,
  }
end

local function compatible_state()
  local state = lan_version.new()
  state.controller_epoch = "5"
  state.controller_generation = "1"
  state.controller_identity_initialized = true
  state = assert(lan_version.reserve_application_hello(
    state, application_journal("1", "1", "compatibility", 0), false))
  return assert(lan_version.establish_compatibility(state))
end

local function decision_payload()
  return {
    recordId = RECORD_A, decisionId = DECISION,
    registrationId = REG_A, deviceId = DEV_A, action = "approve",
    expectedStatusGeneration = "7", policyRevision = "3",
  }
end

local function threshold_payload()
  return {
    recordId = RECORD_A, requestId = THRESHOLD,
    registrationId = REG_A, deviceId = DEV_A, thresholdMm = 1800,
    expectedStatusGeneration = "8", policyRevision = "4",
  }
end

local function threshold_payload_b()
  local payload = threshold_payload()
  payload.recordId = RECORD_B
  payload.registrationId = REG_B
  payload.deviceId = DEV_B
  return payload
end

local function envelope(message_type, payload, minor)
  return {
    protocol = {major = 2, minor = minor}, type = message_type,
    messageId = "44444444-4444-4444-8444-444444444444",
    correlationId = nil, boardId = BOARD, pairingCredentialId = PAIRING,
    keyId = "1", epoch = "9", sequence = "1", sessionNonce = SESSION,
    sentAtMs = "1000", expiresAtMs = "2000", payload = payload,
  }
end

test("typed operation hashes match firmware KATs", function()
  local decision_hash, decision_type, decision_id, decision_hex =
    lan_operation_hash.calculate(decision_payload())
  equal(decision_type, "registration.decision")
  equal(decision_id, DECISION)
  equal(decision_hex,
    "faa786da5bf99fe6a84303e74e394bdc8b973367e7da8a3b5e762a5f54f5e2d2")
  equal(decision_hash, "-qeG2lv5n-aoQwPnTjlL3IuXM2fn2oo7XnYqX1T14tI")
  local threshold_hash, threshold_type, threshold_id, threshold_hex =
    lan_operation_hash.calculate(threshold_payload())
  equal(threshold_type, "threshold.set")
  equal(threshold_id, THRESHOLD)
  equal(threshold_hex,
    "24fc7ec70dcf503ca44e004b49cb91c975607a586a921f59a9a3db91cec3d43b")
  equal(threshold_hash, "JPx-xw3PUDykTgBLScuRyXVgelhqkh9ZqaPbkc7D1Ds")
end)

test("upgrade control transition hash matches the cross-language KAT", function()
  local pairing, board = {}, {}
  for index = 1, 16 do
    pairing[index] = string.char(index)
    board[index] = string.char(0x20 + index)
  end
  local digest, hexadecimal = lan_transition_hash.calculate({
    transition_id = "44444444-4444-4444-8444-444444444444",
    pairing_credential_id = lan_operation_hash.base64url_encode(
      table.concat(pairing)),
    board_id = lan_operation_hash.base64url_encode(table.concat(board)),
    controller_epoch = "5", controller_generation = "6",
    board_epoch = "7", key_id = "8", credential_generation = "9",
  })
  equal(hexadecimal,
    "bb76c7ad49c3558426dda8c3cc84b87dd02f65a45d2e98e6c372221fbae70003")
  equal(digest, "u3bHrUnDVYQm3ajDzIS4fdAvZaRdLpjmw3IiH7rnAAM")
  assert(not lan_transition_hash.calculate({}))
end)

test("LAN control transaction pins receipt epoch without skipping C3", function()
  local state = lan_version.new()
  state.controller_epoch = "5"
  state.controller_generation = "1"
  state.controller_identity_initialized = true
  equal(assert(lan_version.hello_plan(state, false)).kind, "compatibility")
  state = assert(lan_version.reserve_application_hello(
    state, application_journal("1", "1", "compatibility", 0), false))
  state = assert(lan_version.establish_compatibility(state))
  local descriptor = transition_descriptor()
  state = assert(lan_version.begin_probe(state, false, descriptor))
  equal(state.controller_generation, "2")
  local probe = assert(lan_version.hello_plan(state, false))
  equal(probe.kind, "control_probe")
  local function control_result(receipt_epoch, transition_state)
    return {
      supportedProtocol = RANGE,
      selectedProtocol = {major = 2, minor = 1},
      receiptEpoch = receipt_epoch,
      transitionId = descriptor.transition_id,
      transitionHash = descriptor.transition_hash,
      controllerEpoch = descriptor.controller_epoch,
      controllerGeneration = descriptor.controller_generation,
      credentialGeneration = descriptor.credential_generation,
      transitionState = transition_state,
    }
  end
  assert(not lan_version.validate_hello_result(
    probe, control_result("10", "PREPARED_TARGET"), "9"))
  local decision = assert(lan_version.validate_hello_result(
    probe, control_result("9", "ACTIVE_TARGET"), "9"))
  assert(decision.reconnect_required)
  state = assert(lan_version.prepare_target(state, "9", "9", descriptor))
  equal(state.transition_state, "PREPARED_TARGET")
  state = assert(lan_version.reserve_target_commit(state))
  local target = assert(lan_version.hello_plan(state, false))
  equal(target.kind, "control_commit")
  assert(lan_version.validate_hello_result(
    target, control_result("9", "ACTIVE_TARGET"), "9"))
  state = assert(lan_version.commit_target(state, "9", descriptor))
  equal(state.transition_state, "ACTIVE_TARGET")
  assert(state.transition_descriptor ~= false)
  equal(assert(lan_version.expected_minor(state)), 1)
  assert(not lan_version.begin_probe(state, false, descriptor))
end)

test("cached LAN validation preserves copy isolation and every state argument", function()
  assert(require("domain.computation_cache").run(function()
    local state = assert(lan_version.reserve_upgrade_transition(
      compatible_state(), false, transition_descriptor("2")))
    local copy = assert(lan_version.validate(state, false))
    assert(not lan_version.validate(state, true))
    copy.controller_epoch = "0"
    assert(lan_version.validate(state, false))
    state.transition_descriptor.transition_hash = string.rep("A", 43)
    assert(not lan_version.validate(state, false))
  end))
end)

test("upgrade reservation advances controller generation atomically once", function()
  local baseline = compatible_state()
  local descriptor = transition_descriptor("2")
  local reserved = assert(lan_version.reserve_upgrade_transition(
    baseline, false, descriptor))
  equal(reserved.transition_state, "PROBE_IN_FLIGHT")
  equal(reserved.controller_generation, "2")
  equal(reserved.transition_descriptor.transition_hash,
    descriptor.transition_hash)
  local restarted = assert(lan_version.validate(clone(reserved), false))
  assert(not lan_version.reserve_upgrade_transition(
    restarted, false, transition_descriptor("3")))

  local stale = transition_descriptor("1")
  assert(not lan_version.reserve_upgrade_transition(baseline, false, stale))
  local skipped = transition_descriptor("3")
  assert(not lan_version.reserve_upgrade_transition(baseline, false, skipped))

  local exhausted = compatible_state()
  exhausted.controller_generation = "18446744073709551615"
  assert(lan_version.validate(exhausted, false))
  local maximum = transition_descriptor("18446744073709551615")
  assert(not lan_version.reserve_upgrade_transition(
    exhausted, false, maximum))
end)

test("sequence-zero probe falls back only through a normal legacy snapshot", function()
  local state = compatible_state()
  state = assert(lan_version.begin_probe(
    state, false, transition_descriptor()))
  assert(not lan_version.confirm_legacy_fallback(state, true))
  state = assert(lan_version.request_legacy_fallback(state))
  state = assert(lan_version.reserve_application_hello(
    state, application_journal(
      "2", "5", "fallback", 0, "fallback"), false))
  state = assert(lan_version.record_application_hello_result(
    state, application_result_journal(
      state.application_journal, "6", "2"), false))
  state = assert(lan_version.finish_legacy_fallback_attempt(state))
  assert(state.application_result_journal ~= false)
  state = assert(lan_version.request_legacy_fallback(state))
  state = assert(lan_version.confirm_legacy_fallback(state, false))
  equal(state.transition_state, "ACTIVE_BASELINE")
  assert(state.legacy_peer_confirmed)
  assert(state.transition_descriptor == false)
  assert(not lan_version.begin_probe(
    state, false, transition_descriptor()))
end)

test("application hello journal exact-replays and refreshes at a newer global sequence", function()
  local state = compatible_state()
  local first = application_journal(
    "5", "3", "baseline", 0, "first", "100", "200")
  state = assert(lan_version.reserve_application_hello(state, first, false))
  local restarted = assert(lan_version.validate(clone(state), false))
  equal(restarted.application_journal.wire_template, first.wire_template)
  assert(not string.find(
    restarted.application_journal.wire_template, TOKEN, 1, true))
  equal(restarted.application_journal.sequence, "5")
  equal(restarted.application_journal.message_id, first.message_id)
  equal(restarted.application_journal.session_nonce, first.session_nonce)
  local same_sequence = application_journal(
    "5", "4", "baseline", 0, "second", "201", "300")
  assert(not lan_version.refresh_application_hello(
    restarted, same_sequence, false))
  local next_sequence = application_journal(
    "6", "4", "baseline", 0, "second", "201", "300")
  local refreshed = assert(lan_version.refresh_application_hello(
    restarted, next_sequence, false))
  equal(refreshed.application_journal.sequence, "6")
  assert(refreshed.application_journal.wire_sha256 ~= first.wire_sha256)
  local after_interleaved_messages = application_journal(
    "9", "4", "baseline", 0, "second", "201", "300")
  local interleaved = assert(lan_version.refresh_application_hello(
    restarted, after_interleaved_messages, false))
  equal(interleaved.application_journal.sequence, "9")
end)

test("application hello template never persists or accepts a moved credential secret", function()
  local journal = application_journal(
    "5", "3", "baseline", 0, "first", "100", "200")
  local materialized = assert(lan_version.materialize_application_hello(
    journal, BOARD, "3", "9", PAIRING, "7", TOKEN,
    TLS_LEAF_SHA256))
  assert(not string.find(
    materialized, lan_version.CONTROLLER_PROOF_MARKER, 1, true))
  assert(not string.find(journal.wire_template, TOKEN, 1, true))

  local rotated_token = string.rep("A", 42) .. "E"
  assert(not lan_version.materialize_application_hello(
    journal, BOARD, "3", "9", PAIRING, "7", rotated_token,
    TLS_LEAF_SHA256))
  assert(not lan_version.materialize_application_hello(
    journal, BOARD, "3", "9", PAIRING, "8", TOKEN,
    TLS_LEAF_SHA256))

  local no_marker = clone(journal)
  local offset = no_marker.token_value_offset
  no_marker.wire_template = string.sub(no_marker.wire_template, 1, offset - 1)
      .. string.rep("A", #lan_version.CONTROLLER_PROOF_MARKER)
      .. string.sub(no_marker.wire_template,
        offset + #lan_version.CONTROLLER_PROOF_MARKER)
  no_marker.wire_template_sha256 = sha256.hex(no_marker.wire_template)
  assert(not lan_version.application_journal(no_marker))

  local two_markers = clone(journal)
  two_markers.wire_template = two_markers.wire_template
      .. lan_version.CONTROLLER_PROOF_MARKER
  two_markers.wire_length = tostring(#two_markers.wire_template)
  two_markers.wire_template_sha256 = sha256.hex(two_markers.wire_template)
  assert(not lan_version.application_journal(two_markers))

  local moved_offset = clone(journal)
  moved_offset.token_value_offset = moved_offset.token_value_offset + 1
  assert(not lan_version.application_journal(moved_offset))

  local mutated = clone(journal)
  local tag_at = assert(string.find(mutated.wire_template, "first", 1, true))
  mutated.wire_template = string.sub(mutated.wire_template, 1, tag_at - 1)
      .. "other" .. string.sub(mutated.wire_template, tag_at + 5)
  mutated.wire_template_sha256 = sha256.hex(mutated.wire_template)
  assert(lan_version.application_journal(mutated))
  assert(not lan_version.materialize_application_hello(
    mutated, BOARD, "3", "9", PAIRING, "7", TOKEN,
    TLS_LEAF_SHA256))
end)

test("hello result journal closes the floor-to-snapshot restart cut", function()
  local state = compatible_state()
  local request = application_journal(
    "5", "3", "baseline", 0, "first", "100", "200")
  state = assert(lan_version.reserve_application_hello(state, request, false))
  local result = application_result_journal(request, "4", "7")
  state = assert(lan_version.record_application_hello_result(
    state, result, false))
  local restarted = assert(lan_version.validate(clone(state), false))
  equal(restarted.application_result_journal.body_sha256, result.body_sha256)
  equal(restarted.application_result_journal.correlation_id, request.message_id)

  local wrong = clone(result)
  wrong.correlation_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
  wrong.transition_generation = "5"
  assert(not lan_version.record_application_hello_result(
    state, wrong, false))

  local next_request = application_journal(
    "6", "5", "baseline", 0, "second", "201", "300")
  local refreshed = assert(lan_version.refresh_application_hello(
    restarted, next_request, false))
  assert(refreshed.application_result_journal == false)
  equal(refreshed.application_journal.sequence, "6")
end)

test("frame schema is minor exact, rejects booleans, and enforces combined eight", function()
  local hello = envelope("hello.request", {
    pairingCredentialId = PAIRING, controllerProof = TOKEN,
    challengeNonce = SESSION, supportedProtocol = RANGE,
    receiptEpoch = "9", acknowledgedReceiptGeneration = "0",
    reconcileIntents = {},
  }, 1)
  assert(frame.validate(hello, BOARD, PAIRING, {expected_minor = 1}))
  local wrong_minor = clone(hello)
  wrong_minor.protocol.minor = 0
  assert(not frame.validate(wrong_minor, BOARD, PAIRING, {expected_minor = 1}))
  local boolean_version = clone(hello)
  boolean_version.payload.supportedProtocol.maxMinor = true
  assert(not frame.validate(boolean_version, BOARD, PAIRING))
  local legacy_extra = clone(hello)
  legacy_extra.protocol.minor = 0
  legacy_extra.payload.supportedProtocol = {major = 2, minor = 0}
  assert(not frame.validate(legacy_extra, BOARD, PAIRING))

  local descriptor = transition_descriptor()
  local misplaced_control = envelope("hello.request", {
    pairingCredentialId = PAIRING, controllerProof = TOKEN,
    challengeNonce = SESSION, supportedProtocol = {major = 2, minor = 0},
    transitionId = descriptor.transition_id,
    transitionHash = descriptor.transition_hash,
    controllerEpoch = descriptor.controller_epoch,
    controllerGeneration = descriptor.controller_generation,
    credentialGeneration = descriptor.credential_generation,
  }, 0)
  assert(not frame.validate(misplaced_control, BOARD, PAIRING))
  local c3_legacy = clone(misplaced_control)
  c3_legacy.protocol.minor = 1
  c3_legacy.sequence = "0"
  c3_legacy.payload.receiptEpoch = "9"
  c3_legacy.payload.acknowledgedReceiptGeneration = "0"
  c3_legacy.payload.reconcileIntents = {}
  assert(not frame.validate(c3_legacy, BOARD, PAIRING))

  local snapshot = envelope("snapshot", {
    boardRevision = "9", policyRevision = "9",
    registrations = {}, revocationTombstones = {},
    receiptEpoch = "9", receiptGeneration = "0", intentReceipts = {},
  }, 1)
  snapshot.correlationId = "55555555-5555-4555-8555-555555555555"
  for index = 1, 5 do
    snapshot.payload.registrations[index] = {
      recordId = string.format("00000000-0000-4000-8000-%012d", index),
      registrationId = REG_A, deviceId = DEV_A,
      fingerprint = string.rep("A", 42) .. "E", alias = "Phone",
      aliasValidated = true, state = "approved", statusGeneration = "1",
      credentialGeneration = "1", boardRevision = "9", policyRevision = "9",
      thresholdMm = 100, updatedAtMs = "9",
    }
  end
  for index = 1, 4 do
    snapshot.payload.revocationTombstones[index] = {
      recordId = string.format("10000000-0000-4000-8000-%012d", index),
      registrationId = REG_B, deviceId = DEV_B, state = "revoked",
      tombstoneGeneration = "1", credentialGeneration = "1",
      boardRevision = "9", revokedAtMs = "9", reasonCode = "revoked",
    }
  end
  assert(not frame.validate(snapshot, BOARD, PAIRING, {expected_minor = 1}))
end)

test("frame node budget is 256 for 2.0 and 320 only after 2.1 selection", function()
  local items = {}
  for index = 1, 240 do items[index] = false end
  local capabilities = {items = items}
  local pending = envelope("registration.pending", {
    recordId = RECORD_A,
    requestId = "77777777-7777-4777-8777-777777777777",
    registrationId = REG_A, deviceId = DEV_A,
    fingerprint = string.rep("A", 42) .. "E", alias = "Phone",
    aliasValidated = true, capabilities = capabilities,
    statusGeneration = "1", boardRevision = "1",
  }, 0)
  local ok20, err20 = frame.validate(pending, BOARD, PAIRING, {expected_minor = 0})
  assert(not ok20 and err20 == "json_too_complex")
  local current = clone(pending)
  current.protocol.minor = 1
  assert(frame.validate(current, BOARD, PAIRING, {expected_minor = 1}))
end)

local function uncertain_request(payload, order)
  local operation_type = payload.decisionId and "approve" or "setThreshold"
  local request = {
    request_id = payload.decisionId or payload.requestId,
    record_id = payload.recordId,
    operation = operation_type,
    application_message_type = payload.decisionId
        and "registration.decision" or "threshold.set",
    application_payload = clone(payload),
    status = "attemptUncertain", created_order = order,
    attempt_generation = "1",
  }
  request.operation_hash = assert(lan_operation_hash.calculate(payload))
  return request
end

local function record(payload, state, generation, policy, threshold)
  return {
    recordId = payload.recordId, registrationId = payload.registrationId,
    deviceId = payload.deviceId, fingerprint = string.rep("A", 42) .. "E",
    alias = "Phone", aliasValidated = true, state = state,
    statusGeneration = generation, credentialGeneration = "2",
    boardRevision = "10", policyRevision = policy,
    thresholdMm = threshold or 1800, updatedAtMs = "10",
  }
end

test("receipt snapshot binds exact hello order/hash and authorizes only fresh retry", function()
  local decision_request = uncertain_request(decision_payload(), "1")
  local threshold_request = uncertain_request(threshold_payload_b(), "2")
  local pending = {a = decision_request, b = threshold_request}
  local intents = assert(lan_reconciliation.collect(pending))
  equal(intents[1].operationId, DECISION)
  equal(intents[2].operationId, THRESHOLD)
  local hello = envelope("hello.request", {
    pairingCredentialId = PAIRING, controllerProof = TOKEN,
    challengeNonce = SESSION, supportedProtocol = RANGE,
    receiptEpoch = "9", acknowledgedReceiptGeneration = "4",
    reconcileIntents = clone(intents),
  }, 1)
  local snapshot = {
    boardRevision = "10", policyRevision = "4",
    registrations = {
      record(decision_payload(), "approved", "8", "3"),
      record(threshold_payload_b(), "approved", "8", "4", 1700),
    },
    revocationTombstones = {}, receiptEpoch = "9", receiptGeneration = "5",
    intentReceipts = {
      {
        operationType = intents[1].operationType,
        operationId = intents[1].operationId,
        operationHash = intents[1].operationHash,
        disposition = "applied",
      },
      {
        operationType = intents[2].operationType,
        operationId = intents[2].operationId,
        operationHash = intents[2].operationHash,
        disposition = "notApplied",
      },
    },
  }
  local result = envelope("hello.result", {
    pairingCredentialId = PAIRING, challengeNonce = SESSION,
    pairingAuthenticated = true, boardEpoch = "9", boardRevision = "10",
    credentialGeneration = "1", supportedProtocol = RANGE,
    selectedProtocol = {major = 2, minor = 1}, receiptEpoch = "9",
  }, 1)
  result.messageId = "55555555-5555-4555-8555-555555555555"
  result.correlationId = hello.messageId
  result.sequence = "2"
  local snapshot_envelope = envelope("snapshot", snapshot, 1)
  snapshot_envelope.messageId = "66666666-6666-4666-8666-666666666666"
  snapshot_envelope.correlationId = result.messageId
  snapshot_envelope.sequence = "3"
  local lan = {
    transition_state = "ACTIVE_TARGET", compatibility_established = true,
    receipt_epoch = "9", acknowledged_receipt_generation = "4",
    legacy_peer_confirmed = false,
  }
  local plan = assert(lan_reconciliation.validate_snapshot(
    lan, hello, result, snapshot_envelope, pending))
  equal(plan.entries[1].disposition, "applied")
  equal(plan.entries[2].disposition, "notApplied")
  local retry_authorized = {
    status = "retryAuthorized", retry_after_session_nonce = SESSION,
  }
  assert(not lan_reconciliation.retry_allowed(retry_authorized, SESSION))
  assert(lan_reconciliation.retry_allowed(
    retry_authorized, "UVFSU1RVVldYWVpbXF1eXw"))

  local wrong = clone(snapshot_envelope)
  wrong.payload.receiptEpoch = "10"
  assert(not lan_reconciliation.validate_snapshot(lan, hello, result, wrong, pending))
  wrong = clone(snapshot_envelope)
  wrong.payload.intentReceipts[1], wrong.payload.intentReceipts[2] =
    wrong.payload.intentReceipts[2], wrong.payload.intentReceipts[1]
  assert(not lan_reconciliation.validate_snapshot(lan, hello, result, wrong, pending))
  wrong = clone(snapshot_envelope)
  wrong.payload.intentReceipts[1].operationHash = string.rep("A", 42) .. "E"
  assert(not lan_reconciliation.validate_snapshot(lan, hello, result, wrong, pending))
  wrong = clone(snapshot_envelope)
  wrong.payload.intentReceipts[1].disposition = "conflict"
  assert(not lan_reconciliation.validate_snapshot(lan, hello, result, wrong, pending))
  wrong = clone(snapshot_envelope)
  wrong.correlationId = hello.messageId
  assert(not lan_reconciliation.validate_snapshot(lan, hello, result, wrong, pending))
end)

test("reconciliation capacity is eight and board maps remain isolated", function()
  local boards = {a = {}, b = {}}
  for index = 1, 8 do
    local payload = decision_payload()
    payload.recordId = string.format("%08x-0000-4000-8000-000000000001", index)
    payload.decisionId = string.format("%08x-0000-4000-8000-000000000002", index)
    boards.a[tostring(index)] = uncertain_request(payload, tostring(index))
  end
  equal(#assert(lan_reconciliation.collect(boards.a)), 8)
  boards.b.only = uncertain_request(threshold_payload_b(), "1")
  equal(#assert(lan_reconciliation.collect(boards.b)), 1)
  local ninth = decision_payload()
  ninth.recordId = "99999999-0000-4000-8000-000000000001"
  ninth.decisionId = "99999999-0000-4000-8000-000000000002"
  boards.a.ninth = uncertain_request(ninth, "9")
  assert(not lan_reconciliation.collect(boards.a))
end)

test("uncertain and closed results remain receipt eligible until confirmation", function()
  local pending = {}
  local phases = {
    "PENDING", "RETRY_AUTHORIZED", "RESULT_CHECKPOINTED",
    "TRANSPORT_CLOSED", "CONFIRMED",
  }
  for index, phase in ipairs(phases) do
    local request = uncertain_request(decision_payload(), tostring(index))
    request.request_id = string.format(
      "00000000-0000-4000-8000-%012d", index)
    request.application_payload.decisionId = request.request_id
    request.operation_hash = assert(lan_operation_hash.calculate(
      request.application_payload))
    request.status = nil
    request.recovery_phase = phase
    pending[phase] = request
  end
  local eligible = uncertain_request(threshold_payload_b(), "9")
  pending.uncertain = eligible
  local collected = assert(lan_reconciliation.collect(pending))
  equal(#collected, 2)
  equal(collected[1].operationId, pending.TRANSPORT_CLOSED.request_id)
  equal(collected[2].operationId, eligible.request_id)

  local capsule_intents = {
    [DECISION] = {
      intent_id = DECISION, recovery_phase = "PENDING", created_order = "1",
    },
    [THRESHOLD] = {
      intent_id = THRESHOLD, recovery_phase = "ATTEMPT_UNCERTAIN",
      created_order = "2", operation_type = "threshold.set",
      operation_hash = eligible.operation_hash,
    },
    [RECORD_A] = {
      intent_id = RECORD_A, recovery_phase = "RETRY_AUTHORIZED",
      created_order = "3",
    },
    [RECORD_B] = {
      intent_id = RECORD_B, recovery_phase = "TRANSPORT_CLOSED",
      created_order = "4", operation_type = "registration.decision",
      operation_hash = pending.TRANSPORT_CLOSED.operation_hash,
    },
  }
  local capsule_collected, has_unresolved =
    assert(lan_reconciliation.collect_capsule(capsule_intents))
  assert(has_unresolved)
  equal(#capsule_collected, 2)
  equal(capsule_collected[1].operationId, THRESHOLD)
  equal(capsule_collected[2].operationId, RECORD_B)
end)

test("schema-v5 capsule persists monotonic LAN floor and typed operation hash", function()
  local parent_id = "77777777-7777-4777-8777-777777777777"
  local body = capsule_schema.new_body(BOARD)
  body.control.inbound_epoch = "9"
  local intent = assert(capsule_schema.new_intent(
    DECISION, RECORD_A, "approve", {}, "1"))
  intent = assert(capsule_schema.bind_operation_hash(
    intent, "registration.decision",
    assert(lan_operation_hash.calculate(decision_payload()))))
  equal(intent.operation_type, "registration.decision")
  local first = assert(capsule_schema.genesis(BOARD, parent_id, body))

  local reserved_body = clone(first.body)
  reserved_body.control.lan_version = assert(
    lan_version.reserve_application_hello(
      reserved_body.control.lan_version,
      application_journal("1", "1", "compatibility", 0), false))
  reserved_body.control.last_reserved_sequence = "1"
  local reserved = assert(capsule_schema.successor(first, reserved_body))
  local result_body = clone(reserved.body)
  result_body.control.lan_version = assert(
    lan_version.record_application_hello_result(
      result_body.control.lan_version,
      application_result_journal(
        result_body.control.lan_version.application_journal, "2", "1"),
      false))
  local result_journal_only = clone(result_body)
  result_journal_only.control.last_inbound_sequence =
    reserved.body.control.last_inbound_sequence
  assert(not capsule_schema.successor(reserved, result_journal_only))
  result_body.control.last_inbound_sequence = "1"
  local result_persisted = assert(capsule_schema.successor(reserved, result_body))
  local compatible_body = clone(result_persisted.body)
  compatible_body.control.lan_version = assert(lan_version.establish_compatibility(
    compatible_body.control.lan_version))
  compatible_body.control.last_inbound_sequence = "2"
  compatible_body.control.last_board_revision = "1"
  compatible_body.control.last_policy_revision = "1"
  compatible_body.control.snapshot_generation = "1"
  assert(not capsule_schema.successor(result_persisted, compatible_body))

  -- Control-plane transition adjacency is exercised from a state whose
  -- compatibility snapshot was already authenticated by the actor.  The
  -- unauthenticated shortcut above must remain rejected.
  local compatible_genesis_body = capsule_schema.new_body(BOARD)
  compatible_genesis_body.control.inbound_epoch = "9"
  compatible_genesis_body.controller = {
    credential_id = PAIRING, key_id = "3", generation = "5", epoch = "9",
    credential_kind = "legacy_token", credential_material = TOKEN,
  }
  compatible_genesis_body.control.lan_version = compatible_state()
  local compatible = assert(capsule_schema.genesis(
    BOARD, parent_id, compatible_genesis_body))
  local probe_body = clone(compatible.body)
  probe_body.control.lan_version = assert(lan_version.begin_probe(
    probe_body.control.lan_version, false, transition_descriptor()))
  local probing = assert(capsule_schema.successor(compatible, probe_body))
  assert(canonical.equal(
    probing.body.controller, compatible.body.controller))

  local competing_body = clone(compatible.body)
  competing_body.control.lan_version = assert(
    lan_version.reserve_upgrade_transition(
      competing_body.control.lan_version, false,
      transition_descriptor(
        "2", "55555555-5555-4555-8555-555555555555")))
  local competing = assert(capsule_schema.successor(
    compatible, competing_body))
  assert(not capsule_schema.successor(probing, competing.body))
  local prepared_body = clone(probing.body)
  prepared_body.control.lan_version = assert(lan_version.prepare_target(
    prepared_body.control.lan_version, "9", "9", transition_descriptor()))
  assert(not capsule_schema.successor(probing, prepared_body))
  local prepared = assert(capsule_schema.genesis(
    BOARD, parent_id, prepared_body))
  local commit_body = clone(prepared.body)
  commit_body.control.lan_version = assert(lan_version.reserve_target_commit(
    commit_body.control.lan_version))
  local committing = assert(capsule_schema.successor(prepared, commit_body))
  local active_body = clone(committing.body)
  active_body.control.lan_version = assert(lan_version.commit_target(
    active_body.control.lan_version, "9", transition_descriptor()))
  assert(not capsule_schema.successor(committing, active_body))
  local active = assert(capsule_schema.genesis(BOARD, parent_id, active_body))
  local ack_body = clone(active.body)
  ack_body.control.lan_version = assert(lan_version.advance_receipt_ack(
    ack_body.control.lan_version, "9", "1"))
  assert(not capsule_schema.successor(active, ack_body))

  local downgrade = clone(active.body)
  downgrade.control.lan_version = lan_version.new()
  assert(not capsule_schema.successor(active, downgrade))
end)

test("LAN controller identity initializes once and independently before C1", function()
  local parent_id = "77777777-7777-4777-8777-777777777777"
  local body = capsule_schema.new_body(BOARD)
  body.controller = {
    credential_id = PAIRING, key_id = "3", generation = "5", epoch = "9",
    credential_kind = "legacy_token", credential_material = TOKEN,
  }
  local genesis = assert(capsule_schema.genesis(BOARD, parent_id, body))
  equal(genesis.body.control.lan_version.controller_epoch, "0")
  equal(genesis.body.control.lan_version.controller_generation, "0")
  local partial = clone(genesis.body.control.lan_version)
  partial.controller_epoch = "6"
  assert(not lan_version.validate(partial, false))
  partial = clone(genesis.body.control.lan_version)
  partial.controller_generation = "1"
  assert(not lan_version.validate(partial, false))
  local lost = clone(genesis.body.control.lan_version)
  lost.controller_identity_initialized = true
  assert(not lan_version.validate(lost, false))
  local initialized_body = clone(genesis.body)
  initialized_body.control.lan_version = assert(
    lan_version.initialize_controller_identity(
      initialized_body.control.lan_version, "6"))
  local initialized = assert(capsule_schema.successor(
    genesis, initialized_body))
  equal(initialized.body.control.lan_version.controller_epoch, "6")
  equal(initialized.body.control.lan_version.controller_generation, "1")
  assert(initialized.body.control.lan_version.controller_identity_initialized)
  assert(initialized.body.control.lan_version.controller_epoch ~=
    initialized.body.controller.epoch)
  assert(canonical.equal(initialized.body.controller, genesis.body.controller))
  assert(not lan_version.initialize_controller_identity(
    initialized.body.control.lan_version, "7"))

  local mismatch = clone(initialized.body)
  mismatch.control.lan_version.controller_epoch = "0"
  assert(not capsule_schema.successor(initialized, mismatch))
end)

test("physical claim resumes only a fresh controller with a valid receipt floor", function()
  assert(not lan_version.validate(nil, false))
  local baseline = assert(lan_version.initialize_controller_identity(lan_version.new(), "6"))
  local resume = {receiptEpoch = "9", receiptGeneration = "7"}
  local active = assert(lan_version.resume_physical_pairing(baseline, resume))
  equal(active.transition_state, lan_version.STATE.ACTIVE_TARGET)
  equal(active.acknowledged_receipt_generation, "7")
  assert(active.physical_bootstrap)
  assert(not lan_version.resume_physical_pairing(active, resume))
  for _, bad in ipairs({{receiptEpoch = "0", receiptGeneration = "7"},
      {receiptEpoch = "9", receiptGeneration = "-1"},
      {receiptEpoch = "9", receiptGeneration = "18446744073709551616"}}) do
    assert(not lan_version.resume_physical_pairing(baseline, bad))
  end
  for _, field in ipairs({"physical_bootstrap", "commit_intent", "controller_identity_initialized"}) do
    local invalid = clone(active); invalid[field] = false
    assert(not lan_version.validate(invalid, false))
  end
end)

io.write("LAN 2.1 Edge domain tests passed: " .. tostring(completed) .. "\n")
