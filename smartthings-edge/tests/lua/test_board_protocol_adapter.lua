local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;"
    .. edge_root .. "/driver/src/?/init.lua;"
    .. edge_root .. "/../protocol/generated/lua/?.lua;" .. package.path

-- SmartThings represents JSON null with an identity-bearing table sentinel.
-- Keep that identity through the fake codec so the production frame validator
-- sees the real SDK semantics at the raw-body ownership boundary.
local JSON_NULL = setmetatable({}, {
  __tostring = function() return "st.json.null" end,
})
local encoded = {}
local decode_count = 0

local function clone(value, seen)
  if value == JSON_NULL then return JSON_NULL end
  if type(value) ~= "table" then return value end
  seen = seen or {}
  if seen[value] then return seen[value] end
  local copied = {}
  seen[value] = copied
  for key, item in pairs(value) do
    copied[clone(key, seen)] = clone(item, seen)
  end
  return copied
end

local function decode(raw)
  decode_count = decode_count + 1
  local value = encoded[raw]
  if value == nil then error("invalid fixture JSON") end
  return clone(value)
end

package.loaded["st.json"] = {null = JSON_NULL, decode = decode}
package.loaded["st.utils"] = {
  generate_uuid_v4 = function() error("test must inject UUID source") end,
}

local protocol_adapter = require "board_protocol_adapter"
local canonical = require "domain.canonical"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"

local completed = 0
local raw_counter = 0

local function test(name, body)
  local ok, err = pcall(body)
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end

local function equal(actual, expected)
  assert(actual == expected,
    "expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

local function exact(value, fields)
  assert(type(value) == "table" and getmetatable(value) == nil)
  local expected = {}
  for _, field in ipairs(fields) do expected[field] = true end
  local count = 0
  for key in pairs(value) do
    assert(expected[key], "unexpected field " .. tostring(key))
    count = count + 1
  end
  equal(count, #fields)
  for _, field in ipairs(fields) do
    assert(value[field] ~= nil, "missing field " .. field)
  end
end

local function wire(value, label)
  raw_counter = raw_counter + 1
  local raw = string.format('{"fixture":"%s-%d"}', label, raw_counter)
  encoded[raw] = clone(value)
  return raw
end

local PARENT_A = "10000000-0000-4000-8000-000000000001"
local PARENT_B = "10000000-0000-4000-8000-000000000002"
local BOARD_A = "AAECAwQFBgcICQoLDA0ODw"
local BOARD_B = "EBESExQVFhcYGRobHB0eHw"
local PAIRING_A = "ICEiIyQlJicoKSorLC0uLw"
local PAIRING_B = "MTIzNDU2Nzg5Ojs8PT4_QA"
local REGISTRATION = "QUJDREVGR0hJSktMTU5PUA"
local DEVICE = "UVFSU1RVVldYWVpbXF1eXw"
local RECORD = "20000000-0000-4000-8000-000000000001"
local OTHER_RECORD = "20000000-0000-4000-8000-000000000002"
local INTENT = "30000000-0000-4000-8000-000000000001"
local OTHER_INTENT = "30000000-0000-4000-8000-000000000002"
local WRONG_CORRELATION = "40000000-0000-4000-8000-000000000001"
local HELLO_RESULT_ID = "50000000-0000-4000-8000-000000000001"
local SNAPSHOT_ID = "50000000-0000-4000-8000-000000000002"
local RESULT_ID = "50000000-0000-4000-8000-000000000003"
local TLS_LEAF_SHA256 = string.rep("a", 64)

local function uuid_source(seed, repeated)
  local value = seed or 1
  return function()
    local current = value
    if not repeated then value = value + 1 end
    return string.format("%08x-0000-4000-8000-%012x", current, current)
  end
end

local function fixture(minor, parent_id, board_id, seed)
  local clock = {value = 1000}
  parent_id = parent_id or PARENT_A
  board_id = board_id or BOARD_A
  local instance = assert(protocol_adapter.new({
    parent_id = parent_id,
    board_id = board_id,
    now_ms = function() return clock.value end,
    make_uuid = uuid_source(seed or 1),
  }))
  local session = assert(instance:new_session({
    board_id = board_id, host = "192.0.2.10", port = 8443,
  }, clock.value, parent_id, board_id))
  local bound = clone(session)
  bound.transport_generation = 1
  bound.hello_request_digest = sha256.hex(
    "hello-request-" .. parent_id .. "-" .. tostring(minor))
  bound.protocol_minor = minor
  bound.hello_kind = minor == 0 and "baseline" or "target"
  bound.tls_leaf_sha256 = TLS_LEAF_SHA256
  return {
    protocol = instance,
    parent_id = parent_id,
    board_id = board_id,
    clock = clock,
    session = session,
    bound = bound,
    minor = minor,
  }
end

local function supported_protocol(minor)
  if minor == 0 then return {major = 2, minor = 0} end
  return {major = 2, baselineMinor = 0, maxMinor = 1}
end

local function envelope(fx, message_type, message_id, correlation_id,
    sequence, payload)
  return {
    protocol = {major = 2, minor = fx.minor},
    type = message_type,
    messageId = message_id,
    correlationId = correlation_id,
    boardId = fx.board_id,
    pairingCredentialId = PAIRING_A,
    keyId = "2",
    epoch = "9",
    sequence = sequence,
    sessionNonce = fx.session.session_nonce,
    sentAtMs = "1000",
    expiresAtMs = "10000",
    payload = payload,
  }
end

local function hello_result(fx)
  local payload = {
    pairingCredentialId = PAIRING_A,
    challengeNonce = fx.session.session_nonce,
    pairingAuthenticated = true,
    boardEpoch = "9",
    boardRevision = "4",
    credentialGeneration = "3",
    supportedProtocol = supported_protocol(fx.minor),
  }
  if fx.minor == 1 then
    payload.selectedProtocol = {major = 2, minor = 1}
    payload.receiptEpoch = "7"
  end
  return envelope(fx, "hello.result", HELLO_RESULT_ID,
    fx.session.message_id, "7", payload)
end

local function snapshot_frame(fx)
  local payload = {
    boardRevision = "4",
    policyRevision = "5",
    registrations = {},
    revocationTombstones = {},
  }
  if fx.minor == 1 then
    payload.receiptEpoch = "7"
    payload.receiptGeneration = "1"
    payload.intentReceipts = {}
  end
  return envelope(fx, "snapshot", SNAPSHOT_ID,
    HELLO_RESULT_ID, "8", payload)
end

local function classify(fx, value, label, session)
  local raw = wire(value, label)
  local kind, evidence_or_err = fx.protocol:classify_frame(
    raw, clone(session or fx.bound))
  return kind, evidence_or_err, raw
end

local function authenticate(fx)
  local hello = hello_result(fx)
  local kind, evidence, raw = classify(fx, hello, "hello")
  equal(kind, "BOARD_AUTHENTICATED")
  exact(evidence, {
    "hello_request_digest", "hello_result_digest", "exact_hello_result",
  })
  equal(evidence.hello_request_digest, fx.bound.hello_request_digest)
  equal(evidence.hello_result_digest, sha256.hex(raw))
  equal(evidence.exact_hello_result, raw)
  return hello, raw
end

local function make_ready(fx)
  authenticate(fx)
  local snapshot = snapshot_frame(fx)
  local kind, evidence = classify(fx, snapshot, "snapshot")
  equal(kind, "SNAPSHOT_RECEIVED")
  exact(evidence, {"snapshot", "snapshot_envelope_digest"})
  equal(assert(canonical.digest(evidence.snapshot)),
    evidence.snapshot_envelope_digest)
  equal(assert(canonical.digest(snapshot)), evidence.snapshot_envelope_digest)
  return snapshot
end

local function logical(operation, arguments)
  return {
    intent_id = INTENT,
    record_id = RECORD,
    operation = operation or "approve",
    arguments = arguments or {},
    created_order = "1",
  }
end

local function registration_result(fx, proposal)
  return envelope(fx, "registration.result", RESULT_ID,
    proposal.message_id, "11", {
      recordId = RECORD,
      decisionId = INTENT,
      registrationId = REGISTRATION,
      deviceId = DEVICE,
      state = "approved",
      statusGeneration = "6",
      credentialGeneration = "3",
      boardRevision = "5",
      policyRevision = "6",
    })
end

local function threshold_result(fx, proposal)
  return envelope(fx, "threshold.result", RESULT_ID,
    proposal.message_id, "11", {
      recordId = RECORD,
      requestId = INTENT,
      registrationId = REGISTRATION,
      deviceId = DEVICE,
      thresholdMm = 1800,
      statusGeneration = "6",
      boardRevision = "5",
      policyRevision = "6",
    })
end

test("new_session returns only fresh transient identifiers and decimal times", function()
  local clock = {value = 1000}
  local instance = assert(protocol_adapter.new({
    parent_id = PARENT_A,
    board_id = BOARD_A,
    now_ms = function() return clock.value end,
    make_uuid = uuid_source(100),
  }))
  local candidate = {board_id = BOARD_A, address = "192.0.2.1", port = 443}
  local first = assert(instance:new_session(
    candidate, 1000, PARENT_A, BOARD_A))
  exact(first, {
    "message_id", "session_nonce", "socket_marker", "sent_at_ms",
    "expires_at_ms",
  })
  assert(string.match(first.message_id, "%-4%x%x%x%-[89ab]%x%x%x%-"))
  assert(string.match(first.socket_marker, "%-4%x%x%x%-[89ab]%x%x%x%-"))
  assert(#first.session_nonce == 22)
  assert(uint.valid(first.sent_at_ms, 20))
  assert(uint.valid(first.expires_at_ms, 20))
  assert(uint.compare(first.expires_at_ms, first.sent_at_ms) > 0)
  assert(first.sequence == nil and first.epoch == nil)
  assert(first.capsule_generation == nil and first.transport_generation == nil)

  local second = assert(instance:new_session(
    candidate, 1001, PARENT_A, BOARD_A))
  assert(second.message_id ~= first.message_id)
  assert(second.session_nonce ~= first.session_nonce)
  assert(second.socket_marker ~= first.socket_marker)

  local rejected, err = instance:new_session(
    candidate, 1002, PARENT_B, BOARD_A)
  assert(not rejected); equal(err, "protocol_session_binding_invalid")
  rejected, err = instance:new_session(
    {board_id = BOARD_B, host = "192.0.2.1", port = 443},
    1002, PARENT_A, BOARD_A)
  assert(not rejected); equal(err, "protocol_session_binding_invalid")
end)

test("persisted Hello reuses only public bytes and expires at its original deadline", function()
  local instance = assert(protocol_adapter.new({parent_id=PARENT_A, board_id=BOARD_A,
    now_ms=function() return 1000 end, make_uuid=uuid_source(150)}))
  local candidate = {board_id=BOARD_A, host="192.0.2.1", port=443}
  local first = assert(instance:new_session(candidate, 1000, PARENT_A, BOARD_A))
  local replay = {message_id=first.message_id, session_nonce=first.session_nonce,
    sent_at_ms=first.sent_at_ms, expires_at_ms=first.expires_at_ms}
  local second = assert(instance:new_session(candidate, 1001, PARENT_A, BOARD_A, false, replay))
  equal(second.message_id, first.message_id)
  equal(second.session_nonce, first.session_nonce)
  equal(instance._active_session.sent_at_ms, first.sent_at_ms)
  assert(second.socket_marker ~= first.socket_marker)
  assert(not instance:new_session(candidate, tonumber(first.expires_at_ms),
    PARENT_A, BOARD_A, false, replay))
  local expired = assert(instance:new_session(candidate, tonumber(first.expires_at_ms) + 1,
    PARENT_A, BOARD_A, false, replay))
  assert(expired.message_id ~= first.message_id)
  assert(not instance:new_session(candidate, 1001, PARENT_A, BOARD_A, true, replay))
  replay.socket_marker = first.socket_marker
  assert(not instance:new_session(candidate, 1001, PARENT_A, BOARD_A, false, replay))
end)

test("constructor and UUID source fail closed on invalid limits or reuse", function()
  assert(not protocol_adapter.new("invalid"))
  assert(not protocol_adapter.new({
    parent_id = PARENT_A, board_id = BOARD_A, now_ms = function() return 1 end,
    max_json_nodes_minor_0 = 321, max_json_nodes_minor_1 = 320,
  }))
  local repeated = "60000000-0000-4000-8000-000000000001"
  local instance = assert(protocol_adapter.new({
    parent_id = PARENT_A,
    board_id = BOARD_A,
    now_ms = function() return 1 end,
    make_uuid = function() return repeated end,
  }))
  local value, err = instance:new_session({
    board_id = BOARD_A, ip = "192.0.2.2", port = 443,
  }, 1, PARENT_A, BOARD_A)
  assert(not value); equal(err, "protocol_uuid_reused")
end)

test("minor 0 and minor 1 authenticate and snapshot with minimal evidence", function()
  for minor = 0, 1 do
    local fx = fixture(minor, nil, nil, 20 + minor * 10)
    local _, hello_raw = authenticate(fx)
    local replay, replay_err = fx.protocol:classify_frame(
      hello_raw, clone(fx.bound))
    assert(not replay); equal(replay_err, "protocol_frame_replay")

    local snapshot = snapshot_frame(fx)
    local kind, evidence, snapshot_raw = classify(fx, snapshot, "snapshot")
    equal(kind, "SNAPSHOT_RECEIVED")
    exact(evidence, {"snapshot", "snapshot_envelope_digest"})
    equal(assert(canonical.digest(evidence.snapshot)),
      evidence.snapshot_envelope_digest)
    assert(evidence.exact_snapshot == nil)
    assert(kind ~= "TRANSPORT_CLOSED")

    local replay_snapshot, snapshot_err = fx.protocol:classify_frame(
      snapshot_raw, clone(fx.bound))
    assert(not replay_snapshot); equal(snapshot_err, "protocol_frame_replay")
  end
end)

test("live snapshots require exact session sequence and remain ready", function()
  for minor = 0, 1 do
    local fx = fixture(minor)
    local live = make_ready(fx)
    live.correlationId = nil
    live.messageId = RESULT_ID
    live.sequence = "9"
    live.payload.boardRevision = "5"
    local kind, evidence = classify(fx, live, "live-snapshot")
    equal(kind, "SNAPSHOT_RECEIVED")
    equal(fx.protocol._active_session.stage, "READY")
    equal(fx.protocol._active_session.last_application_sequence, "9")
    equal(evidence.snapshot.payload.boardRevision, "5")
    local replay = classify(fx, live, "live-replay")
    assert(not replay)
    for _, mutation in ipairs({
      function(frame) frame.sequence = "11" end,
      function(frame) frame.correlationId = HELLO_RESULT_ID end,
      function(frame) frame.sessionNonce = BOARD_B end,
      function(frame) frame.epoch = "10" end,
      function(frame) frame.pairingCredentialId = PAIRING_B end,
    }) do
      local wrong = clone(live)
      wrong.messageId, wrong.sequence = OTHER_INTENT, "10"
      mutation(wrong)
      assert(not classify(fx, wrong, "bad-live-snapshot"))
      equal(fx.protocol._active_session.last_application_sequence, "9")
    end
  end
end)

test("control hello result is terminal and never enters snapshot stage", function()
  local fx = fixture(0, nil, nil, 35)
  fx.bound.hello_kind = "control_probe"
  local result = hello_result(fx)
  result.sequence = "0"
  result.payload.supportedProtocol = {major = 2, baselineMinor = 0, maxMinor = 1}
  result.payload.selectedProtocol = {major = 2, minor = 1}
  result.payload.receiptEpoch = result.epoch
  result.payload.transitionId = "77777777-7777-4777-8777-777777777777"
  result.payload.transitionHash = string.rep("A", 42) .. "E"
  result.payload.controllerEpoch = "5"
  result.payload.controllerGeneration = "2"
  result.payload.transitionState = "PREPARED_TARGET"
  local kind, evidence = classify(fx, result, "control-result")
  assert(kind, evidence)
  equal(kind, "CONTROL_RESULT_RECEIVED")
  exact(evidence, {
    "hello_request_digest", "hello_result_digest", "exact_hello_result",
  })
  local snapshot = snapshot_frame(fx)
  local accepted, err = classify(fx, snapshot, "unexpected-control-snapshot")
  assert(not accepted)
  equal(err, "protocol_frame_unexpected")
end)

test("actual st.json null, malformed shapes, and exact raw mismatch are rejected", function()
  assert(type(JSON_NULL) == "table" and getmetatable(JSON_NULL) ~= nil)
  local fx = fixture(0, nil, nil, 40)

  local null_correlation = hello_result(fx)
  null_correlation.correlationId = JSON_NULL
  local accepted, err = classify(fx, null_correlation, "json-null")
  assert(not accepted); equal(err, "protocol_hello_result_binding_mismatch")

  local extra_payload = hello_result(fx)
  extra_payload.payload.attacker = true
  accepted, err = classify(fx, extra_payload, "payload-extra")
  assert(not accepted); equal(err, "unexpected_attacker")

  local extra_envelope = hello_result(fx)
  extra_envelope.attacker = true
  accepted, err = classify(fx, extra_envelope, "envelope-extra")
  assert(not accepted); equal(err, "unexpected_envelope_field_attacker")

  local hello = hello_result(fx)
  local raw = wire(hello, "raw-mismatch")
  local supplied = clone(hello)
  supplied.messageId = WRONG_CORRELATION
  accepted, err = fx.protocol:classify_frame(supplied, clone(fx.bound))
  assert(not accepted); equal(err, "protocol_raw_body_invalid")
  accepted, err = fx.protocol:classify_frame(
    "{}", clone(fx.bound))
  assert(not accepted); equal(err, "protocol_raw_body_decode_failed")

  local session_extra = clone(fx.bound)
  session_extra.capsule_generation = "1"
  accepted, err = fx.protocol:classify_frame(
    raw, session_extra)
  assert(not accepted); equal(err, "protocol_session_invalid")

  local kind = assert(fx.protocol:classify_frame(
    raw, clone(fx.bound)))
  equal(kind, "BOARD_AUTHENTICATED")
end)

test("raw-only classification retains size depth node and string limits", function()
  local fx = fixture(1, nil, nil, 45)
  local before = decode_count
  local accepted, err = fx.protocol:classify_frame(
    string.rep("x", fx.protocol._max_frame_bytes + 1), clone(fx.bound))
  assert(not accepted); equal(err, "protocol_raw_body_invalid")
  equal(decode_count, before)
  local deep = hello_result(fx)
  local cursor = deep.payload
  for _ = 1, fx.protocol._max_json_depth + 1 do cursor.extra = {}; cursor = cursor.extra end
  accepted, err = classify(fx, deep, "too-deep")
  assert(not accepted); equal(err, "json_too_deep")
  local wide = hello_result(fx)
  wide.payload.extra = {}
  for index = 1, fx.protocol._max_json_nodes_minor_1 do wide.payload.extra[index] = true end
  accepted, err = classify(fx, wide, "too-wide")
  assert(not accepted); equal(err, "json_too_complex")
  local long = hello_result(fx)
  long.payload.extra = string.rep("x", fx.protocol._max_string_bytes + 1)
  accepted, err = classify(fx, long, "too-long")
  assert(not accepted); equal(err, "string_too_long")
  equal(assert(select(1, classify(fx, hello_result(fx), "valid-after-rejection"))), "BOARD_AUTHENTICATED")
end)

test("board, session, correlation, minor, and time bindings reject cross-talk", function()
  local fx = fixture(1, nil, nil, 50)
  local hello = hello_result(fx)

  local wrong_session = clone(fx.bound)
  wrong_session.session_nonce = BOARD_B
  local accepted, err = classify(fx, hello, "wrong-session-object", wrong_session)
  assert(not accepted); equal(err, "protocol_session_binding_mismatch")

  wrong_session = clone(fx.bound)
  wrong_session.transport_generation = 2
  -- The generation is latched only by a valid hello, so this first valid
  -- attempt legitimately establishes generation 2 for this fixture.
  local kind = assert(select(1, classify(fx, hello, "generation-two", wrong_session)))
  equal(kind, "BOARD_AUTHENTICATED")
  local snapshot = snapshot_frame(fx)
  accepted, err = classify(fx, snapshot, "generation-changed", fx.bound)
  assert(not accepted); equal(err, "protocol_session_binding_mismatch")

  fx = fixture(1, nil, nil, 60)
  hello = hello_result(fx)
  local foreign = clone(hello)
  foreign.boardId = BOARD_B
  accepted, err = classify(fx, foreign, "foreign-board")
  assert(not accepted); equal(err, "board_identity_mismatch")

  foreign = clone(hello)
  foreign.sessionNonce = BOARD_B
  foreign.payload.challengeNonce = BOARD_B
  accepted, err = classify(fx, foreign, "foreign-frame-session")
  assert(not accepted); equal(err, "protocol_frame_session_mismatch")

  foreign = clone(hello)
  foreign.correlationId = WRONG_CORRELATION
  accepted, err = classify(fx, foreign, "foreign-correlation")
  assert(not accepted); equal(err, "protocol_hello_result_binding_mismatch")

  foreign = clone(hello)
  foreign.protocol.minor = 0
  foreign.payload.supportedProtocol = {major = 2, minor = 0}
  foreign.payload.selectedProtocol = nil
  foreign.payload.receiptEpoch = nil
  accepted, err = classify(fx, foreign, "foreign-minor")
  assert(not accepted); equal(err, "persisted_lan_minor_mismatch")

  foreign = clone(hello)
  foreign.sentAtMs = "1"
  foreign.expiresAtMs = "999"
  accepted, err = classify(fx, foreign, "expired")
  assert(not accepted); equal(err, "protocol_frame_time_invalid")

  foreign = clone(hello)
  foreign.sentAtMs = "121001"
  foreign.expiresAtMs = "121002"
  accepted, err = classify(fx, foreign, "future")
  assert(not accepted); equal(err, "protocol_frame_time_invalid")

  kind = assert(select(1, classify(fx, hello, "valid-after-rejections")))
  equal(kind, "BOARD_AUTHENTICATED")
end)

test("propose_request is an exact six-field logical proposal with one in flight", function()
  local fx = fixture(0, nil, nil, 70)
  make_ready(fx)

  local invalid = logical("approve", {attacker = true})
  local proposal, err = fx.protocol:propose_request(invalid, 1000)
  assert(not proposal); equal(err, "protocol_logical_intent_invalid")
  invalid = logical("setThreshold", {threshold_mm = 99})
  proposal, err = fx.protocol:propose_request(invalid, 1000)
  assert(not proposal); equal(err, "protocol_logical_intent_invalid")
  invalid = logical("setThreshold", {threshold_mm = 1800, attacker = true})
  proposal, err = fx.protocol:propose_request(invalid, 1000)
  assert(not proposal); equal(err, "protocol_logical_intent_invalid")
  invalid = logical()
  invalid.attacker = true
  proposal, err = fx.protocol:propose_request(invalid, 1000)
  assert(not proposal); equal(err, "protocol_logical_intent_invalid")
  invalid = logical()
  invalid.created_order = "01"
  proposal, err = fx.protocol:propose_request(invalid, 1000)
  assert(not proposal); equal(err, "protocol_logical_intent_invalid")

  proposal = assert(fx.protocol:propose_request(logical(), 1000))
  exact(proposal, {
    "kind", "intent_id", "record_id", "message_id", "sent_at_ms",
    "expires_at_ms",
  })
  equal(proposal.kind, "REQUEST_PROPOSAL")
  equal(proposal.intent_id, INTENT)
  equal(proposal.record_id, RECORD)
  assert(proposal.sequence == nil and proposal.epoch == nil)
  assert(proposal.operation == nil and proposal.arguments == nil)
  assert(proposal.capsule_generation == nil)

  local second, second_err = fx.protocol:propose_request(logical(), 1001)
  assert(not second); equal(second_err, "protocol_request_in_flight")
end)

test("negotiated delete result requires its adjacent correlated snapshot before another command", function()
  for minor=0,1 do
    local fx = fixture(minor)
    make_ready(fx)
    assert(fx.protocol:enable_ranging_batches(fx.bound.session_nonce, true))
    local proposal = assert(fx.protocol:propose_request(logical("deleteRegistration"), 1000))
    local result = registration_result(fx, proposal)
    result.payload.state = "deleted"
    result.sequence = "9"
    local kind, evidence = classify(fx, result, "continuous-result")
    equal(kind, "RESULT_RECEIVED"); equal(evidence.continue_session, true)
    assert(not fx.protocol:propose_request(logical(), 1001))
    local observed = snapshot_frame(fx)
    observed.messageId = OTHER_RECORD
    observed.sequence = tostring(tonumber(result.sequence)+1)
    observed.correlationId = result.messageId
    local bad = clone(observed); bad.correlationId = HELLO_RESULT_ID
    assert(not classify(fx, bad, "bad-result-snapshot"))
    equal(classify(fx, observed, "continuous-snapshot"), "SNAPSHOT_RECEIVED")
    assert(fx.protocol:propose_request(logical(), 1002))
  end
end)

test("registration result binds exactly to the active intent and message", function()
  local fx = fixture(1, nil, nil, 80)
  make_ready(fx)
  local proposal = assert(fx.protocol:propose_request(logical(), 1000))
  local result = registration_result(fx, proposal)

  local wrong = threshold_result(fx, proposal)
  local accepted, err = classify(fx, wrong, "wrong-result-type")
  assert(not accepted); equal(err, "protocol_result_binding_mismatch")

  wrong = clone(result)
  wrong.correlationId = WRONG_CORRELATION
  accepted, err = classify(fx, wrong, "wrong-result-correlation")
  assert(not accepted); equal(err, "protocol_result_binding_mismatch")

  wrong = clone(result)
  wrong.payload.decisionId = OTHER_INTENT
  accepted, err = classify(fx, wrong, "wrong-result-intent")
  assert(not accepted); equal(err, "protocol_result_binding_mismatch")

  wrong = clone(result)
  wrong.payload.recordId = OTHER_RECORD
  accepted, err = classify(fx, wrong, "wrong-result-record")
  assert(not accepted); equal(err, "protocol_result_binding_mismatch")

  wrong = clone(result)
  wrong.boardId = BOARD_B
  accepted, err = classify(fx, wrong, "wrong-result-board")
  assert(not accepted); equal(err, "board_identity_mismatch")

  wrong = clone(result)
  wrong.sessionNonce = BOARD_B
  accepted, err = classify(fx, wrong, "wrong-result-session")
  assert(not accepted); equal(err, "protocol_frame_session_mismatch")

  wrong = clone(result)
  wrong.epoch = "10"
  accepted, err = classify(fx, wrong, "wrong-result-epoch")
  assert(not accepted); equal(err, "protocol_result_binding_mismatch")

  wrong = clone(result)
  wrong.pairingCredentialId = PAIRING_B
  accepted, err = classify(fx, wrong, "wrong-result-pairing")
  assert(not accepted); equal(err, "protocol_result_binding_mismatch")

  local kind, evidence, raw = classify(fx, result, "registration-result")
  equal(kind, "RESULT_RECEIVED")
  exact(evidence, {
    "intent_id", "message_id", "exact_result", "result_payload_digest",
  })
  equal(evidence.intent_id, INTENT)
  equal(evidence.message_id, proposal.message_id)
  equal(evidence.exact_result, raw)
  equal(evidence.result_payload_digest, sha256.hex(raw))
  assert(kind ~= "TRANSPORT_CLOSED")

  local replay, replay_err = fx.protocol:classify_frame(
    raw, clone(fx.bound))
  assert(not replay); equal(replay_err, "protocol_frame_replay")
  local another, another_err = fx.protocol:propose_request(logical(), 1001)
  assert(not another); equal(another_err, "protocol_session_not_ready")
end)

test("threshold result is accepted only for its threshold intent", function()
  local fx = fixture(0, nil, nil, 90)
  make_ready(fx)
  local proposal = assert(fx.protocol:propose_request(
    logical("setThreshold", {threshold_mm = 1800}), 1000))
  local result = threshold_result(fx, proposal)
  local kind, evidence = classify(fx, result, "threshold-result")
  equal(kind, "RESULT_RECEIVED")
  equal(evidence.intent_id, INTENT)
  equal(evidence.message_id, proposal.message_id)
end)

test("telemetry queued before a command preserves the pending result binding", function()
  for _, operation in ipairs({"approve", "setThreshold"}) do
    local fx = fixture(1, nil, nil, 600)
    make_ready(fx)
    local intent = logical()
    intent.operation = operation
    intent.arguments = operation == "setThreshold" and {threshold_mm = 1800} or {}
    local proposal = assert(fx.protocol:propose_request(intent, 1000))
    local heartbeat = envelope(fx, "heartbeat",
      "50000000-0000-4000-8000-000000000020", nil, "9", {
        boardRevision = "5", uptimeMs = "10000",
      })
    local kind, evidence = classify(fx, heartbeat, "heartbeat-during-command")
    assert(kind, evidence)
    equal(kind, "HEARTBEAT_RECEIVED")
    equal(evidence.message_type, "heartbeat")
    local other, other_err = fx.protocol:propose_request(intent, 1001)
    assert(not other); equal(other_err, "protocol_request_in_flight")
    local wrong = clone(heartbeat)
    wrong.messageId = "50000000-0000-4000-8000-000000000021"
    wrong.sequence = "10"
    wrong.keyId = "99"
    local rejected, reason = classify(fx, wrong, "wrong-key-during-command")
    assert(not rejected); equal(reason, "protocol_telemetry_binding_invalid")
    local result = operation == "setThreshold" and threshold_result(fx, proposal)
      or registration_result(fx, proposal)
    result.sequence = "10"
    kind, evidence = classify(fx, result, "result-after-telemetry")
    equal(kind, "RESULT_RECEIVED")
    equal(evidence.intent_id, INTENT)
    equal(evidence.message_id, proposal.message_id)
  end
end)

test("ready session accepts forward telemetry and heartbeat only", function()
  local fx = fixture(1, nil, nil, 110)
  make_ready(fx)
  local ranging = envelope(
    fx, "ranging.sample", "50000000-0000-4000-8000-000000000010",
    nil, "9", {
      recordId = RECORD, registrationId = REGISTRATION, deviceId = DEVICE,
      credentialGeneration = "3", statusGeneration = "6",
      boardRevision = "5", policyRevision = "6", sampleSequence = "1",
      distanceMm = 1250, quality = 91, qualityValid = true,
      securityMode = "productionProvisionedSts", authenticated = true,
      measuredAtMs = "1000",
    })
  local raw = wire(ranging, "ranging")
  local framed = string.pack(">I4", #raw) .. raw
  local socket = {offset = 1}
  function socket:receive(count)
    -- Partial successful reads also preserve exact bytes.
    count = math.min(count, 7)
    local bytes = framed:sub(self.offset, self.offset + count - 1)
    self.offset = self.offset + #bytes
    return bytes
  end
  local before = decode_count
  local full_socket = {offset = 1, calls = 0}
  function full_socket:receive(count)
    self.calls = self.calls + 1
    local bytes = framed:sub(self.offset, self.offset + count - 1)
    self.offset = self.offset + #bytes
    return bytes
  end
  equal(assert(require("wire").receive_body(full_socket, 65536)), raw)
  equal(full_socket.calls, 2)
  local body = assert(require("wire").receive_body(socket, 65536))
  equal(decode_count, before)
  local kind, evidence, protocol_owned = fx.protocol:classify_frame(body, clone(fx.bound))
  equal(decode_count - before, 1)
  equal(kind, "TELEMETRY_RECEIVED")
  equal(protocol_owned, true)
  exact(evidence, {
    "message_type", "message_id", "epoch", "sequence", "sent_at_ms",
    "payload", "payload_encoding",
  })
  equal(evidence.message_type, "ranging.sample")
  equal(evidence.payload.recordId, RECORD)
  equal(evidence.payload_encoding, assert(canonical.encode(ranging.payload)))

  local replay, replay_err = fx.protocol:classify_frame(
    raw, clone(fx.bound))
  assert(not replay); equal(replay_err, "protocol_frame_replay")
  local reused_id = clone(ranging)
  reused_id.sequence = "10"
  reused_id.payload.distanceMm = 999
  replay, replay_err = classify(fx, reused_id, "changed-bytes-same-id")
  assert(not replay); equal(replay_err, "protocol_frame_replay")

  local stale = clone(ranging)
  stale.messageId = "50000000-0000-4000-8000-000000000011"
  local accepted, err = classify(fx, stale, "stale-ranging")
  assert(not accepted); equal(err, "protocol_telemetry_sequence_not_adjacent")

  local heartbeat = envelope(
    fx, "heartbeat", "50000000-0000-4000-8000-000000000012",
    nil, "10", {boardRevision = "5", uptimeMs = "10000"})
  for field, value in pairs({sequence = "11", keyId = "99", epoch = "8",
      pairingCredentialId = DEVICE, correlationId = ranging.messageId}) do
    local invalid = clone(heartbeat)
    invalid[field] = value
    local rejected, reason = classify(fx, invalid, "invalid-" .. field)
    assert(not rejected)
    equal(reason, field == "sequence" and "protocol_telemetry_sequence_not_adjacent"
      or "protocol_telemetry_binding_invalid")
  end
  kind, evidence = classify(fx, heartbeat, "heartbeat")
  equal(kind, "HEARTBEAT_RECEIVED")
  equal(evidence.message_type, "heartbeat")
end)

test("batch negotiation bounds eight samples and retains one envelope sequence", function()
  for _, minor in ipairs({0, 1}) do
    local fx = fixture(minor, nil, nil, 700)
    make_ready(fx)
    local samples = {}
    for i = 1, 8 do
      samples[i] = {
        recordId = string.format("20000000-0000-4000-8000-%012d", i),
        registrationId = REGISTRATION, deviceId = DEVICE,
        credentialGeneration = "4294967295", statusGeneration = "18446744073709551615",
        boardRevision = "18446744073709551615", policyRevision = "4294967295",
        sampleSequence = "18446744073709551615", distanceMm = 99000,
        quality = 100, qualityValid = true, securityMode = "productionProvisionedSts",
        authenticated = true, measuredAtMs = "18446744073709551615",
      }
    end
    local batch = envelope(fx, "ranging.batch",
      "50000000-0000-4000-8000-000000000030", nil, "9", {samples=samples})
    local kind, reason = classify(fx, batch, "batch-before-ack")
    assert(not kind); equal(reason, "batch_not_negotiated")
    assert(not fx.protocol:enable_ranging_batches(BOARD_B))
    assert(fx.protocol:enable_ranging_batches(fx.session.session_nonce))
    for _, invalid in ipairs({{}, {samples[1], samples[1]}}) do
      local bad = clone(batch); bad.payload.samples = invalid
      assert(not classify(fx, bad, "invalid-batch"))
    end
    local bad = clone(batch); bad.payload.samples[9] = clone(samples[1])
    assert(not classify(fx, bad, "oversize-batch"))
    bad = clone(batch); bad.payload.samples[2].authenticated = false
    assert(not classify(fx, bad, "unauthenticated-item"))
    local evidence
    kind, evidence = classify(fx, batch, "eight-phones")
    assert(kind, evidence); equal(kind, "TELEMETRY_RECEIVED")
    equal(#evidence.payload.samples, 8)
    assert(#evidence.payload_encoding <= 4096)
    equal(evidence.payload.samples[8].measuredAtMs, samples[8].measuredAtMs)
    local heartbeat = envelope(fx, "heartbeat",
      "50000000-0000-4000-8000-000000000031", nil, "10", {boardRevision="5", uptimeMs="2000"})
    equal(classify(fx, heartbeat, "after-batch"), "HEARTBEAT_RECEIVED")
    assert(not classify(fx, batch, "replayed-batch"))
    assert(fx.protocol:new_session({board_id=fx.board_id, host="192.0.2.10", port=8443},
      2000, fx.parent_id, fx.board_id))
    assert(not fx.protocol:enable_ranging_batches(fx.session.session_nonce))
  end
end)

test("controller rotation results stay board scoped across three in-session stages", function()
  local fx = fixture(1, nil, nil, 120)
  make_ready(fx)
  for index, stage in ipairs({"prepare", "prove", "commit"}) do
    local proposal = assert(fx.protocol:propose_controller_rotation(
      stage, 1000 + index))
    exact(proposal, {
      "kind", "stage", "message_id", "sent_at_ms", "expires_at_ms",
      "rotation_id", "candidate_credential_id",
    })
    if stage == "prepare" then
      assert(proposal.rotation_id ~= false)
      assert(proposal.candidate_credential_id ~= false)
    else
      assert(proposal.rotation_id == false)
      assert(proposal.candidate_credential_id == false)
    end
    local state = stage == "prepare" and "PREPARED"
      or stage == "prove" and "NEW_PROVEN"
      or "COMMIT_REBOOT_REQUIRED"
    local result = envelope(
      fx, "controller.rotate." .. stage .. ".result",
      string.format("60000000-0000-4000-8000-%012d", index),
      proposal.message_id, tostring(20 + index), {
        rotationId = "70000000-0000-4000-8000-000000000001",
        rotationHash = string.rep("A", 43),
        activeCredentialId = PAIRING_A,
        activeKeyId = "2", activeGeneration = "3",
        rotationState = state,
        rebootRequired = stage == "commit",
      })
    local kind, evidence, raw = classify(
      fx, result, "rotation-" .. stage)
    equal(kind, "ROTATION_RESULT_RECEIVED")
    exact(evidence, {
      "stage", "message_id", "exact_result", "result_payload_digest",
    })
    equal(evidence.stage, stage)
    equal(evidence.message_id, proposal.message_id)
    equal(evidence.exact_result, raw)
  end
end)

test("per-parent protocol instances reject each other's session objects", function()
  local left = fixture(0, PARENT_A, BOARD_A, 100)
  local right = fixture(0, PARENT_B, BOARD_B, 200)
  local hello = hello_result(left)
  local accepted, err = classify(left, hello, "cross-instance", right.bound)
  assert(not accepted); equal(err, "protocol_session_binding_mismatch")
  local kind = assert(select(1, classify(left, hello, "left-instance")))
  equal(kind, "BOARD_AUTHENTICATED")

  local right_hello = hello_result(right)
  -- The fixture envelope uses PAIRING_A for both boards; board identity and
  -- per-parent state remain independent regardless of credential value.
  kind = assert(select(1, classify(right, right_hello, "right-instance")))
  equal(kind, "BOARD_AUTHENTICATED")
end)

local function replay_heartbeat(fx, index, message_id, sequence)
  local value = envelope(fx, "heartbeat", message_id or
    string.format("80000000-0000-4000-8000-%012d", index), nil,
    tostring(sequence or (8 + index)), {boardRevision = "5", uptimeMs = "10000"})
  value.sentAtMs = tostring(fx.clock.value)
  value.expiresAtMs = tostring(fx.clock.value + 30000)
  local kind, evidence, raw = classify(fx, value, "bounded-heartbeat")
  encoded[raw] = nil
  return kind, evidence, value
end

test("ten thousand fresh frames retain a bounded live replay set in one session", function()
  local fx = fixture(1, nil, nil, 900); make_ready(fx)
  local active = fx.protocol._active_session
  local first
  for n = 1, 10000 do
    fx.clock.value = fx.clock.value + 240
    local kind, _, value = replay_heartbeat(fx, n)
    equal(kind, "HEARTBEAT_RECEIVED")
    if n == 1 then first = value end
    assert(active.replay_count < 132)
    assert(fx.protocol._active_session == active)
  end
  equal(active.last_application_sequence, "10008")
  local count = 0; for _ in pairs(active.seen_message_ids) do count = count + 1 end
  equal(count, active.replay_count)
  equal(active.seen_message_ids[HELLO_RESULT_ID], nil, "expired control identities must also be removed")
  equal(active.seen_message_ids[SNAPSHOT_ID], nil)
  local kind, err = classify(fx, first, "expired-exact-replay")
  assert(not kind); equal(err, "protocol_frame_time_invalid")
  kind, err = replay_heartbeat(fx, 10001, nil, 9)
  assert(not kind); equal(err, "protocol_telemetry_sequence_not_adjacent")
  -- Identity uniqueness covers its live validity interval. A wholly new,
  -- timely adjacent frame may use an expired UUID, but never old bytes/sequence.
  equal(replay_heartbeat(fx, 10001, first.messageId), "HEARTBEAT_RECEIVED")
end)

test("live UUID reuse is rejected through its inclusive expiry boundary", function()
  local fx = fixture(1); make_ready(fx)
  local _, _, first = replay_heartbeat(fx, 1)
  fx.clock.value = tonumber(first.expiresAtMs)
  local kind, err = replay_heartbeat(fx, 2, first.messageId)
  assert(not kind); equal(err, "protocol_frame_replay")
  fx.clock.value = fx.clock.value + 1001
  equal(replay_heartbeat(fx, 2, first.messageId), "HEARTBEAT_RECEIVED")
end)

test("live replay entries never evict under pending commands or resource pressure", function()
  local fx = fixture(1, nil, nil, 1900); make_ready(fx)
  local proposal = assert(fx.protocol:propose_request(logical(), 1000))
  local limit = protocol_adapter.MAX_REPLAY_ENTRIES
  for n = 1, limit - 3 do equal(replay_heartbeat(fx, n), "HEARTBEAT_RECEIVED") end
  local result = registration_result(fx, proposal)
  result.sequence = tostring(8 + limit - 2)
  equal(classify(fx, result, "result-at-replay-capacity"), "RESULT_RECEIVED")
  equal(fx.protocol._active_session.replay_count, limit)
  local kind, err = replay_heartbeat(fx, limit - 1, "80000000-0000-4000-8000-000000000001")
  assert(not kind); equal(err, "protocol_frame_replay")
  fx = fixture(1, nil, nil, 2900); make_ready(fx)
  assert(fx.protocol:propose_request(logical(), 1000))
  for n = 1, limit - 2 do equal(replay_heartbeat(fx, n), "HEARTBEAT_RECEIVED") end
  for n = limit - 1, limit + 100 do
    kind, err = replay_heartbeat(fx, n)
    assert(not kind); equal(err, "protocol_replay_entry_limit")
  end
  equal(fx.protocol._active_session.replay_count, limit)
  fx.clock.value = 31001
  kind, err = replay_heartbeat(fx, limit, nil, 8 + limit)
  assert(not kind); equal(err, "protocol_telemetry_sequence_not_adjacent")
  equal(replay_heartbeat(fx, limit - 1), "HEARTBEAT_RECEIVED")
  equal(fx.protocol._active_session.replay_count, 1)
  assert(fx.protocol._active_session.in_flight ~= nil)
end)

test("claim clock skew preserves local expiry and exact session bindings", function()
  local function claim_case(offset, mutate, receive_at)
    local clock = {value = 1000000}
    local instance = assert(protocol_adapter.new({
      parent_id = PARENT_A, board_id = BOARD_A,
      now_ms = function() return clock.value end,
      make_uuid = uuid_source(3900),
    }))
    local session = assert(instance:new_session({
      board_id = BOARD_A, host = "192.0.2.10", port = 8443,
    }, clock.value, PARENT_A, BOARD_A, true))
    local bound = clone(session)
    bound.mode = "claim"
    bound.protocol_minor = 0
    bound.transport_generation = 1
    bound.claim_request_digest = sha256.hex("claim-clock-test")
    bound.pairing_credential_id = PAIRING_A
    bound.tls_leaf_sha256 = TLS_LEAF_SHA256
    local reply = {
      protocol = {major = 2, minor = 0}, type = "pairing.claim.result",
      messageId = RESULT_ID, correlationId = session.message_id,
      boardId = BOARD_A, pairingCredentialId = PAIRING_A,
      keyId = "1", epoch = "0", sequence = "0",
      sessionNonce = session.session_nonce,
      sentAtMs = tostring(clock.value + offset),
      expiresAtMs = tostring(clock.value + offset + 30000),
      payload = {
        pairingCredentialId = PAIRING_A, pairingToken = string.rep("A", 43),
        keyId = "1", boardEpoch = "9", credentialGeneration = "2",
        challengeNonce = session.session_nonce,
        claimedAtMs = tostring(clock.value + offset),
      },
    }
    if mutate then mutate(reply) end
    clock.value = receive_at or clock.value
    return instance:classify_frame(wire(reply, "claim-clock"), bound)
  end
  for _, offset in ipairs({-4814, 0, 4814, 120000}) do
    equal(claim_case(offset), "CLAIM_RECEIVED")
  end
  -- A still-fresh board response cannot extend the Hub's request deadline.
  equal(claim_case(4814, nil, 1030000), "CLAIM_RECEIVED")
  local kind, err = claim_case(4814, nil, 1030001)
  assert(not kind); equal(err, "protocol_claim_result_binding_mismatch")
  for _, offset in ipairs({-120001, 120001}) do
    kind, err = claim_case(offset)
    assert(not kind); equal(err, "protocol_frame_time_invalid")
  end
  kind, err = claim_case(0, function(reply)
    reply.payload.claimedAtMs = "999999"
  end)
  assert(not kind); equal(err, "protocol_claim_result_binding_mismatch")
  kind, err = claim_case(0, function(reply)
    reply.payload.challengeNonce = BOARD_B
  end)
  assert(not kind); equal(err, "challenge_session_nonce_mismatch")
  kind, err = claim_case(0, function(reply)
    reply.correlationId = WRONG_CORRELATION
  end)
  assert(not kind); equal(err, "protocol_claim_result_binding_mismatch")
end)

io.write(string.format("board protocol adapter tests passed: %d\n", completed))
