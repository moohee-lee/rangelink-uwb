local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/driver/src/?/init.lua;" .. edge_root
    .. "/../protocol/generated/lua/?.lua;" .. package.path

local board_transport_adapter = require "board_transport_adapter"
local canonical = require "domain.canonical"
local sha256 = require "domain.sha256"

local diagnostic_logs = {}
package.preload.log = function()
  return {warn = function(message) diagnostic_logs[#diagnostic_logs + 1] = message end}
end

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

local function index_of(log, expected, start_at)
  for index = start_at or 1, #log do
    if log[index] == expected then return index end
  end
  error("log entry not found: " .. expected, 0)
end

local PARENT_A = "10000000-0000-4000-8000-000000000001"
local PARENT_B = "10000000-0000-4000-8000-000000000002"
local BOARD_A = "AAAAAAAAAAAAAAAAAAAAAA"
local BOARD_B = "BBBBBBBBBBBBBBBBBBBBBA"

local function authentication_payload(exact_result, _generation)
  return {
    hello_request_digest = sha256.hex("hello-request"),
    hello_result_digest = sha256.hex(exact_result),
    exact_hello_result = exact_result,
  }
end

local function result_payload(exact_result)
  return {
    intent_id = PARENT_B,
    message_id = PARENT_B,
    exact_result = exact_result,
    result_payload_digest = sha256.hex(exact_result),
  }
end

local function sized_wire(bytes)
  assert(bytes >= 2)
  return "{" .. string.rep(" ", bytes - 2) .. "}"
end

local function assert_actor_string_bound(value, visited)
  local kind = type(value)
  if kind == "string" then assert(#value <= 4096); return end
  if kind ~= "table" then return end
  visited = visited or {}
  if visited[value] then return end
  visited[value] = true
  for key, item in pairs(value) do
    assert_actor_string_bound(key, visited)
    assert_actor_string_bound(item, visited)
  end
end

local function fake_limiter()
  local limiter = {}
  function limiter.acquire(state, maximum)
    state.acquires = state.acquires + 1
    if state.active >= maximum then
      return nil, "tls_handshake_capacity_reached"
    end
    state.next_token = state.next_token + 1
    local token = state.next_token
    state.tokens[token] = true
    state.active = state.active + 1
    state.maximum_observed = math.max(state.maximum_observed, state.active)
    return token
  end
  function limiter.release(state, token)
    if not state.tokens[token] then return nil, "unknown_handshake_token" end
    state.tokens[token] = nil
    state.active = state.active - 1
    state.releases = state.releases + 1
    return true
  end
  return limiter, {
    active = 0, next_token = 0, tokens = {}, acquires = 0,
    releases = 0, maximum_observed = 0,
  }
end

local function fake_thread(name, log)
  local thread = {
    name = name,
    callbacks = {},
    callback_history = {},
    registrations = 0,
    unregisters = 0,
    timers = {},
  }
  function thread:register_socket(socket, callback)
    self.registrations = self.registrations + 1
    self.callbacks[socket] = callback
    local history = self.callback_history[socket] or {}
    history[#history + 1] = callback
    self.callback_history[socket] = history
    log[#log + 1] = name .. ":thread.register"
    return true
  end
  function thread:unregister_socket(socket)
    self.unregisters = self.unregisters + 1
    self.callbacks[socket] = nil
    log[#log + 1] = name .. ":thread.unregister"
    return true
  end
  function thread:fire(socket)
    local callback = assert(self.callbacks[socket], "socket is not registered")
    return callback()
  end
  function thread:call_with_delay(seconds, callback)
    local timer = {seconds = seconds, callback = callback}
    self.timers[#self.timers + 1] = timer
    return timer
  end
  function thread.cancel_timer(_thread, timer)
    timer.cancelled = true
    return timer
  end
  return thread
end

local function fake_socket(name)
  local socket = {
    name = name,
    frames = {},
    receives = 0,
    sends = {},
    closes = 0,
    closed = false,
    timeout = 5,
    timeouts = {},
  }
  function socket:settimeout(seconds)
    self.timeout = seconds
    self.timeouts[#self.timeouts + 1] = seconds
  end
  function socket:close()
    self.closes = self.closes + 1
    self.closed = true
    return true
  end
  return socket
end

local received_frames = {}

local function fake_wire(log)
  local wire = {}
  function wire.receive_body(socket, maximum)
    socket.receives = socket.receives + 1
    log[#log + 1] = socket.name .. ":wire.receive_body"
    if socket.slow_receive then
      socket.slow_receive = false
      coroutine.yield("slow-receive")
    end
    local item = table.remove(socket.frames, 1)
    if not item then return nil, "empty" end
    if item.error then return nil, item.error end
    assert(#item.raw <= maximum)
    received_frames[item.raw] = item.frame
    return item.raw
  end
  function wire.send_body(socket, body, maximum)
    assert(type(body) == "string" and #body <= maximum)
    socket.sends[#socket.sends + 1] = body
    local kind = string.find(body, "hello.request", 1, true)
        and "hello" or "application"
    log[#log + 1] = socket.name .. ":wire.send." .. kind
    if socket.yield_application_write and kind == "application" then
      socket.yield_application_write = false
      coroutine.yield("slow-write")
    end
    if kind == "application" and socket.application_send_result ~= nil then
      local result = socket.application_send_result
      local err = socket.application_send_error
      socket.application_send_result = nil
      return result, err
    end
    return true
  end
  return wire
end

local function fake_protocol(name, board_id)
  local protocol = {}
  function protocol.new_session(_protocol, candidate, now_ms, parent_id, expected_board_id)
    assert(expected_board_id == board_id)
    return {
      message_id = parent_id,
      session_nonce = board_id,
      sent_at_ms = tostring(now_ms),
      expires_at_ms = tostring(now_ms + 30000),
      socket_marker = name .. "-socket-" .. tostring(candidate.port),
    }
  end
  function protocol.propose_request(_protocol, intent, now_ms)
    return {
      kind = "REQUEST_PROPOSAL",
      intent_id = intent.intent_id,
      record_id = intent.record_id,
      message_id = intent.intent_id,
      sent_at_ms = tostring(now_ms),
      expires_at_ms = tostring(now_ms + 30000),
    }
  end
  function protocol.classify_frame(_protocol, raw_body)
    assert(type(raw_body) == "string")
    local frame = assert(received_frames[raw_body])
    return frame.kind, frame.payload,
        frame.kind == "TELEMETRY_RECEIVED" or frame.kind == "HEARTBEAT_RECEIVED" or nil
  end
  function protocol.classify_receive_error(_protocol, reason, session)
    assert(type(session) == "table")
    return "TRANSPORT_FAILED", {reason = reason}
  end
  return protocol
end

local function fake_scope(name, parent_id, board_id, log)
  local scope = {
    name = name,
    phase_name = "VERIFYING",
    actor_generation = 0,
    transport_generation = 0,
    tracked = {},
    track_count = 0,
    untrack_count = 0,
    application_gates = 0,
    handshake_gates = 0,
    attempt_uncertain = true,
  }
  function scope.assert_actor(_scope) return true end
  function scope.parent_id(_scope) return parent_id end
  function scope.expected_board_id(_scope) return board_id end
  function scope.claim_required(_scope) return false end
  function scope.handshake_tls_leaf(_scope) return string.rep("a", 64) end
  function scope:generation() return self.actor_generation end
  function scope:phase() return self.phase_name end
  function scope:transition(target)
    self.phase_name = target
    log[#log + 1] = name .. ":scope.transition." .. target
    return true
  end
  function scope:track_socket(socket)
    assert(not self.tracked[socket])
    self.tracked[socket] = true
    self.track_count = self.track_count + 1
    log[#log + 1] = name .. ":scope.track"
    return true
  end
  function scope:untrack_socket(socket)
    if self.tracked[socket] then
      self.tracked[socket] = nil
      self.untrack_count = self.untrack_count + 1
      log[#log + 1] = name .. ":scope.untrack"
    end
    return true
  end
  function scope:bind_verified_board(value, proof, socket, endpoint)
    assert(value == board_id and proof == name .. "-peer-proof")
    assert(self.tracked[socket] == true)
    assert(type(endpoint) == "table" and endpoint.board_id == board_id)
    self.verified_board_id = value
    self.verified_socket = socket
    self.verified_endpoint = endpoint
    return true
  end
  function scope:bind_transport(session_binding, socket_marker)
    self.session_binding = session_binding
    self.socket_marker = socket_marker
    self.transport_generation = self.transport_generation + 1
    return true
  end
  function scope:capture_transport_marker()
    return {
      context_incarnation = parent_id .. ":1",
      actor_generation = self.actor_generation,
      transport_generation = self.transport_generation,
      session_binding = self.session_binding,
      socket_marker = self.socket_marker,
    }
  end
  function scope:replace_session(session)
    self.session = session
    return true
  end
  function scope:prepare_hello(proposal)
    log[#log + 1] = name .. ":scope.hello.commit"
    local body = '{"type":"hello.request","owner":"' .. name .. '"}'
    self.capsule_generation = tostring(
      tonumber(self.capsule_generation or "0") + 1)
    self.capsule_digest = sha256.hex(name .. self.capsule_generation)
    return {
      kind = "HELLO_COMMITTED",
      board_id = board_id,
      parent_id = parent_id,
      capsule_generation = self.capsule_generation,
      capsule_digest = self.capsule_digest,
      hello_kind = "application",
      protocol_minor = 1,
      pairing_credential_id = board_id,
      message_id = proposal.message_id,
      sent_at_ms = proposal.sent_at_ms,
      sequence = "1",
      epoch = "1",
      session_binding = proposal.session_nonce,
      socket_marker = proposal.socket_marker,
      transport_generation = proposal.transport_generation,
      request_digest = sha256.hex(body),
      exact_request = body,
    }
  end
  function scope:handshake_write_allowed(marker)
    self.handshake_gates = self.handshake_gates + 1
    self.handshake_marker = marker
    log[#log + 1] = name .. ":scope.hello.gate"
    return marker.capsule_generation == self.capsule_generation
        and marker.capsule_digest == self.capsule_digest
        and self.verified_socket ~= nil
        and marker.tls_leaf_sha256 == self.verified_endpoint.tls_leaf_sha256
  end
  function scope:application_write_allowed(marker)
    assert(self.attempt_uncertain)
    self.application_gates = self.application_gates + 1
    self.application_marker = marker
    log[#log + 1] = name .. ":scope.application.gate"
    return marker.session_binding == self.session_binding
  end
  function scope:board_authenticated(evidence)
    self.auth_evidence = evidence
    log[#log + 1] = name .. ":scope.auth.commit"
    self.phase_name = "AWAITING_SNAPSHOT"
    return true
  end
  function scope:snapshot_applied(evidence)
    self.snapshot_evidence = evidence
    log[#log + 1] = name .. ":scope.snapshot.commit"
    self.phase_name = "READY"
    return true
  end
  function scope:checkpoint_result(intent_id, evidence)
    self.result_intent_id = intent_id
    self.result_evidence = evidence
    log[#log + 1] = name .. ":scope.result.commit"
    local marker = assert(self.application_marker)
    return {
      kind = "RESULT_COMMITTED_CLOSE_REQUIRED",
      board_id = board_id, parent_id = parent_id,
      session_binding = marker.session_binding,
      socket_marker = marker.socket_marker,
      transport_generation = marker.transport_generation,
      message_id = evidence.message_id,
      intent_id = intent_id,
      record_id = PARENT_A,
      attempt_generation = marker.attempt_generation,
      request_digest = marker.request_digest,
    }
  end
  function scope:checkpoint_transport_closed(intent_id, evidence)
    self.close_intent_id = intent_id
    self.close_evidence = evidence
    log[#log + 1] = name .. ":scope.close.commit"
    return true
  end
  return scope
end

local function fixture(options)
  options = options or {}
  local name = options.name or "A"
  local parent_id = options.parent_id or PARENT_A
  local board_id = options.board_id or BOARD_A
  local log = options.log or {}
  local thread = fake_thread(name, log)
  local socket = fake_socket(name)
  local connector = {calls = 0}
  function connector:connect(candidate, expected_board_id)
    self.calls = self.calls + 1
    log[#log + 1] = name .. ":connector.connect"
    assert(candidate.board_id == board_id and expected_board_id == board_id)
    if options.slow_connect then coroutine.yield("slow-connect") end
    return socket, name .. "-peer-proof", {tls_leaf_sha256 = string.rep("a", 64)}
  end
  local limiter = options.limiter
  local limiter_state = options.limiter_state
  if limiter == nil then limiter, limiter_state = fake_limiter() end
  local now = options.now or {value = 1000}
  local protocol = fake_protocol(name, board_id)
  local posted = {}
  local transport
  local function post_transport_event(routed_parent, marker, kind, payload)
    assert(routed_parent == parent_id)
    log[#log + 1] = name .. ":owner.post." .. kind
    posted[#posted + 1] = {marker = marker, kind = kind, payload = payload}
    return true
  end
  transport = assert(board_transport_adapter.new({
    parent = {id = parent_id, thread = thread},
    board_id = board_id,
    wire = options.wire or fake_wire(log),
    connector = connector,
    protocol = protocol,
    post_transport_event = post_transport_event,
    handshake_limiter = limiter,
    handshake_limiter_state = limiter_state,
    maximum_concurrent_handshakes = options.maximum_handshakes or 2,
    max_frame_bytes = 65536,
    max_candidates = options.max_candidates or 3,
    candidate_ttl_ms = options.candidate_ttl_ms or 60000,
    read_timeout = 5,
    now_ms = function() return now.value end,
  }))
  local scope = fake_scope(name, parent_id, board_id, log)
  local value = {
    name = name,
    log = log,
    thread = thread,
    socket = socket,
    connector = connector,
    limiter = limiter,
    limiter_state = limiter_state,
    now = now,
    protocol = protocol,
    posted = posted,
    transport = transport,
    scope = scope,
  }
  function value.candidate(_value, port)
    return {board_id = board_id, host = "192.0.2." .. tostring(port % 255), port = port}
  end
  function value:connect(port)
    assert(self.transport:start(self.scope))
    assert(self.transport:observe_candidate(self.scope, self:candidate(port or 51837)))
    return self.transport._transport_marker
  end
  function value:dispatch_one()
    local event = table.remove(self.posted, 1)
    assert(event, "actor event missing")
    return self.transport:handle_event(
      self.scope, event.kind, event.payload, event.marker)
  end
  return value
end

local function application_marker(value, body)
  local marker = {}
  for key, item in pairs(value.transport._transport_marker) do marker[key] = item end
  marker.verified_board_id = value.scope.verified_board_id
  marker.capsule_generation = value.scope.capsule_generation
  marker.capsule_digest = value.scope.capsule_digest
  marker.intent_id = PARENT_B
  marker.attempt_proof_digest = string.rep("a", 64)
  marker.attempt_generation = "1"
  marker.request_digest = sha256.hex(body)
  marker.operation_hash = string.rep("A", 43)
  marker.message_id = PARENT_B
  marker.sequence = "4"
  marker.epoch = "1"
  return marker
end

test("current actor scope fails closed before handshake side effects", function()
  local value = fixture()
  value.scope.prepare_hello = nil
  value.scope.handshake_write_allowed = nil
  assert(value.transport:start(value.scope))
  local connected, err = value.transport:observe_candidate(
    value.scope, value:candidate(51837))
  assert(connected == nil)
  equal(err, "handshake_prepare_authority_unavailable")
  equal(value.limiter_state.acquires, 0)
  equal(value.connector.calls, 0)
  equal(value.scope.track_count, 0)
  equal(value.thread.registrations, 0)
end)

test("candidate cache is instance-local, bounded, copied, and ttl-pruned", function()
  local now = {value = 1000}
  local value = fixture({now = now, max_candidates = 2, candidate_ttl_ms = 1000})
  value:connect(51001)
  local second = value:candidate(51002)
  assert(value.transport:observe_candidate(value.scope, second))
  second.host = "caller-mutated"
  assert(value.transport:observe_candidate(value.scope, value:candidate(51003)))
  equal(#value.transport._candidate_order, 2)
  assert(value.transport._candidates["192.0.2.2:51002"] ~= nil)
  assert(value.transport._candidates["192.0.2.3:51003"] ~= nil)
  equal(value.transport._candidates["192.0.2.2:51002"].value.host, "192.0.2.2")
  now.value = 2001
  assert(value.transport:observe_candidate(value.scope, value:candidate(51004)))
  equal(#value.transport._candidate_order, 1)
  assert(value.transport._candidates["192.0.2.4:51004"] ~= nil)
end)

test("pipeline diagnostics separate read wait, classification and commit without changing delivery", function()
  local config, metrics = require "config", require "runtime_metrics"
  local previous, original = config.failure_diagnostics, metrics.pipeline
  config.failure_diagnostics = true
  local value = fixture()
  value:connect(51837)
  local observed = {}
  metrics.pipeline = function(owner, phase, duration, bytes)
    assert(owner == value.transport)
    observed[phase] = {duration=duration, bytes=bytes}
  end
  local read, classify, authenticate = value.transport._wire.receive_body,
    value.protocol.classify_frame, value.scope.board_authenticated
  function value.transport._wire.receive_body(...)
    value.now.value = value.now.value + 7400
    return read(...)
  end
  function value.protocol.classify_frame(...)
    value.now.value = value.now.value + 15
    return classify(...)
  end
  function value.scope.board_authenticated(...)
    value.now.value = value.now.value + 20
    return authenticate(...)
  end
  value.socket.frames[1] = {
    frame={kind="BOARD_AUTHENTICATED", payload=authentication_payload("{}", "1")}, raw="{}",
  }
  value.thread:fire(value.socket)
  assert(value:dispatch_one())
  equal(observed[1].duration, 7400)
  equal(observed[1].bytes, 2)
  equal(observed[2].duration, 15)
  equal(observed[3].duration, 20)
  equal(value.socket.closes, 0)
  assert(value.thread.callbacks[value.socket])
  metrics.pipeline, config.failure_diagnostics = original, previous
end)

test("socket callback is one-shot and actor commit precedes rearm", function()
  local value = fixture()
  value:connect(51837)
  local receive_body = value.transport._wire.receive_body
  function value.transport._wire.receive_body(socket, maximum)
    -- A timeout-zero read can duplicate partial TLS data in cosock's error
    -- transform. Normal readiness must retain the bounded receive budget.
    equal(socket.timeout, 5)
    return receive_body(socket, maximum)
  end
  equal(value.scope.track_count, 1)
  equal(value.thread.registrations, 1)
  local hello_gate = index_of(value.log, "A:scope.hello.gate")
  assert(index_of(value.log, "A:scope.hello.commit")
      < index_of(value.log, "A:connector.connect"))
  equal(value.log[hello_gate + 1], "A:wire.send.hello")

  local source = authentication_payload("{}", "1")
  value.socket.frames[1] = {
    frame = {kind = "BOARD_AUTHENTICATED", payload = source}, raw = "{}",
  }
  value.thread:fire(value.socket)
  source.hello_request_digest = string.rep("f", 64)
  equal(value.socket.receives, 1)
  equal(value.thread.registrations, 1)
  assert(value.scope.auth_evidence == nil)
  local unregister = index_of(value.log, "A:thread.unregister")
  local receive = index_of(value.log, "A:wire.receive_body", unregister)
  local post = index_of(value.log, "A:owner.post.BOARD_AUTHENTICATED", receive)
  assert(unregister < receive and receive < post)

  assert(value:dispatch_one())
  equal(value.scope.auth_evidence.hello_request_digest,
    sha256.hex("hello-request"))
  local commit = index_of(value.log, "A:scope.auth.commit", post)
  local rearm = index_of(value.log, "A:thread.register", commit + 1)
  assert(commit < rearm)
  equal(value.thread.registrations, 2)
  equal(value.socket.receives, 1)
end)

test("silent socket readiness expires through its bound actor event", function()
  local value = fixture()
  value:connect(51837)
  equal(#value.thread.timers, 1)
  local timer = value.thread.timers[1]
  equal(timer.seconds, 5)
  value.now.value = value.now.value + 5000
  timer.callback()
  equal(value.socket.receives, 1)
  equal(value.socket.timeouts[1], 0)
  equal(value.socket.timeout, 5)
  equal(value.socket.closes, 0)
  equal(#value.posted, 1)
  equal(value.posted[1].kind, "TRANSPORT_FAILED")
  equal(value.posted[1].payload.reason, "transport_inbound_timeout")
  local ok, err = value:dispatch_one()
  equal(ok, nil)
  equal(err, "transport_inbound_timeout")
  equal(value.socket.closes, 1)
  equal(value.scope.untrack_count, 1)
  timer.callback()
  equal(#value.posted, 0)
end)

test("received frame reuses its idle deadline and stale timer cannot close rearmed reader", function()
  local first = fixture()
  local second = fixture({name = "B", parent_id = PARENT_B, board_id = BOARD_B})
  first:connect(51837)
  second:connect(51838)
  local old = first.thread.timers[1]
  first.socket.frames[1] = {
    frame = {kind = "BOARD_AUTHENTICATED", payload = authentication_payload("{}", "1")}, raw = "{}",
  }
  first.now.value = 2000
  first.thread:fire(first.socket)
  equal(old.cancelled, nil)
  equal(second.thread.timers[1].cancelled, nil)
  assert(first:dispatch_one())
  equal(#first.thread.timers, 1)
  first.now.value = 6000
  old.callback()
  equal(#first.thread.timers, 2)
  equal(first.thread.timers[2].seconds, 1)
  old.callback()
  equal(#first.posted, 0)
  equal(first.socket.closes, 0)
  assert(first.transport:stop(first.scope))
  equal(first.thread.timers[2].cancelled, true)
  first.thread.timers[2].callback()
  equal(#first.posted, 0)
  equal(second.socket.closes, 0)
end)

test("one hundred frames copy evidence only at ownership boundaries and reuse one timer", function()
  local value = fixture(); value:connect()
  local copies, applied = 0, 0
  local snapshot = canonical.snapshot
  canonical.snapshot = function(item, limits)
    if limits == value.transport._copy_limits and type(item) == "table"
        and item.message_type == "ranging.sample" then copies = copies + 1 end
    return snapshot(item, limits)
  end
  function value.scope.telemetry_applied(_scope, evidence)
    applied = applied + 1
    equal(evidence.payload.distanceMm, applied)
    return true
  end
  local ok, err = pcall(function()
    for n = 1, 100 do
      local body = {distanceMm = n}
      local evidence = {message_type = "ranging.sample", message_id = PARENT_A,
        epoch = "1", sequence = tostring(n), sent_at_ms = "1000", payload = body,
        payload_encoding = assert(canonical.encode(body))}
      value.socket.frames[1] = {frame = {kind = "TELEMETRY_RECEIVED", payload = evidence}, raw = "{}"}
      value.now.value = value.now.value + 1
      value.thread:fire(value.socket)
      body.distanceMm = -1 -- The classifier's external object no longer owns queued data.
      assert(value:dispatch_one())
    end
    equal(applied, 100); equal(copies, 200)
    equal(#value.thread.timers, 1); equal(value.thread.timers[1].cancelled, nil)
    equal(value.thread.registrations, 101); equal(value.thread.unregisters, 100)
  end)
  canonical.snapshot = snapshot
  assert(ok, err)
end)

test("protocol-owned telemetry skips transport digest and snapshots marker once", function()
  local value = fixture(); value:connect()
  local body = {distanceMm = 9}
  local evidence = {message_type = "ranging.sample", message_id = PARENT_A,
    epoch = "1", sequence = "1", sent_at_ms = "1000", payload = body,
    payload_encoding = assert(canonical.encode(body))}
  function value.protocol.classify_frame() return "TELEMETRY_RECEIVED", evidence, true end
  local digest, digest_calls = canonical.digest, 0
  canonical.digest = function(item, ...)
    if type(item) == "table" then digest_calls = digest_calls + 1 end
    return digest(item, ...)
  end
  local snapshots, snapshot = 0, canonical.snapshot
  canonical.snapshot = function(item, limits)
    if limits == value.transport._copy_limits and type(item) == "table"
        and item.context_incarnation then snapshots = snapshots + 1 end
    return snapshot(item, limits)
  end
  function value.scope.telemetry_applied(_, queued)
    equal(queued.payload.distanceMm, 9)
    return true
  end
  local ok, err = pcall(function()
    value.socket.frames[1] = {frame = {}, raw = "{}"}
    value.thread:fire(value.socket)
    equal(value.posted[1].kind, "TELEMETRY_RECEIVED")
    equal(snapshots, 1); equal(digest_calls, 0)
    body.distanceMm = -1
    assert(value:dispatch_one())
  end)
  canonical.digest = digest
  canonical.snapshot = snapshot
  assert(ok, err)
end)

test("telemetry carries local receive time across actor queue delay", function()
  local value = fixture(); value:connect()
  local payload = {distanceMm = 1250}
  local evidence = {message_type = "ranging.sample", message_id = PARENT_A,
    epoch = "1", sequence = "1", sent_at_ms = "5000", payload = payload,
    payload_encoding = assert(canonical.encode(payload))}
  function value.scope.telemetry_applied(_, queued, received_at_ms)
    equal(queued.sent_at_ms, "5000")
    equal(received_at_ms, 2000)
    equal(value.now.value, 8000)
    return true
  end
  value.socket.frames[1] = {frame = {kind = "TELEMETRY_RECEIVED", payload = evidence}, raw = "{}"}
  value.now.value = 2000
  value.thread:fire(value.socket)
  value.now.value = 8000
  assert(value:dispatch_one())
  equal(value.socket.closes, 0)
end)

test("deadline firing during actor work rearms only after commit", function()
  local value = fixture(); value:connect()
  local timer = value.thread.timers[1]
  value.socket.frames[1] = {
    frame = {kind = "BOARD_AUTHENTICATED", payload = authentication_payload("{}", "1")}, raw = "{}",
  }
  value.thread:fire(value.socket)
  value.now.value = 6000; timer.callback()
  equal(#value.posted, 1); equal(value.thread.registrations, 1)
  equal(value.socket.closes, 0)
  assert(value:dispatch_one())
  equal(#value.thread.timers, 2); equal(value.thread.timers[2].seconds, 5)
  timer.callback(); equal(#value.posted, 0)
  value.now.value = nil
  value.thread.timers[2].callback()
  equal(value.socket.closes, 1)
end)

test("rotation sends retain separate gates exact bytes and ambiguous-write cleanup", function()
  for _, kind in ipairs({"controller_rotation", "tls_identity_rotation"}) do
    local value = fixture(); value:connect()
    local submit = value.transport["submit_" .. kind .. "_exact"]
    local body = "{}"
    local marker = application_marker(value, body)
    local sends = #value.socket.sends
    local gate = kind .. "_write_allowed"
    value.scope[gate] = function() return "truthy-but-not-authorized" end
    local ok, err = submit(value.transport, value.scope, body, marker)
    assert(not ok); equal(err, kind .. "_write_not_allowed")
    equal(#value.socket.sends, sends)
    value.scope[gate] = function() error("unavailable") end
    ok, err = submit(value.transport, value.scope, body, marker)
    assert(not ok); equal(err, kind .. "_write_gate_failed")
    equal(#value.socket.sends, sends)
    value.scope[gate] = function(_, checked)
      equal(checked.request_digest, sha256.hex(body)); return true
    end
    assert(submit(value.transport, value.scope, body, marker))
    equal(value.socket.sends[sends + 1], body)
    assert(not submit(value.transport, value.scope, "[]", marker))
    equal(#value.socket.sends, sends + 1)
    value.socket.application_send_result = false
    ok, err = submit(value.transport, value.scope, body, marker)
    assert(not ok); equal(err, kind .. "_write_ambiguous")
    equal(value.socket.closes, 1); equal(value.transport._writer_active, false)

    local proposal = value.transport["propose_" .. kind]
    local wrong_called = false
    local wrong = kind == "controller_rotation" and "tls_identity_rotation" or "controller_rotation"
    value.protocol["propose_" .. wrong] = function() wrong_called = true end
    assert(not proposal(value.transport, value.scope, "prepare"))
    assert(not wrong_called)
  end
end)

test("shared result validation keeps command and rotation stage contracts distinct", function()
  for kind, stages in pairs({RESULT_RECEIVED = {false},
      ROTATION_RESULT_RECEIVED = {"prepare", "prove", "commit"},
      TLS_ROTATION_RESULT_RECEIVED = {"stage", "probe", "activate", "finalize"}}) do
    local value = fixture(); value:connect()
    for _, stage in ipairs(stages) do
      local evidence = result_payload("{}")
      if stage then evidence.intent_id = nil; evidence.stage = stage end
      received_frames["{}"] = {kind = kind, payload = evidence}
      equal(value.transport:_classify_frame("{}"), kind)
      evidence.unexpected = true
      assert(not value.transport:_classify_frame("{}"))
      evidence.unexpected = nil
      evidence.result_payload_digest = sha256.hex("[]")
      assert(not value.transport:_classify_frame("{}"))
      evidence.result_payload_digest = sha256.hex("{}")
      if stage then
        evidence.stage = kind == "ROTATION_RESULT_RECEIVED" and "stage" or "prepare"
      else evidence.intent_id = "invalid" end
      assert(not value.transport:_classify_frame("{}"))
    end
  end
end)

test("heartbeat applies before reader rearm without closing the active transport", function()
  local value = fixture(); value:connect()
  local body = {boardRevision = "5", uptimeMs = "10000"}
  local applied = false
  function value.scope.heartbeat_applied()
    equal(value.socket.closes, 0); applied = true; return true
  end
  value.socket.frames[1] = {frame = {kind = "HEARTBEAT_RECEIVED", payload = {
    message_type = "heartbeat", message_id = PARENT_A, epoch = "1", sequence = "2",
    sent_at_ms = "1000", payload = body, payload_encoding = assert(canonical.encode(body)),
  }}, raw = "{}"}
  value.thread:fire(value.socket)
  local result = value:dispatch_one()
  assert(applied); equal(result, true)
  equal(value.socket.closes, 0)
  assert(value.thread.callbacks[value.socket])
  assert(value.transport._deadline_watch.handle ~= nil)
end)

test("read watchdog consumes a buffered frame when its readiness callback lost the race", function()
  local value = fixture()
  value:connect(51837)
  local late_readiness = value.thread.callbacks[value.socket]
  local timer = value.thread.timers[1]
  local receive = value.transport._wire.receive_body
  function value.transport._wire.receive_body(socket, maximum)
    equal(socket.timeout, 0, "watchdog probe must not wait beyond the read deadline")
    return receive(socket, maximum)
  end
  value.socket.frames[1] = {
    frame = {kind = "BOARD_AUTHENTICATED", payload = authentication_payload("{}", "1")}, raw = "{}",
  }
  -- The SDK select result can contain both the socket and its deadline timer.
  -- Handle the timer first while the valid frame is already available.
  value.now.value = value.now.value + 5000
  timer.callback()
  equal(value.posted[1].kind, "BOARD_AUTHENTICATED")
  equal(value.socket.timeout, 5)
  equal(value.socket.timeouts[1], 0)
  equal(value.socket.timeouts[2], 5)
  late_readiness()
  equal(#value.posted, 1, "consumed reader cannot post another event before actor commit")
  equal(value.socket.closes, 0)
  assert(value:dispatch_one())
  equal(value.socket.closes, 0)
  assert(value.thread.callbacks[value.socket])
  local replacement = value.thread.callbacks[value.socket]
  late_readiness()
  equal(value.thread.callbacks[value.socket], replacement)
  equal(value.socket.closes, 0, "late readiness must not close the rearmed socket")
  timer.callback()
  equal(#value.posted, 0)
end)

test("watchdog probe cannot admit malformed data or extend an application deadline", function()
  local value = fixture()
  value:connect(51837)
  value.socket.frames[1] = {frame = {}, raw = "{}"}
  value.now.value = value.now.value + 5000
  value.thread.timers[1].callback()
  equal(value.posted[1].kind, "TRANSPORT_FAILED")
  equal(value.socket.timeout, 5)
  assert(not value:dispatch_one())
  equal(value.socket.closes, 1)

  local pending = fixture()
  pending:connect(51837)
  local proposal = assert(pending.transport:propose_request(pending.scope, {
    intent_id = PARENT_B, record_id = PARENT_A, operation = "threshold.set",
  }))
  pending.now.value = tonumber(proposal.expires_at_ms)
  pending.socket.frames[1] = {
    frame = {kind = "RESULT_RECEIVED", payload = result_payload("{}")}, raw = "{}",
  }
  pending.thread.timers[#pending.thread.timers].callback()
  equal(pending.posted[1].kind, "TRANSPORT_FAILED")
  equal(pending.socket.receives, 0, "expired request must not probe late data")
  assert(not pending:dispatch_one())
  equal(pending.socket.closes, 1)
end)

test("a queued deadline remains harmless when SDK cancellation raises", function()
  local value = fixture()
  value:connect(51837)
  local timer = value.thread.timers[1]
  function value.thread.cancel_timer() error("timer already dispatched") end
  value.socket.frames[1] = {
    frame = {kind = "BOARD_AUTHENTICATED", payload = authentication_payload("{}", "1")}, raw = "{}",
  }
  value.thread:fire(value.socket)
  assert(value:dispatch_one())
  assert(value.transport:propose_request(value.scope, {
    intent_id = PARENT_B, record_id = PARENT_A, operation = "threshold.set",
  }))
  timer.callback()
  equal(#value.posted, 0)
  equal(value.socket.closes, 0)
end)

test("slow board callback does not block another board actor", function()
  local log = {}
  local limiter, limiter_state = fake_limiter()
  local shared_wire = fake_wire(log)
  local first = fixture({
    name = "A", parent_id = PARENT_A, board_id = BOARD_A,
    log = log, limiter = limiter, limiter_state = limiter_state, wire = shared_wire,
  })
  local second = fixture({
    name = "B", parent_id = PARENT_B, board_id = BOARD_B,
    log = log, limiter = limiter, limiter_state = limiter_state, wire = shared_wire,
  })
  first:connect(51837)
  second:connect(51838)
  local first_raw = '{"owner":"A"}'
  local second_raw = '{"owner":"B"}'
  first.socket.frames[1] = {
    frame = {kind = "BOARD_AUTHENTICATED",
      payload = authentication_payload(first_raw)}, raw = first_raw,
  }
  second.socket.frames[1] = {
    frame = {kind = "BOARD_AUTHENTICATED",
      payload = authentication_payload(second_raw)}, raw = second_raw,
  }
  first.socket.slow_receive = true
  local slow = coroutine.create(function() first.thread:fire(first.socket) end)
  local ok, yielded = coroutine.resume(slow)
  assert(ok and yielded == "slow-receive")

  second.thread:fire(second.socket)
  assert(second:dispatch_one())
  equal(second.scope.auth_evidence.exact_hello_result, second_raw)
  assert(first.scope.auth_evidence == nil)
  assert(first.socket ~= second.socket)
  assert(first.transport._transport_marker.session_binding ~= nil)
  assert(second.transport._transport_marker.session_binding ~= nil)

  assert(coroutine.resume(slow))
  assert(first:dispatch_one())
  equal(first.scope.auth_evidence.exact_hello_result, first_raw)
end)

test("shared handshake limiter bounds concurrent board connects", function()
  local log = {}
  local limiter, limiter_state = fake_limiter()
  local first = fixture({
    name = "A", parent_id = PARENT_A, board_id = BOARD_A, log = log,
    limiter = limiter, limiter_state = limiter_state,
    maximum_handshakes = 1, slow_connect = true,
  })
  local second = fixture({
    name = "B", parent_id = PARENT_B, board_id = BOARD_B, log = log,
    limiter = limiter, limiter_state = limiter_state,
    maximum_handshakes = 1,
  })
  assert(first.transport:start(first.scope))
  assert(second.transport:start(second.scope))
  local slow = coroutine.create(function()
    return first.transport:observe_candidate(first.scope, first:candidate(51837))
  end)
  local ok, yielded = coroutine.resume(slow)
  assert(ok and yielded == "slow-connect")
  equal(limiter_state.active, 1)
  local connected, err = second.transport:observe_candidate(
    second.scope, second:candidate(51838))
  assert(connected == nil)
  equal(err, "tls_handshake_capacity_reached")
  equal(second.connector.calls, 0)
  assert(coroutine.resume(slow))
  equal(limiter_state.active, 0)
  equal(limiter_state.maximum_observed, 1)
  equal(limiter_state.acquires, 2)
  equal(limiter_state.releases, 1)
end)

test("capsule exact body has one generation-gated writer", function()
  local value = fixture()
  value:connect(51837)
  local logical = {
    intent_id = PARENT_B,
    record_id = PARENT_A,
    operation = "registration.decision",
  }
  local proposal = assert(value.transport:propose_request(value.scope, logical))
  equal(proposal.kind, "REQUEST_PROPOSAL")
  assert(proposal.sequence == nil and proposal.epoch == nil
    and proposal.operation_hash == nil and proposal.exact_request == nil)
  local capsule_exact = '{"type":"registration.decision"}'
  local marker = application_marker(value, capsule_exact)
  value.socket.yield_application_write = true
  local writer = coroutine.create(function()
    return value.transport:submit_exact(value.scope, capsule_exact, marker)
  end)
  local ok, yielded = coroutine.resume(writer)
  assert(ok and yielded == "slow-write")
  local second, second_err = value.transport:submit_exact(
    value.scope, capsule_exact, marker)
  assert(second == nil)
  equal(second_err, "transport_writer_busy")
  equal(value.scope.application_gates, 1)
  assert(coroutine.resume(writer))
  equal(value.socket.sends[#value.socket.sends], capsule_exact)
  local gate = index_of(value.log, "A:scope.application.gate")
  equal(value.log[gate + 1], "A:wire.send.application")
  assert(value.scope.attempt_uncertain)
end)

test("request preparation replaces idle timeout with one absolute request deadline", function()
  local value = fixture()
  value:connect(51837)
  local idle = value.thread.timers[1]
  local proposal = assert(value.transport:propose_request(value.scope, {
    intent_id = PARENT_B, record_id = PARENT_A, operation = "threshold.set",
  }))
  equal(idle.cancelled, true)
  equal(value.thread.timers[#value.thread.timers].seconds, 30)
  -- The old watchdog may already be queued while a durable actor write yields.
  idle.callback()
  equal(#value.posted, 0)
  equal(value.socket.closes, 0)
  value.now.value = tonumber(proposal.expires_at_ms) - 1
  received_frames["{}"] = {kind = "RESULT_RECEIVED", payload = result_payload("{}")}
  local kind = value.transport:_classify_frame("{}")
  equal(kind, "RESULT_RECEIVED")
  value.now.value = tonumber(proposal.expires_at_ms)
  local late, _, err = value.transport:_classify_frame("{}")
  assert(late == nil); equal(err, "transport_inbound_timeout")
  assert(value.transport:close_socket(value.scope, value.socket))
  equal(value.transport._deadline, nil)
end)

test("known transport failure cannot be promoted into a new uncertain attempt", function()
  local value = fixture()
  value:connect(51837)
  value.now.value = value.now.value + 5000
  value.thread.timers[1].callback()
  local proposed, err = value.transport:propose_request(value.scope, {
    intent_id = PARENT_B, record_id = PARENT_A, operation = "threshold.set",
  })
  assert(proposed == nil); equal(err, "transport_event_pending")
  equal(value.scope.application_gates, 0)
  equal(#value.socket.sends, 1) -- only Hello was sent
end)

test("partial application write closes without clearing durable uncertainty", function()
  local value = fixture()
  value:connect(51837)
  local exact = '{"type":"registration.decision"}'
  local marker = application_marker(value, exact)
  value.socket.application_send_result = false
  value.socket.application_send_error = "short_write"
  local sent, err = value.transport:submit_exact(value.scope, exact, marker)
  assert(sent == nil)
  equal(err, "short_write")
  equal(value.socket.closes, 1)
  equal(value.scope.untrack_count, 1)
  equal(value.scope.application_gates, 1)
  equal(value.socket.sends[#value.socket.sends], exact)
  assert(value.scope.attempt_uncertain)
end)

test("result commit closes exact socket before separately checkpointing close", function()
  local value = fixture()
  value:connect(51837)
  local exact_request = '{"type":"registration.decision"}'
  assert(value.transport:submit_exact(
    value.scope, exact_request, application_marker(value, exact_request)))
  value.socket.frames[1] = {
    frame = {
      kind = "RESULT_RECEIVED",
      payload = result_payload('{"type":"registration.result"}'),
    },
    raw = "{}",
  }
  value.thread:fire(value.socket)
  assert(value:dispatch_one())
  equal(value.scope.result_intent_id, PARENT_B)
  assert(value.scope.result_evidence.intent_id == nil)
  local commit = index_of(value.log, "A:scope.result.commit")
  local close = index_of(value.log, "A:scope.untrack", commit)
  local posted = index_of(value.log, "A:owner.post.TRANSPORT_CLOSED", close)
  assert(commit < close and close < posted)
  equal(value.socket.closed, true)
  equal(value.thread.registrations, 1)
  assert(value:dispatch_one())
  assert(value.scope.close_evidence.close_event_digest)
end)

test("classifier keeps exact evidence under 4 KiB and snapshots decoded", function()
  local value = fixture()
  value:connect(51837)

  -- The largest fixed hello-result envelope is 1,044 bytes.
  local exact_hello = sized_wire(1044)
  value.socket.frames[1] = {
    frame = {kind = "BOARD_AUTHENTICATED",
      payload = authentication_payload(exact_hello)}, raw = exact_hello,
  }
  value.thread:fire(value.socket)
  equal(#value.posted[1].payload.exact_hello_result, 1044)
  assert_actor_string_bound(value.posted[1].payload)
  assert(value:dispatch_one())

  -- The 2.1 maximum snapshot wire is 6,304 bytes/175 nodes.  The actor event
  -- carries a bounded decoded tree plus canonical digest, never that raw body.
  local registrations = {}
  local receipts = {}
  for index = 1, 8 do
    registrations[index] = {
      recordId = string.format("%08d-0000-4000-8000-000000000000", index),
      registrationId = string.rep("R", 22), deviceId = string.rep("D", 22),
      fingerprint = string.rep("F", 43), alias = string.rep("a", 64),
      aliasValidated = true, state = "approved", statusGeneration = "1",
      credentialGeneration = "1", boardRevision = "1", policyRevision = "1",
      thresholdMm = 30000, updatedAtMs = "1",
    }
    receipts[index] = {
      operationType = "registration.decision",
      operationId = string.format("%08d-0000-4000-8000-000000000100", index),
      disposition = "notApplied",
    }
  end
  local decoded_snapshot = {
    type = "snapshot",
    payload = {
      boardRevision = "1", policyRevision = "1",
      registrations = registrations, revocationTombstones = {},
      receiptEpoch = "1", receiptGeneration = "1", intentReceipts = receipts,
    },
  }
  local exact_snapshot = sized_wire(6304)
  value.socket.frames[1] = {
    frame = {
      kind = "SNAPSHOT_RECEIVED",
      payload = {
        snapshot = decoded_snapshot,
        snapshot_envelope_digest = assert(canonical.digest(decoded_snapshot)),
      },
    },
    raw = exact_snapshot,
  }
  value.thread:fire(value.socket)
  local snapshot_event = value.posted[1]
  assert(type(snapshot_event.payload.snapshot) == "table")
  assert(snapshot_event.payload.exact_snapshot == nil)
  assert(snapshot_event.payload.raw_body == nil)
  assert_actor_string_bound(snapshot_event.payload)
  assert(value:dispatch_one())

  -- Schema maxima are 816 bytes for registration.result and 777 for
  -- threshold.result, so exact application evidence remains a single string.
  local exact_result = sized_wire(816)
  local exact_request = '{"type":"registration.decision"}'
  assert(value.transport:submit_exact(
    value.scope, exact_request, application_marker(value, exact_request)))
  value.socket.frames[1] = {
    frame = {kind = "RESULT_RECEIVED", payload = result_payload(exact_result)},
    raw = exact_result,
  }
  value.thread:fire(value.socket)
  equal(#value.posted[1].payload.exact_result, 816)
  assert_actor_string_bound(value.posted[1].payload)
  assert(value:dispatch_one())
  assert(value:dispatch_one())
end)

test("stale callback leaves the replacement reader intact and never receives or posts", function()
  local value = fixture()
  value:connect(51837)
  local first_callback = value.thread.callback_history[value.socket][1]
  value.socket.frames[1] = {
    frame = {kind = "BOARD_AUTHENTICATED",
      payload = authentication_payload("{}")}, raw = "{}",
  }
  first_callback()
  assert(value:dispatch_one())
  equal(value.thread.registrations, 2)
  local receives = value.socket.receives
  local posts = #value.posted
  local replacement = value.thread.callbacks[value.socket]
  local unregisters = value.thread.unregisters
  first_callback()
  equal(value.socket.receives, receives)
  equal(#value.posted, posts)
  equal(value.socket.closes, 0)
  equal(value.thread.unregisters, unregisters)
  equal(value.thread.callbacks[value.socket], replacement)
  assert(value.transport:stop(value.scope))
  assert(value.transport:stop(value.scope))
  equal(value.scope.untrack_count, 1)
  equal(value.socket.closes, 1)
end)

test("Hello preparation time is local metadata and never changes classifier or wire input", function()
  local value = fixture()
  local gate = value.scope.handshake_write_allowed
  function value.scope:handshake_write_allowed(marker)
    local result = gate(self, marker)
    value.now.value = value.now.value + 10000
    return result
  end
  value:connect()
  equal(value.scope.session.clock_shift_ms, 10000)
  assert(value.transport._session.clock_shift_ms == nil)
  local other = fixture({name = "other", parent_id = PARENT_B, board_id = BOARD_B})
  other:connect()
  equal(other.scope.session.clock_shift_ms, 0)
end)

test("Hello that expires at its final gate is closed before sending", function()
  local value = fixture()
  local gate = value.scope.handshake_write_allowed
  function value.scope:handshake_write_allowed(marker)
    local result = gate(self, marker)
    value.now.value = value.now.value + 30001
    return result
  end
  assert(value.transport:start(value.scope))
  local connected, err = value.transport:observe_candidate(value.scope, value:candidate(51837))
  assert(connected == nil)
  equal(err, "hello_send_expired")
  assert(value.socket.closed)
  for _, entry in ipairs(value.log) do assert(not entry:find("wire.send", 1, true)) end
end)

test("stop and close are idempotent and release the tracked socket once", function()
  local value = fixture()
  value:connect(51837)
  local socket = value.socket
  assert(value.transport:stop(value.scope))
  assert(value.transport:stop(value.scope))
  assert(value.transport:close_socket(value.scope, socket))
  assert(value.transport:close_socket(value.scope, socket))
  equal(socket.closes, 1)
  equal(value.scope.track_count, 1)
  equal(value.scope.untrack_count, 1)
  equal(value.thread.unregisters, 1)
end)

test("registration key is sent only after readiness and exact current session", function()
  local events = {}
  package.loaded["st.capabilities"] = setmetatable({}, {__index = function()
    return {passwordStatus = function(status) return status end}
  end})
  local value = fixture({board_id = "AAECAwQFBgcICQoLDA0ODw"})
  local parent = value.transport._parent
  parent.preferences = {registrationPassword = "test-password"}
  function parent.emit_event(_, event) events[#events + 1] = event end
  assert(not value.transport:sync_registration_configuration(value.scope))
  value:connect(51837)
  local before = #value.socket.sends
  assert(not value.transport:sync_registration_configuration(value.scope))
  equal(#value.socket.sends, before)
  value.scope.phase_name = "READY"
  equal(value.transport:sync_registration_configuration(value.scope), "pending")
  equal(#value.socket.sends, before + 1)
  assert(value.transport:_unregister_watch(value.socket))
  assert(value.transport:_arm_reader(value.scope))
  equal(value.thread.timers[#value.thread.timers].seconds, 20)
  value.now.value = value.now.value + 6000
  assert(value.transport:_unregister_watch(value.socket))
  assert(value.transport:_arm_reader(value.scope))
  equal(value.thread.timers[#value.thread.timers].seconds, 14)
  local body = value.socket.sends[#value.socket.sends]
  equal(#body, 58); equal(body:sub(1, 26), "RLE1AAECAwQFBgcICQoLDA0ODw")
  assert(not body:find("test-password", 1, true)); equal(events[#events], "syncing")
  -- A second snapshot before the ACK must keep durable intents paused.
  equal(value.transport:sync_registration_configuration(value.scope), "pending")
  equal(#value.socket.sends, before + 1)
  local applied = 0
  function value.scope.registration_configuration_applied(_) applied = applied + 1; return true end
  assert(not value.transport:_commit_event(value.scope, "REGISTRATION_CONFIGURED", {
    session_binding = "AQECAwQFBgcICQoLDA0ODw", configured = true,
  }))
  equal(applied, 0)
  assert(value.transport:_commit_event(value.scope, "REGISTRATION_CONFIGURED", {
    session_binding = "AAECAwQFBgcICQoLDA0ODw", configured = true,
  }))
  equal(applied, 0); equal(events[#events], "configured")
  local power = assert(value.transport._power_pending)
  equal(power, "RLP1AAECAwQFBgcICQoLDA0ODw" .. string.char(0, 0, 50, 0, 60))
  local kind, payload = value.transport:_classify_frame("RLQ1" .. power:sub(5) .. string.char(1))
  equal(kind, "WIFI_POWER_CONFIGURED")
  assert(value.transport:_commit_event(value.scope, kind, payload))
  equal(applied, 1)

  assert(value.transport:_unregister_watch(value.socket))
  assert(value.transport:_arm_reader(value.scope))
  equal(value.thread.timers[#value.thread.timers].seconds, 5)
  equal(value.transport:sync_registration_configuration(value.scope), "skipped")
  assert(not value.transport:_commit_event(value.scope, "REGISTRATION_CONFIGURED", {
    session_binding = "AAECAwQFBgcICQoLDA0ODw", configured = true,
  }))
  equal(applied, 1)
  value.transport._session.session_nonce = "AQECAwQFBgcICQoLDA0ODw"
  assert(not value.transport:sync_registration_configuration(value.scope))
end)

test("changed registration preference closes READY transport before any replacement key", function()
  local value = fixture()
  value:connect(51837)
  value.scope.phase_name = "READY"
  value.transport._registration_sent = value.transport._session.session_nonce
  value.transport._parent.preferences = {registrationPassword = "new-test-password"}
  local sends = #value.socket.sends
  local result, err = value.transport:refresh(value.scope)
  assert(not result); equal(err, "transport_refresh_requested")
  assert(value.socket.closed)
  equal(#value.socket.sends, sends)
  assert(value.transport._registration_sent == nil)
end)

test("registration ACK deadline rejects late bytes even before its timer callback runs", function()
  local value = fixture({board_id = "AAECAwQFBgcICQoLDA0ODw"})
  value:connect(51837)
  value.transport._registration_pending = value.transport._session.session_nonce
  value.transport._deadline = value.now.value
  local kind, _, err = value.transport:_classify_frame(
    "RLA1" .. value.transport._session.session_nonce .. string.char(1))
  assert(kind == nil); equal(err, "registration_configuration_timeout")
end)

test("batch extension is session bound and enabled only after exact ACK", function()
  local value = fixture({board_id="AAECAwQFBgcICQoLDA0ODw"})
  local enabled, applied = 0, 0
  function value.protocol.enable_ranging_batches(_self, session, continuous)
    equal(session, value.transport._session.session_nonce)
    assert(continuous); enabled = enabled + 1; return true
  end
  function value.scope.registration_configuration_applied(_self) applied = applied + 1; return true end
  value:connect(51837)
  assert(not value.transport:sync_ranging_batch(value.scope))
  value.scope.phase_name = "READY"
  local session = value.transport._session.session_nonce
  value.transport._power_applied = require("wifi_power_configuration").request(nil, session)
  equal(value.transport:sync_ranging_batch(value.scope), "pending")
  equal(value.socket.sends[#value.socket.sends], "RLT4" .. session)
  equal(enabled, 0)
  local writes = #value.socket.sends
  equal(value.transport:sync_ranging_batch(value.scope), "pending")
  equal(#value.socket.sends, writes)
  for _, reply in ipairs({"RLU1"..session..string.char(1), "RLU3"..session..string.char(1),
      "RLU4"..session, "RLU4"..session..string.char(0), "RLU4"..BOARD_B..string.char(1),
      "RLU4"..session..string.char(1, 0)}) do
    assert(not value.transport:_classify_frame(reply))
  end
  local kind, payload = value.transport:_classify_frame("RLU4"..session..string.char(1))
  equal(kind, "TELEMETRY_BATCH_CONFIGURED")
  assert(value.transport:_commit_event(value.scope, kind, payload))
  equal(enabled, 1); equal(applied, 1)
  assert(not value.transport:_classify_frame("RLU4"..session..string.char(1)))
  equal(value.transport:sync_ranging_batch(value.scope), "skipped")
  assert(value.transport:close_socket(value.scope))
  assert(value.transport._batch_applied == nil)
  assert(not value.transport._batch_disabled)
end)

test("only a committed v4 batch releases the matching frame", function()
  local value = fixture()
  value:connect(51837)
  local session = value.transport._session.session_nonce
  value.transport._batch_applied = session
  local evidence = {message_type="ranging.batch", sequence="18446744073709551615"}
  local writes = #value.socket.sends
  function value.scope.telemetry_applied() return nil, "rejected" end
  assert(not value.transport:_commit_event(value.scope, "TELEMETRY_RECEIVED", evidence))
  equal(#value.socket.sends, writes)
  function value.scope.telemetry_applied() return true end
  assert(value.transport:_commit_event(value.scope, "TELEMETRY_RECEIVED", evidence))
  equal(value.socket.sends[#value.socket.sends], "RLF4"..session..evidence.sequence)
  evidence.sequence = "27"
  assert(value.transport:_commit_event(value.scope, "TELEMETRY_RECEIVED", evidence))
  equal(value.socket.sends[#value.socket.sends], "RLF4"..session..string.rep("0",18).."27")
  value.socket.application_send_result = false
  local ok, err = value.transport:_commit_event(value.scope, "TELEMETRY_RECEIVED", evidence)
  assert(not ok); equal(err, "batch_ack_write_failed")
  value.transport._batch_version = 3
  writes = #value.socket.sends
  assert(value.transport:_commit_event(value.scope, "TELEMETRY_RECEIVED", evidence))
  equal(#value.socket.sends, writes)
end)

test("authenticated heartbeat drift follows both directions without learning a stalled path", function()
  for _, drift in ipairs({-1200, 800, 1200}) do
    local value = fixture()
    value:connect()
    local t, projected = value.transport, nil
    local initial = t._hello_shift_ms
    function value.scope.heartbeat_applied() return true end
    function value.scope.telemetry_applied(_, _, _, _, shift) projected = shift; return true end
    local function heartbeat(i, motion, wire)
      local tx = 100000 + 2000*i
      t._last_receive_ms = tx+wire
      assert(t:_commit_event(value.scope, "HEARTBEAT_RECEIVED", {
        message_type="heartbeat", sent_at_ms=tostring(tx-initial-motion),
      }))
    end
    for i = 1, 32400 do
      heartbeat(i, math.floor(i*drift/32400), i%13 == 0 and 1050 or 40)
    end
    for i = 32401, 32430 do heartbeat(i, drift, 1500) end
    assert(t:_commit_event(value.scope, "TELEMETRY_RECEIVED", {message_type="ranging.sample"}))
    assert(math.abs(projected-initial-drift) <= 2)
    equal(t._hello_shift_ms, initial)
    assert(t:close_socket(value.scope, value.socket))
    equal(t._drift, nil)
  end
end)

test("only the previous successful ACK on this v4 socket bounds a batch", function()
  local value = fixture()
  value:connect()
  local transport = value.transport
  local session = transport._session.session_nonce
  transport._batch_applied = session
  local seen = {}
  function value.scope.telemetry_applied(_, _, _, previous_ack)
    seen[#seen + 1] = previous_ack or false
    return "expired"
  end
  local function batch(seq, stamp)
    return transport:_commit_event(value.scope, "TELEMETRY_RECEIVED", {
      message_type="ranging.batch", sequence=tostring(seq), sent_at_ms=tostring(stamp),
    })
  end
  value.now.value = 1200
  assert(batch(1, 1000))
  value.now.value = 1540
  assert(batch(2, 1340))
  equal(seen[1], false)
  equal(seen[2], 1200)
  assert(batch(3, 800))
  assert(batch(4, 1000))
  equal(seen[3], false)
  equal(seen[4], false)
  value.now.value = 1890
  value.socket.application_send_result = false
  assert(not batch(5, 1690))
  equal(seen[5], 1540)
  equal(transport._last_batch_ack_ms, 1540)
  equal(transport._batch_sent_high_ms, 1340)
  transport._batch_version = 3
  assert(batch(6, 1900))
  equal(seen[6], false)
  assert(transport:close_socket(value.scope, value.socket))
  equal(transport._last_batch_ack_ms, nil)
  equal(transport._batch_sent_high_ms, nil)
end)

test("confirmed v4 keeps its socket and acknowledges late batches through a prolonged range gap", function()
  local value = fixture()
  value:connect()
  value.scope.phase_name = "READY"
  local session = value.transport._session.session_nonce
  function value.protocol.enable_ranging_batches() return true end
  function value.scope.registration_configuration_applied() return true end
  value.transport._power_applied = require("wifi_power_configuration").request(nil, session)
  equal(value.transport:sync_ranging_batch(value.scope), "pending")
  local kind, reply = value.transport:_classify_frame("RLU4"..session..string.char(1))
  assert(value.transport:_commit_event(value.scope, kind, reply))
  local outcome = "expired"
  function value.scope.telemetry_applied() return outcome end
  for i=1,32 do
    value.now.value = value.now.value + 1000
    if i == 32 then outcome = true end
    value.socket.frames[1] = {raw="{}", frame={kind="TELEMETRY_RECEIVED",
      payload={message_type="ranging.batch", sequence=tostring(i), sent_at_ms=tostring(value.now.value),
        payload={samples={{measuredAtMs=tostring(value.now.value - 10)}}}}}}
    value.thread:fire(value.socket)
    assert(value:dispatch_one())
    equal(value.socket.sends[#value.socket.sends], "RLF4"..session..string.format("%020d", i))
    assert(value.thread.callbacks[value.socket] and not value.socket.closed)
  end
  value.socket.frames[1] = {error="closed"}
  value.thread:fire(value.socket)
  assert(not value:dispatch_one())
  assert(value.socket.closed)
end)

test("live receipt acknowledgement echoes the exact session epoch and durable floor", function()
  local value = fixture({board_id="AAECAwQFBgcICQoLDA0ODw"})
  local applied = 0
  function value.scope.registration_configuration_applied() applied=applied+1; return true end
  value:connect(51837)
  value.scope.phase_name = "READY"
  local session = value.transport._session.session_nonce
  value.transport._batch_applied = session
  value.transport._power_applied = require("wifi_power_configuration").request(nil, session)
  equal(value.transport:sync_registration_configuration(value.scope, {epoch="9", generation="2"}), "pending")
  local body = value.socket.sends[#value.socket.sends]
  equal(body, "RLA3" .. session .. string.rep("0",19) .. "9" .. string.rep("0",19) .. "2")
  local reply = "RLK3" .. body:sub(5) .. string.char(1)
  for _, wrong in ipairs({reply:sub(1,-2), reply .. "x", "RLK3" .. BOARD_B .. body:sub(27) .. string.char(1),
      reply:sub(1,65) .. "3" .. string.char(1)}) do
    assert(not value.transport:_classify_frame(wrong))
  end
  local kind, payload = value.transport:_classify_frame(reply)
  equal(kind, "RECEIPT_ACKNOWLEDGED")
  assert(value.transport:_commit_event(value.scope, kind, payload))
  equal(applied,1)
  assert(not value.socket.closed and value.transport._receipt_pending == nil)
  assert(not value.transport:_classify_frame(reply))
  value.transport._batch_version = 2
  assert(not value.transport:sync_registration_configuration(value.scope, {epoch="9", generation="2"}))
end)

test("unanswered v3 probe falls back to v2 without enabling result confirmation", function()
  local value=fixture()
  value.transport._batch_version = 3
  function value.protocol.enable_ranging_batches() error("unacknowledged") end
  value:connect(51837); value.scope.phase_name="READY"
  equal(value.transport:sync_ranging_batch(value.scope), "pending")
  equal(value.socket.sends[#value.socket.sends]:sub(1,4), "RLT3")
  assert(value.transport:close_socket(value.scope))
  equal(value.transport._batch_version,2)
  assert(not value.transport._batch_disabled)
end)

test("unanswered v4 probe reconnects with the v3 protocol", function()
  local value=fixture()
  function value.protocol.enable_ranging_batches() error("unacknowledged") end
  value:connect(51837); value.scope.phase_name="READY"
  equal(value.transport:sync_ranging_batch(value.scope), "pending")
  equal(value.socket.sends[#value.socket.sends]:sub(1,4), "RLT4")
  assert(value.transport:close_socket(value.scope))
  equal(value.transport._batch_version,3)
  assert(not value.transport._batch_disabled)
end)

test("lost reply on a previously confirmed board retries v4 without carrying session permissions", function()
  local value = fixture()
  local function connect(port)
    value.scope.phase_name = "VERIFYING"
    value.socket = fake_socket("A")
    function value.connector.connect() return value.socket, "A-peer-proof", {tls_leaf_sha256=string.rep("a",64)} end
    value:connect(port)
    value.scope.phase_name = "READY"
    equal(value.transport:sync_ranging_batch(value.scope), "pending")
    return value.socket.sends[#value.socket.sends]:sub(1,4)
  end
  function value.protocol.enable_ranging_batches() return true end
  function value.scope.registration_configuration_applied() return true end
  equal(connect(51837), "RLT4")
  local session = value.transport._session.session_nonce
  value.transport._power_applied = require("wifi_power_configuration").request(nil, session)
  local kind, payload = value.transport:_classify_frame("RLU4"..session..string.char(1))
  assert(value.transport:_commit_event(value.scope, kind, payload))
  assert(value.transport:close_socket(value.scope))
  equal(connect(51838), "RLT4")
  local old = value.socket
  value.transport:_callback_fail_closed(old)
  assert(not value.transport._batch_pending and not value.transport._batch_applied)
  equal(connect(51839), "RLT4")
  assert(value.transport:close_socket(value.scope, old))
  assert(value.transport._batch_pending and not value.transport._batch_applied)
  assert(value.transport:close_socket(value.scope))
  equal(connect(51840), "RLT3")
end)

test("only sustained expired ranges renew the transport and reprobe v4 with a cooldown", function()
  local value = fixture()
  value:connect()
  local transport = value.transport
  transport._batch_version, transport._batch_disabled = 1, true
  local function range(now, outcome)
    transport._last_receive_ms = now
    function value.scope.telemetry_applied() return outcome end
    return transport:_commit_event(value.scope, "TELEMETRY_RECEIVED", {message_type="ranging.sample"})
  end
  assert(range(1000, "expired"))
  assert(range(3600000, "expired")) -- a long absence starts a new streak
  assert(range(3605000, "expired"))
  assert(range(3609999, true)) -- a useful frame or active control operation cancels it
  assert(range(3610000, "expired"))
  transport._deadline = 3650000
  assert(range(3615000, "expired"))
  transport._deadline = nil
  assert(range(3620000, "expired"))
  function value.scope.heartbeat_applied() return true end
  assert(transport:_commit_event(value.scope, "HEARTBEAT_RECEIVED", {message_type="heartbeat"}))
  assert(range(3625000, "expired"))
  value.now.value = 3630000
  value.socket.frames[1] = {frame={kind="TELEMETRY_RECEIVED",
    payload={message_type="ranging.sample"}}, raw="{}"}
  value.thread:fire(value.socket)
  local ok, err = value:dispatch_one()
  assert(not ok); equal(err, "range_stream_stalled")
  assert(value.socket.closed)
  equal(transport._batch_version, 4); assert(not transport._batch_disabled)
  assert(transport._expired_since == nil)
  value.scope.phase_name="VERIFYING"
  value.socket=fake_socket("A")
  function value.connector.connect() return value.socket, "A-peer-proof", {tls_leaf_sha256=string.rep("a",64)} end
  value:connect(51838)
  value.scope.phase_name="READY"
  function value.protocol.enable_ranging_batches() return true end
  equal(transport:sync_ranging_batch(value.scope), "pending")
  equal(value.socket.sends[#value.socket.sends]:sub(1,4), "RLT4")
  local session = transport._session.session_nonce
  transport._power_applied = require("wifi_power_configuration").request(nil, session)
  function value.scope.registration_configuration_applied() return true end
  local kind, reply = transport:_classify_frame("RLU4"..session..string.char(1))
  assert(transport:_commit_event(value.scope, kind, reply))
  for t=3631000,3650000,1000 do assert(range(t, "expired")) end
end)

test("unanswered v2 probe falls back to v1 then legacy without granting retirement", function()
  local value = fixture()
  function value.protocol.enable_ranging_batches(_self) error("must not enable without ACK") end
  value.transport._batch_version = 2
  value:connect(51837)
  value.scope.phase_name = "READY"
  equal(value.transport:sync_ranging_batch(value.scope), "pending")
  local session = value.transport._session.session_nonce
  value.now.value = value.now.value + 5000
  local kind, _, err = value.transport:_classify_frame("RLU2"..session..string.char(1))
  assert(not kind); equal(err, "transport_inbound_timeout")
  assert(value.transport:close_socket(value.scope))
  assert(not value.transport._batch_disabled)
  equal(value.transport._batch_version, 1)
  value.scope.phase_name = "VERIFYING"
  value.socket = fake_socket("A")
  function value.connector.connect(_self)
    return value.socket, "A-peer-proof", {tls_leaf_sha256=string.rep("a", 64)}
  end
  value:connect(51838)
  value.scope.phase_name = "READY"
  local writes = #value.socket.sends
  equal(value.transport:sync_ranging_batch(value.scope), "pending")
  equal(#value.socket.sends, writes + 1)
  equal(value.socket.sends[#value.socket.sends], "RLT1" .. value.transport._session.session_nonce)
  assert(not value.transport:_classify_frame("RLU2" .. value.transport._session.session_nonce .. string.char(1)))
  assert(value.transport:close_socket(value.scope))
  assert(value.transport._batch_disabled)
end)

test("version one board still enables batches after explicit fallback", function()
  local value = fixture()
  local enabled = 0
  function value.protocol.enable_ranging_batches(_self) enabled = enabled + 1; return true end
  function value.scope.registration_configuration_applied(_self) return true end
  value:connect(51837)
  value.scope.phase_name = "READY"
  value.transport._batch_version = 1
  equal(value.transport:sync_ranging_batch(value.scope), "pending")
  local session = value.transport._session.session_nonce
  equal(value.socket.sends[#value.socket.sends], "RLT1" .. session)
  local kind, payload = value.transport:_classify_frame("RLU1" .. session .. string.char(1))
  assert(value.transport:_commit_event(value.scope, kind, payload))
  equal(enabled, 1)
end)

local diagnostic_config = require "config"
local previous_diagnostics = diagnostic_config.failure_diagnostics
diagnostic_config.failure_diagnostics = true

test("receive diagnostics distinguish closed peer from a silent watchdog without changing failure", function()
  local value = fixture(); value:connect()
  value.socket.frames[1] = {error = "closed"}
  value.now.value = value.now.value + 5300
  value.thread.timers[1].callback()
  equal(value.posted[1].payload.reason, "transport_inbound_timeout")
  local message = diagnostic_logs[#diagnostic_logs]
  assert(message:find("wd=1 cause=closed", 1, true))
  assert(message:find("late=300", 1, true))
  assert(not value:dispatch_one())
  equal(value.socket.closes, 1)
end)

test("receive diagnostics never emit arbitrary exception or peer text", function()
  local value = fixture(); value:connect()
  value.socket.frames[1] = {error = "SECRET_TOKEN_123 unexpected payload"}
  value.now.value = value.now.value + 5000
  value.thread.timers[1].callback()
  local message = diagnostic_logs[#diagnostic_logs]
  assert(message:find("cause=other", 1, true))
  assert(not message:find("SECRET", 1, true))
  equal(value.posted[1].payload.reason, "transport_inbound_timeout")
end)

test("broken diagnostic logger cannot suppress offline recovery", function()
  local value = fixture(); value:connect()
  local logger = require "log"
  local old = logger.warn
  logger.warn = function() error("logger unavailable") end
  value.now.value = value.now.value + 5000
  value.thread.timers[1].callback()
  logger.warn = old
  equal(value.posted[1].payload.reason, "transport_inbound_timeout")
  assert(not value:dispatch_one())
  equal(value.socket.closes, 1)
end)

diagnostic_config.failure_diagnostics = previous_diagnostics

io.write(string.format("Board transport adapter tests passed: %d\n", completed))
