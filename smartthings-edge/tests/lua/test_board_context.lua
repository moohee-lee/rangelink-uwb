local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/driver/src/?/init.lua;" .. edge_root
    .. "/../protocol/generated/lua/?.lua;" .. package.path

local board_context = require "domain.board_context"
local board_registry = require "domain.board_registry"
local canonical = require "domain.canonical"
local capsule_proof = require "domain.capsule_proof"
local capsule_schema = require "domain.capsule_schema"
local capsule_terminal = require "domain.capsule_terminal"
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

local BOARD_A = "AAAAAAAAAAAAAAAAAAAAAA"
local BOARD_B = "BBBBBBBBBBBBBBBBBBBBBA"
local BOARD_C = "CCCCCCCCCCCCCCCCCCCCCA"
local BOARD_D = "DDDDDDDDDDDDDDDDDDDDDA"
local CREDENTIAL_ID = "CCCCCCCCCCCCCCCCCCCCCA"
local CREDENTIAL_MATERIAL = string.rep("K", 42) .. "A"
local TLS_LEAF_SHA256 = string.rep("a", 64)

local next_uuid = 1
local function uuid()
  local value = string.format("00000000-0000-4000-8000-%012x", next_uuid)
  next_uuid = next_uuid + 1
  return value
end

local function logical_intent(intent_id, record_id, operation, order)
  return {
    intent_id = intent_id or uuid(),
    record_id = record_id or uuid(),
    operation = operation or "approve",
    arguments = {},
    created_order = tostring(order or next_uuid),
  }
end

local function commit_digest(sequence)
  return string.format("%064x", sequence)
end

local function fake_thread()
  local thread = {
    events = {},
    cancelled = {},
    unregistered = {},
  }

  function thread:queue_event(callback, ...)
    local arguments = {...}
    self.events[#self.events + 1] = function()
      callback(table.unpack(arguments))
    end
    return #self.events
  end

  function thread:cancel_timer(timer)
    self.cancelled[timer] = (self.cancelled[timer] or 0) + 1
    return timer
  end

  function thread:unregister_socket(socket)
    self.unregistered[socket] = (self.unregistered[socket] or 0) + 1
    return socket
  end

  function thread:run_next()
    local event = table.remove(self.events, 1)
    if event then event() end
    return event ~= nil
  end

  function thread:run_all()
    while self:run_next() do end
  end

  return thread
end

local function new_registry()
  local proofs = setmetatable({}, {__mode = "k"})
  local registry = board_registry.new({
    verify_board_binding = function(context, board_id, proof, socket, endpoint)
      return proofs[context] == proof and proof.board_id == board_id
          and proof.socket == socket and type(endpoint) == "table"
          and type(proof.endpoint) == "table"
          and proof.endpoint.board_id == endpoint.board_id
          and proof.endpoint.host == endpoint.host
          and proof.endpoint.port == endpoint.port
    end,
  })
  return registry, proofs
end

local function new_capsule(name, log, parent_id, board_id)
  local body = capsule_schema.new_body(board_id)
  body.identity.pin_sha256 = TLS_LEAF_SHA256
  body.controller = {
    credential_id = CREDENTIAL_ID, key_id = "1", generation = "7", epoch = "9",
    credential_kind = "legacy_token", credential_material = CREDENTIAL_MATERIAL,
  }
  local initial = assert(capsule_schema.genesis(board_id, parent_id, body))
  local issuer = assert(capsule_proof.new_authority(
    CREDENTIAL_ID, CREDENTIAL_MATERIAL, "7"))
  local capsule = {
    name = name,
    enqueued = {},
    quarantine_reasons = {},
    purge_count = 0,
    marker_count = 0,
    generation = 0,
    current = initial,
    committed = nil,
    terminal = nil,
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

  local function proof_common(marker, proof_type)
    return {
      proof_type = proof_type, proof_version = capsule_proof.VERSION,
      board_id = board_id, parent_id = parent_id,
      capsule_generation = marker.capsule_generation,
      capsule_digest = marker.capsule_digest,
    }
  end

  function capsule:inspect_and_recover()
    log[#log + 1] = self.name .. ":capsule.inspect"
    return {
      kind = "ACTIVE", board_id = board_id, parent_id = parent_id,
      capsule_generation = self.current.generation,
      capsule_digest = self.current.digest, lifecycle_state = "ACTIVE",
      migration_phase = self.current.body.migration.phase, intents = {},
      identity_pin_sha256 = self.current.body.identity.pin_sha256,
    }
  end

  function capsule:enqueue_intent(_scope, intent)
    log[#log + 1] = self.name .. ":capsule.intent"
    self.enqueued[#self.enqueued + 1] = intent.intent_id
    self.generation = self.generation + 1
    local value = commit(self, "ACTIVE", {
      intent_id = intent.intent_id,
      record_id = intent.record_id,
      intent_phase = "PENDING",
    })
    return {
      intent_id = intent.intent_id,
      record_id = intent.record_id,
      recovery_phase = "PENDING",
      capsule_generation = value.capsule_generation,
      capsule_digest = value.capsule_digest,
    }
  end

  function capsule:prepare_hello(_scope, proposal, marker)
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
      pairing_credential_id = CREDENTIAL_ID,
      sent_at_ms = proposal.sent_at_ms,
      message_id = proposal.message_id, sequence = "0", epoch = "9",
      session_binding = proposal.session_nonce,
      socket_marker = proposal.socket_marker,
      transport_generation = proposal.transport_generation,
      request_digest = sha256.hex(encoded), exact_request = encoded,
    }
  end

  function capsule.verify_checkpoint()
    return true
  end

  function capsule.apply_control_result() return nil end

  function capsule:authenticate_board(_scope, _evidence, marker)
    local value = proof_common(marker, capsule_proof.TYPE.AUTHENTICATION)
    value.authentication_generation = "1"
    value.controller_generation = "7"
    value.board_epoch = "9"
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

  function capsule:apply_snapshot(_scope, _evidence, marker)
    local value = proof_common(marker, capsule_proof.TYPE.SNAPSHOT)
    value.previous_proof_digest = self.authentication.proof_digest
    value.authentication_proof_digest = self.authentication.proof_digest
    value.authentication_generation = self.authentication.authentication_generation
    value.snapshot_generation = "1"
    value.snapshot_payload_digest = assert(canonical.digest({snapshot = name}))
    value.board_revision = "1"
    value.policy_revision = "1"
    local snapshot = assert(issuer:issue_snapshot(value, self.authentication))
    self.generation = self.generation + 1
    local committed = commit(self, "ACTIVE", {
      authentication_proof_digest = self.authentication.proof_digest,
      snapshot_proof_digest = snapshot.proof_digest,
      migration_phase = self.current.body.migration.phase,
      retired_intent_ids = {},
    })
    return {
      kind = "SNAPSHOT_APPLIED", board_id = board_id, parent_id = parent_id,
      capsule_generation = committed.capsule_generation,
      capsule_digest = committed.capsule_digest,
      migration_phase = self.current.body.migration.phase,
      authentication_proof = self.authentication, snapshot_proof = snapshot,
      intent_transitions = {},
      retired_intent_ids = {},
    }
  end

  function capsule:prepare_attempt(_scope, intent, request, marker)
    local encoded = '{"intent_id":"' .. intent.intent_id .. '"}'
    local operation_type = intent.operation == "setThreshold"
        and "threshold.set" or "registration.decision"
    local operation_hash = string.rep("A", 42) .. "E"
    local prepared = {
      request_digest = sha256.hex(encoded), operation_type = operation_type,
      operation_hash = operation_hash, message_id = request.message_id,
      sequence = "1", epoch = "9", exact_request = encoded,
    }
    local auth_value = proof_common(marker, capsule_proof.TYPE.AUTHENTICATION)
    auth_value.authentication_generation = "2"
    auth_value.controller_generation = "7"
    auth_value.board_epoch = "9"
    auth_value.session_binding_digest = assert(canonical.digest({session = marker.session_binding}))
    local authentication = assert(issuer:issue_authentication(auth_value))
    local snapshot_value = proof_common(marker, capsule_proof.TYPE.SNAPSHOT)
    snapshot_value.previous_proof_digest = authentication.proof_digest
    snapshot_value.authentication_proof_digest = authentication.proof_digest
    snapshot_value.authentication_generation = authentication.authentication_generation
    snapshot_value.snapshot_generation = "2"
    snapshot_value.snapshot_payload_digest = assert(canonical.digest({snapshot = "attempt"}))
    snapshot_value.board_revision = "1"
    snapshot_value.policy_revision = "1"
    local snapshot = assert(issuer:issue_snapshot(snapshot_value, authentication))
    local attempt_value = proof_common(marker, capsule_proof.TYPE.ATTEMPT)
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
    attempt_value.request_digest = prepared.request_digest
    attempt_value.outbound_epoch = prepared.epoch
    attempt_value.reserved_sequence = prepared.sequence
    attempt_value.session_binding_digest = authentication.session_binding_digest
    local attempt = assert(issuer:issue_attempt(attempt_value, authentication, snapshot))
    self.generation = self.generation + 1
    local value = commit(self, "ACTIVE", {
      intent_id = intent.intent_id,
      record_id = intent.record_id,
      intent_phase = "ATTEMPT_UNCERTAIN",
      attempt_proof_digest = attempt.proof_digest,
      proof_digest = attempt.proof_digest,
      request_digest = prepared.request_digest,
      operation_type = prepared.operation_type,
      operation_hash = prepared.operation_hash,
      message_id = prepared.message_id,
      sequence = prepared.sequence,
      epoch = prepared.epoch,
      attempt_generation = "1",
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
      attempt_generation = "1",
      request_digest = prepared.request_digest,
      operation_type = prepared.operation_type,
      operation_hash = prepared.operation_hash,
      message_id = prepared.message_id,
      sequence = prepared.sequence,
      epoch = prepared.epoch,
      session_binding = marker.session_binding,
      socket_marker = marker.socket_marker,
      exact_request = prepared.exact_request,
    }
  end

  function capsule.checkpoint_result() return nil end
  function capsule.checkpoint_transport_closed() return nil end

  function capsule:quarantine(_scope, marker)
    self.quarantine_reasons[#self.quarantine_reasons + 1] = marker.reason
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

  function capsule:begin_purge(_scope, marker)
    log[#log + 1] = self.name .. ":capsule.begin-purge"
    self.generation = self.generation + 1
    self.purge_count = self.purge_count + 1
    local value = commit(self, "STOPPING")
    return {
      board_id = marker.board_id,
      parent_id = marker.parent_id,
      lifecycle_state = "STOPPING",
      capsule_generation = value.capsule_generation,
      capsule_digest = value.capsule_digest,
    }
  end

  function capsule:finish_purge(_scope, marker)
    log[#log + 1] = self.name .. ":capsule.finish-purge"
    self.marker_count = self.marker_count + 1
    self.marker = marker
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

  function capsule:read_committed(_scope, request)
    if self.committed then return self.committed end
    return {
      board_id = board_id, parent_id = parent_id, lifecycle_state = "ACTIVE",
      capsule_generation = request.capsule_generation,
      capsule_digest = request.capsule_digest,
    }
  end

  function capsule:read_terminal()
    return self.terminal
  end

  return capsule
end

local function new_context_fixture(registry, proofs, name, board_id, options)
  options = options or {}
  local log = options.log or {}
  local thread = options.thread or fake_thread()
  local parent_id = options.parent_id or uuid()
  local capsule = options.capsule or new_capsule(name, log, parent_id, board_id)
  local proof = {
    board_id = board_id,
    nonce = name,
    socket = {name = name .. "-verified-socket"},
    endpoint = {
      board_id = board_id,
      host = "192.0.2.200",
      port = 51837,
    },
  }
  local transport = options.transport or {}
  local children = options.children or {
    reconcile = function() return true end,
    purge = function() return true end,
  }
  if children.reconcile == nil then
    function children.reconcile() return true end
  end

  if transport.start == nil then
    function transport.start(_self)
      log[#log + 1] = name .. ":transport.start"
      return true
    end
  end
  if transport.observe_candidate == nil then
    function transport.observe_candidate(_self)
      log[#log + 1] = name .. ":transport.candidate"
      return true
    end
  end
  if transport.refresh == nil then
    function transport.refresh(_self)
      log[#log + 1] = name .. ":transport.refresh"
      return true
    end
  end
  if transport.propose_request == nil then
    function transport.propose_request(_self, _scope, intent)
      return {
        kind = "REQUEST_PROPOSAL", intent_id = intent.intent_id,
        record_id = intent.record_id, message_id = intent.intent_id,
        sent_at_ms = "1", expires_at_ms = "2",
      }
    end
  end
  if transport.submit_exact == nil then
    function transport.submit_exact(_self, scope, _intent, marker)
      assert(scope:application_write_allowed(marker))
      log[#log + 1] = name .. ":transport.intent"
      return true
    end
  end
  if transport.handle_event == nil then
    function transport.handle_event(_self)
      return true
    end
  end
  if transport.stop == nil then
    function transport.stop(_self)
      log[#log + 1] = name .. ":transport.stop"
      return true
    end
  end
  if transport.close_socket == nil then
    function transport.close_socket(_self)
      log[#log + 1] = name .. ":transport.close"
      return true
    end
  end

  local context, err = board_context.new({
    parent_id = parent_id,
    expected_board_id = board_id,
    thread = thread,
    registry = registry,
    transport = transport,
    capsule = capsule,
    scheduler = options.scheduler,
    children = children,
    on_error = options.on_error,
    now_ms = options.now_ms,
    jitter_ms = options.jitter_ms,
    candidate_ttl_ms = options.candidate_ttl_ms,
  })
  assert(context, err)
  proofs[context] = proof
  return {
    context = context,
    thread = thread,
    capsule = capsule,
    transport = transport,
    proof = proof,
    log = log,
    name = name,
    board_id = board_id,
    parent_id = parent_id,
  }
end

test("batch applies per-phone measurement age after one actor authorization", function()
  local registry, proofs = new_registry()
  local fixture, applied, checked, authorizations = nil, {}, {}, 0
  local events = {
    {record_id="old-phone", measured_at_ms="1000", distance_mm=1111},
    {record_id="fresh-phone", measured_at_ms="4900", distance_mm=2222},
  }
  local children = {}
  function children.purge(_self) return true end
  function children.expire_telemetry(_self, _scope, now, measured, preflight)
    equal(now, 5000)
    if not preflight then return true end
    checked[#checked + 1] = measured
    if tonumber(measured) < 4000 then return true end
    return "continue"
  end
  function children.apply_telemetry(_self, _scope, event, now)
    equal(now, 5000); applied[#applied + 1] = event; return true
  end
  local transport = {}
  function transport.start(_self, scope)
    -- Exercise the real Scope handler inside its required parent actor dispatch.
    local state = fixture.context._runtime
    state.phase_state.name, state.snapshot_ready = "READY", true
    state.snapshot = {proof_digest=commit_digest(1)}
    state.session = {clock_shift_ms=100}
    assert(scope:telemetry_applied({message_type="ranging.batch", sent_at_ms="4900",
      payload={samples={}}}, 5000))
    return true
  end
  fixture = new_context_fixture(registry, proofs, "A", BOARD_A, {
    transport=transport, children=children, now_ms=function() return 5000 end,
  })
  function fixture.capsule.authorize_telemetry(_self, _scope, evidence)
    equal(evidence.message_type, "ranging.batch")
    authorizations = authorizations + 1
    return {samples=assert(canonical.snapshot(events))}
  end
  assert(fixture.context:start()); fixture.thread:run_all()
  equal(authorizations, 1)
  equal(#checked, 2); equal(checked[1], "1100"); equal(checked[2], "5000")
  equal(#applied, 1); equal(applied[1].record_id, "fresh-phone")
  equal(applied[1].distance_mm, 2222); equal(applied[1].measured_at_ms, "5000")
  equal(events[1].measured_at_ms, "1000"); equal(events[2].measured_at_ms, "4900")
end)

test("a v4 ACK bounds clock drift without hiding sample age or queue time", function()
  local registry, proofs = new_registry()
  local fixture, now, authorized = nil, 15706, 0
  local applied = {}
  local children = {purge=function() return true end}
  function children.expire_telemetry(_, _, at, measured)
    if measured and at - tonumber(measured) <= 1000 then return "continue" end
    return true
  end
  function children.apply_telemetry(_, _, event, at)
    applied[#applied + 1] = at - tonumber(event.measured_at_ms)
    return true
  end
  local sample = {recordId=uuid(), registrationId=BOARD_A, deviceId=BOARD_B,
    credentialGeneration="2", statusGeneration="3", boardRevision="4", policyRevision="5",
    sampleSequence="6", distanceMm=1200, quality=90, qualityValid=true,
    securityMode="productionProvisionedSts", authenticated=true, measuredAtMs="9850"}
  local other = assert(canonical.snapshot(sample))
  other.recordId, other.registrationId, other.measuredAtMs = uuid(), BOARD_C, "9250"
  local batch = {message_type="ranging.batch", sent_at_ms="10000", payload={samples={sample, other}}}
  local transport = {}
  function transport.start(_, scope)
    local state = fixture.context._runtime
    state.phase_state.name, state.snapshot_ready = "READY", true
    state.snapshot, state.session = {proof_digest=commit_digest(1)}, {clock_shift_ms=4699}
    equal(scope:telemetry_applied(batch, 15700), "expired")
    -- Even counting the entire interval from ACK to reception, the first
    -- phone is 456 ms old. The other member is already 1056 ms old.
    assert(scope:telemetry_applied(batch, 15700, 15400))
    equal(#applied, 1)
    equal(applied[1], 456)
    equal(authorized, 1)
    equal(sample.measuredAtMs, "9850")
    equal(state.session.clock_shift_ms, 4699)
    equal(scope:telemetry_applied(batch, 15700, 15701), "expired")
    equal(scope:telemetry_applied(batch, 15700, 14300), "expired")
    now = 16250
    assert(scope:telemetry_applied(batch, 15700, 15400))
    equal(applied[2], 1000)
    now = now + 1
    equal(scope:telemetry_applied(batch, 15700, 15400), "expired")
    -- A long delay on the wire remains expired even with the new bound.
    now = 16743
    sample.measuredAtMs, other.measuredAtMs = "9648", "9670"
    equal(scope:telemetry_applied(batch, 16737, 15200), "expired")
    equal(#applied, 2)
    equal(authorized, 2)
    return true
  end
  fixture = new_context_fixture(registry, proofs, "A", BOARD_A, {
    children=children, transport=transport, now_ms=function() return now end,
  })
  function fixture.capsule.authorize_telemetry(_, _, evidence)
    authorized = authorized + 1
    local samples = {}
    for i, s in ipairs(evidence.payload.samples) do samples[i] = {measured_at_ms=s.measuredAtMs} end
    return {samples=samples}
  end
  assert(fixture.context:start())
  fixture.thread:run_all()
  equal(authorized, 2)
  equal(#applied, 2)
end)

test("public operations execute only in parent-thread FIFO order", function()
  local registry, proofs = new_registry()
  local fixture = new_context_fixture(registry, proofs, "A", BOARD_A)
  local context = fixture.context

  assert(context:start())
  fixture.thread:run_all()
  assert(context:observeCandidate({
    board_id = BOARD_A, host = "192.0.2.10", port = 51837,
  }))
  assert(context:submitIntent(logical_intent()))
  assert(context:refresh())
  equal(#fixture.log, 2)

  fixture.thread:run_all()
  equal(table.concat(fixture.log, ","), table.concat({
    "A:capsule.inspect",
    "A:transport.start",
    "A:transport.candidate",
    "A:capsule.intent",
    "A:transport.refresh",
  }, ","))
  -- No application transport attempt is created before a verified identity and
  -- the adjacent authenticated snapshot move the actor to READY.
  equal(#fixture.capsule.enqueued, 1)
end)

test("pending READY display refreshes reconcile once without crossing transport or full refresh", function()
  local registry, proofs = new_registry()
  local fixture, marker
  local order = {}
  local transport = {}
  function transport.start(_, scope)
    assert(scope:bind_transport("session", "socket"))
    marker = assert(scope:capture_transport_marker())
    fixture.context._runtime.phase_state.name = "READY"
    fixture.context._runtime.snapshot_ready = true
    return true
  end
  function transport.handle_event(_, scope, kind)
    assert(scope:assert_actor())
    order[#order + 1] = kind
    return true
  end
  function transport.refresh()
    order[#order + 1] = "full"
    return true
  end
  local children = {purge = function() return true end}
  function children.reconcile(_, scope)
    assert(scope:assert_actor())
    order[#order + 1] = "display"
    return true
  end
  fixture = new_context_fixture(registry, proofs, "A", BOARD_A, {transport=transport, children=children})
  local context, thread = fixture.context, fixture.thread
  assert(context:start())
  thread:run_all()
  for _ = 1, 6 do assert(context:refresh(true)) end
  local before_read
  thread:queue_event(function() before_read = #order end)
  assert(context:_post_transport_event(marker, "TELEMETRY_RECEIVED", {}))
  for _ = 1, 3 do assert(context:refresh(true)) end
  assert(context:refresh())
  assert(context:refresh())
  assert(context:refresh(true))
  thread:run_all()
  equal(before_read, 1)
  equal(table.concat(order, ","), "display,TELEMETRY_RECEIVED,display,full,full,display")
end)

test("refresh remains retryable after queue failure and when requested during reconciliation", function()
  local registry, proofs = new_registry()
  local fixture, reconciles = nil, 0
  local children = {purge = function() return true end}
  function children.reconcile()
    reconciles = reconciles + 1
    if reconciles == 1 then
      assert(fixture.context:refresh(true))
      assert(fixture.context:refresh(true))
    end
    return true
  end
  fixture = new_context_fixture(registry, proofs, "A", BOARD_A, {children=children})
  local context, thread = fixture.context, fixture.thread
  assert(context:start())
  thread:run_all()
  assert(context:refresh(true))
  assert(context:refresh(true))
  thread:run_all()
  equal(table.concat(fixture.log, ","), "A:capsule.inspect,A:transport.start,A:transport.refresh,A:transport.refresh")
  context._runtime.phase_state.name = "READY"
  local enqueue = thread.queue_event
  thread.queue_event = function() return false end
  local queued, err = context:refresh(true)
  equal(queued, nil)
  equal(err, "parent_thread_queue_failed")
  thread.queue_event = enqueue
  assert(context:refresh(true))
  thread:run_all()
  equal(reconciles, 2)
  assert(context:refresh(true))
  thread:run_all()
  equal(reconciles, 3)
end)

test("logical intent is attempted only after verified adjacent snapshot", function()
  local registry, proofs = new_registry()
  local fixture
  local log = {}
  local failures = {}
  local retry_delays = {}
  local scheduler = {call_with_delay = function(_self, seconds)
    retry_delays[#retry_delays + 1] = seconds
    return #retry_delays
  end}
  local transport = {}
  function transport.start(_self)
    log[#log + 1] = "start"
    return true
  end
  function transport.observe_candidate(_self, scope, candidate)
    log[#log + 1] = "verify"
    candidate.tls_leaf_sha256 = TLS_LEAF_SHA256
    fixture.proof.endpoint = candidate
    assert(scope:track_socket(fixture.proof.socket))
    assert(scope:bind_verified_board(
      candidate.board_id, fixture.proof, fixture.proof.socket, candidate))
    assert(scope:transition("CONNECTING"))
    assert(scope:bind_transport(BOARD_B, "socket-ready"))
    assert(scope:prepare_hello({
      message_id = uuid(), session_nonce = BOARD_B,
      sent_at_ms = "1", expires_at_ms = "2",
      socket_marker = "socket-ready", transport_generation = 1,
      tls_leaf_sha256 = TLS_LEAF_SHA256,
    }))
    assert(scope:transition("HELLO_SENT"))
    return true
  end
  function transport.refresh(_self, scope)
    log[#log + 1] = "snapshot"
    assert(scope:board_authenticated({hello = "authenticated"}))
    local applied, apply_err = scope:snapshot_applied({snapshot = "adjacent"})
    assert(applied, apply_err)
    return true
  end
  function transport.submit_exact(_self, scope, _intent, marker)
    assert(scope:application_write_allowed(marker))
    log[#log + 1] = "attempt:" .. marker.intent_id
    return true
  end
  fixture = new_context_fixture(registry, proofs, "ready", BOARD_A, {
    log = log,
    transport = transport,
    scheduler = scheduler,
    jitter_ms = function(_, ceiling) return ceiling end,
    on_error = function(code) failures[#failures + 1] = code end,
  })

  assert(fixture.context:start())
  fixture.thread:run_all()
  assert(fixture.context:observeCandidate({
    board_id = BOARD_A, host = "192.0.2.30", port = 51837,
  }))
  local ready_intent = logical_intent()
  assert(fixture.context:submitIntent(ready_intent))
  fixture.thread:run_next()
  fixture.thread:run_next()
  fixture.thread:run_next()
  assert(not string.find(table.concat(log, ","), "attempt:", 1, true))

  -- A fresh mDNS candidate may recover an outage before its old retry timer
  -- runs. Successful authentication/snapshot must retire that old penalty.
  fixture.context._runtime.backoff_delay_ms = 120000
  assert(fixture.context:refresh())
  fixture.thread:run_all()
  assert(#failures == 0, failures[1])
  equal(log[#log - 1], "snapshot")
  equal(log[#log], "attempt:" .. ready_intent.intent_id)
  equal(fixture.context._runtime.phase_state.name, "READY")
  function transport.refresh() return nil, "test_connection_closed" end
  assert(fixture.context:refresh()); fixture.thread:run_all()
  equal(retry_delays[#retry_delays], 2)
end)

test("controller rotation actor serializes prepare prove commit and closes for reboot", function()
  local registry, proofs = new_registry()
  local fixture
  local failures = {}
  local stages = {}
  local submitted = {}
  local transport = {}
  function transport.start() return true end
  function transport.observe_candidate(_self, scope, candidate)
    candidate.tls_leaf_sha256 = TLS_LEAF_SHA256
    fixture.proof.endpoint = candidate
    assert(scope:track_socket(fixture.proof.socket))
    assert(scope:bind_verified_board(
      candidate.board_id, fixture.proof, fixture.proof.socket, candidate))
    assert(scope:transition("CONNECTING"))
    assert(scope:bind_transport(BOARD_B, "rotation-actor-socket"))
    assert(scope:prepare_hello({
      message_id = uuid(), session_nonce = BOARD_B,
      sent_at_ms = "1", expires_at_ms = "2",
      socket_marker = "rotation-actor-socket", transport_generation = 1,
      tls_leaf_sha256 = TLS_LEAF_SHA256,
    }))
    assert(scope:transition("HELLO_SENT"))
    return true
  end
  function transport.refresh(_self, scope)
    assert(scope:board_authenticated({hello = "authenticated"}))
    return scope:snapshot_applied({snapshot = "adjacent"})
  end
  function transport.propose_controller_rotation(_self, _scope, stage)
    stages[#stages + 1] = stage
    return {
      kind = "ROTATION_PROPOSAL", stage = stage,
      message_id = uuid(), sent_at_ms = "10", expires_at_ms = "20",
      rotation_id = stage == "prepare" and uuid() or false,
      candidate_credential_id = stage == "prepare" and BOARD_C or false,
    }
  end
  function transport.submit_controller_rotation_exact(_self, scope, exact, marker)
    local allowed, allow_err = scope:controller_rotation_write_allowed(marker)
    if not allowed then
      failures[#failures + 1] = allow_err
      return nil, allow_err
    end
    submitted[#submitted + 1] = {
      stage = string.lower(string.gsub(marker.rotation_phase, "_UNCERTAIN", "")),
      exact = exact,
      marker = assert(canonical.snapshot(marker)),
    }
    return true
  end
  function transport.handle_event(_self, scope, kind, payload)
    equal(kind, "ROTATION_RESULT_RECEIVED")
    local applied = assert(scope:controller_rotation_result_applied(payload))
    if applied.reboot_required then
      assert(scope:untrack_socket(fixture.proof.socket))
      assert(scope:finish_controller_rotation_transport())
    end
    return true
  end

  fixture = new_context_fixture(registry, proofs, "rotation-actor", BOARD_A, {
    transport = transport,
    on_error = function(code) failures[#failures + 1] = code end,
  })
  local capsule = fixture.capsule
  capsule.rotation_phase = false
  capsule.rotation_attempt = 0
  local function durable_descriptor(self)
    return self.committed or {
      board_id = BOARD_A, parent_id = fixture.parent_id,
      lifecycle_state = "ACTIVE",
      capsule_generation = self.current.generation,
      capsule_digest = self.current.digest,
    }
  end
  local function advance_capsule(self)
    self.generation = self.generation + 1
    self.committed = {
      board_id = BOARD_A, parent_id = fixture.parent_id,
      lifecycle_state = "ACTIVE",
      capsule_generation = tostring(self.generation),
      capsule_digest = commit_digest(self.generation),
    }
    return self.committed
  end
  function capsule:controller_rotation_status()
    local durable = durable_descriptor(self)
    return {
      phase = self.rotation_phase,
      rotation_id = self.rotation_phase and
        "99999999-9999-4999-8999-999999999999" or nil,
      rotation_hash = self.rotation_phase and string.rep("R", 42) .. "A" or nil,
      attempt_generation = self.rotation_phase and
        tostring(self.rotation_attempt) or nil,
      capsule_generation = durable.capsule_generation,
      capsule_digest = durable.capsule_digest,
    }
  end
  function capsule:prepare_controller_rotation(_scope, stage, proposal)
    self.rotation_attempt = self.rotation_attempt + 1
    self.rotation_phase = string.upper(stage) .. "_UNCERTAIN"
    local durable = advance_capsule(self)
    local exact = '{"controllerRotation":"' .. stage .. '"}'
    return {
      kind = "CONTROLLER_ROTATION_ATTEMPT_COMMITTED",
      board_id = BOARD_A, parent_id = fixture.parent_id,
      capsule_generation = durable.capsule_generation,
      capsule_digest = durable.capsule_digest,
      rotation_phase = self.rotation_phase,
      rotation_id = "99999999-9999-4999-8999-999999999999",
      rotation_hash = string.rep("R", 42) .. "A",
      attempt_generation = tostring(self.rotation_attempt),
      message_id = proposal.message_id,
      sequence = tostring(20 + self.rotation_attempt), epoch = "9",
      request_digest = sha256.hex(exact), exact_request = exact,
    }
  end
  function capsule:apply_controller_rotation_result(_scope, evidence)
    local result_phase = {
      prepare = "BOARD_PREPARED",
      prove = "NEW_PROVEN",
      commit = "FINALIZE_PENDING",
    }
    self.rotation_phase = assert(result_phase[evidence.stage])
    local durable = advance_capsule(self)
    return {
      kind = "CONTROLLER_ROTATION_RESULT_APPLIED",
      board_id = BOARD_A, parent_id = fixture.parent_id,
      capsule_generation = durable.capsule_generation,
      capsule_digest = durable.capsule_digest,
      rotation_phase = self.rotation_phase,
      rotation_id = "99999999-9999-4999-8999-999999999999",
      rotation_hash = string.rep("R", 42) .. "A",
      reboot_required = evidence.stage == "commit",
    }
  end

  assert(fixture.context:start()); fixture.thread:run_all()
  assert(fixture.context:observeCandidate({
    board_id = BOARD_A, host = "192.0.2.32", port = 51837,
  }))
  fixture.thread:run_all()
  assert(fixture.context:refresh()); fixture.thread:run_all()
  equal(fixture.context._runtime.phase_state.name, "READY")
  assert(fixture.context:rotateController(BOARD_A)); fixture.thread:run_all()
  equal(stages[1], "prepare")
  assert(submitted[1], table.concat(failures, ","))
  equal(submitted[1].stage, "prepare")

  local function deliver_rotation(stage, submission)
    local marker = {
      context_incarnation = fixture.context._incarnation_id,
      actor_generation = fixture.context._runtime.phase_state.generation,
      transport_generation = fixture.context._runtime.transport_generation,
      session_binding = fixture.context._runtime.session_binding,
      socket_marker = fixture.context._runtime.socket_marker,
    }
    assert(fixture.context:_post_transport_event(
      marker, "ROTATION_RESULT_RECEIVED", {
        stage = stage,
        message_id = submission.marker.message_id,
      }))
    fixture.thread:run_all()
  end
  deliver_rotation("prepare", submitted[1])
  equal(stages[2], "prove"); equal(submitted[2].stage, "prove")
  deliver_rotation("prove", submitted[2])
  equal(stages[3], "commit"); equal(submitted[3].stage, "commit")
  deliver_rotation("commit", submitted[3])

  assert(#failures == 0, failures[1])
  equal(table.concat(stages, ","), "prepare,prove,commit")
  equal(capsule.rotation_phase, "FINALIZE_PENDING")
  equal(fixture.context._runtime.phase_state.name, "OFFLINE")
  assert(fixture.context._runtime.rotation_finalization_pending)
  assert(not fixture.context._runtime.snapshot_ready)
  assert(next(fixture.context._runtime.sockets) == nil)
end)

test("TLS identity rotation actor gates dual pin reboot grace and finalize", function()
  local registry, proofs = new_registry()
  local fixture
  local failures = {}
  local stages = {}
  local submitted = {}
  local connection = 0
  local now_ms = 1704067200000
  local old_pin = TLS_LEAF_SHA256
  local candidate_pin = string.rep("b", 64)
  local rotation_id = "88888888-8888-4888-8888-888888888888"
  local rotation_hash = string.rep("c", 64)
  local descriptor = {
    generation = "2", certificate_sha256 = candidate_pin,
    spki_sha256 = string.rep("d", 64),
    not_before_epoch_ms = "1704067200000",
    not_after_epoch_ms = "1800000000000",
  }
  local scheduler = {scheduled = {}, cancelled = {}}
  function scheduler:call_with_delay(delay, callback)
    local handle = {delay = delay, callback = callback}
    self.scheduled[#self.scheduled + 1] = handle
    return handle
  end
  function scheduler:cancel_timer(handle)
    self.cancelled[handle] = true
    return true
  end
  local transport = {}
  function transport.start() return true end
  function transport.observe_candidate(_self, scope, candidate)
    connection = connection + 1
    local phase = fixture.capsule.tls_phase
    candidate.tls_leaf_sha256 =
      (phase == "ProbeNew" or phase == "NewAuthenticated"
        or phase == "GraceOld" or phase == "Finalized")
        and candidate_pin or old_pin
    fixture.proof.endpoint = candidate
    assert(scope:track_socket(fixture.proof.socket))
    assert(scope:bind_verified_board(
      candidate.board_id, fixture.proof, fixture.proof.socket, candidate))
    assert(scope:transition("CONNECTING"))
    local binding = connection % 2 == 0 and BOARD_C or BOARD_B
    local marker = "tls-rotation-socket-" .. tostring(connection)
    assert(scope:bind_transport(binding, marker))
    assert(scope:prepare_hello({
      message_id = uuid(), session_nonce = binding,
      sent_at_ms = tostring(now_ms), expires_at_ms = tostring(now_ms + 1000),
      socket_marker = marker, transport_generation = connection,
      tls_leaf_sha256 = candidate.tls_leaf_sha256,
    }))
    assert(scope:transition("HELLO_SENT"))
    return true
  end
  function transport.refresh(_self, scope)
    if scope:phase() == "READY" then return true end
    assert(scope:board_authenticated({hello = "authenticated"}))
    if fixture.capsule.tls_phase == "ProbeNew" then
      fixture.capsule.tls_phase = "NewAuthenticated"
      fixture.capsule.tls_attempt = false
    end
    return scope:snapshot_applied({snapshot = "tls-adjacent"})
  end
  function transport.propose_tls_identity_rotation(_self, _scope, stage)
    stages[#stages + 1] = stage
    return {
      kind = "TLS_ROTATION_PROPOSAL", stage = stage,
      message_id = uuid(), sent_at_ms = tostring(now_ms),
      expires_at_ms = tostring(now_ms + 1000),
    }
  end
  function transport.resume_tls_identity_rotation() return true end
  function transport.submit_tls_identity_rotation_exact(
      _self, scope, exact, marker)
    local allowed, allow_err = scope:tls_identity_rotation_write_allowed(marker)
    if not allowed then
      failures[#failures + 1] = allow_err
      return nil, allow_err
    end
    submitted[#submitted + 1] = {
      stage = marker.stage, exact = exact,
      marker = assert(canonical.snapshot(marker)),
    }
    return true
  end
  function transport.handle_event(_self, scope, kind, payload)
    equal(kind, "TLS_ROTATION_RESULT_RECEIVED")
    local applied = assert(scope:tls_identity_rotation_result_applied(payload))
    if applied.reboot_required then
      assert(scope:untrack_socket(fixture.proof.socket))
      assert(scope:finish_tls_identity_rotation_transport())
    end
    return true
  end

  fixture = new_context_fixture(registry, proofs, "tls-rotation-actor", BOARD_A, {
    transport = transport,
    scheduler = scheduler,
    now_ms = function() return now_ms end,
    on_error = function(code) failures[#failures + 1] = code end,
  })
  local capsule = fixture.capsule
  capsule.tls_phase = false
  capsule.tls_attempt = false
  capsule.probe_deadline = "0"
  capsule.grace_deadline = "0"
  local function durable_descriptor(self)
    return self.committed or {
      board_id = BOARD_A, parent_id = fixture.parent_id,
      lifecycle_state = "ACTIVE",
      capsule_generation = self.current.generation,
      capsule_digest = self.current.digest,
    }
  end
  local function advance_capsule(self)
    self.generation = self.generation + 1
    self.committed = {
      board_id = BOARD_A, parent_id = fixture.parent_id,
      lifecycle_state = "ACTIVE",
      capsule_generation = tostring(self.generation),
      capsule_digest = commit_digest(self.generation),
    }
    return self.committed
  end
  function capsule:tls_identity_rotation_status()
    local durable = durable_descriptor(self)
    if self.tls_phase == false then
      return {
        phase = false, active_pin_sha256 = old_pin,
        active_spki_sha256 = string.rep("e", 64),
        capsule_generation = durable.capsule_generation,
        capsule_digest = durable.capsule_digest,
      }
    end
    local stable_attempt = false
    if self.tls_attempt ~= false then
      stable_attempt = assert(canonical.snapshot(self.tls_attempt))
    end
    return {
      phase = self.tls_phase, rotation_id = rotation_id,
      rotation_hash = rotation_hash, active_pin_sha256 = old_pin,
      active_spki_sha256 = string.rep("e", 64),
      candidate = assert(canonical.snapshot(descriptor)),
      retiring = {
        generation = "1", certificate_sha256 = old_pin,
        spki_sha256 = string.rep("e", 64),
        not_before_epoch_ms = "1600000000000",
        not_after_epoch_ms = "1800000000000",
      },
      probe_deadline_epoch_ms = self.probe_deadline,
      grace_deadline_epoch_ms = self.grace_deadline,
      attempt = stable_attempt,
      capsule_generation = durable.capsule_generation,
      capsule_digest = durable.capsule_digest,
    }
  end
  function capsule:prepare_tls_identity_rotation_attempt(
      _scope, stage, proposal, command)
    if stage == "stage" then self.tls_phase = "StagedNew" end
    if stage == "probe" then
      self.tls_phase = "ProbeNew"
      self.probe_deadline = command.deadline_epoch_ms
    elseif stage == "activate" then
      self.tls_phase = "GraceOld"
      self.probe_deadline = "0"
      self.grace_deadline = command.deadline_epoch_ms
    end
    local exact = '{"tlsRotation":"' .. stage .. '"}'
    self.tls_attempt = {
      kind = stage, message_id = proposal.message_id,
      request_digest = sha256.hex(exact), exact_request = exact,
      generation = "1",
    }
    self.pending_command = command
    local durable = advance_capsule(self)
    return {
      kind = "TLS_ROTATION_ATTEMPT_COMMITTED",
      board_id = BOARD_A, parent_id = fixture.parent_id,
      capsule_generation = durable.capsule_generation,
      capsule_digest = durable.capsule_digest, stage = stage,
      rotation_id = rotation_id, rotation_hash = rotation_hash,
      message_id = proposal.message_id, sequence = tostring(30 + #stages),
      epoch = "9", request_digest = sha256.hex(exact), exact_request = exact,
    }
  end
  function capsule:apply_tls_identity_rotation_result(_scope, evidence)
    if evidence.stage == "finalize" then
      self.tls_phase = "Finalized"
      self.grace_deadline = "0"
    end
    self.tls_attempt = false
    local durable = advance_capsule(self)
    return {
      kind = "TLS_ROTATION_RESULT_APPLIED",
      board_id = BOARD_A, parent_id = fixture.parent_id,
      capsule_generation = durable.capsule_generation,
      capsule_digest = durable.capsule_digest,
      stage = evidence.stage, rotation_phase = self.tls_phase,
      rotation_id = rotation_id, rotation_hash = rotation_hash,
      reboot_required = evidence.stage == "probe"
        or evidence.stage == "activate",
    }
  end
  function capsule:finish_tls_identity_rotation()
    assert(self.tls_phase == "Finalized")
    self.tls_phase = false
    advance_capsule(self)
    return self:tls_identity_rotation_status()
  end

  local function connect_and_snapshot()
    assert(fixture.context:observeCandidate({
      board_id = BOARD_A, host = "192.0.2.33", port = 51837,
    }))
    fixture.thread:run_all()
    assert(fixture.context:refresh()); fixture.thread:run_all()
    equal(fixture.context._runtime.phase_state.name, "READY")
  end
  local function deliver(stage, submission)
    local marker = {
      context_incarnation = fixture.context._incarnation_id,
      actor_generation = fixture.context._runtime.phase_state.generation,
      transport_generation = fixture.context._runtime.transport_generation,
      session_binding = fixture.context._runtime.session_binding,
      socket_marker = fixture.context._runtime.socket_marker,
    }
    assert(fixture.context:_post_transport_event(
      marker, "TLS_ROTATION_RESULT_RECEIVED", {
        stage = stage, message_id = submission.marker.message_id,
      }))
    fixture.thread:run_all()
  end

  assert(fixture.context:start()); fixture.thread:run_all()
  connect_and_snapshot()
  assert(fixture.context:rotateTlsIdentity({
    plan = {rotation_id = rotation_id}, package = {encrypted = "opaque"},
  }, BOARD_A))
  fixture.thread:run_all()
  equal(submitted[1].stage, "stage")
  deliver("stage", submitted[1])
  assert(submitted[2], table.concat(failures, ","))
  equal(submitted[2].stage, "probe")
  deliver("probe", submitted[2])
  equal(fixture.context._runtime.phase_state.name, "OFFLINE")

  connect_and_snapshot()
  equal(capsule.tls_phase, "GraceOld")
  equal(submitted[3].stage, "activate")
  deliver("activate", submitted[3])
  equal(fixture.context._runtime.phase_state.name, "OFFLINE")
  equal(fixture.context._runtime.identity_pin_sha256, candidate_pin)

  connect_and_snapshot()
  equal(#submitted, 3)
  equal(#scheduler.scheduled, 1)
  now_ms = tonumber(capsule.grace_deadline) + 1
  scheduler.scheduled[1].callback()
  equal(submitted[4].stage, "finalize")
  deliver("finalize", submitted[4])
  equal(capsule.tls_phase, false)
  equal(fixture.context._runtime.tls_rotation_phase, false)
  assert(not fixture.context._runtime.tls_rotation_requested)
  assert(#failures == 0, failures[1])
  equal(table.concat(stages, ","), "stage,probe,activate,finalize")
end)

test("child reconciliation failure closes READY and enters bounded backoff", function()
  local registry, proofs = new_registry()
  local fixture
  local failures = {}
  local attempts = 0
  local scheduler = {scheduled = {}}
  function scheduler:call_with_delay(delay, callback)
    local handle = {delay = delay, callback = callback}
    self.scheduled[#self.scheduled + 1] = handle
    return handle
  end
  function scheduler.cancel_timer(_scheduler, _handle) return true end
  local transport = {}
  function transport.observe_candidate(_, scope, candidate)
    candidate.tls_leaf_sha256 = TLS_LEAF_SHA256
    fixture.proof.endpoint = candidate
    assert(scope:track_socket(fixture.proof.socket))
    assert(scope:bind_verified_board(
      candidate.board_id, fixture.proof, fixture.proof.socket, candidate))
    assert(scope:transition("CONNECTING"))
    assert(scope:bind_transport(BOARD_B, "child-reconcile-socket"))
    assert(scope:prepare_hello({
      message_id = uuid(), session_nonce = BOARD_B,
      sent_at_ms = "1", expires_at_ms = "2",
      socket_marker = "child-reconcile-socket", transport_generation = 1,
      tls_leaf_sha256 = TLS_LEAF_SHA256,
    }))
    assert(scope:transition("HELLO_SENT"))
    return true
  end
  function transport.refresh(_, scope)
    assert(scope:board_authenticated({hello = "authenticated"}))
    return scope:snapshot_applied({snapshot = "adjacent"})
  end
  function transport.submit_exact()
    attempts = attempts + 1
    return true
  end
  fixture = new_context_fixture(registry, proofs, "child-reconcile", BOARD_A, {
    transport = transport,
    scheduler = scheduler,
    children = {
      reconcile = function() return nil, "child_mapping_conflict" end,
      purge = function() return true end,
    },
    on_error = function(code) failures[#failures + 1] = code end,
  })
  assert(fixture.context:start()); fixture.thread:run_all()
  assert(fixture.context:observeCandidate({
    board_id = BOARD_A, host = "192.0.2.31", port = 51837,
  }))
  fixture.thread:run_all()
  assert(fixture.context:refresh()); fixture.thread:run_all()
  equal(failures[1], "child_mapping_conflict")
  equal(fixture.context._runtime.phase_state.name, "BACKOFF")
  assert(not fixture.context._runtime.snapshot_ready)
  assert(next(fixture.context._runtime.sockets) == nil)
  equal(#scheduler.scheduled, 1)
  equal(attempts, 0)
end)

test("same logical intent ID with changed payload fails closed", function()
  local registry, proofs = new_registry()
  local failures = {}
  local fixture = new_context_fixture(registry, proofs, "collision", BOARD_A, {
    on_error = function(code) failures[#failures + 1] = code end,
  })
  local intent_id = uuid()
  local record_id = uuid()
  assert(fixture.context:start())
  fixture.thread:run_all()
  assert(fixture.context:submitIntent(
    logical_intent(intent_id, record_id, "approve", 1)))
  assert(fixture.context:submitIntent(
    logical_intent(intent_id, record_id, "reject", 1)))
  fixture.thread:run_all()
  equal(#fixture.capsule.enqueued, 1)
  equal(fixture.context._runtime.phase_state.name, "BACKOFF")
  equal(failures[1], "logical_intent_id_collision")
end)

test("N board actors and parent-record child mappings remain isolated", function()
  local registry, proofs = new_registry()
  local boards = {BOARD_A, BOARD_B, BOARD_C, BOARD_D}
  local fixtures = {}
  local intent_id = uuid()
  local record_id = uuid()
  for index, board_id in ipairs(boards) do
    fixtures[index] = new_context_fixture(registry, proofs, tostring(index), board_id)
    assert(fixtures[index].context:start())
    fixtures[index].thread:run_all()
    assert(fixtures[index].context:submitIntent(
      logical_intent(intent_id, record_id, "approve", 1)))
    assert(registry:bind_child(
      fixtures[index].context, "child-" .. tostring(index), record_id
    ))
  end

  fixtures[1].thread:run_all()
  equal(#fixtures[1].capsule.enqueued, 1)
  for index = 2, #fixtures do equal(#fixtures[index].capsule.enqueued, 0) end

  for index = 2, #fixtures do fixtures[index].thread:run_all() end
  for index, fixture in ipairs(fixtures) do
    equal(#fixture.capsule.enqueued, 1)
    equal(registry:child_for_record(fixtures[index].parent_id, record_id),
      "child-" .. tostring(index))
    local owner, routed_parent_id, routed_record_id =
        registry:context_for_child("child-" .. tostring(index))
    equal(owner, fixture.context)
    equal(routed_parent_id, fixture.parent_id)
    equal(routed_record_id, record_id)
  end
end)

test("verified duplicate board identity quarantines both contexts", function()
  local registry, proofs = new_registry()
  local first = new_context_fixture(registry, proofs, "first", BOARD_A)
  local second = new_context_fixture(registry, proofs, "second", BOARD_A)
  assert(first.context:start()); assert(second.context:start())
  first.thread:run_all(); second.thread:run_all()
  assert(registry:bind_child(first.context, "first-child", "same-record"))
  assert(registry:bind_child(second.context, "second-child", "same-record"))

  assert(registry:bind_verified_board(
    first.context, BOARD_A, first.proof, first.proof.socket, first.proof.endpoint))
  local bound, err = registry:bind_verified_board(
    second.context, BOARD_A, second.proof,
    second.proof.socket, second.proof.endpoint)
  assert(not bound); equal(err, "duplicate_verified_board_identity")
  assert(registry:is_quarantined(first.context))
  assert(registry:is_quarantined(second.context))
  local routed, route_err = registry:context_for_board(BOARD_A)
  assert(routed == nil); equal(route_err, "verified_board_identity_quarantined")
  assert(registry:context_for_child("first-child") == nil)
  assert(registry:context_for_child("second-child") == nil)
  assert(registry:child_for_record(first.parent_id, "same-record") == nil)
  assert(registry:child_for_record(second.parent_id, "same-record") == nil)

  first.thread:run_all(); second.thread:run_all()
  equal(first.capsule.quarantine_reasons[1], "duplicate_verified_board_identity")
  equal(second.capsule.quarantine_reasons[1], "duplicate_verified_board_identity")
  equal(first.context._runtime.phase_state.name, "IDENTITY_COLLISION")
  equal(second.context._runtime.phase_state.name, "IDENTITY_COLLISION")
end)

test("unauthenticated duplicate mDNS candidates never create durable quarantine", function()
  local registry, proofs = new_registry()
  local first = new_context_fixture(registry, proofs, "hint-a", BOARD_A)
  local second = new_context_fixture(registry, proofs, "hint-b", BOARD_A)
  assert(first.context:start()); assert(second.context:start())
  assert(first.context:observeCandidate({
    board_id = BOARD_A, host = "192.0.2.21", port = 51837,
  }))
  assert(second.context:observeCandidate({
    board_id = BOARD_A, host = "192.0.2.22", port = 51837,
  }))
  first.thread:run_all(); second.thread:run_all()

  assert(not registry:is_quarantined(first.context))
  assert(not registry:is_quarantined(second.context))
  equal(#first.capsule.quarantine_reasons, 0)
  equal(#second.capsule.quarantine_reasons, 0)
  assert(registry:context_for_board(BOARD_A) == nil)
end)

test("raw discovery candidates expire from transient actor memory", function()
  local registry, proofs = new_registry()
  local now_ms = 1000
  local fixture = new_context_fixture(registry, proofs, "ttl", BOARD_A, {
    now_ms = function() return now_ms end,
    candidate_ttl_ms = 1000,
  })
  assert(fixture.context:start())
  fixture.thread:run_all()
  assert(fixture.context:observeCandidate({
    board_id = BOARD_A, host = "192.0.2.40", port = 51837,
  }))
  fixture.thread:run_all()
  assert(next(fixture.context._runtime.candidates) ~= nil)

  now_ms = 2001
  assert(fixture.context:refresh())
  fixture.thread:run_all()
  assert(next(fixture.context._runtime.candidates) == nil)
  equal(#fixture.capsule.quarantine_reasons, 0)
end)

test("verifier rejection cannot bind or quarantine a raw board claim", function()
  local registry, proofs = new_registry()
  local fixture = new_context_fixture(registry, proofs, "reject", BOARD_A)
  local bound, err = registry:bind_verified_board(
    fixture.context, BOARD_A, {board_id = BOARD_A, nonce = "forged"},
    fixture.proof.socket, fixture.proof.endpoint
  )
  assert(not bound); equal(err, "board_identity_verification_failed")
  assert(not registry:is_quarantined(fixture.context))
  assert(registry:context_for_board(BOARD_A) == nil)
end)

test("verified identity requires the exact actor-tracked socket and endpoint", function()
  local registry, proofs = new_registry()
  local fixture
  local observed = {}
  local transport = {}
  function transport.observe_candidate(_, scope, candidate)
    candidate.tls_leaf_sha256 = TLS_LEAF_SHA256
    fixture.proof.endpoint = candidate
    local foreign_socket = {name = "foreign"}
    local value, err = scope:bind_verified_board(
      candidate.board_id, fixture.proof, foreign_socket, candidate)
    assert(value == nil); equal(err, "verified_board_socket_not_tracked")

    assert(scope:track_socket(fixture.proof.socket))
    value, err = scope:bind_verified_board(
      candidate.board_id, fixture.proof, fixture.proof.socket, {
        board_id = BOARD_B, host = candidate.host, port = candidate.port,
      })
    assert(value == nil); equal(err, "verified_board_endpoint_invalid")

    assert(scope:bind_verified_board(
      candidate.board_id, fixture.proof,
      fixture.proof.socket, candidate))
    observed.bound = true
    return true
  end
  fixture = new_context_fixture(registry, proofs, "socket-proof", BOARD_A, {
    transport = transport,
  })
  assert(fixture.context:start()); fixture.thread:run_all()
  assert(fixture.context:observeCandidate({
    board_id = BOARD_A, host = "192.0.2.77", port = 51837,
  }))
  fixture.thread:run_all()
  assert(observed.bound)
  equal(registry:context_for_board(BOARD_A), fixture.context)
end)

test("purge is generation fenced, idempotent, and board local", function()
  local registry, proofs = new_registry()
  local log = {}
  local timer = {name = "timer-a"}
  local socket = {name = "socket-a"}
  local scheduler = {cancelled = {}}
  function scheduler:cancel_timer(handle)
    self.cancelled[handle] = (self.cancelled[handle] or 0) + 1
    log[#log + 1] = "A:timer.cancel"
    return true
  end
  local children = {purge_count = 0}
  function children:purge(_scope, _generation)
    self.purge_count = self.purge_count + 1
    log[#log + 1] = "A:children.purge"
    return true
  end
  local transport = {}
  function transport.start(_self, scope)
    log[#log + 1] = "A:transport.start"
    assert(scope:track_timer(timer))
    assert(scope:track_socket(socket))
    assert(scope:replace_session({pairing_token = "not-for-output", nonce = "volatile"}))
    return true
  end
  function transport.stop(_self)
    log[#log + 1] = "A:transport.stop"
    return true
  end
  function transport.close_socket(_self)
    log[#log + 1] = "A:socket.close"
    return true
  end
  function transport.refresh(_self)
    log[#log + 1] = "A:late.refresh"
    return true
  end
  function transport.submit_exact(_self)
    log[#log + 1] = "A:late.intent"
    return true
  end

  local first = new_context_fixture(registry, proofs, "A", BOARD_A, {
    log = log,
    scheduler = scheduler,
    children = children,
    transport = transport,
  })
  local second = new_context_fixture(registry, proofs, "B", BOARD_B)
  assert(registry:bind_child(first.context, "child-a", "record"))
  assert(registry:bind_child(second.context, "child-b", "record"))

  assert(first.context:start())
  first.thread:run_all()
  assert(first.context:submitIntent(logical_intent()))
  assert(first.context:purge("parent_removed"))
  local accepted, reject_err = first.context:submitIntent(logical_intent())
  assert(accepted == nil); equal(reject_err, "board_context_stopping")
  accepted, reject_err = first.context:refresh()
  assert(accepted == nil); equal(reject_err, "board_context_stopping")
  assert(first.context:purge("parent_removed"))
  first.thread:run_all()

  equal(first.capsule.purge_count, 1)
  equal(first.capsule.marker_count, 1)
  equal(children.purge_count, 1)
  equal(scheduler.cancelled[timer], 1)
  assert(first.thread.unregistered[socket] == nil)
  equal(first.context._runtime.phase_state.name, "PURGED")
  assert(first.context._runtime.phase_state.generation > 0)
  assert(next(first.context._runtime.session) == nil)
  assert(next(first.context._runtime.intents) == nil)
  assert(next(first.context._runtime.candidates) == nil)
  assert(registry:context_for_parent(first.parent_id) == nil)
  assert(registry:context_for_child("child-a") == nil)
  equal(registry:context_for_parent(second.parent_id), second.context)
  equal(registry:context_for_child("child-b"), second.context)
  equal(second.capsule.purge_count, 0)

  local flattened = table.concat(log, ",")
  assert(string.find(flattened, "A:timer.cancel", 1, true))
  assert(string.find(flattened, "A:socket.close", 1, true))
  assert(not string.find(flattened, "A:late.refresh", 1, true))
  assert(not string.find(flattened, "A:late.intent", 1, true))

  -- A later duplicate purge remains a harmless queued no-op.
  assert(first.context:purge("parent_removed"))
  first.thread:run_all()
  equal(first.capsule.purge_count, 1)
  equal(children.purge_count, 1)
end)

test("failed handle cleanup stays STOPPING and succeeds only after retry", function()
  local registry, proofs = new_registry()
  local timer = {}
  local socket = {}
  local cancel_attempts = 0
  local close_attempts = 0
  local scheduler = {}
  function scheduler.cancel_timer(_self, _handle)
    cancel_attempts = cancel_attempts + 1
    if cancel_attempts == 1 then error("injected cancellation failure") end
    return true
  end
  local transport = {}
  function transport.start(_self, scope)
    assert(scope:track_timer(timer))
    assert(scope:track_socket(socket))
    return true
  end
  function transport.stop(_self) return true end
  function transport.close_socket(_self)
    close_attempts = close_attempts + 1
    return close_attempts > 1
  end
  local thread = fake_thread()
  local fixture = new_context_fixture(registry, proofs, "retry", BOARD_A, {
    thread = thread,
    scheduler = scheduler,
    transport = transport,
    children = {
      reconcile = function() return true end,
      purge = function() return true end,
    },
  })

  assert(fixture.context:start()); thread:run_all()
  assert(fixture.context:purge("parent_removed")); thread:run_all()
  equal(fixture.context._runtime.phase_state.name, "STOPPING")
  assert(not fixture.context._runtime.purge_complete)
  assert(fixture.context._runtime.timers[timer])
  assert(fixture.context._runtime.sockets[socket])

  assert(fixture.context:purge("parent_removed")); thread:run_all()
  equal(fixture.context._runtime.phase_state.name, "PURGED")
  assert(fixture.context._runtime.purge_complete)
  equal(cancel_attempts, 2)
  equal(close_attempts, 2)
  assert(next(fixture.context._runtime.timers) == nil)
  assert(next(fixture.context._runtime.sockets) == nil)
end)

test("duplicate child identity cannot bridge two board contexts", function()
  local registry, proofs = new_registry()
  local first = new_context_fixture(registry, proofs, "child-a", BOARD_A)
  local second = new_context_fixture(registry, proofs, "child-b", BOARD_B)
  assert(registry:bind_child(first.context, "global-child", "record-a"))
  local bound, err = registry:bind_child(second.context, "global-child", "record-b")
  assert(not bound); equal(err, "duplicate_child_mapping")
  assert(registry:is_quarantined(first.context))
  assert(registry:is_quarantined(second.context))
  assert(registry:context_for_child("global-child") == nil)
end)

test("quarantine callback queue failure stays latched and is retryable", function()
  local registry, proofs = new_registry()
  local fixture = new_context_fixture(registry, proofs, "queue-retry", BOARD_A)
  assert(fixture.context:start()); fixture.thread:run_all()
  local original_queue = fixture.thread.queue_event
  local fail_next = true
  function fixture.thread:queue_event(callback, ...)
    if fail_next then fail_next = false; error("injected queue failure") end
    return original_queue(self, callback, ...)
  end
  local delivered, delivery_err = registry:quarantine_context(
    fixture.context, "manual_quarantine")
  assert(delivered == nil); equal(delivery_err, "quarantine_callback_queue_failed")
  assert(registry:is_quarantined(fixture.context))
  local status = registry:quarantine_delivery(fixture.context)
  assert(status.pending); equal(status.attempts, 1)

  assert(registry:retry_quarantine(fixture.context)); fixture.thread:run_all()
  status = registry:quarantine_delivery(fixture.context)
  assert(not status.pending); equal(status.attempts, 2)
  assert(fixture.context._runtime.quarantine_complete)
end)

test("quarantine rejects false descriptor and succeeds on explicit retry", function()
  local registry, proofs = new_registry()
  local fixture = new_context_fixture(registry, proofs, "descriptor-retry", BOARD_A)
  assert(fixture.context:start()); fixture.thread:run_all()
  local original_quarantine = fixture.capsule.quarantine
  local calls = 0
  function fixture.capsule:quarantine(scope, marker)
    calls = calls + 1
    if calls == 1 then return {quarantined = false} end
    return original_quarantine(self, scope, marker)
  end
  assert(registry:quarantine_context(fixture.context, "descriptor_invalid"))
  fixture.thread:run_all()
  assert(not fixture.context._runtime.quarantine_complete)
  equal(fixture.context._runtime.phase_state.name, "IDENTITY_COLLISION")
  assert(registry:retry_quarantine(fixture.context)); fixture.thread:run_all()
  assert(fixture.context._runtime.quarantine_complete)
  equal(calls, 2)
end)

test("quarantine stale readback never completes before retry", function()
  local registry, proofs = new_registry()
  local fixture = new_context_fixture(registry, proofs, "readback-retry", BOARD_A)
  assert(fixture.context:start()); fixture.thread:run_all()
  local original_quarantine = fixture.capsule.quarantine
  local original_read = fixture.capsule.read_committed
  local stale_once = true
  function fixture.capsule:quarantine(scope, marker)
    return original_quarantine(self, scope, marker)
  end
  function fixture.capsule:read_committed(...)
    if stale_once then stale_once = false; return nil end
    return original_read(self, ...)
  end
  assert(registry:quarantine_context(fixture.context, "readback_stale"))
  fixture.thread:run_all()
  assert(not fixture.context._runtime.quarantine_complete)
  assert(registry:retry_quarantine(fixture.context)); fixture.thread:run_all()
  assert(fixture.context._runtime.quarantine_complete)
end)

test("restart from durable quarantine never starts transport", function()
  local registry, proofs = new_registry()
  local parent_id = uuid()
  local log = {}
  local body = capsule_schema.new_body(BOARD_A)
  body.migration = {phase = "QUARANTINED", reason_code = "restart_quarantine"}
  local capsule = new_capsule("restart-quarantine", log, parent_id, BOARD_A)
  capsule.current = assert(capsule_schema.genesis(BOARD_A, parent_id, body))
  local fixture = new_context_fixture(
    registry, proofs, "restart-quarantine", BOARD_A,
    {parent_id = parent_id, capsule = capsule, log = log}
  )
  assert(fixture.context:start()); fixture.thread:run_all()
  equal(fixture.context._runtime.phase_state.name, "IDENTITY_COLLISION")
  assert(fixture.context._runtime.quarantine_complete)
  assert(registry:is_quarantined(fixture.context))
  assert(not string.find(table.concat(log, ","), "transport.start", 1, true))
end)

test("actor failures use one bounded tracked backoff wakeup", function()
  local registry, proofs = new_registry()
  local scheduler = {scheduled = {}, cancelled = {}}
  function scheduler:call_with_delay(delay, callback)
    local handle = {index = #self.scheduled + 1}
    self.scheduled[#self.scheduled + 1] = {
      delay = delay, callback = callback, handle = handle,
    }
    return handle
  end
  function scheduler:cancel_timer(handle)
    self.cancelled[handle] = true
    return true
  end
  local starts = 0
  local transport = {}
  function transport.start()
    starts = starts + 1
    if starts < 3 then return nil, "injected_start_failure" end
    return true
  end
  local fixture = new_context_fixture(registry, proofs, "backoff", BOARD_A, {
    scheduler = scheduler,
    transport = transport,
    jitter_ms = function(minimum, maximum)
      return math.floor((minimum + maximum) / 2)
    end,
  })

  assert(fixture.context:start()); fixture.thread:run_all()
  equal(fixture.context._runtime.phase_state.name, "BACKOFF")
  equal(#scheduler.scheduled, 1)
  equal(scheduler.scheduled[1].delay, 2)
  assert(fixture.context._runtime.timers[scheduler.scheduled[1].handle])

  scheduler.scheduled[1].callback()
  equal(fixture.context._runtime.phase_state.name, "BACKOFF")
  equal(#scheduler.scheduled, 2)
  equal(scheduler.scheduled[2].delay, 3)
  assert(fixture.context._runtime.timers[scheduler.scheduled[2].handle])

  scheduler.scheduled[2].callback()
  equal(starts, 3)
  equal(fixture.context._runtime.phase_state.name, "OFFLINE")
  assert(fixture.context._runtime.backoff_timer == nil)
  assert(next(fixture.context._runtime.timers) == nil)
  equal(fixture.context._runtime.backoff_delay_ms, 2000)
end)

test("all-old batches skip authority work but mixed or malformed batches cannot", function()
  local registry, proofs = new_registry()
  local fixture, authorized, applied = nil, 0, 0
  local sample = {recordId=uuid(), registrationId=BOARD_A,
    deviceId=BOARD_B, credentialGeneration="2", statusGeneration="3",
    boardRevision="4", policyRevision="5", sampleSequence="6", distanceMm=1200,
    quality=90, qualityValid=true, securityMode="productionProvisionedSts",
    authenticated=true, measuredAtMs="1000"}
  local children = {purge=function() return true end, expire_telemetry=function() return true end,
    apply_telemetry=function() applied=applied+1; return true end}
  local transport = {}
  function transport.start(_, scope)
    local state=fixture.context._runtime
    state.phase_state.name, state.snapshot_ready="READY", true
    state.snapshot={proof_digest=commit_digest(1)}; state.session={clock_shift_ms=100}
    local payload={samples={sample}}
    assert(require("domain.schema").validate("ranging.batch", payload))
    local stale={message_type="ranging.batch", sent_at_ms="4900", payload=payload}
    for _=1,10 do equal(scope:telemetry_applied(stale, 5000), "expired") end
    local single={message_type="ranging.sample", sent_at_ms="4900", payload=sample}
    equal(scope:telemetry_applied(single, 5000), "expired")
    state.active_message_id=uuid()
    equal(scope:telemetry_applied(stale, 5000), true)
    state.active_message_id=nil
    state.active_rotation_marker={}
    equal(scope:telemetry_applied(single, 5000), true)
    state.active_rotation_marker=nil
    equal(authorized,0); equal(applied,0)
    for _, mutate in ipairs({
      function(p)
        local fresh=assert(canonical.snapshot(sample))
        fresh.recordId=uuid(); fresh.measuredAtMs="4900"; p.samples[2]=fresh
      end,
      function(p) p.samples[1].measuredAtMs="invalid" end,
      function(p) p.samples[1].measuredAtMs="18446744073709551615" end,
      function(p) p.samples[2]=p.samples[1] end,
      function(p) p.samples[1].distanceMm=nil end,
    }) do
      local changed=assert(canonical.snapshot(payload)); mutate(changed)
      assert(scope:telemetry_applied({message_type="ranging.batch",sent_at_ms="4900",payload=changed}, 5000))
    end
    equal(authorized,5)
    return true
  end
  fixture=new_context_fixture(registry,proofs,"A",BOARD_A,{
    children=children,transport=transport,now_ms=function() return 5000 end,
  })
  function fixture.capsule.authorize_telemetry() authorized=authorized+1; return {samples={}} end
  assert(fixture.context:start()); fixture.thread:run_all()
  equal(authorized,5)
end)

test("one measurement timer follows deadlines without traffic and ignores cancelled callbacks", function()
  local registry, proofs = new_registry()
  local fixture
  local now, due, expirations = 1000, 6000, 0
  local scheduler={timers={}}
  function scheduler:call_with_delay(seconds, callback)
    local handle={seconds=seconds,callback=callback}; self.timers[#self.timers+1]=handle; return handle
  end
  function scheduler.cancel_timer(_, handle) handle.cancelled=true; return handle end
  local children={purge=function() return true end, next_expiry=function() return due end,
    disconnect=function() due=nil; return true end}
  function children.expire_telemetry(_,scope,observed)
    assert(scope:assert_actor()); equal(observed,now)
    if due and now>=due then due=nil; expirations=expirations+1 end
    return true
  end
  local transport={start=function()
    fixture.context._runtime.phase_state.name="READY"
    fixture.context._runtime.snapshot_ready=true
    return true
  end}
  fixture=new_context_fixture(registry,proofs,"A",BOARD_A,{
    children=children,transport=transport,scheduler=scheduler,now_ms=function() return now end,
  })
  assert(fixture.context:start()); fixture.thread:run_all()
  equal(#scheduler.timers,1); equal(scheduler.timers[1].seconds,5)
  due=8000 -- New samples move the deadline, reusing the existing earlier timer.
  for _=1,100 do assert(fixture.context:refresh(true)); fixture.thread:run_all() end
  equal(#scheduler.timers,1)
  local cache, computations = require("domain.computation_cache"), 0
  local pure = cache.wrap(function(value) computations=computations+1; return value end,
    function(value) return value end)
  local function warm()
    assert(cache.run_owned(fixture.context, true, function() return pure("same-proof") end))
    equal(computations, 1)
  end
  warm()
  now=6000; scheduler.timers[1].callback()
  warm() -- A display-freshness timer must not discard pure validation results.
  equal(expirations,0); equal(#scheduler.timers,2); equal(scheduler.timers[2].seconds,2)
  now=8000; scheduler.timers[2].callback()
  warm()
  equal(expirations,1); equal(fixture.context._runtime.measurement_timer,nil)
  equal(next(fixture.context._runtime.timers),nil)
  due=9000; assert(fixture.context:refresh(true)); fixture.thread:run_all()
  warm() -- Refreshing the presentation also leaves pure inputs unchanged.
  local pending=scheduler.timers[3]
  assert(fixture.context:stop()); fixture.thread:run_all()
  assert(pending.cancelled); now=9000; pending.callback()
  equal(expirations,1); equal(next(fixture.context._runtime.timers),nil)
end)

test("repeated discovery observations keep one pending candidate with the newest hint", function()
  local registry, proofs = new_registry()
  local fixture = new_context_fixture(registry, proofs, "discovery-pressure", BOARD_A)
  assert(fixture.context:start()); fixture.thread:run_all()
  for i = 1, 500 do
    assert(fixture.context:observeCandidate({board_id = BOARD_A, host = "192.0.2.30",
      port = 51837, pairing = i == 500 and "button" or "paired"}))
    equal(#fixture.thread.events, 1)
    equal(fixture.context._runtime.pending_public_events, 1)
  end
  equal(fixture.context._runtime.pending_candidate.payload.pairing, "button")
  fixture.thread:run_all()
  equal(fixture.context._runtime.pending_candidate, nil)
  equal(fixture.context._runtime.pending_public_events, 0)
  local original = fixture.thread.queue_event
  fixture.thread.queue_event = function() return false end
  assert(not fixture.context:observeCandidate({board_id = BOARD_A, host = "192.0.2.30", port = 51837}))
  equal(fixture.context._runtime.pending_candidate, nil)
  fixture.thread.queue_event = original
  assert(fixture.context:observeCandidate({board_id = BOARD_A, host = "192.0.2.30", port = 51837}))
  equal(#fixture.thread.events, 1)
end)

io.write(string.format("Board registry/context tests passed: %d\n", completed))
