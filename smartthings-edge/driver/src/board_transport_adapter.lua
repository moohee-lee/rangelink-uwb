-- Per-parent SmartThings Edge transport ownership.  This adapter deliberately
-- owns no process-global session, socket, timer, or callback state.  The
-- BoardContext actor remains the only authority allowed to mutate a capsule.
local board_identity = require "domain.board_identity"
local canonical = require "domain.canonical"
local config = require "config"
local metrics = require "runtime_metrics"
local capsule_schema = require "domain.capsule_schema"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"
local registration_configuration = require "registration_configuration"
local wifi_power_configuration = require "wifi_power_configuration"

local adapter = {}
adapter.__index = adapter
local MAX_BATCH_VERSION = 4

local EVENT_KIND = {
  TLS_ESTABLISHED = true,
  CLAIM_RECEIVED = true,
  CONTROL_RESULT_RECEIVED = true,
  BOARD_AUTHENTICATED = true,
  SNAPSHOT_RECEIVED = true,
  REGISTRATION_CONFIGURED = true,
  WIFI_POWER_CONFIGURED = true,
  TELEMETRY_BATCH_CONFIGURED = true,
  RECEIPT_ACKNOWLEDGED = true,
  RESULT_RECEIVED = true,
  ROTATION_RESULT_RECEIVED = true,
  TLS_ROTATION_RESULT_RECEIVED = true,
  TELEMETRY_RECEIVED = true,
  HEARTBEAT_RECEIVED = true,
  TRANSPORT_CLOSED = true,
  TRANSPORT_FAILED = true,
  TIMER_FIRED = true,
}

local TRANSPORT_MARKER_FIELDS = {
  "context_incarnation", "actor_generation", "transport_generation",
  "session_binding", "socket_marker",
}

-- BoardContext's actor envelope permits 4 KiB strings.  Hello results and
-- application results have fixed protocol maxima below this value.  A snapshot
-- may be a 6,304-byte wire frame, so it crosses this boundary only as its
-- bounded decoded table plus canonical digest, never as the raw JSON string.
local MAX_ACTOR_EXACT_EVIDENCE_BYTES = 4096

local AUTH_PAYLOAD_FIELDS = {
  hello_request_digest = true,
  hello_result_digest = true, exact_hello_result = true,
}

local CLAIM_PAYLOAD_FIELDS = {
  session_binding = true, exact_claim_result = true,
  claim_result_digest = true,
}

local SNAPSHOT_PAYLOAD_FIELDS = {
  snapshot = true, snapshot_envelope_digest = true,
}

local RESULT_PAYLOAD_FIELDS = {
  intent_id = true, message_id = true, continue_session = true,
  exact_result = true, result_payload_digest = true,
}

local ROTATION_RESULT_PAYLOAD_FIELDS = {
  stage = true, message_id = true,
  exact_result = true, result_payload_digest = true,
}

local CLOSE_PAYLOAD_FIELDS = {
  intent_id = true, message_id = true, close_generation = true,
  request_digest = true, close_event_digest = true,
}

local function finite_integer(value)
  return type(value) == "number" and value == math.floor(value)
      and value ~= math.huge and value ~= -math.huge
end

local function bounded_integer(value, minimum, maximum)
  return finite_integer(value) and value >= minimum and value <= maximum
end

local function nonempty(value, maximum)
  return type(value) == "string" and #value > 0 and #value <= maximum
end

local digest = canonical.is_digest

local function socket_value(value)
  local kind = type(value)
  return (kind == "table" or kind == "userdata") and value ~= nil
end

local exact_keys = canonical.exact_keys

local function marker_matches(left, right)
  if type(left) ~= "table" or type(right) ~= "table" then return false end
  for _, field in ipairs(TRANSPORT_MARKER_FIELDS) do
    if left[field] ~= right[field] then return false end
  end
  return true
end

local function safe_reason(value, fallback)
  if type(value) ~= "string" or #value == 0 then return fallback end
  if #value > 128 then return string.sub(value, 1, 128) end
  return value
end

local function without_key(value, omitted)
  local result = {}
  for key, item in next, value do
    if key ~= omitted then result[key] = item end
  end
  return result
end

local function call_scope(scope, method, ...)
  local callback = type(scope) == "table" and scope[method] or nil
  if type(callback) ~= "function" then
    return nil, "transport_scope_method_missing_" .. method
  end
  local ok, first, second = pcall(callback, scope, ...)
  if not ok then return nil, "transport_scope_callback_failed_" .. method end
  if first == nil or first == false then
    return nil, type(second) == "string" and second
        or "transport_scope_rejected_" .. method
  end
  return first
end

local function valid_event_payload(kind, value)
  if kind == "RECEIPT_ACKNOWLEDGED" then return exact_keys(value, {digest=true}) and digest(value.digest) end
  if kind == "TELEMETRY_BATCH_CONFIGURED" then
    return exact_keys(value, {session_binding=true}) and board_identity.valid(value.session_binding)
  end
  if kind == "WIFI_POWER_CONFIGURED" then
    return exact_keys(value, {digest = true, configured = true})
      and digest(value.digest) and type(value.configured) == "boolean"
  end
  if kind == "REGISTRATION_CONFIGURED" then
    return exact_keys(value, {session_binding = true, configured = true})
      and board_identity.valid(value.session_binding) and type(value.configured) == "boolean"
  end
  if kind == "CLAIM_RECEIVED" then
    return exact_keys(value, CLAIM_PAYLOAD_FIELDS)
        and board_identity.valid(value.session_binding)
        and type(value.exact_claim_result) == "string"
        and #value.exact_claim_result >= 2
        and #value.exact_claim_result <= MAX_ACTOR_EXACT_EVIDENCE_BYTES
        and digest(value.claim_result_digest)
        and sha256.hex(value.exact_claim_result) == value.claim_result_digest
  end
  if kind == "BOARD_AUTHENTICATED" or kind == "CONTROL_RESULT_RECEIVED" then
    return exact_keys(value, AUTH_PAYLOAD_FIELDS)
        and digest(value.hello_request_digest)
        and digest(value.hello_result_digest)
        and type(value.exact_hello_result) == "string"
        and #value.exact_hello_result >= 2
        and #value.exact_hello_result <= MAX_ACTOR_EXACT_EVIDENCE_BYTES
        and sha256.hex(value.exact_hello_result) == value.hello_result_digest
  end
  if kind == "SNAPSHOT_RECEIVED" then
    return exact_keys(value, SNAPSHOT_PAYLOAD_FIELDS)
        and type(value.snapshot) == "table"
        and digest(value.snapshot_envelope_digest)
        and canonical.digest(value.snapshot) == value.snapshot_envelope_digest
  end
  if kind == "RESULT_RECEIVED" or kind == "ROTATION_RESULT_RECEIVED"
      or kind == "TLS_ROTATION_RESULT_RECEIVED" then
    local fields_valid
    if kind == "RESULT_RECEIVED" then
      fields_valid = exact_keys(value, RESULT_PAYLOAD_FIELDS)
        and capsule_schema.valid_parent_id(value.intent_id)
        and (value.continue_session == nil or type(value.continue_session) == "boolean")
    else
      local stage = value.stage
      local stage_valid = kind == "ROTATION_RESULT_RECEIVED"
        and (stage == "prepare" or stage == "prove" or stage == "commit")
        or kind == "TLS_ROTATION_RESULT_RECEIVED"
          and (stage == "stage" or stage == "probe" or stage == "activate" or stage == "finalize")
      fields_valid = stage_valid and exact_keys(value, ROTATION_RESULT_PAYLOAD_FIELDS)
    end
    return fields_valid
        and capsule_schema.valid_parent_id(value.message_id)
        and type(value.exact_result) == "string"
        and #value.exact_result >= 2
        and #value.exact_result <= MAX_ACTOR_EXACT_EVIDENCE_BYTES
        and digest(value.result_payload_digest)
        and sha256.hex(value.exact_result) == value.result_payload_digest
  end
  if kind == "TRANSPORT_CLOSED" then
    return exact_keys(value, CLOSE_PAYLOAD_FIELDS)
        and capsule_schema.valid_parent_id(value.intent_id)
        and capsule_schema.valid_parent_id(value.message_id)
        and uint.valid(value.close_generation, 20)
        and digest(value.request_digest)
        and digest(value.close_event_digest)
  end
  if kind == "TRANSPORT_FAILED" then
    return exact_keys(value, {reason = true}) and nonempty(value.reason, 128)
  end
  return kind == "TLS_ESTABLISHED" or kind == "TIMER_FIRED"
end

local function snapshot(self, value)
  local ok, copied, err = pcall(canonical.snapshot, value, self._copy_limits)
  if not ok or copied == nil then
    return nil, err or "transport_snapshot_failed"
  end
  return copied
end

function adapter:_now_ms()
  local ok, value = pcall(self._clock)
  if not ok or not finite_integer(value) or value < 0 then
    return nil, "transport_clock_unavailable"
  end
  if value < self._last_now_ms then value = self._last_now_ms end
  self._last_now_ms = value
  return value
end

local function assert_scope(self, scope)
  local actor, actor_err = call_scope(scope, "assert_actor")
  if not actor then return nil, actor_err end
  local parent_id, parent_err = call_scope(scope, "parent_id")
  if not parent_id then return nil, parent_err end
  if parent_id ~= self._parent_id then return nil, "transport_scope_parent_mismatch" end
  if type(scope.expected_board_id) == "function" then
    local ok, board_id = pcall(scope.expected_board_id, scope)
    if not ok or (board_id ~= nil and board_id ~= self._board_id) then
      return nil, "transport_scope_board_mismatch"
    end
  end
  return true
end

function adapter:_cancel_deadline(socket)
  local watch = self._deadline_watch
  if not watch or watch.socket ~= socket then return end
  self._deadline_watch = nil
  watch.ticket = nil
  if watch.handle then pcall(self._thread.cancel_timer, self._thread, watch.handle) end
end

function adapter:_schedule_deadline(watch)
  local now_ms, err = self:_now_ms()
  if not now_ms then return nil, err end
  local ticket = {}
  watch.ticket = ticket
  local ok, handle = pcall(self._thread.call_with_delay, self._thread,
    math.max(0.001, (watch.due_ms - now_ms) / 1000), function()
      if self._deadline_watch ~= watch or watch.ticket ~= ticket then return end
      watch.ticket, watch.handle = nil, nil
      local current = self:_now_ms()
      if not current then self:_callback_fail_closed(watch.socket); return end
      if current < watch.due_ms then
        if not self:_schedule_deadline(watch) then self:_callback_fail_closed(watch.socket) end
        return
      end
      local reader = self._active_reader
      if reader and reader.socket == watch.socket then self:_socket_ready(reader, true, current) end
      -- A callback may finish while the actor is still committing. Its next
      -- rearm installs the remaining absolute deadline or a fresh idle period.
    end, "uwb-read")
  if not ok or handle == nil or handle == false then
    watch.ticket = nil
    return nil, "transport_deadline_schedule_failed"
  end
  watch.handle = handle
  return true
end

function adapter:_unregister_watch(socket, keep_deadline)
  if not keep_deadline then self:_cancel_deadline(socket) end
  local ok, result = pcall(
    self._thread.unregister_socket, self._thread, socket)
  if not ok or result == false then
    return nil, "transport_socket_unregister_failed"
  end
  self._registrations[socket] = nil
  if self._active_reader and self._active_reader.socket == socket then
    self._active_reader = nil
  end
  return true
end

function adapter:_raw_close(socket)
  if not socket_value(socket) or self._closed_sockets[socket] then return true end
  self:_cancel_deadline(socket)
  local method_ok, close_method = pcall(function() return socket.close end)
  if not method_ok or type(close_method) ~= "function" then
    return nil, "transport_socket_close_unavailable"
  end
  local ok, result = pcall(close_method, socket)
  if not ok or result == false then return nil, "transport_socket_close_failed" end
  self._closed_sockets[socket] = true
  if self._socket == socket then
    -- A lost reply can be a transient link failure. Give a version that this
    -- board previously acknowledged one more attempt before trying older peers.
    if self._batch_pending then
      if self._batch_retry_version == self._batch_version then self._batch_retry_version = nil
      elseif self._batch_version == 1 then self._batch_disabled = true
      else self._batch_version = self._batch_version - 1 end
    end
    self._batch_pending, self._batch_applied, self._receipt_pending = nil, nil, nil
    self._last_batch_ack_ms, self._batch_sent_high_ms, self._drift = nil, nil, nil
    self._registration_pending, self._registration_sent = nil, nil
    self._power_pending, self._power_applied, self._deadline = nil, nil, nil
    self._expired_since, self._last_expired_ms, self._diag_batch_acks = nil, nil, 0
    self._diag_live = false
    self._socket = nil
    self._session = nil
    self._transport_marker = nil
    self._pending = nil
    self._active_reader = nil
  end
  return true
end

function adapter:_callback_fail_closed(socket)
  self._registrations[socket] = nil
  self:_raw_close(socket)
end

-- Only classifier-owned evidence or newly constructed local failures enter
-- here. Public callers use the copying wrapper below.
local function post_owned_from_callback(self, kind, payload, marker)
  local pending_marker, marker_err = snapshot(self, marker)
  if not pending_marker then return nil, marker_err end
  self._pending = {kind = kind, marker = pending_marker}
  local ok, posted, post_err = pcall(
    self._post_transport_event,
    self._parent_id, pending_marker, kind, payload)
  if not ok or posted == nil or posted == false then
    self._pending = nil
    return nil, post_err or "transport_actor_post_failed"
  end
  return true
end

function adapter:_post_from_callback(kind, payload, marker)
  local stable, err = snapshot(self, payload)
  if not stable then return nil, err end
  return post_owned_from_callback(self, kind, stable, marker)
end

function adapter:_classify_receive_error(receive_err)
  local classifier = self._protocol.classify_receive_error
  if type(classifier) == "function" then
    local session, session_err = snapshot(self, self._session or {})
    if not session then return nil, nil, session_err end
    local ok, kind, payload = pcall(
      classifier, self._protocol, safe_reason(receive_err, "receive_failed"), session)
    if not ok then return nil, nil, "transport_receive_error_classifier_failed" end
    if kind ~= "TRANSPORT_FAILED" or type(payload) ~= "table" then
      return nil, nil, "transport_receive_error_classification_invalid"
    end
    local stable, copy_err = snapshot(self, payload)
    if not stable or not valid_event_payload(kind, stable) then
      return nil, nil, copy_err or "transport_receive_error_payload_invalid"
    end
    return kind, stable
  end
  return "TRANSPORT_FAILED", {
    reason = safe_reason(receive_err, "transport_receive_failed"),
  }
end

function adapter:_classify_frame(raw_body)
  if self._deadline then
    local now_ms, clock_err = self:_now_ms()
    if not now_ms then return nil, nil, clock_err end
    if now_ms >= self._deadline then
      return nil, nil, self._registration_pending and "registration_configuration_timeout"
        or "transport_inbound_timeout"
    end
  end
  if type(raw_body) == "string" and raw_body:sub(1, 4) == "RLK3" then
    if not self._receipt_pending or raw_body ~= "RLK3" .. self._receipt_pending:sub(5) .. string.char(1) then
      return nil, nil, "receipt_ack_reply_invalid"
    end
    return "RECEIPT_ACKNOWLEDGED", {digest=sha256.hex(self._receipt_pending)}
  end
  if type(raw_body) == "string" and raw_body:sub(1, 3) == "RLU" then
    if raw_body:sub(1, 4) ~= "RLU" .. self._batch_version
        or #raw_body ~= 27 or not self._batch_pending or raw_body:byte(27) ~= 1
        or raw_body:sub(5, 26) ~= self._batch_pending then
      return nil, nil, "batch_reply_invalid"
    end
    return "TELEMETRY_BATCH_CONFIGURED", {session_binding=self._batch_pending}
  end
  if type(raw_body) == "string" and raw_body:sub(1, 4) == "RLQ1" then
    local result = wifi_power_configuration.reply(raw_body, self._power_pending)
    if result == nil then return nil, nil, "power_reply_invalid" end
    return "WIFI_POWER_CONFIGURED", {digest = sha256.hex(self._power_pending), configured = result}
  end
  if type(raw_body) == "string" and raw_body:sub(1, 4) == "RLA1" then
    local result = self._registration_pending and registration_configuration.reply(
      raw_body, self._registration_pending)
    if not result then return nil, nil, "registration_configuration_reply_invalid" end
    return "REGISTRATION_CONFIGURED", result
  end
  local session_copy, session_err = snapshot(self, self._session or {})
  if not session_copy then return nil, nil, session_err end
  local classification_started = metrics.start()
  local ok, kind, payload, protocol_owned = pcall(
    self._protocol.classify_frame,
    self._protocol, raw_body, session_copy)
  metrics.finish(1, classification_started)
  if not ok then return nil, nil, "transport_frame_classifier_failed" end
  if kind == nil and type(payload) == "string"
      and payload:match("^protocol_[a-z_]+$") then return nil, nil, payload end
  if EVENT_KIND[kind] ~= true or kind == "TRANSPORT_CLOSED"
      or type(payload) ~= "table" then
    return nil, nil, "transport_frame_classification_invalid"
  end
  local stable, copy_err = snapshot(self, payload)
  local valid = protocol_owned == true or valid_event_payload(kind, stable)
  if not stable or not valid then
    return nil, nil, copy_err or "transport_frame_payload_invalid"
  end
  return kind, stable
end

function adapter:_socket_ready(token, timed_out, watchdog_at)
  local socket = token.socket
  -- A readiness callback can already be queued when the deadline consumes
  -- this reader. It must not unregister or close the replacement reader on
  -- the same socket, nor consume a second frame while the actor is committing.
  if self._stopped or self._socket ~= socket or self._active_reader ~= token
      or self._reader_generation ~= token.generation
      or not marker_matches(self._transport_marker, token.marker) then return end
  self._callback_active = true

  -- SmartThings registrations are level-triggered.  Every callback consumes
  -- its registration before doing any work; only actor handle_event may rearm.
  local unregistered = self:_unregister_watch(socket, true)
  if not unregistered then
    self._callback_active = false
    self:_callback_fail_closed(socket)
    return
  end
  local receive_ok, raw_body, receive_err = true, nil, "transport_inbound_timeout"
  local read_started = config.failure_diagnostics and self:_now_ms()
  -- A ready socket and its timer can appear in the same SDK select result.
  -- Before declaring an idle timeout, consume already-buffered bytes without
  -- waiting. Absolute command/configuration deadlines remain final.
  local probe = timed_out and self._deadline == nil
      and pcall(function() socket:settimeout(0) end)
  if not timed_out or probe then
    -- Preserve the normal cosock receive budget. Its blocked/error transforms
    -- can reappend a TLS partial when a timeout-zero read expires mid-frame.
    receive_ok, raw_body, receive_err = pcall(
      self._wire.receive_body, socket, self._max_frame_bytes)
  end
  local original_error = receive_err
  if probe then
    if not pcall(function() socket:settimeout(self._read_timeout) end) then receive_ok = false end
    if raw_body == nil then receive_err = "transport_inbound_timeout" end
  end
  local received_at = self:_now_ms()
  metrics.pipeline(self, 1, read_started and received_at and received_at - read_started,
    type(raw_body) == "string" and #raw_body or 0)
  local kind, payload, classify_err
  if not receive_ok then
    kind, payload, classify_err = self:_classify_receive_error(
      "transport_frame_receive_exception")
  elseif raw_body == nil then
    kind, payload, classify_err = self:_classify_receive_error(receive_err)
  elseif type(raw_body) ~= "string" or #raw_body < 2
      or #raw_body > self._max_frame_bytes then
    kind, payload, classify_err = self:_classify_receive_error(
      "transport_raw_frame_invalid")
  else
    kind, payload, classify_err = self:_classify_frame(raw_body)
  end
  if not kind then
    kind = "TRANSPORT_FAILED"
    payload = {reason = safe_reason(classify_err, "transport_frame_rejected")}
  end
  local classified_at = config.failure_diagnostics and self:_now_ms()
  metrics.pipeline(self, 2, classified_at and received_at and classified_at - received_at)
  if kind == "TRANSPORT_FAILED" and config.failure_diagnostics then
    -- Diagnostic package only: bounded error categories and timings, never
    -- peer data, plaintext frames, credentials or exception text. Keep the
    -- existing transport outcome even when diagnostics cannot be emitted.
    pcall(function()
      local reason = ({timeout=true, wantread=true, wantwrite=true, closed=true})[original_error]
          and original_error or type(original_error) == "string"
          and original_error:lower():find("eof", 1, true) and "eof" or "other"
      local due = self._deadline_watch and self._deadline_watch.due_ms
      require("safe_log")(self._parent, string.format(
        "RL rx wd=%d cause=%s gap=%d late=%d hgap=%d uptime=%d gen=%d",
        timed_out and 1 or 0, reason,
        self._last_receive_ms and received_at - self._last_receive_ms or -1,
        watchdog_at and due and math.max(0, watchdog_at - due) or -1,
        self._diag_heartbeat and received_at - self._diag_heartbeat or -1,
        self._diag_uptime or -1, tonumber(token.marker.transport_generation) or -1))
    end)
  end
  if kind == "HEARTBEAT_RECEIVED" and config.failure_diagnostics then
    self._diag_heartbeat = received_at
    self._diag_uptime = tonumber(payload.payload and payload.payload.uptimeMs) or -1
    if not self._diag_live then
      require("safe_log")(self._parent, "RL alive uptime=" .. self._diag_uptime)
      self._diag_live = true
    end
  elseif kind == "TRANSPORT_FAILED" then self._diag_live = false end
  self._last_receive_ms = received_at
  local posted, post_err = post_owned_from_callback(self, kind, payload, token.marker)
  self._callback_active = false
  if not posted then
    require("safe_log")(self._parent, "RangeLink runtime: " .. safe_reason(post_err, "callback_post_failed"))
    self:_callback_fail_closed(socket)
  end
end

function adapter:_arm_reader(scope)
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  local socket = self._socket
  if self._stopped or not socket_value(socket) or self._closed_sockets[socket] then
    return nil, "transport_socket_unavailable"
  end
  if self._callback_active then return nil, "transport_callback_active" end
  if self._pending ~= nil then return nil, "transport_event_pending" end
  if self._active_reader ~= nil or self._registrations[socket] ~= nil then
    return nil, "transport_reader_already_armed"
  end
  local marker, marker_err = snapshot(self, self._transport_marker)
  if not marker then return nil, marker_err end
  self._reader_generation = self._reader_generation + 1
  local token = {
    socket = socket,
    generation = self._reader_generation,
    marker = marker,
  }
  self._active_reader = token
  self._registrations[socket] = token
  local callback = function() self:_socket_ready(token) end
  local ok, result = pcall(
    self._thread.register_socket, self._thread, socket, callback,
    "uwb-board-" .. self._parent_id)
  if not ok or result == false then
    self._registrations[socket] = nil
    if self._active_reader == token then self._active_reader = nil end
    return nil, "transport_socket_register_failed"
  end
  local now_ms, clock_err = self:_now_ms()
  if not now_ms then self:_unregister_watch(socket); return nil, clock_err end
  local watch = self._deadline_watch
  if watch and (watch.socket ~= socket or watch.absolute ~= self._deadline) then
    self:_cancel_deadline(watch.socket)
    watch = nil
  end
  if not watch then
    watch = {socket = socket, absolute = self._deadline}
    self._deadline_watch = watch
  end
  -- Reuse one timer during ordinary traffic; only its target time changes.
  -- Absolute request/configuration bounds are never extended by telemetry.
  watch.due_ms = self._deadline or now_ms + self._read_timeout * 1000
  if not watch.handle then
    local scheduled, err = self:_schedule_deadline(watch)
    if not scheduled then self:_unregister_watch(socket); return nil, err end
  end
  return true
end

function adapter:_retain_candidate(candidate, now_ms)
  local copy, copy_err = snapshot(self, candidate)
  if not copy then return nil, copy_err end
  local host = copy.host or copy.address or copy.ip
  if not nonempty(host, 255) or not bounded_integer(copy.port, 1, 65535)
      or copy.board_id ~= self._board_id then
    return nil, "transport_candidate_invalid"
  end
  local retained = {}
  for _, key in ipairs(self._candidate_order) do
    local value = self._candidates[key]
    if value and now_ms - value.observed_at_ms <= self._candidate_ttl_ms then
      retained[#retained + 1] = key
    else
      self._candidates[key] = nil
    end
  end
  self._candidate_order = retained

  local key = host .. ":" .. tostring(copy.port)
  if self._candidates[key] then
    for index, retained_key in ipairs(self._candidate_order) do
      if retained_key == key then table.remove(self._candidate_order, index); break end
    end
  elseif #self._candidate_order >= self._max_candidates then
    local evicted = table.remove(self._candidate_order, 1)
    self._candidates[evicted] = nil
  end
  self._candidate_order[#self._candidate_order + 1] = key
  self._candidates[key] = {value = copy, observed_at_ms = now_ms}
  return copy
end

function adapter:_newest_candidate(now_ms)
  local selected
  local retained = {}
  for _, key in ipairs(self._candidate_order) do
    local value = self._candidates[key]
    if value and now_ms - value.observed_at_ms <= self._candidate_ttl_ms then
      retained[#retained + 1] = key
      selected = value.value
    else
      self._candidates[key] = nil
    end
  end
  self._candidate_order = retained
  if selected == nil then return nil end
  return snapshot(self, selected)
end

function adapter:_release_handshake(token)
  local ok, released, release_err = pcall(
    self._handshake_limiter.release,
    self._handshake_limiter_state, token)
  if not ok or released == nil or released == false then
    return nil, release_err or "tls_handshake_release_failed"
  end
  return true
end

-- Close the transport after an actor/handshake error. The short private name
-- keeps the diagnostic build within the Hub source budget without dropping guards.
function adapter:_fail(scope, socket, code)
  if self._tracked_sockets[socket] then
    self:close_socket(scope, socket)
  else
    self:_raw_close(socket)
  end
  return nil, code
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

local CLAIM_DESCRIPTOR_FIELDS = {
  kind = true, board_id = true, parent_id = true,
  pairing_credential_id = true, message_id = true,
  session_binding = true, socket_marker = true, transport_generation = true,
  tls_leaf_sha256 = true, request_digest = true, exact_request = true,
}

function adapter:_validate_claim(value, proposal, marker)
  local stable, copy_err = snapshot(self, value)
  if not stable or not exact_keys(stable, CLAIM_DESCRIPTOR_FIELDS)
      or stable.kind ~= "CLAIM_PREPARED"
      or stable.board_id ~= self._board_id
      or stable.parent_id ~= self._parent_id
      or not board_identity.valid(stable.pairing_credential_id)
      or stable.message_id ~= proposal.message_id
      or stable.session_binding ~= proposal.session_nonce
      or stable.socket_marker ~= proposal.socket_marker
      or stable.transport_generation ~= marker.transport_generation
      or stable.tls_leaf_sha256 ~= proposal.tls_leaf_sha256
      or not digest(stable.request_digest)
      or type(stable.exact_request) ~= "string"
      or #stable.exact_request < 2
      or #stable.exact_request > self._max_frame_bytes
      or sha256.hex(stable.exact_request) ~= stable.request_digest then
    return nil, copy_err or "transport_claim_descriptor_invalid"
  end
  return stable
end

function adapter:_validate_hello(value, proposal, marker)
  local stable, copy_err = snapshot(self, value)
  if not stable then return nil, copy_err end
  if not exact_keys(stable, HELLO_DESCRIPTOR_FIELDS)
      or stable.kind ~= "HELLO_COMMITTED"
      or stable.board_id ~= self._board_id
      or stable.parent_id ~= self._parent_id
      or not uint.valid(stable.capsule_generation, 20)
      or not digest(stable.capsule_digest)
      or stable.sent_at_ms ~= proposal.sent_at_ms
      or stable.session_binding ~= proposal.session_nonce
      or stable.socket_marker ~= proposal.socket_marker
      or stable.transport_generation ~= marker.transport_generation
      or type(stable.hello_kind) ~= "string"
      or not digest(stable.request_digest)
      or type(stable.exact_request) ~= "string"
      or #stable.exact_request < 2
      or #stable.exact_request > self._max_frame_bytes
      or sha256.hex(stable.exact_request) ~= stable.request_digest then
    return nil, "transport_hello_descriptor_invalid"
  end
  return stable
end

function adapter:_connect_candidate(scope, candidate)
  -- Paired requests are reserved before opening TLS. The actor still verifies
  -- the live peer and re-reads the committed head at the final write gate.
  local claim_ok, claim_mode, claim_mode_err = pcall(
    scope.claim_required, scope)
  if not claim_ok or type(claim_mode) ~= "boolean" then
    return nil, claim_mode_err or "claim_mode_invalid"
  end
  if claim_mode then
    for _, method in ipairs({
      "prepare_claim", "claim_write_allowed", "claim_applied",
      "finish_claim_transport",
    }) do
      if type(scope[method]) ~= "function" then
        return nil, "claim_scope_authority_unavailable"
      end
    end
  else
    if type(scope.prepare_hello) ~= "function" then
      return nil, "handshake_prepare_authority_unavailable"
    end
    if type(scope.handshake_write_allowed) ~= "function" then
      return nil, "handshake_write_gate_unavailable"
    end
  end
  local phase, phase_err = call_scope(scope, "phase")
  if not phase then return nil, phase_err end
  if phase ~= "VERIFYING" then return nil, "transport_candidate_out_of_phase" end

  local actor_generation = call_scope(scope, "generation")
  if actor_generation == nil then return nil, "transport_actor_generation_unavailable" end
  local transitioned, transition_err = call_scope(scope, "transition", "CONNECTING")
  if not transitioned then return nil, transition_err end

  local candidate_copy, candidate_err = snapshot(self, candidate)
  if not candidate_copy then return nil, candidate_err end

  local function connect_verified()
    local acquire_ok, token, acquire_err = pcall(
      self._handshake_limiter.acquire,
      self._handshake_limiter_state, self._maximum_concurrent_handshakes)
    if not acquire_ok or token == nil or token == false then
      return nil, acquire_err or "tls_handshake_capacity_reached"
    end
    local connect_ok, socket, peer_proof_or_err, peer_identity = pcall(
      self._connector.connect, self._connector, candidate_copy, self._board_id)
    local released, release_err = self:_release_handshake(token)
    if not released then
      if connect_ok and socket_value(socket) then self:_raw_close(socket) end
      return nil, release_err
    end
    if not connect_ok then return nil, "tls_handshake_exception" end
    if not socket_value(socket) then
      return nil, safe_reason(peer_proof_or_err, "tls_handshake_failed")
    end
    local current_generation = call_scope(scope, "generation")
    if current_generation ~= actor_generation then
      self:_raw_close(socket)
      return nil, "stale_board_actor_generation"
    end
    local tracked, track_err = call_scope(scope, "track_socket", socket)
    if not tracked then return self:_fail(scope, socket, track_err) end
    self._tracked_sockets[socket] = true
    local verified_candidate = assert(snapshot(self, candidate_copy))
    if type(peer_identity) == "table"
        and digest(peer_identity.tls_leaf_sha256) then
      verified_candidate.tls_leaf_sha256 = peer_identity.tls_leaf_sha256
    end
    local verified, verify_err = call_scope(
      scope, "bind_verified_board", self._board_id, peer_proof_or_err,
      socket, verified_candidate)
    if not verified then return self:_fail(scope, socket, verify_err) end
    return socket, verified_candidate
  end
  local socket, verified_candidate, expected_leaf, hello_replay
  if claim_mode then
    socket, verified_candidate = connect_verified()
    if not socket then return nil, verified_candidate end
    expected_leaf = verified_candidate.tls_leaf_sha256
  else
    expected_leaf, hello_replay = call_scope(scope, "handshake_tls_leaf", true)
    if not expected_leaf then return nil, hello_replay end
    if type(expected_leaf) == "table" then
      hello_replay = expected_leaf.hello_replay
      expected_leaf = expected_leaf.tls_leaf_sha256
    end
  end

  local now_ms, clock_err = self:_now_ms()
  if not now_ms then return self:_fail(scope, socket, clock_err) end
  local session_ok, session, session_err = pcall(
    self._protocol.new_session,
    self._protocol, candidate_copy, now_ms, self._parent_id, self._board_id,
    claim_mode, hello_replay)
  if not session_ok then
    return self:_fail(
      scope, socket, "transport_session_factory_failed")
  end
  local session_value, session_copy_err = snapshot(self, session)
  if not session_value then
    return self:_fail(scope, socket, session_err or session_copy_err)
  end
  if not capsule_schema.valid_parent_id(session_value.message_id)
      or not board_identity.valid(session_value.session_nonce)
      or not nonempty(session_value.socket_marker, 128)
      or not uint.valid(session_value.sent_at_ms, 20)
      or not uint.valid(session_value.expires_at_ms, 20)
      or uint.compare(session_value.expires_at_ms, session_value.sent_at_ms) <= 0 then
    return self:_fail(
      scope, socket, "transport_session_proposal_invalid")
  end

  local bound, bind_err = call_scope(
    scope, "bind_transport", session_value.session_nonce,
    session_value.socket_marker)
  if not bound then return self:_fail(scope, socket, bind_err) end
  local marker, marker_err = call_scope(scope, "capture_transport_marker")
  if not marker then return self:_fail(scope, socket, marker_err) end
  local marker_copy, marker_copy_err = snapshot(self, marker)
  if not marker_copy then
    return self:_fail(scope, socket, marker_copy_err)
  end
  if marker_copy.session_binding ~= session_value.session_nonce
      or marker_copy.socket_marker ~= session_value.socket_marker then
    return self:_fail(
      scope, socket, "transport_binding_readback_mismatch")
  end

  local proposal = {
    message_id = session_value.message_id,
    session_nonce = session_value.session_nonce,
    sent_at_ms = session_value.sent_at_ms,
    expires_at_ms = session_value.expires_at_ms,
    socket_marker = session_value.socket_marker,
    transport_generation = marker_copy.transport_generation,
    tls_leaf_sha256 = expected_leaf,
  }
  self._socket = socket
  self._session = assert(snapshot(self, proposal))
  self._transport_marker = marker_copy
  if type(scope.replace_session) == "function" then
    local replaced, replace_err = call_scope(scope, "replace_session", proposal)
    if not replaced then
      return self:_fail(scope, socket, replace_err)
    end
  end

  local hello
  if not claim_mode then
    local hello_err
    hello, hello_err = call_scope(scope, "prepare_hello", proposal)
    if not hello then return nil, hello_err end
    local prepared_at, time_err = self:_now_ms()
    if not prepared_at then return nil, time_err end
    if uint.compare(proposal.expires_at_ms,
        string.format("%.0f", prepared_at)) <= 0 then
      return nil, "hello_preparation_expired"
    end
    socket, verified_candidate = connect_verified()
    if not socket then return nil, verified_candidate end
    self._socket = socket
  end

  if claim_mode then
    local claim_proposal = assert(snapshot(self, proposal))
    claim_proposal.tls_leaf_sha256 = verified_candidate.tls_leaf_sha256
    local claim, claim_err = call_scope(scope, "prepare_claim", claim_proposal)
    if not claim then return self:_fail(scope, socket, claim_err) end
    local stable_claim, validation_err = self:_validate_claim(
      claim, claim_proposal, marker_copy)
    if not stable_claim then
      return self:_fail(scope, socket, validation_err)
    end
    local classified_session = assert(snapshot(self, self._session))
    classified_session.mode = "claim"
    classified_session.protocol_minor = 0
    classified_session.transport_generation = marker_copy.transport_generation
    classified_session.claim_request_digest = stable_claim.request_digest
    classified_session.pairing_credential_id = stable_claim.pairing_credential_id
    self._session = classified_session
    if type(scope.replace_session) == "function" then
      local replaced, replace_err = call_scope(
        scope, "replace_session", classified_session)
      if not replaced then
        return self:_fail(scope, socket, replace_err)
      end
    end
    local claim_phase, claim_phase_err = call_scope(scope, "transition", "CLAIMING")
    if not claim_phase then
      return self:_fail(scope, socket, claim_phase_err)
    end
    local gate_marker = assert(snapshot(self, marker_copy))
    gate_marker.verified_board_id = stable_claim.board_id
    gate_marker.tls_leaf_sha256 = stable_claim.tls_leaf_sha256
    gate_marker.request_digest = stable_claim.request_digest
    gate_marker.claim_message_id = stable_claim.message_id
    self._writer_active = true
    local gate_ok, write_allowed, gate_err = pcall(
      scope.claim_write_allowed, scope, gate_marker)
    if not gate_ok or write_allowed == nil or write_allowed == false then
      self._writer_active = false
      return self:_fail(scope, socket,
        gate_ok and safe_reason(gate_err, "claim_write_not_allowed")
          or "claim_write_gate_failed")
    end
    local write_ok, sent, send_err = pcall(
      self._wire.send_body, socket, stable_claim.exact_request,
      self._max_frame_bytes)
    self._writer_active = false
    if not write_ok or sent ~= true then
      return self:_fail(
        scope, socket, safe_reason(send_err, "claim_write_ambiguous"))
    end
    local armed, arm_err = self:_arm_reader(scope)
    if not armed then return self:_fail(scope, socket, arm_err) end
    return true
  end

  local stable_hello, validation_err = self:_validate_hello(
    hello, proposal, marker_copy)
  if not stable_hello then
    return self:_fail(scope, socket, validation_err)
  end
  -- Classifiers consume only actor-verified, durable hello authority.  Never
  -- infer/latch the negotiated minor or request digest from the first inbound
  -- frame itself.
  local classified_session = assert(snapshot(self, self._session))
  classified_session.hello_request_digest = stable_hello.request_digest
  classified_session.protocol_minor = stable_hello.protocol_minor
  classified_session.hello_kind = stable_hello.hello_kind
  classified_session.transport_generation = marker_copy.transport_generation
  self._session = classified_session
  if type(scope.replace_session) == "function" then
    local replaced, replace_err = call_scope(
      scope, "replace_session", classified_session)
    if not replaced then
      return self:_fail(scope, socket, replace_err)
    end
  end
  local hello_sent, hello_phase_err = call_scope(scope, "transition", "HELLO_SENT")
  if not hello_sent then
    return self:_fail(scope, socket, hello_phase_err)
  end
  if self._writer_active then
    return self:_fail(scope, socket, "transport_writer_busy")
  end
  local gate_marker = assert(snapshot(self, marker_copy))
  gate_marker.capsule_generation = stable_hello.capsule_generation
  gate_marker.capsule_digest = stable_hello.capsule_digest
  gate_marker.request_digest = stable_hello.request_digest
  gate_marker.verified_board_id = stable_hello.board_id
  gate_marker.hello_message_id = stable_hello.message_id
  gate_marker.tls_leaf_sha256 = proposal.tls_leaf_sha256
  self._writer_active = true
  local gate_ok, write_allowed, gate_err = pcall(
    scope.handshake_write_allowed, scope, gate_marker)
  if not gate_ok or write_allowed == nil or write_allowed == false then
    self._writer_active = false
    return self:_fail(scope, socket,
      gate_ok and safe_reason(gate_err, "handshake_write_not_allowed")
      or "handshake_write_gate_failed")
  end
  -- Controller time is anchored by the board when this exact Hello arrives.
  -- Keep local preparation/TLS/gate time as session-only display metadata;
  -- classifier inputs, signed bytes, and frame expiry checks stay unchanged.
  local sending_at, time_err = self:_now_ms()
  if not sending_at or sending_at < tonumber(stable_hello.sent_at_ms)
      or sending_at > tonumber(proposal.expires_at_ms) then
    self._writer_active = false
    return self:_fail(scope, socket, time_err or "hello_send_expired")
  end
  local timed_session = assert(snapshot(self, self._session))
  timed_session.clock_shift_ms = sending_at - tonumber(stable_hello.sent_at_ms)
  self._hello_shift_ms = timed_session.clock_shift_ms
  local timed, timed_err = call_scope(scope, "replace_session", timed_session)
  if not timed then
    self._writer_active = false
    return self:_fail(scope, socket, timed_err)
  end
  local write_ok, sent, send_err = pcall(
    self._wire.send_body, socket, stable_hello.exact_request,
    self._max_frame_bytes)
  self._writer_active = false
  if not write_ok or sent ~= true then
    return self:_fail(
      scope, socket, safe_reason(send_err, "handshake_write_ambiguous"))
  end
  local armed, arm_err = self:_arm_reader(scope)
  if not armed then return self:_fail(scope, socket, arm_err) end
  return true
end

function adapter:start(scope)
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  self._started = true
  self._stopped = false
  local now_ms, clock_err = self:_now_ms()
  if not now_ms then return nil, clock_err end
  local _, candidate_err = self:_newest_candidate(now_ms)
  if candidate_err then return nil, candidate_err end
  -- BoardContext alone moves OFFLINE/BACKOFF to VERIFYING when it delivers a
  -- fresh discovery observation.  Reusing a cached hint here would bypass that
  -- actor transition, so connection attempts begin only in observe_candidate.
  return true
end

function adapter:observe_candidate(scope, candidate)
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  if not self._started or self._stopped then return nil, "transport_not_started" end
  local now_ms, clock_err = self:_now_ms()
  if not now_ms then return nil, clock_err end
  local retained, retained_err = self:_retain_candidate(candidate, now_ms)
  if not retained then return nil, retained_err end
  if self._socket ~= nil then return true end
  return self:_connect_candidate(scope, retained)
end

function adapter:refresh(scope)
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  if not self._started or self._stopped then return nil, "transport_not_started" end
  local now_ms, clock_err = self:_now_ms()
  if not now_ms then return nil, clock_err end
  if self._socket == nil then
    local _, candidate_err = self:_newest_candidate(now_ms)
    if candidate_err then return nil, candidate_err end
    return nil, "transport_socket_unavailable"
  end
  -- Preferences are consumed only after a fresh mandatory snapshot. Reuse the
  -- normal fail-closed reconnect path; any in-flight intent remains durable.
  if call_scope(scope, "phase") == "READY" then
    return self:_fail(scope, self._socket, "transport_refresh_requested")
  end
  if self._pending ~= nil or self._active_reader ~= nil then return true end
  return self:_arm_reader(scope)
end

function adapter:propose_request(scope, logical_intent)
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  if not socket_value(self._socket) or self._closed_sockets[self._socket]
      or type(self._transport_marker) ~= "table" then
    return nil, "transport_request_binding_stale"
  end
  if self._pending and self._pending.kind == "TRANSPORT_FAILED" then
    return nil, "transport_event_pending"
  end
  local intent, intent_err = snapshot(self, logical_intent)
  if not intent then return nil, intent_err end
  local now_ms, clock_err = self:_now_ms()
  if not now_ms then return nil, clock_err end
  local ok, request, request_err = pcall(
    self._protocol.propose_request,
    self._protocol, intent, now_ms)
  if not ok or request == nil then
    return nil, request_err or "transport_request_proposal_failed"
  end
  local stable, copy_err = snapshot(self, request)
  if not stable then return nil, copy_err end
  if not exact_keys(stable, {
      kind = true, intent_id = true, record_id = true, message_id = true,
      sent_at_ms = true, expires_at_ms = true,
    }) or stable.kind ~= "REQUEST_PROPOSAL"
      or stable.intent_id ~= intent.intent_id
      or stable.record_id ~= intent.record_id
      or not capsule_schema.valid_parent_id(stable.message_id)
      or not uint.valid(stable.sent_at_ms, 20)
      or not uint.valid(stable.expires_at_ms, 20)
      or uint.compare(stable.expires_at_ms, stable.sent_at_ms) <= 0 then
    return nil, "transport_request_proposal_invalid"
  end
  self._deadline = tonumber(stable.expires_at_ms)
  if self._registrations[self._socket] and
      (not self:_unregister_watch(self._socket) or not self:_arm_reader(scope)) then
    return nil, "transport_socket_register_failed"
  end
  return stable
end

local function propose_rotation(self, scope, stage, tls)
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  local now_ms, clock_err = self:_now_ms()
  if not now_ms then return nil, clock_err end
  local ok, proposal, proposal_err = pcall(
    self._protocol[tls and "propose_tls_identity_rotation" or "propose_controller_rotation"],
    self._protocol, stage, now_ms)
  if not ok or proposal == nil then
    return nil, proposal_err or (tls and "transport_tls_rotation_proposal_failed"
      or "transport_rotation_proposal_failed")
  end
  return snapshot(self, proposal)
end

function adapter:propose_controller_rotation(scope, stage)
  return propose_rotation(self, scope, stage, false)
end

function adapter:propose_tls_identity_rotation(scope, stage)
  return propose_rotation(self, scope, stage, true)
end

function adapter:submit_exact(scope, exact_request, marker)
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  local socket = self._socket
  if not socket_value(socket) or self._closed_sockets[socket]
      or not marker_matches(self._transport_marker, marker) then
    return nil, "transport_write_binding_stale"
  end
  if self._writer_active then return nil, "transport_writer_busy" end
  if type(exact_request) ~= "string" or #exact_request < 2
      or #exact_request > self._max_frame_bytes
      or not nonempty(marker.request_digest, 64)
      or sha256.hex(exact_request) ~= marker.request_digest then
    return nil, "transport_exact_request_invalid"
  end

  self._writer_active = true
  local gate_ok, allowed, gate_err = pcall(
    scope.application_write_allowed, scope, marker)
  if not gate_ok or allowed == nil or allowed == false then
    self._writer_active = false
    return nil, gate_ok and safe_reason(gate_err, "application_write_not_allowed")
        or "application_write_gate_failed"
  end
  -- No callback, state change, or yielding operation is permitted between the
  -- actor's last-moment gate and this one exact framed-body send.
  local write_ok, sent, send_err = pcall(
    self._wire.send_body, socket, exact_request, self._max_frame_bytes)
  self._writer_active = false
  if not write_ok or sent ~= true then
    self:close_socket(scope, socket)
    return nil, safe_reason(send_err, "application_write_ambiguous")
  end
  return true
end

local function submit_rotation(self, scope, exact_request, marker, tls)
  local operation = tls and "tls_identity_rotation" or "controller_rotation"
  local transport = tls and "transport_tls_rotation" or "transport_rotation"
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  local socket = self._socket
  if not socket_value(socket) or self._closed_sockets[socket]
      or not marker_matches(self._transport_marker, marker) then
    return nil, transport .. "_write_binding_stale"
  end
  if self._writer_active then return nil, "transport_writer_busy" end
  if type(exact_request) ~= "string" or #exact_request < 2
      or #exact_request > self._max_frame_bytes
      or not digest(marker.request_digest)
      or sha256.hex(exact_request) ~= marker.request_digest then
    return nil, transport .. "_exact_request_invalid"
  end
  self._writer_active = true
  local gate_ok, allowed, gate_err = pcall(
    scope[operation .. "_write_allowed"], scope, marker)
  if not gate_ok or allowed ~= true then
    self._writer_active = false
    return nil, gate_ok and safe_reason(
      gate_err, operation .. "_write_not_allowed")
      or operation .. "_write_gate_failed"
  end
  local write_ok, sent, send_err = pcall(
    self._wire.send_body, socket, exact_request, self._max_frame_bytes)
  self._writer_active = false
  if not write_ok or sent ~= true then
    self:close_socket(scope, socket)
    return nil, safe_reason(
      send_err, operation .. "_write_ambiguous")
  end
  return true
end

function adapter:submit_controller_rotation_exact(scope, exact_request, marker)
  return submit_rotation(self, scope, exact_request, marker, false)
end

function adapter:submit_tls_identity_rotation_exact(scope, exact_request, marker)
  return submit_rotation(self, scope, exact_request, marker, true)
end

function adapter:_config_session(scope)
  local scoped, err = assert_scope(self, scope)
  if not scoped then return nil, err end
  if call_scope(scope, "phase") ~= "READY" or not self._session or not self._transport_marker
      or self._closed_sockets[self._socket] or self._writer_active then
    return nil, "config_not_ready"
  end
  local session = self._session.session_nonce
  if session ~= self._transport_marker.session_binding then return nil, "config_binding_invalid" end
  return session
end

local function write_configuration(self, body)
  self._writer_active = true
  local ok, sent = pcall(self._wire.send_body, self._socket, body, self._max_frame_bytes)
  self._writer_active = false
  return ok and sent == true
end

function adapter:sync_ranging_batch(scope)
  local session, err = self:_config_session(scope)
  if not session then return nil, err end
  if self._batch_pending then return "pending" end
  if self._batch_disabled or self._batch_applied == session
      or type(self._protocol.enable_ranging_batches) ~= "function" then return "skipped" end
  local now, clock_err = self:_now_ms()
  if not now then return nil, clock_err end
  self._batch_pending, self._deadline = session, now + 5000
  if not write_configuration(self, "RLT" .. self._batch_version .. session) then
    return nil, "batch_write_failed"
  end
  return "pending"
end

function adapter:sync_wifi_power(scope)
  local session, err = self:_config_session(scope)
  if not session then return nil, err end
  if self._registration_pending or self._power_pending then return "pending" end
  local body = wifi_power_configuration.request(self._parent.preferences, session)
  if not body then return "skipped" end
  if body == self._power_applied then return self:sync_ranging_batch(scope) end
  local now_ms, clock_err = self:_now_ms()
  if not now_ms then return nil, clock_err end
  self._power_pending, self._deadline = body, now_ms + 5000
  if not write_configuration(self, body) then return nil, "power_write_failed" end
  return "pending"
end

function adapter:sync_registration_configuration(scope, receipt_ack)
  if self._receipt_pending then return "pending" end
  if receipt_ack ~= nil then
    local session, err = self:_config_session(scope)
    if not session then return nil, err end
    if self._batch_applied ~= session or self._batch_version < 3
        or not exact_keys(receipt_ack, {epoch=true, generation=true})
        or not uint.valid(receipt_ack.epoch, 20) or not uint.valid(receipt_ack.generation, 20) then
      return nil, "receipt_ack_invalid"
    end
    local body = "RLA3" .. session .. string.rep("0", 20-#receipt_ack.epoch) .. receipt_ack.epoch
      .. string.rep("0", 20-#receipt_ack.generation) .. receipt_ack.generation
    local now, clock_err = self:_now_ms()
    if not now then return nil, clock_err end
    self._receipt_pending, self._deadline = body, now + 5000
    if not write_configuration(self, body) then return nil, "receipt_ack_write_failed" end
    return "pending"
  end
  local session, err = self:_config_session(scope)
  if not session then return nil, err end
  if self._registration_sent == session then
    if self._registration_pending == session then return "pending" end
  else
    local password = self._parent.preferences and self._parent.preferences.registrationPassword
    if password == nil or password == "" then
      registration_configuration.emit(self._parent, "notSet")
    else
      local body = registration_configuration.request(password, session)
      if not body then
        registration_configuration.emit(self._parent, "error")
      else
        self._registration_sent, self._registration_pending = session, session
        local now_ms, clock_err = self:_now_ms()
        if not now_ms then return nil, clock_err end
        self._deadline = now_ms + 20000
        -- Only the transient TLS write sees the derived credential. Never pass it
        -- to a canonical/hash cache, capsule, durable intent, actor payload, or log.
        if not write_configuration(self, body) then return nil, "registration_configuration_write_failed" end
        registration_configuration.emit(self._parent, "syncing")
        return "pending"
      end
    end
  end
  return self:sync_wifi_power(scope)
end

local function complete_configuration(self, scope)
  local result, err = self:sync_wifi_power(scope)
  if not result then return nil, err end
  if result == "pending" then return true end
  return call_scope(scope, "registration_configuration_applied")
end

local SCOPE_EVENT = {
  CLAIM_RECEIVED = "claim_applied", BOARD_AUTHENTICATED = "board_authenticated",
  CONTROL_RESULT_RECEIVED = "control_result_applied", SNAPSHOT_RECEIVED = "snapshot_applied",
  TELEMETRY_RECEIVED = "telemetry_applied", HEARTBEAT_RECEIVED = "heartbeat_applied",
  ROTATION_RESULT_RECEIVED = "controller_rotation_result_applied",
  TLS_ROTATION_RESULT_RECEIVED = "tls_identity_rotation_result_applied",
}

-- A fresh Hello can restore flow control only on an unbatched or older link.
-- Late samples on a working v4 session still release their individual ACKs.
local function range_stream_stalled(self, outcome)
  local now = self._last_receive_ms
  local can_upgrade = self._batch_disabled or (self._batch_applied and self._session
    and self._batch_applied == self._session.session_nonce and self._batch_version < MAX_BATCH_VERSION)
  if not can_upgrade or outcome ~= "expired" or self._deadline or not now then
    self._expired_since, self._last_expired_ms = nil, nil
    return false
  end
  if not self._last_expired_ms or now - self._last_expired_ms > config.stale_after_ms then
    self._expired_since = now
  end
  self._last_expired_ms = now
  if now - self._expired_since < 2 * config.stale_after_ms
      or now < (self._range_retry_after or 0) then return false end
  -- Older firmware can still negotiate its supported version on the new
  -- connection. Bound disruption if the physical link itself remains slow.
  self._range_retry_after = now + 300000
  return true
end

-- Track changes in the low end of authenticated heartbeat transit times.
-- Only differences from our initial path estimate affect ranging. A slow
-- frame (or a burst sitting in the socket) cannot set the clock. At most
-- 1 ms per 8+ seconds, with no catch-up after sleep or a path change.
local function heartbeat_clock(self, sent)
  local rx = self._last_receive_ms
  if not sent or not rx or not self._hello_shift_ms then return end
  local lag = rx - sent
  local h = self._drift
  if not h then
    self._drift = {start=rx, sent=sent, low=lag, count=1, shift=self._hello_shift_ms}
    return
  end
  if sent <= h.sent then return end
  h.sent, h.low, h.count = sent, math.min(lag, h.low), h.count+1
  if rx - h.start < 8000 or h.count < 4 then return end
  h.path = h.path or math.max(0, math.min(200, h.low-h.shift))
  local delta = h.low-h.path-h.shift
  if delta <= 200 then h.shift = h.shift + math.max(-1, math.min(1, delta)) end
  h.start, h.low, h.count = rx, math.huge, 0
end

function adapter:_commit_event(scope, kind, payload)
  if kind == "RECEIPT_ACKNOWLEDGED" then
    if not self._receipt_pending or payload.digest ~= sha256.hex(self._receipt_pending) then
      return nil, "receipt_ack_stale" end
    self._receipt_pending, self._deadline = nil, nil
    return complete_configuration(self, scope)
  end
  if kind == "TELEMETRY_BATCH_CONFIGURED" then
    local session = self:_config_session(scope)
    if not session or session ~= self._batch_pending or session ~= payload.session_binding then
      return nil, "batch_reply_stale"
    end
    local enabled, err = self._protocol:enable_ranging_batches(session, self._batch_version >= 3)
    if not enabled then return nil, err end
    self._batch_applied, self._batch_pending, self._deadline = session, nil, nil
    self._batch_retry_version = self._batch_version
    return complete_configuration(self, scope)
  end
  if kind == "WIFI_POWER_CONFIGURED" then
    local pending = self._power_pending
    if not pending or payload.digest ~= sha256.hex(pending) or not payload.configured then
      return nil, "power_config_rejected"
    end
    self._power_applied, self._power_pending, self._deadline = pending, nil, nil
    return complete_configuration(self, scope)
  end
  if kind == "REGISTRATION_CONFIGURED" then
    if payload.session_binding ~= self._registration_pending then return nil, "registration_configuration_stale" end
    self._registration_pending = nil
    self._deadline = nil
    registration_configuration.emit(self._parent, payload.configured and "configured" or "error")
    return complete_configuration(self, scope)
  end
  if SCOPE_EVENT[kind] then
    local flow_controlled = kind == "TELEMETRY_RECEIVED" and payload.message_type == "ranging.batch"
        and self._batch_version == MAX_BATCH_VERSION and self._batch_applied and self._session
        and self._batch_applied == self._session.session_nonce
    -- A clock rollback breaks the causal bound. Keep the high-water mark
    -- until the board clock advances again or a new socket is negotiated.
    local sent_at = flow_controlled and tonumber(payload.sent_at_ms)
    local advances = sent_at and sent_at > (self._batch_sent_high_ms or 0)
    local previous_ack = advances and self._last_batch_ack_ms or nil
    local applied, err = call_scope(scope, SCOPE_EVENT[kind], payload, self._last_receive_ms,
      previous_ack, self._drift and self._drift.shift)
    if applied and kind == "HEARTBEAT_RECEIVED" then heartbeat_clock(self, tonumber(payload.sent_at_ms)) end
    if applied and flow_controlled then
      -- Released after the actor finishes, including a valid freshness discard.
      -- Keep the protocol's decimal string exact across the full uint64 range.
      local sequence = payload.sequence
      local ack_started = self:_now_ms()
      if not uint.valid(sequence, 20) or not write_configuration(self,
          "RLF4" .. self._batch_applied .. string.rep("0", 20-#sequence) .. sequence) then
        return nil, "batch_ack_write_failed"
      end
      self._last_batch_ack_ms = ack_started
      if advances then self._batch_sent_high_ms = sent_at end
      if config.failure_diagnostics then
        self._diag_batch_acks = (self._diag_batch_acks or 0) + 1
        metrics.cadence(self, payload, ack_started, applied == "expired", scope, applied == "partial")
      end
    end
    if applied and kind == "TELEMETRY_RECEIVED" and payload.message_type ~= "presence.changed" then
      if range_stream_stalled(self, applied) then return nil, "range_stream_stalled" end
      return true
    end
    return applied, err
  end
  if kind == "RESULT_RECEIVED" then
    if type(payload.intent_id) ~= "string" then
      return nil, "transport_result_intent_missing"
    end
    local evidence, evidence_err = snapshot(self, without_key(without_key(payload, "intent_id"), "continue_session"))
    if not evidence then return nil, evidence_err end
    return call_scope(scope, "checkpoint_result", payload.intent_id, evidence, payload.continue_session)
  end
  if kind == "TRANSPORT_CLOSED" then
    if type(payload.intent_id) ~= "string" then
      return nil, "transport_close_intent_missing"
    end
    local evidence, evidence_err = snapshot(self, without_key(payload, "intent_id"))
    if not evidence then return nil, evidence_err end
    return call_scope(
      scope, "checkpoint_transport_closed", payload.intent_id, evidence)
  end
  if kind == "TLS_ESTABLISHED" or kind == "TIMER_FIRED" then return true end
  if kind == "TRANSPORT_FAILED" then return true end
  return nil, "transport_event_kind_invalid"
end

local RESULT_CLOSE_DESCRIPTOR = {
  kind = true, board_id = true, parent_id = true,
  session_binding = true, socket_marker = true, transport_generation = true,
  message_id = true, intent_id = true, record_id = true,
  attempt_generation = true, request_digest = true,
}

local function result_descriptor(self, marker, descriptor, kind)
  local stable, copy_err = snapshot(self, descriptor)
  if not stable or not exact_keys(stable, RESULT_CLOSE_DESCRIPTOR)
      or stable.kind ~= kind
      or stable.board_id ~= self._board_id
      or stable.parent_id ~= self._parent_id
      or stable.session_binding ~= marker.session_binding
      or stable.socket_marker ~= marker.socket_marker
      or stable.transport_generation ~= marker.transport_generation
      or not capsule_schema.valid_parent_id(stable.message_id)
      or not capsule_schema.valid_parent_id(stable.intent_id)
      or not capsule_schema.valid_parent_id(stable.record_id)
      or not uint.valid(stable.attempt_generation, 20)
      or not digest(stable.request_digest) then
    return nil, copy_err or "transport_result_close_descriptor_invalid"
  end
  return stable
end

function adapter:_close_after_result(scope, socket, marker, descriptor)
  local stable, err = result_descriptor(self, marker, descriptor, "RESULT_COMMITTED_CLOSE_REQUIRED")
  if not stable then return nil, err end
  local closed, close_err = self:close_socket(scope, socket)
  if not closed then return nil, close_err end
  local close_payload = {
    intent_id = stable.intent_id,
    message_id = stable.message_id,
    close_generation = stable.attempt_generation,
    request_digest = stable.request_digest,
    close_event_digest = assert(canonical.digest({
      kind = "TRANSPORT_CLOSED",
      board_id = stable.board_id,
      parent_id = stable.parent_id,
      session_binding = stable.session_binding,
      socket_marker = stable.socket_marker,
      transport_generation = stable.transport_generation,
      message_id = stable.message_id,
      intent_id = stable.intent_id,
      record_id = stable.record_id,
      attempt_generation = stable.attempt_generation,
      request_digest = stable.request_digest,
    })),
  }
  return self:_post_from_callback("TRANSPORT_CLOSED", close_payload, marker)
end

function adapter:handle_event(scope, kind, payload, marker)
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  local pending = self._pending
  if self._stopped or EVENT_KIND[kind] ~= true or type(payload) ~= "table"
      or type(pending) ~= "table"
      or pending.kind ~= kind
      or not marker_matches(pending.marker, marker) then
    local socket = self._socket
    if socket_value(socket) then self:close_socket(scope, socket) end
    return nil, "stale_transport_callback"
  end
  if kind == "TRANSPORT_CLOSED" then
    if self._socket ~= nil or self._transport_marker ~= nil then
      return nil, "transport_close_event_before_socket_close"
    end
    self._pending = nil
    local stable_payload, payload_err = snapshot(self, payload)
    if not stable_payload or not valid_event_payload(kind, stable_payload) then
      return nil, payload_err or "transport_close_payload_invalid"
    end
    return self:_commit_event(scope, kind, stable_payload)
  end
  local socket = self._socket
  if not socket_value(socket) or not marker_matches(self._transport_marker, marker) then
    if socket_value(socket) then self:close_socket(scope, socket) end
    return nil, "stale_transport_callback"
  end
  self._pending = nil
  local stable_payload, payload_err = snapshot(self, payload)
  if not stable_payload then
    self:close_socket(scope, socket)
    return nil, payload_err
  end

  if kind == "SNAPSHOT_RECEIVED" and not self._receipt_pending then self._deadline = nil end
  local started_at = self:_now_ms()
  local committed, commit_err = self:_commit_event(scope, kind, stable_payload)
  local applied_at = (config.failure_diagnostics or config.timing_diagnostics == true) and self:_now_ms()
  metrics.pipeline(self, 3, applied_at and started_at and applied_at - started_at)
  if kind == "TELEMETRY_RECEIVED" and config.timing_diagnostics == true then
    local samples = stable_payload.payload.samples
    local measured = tonumber((samples and samples[1] or stable_payload.payload).measuredAtMs)
    for _, sample in ipairs(samples or {}) do
      local at = tonumber(sample.measuredAtMs)
      if at and measured then measured = math.min(measured, at) end
    end
    if measured and started_at and applied_at and self._last_receive_ms then
      require("log").info(string.format(
        "RL timing sample=%d receive=%d start=%d end=%d ok=%s n=%d board=%s generation=%d",
        measured + (self._hello_shift_ms or 0), self._last_receive_ms,
        started_at, applied_at, tostring(committed == true), samples and #samples or 0,
        self._parent_id, marker.transport_generation))
    end
  elseif config.timing_diagnostics == true then
    pcall(function()
      require("log").info(string.format("RL control kind=%s start=%d end=%d ok=%s",
        kind, started_at, self:_now_ms(), tostring(committed == true)))
    end)
  end
  if not committed then
    self:close_socket(scope, socket)
    if commit_err == "range_stream_stalled" then
      self._batch_version, self._batch_disabled = MAX_BATCH_VERSION, nil
    end
    return nil, commit_err
  end
  local finish = kind == "CLAIM_RECEIVED" and "finish_claim_transport"
    or kind == "CONTROL_RESULT_RECEIVED" and "finish_control_transport"
  if type(committed) == "table" and committed.reboot_required == true then
    finish = kind == "ROTATION_RESULT_RECEIVED" and "finish_controller_rotation_transport"
      or kind == "TLS_ROTATION_RESULT_RECEIVED" and "finish_tls_identity_rotation_transport" or finish
  end
  if finish then
    local closed, err = self:close_socket(scope, socket)
    if not closed then return nil, err end
    return call_scope(scope, finish)
  end
  if kind == "RESULT_RECEIVED" then
    if type(committed) ~= "table" or committed.kind ~= "RESULT_COMMITTED_SNAPSHOT_REQUIRED" then
      return self:_close_after_result(scope, socket, marker, committed)
    end
    local matched, err = result_descriptor(self, marker, committed, "RESULT_COMMITTED_SNAPSHOT_REQUIRED")
    if not matched or stable_payload.continue_session ~= true then return nil, err or "result_continuation_invalid" end
    local now, clock_err = self:_now_ms()
    if not now then return nil, clock_err end
    self._deadline = now + 5000
  end
  if kind == "TRANSPORT_FAILED" then
    self:close_socket(scope, socket)
    return nil, safe_reason(stable_payload.reason, "transport_failed")
  end
  -- Durable actor callbacks above must finish before a socket becomes readable
  -- again.  This is the sole normal rearm path after an ingress callback.
  local armed, arm_err = self:_arm_reader(scope)
  if not armed then
    self:close_socket(scope, socket)
    return nil, arm_err
  end
  return true
end

function adapter:close_socket(scope, socket)
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  local target = socket or self._socket
  if target == nil then return true end
  if target == self._socket and self._registration_pending then
    registration_configuration.emit(self._parent, "error")
  end
  local cleanup_err
  if self._registrations[target] ~= nil then
    local unregistered, unregister_err = self:_unregister_watch(target)
    if not unregistered then cleanup_err = unregister_err end
  end
  local closed, close_err = self:_raw_close(target)
  if not closed and cleanup_err == nil then cleanup_err = close_err end
  if closed and self._tracked_sockets[target] then
    local untracked, untrack_err = call_scope(scope, "untrack_socket", target)
    if untracked then
      self._tracked_sockets[target] = nil
    elseif cleanup_err == nil then
      cleanup_err = untrack_err
    end
  end
  if cleanup_err then return nil, cleanup_err end
  return true
end

function adapter:stop(scope)
  local scoped, scope_err = assert_scope(self, scope)
  if not scoped then return nil, scope_err end
  if self._stopped and next(self._tracked_sockets) == nil then return true end
  self._started = false
  self._stopped = true
  self._reader_generation = self._reader_generation + 1
  self._pending = nil
  local sockets = {}
  for socket in next, self._tracked_sockets do sockets[#sockets + 1] = socket end
  local cleanup_err
  for _, socket in ipairs(sockets) do
    local closed, close_err = self:close_socket(scope, socket)
    if not closed and cleanup_err == nil then cleanup_err = close_err end
  end
  self._candidates = {}
  self._candidate_order = {}
  self._session = nil
  self._transport_marker = nil
  if cleanup_err then return nil, cleanup_err end
  return true
end

function adapter.new(options)
  if type(options) ~= "table" or type(options.parent) ~= "table"
      or not capsule_schema.valid_parent_id(options.parent.id)
      or not board_identity.valid(options.board_id)
      or type(options.parent.thread) ~= "table"
      or type(options.parent.thread.register_socket) ~= "function"
      or type(options.parent.thread.unregister_socket) ~= "function"
      or type(options.parent.thread.call_with_delay) ~= "function"
      or type(options.parent.thread.cancel_timer) ~= "function"
      or type(options.wire) ~= "table"
      or type(options.wire.receive_body) ~= "function"
      or type(options.wire.send_body) ~= "function"
      or type(options.connector) ~= "table"
      or type(options.connector.connect) ~= "function"
      or type(options.protocol) ~= "table"
      or type(options.protocol.new_session) ~= "function"
      or type(options.protocol.propose_request) ~= "function"
      or type(options.protocol.classify_frame) ~= "function"
      or type(options.post_transport_event) ~= "function"
      or type(options.handshake_limiter) ~= "table"
      or type(options.handshake_limiter.acquire) ~= "function"
      or type(options.handshake_limiter.release) ~= "function"
      or type(options.handshake_limiter_state) ~= "table"
      or type(options.now_ms) ~= "function" then
    return nil, "transport_adapter_options_invalid"
  end
  local max_frame_bytes = options.max_frame_bytes
  local max_candidates = options.max_candidates or 8
  local candidate_ttl_ms = options.candidate_ttl_ms or 60000
  local maximum_handshakes = options.maximum_concurrent_handshakes
  local read_timeout = options.read_timeout or 5
  -- The protocol validator still enforces depth 8 / 320 nodes on the frame
  -- itself. These limits include the typed actor evidence wrapper around it.
  local max_copy_depth = options.max_copy_depth or 10
  local max_copy_nodes = options.max_copy_nodes or 384
  if not bounded_integer(max_frame_bytes, 2, 1048576)
      or not bounded_integer(max_candidates, 1, 64)
      or not bounded_integer(candidate_ttl_ms, 1000, 600000)
      or not bounded_integer(maximum_handshakes, 1, 64)
      or not bounded_integer(read_timeout, 1, 300)
      or not bounded_integer(max_copy_depth, 1, 24)
      or not bounded_integer(max_copy_nodes, 16, 4096) then
    return nil, "transport_adapter_limits_invalid"
  end
  return setmetatable({
    _parent = options.parent,
    _parent_id = options.parent.id,
    _board_id = options.board_id,
    _thread = options.parent.thread,
    _wire = options.wire,
    _connector = options.connector,
    _protocol = options.protocol,
    _post_transport_event = options.post_transport_event,
    _handshake_limiter = options.handshake_limiter,
    _handshake_limiter_state = options.handshake_limiter_state,
    _maximum_concurrent_handshakes = maximum_handshakes,
    _max_frame_bytes = max_frame_bytes,
    _max_candidates = max_candidates,
    _candidate_ttl_ms = candidate_ttl_ms,
    _read_timeout = read_timeout,
    _batch_version = MAX_BATCH_VERSION,
    _clock = options.now_ms,
    _copy_limits = {
      max_depth = max_copy_depth,
      max_nodes = max_copy_nodes,
      max_bytes = math.max(max_frame_bytes * 2, 32768),
    },
    _last_now_ms = 0,
    _started = false,
    _stopped = true,
    _socket = nil,
    _session = nil,
    _transport_marker = nil,
    _writer_active = false,
    _reader_generation = 0,
    _active_reader = nil,
    _callback_active = false,
    _pending = nil,
    _candidates = {},
    _candidate_order = {},
    _tracked_sockets = {},
    _closed_sockets = setmetatable({}, {__mode = "k"}),
    _registrations = {},
  }, adapter)
end

return adapter
