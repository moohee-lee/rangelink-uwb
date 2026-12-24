-- Per-parent, transient LAN protocol classification.
--
-- This adapter may create only transport-local UUIDs and timestamps. Durable
-- sequence, epoch, capsule, authentication, snapshot, and attempt generations
-- remain exclusively owned by BoardContext and its capsule adapter.
local board_identity = require "domain.board_identity"
local canonical = require "domain.canonical"
local capsule_schema = require "domain.capsule_schema"
local frame = require "domain.frame"
local ids = require "domain.ids"
local protocol_contract = require "protocol_contract"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"

local json = require "st.json"
local make_sdk_uuid = require "sdk_uuid"

local protocol = {}
protocol.__index = protocol

local LAN = protocol_contract.v2.lan
local MAX_SAFE_INTEGER = 9007199254740991
local RECENT_UUID_LIMIT = 32
local MAX_REPLAY_ENTRIES = 1024

local SESSION_FIELDS = {
  message_id = true,
  session_nonce = true,
  sent_at_ms = true,
  expires_at_ms = true,
  socket_marker = true,
  transport_generation = true,
  hello_request_digest = true,
  claim_request_digest = true,
  pairing_credential_id = true,
  mode = true,
  protocol_minor = true,
  hello_kind = true,
  tls_leaf_sha256 = true,
}

local HELLO_KIND = {
  compatibility = true, baseline = true, fallback = true, target = true,
  control_probe = true, control_commit = true,
}

local LOGICAL_FIELDS = {
  intent_id = true,
  record_id = true,
  operation = true,
  arguments = true,
  created_order = true,
}

local OPERATION_RESULT = {
  approve = "registration.result",
  reject = "registration.result",
  revoke = "registration.result",
  deleteRegistration = "registration.result",
  setThreshold = "threshold.result",
}

local ROTATION_RESULT = {
  prepare = "controller.rotate.prepare.result",
  prove = "controller.rotate.prove.result",
  commit = "controller.rotate.commit.result",
}
local TLS_ROTATION_RESULT = {
  stage = "tls.rotate.stage.result",
  probe = "tls.rotate.probe.result",
  activate = "tls.rotate.activate.result",
  finalize = "tls.rotate.finalize.result",
}

local exact_keys = canonical.exact_keys

local function finite_integer(value)
  return type(value) == "number" and value == math.floor(value)
      and value ~= math.huge and value ~= -math.huge
end

local function valid_uuid(value)
  return type(value) == "string" and value == string.lower(value)
      and string.match(value,
        "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-4%x%x%x%-[89ab]%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end

local digest = canonical.is_digest

local function valid_minor(value)
  return value == LAN.baseline_minor or value == LAN.current_minor
end

local function logical_arguments_valid(operation, arguments)
  if type(arguments) ~= "table" or getmetatable(arguments) ~= nil then return false end
  if operation == "setThreshold" then
    return exact_keys(arguments, {threshold_mm = true})
        and finite_integer(arguments.threshold_mm)
        and arguments.threshold_mm >= LAN.threshold_min_mm
        and arguments.threshold_mm <= LAN.threshold_max_mm
  end
  return next(arguments) == nil
end

function protocol:_remember_uuid(value)
  if self._recent_uuid_set[value] then return nil, "protocol_uuid_reused" end
  self._recent_uuid_order[#self._recent_uuid_order + 1] = value
  self._recent_uuid_set[value] = true
  if #self._recent_uuid_order > RECENT_UUID_LIMIT then
    local expired = table.remove(self._recent_uuid_order, 1)
    self._recent_uuid_set[expired] = nil
  end
  return value
end

function protocol:_new_uuid()
  local ok, value = pcall(self._make_uuid)
  if not ok or not valid_uuid(value) then return nil, "protocol_uuid_unavailable" end
  return self:_remember_uuid(value)
end

function protocol:_times(now_ms)
  if not finite_integer(now_ms) or now_ms < 0 or now_ms > MAX_SAFE_INTEGER then
    return nil, nil, "protocol_time_invalid"
  end
  local expires_at = now_ms + self._message_expiry_ms
  if not finite_integer(expires_at) or expires_at > MAX_SAFE_INTEGER then
    return nil, nil, "protocol_time_exhausted"
  end
  local sent_at_text = tostring(now_ms)
  local expires_at_text = tostring(expires_at)
  if not uint.valid(sent_at_text, LAN.sequence_decimal_digits)
      or not uint.valid(expires_at_text, LAN.sequence_decimal_digits)
      or uint.compare(expires_at_text, sent_at_text) <= 0 then
    return nil, nil, "protocol_time_invalid"
  end
  return sent_at_text, expires_at_text
end

function protocol:_clock_ms()
  local ok, value = pcall(self._now_ms)
  if not ok or not finite_integer(value) or value < 0 or value > MAX_SAFE_INTEGER then
    return nil, "protocol_clock_unavailable"
  end
  if value < self._last_now_ms then value = self._last_now_ms end
  self._last_now_ms = value
  return value
end

function protocol:_session_matches(value)
  if not exact_keys(value, SESSION_FIELDS) then return nil, "protocol_session_invalid" end
  local active = self._active_session
  if type(active) ~= "table"
      or value.message_id ~= active.message_id
      or value.session_nonce ~= active.session_nonce
      or value.sent_at_ms ~= active.sent_at_ms
      or value.expires_at_ms ~= active.expires_at_ms
      or value.socket_marker ~= active.socket_marker
      or not finite_integer(value.transport_generation)
      or value.transport_generation < 1 then
    return nil, "protocol_session_binding_mismatch"
  end
  if active.stage == "CLAIM_RESULT" then
    if value.mode ~= "claim" or value.protocol_minor ~= LAN.baseline_minor
        or not digest(value.claim_request_digest)
        or not board_identity.valid(value.pairing_credential_id)
        or value.hello_request_digest ~= nil or value.hello_kind ~= nil
        or not digest(value.tls_leaf_sha256) then
      return nil, "protocol_claim_session_binding_mismatch"
    end
  elseif value.mode ~= nil or value.claim_request_digest ~= nil
      or value.pairing_credential_id ~= nil
      or not digest(value.hello_request_digest)
      or HELLO_KIND[value.hello_kind] ~= true
      or not digest(value.tls_leaf_sha256)
      or not valid_minor(value.protocol_minor) then
    return nil, "protocol_session_binding_mismatch"
  end
  if active.hello_request_digest ~= nil
      and active.hello_request_digest ~= value.hello_request_digest then
    return nil, "protocol_session_binding_mismatch"
  end
  if active.protocol_minor ~= nil
      and active.protocol_minor ~= value.protocol_minor then
    return nil, "protocol_session_binding_mismatch"
  end
  if active.hello_kind ~= nil and active.hello_kind ~= value.hello_kind then
    return nil, "protocol_session_binding_mismatch"
  end
  if active.tls_leaf_sha256 ~= nil
      and active.tls_leaf_sha256 ~= value.tls_leaf_sha256 then
    return nil, "protocol_session_binding_mismatch"
  end
  if active.transport_generation ~= nil
      and active.transport_generation ~= value.transport_generation then
    return nil, "protocol_session_binding_mismatch"
  end
  return active
end

function protocol:_decode_exact(raw_body)
  if type(raw_body) ~= "string" or #raw_body < 2
      or #raw_body > self._max_frame_bytes then
    return nil, nil, "protocol_raw_body_invalid"
  end
  local ok, raw_decoded = pcall(self._decode_json, raw_body)
  if not ok or type(raw_decoded) ~= "table" then
    return nil, nil, "protocol_raw_body_decode_failed"
  end
  -- READY telemetry has no exact-body proof consumer. Exact byte replays
  -- necessarily repeat messageId, and the stream also requires exact-next
  -- sequence. Retain those checks without hashing the entire JSON again.
  local telemetry = self._active_session.stage == "READY" and
      (raw_decoded.type == "ranging.sample" or raw_decoded.type == "ranging.batch"
        or raw_decoded.type == "presence.changed" or raw_decoded.type == "heartbeat")
  return raw_decoded, not telemetry and sha256.hex(raw_body)
end

function protocol:_validate_time(message)
  local now_ms, clock_err = self:_clock_ms()
  if not now_ms then return nil, clock_err end
  local now_text = tostring(now_ms)
  local future_text = tostring(now_ms + self._maximum_clock_skew_ms)
  if not uint.valid(message.sentAtMs, LAN.sequence_decimal_digits)
      or not uint.valid(message.expiresAtMs, LAN.sequence_decimal_digits)
      or uint.compare(message.expiresAtMs, message.sentAtMs) < 0
      or uint.compare(message.expiresAtMs, now_text) < 0
      or uint.compare(message.sentAtMs, future_text) > 0 then
    return nil, "protocol_frame_time_invalid"
  end
  return now_ms
end

function protocol:_validate_common(message, session)
  local expected_pairing_id = session.mode == "claim"
      and session.pairing_credential_id or nil
  local valid, frame_err = frame.validate(
    message, self._board_id, expected_pairing_id, {
    max_depth = self._max_json_depth,
    max_nodes_minor_0 = self._max_json_nodes_minor_0,
    max_nodes_minor_1 = self._max_json_nodes_minor_1,
    max_string_bytes = self._max_string_bytes,
    expected_minor = session.protocol_minor,
    ranging_batch_enabled = self._active_session.ranging_batch_enabled == true,
  })
  if valid ~= true then return nil, frame_err or "protocol_frame_invalid" end
  if message.boardId ~= self._board_id
      or message.sessionNonce ~= session.session_nonce then
    return nil, "protocol_frame_session_mismatch"
  end
  local time_ok, time_err = self:_validate_time(message)
  if not time_ok then return nil, time_err end
  return time_ok
end

-- Keep every unexpired identity. Expired bytes remain invalid by time and
-- strict session sequence checks; a new frame may reuse an expired identity.
function protocol:_prune_replay(now_ms)
  local active = self._active_session
  if now_ms < active.next_replay_sweep_ms and active.replay_count < MAX_REPLAY_ENTRIES then return end
  local now_text = tostring(now_ms)
  for message_id, expires_at_ms in pairs(active.seen_message_ids) do
    if uint.compare(expires_at_ms, now_text) < 0 then
      active.seen_message_ids[message_id] = nil
      active.replay_count = active.replay_count - 1
    end
  end
  active.next_replay_sweep_ms = now_ms + 1000
end

function protocol:_remember_frame(message_id, expires_at_ms)
  local active = self._active_session
  active.seen_message_ids[message_id] = expires_at_ms
  active.replay_count = active.replay_count + 1
end

function protocol.new(options)
  if options == nil then options = {} end
  if type(options) ~= "table" or getmetatable(options) ~= nil then
    return nil, "protocol_adapter_options_invalid"
  end
  local parent_id = options.parent_id
  local board_id = options.board_id
  if not capsule_schema.valid_parent_id(parent_id)
      or not board_identity.valid(board_id)
      or type(options.now_ms) ~= "function" then
    return nil, "protocol_adapter_options_invalid"
  end
  local make_uuid = options.make_uuid or make_sdk_uuid
  local decode_json = options.decode_json or json.decode
  if type(make_uuid) ~= "function" or type(decode_json) ~= "function" then
    return nil, "protocol_adapter_options_invalid"
  end
  local expiry = options.message_expiry_ms or LAN.default_expiry_ms
  local skew = options.maximum_clock_skew_ms or LAN.maximum_clock_skew_ms
  local max_frame = options.max_frame_bytes or LAN.max_message_bytes
  local max_depth = options.max_json_depth or LAN.json_max_depth
  local max_nodes_minor_0 = options.max_json_nodes_minor_0
      or LAN.json_max_nodes_minor_0
  local max_nodes_minor_1 = options.max_json_nodes_minor_1
      or LAN.json_max_nodes_minor_1
  local max_string_bytes = options.max_string_bytes or LAN.json_max_string_bytes
  if not finite_integer(expiry) or expiry < 1 or expiry > 600000
      or not finite_integer(skew) or skew < 0 or skew > 600000
      or not finite_integer(max_frame) or max_frame < 2
      or max_frame > LAN.max_message_bytes
      or not finite_integer(max_depth) or max_depth < 1 or max_depth > 24
      or not finite_integer(max_nodes_minor_0)
      or max_nodes_minor_0 < 16 or max_nodes_minor_0 > 4096
      or not finite_integer(max_nodes_minor_1)
      or max_nodes_minor_1 < max_nodes_minor_0
      or max_nodes_minor_1 > 4096
      or not finite_integer(max_string_bytes)
      or max_string_bytes < 1 or max_string_bytes > LAN.json_max_string_bytes then
    return nil, "protocol_adapter_limits_invalid"
  end
  return setmetatable({
    _parent_id = parent_id,
    _board_id = board_id,
    _now_ms = options.now_ms,
    _make_uuid = make_uuid,
    _decode_json = decode_json,
    _message_expiry_ms = expiry,
    _maximum_clock_skew_ms = skew,
    _max_frame_bytes = max_frame,
    _max_json_depth = max_depth,
    _max_json_nodes_minor_0 = max_nodes_minor_0,
    _max_json_nodes_minor_1 = max_nodes_minor_1,
    _max_string_bytes = max_string_bytes,
    _last_now_ms = 0,
    _recent_uuid_order = {},
    _recent_uuid_set = {},
    _active_session = nil,
  }, protocol)
end

function protocol:new_session(candidate, now_ms, parent_id, board_id, claim_mode, hello_replay)
  if parent_id ~= self._parent_id or board_id ~= self._board_id
      or type(candidate) ~= "table" or getmetatable(candidate) ~= nil
      or candidate.board_id ~= self._board_id
      or (claim_mode ~= nil and type(claim_mode) ~= "boolean") then
    return nil, "protocol_session_binding_invalid"
  end
  local host = candidate.host or candidate.address or candidate.ip
  if type(host) ~= "string" or #host == 0 or #host > 255
      or not finite_integer(candidate.port) or candidate.port < 1
      or candidate.port > 65535 then
    return nil, "protocol_candidate_invalid"
  end
  local message_id, message_err = self:_new_uuid()
  if not message_id then return nil, message_err end
  local nonce_uuid, nonce_err = self:_new_uuid()
  if not nonce_uuid then return nil, nonce_err end
  local socket_marker, socket_err = self:_new_uuid()
  if not socket_marker then return nil, socket_err end
  local sent_at_ms, expires_at_ms, time_err = self:_times(now_ms)
  if not sent_at_ms then return nil, time_err end
  local session_nonce = ids.nonce_from_uuid(nonce_uuid)
  local value = {
    message_id = message_id,
    session_nonce = session_nonce,
    socket_marker = socket_marker,
    sent_at_ms = sent_at_ms,
    expires_at_ms = expires_at_ms,
  }
  if hello_replay ~= nil then
    if claim_mode == true or not exact_keys(hello_replay, {
        message_id = true, session_nonce = true, sent_at_ms = true, expires_at_ms = true,
      }) or not valid_uuid(hello_replay.message_id)
        or not board_identity.valid(hello_replay.session_nonce)
        or not uint.valid(hello_replay.sent_at_ms, 20)
        or not uint.valid(hello_replay.expires_at_ms, 20)
        or uint.compare(hello_replay.sent_at_ms, hello_replay.expires_at_ms) >= 0
        or uint.compare(hello_replay.sent_at_ms, sent_at_ms) > 0 then
      return nil, "protocol_hello_replay_invalid"
    end
    if sent_at_ms == hello_replay.expires_at_ms then
      return nil, "protocol_hello_replay_expired"
    elseif uint.compare(sent_at_ms, hello_replay.expires_at_ms) < 0 then
      for key, item in pairs(hello_replay) do value[key] = item end
    end
  end
  self._active_session = {
    message_id = value.message_id,
    session_nonce = value.session_nonce,
    socket_marker = value.socket_marker,
    sent_at_ms = value.sent_at_ms,
    expires_at_ms = value.expires_at_ms,
    stage = claim_mode == true and "CLAIM_RESULT" or "HELLO_RESULT",
    seen_message_ids = {},
    replay_count = 0,
    next_replay_sweep_ms = 0,
    in_flight = nil,
  }
  return value
end

function protocol:propose_request(intent, now_ms)
  if not exact_keys(intent, LOGICAL_FIELDS)
      or not capsule_schema.valid_parent_id(intent.intent_id)
      or not capsule_schema.valid_parent_id(intent.record_id)
      or OPERATION_RESULT[intent.operation] == nil
      or not uint.valid(intent.created_order, LAN.sequence_decimal_digits)
      or not logical_arguments_valid(intent.operation, intent.arguments) then
    return nil, "protocol_logical_intent_invalid"
  end
  local active = self._active_session
  if type(active) ~= "table" or active.stage ~= "READY" then
    return nil, "protocol_session_not_ready"
  end
  if active.in_flight ~= nil then return nil, "protocol_request_in_flight" end
  local message_id, message_err = self:_new_uuid()
  if not message_id then return nil, message_err end
  local sent_at_ms, expires_at_ms, time_err = self:_times(now_ms)
  if not sent_at_ms then return nil, time_err end
  active.in_flight = {
    kind = "application",
    intent_id = intent.intent_id,
    record_id = intent.record_id,
    message_id = message_id,
    result_type = OPERATION_RESULT[intent.operation], operation = intent.operation,
  }
  return {
    kind = "REQUEST_PROPOSAL",
    intent_id = intent.intent_id,
    record_id = intent.record_id,
    message_id = message_id,
    sent_at_ms = sent_at_ms,
    expires_at_ms = expires_at_ms,
  }
end

function protocol:propose_controller_rotation(stage, now_ms)
  if ROTATION_RESULT[stage] == nil then
    return nil, "protocol_rotation_stage_invalid"
  end
  local active = self._active_session
  if type(active) ~= "table" or active.stage ~= "READY" then
    return nil, "protocol_session_not_ready"
  end
  if active.in_flight ~= nil then return nil, "protocol_request_in_flight" end
  local message_id, message_err = self:_new_uuid()
  if not message_id then return nil, message_err end
  local sent_at_ms, expires_at_ms, time_err = self:_times(now_ms)
  if not sent_at_ms then return nil, time_err end
  local rotation_id, candidate_credential_id = false, false
  if stage == "prepare" then
    rotation_id, message_err = self:_new_uuid()
    if not rotation_id then return nil, message_err end
    local candidate_uuid
    candidate_uuid, message_err = self:_new_uuid()
    if not candidate_uuid then return nil, message_err end
    candidate_credential_id = ids.nonce_from_uuid(candidate_uuid)
    if not board_identity.valid(candidate_credential_id) then
      return nil, "protocol_rotation_identity_invalid"
    end
  end
  active.in_flight = {
    kind = "rotation",
    stage = stage,
    message_id = message_id,
    result_type = ROTATION_RESULT[stage],
  }
  return {
    kind = "ROTATION_PROPOSAL",
    stage = stage,
    message_id = message_id,
    sent_at_ms = sent_at_ms,
    expires_at_ms = expires_at_ms,
    rotation_id = rotation_id,
    candidate_credential_id = candidate_credential_id,
  }
end

function protocol:propose_tls_identity_rotation(stage, now_ms)
  if TLS_ROTATION_RESULT[stage] == nil then
    return nil, "protocol_tls_rotation_stage_invalid"
  end
  local active = self._active_session
  if type(active) ~= "table" or active.stage ~= "READY" then
    return nil, "protocol_session_not_ready"
  end
  if active.in_flight ~= nil then return nil, "protocol_request_in_flight" end
  local message_id, message_err = self:_new_uuid()
  if not message_id then return nil, message_err end
  local sent_at_ms, expires_at_ms, time_err = self:_times(now_ms)
  if not sent_at_ms then return nil, time_err end
  active.in_flight = {
    kind = "tls_rotation",
    stage = stage,
    message_id = message_id,
    result_type = TLS_ROTATION_RESULT[stage],
  }
  return {
    kind = "TLS_ROTATION_PROPOSAL",
    stage = stage,
    message_id = message_id,
    sent_at_ms = sent_at_ms,
    expires_at_ms = expires_at_ms,
  }
end

-- Only the original immutable body crosses this boundary. The decoded tree
-- stays local and frame.validate retains bounded structure/session checks.
function protocol:classify_frame(raw_body, session)
  local active, session_err = self:_session_matches(session)
  if not active then return nil, session_err end
  local message, raw_digest, decode_err = self:_decode_exact(raw_body)
  if not message then return nil, decode_err end
  local common, common_err = self:_validate_common(message, session)
  if not common then return nil, common_err end
  self:_prune_replay(common)
  if active.seen_message_ids[message.messageId] ~= nil then
    return nil, "protocol_frame_replay"
  end
  if active.replay_count >= MAX_REPLAY_ENTRIES then
    return nil, "protocol_replay_entry_limit"
  end

  if active.stage == "CLAIM_RESULT" then
    local payload = type(message.payload) == "table" and message.payload or {}
    if message.type ~= "pairing.claim.result"
        or message.correlationId ~= active.message_id
        or message.protocol.minor ~= LAN.baseline_minor
        or message.epoch ~= "0" or message.sequence ~= "0"
        or message.keyId ~= payload.keyId
        or payload.pairingCredentialId ~= session.pairing_credential_id
        or payload.challengeNonce ~= active.session_nonce
        or not uint.valid(payload.keyId, 10) or payload.keyId == "0"
        or not uint.valid(payload.boardEpoch, 20) or payload.boardEpoch == "0"
        or not uint.valid(payload.credentialGeneration, 10)
        or payload.credentialGeneration == "0"
        or common > tonumber(active.expires_at_ms)
        or not frame.claim_time_valid(payload.claimedAtMs, message.sentAtMs,
          active.sent_at_ms, active.expires_at_ms) then
      return nil, "protocol_claim_result_binding_mismatch"
    end
    if #raw_body > LAN.production_inbound_request_bytes then
      return nil, "protocol_claim_result_too_large"
    end
    active.stage = "CLAIM_RECEIVED"
    active.tls_leaf_sha256 = session.tls_leaf_sha256
    self:_remember_frame(message.messageId, message.expiresAtMs)
    return "CLAIM_RECEIVED", {
      session_binding = active.session_nonce,
      exact_claim_result = raw_body,
      claim_result_digest = raw_digest,
    }
  end

  if active.stage == "HELLO_RESULT" then
    if message.type ~= "hello.result"
        or message.correlationId ~= active.message_id then
      return nil, "protocol_hello_result_binding_mismatch"
    end
    if #raw_body > LAN.production_inbound_request_bytes then
      return nil, "protocol_hello_result_too_large"
    end
    active.hello_result_message_id = message.messageId
    active.hello_result_sequence = message.sequence
    active.epoch = message.epoch
    active.key_id = message.keyId
    active.pairing_credential_id = message.pairingCredentialId
    active.hello_request_digest = session.hello_request_digest
    active.protocol_minor = session.protocol_minor
    active.transport_generation = session.transport_generation
    active.hello_kind = session.hello_kind
    active.tls_leaf_sha256 = session.tls_leaf_sha256
    local control = session.hello_kind == "control_probe"
        or session.hello_kind == "control_commit"
    active.stage = control and "CONTROL_COMPLETE" or "SNAPSHOT"
    self:_remember_frame(message.messageId, message.expiresAtMs)
    return control and "CONTROL_RESULT_RECEIVED" or "BOARD_AUTHENTICATED", {
      hello_request_digest = active.hello_request_digest,
      hello_result_digest = raw_digest,
      exact_hello_result = raw_body,
    }
  end

  local initial = active.stage == "SNAPSHOT"
  local following_result = active.stage == "RESULT_SNAPSHOT"
  if initial or following_result or
      (active.stage == "READY" and message.type == "snapshot" and active.in_flight == nil) then
    local next_sequence = uint.increment(initial and active.hello_result_sequence or active.last_application_sequence)
    if message.type ~= "snapshot"
        or message.correlationId ~= (initial and active.hello_result_message_id
          or following_result and active.result_message_id or nil)
        or message.sequence ~= next_sequence
        or message.epoch ~= active.epoch
        or message.keyId ~= active.key_id
        or message.pairingCredentialId ~= active.pairing_credential_id then
      return nil, "protocol_snapshot_binding_mismatch"
    end
    local stable, snapshot_err = canonical.snapshot(message, {
      max_depth = self._max_json_depth,
      max_nodes = self._max_json_nodes_minor_1,
      max_bytes = self._max_frame_bytes * 2,
    })
    if not stable then return nil, snapshot_err or "protocol_snapshot_invalid" end
    local snapshot_digest, digest_err = canonical.digest(stable)
    if not snapshot_digest then return nil, digest_err end
    active.stage = "READY"
    if following_result then active.in_flight, active.result_message_id = nil, nil end
    active.last_application_sequence = message.sequence
    self:_remember_frame(message.messageId, message.expiresAtMs)
    return "SNAPSHOT_RECEIVED", {
      snapshot = stable,
      snapshot_envelope_digest = snapshot_digest,
    }
  end

  if active.stage == "READY" then
    local in_flight = active.in_flight
    -- Telemetry already queued by the board may precede a command result.
    -- Authenticate and sequence it normally without clearing the pending command.
    if message.type == "ranging.sample" or message.type == "ranging.batch"
        or message.type == "presence.changed" or message.type == "heartbeat" then
      if message.epoch ~= active.epoch or message.keyId ~= active.key_id
          or message.pairingCredentialId ~= active.pairing_credential_id
          or message.correlationId ~= nil then
        return nil, "protocol_telemetry_binding_invalid"
      end
      if not uint.valid(message.sequence, LAN.sequence_decimal_digits)
          or not uint.valid(active.last_application_sequence,
            LAN.sequence_decimal_digits)
          or message.sequence ~= uint.increment(active.last_application_sequence) then
        return nil, "protocol_telemetry_sequence_not_adjacent"
      end
      local payload, payload_err = canonical.snapshot(message.payload, {
        max_depth = 4, max_nodes = message.type == "ranging.batch" and 128 or 48, max_bytes = 4096,
      })
      if not payload then return nil, payload_err end
      -- This is an in-process consistency binding, not a wire authenticator.
      -- Keep the bounded canonical bytes so authorization can compare the
      -- complete payload without hashing it again across the actor boundary.
      local payload_encoding, encoding_err = canonical.encode(payload)
      if not payload_encoding then return nil, encoding_err end
      active.last_application_sequence = message.sequence
      self:_remember_frame(message.messageId, message.expiresAtMs)
      return message.type == "heartbeat" and "HEARTBEAT_RECEIVED"
          or "TELEMETRY_RECEIVED", {
        message_type = message.type,
        message_id = message.messageId,
        epoch = message.epoch,
        sequence = message.sequence,
        sent_at_ms = message.sentAtMs,
        payload = payload,
        payload_encoding = payload_encoding,
      }, true
    end
    if type(in_flight) == "table" and in_flight.kind == "rotation" then
      if message.type ~= in_flight.result_type
          or message.correlationId ~= in_flight.message_id
          or message.epoch ~= active.epoch
          or message.keyId ~= active.key_id
          or message.pairingCredentialId ~= active.pairing_credential_id
          or #raw_body > LAN.production_inbound_request_bytes then
        return nil, "protocol_rotation_result_binding_mismatch"
      end
      active.in_flight = nil
      self:_remember_frame(message.messageId, message.expiresAtMs)
      return "ROTATION_RESULT_RECEIVED", {
        stage = in_flight.stage,
        message_id = in_flight.message_id,
        exact_result = raw_body,
        result_payload_digest = raw_digest,
      }
    end
    if type(in_flight) == "table"
        and in_flight.kind == "tls_rotation" then
      if message.type ~= in_flight.result_type
          or message.correlationId ~= in_flight.message_id
          or message.epoch ~= active.epoch
          or message.keyId ~= active.key_id
          or message.pairingCredentialId ~= active.pairing_credential_id
          or #raw_body > LAN.production_inbound_request_bytes then
        return nil, "protocol_tls_rotation_result_binding_mismatch"
      end
      active.in_flight = nil
      self:_remember_frame(message.messageId, message.expiresAtMs)
      return "TLS_ROTATION_RESULT_RECEIVED", {
        stage = in_flight.stage,
        message_id = in_flight.message_id,
        exact_result = raw_body,
        result_payload_digest = raw_digest,
      }
    end
    local operation_id = type(message.payload) == "table"
        and (message.payload.decisionId or message.payload.requestId) or nil
    if type(in_flight) ~= "table" or in_flight.kind ~= "application"
        or message.type ~= in_flight.result_type
        or message.correlationId ~= in_flight.message_id
        or operation_id ~= in_flight.intent_id
        or message.payload.recordId ~= in_flight.record_id
        or message.epoch ~= active.epoch
        or message.keyId ~= active.key_id
        or message.pairingCredentialId ~= active.pairing_credential_id then
      return nil, "protocol_result_binding_mismatch"
    end
    if #raw_body > LAN.production_inbound_request_bytes then
      return nil, "protocol_result_too_large"
    end
    local continuous = active.result_confirmation_enabled and in_flight.operation == "deleteRegistration"
    if continuous and message.sequence ~= uint.increment(active.last_application_sequence) then
      return nil, "protocol_result_sequence_not_adjacent"
    end
    active.stage = continuous and "RESULT_SNAPSHOT" or "RESULT_RECEIVED"
    active.last_application_sequence, active.result_message_id = message.sequence, message.messageId
    self:_remember_frame(message.messageId, message.expiresAtMs)
    return "RESULT_RECEIVED", {
      intent_id = in_flight.intent_id,
      continue_session = continuous and true or nil,
      message_id = in_flight.message_id,
      exact_result = raw_body,
      result_payload_digest = raw_digest,
    }
  end

  return nil, "protocol_frame_unexpected"
end

protocol.MAX_REPLAY_ENTRIES = MAX_REPLAY_ENTRIES
-- Called only after the transport validates the fixed reply on this same
-- authenticated socket; reset naturally with each new active session.
function protocol:enable_ranging_batches(session_nonce, result_confirmation)
  local active = self._active_session
  if not active or active.stage ~= "READY" or active.session_nonce ~= session_nonce then
    return nil, "batch_session_mismatch"
  end
  active.ranging_batch_enabled = true
  active.result_confirmation_enabled = result_confirmation == true
  return true
end

return protocol
