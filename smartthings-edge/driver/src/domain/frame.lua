local util = require "domain.util"
local uint = require "domain.uint"
local schema = require "domain.schema"
local generated = require "protocol_contract"

local json_ok, json = pcall(require, "st.json")
local JSON_NULL = json_ok and json.null or nil

local frame = {}
local LAN = generated.v2.lan

local ENVELOPE_FIELDS = {
  protocol = true, type = true, messageId = true, correlationId = true,
  boardId = true, pairingCredentialId = true, keyId = true, epoch = true,
  sequence = true, sessionNonce = true, sentAtMs = true, expiresAtMs = true,
  payload = true,
}

local function validate_tree(value, limits, depth, budget)
  if depth > limits.max_depth then return false, "json_too_deep" end
  budget.nodes = budget.nodes + 1
  if budget.nodes > limits.max_nodes then return false, "json_too_complex" end
  local kind = type(value)
  if JSON_NULL ~= nil and value == JSON_NULL then return true end
  if kind == "string" then return #value <= limits.max_string_bytes, "string_too_long" end
  if kind == "number" then return util.is_finite_number(value), "invalid_number" end
  if kind == "boolean" or kind == "nil" then return true end
  if kind ~= "table" then return false, "unsupported_json_type" end
  for key, child in pairs(value) do
    if type(key) ~= "string" and not util.is_integer(key) then return false, "invalid_json_key" end
    local ok, err = validate_tree(child, limits, depth + 1, budget)
    if not ok then return false, err end
  end
  return true
end

local function is_id(value)
  return type(value) == "string" and #value == 22 and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
      and string.find("AQgw", string.sub(value, -1), 1, true) ~= nil
end

local function is_uuid(value)
  return type(value) == "string" and value == string.lower(value)
      and string.match(value, "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end

local function is_json_null(value)
  return value == nil or (JSON_NULL ~= nil and value == JSON_NULL)
end

function frame.validate(message, expected_board_id, expected_pairing_id, limits)
  limits = limits or {max_depth = 8, max_nodes = 256, max_string_bytes = 4096}
  if type(message) ~= "table" then return false, "message_not_object" end
  for name in pairs(message) do
    if not ENVELOPE_FIELDS[name] then return false, "unexpected_envelope_field_" .. tostring(name) end
  end
  if type(message.protocol) ~= "table" or message.protocol.major ~= LAN.major
      or (message.protocol.minor ~= LAN.baseline_minor
        and message.protocol.minor ~= LAN.current_minor) then
    return false, "unsupported_protocol"
  end
  for name in pairs(message.protocol) do
    if name ~= "major" and name ~= "minor" then return false, "invalid_protocol_shape" end
  end
  local minor = message.protocol.minor
  local expected_minor = limits.expected_minor
  if expected_minor ~= nil then
    local accepted = expected_minor == minor
    if type(expected_minor) == "table" then
      accepted = expected_minor[minor] == true
      if not accepted then
        for _, value in ipairs(expected_minor) do
          if value == minor then accepted = true; break end
        end
      end
    end
    if not accepted then return false, "persisted_lan_minor_mismatch" end
  end
  local tree_limits = {
    max_depth = limits.max_depth or LAN.json_max_depth,
    max_nodes = minor == LAN.current_minor
        and (limits.max_nodes_minor_1 or LAN.json_max_nodes_minor_1)
        or (limits.max_nodes_minor_0 or limits.max_nodes
          or LAN.json_max_nodes_minor_0),
    max_string_bytes = limits.max_string_bytes or LAN.json_max_string_bytes,
  }
  local tree_ok, tree_err = validate_tree(message, tree_limits, 0, {nodes = 0})
  if not tree_ok then return false, tree_err end
  if not schema.supports(message.type) then return false, "unsupported_type" end
  if message.type == "ranging.batch" and limits.ranging_batch_enabled ~= true then
    return false, "batch_not_negotiated"
  end
  if not is_uuid(message.messageId) then return false, "invalid_message_id" end
  if not is_json_null(message.correlationId)
      and not is_uuid(message.correlationId) then
    return false, "invalid_correlation_id"
  end
  if not is_id(message.boardId) or message.boardId ~= expected_board_id then return false, "board_identity_mismatch" end
  if not is_id(message.pairingCredentialId) then return false, "invalid_pairing_credential_id" end
  if expected_pairing_id and message.pairingCredentialId ~= expected_pairing_id then
    return false, "pairing_credential_mismatch"
  end
  if not uint.valid(message.keyId, 10) or not uint.valid(message.epoch, 20)
      or not uint.valid(message.sequence, 20) or not uint.valid(message.sentAtMs, 20)
      or not uint.valid(message.expiresAtMs, 20) then return false, "invalid_uint_decimal_string" end
  if not is_id(message.sessionNonce) then return false, "invalid_session_nonce" end
  if type(message.payload) ~= "table" then return false, "invalid_payload" end
  local payload_ok, payload_err = schema.validate(
    message.type, message.payload, minor, true)
  if not payload_ok then return false, payload_err end
  if message.payload.challengeNonce ~= nil
      and message.payload.challengeNonce ~= message.sessionNonce then
    return false, "challenge_session_nonce_mismatch"
  end
  if message.payload.pairingCredentialId ~= nil
      and message.payload.pairingCredentialId ~= message.pairingCredentialId then
    return false, "payload_pairing_credential_mismatch"
  end
  local claim = string.sub(message.type, 1, 14) == "pairing.claim."
      or message.type == "pairing.button.request"
  local recovery = string.sub(message.type, 1, 15) == "owner.recovery."
  local tls_rotation = string.sub(message.type, 1, 11) == "tls.rotate."
  local hello = message.type == "hello.request"
      or message.type == "hello.result"
  local has_control_fields = hello and message.payload.transitionId ~= nil
  local control = hello
      and message.sequence == tostring(LAN.control_sequence)
      and has_control_fields
  if hello and has_control_fields ~= control then
    return false, "hello_control_fields_outside_control_plane"
  end
  if recovery then
    if minor ~= LAN.current_minor or message.sequence ~= "0" then
      return false, "owner_recovery_plane_mismatch"
    end
    local challenge = message.type == "owner.recovery.challenge"
        or message.type == "owner.recovery.challenge.result"
    if challenge and (message.keyId ~= "0" or message.epoch ~= "0"
        or message.pairingCredentialId ~= message.boardId) then
      return false, "owner_recovery_challenge_envelope_invalid"
    end
    if not challenge and (message.keyId == "0" or message.epoch == "0") then
      return false, "owner_recovery_authority_envelope_invalid"
    end
  elseif tls_rotation then
    if minor ~= LAN.current_minor or message.epoch == "0"
        or message.sequence == "0" or message.keyId == "0" then
      return false, "tls_rotation_plane_mismatch"
    end
  elseif claim then
    if minor ~= LAN.baseline_minor or message.epoch ~= "0"
        or message.sequence ~= "0" then return false, "claim_plane_mismatch" end
  elseif control then
    if message.epoch == "0" or message.keyId == "0" then
      return false, "control_envelope_zero_identity"
    end
  elseif message.epoch == "0" or message.sequence == "0" or message.keyId == "0" then
    return false, "authenticated_envelope_zero_floor"
  end
  if (message.type == "pairing.claim.request" or message.type == "pairing.button.request")
      and not is_json_null(message.correlationId) then
    return false, "claim_request_correlation_invalid"
  end
  if message.type == "hello.request"
      and not is_json_null(message.correlationId) then
    return false, "hello_request_correlation_invalid"
  end
  if (message.type == "owner.recovery.challenge"
      or message.type == "owner.recovery.authorize")
      and not is_json_null(message.correlationId) then
    return false, "owner_recovery_request_correlation_invalid"
  end
  if (message.type == "owner.recovery.challenge.result"
      or message.type == "owner.recovery.authorize.result")
      and is_json_null(message.correlationId) then
    return false, "owner_recovery_result_correlation_invalid"
  end
  if tls_rotation then
    local result = string.sub(message.type, -7) == ".result"
    if (result and is_json_null(message.correlationId))
        or (not result and not is_json_null(message.correlationId)) then
      return false, "tls_rotation_correlation_invalid"
    end
  end
  if message.type == "hello.request" then
    local supported = message.payload.supportedProtocol
    local range = type(supported) == "table" and supported.major == LAN.major
        and supported.baselineMinor == LAN.baseline_minor
        and supported.maxMinor == LAN.current_minor
    if (minor == LAN.baseline_minor and range ~= control)
        or (control and not range) then
      return false, "range_hello_control_plane_mismatch"
    end
  end
  if message.type == "hello.result" then
    if message.correlationId == nil or message.payload.boardEpoch ~= message.epoch then
      return false, "hello_result_binding_invalid"
    end
  end
  if message.type == "ack" and (message.correlationId == nil
      or message.payload.ackedMessageId ~= message.correlationId) then
    return false, "ack_correlation_mismatch"
  end
  if message.type == "error" and (message.correlationId == nil
      or message.payload.failedMessageId ~= message.correlationId) then
    return false, "error_correlation_mismatch"
  end
  return true
end


-- Call only after envelope/schema validation, with locally prepared request
-- times. Correlation/nonce/identity and receiver-local expiry remain separate.
-- The board clock may differ from the Hub clock within the contract limit.
function frame.claim_time_valid(claimed, envelope_sent, request_sent, request_expires)
  local value = tonumber(claimed)
  return claimed == envelope_sent and value <= 2^53-1
      and value - tonumber(request_sent) >= -LAN.maximum_clock_skew_ms
      and value - tonumber(request_expires) <= LAN.maximum_clock_skew_ms
end


return frame
