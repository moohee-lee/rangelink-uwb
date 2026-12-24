local generated = require "protocol_contract"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"

local operation_hash = {}

local LAN = generated.v2.lan
local B64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
local B64_VALUE = {}
for index = 1, #B64_ALPHABET do
  B64_VALUE[string.sub(B64_ALPHABET, index, index)] = index - 1
end

local function exact_keys(value, allowed)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if type(key) ~= "string" or allowed[key] ~= true then return false end
  end
  for key in pairs(allowed) do
    if value[key] == nil then return false end
  end
  return true
end

local function uuid_bytes(value)
  if type(value) ~= "string" or value ~= string.lower(value)
      or not string.match(value,
        "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") then
    return nil, "invalid_uuid"
  end
  local hexadecimal = string.gsub(value, "-", "")
  local output = {}
  for index = 1, 32, 2 do
    output[#output + 1] = string.char(tonumber(
      string.sub(hexadecimal, index, index + 1), 16))
  end
  return table.concat(output)
end

local function base64url_decode(value, expected_size)
  if type(value) ~= "string" or string.find(value, "=", 1, true)
      or string.match(value, "^[A-Za-z0-9_-]+$") == nil then
    return nil, "invalid_base64url"
  end
  local output = {}
  local cursor = 1
  while cursor <= #value do
    local remaining = #value - cursor + 1
    if remaining == 1 then return nil, "invalid_base64url_length" end
    local count = math.min(4, remaining)
    local a = B64_VALUE[string.sub(value, cursor, cursor)]
    local b = B64_VALUE[string.sub(value, cursor + 1, cursor + 1)]
    local c = count >= 3 and B64_VALUE[string.sub(value, cursor + 2, cursor + 2)] or 0
    local d = count >= 4 and B64_VALUE[string.sub(value, cursor + 3, cursor + 3)] or 0
    if a == nil or b == nil or c == nil or d == nil then
      return nil, "invalid_base64url"
    end
    output[#output + 1] = string.char((a << 2) | (b >> 4))
    if count >= 3 then
      output[#output + 1] = string.char(((b & 0x0f) << 4) | (c >> 2))
    end
    if count == 4 then
      output[#output + 1] = string.char(((c & 0x03) << 6) | d)
    end
    -- Unpadded encodings must not hide non-zero discarded bits.
    if count == 2 and (b & 0x0f) ~= 0 then return nil, "noncanonical_base64url" end
    if count == 3 and (c & 0x03) ~= 0 then return nil, "noncanonical_base64url" end
    cursor = cursor + count
  end
  local raw = table.concat(output)
  if #raw ~= expected_size then return nil, "base64url_size_mismatch" end
  return raw
end

local function base64url_encode(raw)
  local output = {}
  local cursor = 1
  while cursor <= #raw do
    local a = string.byte(raw, cursor)
    local b = string.byte(raw, cursor + 1)
    local c = string.byte(raw, cursor + 2)
    local combined = (a << 16) | ((b or 0) << 8) | (c or 0)
    output[#output + 1] = string.sub(B64_ALPHABET,
      ((combined >> 18) & 0x3f) + 1, ((combined >> 18) & 0x3f) + 1)
    output[#output + 1] = string.sub(B64_ALPHABET,
      ((combined >> 12) & 0x3f) + 1, ((combined >> 12) & 0x3f) + 1)
    if b ~= nil then
      output[#output + 1] = string.sub(B64_ALPHABET,
        ((combined >> 6) & 0x3f) + 1, ((combined >> 6) & 0x3f) + 1)
    end
    if c ~= nil then
      output[#output + 1] = string.sub(B64_ALPHABET,
        (combined & 0x3f) + 1, (combined & 0x3f) + 1)
    end
    cursor = cursor + 3
  end
  return table.concat(output)
end

local function decimal_bytes(value, byte_count)
  if not uint.valid(value, 20) then return nil, "invalid_uint" end
  local decimal = value
  local bytes = {}
  for output_index = byte_count, 1, -1 do
    local quotient = {}
    local remainder = 0
    for index = 1, #decimal do
      local accumulator = remainder * 10
          + tonumber(string.sub(decimal, index, index))
      local digit = math.floor(accumulator / 256)
      remainder = accumulator % 256
      if #quotient > 0 or digit ~= 0 then quotient[#quotient + 1] = tostring(digit) end
    end
    bytes[output_index] = string.char(remainder)
    decimal = #quotient == 0 and "0" or table.concat(quotient)
  end
  if decimal ~= "0" then return nil, "uint_overflow" end
  return table.concat(bytes)
end

local function hex_bytes(value)
  local output = {}
  for index = 1, #value, 2 do
    output[#output + 1] = string.char(tonumber(
      string.sub(value, index, index + 1), 16))
  end
  return table.concat(output)
end

local DECISION_FIELDS = {
  recordId = true, decisionId = true, registrationId = true, deviceId = true,
  action = true, expectedStatusGeneration = true, policyRevision = true,
}
local THRESHOLD_FIELDS = {
  recordId = true, requestId = true, registrationId = true, deviceId = true,
  thresholdMm = true, expectedStatusGeneration = true, policyRevision = true,
}

local function shared_preimage(payload, operation_id_field, domain)
  local record, record_err = uuid_bytes(payload.recordId)
  if not record then return nil, "record_id_" .. record_err end
  local operation, operation_err = uuid_bytes(payload[operation_id_field])
  if not operation then return nil, "operation_id_" .. operation_err end
  local registration, registration_err = base64url_decode(payload.registrationId, 16)
  if not registration then return nil, "registration_id_" .. registration_err end
  local device, device_err = base64url_decode(payload.deviceId, 16)
  if not device then return nil, "device_id_" .. device_err end
  local expected, expected_err = decimal_bytes(payload.expectedStatusGeneration, 8)
  if not expected then return nil, "expected_generation_" .. expected_err end
  local policy, policy_err = decimal_bytes(payload.policyRevision, 8)
  if not policy then return nil, "policy_revision_" .. policy_err end
  return domain .. record .. operation .. registration .. device,
    expected, policy
end

function operation_hash.preimage(payload)
  if type(payload) ~= "table" then return nil, "operation_payload_not_object" end
  if payload.decisionId ~= nil or payload.action ~= nil then
    if not exact_keys(payload, DECISION_FIELDS) then
      return nil, "decision_payload_fields_invalid"
    end
    local action = LAN.decision_action[payload.action]
    if action == nil then return nil, "decision_action_invalid" end
    local prefix, expected, policy = shared_preimage(
      payload, "decisionId", LAN.operation_hash_domain.registration_decision)
    if not prefix then return nil, expected end
    return prefix .. string.char(action) .. expected .. policy,
      "registration.decision", payload.decisionId
  end
  if payload.requestId ~= nil or payload.thresholdMm ~= nil then
    if not exact_keys(payload, THRESHOLD_FIELDS) then
      return nil, "threshold_payload_fields_invalid"
    end
    if type(payload.thresholdMm) ~= "number"
        or payload.thresholdMm ~= math.floor(payload.thresholdMm)
        or payload.thresholdMm < LAN.threshold_min_mm
        or payload.thresholdMm > LAN.threshold_max_mm then
      return nil, "threshold_value_invalid"
    end
    local prefix, expected, policy = shared_preimage(
      payload, "requestId", LAN.operation_hash_domain.threshold_set)
    if not prefix then return nil, expected end
    local threshold = string.char(
      (payload.thresholdMm >> 24) & 0xff,
      (payload.thresholdMm >> 16) & 0xff,
      (payload.thresholdMm >> 8) & 0xff,
      payload.thresholdMm & 0xff)
    return prefix .. threshold .. expected .. policy,
      "threshold.set", payload.requestId
  end
  return nil, "unsupported_operation_payload"
end

function operation_hash.calculate(payload)
  local preimage, operation_type, operation_id = operation_hash.preimage(payload)
  if not preimage then return nil, operation_type end
  local hexadecimal = sha256.hex(preimage)
  return base64url_encode(hex_bytes(hexadecimal)), operation_type, operation_id, hexadecimal
end

function operation_hash.intent(payload)
  local digest, operation_type, operation_id = operation_hash.calculate(payload)
  if not digest then return nil, operation_type end
  return {
    operationType = operation_type,
    operationId = operation_id,
    operationHash = digest,
  }
end

operation_hash.base64url_decode = base64url_decode
operation_hash.base64url_encode = base64url_encode

return operation_hash
