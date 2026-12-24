local envelope_json = {}

local function copy(value)
  local result = {}
  for key, item in pairs(value) do result[key] = item end
  return result
end

function envelope_json.encode(message, json, maximum)
  if type(message) ~= "table" then return nil, "invalid_envelope" end
  local encoded_value = message
  if message.correlationId == nil then
    if json.null == nil then return nil, "json_null_unavailable" end
    -- Null is a wire value only. Keep SDK userdata/metatables out of actor
    -- snapshots, persisted capsules, and the caller's validated envelope.
    encoded_value = copy(message)
    encoded_value.correlationId = json.null
  end
  local payload = message.payload
  if message.type == "hello.request" and type(payload) == "table"
      and type(payload.reconcileIntents) == "table"
      and next(payload.reconcileIntents) == nil then
    -- Only the transient wire copy receives an SDK/dkjson array marker.
    encoded_value = copy(encoded_value)
    encoded_value.payload = copy(payload)
    encoded_value.payload.reconcileIntents = setmetatable({},
      json.array_mt or {__jsontype = "array"})
  end
  local ok, body = pcall(json.encode, encoded_value)
  if not ok or type(body) ~= "string" then return nil, "json_encode_failed" end
  if #body < 2 or #body > maximum then
    return nil, "frame_size_out_of_bounds"
  end
  return body
end

return envelope_json
