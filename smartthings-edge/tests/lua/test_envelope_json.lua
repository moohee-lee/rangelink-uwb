local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. package.path
local envelope_json = require "envelope_json"
local null = io.stdout -- An opaque userdata, like native st.json.null.
local captured
local codec = {null = null, encode = function(value)
  captured = value
  return '{"correlationId":null}'
end}
local completed = 0
local function test(name, body)
  local ok, err = pcall(body)
  assert(ok, name .. ": " .. tostring(err))
  completed = completed + 1
end

test("missing correlation becomes wire null without mutating the envelope", function()
  local payload = {nested = true}
  local message = {messageId = "request", payload = payload}
  assert(envelope_json.encode(message, codec, 100))
  assert(captured ~= message and captured.correlationId == null)
  assert(captured.messageId == message.messageId and captured.payload == payload)
  assert(message.correlationId == nil)
end)

test("correlated responses retain their exact correlation", function()
  local message = {correlationId = "existing-response-id"}
  assert(envelope_json.encode(message, codec, 100))
  assert(captured == message and captured.correlationId == "existing-response-id")
end)

test("an explicit SDK null is preserved", function()
  assert(envelope_json.encode({correlationId = null}, codec, 100))
  assert(captured.correlationId == null)
end)

test("an unavailable null representation fails before encoding", function()
  local body, err = envelope_json.encode({}, {encode = function()
    error("encoder must not run")
  end}, 100)
  assert(body == nil and err == "json_null_unavailable")
end)

test("the final JSON including null obeys the frame limit", function()
  local body, err = envelope_json.encode({}, codec, 21)
  assert(body == nil and err == "frame_size_out_of_bounds")
  assert(envelope_json.encode({}, codec, 22) == '{"correlationId":null}')
end)

test("encoder errors and non-string output fail closed", function()
  for _, encode in ipairs({function() error("failure") end, function() return {} end}) do
    local body, err = envelope_json.encode({}, {null = null, encode = encode}, 100)
    assert(body == nil and err == "json_encode_failed")
  end
end)

test("non-table input never reaches the encoder", function()
  local body, err = envelope_json.encode("invalid", codec, 100)
  assert(body == nil and err == "invalid_envelope")
end)

test("empty reconcile list is an SDK array without tagging actor values", function()
  local marker = {}
  local message = {type = "hello.request", payload = {reconcileIntents = {}, keep = true}}
  local array_codec = {null = null, array_mt = marker, encode = codec.encode}
  assert(envelope_json.encode(message, array_codec, 100))
  assert(captured ~= message and captured.payload ~= message.payload)
  assert(captured.payload.keep and captured.correlationId == null)
  assert(getmetatable(captured.payload.reconcileIntents) == marker)
  assert(getmetatable(message.payload.reconcileIntents) == nil)
  assert(message.correlationId == nil)
end)

test("dkjson gets its own array marker and nonempty lists remain intact", function()
  local message = {type = "hello.request", correlationId = "existing",
    payload = {reconcileIntents = {}}}
  assert(envelope_json.encode(message, codec, 100))
  assert(getmetatable(captured.payload.reconcileIntents).__jsontype == "array")
  assert(captured.correlationId == "existing" and captured ~= message)
  assert(getmetatable(message.payload.reconcileIntents) == nil)
  message.payload.reconcileIntents = {{intentId = "existing-intent"}}
  assert(envelope_json.encode(message, codec, 100))
  assert(captured == message and captured.payload.reconcileIntents[1].intentId == "existing-intent")
end)

print("envelope JSON tests passed: " .. completed)
