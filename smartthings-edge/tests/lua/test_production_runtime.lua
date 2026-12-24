local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/driver/src/?/init.lua;" .. edge_root
    .. "/../protocol/generated/lua/?.lua;" .. package.path

local canonical = require "domain.canonical"
local capsule_proof = require "domain.capsule_proof"
package.preload["st.device"] = function()
  return {NETWORK_TYPE_CHILD = "DEVICE_EDGE_CHILD", NETWORK_TYPE_LAN = "DEVICE_LAN"}
end
local sdk_warnings = {}
local sdk_infos = {}
package.preload.log = function()
  return {warn=function(message) sdk_warnings[#sdk_warnings + 1] = message end,
    info=function(message) assert(type(message) == "string"); sdk_infos[#sdk_infos+1] = message end}
end
local controller_challenge = require "domain.controller_challenge"
local lan_operation_hash = require "domain.lan_operation_hash"

local BOARD_A = "AAAAAAAAAAAAAAAAAAAAAQ"
local BOARD_B = "BBBBBBBBBBBBBBBBBBBBBA"
local PARENT_A = "10000000-0000-4000-8000-000000000001"
local PARENT_B = "10000000-0000-4000-8000-000000000002"
local TLS_LEAF_SHA256 = string.rep("ab", 32)

local network = {sockets = {}, certificate_digest = TLS_LEAF_SHA256}
local json_values = {}
local JSON_NULL = {}
local JSON_ARRAY = {}

local function clone(value, seen)
  -- Native st.json.decode maps JSON null to nil by default.
  if value == JSON_NULL then return nil end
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

local function json_quote(value)
  value = string.gsub(value, "\\", "\\\\")
  value = string.gsub(value, '"', '\\"')
  return '"' .. value .. '"'
end

local function encode_value(value)
  if value == JSON_NULL then return "null" end
  local kind = type(value)
  if kind == "string" then return json_quote(value) end
  if kind == "number" or kind == "boolean" then return tostring(value) end
  assert(kind == "table")
  local length, array = #value, #value > 0 or getmetatable(value) == JSON_ARRAY
  for key in pairs(value) do
    if type(key) ~= "number" or key < 1 or key > length
        or key ~= math.floor(key) then
      array = false
      break
    end
  end
  local output = {}
  if array then
    for index = 1, length do output[index] = encode_value(value[index]) end
    return "[" .. table.concat(output, ",") .. "]"
  end
  local keys = {}
  for key in pairs(value) do keys[#keys + 1] = key end
  table.sort(keys)
  for _, key in ipairs(keys) do
    output[#output + 1] = json_quote(key) .. ":" .. encode_value(value[key])
  end
  return "{" .. table.concat(output, ",") .. "}"
end

local function encode_json(value)
  local raw = encode_value(value)
  json_values[raw] = clone(value)
  return raw
end

local function frame_body(body)
  local length = #body
  return string.char(
    math.floor(length / 16777216) % 256,
    math.floor(length / 65536) % 256,
    math.floor(length / 256) % 256,
    length % 256
  ) .. body
end

package.preload["st.capabilities"] = function()
  local function capability(id, attributes)
    local result = {ID = id}
    for _, name in ipairs(attributes) do
      result[name] = setmetatable({}, {__call=function(_, value)
        return {capability=id, attribute=name, value=type(value) == "table" and value.value or value,
          unit=type(value) == "table" and value.unit or nil}
      end})
    end
    return result
  end
  local result = {
    ["__NAMESPACE__.rangelinkPhoneRange"] = capability("__NAMESPACE__.rangelinkPhoneRange",
      {"connectionState", "distanceCentimeters", "distanceDisplay"}),
    presenceSensor = capability("presenceSensor", {"presence"}),
    ["__NAMESPACE__.rangingStatus"] = capability("__NAMESPACE__.rangingStatus", {
      "securityMode", "connectionState", "distanceMeters", "distanceDisplay", "rangingQuality", "lastSeen"}),
    ["__NAMESPACE__.rangelinkPhoneDirectory"] = capability("__NAMESPACE__.rangelinkPhoneDirectory", {
      "registeredPhones", "registrationEvent", "approvedPhones", "pendingPhones", "passwordStatus",
      "availablePhones", "unlinkRequest"}),
    ["__NAMESPACE__.pairingStatus"] = capability("__NAMESPACE__.pairingStatus", {"pairingStatus", "safeDetail"}),
    ["__NAMESPACE__.registrationStatus"] = capability("__NAMESPACE__.registrationStatus", {
      "alias", "authorizationStatus", "credentialGeneration", "verificationCode"}),
    ["__NAMESPACE__.registrationApproval"] = capability("__NAMESPACE__.registrationApproval", {"approvalActions"}),
    ["__NAMESPACE__.registrationManagement"] = capability(
      "__NAMESPACE__.registrationManagement", {"managementActions"}),
  }
  return result
end

package.preload["st.json"] = function()
  return {
    null = JSON_NULL,
    array_mt = JSON_ARRAY,
    encode = encode_json,
    decode = function(raw)
      local value = json_values[raw]
      if value == nil then error("invalid fixture JSON") end
      return clone(value)
    end,
  }
end

package.preload["st.utils"] = function()
  local next_id = 0
  return {generate_uuid_v4 = function()
    next_id = next_id + 1
    -- Match API 20's erroneous variant offset; production normalizes it.
    return string.format("00000000-0000-4000-0800-%012x", next_id)
  end}
end

package.preload["cosock.socket"] = function()
  return {tcp = function()
    local tcp = {descriptor = 100 + #network.sockets, closed = false}
    function tcp:settimeout(value) self.timeout = value; return true end
    function tcp:connect(address, port)
      self.address = address; self.port = port; return true
    end
    function tcp:close() self.closed = true; self.descriptor = -1; return true end
    function tcp:getfd() return self.descriptor end
    return tcp
  end}
end

package.preload["cosock.ssl"] = function()
  return {wrap = function(tcp)
    local tls = {tcp = tcp, descriptor = tcp.descriptor, closed = false}
    function tls:settimeout(value) self.timeout = value; return true end
    function tls:dohandshake()
      if network.on_handshake then network.on_handshake(self) end
      return true
    end
    -- API 20 cosock TLS exposes no getfd method.
    function tls.getpeercertificate(_self)
      if tls.closed then return nil end
      local board_id = assert(network.expected_board_id)
      return {
        extensions = function()
          return { ["2.5.29.17"] = {
            uniformResourceIdentifier = {"urn:uwb-board:" .. board_id},
          }}
        end,
        digest = function(_, algorithm)
          assert(algorithm == "sha256")
          if network.certificate_digest == false then error("digest unavailable") end
          return network.certificate_digest
        end,
      }
    end
    function tls:close()
      self.closed = true; self.descriptor = -1; self.tcp:close(); return true
    end
    function tls:send(data)
      if self.closed then return nil, "closed" end
      self.sent_frames = self.sent_frames or {}
      self.sent_frames[#self.sent_frames + 1] = data
      return #data
    end
    function tls:feed(value)
      local body = encode_json(value)
      self.inbound = (self.inbound or "") .. frame_body(body)
      return body
    end
    function tls:receive(count)
      local inbound = self.inbound or ""
      if #inbound == 0 then return nil, "timeout" end
      local data = string.sub(inbound, 1, count)
      self.inbound = string.sub(inbound, #data + 1)
      return data
    end
    network.sockets[#network.sockets + 1] = tls
    return tls
  end}
end

local production_runtime = require "production_runtime"

-- Exercise ownership transfer and SDK proxies instead of plain persistence
-- tables. A local verification may additionally load the unmodified official
-- SDK datastore.lua, with only its native persistence I/O replaced.
local datastore_path = os.getenv("RANGELINK_SDK_DATASTORE")
    or edge_root .. "/tests/fixtures/datastore_proxy.lua"
local datastore_environment = setmetatable({
  require = function(name)
    if name == "cosock" then
      return {spawn = function() error("unexpected datastore debounce") end}
    end
    return require(name)
  end,
  _envlibrequire = function(name)
    assert(name == "datastore")
    return {get = function() return "" end, set = function() return 1 end}
  end,
}, {__index = _G})
local sdk_datastore = assert(loadfile(datastore_path, "t", datastore_environment))()

local completed = 0
local baseline_fixture

local function test(name, body)
  sdk_warnings = {}
  local ok, err = pcall(body)
  network.on_handshake = nil
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end

local function equal(actual, expected)
  assert(actual == expected,
    "expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

local function fake_thread()
  local thread = {events = {}, registrations = {}}
  function thread:queue_event(callback)
    self.events[#self.events + 1] = callback
    return #self.events
  end
  function thread:run_all()
    while #self.events > 0 do table.remove(self.events, 1)() end
  end
  function thread:register_socket(socket, callback)
    self.registrations[socket] = callback
    return true
  end
  function thread:unregister_socket(socket)
    self.registrations[socket] = nil
    return true
  end
  function thread.call_with_delay(_thread, _delay, callback)
    local handle = {callback = callback}
    return handle
  end
  function thread.cancel_timer(_thread, _handle) return true end
  return thread
end

local function parent(parent_id, board_id)
  local logger = {warnings = sdk_warnings}
  function logger:warn(message)
    self.warnings[#self.warnings + 1] = message
  end
  local value = {
    id = parent_id,
    network_type = "DEVICE_LAN",
    device_network_id = "uwb:" .. board_id,
    thread = fake_thread(),
    fields = sdk_datastore.init({}),
    children = {},
    preferences = {},
    status_events = {},
    log = logger,
  }
  function value:get_field(key) return self.fields[key] end
  function value:set_field(key, item) self.fields[key] = item; return true end
  function value:get_child_list() return self.children end
  value.profile = {components = {main = {id = "main"}}}
  value.component_events = {}
  function value:update_state_cache_entry(component, _capability_id, attribute, state, _force)
    assert(component == "main")
    local row = component
    self.component_events[row] = self.component_events[row] or {}
    self.component_events[row][attribute] = state.value
  end
  function value:get_latest_state(component, _capability_id, attribute)
    assert(component == "main")
    local row = component
    return self.component_events[row] and self.component_events[row][attribute]
  end
  function value:emit_component_event(component, event)
    assert(component.id == "main")
    local row = component.id
    self.component_events[row] = self.component_events[row] or {}
    self.component_events[row][event.attribute] = event.value
    return event
  end
  function value:try_update_metadata(_metadata)
    self.profile.components = {main = {id = "main", capabilities = {}}}
    return true
  end
  function value:emit_event(event) self.status_events[event.attribute] = event.value end
  function value:online() self.is_online = true end
  function value:offline() self.is_online = false end
  return value
end

local function driver()
  local value = {datastore = sdk_datastore.init({}), devices = {}, creation_requests = {}}
  function value:get_device_info(id) return self.devices[id] end
  function value:get_devices()
    local result = {}
    for _, device in pairs(self.devices) do result[#result + 1] = device end
    return result
  end
  function value:try_create_device(request)
    self.creation_requests[#self.creation_requests + 1] = clone(request)
    return true
  end
  function value.try_delete_device(_) return true end
  return value
end

local RECORD_A = "20000000-0000-4000-8000-000000000001"
local PAIRING_A = "CCCCCCCCCCCCCCCCCCCCCA"
local CLAIM_A = "EEEEEEEEEEEEEEEEEEEEEA"
local DEVICE_A = "DDDDDDDDDDDDDDDDDDDDDA"
local SECRET_A = string.rep("S", 42) .. "A"

local function sent_value(socket, index)
  local framed = assert(socket.sent_frames[index])
  local raw = string.sub(framed, 5)
  -- The real firmware requires this field even on uncorrelated requests.
  assert(string.find(raw, '"correlationId":null', 1, true),
    "outbound request omitted the required JSON null correlationId")
  if raw:find('"reconcileIntents"', 1, true) then
    assert(raw:find('"reconcileIntents":[', 1, true),
      "reconcileIntents must be a JSON array, including when empty")
  end
  return assert(json_values[raw]), raw
end

local function deliver(parent_value, socket, value)
  socket:feed(value)
  local callback = assert(parent_value.thread.registrations[socket])
  callback()
  parent_value.thread:run_all()
end

local function deliver_power_ack(parent_value, socket, body)
  assert(#body == 31 and body:sub(1, 4) == "RLP1")
  socket.inbound = (socket.inbound or "") .. frame_body("RLQ1" .. body:sub(5) .. string.char(1))
  local callback = assert(parent_value.thread.registrations[socket])
  callback()
  parent_value.thread:run_all()
  local request = socket.sent_frames[#socket.sent_frames]:sub(5)
  if request:sub(1, 3) == "RLT" then
    assert(#request == 26)
    socket.inbound = (socket.inbound or "") .. frame_body("RLU" .. request:sub(4) .. string.char(1))
    assert(parent_value.thread.registrations[socket])()
    parent_value.thread:run_all()
  end
end

test("fresh QR-pinned claim commits genesis then reconnects with authenticated hello", function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local parent_a = parent(PARENT_A, BOARD_A)
  parent_a.preferences.physicalClaimCode = table.concat({
    "rl1", BOARD_A, PAIRING_A, CLAIM_A, TLS_LEAF_SHA256,
  }, ".")
  local context = assert(runtime:parent_init(PARENT_A, parent_a))
  parent_a.thread:run_all()
  equal(context._runtime.phase_state.name, "OFFLINE")
  assert(context._runtime.claim_required)

  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.25", port = 51837,
  }))
  parent_a.thread:run_all()
  equal(context._runtime.phase_state.name, "CLAIMING")
  local claim_socket = assert(context._transport._socket)
  local claim_request = sent_value(claim_socket, 1)
  equal(claim_request.type, "pairing.claim.request")
  equal(claim_request.payload.claimCode, CLAIM_A)
  equal(claim_request.pairingCredentialId, PAIRING_A)

  local claim_result = {
    protocol = {major = 2, minor = 0},
    type = "pairing.claim.result",
    messageId = "40000000-0000-4000-8000-000000000001",
    correlationId = claim_request.messageId,
    boardId = BOARD_A,
    pairingCredentialId = PAIRING_A,
    keyId = "1",
    epoch = "0",
    sequence = "0",
    sessionNonce = claim_request.sessionNonce,
    sentAtMs = claim_request.sentAtMs,
    expiresAtMs = claim_request.expiresAtMs,
    payload = {
      pairingCredentialId = PAIRING_A,
      pairingToken = SECRET_A,
      keyId = "1",
      boardEpoch = "9",
      credentialGeneration = "1",
      challengeNonce = claim_request.sessionNonce,
      claimedAtMs = claim_request.sentAtMs,
    },
  }
  deliver(parent_a, claim_socket, claim_result)
  assert(claim_socket.closed)
  assert(not context._runtime.claim_required,
    table.concat(parent_a.log.warnings, ","))
  equal(context._runtime.identity_pin_sha256, TLS_LEAF_SHA256)
  assert(context._runtime.phase_state.name == "HELLO_SENT", table.concat(parent_a.log.warnings, "; "))
  local hello_socket = assert(context._transport._socket)
  assert(hello_socket ~= claim_socket)
  local hello_request = sent_value(hello_socket, 1)
  equal(hello_request.type, "hello.request")
  assert(type(hello_request.payload.controllerProof) == "string")
  equal(#hello_request.payload.controllerProof, 43)
  assert(hello_request.payload.controllerProof ~= SECRET_A)
  for _, warning in ipairs(parent_a.log.warnings) do
    assert(not string.find(warning, CLAIM_A, 1, true))
    assert(not string.find(warning, SECRET_A, 1, true))
  end
  local result = {
    protocol = clone(hello_request.protocol), type = "hello.result",
    messageId = "40000000-0000-4000-8000-000000000002",
    correlationId = hello_request.messageId, boardId = BOARD_A,
    pairingCredentialId = PAIRING_A, keyId = "1", epoch = "9", sequence = "3",
    sessionNonce = hello_request.sessionNonce, sentAtMs = hello_request.sentAtMs,
    expiresAtMs = hello_request.expiresAtMs,
    payload = {pairingCredentialId = PAIRING_A, challengeNonce = hello_request.sessionNonce,
      pairingAuthenticated = true, boardEpoch = "9", boardRevision = "0",
      credentialGeneration = "1", supportedProtocol = {major = 2, minor = 0}},
  }
  deliver(parent_a, hello_socket, result)
  equal(context._runtime.phase_state.name, "AWAITING_SNAPSHOT")
  deliver(parent_a, hello_socket, {
    protocol = clone(result.protocol), type = "snapshot",
    messageId = "40000000-0000-4000-8000-000000000003",
    correlationId = result.messageId, boardId = BOARD_A,
    pairingCredentialId = PAIRING_A, keyId = "1", epoch = "9", sequence = "4",
    sessionNonce = result.sessionNonce, sentAtMs = result.sentAtMs,
    expiresAtMs = result.expiresAtMs,
    payload = {boardRevision = "0", policyRevision = "0",
      registrations = {}, revocationTombstones = {}},
  })
  assert(context._runtime.phase_state.name == "READY", table.concat(parent_a.log.warnings, "; "))
  local committed = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
  equal(committed.body.control.last_inbound_sequence, "4")
  for sequence = 5, 7 do
    deliver(parent_a, hello_socket, {
      protocol = clone(result.protocol), type = "heartbeat",
      messageId = string.format("40000000-0000-4000-8000-%012d", sequence),
      boardId = BOARD_A, pairingCredentialId = PAIRING_A, keyId = "1",
      epoch = "9", sequence = tostring(sequence), sessionNonce = result.sessionNonce,
      sentAtMs = result.sentAtMs, expiresAtMs = result.expiresAtMs,
      payload = {boardRevision = "0", uptimeMs = "10000"},
    })
    assert(not hello_socket.closed, "valid heartbeat closed the authenticated transport")
    equal(context._runtime.phase_state.name, "READY")
    assert(parent_a.is_online and parent_a.thread.registrations[hello_socket])
  end

  local transport = context._transport
  if transport._power_pending then deliver_power_ack(parent_a, hello_socket, transport._power_pending) end
  local clock = tonumber(result.sentAtMs)
  context._now_ms = function() return clock end
  transport._clock = function() return clock end
  transport._protocol._now_ms = function() return clock end
  local active = transport._protocol._active_session
  local old_timer = transport._deadline_watch.handle
  local warnings = #parent_a.log.warnings
  for sequence = 8, 2100 do
    clock = clock + 240
    deliver(parent_a, hello_socket, {
      protocol = clone(result.protocol), type = "heartbeat",
      messageId = string.format("40000000-0000-4000-8000-%012d", sequence),
      boardId = BOARD_A, pairingCredentialId = PAIRING_A, keyId = "1",
      epoch = "9", sequence = tostring(sequence), sessionNonce = result.sessionNonce,
      sentAtMs = tostring(clock), expiresAtMs = tostring(clock + 30000),
      payload = {boardRevision = "0", uptimeMs = tostring(clock)},
    })
    assert(not hello_socket.closed and transport._socket == hello_socket)
    equal(context._runtime.phase_state.name, "READY")
    assert(active == transport._protocol._active_session and active.replay_count < 140)
  end
  equal(#parent_a.log.warnings, warnings)
  old_timer.callback(); parent_a.thread:run_all()
  assert(not hello_socket.closed and parent_a.thread.registrations[hello_socket])
  -- BLE registration updates the live LAN snapshot. Both its first arrival
  -- and a subsequent revision must preserve TLS, parent health and telemetry.
  local registrations = {{
    recordId = RECORD_A, registrationId = BOARD_B, deviceId = DEVICE_A,
    fingerprint = string.rep("F", 42) .. "A", alias = "new phone", aliasValidated = true,
    state = "approved", statusGeneration = "1", credentialGeneration = "1",
    boardRevision = "1", policyRevision = "0", thresholdMm = 1500,
    updatedAtMs = tostring(clock),
  }}
  local offline_calls = 0
  local offline = parent_a.offline
  function parent_a:offline() offline_calls = offline_calls + 1; return offline(self) end
  for revision = 1, 2 do
    local sequence = 2100 + revision
    deliver(parent_a, hello_socket, {
      protocol = clone(result.protocol), type = "snapshot",
      messageId = string.format("40000000-0000-4000-8000-%012d", sequence),
      boardId = BOARD_A, pairingCredentialId = PAIRING_A, keyId = "1", epoch = "9",
      sequence = tostring(sequence), sessionNonce = result.sessionNonce,
      sentAtMs = tostring(clock), expiresAtMs = tostring(clock + 30000),
      payload = {boardRevision = tostring(revision), policyRevision = "0",
        registrations = registrations, revocationTombstones = {}},
    })
    assert(not hello_socket.closed and transport._socket == hello_socket,
      table.concat(parent_a.log.warnings, "; "))
    equal(context._runtime.phase_state.name, "READY")
    assert(parent_a.is_online and parent_a.thread.registrations[hello_socket])
    local updated = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
    equal(updated.body.control.last_board_revision, tostring(revision))
    assert(updated.body.records[RECORD_A])
  end
  assert(#value.creation_requests > 0)
  equal(offline_calls, 0)
  equal(#parent_a.log.warnings, warnings)
  deliver(parent_a, hello_socket, {
    protocol = clone(result.protocol), type = "heartbeat",
    messageId = "40000000-0000-4000-8000-000000002103",
    boardId = BOARD_A, pairingCredentialId = PAIRING_A, keyId = "1", epoch = "9",
    sequence = "2103", sessionNonce = result.sessionNonce,
    sentAtMs = tostring(clock), expiresAtMs = tostring(clock + 30000),
    payload = {boardRevision = "2", uptimeMs = tostring(clock)},
  })
  assert(not hello_socket.closed and parent_a.is_online)
  equal(offline_calls, 0)
  local intent_id = "90000000-0000-4000-8000-000000000001"
  assert(runtime:submit_parent_intent(PARENT_A, {intent_id=intent_id, record_id=RECORD_A,
    operation="deleteRegistration", arguments={}, created_order="1"}))
  parent_a.thread:run_all()
  local command = sent_value(hello_socket, #hello_socket.sent_frames)
  equal(command.payload.action, "delete")
  local deleted = {protocol=clone(result.protocol), type="registration.result",
    messageId="90000000-0000-4000-8000-000000000002", correlationId=command.messageId,
    boardId=BOARD_A, pairingCredentialId=PAIRING_A, keyId="1", epoch="9", sequence="2104",
    sessionNonce=result.sessionNonce, sentAtMs=tostring(clock), expiresAtMs=tostring(clock+30000),
    payload={recordId=RECORD_A, decisionId=intent_id, registrationId=BOARD_B, deviceId=DEVICE_A,
      state="deleted", statusGeneration="2", credentialGeneration="2", boardRevision="3", policyRevision="0"}}
  deliver(parent_a, hello_socket, deleted)
  assert(not hello_socket.closed and parent_a.is_online, table.concat(parent_a.log.warnings, "; "))
  assert(not context._runtime.snapshot_ready and context._runtime.active_message_id ~= nil)
  local head = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
  equal(head.body.intents[intent_id].recovery_phase, "RESULT_CHECKPOINTED")
  local confirmed = clone(deleted)
  confirmed.type, confirmed.messageId, confirmed.correlationId = "snapshot",
    "90000000-0000-4000-8000-000000000003", deleted.messageId
  confirmed.sequence = "2105"
  confirmed.payload = {boardRevision="3", policyRevision="0", registrations={},
    revocationTombstones={{recordId=RECORD_A, registrationId=BOARD_B, deviceId=DEVICE_A,
      state="deleted", tombstoneGeneration="2", credentialGeneration="2", boardRevision="3",
      revokedAtMs=tostring(clock), reasonCode="user_deleted"}}}
  deliver(parent_a, hello_socket, confirmed)
  assert(not hello_socket.closed and transport._socket == hello_socket, table.concat(parent_a.log.warnings, "; "))
  assert(context:is_ready() and parent_a.is_online)
  equal(offline_calls, 0)
  head = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
  assert(head.body.intents[intent_id] == nil and head.body.records[RECORD_A] == nil)
  equal(head.body.tombstones[RECORD_A].board_state, "deleted")
  -- A real socket failure still changes health; continuity must never mask it.
  function hello_socket.receive() return nil, "closed" end
  assert(parent_a.thread.registrations[hello_socket])()
  parent_a.thread:run_all()
  assert(hello_socket.closed and not parent_a.is_online)
  assert(offline_calls > 0)
end)

local function complete_control_upgrade(context, parent_a)
  for index, transition_state in ipairs({"PREPARED_TARGET", "ACTIVE_TARGET"}) do
    local socket = assert(context._transport._socket, table.concat(parent_a.log.warnings, "; "))
    local request = sent_value(socket, 1)
    equal(context._transport._session.hello_kind, index == 1 and "control_probe" or "control_commit")
    local current = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
    local descriptor = current.body.control.lan_version.transition_descriptor
    local result = {
      protocol = clone(request.protocol), type = "hello.result",
      messageId = string.format("60000000-0000-4000-8000-%012d", index),
      correlationId = request.messageId, boardId = BOARD_A,
      pairingCredentialId = PAIRING_A, keyId = "1", epoch = "9", sequence = "0",
      sessionNonce = request.sessionNonce, sentAtMs = request.sentAtMs,
      expiresAtMs = request.expiresAtMs,
      payload = {pairingCredentialId = PAIRING_A, challengeNonce = request.sessionNonce,
        pairingAuthenticated = true, boardEpoch = "9",
        boardRevision = current.body.control.last_board_revision,
        credentialGeneration = "1", supportedProtocol = {major = 2, baselineMinor = 0, maxMinor = 1},
        selectedProtocol = {major = 2, minor = 1}, receiptEpoch = "9",
        transitionId = descriptor.transition_id, transitionHash = descriptor.transition_hash,
        controllerEpoch = descriptor.controller_epoch, controllerGeneration = descriptor.controller_generation,
        transitionState = transition_state},
    }
    deliver(parent_a, socket, result)
    assert(socket.closed)
    assert(context._runtime.phase_state.name == "HELLO_SENT", table.concat(parent_a.log.warnings, "; "))
    assert(context._transport._socket ~= socket)
    assert(context._runtime.sockets[socket] == nil)
  end
  equal(context._transport._session.hello_kind, "target")
end

for _, clock_offset in ipairs({-4814, 0, 4814}) do
for _, resume_target in ipairs({false, true}) do
test("button pairing reaches READY; LAN 2.1=" .. tostring(resume_target) .. " clock=" .. clock_offset, function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local parent_a = parent(PARENT_A, BOARD_A)
  local context = assert(runtime:parent_init(PARENT_A, parent_a))
  parent_a.thread:run_all()
  equal(context._runtime.phase_state.name, "OFFLINE")
  assert(context._runtime.claim_required)

  network.expected_board_id = BOARD_A
  -- Discovery TXT may lag a physical window update. The board itself is the
  -- claim authority; an existing unclaimed parent must still attempt its TLS claim.
  assert(runtime:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.25", port = 51837, pairing = "paired",
  }))
  parent_a.thread:run_all()
  equal(context._runtime.phase_state.name, "CLAIMING")
  local claim_socket = assert(context._transport._socket)
  local claim_request = sent_value(claim_socket, 1)
  local BUTTON_CREDENTIAL = claim_request.sessionNonce
  equal(claim_request.type, "pairing.button.request")
  equal(claim_request.payload.claimCode, nil)
  equal(claim_request.pairingCredentialId, BUTTON_CREDENTIAL)

  local claim_result = {
    protocol = {major = 2, minor = 0},
    type = "pairing.claim.result",
    messageId = "40000000-0000-4000-8000-000000000001",
    correlationId = claim_request.messageId,
    boardId = BOARD_A,
    pairingCredentialId = BUTTON_CREDENTIAL,
    keyId = "1",
    epoch = "0",
    sequence = "0",
    sessionNonce = claim_request.sessionNonce,
    sentAtMs = claim_request.sentAtMs,
    expiresAtMs = claim_request.expiresAtMs,
    payload = {
      pairingCredentialId = BUTTON_CREDENTIAL,
      pairingToken = SECRET_A,
      keyId = "1",
      boardEpoch = "9",
      credentialGeneration = "1",
      challengeNonce = claim_request.sessionNonce,
      claimedAtMs = claim_request.sentAtMs,
    },
  }
  claim_result.sentAtMs = tostring(tonumber(claim_request.sentAtMs) + clock_offset)
  claim_result.expiresAtMs = tostring(tonumber(claim_request.expiresAtMs) + clock_offset)
  claim_result.payload.claimedAtMs = claim_result.sentAtMs
  if resume_target then claim_result.payload.lanResume = {receiptEpoch = "9", receiptGeneration = "7"} end
  deliver(parent_a, claim_socket, claim_result)
  assert(claim_socket.closed)
  assert(not context._runtime.claim_required,
    table.concat(parent_a.log.warnings, ","))
  equal(context._runtime.identity_pin_sha256, TLS_LEAF_SHA256)
  assert(context._runtime.phase_state.name == "HELLO_SENT", table.concat(parent_a.log.warnings, "; "))
  local hello_socket = assert(context._transport._socket)
  assert(hello_socket ~= claim_socket)
  local hello_request = sent_value(hello_socket, 1)
  equal(hello_request.type, "hello.request")
  equal(hello_request.protocol.minor, resume_target and 1 or 0)
  if resume_target then equal(hello_request.payload.acknowledgedReceiptGeneration, "7") end
  assert(type(hello_request.payload.controllerProof) == "string")
  equal(#hello_request.payload.controllerProof, 43)
  assert(hello_request.payload.controllerProof ~= SECRET_A)
  for _, warning in ipairs(parent_a.log.warnings) do
    assert(not string.find(warning, CLAIM_A, 1, true))
    assert(not string.find(warning, SECRET_A, 1, true))
  end
  local result = {
    protocol = clone(hello_request.protocol), type = "hello.result",
    messageId = "40000000-0000-4000-8000-000000000002",
    correlationId = hello_request.messageId, boardId = BOARD_A,
    pairingCredentialId = BUTTON_CREDENTIAL, keyId = "1", epoch = "9", sequence = "3",
    sessionNonce = hello_request.sessionNonce, sentAtMs = hello_request.sentAtMs,
    expiresAtMs = hello_request.expiresAtMs,
    payload = {pairingCredentialId = BUTTON_CREDENTIAL, challengeNonce = hello_request.sessionNonce,
      pairingAuthenticated = true, boardEpoch = "9", boardRevision = "0",
      credentialGeneration = "1", supportedProtocol = {major = 2, minor = 0}},
  }
  if resume_target then
    result.payload.supportedProtocol = {major = 2, baselineMinor = 0, maxMinor = 1}
    result.payload.selectedProtocol = {major = 2, minor = 1}
    result.payload.receiptEpoch = "9"
  end
  deliver(parent_a, hello_socket, result)
  equal(context._runtime.phase_state.name, "AWAITING_SNAPSHOT")
  local snapshot = {
    protocol = clone(result.protocol), type = "snapshot",
    messageId = "40000000-0000-4000-8000-000000000003",
    correlationId = result.messageId, boardId = BOARD_A,
    pairingCredentialId = BUTTON_CREDENTIAL, keyId = "1", epoch = "9", sequence = "4",
    sessionNonce = result.sessionNonce, sentAtMs = result.sentAtMs,
    expiresAtMs = result.expiresAtMs,
    payload = {boardRevision = "0", policyRevision = "0",
      registrations = {}, revocationTombstones = {}},
  }
  if resume_target then
    snapshot.payload.receiptEpoch = "9"
    snapshot.payload.receiptGeneration = "7"
    snapshot.payload.intentReceipts = {}
  end
  deliver(parent_a, hello_socket, snapshot)
  assert(context._runtime.phase_state.name == "READY", table.concat(parent_a.log.warnings, "; "))
  local committed = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
  equal(committed.body.control.last_inbound_sequence, "4")
  equal(committed.body.controller.credential_kind, "proof_key")
  equal(committed.body.controller.credential_id, BUTTON_CREDENTIAL)
  assert(committed.body.controller.credential_material ~= SECRET_A)
  if resume_target then
    local index_factory = require("board_capsule_index")
    value.devices[PARENT_A] = parent_a
    local premature, premature_error = index_factory.for_parent(value, parent(PARENT_B, BOARD_A))
    assert(not premature); equal(premature_error, "board_parent_already_present")
    -- Platform deletion with a missed removed callback leaves an ACTIVE row,
    -- but no old SDK device at the next driver start. Never revive that row.
    local restarted_driver = driver()
    restarted_driver.datastore = value.datastore
    local orphan_index = assert(index_factory.new(value)):read_index()
    local after_restart = assert(production_runtime.install(restarted_driver))
    local orphan_replacement = parent("10000000-0000-4000-8000-000000000003", BOARD_A)
    restarted_driver.devices[orphan_replacement.id] = orphan_replacement
    local orphan_context = assert(after_restart:parent_init(orphan_replacement.id, orphan_replacement))
    orphan_replacement.thread:run_all()
    assert(orphan_context._runtime.claim_required)
    equal(orphan_context._capsule._store:recover(orphan_replacement.id, BOARD_A).status, "ABSENT")
    assert(canonical.exact_equal(orphan_index, assert(index_factory.new(value)):read_index()))
    assert(runtime:purge_parent_inline(PARENT_A, "parent_removed"))
    local old_index = assert(require("board_capsule_index").new(value)):read_index()
    equal(old_index.entries[BOARD_A].state, "PURGED")
    local replacement = parent(PARENT_B, BOARD_A)
    value.devices[PARENT_A] = parent_a
    local duplicate, duplicate_error = index_factory.for_parent(value, replacement)
    assert(not duplicate); equal(duplicate_error, "board_parent_already_present")
    equal(replacement:get_field("uwb_capsule_scope"), nil)
    value.devices[PARENT_A] = nil
    value.devices[PARENT_B] = replacement
    local next_context = assert(runtime:parent_init(PARENT_B, replacement))
    replacement.thread:run_all()
    assert(next_context._runtime.claim_required)
    equal(replacement:get_field("uwb_capsule_scope"), "parent")
    equal(next_context._capsule._store:recover(PARENT_B, BOARD_A).status, "ABSENT")
    local same_index = assert(require("board_capsule_index").new(value)):read_index()
    equal(same_index.entries[BOARD_A].parent_id, PARENT_A)
    equal(same_index.entries[BOARD_A].state, "PURGED")
    local reloaded = assert(require("board_capsule_adapter").new({driver = value, parent = replacement}))
    assert(reloaded._fresh_parent_scope)
  end
end)
end
end

test("production control transition closes each socket before reconnecting", function()
  local schema = require "domain.capsule_schema"
  local lan_version = require "domain.lan_version"
  local sha = require "domain.sha256"
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local parent_a = parent(PARENT_A, BOARD_A)
  local context = assert(runtime:parent_init(PARENT_A, parent_a))
  local body = schema.new_body(BOARD_A)
  body.controller = {credential_id = PAIRING_A, key_id = "1", generation = "1",
    epoch = "9", credential_kind = "proof_key", credential_material = SECRET_A}
  body.identity.pin_sha256 = TLS_LEAF_SHA256
  body.control.inbound_epoch = "9"
  body.control.outbound_epoch = "9"
  local state = assert(lan_version.initialize_controller_identity(body.control.lan_version, "5"))
  local wire = '{"controllerProof":"' .. SECRET_A .. '"}'
  local offset = assert(wire:find(SECRET_A, 1, true))
  local template = wire:sub(1, offset - 1) .. lan_version.CONTROLLER_PROOF_MARKER
      .. wire:sub(offset + #SECRET_A)
  state = assert(lan_version.reserve_application_hello(state, {
    wire_template = template, wire_template_sha256 = sha.hex(template),
    wire_sha256 = sha.hex(wire), wire_length = tostring(#wire),
    token_value_offset = offset, pairing_credential_id = PAIRING_A,
    credential_generation = "1", sequence = "1",
    message_id = "50000000-0000-4000-8000-000000000001", session_nonce = BOARD_B,
    sent_at_ms = "1", expires_at_ms = "2", kind = "compatibility", protocol_minor = 0,
    transition_generation = require("domain.uint").increment(state.transition_generation),
  }, false))
  body.control.lan_version = assert(lan_version.establish_compatibility(state))
  assert(context._capsule._store:save_with_readback(PARENT_A, BOARD_A, nil, body))
  parent_a.thread:run_all()
  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {board_id = BOARD_A, host = "192.0.2.28", port = 51837}))
  parent_a.thread:run_all()
  complete_control_upgrade(context, parent_a)
end)

test("fresh claim never sends its code when TLS leaf digest is unavailable", function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local parent_a = parent(PARENT_A, BOARD_A)
  parent_a.preferences.physicalClaimCode = table.concat({
    "rl1", BOARD_A, PAIRING_A, CLAIM_A, TLS_LEAF_SHA256,
  }, ".")
  local context = assert(runtime:parent_init(PARENT_A, parent_a))
  parent_a.thread:run_all()
  network.expected_board_id = BOARD_A
  network.certificate_digest = false
  assert(runtime:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.26", port = 51837,
  }))
  parent_a.thread:run_all()
  network.certificate_digest = TLS_LEAF_SHA256
  assert(context._runtime.claim_required)
  local socket = network.sockets[#network.sockets]
  assert(socket.closed)
  assert(socket.sent_frames == nil or #socket.sent_frames == 0)
  for _, warning in ipairs(parent_a.log.warnings) do
    assert(not string.find(warning, CLAIM_A, 1, true))
  end
end)

local function legacy_state(board_id)
  return {
    schema_version = 3,
    board_id = board_id,
    pairing_credential_id = PAIRING_A,
    pairing_key_id = "1",
    pairing_token = SECRET_A,
    pairing_credential_generation = 1,
    identity_pin_sha256 = TLS_LEAF_SHA256,
    board = {
      epoch = "9", last_sequence = "10", last_revision = "11",
      last_policy_revision = "5",
    },
    outbound_epoch = "9",
    outbound_sequence = "4",
    records = {[RECORD_A] = {
      record_id = RECORD_A,
      registration_id = BOARD_B,
      device_id = DEVICE_A,
      fingerprint = string.rep("F", 42) .. "A",
      alias = "production integration phone",
      authorization_status = "approved",
      status_generation = "3",
      credential_generation = 2,
      board_revision = "11",
      policy_revision = "5",
      threshold_meters = 1.5,
    }},
    pending_requests = {},
    tombstones = {},
  }
end

test("persisted TLS leaf pin rejects a replacement certificate before hello secret", function()
  local value = driver()
  local legacy = legacy_state(BOARD_A)
  legacy.identity_pin_sha256 = TLS_LEAF_SHA256
  value.datastore.uwb_registry_v2 = legacy
  local runtime = assert(production_runtime.install(value))
  local parent_a = parent(PARENT_A, BOARD_A)
  local context = assert(runtime:parent_init(PARENT_A, parent_a))
  parent_a.thread:run_all()
  network.expected_board_id = BOARD_A
  network.certificate_digest = string.rep("cd", 32)
  assert(runtime:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.27", port = 51837,
  }))
  parent_a.thread:run_all()
  network.certificate_digest = TLS_LEAF_SHA256
  equal(context._runtime.phase_state.name, "IDENTITY_COLLISION")
  equal(parent_a.status_events.pairingStatus, "rejected")
  assert(parent_a.is_online == false)
  local socket = network.sockets[#network.sockets]
  assert(socket.closed)
  assert(socket.sent_frames == nil or #socket.sent_frames == 0)
end)

test("install is singleton and fresh parents remain claim-required offline", function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  equal(assert(production_runtime.install(value)), runtime)
  equal(production_runtime.for_driver(value), runtime)

  local first_parent = parent(PARENT_A, BOARD_A)
  local first, created = runtime:parent_init(PARENT_A, first_parent)
  assert(first and created == true)
  first_parent.thread:run_all()
  equal(first._runtime.phase_state.name, "OFFLINE")
  assert(first._runtime.claim_required)
  equal(first_parent.status_events.pairingStatus, "required")
  equal(first_parent.status_events.safeDetail, "Press board button, then scan nearby")
  assert(first_parent.is_online == false)
  assert(runtime._peer_authority == nil)
  assert(runtime._verifiers == nil)
  assert(runtime._core == nil)

  local same, created_again = runtime:parent_added(PARENT_A, first_parent)
  equal(same, first); equal(created_again, false)
end)

test("presentation failure cannot change actor claim or durable authority", function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local first_parent = parent(PARENT_A, BOARD_A)
  function first_parent.emit_event() error("event unavailable") end
  local context = assert(runtime:parent_init(PARENT_A, first_parent))
  first_parent.thread:run_all()
  assert(context._runtime.claim_required)
  equal(context._runtime.phase_state.name, "OFFLINE")
  assert(context._runtime.capsule_generation == nil)
  assert(next(first_parent.status_events) == nil)
end)

test("two parent bundles isolate contexts and share only bounded authorities", function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local parent_a = parent(PARENT_A, BOARD_A)
  local parent_b = parent(PARENT_B, BOARD_B)
  local first = assert(runtime:parent_init(PARENT_A, parent_a))
  local second = assert(runtime:parent_init(PARENT_B, parent_b))
  assert(first ~= second)
  assert(first._transport ~= second._transport)
  assert(first._capsule ~= second._capsule)
  assert(first._children ~= second._children)
  assert(first._transport._handshake_limiter_state ==
    second._transport._handshake_limiter_state)
  assert(first._capsule._index == second._capsule._index)
end)

test("factory rejects mismatched parent without poisoning a later retry", function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local wrong = parent(PARENT_B, BOARD_A)
  local context, err = runtime:parent_init(PARENT_A, wrong)
  assert(context == nil); equal(err, "production_parent_binding_invalid")
  assert(runtime:context_for_parent(PARENT_A) == nil)
  assert(runtime:parent_init(PARENT_A, parent(PARENT_A, BOARD_A)))
end)

test("post-factory context failure discards the exact verifier bundle", function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local broken = parent(PARENT_A, BOARD_A)
  broken.thread.queue_event = nil
  local context, err = runtime:parent_init(PARENT_A, broken)
  assert(context == nil); equal(err, "parent_thread_queue_unavailable")
  assert(runtime:context_for_parent(PARENT_A) == nil)
  assert(runtime:parent_init(PARENT_A, parent(PARENT_A, BOARD_A)))
end)

test("post-attach queue failure discards the exact verifier bundle", function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local broken = parent(PARENT_A, BOARD_A)
  function broken.thread.queue_event(_self, _callback) return false end
  local context, err = runtime:parent_init(PARENT_A, broken)
  assert(context == nil); equal(err, "parent_thread_queue_failed")
  assert(runtime:context_for_parent(PARENT_A) == nil)
  assert(runtime:parent_init(PARENT_A, parent(PARENT_A, BOARD_A)))
end)

test("shared peer authority burns a proof presented to another parent", function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local parent_a = parent(PARENT_A, BOARD_A)
  local parent_b = parent(PARENT_B, BOARD_B)
  local first = assert(runtime:parent_init(PARENT_A, parent_a))
  local second = assert(runtime:parent_init(PARENT_B, parent_b))
  local candidate = {
    board_id = BOARD_A, host = "192.0.2.10", port = 51837,
  }
  network.expected_board_id = BOARD_A
  local socket, proof, identity = assert(first._transport._connector:connect(
    candidate, BOARD_A))
  local verified_candidate = clone(candidate)
  verified_candidate.tls_leaf_sha256 = identity.tls_leaf_sha256
  local bound, err = first._registry:bind_verified_board(
    second, BOARD_A, proof, socket, verified_candidate)
  assert(bound == nil); equal(err, "board_identity_verification_failed")
  bound, err = first._registry:bind_verified_board(
    first, BOARD_A, proof, socket, verified_candidate)
  assert(bound == nil); equal(err, "board_identity_verification_failed")
  assert(socket:close())
end)

test("unowned preflight shares the limiter releases it and closes TLS", function()
  local value = driver()
  local runtime = assert(production_runtime.install(value))
  local before = #network.sockets
  network.expected_board_id = BOARD_A
  assert(runtime:preflight_candidate({
    board_id = BOARD_A, address = "192.0.2.20", port = 51837,
  }))
  equal(#network.sockets, before + 1)
  assert(network.sockets[#network.sockets].closed)
  local context = assert(runtime:parent_init(
    PARENT_A, parent(PARENT_A, BOARD_A)))
  equal(context._transport._handshake_limiter_state.active_count, 0)
end)

test("production composition imports legacy then authenticates snapshot before write", function()
  local removed_record = "20000000-0000-4000-8000-000000000099"
  local value = driver()
  local legacy = legacy_state(BOARD_A)
  local other = clone(legacy.records[RECORD_A])
  other.record_id, other.registration_id = removed_record, "CCCCCCCCCCCCCCCCCCCCCA"
  other.device_id, other.fingerprint = "EEEEEEEEEEEEEEEEEEEEEA", string.rep("G", 42) .. "A"
  other.alias = "phone selected for deletion"
  legacy.records[removed_record] = other
  value.datastore.uwb_registry_v2 = legacy
  local runtime = assert(production_runtime.install(value))
  local parent_a = parent(PARENT_A, BOARD_A)
  local phone = {
    id = "70000000-0000-4000-8000-000000000001", type = "EDGE_CHILD",
    parent_device_id = PARENT_A, parent_assigned_child_key = RECORD_A, emitted = {}, fields = {},
  }
  function phone:get_field(key) return self.fields[key] end
  function phone:set_field(key, item) self.fields[key] = item end
  function phone.supports_capability(_, capability) return capability and capability.ID ~= nil end
  function phone:try_update_metadata(metadata) self.metadata = metadata; return true end
  function phone:emit_event(event) self.emitted[event.attribute] = event.value end
  function phone:online() self.is_online = true end
  function phone:offline() self.is_online = false end
  -- Keep a live measuring child when deleting another child. Backoff must
  -- still invalidate the live child's display before scheduling reconnect.
  local removed_phone = clone(phone)
  removed_phone.id = "70000000-0000-4000-8000-000000000099"
  removed_phone.parent_assigned_child_key = removed_record
  parent_a.children = {phone, removed_phone}
  value.devices[phone.id] = phone
  value.devices[removed_phone.id] = removed_phone
  local context = assert(runtime:parent_init(PARENT_A, parent_a))
  parent_a.thread:run_all()
  equal(context._runtime.phase_state.name, "OFFLINE")
  equal(context._runtime.migration_phase, "COPIED_UNVERIFIED")

  local clock = os.time() * 1000
  context._now_ms = function() return clock end
  context._transport._clock = function() return clock end
  context._transport._protocol._now_ms = function() return clock end
  network.on_handshake = function() clock = clock + 10000 end

  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.30", port = 51837,
  }))
  parent_a.thread:run_all()
  network.on_handshake = nil
  assert(context._runtime.phase_state.name == "HELLO_SENT",
    table.concat(parent_a.log.warnings, "; "))
  local socket = assert(context._transport._socket)
  local hello_request = sent_value(socket, 1)
  equal(hello_request.type, "hello.request")
  equal(hello_request.boardId, BOARD_A)
  assert(type(hello_request.payload.controllerProof) == "string")
  equal(#hello_request.payload.controllerProof, 43)
  assert(hello_request.payload.controllerProof ~= SECRET_A)

  local hello_result_id = "50000000-0000-4000-8000-000000000001"
  local snapshot_id = "50000000-0000-4000-8000-000000000002"
  local hello_result = {
    protocol = clone(hello_request.protocol),
    type = "hello.result",
    messageId = hello_result_id,
    correlationId = hello_request.messageId,
    boardId = BOARD_A,
    pairingCredentialId = PAIRING_A,
    keyId = "1",
    epoch = "9",
    sequence = "11",
    sessionNonce = hello_request.sessionNonce,
    sentAtMs = hello_request.sentAtMs,
    expiresAtMs = hello_request.expiresAtMs,
    payload = {
      pairingCredentialId = PAIRING_A,
      challengeNonce = hello_request.sessionNonce,
      pairingAuthenticated = true,
      boardEpoch = "9",
      boardRevision = "11",
      credentialGeneration = "1",
      supportedProtocol = {major = 2, minor = 0},
    },
  }
  deliver(parent_a, socket, hello_result)
  equal(context._runtime.phase_state.name, "AWAITING_SNAPSHOT")
  assert(parent_a.is_online == false)
  assert(context._runtime.snapshot_ready == false)
  equal(context._runtime.verified_tls_leaf_sha256, TLS_LEAF_SHA256)

  -- A metadata echo before the snapshot must not reconnect or publish cached rows.
  local lifecycle = require "lifecycle"
  assert(lifecycle.info_changed(value, parent_a, "infoChanged", {
    old_st_store = {preferences = clone(parent_a.preferences)},
  }))
  parent_a.thread:run_all()
  equal(context._runtime.phase_state.name, "AWAITING_SNAPSHOT")
  assert(not socket.closed and not parent_a.is_online)
  assert(parent_a.component_events.approved1 == nil)

  local cached_authentication = assert(context._capsule._authentication_by_digest[
    context._runtime.authentication.proof_digest]).proof
  local raw_token = assert(lan_operation_hash.base64url_decode(SECRET_A, 32))
  local raw_board = assert(lan_operation_hash.base64url_decode(BOARD_A, 16))
  local raw_credential = assert(lan_operation_hash.base64url_decode(PAIRING_A, 16))
  local proof_key = assert(controller_challenge.derive_proof_key(
    raw_token, raw_board, raw_credential))
  local encoded_proof_key = lan_operation_hash.base64url_encode(proof_key)
  local _, proof_validator = assert(capsule_proof.new_authority(
    PAIRING_A, encoded_proof_key, "1", SECRET_A))
  local head = assert(parent_a.fields.uwb_board_state_v5_b):get_serializable().capsule
  assert(capsule_proof.validate_new(
    proof_validator, cached_authentication,
    capsule_proof.TYPE.AUTHENTICATION, head, nil, nil))

  local snapshot = {
    protocol = {major = 2, minor = 0},
    type = "snapshot",
    messageId = snapshot_id,
    correlationId = hello_result_id,
    boardId = BOARD_A,
    pairingCredentialId = PAIRING_A,
    keyId = "1",
    epoch = "9",
    sequence = "12",
    sessionNonce = hello_request.sessionNonce,
    sentAtMs = hello_request.sentAtMs,
    expiresAtMs = hello_request.expiresAtMs,
    payload = {
      boardRevision = "11",
      policyRevision = "5",
      registrations = {{
        recordId = RECORD_A,
        registrationId = BOARD_B,
        deviceId = DEVICE_A,
        fingerprint = string.rep("F", 42) .. "A",
        alias = "production integration phone",
        aliasValidated = true,
        state = "approved",
        statusGeneration = "3",
        credentialGeneration = "2",
        boardRevision = "11",
        policyRevision = "5",
        thresholdMm = 1500,
        updatedAtMs = hello_request.sentAtMs,
      }},
      revocationTombstones = {},
    },
  }
  -- Child profile migration is asynchronous; no range may publish until the
  -- new capability exists on that child's actual profile.
  local other_registration = clone(snapshot.payload.registrations[1])
  other_registration.recordId = removed_record
  other_registration.registrationId = "CCCCCCCCCCCCCCCCCCCCCA"
  other_registration.deviceId = "EEEEEEEEEEEEEEEEEEEEEA"
  other_registration.fingerprint = string.rep("G", 42) .. "A"
  other_registration.alias = "phone selected for deletion"
  snapshot.payload.registrations[2] = other_registration
  deliver(parent_a, socket, snapshot)
  local power_body = assert(socket.sent_frames[2]):sub(5)
  equal(power_body, "RLP1" .. snapshot.sessionNonce .. string.char(0, 0, 50, 0, 60))
  assert(context._runtime.registration_configuration_pending)
  deliver_power_ack(parent_a, socket, power_body)
  assert(not context._runtime.registration_configuration_pending)
  assert(phone.metadata and phone.metadata.profile == "uwb-phone")
  assert(phone.emitted.distanceCentimeters == nil)
  assert(not socket.closed and parent_a.is_online)
  phone.profile = {components = {main = {id = "main", capabilities = {
    ["__NAMESPACE__.rangelinkPhoneRange"] = {id = "__NAMESPACE__.rangelinkPhoneRange"},
  }}}}
  removed_phone.profile = clone(phone.profile)
  local snapshot_head = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
  assert(lifecycle.info_changed(value, parent_a, "infoChanged", {
    old_st_store = {profile = {id = "previous-profile"}, preferences = clone(parent_a.preferences)},
  }))
  parent_a.thread:run_all()
  assert(not socket.closed and parent_a.thread.registrations[socket])
  equal(context._transport._socket, socket)
  equal(#socket.sent_frames, 3)
  equal(assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A)).digest, snapshot_head.digest)
  equal(assert(require("phone_devices").read(value, PARENT_A))[RECORD_A].child_id, phone.id)
  assert(require("commands").refresh(value, parent_a))
  parent_a.thread:run_all()
  assert(not socket.closed and parent_a.thread.registrations[socket])
  equal(context._transport._socket, socket)
  equal(#socket.sent_frames, 3)
  equal(assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A)).digest, snapshot_head.digest)
  local slot_state = {}
  for _, field in ipairs({"uwb_board_state_v5", "uwb_board_state_v5_b"}) do
    local wrapper = parent_a.fields[field]
    local capsule = type(wrapper) == "table" and wrapper.capsule or nil
    slot_state[#slot_state + 1] = type(capsule) == "table"
      and table.concat({field, capsule.generation,
        capsule.body.migration.phase,
        capsule.body.controller.credential_kind}, "=")
      or field .. "=absent"
  end
  assert(context._runtime.phase_state.name == "READY",
    "expected READY, got " .. tostring(context._runtime.phase_state.name)
      .. ": " .. table.concat(parent_a.log.warnings, "; ")
      .. ": " .. table.concat(slot_state, "; "))
  assert(context._runtime.snapshot_ready)
  equal(parent_a.status_events.pairingStatus, "paired")
  equal(parent_a.status_events.safeDetail, "Authenticated")
  assert(parent_a.is_online == true)
  equal(context._runtime.migration_phase, "VALIDATED")
  local row = phone.emitted
  equal(row.connectionState, "stale")
  assert(phone.emitted.authorizationStatus == nil)
  local authorize = context._capsule.authorize_telemetry
  local authorizations = 0
  local rejected_bindings = 0
  local pure_computations = 0
  local repeated_input = require("domain.canonical").memoize(function()
    pure_computations = pure_computations + 1
    return true
  end)
  function context._capsule:authorize_telemetry(scope, evidence, marker)
    assert(repeated_input("unchanged authenticated snapshot"))
    authorizations = authorizations + 1
    -- The actor must still reject changed data, a substituted binding, the
    -- old hash-only shape, and an oversized binding before publishing.
    for _, mutate in ipairs({
      function(item) item.payload.distanceMm = item.payload.distanceMm + 1 end,
      function(item) item.payload_encoding = assert(canonical.encode({other = true})) end,
      function(item)
        item.payload_encoding = nil
        item.payload_digest = assert(canonical.digest(item.payload))
      end,
      function(item) item.payload_encoding = string.rep("x", 4097) end,
    }) do
      local changed = clone(evidence)
      mutate(changed)
      local accepted, err = authorize(self, scope, changed, marker)
      assert(not accepted)
      equal(err, "telemetry_evidence_invalid")
      rejected_bindings = rejected_bindings + 1
    end
    return authorize(self, scope, evidence, marker)
  end
  for index, message_type in ipairs({
      "ranging.sample", "ranging.sample", "ranging.sample", "presence.changed",
      "ranging.sample", "presence.changed", "heartbeat"}) do
    if index == 4 then
      assert(runtime:observe_candidate(PARENT_A, {
        board_id = BOARD_A, host = "192.0.2.30", port = 51837,
      }))
      parent_a.thread:run_all()
      assert(not socket.closed and context._transport._socket == socket)
      equal(#socket.sent_frames, 3, "discovery hint must not reauthenticate")
    end
    if index == 5 then clock = clock + 500 end
    local payload = message_type == "heartbeat" and {boardRevision = "11", uptimeMs = "10000"} or {
      recordId = RECORD_A, registrationId = BOARD_B, deviceId = DEVICE_A,
      credentialGeneration = "2", statusGeneration = "3", boardRevision = "11", policyRevision = "5",
      sampleSequence = tostring(index), distanceMm = index >= 5 and -234 or 1250,
      quality = 91, qualityValid = true,
      securityMode = "productionProvisionedSts", authenticated = true,
      measuredAtMs = tostring(clock - 10000 - (index == 1 and 6000 or index == 2 and 2000 or 0)),
    }
    if message_type == "presence.changed" then
      payload.state = "notPresent"
      payload.distanceMm = 0
      payload.sampleSequence = nil
      payload.eventId = string.format("71000000-0000-4000-8000-%012d", index)
    end
    local consumed_readiness = parent_a.thread.registrations[socket]
    deliver(parent_a, socket, {
      protocol = clone(snapshot.protocol), type = message_type,
      messageId = string.format("70000000-0000-4000-8000-%012d", index + 1),
      boardId = BOARD_A, pairingCredentialId = PAIRING_A, keyId = "1", epoch = "9",
      sequence = tostring(12 + index), sessionNonce = snapshot.sessionNonce,
      sentAtMs = snapshot.sentAtMs, expiresAtMs = snapshot.expiresAtMs, payload = payload,
    })
    assert(not socket.closed, message_type .. " closed the authenticated transport: "
      .. table.concat(parent_a.log.warnings, "; "))
    equal(context._runtime.phase_state.name, "READY")
    assert(parent_a.thread.registrations[socket])
    local replacement = parent_a.thread.registrations[socket]
    consumed_readiness()
    parent_a.thread:run_all()
    assert(not socket.closed and context:is_ready(), "late callback stranded a READY actor")
    equal(parent_a.thread.registrations[socket], replacement)
    if index == 4 then equal(row.distanceCentimeters, 125) end
    if index == 6 then equal(row.distanceCentimeters, -23.4) end
    if index <= 2 then
      assert(row.distanceCentimeters == nil, "expired sample published a distance")
      equal(authorizations, 0, "expired samples must drain without durable authorization work")
    end
  end
  equal(authorizations, 2, "only actual measurements may authorize and publish distance")
  equal(rejected_bindings, 8, "changed or invalid payload bindings must never publish")
  assert(pure_computations == 1, "READY discovery hints must not flush pure computation results")
  equal(row.distanceCentimeters, -23.4)
  equal(row.distanceDisplay, "-23.4 cm")
  equal(row.presence, nil)
  equal(row.connectionState, "connected")
  assert(context:is_ready())

  local telemetry_head = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
  assert(lifecycle.info_changed(value, parent_a, "infoChanged", {
    old_st_store = {label = "old bridge name", preferences = clone(parent_a.preferences)},
  }))
  parent_a.thread:run_all()
  assert(not socket.closed and parent_a.is_online)
  equal(context._runtime.phase_state.name, "READY")
  equal(row.distanceCentimeters, -23.4)
  equal(row.connectionState, "connected")
  equal(assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A)).digest, telemetry_head.digest)

  -- Legacy power preferences cannot re-enable periodic mode or reconnect
  -- the authenticated transport; registration authority remains unchanged.
  local old_preferences = clone(parent_a.preferences)
  parent_a.preferences.wifiPowerMode = "periodic"
  parent_a.preferences.wifiPowerPeriodMinutes = 1
  parent_a.preferences.wifiPowerActiveSeconds = 5
  assert(lifecycle.info_changed(value, parent_a, "infoChanged", {
    old_st_store = {preferences = old_preferences},
  }))
  parent_a.thread:run_all()
  assert(not socket.closed and context._transport._socket == socket)
  equal(#socket.sent_frames, 3)
  equal(context._transport._power_applied:sub(27), string.char(0, 0, 50, 0, 60))
  assert(not context._runtime.registration_configuration_pending)
  equal(assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A)).digest, telemetry_head.digest)

  baseline_fixture = {
    datastore = clone(value.datastore:get_serializable()),
    fields = clone(parent_a.fields:get_serializable()),
  }

  assert(lifecycle.removed(value, removed_phone))
  parent_a.children = {phone}
  value.devices[removed_phone.id] = nil
  for key in pairs(removed_phone) do removed_phone[key] = nil end
  setmetatable(removed_phone, {__index = function() error("deleted SDK child accessed") end})
  parent_a.thread:run_all()
  local deletion = assert(require("phone_devices").read(value, PARENT_A))[removed_record]
  assert(deletion.removed)
  equal(#socket.sent_frames, 4)
  local request = sent_value(socket, 4)
  equal(request.type, "registration.decision")
  equal(request.payload.recordId, removed_record)
  equal(request.payload.action, "delete")
  equal(request.payload.decisionId, deletion.intent_id)
  local pending_head = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
  equal(row.connectionState, "connected")
  local schedule = parent_a.thread.call_with_delay
  local invalidated_before_backoff = false
  function parent_a.thread:call_with_delay(...)
    equal(row.connectionState, "stale", "freshness must be invalidated before reconnect is scheduled")
    equal(row.distanceDisplay, "—")
    equal(row.distanceCentimeters, -23.4)
    invalidated_before_backoff = true
    return schedule(self, ...)
  end
  assert(runtime:refresh_parent(PARENT_A))
  parent_a.thread:run_all()
  equal(context._runtime.phase_state.name, "BACKOFF")
  assert(socket.closed and context._runtime.snapshot_ready == false)
  assert(invalidated_before_backoff)
  equal(context._children._children[removed_record], nil)
  equal(context._children._range[removed_record], nil)
  assert(not context:is_ready())
  local retained_head = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
  equal(retained_head.digest, pending_head.digest)
  equal(retained_head.body.records[RECORD_A].authorization_status, "approved")
  assert(retained_head.body.intents[deletion.intent_id] ~= nil)
end)

local function populated_context()
  assert(baseline_fixture)
  local value = driver()
  for key, item in pairs(clone(baseline_fixture.datastore)) do value.datastore[key] = item end
  local runtime = assert(production_runtime.install(value))
  local parent_a = parent(PARENT_A, BOARD_A)
  for key, item in pairs(clone(baseline_fixture.fields)) do parent_a.fields[key] = item end
  local context = assert(runtime:parent_init(PARENT_A, parent_a))
  parent_a.thread:run_all()
  return runtime, parent_a, context
end

test("36 hour clock lead cannot disconnect two phones or refresh queued old measurements", function()
  local diagnostic_config = require "config"
  local previous_diagnostics = diagnostic_config.failure_diagnostics
  diagnostic_config.failure_diagnostics = true
  local runtime, parent_a, context = populated_context()
  local now = os.time() * 1000
  context._now_ms = function() return now end
  context._transport._clock = function() return now end
  context._transport._protocol._now_ms = function() return now end
  local value = context._children._driver
  local head = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
  local bindings = assert(require("phone_devices").read(value, PARENT_A))
  local phones, registrations = {}, {}
  for id, record in pairs(head.body.records) do
    local phone = {id = bindings[id].child_id, type = "EDGE_CHILD",
      parent_device_id = PARENT_A, parent_assigned_child_key = id, emitted = {}, fields = {},
      profile = {components = {main = {id = "main", capabilities = {
        ["__NAMESPACE__.rangelinkPhoneRange"] = {id = "__NAMESPACE__.rangelinkPhoneRange"},
      }}}}}
    function phone:get_field(key) return self.fields[key] end
    function phone:set_field(key, item) self.fields[key] = item end
    function phone:emit_event(event) self.emitted[event.attribute] = event.value end
    function phone:online() self.is_online = true end
    function phone:offline() self.is_online = false end
    function phone.supports_capability(_, capability) return capability and capability.ID ~= nil end
    value.devices[phone.id] = phone
    parent_a.children[#parent_a.children + 1] = phone
    phones[id] = phone
    registrations[#registrations + 1] = {
      recordId = id, registrationId = record.registration_id, deviceId = record.device_id,
      fingerprint = record.fingerprint, alias = record.alias, aliasValidated = true,
      state = record.authorization_status, statusGeneration = record.status_generation,
      credentialGeneration = record.credential_generation, boardRevision = record.board_revision,
      policyRevision = record.policy_revision, thresholdMm = record.threshold_mm,
      updatedAtMs = tostring(now),
    }
  end
  equal(#parent_a.children, 2)
  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {board_id = BOARD_A, host = "192.0.2.29", port = 51837}))
  parent_a.thread:run_all()
  complete_control_upgrade(context, parent_a)
  local socket = assert(context._transport._socket)
  local hello = sent_value(socket, 1)
  local sequence = 99
  local function message(kind, payload, sent_at_ms, correlation)
    sequence = sequence + 1
    return {protocol = {major = 2, minor = 1}, type = kind,
      messageId = string.format("92000000-0000-4000-8000-%012d", sequence),
      correlationId = correlation, boardId = BOARD_A, pairingCredentialId = PAIRING_A,
      keyId = "1", epoch = "9", sequence = tostring(sequence), sessionNonce = hello.sessionNonce,
      sentAtMs = tostring(sent_at_ms), expiresAtMs = tostring(sent_at_ms + 30000), payload = payload}
  end
  local result = message("hello.result", {
    pairingCredentialId = PAIRING_A, challengeNonce = hello.sessionNonce, pairingAuthenticated = true,
    boardEpoch = "9", boardRevision = "11", credentialGeneration = "1",
    supportedProtocol = {major = 2, baselineMinor = 0, maxMinor = 1},
    selectedProtocol = {major = 2, minor = 1}, receiptEpoch = "9",
  }, now, hello.messageId)
  deliver(parent_a, socket, result)
  -- The first two-phone batch must not pay the full proof computation
  -- cost again after the mandatory snapshot and configuration replies.
  local cache, cost = require("domain.computation_cache"), 0
  local pure = cache.wrap(function(key) cost = cost+1; return key end, function(key) return key end)
  local reconcile = context._children.reconcile
  function context._children:reconcile(...)
    local ok, err = reconcile(self, ...)
    pure("snapshot-input")
    return ok, err
  end
  deliver(parent_a, socket, message("snapshot", {
    boardRevision = "11", policyRevision = "5", registrations = registrations,
    revocationTombstones = {}, receiptEpoch = "9", receiptGeneration = "1", intentReceipts = {},
  }, now, result.messageId))
  context._children.reconcile = reconcile
  equal(cost, 1)
  assert(context:is_ready(), table.concat(parent_a.log.warnings, "; "))
  deliver_power_ack(parent_a, socket, context._transport._power_pending)
  assert(cache.run_owned(context, true, function() return pure("snapshot-input") end))
  equal(cost, 1, "discarded snapshot computations before first distance batch")
  local offline_calls, offline = 0, parent_a.offline
  function parent_a:offline() offline_calls = offline_calls + 1; return offline(self) end
  local function sample(id, measured_at_ms, distance_mm)
    local record = head.body.records[id]
    return {recordId = id, registrationId = record.registration_id, deviceId = record.device_id,
      credentialGeneration = record.credential_generation, statusGeneration = record.status_generation,
      boardRevision = record.board_revision, policyRevision = record.policy_revision,
      sampleSequence = tostring(sequence + 1), distanceMm = distance_mm, quality = 90,
      qualityValid = true, securityMode = "productionProvisionedSts", authenticated = true,
      measuredAtMs = tostring(measured_at_ms)}
  end
  local function batch(lead, age, delay, distance, delivery_ms)
    local sent_at = now + lead
    local samples = {}
    for id in pairs(phones) do samples[#samples + 1] = sample(id, sent_at - age, distance) end
    now = now + (delivery_ms or 0)
    socket:feed(message("ranging.batch", {samples = samples}, sent_at))
    assert(parent_a.thread.registrations[socket])()
    now = now + delay
    parent_a.thread:run_all()
    assert(not socket.closed and parent_a.is_online and context:is_ready(),
      "valid clock lead disconnected the board: " .. table.concat(parent_a.log.warnings, "; "))
    equal(offline_calls, 0)
    equal(context._runtime.session.clock_shift_ms, 0, "measurement projection must not rewrite session authority")
  end

  batch(0, 100, 0, 1250)
  now = now + 36 * 60 * 60 * 1000
  -- 3.2 seconds over 36 hours is an ordinary independent-clock drift. Both
  -- sample and envelope share that clock; their 240ms age remains valid.
  batch(3200, 240, 120, 2340)
  for id, phone in pairs(phones) do
    equal(phone.emitted.distanceCentimeters, 234)
    equal(phone.emitted.connectionState, "connected")
    equal(context._children._range[id].last_sample_ms, now - 120 - 240)
    assert(phone.is_online)
  end
  -- A large lead cannot hide six seconds spent waiting in the Hub actor queue.
  batch(12000, 240, 6000, 9990)
  for _, phone in pairs(phones) do
    equal(phone.emitted.distanceCentimeters, 234)
    equal(phone.emitted.connectionState, "stale")
    assert(phone.is_online)
  end
  batch(12000, 6000, 0, 8880) -- Already old on the board must also be discarded.
  batch(-6000, 100, 0, 7770) -- A lagging peer must never move old data forward.
  require("runtime_metrics").range(context._scope, 9)
  assert(sdk_infos[#sdk_infos]:find("counts=10,6,0,0,0,0,4,", 1, true),
    "diagnostics must distinguish received samples, age drops and successful projection")
  for _, phone in pairs(phones) do equal(phone.emitted.distanceCentimeters, 234) end
  batch(12000, 100, 0, 3450)
  for _, phone in pairs(phones) do
    equal(phone.emitted.distanceCentimeters, 345)
    equal(phone.emitted.connectionState, "connected")
  end

  local sent_at = now + 12000
  deliver(parent_a, socket, message("ranging.sample", sample(RECORD_A, sent_at - 100, 4560), sent_at))
  assert(not socket.closed and context:is_ready())
  equal(phones[RECORD_A].emitted.distanceCentimeters, 456)
  now = now + 6000
  sent_at = now + 12000
  local mixed = {}
  for id in pairs(phones) do
    mixed[#mixed + 1] = sample(id, sent_at - (id == RECORD_A and 6000 or 100), 5670)
  end
  deliver(parent_a, socket, message("ranging.batch", {samples = mixed}, sent_at))
  assert(not socket.closed and context:is_ready())
  equal(offline_calls, 0)
  for id, phone in pairs(phones) do
    equal(phone.emitted.distanceCentimeters, id == RECORD_A and 456 or 567)
    equal(phone.emitted.connectionState, id == RECORD_A and "stale" or "connected")
    assert(phone.is_online)
  end

  -- After a long idle period the board can lag instead. Acknowledge the
  -- ambiguous first batch, then use that ACK to bound the next two phones.
  now = now + 36 * 60 * 60 * 1000
  batch(-3200, 250, 0, 7710)
  for _, phone in pairs(phones) do equal(phone.emitted.connectionState, "stale") end
  now = now + 300
  batch(-3200, 250, 30, 4560)
  for id, phone in pairs(phones) do
    equal(phone.emitted.distanceCentimeters, 456)
    equal(phone.emitted.connectionState, "connected")
    equal(context._children._range[id].last_sample_ms, now - 580)
  end

  -- A minute of late two-phone frames must not block either phone or
  -- withhold the ACK the board needs to send the next measurement.
  for _ = 1, 40 do
    now = now + 50
    local before = #socket.sent_frames
    batch(-3200, 100, 0, 8880, 1500)
    equal(#socket.sent_frames, before + 1)
    equal(socket.sent_frames[before + 1]:sub(5), "RLF4" .. hello.sessionNonce .. string.format("%020d", sequence))
    for _, phone in pairs(phones) do equal(phone.emitted.distanceCentimeters, 456) end
  end
  for _, phone in pairs(phones) do equal(phone.emitted.connectionState, "stale") end
  now = now + 50
  batch(-3200, 100, 6, 6780, 70)
  for _, phone in pairs(phones) do
    equal(phone.emitted.connectionState, "connected")
    equal(phone.emitted.distanceCentimeters, 678)
  end

  -- Near the cutoff only one SDK call can fit. No phone may monopolize
  -- that slot, even if the board alternates the order on the wire.
  local updates, emitters = {}, {}
  for id, phone in pairs(phones) do
    updates[id], emitters[id] = 0, phone.emit_event
    function phone:emit_event(event)
      if event.attribute == "distanceCentimeters" then
        updates[id] = updates[id]+1
        now = now+150
      end
      emitters[id](self, event)
    end
  end
  for i = 1, 12 do
    now = now+1200
    local members = {}
    for id in pairs(phones) do members[#members+1] = sample(id, now-940, 6780+i*10) end
    if i%2 == 0 then members[1],members[2] = members[2],members[1] end
    local before = #socket.sent_frames
    deliver(parent_a, socket, message("ranging.batch", {samples=members}, now))
    equal(#socket.sent_frames, before+1)
  end
  for id, phone in pairs(phones) do
    equal(updates[id], 6)
    phone.emit_event = emitters[id]
  end
  now = now+300
  batch(0, 50, 0, 6780)
  -- A sample later than its own envelope still violates the existing bound.
  sent_at = now + 12000
  deliver(parent_a, socket, message("ranging.sample", sample(RECORD_A, sent_at + 2001, 5550), sent_at))
  assert(socket.closed and not context:is_ready())
  equal(phones[RECORD_A].emitted.distanceCentimeters, 678)
  assert(table.concat(parent_a.log.warnings, "; "):find("child_telemetry_stale", 1, true))
  diagnostic_config.failure_diagnostics = previous_diagnostics
end)

test("LAN 2.1 deletion retains TLS through durable confirmation and receipt acknowledgement", function()
  local runtime, parent_a, context = populated_context()
  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {board_id=BOARD_A, host="192.0.2.29", port=51837}))
  parent_a.thread:run_all()
  complete_control_upgrade(context, parent_a)
  local socket = assert(context._transport._socket)
  local hello = sent_value(socket,1)
  equal(hello.protocol.minor,1)
  local head = assert(context._capsule._store:read_capsule(PARENT_A,BOARD_A))
  local function frame(kind, id, sequence, payload, correlation)
    return {protocol={major=2,minor=1},type=kind,messageId=id,correlationId=correlation,
      boardId=BOARD_A,pairingCredentialId=PAIRING_A,keyId="1",epoch="9",sequence=tostring(sequence),
      sessionNonce=hello.sessionNonce,sentAtMs=hello.sentAtMs,expiresAtMs=hello.expiresAtMs,payload=payload}
  end
  local hello_id="91000000-0000-4000-8000-000000000001"
  deliver(parent_a,socket,frame("hello.result",hello_id,100,{
    pairingCredentialId=PAIRING_A,challengeNonce=hello.sessionNonce,pairingAuthenticated=true,
    boardEpoch="9",boardRevision="11",credentialGeneration="1",
    supportedProtocol={major=2,baselineMinor=0,maxMinor=1},selectedProtocol={major=2,minor=1},receiptEpoch="9",
  },hello.messageId))
  local registrations={}
  for id,record in pairs(head.body.records) do registrations[#registrations+1]={
    recordId=id,registrationId=record.registration_id,deviceId=record.device_id,fingerprint=record.fingerprint,
    alias=record.alias,aliasValidated=true,state=record.authorization_status,statusGeneration=record.status_generation,
    credentialGeneration=record.credential_generation,boardRevision=record.board_revision,
    policyRevision=record.policy_revision,thresholdMm=record.threshold_mm,updatedAtMs=hello.sentAtMs} end
  deliver(parent_a,socket,frame("snapshot","91000000-0000-4000-8000-000000000002",101,{
    boardRevision="11",policyRevision="5",registrations=registrations,revocationTombstones={},
    receiptEpoch="9",receiptGeneration="1",intentReceipts={}},hello_id))
  assert(context:is_ready(),table.concat(parent_a.log.warnings,"; "))
  deliver_power_ack(parent_a,socket,context._transport._power_pending)
  local offline_calls=0
  local offline=parent_a.offline
  function parent_a:offline() offline_calls=offline_calls+1; return offline(self) end
  local intent_id="91000000-0000-4000-8000-000000000003"
  assert(runtime:submit_parent_intent(PARENT_A,{intent_id=intent_id,record_id=RECORD_A,
    operation="deleteRegistration",arguments={},created_order="1"}))
  parent_a.thread:run_all()
  local command=sent_value(socket,#socket.sent_frames)
  local record=head.body.records[RECORD_A]
  local status=tostring(tonumber(record.status_generation)+1)
  local credential=tostring(tonumber(record.credential_generation)+1)
  local result_id="91000000-0000-4000-8000-000000000004"
  deliver(parent_a,socket,frame("registration.result",result_id,102,{
    recordId=RECORD_A,decisionId=intent_id,registrationId=record.registration_id,deviceId=record.device_id,
    state="deleted",statusGeneration=status,credentialGeneration=credential,boardRevision="12",policyRevision="5",
  },command.messageId))
  assert(not socket.closed and parent_a.is_online,table.concat(parent_a.log.warnings,"; "))
  local remaining={}; for _,r in ipairs(registrations) do if r.recordId~=RECORD_A then remaining[#remaining+1]=r end end
  deliver(parent_a,socket,frame("snapshot","91000000-0000-4000-8000-000000000005",103,{
    boardRevision="12",policyRevision="5",registrations=remaining,revocationTombstones={{
      recordId=RECORD_A,registrationId=record.registration_id,deviceId=record.device_id,state="deleted",
      tombstoneGeneration=status,credentialGeneration=credential,boardRevision="12",revokedAtMs=hello.sentAtMs,
      reasonCode="user_deleted"}},receiptEpoch="9",receiptGeneration="2",intentReceipts={}},result_id))
  assert(not socket.closed and parent_a.is_online,table.concat(parent_a.log.warnings,"; "))
  equal(offline_calls,0)
  head=assert(context._capsule._store:read_capsule(PARENT_A,BOARD_A))
  assert(head.body.intents[intent_id]==nil and head.body.records[RECORD_A]==nil)
  equal(head.body.control.lan_version.acknowledged_receipt_generation,"2")
  local ack=assert(context._transport._receipt_pending)
  equal(socket.sent_frames[#socket.sent_frames]:sub(5),ack)
  assert(context._runtime.registration_configuration_pending)
  socket.inbound=(socket.inbound or "")..frame_body("RLK3"..ack:sub(5)..string.char(1))
  assert(parent_a.thread.registrations[socket])(); parent_a.thread:run_all()
  assert(not context._runtime.registration_configuration_pending and context:is_ready())
  deliver(parent_a,socket,frame("heartbeat","91000000-0000-4000-8000-000000000006",104,
    {boardRevision="12",uptimeMs="100000"}))
  equal(offline_calls,0)
  assert(context._transport._socket==socket and not socket.closed and parent_a.is_online)
  assert(next(head.body.records)~=nil,"the other phone registration must remain authorized")
end)

test("restart with authenticated registration data completes target negotiation", function()
  local runtime, parent_a, context = populated_context()
  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.29", port = 51837,
  }))
  parent_a.thread:run_all()
  complete_control_upgrade(context, parent_a)
end)
test("rapid reconnect replays the durable Hello on a newly bound socket", function()
  local runtime, parent_a, context = populated_context()
  local now = os.time() * 1000
  context._transport._clock = function() return now end
  context._transport._protocol._now_ms = function() return now end
  context._now_ms = function() return now end
  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {
    board_id=BOARD_A, host="192.0.2.29", port=51837,
  }))
  parent_a.thread:run_all()
  complete_control_upgrade(context, parent_a)
  local first = assert(context._transport._socket)
  local first_session = clone(context._transport._session)
  local first_request = sent_value(first, 1)
  local function reconnect()
    local socket = assert(context._transport._socket)
    function socket.receive() return nil, "closed" end
    assert(parent_a.thread.registrations[socket])()
    parent_a.thread:run_all()
    assert(runtime:observe_candidate(PARENT_A, {
      board_id=BOARD_A, host="192.0.2.29", port=51837,
    }))
    parent_a.thread:run_all()
    assert(context._runtime.backoff_timer).callback()
    parent_a.thread:run_all()
  end
  now = now + 1
  reconnect()
  assert(context._runtime.phase_state.name == "HELLO_SENT",
    "fresh: " .. context._runtime.phase_state.name .. "; " .. table.concat(sdk_warnings, "; "))
  local second = assert(context._transport._socket)
  assert(first.closed and first ~= second)
  equal(first.sent_frames[1], second.sent_frames[1])
  assert(context._transport._session.socket_marker ~= first_session.socket_marker)
  assert(context._transport._protocol:_session_matches(context._transport._session))
  now = tonumber(first_request.expiresAtMs) + 1
  reconnect()
  assert(context._runtime.phase_state.name == "HELLO_SENT",
    "expired: " .. context._runtime.phase_state.name .. "; " .. table.concat(sdk_warnings, "; "))
  local renewed = sent_value(assert(context._transport._socket), 1)
  assert(renewed.messageId ~= first_request.messageId)
  equal(tonumber(renewed.sequence), tonumber(first_request.sequence) + 1)
end)

test("a running Hub reconnects after 49 hours without reusing expired discovery or Hello", function()
  local runtime, parent_a, context = populated_context()
  local now = os.time() * 1000
  context._transport._clock = function() return now end
  context._transport._protocol._now_ms = function() return now end
  context._now_ms = function() return now end
  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {
    board_id=BOARD_A, host="192.0.2.29", port=51837,
  }))
  parent_a.thread:run_all()
  complete_control_upgrade(context, parent_a)
  local first = assert(context._transport._socket)
  local request = sent_value(first, 1)
  function first.receive() return nil, "closed" end
  assert(parent_a.thread.registrations[first])()
  parent_a.thread:run_all()
  equal(context._runtime.phase_state.name, "BACKOFF")
  local wakeup = assert(context._runtime.backoff_timer)
  now = now + 49 * 60 * 60 * 1000
  wakeup.callback()
  parent_a.thread:run_all()
  equal(context._runtime.phase_state.name, "OFFLINE")
  assert(context._transport._socket == nil)
  assert(next(context._transport._candidates) == nil, "expired route survived a long outage")
  assert(runtime:observe_candidate(PARENT_A, {
    board_id=BOARD_A, host="192.0.2.42", port=51837,
  }))
  parent_a.thread:run_all()
  equal(runtime:context_for_parent(PARENT_A), context, "test must keep the original Hub actor")
  equal(context._runtime.phase_state.name, "HELLO_SENT")
  local current = assert(context._transport._socket)
  local renewed = sent_value(current, 1)
  assert(first.closed and current ~= first)
  assert(renewed.messageId ~= request.messageId)
  assert(renewed.sessionNonce ~= request.sessionNonce)
  equal(tonumber(renewed.sentAtMs), now)
  assert(tonumber(renewed.expiresAtMs) > now)
  equal(tonumber(renewed.sequence), tonumber(request.sequence) + 1)
  assert(not context._runtime.claim_required)
  local head = assert(context._capsule._store:read_capsule(PARENT_A, BOARD_A))
  equal(head.body.records[RECORD_A].authorization_status, "approved")
end)

test("slow preparation finishes before TLS and is still bound to the live peer", function()
  local runtime, parent_a, context = populated_context()
  local now = os.time() * 1000
  context._transport._clock = function() return now end
  context._now_ms = function() return now end
  local original = context._capsule.prepare_hello
  local prepared, tls_started = false, false
  function context._capsule:prepare_hello(...)
    assert(not tls_started)
    local result, err = original(self, ...)
    now = now + 20000
    prepared = result ~= nil
    return result, err
  end
  network.on_handshake = function(socket)
    assert(prepared)
    assert(socket.sent_frames == nil)
    tls_started = true
  end
  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.31", port = 51837,
  }))
  parent_a.thread:run_all()
  assert(prepared and tls_started)
  assert(context._transport._socket and not context._transport._socket.closed)
  assert(sent_value(context._transport._socket, 1).type == "hello.request")
end)

test("stored-head validation precedes fresh protocol timestamps", function()
  local runtime, parent_a, context = populated_context()
  local now = os.time() * 1000
  local expected_timestamp = tostring(now + 20000)
  context._transport._clock = function() return now end
  context._now_ms = function() return now end
  local original, first_read = context._capsule.read_committed, true
  function context._capsule:read_committed(...)
    local value, err = original(self, ...)
    if first_read then now = now + 20000; first_read = false end
    return value, err
  end
  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.34", port = 51837,
  }))
  parent_a.thread:run_all()
  local socket = assert(context._transport._socket)
  equal(sent_value(socket, 1).sentAtMs, expected_timestamp)
  assert(not socket.closed)
end)

test("mutation during TLS is rejected by fresh durable readback before send", function()
  local runtime, parent_a, context = populated_context()
  local prepared, observed_socket = false, nil
  local original = context._capsule.prepare_hello
  function context._capsule:prepare_hello(...)
    local value, err = original(self, ...)
    prepared = value ~= nil
    return value, err
  end
  network.on_handshake = function(socket)
    assert(prepared)
    observed_socket = socket
    for _, key in ipairs({"uwb_board_state_v5", "uwb_board_state_v5_b"}) do
      local wrapper = parent_a.fields[key]
      if wrapper then wrapper.capsule.body.records[RECORD_A].alias = "tampered during TLS" end
    end
  end
  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.32", port = 51837,
  }))
  parent_a.thread:run_all()
  assert(prepared and observed_socket and observed_socket.closed)
  assert(observed_socket.sent_frames == nil)
  assert(parent_a.is_online == false)
end)

test("expired preparation never acquires a TLS socket", function()
  local runtime, parent_a, context = populated_context()
  local now = os.time() * 1000
  context._transport._clock = function() return now end
  context._now_ms = function() return now end
  local original = context._capsule.prepare_hello
  function context._capsule:prepare_hello(...)
    local result, err = original(self, ...)
    now = now + 31000
    return result, err
  end
  local before = #network.sockets
  network.expected_board_id = BOARD_A
  assert(runtime:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.33", port = 51837,
  }))
  parent_a.thread:run_all()
  assert(#network.sockets == before)
  assert(table.concat(parent_a.log.warnings, "; "):find("hello_preparation_expired", 1, true))
end)


io.write(string.format("production runtime tests passed: %d\n", completed))
