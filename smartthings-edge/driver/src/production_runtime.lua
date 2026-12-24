-- Trusted production composition root for the schema-v5 per-parent runtime.
-- Handler modules obtain this already-installed facade; they cannot inject a
-- capsule, connector, protocol implementation, or identity verifier.
local board_capsule_adapter = require "board_capsule_adapter"
local board_capsule_index = require "board_capsule_index"
local board_children_adapter = require "board_children_adapter"
local board_identity = require "domain.board_identity"
local board_protocol_adapter = require "board_protocol_adapter"
local board_runtime = require "board_runtime"
local board_transport_adapter = require "board_transport_adapter"
local capsule_schema = require "domain.capsule_schema"
local config = require "config"
local handshake_limiter = require "domain.handshake_limiter"
local protocol_contract = require "protocol_contract"
local transport = require "transport"
local wire = require "wire"

local production_runtime = {}

local Runtime = {}
Runtime.__index = Runtime

local runtimes = setmetatable({}, {__mode = "k"})
-- Proof-minting capabilities, verifier records, and the routing owner are kept
-- outside the facade object. Handler modules receive only Runtime methods and
-- cannot reach these authorities through fields on the returned table.
local private = setmetatable({}, {__mode = "k"})
local LAN = protocol_contract.v2.lan

local now_ms = require("runtime_clock").now_ms

local function socket_value(value)
  local kind = type(value)
  return (kind == "table" or kind == "userdata") and value ~= nil
end

local function candidate_endpoint(candidate, board_id)
  if type(candidate) ~= "table" or candidate.board_id ~= board_id then
    return nil, "invalid_transport_candidate"
  end
  local address
  for _, key in ipairs({"host", "address", "ip"}) do
    local value = candidate[key]
    if value ~= nil then
      if type(value) ~= "string" or #value == 0 or #value > 255
          or (address ~= nil and address ~= value) then
        return nil, "invalid_transport_candidate"
      end
      address = value
    end
  end
  if address == nil or type(candidate.port) ~= "number"
      or candidate.port ~= math.floor(candidate.port)
      or candidate.port < 1 or candidate.port > 65535 then
    return nil, "invalid_transport_candidate"
  end
  return {address = address, port = candidate.port}
end

local function safe_parent_error(parent, code)
  require("safe_log")(parent, "RangeLink runtime: " .. tostring(code))
end

local function state_for(runtime)
  local state = private[runtime]
  if type(state) ~= "table" then return nil, "production_runtime_unavailable" end
  return state
end

local function build(driver)
  if type(driver) ~= "table" or type(driver.datastore) ~= "table" then
    return nil, "production_runtime_driver_invalid"
  end
  if board_runtime.owner_for(driver) ~= nil then
    return nil, "runtime_owner_already_installed"
  end

  local shared_index, index_err = board_capsule_index.new(driver)
  if not shared_index then return nil, index_err end
  local peer_authority, authority_err = transport.new_peer_authority()
  if not peer_authority then return nil, authority_err end
  local child_baseline, baseline_err = board_children_adapter.new_baseline({
    driver = driver,
  })
  if not child_baseline then return nil, baseline_err end

  local runtime = setmetatable({}, Runtime)
  local state = {
    driver = driver,
    shared_index = shared_index,
    peer_authority = peer_authority,
    handshake_state = handshake_limiter.new_state(),
    verifiers = {},
    core = nil,
  }
  private[runtime] = state

  local factory = {}
  function factory.create(_, parent_id, parent)
    if not capsule_schema.valid_parent_id(parent_id)
        or type(parent) ~= "table" or parent.id ~= parent_id then
      return nil, "production_parent_binding_invalid"
    end
    if state.verifiers[parent_id] ~= nil then
      return nil, "production_parent_bundle_already_exists"
    end
    local board_id = board_identity.from_parent(parent)
    if not board_identity.valid(board_id) then
      return nil, "production_board_identity_invalid"
    end

    local parent_index, parent_index_err = board_capsule_index.for_parent(driver, parent)
    if not parent_index then return nil, parent_index_err end
    local capsule, capsule_err = board_capsule_adapter.new({
      driver = driver,
      parent = parent,
      expected_board_id = board_id,
      index = parent_index,
    })
    if not capsule then return nil, capsule_err end
    local protocol, protocol_err = board_protocol_adapter.new({
      parent_id = parent_id,
      board_id = board_id,
      now_ms = now_ms,
      message_expiry_ms = config.message_expiry_ms,
      maximum_clock_skew_ms = config.maximum_clock_skew_ms,
      max_frame_bytes = config.max_frame_bytes,
      max_json_depth = LAN.json_max_depth,
      max_json_nodes_minor_0 = LAN.json_max_nodes_minor_0,
      max_json_nodes_minor_1 = LAN.json_max_nodes_minor_1,
      max_string_bytes = LAN.json_max_string_bytes,
    })
    if not protocol then return nil, protocol_err end
    local connector, verifier_or_err = transport.new_connector({
      authority = state.peer_authority,
      parent_id = parent_id,
      config = config,
    })
    if not connector then return nil, verifier_or_err end
    local children, children_err = board_children_adapter.new({
      driver = driver,
      parent = parent,
      board_id = board_id,
      now_ms = now_ms,
      request_removal = function(intent)
        return state.core:submit_parent_intent(parent_id, intent)
      end,
    })
    if not children then return nil, children_err end

    local transport_adapter, transport_err = board_transport_adapter.new({
      parent = parent,
      board_id = board_id,
      wire = wire,
      connector = connector,
      protocol = protocol,
      post_transport_event = function(routed_parent, marker, kind, payload)
        if state.core == nil then return nil, "runtime_owner_unavailable" end
        return state.core:post_transport_event(
          routed_parent, marker, kind, payload)
      end,
      handshake_limiter = handshake_limiter,
      handshake_limiter_state = state.handshake_state,
      maximum_concurrent_handshakes = config.maximum_concurrent_tls_handshakes,
      max_frame_bytes = config.max_frame_bytes,
      max_candidates = 8,
      candidate_ttl_ms = config.mdns_identity_route_ttl_ms,
      read_timeout = config.io_timeout_seconds,
      max_copy_depth = 10,
      max_copy_nodes = 384,
      now_ms = now_ms,
    })
    if not transport_adapter then return nil, transport_err end

    -- Publish the verifier only after every other per-parent dependency exists.
    local factory_token = {}
    state.verifiers[parent_id] = {
      verifier = verifier_or_err,
      context = nil,
      factory_token = factory_token,
    }
    return {
      _factory_token = factory_token,
      expected_board_id = board_id,
      thread = parent.thread,
      scheduler = parent.thread,
      capsule = capsule,
      transport = transport_adapter,
      children = children,
      now_ms = now_ms,
      jitter_ms = function(minimum, maximum)
        return math.random(minimum, maximum)
      end,
      candidate_ttl_ms = config.mdns_identity_route_ttl_ms,
      on_error = function(code) safe_parent_error(parent, code) end,
    }
  end


  function factory.attach(_, parent_id, adapters, context)
    local record = state.verifiers[parent_id]
    if type(adapters) ~= "table" or type(context) ~= "table"
        or type(record) ~= "table"
        or record.factory_token ~= adapters._factory_token
        or record.context ~= nil then
      return nil, "production_parent_bundle_attach_invalid"
    end
    record.context = context
    return true
  end

  function factory.discard(_, parent_id, adapters, context)
    local record = state.verifiers[parent_id]
    if type(adapters) ~= "table" or type(record) ~= "table"
        or record.factory_token ~= adapters._factory_token
        or (record.context ~= nil and record.context ~= context) then
      return nil, "production_parent_bundle_discard_invalid"
    end
    state.verifiers[parent_id] = nil
    adapters._factory_token = nil
    return true
  end

  local core, owner_err = board_runtime.for_driver(driver, {
    adapter_factory = factory,
    child_baseline = child_baseline,
    verify_board_binding = function(context, board_id, proof, socket, endpoint)
      local parent_id = type(context) == "table" and context._parent_id or nil
      local record = parent_id and state.verifiers[parent_id] or nil
      if type(record) ~= "table"
          or (record.context ~= nil and record.context ~= context)
          or type(record.verifier) ~= "table"
          or type(record.verifier.consume) ~= "function" then
        return false
      end
      local ok, consumed = pcall(
        record.verifier.consume, record.verifier,
        proof, socket, board_id, endpoint)
      return ok and consumed == true
    end,
  })
  if not core then return nil, owner_err end
  state.core = core
  return runtime
end

function production_runtime.install(driver)
  if type(driver) ~= "table" then return nil, "production_runtime_driver_invalid" end
  local existing = runtimes[driver]
  if existing then return existing end
  local runtime, err = build(driver)
  if not runtime then return nil, err end
  runtimes[driver] = runtime
  return runtime
end

function production_runtime.for_driver(driver)
  if type(driver) ~= "table" then return nil, "production_runtime_driver_invalid" end
  return runtimes[driver]
end

function Runtime:parent_init(parent_id, parent)
  local state, state_err = state_for(self)
  if not state then return nil, state_err end
  return state.core:parent_init(parent_id, parent)
end

function Runtime:parent_added(parent_id, parent)
  local state, state_err = state_for(self)
  if not state then return nil, state_err end
  return state.core:parent_added(parent_id, parent)
end

function Runtime:child_init(parent_id, child_id)
  local state, state_err = state_for(self)
  if not state then return nil, state_err end
  local initialized, err = state.core:child_init(parent_id, child_id)
  if not initialized then return nil, err end
  -- Creation/profile callbacks may arrive after the authenticated snapshot.
  -- Queue work on the existing parent actor; child-first startup stays valid.
  state.core:refresh_parent(parent_id, true)
  return true
end

-- Share identical forwarding to retain the Hub package's required headroom.
-- The public method whitelist and private owner/state checks are unchanged.
for _, method in ipairs({"refresh_parent", "rotate_parent_controller",
    "submit_parent_intent", "submit_child_intent", "observe_candidate",
    "refresh_child", "context_for_parent"}) do
  Runtime[method] = function(self, ...)
    local state, state_err = state_for(self)
    if not state then return nil, state_err end
    return state.core[method](state.core, ...)
  end
end

function Runtime:purge_parent_inline(parent_id, reason)
  local state, state_err = state_for(self)
  if not state then return nil, state_err end
  local purged, purge_err = state.core:purge_parent_inline(parent_id, reason)
  if not purged then return nil, purge_err end
  state.verifiers[parent_id] = nil
  return true
end

function Runtime:preflight_candidate(candidate)
  local state, state_err = state_for(self)
  if not state then return nil, state_err end
  local board_id = type(candidate) == "table" and candidate.board_id or nil
  if not board_identity.valid(board_id) then return nil, "invalid_board_identity" end
  local endpoint, endpoint_err = candidate_endpoint(candidate, board_id)
  if not endpoint then return nil, endpoint_err end
  local token, capacity_err = handshake_limiter.acquire(
    state.handshake_state, config.maximum_concurrent_tls_handshakes)
  if not token then return nil, capacity_err end
  local call_ok, socket, connect_err = pcall(
    transport.connect, endpoint, config, board_id)
  local released, release_err = handshake_limiter.release(
    state.handshake_state, token)
  if not released then
    if call_ok and socket_value(socket) then pcall(socket.close, socket) end
    return nil, release_err
  end
  if not call_ok then return nil, "tls_transport_exception" end
  if not socket_value(socket) then return nil, connect_err or "tls_preflight_failed" end
  local close_ok, closed = pcall(socket.close, socket)
  if not close_ok or closed == false then return nil, "tls_preflight_close_failed" end
  return true
end

return production_runtime
