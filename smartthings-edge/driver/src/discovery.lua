local mdns = require "st.mdns"
local socket = require "cosock.socket"
local log = require "log"
local net_utils = require "st.net_utils"
local config = require "config"
local board_identity = require "domain.board_identity"
local discovery_guard = require "domain.discovery_guard"
local mdns_txt = require "domain.mdns_txt"
local production_runtime = require "production_runtime"

local discovery = {}
local safe_errors = {
  tls_transport_exception = true, tls_handshake_capacity_reached = true,
  peer_certificate_unavailable = true, peer_certificate_board_san_mismatch = true,
  peer_certificate_extensions_unavailable = true, timeout = true, closed = true,
}

local function now_ms()
  return math.floor(os.time() * 1000)
end

local function guard_state(driver)
  driver._uwb_discovery_guard = discovery_guard.normalize_state(driver._uwb_discovery_guard)
  return driver._uwb_discovery_guard
end

local function parent_index(driver)
  local parents = {}
  for _, device in ipairs(driver:get_devices() or {}) do
    local board_id = board_identity.from_parent(device)
    if board_id then parents[board_id] = device end
  end
  return parents
end

local function parse_candidate(found)
  if type(found) ~= "table" then return nil end
  local service = found.service_info
  local host = found.host_info
  local txt = mdns_txt.parse(found.txt, 16, 256)
  if type(service) ~= "table" or type(host) ~= "table" or not txt
      or service.service_type ~= config.mdns_service
      or not board_identity.valid(txt.board_id)
      or not mdns_txt.protocol_matches(txt, config.protocol_version)
      or not net_utils.validate_ipv4_string(host.address)
      or type(host.port) ~= "number" or host.port ~= math.floor(host.port)
      or host.port < 1 or host.port > 65535 then
    return nil
  end
  return {
    board_id = txt.board_id,
    pairing = txt.pairing,
    endpoint = {address = host.address, port = host.port},
  }
end

local function actor_candidate(candidate)
  return {
    board_id = candidate.board_id,
    pairing = candidate.pairing,
    address = candidate.endpoint.address,
    port = candidate.endpoint.port,
  }
end

local function activate_identity_route(
    driver, runtime, state, parent, candidate, observed_at_ms)
  if parent then
    local observed = runtime:observe_candidate(
      parent.id, actor_candidate(candidate))
    return observed and "existing" or nil
  end
  if discovery_guard.is_creating(state, candidate.board_id, observed_at_ms) then
    return "creating"
  end

  -- Keep the bounded creation marker even when the platform rejects a create
  -- call, so a valid-but-unowned advertisement cannot make us hammer the Hub.
  local marked = discovery_guard.mark_creating(
    state,
    candidate.board_id,
    observed_at_ms,
    config.mdns_creating_ttl_ms,
    config.mdns_creating_cache_entries
  )
  if not marked then return nil end
  local ok = driver:try_create_device({
    type = "LAN",
    device_network_id = "uwb:" .. candidate.board_id,
    label = "RangeLink UWB Bridge",
    profile = config.bridge_profile,
    manufacturer = "RangeLink",
    model = "UWB LAN Bridge",
    vendor_provided_label = "RangeLink UWB Bridge",
  })
  return ok and "created" or "creation_backoff"
end

local function accept_candidate(driver, state, parent, candidate, observed_at_ms, allow_tls)
  local runtime = production_runtime.for_driver(driver)
  if not runtime then return nil, false, "runtime_unavailable" end
  local attempted = false
  if parent then
    return activate_identity_route(
      driver, runtime, state, parent, candidate, observed_at_ms), attempted
  end

  -- Discovery hints never authorize pairing; the board rechecks its local
  -- button window. Existing parents above remain discoverable after pairing.
  if candidate.pairing ~= nil and candidate.pairing ~= "button" then
    return nil, attempted, "pairing_hint_closed"
  end
  -- A pending SDK create already passed TLS. Do not exhaust the handshake
  -- budget while waiting for its lifecycle callback to clear this marker.
  if discovery_guard.is_creating(state, candidate.board_id, observed_at_ms) then
    return "creating", attempted
  end
  local candidate_key = discovery_guard.candidate_key(
    candidate.board_id, candidate.endpoint)
  if not allow_tls or not discovery_guard.negative_allows(
      state, candidate_key, observed_at_ms) then
    return nil, attempted, "retry_backoff"
  end
  if not discovery_guard.reserve_tls_attempt(
      state,
      observed_at_ms,
      config.mdns_tls_attempt_window_ms,
      config.mdns_max_tls_attempts_per_window) then
    return nil, attempted, "tls_rate_limited"
  end
  attempted = true
  local verified, connect_err = runtime:preflight_candidate(
    actor_candidate(candidate))
  if not verified then
    if connect_err ~= "tls_handshake_capacity_reached" then
      discovery_guard.record_failure(
        state,
        candidate_key,
        observed_at_ms,
        config.mdns_negative_backoff_base_ms,
        config.mdns_negative_backoff_max_ms,
        config.mdns_negative_ttl_ms,
        config.mdns_negative_cache_entries
      )
    end
    return nil, attempted,
      safe_errors[connect_err] and connect_err or "tls_preflight_failed"
  end
  discovery_guard.clear_failure(state, candidate_key)
  return activate_identity_route(
    driver, runtime, state, nil, candidate, observed_at_ms), attempted
end

function discovery.process_response(driver, response, observed_at_ms, existing_only)
  observed_at_ms = type(observed_at_ms) == "number" and observed_at_ms or now_ms()
  local state = guard_state(driver)
  local found = type(response) == "table" and response.found or nil
  if type(found) == "table" and #found > config.mdns_max_records_per_scan then
    -- Partial selection from an attacker-sized batch would make identity
    -- admission depend on adversarial ordering. Existing sessions continue on
    -- their durable authenticated route; this discovery batch is fail-closed.
    state.cursor = 1
    return {
      processed = 0,
      valid = 0,
      tls_attempts = 0,
      activated = 0,
      ambiguous = 0,
      rejected_oversized = true,
    }
  end
  local selected, next_cursor, inspected = discovery_guard.window(
    found, config.mdns_max_records_per_scan, state.cursor)
  state.cursor = next_cursor

  local candidates = {}
  for _, item in ipairs(selected) do
    local candidate = parse_candidate(item)
    if candidate then
      candidates[#candidates + 1] = candidate
    end
  end
  local parents = parent_index(driver)
  local prioritized, ambiguous, existing_count = discovery_guard.prioritize(candidates, parents)
  local stats = {
    processed = inspected,
    valid = #candidates,
    tls_attempts = 0,
    activated = 0,
    ambiguous = discovery_guard.cache_size(ambiguous),
  }
  local function process_candidate(candidate)
    local outcome, attempted, failure = accept_candidate(
      driver,
      state,
      parents[candidate.board_id],
      candidate,
      observed_at_ms,
      stats.tls_attempts < config.mdns_max_tls_attempts_per_scan
    )
    if attempted then stats.tls_attempts = stats.tls_attempts + 1 end
    if outcome then stats.activated = stats.activated + 1 end
    if outcome then stats.outcome = outcome end
    if failure then stats.failure = failure end
    return outcome, attempted
  end
  for index = 1, existing_count do process_candidate(prioritized[index]) end
  if existing_only then return stats end

  local unowned_count = #prioritized - existing_count
  if unowned_count > 0 then
    local start = ((state.unowned_cursor - 1) % unowned_count) + 1
    for offset = 0, unowned_count - 1 do
      local unowned_index = ((start + offset - 1) % unowned_count) + 1
      local outcome, attempted = process_candidate(prioritized[existing_count + unowned_index])
      if outcome or attempted then
        state.unowned_cursor = (unowned_index % unowned_count) + 1
      end
    end
  end
  return stats
end

function discovery.created(driver, board_id)
  local state = guard_state(driver)
  discovery_guard.clear_creating(state, board_id)
  return true
end

function discovery.install_recovery(driver)
  if driver._uwb_recovery_timer then return driver._uwb_recovery_timer end
  driver._uwb_recovery_timer = driver:call_on_schedule(10, function()
    local ok = pcall(function()
      local runtime = production_runtime.for_driver(driver)
      if config.timing_diagnostics then log.info("RL recovery tick") end
      -- A healthy authenticated connection needs no periodic mDNS query.
      -- Resume discovery as soon as any enrolled parent needs recovery.
      for _, parent in pairs(parent_index(driver)) do
        local context = runtime and runtime:context_for_parent(parent.id)
        if not context or not context:is_ready() then
          if config.timing_diagnostics then log.info("RL recovery query") end
          local response = mdns.discover(config.mdns_service, config.mdns_domain) or {}
          local stats = discovery.process_response(driver, response, now_ms(), true)
          if config.timing_diagnostics then
            log.info(string.format("RL recovery result processed=%d valid=%d activated=%d ambiguous=%d",
              stats.processed, stats.valid, stats.activated, stats.ambiguous))
          end
          return
        end
      end
    end)
    if not ok then log.warn("RangeLink known-board discovery failed") end
  end, "RangeLink known boards")
  return driver._uwb_recovery_timer
end

function discovery.start(driver, _, should_continue)
  log.info("RangeLink discovery started")
  local previous
  while should_continue() do
    local response = mdns.discover(config.mdns_service, config.mdns_domain) or {}
    local stats = discovery.process_response(driver, response, now_ms())
    local detail = string.format("RangeLink discovery: processed=%d valid=%d tls=%d activated=%d reason=%s",
      stats.processed, stats.valid, stats.tls_attempts, stats.activated,
      stats.failure or stats.outcome or "none")
    if detail ~= previous then
      log.info(detail)
      previous = detail
    end
    -- Cached mDNS replies can be immediate; yield between scans so device
    -- actors and their socket callbacks can drain their event queues.
    socket.sleep(1)
  end
  log.info("RangeLink discovery stopped")
end

return discovery
