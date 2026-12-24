local discovery_guard = {}

local function positive_integer(value)
  return type(value) == "number" and value >= 1 and value == math.floor(value)
end

local function endpoint_key(endpoint)
  if type(endpoint) ~= "table" or type(endpoint.address) ~= "string"
      or type(endpoint.port) ~= "number" then
    return nil
  end
  return endpoint.address .. ":" .. tostring(endpoint.port)
end

local function same_endpoint(left, right)
  return type(left) == "table" and type(right) == "table"
      and left.address == right.address and left.port == right.port
end

local function cache_size(cache)
  local count = 0
  for _ in pairs(cache or {}) do count = count + 1 end
  return count
end

local function next_lru(state)
  state.lru_sequence = (state.lru_sequence or 0) + 1
  return state.lru_sequence
end

local function prune_expired(cache, now_ms)
  for key, entry in pairs(cache) do
    if type(entry) ~= "table" or type(entry.expires_at_ms) ~= "number"
        or entry.expires_at_ms <= now_ms then
      cache[key] = nil
    end
  end
end

local function evict_lru(cache)
  local oldest_key
  local oldest_sequence
  for key, entry in pairs(cache) do
    local sequence = type(entry) == "table" and entry.lru_sequence or -1
    if oldest_sequence == nil or sequence < oldest_sequence
        or (sequence == oldest_sequence and tostring(key) < tostring(oldest_key)) then
      oldest_key = key
      oldest_sequence = sequence
    end
  end
  if oldest_key ~= nil then cache[oldest_key] = nil end
end

local function cache_put(state, cache, key, entry, now_ms, ttl_ms, maximum_entries)
  if type(key) ~= "string" or not positive_integer(ttl_ms)
      or not positive_integer(maximum_entries) then
    return nil
  end
  prune_expired(cache, now_ms)
  if cache[key] == nil and cache_size(cache) >= maximum_entries then evict_lru(cache) end
  entry.expires_at_ms = now_ms + ttl_ms
  entry.lru_sequence = next_lru(state)
  cache[key] = entry
  return entry
end

local function cache_get(state, cache, key, now_ms)
  local entry = cache[key]
  if type(entry) ~= "table" or type(entry.expires_at_ms) ~= "number"
      or entry.expires_at_ms <= now_ms then
    cache[key] = nil
    return nil
  end
  entry.lru_sequence = next_lru(state)
  return entry
end

function discovery_guard.new_state()
  return {
    cursor = 1,
    unowned_cursor = 1,
    lru_sequence = 0,
    identity_routes = {},
    negative = {},
    creating = {},
    tls_attempts = {},
  }
end

function discovery_guard.normalize_state(state)
  if type(state) ~= "table" then state = discovery_guard.new_state() end
  state.cursor = positive_integer(state.cursor) and state.cursor or 1
  state.unowned_cursor = positive_integer(state.unowned_cursor) and state.unowned_cursor or 1
  state.lru_sequence = type(state.lru_sequence) == "number" and state.lru_sequence or 0
  state.identity_routes = type(state.identity_routes) == "table" and state.identity_routes or {}
  state.negative = type(state.negative) == "table" and state.negative or {}
  state.creating = type(state.creating) == "table" and state.creating or {}
  state.tls_attempts = type(state.tls_attempts) == "table" and state.tls_attempts or {}
  return state
end

-- Returns at most maximum_items from a rotating array window. Rotation avoids
-- permanently selecting only the first advertisements when an mDNS responder
-- repeatedly returns a larger, stable batch.
function discovery_guard.window(items, maximum_items, cursor)
  if type(items) ~= "table" or not positive_integer(maximum_items) then return {}, 1, 0 end
  local count = #items
  if count == 0 then return {}, 1, 0 end
  local start = positive_integer(cursor) and cursor or 1
  start = ((start - 1) % count) + 1
  local inspected = math.min(count, maximum_items)
  local selected = {}
  for offset = 0, inspected - 1 do
    local index = ((start + offset - 1) % count) + 1
    local item = items[index]
    if item ~= nil then selected[#selected + 1] = item end
  end
  local next_cursor = ((start + inspected - 1) % count) + 1
  return selected, next_cursor, inspected
end

-- Exact duplicates are collapsed. A board advertised at different endpoints,
-- or an endpoint advertised for different boards in the same bounded window,
-- is ambiguous and therefore not guessed or connected.
function discovery_guard.prioritize(candidates, existing_parents)
  local first_by_board = {}
  local board_order = {}
  local board_endpoints = {}
  local endpoint_boards = {}
  local ambiguous = {}
  for _, candidate in ipairs(candidates or {}) do
    local board_id = candidate.board_id
    local key = endpoint_key(candidate.endpoint)
    if type(board_id) == "string" and key then
      if not first_by_board[board_id] then
        first_by_board[board_id] = candidate
        board_order[#board_order + 1] = board_id
      end
      board_endpoints[board_id] = board_endpoints[board_id] or {}
      board_endpoints[board_id][key] = true
      endpoint_boards[key] = endpoint_boards[key] or {}
      endpoint_boards[key][board_id] = true
    end
  end
  for board_id, endpoints in pairs(board_endpoints) do
    if cache_size(endpoints) ~= 1 then ambiguous[board_id] = true end
  end
  for _, boards in pairs(endpoint_boards) do
    if cache_size(boards) ~= 1 then
      for board_id in pairs(boards) do ambiguous[board_id] = true end
    end
  end

  local prioritized = {}
  local unowned = {}
  for _, board_id in ipairs(board_order) do
    if not ambiguous[board_id] then
      local destination = existing_parents and existing_parents[board_id]
          and prioritized or unowned
      destination[#destination + 1] = first_by_board[board_id]
    end
  end
  local existing_count = #prioritized
  for _, candidate in ipairs(unowned) do prioritized[#prioritized + 1] = candidate end
  return prioritized, ambiguous, existing_count
end

function discovery_guard.candidate_key(board_id, endpoint)
  local key = endpoint_key(endpoint)
  if type(board_id) ~= "string" or not key then return nil end
  return board_id .. "@" .. key
end

function discovery_guard.identity_route_matches(state, board_id, endpoint, now_ms)
  state = discovery_guard.normalize_state(state)
  local entry = cache_get(state, state.identity_routes, board_id, now_ms)
  return entry ~= nil and same_endpoint(entry.endpoint, endpoint)
end

function discovery_guard.remember_identity_route(
    state, board_id, endpoint, now_ms, ttl_ms, maximum_entries)
  state = discovery_guard.normalize_state(state)
  return cache_put(state, state.identity_routes, board_id, {
    endpoint = {address = endpoint.address, port = endpoint.port},
  }, now_ms, ttl_ms, maximum_entries)
end

function discovery_guard.identity_route(state, board_id, now_ms)
  state = discovery_guard.normalize_state(state)
  local entry = cache_get(state, state.identity_routes, board_id, now_ms)
  if not entry then return nil end
  return {address = entry.endpoint.address, port = entry.endpoint.port}
end

function discovery_guard.negative_allows(state, candidate_key, now_ms)
  state = discovery_guard.normalize_state(state)
  local entry = cache_get(state, state.negative, candidate_key, now_ms)
  return entry == nil or now_ms >= entry.next_retry_at_ms
end

function discovery_guard.record_failure(
    state,
    candidate_key,
    now_ms,
    base_backoff_ms,
    maximum_backoff_ms,
    ttl_ms,
    maximum_entries,
    random_fraction)
  state = discovery_guard.normalize_state(state)
  local previous = cache_get(state, state.negative, candidate_key, now_ms)
  local failures = previous and previous.failures + 1 or 1
  local ceiling = base_backoff_ms
  for _ = 2, math.min(failures, 32) do
    ceiling = math.min(ceiling * 2, maximum_backoff_ms)
  end
  ceiling = math.min(ceiling, maximum_backoff_ms)
  local fraction = type(random_fraction) == "number" and random_fraction or math.random()
  fraction = math.max(0, math.min(fraction, 1))
  local delay = math.floor(ceiling * fraction)
  return cache_put(state, state.negative, candidate_key, {
    failures = failures,
    next_retry_at_ms = now_ms + delay,
  }, now_ms, ttl_ms, maximum_entries)
end

function discovery_guard.clear_failure(state, candidate_key)
  state = discovery_guard.normalize_state(state)
  state.negative[candidate_key] = nil
end

function discovery_guard.is_creating(state, board_id, now_ms)
  state = discovery_guard.normalize_state(state)
  return cache_get(state, state.creating, board_id, now_ms) ~= nil
end

function discovery_guard.mark_creating(
    state, board_id, now_ms, ttl_ms, maximum_entries)
  state = discovery_guard.normalize_state(state)
  prune_expired(state.creating, now_ms)
  if state.creating[board_id] == nil
      and cache_size(state.creating) >= maximum_entries then
    return nil, "creating_capacity_reached"
  end
  return cache_put(state, state.creating, board_id, {}, now_ms, ttl_ms, maximum_entries)
end

function discovery_guard.clear_creating(state, board_id)
  state = discovery_guard.normalize_state(state)
  state.creating[board_id] = nil
end

function discovery_guard.cache_size(cache)
  return cache_size(cache)
end

function discovery_guard.reserve_tls_attempt(state, now_ms, window_ms, maximum_attempts)
  state = discovery_guard.normalize_state(state)
  if not positive_integer(window_ms) or not positive_integer(maximum_attempts) then return nil end
  local retained = {}
  for _, attempted_at_ms in ipairs(state.tls_attempts) do
    if type(attempted_at_ms) == "number" and attempted_at_ms > now_ms - window_ms then
      retained[#retained + 1] = attempted_at_ms
    end
  end
  state.tls_attempts = retained
  if #retained >= maximum_attempts then return nil, "tls_attempt_rate_limited" end
  retained[#retained + 1] = now_ms
  return true
end

return discovery_guard
