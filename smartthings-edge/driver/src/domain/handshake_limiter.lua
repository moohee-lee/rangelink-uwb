local handshake_limiter = {}

function handshake_limiter.new_state()
  return {next_token = 0, active = {}, active_count = 0}
end

function handshake_limiter.normalize_state(state)
  if type(state) ~= "table" then state = handshake_limiter.new_state() end
  state.next_token = type(state.next_token) == "number" and state.next_token or 0
  state.active = type(state.active) == "table" and state.active or {}
  local count = 0
  for _ in pairs(state.active) do count = count + 1 end
  state.active_count = count
  return state
end

function handshake_limiter.acquire(state, maximum_concurrent)
  state = handshake_limiter.normalize_state(state)
  if type(maximum_concurrent) ~= "number" or maximum_concurrent < 1
      or maximum_concurrent ~= math.floor(maximum_concurrent)
      or state.active_count >= maximum_concurrent then
    return nil, "tls_handshake_capacity_reached"
  end
  state.next_token = state.next_token + 1
  local token = state.next_token
  state.active[token] = true
  state.active_count = state.active_count + 1
  return token
end

function handshake_limiter.release(state, token)
  state = handshake_limiter.normalize_state(state)
  if state.active[token] then
    state.active[token] = nil
    state.active_count = state.active_count - 1
    return true
  end
  return nil, "unknown_tls_handshake_token"
end

return handshake_limiter
