local phase = {}

phase.NAME = {
  COLD = "COLD",
  OFFLINE = "OFFLINE",
  VERIFYING = "VERIFYING",
  CONNECTING = "CONNECTING",
  CLAIMING = "CLAIMING",
  HELLO_SENT = "HELLO_SENT",
  AWAITING_SNAPSHOT = "AWAITING_SNAPSHOT",
  READY = "READY",
  BACKOFF = "BACKOFF",
  IDENTITY_COLLISION = "IDENTITY_COLLISION",
  STOPPING = "STOPPING",
  PURGED = "PURGED",
}

-- Alias retained for the longer name used in the architecture document.
phase.NAME.VERIFYING_CANDIDATE = phase.NAME.VERIFYING

local P = phase.NAME
local TRANSITIONS = {
  [P.COLD] = {
    [P.OFFLINE] = true, [P.IDENTITY_COLLISION] = true, [P.STOPPING] = true,
  },
  [P.OFFLINE] = {
    [P.VERIFYING] = true, [P.BACKOFF] = true,
    [P.IDENTITY_COLLISION] = true, [P.STOPPING] = true,
  },
  [P.VERIFYING] = {
    [P.CONNECTING] = true, [P.OFFLINE] = true, [P.BACKOFF] = true,
    [P.IDENTITY_COLLISION] = true, [P.STOPPING] = true,
  },
  [P.CONNECTING] = {
    [P.CLAIMING] = true, [P.HELLO_SENT] = true, [P.OFFLINE] = true,
    [P.BACKOFF] = true, [P.IDENTITY_COLLISION] = true, [P.STOPPING] = true,
  },
  [P.CLAIMING] = {
    [P.AWAITING_SNAPSHOT] = true, [P.OFFLINE] = true,
    [P.BACKOFF] = true, [P.IDENTITY_COLLISION] = true, [P.STOPPING] = true,
  },
  [P.HELLO_SENT] = {
    [P.AWAITING_SNAPSHOT] = true, [P.OFFLINE] = true,
    [P.BACKOFF] = true, [P.IDENTITY_COLLISION] = true, [P.STOPPING] = true,
  },
  [P.AWAITING_SNAPSHOT] = {
    [P.READY] = true, [P.OFFLINE] = true, [P.BACKOFF] = true,
    [P.IDENTITY_COLLISION] = true, [P.STOPPING] = true,
  },
  [P.READY] = {
    [P.OFFLINE] = true, [P.VERIFYING] = true, [P.BACKOFF] = true,
    [P.IDENTITY_COLLISION] = true, [P.STOPPING] = true,
  },
  [P.BACKOFF] = {
    [P.OFFLINE] = true, [P.VERIFYING] = true, [P.IDENTITY_COLLISION] = true,
    [P.STOPPING] = true,
  },
  [P.IDENTITY_COLLISION] = {[P.STOPPING] = true},
  [P.STOPPING] = {[P.PURGED] = true},
  [P.PURGED] = {},
}

local INVALIDATING = {
  [P.OFFLINE] = true,
  [P.BACKOFF] = true,
  [P.IDENTITY_COLLISION] = true,
  [P.STOPPING] = true,
  [P.PURGED] = true,
}

function phase.valid(name)
  return type(name) == "string" and TRANSITIONS[name] ~= nil
end

function phase.initial()
  return {name = P.COLD, generation = 0}
end

function phase.can_transition(from, to)
  local name = type(from) == "table" and from.name or from
  return phase.valid(name) and phase.valid(to) and TRANSITIONS[name][to] == true
end

function phase.transition(current, target)
  if type(current) ~= "table" or not phase.valid(current.name)
      or type(current.generation) ~= "number"
      or current.generation ~= math.floor(current.generation)
      or current.generation < 0 then
    return nil, "invalid_board_phase_state"
  end
  if not phase.can_transition(current, target) then return nil, "invalid_board_phase_transition" end
  local generation = current.generation
  if INVALIDATING[target] and target ~= current.name then generation = generation + 1 end
  return {name = target, generation = generation}
end

function phase.capture(current)
  if type(current) ~= "table" or not phase.valid(current.name) then return nil end
  return {name = current.name, generation = current.generation}
end

function phase.matches(current, marker)
  return type(current) == "table" and type(marker) == "table"
      and current.name == marker.name and current.generation == marker.generation
end

function phase.application_ready(current)
  return type(current) == "table" and current.name == P.READY
end

function phase.terminal(current)
  local name = type(current) == "table" and current.name or current
  return name == P.IDENTITY_COLLISION or name == P.PURGED
end

return phase
