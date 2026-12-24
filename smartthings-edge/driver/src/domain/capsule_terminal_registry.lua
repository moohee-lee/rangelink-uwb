local canonical = require "domain.canonical"
local capsule_schema = require "domain.capsule_schema"
local capsule_terminal = require "domain.capsule_terminal"
local uint = require "domain.uint"

local registry = {}

registry.FORMAT = "rangelink.edge.capsule-terminal-registry"
registry.VERSION = 1

local exact_keys = canonical.exact_keys

local function digest(value)
  return type(value) == "string" and #value == 64
      and string.match(value, "^[0-9a-f]+$") ~= nil
end

local function validate_entries(entries)
  if type(entries) ~= "table" or getmetatable(entries) ~= nil then return false end
  local count = 0
  local parents = {}
  for board_id, value in pairs(entries) do
    count = count + 1
    local latch = capsule_terminal.validate(value)
    if count > 256 or not latch or latch.board_id ~= board_id
        or parents[latch.parent_id] then return false end
    parents[latch.parent_id] = board_id
  end
  return true
end

local function seal(unsigned)
  local stable, snapshot_err = canonical.snapshot(unsigned)
  if not stable then return nil, snapshot_err end
  if not exact_keys(stable, {
      format = true, version = true, generation = true,
      predecessor_digest = true, entries = true,
    }) or stable.format ~= registry.FORMAT or stable.version ~= registry.VERSION
      or not uint.valid(stable.generation, 20)
      or not digest(stable.predecessor_digest)
      or not validate_entries(stable.entries)
      or (stable.generation == "0"
        and stable.predecessor_digest ~= capsule_schema.ZERO_DIGEST) then
    return nil, "terminal_registry_invalid"
  end
  local calculated, digest_err = canonical.digest(stable)
  if not calculated then return nil, digest_err end
  stable.digest = calculated
  return stable
end

function registry.validate(value)
  local stable, snapshot_err = canonical.snapshot(value)
  if not stable then return nil, snapshot_err end
  if not exact_keys(stable, {
      format = true, version = true, generation = true,
      predecessor_digest = true, entries = true, digest = true,
    }) or not digest(stable.digest) then return nil, "terminal_registry_invalid" end
  local expected = stable.digest
  stable.digest = nil
  local sealed, seal_err = seal(stable)
  if not sealed then return nil, seal_err end
  if sealed.digest ~= expected then return nil, "terminal_registry_digest_mismatch" end
  return sealed
end

function registry.genesis(entries)
  return seal({
    format = registry.FORMAT,
    version = registry.VERSION,
    generation = "0",
    predecessor_digest = capsule_schema.ZERO_DIGEST,
    entries = entries or {},
  })
end

function registry.successor(previous, entries)
  local stable, stable_err = registry.validate(previous)
  if not stable then return nil, stable_err end
  local candidate, candidate_err = seal({
    format = registry.FORMAT,
    version = registry.VERSION,
    generation = uint.increment(stable.generation),
    predecessor_digest = stable.digest,
    entries = entries,
  })
  if not candidate then return nil, candidate_err end
  for board_id, entry in pairs(stable.entries) do
    if canonical.equal(entry, candidate.entries[board_id]) ~= true then
      return nil, "terminal_registry_entry_changed"
    end
  end
  return candidate
end

function registry.validate_adjacency(previous, candidate)
  local stable_previous = registry.validate(previous)
  local stable_candidate = registry.validate(candidate)
  if not stable_previous or not stable_candidate
      or stable_candidate.generation ~= uint.increment(stable_previous.generation)
      or stable_candidate.predecessor_digest ~= stable_previous.digest then
    return false
  end
  for board_id, entry in pairs(stable_previous.entries) do
    if canonical.equal(entry, stable_candidate.entries[board_id]) ~= true then
      return false
    end
  end
  return true
end

return registry
