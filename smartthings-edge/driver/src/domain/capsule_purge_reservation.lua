-- Secret-free, append-only board-scoped purge reservation journal record.
--
-- Each board has its own A/B lineage. HELD fences only that exact board-parent
-- row while unrelated index generations may advance. A RELEASED successor
-- preserves lineage without making deletion authoritative.
local canonical = require "domain.canonical"
local capsule_schema = require "domain.capsule_schema"
local uint = require "domain.uint"

local reservation = {}

reservation.FORMAT = "rangelink.edge.capsule-purge-reservation"
reservation.VERSION = 1
reservation.STATE = {HELD = "HELD", RELEASED = "RELEASED"}

local exact_keys = canonical.exact_keys

local function digest(value)
  return type(value) == "string" and #value == 64
      and string.match(value, "^[0-9a-f]+$") ~= nil
end

local function valid_entry(board_id, parent_id, entry)
  if type(board_id) ~= "string" or type(entry) ~= "table"
      or getmetatable(entry) ~= nil then return false end
  local ok, index = pcall(capsule_schema.index_genesis, {[board_id] = entry})
  return ok and type(index) == "table" and entry.parent_id == parent_id
      and entry.state ~= "PURGED"
end

local function seal(unsigned)
  local stable, snapshot_err = canonical.snapshot(unsigned)
  if not stable then return nil, snapshot_err end
  if not exact_keys(stable, {
      format = true, version = true, generation = true,
      predecessor_digest = true, state = true, board_id = true,
      parent_id = true, start_lifecycle_state = true,
      start_index_generation = true, start_index_digest = true,
      start_entry = true,
    }) or stable.format ~= reservation.FORMAT
      or stable.version ~= reservation.VERSION
      or not uint.valid(stable.generation, 20)
      or not digest(stable.predecessor_digest)
      or (stable.state ~= reservation.STATE.HELD
        and stable.state ~= reservation.STATE.RELEASED)
      or not capsule_schema.valid_parent_id(stable.parent_id)
      or (stable.start_lifecycle_state ~= "ACTIVE"
        and stable.start_lifecycle_state ~= "STOPPING")
      or not uint.valid(stable.start_index_generation, 20)
      or not digest(stable.start_index_digest)
      or not valid_entry(stable.board_id, stable.parent_id, stable.start_entry)
      or (stable.generation == "0"
        and stable.predecessor_digest ~= capsule_schema.ZERO_DIGEST) then
    return nil, "purge_reservation_invalid"
  end
  local calculated, digest_err = canonical.digest(stable)
  if not calculated then return nil, digest_err end
  stable.digest = calculated
  return stable
end

function reservation.validate(value)
  local stable, snapshot_err = canonical.snapshot(value)
  if not stable then return nil, snapshot_err end
  if not exact_keys(stable, {
      format = true, version = true, generation = true,
      predecessor_digest = true, state = true, board_id = true,
      parent_id = true, start_lifecycle_state = true,
      start_index_generation = true, start_index_digest = true,
      start_entry = true, digest = true,
    }) or not digest(stable.digest) then
    return nil, "purge_reservation_invalid"
  end
  local expected = stable.digest
  stable.digest = nil
  local sealed, seal_err = seal(stable)
  if not sealed then return nil, seal_err end
  if sealed.digest ~= expected then
    return nil, "purge_reservation_digest_mismatch"
  end
  return sealed
end

local function from_index(previous, board_id, parent_id, lifecycle_state, index)
  if capsule_schema.validate_index(index) ~= true then
    return nil, "purge_reservation_index_invalid"
  end
  local entry = index.entries[board_id]
  if type(entry) ~= "table" or entry.parent_id ~= parent_id
      or entry.state == "PURGED"
      or (lifecycle_state ~= "ACTIVE" and lifecycle_state ~= "STOPPING") then
    return nil, "purge_reservation_binding_invalid"
  end
  local generation = previous and uint.increment(previous.generation) or "0"
  if not uint.valid(generation, 20) then
    return nil, "purge_reservation_generation_exhausted"
  end
  return seal({
    format = reservation.FORMAT,
    version = reservation.VERSION,
    generation = generation,
    predecessor_digest = previous and previous.digest or capsule_schema.ZERO_DIGEST,
    state = reservation.STATE.HELD,
    board_id = board_id,
    parent_id = parent_id,
    start_lifecycle_state = lifecycle_state,
    start_index_generation = index.generation,
    start_index_digest = index.digest,
    start_entry = entry,
  })
end

function reservation.acquire(previous, board_id, parent_id, lifecycle_state, index)
  local stable_previous
  if previous ~= nil then
    local previous_err
    stable_previous, previous_err = reservation.validate(previous)
    if not stable_previous then return nil, previous_err end
    if stable_previous.state ~= reservation.STATE.RELEASED then
      return nil, "purge_reservation_already_held"
    end
  end
  return from_index(
    stable_previous, board_id, parent_id, lifecycle_state, index)
end

function reservation.release(previous)
  local stable, stable_err = reservation.validate(previous)
  if not stable then return nil, stable_err end
  if stable.state ~= reservation.STATE.HELD then
    return nil, "purge_reservation_not_held"
  end
  local unsigned = canonical.snapshot(stable)
  unsigned.digest = nil
  unsigned.generation = uint.increment(stable.generation)
  if not uint.valid(unsigned.generation, 20) then
    return nil, "purge_reservation_generation_exhausted"
  end
  unsigned.predecessor_digest = stable.digest
  unsigned.state = reservation.STATE.RELEASED
  return seal(unsigned)
end

function reservation.validate_adjacency(previous, candidate)
  local stable_previous = reservation.validate(previous)
  local stable_candidate = reservation.validate(candidate)
  if not stable_previous or not stable_candidate
      or stable_candidate.generation ~= uint.increment(stable_previous.generation)
      or stable_candidate.predecessor_digest ~= stable_previous.digest then
    return false
  end
  if stable_previous.state == reservation.STATE.HELD then
    if stable_candidate.state ~= reservation.STATE.RELEASED then return false end
    for _, key in ipairs({
      "board_id", "parent_id", "start_lifecycle_state",
      "start_index_generation", "start_index_digest", "start_entry",
    }) do
      if canonical.equal(stable_previous[key], stable_candidate[key]) ~= true then
        return false
      end
    end
    return true
  end
  return stable_previous.state == reservation.STATE.RELEASED
      and stable_candidate.state == reservation.STATE.HELD
end

function reservation.validate_scoped_adjacency(previous, candidate)
  local stable_previous = reservation.validate(previous)
  local stable_candidate = reservation.validate(candidate)
  return stable_previous ~= nil and stable_candidate ~= nil
      and stable_previous.board_id == stable_candidate.board_id
      and stable_previous.parent_id == stable_candidate.parent_id
      and reservation.validate_adjacency(
        stable_previous, stable_candidate) == true
end

function reservation.matches_start(value, board_id, parent_id, index)
  local stable = reservation.validate(value)
  return stable ~= nil and stable.state == reservation.STATE.HELD
      and stable.board_id == board_id and stable.parent_id == parent_id
      and capsule_schema.validate_index(index) == true
      and canonical.equal(stable.start_entry, index.entries[board_id]) == true
end

local function generation_after(value, count)
  local generation = value
  for _ = 1, count do
    generation = uint.increment(generation)
    if not uint.valid(generation, 20) then return nil end
  end
  return generation
end

-- Validates only the reserved row. Capsule A/B adjacency separately proves the
-- digest successor; this predicate deliberately ignores unrelated global index
-- generation/digest drift.
function reservation.matches_advanced_row(
    value, board_id, parent_id, index, advances, terminal)
  local stable = reservation.validate(value)
  if not stable or stable.state ~= reservation.STATE.HELD
      or stable.board_id ~= board_id or stable.parent_id ~= parent_id
      or capsule_schema.validate_index(index) ~= true
      or type(advances) ~= "number" or advances ~= math.floor(advances)
      or advances < 0 or advances > 2 then
    return false
  end
  if advances == 0 then
    return not terminal
        and canonical.equal(stable.start_entry, index.entries[board_id]) == true
  end
  local entry = index.entries[board_id]
  if type(entry) ~= "table" or entry.board_id ~= board_id
      or entry.parent_id ~= parent_id
      or entry.capsule_generation ~= generation_after(
        stable.start_entry.capsule_generation, advances) then
    return false
  end
  if terminal then
    return entry.state == "PURGED"
        and entry.migration_phase == capsule_schema.MIGRATION_PHASE.QUARANTINED
  end
  return entry.state == stable.start_entry.state
      and entry.migration_phase == stable.start_entry.migration_phase
      and entry.state ~= "PURGED"
end

return reservation
