local canonical = require "domain.canonical"
local board_identity = require "domain.board_identity"
local capsule_schema = require "domain.capsule_schema"
local uint = require "domain.uint"

local terminal = {}

terminal.FORMAT = "rangelink.edge.capsule-terminal"
terminal.VERSION = 1
terminal.STATE = "PURGED"

local exact_keys = canonical.exact_keys

local function digest(value)
  return type(value) == "string" and #value == 64
      and string.match(value, "^[0-9a-f]+$") ~= nil
end

local function unsigned_digest(value)
  local unsigned, snapshot_err = canonical.snapshot(value)
  if not unsigned then return nil, snapshot_err end
  unsigned.latch_digest = nil
  return canonical.digest(unsigned)
end

function terminal.make(index, board_id)
  local valid, valid_err = capsule_schema.validate_index(index)
  if valid ~= true then return nil, valid_err or "terminal_index_invalid" end
  local entry = index.entries[board_id]
  if type(entry) ~= "table" or entry.state ~= terminal.STATE
      or entry.migration_phase ~= capsule_schema.MIGRATION_PHASE.QUARANTINED then
    return nil, "terminal_index_entry_invalid"
  end
  local value = {
    format = terminal.FORMAT,
    version = terminal.VERSION,
    state = terminal.STATE,
    board_id = board_id,
    parent_id = entry.parent_id,
    capsule_generation = entry.capsule_generation,
    capsule_digest = entry.capsule_digest,
    migration_phase = entry.migration_phase,
    index_generation = index.generation,
    index_digest = index.digest,
  }
  local latch_digest, digest_err = canonical.digest(value)
  if not latch_digest then return nil, digest_err end
  value.latch_digest = latch_digest
  return value
end

function terminal.validate(value, expected_board_id, expected_parent_id)
  local stable, snapshot_err = canonical.snapshot(value)
  if not stable then return nil, snapshot_err end
  local allowed = {
    format = true, version = true, state = true, board_id = true,
    parent_id = true, capsule_generation = true, capsule_digest = true,
    migration_phase = true, index_generation = true, index_digest = true,
    latch_digest = true,
  }
  if not exact_keys(stable, allowed) or stable.format ~= terminal.FORMAT
      or stable.version ~= terminal.VERSION or stable.state ~= terminal.STATE
      or (expected_board_id and stable.board_id ~= expected_board_id)
      or (expected_parent_id and stable.parent_id ~= expected_parent_id)
      or not board_identity.valid(stable.board_id)
      or not capsule_schema.valid_parent_id(stable.parent_id)
      or not uint.valid(stable.capsule_generation, 20)
      or not uint.valid(stable.index_generation, 20)
      or not digest(stable.capsule_digest) or not digest(stable.index_digest)
      or not digest(stable.latch_digest)
      or stable.migration_phase ~= capsule_schema.MIGRATION_PHASE.QUARANTINED then
    return nil, "terminal_latch_invalid"
  end
  local calculated, digest_err = unsigned_digest(stable)
  if not calculated then return nil, digest_err end
  if calculated ~= stable.latch_digest then
    return nil, "terminal_latch_digest_mismatch"
  end
  return stable
end

function terminal.entry(value)
  local stable = terminal.validate(value)
  if not stable then return nil end
  return {
    board_id = stable.board_id,
    parent_id = stable.parent_id,
    capsule_generation = stable.capsule_generation,
    capsule_digest = stable.capsule_digest,
    state = terminal.STATE,
    migration_phase = stable.migration_phase,
  }
end

function terminal.matches_index_row(value, index)
  local stable = terminal.validate(value)
  if not stable or capsule_schema.validate_index(index) ~= true then return false end
  local entry = terminal.entry(stable)
  return canonical.equal(index.entries[stable.board_id], entry) == true
end

function terminal.matches_index(value, index)
  local stable = terminal.validate(value)
  return stable ~= nil and terminal.matches_index_row(stable, index)
      and uint.compare(index.generation, stable.index_generation) >= 0
end

return terminal
