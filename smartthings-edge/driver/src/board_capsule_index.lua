-- Driver-global, secret-free schema-v5 index coordinator.
--
-- Every mutation is scoped to one board row. The in-process critical section
-- serializes the full read/seal/assign/readback operation. A caller may rebase
-- over global-generation drift only when the target board row and parent
-- occupancy remain unchanged. Board entries are append-only and PURGED rows are
-- terminal, so this row-scoped CAS remains restart-safe without volatile history.
local canonical = require "domain.canonical"
local stored_snapshot = require "stored_snapshot"
local board_identity = require "domain.board_identity"
local capsule_schema = require "domain.capsule_schema"
local capsule_purge_reservation = require "domain.capsule_purge_reservation"
local capsule_slot = require "domain.capsule_slot"
local capsule_terminal = require "domain.capsule_terminal"
local capsule_terminal_registry = require "domain.capsule_terminal_registry"
local uint = require "domain.uint"

local coordinator = {}
coordinator.__index = coordinator

local INSTANCES = setmetatable({}, {__mode = "k"})
local TERMINAL_REGISTRY_KEY_A = capsule_schema.INDEX_KEY .. ".terminal-registry-a"
local TERMINAL_REGISTRY_KEY_B = capsule_schema.INDEX_KEY .. ".terminal-registry-b"
local TERMINAL_REGISTRY_KEY = {
  A = TERMINAL_REGISTRY_KEY_A,
  B = TERMINAL_REGISTRY_KEY_B,
}
local PURGE_RESERVATION_KEY_A = capsule_schema.INDEX_KEY .. ".purge-reservation-a"
local PURGE_RESERVATION_KEY_B = capsule_schema.INDEX_KEY .. ".purge-reservation-b"
local PURGE_RESERVATION_KEY = {
  A = PURGE_RESERVATION_KEY_A,
  B = PURGE_RESERVATION_KEY_B,
}
local PURGE_RESERVATION_KEY_PREFIX =
  capsule_schema.INDEX_KEY .. ".purge-reservation-board."

local function scoped_purge_reservation_key(board_id, slot_id)
  if not board_identity.valid(board_id) or (slot_id ~= "A" and slot_id ~= "B") then
    return nil
  end
  return PURGE_RESERVATION_KEY_PREFIX .. board_id .. "." .. string.lower(slot_id)
end

local safe_snapshot = canonical.safe_snapshot
local exact_equal = canonical.exact_equal

local function valid_index(value)
  local ok, valid = pcall(capsule_schema.validate_index, value)
  return ok and valid == true
end

local function valid_entry(board_id, entry)
  local ok, sealed = pcall(capsule_schema.index_genesis, {
    [board_id] = entry,
  })
  return ok and type(sealed) == "table"
end

local function datastore_value(self)
  local ok, value = pcall(function()
    return self._datastore[capsule_schema.INDEX_KEY]
  end)
  if not ok then return nil, "index_read_failed" end
  return stored_snapshot.snapshot(self._datastore, value)
end

local function datastore_terminal_registry(self, slot_id)
  local key = TERMINAL_REGISTRY_KEY[slot_id]
  if not key then return nil, "terminal_registry_slot_invalid" end
  local ok, value = pcall(function()
    return self._datastore[key]
  end)
  if not ok then return nil, "terminal_witness_read_failed" end
  return stored_snapshot.snapshot(self._datastore, value)
end

local function datastore_purge_reservation(self, board_id, slot_id)
  local key = scoped_purge_reservation_key(board_id, slot_id)
  if not key then return nil, "purge_reservation_slot_invalid" end
  local ok, value = pcall(function()
    return self._datastore[key]
  end)
  if not ok then return nil, "purge_reservation_read_failed" end
  return stored_snapshot.snapshot(self._datastore, value)
end

local function datastore_legacy_purge_reservation(self, slot_id)
  local key = PURGE_RESERVATION_KEY[slot_id]
  if not key then return nil, "purge_reservation_slot_invalid" end
  local ok, value = pcall(function()
    return self._datastore[key]
  end)
  if not ok then return nil, "purge_reservation_read_failed" end
  return stored_snapshot.snapshot(self._datastore, value)
end

local function observe_terminal_registry_slot(self, slot_id)
  local stored, read_err = datastore_terminal_registry(self, slot_id)
  if read_err then return nil, read_err end
  if stored == nil then return {status = "ABSENT", slot_id = slot_id} end
  local valid = capsule_terminal_registry.validate(stored)
  if not valid then return {status = "INVALID", slot_id = slot_id} end
  return {status = "VALID", slot_id = slot_id, value = valid}
end

local function read_terminal_registry_state(self)
  local first, first_err = observe_terminal_registry_slot(self, "A")
  if not first then return nil, first_err end
  local second, second_err = observe_terminal_registry_slot(self, "B")
  if not second then return nil, second_err end
  local valid = {}
  for _, observation in ipairs({first, second}) do
    if observation.status == "VALID" then valid[#valid + 1] = observation end
  end
  if #valid == 0 then
    if first.status == "ABSENT" and second.status == "ABSENT" then
      return {A = first, B = second}
    end
    return nil, "terminal_registry_invalid"
  end
  local selected = valid[1]
  if #valid == 2 then
    if exact_equal(first.value, second.value) then
      selected = first
    else
      local relation = uint.compare(first.value.generation, second.value.generation)
      if relation == 0 then return nil, "terminal_registry_rollback_detected" end
      local predecessor = relation < 0 and first or second
      local successor = relation < 0 and second or first
      if capsule_terminal_registry.validate_adjacency(
          predecessor.value, successor.value) ~= true then
        return nil, "terminal_registry_rollback_detected"
      end
      selected = successor
    end
  end
  return {A = first, B = second, selected = selected}
end

local function read_terminal_registry(self)
  local state, state_err = read_terminal_registry_state(self)
  if not state then return nil, state_err end
  return state.selected and safe_snapshot(state.selected.value) or nil,
      nil, state.selected and state.selected.slot_id or nil
end

local function observe_purge_reservation_slot(self, board_id, slot_id)
  local stored, read_err = datastore_purge_reservation(self, board_id, slot_id)
  if read_err then return nil, read_err end
  if stored == nil then return {status = "ABSENT", slot_id = slot_id} end
  local valid = capsule_purge_reservation.validate(stored)
  if not valid or valid.board_id ~= board_id then
    return {status = "INVALID", slot_id = slot_id, raw = stored}
  end
  return {status = "VALID", slot_id = slot_id, value = valid}
end

local function select_reservation_pair(first, second, adjacency_validator)
  local valid = {}
  for _, observation in ipairs({first, second}) do
    if observation.status == "VALID" then valid[#valid + 1] = observation end
  end
  if #valid == 0 then
    if first.status == "ABSENT" and second.status == "ABSENT" then
      return {A = first, B = second}
    end
    return nil, "purge_reservation_invalid"
  end
  local selected = valid[1]
  if #valid == 2 then
    if exact_equal(first.value, second.value) then
      selected = first
    else
      local relation = uint.compare(first.value.generation, second.value.generation)
      if relation == 0 then return nil, "purge_reservation_rollback_detected" end
      local predecessor = relation < 0 and first or second
      local successor = relation < 0 and second or first
      if (adjacency_validator or capsule_purge_reservation.validate_adjacency)(
          predecessor.value, successor.value) ~= true then
        return nil, "purge_reservation_rollback_detected"
      end
      selected = successor
    end
  end
  return {A = first, B = second, selected = selected}
end

local function read_scoped_purge_reservation_state(self, board_id)
  local first, first_err = observe_purge_reservation_slot(
    self, board_id, "A")
  if not first then return nil, first_err end
  local second, second_err = observe_purge_reservation_slot(
    self, board_id, "B")
  if not second then return nil, second_err end
  return select_reservation_pair(
    first, second, capsule_purge_reservation.validate_scoped_adjacency)
end

local function observe_legacy_purge_reservation_slot(self, slot_id)
  local stored, read_err = datastore_legacy_purge_reservation(self, slot_id)
  if read_err then return nil, read_err end
  if stored == nil then return {status = "ABSENT", slot_id = slot_id} end
  local valid = capsule_purge_reservation.validate(stored)
  if not valid then
    return {status = "INVALID", slot_id = slot_id, raw = stored}
  end
  return {status = "VALID", slot_id = slot_id, value = valid}
end

local function legacy_fault_affects(first, second, board_id)
  local identified = false
  for _, observation in ipairs({first, second}) do
    local value = observation.value or observation.raw
    local candidate = type(value) == "table" and value.board_id or nil
    if board_identity.valid(candidate) then
      identified = true
      if candidate == board_id then return true end
    elseif observation.status == "INVALID" then
      return true
    end
  end
  return not identified
end

local function read_legacy_purge_reservation(self, board_id, parent_id)
  local first, first_err = observe_legacy_purge_reservation_slot(self, "A")
  if not first then return nil, first_err end
  local second, second_err = observe_legacy_purge_reservation_slot(self, "B")
  if not second then return nil, second_err end
  local state, state_err = select_reservation_pair(first, second)
  if not state then
    if legacy_fault_affects(first, second, board_id) then return nil, state_err end
    return nil
  end
  if not state.selected then return nil end
  local selected = state.selected.value
  if selected.board_id ~= board_id then return nil end
  if selected.parent_id ~= parent_id then
    return nil, "purge_reservation_binding_invalid"
  end
  return safe_snapshot(selected), nil, "LEGACY_" .. state.selected.slot_id
end

local function read_purge_reservation(self, board_id, parent_id)
  if not board_identity.valid(board_id)
      or not capsule_schema.valid_parent_id(parent_id) then
    return nil, "purge_reservation_binding_invalid"
  end
  local state, state_err = read_scoped_purge_reservation_state(
    self, board_id)
  if not state then return nil, state_err end
  if state.selected then
    if state.selected.value.parent_id ~= parent_id then return nil end
    return safe_snapshot(state.selected.value), nil, state.selected.slot_id
  end
  return read_legacy_purge_reservation(self, board_id, parent_id)
end

local function persist_purge_reservation(
    self, board_id, parent_id, value, previous_slot)
  local target_slot = previous_slot == "A" and "B" or "A"
  local persisted = safe_snapshot(value)
  local key = scoped_purge_reservation_key(board_id, target_slot)
  if not persisted or not key or persisted.board_id ~= board_id
      or persisted.parent_id ~= parent_id then
    return nil, "purge_reservation_write_failed"
  end
  local assigned = pcall(function()
    self._datastore[key] = assert(safe_snapshot(persisted))
  end)
  if not assigned then return nil, "purge_reservation_write_failed" end
  local actual, actual_err, actual_slot = read_purge_reservation(
    self, board_id, parent_id)
  if actual_err or not actual or actual_slot ~= target_slot
      or not exact_equal(actual, persisted) then
    return nil, "purge_reservation_readback_mismatch"
  end
  return actual
end

local function read_terminal_witness(self, board_id, parent_id)
  local terminal_registry, registry_err = read_terminal_registry(self)
  if registry_err then return nil, registry_err end
  if not terminal_registry then return nil end
  local entry = terminal_registry.entries[board_id]
  if entry then
    if entry.parent_id ~= parent_id then return nil, "terminal_board_reserved" end
    return safe_snapshot(entry)
  end
  for other_board_id, other in pairs(terminal_registry.entries) do
    if other_board_id ~= board_id and other.parent_id == parent_id then
      return nil, "terminal_parent_reserved"
    end
  end
  return nil
end

local function read_stable_index(self)
  local stored, read_err = datastore_value(self)
  if read_err then return nil, read_err end
  if stored == nil then return nil end
  -- datastore_value already detached the SDK proxy with a bounded snapshot.
  -- Keep a fresh read and schema check, but use this owned copy directly.
  if not valid_index(stored) then return nil, "index_invalid" end
  return stored
end

local function foreign_entries_unchanged(previous, candidate, board_id)
  for foreign_board_id, previous_entry in pairs(previous.entries) do
    if foreign_board_id ~= board_id
        and not exact_equal(previous_entry, candidate.entries[foreign_board_id]) then
      return false
    end
  end
  for foreign_board_id in pairs(candidate.entries) do
    if foreign_board_id ~= board_id and previous.entries[foreign_board_id] == nil then
      return false
    end
  end
  return true
end

local function scoped_anchor_allows(anchor, current)
  if not capsule_slot.validate_anchor(anchor) then return false end
  if capsule_slot.anchor_matches(anchor, current) then return true end
  if current == nil or not valid_index(current) then return false end
  if anchor.state == capsule_slot.ABSENT then return true end
  return uint.compare(current.generation, anchor.generation) > 0
end

local function parent_is_unchanged(current, board_id, parent_id)
  if not current then return true end
  for foreign_board_id, entry in pairs(current.entries) do
    if foreign_board_id ~= board_id and entry.parent_id == parent_id then
      return false
    end
  end
  return true
end

local function candidate_follows_expected(candidate, expected)
  if expected == nil then
    return candidate.capsule_generation == "0" and candidate.state ~= "PURGED"
  end
  if expected.state == "PURGED" then return false end
  if expected.state == "QUARANTINED"
      and candidate.state ~= "QUARANTINED" and candidate.state ~= "PURGED" then
    return false
  end
  return candidate.parent_id == expected.parent_id
      and candidate.capsule_generation == uint.increment(expected.capsule_generation)
end

local function entry_count(entries)
  local count = 0
  for _ in pairs(entries) do count = count + 1 end
  return count
end

local function generation_after(value, count)
  local generation = value
  for _ = 1, count do
    generation = uint.increment(generation)
    if not uint.valid(generation, 20) then return nil end
  end
  return generation
end

local function reservation_position_allows(
    held, board_id, parent_id, current, purge_phase)
  if held.state ~= capsule_purge_reservation.STATE.HELD then
    return purge_phase == nil, purge_phase and "purge_reservation_required" or nil
  end
  if held.board_id ~= board_id or held.parent_id ~= parent_id then
    return nil, "index_purge_reserved"
  end
  if purge_phase ~= "STOPPING" and purge_phase ~= "PURGED" then
    return nil, "index_purge_reserved"
  end
  if not current or not valid_index(current) then
    return nil, "purge_reservation_index_changed"
  end
  if held.start_lifecycle_state == "ACTIVE" and purge_phase == "STOPPING" then
    if capsule_purge_reservation.matches_start(
        held, board_id, parent_id, current) then return true end
    return nil, "purge_reservation_index_changed"
  end
  if purge_phase ~= "PURGED" then
    return nil, "purge_reservation_phase_invalid"
  end
  if held.start_lifecycle_state == "STOPPING" then
    if capsule_purge_reservation.matches_start(
        held, board_id, parent_id, current) then return true end
    return nil, "purge_reservation_index_changed"
  end
  if capsule_purge_reservation.matches_advanced_row(
      held, board_id, parent_id, current, 1, false) then
    return true
  end
  return nil, "purge_reservation_index_changed"
end

local function reservation_allows_write(
    self, board_id, parent_id, current, purge_phase)
  local current_reservation, reservation_err = read_purge_reservation(
    self, board_id, parent_id)
  if reservation_err then return nil, reservation_err end
  if not current_reservation then
    if purge_phase ~= nil then return nil, "purge_reservation_required" end
    return true
  end
  return reservation_position_allows(
    current_reservation, board_id, parent_id, current, purge_phase)
end

local function write_scoped(
    self, board_id, parent_id, candidate, anchor, expected_entry, purge_phase)
  if not capsule_schema.valid_parent_id(parent_id)
      or not capsule_slot.validate_anchor(anchor) then
    return nil, "index_binding_invalid"
  end
  local stable_candidate = safe_snapshot(candidate)
  local stable_expected = expected_entry and safe_snapshot(expected_entry) or nil
  if not stable_candidate or stable_candidate.board_id ~= board_id
      or stable_candidate.parent_id ~= parent_id
      or not valid_entry(board_id, stable_candidate)
      or (expected_entry ~= nil and not stable_expected) then
    return nil, "index_entry_invalid"
  end
  local terminal_registry, registry_err = read_terminal_registry(self)
  if registry_err then return nil, registry_err end
  if terminal_registry then
    if terminal_registry.entries[board_id] then
      return nil, "index_entry_terminal_latched"
    end
    for _, terminal_entry in pairs(terminal_registry.entries) do
      if terminal_entry.parent_id == parent_id then
        return nil, "index_parent_terminal_latched"
      end
    end
  end

  local current, current_err = read_stable_index(self)
  if current_err then return nil, current_err end
  local reservation_ok, reservation_err = reservation_allows_write(
    self, board_id, parent_id, current, purge_phase)
  if not reservation_ok then return nil, reservation_err end
  if not scoped_anchor_allows(anchor, current) then
    return nil, "index_lineage_changed"
  end
  local current_entry = current and current.entries[board_id] or nil
  if not exact_equal(current_entry, stable_expected) then
    return nil, "index_board_scope_changed"
  end
  if not parent_is_unchanged(current, board_id, parent_id) then
    return nil, "index_parent_scope_changed"
  end
  if not candidate_follows_expected(stable_candidate, stable_expected) then
    return nil, "index_entry_not_adjacent"
  end
  if current then
    if not uint.valid(uint.increment(current.generation), 20) then
      return nil, "index_generation_exhausted"
    end
    if current_entry == nil and entry_count(current.entries) >= 256 then
      return nil, "index_capacity_exhausted"
    end
  end

  local entries = current and safe_snapshot(current.entries) or {}
  if not entries then return nil, "index_write_failed" end
  entries[board_id] = stable_candidate
  local next_index
  if current then
    next_index = capsule_schema.index_successor(current, entries)
  else
    next_index = capsule_schema.index_genesis(entries)
  end
  if type(next_index) ~= "table"
      or (current and not foreign_entries_unchanged(current, next_index, board_id)) then
    return nil, "index_write_failed"
  end

  local persisted = safe_snapshot(next_index)
  if not persisted then return nil, "index_write_failed" end
  local assigned = pcall(function()
    self._datastore[capsule_schema.INDEX_KEY] = assert(safe_snapshot(persisted))
  end)
  if not assigned then return nil, "index_write_failed" end

  -- This must be a fresh datastore access, not a clone of `persisted`.
  local actual, actual_err = datastore_value(self)
  if actual_err then return nil, actual_err end
  actual = safe_snapshot(actual)
  if not actual or not valid_index(actual) or not exact_equal(actual, persisted) then
    return nil, "index_write_readback_mismatch"
  end
  return actual
end

function coordinator.new(driver)
  if type(driver) ~= "table" or type(driver.datastore) ~= "table" then
    return nil, "index_datastore_unavailable"
  end
  if INSTANCES[driver.datastore] then return INSTANCES[driver.datastore] end
  local instance = setmetatable({
    _datastore = driver.datastore,
    _busy = false,
  }, coordinator)
  INSTANCES[driver.datastore] = instance
  return instance
end

-- SDK removal can outlive a missed/interrupted removed callback. Preserve the
-- old index exactly, including incomplete cleanup, but never bind a new SDK
-- device to it. An absent prior device permits an empty parent scope, not
-- reuse of any credential; admission still needs a verified physical claim.
function coordinator.for_parent(driver, parent)
  local shared, err = coordinator.new(driver)
  if not shared then return nil, err end
  local board_id = board_identity.from_parent(parent)
  if not board_id or not capsule_schema.valid_parent_id(parent.id) then return nil, "index_binding_invalid" end
  local mode = parent:get_field("uwb_capsule_scope")
  if mode ~= nil and mode ~= "parent" then return nil, "index_binding_invalid" end
  if mode == nil then
    local index, read_err = shared:read_index()
    if read_err then return nil, read_err end
    local row = index and index.entries[board_id]
    if not row or row.parent_id == parent.id then return shared, nil, false end
    if type(driver.get_devices) ~= "function" then return nil, "parent_inventory_unavailable" end
    local inventory = driver:get_devices()
    if type(inventory) ~= "table" then return nil, "parent_inventory_unavailable" end
    for _, other in ipairs(inventory) do
      if other.id ~= parent.id and board_identity.from_parent(other) == board_id then
        return nil, "board_parent_already_present"
      end
    end
    parent:set_field("uwb_capsule_scope", "parent", {persist = true})
    if parent:get_field("uwb_capsule_scope") ~= "parent" then return nil, "index_write_readback_mismatch" end
  end
  shared._scopes = shared._scopes or setmetatable({}, {__mode = "v"})
  if not shared._scopes[parent.id] then
    local prefix = "uwb.enrollment." .. parent.id .. "."
    local values = setmetatable({}, {
      __index = function(_, key)
        if key == "get_serializable" then return driver.datastore.get_serializable end
        return driver.datastore[prefix .. key]
      end,
      __newindex = function(_, key, value) driver.datastore[prefix .. key] = value end,
    })
    shared._scopes[parent.id] = assert(coordinator.new({datastore = values}))
  end
  return shared._scopes[parent.id], nil, true
end

function coordinator:read_index()
  return read_stable_index(self)
end

function coordinator:snapshot_stored(value)
  return stored_snapshot.snapshot(self._datastore, value)
end

function coordinator:plain_stored(value)
  return stored_snapshot.plain(self._datastore, value)
end

function coordinator:read_terminal_witness(board_id, parent_id)
  return read_terminal_witness(self, board_id, parent_id)
end

function coordinator:read_terminal_registry()
  return read_terminal_registry(self)
end

function coordinator:read_purge_reservation(board_id, parent_id)
  return read_purge_reservation(self, board_id, parent_id)
end

local function acquire_purge_reservation(
    self, board_id, parent_id, expected_index, lifecycle_state)
  local expected = safe_snapshot(expected_index)
  if not expected or not valid_index(expected)
      or (lifecycle_state ~= "ACTIVE" and lifecycle_state ~= "STOPPING") then
    return nil, "purge_reservation_precondition_invalid"
  end
  local current, current_err = read_stable_index(self)
  if current_err or not current then
    return nil, current_err or "purge_reservation_index_absent"
  end
  local existing, existing_err, existing_slot = read_purge_reservation(
    self, board_id, parent_id)
  if existing_err then return nil, existing_err end
  if existing and existing.state == capsule_purge_reservation.STATE.HELD then
    if existing.board_id ~= board_id or existing.parent_id ~= parent_id then
      return nil, "purge_reservation_busy"
    end
    local phase = lifecycle_state == "ACTIVE" and "STOPPING" or "PURGED"
    local allowed, allowed_err = reservation_position_allows(
      existing, board_id, parent_id, current, phase)
    if not allowed then return nil, allowed_err end
    if type(existing_slot) == "string"
        and string.sub(existing_slot, 1, 7) == "LEGACY_" then
      local migrated, migrate_err = persist_purge_reservation(
        self, board_id, parent_id, existing, existing_slot)
      if not migrated then return nil, migrate_err end
      return migrated
    end
    return existing
  end
  if not exact_equal(current.entries[board_id], expected.entries[board_id])
      or not parent_is_unchanged(current, board_id, parent_id) then
    return nil, "purge_reservation_index_changed"
  end
  local required = lifecycle_state == "ACTIVE" and 2 or 1
  if not generation_after(current.generation, required) then
    return nil, "index_generation_exhausted"
  end
  local next_reservation, next_err = capsule_purge_reservation.acquire(
    existing, board_id, parent_id, lifecycle_state, current)
  if not next_reservation then return nil, next_err end
  return persist_purge_reservation(
    self, board_id, parent_id, next_reservation, existing_slot)
end

function coordinator:acquire_purge_reservation(
    board_id, parent_id, expected_index, lifecycle_state)
  if self._busy then return nil, "index_write_busy" end
  self._busy = true
  local ok, value, err = pcall(
    acquire_purge_reservation, self, board_id, parent_id,
    expected_index, lifecycle_state)
  self._busy = false
  if not ok then return nil, "purge_reservation_write_failed" end
  return value, err
end

function coordinator:authorize_capsule_stage(
    board_id, parent_id, current_index, purge_phase)
  local current = current_index and safe_snapshot(current_index) or nil
  if current_index ~= nil and (not current or not valid_index(current)) then
    return nil, "purge_reservation_index_invalid"
  end
  return reservation_allows_write(
    self, board_id, parent_id, current, purge_phase)
end

local function write_terminal_witness(
    self, board_id, parent_id, value, terminal_index)
  local stable = safe_snapshot(value)
  local expected_index = safe_snapshot(terminal_index)
  if not stable or not expected_index
      or not capsule_terminal.validate(stable, board_id, parent_id)
      or not capsule_terminal.matches_index(stable, expected_index) then
    return nil, "terminal_witness_invalid"
  end
  local current, current_err = read_stable_index(self)
  if current_err or not current or not exact_equal(current, expected_index) then
    return nil, current_err or "terminal_index_changed"
  end
  local terminal_registry, registry_err, registry_slot = read_terminal_registry(self)
  if registry_err then return nil, registry_err end
  if terminal_registry and terminal_registry.entries[board_id] then
    local existing = terminal_registry.entries[board_id]
    if existing.parent_id ~= parent_id
        or not exact_equal(
          capsule_terminal.entry(existing), current.entries[board_id]) then
      return nil, "terminal_registry_board_conflict"
    end
    return safe_snapshot(existing)
  end
  if terminal_registry then
    for _, existing in pairs(terminal_registry.entries) do
      if existing.parent_id == parent_id then
        return nil, "terminal_registry_parent_conflict"
      end
    end
  end

  local entries = terminal_registry and safe_snapshot(terminal_registry.entries) or {}
  if not entries then return nil, "terminal_registry_write_failed" end
  entries[board_id] = stable
  local next_registry
  if terminal_registry then
    next_registry = capsule_terminal_registry.successor(
      terminal_registry, entries)
  else
    next_registry = capsule_terminal_registry.genesis(entries)
  end
  if not next_registry then return nil, "terminal_registry_write_failed" end
  local target_slot = registry_slot == "A" and "B" or "A"
  local assigned = pcall(function()
    self._datastore[TERMINAL_REGISTRY_KEY[target_slot]] = assert(safe_snapshot(next_registry))
  end)
  if not assigned then return nil, "terminal_registry_write_failed" end
  local actual, actual_err, actual_slot = read_terminal_registry(self)
  if actual_err then return nil, "terminal_registry_readback_mismatch" end
  if not actual or actual_slot ~= target_slot
      or not exact_equal(actual, next_registry) then
    return nil, "terminal_registry_readback_mismatch"
  end
  return safe_snapshot(actual.entries[board_id])
end

function coordinator:write_terminal_witness(
    board_id, parent_id, value, terminal_index)
  if self._busy then return nil, "index_write_busy" end
  self._busy = true
  local ok, result, err = pcall(
    write_terminal_witness, self, board_id, parent_id, value, terminal_index)
  self._busy = false
  if not ok then return nil, "terminal_witness_write_failed" end
  return result, err
end

local function release_purge_reservation(
    self, board_id, parent_id, terminal_latch)
  local stable_latch = safe_snapshot(terminal_latch)
  if not stable_latch
      or not capsule_terminal.validate(stable_latch, board_id, parent_id) then
    return nil, "purge_reservation_release_invalid"
  end
  local witness, witness_err = read_terminal_witness(self, board_id, parent_id)
  if witness_err or not witness or not exact_equal(witness, stable_latch) then
    return nil, witness_err or "purge_reservation_terminal_unverified"
  end
  local existing, existing_err, existing_slot = read_purge_reservation(
    self, board_id, parent_id)
  if existing_err then return nil, existing_err end
  if not existing or existing.state == capsule_purge_reservation.STATE.RELEASED then
    return true
  end
  if existing.board_id ~= board_id or existing.parent_id ~= parent_id then
    -- This board's durable terminal registry entry proves its older release
    -- completed; never disturb a newer board's reservation.
    return true
  end
  local released, release_err = capsule_purge_reservation.release(existing)
  if not released then return nil, release_err end
  local persisted, persist_err = persist_purge_reservation(
    self, board_id, parent_id, released, existing_slot)
  if not persisted then return nil, persist_err end
  return true
end

function coordinator:release_purge_reservation(
    board_id, parent_id, terminal_latch)
  if self._busy then return nil, "index_write_busy" end
  self._busy = true
  local ok, value, err = pcall(
    release_purge_reservation, self, board_id, parent_id, terminal_latch)
  self._busy = false
  if not ok then return nil, "purge_reservation_write_failed" end
  return value, err
end

function coordinator.lineage_proves(_, anchor, current)
  local stable = current and safe_snapshot(current) or nil
  if current ~= nil and stable == nil then return false end
  return scoped_anchor_allows(anchor, stable)
end

function coordinator:write_index_for_board(
    board_id, parent_id, candidate, anchor, expected_entry, purge_phase)
  if self._busy then return nil, "index_write_busy" end
  self._busy = true
  local ok, value, err = pcall(
    write_scoped, self, board_id, parent_id, candidate, anchor,
    expected_entry, purge_phase)
  self._busy = false
  if not ok then return nil, "index_write_failed" end
  return value, err
end

coordinator.INDEX_KEY = capsule_schema.INDEX_KEY
coordinator.TERMINAL_REGISTRY_KEY_A = TERMINAL_REGISTRY_KEY_A
coordinator.TERMINAL_REGISTRY_KEY_B = TERMINAL_REGISTRY_KEY_B
coordinator.PURGE_RESERVATION_KEY_A = PURGE_RESERVATION_KEY_A
coordinator.PURGE_RESERVATION_KEY_B = PURGE_RESERVATION_KEY_B
coordinator.PURGE_RESERVATION_KEY_PREFIX = PURGE_RESERVATION_KEY_PREFIX
coordinator.purge_reservation_key = scoped_purge_reservation_key

return coordinator
