-- Parent-bound A/B durable backend for schema-v5 capsules.
--
-- Slot A retains the original field name for forward compatibility. Slot B is
-- a distinct persistent Device field. Each field contains an exact slot wrapper;
-- an unwrapped legacy value is never guessed into authority.
local board_identity = require "domain.board_identity"
local canonical = require "domain.canonical"
local capsule_schema = require "domain.capsule_schema"
local capsule_proof_context = require "domain.capsule_proof_context"
local capsule_purge_reservation = require "domain.capsule_purge_reservation"
local capsule_slot = require "domain.capsule_slot"
local capsule_terminal = require "domain.capsule_terminal"
local uint = require "domain.uint"

local backend = {}
backend.__index = backend
-- read_slots transfers fresh bounded snapshots; neither the backend nor SDK
-- retains them. Consumers may return the capsule without another deep copy.
backend.owned_slot_snapshots = true
local MUTATION_LOCKS = setmetatable({}, {__mode = "v"})

local SLOT_FIELD = {
  A = capsule_schema.CAPSULE_FIELD,
  B = capsule_schema.CAPSULE_FIELD .. "_b",
}
local TERMINAL_FIELD = capsule_schema.CAPSULE_FIELD .. "_terminal"

local safe_snapshot = canonical.safe_snapshot
local exact_equal = canonical.exact_equal

local function bound_parent_id(self, parent_id)
  return capsule_schema.valid_parent_id(parent_id) and parent_id == self._parent_id
end

local function field_for(slot_id)
  return SLOT_FIELD[slot_id]
end

local function read_raw_field(self, slot_id, validate_next)
  local field = field_for(slot_id)
  if not field then return nil, "slot_id_invalid" end
  local ok, value = pcall(self._parent.get_field, self._parent, field)
  if not ok then return nil, "slot_read_failed" end
  -- The slot validator immediately takes a bounded owned snapshot. Unwrap the
  -- trusted SDK proxy here without making the same full copy twice. Mutation
  -- and readback callers still require their independent snapshot below.
  if validate_next and type(self._index.plain_stored) == "function" then
    return self._index:plain_stored(value)
  end
  return self._index:snapshot_stored(value)
end

local function read_raw_terminal(self)
  local ok, value = pcall(
    self._parent.get_field, self._parent, TERMINAL_FIELD)
  if not ok then return nil, "terminal_latch_read_failed" end
  return self._index:snapshot_stored(value)
end

local function observe_parent_terminal(self)
  local raw, read_err = read_raw_terminal(self)
  if read_err then return nil, read_err end
  if raw == nil then return {status = "ABSENT"} end
  local value, latch_err = capsule_terminal.validate(
    raw, self._board_id, self._parent_id)
  if not value then return {status = "INVALID", reason = latch_err} end
  return {status = "VALID", value = value}
end

local function read_terminal_witness_delegated(self)
  local ok, value, err = pcall(
    self._index.read_terminal_witness, self._index,
    self._board_id, self._parent_id)
  if not ok then return nil, "terminal_witness_read_failed" end
  if err == "terminal_witness_invalid" or err == "terminal_registry_invalid"
      or err == "terminal_registry_digest_mismatch" then
    return {status = "INVALID"}
  end
  if err == "terminal_registry_rollback_detected" then
    return {status = "ROLLBACK_DETECTED", reason = err}
  end
  if err == "terminal_witness_incomplete" then
    return {status = "INCOMPLETE"}
  end
  if err == "terminal_parent_reserved" or err == "terminal_board_reserved" then
    return {status = "RESERVED", reason = err}
  end
  if err ~= nil then return nil, err end
  if value == nil then return {status = "ABSENT"} end
  local stable = capsule_terminal.validate(
    value, self._board_id, self._parent_id)
  if not stable then return {status = "INVALID"} end
  return {status = "VALID", value = stable}
end

local function observe_terminal(self)
  local parent_latch, parent_err = observe_parent_terminal(self)
  if not parent_latch then return nil, parent_err end
  local witness, witness_err = read_terminal_witness_delegated(self)
  if not witness then return nil, witness_err end
  if parent_latch.status == "ABSENT" and witness.status == "ABSENT" then
    return {status = "ABSENT"}
  end
  if witness.status == "RESERVED" then
    return {status = "RESERVED", reason = witness.reason}
  end
  if witness.status == "ROLLBACK_DETECTED" then
    return {status = "ROLLBACK_DETECTED", reason = witness.reason}
  end
  if witness.status == "INCOMPLETE" then
    return {
      status = "INCOMPLETE",
      value = parent_latch.status == "VALID" and parent_latch.value or nil,
      parent_status = parent_latch.status,
      witness_status = witness.status,
    }
  end
  if parent_latch.status == "VALID" and witness.status == "VALID"
      and exact_equal(parent_latch.value, witness.value) then
    return {status = "VALID", value = parent_latch.value}
  end
  if parent_latch.status == "VALID" and witness.status == "ABSENT" then
    return {status = "INCOMPLETE", value = parent_latch.value,
      missing = "witness", parent_status = parent_latch.status,
      witness_status = witness.status}
  end
  if parent_latch.status == "ABSENT" and witness.status == "VALID" then
    return {status = "INCOMPLETE", value = witness.value,
      missing = "parent", parent_status = parent_latch.status,
      witness_status = witness.status, witness_value = witness.value}
  end
  return {
    status = "INVALID",
    parent_status = parent_latch.status,
    witness_status = witness.status,
    witness_value = witness.status == "VALID" and witness.value or nil,
  }
end

local function observe_slot(self, slot_id)
  local raw, read_err = read_raw_field(self, slot_id, true)
  if read_err then return nil, read_err end
  if raw == nil then return {status = "ABSENT", slot_id = slot_id} end
  local wrapper, wrapper_err = capsule_slot.validate(
    raw, self._board_id, self._parent_id, slot_id)
  if not wrapper then
    return {status = "INVALID", slot_id = slot_id, reason = wrapper_err}
  end
  local wrapper_digest, digest_err = capsule_slot.digest(wrapper)
  if not wrapper_digest then
    return {status = "INVALID", slot_id = slot_id, reason = digest_err}
  end
  return {
    status = "VALID",
    slot_id = slot_id,
    wrapper = wrapper,
    wrapper_digest = wrapper_digest,
  }
end

local function read_index_delegated(self)
  local ok, value, err = pcall(self._index.read_index, self._index)
  if not ok then return nil, "index_read_failed" end
  if err ~= nil then return nil, err end
  if value == nil then return nil end
  local stable = safe_snapshot(value)
  if not stable then return nil, "index_invalid" end
  local valid, valid_err = capsule_schema.validate_index(stable)
  if valid ~= true then return nil, valid_err or "index_invalid" end
  return stable
end

local function parent_available(index, board_id, parent_id)
  if not index then return true end
  for other_board_id, entry in pairs(index.entries) do
    if other_board_id ~= board_id and entry.parent_id == parent_id then return false end
  end
  return true
end

local function exact_slot_precondition(value)
  if type(value) ~= "table" or getmetatable(value) ~= nil then return false end
  if value.state == "ABSENT" then
    for key in pairs(value) do if key ~= "state" then return false end end
    return true
  end
  if value.state ~= "PRESENT" or type(value.digest) ~= "string" then return false end
  for key in pairs(value) do
    if key ~= "state" and key ~= "digest" then return false end
  end
  return #value.digest == 64 and string.match(value.digest, "^[0-9a-f]+$") ~= nil
end

local function observation_matches(observation, expected)
  if expected.state == "ABSENT" then return observation.status == "ABSENT" end
  return observation.status == "VALID" and observation.wrapper_digest == expected.digest
end

local function authority_matches(observation, authority, entry)
  return type(authority) == "table" and observation.status == "VALID"
      and observation.slot_id == authority.slot_id
      and observation.wrapper_digest == authority.wrapper_digest
      and capsule_schema.index_entry_matches(observation.wrapper.capsule, entry)
end

local function validate_write_precondition(precondition)
  local stable = safe_snapshot(precondition)
  if not stable or not exact_slot_precondition(stable.target)
      or not capsule_slot.validate_anchor(stable.index_anchor) then
    return nil
  end
  local allowed = {
    target = true, index_anchor = true, indexed_entry = true, authority = true,
    purge_phase = true,
  }
  for key in pairs(stable) do if not allowed[key] then return nil end end
  if stable.indexed_entry == nil and stable.authority ~= nil then return nil end
  if stable.purge_phase ~= nil and stable.purge_phase ~= "STOPPING"
      and stable.purge_phase ~= "PURGED" then return nil end
  if stable.indexed_entry ~= nil then
    if type(stable.authority) ~= "table"
        or not capsule_slot.ID[stable.authority.slot_id]
        or type(stable.authority.wrapper_digest) ~= "string" then return nil end
    for key in pairs(stable.authority) do
      if key ~= "slot_id" and key ~= "wrapper_digest" then return nil end
    end
  end
  return stable
end

local function with_mutation_lock(self, callback, ...)
  if self._mutation_lock.busy then return nil, "capsule_backend_busy" end
  self._mutation_lock.busy = true
  local ok, value, err = pcall(callback, self, ...)
  self._mutation_lock.busy = false
  if not ok then return nil, "capsule_backend_failure" end
  return value, err
end

function backend.new(parent, index_store, proof_validator)
  if type(parent) ~= "table"
      or not capsule_schema.valid_parent_id(parent.id)
      or type(parent.get_field) ~= "function"
      or type(parent.set_field) ~= "function" then
    return nil, "capsule_parent_invalid"
  end
  local board_id = board_identity.from_parent(parent)
  if not board_id then return nil, "capsule_parent_invalid" end
  if type(index_store) ~= "table"
      or type(index_store.read_index) ~= "function"
      or type(index_store.snapshot_stored) ~= "function"
      or type(index_store.write_index_for_board) ~= "function"
      or type(index_store.read_terminal_witness) ~= "function"
      or type(index_store.write_terminal_witness) ~= "function"
      or type(index_store.read_purge_reservation) ~= "function"
      or type(index_store.acquire_purge_reservation) ~= "function"
      or type(index_store.authorize_capsule_stage) ~= "function"
      or type(index_store.release_purge_reservation) ~= "function"
      or type(index_store.lineage_proves) ~= "function" then
    return nil, "capsule_index_unavailable"
  end
  if proof_validator ~= nil and (type(proof_validator) ~= "table"
      or type(proof_validator.validate_new) ~= "function") then
    return nil, "capsule_proof_validator_invalid"
  end
  local mutation_lock = MUTATION_LOCKS[parent.id] or {busy = false}
  MUTATION_LOCKS[parent.id] = mutation_lock
  return setmetatable({
    _parent = parent,
    _parent_id = parent.id,
    _board_id = board_id,
    _index = index_store,
    _mutation_lock = mutation_lock,
    _proof_validator = proof_validator,
    supports_ab_slots = true,
  }, backend)
end

function backend:read_slot(parent_id, slot_id)
  if not bound_parent_id(self, parent_id) then return nil, "capsule_parent_mismatch" end
  return observe_slot(self, slot_id)
end

function backend:binding()
  return {board_id = self._board_id, parent_id = self._parent_id}
end

function backend:proof_validator()
  return self._proof_validator
end

function backend:index_lineage_proves(anchor, index)
  local ok, proven = pcall(
    self._index.lineage_proves, self._index, anchor, index,
    self._board_id, self._parent_id)
  return ok and proven == true
end

function backend:read_slots(parent_id)
  if not bound_parent_id(self, parent_id) then return nil, "capsule_parent_mismatch" end
  local first, first_err = observe_slot(self, "A")
  if not first then return nil, first_err end
  local second, second_err = observe_slot(self, "B")
  if not second then return nil, second_err end
  return {A = first, B = second}
end

function backend:read_terminal_latch(parent_id)
  if not bound_parent_id(self, parent_id) then
    return nil, "capsule_parent_mismatch"
  end
  return observe_terminal(self)
end

function backend:read_index()
  return read_index_delegated(self)
end

-- Board-scoped observation for recovery choreography. A parent backend reads
-- only its board-parent A/B lineage and never discloses a foreign reservation.
function backend:read_purge_reservation(parent_id)
  if not bound_parent_id(self, parent_id) then
    return nil, "capsule_parent_mismatch"
  end
  local ok, value, err = pcall(
    self._index.read_purge_reservation, self._index,
    self._board_id, self._parent_id)
  if not ok then return nil, "purge_reservation_read_failed" end
  if err ~= nil then return nil, err end
  if value == nil then return {status = "ABSENT"} end
  local stable, stable_err = capsule_purge_reservation.validate(value)
  if not stable then return nil, stable_err or "purge_reservation_invalid" end
  if stable.board_id ~= self._board_id
      or stable.parent_id ~= self._parent_id then
    return {status = "ABSENT"}
  end
  if stable.state ~= capsule_purge_reservation.STATE.HELD then
    return {status = "ABSENT"}
  end
  return {status = "HELD", value = stable}
end

local function write_slot_unlocked(self, parent_id, slot_id, value, precondition)
  if not bound_parent_id(self, parent_id) then return false, "capsule_parent_mismatch" end
  local terminal_latch, terminal_err = observe_terminal(self)
  if not terminal_latch then return false, terminal_err end
  if terminal_latch.status ~= "ABSENT" then
    return false, "capsule_terminal_latched"
  end
  local wrapper, wrapper_err = capsule_slot.validate(
    value, self._board_id, self._parent_id, slot_id)
  if not wrapper then return false, wrapper_err or "slot_wrapper_invalid" end
  local stable_precondition = validate_write_precondition(precondition)
  if not stable_precondition
      or not exact_equal(wrapper.preflight_index, stable_precondition.index_anchor) then
    return false, "slot_precondition_invalid"
  end

  local index, index_err = read_index_delegated(self)
  if index_err then return false, index_err end
  local lifecycle_state = wrapper.capsule.body.lifecycle.state
  if (lifecycle_state == "STOPPING" or lifecycle_state == "PURGED")
      and stable_precondition.purge_phase ~= lifecycle_state then
    return false, "purge_reservation_required"
  end
  if stable_precondition.purge_phase ~= nil
      and stable_precondition.purge_phase ~= lifecycle_state then
    return false, "purge_reservation_phase_invalid"
  end
  local authorized_ok, authorized, authorized_err = pcall(
    self._index.authorize_capsule_stage, self._index,
    self._board_id, self._parent_id, index, stable_precondition.purge_phase)
  if not authorized_ok or authorized ~= true then
    return false, authorized_err or "purge_reservation_authorization_failed"
  end
  if not capsule_slot.anchor_matches(stable_precondition.index_anchor, index) then
    return false, "slot_index_anchor_changed"
  end
  local indexed_entry = index and index.entries[self._board_id] or nil
  if not exact_equal(indexed_entry, stable_precondition.indexed_entry)
      or not parent_available(index, self._board_id, self._parent_id) then
    return false, "slot_index_scope_changed"
  end
  if indexed_entry and indexed_entry.state == "PURGED" then
    return false, "slot_index_terminal"
  end
  if indexed_entry and indexed_entry.state == "QUARANTINED"
      and wrapper.capsule.body.migration.phase ~= capsule_schema.MIGRATION_PHASE.QUARANTINED then
    return false, "slot_index_terminal"
  end

  local slots, slots_err = self:read_slots(parent_id)
  if not slots then return false, slots_err end
  if not observation_matches(slots[slot_id], stable_precondition.target) then
    return false, "slot_target_changed"
  end
  if indexed_entry then
    local authority = stable_precondition.authority
    local authority_observation = slots[authority.slot_id]
    if authority.slot_id == slot_id
        or not authority_matches(authority_observation, authority, indexed_entry) then
      return false, "slot_indexed_authority_changed"
    end
    local proof_validator, proof_err = capsule_proof_context.for_predecessor(
      authority_observation.wrapper.capsule, self._proof_validator)
    if proof_err then return false, proof_err end
    local adjacent = capsule_schema.validate_adjacency(
      authority_observation.wrapper.capsule, wrapper.capsule,
      proof_validator)
    if adjacent ~= true
        or wrapper.write_generation ~= uint.increment(
          authority_observation.wrapper.write_generation) then
      return false, "slot_successor_not_adjacent"
    end
  else
    local other = slots[capsule_slot.next_id(slot_id)]
    if slot_id ~= "A" or stable_precondition.target.state ~= "ABSENT"
        or stable_precondition.authority ~= nil or other.status ~= "ABSENT"
        or wrapper.capsule_generation ~= "0"
        or wrapper.capsule.predecessor_digest ~= capsule_schema.ZERO_DIGEST
        or wrapper.write_generation ~= "0" then
      return false, "slot_genesis_precondition_failed"
    end
  end

  local field = field_for(slot_id)
  local ok, result = pcall(
    self._parent.set_field, self._parent, field, assert(safe_snapshot(wrapper)), {persist = true})
  if not ok or result == false then return false, "slot_write_failed" end
  return true
end

function backend:write_slot(parent_id, slot_id, value, precondition)
  local written, err = with_mutation_lock(
    self, write_slot_unlocked, parent_id, slot_id, value, precondition)
  if written == nil then return false, err end
  return written, err
end

local function write_index_entry_unlocked(self,
    candidate, anchor, expected_entry, slot_id, wrapper_digest, purge_phase)
  local terminal_latch, terminal_err = observe_terminal(self)
  if not terminal_latch then return nil, terminal_err end
  if terminal_latch.status ~= "ABSENT" then
    return nil, "capsule_terminal_latched"
  end
  local stable_candidate = safe_snapshot(candidate)
  if not stable_candidate or stable_candidate.board_id ~= self._board_id
      or stable_candidate.parent_id ~= self._parent_id
      or not capsule_slot.ID[slot_id] then
    return nil, "index_entry_invalid"
  end
  local observation, observation_err = observe_slot(self, slot_id)
  if not observation then return nil, observation_err end
  if observation.status ~= "VALID" or observation.wrapper_digest ~= wrapper_digest
      or not capsule_schema.index_entry_matches(observation.wrapper.capsule, stable_candidate)
      or not exact_equal(observation.wrapper.preflight_index, anchor) then
    return nil, "index_entry_slot_mismatch"
  end
  local lifecycle_state = observation.wrapper.capsule.body.lifecycle.state
  if (lifecycle_state == "STOPPING" or lifecycle_state == "PURGED")
      and purge_phase ~= lifecycle_state then
    return nil, "purge_reservation_required"
  end
  if purge_phase ~= nil and purge_phase ~= lifecycle_state then
    return nil, "purge_reservation_phase_invalid"
  end
  if expected_entry then
    local other, other_err = observe_slot(self, capsule_slot.next_id(slot_id))
    if not other then return nil, other_err end
    local proof_validator
    local proof_err
    if other.status == "VALID" then
      proof_validator, proof_err = capsule_proof_context.for_predecessor(
        other.wrapper.capsule, self._proof_validator)
    end
    if proof_err then return nil, proof_err end
    if other.status ~= "VALID" or not capsule_schema.index_entry_matches(
        other.wrapper.capsule, expected_entry)
        or capsule_schema.validate_adjacency(
          other.wrapper.capsule, observation.wrapper.capsule,
          proof_validator) ~= true
        or observation.wrapper.write_generation ~= uint.increment(
          other.wrapper.write_generation) then
      return nil, "index_entry_predecessor_mismatch"
    end
  else
    local other, other_err = observe_slot(self, capsule_slot.next_id(slot_id))
    if not other then return nil, other_err end
    if slot_id ~= "A" or other.status ~= "ABSENT"
        or observation.wrapper.capsule_generation ~= "0"
        or observation.wrapper.capsule.predecessor_digest ~= capsule_schema.ZERO_DIGEST
        or observation.wrapper.write_generation ~= "0" then
      return nil, "index_entry_genesis_mismatch"
    end
  end

  local ok, committed, err = pcall(
    self._index.write_index_for_board, self._index,
    self._board_id, self._parent_id, stable_candidate, anchor,
    expected_entry, purge_phase)
  if not ok then return nil, "index_write_failed" end
  if committed == nil then return nil, err or "index_write_failed" end
  local stable = safe_snapshot(committed)
  if not stable or capsule_schema.validate_index(stable) ~= true
      or not exact_equal(stable.entries[self._board_id], stable_candidate) then
    return nil, "index_write_failed"
  end
  return stable
end

function backend:write_index_entry(
    candidate, anchor, expected_entry, slot_id, wrapper_digest, purge_phase)
  return with_mutation_lock(
    self, write_index_entry_unlocked,
    candidate, anchor, expected_entry, slot_id, wrapper_digest, purge_phase)
end

local function abort_unindexed_slot_unlocked(
    self, parent_id, slot_id, wrapper_digest, expected_entry)
  if not bound_parent_id(self, parent_id) or not capsule_slot.ID[slot_id]
      or type(wrapper_digest) ~= "string" then
    return false, "candidate_abort_precondition_invalid"
  end
  local stable_expected = expected_entry and safe_snapshot(expected_entry) or nil
  if expected_entry ~= nil and stable_expected == nil then
    return false, "candidate_abort_precondition_invalid"
  end
  local current, index_err = read_index_delegated(self)
  if index_err then return false, index_err end
  local current_entry = current and current.entries[self._board_id] or nil
  local target, target_err = observe_slot(self, slot_id)
  if not target then return false, target_err end
  if target.status ~= "VALID" or target.wrapper_digest ~= wrapper_digest
      or (current_entry and capsule_slot.matches_index_entry(
        target.wrapper, current_entry)) then
    return false, "candidate_abort_target_changed"
  end
  local current_is_expected = exact_equal(current_entry, stable_expected)
  local candidate_is_stale = current_entry ~= nil
      and current_entry.parent_id == self._parent_id
      and uint.compare(
        current_entry.capsule_generation,
        target.wrapper.capsule_generation) > 0
  if not current_is_expected and not candidate_is_stale then
    return false, "candidate_abort_index_changed"
  end

  local other, other_err = observe_slot(self, capsule_slot.next_id(slot_id))
  if not other then return false, other_err end
  if stable_expected == nil then
    if slot_id ~= "A" or target.wrapper.capsule_generation ~= "0"
        or target.wrapper.capsule.predecessor_digest ~= capsule_schema.ZERO_DIGEST
        or target.wrapper.write_generation ~= "0" then
      return false, "candidate_abort_not_unindexed_successor"
    end
    if current_is_expected and other.status ~= "ABSENT" then
      return false, "candidate_abort_authority_changed"
    end
  else
    if target.wrapper.capsule_generation ~= uint.increment(
        stable_expected.capsule_generation)
        or target.wrapper.capsule.predecessor_digest ~= stable_expected.capsule_digest
        or target.wrapper.write_generation ~= target.wrapper.capsule_generation
        or target.wrapper.preflight_index.state ~= capsule_slot.PRESENT then
      return false, "candidate_abort_not_unindexed_successor"
    end
    if current_is_expected and (other.status ~= "VALID"
        or not capsule_schema.index_entry_matches(
          other.wrapper.capsule, stable_expected)) then
      return false, "candidate_abort_authority_changed"
    end
  end
  local ok, result = pcall(
    self._parent.set_field, self._parent, field_for(slot_id), nil, {persist = true})
  if not ok or result == false then return false, "candidate_abort_erase_failed" end
  local actual, read_err = read_raw_field(self, slot_id)
  if read_err then return false, read_err end
  if actual ~= nil then return false, "candidate_abort_readback_mismatch" end
  return true
end

function backend:abort_unindexed_slot(
    parent_id, slot_id, wrapper_digest, expected_entry)
  local aborted, err = with_mutation_lock(
    self, abort_unindexed_slot_unlocked,
    parent_id, slot_id, wrapper_digest, expected_entry)
  if aborted == nil then return false, err end
  return aborted, err
end

local function erase_invalid_genesis_unlocked(self, parent_id)
  if not bound_parent_id(self, parent_id) then
    return false, "capsule_parent_mismatch"
  end
  local terminal_latch, terminal_err = observe_terminal(self)
  if not terminal_latch then return false, terminal_err end
  if terminal_latch.status ~= "ABSENT" then
    return false, "capsule_terminal_latched"
  end
  local current, index_err = read_index_delegated(self)
  if index_err then return false, index_err end
  if current ~= nil then return false, "invalid_genesis_index_present" end
  local slots, slots_err = self:read_slots(parent_id)
  if not slots then return false, slots_err end
  if slots.A.status ~= "INVALID" or slots.B.status ~= "ABSENT" then
    return false, "invalid_genesis_erase_precondition_failed"
  end
  local ok, result = pcall(
    self._parent.set_field, self._parent, SLOT_FIELD.A, nil, {persist = true})
  if not ok or result == false then return false, "invalid_genesis_erase_failed" end
  local actual, read_err = read_raw_field(self, "A")
  if read_err then return false, read_err end
  if actual ~= nil then return false, "invalid_genesis_erase_readback_mismatch" end
  return true
end

function backend:erase_invalid_genesis(parent_id)
  local erased, err = with_mutation_lock(
    self, erase_invalid_genesis_unlocked, parent_id)
  if erased == nil then return false, err end
  return erased, err
end

local function acquire_purge_reservation_unlocked(
    self, parent_id, expected_index, lifecycle_state)
  if not bound_parent_id(self, parent_id) then
    return false, "capsule_parent_mismatch"
  end
  local terminal_latch, terminal_err = observe_terminal(self)
  if not terminal_latch then return false, terminal_err end
  if terminal_latch.status ~= "ABSENT" then
    return false, "capsule_terminal_latched"
  end
  local stable_index = safe_snapshot(expected_index)
  if not stable_index or capsule_schema.validate_index(stable_index) ~= true then
    return false, "purge_reservation_index_invalid"
  end
  local ok, value, err = pcall(
    self._index.acquire_purge_reservation, self._index,
    self._board_id, self._parent_id, stable_index, lifecycle_state)
  if not ok or value == nil then
    return false, err or "purge_reservation_write_failed"
  end
  return true
end

function backend:acquire_purge_reservation(
    parent_id, expected_index, lifecycle_state)
  local written, err = with_mutation_lock(
    self, acquire_purge_reservation_unlocked,
    parent_id, expected_index, lifecycle_state)
  if written == nil then return false, err end
  return written, err
end

local function release_purge_reservation_unlocked(self, parent_id)
  if not bound_parent_id(self, parent_id) then
    return false, "capsule_parent_mismatch"
  end
  local terminal_latch, terminal_err = observe_terminal(self)
  if not terminal_latch then return false, terminal_err end
  if terminal_latch.status ~= "VALID" then
    return false, "purge_reservation_terminal_unverified"
  end
  local slots, slots_err = self:read_slots(parent_id)
  if not slots then return false, slots_err end
  if slots.A.status ~= "ABSENT" or slots.B.status ~= "ABSENT" then
    return false, "purge_reservation_slots_not_erased"
  end
  local ok, value, err = pcall(
    self._index.release_purge_reservation, self._index,
    self._board_id, self._parent_id, terminal_latch.value)
  if not ok or value ~= true then
    return false, err or "purge_reservation_release_failed"
  end
  return true
end

function backend:release_purge_reservation(parent_id)
  local released, err = with_mutation_lock(
    self, release_purge_reservation_unlocked, parent_id)
  if released == nil then return false, err end
  return released, err
end

local function write_terminal_latch_unlocked(self, parent_id, terminal_index)
  if not bound_parent_id(self, parent_id) then
    return false, "capsule_parent_mismatch"
  end
  local expected_index = safe_snapshot(terminal_index)
  if not expected_index or capsule_schema.validate_index(expected_index) ~= true then
    return false, "terminal_index_invalid"
  end
  local current, index_err = read_index_delegated(self)
  if index_err or not current or not exact_equal(current, expected_index) then
    return false, index_err or "terminal_index_changed"
  end
  local desired, desired_err = capsule_terminal.make(
    expected_index, self._board_id)
  if not desired then return false, desired_err end
  local terminal_entry = capsule_terminal.entry(desired)
  local slots, slots_err = self:read_slots(parent_id)
  if not slots then return false, slots_err end
  local present_count = 0
  local terminal_count = 0
  for _, slot_id in ipairs({"A", "B"}) do
    local observation = slots[slot_id]
    if observation.status ~= "ABSENT" then present_count = present_count + 1 end
    if observation.status == "VALID"
        and capsule_schema.index_entry_matches(
          observation.wrapper.capsule, terminal_entry) then
      terminal_count = terminal_count + 1
    end
  end
  local existing, existing_err = observe_terminal(self)
  if not existing then return false, existing_err end
  local witness_authority = existing.witness_status == "VALID"
      and capsule_terminal.matches_index_row(
        existing.witness_value, expected_index)
  if present_count > 0 and terminal_count == 0 and not witness_authority then
    return false, "terminal_capsule_not_verified"
  end
  if existing.status == "VALID" then
    if capsule_terminal.matches_index_row(
        existing.value, expected_index) then return true end
  end
  local witness_ok, witness_value, witness_err = pcall(
    self._index.write_terminal_witness, self._index,
    self._board_id, self._parent_id, desired, expected_index)
  if not witness_ok or witness_value == nil then
    return false, witness_err or "terminal_witness_write_failed"
  end
  desired = capsule_terminal.validate(
    witness_value, self._board_id, self._parent_id)
  if not desired or not capsule_terminal.matches_index_row(
      desired, expected_index) then
    return false, "terminal_witness_readback_mismatch"
  end
  local parent_latch, parent_err = observe_parent_terminal(self)
  if not parent_latch then return false, parent_err end
  if parent_latch.status ~= "VALID"
      or not exact_equal(parent_latch.value, desired) then
    -- A torn/invalid first write has no authority. The exact PURGED index,
    -- terminal capsule, and durable witness authorize an idempotent repair.
    local ok, result = pcall(
      self._parent.set_field, self._parent, TERMINAL_FIELD,
      assert(safe_snapshot(desired)), {persist = true})
    if not ok or result == false then return false, "terminal_latch_write_failed" end
  end
  local actual, actual_err = observe_terminal(self)
  if not actual then return false, actual_err end
  if actual.status ~= "VALID" or not exact_equal(actual.value, desired) then
    return false, "terminal_latch_readback_mismatch"
  end
  return true
end

function backend:write_terminal_latch(parent_id, terminal_index)
  local written, err = with_mutation_lock(
    self, write_terminal_latch_unlocked, parent_id, terminal_index)
  if written == nil then return false, err end
  return written, err
end

local function erase_inactive_slot_unlocked(
    self, parent_id, slot_id, stable_index, authority)
  if not bound_parent_id(self, parent_id) or not capsule_slot.ID[slot_id]
      or type(authority) ~= "table" or not capsule_slot.ID[authority.slot_id]
      or authority.slot_id == slot_id then
    return false, "inactive_erase_precondition_invalid"
  end
  local expected_index = safe_snapshot(stable_index)
  if not expected_index or capsule_schema.validate_index(expected_index) ~= true then
    return false, "inactive_erase_index_invalid"
  end
  local current, index_err = read_index_delegated(self)
  if index_err or not current or not exact_equal(current, expected_index) then
    return false, index_err or "inactive_erase_index_changed"
  end
  local entry = current.entries[self._board_id]
  if not entry or entry.parent_id ~= self._parent_id or entry.state == "PURGED" then
    return false, "inactive_erase_index_terminal"
  end
  local authority_observation, authority_err = observe_slot(self, authority.slot_id)
  if not authority_observation then return false, authority_err end
  if not authority_matches(authority_observation, authority, entry) then
    return false, "inactive_erase_authority_changed"
  end
  local target, target_err = observe_slot(self, slot_id)
  if not target then return false, target_err end
  if target.status == "ABSENT" then return true end
  if target.status ~= "INVALID" then return false, "inactive_erase_target_not_invalid" end
  local ok, result = pcall(
    self._parent.set_field, self._parent, field_for(slot_id), nil, {persist = true})
  if not ok or result == false then return false, "inactive_slot_erase_failed" end
  local actual, read_err = read_raw_field(self, slot_id)
  if read_err then return false, read_err end
  if actual ~= nil then return false, "inactive_slot_erase_readback_mismatch" end
  return true
end

function backend:erase_inactive_slot(
    parent_id, slot_id, stable_index, authority)
  local erased, err = with_mutation_lock(
    self, erase_inactive_slot_unlocked,
    parent_id, slot_id, stable_index, authority)
  if erased == nil then return false, err end
  return erased, err
end

local function erase_slot_unlocked(self, parent_id, slot_id, terminal_latch)
  if not bound_parent_id(self, parent_id) or not capsule_slot.ID[slot_id] then
    return false, "capsule_parent_mismatch"
  end
  local stable_terminal = capsule_terminal.validate(
    terminal_latch, self._board_id, self._parent_id)
  if not stable_terminal then return false, "terminal_latch_invalid" end
  local current_latch, latch_err = observe_terminal(self)
  if not current_latch then return false, latch_err end
  if current_latch.status ~= "VALID"
      or not exact_equal(current_latch.value, stable_terminal) then
    return false, "terminal_latch_changed"
  end
  local entry = capsule_terminal.entry(stable_terminal)
  local slots, slots_err = self:read_slots(parent_id)
  if not slots then return false, slots_err end
  local target = slots[slot_id]
  if target.status == "ABSENT" then return true end
  local other = slots[capsule_slot.next_id(slot_id)]
  if target.status == "INVALID" and other.status == "VALID"
      and not capsule_schema.index_entry_matches(other.wrapper.capsule, entry) then
    return false, "terminal_slot_erase_order_invalid"
  end
  if target.status == "VALID"
      and capsule_schema.index_entry_matches(target.wrapper.capsule, entry) then
    local duplicate_terminal = other.status == "VALID"
        and capsule_schema.index_entry_matches(other.wrapper.capsule, entry)
    if other.status ~= "ABSENT" and not duplicate_terminal then
      return false, "terminal_slot_erase_order_invalid"
    end
  end
  local ok, result = pcall(
    self._parent.set_field, self._parent, field_for(slot_id), nil, {persist = true})
  if not ok or result == false then return false, "slot_erase_failed" end
  local actual, read_err = read_raw_field(self, slot_id)
  if read_err then return false, read_err end
  if actual ~= nil then return false, "slot_erase_readback_mismatch" end
  return true
end

function backend:erase_slot(parent_id, slot_id, terminal_latch)
  local erased, err = with_mutation_lock(
    self, erase_slot_unlocked, parent_id, slot_id, terminal_latch)
  if erased == nil then return false, err end
  return erased, err
end

backend.SLOT_FIELD = SLOT_FIELD
backend.CAPSULE_FIELD = SLOT_FIELD.A
backend.CAPSULE_FIELD_B = SLOT_FIELD.B
backend.TERMINAL_FIELD = TERMINAL_FIELD
backend.INDEX_KEY = capsule_schema.INDEX_KEY

return backend
