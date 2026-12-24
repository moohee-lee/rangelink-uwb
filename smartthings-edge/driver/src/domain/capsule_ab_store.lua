local canonical = require "domain.canonical"
local capsule_schema = require "domain.capsule_schema"
local capsule_proof_context = require "domain.capsule_proof_context"
local capsule_purge_reservation = require "domain.capsule_purge_reservation"
local capsule_slot = require "domain.capsule_slot"
local capsule_terminal = require "domain.capsule_terminal"
local uint = require "domain.uint"

local ab_store = {}
ab_store.__index = ab_store

local safe_snapshot = canonical.safe_snapshot
local exact_equal = canonical.exact_equal

local digest = canonical.is_digest
local SLOT_IDS = {"A", "B"}
local ABSENT_KEYS = {status = true}
local HELD_KEYS = {status = true, value = true}

-- Durable adjacency has no live session authority: the validator is created
-- here from the freshly read predecessor, including all credential bytes.
-- Reuse a successful check only when BOTH complete capsules are unchanged.
-- Storage/index/terminal/purge observations and live telemetry checks remain
-- outside this bounded pure-computation cache.
local durable_adjacency = canonical.memoize(function(previous, candidate)
  local validator = capsule_proof_context.for_predecessor(previous)
  return capsule_schema.validate_adjacency(previous, candidate, validator)
end)

local exact_keys = canonical.exact_keys

local function migration_phase(value)
  for _, phase in pairs(capsule_schema.MIGRATION_PHASE) do
    if value == phase then return true end
  end
  return false
end

local function valid_lifecycle_state(value)
  return value == "ACTIVE" or value == "STOPPING" or value == "PURGED"
end

local function valid_expected_entry(receipt)
  if receipt.expected_index_entry == nil then return true end
  local entry = receipt.expected_index_entry
  if type(entry) ~= "table" or entry.board_id ~= receipt.board_id
      or entry.parent_id ~= receipt.parent_id then return false end
  local ok, index = pcall(capsule_schema.index_genesis, {
    [receipt.board_id] = entry,
  })
  return ok and type(index) == "table"
end

local function validate_receipt(value, expected_phase, includes_index)
  local stable = safe_snapshot(value)
  if type(stable) ~= "table" or getmetatable(stable) ~= nil then return nil end
  local allowed = {
    phase = true, board_id = true, parent_id = true, slot_id = true,
    wrapper_digest = true, write_generation = true, generation = true,
    digest = true, predecessor_digest = true, migration_phase = true,
    lifecycle_state = true, preflight_index = true,
    expected_index_entry = true, purge_phase = true,
  }
  if includes_index then
    allowed.index_generation = true
    allowed.index_digest = true
  end
  if not exact_keys(stable, allowed) or stable.phase ~= expected_phase
      or type(stable.board_id) ~= "string"
      or not capsule_schema.valid_parent_id(stable.parent_id)
      or not capsule_slot.ID[stable.slot_id]
      or not digest(stable.wrapper_digest)
      or not uint.valid(stable.write_generation, 20)
      or not uint.valid(stable.generation, 20)
      or stable.write_generation ~= stable.generation
      or not digest(stable.digest) or not digest(stable.predecessor_digest)
      or not migration_phase(stable.migration_phase)
      or not valid_lifecycle_state(stable.lifecycle_state)
      or not capsule_slot.validate_anchor(stable.preflight_index)
      or not valid_expected_entry(stable) then
    return nil
  end
  local expected_purge_phase = (stable.lifecycle_state == "STOPPING"
      or stable.lifecycle_state == "PURGED") and stable.lifecycle_state or nil
  if stable.purge_phase ~= expected_purge_phase then return nil end
  if includes_index and (not uint.valid(stable.index_generation, 20)
      or not digest(stable.index_digest)) then return nil end
  return stable
end

local function backend_read(backend, method, ...)
  local ok, value, err = pcall(backend[method], backend, ...)
  if not ok then return nil, method .. "_failed" end
  if err ~= nil then return nil, err end
  return value
end

local function backend_write(backend, method, ...)
  local ok, value, err = pcall(backend[method], backend, ...)
  if not ok or value ~= true then return nil, err or method .. "_failed" end
  return true
end

local function index_state(capsule)
  if capsule.body.lifecycle.state == "PURGED" then return "PURGED" end
  if capsule.body.migration.phase == capsule_schema.MIGRATION_PHASE.QUARANTINED then
    return "QUARANTINED"
  end
  return "ACTIVE"
end

local function entry_for_capsule(capsule)
  return {
    board_id = capsule.board_id,
    parent_id = capsule.parent_id,
    capsule_generation = capsule.generation,
    capsule_digest = capsule.digest,
    state = index_state(capsule),
    migration_phase = capsule.body.migration.phase,
  }
end

local function valid_observation(value, slot_id)
  if type(value) ~= "table" or value.slot_id ~= slot_id then return false end
  if value.status == "ABSENT" or value.status == "INVALID" then return true end
  return value.status == "VALID" and type(value.wrapper) == "table"
      and type(value.wrapper_digest) == "string"
end

local function environment(self, parent_id, board_id)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local binding, binding_err = backend_read(self.backend, "binding")
  if not binding then return nil, binding_err end
  if binding.board_id ~= board_id or binding.parent_id ~= parent_id then
    return nil, "capsule_backend_binding_mismatch"
  end
  local terminal_latch, latch_err = backend_read(
    self.backend, "read_terminal_latch", parent_id)
  if not terminal_latch then return nil, latch_err end
  if terminal_latch.status ~= "ABSENT" and terminal_latch.status ~= "VALID"
      and terminal_latch.status ~= "INVALID"
      and terminal_latch.status ~= "INCOMPLETE"
      and terminal_latch.status ~= "RESERVED"
      and terminal_latch.status ~= "ROLLBACK_DETECTED" then
    return nil, "terminal_latch_invalid"
  end
  local purge_reservation, reservation_err = backend_read(
    self.backend, "read_purge_reservation", parent_id)
  if not purge_reservation then return nil, reservation_err end
  if type(purge_reservation) ~= "table"
      or (purge_reservation.status ~= "ABSENT"
        and purge_reservation.status ~= "HELD") then
    return nil, "purge_reservation_observation_invalid"
  end
  if purge_reservation.status == "ABSENT" then
    if not exact_keys(purge_reservation, ABSENT_KEYS) then
      return nil, "purge_reservation_observation_invalid"
    end
  else
    local stable = capsule_purge_reservation.validate(purge_reservation.value)
    if not stable or stable.state ~= capsule_purge_reservation.STATE.HELD
        or stable.board_id ~= board_id or stable.parent_id ~= parent_id
        or not exact_keys(purge_reservation, HELD_KEYS) then
      return nil, "purge_reservation_observation_invalid"
    end
    purge_reservation = {status = "HELD", value = stable}
  end
  local index, index_err = backend_read(self.backend, "read_index")
  if index_err == "purge_reservation_rollback_detected"
      or index_err == "terminal_registry_rollback_detected" then
    return nil, index_err
  end
  if index_err and terminal_latch.status ~= "VALID" then return nil, index_err end
  if index_err then index = nil end
  if index ~= nil and capsule_schema.validate_index(index) ~= true then
    return nil, "index_invalid"
  end
  local slots, slots_err = backend_read(self.backend, "read_slots", parent_id)
  if not slots then return nil, slots_err end
  if not valid_observation(slots.A, "A") or not valid_observation(slots.B, "B") then
    return nil, "slot_observation_invalid"
  end
  return {
    parent_id = parent_id, board_id = board_id, slots = slots, index = index,
    terminal_latch = terminal_latch, index_error = index_err,
    purge_reservation = purge_reservation,
  }
end

local function foreign_parent_collision(env)
  if not env.index then return false end
  for other_board_id, entry in pairs(env.index.entries) do
    if other_board_id ~= env.board_id and entry.parent_id == env.parent_id then return true end
  end
  return false
end

local function wrapper_is_genesis(observation)
  local wrapper = observation.wrapper
  return observation.slot_id == "A" and wrapper.capsule_generation == "0"
      and wrapper.capsule.predecessor_digest == capsule_schema.ZERO_DIGEST
      and wrapper.write_generation == "0"
end

local function anchor_allows_scoped_rebase(self, anchor, index)
  local ok, proven = pcall(
    self.backend.index_lineage_proves, self.backend, anchor, index)
  return ok and proven == true
end

local function receipt_for(observation, phase, expected_entry)
  local wrapper = observation.wrapper
  local receipt = {
    phase = phase,
    board_id = wrapper.board_id,
    parent_id = wrapper.parent_id,
    slot_id = observation.slot_id,
    wrapper_digest = observation.wrapper_digest,
    write_generation = wrapper.write_generation,
    generation = wrapper.capsule_generation,
    digest = wrapper.capsule_digest,
    predecessor_digest = wrapper.capsule.predecessor_digest,
    migration_phase = wrapper.capsule.body.migration.phase,
    lifecycle_state = wrapper.capsule.body.lifecycle.state,
    preflight_index = safe_snapshot(wrapper.preflight_index),
  }
  if expected_entry ~= nil then receipt.expected_index_entry = safe_snapshot(expected_entry) end
  if receipt.lifecycle_state == "STOPPING" or receipt.lifecycle_state == "PURGED" then
    receipt.purge_phase = receipt.lifecycle_state
  end
  return receipt
end

local function receipt_matches_observation(receipt, observation)
  local wrapper = observation.wrapper
  return receipt.board_id == wrapper.board_id and receipt.parent_id == wrapper.parent_id
      and receipt.slot_id == observation.slot_id
      and receipt.wrapper_digest == observation.wrapper_digest
      and receipt.write_generation == wrapper.write_generation
      and receipt.generation == wrapper.capsule_generation
      and receipt.digest == wrapper.capsule_digest
      and receipt.predecessor_digest == wrapper.capsule.predecessor_digest
      and receipt.migration_phase == wrapper.capsule.body.migration.phase
      and receipt.lifecycle_state == wrapper.capsule.body.lifecycle.state
      and exact_equal(receipt.preflight_index, wrapper.preflight_index)
end

local function recovery(status, reason, observation, entry)
  local result = {status = status, reason_code = reason}
  if observation and observation.status == "VALID" then
    local wrapper = observation.wrapper
    result.board_id = wrapper.board_id
    result.parent_id = wrapper.parent_id
    result.slot_id = observation.slot_id
    result.generation = wrapper.capsule_generation
    result.digest = wrapper.capsule_digest
    result.predecessor_digest = wrapper.capsule.predecessor_digest
    result.lifecycle_state = wrapper.capsule.body.lifecycle.state
  elseif entry then
    result.board_id = entry.board_id
    result.parent_id = entry.parent_id
    result.generation = entry.capsule_generation
    result.digest = entry.capsule_digest
    result.migration_phase = entry.migration_phase
    if entry.state == "PURGED" then result.lifecycle_state = "PURGED" end
  end
  return result
end

local function classify_unindexed(
    env, observation, expected_entry, indexed_authority, reason)
  local result = recovery(
    env.api.RECOVERY.UNINDEXED_SUCCESSOR, reason, observation, expected_entry)
  result.resume_receipt = receipt_for(
    observation, env.api.PHASE.CAPSULE_READBACK_VERIFIED, expected_entry)
  result._candidate = observation
  result._entry = expected_entry
  result._authority = indexed_authority
  return result
end

local function inspect(self, parent_id, board_id)
  local env, env_err = environment(self, parent_id, board_id)
  if not env then
    local rollback = env_err == "terminal_registry_rollback_detected"
        or env_err == "purge_reservation_rollback_detected"
    return recovery(rollback and self.api.RECOVERY.ROLLBACK_DETECTED
      or self.api.RECOVERY.QUARANTINED, env_err)
  end
  env.api = self.api
  if env.terminal_latch.status == "ROLLBACK_DETECTED" then
    return recovery(self.api.RECOVERY.ROLLBACK_DETECTED,
      env.terminal_latch.reason or "terminal_registry_rollback_detected"), env
  end
  if env.terminal_latch.status == "VALID" then
    local terminal_entry = capsule_terminal.entry(env.terminal_latch.value)
    if env.slots.A.status == "ABSENT" and env.slots.B.status == "ABSENT" then
      return recovery(
        self.api.RECOVERY.PURGED,
        env.index_error and "terminal_latch_index_unavailable"
          or "terminal_latch_and_empty_slots",
        nil, terminal_entry), env
    end
    return recovery(
      self.api.RECOVERY.PURGE_PENDING,
      "terminal_latch_requires_slot_erase", nil, terminal_entry), env
  end
  if env.terminal_latch.status == "RESERVED" then
    return recovery(
      self.api.RECOVERY.QUARANTINED,
      env.terminal_latch.reason or "terminal_parent_reserved"), env
  end
  if env.terminal_latch.status == "INVALID"
      or env.terminal_latch.status == "INCOMPLETE" then
    local indexed_entry = env.index and env.index.entries[board_id] or nil
    local terminal_count = 0
    local present_count = 0
    if indexed_entry and indexed_entry.state == "PURGED" then
      for _, slot_id in ipairs(SLOT_IDS) do
        local observation = env.slots[slot_id]
        if observation.status ~= "ABSENT" then present_count = present_count + 1 end
        if observation.status == "VALID"
            and capsule_schema.index_entry_matches(observation.wrapper.capsule, indexed_entry) then
          terminal_count = terminal_count + 1
        end
      end
    end
    local witness_authority = env.terminal_latch.witness_status == "VALID"
        and capsule_terminal.matches_index_row(
          env.terminal_latch.witness_value, env.index)
    if indexed_entry and indexed_entry.state == "PURGED"
        and (present_count == 0 or terminal_count > 0 or witness_authority) then
      local pending = recovery(
        self.api.RECOVERY.PURGE_PENDING,
        env.terminal_latch.status == "INCOMPLETE"
          and "incomplete_terminal_latch_requires_repair"
          or "invalid_terminal_latch_requires_repair",
        nil, indexed_entry)
      pending._needs_terminal_latch = true
      return pending, env
    end
    return recovery(
      self.api.RECOVERY.QUARANTINED, "terminal_latch_invalid"), env
  end
  local parent_collision = foreign_parent_collision(env)
  local entry = env.index and env.index.entries[board_id] or nil
  if entry and entry.parent_id ~= parent_id then
    return recovery(self.api.RECOVERY.QUARANTINED, "index_parent_mismatch", nil, entry), env
  end
  if entry and parent_collision then
    return recovery(self.api.RECOVERY.QUARANTINED, "index_parent_collision", nil, entry), env
  end
  if entry and entry.state == "PURGED" then
    local present_count = 0
    local terminal_count = 0
    for _, slot_id in ipairs(SLOT_IDS) do
      local observation = env.slots[slot_id]
      if observation.status ~= "ABSENT" then present_count = present_count + 1 end
      if observation.status == "VALID"
          and capsule_schema.index_entry_matches(observation.wrapper.capsule, entry) then
        terminal_count = terminal_count + 1
      end
    end
    if present_count > 0 and terminal_count == 0 then
      return recovery(
        self.api.RECOVERY.QUARANTINED,
        "purged_index_terminal_capsule_missing", nil, entry), env
    end
    local pending = recovery(
      self.api.RECOVERY.PURGE_PENDING,
      "purged_index_requires_terminal_latch", nil, entry)
    pending._needs_terminal_latch = true
    return pending, env
  end
  local valid = {}
  local invalid_count = 0
  for _, slot_id in ipairs(SLOT_IDS) do
    local observation = env.slots[slot_id]
    if observation.status == "VALID" then valid[#valid + 1] = observation
    elseif observation.status == "INVALID" then invalid_count = invalid_count + 1 end
  end

  if not entry then
    if parent_collision then
      if #valid == 1 and invalid_count == 0 and wrapper_is_genesis(valid[1]) then
        local orphan = recovery(
          self.api.RECOVERY.QUARANTINED,
          "unindexed_genesis_parent_collision", valid[1])
        orphan._candidate = valid[1]
        orphan._orphan_genesis = true
        return orphan, env
      end
      return recovery(
        self.api.RECOVERY.QUARANTINED, "index_parent_collision"), env
    end
    if env.index == nil and #valid == 0 and invalid_count == 1
        and env.slots.A.status == "INVALID"
        and env.slots.B.status == "ABSENT" then
      local torn = recovery(
        self.api.RECOVERY.QUARANTINED, "torn_unindexed_genesis")
      torn._invalid_genesis_slot = "A"
      return torn, env
    end
    if #valid == 0 and invalid_count == 0 then
      return recovery(self.api.RECOVERY.ABSENT, "board_capsule_absent"), env
    end
    if #valid == 1 and invalid_count == 0 and wrapper_is_genesis(valid[1]) then
      if anchor_allows_scoped_rebase(
          self, valid[1].wrapper.preflight_index, env.index) then
        return classify_unindexed(
          env, valid[1], nil, nil, "genesis_requires_index_readback"), env
      end
      local orphan = recovery(
        self.api.RECOVERY.QUARANTINED,
        "unindexed_genesis_lineage_unproven", valid[1])
      orphan._candidate = valid[1]
      orphan._orphan_genesis = true
      return orphan, env
    end
    return recovery(self.api.RECOVERY.QUARANTINED, "unanchored_or_ambiguous_genesis"), env
  end
  if parent_collision then
    return recovery(self.api.RECOVERY.QUARANTINED, "index_parent_collision"), env
  end

  local matches = {}
  for _, observation in ipairs(valid) do
    if capsule_slot.matches_index_entry(observation.wrapper, entry)
        and capsule_schema.index_entry_matches(observation.wrapper.capsule, entry) then
      matches[#matches + 1] = observation
    end
  end
  if #matches == 0 then
    local all_behind = #valid > 0
    for _, observation in ipairs(valid) do
      if uint.compare(observation.wrapper.capsule_generation, entry.capsule_generation) >= 0 then
        all_behind = false
      end
    end
    local status = all_behind and self.api.RECOVERY.ROLLBACK_DETECTED
        or self.api.RECOVERY.QUARANTINED
    local reason = all_behind and "index_ahead_of_slots"
        or "indexed_capsule_missing_or_invalid"
    return recovery(status, reason, nil, entry), env
  end
  if #matches ~= 1 then
    return recovery(self.api.RECOVERY.QUARANTINED, "multiple_indexed_slots", nil, entry), env
  end

  local authority = matches[1]
  local other = env.slots[capsule_slot.next_id(authority.slot_id)]
  local authority_status = entry.state == "QUARANTINED"
      and self.api.RECOVERY.QUARANTINED or self.api.RECOVERY.VERIFIED
  local authority_reason = entry.state == "QUARANTINED"
      and "index_entry_quarantined" or "indexed_slot_verified"
  local verified = recovery(authority_status, authority_reason, authority, entry)
  verified._authority = authority
  verified._entry = entry
  if other.status == "ABSENT" then return verified, env end
  if other.status == "INVALID" then
    verified.reason_code = "indexed_slot_verified_inactive_slot_invalid"
    verified.inactive_slot_invalid = true
    return verified, env
  end

  local relation = uint.compare(
    other.wrapper.capsule_generation, authority.wrapper.capsule_generation)
  if relation == 0 then
    return recovery(self.api.RECOVERY.QUARANTINED,
      "equal_generation_slot_divergence", nil, entry), env
  end
  if relation < 0 then
    local adjacent = durable_adjacency(
      other.wrapper.capsule, authority.wrapper.capsule)
    if adjacent == true and authority.wrapper.write_generation ==
        uint.increment(other.wrapper.write_generation) then
      return verified, env
    end
    return recovery(self.api.RECOVERY.QUARANTINED,
      "indexed_predecessor_slot_divergent", nil, entry), env
  end
  if other.wrapper.capsule_generation ~= uint.increment(
      authority.wrapper.capsule_generation) then
    return recovery(self.api.RECOVERY.QUARANTINED, "slot_generation_gap", nil, entry), env
  end
  if other.wrapper.capsule.predecessor_digest ~= authority.wrapper.capsule.digest
      or other.wrapper.write_generation ~= uint.increment(
        authority.wrapper.write_generation)
      or other.wrapper.preflight_index.state ~= capsule_slot.PRESENT
  then
    return recovery(self.api.RECOVERY.QUARANTINED,
      "unindexed_successor_binding_mismatch", nil, entry), env
  end
  local semantic = durable_adjacency(
    authority.wrapper.capsule, other.wrapper.capsule)
  if semantic ~= true then
    verified.reason_code = "indexed_slot_verified_untrusted_inactive_successor"
    verified.inactive_slot_unpublishable = true
    verified._candidate = other
    return verified, env
  end
  if not anchor_allows_scoped_rebase(
      self, other.wrapper.preflight_index, env.index) then
    local pending = recovery(self.api.RECOVERY.ROLLBACK_DETECTED,
      "indexed_slot_verified_lineage_pending", nil, entry)
    pending.inactive_slot_lineage_pending = true
    pending._authority = authority
    pending._entry = entry
    pending._candidate = other
    return pending, env
  end
  return classify_unindexed(
    env, other, entry, authority,
    "adjacent_capsule_requires_index_readback"), env
end

local function increment_by(value, count)
  local current = value
  for _ = 1, count do
    current = uint.increment(current)
    if not uint.valid(current, 20) then return nil end
  end
  return current
end

local function held_matches_advanced_index(held, env, advances, terminal)
  return env.index ~= nil and capsule_purge_reservation.matches_advanced_row(
    held, env.board_id, env.parent_id, env.index, advances, terminal)
end

local function held_matches_terminal(held, env)
  local advances = held.start_lifecycle_state == "ACTIVE" and 2 or 1
  if held_matches_advanced_index(held, env, advances, true) then return true end
  if env.terminal_latch.status ~= "VALID" then return false end
  local latch = env.terminal_latch.value
  return latch.board_id == env.board_id and latch.parent_id == env.parent_id
      and latch.capsule_generation == increment_by(
        held.start_entry.capsule_generation, advances)
end

local function held_matches_recovery(held, state, env)
  if not held or held.state ~= capsule_purge_reservation.STATE.HELD
      or held.board_id ~= env.board_id or held.parent_id ~= env.parent_id then
    return false
  end
  if state.status == env.api.RECOVERY.PURGED
      or state.status == env.api.RECOVERY.PURGE_PENDING then
    return held_matches_terminal(held, env)
  end

  local authority = state._authority
  local candidate = state._candidate
  if state.status == env.api.RECOVERY.UNINDEXED_SUCCESSOR
      and authority and candidate then
    local candidate_lifecycle = candidate.wrapper.capsule.body.lifecycle.state
    if candidate_lifecycle == "STOPPING" then
      return authority.wrapper.capsule.body.lifecycle.state == "ACTIVE"
          and held.start_lifecycle_state == "ACTIVE"
          and capsule_purge_reservation.matches_start(
            held, env.board_id, env.parent_id, env.index)
    end
    if candidate_lifecycle == "PURGED"
        and authority.wrapper.capsule.body.lifecycle.state == "STOPPING" then
      return (held.start_lifecycle_state == "STOPPING"
          and capsule_purge_reservation.matches_start(
            held, env.board_id, env.parent_id, env.index))
          or (held.start_lifecycle_state == "ACTIVE"
            and held_matches_advanced_index(held, env, 1, false))
    end
    return false
  end
  if not authority then return false end
  local lifecycle = authority.wrapper.capsule.body.lifecycle.state
  if lifecycle == "ACTIVE" then
    return held.start_lifecycle_state == "ACTIVE"
        and capsule_purge_reservation.matches_start(
          held, env.board_id, env.parent_id, env.index)
  end
  if lifecycle == "STOPPING" then
    return (held.start_lifecycle_state == "STOPPING"
        and capsule_purge_reservation.matches_start(
          held, env.board_id, env.parent_id, env.index))
        or (held.start_lifecycle_state == "ACTIVE"
          and held_matches_advanced_index(held, env, 1, false))
  end
  return false
end

local function inspect_bound(self, parent_id, board_id)
  local state, env = inspect(self, parent_id, board_id)
  if env and env.purge_reservation.status == "HELD" then
    local held = env.purge_reservation.value
    local position_relevant = state.status == self.api.RECOVERY.PURGED
        or state.status == self.api.RECOVERY.PURGE_PENDING
        or state.status == self.api.RECOVERY.UNINDEXED_SUCCESSOR
        or state._authority ~= nil
    if not position_relevant then return state, env end
    if not held_matches_recovery(held, state, env) then
      return recovery(
        self.api.RECOVERY.ROLLBACK_DETECTED,
        "purge_reservation_position_mismatch"), env
    end
    state._purge_reservation = held
  end
  return state, env
end

local function target_precondition(observation)
  if observation.status == "ABSENT" then return {state = "ABSENT"} end
  if observation.status == "VALID" then
    return {state = "PRESENT", digest = observation.wrapper_digest}
  end
  return nil
end

local function index_preflight_allows_stage(index, board_id)
  if index == nil then return true end
  local next_generation = uint.increment(index.generation)
  if not uint.valid(next_generation, 20) then
    return nil, "index_generation_exhausted"
  end
  if index.entries[board_id] == nil then
    local count = 0
    for _ in pairs(index.entries) do count = count + 1 end
    if count >= 256 then return nil, "index_capacity_exhausted" end
  end
  return true
end

function ab_store.new(backend, api, proof_validator)
  assert(type(backend) == "table" and backend.supports_ab_slots == true
      and type(backend.binding) == "function"
      and type(backend.read_slots) == "function"
      and type(backend.read_slot) == "function"
      and type(backend.read_terminal_latch) == "function"
      and type(backend.read_purge_reservation) == "function"
      and type(backend.write_slot) == "function"
      and type(backend.index_lineage_proves) == "function"
      and type(backend.abort_unindexed_slot) == "function"
      and type(backend.erase_invalid_genesis) == "function"
      and type(backend.acquire_purge_reservation) == "function"
      and type(backend.release_purge_reservation) == "function"
      and type(backend.write_terminal_latch) == "function"
      and type(backend.erase_inactive_slot) == "function"
      and type(backend.erase_slot) == "function"
      and type(backend.read_index) == "function"
      and type(backend.write_index_entry) == "function",
    "A/B capsule backend contract is incomplete")
  if proof_validator ~= nil then
    assert(type(proof_validator) == "table"
        and type(proof_validator.validate_new) == "function",
      "capsule proof validator is invalid")
  end
  return setmetatable({
    backend = backend, api = api, proof_validator = proof_validator,
  }, ab_store)
end

local function stage_internal(self, parent_id, board_id, previous, body, allow_quarantined)
  local state, env = inspect_bound(self, parent_id, board_id)
  if not env then return nil, state.reason_code end
  if state.status == self.api.RECOVERY.UNINDEXED_SUCCESSOR then
    return nil, "unindexed_successor_requires_commit"
  end
  local quarantine_purge = allow_quarantined
      and state.status == self.api.RECOVERY.QUARANTINED
      and state._authority ~= nil
  if state.status ~= self.api.RECOVERY.ABSENT
      and state.status ~= self.api.RECOVERY.VERIFIED and not quarantine_purge then
    return nil, state.reason_code
  end
  if state.inactive_slot_invalid then return nil, "inactive_slot_invalid" end
  if state.inactive_slot_unpublishable then
    return nil, "inactive_slot_unpublishable"
  end
  if state.inactive_slot_lineage_pending then
    return nil, "inactive_slot_lineage_pending"
  end
  local capacity_ok, capacity_err = index_preflight_allows_stage(env.index, board_id)
  if not capacity_ok then return nil, capacity_err end

  local capsule
  local authority
  local expected_entry
  local target_id
  local write_generation
  local capsule_err
  if state.status == self.api.RECOVERY.ABSENT then
    if previous ~= nil then return nil, "capsule_stage_anchor_changed" end
    capsule, capsule_err = capsule_schema.genesis(board_id, parent_id, body)
    target_id = "A"
    write_generation = "0"
  else
    authority = state._authority
    expected_entry = state._entry
    local stable_previous = safe_snapshot(previous)
    if not stable_previous or not exact_equal(stable_previous, authority.wrapper.capsule) then
      return nil, "capsule_stage_anchor_changed"
    end
    local proof_validator, proof_err = capsule_proof_context.for_predecessor(
      stable_previous, self.proof_validator)
    if proof_err then return nil, proof_err end
    capsule, capsule_err = capsule_schema.successor(
      stable_previous, body, proof_validator)
    target_id = capsule_slot.next_id(authority.slot_id)
    write_generation = uint.increment(authority.wrapper.write_generation)
  end
  if type(capsule) ~= "table" then return nil, capsule_err or "capsule_seal_failed" end

  local anchor, anchor_err = capsule_slot.index_anchor(env.index)
  if not anchor then return nil, anchor_err end
  local wrapper, wrapper_err = capsule_slot.make(
    target_id, capsule, write_generation, anchor)
  if not wrapper then return nil, wrapper_err end
  local target = env.slots[target_id]
  local target_expected = target_precondition(target)
  if not target_expected then return nil, "inactive_slot_invalid" end
  local precondition = {
    target = target_expected,
    index_anchor = anchor,
  }
  local lifecycle_state = wrapper.capsule.body.lifecycle.state
  if lifecycle_state == "STOPPING" or lifecycle_state == "PURGED" then
    precondition.purge_phase = lifecycle_state
  end
  if expected_entry then
    precondition.indexed_entry = expected_entry
    precondition.authority = {
      slot_id = authority.slot_id,
      wrapper_digest = authority.wrapper_digest,
    }
  end
  local written, write_err = backend_write(
    self.backend, "write_slot", parent_id, target_id, wrapper, precondition)
  if not written then return nil, write_err end
  local observation = {
    status = "VALID", slot_id = target_id, wrapper = wrapper,
    wrapper_digest = assert(capsule_slot.digest(wrapper)),
  }
  return receipt_for(observation, self.api.PHASE.CAPSULE_WRITTEN_UNVERIFIED, expected_entry)
end

function ab_store:stage(parent_id, board_id, previous, body)
  return stage_internal(self, parent_id, board_id, previous, body, false)
end

function ab_store:verify_capsule(receipt)
  local stable = validate_receipt(
    receipt, self.api.PHASE.CAPSULE_WRITTEN_UNVERIFIED, false)
  if not stable then
    return nil, "capsule_receipt_phase_invalid"
  end
  local observation, read_err = backend_read(
    self.backend, "read_slot", stable.parent_id, stable.slot_id)
  if not observation then return nil, read_err end
  if observation.status ~= "VALID" or not receipt_matches_observation(stable, observation) then
    return nil, "capsule_readback_mismatch"
  end
  return receipt_for(
    observation, self.api.PHASE.CAPSULE_READBACK_VERIFIED,
    stable.expected_index_entry)
end

function ab_store:publish_index(receipt)
  local stable = validate_receipt(
    receipt, self.api.PHASE.CAPSULE_READBACK_VERIFIED, false)
  if not stable then
    return nil, "index_publish_receipt_phase_invalid"
  end
  local observation, read_err = backend_read(
    self.backend, "read_slot", stable.parent_id, stable.slot_id)
  if not observation then return nil, read_err end
  if observation.status ~= "VALID" or not receipt_matches_observation(stable, observation) then
    return nil, "capsule_changed_before_index_publish"
  end
  local desired = entry_for_capsule(observation.wrapper.capsule)
  local committed, commit_err = backend_read(
    self.backend, "write_index_entry", desired, stable.preflight_index,
    stable.expected_index_entry, stable.slot_id, stable.wrapper_digest,
    stable.purge_phase)
  if not committed then
    if commit_err == "index_capacity_exhausted"
        or commit_err == "index_generation_exhausted"
        or commit_err == "index_parent_scope_changed"
        or commit_err == "index_board_scope_changed" then
      local aborted, abort_err = backend_write(
        self.backend, "abort_unindexed_slot",
        stable.parent_id, stable.slot_id, stable.wrapper_digest,
        stable.expected_index_entry)
      if not aborted then return nil, abort_err end
    end
    return nil, commit_err
  end
  local result = safe_snapshot(stable)
  result.phase = self.api.PHASE.INDEX_WRITTEN_UNVERIFIED
  result.index_generation = committed.generation
  result.index_digest = committed.digest
  return result
end

function ab_store:verify_index(receipt)
  local stable = validate_receipt(
    receipt, self.api.PHASE.INDEX_WRITTEN_UNVERIFIED, true)
  if not stable then
    return nil, "index_receipt_phase_invalid"
  end
  local index, index_err = backend_read(self.backend, "read_index")
  if not index then return nil, index_err or "index_absent" end
  local exact_index = index.generation == stable.index_generation
      and index.digest == stable.index_digest
  if not exact_index then
    local anchor = {
      state = capsule_slot.PRESENT,
      generation = stable.index_generation,
      digest = stable.index_digest,
    }
    if not anchor_allows_scoped_rebase(self, anchor, index) then
      return nil, "index_readback_mismatch"
    end
  end
  local observation, slot_err = backend_read(
    self.backend, "read_slot", stable.parent_id, stable.slot_id)
  if not observation then return nil, slot_err end
  local desired = observation.status == "VALID"
      and entry_for_capsule(observation.wrapper.capsule) or nil
  if observation.status ~= "VALID" or not receipt_matches_observation(stable, observation)
      or not exact_equal(index.entries[stable.board_id], desired) then
    return nil, "commit_readback_mismatch"
  end
  for other_board_id, entry in pairs(index.entries) do
    if other_board_id ~= stable.board_id and entry.parent_id == stable.parent_id then
      return nil, "commit_parent_scope_changed"
    end
  end
  local complete = safe_snapshot(stable)
  complete.phase = self.api.PHASE.COMMIT_READBACK_VERIFIED
  complete.index_generation = index.generation
  complete.index_digest = index.digest
  complete.durability_caveat = self.api.DURABILITY.caveat_code
  return complete
end

local function save_internal(self, parent_id, board_id, previous, body, allow_quarantined)
  local staged, stage_err = stage_internal(
    self, parent_id, board_id, previous, body, allow_quarantined)
  if not staged then return nil, stage_err end
  local capsule_verified, capsule_err = self:verify_capsule(staged)
  if not capsule_verified then return nil, capsule_err end
  local indexed, index_err = self:publish_index(capsule_verified)
  if not indexed then return nil, index_err end
  return self:verify_index(indexed)
end

function ab_store:save_with_readback(parent_id, board_id, previous, body)
  return save_internal(self, parent_id, board_id, previous, body, false)
end

local function public_recovery(state, api)
  local result = {}
  for _, key in ipairs({
    "status", "reason_code", "board_id", "parent_id", "slot_id",
    "generation", "digest", "predecessor_digest", "lifecycle_state",
    "migration_phase",
    "inactive_slot_invalid", "inactive_slot_unpublishable",
    "inactive_slot_lineage_pending",
  }) do
    result[key] = state[key]
  end
  if state._entry and state._entry.state == "QUARANTINED" then
    result.status = api.RECOVERY.QUARANTINED
    result.reason_code = "index_entry_quarantined"
    result.generation = state._entry.capsule_generation
    result.digest = state._entry.capsule_digest
    if state._authority then
      result.slot_id = state._authority.slot_id
      result.predecessor_digest =
        state._authority.wrapper.capsule.predecessor_digest
      result.lifecycle_state =
        state._authority.wrapper.capsule.body.lifecycle.state
    else
      result.slot_id = nil
      result.predecessor_digest = nil
      result.lifecycle_state = nil
    end
  elseif state._orphan_genesis then
    result.slot_id = nil
    result.generation = nil
    result.digest = nil
    result.predecessor_digest = nil
    result.lifecycle_state = nil
  elseif state.resume_receipt then
    result.resume_receipt = safe_snapshot(state.resume_receipt)
  end
  if state._purge_reservation then
    result.purge_resume_required = true
    result.purge_reservation = safe_snapshot(state._purge_reservation)
  end
  return result
end

function ab_store:recover(parent_id, board_id)
  local state = inspect_bound(self, parent_id, board_id)
  return public_recovery(state, self.api)
end

-- One fresh inspection supplies both the recovery decision and its exact
-- indexed capsule. This is not retained across calls or storage mutations.
function ab_store:read_exact_authority(parent_id, board_id)
  local state = inspect_bound(self, parent_id, board_id)
  local capsule = state.status == self.api.RECOVERY.VERIFIED
      and state._authority.wrapper.capsule or nil
  -- Production slot validation already returned an unretained owned snapshot.
  -- Other backend implementations keep the defensive public-copy boundary.
  if capsule and self.backend.owned_slot_snapshots ~= true then
    capsule = safe_snapshot(capsule)
  end
  return capsule, public_recovery(state, self.api)
end

function ab_store:read_capsule(parent_id, board_id)
  local state, env = inspect_bound(self, parent_id, board_id)
  if state.status == self.api.RECOVERY.VERIFIED then
    return safe_snapshot(state._authority.wrapper.capsule)
  end
  if state.status == self.api.RECOVERY.UNINDEXED_SUCCESSOR
      and state._entry ~= nil and state._entry.state == "ACTIVE" then
    if env then
      for _, slot_id in ipairs(SLOT_IDS) do
        local observation = env.slots[slot_id]
        if observation.status == "VALID"
            and capsule_slot.matches_index_entry(observation.wrapper, state._entry) then
          return safe_snapshot(observation.wrapper.capsule)
        end
      end
    end
  end
  return nil, state.status == self.api.RECOVERY.PURGED
      and "capsule_purged" or "capsule_not_committed"
end

-- Explicitly privileged path used only to finish recovery/terminalization.  It
-- returns the exact indexed authority and never an unindexed successor.
function ab_store:read_quarantined_capsule_for_recovery(parent_id, board_id)
  local state = inspect_bound(self, parent_id, board_id)
  if (state.status == self.api.RECOVERY.QUARANTINED
        or state.status == self.api.RECOVERY.UNINDEXED_SUCCESSOR)
      and state._entry and state._entry.state == "QUARANTINED"
      and state._authority
      and capsule_slot.matches_index_entry(
        state._authority.wrapper, state._entry)
      and exact_equal(
        entry_for_capsule(state._authority.wrapper.capsule), state._entry) then
    return safe_snapshot(state._authority.wrapper.capsule)
  end
  return nil, "quarantined_capsule_not_authoritative"
end

function ab_store:resume_with_readback(parent_id, board_id)
  local state, env = inspect_bound(self, parent_id, board_id)
  if state._invalid_genesis_slot == "A" then
    local erased, erase_err = backend_write(
      self.backend, "erase_invalid_genesis", parent_id)
    if not erased then return nil, erase_err end
    local cleaned = inspect_bound(self, parent_id, board_id)
    if cleaned.status ~= self.api.RECOVERY.ABSENT then
      return nil, cleaned.reason_code
    end
    cleaned.reason_code = "torn_unindexed_genesis_erased"
    return public_recovery(cleaned, self.api)
  end
  if state._orphan_genesis and state._candidate then
    local aborted, abort_err = backend_write(
      self.backend, "abort_unindexed_slot", parent_id,
      state._candidate.slot_id, state._candidate.wrapper_digest, nil)
    if not aborted then return nil, abort_err end
    local cleaned = inspect_bound(self, parent_id, board_id)
    if cleaned.status ~= self.api.RECOVERY.ABSENT
        and not (cleaned.status == self.api.RECOVERY.QUARANTINED
          and cleaned._candidate == nil) then
      return nil, cleaned.reason_code
    end
    if cleaned.status == self.api.RECOVERY.ABSENT then
      cleaned.reason_code = "uncommitted_genesis_erased"
    end
    return public_recovery(cleaned, self.api)
  end
  if state.status == self.api.RECOVERY.VERIFIED
      and state.inactive_slot_invalid and state._authority and env then
    local inactive_slot = capsule_slot.next_id(state._authority.slot_id)
    local repaired, repair_err = backend_write(
      self.backend, "erase_inactive_slot", parent_id, inactive_slot,
      env.index, {
        slot_id = state._authority.slot_id,
        wrapper_digest = state._authority.wrapper_digest,
      })
    if not repaired then return nil, repair_err end
    local cleaned = inspect_bound(self, parent_id, board_id)
    if cleaned.status ~= self.api.RECOVERY.VERIFIED
        or cleaned.inactive_slot_invalid then
      return nil, cleaned.reason_code
    end
    return public_recovery(cleaned, self.api)
  end
  if state.status == self.api.RECOVERY.VERIFIED
      and state.inactive_slot_unpublishable and state._candidate then
    local aborted, abort_err = backend_write(
      self.backend, "abort_unindexed_slot", parent_id,
      state._candidate.slot_id, state._candidate.wrapper_digest,
      state._entry)
    if not aborted then return nil, abort_err end
    local cleaned = inspect_bound(self, parent_id, board_id)
    if cleaned.status ~= self.api.RECOVERY.VERIFIED then
      return nil, cleaned.reason_code
    end
    return public_recovery(cleaned, self.api)
  end
  if state.status == self.api.RECOVERY.VERIFIED
      and state.inactive_slot_lineage_pending then
    return nil, "inactive_slot_lineage_pending"
  end
  if state.status == self.api.RECOVERY.VERIFIED
      or state.status == self.api.RECOVERY.PURGED then
    return public_recovery(state, self.api)
  end
  if state.status ~= self.api.RECOVERY.UNINDEXED_SUCCESSOR then
    return nil, state.reason_code
  end
  if state._entry and state._entry.state == "QUARANTINED" then
    return nil, "index_entry_quarantined"
  end
  local indexed, index_err = self:publish_index(state.resume_receipt)
  if not indexed then return nil, index_err end
  return self:verify_index(indexed)
end

local function erase_after_purge(self, parent_id, board_id, env)
  local latch_observation = env and env.terminal_latch
      or backend_read(self.backend, "read_terminal_latch", parent_id)
  if not latch_observation or latch_observation.status ~= "VALID" then
    return nil, "terminal_latch_absent"
  end
  local latch = latch_observation.value
  local entry = capsule_terminal.entry(latch)
  if not entry or entry.board_id ~= board_id or entry.parent_id ~= parent_id then
    return nil, "terminal_latch_invalid"
  end
  local terminal_slots = {}
  local nonterminal_slots = {}
  local invalid_slots = {}
  local absent_slots = {}
  for _, slot_id in ipairs(SLOT_IDS) do
    local observation = env.slots[slot_id]
    if observation.status == "VALID"
        and capsule_schema.index_entry_matches(observation.wrapper.capsule, entry) then
      terminal_slots[#terminal_slots + 1] = slot_id
    elseif observation.status == "VALID" then
      nonterminal_slots[#nonterminal_slots + 1] = slot_id
    elseif observation.status == "INVALID" then
      invalid_slots[#invalid_slots + 1] = slot_id
    else
      absent_slots[#absent_slots + 1] = slot_id
    end
  end
  local erase_order = {}
  for _, group in ipairs({
    nonterminal_slots, invalid_slots, terminal_slots, absent_slots,
  }) do
    for _, slot_id in ipairs(group) do erase_order[#erase_order + 1] = slot_id end
  end
  for _, slot_id in ipairs(erase_order) do
    local erased, erase_err = backend_write(
      self.backend, "erase_slot", parent_id, slot_id, latch)
    if not erased then return nil, erase_err end
  end
  local state = inspect_bound(self, parent_id, board_id)
  if state.status ~= self.api.RECOVERY.PURGED then
    return nil, state.reason_code
  end
  return state
end

local function repair_inactive(self, parent_id, state, env)
  if state.inactive_slot_invalid then
    local inactive_slot = capsule_slot.next_id(state._authority.slot_id)
    local repaired, repair_err = backend_write(
      self.backend, "erase_inactive_slot", parent_id, inactive_slot,
      env.index, {
        slot_id = state._authority.slot_id,
        wrapper_digest = state._authority.wrapper_digest,
      })
    if not repaired then return nil, repair_err end
    return true
  end
  if state.inactive_slot_lineage_pending then
    return nil, "indexed_slot_verified_lineage_pending"
  end
  if state.inactive_slot_unpublishable and state._candidate then
    local aborted, abort_err = backend_write(
      self.backend, "abort_unindexed_slot", parent_id,
      state._candidate.slot_id, state._candidate.wrapper_digest,
      state._entry)
    if not aborted then return nil, abort_err end
    return true
  end
  return false
end

local function commit_unindexed(self, state)
  local indexed, index_err = self:publish_index(state.resume_receipt)
  if not indexed then return nil, index_err end
  local verified, verify_err = self:verify_index(indexed)
  if not verified then return nil, verify_err end
  return true
end

function ab_store:begin_purge_with_readback(parent_id, board_id)
  for _ = 1, 6 do
    local state, env = inspect_bound(self, parent_id, board_id)
    if not env then return nil, state.reason_code end
    if state.status == self.api.RECOVERY.PURGED
        or state.status == self.api.RECOVERY.PURGE_PENDING then
      return nil, "purge_finish_required"
    end
    if state.status == self.api.RECOVERY.UNINDEXED_SUCCESSOR then
      local lifecycle = state._candidate
          and state._candidate.wrapper.capsule.body.lifecycle.state
      if lifecycle == "PURGED" then return nil, "purge_finish_required" end
      if lifecycle ~= "ACTIVE" and lifecycle ~= "STOPPING" then
        return nil, "purge_unindexed_lifecycle_invalid"
      end
      local committed, commit_err = commit_unindexed(self, state)
      if not committed then return nil, commit_err end
      goto continue
    end
    local authoritative = state.status == self.api.RECOVERY.VERIFIED
        or (state.status == self.api.RECOVERY.QUARANTINED
          and state._authority ~= nil)
    if not authoritative then return nil, state.reason_code end
    local repaired, repair_err = repair_inactive(
      self, parent_id, state, env)
    if repaired == nil then return nil, repair_err end
    if repaired then goto continue end

    local current = state._authority.wrapper.capsule
    local lifecycle = current.body.lifecycle.state
    if lifecycle ~= "ACTIVE" and lifecycle ~= "STOPPING" then
      return nil, "purge_begin_lifecycle_invalid"
    end
    local reserved, reserve_err = backend_write(
      self.backend, "acquire_purge_reservation", parent_id,
      env.index, lifecycle)
    if not reserved then return nil, reserve_err end
    if lifecycle == "STOPPING" then
      local stopped = inspect_bound(self, parent_id, board_id)
      if not stopped._authority
          or stopped._authority.wrapper.capsule.body.lifecycle.state ~= "STOPPING"
          or not stopped._purge_reservation then
        return nil, stopped.reason_code or "purge_stopping_readback_mismatch"
      end
      return public_recovery(stopped, self.api)
    end
    local body, body_err = capsule_schema.stopping_body(current.body)
    if not body then return nil, body_err or "stopping_body_invalid" end
    local committed, commit_err = save_internal(
      self, parent_id, board_id, current, body, true)
    if not committed then return nil, commit_err end
    if committed.lifecycle_state ~= "STOPPING" then
      return nil, "purge_capsule_lifecycle_mismatch"
    end
    local stopped = inspect_bound(self, parent_id, board_id)
    if not stopped._authority
        or stopped._authority.wrapper.capsule.body.lifecycle.state ~= "STOPPING"
        or not stopped._purge_reservation then
      return nil, stopped.reason_code or "purge_stopping_readback_mismatch"
    end
    do return public_recovery(stopped, self.api) end
    ::continue::
  end
  return nil, "purge_begin_resume_limit"
end

local function terminal_repair_authorized(state, env)
  if state._purge_reservation then return true end
  if not env.index then return false end
  local witness = env.terminal_latch.witness_value
  if env.terminal_latch.witness_status == "VALID"
      and witness and capsule_terminal.matches_index_row(witness, env.index) then
    return true
  end
  local entry = env.index.entries[env.board_id]
  if not entry or entry.state ~= "PURGED" then return false end
  for _, slot_id in ipairs(SLOT_IDS) do
    local observation = env.slots[slot_id]
    if observation.status == "VALID"
        and capsule_schema.index_entry_matches(observation.wrapper.capsule, entry) then
      return true
    end
  end
  return false
end

function ab_store:finish_purge_with_readback(parent_id, board_id)
  for _ = 1, 8 do
    local state, env = inspect_bound(self, parent_id, board_id)
    if not env then return nil, state.reason_code end
    if state.status == self.api.RECOVERY.PURGED then
      local released, release_err = backend_write(
        self.backend, "release_purge_reservation", parent_id)
      if not released then return nil, release_err end
      local terminal = inspect_bound(self, parent_id, board_id)
      if terminal.status ~= self.api.RECOVERY.PURGED then
        return nil, terminal.reason_code or "purge_terminal_readback_mismatch"
      end
      return public_recovery(terminal, self.api)
    end
    if state.status == self.api.RECOVERY.PURGE_PENDING then
      if state._needs_terminal_latch then
        if not terminal_repair_authorized(state, env) then
          return nil, "purge_reservation_required"
        end
        local latched, latch_err = backend_write(
          self.backend, "write_terminal_latch", parent_id, env.index)
        if not latched then return nil, latch_err end
        goto continue
      end
      local erased, erase_err = erase_after_purge(
        self, parent_id, board_id, env)
      if not erased then return nil, erase_err end
      goto continue
    end
    if state.status == self.api.RECOVERY.UNINDEXED_SUCCESSOR then
      local candidate = state._candidate
      local authority = state._authority
      if not candidate or not authority
          or candidate.wrapper.capsule.body.lifecycle.state ~= "PURGED"
          or authority.wrapper.capsule.body.lifecycle.state ~= "STOPPING"
          or not state._purge_reservation then
        return nil, "purge_finish_requires_stopping"
      end
      local committed, commit_err = commit_unindexed(self, state)
      if not committed then return nil, commit_err end
      goto continue
    end
    local authoritative = state.status == self.api.RECOVERY.VERIFIED
        or (state.status == self.api.RECOVERY.QUARANTINED
          and state._authority ~= nil)
    if not authoritative
        or state._authority.wrapper.capsule.body.lifecycle.state ~= "STOPPING" then
      return nil, "purge_finish_requires_stopping"
    end
    local repaired, repair_err = repair_inactive(
      self, parent_id, state, env)
    if repaired == nil then return nil, repair_err end
    if repaired then goto continue end

    local current = state._authority.wrapper.capsule
    local reserved, reserve_err = backend_write(
      self.backend, "acquire_purge_reservation", parent_id,
      env.index, "STOPPING")
    if not reserved then return nil, reserve_err end
    local body, body_err = capsule_schema.purged_body(current.body)
    if not body then return nil, body_err or "purged_body_invalid" end
    local committed, commit_err = save_internal(
      self, parent_id, board_id, current, body, true)
    if not committed then return nil, commit_err end
    if committed.lifecycle_state ~= "PURGED" then
      return nil, "purge_capsule_lifecycle_mismatch"
    end
    ::continue::
  end
  return nil, "purge_finish_resume_limit"
end

local function cleanup_uncommitted_genesis(self, parent_id, board_id, state)
  if state._invalid_genesis_slot == "A" then
    local erased, erase_err = backend_write(
      self.backend, "erase_invalid_genesis", parent_id)
    if not erased then return nil, erase_err end
    local cleaned = inspect_bound(self, parent_id, board_id)
    if cleaned.status ~= self.api.RECOVERY.ABSENT then
      return nil, cleaned.reason_code
    end
    cleaned.reason_code = "torn_unindexed_genesis_erased"
    return public_recovery(cleaned, self.api)
  end
  if state._orphan_genesis and state._candidate then
    local aborted, abort_err = backend_write(
      self.backend, "abort_unindexed_slot", parent_id,
      state._candidate.slot_id, state._candidate.wrapper_digest, nil)
    if not aborted then return nil, abort_err end
    local cleaned = inspect_bound(self, parent_id, board_id)
    if cleaned.status ~= self.api.RECOVERY.ABSENT
        and not (cleaned.status == self.api.RECOVERY.QUARANTINED
          and cleaned._candidate == nil) then
      return nil, cleaned.reason_code
    end
    if cleaned.status == self.api.RECOVERY.ABSENT then
      cleaned.reason_code = "uncommitted_genesis_erased"
    end
    return public_recovery(cleaned, self.api)
  end
  return false
end

function ab_store:purge_with_readback(parent_id, board_id)
  local state = inspect_bound(self, parent_id, board_id)
  local cleaned, cleanup_err = cleanup_uncommitted_genesis(
    self, parent_id, board_id, state)
  if cleaned == nil then return nil, cleanup_err end
  if cleaned then return cleaned end
  if state.status ~= self.api.RECOVERY.PURGED
      and state.status ~= self.api.RECOVERY.PURGE_PENDING then
    local candidate_lifecycle = state._candidate
        and state._candidate.wrapper.capsule.body.lifecycle.state
    if candidate_lifecycle ~= "PURGED" then
      local begun, begin_err = self:begin_purge_with_readback(
        parent_id, board_id)
      if not begun then return nil, begin_err end
    end
  end
  return self:finish_purge_with_readback(parent_id, board_id)
end

return ab_store
