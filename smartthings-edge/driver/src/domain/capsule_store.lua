local canonical = require "domain.canonical"
local capsule_ab_store = require "domain.capsule_ab_store"
local capsule_proof_context = require "domain.capsule_proof_context"
local capsule_schema = require "domain.capsule_schema"
local uint = require "domain.uint"

local store = {}
store.__index = store

store.PHASE = {
  CAPSULE_WRITTEN_UNVERIFIED = "CAPSULE_WRITTEN_UNVERIFIED",
  CAPSULE_READBACK_VERIFIED = "CAPSULE_READBACK_VERIFIED",
  INDEX_WRITTEN_UNVERIFIED = "INDEX_WRITTEN_UNVERIFIED",
  COMMIT_READBACK_VERIFIED = "COMMIT_READBACK_VERIFIED",
}

store.RECOVERY = {
  ABSENT = "ABSENT",
  VERIFIED = "VERIFIED",
  UNINDEXED_SUCCESSOR = "UNINDEXED_SUCCESSOR",
  ROLLBACK_DETECTED = "ROLLBACK_DETECTED",
  QUARANTINED = "QUARANTINED",
  PURGE_PENDING = "PURGE_PENDING",
  PURGED = "PURGED",
}

store.DURABILITY = {
  atomic_commit_assumed = false,
  encrypted_at_rest_assumed = false,
  requires_capsule_readback = true,
  requires_index_readback = true,
  requires_serialized_index_writer = true,
  row_scoped_foreign_index_rebase = true,
  concurrent_last_index_capacity_exact_abort = true,
  terminal_latch_dual_namespace = true,
  terminal_registry_ab_journal = true,
  purge_generation_durable_global_reservation = true,
  whole_snapshot_rollback_requires_external_monotonic_authority = true,
  requires_real_hub_power_loss_validation = true,
  caveat_code = "smartthings_parent_persistence_atomicity_and_encryption_unproven",
}

local function backend_read(backend, method, ...)
  local ok, value, backend_err = pcall(backend[method], backend, ...)
  if not ok or backend_err ~= nil then return nil, "backend_read_failed" end
  return value
end

local function backend_write(backend, method, ...)
  local ok, written = pcall(backend[method], backend, ...)
  if not ok or written ~= true then return nil, "backend_write_failed" end
  return true
end

local function backend_write_index_entry(backend, ...)
  local ok, committed, backend_err = pcall(
    backend.write_index_entry, backend, ...)
  if not ok or type(committed) ~= "table" or backend_err ~= nil then
    return nil, "backend_write_failed"
  end
  return committed
end

local function capsule_receipt(capsule, phase)
  return {
    phase = phase,
    board_id = capsule.board_id,
    parent_id = capsule.parent_id,
    generation = capsule.generation,
    digest = capsule.digest,
    predecessor_digest = capsule.predecessor_digest,
    migration_phase = capsule.body.migration.phase,
    lifecycle_state = capsule.body.lifecycle.state,
  }
end

local function receipt_matches_capsule(receipt, capsule)
  return receipt.board_id == capsule.board_id and receipt.parent_id == capsule.parent_id
      and receipt.generation == capsule.generation and receipt.digest == capsule.digest
      and receipt.predecessor_digest == capsule.predecessor_digest
      and receipt.migration_phase == capsule.body.migration.phase
      and receipt.lifecycle_state == capsule.body.lifecycle.state
end

function store.new(backend, proof_validator)
  if type(backend) == "table" and backend.supports_ab_slots == true then
    local backend_validator = type(backend.proof_validator) == "function"
        and backend:proof_validator() or nil
    if proof_validator ~= nil and proof_validator ~= backend_validator then
      error("capsule proof validator must match the A/B backend", 2)
    end
    return capsule_ab_store.new(backend, store, backend_validator)
  end
  assert(type(backend) == "table"
      and type(backend.read_capsule) == "function"
      and type(backend.write_capsule) == "function"
      and type(backend.read_index) == "function"
      and type(backend.write_index_entry) == "function",
    "capsule store backend contract is incomplete")
  if proof_validator ~= nil and (type(proof_validator) ~= "table"
      or type(proof_validator.validate_new) ~= "function") then
    error("capsule proof validator is invalid", 2)
  end
  return setmetatable({backend = backend, proof_validator = proof_validator}, store)
end

store.AB_BACKEND_API = {
  "read_slots", "read_slot", "read_terminal_latch", "read_purge_reservation",
  "write_slot",
  "abort_unindexed_slot", "erase_invalid_genesis",
  "acquire_purge_reservation", "release_purge_reservation",
  "write_terminal_latch",
  "erase_inactive_slot", "erase_slot",
  "read_index", "write_index_entry",
}

function store:read_capsule(parent_id, expected_board_id)
  local value, read_err = backend_read(self.backend, "read_capsule", parent_id)
  if read_err then return nil, "capsule_backend_read_failed" end
  if value == nil then return nil, "capsule_absent" end
  local stable, snapshot_err = canonical.snapshot(value)
  if not stable then return nil, snapshot_err end
  local valid, err = capsule_schema.validate_capsule(
    stable, expected_board_id, parent_id)
  if not valid then return nil, err end
  return stable
end

function store:read_index()
  local value, read_err = backend_read(self.backend, "read_index")
  if read_err then return nil, "index_backend_read_failed" end
  if value == nil then return nil, "index_absent" end
  local stable, snapshot_err = canonical.snapshot(value)
  if not stable then return nil, snapshot_err end
  local valid, err = capsule_schema.validate_index(stable)
  if not valid then return nil, err end
  return stable
end

function store:stage(parent_id, board_id, previous, body)
  local current, current_err = self:read_capsule(parent_id, board_id)
  if current_err == "capsule_absent" then current = nil
  elseif current_err then return nil, current_err end

  local capsule
  local stable_previous
  if previous == nil then
    if current ~= nil then return nil, "capsule_already_exists" end
    local seal_err
    capsule, seal_err = capsule_schema.genesis(board_id, parent_id, body)
    if not capsule then return nil, seal_err end
  else
    local snapshot_err
    stable_previous, snapshot_err = canonical.snapshot(previous)
    if not stable_previous then return nil, snapshot_err end
    local previous_valid, previous_err = capsule_schema.validate_capsule(
      stable_previous, board_id, parent_id)
    if not previous_valid then return nil, previous_err end
    if current == nil or current.digest ~= stable_previous.digest then
      return nil, "capsule_stage_anchor_changed"
    end
    local seal_err
    local proof_validator, proof_err = capsule_proof_context.for_predecessor(
      stable_previous, self.proof_validator)
    if proof_err then return nil, proof_err end
    capsule, seal_err = capsule_schema.successor(
      stable_previous, body, proof_validator)
    if not capsule then return nil, seal_err end
  end
  local persisted, snapshot_err = canonical.snapshot(capsule)
  if not persisted then return nil, snapshot_err end
  local written = backend_write(
    self.backend, "write_capsule", parent_id, persisted,
    stable_previous and stable_previous.digest or nil)
  if not written then return nil, "capsule_backend_write_failed" end
  return capsule_receipt(capsule, store.PHASE.CAPSULE_WRITTEN_UNVERIFIED)
end

function store:verify_capsule(receipt)
  local stable = canonical.snapshot(receipt)
  if type(stable) ~= "table"
      or stable.phase ~= store.PHASE.CAPSULE_WRITTEN_UNVERIFIED then
    return nil, "capsule_receipt_phase_invalid"
  end
  local capsule, err = self:read_capsule(stable.parent_id, stable.board_id)
  if not capsule then return nil, err end
  if not receipt_matches_capsule(stable, capsule) then
    return nil, "capsule_readback_mismatch"
  end
  return capsule_receipt(capsule, store.PHASE.CAPSULE_READBACK_VERIFIED)
end

local function index_state(receipt)
  if receipt.lifecycle_state == "PURGED" then return "PURGED" end
  if receipt.migration_phase == capsule_schema.MIGRATION_PHASE.QUARANTINED then
    return "QUARANTINED"
  end
  return "ACTIVE"
end

local function expected_entry(receipt)
  return {
    board_id = receipt.board_id,
    parent_id = receipt.parent_id,
    capsule_generation = receipt.generation,
    capsule_digest = receipt.digest,
    state = index_state(receipt),
    migration_phase = receipt.migration_phase,
  }
end

local function entry_equal(left, right)
  if type(left) ~= "table" or type(right) ~= "table" then return false end
  for key, value in pairs(left) do if right[key] ~= value then return false end end
  for key, value in pairs(right) do if left[key] ~= value then return false end end
  return true
end

function store:publish_index(receipt)
  local stable = canonical.snapshot(receipt)
  if type(stable) ~= "table"
      or stable.phase ~= store.PHASE.CAPSULE_READBACK_VERIFIED then
    return nil, "index_publish_receipt_phase_invalid"
  end
  receipt = stable
  local current_capsule, capsule_err = self:read_capsule(
    receipt.parent_id, receipt.board_id)
  if not current_capsule then return nil, capsule_err end
  if not receipt_matches_capsule(receipt, current_capsule) then
    return nil, "capsule_changed_before_index_publish"
  end
  local index, index_err = self:read_index()
  if index_err == "index_absent" then index = nil
  elseif index_err then return nil, index_err end

  local entries = {}
  if index then
    local cloned, clone_err = canonical.snapshot(index.entries)
    if not cloned then return nil, clone_err end
    entries = cloned
  end
  for other_board_id, entry in pairs(entries) do
    if other_board_id ~= receipt.board_id and entry.parent_id == receipt.parent_id
        and entry.state ~= "PURGED" then
      return nil, "index_parent_collision"
    end
  end

  local desired = expected_entry(receipt)
  local existing = entries[receipt.board_id]
  if existing and entry_equal(existing, desired) then
    return {
      phase = store.PHASE.INDEX_WRITTEN_UNVERIFIED,
      board_id = receipt.board_id,
      parent_id = receipt.parent_id,
      generation = receipt.generation,
      digest = receipt.digest,
      predecessor_digest = receipt.predecessor_digest,
      migration_phase = receipt.migration_phase,
      lifecycle_state = receipt.lifecycle_state,
      index_generation = index.generation,
      index_digest = index.digest,
    }
  end
  if existing then
    if existing.parent_id ~= receipt.parent_id
        or existing.capsule_digest ~= receipt.predecessor_digest
        or receipt.generation ~= uint.increment(existing.capsule_generation) then
      return nil, "index_capsule_anchor_mismatch"
    end
  elseif receipt.generation ~= "0" or receipt.predecessor_digest ~= capsule_schema.ZERO_DIGEST then
    return nil, "index_missing_capsule_predecessor"
  end
  -- The backend/coordinator owns the full-index read/modify/seal/write. This
  -- caller supplies one bound entry only and therefore cannot replace another
  -- board's row through an otherwise valid index successor.
  local committed = backend_write_index_entry(
    self.backend, desired, index and index.digest or nil)
  if not committed then return nil, "index_backend_write_failed" end
  local expected_index_generation = index and uint.increment(index.generation) or "0"
  local expected_index_predecessor = index and index.digest or capsule_schema.ZERO_DIGEST
  if committed.generation ~= expected_index_generation
      or committed.predecessor_digest ~= expected_index_predecessor
      or not entry_equal(committed.entries[receipt.board_id], desired) then
    return nil, "index_backend_write_mismatch"
  end
  if index then
    for other_board_id, entry in pairs(index.entries) do
      if other_board_id ~= receipt.board_id then
        local exact = canonical.equal(entry, committed.entries[other_board_id])
        if exact ~= true then return nil, "index_foreign_entry_changed" end
      end
    end
    for other_board_id in pairs(committed.entries) do
      if other_board_id ~= receipt.board_id
          and index.entries[other_board_id] == nil then
        return nil, "index_foreign_entry_changed"
      end
    end
  end
  return {
    phase = store.PHASE.INDEX_WRITTEN_UNVERIFIED,
    board_id = receipt.board_id,
    parent_id = receipt.parent_id,
    generation = receipt.generation,
    digest = receipt.digest,
    predecessor_digest = receipt.predecessor_digest,
    migration_phase = receipt.migration_phase,
    lifecycle_state = receipt.lifecycle_state,
    index_generation = committed.generation,
    index_digest = committed.digest,
  }
end

function store:verify_index(receipt)
  local stable = canonical.snapshot(receipt)
  if type(stable) ~= "table"
      or stable.phase ~= store.PHASE.INDEX_WRITTEN_UNVERIFIED then
    return nil, "index_receipt_phase_invalid"
  end
  receipt = stable
  local index, err = self:read_index()
  if not index then return nil, err end
  if index.generation ~= receipt.index_generation or index.digest ~= receipt.index_digest then
    return nil, "index_readback_mismatch"
  end
  local entry = index.entries[receipt.board_id]
  if not entry_equal(entry, expected_entry(receipt)) then
    return nil, "index_entry_readback_mismatch"
  end
  local capsule, capsule_err = self:read_capsule(receipt.parent_id, receipt.board_id)
  if not capsule then return nil, capsule_err end
  if not receipt_matches_capsule(receipt, capsule) then
    return nil, "capsule_changed_before_commit_readback"
  end
  local complete, clone_err = canonical.clone(receipt)
  if not complete then return nil, clone_err end
  complete.phase = store.PHASE.COMMIT_READBACK_VERIFIED
  complete.durability_caveat = store.DURABILITY.caveat_code
  return complete
end

function store:save_with_readback(parent_id, board_id, previous, body)
  local staged, stage_err = self:stage(parent_id, board_id, previous, body)
  if not staged then return nil, stage_err end
  local capsule_verified, capsule_err = self:verify_capsule(staged)
  if not capsule_verified then return nil, capsule_err end
  local indexed, index_err = self:publish_index(capsule_verified)
  if not indexed then return nil, index_err end
  return self:verify_index(indexed)
end

local function recovery_result(status, reason_code, capsule, entry)
  local result = {status = status, reason_code = reason_code}
  if capsule then
    result.board_id = capsule.board_id
    result.parent_id = capsule.parent_id
    result.generation = capsule.generation
    result.digest = capsule.digest
    result.predecessor_digest = capsule.predecessor_digest
    result.migration_phase = capsule.body.migration.phase
    result.lifecycle_state = capsule.body.lifecycle.state
    if status == store.RECOVERY.UNINDEXED_SUCCESSOR then
      result.resume_receipt = capsule_receipt(
        capsule, store.PHASE.CAPSULE_READBACK_VERIFIED)
    end
  elseif entry then
    result.board_id = entry.board_id
    result.parent_id = entry.parent_id
    result.generation = entry.capsule_generation
    result.digest = entry.capsule_digest
  end
  return result
end

function store:recover(parent_id, board_id)
  local raw_capsule, capsule_read_err = backend_read(self.backend, "read_capsule", parent_id)
  if capsule_read_err then
    return recovery_result(store.RECOVERY.QUARANTINED, "capsule_backend_read_failed")
  end
  local raw_index, index_read_err = backend_read(self.backend, "read_index")
  if index_read_err then
    return recovery_result(store.RECOVERY.QUARANTINED, "index_backend_read_failed")
  end
  if raw_capsule == nil and raw_index == nil then
    return recovery_result(store.RECOVERY.ABSENT, "no_capsule_or_index")
  end

  local index
  if raw_index ~= nil then
    local index_valid, index_err = capsule_schema.validate_index(raw_index)
    if not index_valid then
      return recovery_result(store.RECOVERY.QUARANTINED, index_err)
    end
    index = raw_index
  end
  local entry = index and index.entries[board_id]
  if raw_capsule == nil then
    if entry then
      return recovery_result(store.RECOVERY.QUARANTINED,
        "indexed_capsule_missing", nil, entry)
    end
    return recovery_result(store.RECOVERY.ABSENT, "board_capsule_absent")
  end

  local capsule_valid, capsule_err = capsule_schema.validate_capsule(
    raw_capsule, board_id, parent_id)
  if not capsule_valid then
    return recovery_result(store.RECOVERY.QUARANTINED, capsule_err)
  end
  if not entry then
    if raw_capsule.generation == "0"
        and raw_capsule.predecessor_digest == capsule_schema.ZERO_DIGEST then
      return recovery_result(store.RECOVERY.UNINDEXED_SUCCESSOR,
        "genesis_requires_index_readback", raw_capsule)
    end
    return recovery_result(store.RECOVERY.QUARANTINED,
      "unanchored_non_genesis_capsule", raw_capsule)
  end
  if entry.parent_id ~= parent_id then
    return recovery_result(store.RECOVERY.QUARANTINED,
      "index_parent_mismatch", raw_capsule)
  end
  if entry.capsule_digest == raw_capsule.digest
      and entry.capsule_generation == raw_capsule.generation then
    local current_receipt = capsule_receipt(
      raw_capsule, store.PHASE.CAPSULE_READBACK_VERIFIED)
    if not entry_equal(entry, expected_entry(current_receipt)) then
      return recovery_result(store.RECOVERY.QUARANTINED,
        "index_capsule_metadata_mismatch", raw_capsule)
    end
    return recovery_result(store.RECOVERY.VERIFIED, "capsule_and_index_match", raw_capsule)
  end
  if raw_capsule.predecessor_digest == entry.capsule_digest
      and raw_capsule.generation == uint.increment(entry.capsule_generation) then
    return recovery_result(store.RECOVERY.UNINDEXED_SUCCESSOR,
      "adjacent_capsule_requires_index_readback", raw_capsule)
  end

  -- A full prior capsule is intentionally not kept in the global index. The
  -- generation comparison still distinguishes rollback from a forward gap;
  -- any digest/predecessor ambiguity remains fail-closed.
  if uint.compare(raw_capsule.generation, entry.capsule_generation) <= 0 then
    return recovery_result(store.RECOVERY.ROLLBACK_DETECTED,
      "capsule_generation_not_forward", raw_capsule)
  end
  return recovery_result(store.RECOVERY.QUARANTINED,
    "capsule_chain_divergent", raw_capsule)
end

return store
