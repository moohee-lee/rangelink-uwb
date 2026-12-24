local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;"
    .. edge_root .. "/driver/src/?/init.lua;" .. package.path
package.path = edge_root .. "/../protocol/generated/lua/?.lua;" .. package.path

local board_capsule_backend = require "board_capsule_backend"
local board_capsule_index = require "board_capsule_index"
local canonical = require "domain.canonical"
local capsule_proof = require "domain.capsule_proof"
local capsule_purge_reservation = require "domain.capsule_purge_reservation"
local capsule_schema = require "domain.capsule_schema"
local capsule_slot = require "domain.capsule_slot"
local capsule_store = require "domain.capsule_store"
local capsule_terminal = require "domain.capsule_terminal"
local capsule_terminal_registry = require "domain.capsule_terminal_registry"
local controller_challenge = require "domain.controller_challenge"
local controller_rotation_domain = require "domain.controller_rotation"
local lan_operation_hash = require "domain.lan_operation_hash"

local BOARD_A = "AAAAAAAAAAAAAAAAAAAAAQ"
local BOARD_B = "BBBBBBBBBBBBBBBBBBBBBA"
local BOARD_C = "CCCCCCCCCCCCCCCCCCCCCA"
local PARENT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
local PARENT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
local PARENT_C = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
local RECORD_A = "11111111-1111-4111-8111-111111111111"
local PRIVATE_ALIAS = "Private phone alias"
local PRIVATE_FINGERPRINT = string.rep("F", 42) .. "A"
local SECRET_A = string.rep("S", 42) .. "A"
local SECRET_B = string.rep("T", 42) .. "A"
local SECRET_C = string.rep("U", 42) .. "A"

local function legacy_proof_authority(board_id, secret)
  local token = assert(lan_operation_hash.base64url_decode(secret, 32))
  local board = assert(lan_operation_hash.base64url_decode(board_id, 16))
  local credential = assert(lan_operation_hash.base64url_decode(BOARD_B, 16))
  local proof_key = assert(controller_challenge.derive_proof_key(
    token, board, credential))
  return capsule_proof.new_authority(
    BOARD_B, lan_operation_hash.base64url_encode(proof_key), "1", secret)
end

local completed = 0

local function test(name, body)
  local ok, err = require("domain.computation_cache").run(body)
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end

local function equal(actual, expected)
  assert(actual == expected,
    "expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

local function clone(value)
  if value == nil then return nil end
  local copy, err = canonical.snapshot(value)
  assert(copy, err)
  return copy
end

local function fake_parent(parent_id, board_id, fields)
  local parent = {
    id = parent_id,
    device_network_id = "uwb:" .. board_id,
    fields = fields or {},
    get_calls = {},
    set_calls = {},
    set_mode = nil,
    set_result = nil,
    drop_next_write = false,
    mutate_next_write = nil,
  }
  function parent:get_field(key)
    self.get_calls[#self.get_calls + 1] = key
    if self.get_mode == "throw" then error("injected get failure") end
    return self.fields[key]
  end
  function parent:set_field(key, value, options)
    self.set_calls[#self.set_calls + 1] = {
      key = key, value = clone(value),
      persist = type(options) == "table" and options.persist or nil,
    }
    if self.set_mode == "throw" then error("injected set failure") end
    if self.set_mode == "false" then return false end
    if self.drop_next_write then
      self.drop_next_write = false
    else
      self.fields[key] = clone(value)
      if self.mutate_next_write then
        local mutate = self.mutate_next_write
        self.mutate_next_write = nil
        mutate(self.fields, key)
      end
    end
    if self.set_mode == "throw_after" then error("injected post-set failure") end
    return self.set_result
  end
  return parent
end

local function fake_driver(seed)
  local state = {
    backing = seed or {}, reads = {}, writes = {},
    read_throw = false, write_throw = false, write_throw_after = false,
    drop_next_write = false, mutate_next_write = nil, on_write = nil,
  }
  local proxy = setmetatable({}, {
    __index = function(_, key)
      state.reads[#state.reads + 1] = key
      if state.read_throw then error("injected datastore read failure") end
      return state.backing[key]
    end,
    __newindex = function(_, key, value)
      state.writes[#state.writes + 1] = key
      if state.write_throw then error("injected datastore write failure") end
      if state.drop_next_write then
        state.drop_next_write = false
      else
        state.backing[key] = clone(value)
        if state.mutate_next_write then
          local mutate = state.mutate_next_write
          state.mutate_next_write = nil
          mutate(state.backing[key])
        end
      end
      if state.on_write then state.on_write(key, value) end
      if state.write_throw_after then error("injected datastore post-write failure") end
    end,
  })
  return {datastore = proxy}, state
end

local function body_with_secret(board_id, secret)
  local body = capsule_schema.new_body(board_id)
  body.controller = {
    credential_id = BOARD_B,
    key_id = "1",
    generation = "1",
    epoch = "1",
    credential_kind = "legacy_token",
    credential_material = secret or SECRET_A,
  }
  body.records[RECORD_A] = {
    record_id = RECORD_A,
    registration_id = BOARD_B,
    device_id = BOARD_C,
    fingerprint = PRIVATE_FINGERPRINT,
    alias = PRIVATE_ALIAS,
    authorization_status = "approved",
    status_generation = "1",
    credential_generation = "1",
    board_revision = "1",
    policy_revision = "1",
  }
  return body
end

local function rollback_body(capsule, behavior_floor)
  local body = clone(capsule.body)
  body.rollback.behavior_floor = behavior_floor
  return body
end

local function proof_common(anchor, proof_type)
  return {
    proof_type = proof_type,
    proof_version = capsule_proof.VERSION,
    board_id = anchor.board_id,
    parent_id = anchor.parent_id,
    capsule_generation = anchor.generation,
    capsule_digest = anchor.digest,
  }
end

local function changed_body(system, capsule, snapshot_generation, mutate)
  local body = clone(capsule.body)
  body.control.snapshot_generation = snapshot_generation
  body.snapshot_authority = nil
  if mutate then mutate(body) end
  local authentication = proof_common(
    capsule, capsule_proof.TYPE.AUTHENTICATION)
  authentication.authentication_generation = snapshot_generation
  authentication.controller_generation = body.controller.generation
  authentication.board_epoch = body.controller.epoch
  authentication.session_binding_digest = assert(canonical.digest({
    board_id = capsule.board_id,
    snapshot_generation = snapshot_generation,
  }))
  authentication = assert(
    system.proof_issuer:issue_authentication(authentication))
  local snapshot = proof_common(capsule, capsule_proof.TYPE.SNAPSHOT)
  snapshot.previous_proof_digest = authentication.proof_digest
  snapshot.authentication_proof_digest = authentication.proof_digest
  snapshot.authentication_generation = authentication.authentication_generation
  snapshot.snapshot_generation = snapshot_generation
  snapshot.snapshot_payload_digest = assert(
    capsule_schema.snapshot_projection_digest(body))
  snapshot.board_revision = body.control.last_board_revision
  snapshot.policy_revision = body.control.last_policy_revision
  snapshot = assert(
    system.proof_issuer:issue_snapshot(snapshot, authentication))
  body.snapshot_authority = {
    authentication_proof = authentication,
    snapshot_proof = snapshot,
  }
  return body
end

local function make_capsule(board_id, parent_id, secret)
  return assert(capsule_schema.genesis(
    board_id, parent_id, body_with_secret(board_id, secret)))
end

local function successor(capsule, snapshot_generation)
  return assert(capsule_schema.successor(
    capsule, rollback_body(capsule, snapshot_generation)))
end

local function index_entry(capsule)
  local state = "ACTIVE"
  if capsule.body.lifecycle.state == "PURGED" then state = "PURGED"
  elseif capsule.body.migration.phase == capsule_schema.MIGRATION_PHASE.QUARANTINED then
    state = "QUARANTINED"
  end
  return {
    board_id = capsule.board_id,
    parent_id = capsule.parent_id,
    capsule_generation = capsule.generation,
    capsule_digest = capsule.digest,
    state = state,
    migration_phase = capsule.body.migration.phase,
  }
end

local function new_system(
    board_id, parent_id, driver, coordinator, fields, proof_issuer, proof_validator)
  driver = driver or fake_driver()
  coordinator = coordinator or assert(board_capsule_index.new(driver))
  if proof_issuer == nil and proof_validator == nil then
    proof_issuer, proof_validator = assert(legacy_proof_authority(
      board_id, SECRET_A))
  end
  local parent = fake_parent(parent_id, board_id, fields)
  local backend = assert(board_capsule_backend.new(
    parent, coordinator, proof_validator))
  return {
    driver = driver,
    coordinator = coordinator,
    parent = parent,
    backend = backend,
    store = capsule_store.new(backend, proof_validator),
    proof_issuer = proof_issuer,
    proof_validator = proof_validator,
    authority_material = SECRET_A,
    board_id = board_id,
    parent_id = parent_id,
  }
end

local function commit_genesis(system, secret)
  secret = secret or SECRET_A
  if system.authority_material ~= secret then
    local issuer, validator = assert(legacy_proof_authority(
      system.board_id, secret))
    system.backend = assert(board_capsule_backend.new(
      system.parent, system.coordinator, validator))
    system.store = capsule_store.new(system.backend, validator)
    system.proof_issuer = issuer
    system.proof_validator = validator
    system.authority_material = secret
  end
  local complete, err = system.store:save_with_readback(
    system.parent_id, system.board_id, nil,
    body_with_secret(system.board_id, secret))
  assert(complete, err)
  return assert(system.store:read_capsule(system.parent_id, system.board_id)), complete
end

local function commit_purged_index(system)
  local active = assert(system.store:read_capsule(system.parent_id, system.board_id))
  assert(system.backend:acquire_purge_reservation(
    system.parent_id, assert(system.coordinator:read_index()), "ACTIVE"))
  local stopping = assert(capsule_schema.stopping_body(active.body))
  assert(system.store:save_with_readback(
    system.parent_id, system.board_id, active, stopping))
  local stopped = assert(system.store:read_capsule(system.parent_id, system.board_id))
  local purged = assert(capsule_schema.purged_body(stopped.body))
  assert(system.store:save_with_readback(
    system.parent_id, system.board_id, stopped, purged))
  return assert(system.coordinator:read_index())
end

local function install_terminal_latch(system, terminal_index)
  assert(system.backend:write_terminal_latch(
    system.parent_id, terminal_index))
  local observation = assert(system.backend:read_terminal_latch(system.parent_id))
  equal(observation.status, "VALID")
  return observation.value
end

local function reserve_purge(system, lifecycle_state)
  assert(system.backend:acquire_purge_reservation(
    system.parent_id, assert(system.coordinator:read_index()), lifecycle_state))
end

local function slot_value(system, slot_id)
  return system.parent.fields[board_capsule_backend.SLOT_FIELD[slot_id]]
end

local function install_wrapper(system, slot_id, capsule, write_generation, anchor)
  local wrapper = assert(capsule_slot.make(
    slot_id, capsule, write_generation, anchor))
  system.parent.fields[board_capsule_backend.SLOT_FIELD[slot_id]] = wrapper
  return wrapper
end

local function slot_writes(parent)
  local count = 0
  for _, call in ipairs(parent.set_calls) do
    if call.key == board_capsule_backend.SLOT_FIELD.A
        or call.key == board_capsule_backend.SLOT_FIELD.B then count = count + 1 end
  end
  return count
end

local function selected_terminal_registry(value)
  local coordinator = value.coordinator or value
  return assert(coordinator:read_terminal_registry())
end

local function purge_key(board_id, slot_id)
  return assert(board_capsule_index.purge_reservation_key(board_id, slot_id))
end

local function synthetic_index_entries(count)
  local entries = {}
  for index = 1, count do
    local board_id = string.format("%021dA", index)
    entries[board_id] = {
      board_id = board_id,
      parent_id = string.format(
        "%08x-0000-4000-8000-%012x", index, index),
      capsule_generation = "0",
      capsule_digest = string.format("%064x", index),
      state = "ACTIVE",
      migration_phase = capsule_schema.MIGRATION_PHASE.ABSENT,
    }
  end
  return entries
end

local function synthetic_terminal(board_id, parent_id, digit)
  local index = assert(capsule_schema.index_genesis({
    [board_id] = {
      board_id = board_id,
      parent_id = parent_id,
      capsule_generation = "9",
      capsule_digest = string.rep(digit or "5", 64),
      state = "PURGED",
      migration_phase = capsule_schema.MIGRATION_PHASE.QUARANTINED,
    },
  }))
  return assert(capsule_terminal.make(index, board_id))
end

test("constructor exposes independent A/B fields and rejects invalid bindings", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local parent = fake_parent(PARENT_A, BOARD_A)
  local value = assert(board_capsule_backend.new(parent, coordinator))
  assert(value.supports_ab_slots)
  equal(board_capsule_backend.SLOT_FIELD.A, capsule_schema.CAPSULE_FIELD)
  assert(board_capsule_backend.SLOT_FIELD.A ~= board_capsule_backend.SLOT_FIELD.B)
  assert(board_capsule_backend.new(
    fake_parent(string.upper(PARENT_A), BOARD_A), coordinator) == nil)
  assert(board_capsule_backend.new(fake_parent(PARENT_A, "invalid"), coordinator) == nil)
  assert(board_capsule_backend.new(parent, {read_index = function() end}) == nil)
  assert(type(value.read_capsule) == "nil" and type(value.write_capsule) == "nil")
  equal(assert(board_capsule_index.new(driver)), coordinator)
  local store = capsule_store.new(value)
  local recovered = store:recover(PARENT_A, BOARD_B)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  equal(recovered.reason_code, "capsule_backend_binding_mismatch")
  collectgarbage("collect")
  assert(value:read_slots(PARENT_A))
  local _, different_validator = assert(capsule_proof.new_authority(
    BOARD_B, SECRET_B, "1"))
  local ok = pcall(capsule_store.new, value, different_validator)
  assert(not ok)
end)

test("slot wrapper is exact board parent slot capsule and preflight bound", function()
  local capsule = make_capsule(BOARD_A, PARENT_A)
  local wrapper = assert(capsule_slot.make(
    "A", capsule, "0", {state = capsule_slot.ABSENT}))
  assert(capsule_slot.validate(wrapper, BOARD_A, PARENT_A, "A"))
  local changed = clone(wrapper)
  changed.slot_id = "B"
  assert(capsule_slot.validate(changed, BOARD_A, PARENT_A, "A") == nil)
  changed = clone(wrapper)
  changed.extra = true
  assert(capsule_slot.validate(changed) == nil)
  changed = clone(wrapper)
  changed.capsule_digest = string.rep("0", 64)
  assert(capsule_slot.validate(changed) == nil)
  changed = clone(wrapper)
  changed.preflight_index = {state = "PRESENT", generation = "0"}
  assert(capsule_slot.validate(changed) == nil)
  changed = clone(wrapper)
  changed.board_id = nil
  assert(capsule_slot.validate(changed) == nil)
  changed = clone(wrapper)
  changed.parent_id = PARENT_B
  assert(capsule_slot.validate(changed) == nil)
  changed = clone(wrapper)
  changed.write_generation = "1"
  assert(capsule_slot.validate(changed) == nil)
  assert(capsule_slot.make(
    "A", capsule, "1", {state = capsule_slot.ABSENT}) == nil)
end)

test("all backend instances for one parent share a mutation critical section", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local parent = fake_parent(PARENT_A, BOARD_A)
  local first = assert(board_capsule_backend.new(parent, coordinator))
  local second = assert(board_capsule_backend.new(parent, coordinator))
  local capsule = make_capsule(BOARD_A, PARENT_A)
  local anchor = {state = capsule_slot.ABSENT}
  local wrapper = assert(capsule_slot.make("A", capsule, "0", anchor))
  local precondition = {target = {state = "ABSENT"}, index_anchor = anchor}
  local nested_error
  parent.mutate_next_write = function()
    local written, err = second:write_slot(
      PARENT_A, "A", wrapper, precondition)
    assert(not written)
    nested_error = err
  end
  assert(first:write_slot(PARENT_A, "A", wrapper, precondition))
  equal(nested_error, "capsule_backend_busy")
end)

test("direct backend refuses genesis replacement and forged non-genesis promotion", function()
  local driver, driver_state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  local first = make_capsule(BOARD_A, PARENT_A)
  local anchor = {state = capsule_slot.ABSENT}
  local first_wrapper = assert(capsule_slot.make("A", first, "0", anchor))
  assert(system.backend:write_slot(PARENT_A, "A", first_wrapper, {
    target = {state = "ABSENT"}, index_anchor = anchor,
  }))
  local first_digest = assert(capsule_slot.digest(first_wrapper))
  local alternate_body = body_with_secret(BOARD_A, SECRET_B)
  local alternate = assert(capsule_schema.genesis(BOARD_A, PARENT_A, alternate_body))
  local replacement = assert(capsule_slot.make("A", alternate, "0", anchor))
  local written, write_err = system.backend:write_slot(
    PARENT_A, "A", replacement, {
      target = {state = "PRESENT", digest = first_digest},
      index_anchor = anchor,
    })
  assert(not written); equal(write_err, "slot_genesis_precondition_failed")
  equal(slot_value(system, "A").capsule.digest, first.digest)

  local second = successor(first, "1")
  local second_wrapper = assert(capsule_slot.make("B", second, "1", anchor))
  install_wrapper(system, "B", second, "1", anchor)
  local committed, commit_err = system.backend:write_index_entry(
    index_entry(second), anchor, nil, "B",
    assert(capsule_slot.digest(second_wrapper)))
  assert(not committed); equal(commit_err, "index_entry_genesis_mismatch")
  equal(#driver_state.writes, 0)
end)

test("candidate abort can never erase the indexed predecessor", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  assert(system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  local indexed_wrapper = slot_value(system, "A")
  local indexed_digest = assert(capsule_slot.digest(indexed_wrapper))
  local current_index = assert(system.coordinator:read_index())
  local erased, err = system.backend:abort_unindexed_slot(
    PARENT_A, "A", indexed_digest, current_index.entries[BOARD_A])
  assert(not erased); equal(err, "candidate_abort_target_changed")
  equal(slot_value(system, "A").capsule.digest, first.digest)
end)

test("genesis writes A readback then index and preserves B absent", function()
  local driver, driver_state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A)))
  equal(staged.phase, capsule_store.PHASE.CAPSULE_WRITTEN_UNVERIFIED)
  equal(staged.slot_id, "A")
  assert(slot_value(system, "A") and slot_value(system, "B") == nil)
  assert(driver_state.backing[capsule_schema.INDEX_KEY] == nil)
  equal(system.parent.set_calls[1].persist, true)

  local verified = assert(system.store:verify_capsule(staged))
  local published = assert(system.store:publish_index(verified))
  local complete = assert(system.store:verify_index(published))
  equal(complete.phase, capsule_store.PHASE.COMMIT_READBACK_VERIFIED)
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.VERIFIED)
  equal(assert(system.store:read_capsule(PARENT_A, BOARD_A)).digest, staged.digest)
end)

test("exact authority is freshly inspected once and rejects changed or unpublished storage", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  system.parent.get_calls = {}
  system.store:recover(PARENT_A, BOARD_A)
  system.store:read_capsule(PARENT_A, BOARD_A)
  local duplicated_reads = #system.parent.get_calls
  system.parent.get_calls = {}
  local value, recovery = system.store:read_exact_authority(PARENT_A, BOARD_A)
  equal(recovery.status, capsule_store.RECOVERY.VERIFIED)
  equal(value.digest, first.digest)
  assert(#system.parent.get_calls > 0 and #system.parent.get_calls < duplicated_reads)
  value.body.controller.credential_material = "corrupted returned copy"
  equal(assert(system.store:read_exact_authority(PARENT_A, BOARD_A)).digest, first.digest)
  system.parent.get_mode = "throw"
  value, recovery = system.store:read_exact_authority(PARENT_A, BOARD_A)
  assert(value == nil and recovery.status ~= capsule_store.RECOVERY.VERIFIED)
  system.parent.get_mode = nil
  assert(system.store:stage(PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  value, recovery = system.store:read_exact_authority(PARENT_A, BOARD_A)
  assert(value == nil)
  equal(recovery.status, capsule_store.RECOVERY.UNINDEXED_SUCCESSOR)
  assert(not system.store:read_exact_authority(PARENT_A, BOARD_B))
end)

test("index read uses one owned snapshot and never hides datastore changes", function()
  local driver, backing = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  commit_genesis(system)
  local original = assert(system.coordinator:read_index()) -- warm schema validation cache
  local snapshot, snapshots = canonical.snapshot, 0
  canonical.snapshot = function(value, ...)
    if type(value) == "table" and value.entries and value.generation then
      snapshots = snapshots + 1
    end
    return snapshot(value, ...)
  end
  local owned = assert(system.coordinator:read_index())
  canonical.snapshot = snapshot
  equal(snapshots, 1)
  owned.entries[BOARD_A].state = "PURGED"
  assert(canonical.equal(assert(system.coordinator:read_index()), original))
  backing.backing[capsule_schema.INDEX_KEY].entries[BOARD_A].state = "PURGED"
  assert(not system.coordinator:read_index())
  backing.backing[capsule_schema.INDEX_KEY] = clone(original)
  assert(canonical.equal(assert(system.coordinator:read_index()), original))
  backing.read_throw = true
  assert(not system.coordinator:read_index())
end)

test("owned authority transfer preserves storage and fallback ownership", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  local read_slots, observed = system.backend.read_slots
  function system.backend:read_slots(...)
    observed = assert(read_slots(self, ...))
    return observed
  end
  local owned = assert(system.store:read_exact_authority(PARENT_A, BOARD_A))
  assert(owned == observed.A.wrapper.capsule)
  owned.body.records[RECORD_A].authorization_status = "revoked"
  equal(assert(system.store:read_exact_authority(PARENT_A, BOARD_A)).digest, first.digest)
  system.backend.owned_slot_snapshots = false
  local copied = assert(system.store:read_exact_authority(PARENT_A, BOARD_A))
  assert(copied ~= observed.A.wrapper.capsule)
  copied.body.records[RECORD_A].authorization_status = "revoked"
  equal(observed.A.wrapper.capsule.body.records[RECORD_A].authorization_status, "approved")
end)

test("every index row field remains bound to the current capsule", function()
  local system = new_system(BOARD_A, PARENT_A)
  local capsule = commit_genesis(system)
  local entry = index_entry(capsule)
  assert(capsule_schema.index_entry_matches(capsule, entry))
  for key in pairs(entry) do
    local changed = clone(entry)
    changed[key] = changed[key] .. "x"
    assert(not capsule_schema.index_entry_matches(capsule, changed), key)
    changed[key] = nil
    assert(not capsule_schema.index_entry_matches(capsule, changed), key)
  end
  local read_index = system.backend.read_index
  function system.backend:read_index()
    local index = assert(read_index(self))
    index.entries[BOARD_A].unexpected = true
    return index
  end
  assert(not system.store:read_exact_authority(PARENT_A, BOARD_A))
end)

test("unchanged durable proof reuses validation but observes storage changes", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  assert(system.store:save_with_readback(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  local current = assert(system.store:read_exact_authority(PARENT_A, BOARD_A))
  local proof_context = require "domain.capsule_proof_context"
  local original = proof_context.for_predecessor
  local reconstructed = 0
  proof_context.for_predecessor = function(...)
    reconstructed = reconstructed + 1
    return original(...)
  end
  local reads = #system.parent.get_calls
  for _ = 1, 5 do
    equal(assert(system.store:read_exact_authority(PARENT_A, BOARD_A)).digest,
      current.digest)
  end
  proof_context.for_predecessor = original
  equal(reconstructed, 0)
  assert(#system.parent.get_calls > reads)
  local saved = clone(slot_value(system, "B"))
  slot_value(system, "B").capsule.body.records[RECORD_A].authorization_status = "revoked"
  assert(not system.store:read_exact_authority(PARENT_A, BOARD_A))
  system.parent.fields[board_capsule_backend.SLOT_FIELD.B] = saved
  equal(assert(system.store:read_exact_authority(PARENT_A, BOARD_A)).digest,
    current.digest)
  system.parent.get_mode = "throw"
  assert(not system.store:read_exact_authority(PARENT_A, BOARD_A))
  system.parent.get_mode = nil
  assert(system.store:stage(PARENT_A, BOARD_A, current,
    changed_body(system, current, "2")))
  local value, recovery = system.store:read_exact_authority(PARENT_A, BOARD_A)
  assert(value == nil)
  equal(recovery.status, capsule_store.RECOVERY.UNINDEXED_SUCCESSOR)
end)

test("public receipt APIs reject scalar and non-exact inputs without throwing", function()
  local system = new_system(BOARD_A, PARENT_A)
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A)))
  local verified = assert(system.store:verify_capsule(staged))
  local published = assert(system.store:publish_index(verified))
  local cases = {
    {method = "verify_capsule", err = "capsule_receipt_phase_invalid"},
    {method = "publish_index", err = "index_publish_receipt_phase_invalid"},
    {method = "verify_index", err = "index_receipt_phase_invalid"},
  }
  for _, case in ipairs(cases) do
    for _, malformed in ipairs({true, 7, "receipt", {}}) do
      local ok, value, err = pcall(system.store[case.method], system.store, malformed)
      assert(ok and value == nil); equal(err, case.err)
    end
  end
  for _, item in ipairs({
    {method = "verify_capsule", value = staged,
      err = "capsule_receipt_phase_invalid"},
    {method = "publish_index", value = verified,
      err = "index_publish_receipt_phase_invalid"},
    {method = "verify_index", value = published,
      err = "index_receipt_phase_invalid"},
  }) do
    local malformed = clone(item.value)
    malformed.unexpected = true
    local ok, value, err = pcall(system.store[item.method], system.store, malformed)
    assert(ok and value == nil); equal(err, item.err)
  end
  assert(system.store:verify_index(published))
end)

test("successor uses inactive slot and indexed predecessor remains authoritative", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  local first_wrapper_bytes = assert(canonical.encode(slot_value(system, "A")))
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  equal(staged.slot_id, "B")
  equal(assert(canonical.encode(slot_value(system, "A"))), first_wrapper_bytes)
  equal(assert(system.store:read_capsule(PARENT_A, BOARD_A)).digest, first.digest)
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.UNINDEXED_SUCCESSOR)
  local blocked, blocked_err = system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "2"))
  assert(not blocked); equal(blocked_err, "unindexed_successor_requires_commit")

  local published = assert(system.store:publish_index(
    assert(system.store:verify_capsule(staged))))
  assert(system.store:verify_index(published))
  equal(assert(system.store:read_capsule(PARENT_A, BOARD_A)).digest, staged.digest)
  assert(slot_value(system, "A") ~= nil and slot_value(system, "B") ~= nil)
end)

test("third generation alternates to A without erasing indexed B", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  assert(system.store:save_with_readback(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  local second = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  local indexed_b = assert(canonical.encode(slot_value(system, "B")))
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, second, changed_body(system, second, "2")))
  equal(staged.slot_id, "A")
  equal(assert(canonical.encode(slot_value(system, "B"))), indexed_b)
end)

test("corrupt index is rejected after latch check and before slot access", function()
  local driver, driver_state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  driver_state.backing[capsule_schema.INDEX_KEY] = {corrupt = true}
  local value = system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A))
  assert(not value)
  equal(#system.parent.get_calls, 1)
  equal(system.parent.get_calls[1], board_capsule_backend.TERMINAL_FIELD)
  equal(slot_writes(system.parent), 0)
end)

test("missing or index-ahead head blocks every new slot write", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  local writes = slot_writes(system.parent)
  system.parent.fields[board_capsule_backend.SLOT_FIELD.A] = nil
  local value = system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1"))
  assert(not value); equal(slot_writes(system.parent), writes)

  system = new_system(BOARD_A, PARENT_A)
  first = commit_genesis(system)
  assert(system.store:save_with_readback(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  local second = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  system.parent.fields[board_capsule_backend.SLOT_FIELD.B] = nil
  writes = slot_writes(system.parent)
  value = system.store:stage(
    PARENT_A, BOARD_A, second, changed_body(system, second, "2"))
  assert(not value); equal(slot_writes(system.parent), writes)
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.ROLLBACK_DETECTED)
end)

test("foreign parent occupancy blocks genesis with zero slot writes", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local foreign = make_capsule(BOARD_B, PARENT_A, SECRET_B)
  assert(coordinator:write_index_for_board(
    BOARD_B, PARENT_A, index_entry(foreign),
    {state = capsule_slot.ABSENT}, nil))
  local system = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local value, err = system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A))
  assert(not value); equal(err, "index_parent_collision")
  equal(slot_writes(system.parent), 0)
end)

test("foreign parent race exact-erases the losing staged genesis", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local system = new_system(BOARD_A, PARENT_A, driver, coordinator)
  assert(system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A, SECRET_A)))
  local foreign = make_capsule(BOARD_B, PARENT_A, SECRET_B)
  assert(coordinator:write_index_for_board(
    BOARD_B, PARENT_A, index_entry(foreign),
    {state = capsule_slot.ABSENT}, nil))
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  equal(recovered.reason_code, "unindexed_genesis_parent_collision")
  assert(recovered.digest == nil and recovered.generation == nil)
  local cleaned = assert(system.store:resume_with_readback(PARENT_A, BOARD_A))
  equal(cleaned.status, capsule_store.RECOVERY.QUARANTINED)
  equal(cleaned.reason_code, "index_parent_collision")
  assert(slot_value(system, "A") == nil and slot_value(system, "B") == nil)
end)

test("index capacity and generation exhaustion fail before slot staging", function()
  local full_index = assert(capsule_schema.index_genesis(
    synthetic_index_entries(256)))
  local driver = fake_driver({[capsule_schema.INDEX_KEY] = full_index})
  local system = new_system(BOARD_A, PARENT_A, driver)
  local value, err = system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A))
  assert(not value); equal(err, "index_capacity_exhausted")
  equal(slot_writes(system.parent), 0)

  local exhausted = assert(capsule_schema.seal_index({
    schema_version = capsule_schema.VERSION,
    generation = string.rep("9", 20),
    predecessor_digest = string.rep("1", 64),
    entries = {},
  }))
  driver = fake_driver({[capsule_schema.INDEX_KEY] = exhausted})
  system = new_system(BOARD_A, PARENT_A, driver)
  value, err = system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A))
  assert(not value); equal(err, "index_generation_exhausted")
  equal(slot_writes(system.parent), 0)
end)

test("last-row race aborts and readback-erases the losing genesis slot", function()
  local base = assert(capsule_schema.index_genesis(
    synthetic_index_entries(255)))
  local driver, driver_state = fake_driver({
    [capsule_schema.INDEX_KEY] = base,
  })
  local coordinator = assert(board_capsule_index.new(driver))
  local a = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local b = new_system(BOARD_B, PARENT_B, driver, coordinator)
  local staged_a = assert(a.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A, SECRET_A)))
  assert(b.store:save_with_readback(
    PARENT_B, BOARD_B, nil, body_with_secret(BOARD_B, SECRET_B)))
  local verified_a = assert(a.store:verify_capsule(staged_a))
  local value, err = a.store:publish_index(verified_a)
  assert(not value); equal(err, "index_capacity_exhausted")
  assert(slot_value(a, "A") == nil and slot_value(a, "B") == nil)
  equal(a.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.ABSENT)
  local persisted = assert(canonical.encode(
    driver_state.backing[capsule_schema.INDEX_KEY]))
  assert(not string.find(persisted, SECRET_A, 1, true))
end)

test("corrupt inactive slot permits indexed fallback but blocks overwrite", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  system.parent.fields[board_capsule_backend.SLOT_FIELD.B] =
    "torn bytes " .. SECRET_B
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.VERIFIED)
  assert(recovered.inactive_slot_invalid)
  equal(assert(system.store:read_capsule(PARENT_A, BOARD_A)).digest, first.digest)
  local writes = slot_writes(system.parent)
  local value, err = system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1"))
  assert(not value); equal(err, "inactive_slot_invalid")
  equal(slot_writes(system.parent), writes)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  assert(slot_value(system, "A") == nil and slot_value(system, "B") == nil)
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGED)
end)

test("corrupt indexed slot never falls forward from an unindexed candidate", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  local index = assert(system.coordinator:read_index())
  local next_capsule = successor(first, "1")
  install_wrapper(system, "B", next_capsule, "1", assert(capsule_slot.index_anchor(index)))
  system.parent.fields[board_capsule_backend.SLOT_FIELD.A].capsule.digest =
    string.rep("0", 64)
  local writes = slot_writes(system.parent)
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  local value = system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "2"))
  assert(not value); equal(slot_writes(system.parent), writes)
end)

test("equal generation divergence and generation gap never select highest", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  local index = assert(system.coordinator:read_index())
  local alternate_body = body_with_secret(BOARD_A)
  alternate_body.control.snapshot_generation = "7"
  local alternate = assert(capsule_schema.genesis(BOARD_A, PARENT_A, alternate_body))
  install_wrapper(system, "B", alternate, "0", assert(capsule_slot.index_anchor(index)))
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  equal(recovered.reason_code, "equal_generation_slot_divergence")

  system.parent.fields[board_capsule_backend.SLOT_FIELD.B] = nil
  local second = successor(first, "1")
  local third = successor(second, "2")
  install_wrapper(system, "B", third, "2", assert(capsule_slot.index_anchor(index)))
  recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  equal(recovered.reason_code, "slot_generation_gap")
end)

test("unindexed successor requires semantic adjacency and persisted anchor", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  local next_capsule = successor(first, "1")
  install_wrapper(system, "B", next_capsule, "1", {state = capsule_slot.ABSENT})
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  equal(recovered.reason_code, "unindexed_successor_binding_mismatch")
end)

test("two unindexed genesis slots are ambiguous and never auto-selected", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = make_capsule(BOARD_A, PARENT_A)
  local alternate_body = body_with_secret(BOARD_A)
  alternate_body.control.snapshot_generation = "1"
  local second = assert(capsule_schema.genesis(BOARD_A, PARENT_A, alternate_body))
  install_wrapper(system, "A", first, "0", {state = capsule_slot.ABSENT})
  install_wrapper(system, "B", second, "0", {state = capsule_slot.ABSENT})
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.QUARANTINED)
end)

test("slot B is never accepted as a genesis authority", function()
  local system = new_system(BOARD_A, PARENT_A)
  local capsule = make_capsule(BOARD_A, PARENT_A)
  local anchor = {state = capsule_slot.ABSENT}
  local wrapper = assert(capsule_slot.make("B", capsule, "0", anchor))
  local written, err = system.backend:write_slot(
    PARENT_A, "B", wrapper, {
      target = {state = "ABSENT"}, index_anchor = anchor,
    })
  assert(not written); equal(err, "slot_genesis_precondition_failed")
  install_wrapper(system, "B", capsule, "0", anchor)
  local committed, commit_err = system.backend:write_index_entry(
    index_entry(capsule), anchor, nil, "B",
    assert(capsule_slot.digest(wrapper)))
  assert(not committed); equal(commit_err, "index_entry_genesis_mismatch")
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  equal(recovered.reason_code, "unanchored_or_ambiguous_genesis")
end)

test("set_field nil succeeds while false throw drop and mutation fail closed", function()
  local system = new_system(BOARD_A, PARENT_A)
  system.parent.set_result = nil
  local first = commit_genesis(system)
  local before = slot_writes(system.parent)
  system.parent.set_mode = "false"
  local value, err = system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1"))
  assert(not value); equal(err, "slot_write_failed")
  equal(slot_writes(system.parent), before + 1)
  assert(slot_value(system, "B") == nil)

  system.parent.set_mode = "throw"
  value, err = system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1"))
  assert(not value); equal(err, "slot_write_failed")
  assert(slot_value(system, "B") == nil)

  system.parent.set_mode = nil
  system.parent.drop_next_write = true
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  value, err = system.store:verify_capsule(staged)
  assert(not value); equal(err, "capsule_readback_mismatch")
  assert(system.coordinator:read_index())

  system.parent.mutate_next_write = function(fields, key)
    fields[key].capsule.digest = string.rep("0", 64)
  end
  staged = assert(system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  value, err = system.store:verify_capsule(staged)
  assert(not value); equal(err, "capsule_readback_mismatch")
end)

test("post-slot-write interruption leaves one recoverable unindexed successor", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  system.parent.set_mode = "throw_after"
  local value, err = system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1"))
  assert(not value); equal(err, "slot_write_failed")
  system.parent.set_mode = nil
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.UNINDEXED_SUCCESSOR)
  assert(system.store:resume_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.VERIFIED)
end)

test("proof-bearing staged successor recovers with a fresh restart validator", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  local fresh_validator = assert(
    capsule_proof.validator_for_controller(first.body.controller))
  local fresh_backend = assert(board_capsule_backend.new(
    system.parent, system.coordinator, fresh_validator))
  local fresh_store = capsule_store.new(fresh_backend, fresh_validator)
  equal(fresh_store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.UNINDEXED_SUCCESSOR)
  assert(fresh_store:resume_with_readback(PARENT_A, BOARD_A))
  equal(fresh_store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.VERIFIED)
  equal(assert(fresh_store:read_capsule(PARENT_A, BOARD_A)).digest,
    staged.digest)
end)

test("controller credential rotation derives the next validator from durable state", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  local hardened_body = clone(first.body)
  hardened_body.controller = assert(
    capsule_schema.harden_controller_credential(
      first.body.controller, BOARD_A))
  assert(system.store:save_with_readback(
    PARENT_A, BOARD_A, first, hardened_body))
  local current = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  local plan = assert(controller_rotation_domain.plan(
    BOARD_A, current.body.controller,
    "77777777-7777-4777-8777-777777777777",
    BOARD_C, "2", "2"))
  local transaction = {
    phase = "PREPARE_UNCERTAIN",
    rotation_id = plan.rotation_id,
    rotation_hash = plan.rotation_hash,
    candidate = plan.candidate,
    retiring = plan.active,
    attempt_generation = "1",
    attempt_kind = "prepare",
    message_id = "88888888-8888-4888-8888-888888888888",
    request_digest = string.rep("a", 64),
  }
  local function advance(phase, attempt_kind, attempt_generation)
    local body = clone(current.body)
    transaction.phase = phase
    transaction.attempt_generation = attempt_generation
      or transaction.attempt_generation
    transaction.attempt_kind = attempt_kind or false
    transaction.message_id = attempt_kind
      and "88888888-8888-4888-8888-888888888888" or false
    transaction.request_digest = attempt_kind
      and string.rep("a", 64) or false
    body.controller_rotation = clone(transaction)
    if phase == "FINALIZE_PENDING" then
      body.controller = clone(transaction.candidate)
    end
    assert(system.store:save_with_readback(
      PARENT_A, BOARD_A, current, body))
    current = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  end
  advance("PREPARE_UNCERTAIN", "prepare", "1")
  advance("BOARD_PREPARED", nil, "1")
  advance("PROVE_UNCERTAIN", "prove", "2")
  advance("NEW_PROVEN", nil, "2")
  advance("COMMIT_UNCERTAIN", "commit", "3")
  advance("FINALIZE_PENDING", nil, "3")
  local rotated = current
  equal(rotated.body.controller.generation, "2")
  assert(system.store:save_with_readback(
    PARENT_A, BOARD_A, rotated, rollback_body(rotated, "1")))

  current = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  local restart_validator = assert(
    capsule_proof.validator_for_controller(current.body.controller))
  local restart_backend = assert(board_capsule_backend.new(
    system.parent, system.coordinator, restart_validator))
  local restart_store = capsule_store.new(restart_backend, restart_validator)
  assert(restart_store:purge_with_readback(PARENT_A, BOARD_A))
  equal(restart_store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGED)
end)

test("global coordinator rebases only known foreign interleavings", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local a = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local b = new_system(BOARD_B, PARENT_B, driver, coordinator)
  local c = new_system(BOARD_C, PARENT_C, driver, coordinator)
  local staged_a = assert(a.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A, SECRET_A)))
  commit_genesis(b, SECRET_B)
  commit_genesis(c, SECRET_C)
  local verified_a = assert(a.store:verify_capsule(staged_a))
  local published_a = assert(a.store:publish_index(verified_a))
  assert(a.store:verify_index(published_a))
  local index = assert(coordinator:read_index())
  assert(index.entries[BOARD_A] and index.entries[BOARD_B] and index.entries[BOARD_C])
end)

test("restart-style multi-hop foreign drift rebases by exact row and parent CAS", function()
  local driver, driver_state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local system = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local first = commit_genesis(system)
  assert(system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  local base = assert(coordinator:read_index())
  local foreign_b = make_capsule(BOARD_B, PARENT_B, SECRET_B)
  local entries = clone(base.entries)
  entries[BOARD_B] = index_entry(foreign_b)
  local unknown_first = assert(capsule_schema.index_successor(base, entries))
  local foreign_c = make_capsule(BOARD_C, PARENT_C, SECRET_C)
  entries = clone(unknown_first.entries)
  entries[BOARD_C] = index_entry(foreign_c)
  local unknown_second = assert(
    capsule_schema.index_successor(unknown_first, entries))
  driver_state.backing[capsule_schema.INDEX_KEY] = unknown_second

  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.UNINDEXED_SUCCESSOR)
  assert(system.store:resume_with_readback(PARENT_A, BOARD_A))
  recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.VERIFIED)
  equal(assert(system.store:read_capsule(PARENT_A, BOARD_A)).generation, "1")
end)

test("restart-style multi-hop foreign genesis drift rebases when row stays absent", function()
  local driver, driver_state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local system = new_system(BOARD_A, PARENT_A, driver, coordinator)
  assert(system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A, SECRET_A)))
  local foreign_b = make_capsule(BOARD_B, PARENT_B, SECRET_B)
  local first_index = assert(capsule_schema.index_genesis({
    [BOARD_B] = index_entry(foreign_b),
  }))
  local foreign_c = make_capsule(BOARD_C, PARENT_C, SECRET_C)
  local entries = clone(first_index.entries)
  entries[BOARD_C] = index_entry(foreign_c)
  driver_state.backing[capsule_schema.INDEX_KEY] = assert(
    capsule_schema.index_successor(first_index, entries))
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.UNINDEXED_SUCCESSOR)
  assert(system.store:resume_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.VERIFIED)
end)

test("same-board or parent drift refuses scoped index publication", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local system = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local first = commit_genesis(system)
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  local current_index = assert(coordinator:read_index())
  local alternate = successor(first, "2")
  assert(coordinator:write_index_for_board(
    BOARD_A, PARENT_A, index_entry(alternate),
    assert(capsule_slot.index_anchor(current_index)), current_index.entries[BOARD_A]))
  local value = system.store:publish_index(assert(system.store:verify_capsule(staged)))
  assert(not value)

  driver = fake_driver()
  coordinator = assert(board_capsule_index.new(driver))
  system = new_system(BOARD_A, PARENT_A, driver, coordinator)
  staged = assert(system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A)))
  local foreign = make_capsule(BOARD_B, PARENT_A, SECRET_B)
  assert(coordinator:write_index_for_board(
    BOARD_B, PARENT_A, index_entry(foreign),
    {state = capsule_slot.ABSENT}, nil))
  value = system.store:publish_index(assert(system.store:verify_capsule(staged)))
  assert(not value)
end)

test("index critical section rejects reentrant writer and rereads assignment", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local capsule_a = make_capsule(BOARD_A, PARENT_A)
  local capsule_b = make_capsule(BOARD_B, PARENT_B, SECRET_B)
  local nested_error
  state.on_write = function()
    state.on_write = nil
    local value, err = coordinator:write_index_for_board(
      BOARD_B, PARENT_B, index_entry(capsule_b),
      {state = capsule_slot.ABSENT}, nil)
    assert(not value)
    nested_error = err
  end
  assert(coordinator:write_index_for_board(
    BOARD_A, PARENT_A, index_entry(capsule_a),
    {state = capsule_slot.ABSENT}, nil))
  equal(nested_error, "index_write_busy")
  assert(#state.reads >= 2)
end)

test("dropped or mutated index assignment is never reported committed", function()
  local driver, state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A)))
  local verified = assert(system.store:verify_capsule(staged))
  state.drop_next_write = true
  local value, err = system.store:publish_index(verified)
  assert(not value); equal(err, "index_write_readback_mismatch")
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.UNINDEXED_SUCCESSOR)

  driver, state = fake_driver()
  system = new_system(BOARD_A, PARENT_A, driver)
  staged = assert(system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A)))
  verified = assert(system.store:verify_capsule(staged))
  state.mutate_next_write = function(index) index.digest = string.rep("0", 64) end
  value, err = system.store:publish_index(verified)
  assert(not value); equal(err, "index_write_readback_mismatch")
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.QUARANTINED)
end)

test("resealed fake PURGED index never authorizes latch or ACTIVE-slot erase", function()
  local driver, state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A)))
  local verified = assert(system.store:verify_capsule(staged))
  state.mutate_next_write = function(index)
    local unsigned = clone(index)
    unsigned.digest = nil
    unsigned.entries[BOARD_A].state = "PURGED"
    local resealed = assert(capsule_schema.seal_index(unsigned))
    for key in pairs(index) do index[key] = nil end
    for key, value in pairs(resealed) do index[key] = value end
  end
  local value, err = system.store:publish_index(verified)
  assert(not value); equal(err, "index_write_readback_mismatch")
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  equal(recovered.reason_code, "purged_index_terminal_capsule_missing")
  assert(slot_value(system, "A") ~= nil)
  assert(system.parent.fields[board_capsule_backend.TERMINAL_FIELD] == nil)
  value = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value)
  assert(slot_value(system, "A") ~= nil)
end)

test("one structurally valid forged terminal copy cannot erase ACTIVE state", function()
  local function forged_latch(current_index)
    local unsigned = clone(current_index)
    unsigned.digest = nil
    unsigned.entries[BOARD_A].state = "PURGED"
    unsigned.entries[BOARD_A].migration_phase =
      capsule_schema.MIGRATION_PHASE.QUARANTINED
    return assert(capsule_terminal.make(
      assert(capsule_schema.seal_index(unsigned)), BOARD_A))
  end

  local driver, driver_state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  local active = commit_genesis(system)
  local fake = forged_latch(assert(system.coordinator:read_index()))
  system.parent.fields[board_capsule_backend.TERMINAL_FIELD] = fake
  equal(assert(system.backend:read_terminal_latch(PARENT_A)).status, "INCOMPLETE")
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.QUARANTINED)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A) == nil)
  equal(slot_value(system, "A").capsule.digest, active.digest)

  system.parent.fields[board_capsule_backend.TERMINAL_FIELD] = nil
  driver_state.backing[board_capsule_index.TERMINAL_REGISTRY_KEY_A] = assert(
    capsule_terminal_registry.genesis({[BOARD_A] = fake}))
  equal(assert(system.backend:read_terminal_latch(PARENT_A)).status, "INCOMPLETE")
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.QUARANTINED)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A) == nil)
  equal(slot_value(system, "A").capsule.digest, active.digest)
end)

test("valid cross-bound terminal witnesses are never overwritten", function()
  local function fake_terminal(board_id, parent_id)
    local index = assert(capsule_schema.index_genesis({
      [board_id] = {
        board_id = board_id,
        parent_id = parent_id,
        capsule_generation = "9",
        capsule_digest = string.rep("5", 64),
        state = "PURGED",
        migration_phase = capsule_schema.MIGRATION_PHASE.QUARANTINED,
      },
    }))
    return assert(capsule_terminal.make(index, board_id))
  end

  local driver, driver_state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  commit_genesis(system)
  local terminal_index = commit_purged_index(system)
  local cross_parent = fake_terminal(BOARD_A, PARENT_B)
  driver_state.backing[board_capsule_index.TERMINAL_REGISTRY_KEY_A] = assert(
    capsule_terminal_registry.genesis({[BOARD_A] = cross_parent}))
  local written, err = system.backend:write_terminal_latch(
    PARENT_A, terminal_index)
  assert(not written); equal(err, "terminal_registry_board_conflict")
  equal(selected_terminal_registry(system).entries[BOARD_A].parent_id, PARENT_B)

  driver, driver_state = fake_driver()
  system = new_system(BOARD_A, PARENT_A, driver)
  commit_genesis(system)
  terminal_index = commit_purged_index(system)
  local cross_board = fake_terminal(BOARD_B, PARENT_A)
  driver_state.backing[board_capsule_index.TERMINAL_REGISTRY_KEY_A] = assert(
    capsule_terminal_registry.genesis({[BOARD_B] = cross_board}))
  written, err = system.backend:write_terminal_latch(
    PARENT_A, terminal_index)
  assert(not written); equal(err, "terminal_registry_parent_conflict")
  equal(selected_terminal_registry(system).entries[BOARD_B].board_id, BOARD_B)
end)

test("post-index-write interruption recovers the indexed slot without republish", function()
  local driver, state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A)))
  state.write_throw_after = true
  local value, err = system.store:publish_index(
    assert(system.store:verify_capsule(staged)))
  assert(not value); equal(err, "index_write_failed")
  state.write_throw_after = false
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.VERIFIED)
end)

test("PURGED commit is secret-free erased terminal and cannot resurrect", function()
  local driver, state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  commit_genesis(system, SECRET_A)
  local purged, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(purged, err)
  equal(purged.status, capsule_store.RECOVERY.PURGED)
  assert(slot_value(system, "A") == nil and slot_value(system, "B") == nil)
  local latch = system.parent.fields[board_capsule_backend.TERMINAL_FIELD]
  assert(latch)
  local index = assert(system.coordinator:read_index())
  equal(index.entries[BOARD_A].state, "PURGED")
  local bytes = assert(canonical.encode(state.backing[capsule_schema.INDEX_KEY]))
  assert(not string.find(bytes, SECRET_A, 1, true))
  assert(not string.find(bytes, "credential_material", 1, true))
  local latch_bytes = assert(canonical.encode(latch))
  local witness_bytes = assert(canonical.encode(
    selected_terminal_registry(system)))
  local reservation_bytes = ""
  for _, key in ipairs({
    purge_key(BOARD_A, "A"),
    purge_key(BOARD_A, "B"),
    board_capsule_index.PURGE_RESERVATION_KEY_A,
    board_capsule_index.PURGE_RESERVATION_KEY_B,
  }) do
    if state.backing[key] ~= nil then
      reservation_bytes = reservation_bytes .. assert(canonical.encode(state.backing[key]))
    end
  end
  for _, private_value in ipairs({
    SECRET_A, PRIVATE_ALIAS, PRIVATE_FINGERPRINT,
    "credential_material", "alias", "fingerprint",
  }) do
    assert(not string.find(latch_bytes, private_value, 1, true))
    assert(not string.find(witness_bytes, private_value, 1, true))
    assert(not string.find(reservation_bytes, private_value, 1, true))
  end
  equal(system.store:recover(PARENT_A, BOARD_A).status, capsule_store.RECOVERY.PURGED)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  local before = slot_writes(system.parent)
  local value = system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A))
  assert(not value); equal(slot_writes(system.parent), before)
end)

test("PURGED board keeps its parent identity permanently reserved", function()
  local driver, driver_state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  commit_genesis(first)
  assert(first.store:purge_with_readback(PARENT_A, BOARD_A))
  local replacement = new_system(BOARD_B, PARENT_A, driver, coordinator)
  local value, err = replacement.store:stage(
    PARENT_A, BOARD_B, nil, body_with_secret(BOARD_B, SECRET_B))
  assert(not value); equal(err, "terminal_parent_reserved")
  equal(slot_writes(replacement.parent), 0)
  local foreign = make_capsule(BOARD_B, PARENT_A, SECRET_B)
  value, err = coordinator:write_index_for_board(
    BOARD_B, PARENT_A, index_entry(foreign),
    assert(capsule_slot.index_anchor(assert(coordinator:read_index()))), nil)
  assert(not value); equal(err, "index_parent_terminal_latched")

  driver_state.backing[capsule_schema.INDEX_KEY] = nil
  local rolled_back = new_system(BOARD_C, PARENT_A, driver, coordinator)
  value, err = rolled_back.store:stage(
    PARENT_A, BOARD_C, nil, body_with_secret(BOARD_C, SECRET_C))
  assert(not value); equal(err, "terminal_parent_reserved")
  equal(slot_writes(rolled_back.parent), 0)
  local replay = make_capsule(BOARD_C, PARENT_A, SECRET_C)
  value, err = coordinator:write_index_for_board(
    BOARD_C, PARENT_A, index_entry(replay),
    {state = capsule_slot.ABSENT}, nil)
  assert(not value); equal(err, "index_parent_terminal_latched")
end)

test("terminal registry appends multiple board-parent reservations atomically", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  commit_genesis(first, SECRET_A)
  commit_genesis(second, SECRET_B)
  assert(first.store:purge_with_readback(PARENT_A, BOARD_A))
  local after_first = clone(selected_terminal_registry(coordinator))
  assert(second.store:purge_with_readback(PARENT_B, BOARD_B))
  local after_second = selected_terminal_registry(coordinator)
  equal(after_second.generation, "1")
  equal(assert(canonical.encode(after_second.entries[BOARD_A])),
    assert(canonical.encode(after_first.entries[BOARD_A])))
  equal(after_second.entries[BOARD_B].parent_id, PARENT_B)
end)

test("terminal registry A/B journal preserves authority across a torn slot", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  commit_genesis(first, SECRET_A)
  assert(first.store:purge_with_readback(PARENT_A, BOARD_A))
  local predecessor = clone(selected_terminal_registry(coordinator))
  equal(predecessor.generation, "0")

  state.backing[board_capsule_index.TERMINAL_REGISTRY_KEY_B] = {
    torn = "partial assignment",
  }
  local selected = selected_terminal_registry(coordinator)
  equal(selected.digest, predecessor.digest)
  equal(selected.entries[BOARD_A].parent_id, PARENT_A)

  commit_genesis(second, SECRET_B)
  assert(second.store:purge_with_readback(PARENT_B, BOARD_B))
  selected = selected_terminal_registry(coordinator)
  equal(selected.generation, "1")
  equal(selected.predecessor_digest, predecessor.digest)
  equal(selected.entries[BOARD_A].parent_id, PARENT_A)
  equal(selected.entries[BOARD_B].parent_id, PARENT_B)
  equal(state.backing[board_capsule_index.TERMINAL_REGISTRY_KEY_A].digest,
    predecessor.digest)
end)

test("failed terminal registry append cannot destroy prior board reservations", function()
  for _, fault in ipairs({"drop", "mutate"}) do
    local driver, state = fake_driver()
    local coordinator = assert(board_capsule_index.new(driver))
    local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
    local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
    commit_genesis(first, SECRET_A)
    assert(first.store:purge_with_readback(PARENT_A, BOARD_A))
    local predecessor = clone(selected_terminal_registry(coordinator))
    commit_genesis(second, SECRET_B)
    commit_purged_index(second)
    if fault == "drop" then
      state.drop_next_write = true
    else
      state.mutate_next_write = function(stored)
        stored.digest = string.rep("0", 64)
      end
    end
    local value, err = second.store:purge_with_readback(PARENT_B, BOARD_B)
    assert(not value); equal(err, "terminal_registry_readback_mismatch")
    local selected = selected_terminal_registry(coordinator)
    equal(selected.digest, predecessor.digest)
    equal(selected.entries[BOARD_A].parent_id, PARENT_A)
    assert(selected.entries[BOARD_B] == nil)
    assert(second.store:purge_with_readback(PARENT_B, BOARD_B))
    selected = selected_terminal_registry(coordinator)
    equal(selected.entries[BOARD_A].parent_id, PARENT_A)
    equal(selected.entries[BOARD_B].parent_id, PARENT_B)
  end
end)

test("terminal registry lineage ambiguity is rollback detected without erase", function()
  local driver, state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  commit_genesis(system)
  local terminal_index = commit_purged_index(system)
  install_terminal_latch(system, terminal_index)
  local writes = slot_writes(system.parent)
  state.backing[board_capsule_index.TERMINAL_REGISTRY_KEY_B] = assert(
    capsule_terminal_registry.genesis({
      [BOARD_B] = synthetic_terminal(BOARD_B, PARENT_B, "7"),
    }))
  local value, err = system.coordinator:read_terminal_registry()
  assert(not value); equal(err, "terminal_registry_rollback_detected")
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.ROLLBACK_DETECTED)
  equal(recovered.reason_code, "terminal_registry_rollback_detected")
  assert(system.store:read_capsule(PARENT_A, BOARD_A) == nil)
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_registry_rollback_detected")
  equal(slot_writes(system.parent), writes)
  assert(slot_value(system, "A") or slot_value(system, "B"))
end)

test("terminal registry rejects a valid non-adjacent higher generation", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = assert(capsule_terminal_registry.genesis({
    [BOARD_A] = synthetic_terminal(BOARD_A, PARENT_A, "5"),
  }))
  local entries = clone(first.entries)
  entries[BOARD_B] = synthetic_terminal(BOARD_B, PARENT_B, "6")
  local second = assert(capsule_terminal_registry.successor(first, entries))
  entries = clone(second.entries)
  entries[BOARD_C] = synthetic_terminal(BOARD_C, PARENT_C, "7")
  local third = assert(capsule_terminal_registry.successor(second, entries))
  state.backing[board_capsule_index.TERMINAL_REGISTRY_KEY_A] = first
  state.backing[board_capsule_index.TERMINAL_REGISTRY_KEY_B] = third
  local value, err = coordinator:read_terminal_registry()
  assert(not value); equal(err, "terminal_registry_rollback_detected")
end)

test("atomic terminal registry fences board and parent after every cut prefix", function()
  local driver, driver_state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local system = new_system(BOARD_A, PARENT_A, driver, coordinator)
  commit_genesis(system)
  commit_purged_index(system)
  system.parent.drop_next_write = true
  local value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_latch_readback_mismatch")
  local terminal_registry = selected_terminal_registry(coordinator)
  equal(terminal_registry.entries[BOARD_A].parent_id, PARENT_A)

  driver_state.backing[capsule_schema.INDEX_KEY] = nil
  system.parent.fields = {}
  local replacement = new_system(BOARD_B, PARENT_A, driver, coordinator)
  value, err = replacement.store:stage(
    PARENT_A, BOARD_B, nil, body_with_secret(BOARD_B, SECRET_B))
  assert(not value); equal(err, "terminal_parent_reserved")
  equal(slot_writes(replacement.parent), 0)
  local remapped = new_system(BOARD_A, PARENT_B, driver, coordinator)
  value, err = remapped.store:stage(
    PARENT_B, BOARD_A, nil, body_with_secret(BOARD_A, SECRET_A))
  assert(not value); equal(err, "terminal_board_reserved")
  equal(slot_writes(remapped.parent), 0)
end)

test("terminal latch defeats index-only and slot-only rollback replay", function()
  local driver, driver_state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  commit_genesis(system)
  local old_index = clone(assert(system.coordinator:read_index()))
  local old_slot = clone(slot_value(system, "A"))
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  local terminal_index = clone(assert(system.coordinator:read_index()))
  local latch = clone(system.parent.fields[board_capsule_backend.TERMINAL_FIELD])
  assert(latch)

  driver_state.backing[capsule_schema.INDEX_KEY] = nil
  local replay = make_capsule(BOARD_A, PARENT_A, SECRET_A)
  local replay_wrapper = assert(capsule_slot.make(
    "A", replay, "0", {state = capsule_slot.ABSENT}))
  local written, write_err = system.backend:write_slot(
    PARENT_A, "A", replay_wrapper, {
      target = {state = "ABSENT"},
      index_anchor = {state = capsule_slot.ABSENT},
    })
  assert(not written); equal(write_err, "capsule_terminal_latched")
  local committed, commit_err = system.coordinator:write_index_for_board(
    BOARD_A, PARENT_A, index_entry(replay),
    {state = capsule_slot.ABSENT}, nil)
  assert(not committed); equal(commit_err, "index_entry_terminal_latched")

  driver_state.backing[capsule_schema.INDEX_KEY] = old_index
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGED)
  local writes = slot_writes(system.parent)
  local value = system.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A))
  assert(not value); equal(slot_writes(system.parent), writes)

  system.parent.fields[board_capsule_backend.SLOT_FIELD.A] = old_slot
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.PURGE_PENDING)
  assert(system.store:read_capsule(PARENT_A, BOARD_A) == nil)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  assert(slot_value(system, "A") == nil and slot_value(system, "B") == nil)
  equal(assert(canonical.encode(
    system.parent.fields[board_capsule_backend.TERMINAL_FIELD])),
    assert(canonical.encode(latch)))

  driver_state.backing[capsule_schema.INDEX_KEY] = terminal_index
  system.parent.fields = {
    [board_capsule_backend.SLOT_FIELD.A] = clone(old_slot),
  }
  recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.PURGE_PENDING)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  assert(slot_value(system, "A") == nil and slot_value(system, "B") == nil)
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGED)
end)

test("quarantined indexed capsule can only advance through terminal purge", function()
  local system = new_system(BOARD_A, PARENT_A)
  local body = body_with_secret(BOARD_A)
  body.migration = {
    phase = capsule_schema.MIGRATION_PHASE.QUARANTINED,
    reason_code = "injected_quarantine",
  }
  assert(system.store:save_with_readback(PARENT_A, BOARD_A, nil, body))
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  local current = slot_value(system, "A").capsule
  local value = system.store:stage(
    PARENT_A, BOARD_A, current, assert(capsule_schema.stopping_body(current.body)))
  assert(not value)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status, capsule_store.RECOVERY.PURGED)
end)

test("quarantine purge cut never exposes its unindexed STOPPING successor", function()
  local system = new_system(BOARD_A, PARENT_A)
  local body = body_with_secret(BOARD_A)
  body.migration = {
    phase = capsule_schema.MIGRATION_PHASE.QUARANTINED,
    reason_code = "injected_quarantine",
  }
  assert(system.store:save_with_readback(PARENT_A, BOARD_A, nil, body))
  local indexed = slot_value(system, "A").capsule
  system.parent.set_mode = "throw_after"
  local value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "slot_write_failed")
  system.parent.set_mode = nil
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  equal(recovered.generation, indexed.generation)
  equal(recovered.digest, indexed.digest)
  assert(system.store:read_capsule(PARENT_A, BOARD_A) == nil)
  value, err = system.store:resume_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "index_entry_quarantined")
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGED)
end)

test("purge resumes after STOPPING and PURGED slot/index cuts", function()
  local function fresh()
    local system = new_system(BOARD_A, PARENT_A)
    commit_genesis(system)
    return system
  end

  local system = fresh()
  local active = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  local stopping = assert(capsule_schema.stopping_body(active.body))
  reserve_purge(system, "ACTIVE")
  assert(system.store:stage(PARENT_A, BOARD_A, active, stopping))
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status, capsule_store.RECOVERY.PURGED)

  system = fresh()
  active = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  stopping = assert(capsule_schema.stopping_body(active.body))
  reserve_purge(system, "ACTIVE")
  assert(system.store:save_with_readback(PARENT_A, BOARD_A, active, stopping))
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status, capsule_store.RECOVERY.PURGED)

  system = fresh()
  active = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  stopping = assert(capsule_schema.stopping_body(active.body))
  reserve_purge(system, "ACTIVE")
  assert(system.store:save_with_readback(PARENT_A, BOARD_A, active, stopping))
  local stopped = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  local terminal_body = assert(capsule_schema.purged_body(stopped.body))
  local terminal_stage = assert(system.store:stage(
    PARENT_A, BOARD_A, stopped, terminal_body))
  local terminal_bytes = assert(canonical.encode(slot_value(system, terminal_stage.slot_id)))
  for _, private_value in ipairs({SECRET_A, PRIVATE_ALIAS, PRIVATE_FINGERPRINT}) do
    assert(not string.find(terminal_bytes, private_value, 1, true))
  end
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status, capsule_store.RECOVERY.PURGED)

  system = fresh()
  active = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  stopping = assert(capsule_schema.stopping_body(active.body))
  reserve_purge(system, "ACTIVE")
  assert(system.store:save_with_readback(PARENT_A, BOARD_A, active, stopping))
  stopped = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  terminal_body = assert(capsule_schema.purged_body(stopped.body))
  local staged = assert(system.store:stage(PARENT_A, BOARD_A, stopped, terminal_body))
  local published = assert(system.store:publish_index(
    assert(system.store:verify_capsule(staged))))
  assert(published)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status, capsule_store.RECOVERY.PURGED)
end)

test("terminal latch write throw drop and torn mutation resume deterministically", function()
  local function fresh_terminal(driver)
    local system = new_system(BOARD_A, PARENT_A, driver)
    commit_genesis(system)
    commit_purged_index(system)
    return system
  end

  local system = fresh_terminal()
  system.parent.set_mode = "throw_after"
  local value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_latch_write_failed")
  system.parent.set_mode = nil
  equal(assert(system.backend:read_terminal_latch(PARENT_A)).status, "VALID")
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))

  system = fresh_terminal()
  system.parent.drop_next_write = true
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_latch_readback_mismatch")
  equal(assert(system.backend:read_terminal_latch(PARENT_A)).status, "INCOMPLETE")
  assert(slot_value(system, "A") or slot_value(system, "B"))
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))

  system = fresh_terminal()
  system.parent.mutate_next_write = function(fields, key)
    assert(key == board_capsule_backend.TERMINAL_FIELD)
    fields[key].latch_digest = string.rep("0", 64)
  end
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_latch_readback_mismatch")
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGE_PENDING)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGED)

  local driver, driver_state = fake_driver()
  system = fresh_terminal(driver)
  driver_state.drop_next_write = true
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_registry_readback_mismatch")
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))

  driver, driver_state = fake_driver()
  system = fresh_terminal(driver)
  driver_state.write_throw_after = true
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_registry_write_failed")
  driver_state.write_throw_after = false
  equal(assert(system.backend:read_terminal_latch(PARENT_A)).status, "INCOMPLETE")
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))

  driver, driver_state = fake_driver()
  system = fresh_terminal(driver)
  driver_state.mutate_next_write = function(stored)
    stored.entries[BOARD_A].latch_digest = string.rep("0", 64)
  end
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_registry_readback_mismatch")
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGE_PENDING)
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); assert(string.find(err, "terminal_registry", 1, true))
  assert(slot_value(system, "A") or slot_value(system, "B"))

  driver, driver_state = fake_driver()
  system = fresh_terminal(driver)
  driver_state.mutate_next_write = function(stored)
    local entry = stored.entries[BOARD_A]
    entry.capsule_digest = string.rep("3", 64)
    entry.latch_digest = nil
    entry.latch_digest = assert(canonical.digest(entry))
    stored.digest = nil
    stored.digest = assert(canonical.digest(stored))
  end
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_registry_readback_mismatch")
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGE_PENDING)
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_registry_board_conflict")
  assert(slot_value(system, "A") or slot_value(system, "B"))

  system = fresh_terminal()
  system.parent.mutate_next_write = function(fields, key)
    assert(key == board_capsule_backend.TERMINAL_FIELD)
    fields[key].capsule_digest = string.rep("4", 64)
    fields[key].latch_digest = nil
    fields[key].latch_digest = assert(canonical.digest(fields[key]))
  end
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "terminal_latch_readback_mismatch")
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGE_PENDING)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
end)

test("ACTIVE purge reserves both remaining index generations before writing", function()
  local driver, driver_state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  commit_genesis(system)
  local current_index = assert(system.coordinator:read_index())
  driver_state.backing[capsule_schema.INDEX_KEY] = assert(
    capsule_schema.seal_index({
      schema_version = capsule_schema.VERSION,
      generation = string.rep("9", 19) .. "8",
      predecessor_digest = string.rep("2", 64),
      entries = clone(current_index.entries),
    }))
  local writes = slot_writes(system.parent)
  local value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "index_generation_exhausted")
  equal(slot_writes(system.parent), writes)
  assert(slot_value(system, "A") ~= nil)
end)

test("STOPPING cannot be staged without a durable purge reservation", function()
  local system = new_system(BOARD_A, PARENT_A)
  local active = commit_genesis(system)
  local writes = slot_writes(system.parent)
  local value, err = system.store:stage(
    PARENT_A, BOARD_A, active,
    assert(capsule_schema.stopping_body(active.body)))
  assert(not value); equal(err, "purge_reservation_required")
  equal(slot_writes(system.parent), writes)
  equal(assert(system.store:read_capsule(PARENT_A, BOARD_A)).digest, active.digest)
end)

test("durable purge reservation permits foreign commits between owner generations", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  local active_a = commit_genesis(first, SECRET_A)
  local active_b = commit_genesis(second, SECRET_B)
  reserve_purge(first, "ACTIVE")
  assert(first.store:save_with_readback(
    PARENT_A, BOARD_A, active_a,
    assert(capsule_schema.stopping_body(active_a.body))))
  assert(second.store:save_with_readback(
    PARENT_B, BOARD_B, active_b, changed_body(second, active_b, "1")))
  assert(first.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(first.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGED)
end)

test("purge reservation survives restart and releases only after terminal erase", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  local active_a = commit_genesis(first, SECRET_A)
  local active_b = commit_genesis(second, SECRET_B)
  reserve_purge(first, "ACTIVE")
  assert(first.store:save_with_readback(
    PARENT_A, BOARD_A, active_a,
    assert(capsule_schema.stopping_body(active_a.body))))

  local restart_driver = fake_driver(state.backing)
  local restart_coordinator = assert(board_capsule_index.new(restart_driver))
  local foreign_issuer, foreign_validator = assert(legacy_proof_authority(
    BOARD_B, SECRET_B))
  local restarted_foreign = new_system(
    BOARD_B, PARENT_B, restart_driver, restart_coordinator,
    second.parent.fields, foreign_issuer, foreign_validator)
  assert(restarted_foreign.store:save_with_readback(
    PARENT_B, BOARD_B, active_b,
    changed_body(restarted_foreign, active_b, "1")))

  local restarted_owner = new_system(
    BOARD_A, PARENT_A, restart_driver, restart_coordinator,
    first.parent.fields)
  assert(restarted_owner.store:purge_with_readback(PARENT_A, BOARD_A))
  local reservation = assert(restart_coordinator:read_purge_reservation(
    BOARD_A, PARENT_A))
  equal(reservation.state, capsule_purge_reservation.STATE.RELEASED)
  local foreign_current = assert(
    restarted_foreign.store:read_capsule(PARENT_B, BOARD_B))
  assert(restarted_foreign.store:save_with_readback(
    PARENT_B, BOARD_B, foreign_current,
    changed_body(restarted_foreign, foreign_current, "2")))
end)

test("orphan HELD leaves A unchanged while restart-only B purges", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  commit_genesis(first, SECRET_A)
  commit_genesis(second, SECRET_B)
  reserve_purge(first, "ACTIVE")
  local held = clone(assert(coordinator:read_purge_reservation(
    BOARD_A, PARENT_A)))
  local row = clone(assert(coordinator:read_index()).entries[BOARD_A])

  local restart_driver = fake_driver(state.backing)
  local restart_coordinator = assert(board_capsule_index.new(restart_driver))
  local issuer, validator = assert(legacy_proof_authority(
    BOARD_B, SECRET_B))
  local restarted_b = new_system(
    BOARD_B, PARENT_B, restart_driver, restart_coordinator,
    second.parent.fields, issuer, validator)
  assert(restarted_b.store:purge_with_readback(PARENT_B, BOARD_B))

  local after = assert(restart_coordinator:read_purge_reservation(
    BOARD_A, PARENT_A))
  equal(after.state, capsule_purge_reservation.STATE.HELD)
  equal(after.digest, held.digest)
  assert(canonical.equal(
    assert(restart_coordinator:read_index()).entries[BOARD_A], row))
  assert(first.parent.fields[board_capsule_backend.TERMINAL_FIELD] == nil)
  assert(slot_value(first, "A") or slot_value(first, "B"))
end)

test("owner purge tolerates arbitrary foreign index generation drift", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  commit_genesis(first, SECRET_A)
  local current_b = commit_genesis(second, SECRET_B)
  reserve_purge(first, "ACTIVE")

  for generation = 1, 3 do
    assert(second.store:save_with_readback(
      PARENT_B, BOARD_B, current_b,
      changed_body(second, current_b, tostring(generation))))
    current_b = assert(second.store:read_capsule(PARENT_B, BOARD_B))
  end
  assert(first.store:begin_purge_with_readback(PARENT_A, BOARD_A))
  for generation = 4, 6 do
    assert(second.store:save_with_readback(
      PARENT_B, BOARD_B, current_b,
      changed_body(second, current_b, tostring(generation))))
    current_b = assert(second.store:read_capsule(PARENT_B, BOARD_B))
  end
  assert(first.store:finish_purge_with_readback(PARENT_A, BOARD_A))
  equal(first.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGED)
  equal(assert(second.store:read_capsule(PARENT_B, BOARD_B)).digest,
    current_b.digest)
end)

test("purge reservation write cuts are fail-before-slot and retryable", function()
  for _, fault in ipairs({"drop", "throw_after"}) do
    local driver, state = fake_driver()
    local system = new_system(BOARD_A, PARENT_A, driver)
    commit_genesis(system)
    local writes = slot_writes(system.parent)
    if fault == "drop" then state.drop_next_write = true
    else state.write_throw_after = true end
    local value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
    assert(not value)
    equal(err, fault == "drop" and "purge_reservation_readback_mismatch"
      or "purge_reservation_write_failed")
    equal(slot_writes(system.parent), writes)
    state.write_throw_after = false
    assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  end
end)

test("purge reservation release cut resumes after terminal data is erased", function()
  local driver, state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  commit_genesis(system)
  state.on_write = function(key)
    if key == board_capsule_index.TERMINAL_REGISTRY_KEY_A
        or key == board_capsule_index.TERMINAL_REGISTRY_KEY_B then
      state.drop_next_write = true
      state.on_write = nil
    end
  end
  local value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "purge_reservation_readback_mismatch")
  assert(slot_value(system, "A") == nil and slot_value(system, "B") == nil)
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGED)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(assert(system.coordinator:read_purge_reservation(
    BOARD_A, PARENT_A)).state,
    capsule_purge_reservation.STATE.RELEASED)
end)

test("purge reservation rollback fences only its board", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local system = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  local active = commit_genesis(system)
  local active_b = commit_genesis(second, SECRET_B)
  reserve_purge(system, "ACTIVE")
  local held = assert(system.coordinator:read_purge_reservation(
    BOARD_A, PARENT_A))
  local released = assert(capsule_purge_reservation.release(held))
  local gap = assert(capsule_purge_reservation.acquire(
    released, BOARD_A, PARENT_A, "ACTIVE",
    assert(system.coordinator:read_index())))
  state.backing[purge_key(BOARD_A, "B")] = gap
  local value, err = system.coordinator:read_purge_reservation(
    BOARD_A, PARENT_A)
  assert(not value); equal(err, "purge_reservation_rollback_detected")
  assert(second.store:save_with_readback(
    PARENT_B, BOARD_B, active_b, changed_body(second, active_b, "1")))
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.ROLLBACK_DETECTED)
  equal(recovered.reason_code, "purge_reservation_rollback_detected")
  assert(system.store:read_capsule(PARENT_A, BOARD_A) == nil)
  local writes = slot_writes(system.parent)
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "purge_reservation_rollback_detected")
  equal(slot_writes(system.parent), writes)
  equal(slot_value(system, "A").capsule.digest, active.digest)
end)

test("torn foreign slot retains A HELD and does not block B", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  local active_a = commit_genesis(first, SECRET_A)
  local active_b = commit_genesis(second, SECRET_B)
  reserve_purge(first, "ACTIVE")
  state.backing[purge_key(BOARD_A, "B")] = {torn = true}
  equal(assert(coordinator:read_purge_reservation(
    BOARD_A, PARENT_A)).state, capsule_purge_reservation.STATE.HELD)
  local value, err = first.store:stage(
    PARENT_A, BOARD_A, active_a, changed_body(first, active_a, "1"))
  assert(not value); equal(err, "index_purge_reserved")
  assert(second.store:save_with_readback(
    PARENT_B, BOARD_B, active_b, changed_body(second, active_b, "1")))
end)

test("equal-generation divergence quarantines only the affected board", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  commit_genesis(first, SECRET_A)
  local active_b = commit_genesis(second, SECRET_B)
  local current = assert(coordinator:read_index())
  state.backing[purge_key(BOARD_A, "A")] = assert(
    capsule_purge_reservation.acquire(
      nil, BOARD_A, PARENT_A, "ACTIVE", current))
  state.backing[purge_key(BOARD_A, "B")] = assert(
    capsule_purge_reservation.acquire(
      nil, BOARD_A, PARENT_A, "STOPPING", current))
  local value, err = coordinator:read_purge_reservation(BOARD_A, PARENT_A)
  assert(not value); equal(err, "purge_reservation_rollback_detected")
  assert(second.store:save_with_readback(
    PARENT_B, BOARD_B, active_b, changed_body(second, active_b, "1")))
end)

test("legacy singleton reservation migrates lazily without fencing B", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  commit_genesis(first, SECRET_A)
  local active_b = commit_genesis(second, SECRET_B)
  local current = assert(coordinator:read_index())
  local legacy = assert(capsule_purge_reservation.acquire(
    nil, BOARD_A, PARENT_A, "ACTIVE", current))
  state.backing[board_capsule_index.PURGE_RESERVATION_KEY_A] = legacy

  assert(second.store:save_with_readback(
    PARENT_B, BOARD_B, active_b, changed_body(second, active_b, "1")))
  assert(first.store:begin_purge_with_readback(PARENT_A, BOARD_A))
  local migrated = state.backing[purge_key(BOARD_A, "A")]
  assert(migrated and migrated.digest == legacy.digest)
  assert(first.store:finish_purge_with_readback(PARENT_A, BOARD_A))
  equal(assert(coordinator:read_purge_reservation(
    BOARD_A, PARENT_A)).state, capsule_purge_reservation.STATE.RELEASED)
end)

test("legacy RELEASED lineage is retained by scoped reacquisition", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local system = new_system(BOARD_A, PARENT_A, driver, coordinator)
  commit_genesis(system, SECRET_A)
  local current = assert(coordinator:read_index())
  local held = assert(capsule_purge_reservation.acquire(
    nil, BOARD_A, PARENT_A, "ACTIVE", current))
  local released = assert(capsule_purge_reservation.release(held))
  state.backing[board_capsule_index.PURGE_RESERVATION_KEY_A] = held
  state.backing[board_capsule_index.PURGE_RESERVATION_KEY_B] = released

  assert(system.store:begin_purge_with_readback(PARENT_A, BOARD_A))
  local scoped = assert(coordinator:read_purge_reservation(
    BOARD_A, PARENT_A))
  equal(scoped.state, capsule_purge_reservation.STATE.HELD)
  equal(scoped.generation, "2")
  equal(scoped.predecessor_digest, released.digest)
  assert(system.store:finish_purge_with_readback(PARENT_A, BOARD_A))
end)

test("legacy singleton ambiguity is isolated to identified board", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  commit_genesis(first, SECRET_A)
  local active_b = commit_genesis(second, SECRET_B)
  local current = assert(coordinator:read_index())
  state.backing[board_capsule_index.PURGE_RESERVATION_KEY_A] = assert(
    capsule_purge_reservation.acquire(
      nil, BOARD_A, PARENT_A, "ACTIVE", current))
  state.backing[board_capsule_index.PURGE_RESERVATION_KEY_B] = assert(
    capsule_purge_reservation.acquire(
      nil, BOARD_A, PARENT_A, "STOPPING", current))
  local value, err = coordinator:read_purge_reservation(BOARD_A, PARENT_A)
  assert(not value); equal(err, "purge_reservation_rollback_detected")
  assert(second.store:save_with_readback(
    PARENT_B, BOARD_B, active_b, changed_body(second, active_b, "1")))
end)

test("identified malformed legacy entry fences A but not B", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  commit_genesis(first, SECRET_A)
  local active_b = commit_genesis(second, SECRET_B)
  local malformed = assert(capsule_purge_reservation.acquire(
    nil, BOARD_A, PARENT_A, "ACTIVE", assert(coordinator:read_index())))
  malformed.digest = string.rep("0", 64)
  state.backing[board_capsule_index.PURGE_RESERVATION_KEY_A] = malformed
  local value, err = coordinator:read_purge_reservation(BOARD_A, PARENT_A)
  assert(not value); equal(err, "purge_reservation_invalid")
  assert(second.store:save_with_readback(
    PARENT_B, BOARD_B, active_b, changed_body(second, active_b, "1")))
end)

test("unidentifiable malformed legacy entry fails closed without mutation", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local system = new_system(BOARD_B, PARENT_B, driver, coordinator)
  local active = commit_genesis(system, SECRET_B)
  state.backing[board_capsule_index.PURGE_RESERVATION_KEY_A] = {torn = true}
  local before_slots = slot_writes(system.parent)
  local before_index = clone(assert(coordinator:read_index()))
  local value, err = system.store:save_with_readback(
    PARENT_B, BOARD_B, active, changed_body(system, active, "1"))
  assert(not value); equal(err, "purge_reservation_invalid")
  equal(slot_writes(system.parent), before_slots)
  assert(canonical.equal(assert(coordinator:read_index()), before_index))
  equal(slot_value(system, "A").capsule.digest, active.digest)
end)

test("malformed purge reservation records are rejected without throwing", function()
  local driver, state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  commit_genesis(system)
  reserve_purge(system, "ACTIVE")
  local held = assert(system.coordinator:read_purge_reservation(
    BOARD_A, PARENT_A))
  local missing_board = clone(held)
  missing_board.board_id = nil
  local missing_entry = clone(held)
  missing_entry.start_entry = nil
  for _, malformed in ipairs({true, 7, "reservation", {},
      missing_board, missing_entry}) do
    local ok, value, err = pcall(capsule_purge_reservation.validate, malformed)
    assert(ok and value == nil)
    assert(type(err) == "string")
  end
  state.backing[purge_key(BOARD_A, "A")] = missing_board
  state.backing[purge_key(BOARD_A, "B")] = nil
  local ok, value, err = pcall(
    system.coordinator.read_purge_reservation, system.coordinator,
    BOARD_A, PARENT_A)
  assert(ok and value == nil); equal(err, "purge_reservation_invalid")
end)

test("purge erases the secret predecessor before either terminal slot parity", function()
  local function exercise(extra_active_update)
    local driver, driver_state = fake_driver()
    local system = new_system(BOARD_A, PARENT_A, driver)
    local active = commit_genesis(system)
    if extra_active_update then
      assert(system.store:save_with_readback(
        PARENT_A, BOARD_A, active, changed_body(system, active, "1")))
      active = assert(system.store:read_capsule(PARENT_A, BOARD_A))
    end
    reserve_purge(system, "ACTIVE")
    assert(system.store:save_with_readback(
      PARENT_A, BOARD_A, active,
      assert(capsule_schema.stopping_body(active.body))))
    local stopped = assert(system.store:read_capsule(PARENT_A, BOARD_A))
    local stopping_index = clone(assert(system.coordinator:read_index()))
    assert(system.store:save_with_readback(
      PARENT_A, BOARD_A, stopped,
      assert(capsule_schema.purged_body(stopped.body))))
    local terminal_index = assert(system.coordinator:read_index())
    local terminal_entry = terminal_index.entries[BOARD_A]
    local authority_slot
    for _, slot_id in ipairs({"A", "B"}) do
      local wrapper = slot_value(system, slot_id)
      if wrapper and capsule_slot.matches_index_entry(wrapper, terminal_entry) then
        authority_slot = slot_id
      end
    end
    assert(authority_slot)
    local predecessor_slot = capsule_slot.next_id(authority_slot)
    local terminal_latch = install_terminal_latch(system, terminal_index)
    assert(system.backend:erase_slot(
      PARENT_A, predecessor_slot, terminal_latch))
    assert(slot_value(system, predecessor_slot) == nil)
    local terminal_bytes = assert(canonical.encode(
      slot_value(system, authority_slot)))
    assert(not string.find(terminal_bytes, SECRET_A, 1, true))

    driver_state.backing[capsule_schema.INDEX_KEY] = stopping_index
    local recovered = system.store:recover(PARENT_A, BOARD_A)
    equal(recovered.status, capsule_store.RECOVERY.PURGE_PENDING)
    assert(system.store:read_capsule(PARENT_A, BOARD_A) == nil)
    assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
    equal(system.store:recover(PARENT_A, BOARD_A).status,
      capsule_store.RECOVERY.PURGED)
    return authority_slot
  end
  equal(exercise(false), "A")
  equal(exercise(true), "B")
end)

test("duplicate scrubbed terminal slots are erased idempotently", function()
  local system = new_system(BOARD_A, PARENT_A)
  commit_genesis(system)
  local terminal_index = commit_purged_index(system)
  install_terminal_latch(system, terminal_index)
  local entry = terminal_index.entries[BOARD_A]
  local terminal_wrapper
  for _, slot_id in ipairs({"A", "B"}) do
    local wrapper = slot_value(system, slot_id)
    if wrapper and capsule_slot.matches_index_entry(wrapper, entry) then
      terminal_wrapper = wrapper
    end
  end
  assert(terminal_wrapper)
  for _, slot_id in ipairs({"A", "B"}) do
    local duplicate = clone(terminal_wrapper)
    duplicate.slot_id = slot_id
    system.parent.fields[board_capsule_backend.SLOT_FIELD[slot_id]] = duplicate
  end
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGE_PENDING)
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  assert(slot_value(system, "A") == nil and slot_value(system, "B") == nil)
end)

test("corrupt terminal slot never erases a secret predecessor first", function()
  local function exercise(extra_active_update)
    local system = new_system(BOARD_A, PARENT_A)
    local active = commit_genesis(system)
    if extra_active_update then
      assert(system.store:save_with_readback(
        PARENT_A, BOARD_A, active, changed_body(system, active, "1")))
      active = assert(system.store:read_capsule(PARENT_A, BOARD_A))
    end
    reserve_purge(system, "ACTIVE")
    assert(system.store:save_with_readback(
      PARENT_A, BOARD_A, active,
      assert(capsule_schema.stopping_body(active.body))))
    local stopped = assert(system.store:read_capsule(PARENT_A, BOARD_A))
    assert(system.store:save_with_readback(
      PARENT_A, BOARD_A, stopped,
      assert(capsule_schema.purged_body(stopped.body))))
    local terminal_index = assert(system.coordinator:read_index())
    local entry = terminal_index.entries[BOARD_A]
    local terminal_slot
    for _, slot_id in ipairs({"A", "B"}) do
      local wrapper = slot_value(system, slot_id)
      if wrapper and capsule_slot.matches_index_entry(wrapper, entry) then
        terminal_slot = slot_id
      end
    end
    assert(terminal_slot)
    local predecessor_slot = capsule_slot.next_id(terminal_slot)
    local latch = install_terminal_latch(system, terminal_index)
    system.parent.fields[board_capsule_backend.SLOT_FIELD[terminal_slot]]
      .capsule.digest = string.rep("0", 64)
    local erased, erase_err = system.backend:erase_slot(
      PARENT_A, terminal_slot, latch)
    assert(not erased); equal(erase_err, "terminal_slot_erase_order_invalid")
    system.parent.set_mode = "throw_after"
    local value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
    assert(not value); equal(err, "slot_erase_failed")
    system.parent.set_mode = nil
    assert(slot_value(system, predecessor_slot) == nil)
    assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
    return terminal_slot
  end
  equal(exercise(false), "A")
  equal(exercise(true), "B")
end)

test("purge resumes after one slot erase and erase mutation or drop", function()
  local system = new_system(BOARD_A, PARENT_A)
  commit_genesis(system)
  local active = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  local stopping = assert(capsule_schema.stopping_body(active.body))
  reserve_purge(system, "ACTIVE")
  assert(system.store:save_with_readback(PARENT_A, BOARD_A, active, stopping))
  local stopped = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  assert(system.store:save_with_readback(
    PARENT_A, BOARD_A, stopped, assert(capsule_schema.purged_body(stopped.body))))
  local terminal_index = assert(system.coordinator:read_index())
  local terminal_entry = terminal_index.entries[BOARD_A]
  local authority_slot
  for _, slot_id in ipairs({"A", "B"}) do
    local wrapper = slot_value(system, slot_id)
    if wrapper and capsule_slot.matches_index_entry(wrapper, terminal_entry) then
      authority_slot = slot_id
    end
  end
  assert(authority_slot)
  local terminal_latch = install_terminal_latch(system, terminal_index)
  local erased, erase_err = system.backend:erase_slot(
    PARENT_A, authority_slot, terminal_latch)
  assert(not erased); equal(erase_err, "terminal_slot_erase_order_invalid")
  assert(system.backend:erase_slot(
    PARENT_A, capsule_slot.next_id(authority_slot), terminal_latch))
  system.parent.set_mode = "throw_after"
  local value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "slot_erase_failed")
  system.parent.set_mode = nil
  equal(system.store:recover(PARENT_A, BOARD_A).status, capsule_store.RECOVERY.PURGED)

  system = new_system(BOARD_A, PARENT_A)
  commit_genesis(system)
  terminal_index = commit_purged_index(system)
  install_terminal_latch(system, terminal_index)
  system.parent.drop_next_write = true
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "slot_erase_readback_mismatch")
  system.parent.drop_next_write = false
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status, capsule_store.RECOVERY.PURGED)

  system = new_system(BOARD_A, PARENT_A)
  commit_genesis(system)
  terminal_index = commit_purged_index(system)
  install_terminal_latch(system, terminal_index)
  system.parent.mutate_next_write = function(fields, key) fields[key] = "resurrected" end
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "slot_erase_readback_mismatch")
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(system.store:recover(PARENT_A, BOARD_A).status, capsule_store.RECOVERY.PURGED)
end)

test("ACTIVE index with empty slots is quarantine while PURGED empty is success", function()
  local system = new_system(BOARD_A, PARENT_A)
  commit_genesis(system)
  system.parent.fields[board_capsule_backend.SLOT_FIELD.A] = nil
  system.parent.fields[board_capsule_backend.SLOT_FIELD.B] = nil
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  equal(recovered.reason_code, "indexed_capsule_missing_or_invalid")
end)

test("transient unproven index lineage never erases a recoverable successor", function()
  local driver, driver_state = fake_driver()
  local system = new_system(BOARD_A, PARENT_A, driver)
  local first = commit_genesis(system)
  local original_index = clone(assert(system.coordinator:read_index()))
  local staged = assert(system.store:stage(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
  local verified = assert(system.store:verify_capsule(staged))
  local divergent_unsigned = clone(original_index)
  divergent_unsigned.digest = nil
  divergent_unsigned.entries[BOARD_B] = index_entry(
    make_capsule(BOARD_B, PARENT_B, SECRET_B))
  driver_state.backing[capsule_schema.INDEX_KEY] = assert(
    capsule_schema.seal_index(divergent_unsigned))
  local indexed_before = clone(slot_value(system, "A"))
  local candidate_before = clone(slot_value(system, "B"))
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.ROLLBACK_DETECTED)
  assert(recovered.inactive_slot_lineage_pending)
  assert(system.store:read_capsule(PARENT_A, BOARD_A) == nil)
  local value, err = system.store:publish_index(verified)
  assert(not value); equal(err, "index_lineage_changed")
  value, err = system.store:resume_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "indexed_slot_verified_lineage_pending")
  value, err = system.store:purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "indexed_slot_verified_lineage_pending")
  equal(assert(canonical.encode(slot_value(system, "A"))),
    assert(canonical.encode(indexed_before)))
  equal(assert(canonical.encode(slot_value(system, "B"))),
    assert(canonical.encode(candidate_before)))

  driver_state.backing[capsule_schema.INDEX_KEY] = original_index
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.UNINDEXED_SUCCESSOR)
  assert(system.store:resume_with_readback(PARENT_A, BOARD_A))
end)

test("resume repairs an invalid inactive slot without purging authority", function()
  local system = new_system(BOARD_A, PARENT_A)
  local first = commit_genesis(system)
  system.parent.fields[board_capsule_backend.SLOT_FIELD.B] =
    "torn inactive " .. SECRET_B
  local recovered = assert(system.store:resume_with_readback(PARENT_A, BOARD_A))
  equal(recovered.status, capsule_store.RECOVERY.VERIFIED)
  assert(slot_value(system, "B") == nil)
  assert(system.store:save_with_readback(
    PARENT_A, BOARD_A, first, changed_body(system, first, "1")))
end)

test("resume and purge can erase a torn unindexed genesis only under absent index", function()
  local system = new_system(BOARD_A, PARENT_A)
  system.parent.fields[board_capsule_backend.SLOT_FIELD.A] =
    "torn genesis " .. SECRET_A
  local recovered = system.store:recover(PARENT_A, BOARD_A)
  equal(recovered.status, capsule_store.RECOVERY.QUARANTINED)
  equal(recovered.reason_code, "torn_unindexed_genesis")
  local cleaned = assert(system.store:resume_with_readback(PARENT_A, BOARD_A))
  equal(cleaned.status, capsule_store.RECOVERY.ABSENT)
  assert(slot_value(system, "A") == nil)

  system = new_system(BOARD_A, PARENT_A)
  system.parent.fields[board_capsule_backend.SLOT_FIELD.A] = "second torn genesis"
  cleaned = assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  equal(cleaned.status, capsule_store.RECOVERY.ABSENT)
  assert(slot_value(system, "A") == nil)
end)

test("verify_index accepts foreign-only advancement with exact target row", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  local staged = assert(first.store:stage(
    PARENT_A, BOARD_A, nil, body_with_secret(BOARD_A, SECRET_A)))
  local published = assert(first.store:publish_index(
    assert(first.store:verify_capsule(staged))))
  commit_genesis(second, SECRET_B)
  local complete = assert(first.store:verify_index(published))
  local current = assert(coordinator:read_index())
  equal(complete.index_generation, current.generation)
  equal(complete.index_digest, current.digest)
end)

test("terminal maker rejects a PURGED row without quarantined migration", function()
  local invalid_index = assert(capsule_schema.index_genesis({
    [BOARD_A] = {
      board_id = BOARD_A,
      parent_id = PARENT_A,
      capsule_generation = "0",
      capsule_digest = string.rep("6", 64),
      state = "PURGED",
      migration_phase = capsule_schema.MIGRATION_PHASE.ABSENT,
    },
  }))
  local value, err = capsule_terminal.make(invalid_index, BOARD_A)
  assert(not value); equal(err, "terminal_index_entry_invalid")
end)

test("N-board index remains secret and PII free across alternating updates", function()
  local driver, state = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local systems = {
    new_system(BOARD_A, PARENT_A, driver, coordinator),
    new_system(BOARD_B, PARENT_B, driver, coordinator),
    new_system(BOARD_C, PARENT_C, driver, coordinator),
  }
  local secrets = {SECRET_A, SECRET_B, SECRET_C}
  for index, system in ipairs(systems) do commit_genesis(system, secrets[index]) end
  for round = 1, 4 do
    for _, system in ipairs(systems) do
      local current = assert(system.store:read_capsule(system.parent_id, system.board_id))
      assert(system.store:save_with_readback(
        system.parent_id, system.board_id, current,
        changed_body(system, current, tostring(round))))
    end
  end
  local bytes = assert(canonical.encode(state.backing[capsule_schema.INDEX_KEY]))
  for _, secret in ipairs(secrets) do assert(not string.find(bytes, secret, 1, true)) end
  for _, forbidden in ipairs({
    "credential_material", "pairing_token", "alias", "fingerprint",
    "records", "intents", "tombstones",
  }) do
    assert(not string.find(bytes, forbidden, 1, true), forbidden)
  end
end)

test("split purge begin is STOPPING-only and finish owns terminal cleanup", function()
  local system = new_system(BOARD_A, PARENT_A)
  commit_genesis(system)
  local begun = assert(system.store:begin_purge_with_readback(PARENT_A, BOARD_A))
  equal(begun.lifecycle_state, "STOPPING")
  assert(begun.purge_resume_required)
  equal(begun.purge_reservation.state, capsule_purge_reservation.STATE.HELD)
  equal(assert(system.store:read_capsule(PARENT_A, BOARD_A)).body.lifecycle.state,
    "STOPPING")
  assert(system.parent.fields[board_capsule_backend.TERMINAL_FIELD] == nil)
  local index = assert(system.coordinator:read_index())
  assert(index.entries[BOARD_A].state ~= "PURGED")
  assert(slot_value(system, "A") or slot_value(system, "B"))

  local terminal = assert(
    system.store:finish_purge_with_readback(PARENT_A, BOARD_A))
  equal(terminal.status, capsule_store.RECOVERY.PURGED)
  equal(terminal.lifecycle_state, "PURGED")
  assert(not terminal.purge_resume_required)
  assert(slot_value(system, "A") == nil and slot_value(system, "B") == nil)
  equal(assert(system.coordinator:read_purge_reservation(
    BOARD_A, PARENT_A)).state,
    capsule_purge_reservation.STATE.RELEASED)
end)

test("HELD reservation before STOPPING is visible only to its exact board", function()
  local driver = fake_driver()
  local coordinator = assert(board_capsule_index.new(driver))
  local first = new_system(BOARD_A, PARENT_A, driver, coordinator)
  local second = new_system(BOARD_B, PARENT_B, driver, coordinator)
  commit_genesis(first, SECRET_A)
  commit_genesis(second, SECRET_B)
  local foreign_before = clone(assert(coordinator:read_index()).entries[BOARD_B])
  reserve_purge(first, "ACTIVE")

  local owner = first.store:recover(PARENT_A, BOARD_A)
  equal(owner.lifecycle_state, "ACTIVE")
  assert(owner.purge_resume_required)
  equal(owner.purge_reservation.board_id, BOARD_A)
  equal(owner.purge_reservation.parent_id, PARENT_A)
  local foreign = second.store:recover(PARENT_B, BOARD_B)
  assert(not foreign.purge_resume_required and foreign.purge_reservation == nil)
  equal(assert(second.backend:read_purge_reservation(PARENT_B)).status, "ABSENT")

  local restarted = new_system(
    BOARD_A, PARENT_A, driver, coordinator, first.parent.fields)
  equal(assert(restarted.store:begin_purge_with_readback(
    PARENT_A, BOARD_A)).lifecycle_state, "STOPPING")
  assert(canonical.equal(
    assert(coordinator:read_index()).entries[BOARD_B], foreign_before))
  assert(restarted.store:finish_purge_with_readback(PARENT_A, BOARD_A))
  assert(canonical.equal(
    assert(coordinator:read_index()).entries[BOARD_B], foreign_before))
end)

test("privileged quarantine read returns only exact indexed authority", function()
  local system = new_system(BOARD_A, PARENT_A)
  local body = body_with_secret(BOARD_A)
  body.migration = {
    phase = capsule_schema.MIGRATION_PHASE.QUARANTINED,
    reason_code = "focused_recovery_test",
  }
  assert(system.store:save_with_readback(PARENT_A, BOARD_A, nil, body))
  local indexed = clone(slot_value(system, "A").capsule)
  assert(system.store:read_capsule(PARENT_A, BOARD_A) == nil)
  equal(assert(system.store:read_quarantined_capsule_for_recovery(
    PARENT_A, BOARD_A)).digest, indexed.digest)

  local value, err = system.store:read_quarantined_capsule_for_recovery(
    PARENT_A, BOARD_B)
  assert(not value); equal(err, "quarantined_capsule_not_authoritative")
  value, err = system.store:read_quarantined_capsule_for_recovery(
    PARENT_B, BOARD_A)
  assert(not value); equal(err, "quarantined_capsule_not_authoritative")

  system.parent.set_mode = "throw_after"
  value, err = system.store:begin_purge_with_readback(PARENT_A, BOARD_A)
  assert(not value); equal(err, "slot_write_failed")
  system.parent.set_mode = nil
  equal(assert(system.store:read_quarantined_capsule_for_recovery(
    PARENT_A, BOARD_A)).digest, indexed.digest)
  assert(system.store:read_capsule(PARENT_A, BOARD_A) == nil)
  equal(assert(system.store:begin_purge_with_readback(
    PARENT_A, BOARD_A)).lifecycle_state, "STOPPING")
  assert(system.store:finish_purge_with_readback(PARENT_A, BOARD_A))
  value, err = system.store:read_quarantined_capsule_for_recovery(
    PARENT_A, BOARD_A)
  assert(not value); equal(err, "quarantined_capsule_not_authoritative")
end)

test("finish resumes the PURGED index to latch and erase cleanup gap", function()
  local system = new_system(BOARD_A, PARENT_A)
  commit_genesis(system)
  assert(system.store:begin_purge_with_readback(PARENT_A, BOARD_A))
  local stopped = assert(system.store:read_capsule(PARENT_A, BOARD_A))
  assert(system.store:save_with_readback(
    PARENT_A, BOARD_A, stopped,
    assert(capsule_schema.purged_body(stopped.body))))
  local pending = system.store:recover(PARENT_A, BOARD_A)
  equal(pending.status, capsule_store.RECOVERY.PURGE_PENDING)
  assert(pending.purge_resume_required)
  assert(system.parent.fields[board_capsule_backend.TERMINAL_FIELD] == nil)
  assert(slot_value(system, "A") or slot_value(system, "B"))

  local terminal = assert(system.store:finish_purge_with_readback(
    PARENT_A, BOARD_A))
  equal(terminal.status, capsule_store.RECOVERY.PURGED)
  assert(system.parent.fields[board_capsule_backend.TERMINAL_FIELD])
  assert(slot_value(system, "A") == nil and slot_value(system, "B") == nil)
end)

test("terminal-only recovery erases replay without resurrecting reservation", function()
  local system = new_system(BOARD_A, PARENT_A)
  commit_genesis(system)
  local old_slot = clone(slot_value(system, "A"))
  assert(system.store:purge_with_readback(PARENT_A, BOARD_A))
  local released = clone(assert(system.coordinator:read_purge_reservation(
    BOARD_A, PARENT_A)))
  equal(released.state, capsule_purge_reservation.STATE.RELEASED)
  system.parent.fields[board_capsule_backend.SLOT_FIELD.A] = old_slot
  equal(system.store:recover(PARENT_A, BOARD_A).status,
    capsule_store.RECOVERY.PURGE_PENDING)
  local terminal = assert(system.store:finish_purge_with_readback(
    PARENT_A, BOARD_A))
  equal(terminal.status, capsule_store.RECOVERY.PURGED)
  assert(slot_value(system, "A") == nil and slot_value(system, "B") == nil)
  equal(assert(system.coordinator:read_purge_reservation(
    BOARD_A, PARENT_A)).digest,
    released.digest)
end)

print("board capsule A/B backend Lua tests passed: " .. tostring(completed))
