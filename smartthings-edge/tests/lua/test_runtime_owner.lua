local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/driver/src/?/init.lua;" .. edge_root
    .. "/../protocol/generated/lua/?.lua;" .. package.path

local board_runtime = require "board_runtime"
local capsule_schema = require "domain.capsule_schema"
local capsule_terminal = require "domain.capsule_terminal"

local completed = 0

local function test(name, body)
  local ok, err = pcall(body)
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end

local function equal(actual, expected)
  assert(actual == expected, "expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

local PARENT_A = "10000000-0000-4000-8000-000000000001"
local PARENT_B = "10000000-0000-4000-8000-000000000002"
local BOARD_A = "AAAAAAAAAAAAAAAAAAAAAA"
local BOARD_B = "BBBBBBBBBBBBBBBBBBBBBA"

local function fake_thread()
  local thread = {events = {}}
  function thread:queue_event(callback)
    self.events[#self.events + 1] = callback
    return #self.events
  end
  function thread:run_all()
    while #self.events > 0 do table.remove(self.events, 1)() end
  end
  function thread.cancel_timer(_, handle) return handle end
  function thread.unregister_socket(_, handle) return handle end
  return thread
end

local function adapters_for(parent_id, board_id, counters, parent)
  local thread = fake_thread()
  local body = capsule_schema.new_body(board_id)
  local capsule_value = assert(capsule_schema.genesis(board_id, parent_id, body))
  local committed
  local terminal
  local transport = {}
  function transport.start(_)
    counters.transport_starts = counters.transport_starts + 1
    return true
  end
  function transport.observe_candidate() return true end
  function transport.refresh() return true end
  function transport.propose_request() return nil end
  function transport.submit_exact(_, scope, _, marker)
    return scope:application_write_allowed(marker)
  end
  function transport.handle_event() return true end
  function transport.stop() return true end
  function transport.close_socket() return true end

  local capsule = {}
  function capsule.inspect_and_recover(_)
    counters.capsule_loads = counters.capsule_loads + 1
    return {
      kind = "ACTIVE", board_id = board_id, parent_id = parent_id,
      capsule_generation = capsule_value.generation,
      capsule_digest = capsule_value.digest, lifecycle_state = "ACTIVE",
      migration_phase = capsule_value.body.migration.phase, intents = {},
    }
  end
  function capsule.enqueue_intent() return nil end
  function capsule.prepare_hello() return nil end
  function capsule.prepare_attempt() return nil end
  function capsule.verify_checkpoint() return true end
  function capsule.apply_control_result() return nil end
  function capsule.authenticate_board() return nil end
  function capsule.apply_snapshot() return nil end
  function capsule.checkpoint_result() return nil end
  function capsule.checkpoint_transport_closed() return nil end
  function capsule.quarantine() return nil end
  function capsule.begin_purge()
    committed = {
      board_id = board_id,
      parent_id = parent_id,
      lifecycle_state = "STOPPING",
      capsule_generation = "1",
      capsule_digest = string.rep("1", 64),
    }
    return {
      board_id = board_id,
      parent_id = parent_id,
      lifecycle_state = "STOPPING",
      capsule_generation = committed.capsule_generation,
      capsule_digest = committed.capsule_digest,
    }
  end
  function capsule.finish_purge(_, _, _marker)
    counters.finish_parent_valid = parent == nil or parent.valid == true
    local index = assert(capsule_schema.index_genesis({
      [board_id] = {
        board_id = board_id, parent_id = parent_id,
        capsule_generation = "2", capsule_digest = string.rep("2", 64),
        state = "PURGED", migration_phase = "QUARANTINED",
      },
    }))
    terminal = assert(capsule_terminal.make(index, board_id))
    return terminal
  end
  function capsule.read_committed() return committed end
  function capsule.read_terminal() return terminal end

  return {
    expected_board_id = board_id,
    thread = thread,
    transport = transport,
    capsule = capsule,
    children = {
      reconcile = function() return true end,
      purge = function() return true end,
    },
  }
end

local function fixture()
  local counters = {
    factory_calls = 0,
    capsule_loads = 0,
    transport_starts = 0,
    baseline_calls = 0,
  }
  local boards = {[PARENT_A] = BOARD_A, [PARENT_B] = BOARD_B}
  local factory = {}
  function factory.create(_, parent_id, parent)
    counters.factory_calls = counters.factory_calls + 1
    return adapters_for(parent_id, assert(boards[parent_id]), counters, parent)
  end
  local baseline = {}
  function baseline.queue_offline(_, parent_id, child_id)
    counters.baseline_calls = counters.baseline_calls + 1
    counters.baseline_parent_id = parent_id
    counters.baseline_child_id = child_id
    return true
  end
  local driver = {}
  local owner = assert(board_runtime.for_driver(driver, {
    adapter_factory = factory,
    child_baseline = baseline,
    verify_board_binding = function() return true end,
  }))
  return owner, driver, counters
end

test("driver owns one runtime and init-added create one parent actor", function()
  local owner, driver, counters = fixture()
  local same_owner = assert(board_runtime.for_driver(driver, {
    adapter_factory = {create = function() error("must not replace singleton") end},
    child_baseline = {queue_offline = function() error("must not replace singleton") end},
    verify_board_binding = function() return false end,
  }))
  equal(same_owner, owner)

  local first, created = owner:parent_init(PARENT_A, {})
  assert(first and created == true)
  local second, created_again = owner:parent_added(PARENT_A, {})
  equal(second, first)
  equal(created_again, false)
  equal(counters.factory_calls, 1)
  equal(#first._thread.events, 1)
  first._thread:run_all()
  equal(counters.capsule_loads, 1)
  equal(counters.transport_starts, 1)
  equal(owner:context_for_parent(PARENT_A), first)
end)

test("invalid and uppercase parent IDs touch no factory or parent field", function()
  local owner, _, counters = fixture()
  local parent = setmetatable({}, {
    __index = function() error("invalid parent was accessed") end,
  })
  local value, err = owner:parent_init("not-a-uuid", parent)
  assert(value == nil); equal(err, "invalid_parent_device_id")
  value, err = owner:parent_added(
    "ABCDEF00-0000-4000-8000-000000000001", parent)
  assert(value == nil); equal(err, "invalid_parent_device_id")
  value, err = owner:post_transport_event(
    "ABCDEF00-0000-4000-8000-000000000001", {}, "snapshot", {})
  assert(value == nil); equal(err, "invalid_parent_device_id")
  equal(counters.factory_calls, 0)
  equal(counters.capsule_loads, 0)
end)

test("two valid parents receive isolated contexts", function()
  local owner, _, counters = fixture()
  local first = assert(owner:parent_init(PARENT_A, {}))
  local second = assert(owner:parent_init(PARENT_B, {}))
  assert(first ~= second)
  equal(counters.factory_calls, 2)
  equal(owner:context_for_parent(PARENT_A), first)
  equal(owner:context_for_parent(PARENT_B), second)
end)

test("owner routes candidates refresh and logical intents without parent lookup", function()
  local owner = fixture()
  local context = assert(owner:parent_init(PARENT_A, {}))
  context._thread:run_all()
  assert(owner:observe_candidate(PARENT_A, {
    board_id = BOARD_A, host = "192.0.2.10", port = 51837,
  }))
  assert(owner:refresh_parent(PARENT_A))
  local intent = {
    intent_id = "20000000-0000-4000-8000-000000000001",
    record_id = "30000000-0000-4000-8000-000000000001",
    operation = "approve", arguments = {}, created_order = "1",
  }
  assert(owner:submit_parent_intent(PARENT_A, intent))
  equal(#context._thread.events, 3)

  local value, err = owner:observe_candidate(PARENT_B, {
    board_id = BOARD_B, host = "192.0.2.11", port = 51837,
  })
  assert(value == nil); equal(err, "board_context_absent")
end)

test("child intent routing is registry-bound and record exact", function()
  local owner = fixture()
  local context = assert(owner:parent_init(PARENT_A, {}))
  context._thread:run_all()
  assert(owner._registry:bind_child(
    context, "child-a", "30000000-0000-4000-8000-000000000001"))
  local intent = {
    intent_id = "20000000-0000-4000-8000-000000000001",
    record_id = "30000000-0000-4000-8000-000000000001",
    operation = "approve", arguments = {}, created_order = "1",
  }
  assert(owner:submit_child_intent("child-a", intent))
  assert(owner:refresh_child("child-a"))
  equal(#context._thread.events, 2)

  local changed = {}
  for key, value in pairs(intent) do changed[key] = value end
  changed.record_id = "30000000-0000-4000-8000-000000000002"
  local accepted, err = owner:submit_child_intent("child-a", changed)
  assert(accepted == nil); equal(err, "child_intent_record_mismatch")
  accepted, err = owner:submit_child_intent("unknown-child", intent)
  assert(accepted == nil); equal(err, "child_context_unavailable")
end)

test("child-first path queues offline without parent lookup", function()
  local owner, _, counters = fixture()
  owner._contexts = setmetatable({}, {
    __index = function() error("child-first attempted parent resolution") end,
  })
  assert(owner:child_init(PARENT_A, "child-before-parent"))
  equal(counters.factory_calls, 0)
  equal(counters.baseline_calls, 1)
  equal(counters.baseline_parent_id, PARENT_A)
  equal(counters.baseline_child_id, "child-before-parent")
end)

test("terminal cleanup retains an owner fence and rejects actor recreation", function()
  local owner, _, counters = fixture()
  local first = assert(owner:parent_init(PARENT_A, {}))
  first._thread:run_all()
  assert(owner:purge_parent(PARENT_A, "parent_removed"))
  first._thread:run_all()
  assert(owner:context_for_parent(PARENT_A) == nil)
  local second, create_err = owner:parent_added(PARENT_A, {})
  assert(second == nil); equal(create_err, "board_parent_terminally_purged")
  assert(owner:terminal_for_parent(PARENT_A))
  equal(counters.factory_calls, 1)
end)

test("terminal callback cannot erase an ABA replacement context", function()
  local owner = fixture()
  local first = assert(owner:parent_init(PARENT_A, {}))
  first._thread:run_all()
  local replacement = {}
  owner._contexts[PARENT_A] = replacement
  assert(first:purge("parent_removed"))
  first._thread:run_all()
  equal(owner._contexts[PARENT_A], replacement)
  assert(first._runtime.purge_complete)
  assert(not first._runtime.owner_cleanup_complete)

  owner._contexts[PARENT_A] = first
  assert(first:purge("parent_removed"))
  first._thread:run_all()
  assert(owner._contexts[PARENT_A] == nil)
  assert(first._runtime.owner_cleanup_complete)
end)

test("parent removed purge completes inline before device invalidation", function()
  local owner, _, counters = fixture()
  local parent = {valid = true}
  local context = assert(owner:parent_init(PARENT_A, parent))
  context._thread:run_all()

  assert(owner:purge_parent_inline(PARENT_A, "parent_removed"))
  assert(counters.finish_parent_valid)
  assert(context._runtime.purge_complete)
  assert(context._runtime.owner_cleanup_complete)
  assert(owner:context_for_parent(PARENT_A) == nil)
  parent.valid = false

  local queued_parent = {valid = true}
  local queued = assert(owner:parent_init(PARENT_B, queued_parent))
  queued._thread:run_all()
  assert(owner:purge_parent(PARENT_B, "parent_removed"))
  queued_parent.valid = false
  queued._thread:run_all()
  assert(not counters.finish_parent_valid)
end)

test("inline purge without an actor requires a valid terminal fence", function()
  local owner = fixture()
  local value, err = owner:purge_parent_inline(PARENT_A, "parent_removed")
  assert(value == nil); equal(err, "board_context_absent")

  local context = assert(owner:parent_init(PARENT_A, {valid = true}))
  context._thread:run_all()
  assert(owner:purge_parent_inline(PARENT_A, "parent_removed"))
  assert(owner:context_for_parent(PARENT_A) == nil)
  assert(owner:purge_parent_inline(PARENT_A, "parent_removed"))

  owner._terminal_fences[PARENT_A].latch_digest = string.rep("0", 64)
  value, err = owner:purge_parent_inline(PARENT_A, "parent_removed")
  assert(value == nil); equal(err, "terminal_purge_fence_invalid")
  assert(owner:terminal_for_parent(PARENT_A) == nil)
end)

io.write(string.format("Runtime owner tests passed: %d\n", completed))
