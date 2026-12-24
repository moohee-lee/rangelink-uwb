local board_context = require "domain.board_context"
local board_registry = require "domain.board_registry"
local capsule_schema = require "domain.capsule_schema"
local capsule_terminal = require "domain.capsule_terminal"

local board_runtime = {}

local Owner = {}
Owner.__index = Owner

-- adapter_factory:create(parent_id, parent) must return an instance-scoped
-- bundle {thread, transport, capsule, children, expected_board_id?, ...}.
-- The factory is the only place production wiring may inspect the parent; the
-- owner validates parent_id first. This core intentionally supplies no fake
-- persistence/transport and installs no global callbacks.

-- One owner per driver object. This table is intentionally weak so tests and a
-- stopped driver are not kept alive by the module. It does not install any
-- lifecycle, discovery, command, or connection callback by itself.
local owners = setmetatable({}, {__mode = "k"})

local function nonempty(value, maximum)
  return type(value) == "string" and #value > 0 and #value <= maximum
end

local function adapter_factory_valid(value)
  return type(value) == "table" and type(value.create) == "function"
      and (value.attach == nil or type(value.attach) == "function")
      and (value.discard == nil or type(value.discard) == "function")
end

local function child_baseline_valid(value)
  return type(value) == "table" and type(value.queue_offline) == "function"
end

local function build_owner(driver, options)
  if type(driver) ~= "table" then return nil, "invalid_driver_owner" end
  if type(options) ~= "table" then return nil, "runtime_options_required" end
  if not adapter_factory_valid(options.adapter_factory) then
    return nil, "runtime_adapter_factory_required"
  end
  if not child_baseline_valid(options.child_baseline) then
    return nil, "child_baseline_adapter_required"
  end
  if type(options.verify_board_binding) ~= "function" then
    return nil, "board_identity_verifier_required"
  end

  local registry = board_registry.new({
    verify_board_binding = options.verify_board_binding,
  })
  return setmetatable({
    _driver = driver,
    _registry = registry,
    _adapter_factory = options.adapter_factory,
    _child_baseline = options.child_baseline,
    _contexts = {},
    _inline_purge = {},
    _terminal_fences = {},
    _incarnation = 0,
  }, Owner)
end

function board_runtime.for_driver(driver, options)
  if type(driver) ~= "table" then return nil, "invalid_driver_owner" end
  local existing = owners[driver]
  if existing then return existing end
  local owner, err = build_owner(driver, options)
  if not owner then return nil, err end
  owners[driver] = owner
  return owner
end

function board_runtime.owner_for(driver)
  if type(driver) ~= "table" then return nil, "invalid_driver_owner" end
  return owners[driver]
end

function Owner:ensure_parent(parent_id, parent)
  -- Validate the persistence/routing key before consulting a registry, parent
  -- field, adapter factory, or any other stateful dependency.
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local terminal = self._terminal_fences[parent_id]
  if terminal then return nil, "board_parent_terminally_purged", terminal end
  local existing = self._contexts[parent_id]
  if existing then return existing, false end

  local call_ok, adapters, adapter_err = pcall(
    self._adapter_factory.create, self._adapter_factory, parent_id, parent
  )
  if not call_ok or type(adapters) ~= "table" then
    return nil, adapter_err or "runtime_adapter_creation_failed"
  end

  local function discard_bundle(context)
    local discard = self._adapter_factory.discard
    if type(discard) ~= "function" then return true end
    local ok, discarded, discard_err = pcall(
      discard, self._adapter_factory, parent_id, adapters, context)
    if not ok or discarded == nil or discarded == false then
      return nil, discard_err or "runtime_adapter_discard_failed"
    end
    return true
  end

  local function fail_created_bundle(primary_error, context)
    local discarded, discard_err = discard_bundle(context)
    if not discarded then return nil, discard_err end
    return nil, primary_error
  end

  self._incarnation = self._incarnation + 1
  local function remove_exact_terminal_context(context, terminal_parent_id, terminal_record)
    if terminal_parent_id ~= parent_id then return nil end
    if self._contexts[parent_id] ~= context then return nil end
    local routed = self._registry:context_for_parent(parent_id)
    if routed ~= nil then return nil end
    local stable = capsule_terminal.validate(
      terminal_record,
      nil, parent_id)
    if not stable then return nil end
    self._terminal_fences[parent_id] = stable
    self._contexts[parent_id] = nil
    self._inline_purge[parent_id] = nil
    return true
  end
  local context, inline_purge_or_err = board_context.new({
    parent_id = parent_id,
    incarnation_id = parent_id .. ":" .. tostring(self._incarnation),
    expected_board_id = adapters.expected_board_id,
    thread = adapters.thread,
    scheduler = adapters.scheduler,
    registry = self._registry,
    transport = adapters.transport,
    capsule = adapters.capsule,
    children = adapters.children,
    now_ms = adapters.now_ms,
    jitter_ms = adapters.jitter_ms,
    candidate_ttl_ms = adapters.candidate_ttl_ms,
    on_error = adapters.on_error,
    on_terminal = remove_exact_terminal_context,
    max_intents = 8,
  })
  if not context then
    return fail_created_bundle(inline_purge_or_err, nil)
  end
  if type(inline_purge_or_err) ~= "function" then
    self._registry:remove(context)
    return fail_created_bundle("inline_purge_capability_unavailable", context)
  end
  local attach = self._adapter_factory.attach
  if type(attach) == "function" then
    local attach_ok, attached, attach_err = pcall(
      attach, self._adapter_factory, parent_id, adapters, context)
    if not attach_ok or attached == nil or attached == false then
      self._registry:remove(context)
      return fail_created_bundle(
        attach_err or "runtime_adapter_attach_failed", context)
    end
  end
  self._contexts[parent_id] = context
  self._inline_purge[parent_id] = inline_purge_or_err
  local queued, queue_err = context:start()
  if not queued then
    self._contexts[parent_id] = nil
    self._inline_purge[parent_id] = nil
    self._registry:remove(context)
    return fail_created_bundle(queue_err, context)
  end
  return context, true
end

function Owner:parent_init(parent_id, parent)
  return self:ensure_parent(parent_id, parent)
end

function Owner:parent_added(parent_id, parent)
  return self:ensure_parent(parent_id, parent)
end

function Owner:context_for_parent(parent_id)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  return self._contexts[parent_id]
end

function Owner:observe_candidate(parent_id, candidate)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local context = self._contexts[parent_id]
  if not context then return nil, "board_context_absent" end
  return context:observeCandidate(candidate)
end

function Owner:refresh_parent(parent_id, presentation_only)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local context = self._contexts[parent_id]
  if not context then return nil, "board_context_absent" end
  return context:refresh(presentation_only)
end

function Owner:rotate_parent_controller(parent_id, asserted_board_id)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local context = self._contexts[parent_id]
  if not context then return nil, "board_context_absent" end
  return context:rotateController(asserted_board_id)
end

function Owner:submit_parent_intent(parent_id, intent)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local context = self._contexts[parent_id]
  if not context then return nil, "board_context_absent" end
  return context:submitIntent(intent)
end

function Owner:submit_child_intent(child_id, intent)
  if not nonempty(child_id, 256) then return nil, "invalid_child_device_id" end
  local context, _, record_id = self._registry:context_for_child(child_id)
  if not context then return nil, "child_context_unavailable" end
  if type(intent) ~= "table" or intent.record_id ~= record_id then
    return nil, "child_intent_record_mismatch"
  end
  return context:submitIntent(intent)
end

function Owner:refresh_child(child_id)
  if not nonempty(child_id, 256) then return nil, "invalid_child_device_id" end
  local context = self._registry:context_for_child(child_id)
  if not context then return nil, "child_context_unavailable" end
  return context:refresh(true)
end

function Owner:terminal_for_parent(parent_id)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  return self._terminal_fences[parent_id]
end

function Owner:post_transport_event(parent_id, marker, event_kind, payload)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local context = self._contexts[parent_id]
  if not context then return nil, "board_context_absent" end
  return context:_post_transport_event(marker, event_kind, payload)
end

function Owner:purge_parent(parent_id, reason)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local context = self._contexts[parent_id]
  if not context then return true end
  return context:purge(reason)
end

-- Lifecycle removed handlers already execute on the serialized parent thread.
-- This owner-held capability completes the durable purge and parent field
-- cleanup before that handler returns and before the platform invalidates the
-- parent device. Other callers use purge_parent's queued public API.
function Owner:purge_parent_inline(parent_id, reason)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  if reason ~= "parent_removed" then return nil, "inline_purge_reason_invalid" end
  local context = self._contexts[parent_id]
  if not context then
    local terminal = self._terminal_fences[parent_id]
    if terminal == nil then return nil, "board_context_absent" end
    local stable = capsule_terminal.validate(terminal, nil, parent_id)
    if not stable then
      self._terminal_fences[parent_id] = nil
      return nil, "terminal_purge_fence_invalid"
    end
    self._terminal_fences[parent_id] = stable
    return true
  end
  local capability = self._inline_purge[parent_id]
  if type(capability) ~= "function" then
    return nil, "inline_purge_capability_unavailable"
  end
  return capability(reason)
end

function Owner:retry_quarantine(parent_id)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local context = self._contexts[parent_id]
  if not context then return nil, "board_context_absent" end
  return self._registry:retry_quarantine(context)
end

function Owner:quarantine_delivery(parent_id)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local context = self._contexts[parent_id]
  if not context then return nil, "board_context_absent" end
  return self._registry:quarantine_delivery(context)
end

function Owner:child_init(parent_id, child_id)
  -- Child-first startup is deliberately independent of _contexts and the
  -- registry. The child adapter may queue an offline baseline on its own child
  -- thread, but cannot obtain or read a parent through this call.
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  if not nonempty(child_id, 256) then return nil, "invalid_child_device_id" end
  local ok, result = pcall(
    self._child_baseline.queue_offline,
    self._child_baseline,
    parent_id,
    child_id
  )
  if not ok or result == nil or result == false then
    return nil, "child_offline_queue_failed"
  end
  return true
end

return board_runtime
