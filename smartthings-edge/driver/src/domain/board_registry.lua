local board_identity = require "domain.board_identity"
local capsule_schema = require "domain.capsule_schema"

local board_registry = {}

local Registry = {}
Registry.__index = Registry

local function nonempty_identifier(value)
  return type(value) == "string" and #value > 0 and #value <= 256
end

local function entry_for(self, context)
  return self._entries[context]
end

local function notify_quarantine(entry, reason)
  if type(entry.quarantine) ~= "function" then
    return nil, "quarantine_callback_unavailable"
  end
  -- The callback is a BoardContext control-plane enqueue. Registry mutations never
  -- call a transport or persist a discovery candidate directly.
  local ok, queued = pcall(entry.quarantine, reason)
  if not ok or queued == nil or queued == false then
    return nil, "quarantine_callback_queue_failed"
  end
  return true
end

local function quarantine_entry(self, entry, reason)
  if not entry then return nil, "unregistered_board_context" end
  local stable_reason = self._quarantine[entry.context] or reason
  self._quarantine[entry.context] = stable_reason
  local delivery = self._quarantine_delivery[entry.context] or {attempts = 0}
  delivery.attempts = delivery.attempts + 1
  local delivered, delivery_err = notify_quarantine(entry, stable_reason)
  delivery.pending = delivered ~= true
  delivery.error = delivery_err
  self._quarantine_delivery[entry.context] = delivery
  return delivered, delivery_err
end

local function quarantine_pair(self, first, second, reason)
  quarantine_entry(self, first, reason)
  quarantine_entry(self, second, reason)
end

local function child_record_table(self, parent_id, create)
  local records = self._child_by_parent_record[parent_id]
  if not records and create then
    records = {}
    self._child_by_parent_record[parent_id] = records
  end
  return records
end

local function parent_children_table(self, parent_id, create)
  local children = self._children_by_parent[parent_id]
  if not children and create then
    children = {}
    self._children_by_parent[parent_id] = children
  end
  return children
end

local function detach_child(self, child_id)
  local mapping = self._by_child[child_id]
  if not mapping then return end
  self._by_child[child_id] = nil

  local records = child_record_table(self, mapping.parent_id, false)
  if records and records[mapping.record_id] == child_id then
    records[mapping.record_id] = nil
    if next(records) == nil then
      self._child_by_parent_record[mapping.parent_id] = nil
    end
  end

  local children = parent_children_table(self, mapping.parent_id, false)
  if children then
    children[child_id] = nil
    if next(children) == nil then self._children_by_parent[mapping.parent_id] = nil end
  end
end

local function remove_claimant(self, entry)
  local board_id = entry.verified_board_id
  if not board_id then return end
  if self._by_board[board_id] == entry then self._by_board[board_id] = nil end
  local claimants = self._board_claimants[board_id]
  if claimants then
    claimants[entry] = nil
    if next(claimants) == nil then
      self._board_claimants[board_id] = nil
      self._ambiguous_boards[board_id] = nil
    end
  end
  entry.verified_board_id = nil
end

function board_registry.new(options)
  options = options or {}
  return setmetatable({
    _verify_board_binding = options.verify_board_binding,
    _entries = {},
    _by_board = {},
    _by_parent = {},
    _by_child = {},
    _child_by_parent_record = {},
    _children_by_parent = {},
    _board_claimants = {},
    _ambiguous_boards = {},
    _quarantine = {},
    _quarantine_delivery = {},
  }, Registry)
end

-- Registering a context binds only its SmartThings parent identity. A board ID
-- observed in mDNS is deliberately not accepted here; bind_verified_board is the
-- sole boardId->context authority transition.
function Registry:register(context, parent_id, quarantine_callback)
  if type(context) ~= "table" then return nil, "invalid_board_context" end
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  if quarantine_callback ~= nil and type(quarantine_callback) ~= "function" then
    return nil, "invalid_quarantine_callback"
  end

  local current = entry_for(self, context)
  if current then
    if current.parent_id == parent_id then return true end
    quarantine_entry(self, current, "context_parent_identity_changed")
    return nil, "context_parent_identity_changed"
  end

  local entry = {
    context = context,
    parent_id = parent_id,
    quarantine = quarantine_callback,
    stopping = false,
  }
  self._entries[context] = entry

  local existing = self._by_parent[parent_id]
  if existing and existing.context ~= context then
    self._by_parent[parent_id] = nil
    quarantine_pair(self, existing, entry, "duplicate_parent_mapping")
    return nil, "duplicate_parent_mapping"
  end
  self._by_parent[parent_id] = entry
  return true
end

-- This method must be called only with proof evaluated by the injected verifier.
-- The default is fail-closed, so a raw discovery candidate cannot bind or
-- quarantine a durable board identity by itself.
function Registry:bind_verified_board(context, board_id, proof, socket, endpoint)
  local entry = entry_for(self, context)
  if not entry then return nil, "unregistered_board_context" end
  if entry.stopping then return nil, "board_context_stopping" end
  if self._quarantine[context] then return nil, "board_context_quarantined" end
  if not board_identity.valid(board_id) then return nil, "invalid_board_identity" end
  if type(self._verify_board_binding) ~= "function" then
    return nil, "board_identity_verifier_unavailable"
  end

  local verified_ok, verified = pcall(
    self._verify_board_binding, context, board_id, proof, socket, endpoint
  )
  if not verified_ok or verified ~= true then
    return nil, "board_identity_verification_failed"
  end

  if entry.verified_board_id and entry.verified_board_id ~= board_id then
    remove_claimant(self, entry)
    quarantine_entry(self, entry, "verified_board_identity_changed")
    return nil, "verified_board_identity_changed"
  end
  if entry.verified_board_id == board_id and self._by_board[board_id] == entry
      and not self._ambiguous_boards[board_id] then
    return true
  end

  local claimants = self._board_claimants[board_id]
  if not claimants then
    claimants = {}
    self._board_claimants[board_id] = claimants
  end
  claimants[entry] = true
  entry.verified_board_id = board_id

  local existing = self._by_board[board_id]
  if existing and existing.context ~= context then
    claimants[existing] = true
    self._by_board[board_id] = nil
    self._ambiguous_boards[board_id] = true
    quarantine_pair(self, existing, entry, "duplicate_verified_board_identity")
    return nil, "duplicate_verified_board_identity"
  end
  if self._ambiguous_boards[board_id] then
    quarantine_entry(self, entry, "duplicate_verified_board_identity")
    return nil, "duplicate_verified_board_identity"
  end

  self._by_board[board_id] = entry
  return true
end

function Registry:bind_child(context, child_id, record_id)
  local entry = entry_for(self, context)
  if not entry then return nil, "unregistered_board_context" end
  if entry.stopping then return nil, "board_context_stopping" end
  if self._quarantine[context] then return nil, "board_context_quarantined" end
  if not nonempty_identifier(child_id) then return nil, "invalid_child_device_id" end
  if not nonempty_identifier(record_id) then return nil, "invalid_record_id" end

  local existing_child = self._by_child[child_id]
  if existing_child then
    if existing_child.entry == entry and existing_child.record_id == record_id then
      return true
    end
    detach_child(self, child_id)
    quarantine_pair(self, existing_child.entry, entry, "duplicate_child_mapping")
    return nil, "duplicate_child_mapping"
  end

  local records = child_record_table(self, entry.parent_id, true)
  local existing_record_child = records[record_id]
  if existing_record_child and existing_record_child ~= child_id then
    detach_child(self, existing_record_child)
    quarantine_entry(self, entry, "duplicate_parent_record_mapping")
    return nil, "duplicate_parent_record_mapping"
  end

  self._by_child[child_id] = {
    entry = entry,
    parent_id = entry.parent_id,
    record_id = record_id,
  }
  records[record_id] = child_id
  parent_children_table(self, entry.parent_id, true)[child_id] = true
  return true
end

function Registry:unbind_child(context, child_id)
  local mapping = self._by_child[child_id]
  if not mapping then return true end
  if context ~= nil and mapping.entry.context ~= context then
    return nil, "child_context_mismatch"
  end
  detach_child(self, child_id)
  return true
end

function Registry:context_for_board(board_id)
  if self._ambiguous_boards[board_id] then
    return nil, "verified_board_identity_quarantined"
  end
  local entry = self._by_board[board_id]
  if entry and (entry.stopping or self._quarantine[entry.context]) then
    return nil, "board_context_quarantined"
  end
  return entry and entry.context or nil
end

function Registry:context_for_parent(parent_id)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local entry = self._by_parent[parent_id]
  if not entry or entry.stopping or self._quarantine[entry.context] then return nil end
  return entry.context
end

function Registry:context_for_child(child_id)
  local mapping = self._by_child[child_id]
  if not mapping or mapping.entry.stopping
      or self._quarantine[mapping.entry.context] then return nil end
  return mapping.entry.context, mapping.parent_id, mapping.record_id
end

function Registry:child_for_record(parent_id, record_id)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  local records = child_record_table(self, parent_id, false)
  local child_id = records and records[record_id] or nil
  local mapping = child_id and self._by_child[child_id] or nil
  if not mapping or mapping.entry.stopping
      or self._quarantine[mapping.entry.context] then return nil end
  return child_id
end

function Registry:is_quarantined(context)
  return self._quarantine[context] ~= nil, self._quarantine[context]
end

function Registry:quarantine_context(context, reason)
  local entry = entry_for(self, context)
  if not entry then return nil, "unregistered_board_context" end
  if not nonempty_identifier(reason) then return nil, "invalid_quarantine_reason" end
  return quarantine_entry(self, entry, reason)
end

function Registry:retry_quarantine(context)
  local entry = entry_for(self, context)
  if not entry then return nil, "unregistered_board_context" end
  local reason = self._quarantine[context]
  if not reason then return nil, "board_context_not_quarantined" end
  return quarantine_entry(self, entry, reason)
end

function Registry:quarantine_delivery(context)
  local value = self._quarantine_delivery[context]
  if not value then return nil end
  return {
    attempts = value.attempts,
    pending = value.pending,
    error = value.error,
  }
end

function Registry:verified_board_id(context)
  local entry = entry_for(self, context)
  if not entry or entry.stopping or self._quarantine[context] then return nil end
  return entry.verified_board_id
end

function Registry:mark_stopping(context)
  local entry = entry_for(self, context)
  if not entry then return nil, "unregistered_board_context" end
  entry.stopping = true
  return true
end

function Registry:remove(context)
  local entry = entry_for(self, context)
  if not entry then return true end

  local children = parent_children_table(self, entry.parent_id, false)
  if children then
    local child_ids = {}
    for child_id in pairs(children) do child_ids[#child_ids + 1] = child_id end
    for _, child_id in ipairs(child_ids) do detach_child(self, child_id) end
  end

  if self._by_parent[entry.parent_id] == entry then self._by_parent[entry.parent_id] = nil end
  remove_claimant(self, entry)
  self._quarantine[context] = nil
  self._quarantine_delivery[context] = nil
  self._entries[context] = nil
  return true
end

return board_registry
