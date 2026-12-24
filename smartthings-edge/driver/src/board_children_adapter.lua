-- Project each authenticated phone into its own stable SmartThings child device.
local capabilities = require "st.capabilities"
local config = require "config"
local metrics = require "runtime_metrics"
local capsule_schema = require "domain.capsule_schema"
local board_identity = require "domain.board_identity"
local uint = require "domain.uint"
local phones = require "phone_devices"

local board_children_adapter = {}

local Adapter = {}
Adapter.__index = Adapter

local Baseline = {}
Baseline.__index = Baseline

local MAX_CHILDREN = 8
local MAX_CHILD_ID_BYTES = 256
local TERMINAL = {rejected = true, expired = true, revoked = true, deleted = true}
local supports
local emit_baseline
local mark_phone_stale
local CONNECTING = {VERIFYING=true, CONNECTING=true, CLAIMING=true,
  HELLO_SENT=true, AWAITING_SNAPSHOT=true}


local function nonempty(value, maximum)
  return type(value) == "string" and #value > 0 and #value <= maximum
end

local function attribute_callable(value)
  if type(value) == "function" then return true end
  if type(value) ~= "table" then return false end
  local meta = getmetatable(value)
  return type(meta) == "table" and type(meta.__call) == "function"
end

local function dense_list(value)
  if type(value) ~= "table" or getmetatable(value) ~= nil then return nil end
  local count = 0
  local maximum = 0
  for key in pairs(value) do
    if type(key) ~= "number" or key ~= math.floor(key) or key < 1 then return nil end
    count = count + 1
    if key > maximum then maximum = key end
  end
  if count ~= maximum then return nil end
  return count
end

local function call_scope(scope, method, ...)
  local callback = type(scope) == "table" and scope[method] or nil
  if type(callback) ~= "function" then
    return nil, "child_actor_scope_method_missing_" .. method
  end
  local ok, result, err = pcall(callback, scope, ...)
  if not ok then return nil, "child_actor_scope_call_failed_" .. method end
  if result == nil or result == false then
    return nil, err or "child_actor_scope_rejected_" .. method
  end
  return result
end

local function actor_scope(self, scope, require_ready)
  local actor_ok, actor_err = call_scope(scope, "assert_actor")
  if not actor_ok then return nil, actor_err end
  local parent_id, parent_err = call_scope(scope, "parent_id")
  if not parent_id then return nil, parent_err end
  if parent_id ~= self._parent_id then return nil, "child_actor_parent_mismatch" end
  if require_ready then
    local phase, phase_err = call_scope(scope, "phase")
    if not phase then return nil, phase_err end
    if phase ~= "READY" then return nil, "authenticated_snapshot_required" end
  end
  return true
end

local function enumerate(self)
  local devices
  local parent_enumeration = type(self._parent.get_child_list) == "function"
  if parent_enumeration then
    local ok, result = pcall(self._parent.get_child_list, self._parent)
    if not ok then return nil, "parent_child_enumeration_failed" end
    devices = result
  else
    local callback = self._driver.get_devices
    if type(callback) ~= "function" then return nil, "child_enumeration_unavailable" end
    local ok, result = pcall(callback, self._driver)
    if not ok then return nil, "driver_device_enumeration_failed" end
    devices = result
  end

  local count = dense_list(devices)
  if count == nil then return nil, "child_enumeration_invalid" end
  local children = {}
  for index = 1, count do
    local child = devices[index]
    if type(child) ~= "table" then return nil, "child_descriptor_invalid" end
    if parent_enumeration or child.parent_device_id == self._parent_id then
      children[#children + 1] = child
      if #children > MAX_CHILDREN then return nil, "parent_child_limit_exceeded" end
    end
  end
  return children
end

local function validate_children(self, children)
  local by_id = {}
  local by_key = {}
  for _, child in ipairs(children) do
    local child_id = child.id
    local record_id = child.parent_assigned_child_key
    if child.parent_device_id ~= self._parent_id then
      return nil, "cross_parent_child_rejected"
    end
    if not nonempty(child_id, MAX_CHILD_ID_BYTES) then
      return nil, "invalid_child_device_id"
    end
    if not capsule_schema.valid_parent_id(record_id) then
      return nil, "invalid_parent_assigned_child_key"
    end
    if by_id[child_id] then return nil, "duplicate_child_device_id" end
    if by_key[record_id] then return nil, "duplicate_parent_assigned_child_key" end
    by_id[child_id] = true
    by_key[record_id] = true
  end
  return by_id
end

local function emit_changed(self, target, key, value, event)
  local id = type(target) == "string" and target or target.id
  self._emitted[id] = self._emitted[id] or {}
  local prior = self._emitted[id]
  if prior[key] == value then return true end
  local ok, result
  if type(target) == "string" then
    local component = self._parent.profile and self._parent.profile.components.main
    if not component or type(self._parent.emit_component_event) ~= "function" then return nil end
    ok, result = pcall(self._parent.emit_component_event, self._parent, component, event)
  else
    ok, result = pcall(target.emit_event, target, event)
  end
  if not ok or result == false then return nil end
  prior[key] = value
  return true
end

local function range_event(capability, name, value)
  local payload = name == "distanceCentimeters" and {value = value, unit = "cm"} or value
  -- Live state and Routine input still update; high-rate distances do not
  -- populate either mobile history or its recent/long-term event archive.
  local options = name ~= "connectionState" and {
    visibility = {displayed = false, ephemeral = true, non_archivable = true},
  } or nil
  return capability[name](payload, options)
end

local function emit_attribute(self, child, name, value)
  local capability = capabilities[config.namespace .. ".rangelinkPhoneRange"]
  if not capability or not attribute_callable(capability[name]) then return nil end
  -- Avoid the SDK event constructor/schema work for an unchanged attribute.
  local prior = self._emitted[child.id]
  if prior and prior[name] == value then return true end
  local started = metrics.start()
  local ok, event = pcall(range_event, capability, name, value)
  local emitted = ok and emit_changed(self, child, name, value, event)
  metrics.finish(3, started)
  return emitted
end

local function sync_phones(self, saved)
  self.p = saved
  self.v = phones.revision(self._driver)
end

local function refresh_phones(self)
  if self.p and self.v == phones.revision(self._driver) then return true end
  local saved, err = phones.read(self._driver, self._parent_id)
  if not saved then return nil, err end
  sync_phones(self, saved)
  return true
end

local function clear_child_caches(self, record_id, child_id)
  self._retry[record_id] = nil
  self._range[record_id] = nil
  self._creating[record_id] = nil
  if child_id then
    self._emitted[child_id] = nil
    self._requested[child_id] = nil
    self._child_online[child_id] = nil
  end
end

local function phone_ready(child)
  local main = child.profile and child.profile.components and child.profile.components.main
  return main and main.capabilities and main.capabilities[config.namespace .. ".rangelinkPhoneRange"]
end

local function validate_projection(self, projection)
  if type(projection) ~= "table" or projection.parent_id ~= self._parent_id
      or projection.board_id ~= self._board_id
      or not uint.valid(projection.capsule_generation, 20)
      or type(projection.capsule_digest) ~= "string"
      or #projection.capsule_digest ~= 64
      or type(projection.snapshot_proof_digest) ~= "string"
      or #projection.snapshot_proof_digest ~= 64
      or type(projection.records) ~= "table"
      or type(projection.tombstones) ~= "table"
      or #projection.records + #projection.tombstones > MAX_CHILDREN then
    return nil, "child_projection_invalid"
  end
  local subjects = {}
  for _, record in ipairs(projection.records) do
    if type(record) ~= "table"
        or not capsule_schema.valid_parent_id(record.record_id)
        or subjects[record.record_id]
        or type(record.alias) ~= "string" or #record.alias < 1
        or #record.alias > 192
        or (record.authorization_status ~= "pending"
          and record.authorization_status ~= "approved"
          and not TERMINAL[record.authorization_status])
        or not uint.valid(record.credential_generation, 10)
        or not uint.valid(record.board_revision, 20) then
      return nil, "child_projection_record_invalid"
    end
    subjects[record.record_id] = record
  end
  for _, tombstone in ipairs(projection.tombstones) do
    if type(tombstone) ~= "table"
        or not capsule_schema.valid_parent_id(tombstone.record_id)
        or subjects[tombstone.record_id]
        or (tombstone.authorization_status ~= "revoked"
          and tombstone.authorization_status ~= "deleted")
        or not uint.valid(tombstone.credential_generation, 10)
        or not uint.valid(tombstone.board_revision, 20) then
      return nil, "child_projection_tombstone_invalid"
    end
    subjects[tombstone.record_id] = tombstone
  end
  return subjects
end

function Adapter:report_parent(phase, claim_required, paired)
  local status, detail = "unavailable", "Board unavailable"
  if phase == "IDENTITY_COLLISION" then
    status, detail = "rejected", "Board identity conflict"
  elseif phase ~= "COLD" and phase ~= "STOPPING" and phase ~= "PURGED" then
    if claim_required then
      status, detail = "required", "Press board button, then scan nearby"
      if phase == "CLAIMING" then status, detail = "claiming", "Connecting to board" end
    elseif paired then
      status, detail = "paired", phase == "READY" and "Authenticated" or "Waiting for board"
    end
  end
  local parent = self._parent
  local online = phase == "READY" and paired and not claim_required
  if not online then
    -- Restarted adapters have no authenticated bindings yet. Existing children
    -- may show a connection attempt without acquiring telemetry authority.
    if paired and CONNECTING[phase] and next(self._children) == nil then
      local children = enumerate(self)
      if children and validate_children(self, children) then
        for _, child in ipairs(children) do
          if phone_ready(child) then
            emit_attribute(self, child, "connectionState", "connecting")
            emit_attribute(self, child, "distanceDisplay", "—")
          end
        end
      end
    end
    for id in pairs(self._children) do
      mark_phone_stale(self, id, CONNECTING[phase] and "connecting" or "offline")
    end
  end
  if self._online ~= online then
    require("safe_log")(parent, online and "RL state ready" or "RL state offline")
    local callback = online and parent.online or parent.offline
    if type(callback) == "function" then
      local ok = pcall(callback, parent)
      if ok then self._online = online end
    end
  end
  local capability = capabilities[config.namespace .. ".pairingStatus"]
  if type(capability) ~= "table" or not attribute_callable(capability.pairingStatus)
      or not attribute_callable(capability.safeDetail) then return nil end
  local prior = self._emitted[parent.id] or {}
  if prior.pairingStatus ~= status
      and not emit_changed(self, parent, "pairingStatus", status, capability.pairingStatus(status)) then
    return nil
  end
  if prior.safeDetail ~= detail
      and not emit_changed(self, parent, "safeDetail", detail, capability.safeDetail(detail)) then
    return nil
  end
  return true
end

function Adapter:retry_removals(_scope, now_ms)
  if self._next_removal_retry
      and now_ms < self._next_removal_retry then return true end
  local records, err = phones.read(self._driver, self._parent_id)
  if not records then return nil, err end
  sync_phones(self, records)
  for id, entry in pairs(records) do
    if entry.removed and entry.board_id == self._board_id and self._records[id]
        and self._records[id].authorization_status == "approved" then
      local ok, queued = pcall(self._request_removal, phones.intent(id, entry))
      if not ok or queued == false or queued == nil then return nil, "phone_removal_queue_failed" end
    end
  end
  self._next_removal_retry = now_ms + 5000
  return true
end

function Adapter:reconcile(scope)
  local scoped, scope_err = actor_scope(self, scope, true)
  if not scoped then return nil, scope_err end
  local children, child_err = enumerate(self)
  if not children then return nil, child_err end
  local valid, validation_err = validate_children(self, children)
  if not valid then return nil, validation_err end
  for id in pairs(self._deleting) do
    if not valid[id] then self._deleting[id] = nil end
  end
  local projection, projection_err = call_scope(scope, "registration_projection")
  if not projection then return nil, projection_err end
  local subjects, subject_err = validate_projection(self, projection)
  if not subjects then return nil, subject_err end
  local by_record = {}
  for _, child in ipairs(children) do by_record[child.parent_assigned_child_key] = child end
  for id, previous in pairs(self._records) do
    local current = subjects[id]
    if not current or current.authorization_status ~= "approved"
        or current.credential_generation ~= previous.credential_generation
        or current.status_generation ~= previous.status_generation
        or current.local_authorization_blocked then self._range[id], self._retry[id] = nil, nil end
  end
  self._records = subjects
  local now_ms = self._now_ms()
  local bound, bound_ids, count, approved_count, pending_count = {}, {}, 0, 0, 0
  local keep, bindings = {}, {}
  for id, record in pairs(subjects) do
    if not TERMINAL[record.authorization_status] then keep[id] = true end
    if record.authorization_status == "approved" and not record.local_authorization_blocked then
      bindings[id] = by_record[id] and by_record[id].id or false
    end
  end
  local saved, saved_err = phones.reconcile(self._driver, self._parent_id, self._board_id, keep, bindings, self._parent)
  if not saved then return nil, saved_err end
  sync_phones(self, saved)
  -- A create may never materialize. Retire its retry marker when the owned
  -- intent disappears, without treating enumeration loss as a UI deletion.
  for id in pairs(self._creating) do
    if bindings[id] == nil or not saved[id] or saved[id].removed
        or saved[id].child_id ~= false then self._creating[id] = nil end
  end
  local revision = phones.revision(self._driver)
  for _, record in ipairs(projection.records) do
    local id = record.record_id
    if record.authorization_status == "approved" then approved_count = approved_count + 1 end
    if record.authorization_status == "pending" then pending_count = pending_count + 1 end
    if record.authorization_status == "approved" and not record.local_authorization_blocked then
      -- Device APIs may yield or trigger deletion callbacks. Refresh the
      -- owned view only when a phone-store writer ran since the bulk commit.
      if revision ~= phones.revision(self._driver) then
        saved, saved_err = phones.read(self._driver, self._parent_id)
        if not saved then return nil, saved_err end
        sync_phones(self, saved)
        revision = phones.revision(self._driver)
      end
      local prior, child = saved[id], by_record[id]
      if not prior or prior.board_id ~= self._board_id
          or (child and prior.child_id ~= false and prior.child_id ~= child.id) then
        return nil, "phone_device_binding_conflict"
      end
      if not prior.removed then
        count = count + 1
        if child then
          local attached, attach_err = call_scope(scope, "bind_child", child.id, id)
          if not attached then return nil, attach_err end
          self._creating[id] = nil
          bound[id] = child
          bound_ids[id] = child.id
          child:set_field(phones.ACTIVE, true)
          if not phone_ready(child) then
            if self._requested[child.id] ~= config.phone_profile then
              local ok, updated = pcall(child.try_update_metadata, child, {profile = config.phone_profile})
              if not ok or updated == false then return nil, "phone_profile_update_failed" end
              self._requested[child.id] = config.phone_profile
            end
          else
            self._requested[child.id] = nil
            local retained = not self._retry[id] and self._range[id]
            emit_attribute(self, child, "distanceDisplay", retained and retained.distance_display or "—")
            emit_attribute(self, child, "connectionState", retained and "connected" or "stale")
            if retained then emit_attribute(self, child, "distanceCentimeters", retained.distance_cm) end
            if self._child_online[child.id] ~= true then child:online(); self._child_online[child.id] = true end
          end
        elseif prior.child_id == false
            and (not self._creating[id] or now_ms >= self._creating[id] + 30000) then
          -- A known child temporarily absent from enumeration is not recreated
          -- or unlinked; only its explicit removed callback grants that intent.
          local ok, created = pcall(self._driver.try_create_device, self._driver, {
            type = "EDGE_CHILD", label = record.alias, profile = config.phone_profile,
            parent_device_id = self._parent_id, parent_assigned_child_key = id,
            vendor_provided_label = record.alias,
          })
          if not ok or created == false then return nil, "phone_device_create_failed" end
          self._creating[id] = now_ms
        end
      end
    end
  end
  -- The SDK invalidates every field of a deleted device, including its ID.
  -- Retain the authenticated binding's scalar ID for cleanup and unbinding.
  for id, child_id in pairs(self._child_ids) do
    if bound[id] ~= self._children[id] or bound_ids[id] ~= child_id then
      call_scope(scope, "unbind_child", child_id)
      clear_child_caches(self, id, child_id)
    end
  end
  self._children, self._child_ids, self._active_count = bound, bound_ids, count
  local management = capabilities[config.namespace .. ".rangelinkPhoneDirectory"]
  for name, total in pairs({approvedPhones = approved_count, pendingPhones = pending_count}) do
    if management and attribute_callable(management[name]) then
      local value = tostring(total) .. "대"
      emit_changed(self, self._parent, name, value, management[name](value))
    end
  end
  for _, child in ipairs(children) do
    local record = subjects[child.parent_assigned_child_key]
    if not record or TERMINAL[record.authorization_status] then
      call_scope(scope, "unbind_child", child.id)
      child:set_field(phones.ACTIVE, false)
      local deleting = self._deleting[child.id]
      clear_child_caches(self, child.parent_assigned_child_key, child.id)
      if not deleting or now_ms >= deleting + 30000 then
        local ok, deleted = pcall(self._driver.try_delete_device, self._driver, child.id)
        if not ok or deleted == false then return nil, "phone_device_delete_failed" end
        self._deleting[child.id] = now_ms
      end
    end
  end
  -- Apply new embedded preferences as well as the current setup-only profile.
  if not self._bridge_requested then
    local ok, updated = pcall(self._parent.try_update_metadata, self._parent, {profile = config.bridge_profile})
    if not ok or updated == false then return nil, "bridge_profile_update_failed" end
    self._bridge_requested = true
  end
  self._next_removal_retry = nil
  return self:retry_removals(scope, now_ms)
end

-- The transport has already committed the authenticated message. A local
-- SDK failure must not close the shared socket or suppress another member.
-- Only the latest value can retry, on the existing parent expiry timer.
local function publish(self, scope, id, child, retained, now)
  local numeric = emit_attribute(self, child, "distanceCentimeters", retained.distance_cm)
  local display = emit_attribute(self, child, "distanceDisplay", numeric and retained.distance_display or "—")
  local state = emit_attribute(self, child, "connectionState", numeric and "connected" or "stale")
  local ok = numeric and display and state
  self._retry[id] = not ok and now + 200 or nil
  metrics.range(scope, ok and 7 or 6)
end

function Adapter:apply_telemetry(scope, event, now_ms)
  local scoped, scope_err = actor_scope(self, scope, true)
  if not scoped then return nil, scope_err end
  if type(event) == "table" and event.message_type == "presence.changed" then
    return self:expire_telemetry(scope, now_ms)
  end
  if type(event) ~= "table" or event.parent_id ~= self._parent_id
      or event.board_id ~= self._board_id
      or event.authorization_status ~= "approved"
      or not capsule_schema.valid_parent_id(event.record_id)
      or not capsule_schema.valid_parent_id(event.message_id)
      or not uint.valid(event.credential_generation, 10)
      or not uint.valid(event.sequence, 20)
      or not uint.valid(event.measured_at_ms, 20)
      or event.message_type ~= "ranging.sample"
      or type(event.distance_mm) ~= "number"
      or event.distance_mm ~= math.floor(event.distance_mm)
      or event.distance_mm < -1000 or event.distance_mm > 99000
      or type(event.quality) ~= "number"
      or event.quality ~= math.floor(event.quality)
      or event.quality < 0 or event.quality > 100
      or type(now_ms) ~= "number" or now_ms ~= math.floor(now_ms) then
    return nil, "child_telemetry_invalid"
  end
  local measured_at_ms = tonumber(event.measured_at_ms)
  if measured_at_ms == nil or measured_at_ms > 9007199254740991
      or measured_at_ms < 0
      or measured_at_ms - now_ms > config.future_clock_skew_ms then
    return nil, "child_telemetry_stale"
  end
  -- An authenticated but expired sample must not tear down the stream and
  -- prevent queued fresh samples from ever reaching this child.
  if now_ms - measured_at_ms > config.stale_after_ms then
    return self:expire_telemetry(scope, now_ms)
  end
  local child = self._children[event.record_id]
  local record = self._records[event.record_id]
  if not record or record.authorization_status ~= "approved"
      or record.local_authorization_blocked
      or record.credential_generation ~= event.credential_generation then
    return nil, "phone_telemetry_binding_absent"
  end
  local refreshed, refresh_err = refresh_phones(self)
  if not refreshed then return nil, refresh_err end
  local entry = self.p[event.record_id]
  if entry and entry.removed then metrics.range(scope, 4); return true end
  -- Profile changes are asynchronous. A missing view must neither receive
  -- another phone's sample nor turn valid board traffic into a protocol error.
  if not child or not phone_ready(child) then metrics.range(scope, 5); return true end
  local retained = self._range[event.record_id]
  if retained and uint.compare(event.sequence, retained.sequence) <= 0 then
    return nil, "child_telemetry_sequence_not_forward"
  end
  retained = retained or {}
  retained.sequence = event.sequence
  retained.last_sample_ms = measured_at_ms
  self._range[event.record_id] = retained
  retained.distance_cm = event.distance_mm / 10
  retained.distance_display = string.format("%.1f cm", retained.distance_cm)
  -- The board bounds both the stream and each phone's reporting cadence.
  -- A second per-phone gate loses the final movement sample when the stream
  -- stops before another frame can flush it. Publish every authorized sample.
  publish(self, scope, event.record_id, child, retained, now_ms)
  return true
end

mark_phone_stale = function(self, record_id, state, scope, now)
  self._retry[record_id] = nil
  if not refresh_phones(self) then return end
  local entry = self.p[record_id]
  if entry and entry.removed then
    self._children[record_id], self._range[record_id] = nil, nil
    return
  end
  local child = self._children[record_id]
  if child then
    local ok = emit_attribute(self, child, "connectionState", state)
    if (not emit_attribute(self, child, "distanceDisplay", "—") or not ok) and now then
      self._retry[record_id] = now + 500
      metrics.range(scope, 6)
    end
    if state ~= "stale" then
      child:set_field(phones.ACTIVE, false)
      if self._child_online[child.id] ~= false then child:offline(); self._child_online[child.id] = false end
    end
  end
  self._range[record_id] = nil
end

function Adapter:next_expiry()
  local due
  for _, at in pairs(self._retry) do due = math.min(due or at, at) end
  for _, retained in pairs(self._range) do
    local expires = retained.last_sample_ms + config.stale_after_ms
    if not due or expires < due then due = expires end
  end
  return due
end

function Adapter:expire_telemetry(scope, now_ms, measured_at_ms, raw_sample)
  local scoped, scope_err = actor_scope(self, scope, true)
  if not scoped then return nil, scope_err end
  if type(now_ms) ~= "number" or now_ms ~= math.floor(now_ms) then
    return nil, "child_clock_invalid"
  end
  -- Local expiry applies to every phone even when this incoming sample is
  -- fresh. Another peer's traffic must not keep a silent phone connected.
  for record_id, retained in pairs(self._range) do
    if now_ms - retained.last_sample_ms >= config.stale_after_ms then
      mark_phone_stale(self, record_id, "stale", scope, now_ms)
    end
  end
  for id, at in pairs(self._retry) do
    if not measured_at_ms and at <= now_ms then
      local record, child, item = self._records[id], self._children[id], self._range[id]
      self._retry[id] = nil
      if record and record.authorization_status == "approved" and not record.local_authorization_blocked
          and child and phone_ready(child) and refresh_phones(self) and not (self.p[id] and self.p[id].removed) then
        if item and now_ms - item.last_sample_ms <= config.sample_age_ms then
          publish(self, scope, id, child, item, now_ms)
        else
          mark_phone_stale(self, id, "stale", scope, now_ms)
        end
      end
    end
  end
  -- An optional timestamp is a discard-only preflight. Malformed or fresh
  -- input returns "continue" and must go through the normal authorization
  -- and timestamp checks. It never refreshes a child or grants authority.
  if measured_at_ms ~= nil then
    local measured = tonumber(measured_at_ms)
    if not uint.valid(measured_at_ms, 20) or measured > 9007199254740991
        or now_ms - measured <= (raw_sample and config.sample_age_ms
          or config.stale_after_ms) then return "continue" end
  end
  -- Device creation is asynchronous. A dropped callback must not leave a
  -- registered phone missing until an unrelated snapshot or UI refresh.
  for _, requested_at in pairs(self._creating) do
    if now_ms >= requested_at + 30000 then return self:reconcile(scope) end
  end
  return self:retry_removals(scope, now_ms)
end

function Adapter:disconnect(scope, stale_only)
  local scoped, scope_err = actor_scope(self, scope, false)
  if not scoped then return nil, scope_err end
  for id, record in pairs(self._records) do
    if record.authorization_status == "approved" and (not stale_only or self._range[id]) then
      mark_phone_stale(self, id, stale_only and "stale" or "offline")
    end
  end
  return true
end

function Adapter:purge(scope)
  local scoped, scope_err = actor_scope(self, scope, false)
  if not scoped then return nil, scope_err end
  for _, child_id in pairs(self._child_ids) do call_scope(scope, "unbind_child", child_id) end
  self._range, self._records, self._children, self._emitted, self._retry = {}, {}, {}, {}, {}
  self._child_ids = {}
  self._creating, self._requested, self._child_online, self._deleting = {}, {}, {}, {}
  local purged, purge_err = phones.purge(self._driver, self._parent_id)
  if not purged then return nil, purge_err end
  return true
end

supports = function(child, capability)
  local callback = child.supports_capability
  if type(callback) ~= "function" then return nil end
  local ok, result = pcall(callback, child, capability)
  return ok and result == true
end

emit_baseline = function(self, child, parent_id, child_id)
  if child.id ~= child_id or child.parent_device_id ~= parent_id then return end
  if type(child.get_field) == "function" and child:get_field(phones.ACTIVE) then return end
  if supports(child, self._ranging) then
    if attribute_callable(self._ranging.distanceDisplay) then
      child:emit_event(range_event(self._ranging, "distanceDisplay", "—"))
    end
    child:emit_event(self._ranging.connectionState("offline"))
  end
  child:offline()
end

function Baseline:queue_offline(parent_id, child_id)
  if not capsule_schema.valid_parent_id(parent_id) then
    return nil, "invalid_parent_device_id"
  end
  if not nonempty(child_id, MAX_CHILD_ID_BYTES) then
    return nil, "invalid_child_device_id"
  end
  local ok, child = pcall(self._driver.get_device_info, self._driver, child_id)
  if not ok or type(child) ~= "table" then return nil, "child_device_unavailable" end
  if child.id ~= child_id or child.parent_device_id ~= parent_id then
    return nil, "child_parent_binding_mismatch"
  end
  if type(child.emit_event) ~= "function" or type(child.offline) ~= "function"
      or type(child.thread) ~= "table"
      or type(child.thread.queue_event) ~= "function" then
    return nil, "child_offline_boundary_invalid"
  end
  local queued_ok, queued = pcall(child.thread.queue_event, child.thread, function()
    emit_baseline(self, child, parent_id, child_id)
  end)
  if not queued_ok or queued == false then return nil, "child_offline_queue_failed" end
  return queued == nil and true or queued
end

function board_children_adapter.new(options)
  if type(options) ~= "table" or type(options.driver) ~= "table"
      or type(options.parent) ~= "table"
      or not capsule_schema.valid_parent_id(options.parent.id)
      or (options.board_id ~= nil and not board_identity.valid(options.board_id)) then
    return nil, "children_adapter_options_invalid"
  end
  return setmetatable({
    _driver = options.driver,
    _parent = options.parent,
    _parent_id = options.parent.id,
    _board_id = options.board_id,
    _records = {},
    _children = {},
    _child_ids = {},
    _creating = {},
    _requested = {},
    _child_online = {},
    _request_removal = options.request_removal or function() return nil end,
    _now_ms = options.now_ms or function() return math.floor(os.time() * 1000) end,
    _deleting = {},
    _emitted = {},
    _range = {},
    _retry = {},
  }, Adapter)
end

function board_children_adapter.new_baseline(options)
  local ranging = capabilities[config.namespace .. ".rangelinkPhoneRange"]
  if type(options) ~= "table" or type(options.driver) ~= "table"
      or type(options.driver.get_device_info) ~= "function"
      or type(ranging) ~= "table" or not attribute_callable(ranging.distanceDisplay)
      or not attribute_callable(ranging.connectionState) then
    return nil, "child_baseline_options_invalid"
  end
  return setmetatable({
    _driver = options.driver,
    _ranging = ranging,
  }, Baseline)
end

return board_children_adapter
