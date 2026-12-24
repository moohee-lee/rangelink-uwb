-- Persist only authenticated child bindings and explicit UI deletion requests.
-- Missing discovery/enumeration is never authority to unlink a phone.
local canonical = require "domain.canonical"
local schema = require "domain.capsule_schema"
local board_identity = require "domain.board_identity"
local uint = require "domain.uint"
local stored_snapshot = require "stored_snapshot"
local make_uuid = require "sdk_uuid"
local proof_schema = require "domain.capsule_proof"

local phones = {ACTIVE = "rangelink_phone_projection_active"}
local PREFIX = "rangelink_phone_devices_v1."
local revisions = setmetatable({}, {__mode = "k"})

function phones.revision(driver) return revisions[driver] or 0 end

function phones.read(driver, parent_id)
  if type(driver.datastore) ~= "table" or not schema.valid_parent_id(parent_id) then
    return nil, "phone_device_store_invalid"
  end
  local value = driver.datastore[PREFIX .. parent_id]
  if value == nil then return {} end
  local copy = stored_snapshot.snapshot(driver.datastore, value)
  if type(copy) ~= "table" then return nil, "phone_device_store_invalid" end
  local count = 0
  for id, entry in pairs(copy) do
    count = count + 1
    if count > 8 or not schema.valid_parent_id(id) or type(entry) ~= "table"
        or (entry.child_id ~= false and (type(entry.child_id) ~= "string"
          or #entry.child_id < 1 or #entry.child_id > 256))
        or not schema.valid_parent_id(entry.intent_id)
        or not uint.valid(entry.created_order, 20)
        or not board_identity.valid(entry.board_id)
        or type(entry.removed) ~= "boolean" then return nil, "phone_device_store_invalid" end
  end
  return copy
end

local function write(driver, parent_id, value)
  -- A datastore setter can persist and then lose its acknowledgement.
  revisions[driver] = phones.revision(driver) + 1
  local ok = pcall(function()
    driver.datastore[PREFIX .. parent_id] = assert(canonical.snapshot(value))
  end)
  if not ok then return nil, "phone_device_store_write_failed" end
  local actual, err = phones.read(driver, parent_id)
  if not actual or not canonical.exact_equal(actual, value) then
    return nil, err or "phone_device_store_readback_failed"
  end
  return true
end

local function bind_record(records, board_id, record_id, child_id)
  if not board_identity.valid(board_id) or not schema.valid_parent_id(record_id)
      or (child_id ~= false and (type(child_id) ~= "string" or #child_id < 1 or #child_id > 256)) then
    return nil, "phone_device_binding_invalid"
  end
  local old = records[record_id]
  if old then
    if (child_id ~= false and old.child_id ~= false and old.child_id ~= child_id)
        or old.board_id ~= board_id then
      return nil, "phone_device_binding_conflict"
    end
    if old.removed then return nil, "phone_device_removal_pending" end
    if old.child_id == false and child_id ~= false then
      old.child_id = child_id
      return true
    end
    return false
  end
  local count = 0
  for _ in pairs(records) do count = count + 1 end
  if count >= 8 then return nil, "phone_device_store_invalid" end
  local id = make_uuid()
  if not schema.valid_parent_id(id) then return nil, "phone_device_intent_id_unavailable" end
  records[record_id] = {child_id = child_id, board_id = board_id, intent_id = id,
    created_order = tostring(math.floor(os.time() * 1000)), removed = false}
  return true
end

-- No device callbacks occur during this fresh read/plan/write/readback pass.
-- A deletion already committed by any writer wins over a binding reservation.
function phones.reconcile(driver, parent_id, board_id, keep, bindings, parent)
  local records, err = phones.read(driver, parent_id)
  if not records then return nil, err end
  local changed = false
  local archived = parent and parent:get_field("rangelink_cancelled_requests_v1")
  if archived then
    archived = stored_snapshot.snapshot(driver.datastore, archived)
    if type(archived) ~= "table" then return nil, "phone_device_store_invalid" end
    for id, entry in pairs(records) do
      local proof = archived[entry.intent_id]
      if entry.removed and proof and keep[id] then
        if not proof_schema.validate(proof, proof_schema.TYPE.CANCELLATION)
            or proof.intent_id ~= entry.intent_id or proof.record_id ~= id
            or proof.board_id ~= board_id or proof.parent_id ~= parent_id
            or proof.operation ~= "deleteRegistration" then return nil, "phone_device_binding_conflict" end
        -- Explicit owner cancellation retires only the old uncertain attempt.
        -- Preserve the user's deletion and persist a distinct replacement.
        local replacement = make_uuid()
        if not schema.valid_parent_id(replacement) or replacement == entry.intent_id then
          return nil, "phone_device_intent_id_unavailable"
        end
        entry.intent_id = replacement
        entry.created_order = tostring(math.floor(os.time() * 1000))
        changed = true
      end
    end
  end
  for id, entry in pairs(records) do
    if entry.board_id ~= board_id then return nil, "phone_device_board_mismatch" end
    if not keep[id] then records[id] = nil; changed = true end
  end
  for id, child_id in pairs(bindings) do
    if not (records[id] and records[id].removed) then
      local updated, bind_err = bind_record(records, board_id, id, child_id)
      if updated == nil then return nil, bind_err end
      changed = changed or updated
    end
  end
  if changed then
    local saved, save_err = write(driver, parent_id, records)
    if not saved then return nil, save_err end
  end
  return records
end

function phones.intent(record_id, entry)
  return {intent_id = entry.intent_id, record_id = record_id,
    operation = "deleteRegistration", arguments = {}, created_order = entry.created_order}
end

function phones.removed(driver, child)
  local records, err = phones.read(driver, child.parent_device_id)
  if not records then return nil, err end
  local id = child.parent_assigned_child_key
  local entry = records[id]
  -- Old unowned views and confirmed board-side cleanup are not UI unlink requests.
  if not entry then return false end
  if entry.child_id ~= false and entry.child_id ~= child.id then
    return nil, "phone_device_binding_conflict"
  end
  if not entry.removed then
    -- The UI can remove a newly created child before its added callback has
    -- reached the parent actor. The authenticated creation reservation owns it.
    entry.child_id = child.id
    entry.removed = true
    local saved, save_err = write(driver, child.parent_device_id, records)
    if not saved then return nil, save_err end
  end
  return phones.intent(id, entry)
end

function phones.purge(driver, parent_id)
  if not schema.valid_parent_id(parent_id) then return nil, "invalid_parent_device_id" end
  revisions[driver] = phones.revision(driver) + 1
  driver.datastore[PREFIX .. parent_id] = nil
  return true
end

return phones
