local canonical = require "domain.canonical"
local capsule_schema = require "domain.capsule_schema"
local uint = require "domain.uint"

local slot = {}

slot.FORMAT = "rangelink.edge.capsule-slot"
slot.VERSION = 1
slot.ID = {A = true, B = true}
slot.ABSENT = "ABSENT"
slot.PRESENT = "PRESENT"

local exact_keys = canonical.exact_keys

local digest = canonical.is_digest

function slot.index_anchor(index)
  if index == nil then return {state = slot.ABSENT} end
  local ok, valid = pcall(capsule_schema.validate_index, index)
  if not ok or valid ~= true then return nil, "index_anchor_invalid" end
  return {
    state = slot.PRESENT,
    generation = index.generation,
    digest = index.digest,
  }
end

function slot.validate_anchor(anchor)
  if type(anchor) ~= "table" or getmetatable(anchor) ~= nil then return false end
  if anchor.state == slot.ABSENT then
    return exact_keys(anchor, {state = true})
  end
  return anchor.state == slot.PRESENT
      and exact_keys(anchor, {state = true, generation = true, digest = true})
      and uint.valid(anchor.generation, 20) and digest(anchor.digest)
end

function slot.anchor_matches(anchor, index)
  if not slot.validate_anchor(anchor) then return false end
  if anchor.state == slot.ABSENT then return index == nil end
  return type(index) == "table" and index.generation == anchor.generation
      and index.digest == anchor.digest
end

function slot.make(slot_id, capsule, write_generation, index_anchor)
  local stable_capsule, capsule_err = canonical.snapshot(capsule)
  if not stable_capsule then return nil, capsule_err end
  local valid_ok, valid, valid_err = pcall(
    capsule_schema.validate_capsule, stable_capsule)
  if not valid_ok or valid ~= true then return nil, valid_err or "capsule_invalid" end
  local stable_anchor, anchor_err = canonical.snapshot(index_anchor)
  if not stable_anchor then return nil, anchor_err end
  if not slot.ID[slot_id] or not uint.valid(write_generation, 20)
      or write_generation ~= stable_capsule.generation
      or not slot.validate_anchor(stable_anchor) then
    return nil, "slot_wrapper_invalid"
  end
  return {
    format = slot.FORMAT,
    version = slot.VERSION,
    slot_id = slot_id,
    board_id = stable_capsule.board_id,
    parent_id = stable_capsule.parent_id,
    capsule_generation = stable_capsule.generation,
    capsule_digest = stable_capsule.digest,
    write_generation = write_generation,
    preflight_index = stable_anchor,
    capsule = stable_capsule,
  }
end

function slot.validate(value, expected_board_id, expected_parent_id, expected_slot_id)
  local stable, snapshot_err = canonical.snapshot(value)
  if not stable then return nil, snapshot_err end
  local allowed = {
    format = true, version = true, slot_id = true, board_id = true,
    parent_id = true, capsule_generation = true, capsule_digest = true,
    write_generation = true, preflight_index = true, capsule = true,
  }
  if not exact_keys(stable, allowed) or stable.format ~= slot.FORMAT
      or stable.version ~= slot.VERSION or not slot.ID[stable.slot_id]
      or (expected_slot_id and stable.slot_id ~= expected_slot_id)
      or (expected_board_id and stable.board_id ~= expected_board_id)
      or (expected_parent_id and stable.parent_id ~= expected_parent_id)
      or type(stable.capsule) ~= "table"
      or stable.board_id ~= stable.capsule.board_id
      or stable.parent_id ~= stable.capsule.parent_id
      or not uint.valid(stable.write_generation, 20)
      or stable.write_generation ~= stable.capsule_generation
      or not slot.validate_anchor(stable.preflight_index) then
    return nil, "slot_wrapper_invalid"
  end
  local capsule_ok, capsule_valid, capsule_err = pcall(
    capsule_schema.validate_capsule, stable.capsule, stable.board_id, stable.parent_id)
  if not capsule_ok or capsule_valid ~= true then
    return nil, capsule_err or "capsule_invalid"
  end
  if stable.capsule_generation ~= stable.capsule.generation
      or stable.capsule_digest ~= stable.capsule.digest then
    return nil, "slot_capsule_binding_mismatch"
  end
  return stable
end

function slot.digest(value)
  local stable, err = slot.validate(value)
  if not stable then return nil, err end
  return canonical.digest(stable)
end

function slot.matches_index_entry(wrapper, entry)
  return type(wrapper) == "table" and type(entry) == "table"
      and wrapper.board_id == entry.board_id
      and wrapper.parent_id == entry.parent_id
      and wrapper.capsule_generation == entry.capsule_generation
      and wrapper.capsule_digest == entry.capsule_digest
end

function slot.next_id(slot_id)
  if slot_id == "A" then return "B" end
  if slot_id == "B" then return "A" end
  return nil
end

slot.digest = canonical.memoize(slot.digest)

return slot
