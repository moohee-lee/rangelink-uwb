local contract = require "protocol_contract"
local canonical = require "domain.canonical"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"

local rotation = {}

rotation.PHASE = {
  StagedNew = true,
  ProbeNew = true,
  NewAuthenticated = true,
  GraceOld = true,
  Finalized = true,
}

local NEXT = {
  StagedNew = {ProbeNew = true},
  ProbeNew = {NewAuthenticated = true, Finalized = true},
  NewAuthenticated = {GraceOld = true},
  GraceOld = {Finalized = true},
  Finalized = {},
}

local function exact_keys(value, allowed)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do if not allowed[key] then return false end end
  for key in pairs(allowed) do if value[key] == nil then return false end end
  return true
end

local function digest(value)
  return type(value) == "string" and #value == 64
      and string.match(value, "^[0-9a-f]+$") ~= nil
end

local function uuid(value)
  return type(value) == "string" and
    string.match(value,
      "^[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]%-" ..
      "[0-9a-f][0-9a-f][0-9a-f][0-9a-f]%-4[0-9a-f][0-9a-f][0-9a-f]%-" ..
      "[89ab][0-9a-f][0-9a-f][0-9a-f]%-[0-9a-f]+$") ~= nil
      and #value == 36
end

local function descriptor(value)
  return exact_keys(value, {
    generation = true, certificate_sha256 = true, spki_sha256 = true,
    not_before_epoch_ms = true, not_after_epoch_ms = true,
  }) and uint.valid(value.generation, 20) and value.generation ~= "0"
      and digest(value.certificate_sha256) and digest(value.spki_sha256)
      and uint.valid(value.not_before_epoch_ms, 20)
      and uint.valid(value.not_after_epoch_ms, 20)
      and uint.compare(value.not_after_epoch_ms,
        value.not_before_epoch_ms) > 0
end

local function same(left, right)
  return canonical.equal(left, right) == true
end

local function attempt(value)
  if value == false then return true end
  return exact_keys(value, {
    kind = true, message_id = true, request_digest = true,
    exact_request = true, generation = true,
  }) and (value.kind == "stage" or value.kind == "probe"
      or value.kind == "activate" or value.kind == "finalize")
      and uuid(value.message_id) and digest(value.request_digest)
      and type(value.exact_request) == "string"
      and #value.exact_request >= 2 and #value.exact_request <= 4096
      and sha256.hex(value.exact_request) == value.request_digest
      and uint.valid(value.generation, 20) and value.generation ~= "0"
end

function rotation.validate(value)
  if value == false then return true end
  if not exact_keys(value, {
      phase = true, rotation_id = true, rotation_hash = true,
      candidate = true, retiring = true, probe_deadline_epoch_ms = true,
      grace_deadline_epoch_ms = true, attempt = true,
    }) or not rotation.PHASE[value.phase] or not uuid(value.rotation_id)
      or not digest(value.rotation_hash) or not descriptor(value.candidate)
      or not descriptor(value.retiring)
      or uint.compare(value.candidate.generation,
        value.retiring.generation) <= 0
      or not uint.valid(value.probe_deadline_epoch_ms, 20)
      or not uint.valid(value.grace_deadline_epoch_ms, 20)
      or not attempt(value.attempt) then
    return nil, "tls_identity_rotation_invalid"
  end
  if value.phase == "StagedNew" then
    if value.probe_deadline_epoch_ms ~= "0"
        or value.grace_deadline_epoch_ms ~= "0" then
      return nil, "tls_identity_rotation_deadline_invalid"
    end
  elseif value.phase == "ProbeNew" or value.phase == "NewAuthenticated" then
    if value.probe_deadline_epoch_ms == "0"
        or value.grace_deadline_epoch_ms ~= "0" then
      return nil, "tls_identity_rotation_deadline_invalid"
    end
  elseif value.phase == "GraceOld" then
    if value.probe_deadline_epoch_ms ~= "0"
        or value.grace_deadline_epoch_ms == "0" then
      return nil, "tls_identity_rotation_deadline_invalid"
    end
  elseif value.probe_deadline_epoch_ms ~= "0"
      or value.grace_deadline_epoch_ms ~= "0" then
    return nil, "tls_identity_rotation_deadline_invalid"
  end
  return canonical.snapshot(value)
end

function rotation.begin(identity, plan)
  if type(identity) ~= "table" or not digest(identity.pin_sha256)
      or type(plan) ~= "table" or not uuid(plan.rotation_id)
      or not digest(plan.rotation_hash) or not descriptor(plan.active)
      or not descriptor(plan.candidate)
      or plan.active.certificate_sha256 ~= identity.pin_sha256
      or (identity.tls_spki_sha256 ~= nil
        and plan.active.spki_sha256 ~= identity.tls_spki_sha256)
      or uint.compare(plan.candidate.generation, plan.active.generation) <= 0 then
    return nil, "tls_identity_rotation_plan_invalid"
  end
  return rotation.validate({
    phase = "StagedNew",
    rotation_id = plan.rotation_id,
    rotation_hash = plan.rotation_hash,
    candidate = assert(canonical.snapshot(plan.candidate)),
    retiring = assert(canonical.snapshot(plan.active)),
    probe_deadline_epoch_ms = "0",
    grace_deadline_epoch_ms = "0",
    attempt = false,
  })
end

function rotation.advance(current, phase, deadline_epoch_ms)
  local stable, stable_err = rotation.validate(current)
  if not stable then return nil, stable_err end
  if stable == true or not (NEXT[stable.phase] or {})[phase] then
    return nil, "tls_identity_rotation_phase_invalid"
  end
  local output = assert(canonical.snapshot(stable))
  output.phase = phase
  output.attempt = false
  if phase == "ProbeNew" then
    if not uint.valid(deadline_epoch_ms, 20)
        or deadline_epoch_ms == "0" then
      return nil, "tls_identity_rotation_deadline_invalid"
    end
    output.probe_deadline_epoch_ms = deadline_epoch_ms
  elseif phase == "GraceOld" then
    if not uint.valid(deadline_epoch_ms, 20)
        or deadline_epoch_ms == "0" then
      return nil, "tls_identity_rotation_deadline_invalid"
    end
    output.probe_deadline_epoch_ms = "0"
    output.grace_deadline_epoch_ms = deadline_epoch_ms
  elseif phase == "Finalized" then
    output.probe_deadline_epoch_ms = "0"
    output.grace_deadline_epoch_ms = "0"
  end
  return rotation.validate(output)
end

function rotation.with_attempt(current, kind, message_id, exact_request)
  local stable, stable_err = rotation.validate(current)
  if type(stable) ~= "table" or stable.attempt ~= false
      or not (kind == "stage" or kind == "probe"
        or kind == "activate" or kind == "finalize")
      or not uuid(message_id) or type(exact_request) ~= "string"
      or #exact_request < 2 or #exact_request > 4096 then
    return nil, stable_err or "tls_identity_rotation_attempt_invalid"
  end
  local output = assert(canonical.snapshot(stable))
  output.attempt = {
    kind = kind,
    message_id = message_id,
    request_digest = sha256.hex(exact_request),
    exact_request = exact_request,
    generation = "1",
  }
  return rotation.validate(output)
end

function rotation.replace_attempt(current, message_id, exact_request)
  local stable, stable_err = rotation.validate(current)
  if type(stable) ~= "table" or type(stable.attempt) ~= "table"
      or not uuid(message_id) or type(exact_request) ~= "string"
      or #exact_request < 2 or #exact_request > 4096 then
    return nil, stable_err or "tls_identity_rotation_attempt_invalid"
  end
  local generation = uint.increment(stable.attempt.generation)
  if not uint.valid(generation, 20) then
    return nil, "tls_identity_rotation_attempt_generation_exhausted"
  end
  local output = assert(canonical.snapshot(stable))
  output.attempt = {
    kind = stable.attempt.kind,
    message_id = message_id,
    request_digest = sha256.hex(exact_request),
    exact_request = exact_request,
    generation = generation,
  }
  return rotation.validate(output)
end

function rotation.clear_attempt(current)
  local stable, stable_err = rotation.validate(current)
  if type(stable) ~= "table" or type(stable.attempt) ~= "table" then
    return nil, stable_err or "tls_identity_rotation_attempt_absent"
  end
  local output = assert(canonical.snapshot(stable))
  output.attempt = false
  return rotation.validate(output)
end

function rotation.transition(previous, candidate)
  local left, left_err = rotation.validate(previous)
  local right, right_err = rotation.validate(candidate)
  if not left then return nil, left_err end
  if not right then return nil, right_err end
  if same(left, right) then return false, false end
  if left == true or right == true then
    return nil, nil, "tls_identity_rotation_boundary_invalid"
  end
  local same_plan = left.rotation_id == right.rotation_id
      and left.rotation_hash == right.rotation_hash
      and same(left.candidate, right.candidate)
      and same(left.retiring, right.retiring)
  if left.phase == right.phase and same_plan then
    local opened = left.attempt == false and type(right.attempt) == "table"
    local closed = type(left.attempt) == "table" and right.attempt == false
    local replaced = type(left.attempt) == "table"
        and type(right.attempt) == "table"
        and left.attempt.kind == right.attempt.kind
        and right.attempt.generation == uint.increment(left.attempt.generation)
    if opened or closed or replaced then return true, false end
  end
  if not (NEXT[left.phase] or {})[right.phase]
      or left.rotation_id ~= right.rotation_id
      or left.rotation_hash ~= right.rotation_hash
      or not same(left.candidate, right.candidate)
      or not same(left.retiring, right.retiring) then
    return nil, nil, "tls_identity_rotation_transition_invalid"
  end
  local pin_promoted = left.phase == "NewAuthenticated"
      and right.phase == "GraceOld"
  return true, pin_promoted
end

function rotation.maximum_probe_window_ms()
  return contract.v2.lan.tls_identity_rotation_maximum_probe_window_ms
end

function rotation.old_identity_grace_ms()
  return contract.v2.lan.tls_identity_rotation_old_identity_grace_ms
end

return rotation
