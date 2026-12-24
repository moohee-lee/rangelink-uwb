local canonical = require "domain.canonical"
local controller_challenge = require "domain.controller_challenge"
local generated = require "protocol_contract"
local ids = require "domain.ids"
local lan_operation_hash = require "domain.lan_operation_hash"
local transition_hash = require "domain.lan_transition_hash"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"

local version = {}
local LAN = generated.v2.lan

version.STATE = {
  ACTIVE_BASELINE = "ACTIVE_BASELINE",
  PROBE_IN_FLIGHT = "PROBE_IN_FLIGHT",
  PREPARED_TARGET = "PREPARED_TARGET",
  ACTIVE_TARGET = "ACTIVE_TARGET",
}

local STATE = {
  [version.STATE.ACTIVE_BASELINE] = true,
  [version.STATE.PROBE_IN_FLIGHT] = true,
  [version.STATE.PREPARED_TARGET] = true,
  [version.STATE.ACTIVE_TARGET] = true,
}
local APP_KIND = {
  compatibility = true, baseline = true, fallback = true, target = true,
}

local FIELDS = {
  transition_state = true,
  compatibility_established = true,
  receipt_epoch = true,
  acknowledged_receipt_generation = true,
  legacy_peer_confirmed = true,
  transition_descriptor = true,
  fallback_pending = true,
  commit_intent = true,
  application_journal = true,
  application_result_journal = true,
  controller_epoch = true,
  controller_generation = true,
  controller_identity_initialized = true,
  transition_generation = true,
}
local DESCRIPTOR_FIELDS = {
  transition_id = true, transition_hash = true,
  controller_epoch = true, controller_generation = true,
  board_id = true, pairing_credential_id = true,
  key_id = true, board_epoch = true, credential_generation = true,
  target_minor = true,
}
local APP_JOURNAL_FIELDS = {
  wire_template = true, wire_template_sha256 = true,
  wire_sha256 = true, wire_length = true, token_value_offset = true,
  pairing_credential_id = true, credential_generation = true,
  sequence = true,
  message_id = true, session_nonce = true, sent_at_ms = true,
  expires_at_ms = true, kind = true, protocol_minor = true,
  transition_generation = true,
}
local APP_RESULT_JOURNAL_FIELDS = {
  body_sha256 = true, message_id = true, correlation_id = true,
  sequence = true, session_nonce = true, epoch = true,
  protocol_minor = true, transition_generation = true,
}

-- The exact proof-bearing application hello must survive a Hub restart without
-- persisting an ephemeral proof. The durable template contains this fixed-width
-- marker; materialization recomputes the TLS- and transcript-bound proof from
-- the protected board-scoped proof key immediately before the socket write.
version.CONTROLLER_PROOF_MARKER = controller_challenge.PROOF_MARKER
-- Retain the old symbol only as a schema-field compatibility alias. No raw
-- pairing token is accepted or materialized by this module.
version.PAIRING_TOKEN_MARKER = version.CONTROLLER_PROOF_MARKER

local function exact_keys(value, allowed)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if type(key) ~= "string" or allowed[key] ~= true then return false end
  end
  for key in pairs(allowed) do
    if value[key] == nil then return false end
  end
  return true
end

local function uuid(value)
  return type(value) == "string" and value == string.lower(value)
      and string.match(value,
        "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end

local function id(value, length, final_characters)
  return type(value) == "string" and #value == length
      and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
      and string.find(final_characters, string.sub(value, -1), 1, true) ~= nil
end

local digest = canonical.is_digest

local U64_MAX = "18446744073709551615"
local function u64(value)
  return uint.valid(value, 20)
      and (#value < #U64_MAX or (#value == #U64_MAX and value <= U64_MAX))
end

local function stable(value)
  return canonical.snapshot(value, {
    max_depth = 7, max_nodes = 48,
    max_bytes = LAN.production_inbound_request_bytes * 2 + 2048,
  })
end

local function validate_descriptor(value)
  if not exact_keys(value, DESCRIPTOR_FIELDS)
      or not uuid(value.transition_id)
      or not id(value.transition_hash, 43, "AEIMQUYcgkosw048")
      or not u64(value.controller_epoch)
      or value.controller_epoch == "0"
      or not u64(value.controller_generation)
      or value.controller_generation == "0"
      or not id(value.board_id, 22, "AQgw")
      or not id(value.pairing_credential_id, 22, "AQgw")
      or not uint.valid(value.key_id, 10) or value.key_id == "0"
      or not uint.valid(value.board_epoch, 20) or value.board_epoch == "0"
      or not uint.valid(value.credential_generation, 10)
      or value.credential_generation == "0"
      or type(value.target_minor) ~= "number"
      or value.target_minor ~= LAN.current_minor then
    return nil, "lan_transition_descriptor_malformed"
  end
  local calculated = transition_hash.calculate({
    transition_id = value.transition_id,
    pairing_credential_id = value.pairing_credential_id,
    board_id = value.board_id,
    controller_epoch = value.controller_epoch,
    controller_generation = value.controller_generation,
    board_epoch = value.board_epoch,
    key_id = value.key_id,
    credential_generation = value.credential_generation,
  })
  if calculated ~= value.transition_hash then
    return nil, "lan_transition_descriptor_hash_mismatch"
  end
  return canonical.snapshot(value)
end

local function validate_application_journal(value)
  if not exact_keys(value, APP_JOURNAL_FIELDS)
      or type(value.wire_template) ~= "string" or #value.wire_template < 2
      or #value.wire_template > LAN.production_inbound_request_bytes
      or not digest(value.wire_template_sha256)
      or sha256.hex(value.wire_template) ~= value.wire_template_sha256
      or not digest(value.wire_sha256)
      or not uint.valid(value.wire_length, 10)
      or tonumber(value.wire_length) ~= #value.wire_template
      or type(value.token_value_offset) ~= "number"
      or value.token_value_offset ~= math.floor(value.token_value_offset)
      or value.token_value_offset < 1
      or not id(value.pairing_credential_id, 22, "AQgw")
      or not uint.valid(value.credential_generation, 10)
      or value.credential_generation == "0"
      or not uint.valid(value.sequence, 20) or value.sequence == "0"
      or not uuid(value.message_id)
      or not id(value.session_nonce, 22, "AQgw")
      or not uint.valid(value.sent_at_ms, 20)
      or not uint.valid(value.expires_at_ms, 20)
      or uint.compare(value.expires_at_ms, value.sent_at_ms) <= 0
      or not APP_KIND[value.kind]
      or (value.protocol_minor ~= LAN.baseline_minor
        and value.protocol_minor ~= LAN.current_minor)
      or not uint.valid(value.transition_generation, 20)
      or value.transition_generation == "0" then
    return nil, "lan_application_journal_malformed"
  end
  local token_field = '"controllerProof":"'
      .. version.CONTROLLER_PROOF_MARKER .. '"'
  local marker_start, marker_end = string.find(
    value.wire_template, token_field, 1, true)
  local value_offset = marker_start and marker_start + #'"controllerProof":"' or nil
  local first_marker = string.find(
    value.wire_template, version.CONTROLLER_PROOF_MARKER, 1, true)
  if not marker_start
      or value.token_value_offset ~= value_offset
      or first_marker ~= value_offset
      or string.sub(value.wire_template, value.token_value_offset,
        value.token_value_offset + #version.CONTROLLER_PROOF_MARKER - 1)
          ~= version.CONTROLLER_PROOF_MARKER
      or string.find(value.wire_template, version.CONTROLLER_PROOF_MARKER,
        value.token_value_offset + #version.CONTROLLER_PROOF_MARKER, true)
      or string.find(value.wire_template, token_field, marker_end + 1, true) then
    return nil, "lan_application_journal_token_marker_invalid"
  end
  if (value.kind == "target") ~= (value.protocol_minor == LAN.current_minor) then
    return nil, "lan_application_journal_minor_mismatch"
  end
  return canonical.snapshot(value)
end

local function validate_application_result_journal(value)
  if not exact_keys(value, APP_RESULT_JOURNAL_FIELDS)
      or not digest(value.body_sha256)
      or not uuid(value.message_id) or not uuid(value.correlation_id)
      or not uint.valid(value.sequence, 20) or value.sequence == "0"
      or not id(value.session_nonce, 22, "AQgw")
      or not uint.valid(value.epoch, 20) or value.epoch == "0"
      or (value.protocol_minor ~= LAN.baseline_minor
        and value.protocol_minor ~= LAN.current_minor)
      or not uint.valid(value.transition_generation, 20)
      or value.transition_generation == "0" then
    return nil, "lan_application_result_journal_malformed"
  end
  return canonical.snapshot(value)
end

local function equal(left, right)
  local same = canonical.equal(left, right)
  return same == true
end

function version.new()
  return {
    transition_state = version.STATE.ACTIVE_BASELINE,
    compatibility_established = false,
    receipt_epoch = "0",
    acknowledged_receipt_generation = "0",
    legacy_peer_confirmed = false,
    transition_descriptor = false,
    fallback_pending = false,
    commit_intent = false,
    application_journal = false,
    application_result_journal = false,
    controller_epoch = "0",
    controller_generation = "0",
    controller_identity_initialized = false,
    transition_generation = "0",
  }
end

local validate_state = canonical.memoize(function(state, unresolved_intents)
  local allowed = FIELDS
  if type(state) == "table" and state.physical_bootstrap ~= nil then
    allowed = assert(canonical.snapshot(FIELDS)); allowed.physical_bootstrap = true
  end
  if not exact_keys(state, allowed)
      or (state.physical_bootstrap ~= nil and (state.physical_bootstrap ~= true
        or state.transition_state ~= version.STATE.ACTIVE_TARGET))
      or not STATE[state.transition_state]
      or type(state.compatibility_established) ~= "boolean"
      or type(state.legacy_peer_confirmed) ~= "boolean"
      or type(state.fallback_pending) ~= "boolean"
      or type(state.commit_intent) ~= "boolean"
      or type(state.controller_identity_initialized) ~= "boolean"
      or not uint.valid(state.receipt_epoch, 20)
      or not uint.valid(state.acknowledged_receipt_generation, 20)
      or not u64(state.controller_epoch)
      or not u64(state.controller_generation)
      or not uint.valid(state.transition_generation, 20)
      or (state.transition_descriptor ~= false
        and not validate_descriptor(state.transition_descriptor))
      or (state.application_journal ~= false
        and not validate_application_journal(state.application_journal))
      or (state.application_result_journal ~= false
        and not validate_application_result_journal(
          state.application_result_journal)) then
    return nil, "lan_version_state_malformed"
  end
  local controller_identity_present = state.controller_epoch ~= "0"
      and state.controller_generation ~= "0"
  if (state.controller_epoch == "0") ~=
      (state.controller_generation == "0")
      or state.controller_identity_initialized ~= controller_identity_present then
    return nil, "lan_controller_identity_partial"
  end
  if not state.compatibility_established then
    if state.transition_state ~= version.STATE.ACTIVE_BASELINE
        or state.receipt_epoch ~= "0"
        or state.acknowledged_receipt_generation ~= "0"
        or state.legacy_peer_confirmed or state.transition_descriptor ~= false
        or state.fallback_pending or state.commit_intent then
      return nil, "lan_compatibility_state_malformed"
    end
  end
  if state.transition_state == version.STATE.ACTIVE_BASELINE then
    if state.transition_descriptor ~= false or state.fallback_pending
        or state.commit_intent or state.receipt_epoch ~= "0"
        or state.acknowledged_receipt_generation ~= "0" then
      return nil, "lan_baseline_state_malformed"
    end
  elseif state.physical_bootstrap then
    if state.transition_descriptor ~= false or not state.controller_identity_initialized or
        state.receipt_epoch == "0" or not state.commit_intent or state.fallback_pending then
      return nil, "lan_active_target_state_malformed"
    end
  else
    local descriptor = validate_descriptor(state.transition_descriptor)
    if not descriptor then return nil, "lan_transition_descriptor_missing" end
    if state.controller_epoch == "0"
        or descriptor.controller_epoch ~= state.controller_epoch
        or descriptor.controller_generation ~= state.controller_generation then
      return nil, "lan_controller_identity_descriptor_mismatch"
    end
    if state.transition_state == version.STATE.PROBE_IN_FLIGHT then
      if state.receipt_epoch ~= "0" or state.commit_intent then
        return nil, "lan_probe_state_malformed"
      end
    elseif state.transition_state == version.STATE.PREPARED_TARGET then
      if state.receipt_epoch == "0" or state.fallback_pending then
        return nil, "lan_prepared_state_malformed"
      end
    elseif state.receipt_epoch == "0" or state.fallback_pending
        or not state.commit_intent then
      return nil, "lan_active_target_state_malformed"
    end
  end
  if state.legacy_peer_confirmed
      and state.transition_state ~= version.STATE.ACTIVE_BASELINE then
    return nil, "legacy_peer_floor_malformed"
  end
  if state.application_journal ~= false then
    local kind = state.application_journal.kind
    local permitted = (kind == "compatibility" and not state.compatibility_established)
        or (kind == "baseline" and state.transition_state ==
          version.STATE.ACTIVE_BASELINE and state.compatibility_established)
        or (kind == "fallback" and state.transition_state ==
          version.STATE.PROBE_IN_FLIGHT)
        or (kind == "target" and state.transition_state ==
          version.STATE.ACTIVE_TARGET)
    if not permitted then return nil, "lan_application_journal_state_mismatch" end
  end
  if state.application_result_journal ~= false then
    local result = validate_application_result_journal(
      state.application_result_journal)
    local request = state.application_journal ~= false
        and validate_application_journal(state.application_journal) or nil
    if not result or not request
        or result.correlation_id ~= request.message_id
        or result.session_nonce ~= request.session_nonce
        or result.protocol_minor ~= request.protocol_minor
        or result.transition_generation ~= uint.increment(
          request.transition_generation)
        or uint.compare(result.transition_generation,
          state.transition_generation) > 0 then
      return nil, "lan_application_result_journal_binding_invalid"
    end
  end
  if unresolved_intents == true
      and (state.transition_state == version.STATE.PROBE_IN_FLIGHT
        or state.transition_state == version.STATE.PREPARED_TARGET) then
    return nil, "unresolved_intent_during_lan_transition"
  end
  return true
end)

function version.validate(value, unresolved_intents)
  local state, snapshot_err = stable(value)
  if not state then return nil, snapshot_err end
  local valid, err = validate_state(state, unresolved_intents)
  if not valid then return nil, err end
  return state
end

function version.active_minor(state)
  local value = version.validate(state)
  if not value then return nil end
  return value.transition_state == version.STATE.ACTIVE_TARGET
      and LAN.current_minor or LAN.baseline_minor
end

function version.expected_minor(state)
  local value = version.validate(state)
  if not value then return nil end
  return (value.transition_state == version.STATE.PREPARED_TARGET
      or value.transition_state == version.STATE.ACTIVE_TARGET)
      and LAN.current_minor or LAN.baseline_minor
end

local function next_state(state, unresolved)
  local copy, state_err = version.validate(state, unresolved)
  if not copy then return nil, state_err end
  copy.transition_generation = uint.increment(copy.transition_generation)
  return copy
end

function version.initialize_controller_identity(state, controller_epoch)
  local copy, state_err = next_state(state, false)
  if not copy then return nil, state_err end
  if copy.controller_identity_initialized
      or copy.controller_epoch ~= "0" or copy.controller_generation ~= "0"
      or not u64(controller_epoch) or controller_epoch == "0"
      or copy.transition_state ~= version.STATE.ACTIVE_BASELINE
      or copy.transition_descriptor ~= false
      or copy.application_journal ~= false
      or copy.application_result_journal ~= false then
    return nil, "lan_controller_identity_initialization_invalid"
  end
  copy.controller_epoch = controller_epoch
  copy.controller_generation = "1"
  copy.controller_identity_initialized = true
  return version.validate(copy, false)
end

-- A verified one-use pairing result can inherit an already-active protocol
-- and receipt floor without inventing an upgrade transaction for the new Hub.
function version.resume_physical_pairing(state, resume)
  local copy, err = next_state(state, false)
  if not copy or copy.transition_state ~= version.STATE.ACTIVE_BASELINE or
      copy.compatibility_established or not copy.controller_identity_initialized or
      type(resume) ~= "table" or not u64(resume.receiptEpoch) or resume.receiptEpoch == "0" or
      not u64(resume.receiptGeneration) then return nil, err or "lan_pairing_resume_invalid" end
  copy.physical_bootstrap = true
  copy.compatibility_established = true
  copy.transition_state = version.STATE.ACTIVE_TARGET
  copy.receipt_epoch = resume.receiptEpoch
  copy.acknowledged_receipt_generation = resume.receiptGeneration
  copy.commit_intent = true
  return version.validate(copy, false)
end

function version.reserve_application_hello(state, journal, unresolved)
  local copy, state_err = next_state(state, unresolved)
  if not copy then return nil, state_err end
  if copy.application_journal ~= false then
    return nil, "application_hello_already_reserved"
  end
  local stable_journal, journal_err = validate_application_journal(journal)
  if not stable_journal then return nil, journal_err end
  if stable_journal.transition_generation ~= copy.transition_generation then
    return nil, "application_journal_generation_mismatch"
  end
  copy.application_journal = stable_journal
  copy.application_result_journal = false
  return version.validate(copy, unresolved)
end

function version.refresh_application_hello(state, journal, unresolved)
  local copy, state_err = next_state(state, unresolved)
  if not copy then return nil, state_err end
  local prior, prior_err = validate_application_journal(copy.application_journal)
  if not prior then return nil, prior_err end
  local refreshed, journal_err = validate_application_journal(journal)
  if not refreshed then return nil, journal_err end
  if refreshed.transition_generation ~= copy.transition_generation
      or refreshed.kind ~= prior.kind
      or refreshed.protocol_minor ~= prior.protocol_minor
      -- Other authenticated message classes (for example controller rotation)
      -- share the board-wide outbound sequence floor. A refreshed hello must
      -- therefore be strictly newer than the prior hello, while the enclosing
      -- capsule transition proves it is exactly the next global reservation.
      or uint.compare(refreshed.sequence, prior.sequence) <= 0
      or uint.compare(refreshed.sent_at_ms, prior.expires_at_ms) <= 0
      or refreshed.wire_sha256 == prior.wire_sha256
      or refreshed.message_id == prior.message_id
      or refreshed.session_nonce == prior.session_nonce then
    return nil, "application_journal_refresh_invalid"
  end
  copy.application_journal = refreshed
  copy.application_result_journal = false
  return version.validate(copy, unresolved)
end

function version.record_application_hello_result(state, result, unresolved)
  local copy, state_err = next_state(state, unresolved)
  if not copy then return nil, state_err end
  local request, request_err = validate_application_journal(
    copy.application_journal)
  if not request then return nil, request_err end
  if copy.application_result_journal ~= false then
    return nil, "application_hello_result_already_recorded"
  end
  local stable_result, result_err = validate_application_result_journal(result)
  if not stable_result then return nil, result_err end
  if stable_result.correlation_id ~= request.message_id
      or stable_result.session_nonce ~= request.session_nonce
      or stable_result.protocol_minor ~= request.protocol_minor
      or stable_result.transition_generation ~= copy.transition_generation then
    return nil, "application_hello_result_request_mismatch"
  end
  copy.application_result_journal = stable_result
  return version.validate(copy, unresolved)
end

function version.clear_application_hello(state, unresolved)
  local copy, state_err = next_state(state, unresolved)
  if not copy then return nil, state_err end
  if copy.application_journal == false then
    return nil, "application_hello_journal_missing"
  end
  copy.application_journal = false
  copy.application_result_journal = false
  return version.validate(copy, unresolved)
end

function version.establish_compatibility(state)
  local copy, state_err = next_state(state, false)
  if not copy then return nil, state_err end
  if copy.compatibility_established
      or copy.transition_state ~= version.STATE.ACTIVE_BASELINE
      or copy.application_journal == false
      or copy.application_journal.kind ~= "compatibility" then
    return nil, "lan_compatibility_exchange_not_journaled"
  end
  copy.compatibility_established = true
  copy.application_journal = false
  copy.application_result_journal = false
  return version.validate(copy, false)
end

function version.reserve_upgrade_transition(
    state, unresolved_intents, descriptor)
  local copy, state_err = next_state(state, unresolved_intents)
  if not copy then return nil, state_err end
  local stable_descriptor, descriptor_err = validate_descriptor(descriptor)
  if not stable_descriptor then return nil, descriptor_err end
  local next_controller_generation = uint.increment(copy.controller_generation)
  if copy.controller_epoch == "0" or copy.controller_generation == "0"
      or not u64(next_controller_generation)
      or stable_descriptor.controller_epoch ~= copy.controller_epoch
      or stable_descriptor.controller_generation ~= next_controller_generation
      or unresolved_intents == true or not copy.compatibility_established
      or copy.transition_state ~= version.STATE.ACTIVE_BASELINE
      or copy.legacy_peer_confirmed or copy.application_journal ~= false then
    return nil, "lan_probe_requires_clean_active_baseline"
  end
  copy.transition_state = version.STATE.PROBE_IN_FLIGHT
  copy.transition_descriptor = stable_descriptor
  copy.controller_generation = next_controller_generation
  copy.fallback_pending = false
  return version.validate(copy, false)
end


-- Compatibility alias: this is still the same atomic generation reservation
-- plus PROBE_IN_FLIGHT transition, never a separate increment.
version.begin_probe = version.reserve_upgrade_transition

function version.request_legacy_fallback(state)
  local copy, state_err = next_state(state, false)
  if not copy then return nil, state_err end
  if copy.transition_state ~= version.STATE.PROBE_IN_FLIGHT
      or copy.fallback_pending then
    return nil, "legacy_fallback_not_available"
  end
  copy.fallback_pending = true
  return version.validate(copy, false)
end

function version.finish_legacy_fallback_attempt(state)
  local copy, state_err = next_state(state, false)
  if not copy then return nil, state_err end
  if copy.transition_state ~= version.STATE.PROBE_IN_FLIGHT
      or not copy.fallback_pending or copy.application_journal == false
      or copy.application_journal.kind ~= "fallback" then
    return nil, "legacy_fallback_attempt_not_reserved"
  end
  copy.fallback_pending = false
  return version.validate(copy, false)
end

function version.confirm_legacy_fallback(state, unresolved_intents)
  local copy, state_err = next_state(state, unresolved_intents)
  if not copy then return nil, state_err end
  if unresolved_intents == true
      or copy.transition_state ~= version.STATE.PROBE_IN_FLIGHT
      or not copy.fallback_pending or copy.application_journal == false
      or copy.application_journal.kind ~= "fallback" then
    return nil, "legacy_fallback_without_snapshot_proof"
  end
  copy.transition_state = version.STATE.ACTIVE_BASELINE
  copy.transition_descriptor = false
  copy.fallback_pending = false
  copy.commit_intent = false
  copy.legacy_peer_confirmed = true
  copy.application_journal = false
  copy.application_result_journal = false
  return version.validate(copy, false)
end

function version.prepare_target(state, receipt_epoch, authenticated_epoch, descriptor)
  local copy, state_err = next_state(state, false)
  if not copy then return nil, state_err end
  local stable_descriptor, descriptor_err = validate_descriptor(descriptor)
  if not stable_descriptor then return nil, descriptor_err end
  if copy.transition_state ~= version.STATE.PROBE_IN_FLIGHT
      or not equal(copy.transition_descriptor, stable_descriptor)
      or not uint.valid(receipt_epoch, 20) or receipt_epoch == "0"
      or receipt_epoch ~= authenticated_epoch then
    return nil, "lan_target_requires_bound_control_probe"
  end
  copy.transition_state = version.STATE.PREPARED_TARGET
  copy.receipt_epoch = receipt_epoch
  copy.fallback_pending = false
  copy.commit_intent = false
  copy.application_journal = false
  copy.application_result_journal = false
  return version.validate(copy, false)
end

function version.reserve_target_commit(state)
  local copy, state_err = next_state(state, false)
  if not copy then return nil, state_err end
  if copy.transition_state ~= version.STATE.PREPARED_TARGET
      or copy.commit_intent then return nil, "target_commit_not_reservable" end
  copy.commit_intent = true
  return version.validate(copy, false)
end

function version.commit_target(state, receipt_epoch, descriptor)
  local copy, state_err = next_state(state, false)
  if not copy then return nil, state_err end
  local stable_descriptor, descriptor_err = validate_descriptor(descriptor)
  if not stable_descriptor then return nil, descriptor_err end
  if copy.transition_state ~= version.STATE.PREPARED_TARGET
      or not copy.commit_intent
      or not equal(copy.transition_descriptor, stable_descriptor)
      or receipt_epoch ~= copy.receipt_epoch then
    return nil, "lan_target_commit_invalid"
  end
  copy.transition_state = version.STATE.ACTIVE_TARGET
  copy.legacy_peer_confirmed = false
  copy.acknowledged_receipt_generation = "0"
  return version.validate(copy, false)
end

function version.advance_receipt_ack(state, receipt_epoch, generation)
  local copy, state_err = version.validate(state)
  if not copy then return nil, state_err end
  if copy.transition_state ~= version.STATE.ACTIVE_TARGET
      or receipt_epoch ~= copy.receipt_epoch
      or not uint.valid(generation, 20)
      or uint.compare(generation,
        copy.acknowledged_receipt_generation) < 0 then
    return nil, "receipt_acknowledgement_rollback"
  end
  if generation ~= copy.acknowledged_receipt_generation then
    copy.acknowledged_receipt_generation = generation
    copy.transition_generation = uint.increment(copy.transition_generation)
  end
  return version.validate(copy)
end

function version.apply_receipt_snapshot(state, receipt_epoch, generation)
  local copy, state_err = next_state(state, true)
  if not copy then
    -- ACTIVE_TARGET permits unresolved intents; the transition states do not.
    copy, state_err = next_state(state, false)
  end
  if not copy then return nil, state_err end
  if copy.transition_state ~= version.STATE.ACTIVE_TARGET
      or copy.application_journal == false
      or copy.application_journal.kind ~= "target"
      or receipt_epoch ~= copy.receipt_epoch
      or not uint.valid(generation, 20)
      or uint.compare(generation,
        copy.acknowledged_receipt_generation) < 0 then
    return nil, "receipt_snapshot_application_invalid"
  end
  copy.acknowledged_receipt_generation = generation
  copy.application_journal = false
  copy.application_result_journal = false
  return version.validate(copy, true)
end

local LEGACY = {major = LAN.major, minor = LAN.baseline_minor}
local RANGE = {
  major = LAN.major, baselineMinor = LAN.baseline_minor,
  maxMinor = LAN.current_minor,
}

function version.hello_plan(state, unresolved_intents)
  local value, state_err = version.validate(state, unresolved_intents)
  if not value then return nil, state_err end
  if not value.compatibility_established then
    return {kind = "compatibility", envelope_minor = LAN.baseline_minor,
      control = false, supported_protocol = canonical.snapshot(LEGACY)}
  end
  if value.transition_state == version.STATE.PROBE_IN_FLIGHT then
    if value.fallback_pending then
      return {kind = "fallback", envelope_minor = LAN.baseline_minor,
        control = false, supported_protocol = canonical.snapshot(LEGACY)}
    end
    return {kind = "control_probe", envelope_minor = LAN.baseline_minor,
      control = true, supported_protocol = canonical.snapshot(RANGE),
      descriptor = canonical.snapshot(value.transition_descriptor)}
  end
  if value.transition_state == version.STATE.PREPARED_TARGET then
    return {kind = "control_commit", envelope_minor = LAN.current_minor,
      control = true, supported_protocol = canonical.snapshot(RANGE),
      descriptor = canonical.snapshot(value.transition_descriptor),
      receipt_epoch = value.receipt_epoch}
  end
  if value.transition_state == version.STATE.ACTIVE_TARGET then
    return {kind = "target", envelope_minor = LAN.current_minor,
      control = false, supported_protocol = canonical.snapshot(RANGE),
      receipt_epoch = value.receipt_epoch}
  end
  return {kind = "baseline", envelope_minor = LAN.baseline_minor,
    control = false, supported_protocol = canonical.snapshot(LEGACY)}
end

function version.application_journal(value)
  return validate_application_journal(value)
end

function version.application_result_journal(value)
  return validate_application_result_journal(value)
end

local function hex_bytes(value)
  if not digest(value) then return nil end
  return (string.gsub(value, "..", function(byte)
    return string.char(tonumber(byte, 16))
  end))
end

-- Materialization is deliberately separate from the durable descriptor. The
-- caller supplies the exact current authority and pinned TLS leaf; only an
-- ephemeral HMAC proof, never the raw token or proof key, enters the wire.
function version.materialize_application_hello(
    value, board_id, key_id, board_epoch, pairing_credential_id,
    credential_generation, proof_key, tls_leaf_sha256)
  local journal, journal_err = validate_application_journal(value)
  if not journal then return nil, journal_err end
  if journal.pairing_credential_id ~= pairing_credential_id
      or journal.credential_generation ~= credential_generation
      or not id(board_id, 22, "AQgw")
      or not uint.valid(key_id, 10) or key_id == "0"
      or not uint.valid(board_epoch, 20) or board_epoch == "0"
      or not id(proof_key, 43, "AEIMQUYcgkosw048")
      or not digest(tls_leaf_sha256) then
    return nil, "application_journal_credential_mismatch"
  end
  local offset = journal.token_value_offset
  local marker_length = #version.CONTROLLER_PROOF_MARKER
  if string.sub(journal.wire_template, offset, offset + marker_length - 1)
      ~= version.CONTROLLER_PROOF_MARKER then
    return nil, "application_wire_proof_marker_invalid"
  end
  local board = lan_operation_hash.base64url_decode(board_id, 16)
  local credential = lan_operation_hash.base64url_decode(
    pairing_credential_id, 16)
  local key = lan_operation_hash.base64url_decode(proof_key, 32)
  local session = lan_operation_hash.base64url_decode(journal.session_nonce, 16)
  local message = lan_operation_hash.base64url_decode(
    ids.nonce_from_uuid(journal.message_id), 16)
  local tls_leaf = hex_bytes(tls_leaf_sha256)
  local transcript, transcript_err = controller_challenge.request_transcript(
    journal.wire_template)
  if not board or not credential or not key or not session or not message
      or not tls_leaf or not transcript then
    return nil, transcript_err or "application_proof_binding_invalid"
  end
  local proof, proof_err = controller_challenge.compute(key, {
    board_id = board,
    credential_id = credential,
    key_id = key_id,
    board_epoch = board_epoch,
    credential_generation = credential_generation,
    session_nonce = session,
    message_id = message,
    tls_leaf_sha256 = tls_leaf,
    request_transcript_sha256 = transcript,
  })
  if not proof then return nil, proof_err end
  local encoded_proof = lan_operation_hash.base64url_encode(proof)
  local wire_body, materialize_err = controller_challenge.materialize_request(
    journal.wire_template, encoded_proof)
  if not wire_body then return nil, materialize_err end
  if #wire_body ~= tonumber(journal.wire_length)
      or sha256.hex(wire_body) ~= journal.wire_sha256 then
    return nil, "application_wire_reconstruction_mismatch"
  end
  return wire_body
end

function version.transition_descriptor(value)
  return validate_descriptor(value)
end

local function equal_protocol(left, right)
  return equal(left, right)
end

function version.validate_hello_request(
    plan, request_payload, authenticated_epoch, credential_generation)
  if type(plan) ~= "table" or type(request_payload) ~= "table"
      or not uint.valid(authenticated_epoch, 20)
      or authenticated_epoch == "0"
      or not uint.valid(credential_generation, 10)
      or credential_generation == "0" then
    return nil, "lan_hello_request_invalid"
  end
  if plan.kind == "compatibility" or plan.kind == "baseline"
      or plan.kind == "fallback" then
    if plan.control == true
        or not equal_protocol(request_payload.supportedProtocol, LEGACY)
        or request_payload.receiptEpoch ~= nil
        or request_payload.transitionId ~= nil then
      return nil, "legacy_hello_request_not_exact"
    end
    return true
  end
  if not equal_protocol(request_payload.supportedProtocol, RANGE) then
    return nil, "range_hello_request_invalid"
  end
  if plan.control == true then
    local descriptor = validate_descriptor(plan.descriptor)
    if not descriptor
        or request_payload.transitionId ~= descriptor.transition_id
        or request_payload.transitionHash ~= descriptor.transition_hash
        or request_payload.controllerEpoch ~= descriptor.controller_epoch
        or request_payload.controllerGeneration ~= descriptor.controller_generation
        or request_payload.credentialGeneration ~= descriptor.credential_generation
        or descriptor.board_epoch ~= authenticated_epoch
        or descriptor.credential_generation ~= credential_generation then
      return nil, "control_hello_request_binding_invalid"
    end
    if plan.kind == "control_probe" then
      if request_payload.receiptEpoch ~= nil then
        return nil, "control_probe_carried_target_receipt"
      end
    elseif plan.kind == "control_commit" then
      if request_payload.receiptEpoch ~= plan.receipt_epoch
          or request_payload.receiptEpoch ~= authenticated_epoch
          or request_payload.acknowledgedReceiptGeneration ~= "0"
          or type(request_payload.reconcileIntents) ~= "table"
          or #request_payload.reconcileIntents ~= 0 then
        return nil, "control_commit_request_binding_invalid"
      end
    else
      return nil, "control_hello_kind_invalid"
    end
    return true
  end
  if plan.kind ~= "target"
      or request_payload.receiptEpoch ~= plan.receipt_epoch
      or request_payload.receiptEpoch ~= authenticated_epoch
      or not uint.valid(request_payload.acknowledgedReceiptGeneration, 20)
      or type(request_payload.reconcileIntents) ~= "table" then
    return nil, "target_hello_request_binding_invalid"
  end
  return true
end

function version.validate_hello_result(plan, result_payload, authenticated_epoch)
  if type(plan) ~= "table" or type(result_payload) ~= "table" then
    return nil, "lan_hello_result_invalid"
  end
  if plan.kind == "compatibility" or plan.kind == "baseline"
      or plan.kind == "fallback" then
    if not equal_protocol(result_payload.supportedProtocol, LEGACY)
        or result_payload.selectedProtocol ~= nil
        or result_payload.receiptEpoch ~= nil
        or result_payload.transitionId ~= nil then
      return nil, "legacy_hello_result_not_exact"
    end
    return {selected_minor = LAN.baseline_minor, reconnect_required = false}
  end
  if not equal_protocol(result_payload.supportedProtocol, RANGE)
      or not equal_protocol(result_payload.selectedProtocol,
        {major = LAN.major, minor = LAN.current_minor})
      or not uint.valid(result_payload.receiptEpoch, 20)
      or result_payload.receiptEpoch == "0"
      or result_payload.receiptEpoch ~= authenticated_epoch
      or (plan.receipt_epoch ~= nil
        and result_payload.receiptEpoch ~= plan.receipt_epoch) then
    return nil, "range_hello_result_invalid"
  end
  if plan.control then
    local descriptor = plan.descriptor
    if type(descriptor) ~= "table"
        or result_payload.transitionId ~= descriptor.transition_id
        or result_payload.transitionHash ~= descriptor.transition_hash
        or result_payload.controllerEpoch ~= descriptor.controller_epoch
        or result_payload.controllerGeneration ~= descriptor.controller_generation
        or result_payload.credentialGeneration ~= descriptor.credential_generation
        or (plan.kind == "control_probe"
          and result_payload.transitionState ~= version.STATE.PREPARED_TARGET
          and result_payload.transitionState ~= version.STATE.ACTIVE_TARGET)
        or (plan.kind == "control_commit"
          and result_payload.transitionState ~= version.STATE.ACTIVE_TARGET) then
      return nil, "control_hello_result_binding_invalid"
    end
  elseif result_payload.transitionId ~= nil
      or result_payload.transitionHash ~= nil
      or result_payload.transitionState ~= nil then
    return nil, "application_hello_returned_control_state"
  end
  return {
    selected_minor = LAN.current_minor,
    reconnect_required = plan.control == true,
    close_required = plan.control == true,
    transition_state = result_payload.transitionState,
    receipt_epoch = result_payload.receiptEpoch,
  }
end

return version
