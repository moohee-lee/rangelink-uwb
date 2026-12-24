local canonical = require "domain.canonical"
local generated = require "protocol_contract"
local operation_hash = require "domain.lan_operation_hash"
local uint = require "domain.uint"

local reconciliation = {}

local LAN = generated.v2.lan
local RECEIPT_ELIGIBLE = {
  attemptUncertain = true,
  ATTEMPT_UNCERTAIN = true,
  TRANSPORT_CLOSED = true,
}

local function exact_array(value, maximum)
  if type(value) ~= "table" or #value > maximum then return false end
  for key in pairs(value) do
    if type(key) ~= "number" or key ~= math.floor(key)
        or key < 1 or key > #value then return false end
  end
  return true
end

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

local INTENT_FIELDS = {
  operationType = true, operationId = true, operationHash = true,
}
local RECEIPT_FIELDS = {
  operationType = true, operationId = true, operationHash = true,
  disposition = true,
}

local function uuid(value)
  return type(value) == "string" and value == string.lower(value)
      and string.match(value,
        "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end

local function operation_digest(value)
  return type(value) == "string" and #value == 43
      and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
      and string.find("AEIMQUYcgkosw048", string.sub(value, -1), 1, true) ~= nil
end

function reconciliation.validate_intents(value)
  if not exact_array(value, LAN.max_reconcile_intents) then
    return nil, "reconcile_intent_capacity_exceeded"
  end
  local copy, seen = {}, {}
  for index, intent in ipairs(value) do
    if not exact_keys(intent, INTENT_FIELDS)
        or (intent.operationType ~= "registration.decision"
          and intent.operationType ~= "threshold.set")
        or not uuid(intent.operationId)
        or not operation_digest(intent.operationHash)
        or seen[intent.operationId] then
      return nil, "reconcile_intent_invalid"
    end
    seen[intent.operationId] = true
    local stable, snapshot_err = canonical.snapshot(intent)
    if not stable then return nil, snapshot_err end
    copy[index] = stable
  end
  return copy
end

local function request_phase(request)
  return request.recovery_phase or request.status
end

local function request_id(request)
  return request.intent_id or request.request_id
end

local function request_payload(request)
  return request.application_payload or request.wire_payload
end

local function receipt_eligible(request)
  if request_phase(request) == "RESULT_CHECKPOINTED" then
    return request.operation == "deleteRegistration" or
      (type(request_payload(request)) == "table" and request_payload(request).action == "delete")
  end
  return RECEIPT_ELIGIBLE[request_phase(request)]
end

local function operation_for(request)
  local payload = request_payload(request)
  if type(payload) ~= "table" then return nil, "intent_wire_payload_missing" end
  local calculated, operation_type, operation_id = operation_hash.calculate(payload)
  if not calculated then return nil, operation_type end
  if request.operation_hash ~= nil and request.operation_hash ~= calculated then
    return nil, "persisted_operation_hash_mismatch"
  end
  if request_id(request) ~= operation_id then return nil, "operation_id_mismatch" end
  return {
    operationType = operation_type,
    operationId = operation_id,
    operationHash = calculated,
  }
end

function reconciliation.collect(pending)
  if type(pending) ~= "table" then return nil, "intent_collection_invalid" end
  local ordered = {}
  for key, request in pairs(pending) do
    if type(key) ~= "string" or type(request) ~= "table" then
      return nil, "intent_collection_invalid"
    end
    if receipt_eligible(request) then
      local wire, wire_err = operation_for(request)
      if not wire then return nil, wire_err end
      ordered[#ordered + 1] = {
        wire = wire,
        request = request,
        order = request.created_order or request.created_at_ms or "0",
      }
    end
  end
  if #ordered > LAN.max_reconcile_intents then
    return nil, "reconcile_intent_capacity_exceeded"
  end
  table.sort(ordered, function(left, right)
    local left_order, right_order = tostring(left.order), tostring(right.order)
    if uint.valid(left_order, 20) and uint.valid(right_order, 20)
        and left_order ~= right_order then
      return uint.compare(left_order, right_order) < 0
    end
    if left_order ~= right_order then return left_order < right_order end
    return left.wire.operationId < right.wire.operationId
  end)
  local result, by_id = {}, {}
  for _, item in ipairs(ordered) do
    if by_id[item.wire.operationId] then return nil, "duplicate_reconcile_operation_id" end
    by_id[item.wire.operationId] = item.request
    result[#result + 1] = canonical.snapshot(item.wire)
  end
  return result, by_id
end

function reconciliation.collect_capsule(intents)
  if type(intents) ~= "table" then return nil, nil, "intent_collection_invalid" end
  local phases = {
    PENDING = true, ATTEMPT_UNCERTAIN = true, RETRY_AUTHORIZED = true,
    RESULT_CHECKPOINTED = true, TRANSPORT_CLOSED = true, CONFIRMED = true, CANCELLED = true,
  }
  local ordered = {}
  local has_unresolved = false
  for intent_id, intent in pairs(intents) do
    if type(intent_id) ~= "string" or type(intent) ~= "table"
        or intent.intent_id ~= intent_id or not uuid(intent_id)
        or not phases[intent.recovery_phase]
        or not uint.valid(intent.created_order, 20) then
      return nil, nil, "intent_collection_invalid"
    end
    if intent.recovery_phase ~= "CONFIRMED" and intent.recovery_phase ~= "CANCELLED" then
      has_unresolved = true
    end
    if receipt_eligible(intent) then
      local wire = {
        operationType = intent.operation_type,
        operationId = intent.intent_id,
        operationHash = intent.operation_hash,
      }
      local validated, validation_err = reconciliation.validate_intents({wire})
      if not validated then return nil, nil, validation_err end
      ordered[#ordered + 1] = {
        wire = validated[1],
        order = intent.created_order,
      }
    end
  end
  if #ordered > LAN.max_reconcile_intents then
    return nil, nil, "reconcile_intent_capacity_exceeded"
  end
  table.sort(ordered, function(left, right)
    local left_order, right_order = tostring(left.order), tostring(right.order)
    if uint.valid(left_order, 20) and uint.valid(right_order, 20)
        and left_order ~= right_order then
      return uint.compare(left_order, right_order) < 0
    end
    if left_order ~= right_order then return left_order < right_order end
    return left.wire.operationId < right.wire.operationId
  end)
  local result = {}
  for index, item in ipairs(ordered) do result[index] = item.wire end
  return result, has_unresolved
end

local function snapshot_indexes(payload)
  local records, tombstones = {}, {}
  for _, record in ipairs(payload.registrations or {}) do
    if records[record.recordId] or tombstones[record.recordId] then
      return nil, "duplicate_snapshot_subject"
    end
    records[record.recordId] = record
  end
  for _, tombstone in ipairs(payload.revocationTombstones or {}) do
    if records[tombstone.recordId] or tombstones[tombstone.recordId] then
      return nil, "duplicate_snapshot_subject"
    end
    tombstones[tombstone.recordId] = tombstone
  end
  return records, tombstones
end

local function identity_equal(subject, payload)
  return type(subject) == "table"
      and subject.recordId == payload.recordId
      and subject.registrationId == payload.registrationId
      and subject.deviceId == payload.deviceId
end

local function strictly_greater(left, right)
  return uint.valid(left, 20) and uint.valid(right, 20)
      and uint.compare(left, right) > 0
end

local function not_less(left, right)
  return uint.valid(left, 20) and uint.valid(right, 20)
      and uint.compare(left, right) >= 0
end

local function applied_proven(request, records, tombstones)
  local payload = request_payload(request)
  if payload.decisionId ~= nil then
    local action = payload.action
    if action == "revoke" or action == "delete" then
      local tombstone = tombstones[payload.recordId]
      local expected = action == "revoke" and "revoked" or "deleted"
      return identity_equal(tombstone, payload)
          and tombstone.state == expected
          and strictly_greater(
            tombstone.tombstoneGeneration, payload.expectedStatusGeneration)
    end
    local record = records[payload.recordId]
    local expected = action == "approve" and "approved" or "rejected"
    return identity_equal(record, payload)
        and record.state == expected
        and strictly_greater(record.statusGeneration, payload.expectedStatusGeneration)
        and not_less(record.policyRevision, payload.policyRevision)
  end
  local record = records[payload.recordId]
  return identity_equal(record, payload)
      and record.state == "approved"
      and record.thresholdMm == payload.thresholdMm
      and strictly_greater(record.statusGeneration, payload.expectedStatusGeneration)
      and not_less(record.policyRevision, payload.policyRevision)
end

local function not_applied_proven(request, records, tombstones)
  local payload = request_payload(request)
  if payload.decisionId ~= nil and payload.action == "delete" and tombstones[payload.recordId] then
    local tombstone = tombstones[payload.recordId]
    return identity_equal(tombstone, payload)
        and tombstone.state == "revoked"
        and tombstone.tombstoneGeneration == payload.expectedStatusGeneration
  end
  local record = records[payload.recordId]
  if not identity_equal(record, payload)
      or record.statusGeneration ~= payload.expectedStatusGeneration
      or record.policyRevision ~= payload.policyRevision then
    return false
  end
  if payload.decisionId ~= nil then
    if payload.action == "approve" or payload.action == "reject" then
      return record.state == "pending"
    end
    if payload.action == "delete" then
      return record.state == "approved" or record.state == "pending"
          or record.state == "rejected" or record.state == "expired"
    end
    if payload.action == "revoke" then return record.state == "approved" end
    return false
  end
  return record.state == "approved" and record.thresholdMm ~= nil
end

local function same_intent(receipt, intent)
  return receipt.operationType == intent.operationType
      and receipt.operationId == intent.operationId
      and receipt.operationHash == intent.operationHash
end

function reconciliation.validate_snapshot(
    lan_state, hello_request, hello_result, snapshot_envelope, pending,
    authority_intents, owner_cancellations)
  if type(lan_state) ~= "table" or type(hello_request) ~= "table"
      or type(hello_result) ~= "table" or type(snapshot_envelope) ~= "table" then
    return nil, "receipt_binding_input_invalid"
  end
  if hello_request.type ~= "hello.request"
      or hello_result.type ~= "hello.result"
      or snapshot_envelope.type ~= "snapshot"
      or hello_request.correlationId ~= nil
      or hello_result.correlationId ~= hello_request.messageId
      or snapshot_envelope.correlationId ~= hello_result.messageId
      or type(hello_request.protocol) ~= "table"
      or type(hello_result.protocol) ~= "table"
      or type(snapshot_envelope.protocol) ~= "table"
      or hello_request.protocol.minor ~= 1
      or hello_result.protocol.minor ~= 1
      or snapshot_envelope.protocol.minor ~= 1 then
    return nil, "receipt_envelope_correlation_mismatch"
  end
  for _, field in ipairs({
    "boardId", "pairingCredentialId", "keyId", "epoch", "sessionNonce",
  }) do
    if hello_result[field] ~= hello_request[field]
        or snapshot_envelope[field] ~= hello_request[field] then
      return nil, "receipt_envelope_binding_mismatch"
    end
  end
  local hello_payload = hello_request.payload
  local result_payload = hello_result.payload
  local snapshot_payload = snapshot_envelope.payload
  if type(hello_payload) ~= "table"
      or type(result_payload) ~= "table" or type(snapshot_payload) ~= "table"
      or not uint.valid(hello_payload.receiptEpoch, 20)
      or not uint.valid(hello_payload.acknowledgedReceiptGeneration, 20)
      or hello_payload.receiptEpoch ~= lan_state.receipt_epoch
      or hello_payload.acknowledgedReceiptGeneration ~=
        lan_state.acknowledged_receipt_generation then
    return nil, "receipt_hello_floor_mismatch"
  end
  if hello_payload.receiptEpoch ~= hello_request.epoch
      or result_payload.receiptEpoch ~= hello_payload.receiptEpoch
      or snapshot_payload.receiptEpoch ~= hello_request.epoch then
    return nil, "receipt_authenticated_epoch_mismatch"
  end
  if snapshot_payload.receiptEpoch ~= hello_payload.receiptEpoch
      or not uint.valid(snapshot_payload.receiptGeneration, 20)
      or uint.compare(snapshot_payload.receiptGeneration,
        hello_payload.acknowledgedReceiptGeneration) < 0 then
    return nil, "snapshot_receipt_floor_mismatch"
  end
  local intents = hello_payload.reconcileIntents
  local receipts = snapshot_payload.intentReceipts
  if not exact_array(intents, LAN.max_reconcile_intents)
      or not exact_array(receipts, LAN.max_reconcile_intents)
      or #intents ~= #receipts then
    return nil, "receipt_count_mismatch"
  end
  local collected, by_id = reconciliation.collect(pending)
  if not collected then return nil, by_id end
  if authority_intents ~= nil then
    local stable_authority, authority_err = reconciliation.validate_intents(
      authority_intents)
    if not stable_authority then return nil, authority_err end
    if canonical.equal(stable_authority, intents) ~= true then
      return nil, "capsule_reconcile_intent_set_mismatch"
    end
  end
  if #collected ~= #intents then return nil, "hello_intent_set_changed" end
  local records, tombstones_or_err = snapshot_indexes(snapshot_payload)
  if not records then return nil, tombstones_or_err end
  local tombstones = tombstones_or_err
  local plan, seen = {}, {}
  for index, intent in ipairs(intents) do
    local receipt = receipts[index]
    if not exact_keys(intent, INTENT_FIELDS)
        or not exact_keys(receipt, RECEIPT_FIELDS)
        or not same_intent(intent, collected[index])
        or not same_intent(receipt, intent)
        or seen[intent.operationId] then
      return nil, "receipt_order_or_hash_mismatch"
    end
    seen[intent.operationId] = true
    local request = by_id[intent.operationId]
    if type(request) ~= "table" or not receipt_eligible(request) then
      return nil, "receipt_request_not_uncertain"
    end
    local cancellation = owner_cancellations and owner_cancellations[intent.operationId]
    local disposition = receipt.disposition
    if (request_phase(request) == "TRANSPORT_CLOSED" or request_phase(request) == "RESULT_CHECKPOINTED")
        and (disposition ~= "applied" or cancellation ~= nil) then
      return nil, "receipt_known_result_mismatch"
    end
    if cancellation ~= nil then
      if not canonical.is_digest(cancellation)
          or (request_payload(request).action ~= "revoke" and request_payload(request).action ~= "delete"
            and request_payload(request).requestId == nil)
          or (disposition ~= "conflict" and disposition ~= "notApplied")
          or not not_applied_proven(request, records, tombstones) then
        return nil, "cancellation_snapshot_not_unchanged"
      end
      disposition = "cancelled"
    elseif receipt.disposition == "conflict" then
      return nil, "receipt_conflict"
    elseif receipt.disposition == "applied" then
      if not applied_proven(request, records, tombstones) then
        return nil, "receipt_applied_without_exact_snapshot_result"
      end
    elseif receipt.disposition == "notApplied" then
      if not not_applied_proven(request, records, tombstones) then
        return nil, "receipt_not_applied_without_fresh_witness"
      end
    else
      return nil, "receipt_disposition_invalid"
    end
    plan[#plan + 1] = {
      operation_id = intent.operationId,
      operation_hash = intent.operationHash,
      disposition = disposition,
      cancellation_request_digest = cancellation,
      session_nonce = hello_request.sessionNonce,
      receipt_epoch = snapshot_payload.receiptEpoch,
      receipt_generation = snapshot_payload.receiptGeneration,
      snapshot_board_revision = snapshot_payload.boardRevision,
      snapshot_policy_revision = snapshot_payload.policyRevision,
    }
  end
  return {
    receipt_epoch = snapshot_payload.receiptEpoch,
    receipt_generation = snapshot_payload.receiptGeneration,
    entries = plan,
  }
end

function reconciliation.retry_allowed(request, session_nonce)
  return type(request) == "table" and request.status == "retryAuthorized"
      and request.retry_after_session_nonce ~= session_nonce
end

return reconciliation
