local uint = require "domain.uint"
local alias_policy = require "domain.alias"

local schema = {}

local function id(value, length, final_characters)
  return type(value) == "string" and #value == length
      and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
      and string.find(final_characters, string.sub(value, -1), 1, true) ~= nil
end

local function uuid(value)
  return type(value) == "string" and value == string.lower(value)
      and string.match(value, "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end

local function exact_protocol(value, minor)
  if type(value) ~= "table" or value.major ~= 2 or value.minor ~= minor then return false end
  for key in pairs(value) do
    if key ~= "major" and key ~= "minor" then return false end
  end
  return true
end

local function lan_protocol(value)
  if exact_protocol(value, 0) then return true end
  if type(value) ~= "table" or value.major ~= 2
      or value.baselineMinor ~= 0
      or type(value.maxMinor) ~= "number"
      or value.maxMinor ~= math.floor(value.maxMinor)
      or value.maxMinor < 0 or value.maxMinor > 1 then return false end
  for key in pairs(value) do
    if key ~= "major" and key ~= "baselineMinor" and key ~= "maxMinor" then
      return false
    end
  end
  return true
end

local function selected_protocol(value)
  if type(value) ~= "table" or value.major ~= 2
      or (value.minor ~= 0 and value.minor ~= 1) then return false end
  for key in pairs(value) do
    if key ~= "major" and key ~= "minor" then return false end
  end
  return true
end

local function integer(minimum, maximum)
  return function(value)
    return type(value) == "number" and value == math.floor(value)
        and value >= minimum and value <= maximum
  end
end

local function enumeration(values)
  return function(value) return values[value] == true end
end

local validators = {
  id16 = function(value) return id(value, 22, "AQgw") end,
  id32 = function(value) return id(value, 43, "AEIMQUYcgkosw048") end,
  id64 = function(value) return id(value, 86, "AQgw") end,
  id65 = function(value) return id(value, 87, "AEIMQUYcgkosw048") end,
  id12 = function(value)
    return type(value) == "string" and #value == 16
        and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
  end,
  blob1024 = function(value)
    return type(value) == "string" and #value > 0 and #value <= 1366
        and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
  end,
  blob512 = function(value)
    return type(value) == "string" and #value > 0 and #value <= 683
        and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
  end,
  uuid = uuid,
  uint10 = function(value) return uint.valid(value, 10) end,
  uint20 = function(value) return uint.valid(value, 20) end,
  protocol = function(value)
    return exact_protocol(value, 0) or exact_protocol(value, 1)
  end,
  legacy_protocol = function(value) return exact_protocol(value, 0) end,
  lan_protocol = lan_protocol,
  selected_protocol = selected_protocol,
  boolean = function(value) return type(value) == "boolean" end,
  true_value = function(value) return value == true end,
  object = function(value) return type(value) == "table" end,
  string64 = function(value) return type(value) == "string" and #value <= 64 end,
  string192 = function(value) return type(value) == "string" and #value <= 192 end,
  threshold = integer(100, 30000),
  distance = integer(-1000, 99000),
  quality = integer(0, 100),
}

validators.pairing_lan_resume = function(value)
  if type(value) ~= "table" or not uint.valid(value.receiptEpoch, 20)
      or value.receiptEpoch == "0" or not uint.valid(value.receiptGeneration, 20) then return false end
  for key in pairs(value) do
    if key ~= "receiptEpoch" and key ~= "receiptGeneration" then return false end
  end
  return true
end

local REGISTRATION_STATES = {
  pending=true, approved=true, rejected=true, expired=true, revoked=true,
}
local RESULT_STATES = {
  pending=true, approved=true, rejected=true, expired=true, revoked=true, deleted=true,
}

validators.registration_state = function(value) return REGISTRATION_STATES[value] == true end
validators.result_state = function(value) return RESULT_STATES[value] == true end
validators.tombstone_state = enumeration({revoked=true, deleted=true})
validators.decision_action = enumeration({approve=true, reject=true, revoke=true, delete=true})
validators.presence_state = enumeration({present=true, notPresent=true})
validators.security_mode = function(value) return value == "productionProvisionedSts" end
validators.error_code = function(value) return type(value) == "string" and #value <= 64 end
validators.operation_type = enumeration({
  ["registration.decision"] = true, ["threshold.set"] = true,
})
validators.receipt_disposition = enumeration({
  applied = true, notApplied = true, conflict = true,
})
validators.transition_state = enumeration({
  PREPARED_TARGET = true, ACTIVE_TARGET = true,
})
validators.rotation_state = enumeration({
  PREPARED = true, NEW_PROVEN = true,
  COMMIT_REBOOT_REQUIRED = true, FINALIZED = true,
})
validators.owner_recovery_state = function(value)
  return value == "AUTHORIZED_REBOOT_REQUIRED"
end
validators.tls_rotation_state = enumeration({
  STAGED_NEW = true, PROBE_NEW = true, NEW_AUTHENTICATED = true,
  GRACE_OLD = true, FINALIZED = true,
})

local CONTROL_REQUEST_FIELDS = {
  transitionId = "uuid", transitionHash = "id32",
  controllerEpoch = "uint20", controllerGeneration = "uint20",
  credentialGeneration = "uint10",
}
local CONTROL_RESULT_FIELDS = {
  transitionId = "uuid", transitionHash = "id32",
  controllerEpoch = "uint20", controllerGeneration = "uint20",
  transitionState = "transition_state",
}

local FIELDS = {
  ["pairing.button.request"] = {
    pairingCredentialId="id16", challengeNonce="id16", supportedProtocol="legacy_protocol",
  },
  ["pairing.claim.request"] = {
    pairingCredentialId="id16", claimCode="id16", challengeNonce="id16", supportedProtocol="legacy_protocol",
  },
  ["pairing.claim.result"] = {
    pairingCredentialId="id16", pairingToken="id32", keyId="uint10", boardEpoch="uint20",
    credentialGeneration="uint10", challengeNonce="id16", claimedAtMs="uint20",
  },
  ["hello.request"] = {
    pairingCredentialId="id16", controllerProof="id32", challengeNonce="id16", supportedProtocol="lan_protocol",
  },
  ["hello.result"] = {
    pairingCredentialId="id16", challengeNonce="id16", pairingAuthenticated="true_value",
    boardEpoch="uint20", boardRevision="uint20", credentialGeneration="uint10",
    supportedProtocol="lan_protocol",
  },
  snapshot = {
    boardRevision="uint20", policyRevision="uint20",
    registrations="object", revocationTombstones="object",
  },
  ["registration.pending"] = {
    recordId="uuid", requestId="uuid", registrationId="id16", deviceId="id16",
    fingerprint="id32", alias="string64", aliasValidated="true_value", capabilities="object",
    statusGeneration="uint20", boardRevision="uint20",
  },
  ["registration.decision"] = {
    recordId="uuid", decisionId="uuid", registrationId="id16", deviceId="id16",
    action="decision_action", expectedStatusGeneration="uint20", policyRevision="uint20",
  },
  ["registration.result"] = {
    recordId="uuid", decisionId="uuid", registrationId="id16", deviceId="id16",
    state="result_state", statusGeneration="uint20", credentialGeneration="uint10",
    boardRevision="uint20", policyRevision="uint20",
  },
  ["threshold.set"] = {
    recordId="uuid", requestId="uuid", registrationId="id16", deviceId="id16",
    thresholdMm="threshold", expectedStatusGeneration="uint20", policyRevision="uint20",
  },
  ["threshold.result"] = {
    recordId="uuid", requestId="uuid", registrationId="id16", deviceId="id16",
    thresholdMm="threshold", statusGeneration="uint20", boardRevision="uint20",
    policyRevision="uint20",
  },
  ["ranging.batch"] = {samples="object"},
  ["ranging.sample"] = {
    recordId="uuid", registrationId="id16", deviceId="id16", credentialGeneration="uint10",
    statusGeneration="uint20", boardRevision="uint20", policyRevision="uint20",
    sampleSequence="uint20", distanceMm="distance", quality="quality", qualityValid="true_value",
    securityMode="security_mode", authenticated="true_value", measuredAtMs="uint20",
  },
  ["presence.changed"] = {
    recordId="uuid", eventId="uuid", registrationId="id16", deviceId="id16",
    credentialGeneration="uint10", statusGeneration="uint20", boardRevision="uint20",
    policyRevision="uint20", distanceMm="distance", quality="quality", qualityValid="true_value",
    securityMode="security_mode", authenticated="true_value", measuredAtMs="uint20",
    state="presence_state",
  },
  heartbeat = {boardRevision="uint20", uptimeMs="uint20"},
  ack = {ackedMessageId="uuid"},
  error = {
    failedMessageId="uuid", errorCode="error_code", retryable="boolean", safeDetail="string192",
  },
  ["controller.rotate.prepare"] = {
    proofCredentialId="id16", controllerProof="id32", challengeNonce="id16",
    rotationId="uuid", candidateCredentialId="id16", candidateKeyId="uint10",
    candidateGeneration="uint10", rotationHash="id32",
  },
  ["controller.rotate.prove"] = {
    proofCredentialId="id16", controllerProof="id32", challengeNonce="id16",
    rotationId="uuid", rotationHash="id32",
  },
  ["controller.rotate.commit"] = {
    proofCredentialId="id16", controllerProof="id32", challengeNonce="id16",
    rotationId="uuid", rotationHash="id32",
  },
  ["controller.rotate.prepare.result"] = {
    rotationId="uuid", rotationHash="id32", activeCredentialId="id16",
    activeKeyId="uint10", activeGeneration="uint20",
    rotationState="rotation_state", rebootRequired="boolean",
  },
  ["controller.rotate.prove.result"] = {
    rotationId="uuid", rotationHash="id32", activeCredentialId="id16",
    activeKeyId="uint10", activeGeneration="uint20",
    rotationState="rotation_state", rebootRequired="boolean",
  },
  ["controller.rotate.commit.result"] = {
    rotationId="uuid", rotationHash="id32", activeCredentialId="id16",
    activeKeyId="uint10", activeGeneration="uint20",
    rotationState="rotation_state", rebootRequired="boolean",
  },
  ["owner.recovery.challenge"] = {challengeRequestNonce="id16"},
  ["owner.recovery.challenge.result"] = {
    challengeRequestNonce="id16", windowGeneration="uint20",
    challengeNonce="id16", priorBoardEpoch="uint20", nextBoardEpoch="uint20",
    priorControllerEpoch="uint20", nextControllerEpoch="uint20",
    minimumCandidateKeyId="uint10", candidateGeneration="uint20",
  },
  ["owner.recovery.authorize"] = {
    windowGeneration="uint20", challengeNonce="id16",
    priorBoardEpoch="uint20", nextBoardEpoch="uint20",
    priorControllerEpoch="uint20", nextControllerEpoch="uint20",
    candidateCredentialId="id16", candidateKeyId="uint10",
    candidateGeneration="uint20", candidateProofKey="id32",
    recoveryPublicKey="id65", ownerSignature="id64",
  },
  ["owner.recovery.authorize.result"] = {
    requestDigest="id32", activeCredentialId="id16", activeKeyId="uint10",
    activeGeneration="uint20", boardEpoch="uint20", controllerEpoch="uint20",
    recoveryState="owner_recovery_state", rebootRequired="true_value",
  },
  ["tls.rotate.stage"] = {
    proofCredentialId="id16", controllerProof="id32", challengeNonce="id16",
    rotationId="uuid", fromGeneration="uint20", candidateGeneration="uint20",
    candidateCertificateSha256="id32", candidateSpkiSha256="id32",
    candidatePrivateKeySha256="id32", candidateNotBeforeEpochMs="uint20",
    candidateNotAfterEpochMs="uint20", activationNotBeforeEpochMs="uint20",
    activationNotAfterEpochMs="uint20", rotationHash="id32",
    vendorSignature="id64", certificateDer="blob1024",
    senderEphemeralPublicKey="id65", wrapNonce="id12",
    encryptedPrivateKey="blob512", authenticationTag="id16",
  },
  ["tls.rotate.probe"] = {
    proofCredentialId="id16", controllerProof="id32", challengeNonce="id16",
    rotationId="uuid", rotationHash="id32", probeDeadlineEpochMs="uint20",
  },
  ["tls.rotate.activate"] = {
    proofCredentialId="id16", controllerProof="id32", challengeNonce="id16",
    rotationId="uuid", rotationHash="id32", graceDeadlineEpochMs="uint20",
  },
  ["tls.rotate.finalize"] = {
    proofCredentialId="id16", controllerProof="id32", challengeNonce="id16",
    rotationId="uuid", rotationHash="id32",
  },
  ["tls.rotate.stage.result"] = {
    rotationId="uuid", rotationHash="id32", activeGeneration="uint20",
    candidateGeneration="uint20", candidateCertificateSha256="id32",
    candidateSpkiSha256="id32", rotationState="tls_rotation_state",
    rebootRequired="boolean",
  },
  ["tls.rotate.probe.result"] = {
    rotationId="uuid", rotationHash="id32", activeGeneration="uint20",
    candidateGeneration="uint20", candidateCertificateSha256="id32",
    candidateSpkiSha256="id32", rotationState="tls_rotation_state",
    rebootRequired="boolean",
  },
  ["tls.rotate.activate.result"] = {
    rotationId="uuid", rotationHash="id32", activeGeneration="uint20",
    candidateGeneration="uint20", candidateCertificateSha256="id32",
    candidateSpkiSha256="id32", rotationState="tls_rotation_state",
    rebootRequired="boolean",
  },
  ["tls.rotate.finalize.result"] = {
    rotationId="uuid", rotationHash="id32", activeGeneration="uint20",
    candidateGeneration="uint20", candidateCertificateSha256="id32",
    candidateSpkiSha256="id32", rotationState="tls_rotation_state",
    rebootRequired="boolean",
  },
}

local REGISTRATION_RECORD = {
  recordId="uuid", registrationId="id16", deviceId="id16", fingerprint="id32",
  alias="string64", aliasValidated="true_value", state="registration_state",
  statusGeneration="uint20", credentialGeneration="uint10", boardRevision="uint20",
  policyRevision="uint20", thresholdMm="threshold", updatedAtMs="uint20",
}

local TOMBSTONE = {
  recordId="uuid", registrationId="id16", deviceId="id16", credentialGeneration="uint10",
  tombstoneGeneration="uint20", boardRevision="uint20", revokedAtMs="uint20", reasonCode="string64",
  state="tombstone_state",
}

local RECONCILE_INTENT = {
  operationType="operation_type", operationId="uuid", operationHash="id32",
}

local INTENT_RECEIPT = {
  operationType="operation_type", operationId="uuid", operationHash="id32",
  disposition="receipt_disposition",
}

local function validate_fields(value, fields)
  if type(value) ~= "table" then return false, "not_object" end
  for name, validator_name in pairs(fields) do
    if not validators[validator_name](value[name]) then return false, "invalid_" .. name end
  end
  for name in pairs(value) do
    if fields[name] == nil then return false, "unexpected_" .. tostring(name) end
  end
  return true
end

local function serialized_upper_bound(value, depth)
  if depth > 8 then return 4097 end
  local kind = type(value)
  if kind == "string" then return 2 + (#value * 6) end
  if kind == "number" then return #tostring(value) end
  if kind == "boolean" then return value and 4 or 5 end
  if kind ~= "table" then return 4097 end
  local size = 2
  for key, child in pairs(value) do
    if type(key) == "string" then size = size + 3 + (#key * 6) end
    size = size + serialized_upper_bound(child, depth + 1) + 1
    if size > 4096 then return size end
  end
  return size
end

local function validate_array(value, maximum)
  if type(value) ~= "table" or #value > maximum then return false end
  for key in pairs(value) do
    if type(key) ~= "number" or key ~= math.floor(key) or key < 1 or key > #value then
      return false
    end
  end
  return true
end

local function validate_snapshot(payload)
  if not validate_array(payload.registrations, 8)
      or not validate_array(payload.revocationTombstones, 8) then
    return false, "snapshot_too_many_records"
  end
  if #payload.registrations + #payload.revocationTombstones > 8 then
    return false, "snapshot_too_many_subjects"
  end
  for _, record in ipairs(payload.registrations) do
    local ok, err = validate_fields(record, REGISTRATION_RECORD)
    if not ok then return false, "registration_" .. err end
    local alias_ok, alias_err = alias_policy.validate(record.alias, record.aliasValidated)
    if not alias_ok then return false, "registration_" .. alias_err end
  end
  for _, tombstone in ipairs(payload.revocationTombstones) do
    local ok, err = validate_fields(tombstone, TOMBSTONE)
    if not ok then return false, "tombstone_" .. err end
  end
  return true
end

local function copy_fields(value)
  local result = {}
  for key, item in pairs(value) do result[key] = item end
  return result
end

local function validate_reconcile_array(value, receipt)
  if not validate_array(value, 8) then return false, "too_many_reconcile_intents" end
  local seen = {}
  for _, item in ipairs(value) do
    local ok, err = validate_fields(item, receipt and INTENT_RECEIPT or RECONCILE_INTENT)
    if not ok then return false, "reconcile_" .. err end
    if seen[item.operationId] then return false, "duplicate_reconcile_operation_id" end
    seen[item.operationId] = true
  end
  return true
end

-- Envelope validation shares this schema instead of retaining a second full
-- type/required-field registry in every driver's Lua heap.
function schema.supports(message_type)
  return FIELDS[message_type] ~= nil
end

function schema.validate(message_type, payload, minor, require_base_fields)
  minor = minor or 0
  if minor ~= 0 and minor ~= 1 then return false, "unsupported_lan_minor" end
  local base_fields = FIELDS[message_type]
  if not base_fields then return false, "unknown_payload_schema" end
  if require_base_fields then
    for name in pairs(base_fields) do
      if payload[name] == nil then return false, "missing_payload_field_" .. name end
    end
  end
  local fields = copy_fields(base_fields)
  if message_type == "pairing.claim.result" and payload.lanResume ~= nil then
    fields.lanResume = "pairing_lan_resume"
  end
  local control = type(payload) == "table" and payload.transitionId ~= nil
  if control and message_type == "hello.request" then
    for key, validator in pairs(CONTROL_REQUEST_FIELDS) do
      fields[key] = validator
    end
  elseif control and message_type == "hello.result" then
    for key, validator in pairs(CONTROL_RESULT_FIELDS) do
      fields[key] = validator
    end
  end
  if message_type == "hello.result" and (minor == 1
      or (type(payload) == "table" and payload.selectedProtocol ~= nil)) then
    fields.selectedProtocol = "selected_protocol"
    if minor == 1 or (type(payload.selectedProtocol) == "table"
        and payload.selectedProtocol.minor == 1) then
      fields.receiptEpoch = "uint20"
    end
  end
  if minor == 1 and message_type == "hello.request" then
    fields.receiptEpoch = "uint20"
    fields.acknowledgedReceiptGeneration = "uint20"
    fields.reconcileIntents = "object"
  elseif minor == 1 and message_type == "snapshot" then
    fields.receiptEpoch = "uint20"
    fields.receiptGeneration = "uint20"
    fields.intentReceipts = "object"
  end
  if not fields then return false, "unknown_payload_schema" end
  local ok, err = validate_fields(payload, fields)
  if not ok then return false, err end
  if message_type == "hello.result" then
    local legacy = exact_protocol(payload.supportedProtocol, 0)
    if legacy and payload.selectedProtocol ~= nil then
      return false, "legacy_result_selected_protocol_forbidden"
    end
    if not legacy and payload.selectedProtocol == nil then
      return false, "range_result_selected_protocol_required"
    end
    if minor == 1 and (legacy or payload.selectedProtocol.minor ~= 1) then
      return false, "target_result_selection_invalid"
    end
    if payload.selectedProtocol ~= nil and payload.selectedProtocol.minor == 1
        and payload.receiptEpoch == "0" then
      return false, "selected_target_receipt_epoch_zero"
    end
    if control then
      if payload.controllerEpoch == "0" or payload.controllerGeneration == "0"
          or (minor == 1 and payload.transitionState ~= "ACTIVE_TARGET") then
        return false, "control_result_transition_invalid"
      end
    end
  end
  if minor == 1 and message_type == "hello.request" then
    if payload.receiptEpoch == "0" then return false, "receipt_epoch_zero" end
    local reconcile_ok, reconcile_err = validate_reconcile_array(
      payload.reconcileIntents, false)
    if not reconcile_ok then return false, reconcile_err end
    if control and (payload.acknowledgedReceiptGeneration ~= "0"
        or #payload.reconcileIntents ~= 0) then
      return false, "control_commit_carries_application_reconciliation"
    end
    return true
  end
  if control and message_type == "hello.request"
      and (payload.controllerEpoch == "0"
        or payload.controllerGeneration == "0"
        or payload.credentialGeneration == "0") then
    return false, "control_request_generation_zero"
  end
  if message_type == "ranging.batch" then
    if not validate_array(payload.samples, 8) or #payload.samples == 0 then
      return false, "batch_size_invalid"
    end
    local seen = {}
    for index = 1, #payload.samples do
      local sample = payload.samples[index]
      local valid, reason = validate_fields(sample, FIELDS["ranging.sample"])
      if not valid then return false, reason end
      if seen[sample.recordId] then return false, "batch_duplicate_record" end
      seen[sample.recordId] = true
    end
    return true
  end
  if message_type == "snapshot" then
    local snapshot_ok, snapshot_err = validate_snapshot(payload)
    if not snapshot_ok then return false, snapshot_err end
    if minor == 1 then return validate_reconcile_array(payload.intentReceipts, true) end
    return true
  end
  if message_type == "registration.pending" then
    local alias_ok, alias_err = alias_policy.validate(payload.alias, payload.aliasValidated)
    if not alias_ok then return false, alias_err end
    if serialized_upper_bound(payload.capabilities, 0) > 4096 then
      return false, "capabilities_too_large"
    end
  end
  if message_type == "controller.rotate.prepare" then
    if payload.candidateKeyId == "0" or payload.candidateGeneration == "0" then
      return false, "rotation_candidate_identity_zero"
    end
    if payload.candidateCredentialId == payload.proofCredentialId then
      return false, "rotation_candidate_credential_unchanged"
    end
  end
  if message_type == "owner.recovery.authorize" then
    if payload.windowGeneration == "0" or payload.priorBoardEpoch == "0"
        or payload.priorControllerEpoch == "0" or payload.candidateKeyId == "0"
        or payload.candidateGeneration == "0" then
      return false, "owner_recovery_generation_zero"
    end
  elseif message_type == "owner.recovery.authorize.result" then
    if payload.activeKeyId == "0" or payload.activeGeneration == "0"
        or payload.boardEpoch == "0" or payload.controllerEpoch == "0" then
      return false, "owner_recovery_result_identity_zero"
    end
  elseif message_type == "tls.rotate.stage" then
    if payload.fromGeneration == "0" or payload.candidateGeneration == "0"
        or uint.compare(payload.candidateGeneration,
          payload.fromGeneration) <= 0
        or uint.compare(payload.candidateNotAfterEpochMs,
          payload.candidateNotBeforeEpochMs) <= 0
        or uint.compare(payload.activationNotAfterEpochMs,
          payload.activationNotBeforeEpochMs) <= 0 then
      return false, "tls_rotation_generation_or_time_invalid"
    end
  elseif string.match(message_type, "^tls%.rotate%..+%.result$") then
    if payload.activeGeneration == "0" or payload.candidateGeneration == "0"
        or uint.compare(payload.candidateGeneration,
          payload.activeGeneration) < 0 then
      return false, "tls_rotation_result_generation_invalid"
    end
  end
  local rotation_stage = string.match(
    message_type, "^controller%.rotate%.([a-z]+)%.result$")
  if rotation_stage ~= nil then
    if payload.activeKeyId == "0" or payload.activeGeneration == "0" then
      return false, "rotation_active_identity_zero"
    end
    local expected = {
      prepare = {PREPARED = true, FINALIZED = true},
      prove = {NEW_PROVEN = true},
      commit = {COMMIT_REBOOT_REQUIRED = true},
    }
    if expected[rotation_stage] == nil
        or expected[rotation_stage][payload.rotationState] ~= true then
      return false, "rotation_result_state_invalid"
    end
    local reboot_expected = payload.rotationState == "COMMIT_REBOOT_REQUIRED"
    if payload.rebootRequired ~= reboot_expected then
      return false, "rotation_result_reboot_mismatch"
    end
  end
  return true
end

return schema
