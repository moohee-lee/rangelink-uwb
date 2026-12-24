local board_identity = require "domain.board_identity"
local canonical = require "domain.canonical"
local capsule_proof = require "domain.capsule_proof"
local controller_challenge = require "domain.controller_challenge"
local controller_rotation_domain = require "domain.controller_rotation"
local tls_identity_rotation = require "domain.tls_identity_rotation"
local lan_operation_hash = require "domain.lan_operation_hash"
local lan_version = require "domain.lan_version"
local uint = require "domain.uint"

local schema = {}

schema.VERSION = 5
schema.CAPSULE_FIELD = "uwb_board_state_v5"
schema.INDEX_KEY = "uwb_registry_v5"
schema.ZERO_DIGEST = string.rep("0", 64)

schema.MIGRATION_PHASE = {
  ABSENT = "ABSENT",
  COPIED_UNVERIFIED = "COPIED_UNVERIFIED",
  VALIDATED = "VALIDATED",
  QUARANTINED = "QUARANTINED",
}

schema.INTENT_PHASE = {
  PENDING = "PENDING",
  ATTEMPT_UNCERTAIN = "ATTEMPT_UNCERTAIN",
  RETRY_AUTHORIZED = "RETRY_AUTHORIZED",
  RESULT_CHECKPOINTED = "RESULT_CHECKPOINTED",
  TRANSPORT_CLOSED = "TRANSPORT_CLOSED",
  CONFIRMED = "CONFIRMED",
  CANCELLED = "CANCELLED",
}

local AUTHORIZATION = {
  pending = true, approved = true, rejected = true, expired = true,
  revoked = true, deleted = true,
}
local OPERATIONS = {
  approve = true, reject = true, revoke = true, deleteRegistration = true,
  setThreshold = true,
}
local OPERATION_TYPE = {
  approve = "registration.decision", reject = "registration.decision",
  revoke = "registration.decision", deleteRegistration = "registration.decision",
  setThreshold = "threshold.set",
}
local INDEX_STATE = {ACTIVE = true, QUARANTINED = true, PURGED = true}
local LIFECYCLE_STATE = {ACTIVE = true, STOPPING = true, PURGED = true}
local CREDENTIAL_KIND = {legacy_token = true, proof_key = true}

local function uuid(value)
  return type(value) == "string" and value == string.lower(value)
      and string.match(value,
        "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end

-- Parent device identifiers cross the persistence boundary in both the sealed
-- capsule and the secret-free global index. Keep one exported validator so the
-- SmartThings Device backend cannot accidentally accept a broader spelling
-- than the schema it persists (uppercase UUIDs are intentionally rejected).
function schema.valid_parent_id(value)
  return uuid(value)
end

local digest = canonical.is_digest

local function id(value, length, finals)
  return type(value) == "string" and #value == length
      and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
      and string.find(finals, string.sub(value, -1), 1, true) ~= nil
end

local function uint_string(value, maximum)
  return uint.valid(value, maximum or 20)
end

local function integer(value, minimum, maximum)
  return type(value) == "number" and value == math.floor(value)
      and value >= minimum and value <= maximum
end

local function exact_keys(value, allowed)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if type(key) ~= "string" or allowed[key] ~= true then return false end
  end
  return true
end

local function bounded_map(value, maximum)
  if type(value) ~= "table" then return false end
  local count = 0
  for key in pairs(value) do
    if type(key) ~= "string" then return false end
    count = count + 1
    if count > maximum then return false end
  end
  return true
end

local function map_count(value)
  local count = 0
  for _ in pairs(value) do count = count + 1 end
  return count
end

local function empty_table(value)
  return type(value) == "table" and next(value) == nil
end

local FORBIDDEN_TRANSIENT = {
  socket = true,
  connected = true,
  fresh = true,
  present = true,
  timer = true,
  deadline = true,
  lastemitted = true,
  endpoint = true,
  verifiedendpoint = true,
  candidateendpoint = true,
  address = true,
  port = true,
  distance = true,
  distancemeters = true,
  distancemm = true,
  rangingquality = true,
  quality = true,
  sample = true,
  sampletimems = true,
  samplesequence = true,
  rawbody = true,
  rawenvelope = true,
  wireenvelope = true,
  envelope = true,
  applicationpayload = true,
  sessionnonce = true,
  challengenonce = true,
  nonce = true,
  sessionkey = true,
  lastmessageid = true,
  messageid = true,
}

local function normalized_key(key)
  return string.lower(string.gsub(key, "[^A-Za-z0-9]", ""))
end

local function transient_free(value, active, depth)
  if type(value) ~= "table" then return true end
  if depth > 24 then return nil, "capsule_depth_limit" end
  if active[value] then return nil, "capsule_cycle" end
  active[value] = true
  for key, child in pairs(value) do
    if type(key) == "string" and FORBIDDEN_TRANSIENT[normalized_key(key)] then
      active[value] = nil
      return nil, "forbidden_transient_field"
    end
    local ok, err = transient_free(child, active, depth + 1)
    if not ok then active[value] = nil; return nil, err end
  end
  active[value] = nil
  return true
end

local function validate_identity(value, board_id)
  local allowed = {
    board_id = true, pin_sha256 = true, factory_record_sha256 = true,
    tls_spki_sha256 = true, legacy_forbidden = true,
  }
  if not exact_keys(value, allowed) or value.board_id ~= board_id then return false end
  if value.pin_sha256 ~= nil and not digest(value.pin_sha256) then return false end
  if value.factory_record_sha256 ~= nil and not digest(value.factory_record_sha256) then
    return false
  end
  if value.tls_spki_sha256 ~= nil and not digest(value.tls_spki_sha256) then return false end
  return value.legacy_forbidden == nil or type(value.legacy_forbidden) == "boolean"
end

local function validate_controller(value)
  local allowed = {
    credential_id = true, key_id = true, generation = true, epoch = true,
    credential_kind = true, credential_material = true,
  }
  if not exact_keys(value, allowed) then return false end
  if next(value) == nil then return true end
  return id(value.credential_id, 22, "AQgw")
      and uint_string(value.key_id, 10)
      and uint_string(value.generation, 10)
      and uint_string(value.epoch, 20)
      and CREDENTIAL_KIND[value.credential_kind] == true
      and id(value.credential_material, 43, "AEIMQUYcgkosw048")
end

local CONTROLLER_ROTATION_PHASE = {
  PREPARE_UNCERTAIN = true,
  BOARD_PREPARED = true,
  PROVE_UNCERTAIN = true,
  NEW_PROVEN = true,
  COMMIT_UNCERTAIN = true,
  FINALIZE_PENDING = true,
}

local CONTROLLER_ROTATION_ATTEMPT = {
  PREPARE_UNCERTAIN = "prepare",
  PROVE_UNCERTAIN = "prove",
  COMMIT_UNCERTAIN = "commit",
}

local function validate_controller_rotation(value, board_id)
  if value == nil or value == false then return true end
  if not exact_keys(value, {
      phase = true, rotation_id = true, rotation_hash = true,
      candidate = true, retiring = true, attempt_generation = true,
      attempt_kind = true, message_id = true, request_digest = true,
    }) or CONTROLLER_ROTATION_PHASE[value.phase] ~= true
      or not uuid(value.rotation_id)
      or not id(value.rotation_hash, 43, "AEIMQUYcgkosw048")
      or not validate_controller(value.candidate)
      or not validate_controller(value.retiring)
      or next(value.candidate) == nil or next(value.retiring) == nil
      or value.candidate.credential_kind ~= "proof_key"
      or value.retiring.credential_kind ~= "proof_key"
      or not uint_string(value.attempt_generation, 20)
      or value.attempt_generation == "0" then return false end
  local attempt_kind = CONTROLLER_ROTATION_ATTEMPT[value.phase]
  if attempt_kind ~= nil then
    if value.attempt_kind ~= attempt_kind or not uuid(value.message_id)
        or not digest(value.request_digest) then return false end
  elseif value.attempt_kind ~= false or value.message_id ~= false
      or value.request_digest ~= false then
    return false
  end
  local plan = controller_rotation_domain.plan(
    board_id, value.retiring, value.rotation_id,
    value.candidate.credential_id, value.candidate.key_id,
    value.candidate.generation)
  return type(plan) == "table"
      and plan.rotation_hash == value.rotation_hash
      and canonical.equal(plan.candidate, value.candidate) == true
end

local function validate_tls_rotation(value)
  if value == nil or value == false then return true end
  return tls_identity_rotation.validate(value) ~= nil
end

local function validate_control(value)
  local allowed = {
    inbound_epoch = true, last_inbound_sequence = true, outbound_epoch = true,
    last_reserved_sequence = true, last_board_revision = true,
    last_policy_revision = true, snapshot_generation = true,
    lan_version = true,
  }
  if not exact_keys(value, allowed) then return false end
  for _, key in ipairs({
    "inbound_epoch", "last_inbound_sequence", "outbound_epoch",
    "last_reserved_sequence", "last_board_revision", "last_policy_revision",
    "snapshot_generation",
  }) do
    if not uint_string(value[key], 20) then return false end
  end
  return lan_version.validate(value.lan_version) ~= nil
end

local function validate_record(value, record_id)
  local allowed = {
    record_id = true, registration_id = true, device_id = true, fingerprint = true,
    alias = true, authorization_status = true, status_generation = true,
    credential_generation = true, board_revision = true, policy_revision = true,
    threshold_mm = true, local_authorization_blocked = true,
    capabilities_digest = true,
  }
  if not exact_keys(value, allowed) or value.record_id ~= record_id or not uuid(record_id) then
    return false
  end
  if value.registration_id ~= nil and not id(value.registration_id, 22, "AQgw") then return false end
  if value.device_id ~= nil and not id(value.device_id, 22, "AQgw") then return false end
  if value.fingerprint ~= nil and not id(value.fingerprint, 43, "AEIMQUYcgkosw048") then
    return false
  end
  if value.alias ~= nil and (type(value.alias) ~= "string" or #value.alias > 192) then return false end
  if not AUTHORIZATION[value.authorization_status] then return false end
  if not uint_string(value.status_generation, 20)
      or not uint_string(value.credential_generation, 10)
      or not uint_string(value.board_revision, 20)
      or not uint_string(value.policy_revision, 20) then
    return false
  end
  if value.threshold_mm ~= nil and not integer(value.threshold_mm, 100, 30000) then return false end
  if value.local_authorization_blocked ~= nil
      and type(value.local_authorization_blocked) ~= "boolean" then return false end
  return value.capabilities_digest == nil or digest(value.capabilities_digest)
end

local function validate_arguments(operation, value)
  if type(value) ~= "table" then return false end
  if operation == "setThreshold" then
    return exact_keys(value, {threshold_mm = true})
        and integer(value.threshold_mm, 100, 30000)
  end
  return next(value) == nil
end

local INTENT_PROOF_TYPE = {
  [schema.INTENT_PHASE.ATTEMPT_UNCERTAIN] = {
    [capsule_proof.TYPE.ATTEMPT] = true,
    [capsule_proof.TYPE.RETRY_ATTEMPT] = true,
  },
  [schema.INTENT_PHASE.RETRY_AUTHORIZED] = {
    [capsule_proof.TYPE.RECEIPT] = true,
  },
  [schema.INTENT_PHASE.RESULT_CHECKPOINTED] = {
    [capsule_proof.TYPE.RESULT] = true,
  },
  [schema.INTENT_PHASE.TRANSPORT_CLOSED] = {
    [capsule_proof.TYPE.TRANSPORT_CLOSED] = true,
  },
  [schema.INTENT_PHASE.CONFIRMED] = {
    [capsule_proof.TYPE.CONFIRMATION] = true,
    [capsule_proof.TYPE.RESULT_CONFIRMATION] = true,
    [capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION] = true,
  },
  [schema.INTENT_PHASE.CANCELLED] = {[capsule_proof.TYPE.CANCELLATION] = true},
}

local function validate_intent(value, intent_id)
  local allowed = {
    intent_id = true, record_id = true, operation = true, arguments = true,
    arguments_digest = true, recovery_phase = true, created_order = true,
    proof = true, operation_type = true, operation_hash = true,
  }
  if not exact_keys(value, allowed) or value.intent_id ~= intent_id or not uuid(intent_id)
      or not uuid(value.record_id) or not OPERATIONS[value.operation]
      or not validate_arguments(value.operation, value.arguments)
      or not digest(value.arguments_digest)
      or not schema.INTENT_PHASE[value.recovery_phase]
      or not uint_string(value.created_order, 20) then
    return false
  end
  local calculated = capsule_proof.arguments_digest(
    value.operation, value.arguments)
  if calculated ~= value.arguments_digest then return false end
  if (value.operation_type == nil) ~= (value.operation_hash == nil)
      or (value.operation_type ~= nil
        and (value.operation_type ~= OPERATION_TYPE[value.operation]
          or not id(value.operation_hash, 43, "AEIMQUYcgkosw048"))) then
    return false
  end
  if value.recovery_phase == schema.INTENT_PHASE.PENDING then
    return value.proof == nil
  end
  local allowed_types = INTENT_PROOF_TYPE[value.recovery_phase]
  local stable = capsule_proof.validate(value.proof)
  if stable == nil or not allowed_types
      or allowed_types[stable.proof_type] ~= true then return false end
  local typed_recovery = stable.proof_type == capsule_proof.TYPE.RECEIPT
      or stable.proof_type == capsule_proof.TYPE.CANCELLATION
      or stable.proof_type == capsule_proof.TYPE.RETRY_ATTEMPT
      or stable.proof_type == capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION
  return stable.intent_id == value.intent_id
      and stable.record_id == value.record_id
      and stable.operation == value.operation
      and stable.arguments_digest == value.arguments_digest
      and (not typed_recovery
        or (value.operation_type ~= nil
          and stable.operation_type == value.operation_type
          and stable.operation_hash == value.operation_hash))
end

local function validate_tombstone(value, record_id)
  local allowed = {
    record_id = true, operation = true, intent_id = true,
    acknowledged_revision = true, board_state = true, board_revision = true,
    tombstone_generation = true, credential_generation = true,
    revoked_at_ms = true, reason_code = true,
  }
  if not exact_keys(value, allowed) or value.record_id ~= record_id or not uuid(record_id)
      or (value.operation ~= "revoke" and value.operation ~= "deleteRegistration") then
    return false
  end
  if value.intent_id ~= nil and not uuid(value.intent_id) then return false end
  for _, key in ipairs({
    "acknowledged_revision", "board_revision", "tombstone_generation",
    "credential_generation", "revoked_at_ms",
  }) do
    if value[key] ~= nil and not uint_string(value[key], 20) then return false end
  end
  if value.board_state ~= nil and value.board_state ~= "revoked"
      and value.board_state ~= "deleted" then return false end
  if value.operation == "revoke" and value.board_state == "deleted" then return false end
  if value.operation == "deleteRegistration" and value.board_state == "revoked" then
    return false
  end
  return value.reason_code == nil
      or (type(value.reason_code) == "string" and #value.reason_code <= 64)
end

local function validate_migration(value)
  local allowed = {
    phase = true, source_schema = true, source_digest = true,
    projection_digest = true, reason_code = true,
    authentication_proof = true, snapshot_proof = true,
    validation_proof = true,
  }
  if not exact_keys(value, allowed) or not schema.MIGRATION_PHASE[value.phase] then
    return false
  end
  if value.source_schema ~= nil and value.source_schema ~= 2
      and value.source_schema ~= 3 and value.source_schema ~= 4 then return false end
  if value.source_digest ~= nil and not digest(value.source_digest) then return false end
  if value.projection_digest ~= nil and not digest(value.projection_digest) then
    return false
  end
  if value.authentication_proof ~= nil
      and not capsule_proof.validate(
        value.authentication_proof, capsule_proof.TYPE.AUTHENTICATION) then
    return false
  end
  if value.snapshot_proof ~= nil
      and not capsule_proof.validate(
        value.snapshot_proof, capsule_proof.TYPE.SNAPSHOT) then return false end
  if value.validation_proof ~= nil
      and not capsule_proof.validate(
        value.validation_proof, capsule_proof.TYPE.MIGRATION) then return false end
  if value.phase == schema.MIGRATION_PHASE.ABSENT then
    return exact_keys(value, {phase = true})
  end
  if value.phase == schema.MIGRATION_PHASE.COPIED_UNVERIFIED then
    return value.source_schema ~= nil and value.source_digest ~= nil
        and value.projection_digest ~= nil and value.reason_code == nil
        and value.authentication_proof == nil and value.snapshot_proof == nil
        and value.validation_proof == nil
  end
  if value.phase == schema.MIGRATION_PHASE.VALIDATED then
    return value.source_schema ~= nil and value.source_digest ~= nil
        and value.projection_digest ~= nil and value.reason_code == nil
        and value.authentication_proof ~= nil and value.snapshot_proof ~= nil
        and value.validation_proof ~= nil
  end
  return value.reason_code ~= nil
      and string.match(value.reason_code, "^[a-z0-9_]+$") ~= nil
      and value.authentication_proof == nil and value.snapshot_proof == nil
      and value.validation_proof == nil
end

local function validate_snapshot_authority(value)
  if value == nil then return true end
  if not exact_keys(value, {
    authentication_proof = true,
    snapshot_proof = true,
  }) then return false end
  local authentication = capsule_proof.validate(
    value.authentication_proof, capsule_proof.TYPE.AUTHENTICATION)
  local snapshot = capsule_proof.validate(
    value.snapshot_proof, capsule_proof.TYPE.SNAPSHOT)
  return authentication ~= nil and snapshot ~= nil
      and snapshot.previous_proof_digest == authentication.proof_digest
      and snapshot.authentication_proof_digest == authentication.proof_digest
      and snapshot.authentication_generation == authentication.authentication_generation
      and capsule_proof.same_anchor(authentication, snapshot)
end

local function validate_control_authority(value)
  return value == nil or capsule_proof.validate(
    value, capsule_proof.TYPE.LAN_CONTROL) ~= nil
end

local function validate_lifecycle(value)
  return exact_keys(value, {generation = true, state = true})
      and uint_string(value.generation, 20) and LIFECYCLE_STATE[value.state] == true
end

local function validate_rollback(value)
  return exact_keys(value, {
    minimum_reader_schema = true, behavior_floor = true,
  }) and value.minimum_reader_schema == schema.VERSION
      and uint_string(value.behavior_floor, 20)
end

function schema.validate_body(body, board_id)
  local stable, snapshot_err = canonical.snapshot(body)
  if not stable then return nil, snapshot_err end
  body = stable
  local transient_projection = canonical.snapshot(body)
  local durable_application_journal = type(transient_projection.control) == "table"
      and type(transient_projection.control.lan_version) == "table"
      and transient_projection.control.lan_version.application_journal or nil
  local durable_result_journal = type(transient_projection.control) == "table"
      and type(transient_projection.control.lan_version) == "table"
      and transient_projection.control.lan_version.application_result_journal
        or nil
  if type(durable_application_journal) == "table" then
    -- This one object is an intentional crash-recovery transport image, not a
    -- live socket/session cache. Its exact nonce/message ID/body are required
    -- for byte-identical retry and are separately bounded and hashed by
    -- lan_version.validate. No other capsule path receives this exemption.
    transient_projection.control.lan_version.application_journal = false
  end
  if type(durable_result_journal) == "table" then
    -- This is the non-secret exact hello-result identity/hash required to
    -- resume between the inbound-floor commit and adjacent snapshot commit.
    -- It is schema-validated and may not escape this single durable journal.
    transient_projection.control.lan_version.application_result_journal = false
  end
  local durable_rotation = transient_projection.controller_rotation
  if type(durable_rotation) == "table" then
    -- This separately schema-validated object is an intentional credential
    -- transaction journal. Its bounded attempt message ID is an ambiguity
    -- witness, not a live session/socket capability, and its candidate secret
    -- must survive a restart between prepare and final authenticated snapshot.
    transient_projection.controller_rotation = false
  end
  local durable_tls_rotation = transient_projection.tls_rotation
  if type(durable_tls_rotation) == "table" then
    -- The exact request contains only public certificate bytes and a private
    -- key ciphertext sealed to this board. It is retained solely to make an
    -- ambiguous write byte-identically retryable; the decrypted key never
    -- enters Edge state.
    transient_projection.tls_rotation = false
  end
  local ok, transient_err = transient_free(transient_projection, {}, 0)
  if not ok then return nil, transient_err end
  local allowed = {
    identity = true, controller = true, control = true, records = true,
    intents = true, tombstones = true, migration = true, lifecycle = true,
    rollback = true, snapshot_authority = true, control_authority = true,
    controller_rotation = true,
    tls_rotation = true,
  }
  if not exact_keys(body, allowed) or not validate_identity(body.identity, board_id)
      or not validate_controller(body.controller) or not validate_control(body.control)
      or not bounded_map(body.records, 8) or not bounded_map(body.intents, 8)
      or not bounded_map(body.tombstones, 8) or not validate_migration(body.migration)
      or not validate_lifecycle(body.lifecycle) or not validate_rollback(body.rollback)
      or not validate_snapshot_authority(body.snapshot_authority)
      or not validate_control_authority(body.control_authority)
      or not validate_controller_rotation(body.controller_rotation, board_id)
      or not validate_tls_rotation(body.tls_rotation) then
    return nil, "invalid_capsule_body"
  end
  if map_count(body.records) + map_count(body.tombstones) > 8 then
    return nil, "capsule_subject_limit"
  end
  for record_id, record in pairs(body.records) do
    if body.tombstones[record_id] ~= nil then
      return nil, "record_tombstone_overlap"
    end
    if not validate_record(record, record_id) then return nil, "invalid_capsule_record" end
  end
  local live_intents = {}
  for intent_id, intent in pairs(body.intents) do
    if not validate_intent(intent, intent_id) then return nil, "invalid_capsule_intent" end
    if body.records[intent.record_id] == nil
        and body.tombstones[intent.record_id] == nil then
      return nil, "intent_subject_absent"
    end
    local tombstone = body.tombstones[intent.record_id]
    if tombstone ~= nil then
      if type(tombstone) ~= "table" then
        return nil, "invalid_capsule_tombstone"
      end
      local deleted = tombstone.operation == "deleteRegistration"
          or tombstone.board_state == "deleted"
      if (deleted and intent.operation ~= "deleteRegistration")
          or (not deleted and intent.operation ~= "revoke"
            and intent.operation ~= "deleteRegistration") then
        return nil, "intent_tombstone_operation_invalid"
      end
    else
      local record = body.records[intent.record_id]
      local status = record.authorization_status
      if intent.recovery_phase ~= schema.INTENT_PHASE.CONFIRMED
          and intent.recovery_phase ~= schema.INTENT_PHASE.CANCELLED then
        if intent.operation == "setThreshold" and status ~= "approved" then
          return nil, "threshold_intent_requires_approved_record"
        end
        if intent.operation == "approve"
            and status ~= "pending" and status ~= "approved" then
          return nil, "intent_record_status_invalid"
        end
        if intent.operation == "reject"
            and status ~= "pending" and status ~= "rejected" then
          return nil, "intent_record_status_invalid"
        end
        if intent.operation == "revoke" and status == "deleted" then
          return nil, "intent_record_status_invalid"
        end
      end
    end
    if intent.recovery_phase ~= schema.INTENT_PHASE.CONFIRMED
        and intent.recovery_phase ~= schema.INTENT_PHASE.CANCELLED then
      if live_intents[intent.record_id] then
        return nil, "multiple_live_intents_for_record"
      end
      live_intents[intent.record_id] = intent_id
    end
  end
  if not lan_version.validate(
      body.control.lan_version, next(live_intents) ~= nil) then
    return nil, "lan_version_intent_invariant"
  end
  for record_id, tombstone in pairs(body.tombstones) do
    if not validate_tombstone(tombstone, record_id) then
      return nil, "invalid_capsule_tombstone"
    end
  end
  if body.lifecycle.state == "PURGED" then
    if not exact_keys(body.identity, {board_id = true, legacy_forbidden = true})
        or body.identity.board_id ~= board_id
        or body.identity.legacy_forbidden ~= true
        or not empty_table(body.controller) or not empty_table(body.records)
        or not empty_table(body.intents) or not empty_table(body.tombstones)
        or body.controller_rotation ~= false
        or body.tls_rotation ~= nil and body.tls_rotation ~= false
        or body.snapshot_authority ~= nil or body.control_authority ~= nil then
      return nil, "purged_body_not_scrubbed"
    end
    local scrubbed_lan = canonical.equal(
      body.control.lan_version, lan_version.new())
    if not scrubbed_lan then
      return nil, "purged_body_retains_lan_journal"
    end
    if not exact_keys(body.migration, {phase = true, reason_code = true})
        or body.migration.phase ~= schema.MIGRATION_PHASE.QUARANTINED
        or body.migration.reason_code ~= "purged" then
      return nil, "purged_body_retains_migration_authority"
    end
  elseif body.migration.phase == schema.MIGRATION_PHASE.VALIDATED then
    if body.migration.authentication_proof == nil
        or body.migration.snapshot_proof == nil
        or body.migration.validation_proof == nil then
      return nil, "validated_migration_proof_missing"
    end
  end
  return true
end

function schema.new_body(board_id)
  assert(board_identity.valid(board_id), "valid board identity required")
  return {
    identity = {board_id = board_id, legacy_forbidden = false},
    controller = {},
    control = {
      inbound_epoch = "0", last_inbound_sequence = "0", outbound_epoch = "0",
      last_reserved_sequence = "0", last_board_revision = "0",
      last_policy_revision = "0", snapshot_generation = "0",
      lan_version = lan_version.new(),
    },
    records = {}, intents = {}, tombstones = {},
    migration = {phase = schema.MIGRATION_PHASE.ABSENT},
    lifecycle = {generation = "0", state = "ACTIVE"},
    rollback = {minimum_reader_schema = schema.VERSION, behavior_floor = "0"},
    controller_rotation = false,
    tls_rotation = false,
  }
end

function schema.new_intent(
    intent_id, record_id, operation, arguments, created_order,
    operation_type, operation_hash)
  local stable_arguments, snapshot_err = canonical.snapshot(arguments)
  if not stable_arguments then return nil, snapshot_err end
  if not uuid(intent_id) or not uuid(record_id) or not OPERATIONS[operation]
      or not validate_arguments(operation, stable_arguments)
      or not uint_string(created_order, 20) then
    return nil, "invalid_capsule_intent"
  end
  local arguments_digest, digest_err = capsule_proof.arguments_digest(
    operation, stable_arguments)
  if not arguments_digest then return nil, digest_err end
  local intent = {
    intent_id = intent_id,
    record_id = record_id,
    operation = operation,
    arguments = stable_arguments,
    arguments_digest = arguments_digest,
    recovery_phase = schema.INTENT_PHASE.PENDING,
    created_order = created_order,
    operation_type = operation_type,
    operation_hash = operation_hash,
  }
  if not validate_intent(intent, intent_id) then
    return nil, "invalid_capsule_intent_operation_hash"
  end
  return intent
end

function schema.bind_operation_hash(intent, operation_type, operation_hash)
  local stable, snapshot_err = canonical.snapshot(intent)
  if not stable then return nil, snapshot_err end
  if type(stable) ~= "table"
      or stable.recovery_phase ~= schema.INTENT_PHASE.PENDING
      or stable.operation_type ~= nil or stable.operation_hash ~= nil
      or operation_type ~= OPERATION_TYPE[stable.operation]
      or not id(operation_hash, 43, "AEIMQUYcgkosw048") then
    return nil, "intent_operation_hash_binding_invalid"
  end
  stable.operation_type = operation_type
  stable.operation_hash = operation_hash
  if not validate_intent(stable, stable.intent_id) then
    return nil, "intent_operation_hash_binding_invalid"
  end
  return stable
end

function schema.snapshot_projection_digest(body)
  local stable, snapshot_err = canonical.snapshot(body)
  if not stable then return nil, snapshot_err end
  if type(stable) ~= "table" then return nil, "invalid_capsule_body" end
  stable.snapshot_authority = nil
  stable.control_authority = nil
  if type(stable.migration) == "table" then
    stable.migration.authentication_proof = nil
    stable.migration.snapshot_proof = nil
    stable.migration.validation_proof = nil
  end
  if type(stable.intents) == "table" then
    for _, intent in pairs(stable.intents) do
      if type(intent) == "table" then intent.proof = nil end
    end
  end
  return canonical.digest(stable)
end

schema.snapshot_projection_digest = canonical.memoize(schema.snapshot_projection_digest)

local function decimal_decrement(value)
  if type(value) ~= "string" or value == "0"
      or string.match(value, "^%d+$") == nil then return nil end
  local digits = {}
  for index = 1, #value do digits[index] = string.byte(value, index) - 48 end
  local index = #digits
  while index >= 1 and digits[index] == 0 do digits[index] = 9; index = index - 1 end
  if index < 1 then return nil end
  digits[index] = digits[index] - 1
  local first = 1
  while first < #digits and digits[first] == 0 do first = first + 1 end
  local output = {}
  for position = first, #digits do
    output[#output + 1] = string.char(digits[position] + 48)
  end
  return table.concat(output)
end

-- A copied legacy capsule must reserve exactly one authenticated application
-- hello before its first validation snapshot.  The reservation is local
-- transport state, so reconstruct the pre-reservation projection exactly; two
-- reservations, a split floor, or any unrelated mutation still changes the
-- migration digest and fails closed.
function schema.copied_migration_projection_digest(body)
  local copy, snapshot_err = canonical.snapshot(body)
  if not copy then return nil, snapshot_err end
  if type(copy.migration) ~= "table" then return nil, "invalid_capsule_body" end
  copy.migration.projection_digest = nil
  local lan = type(copy.control) == "table" and copy.control.lan_version or nil
  local journal = type(lan) == "table" and lan.application_journal or nil
  if copy.migration.phase == schema.MIGRATION_PHASE.COPIED_UNVERIFIED
      and type(journal) == "table" then
    local prior_floor = decimal_decrement(journal.sequence)
    local prior_transition = decimal_decrement(journal.transition_generation)
    if prior_floor == nil or prior_transition == nil
        or copy.control.last_reserved_sequence ~= journal.sequence
        or lan.transition_generation ~= journal.transition_generation
        or lan.application_result_journal ~= false then
      return nil, "migration_hello_reservation_invalid"
    end
    copy.control.last_reserved_sequence = prior_floor
    lan.transition_generation = prior_transition
    lan.application_journal = false
  end
  return canonical.digest(copy)
end

function schema.validate_intent(value)
  local stable, snapshot_err = canonical.snapshot(value)
  if not stable then return nil, snapshot_err end
  if type(stable) ~= "table" then return nil, "invalid_capsule_intent" end
  if not validate_intent(stable, stable.intent_id) then
    return nil, "invalid_capsule_intent"
  end
  return true
end

function schema.stopping_body(previous)
  local stable, snapshot_err = canonical.snapshot(previous)
  if not stable then return nil, snapshot_err end
  if type(stable) ~= "table" then return nil, "invalid_capsule_body" end
  local board_id = type(stable.identity) == "table" and stable.identity.board_id
  if not board_identity.valid(board_id) then return nil, "invalid_capsule_body" end
  local valid, body_err = schema.validate_body(stable, board_id)
  if not valid then return nil, body_err end
  if stable.lifecycle.state ~= "ACTIVE" then
    return nil, "stopping_requires_active"
  end
  stable.lifecycle = {
    generation = uint.increment(stable.lifecycle.generation),
    state = "STOPPING",
  }
  return stable
end

function schema.purged_body(previous)
  local stable, snapshot_err = canonical.snapshot(previous)
  if not stable then return nil, snapshot_err end
  if type(stable) ~= "table" then return nil, "invalid_capsule_body" end
  local board_id = type(stable.identity) == "table" and stable.identity.board_id
  if not board_identity.valid(board_id) then return nil, "invalid_capsule_body" end
  local valid, body_err = schema.validate_body(stable, board_id)
  if not valid then return nil, body_err end
  if stable.lifecycle.state ~= "STOPPING" then
    return nil, "purge_requires_stopping"
  end
  stable.identity = {
    board_id = stable.identity.board_id,
    legacy_forbidden = true,
  }
  stable.controller = {}
  stable.controller_rotation = false
  stable.records = {}
  stable.intents = {}
  stable.tombstones = {}
  stable.control.lan_version = lan_version.new()
  stable.snapshot_authority = nil
  stable.control_authority = nil
  stable.migration = {
    phase = schema.MIGRATION_PHASE.QUARANTINED,
    reason_code = "purged",
  }
  stable.lifecycle = {
    generation = uint.increment(stable.lifecycle.generation),
    state = "PURGED",
  }
  local purged, purged_err = schema.validate_body(
    stable, stable.identity.board_id)
  if not purged then return nil, purged_err end
  return stable
end

local function digest_without_field(value, field)
  local copy, clone_err = canonical.snapshot(value)
  if not copy then return nil, clone_err end
  copy[field] = nil
  return canonical.digest(copy)
end

function schema.seal_capsule(unsigned)
  local stable, snapshot_err = canonical.snapshot(unsigned)
  if not stable then return nil, snapshot_err end
  unsigned = stable
  local allowed = {
    schema_version = true, board_id = true, parent_id = true, generation = true,
    predecessor_digest = true, body = true,
  }
  if not exact_keys(unsigned, allowed) or unsigned.schema_version ~= schema.VERSION
      or not board_identity.valid(unsigned.board_id)
      or not schema.valid_parent_id(unsigned.parent_id)
      or not uint_string(unsigned.generation, 20) or not digest(unsigned.predecessor_digest) then
    return nil, "invalid_capsule_envelope"
  end
  local valid, body_err = schema.validate_body(unsigned.body, unsigned.board_id)
  if not valid then return nil, body_err end
  if unsigned.generation == "0" and unsigned.predecessor_digest ~= schema.ZERO_DIGEST then
    return nil, "invalid_genesis_predecessor"
  end
  if unsigned.generation == "0" and unsigned.body.lifecycle.state == "PURGED" then
    return nil, "purged_genesis_forbidden"
  end
  if unsigned.generation == "0" then
    if unsigned.body.lifecycle.state ~= "ACTIVE"
        or unsigned.body.migration.phase == schema.MIGRATION_PHASE.VALIDATED
        or unsigned.body.snapshot_authority ~= nil
        or unsigned.body.control_authority ~= nil then
      return nil, "invalid_genesis_authority"
    end
    for _, intent in pairs(unsigned.body.intents) do
      if intent.recovery_phase ~= schema.INTENT_PHASE.PENDING then
        return nil, "invalid_genesis_authority"
      end
    end
  end
  local calculated, digest_err = canonical.digest(unsigned)
  if not calculated then return nil, digest_err end
  unsigned.digest = calculated
  return unsigned
end

function schema.validate_capsule(capsule, expected_board_id, expected_parent_id)
  local stable, snapshot_err = canonical.snapshot(capsule)
  if not stable then return nil, snapshot_err end
  capsule = stable
  local allowed = {
    schema_version = true, board_id = true, parent_id = true, generation = true,
    predecessor_digest = true, body = true, digest = true,
  }
  if not exact_keys(capsule, allowed) or capsule.schema_version ~= schema.VERSION
      or not board_identity.valid(capsule.board_id)
      or not schema.valid_parent_id(capsule.parent_id)
      or not uint_string(capsule.generation, 20) or not digest(capsule.predecessor_digest)
      or not digest(capsule.digest) then return nil, "invalid_capsule_envelope" end
  if expected_board_id and capsule.board_id ~= expected_board_id then
    return nil, "capsule_board_mismatch"
  end
  if expected_parent_id and capsule.parent_id ~= expected_parent_id then
    return nil, "capsule_parent_mismatch"
  end
  local valid, body_err = schema.validate_body(capsule.body, capsule.board_id)
  if not valid then return nil, body_err end
  if capsule.generation == "0" and capsule.predecessor_digest ~= schema.ZERO_DIGEST then
    return nil, "invalid_genesis_predecessor"
  end
  if capsule.generation == "0" and capsule.body.lifecycle.state == "PURGED" then
    return nil, "purged_genesis_forbidden"
  end
  if capsule.generation == "0" then
    if capsule.body.lifecycle.state ~= "ACTIVE"
        or capsule.body.migration.phase == schema.MIGRATION_PHASE.VALIDATED
        or capsule.body.snapshot_authority ~= nil
        or capsule.body.control_authority ~= nil then
      return nil, "invalid_genesis_authority"
    end
    for _, intent in pairs(capsule.body.intents) do
      if intent.recovery_phase ~= schema.INTENT_PHASE.PENDING then
        return nil, "invalid_genesis_authority"
      end
    end
  end
  local calculated, digest_err = digest_without_field(capsule, "digest")
  if not calculated then return nil, digest_err end
  if calculated ~= capsule.digest then return nil, "capsule_digest_mismatch" end
  return true
end

local function equal_value(left, right)
  return canonical.equal(left, right) == true
end

-- Structural comparisons share the same bounded, complete-input cache as
-- capsule validation. This does not cache a proof validator or a storage read.
equal_value = canonical.memoize(equal_value)

local function validate_new_proof(
    validator, value, expected_type, anchor, intent, previous)
  local ok, validated, validate_err = pcall(
    capsule_proof.validate_new, validator, value, expected_type,
    anchor, intent, previous)
  if not ok or not validated then return nil, validate_err or "proof_invalid" end
  return validated
end

local function not_decreased(previous, candidate)
  return uint.compare(candidate, previous) >= 0
end

local function epoch_sequence_not_decreased(
    previous_epoch, previous_sequence, candidate_epoch, candidate_sequence)
  local epoch_order = uint.compare(candidate_epoch, previous_epoch)
  return epoch_order > 0
      or (epoch_order == 0
        and uint.compare(candidate_sequence, previous_sequence) >= 0)
end

local function identity_transition(previous, candidate)
  return equal_value(previous, candidate)
end

local function controller_proof_conversion(previous, candidate, board_id)
  if previous.credential_kind ~= "legacy_token"
      or candidate.credential_kind ~= "proof_key"
      or previous.credential_id ~= candidate.credential_id
      or previous.key_id ~= candidate.key_id
      or previous.generation ~= candidate.generation
      or previous.epoch ~= candidate.epoch then
    return false
  end
  local token = lan_operation_hash.base64url_decode(
    previous.credential_material, 32)
  local board = lan_operation_hash.base64url_decode(board_id, 16)
  local credential = lan_operation_hash.base64url_decode(
    previous.credential_id, 16)
  if not token or not board or not credential then return false end
  local proof_key = controller_challenge.derive_proof_key(
    token, board, credential)
  if not proof_key then return false end
  return candidate.credential_material ==
    lan_operation_hash.base64url_encode(proof_key)
end

function schema.harden_controller_credential(value, board_id)
  local controller, snapshot_err = canonical.snapshot(value)
  if not controller or not validate_controller(controller)
      or not id(board_id, 22, "AQgw") or next(controller) == nil then
    return nil, snapshot_err or "controller_credential_hardening_invalid"
  end
  if controller.credential_kind == "proof_key" then return controller end
  local token = lan_operation_hash.base64url_decode(
    controller.credential_material, 32)
  local board = lan_operation_hash.base64url_decode(board_id, 16)
  local credential = lan_operation_hash.base64url_decode(
    controller.credential_id, 16)
  if not token or not board or not credential then
    return nil, "controller_credential_hardening_invalid"
  end
  local proof_key, proof_err = controller_challenge.derive_proof_key(
    token, board, credential)
  if not proof_key then return nil, proof_err end
  controller.credential_kind = "proof_key"
  controller.credential_material =
    lan_operation_hash.base64url_encode(proof_key)
  return validate_controller(controller) and controller
      or nil, "controller_credential_hardening_invalid"
end

local function controller_transition(previous, candidate, board_id)
  local previous_empty = next(previous) == nil
  local candidate_empty = next(candidate) == nil
  if previous_empty then return true end
  if candidate_empty then return false end
  local generation_order = uint.compare(candidate.generation, previous.generation)
  if generation_order < 0 then return false end
  if generation_order == 0 then
    return equal_value(previous, candidate)
      or controller_proof_conversion(previous, candidate, board_id)
  end
  -- A generation change is admitted only by the explicit controller_rotation
  -- transaction below. A normal authenticated snapshot may update records and
  -- replay floors but cannot silently replace controller authority.
  return false
end

local CONTROLLER_ROTATION_NEXT = {
  PREPARE_UNCERTAIN = {PREPARE_UNCERTAIN = true, BOARD_PREPARED = true},
  BOARD_PREPARED = {PROVE_UNCERTAIN = true},
  PROVE_UNCERTAIN = {PROVE_UNCERTAIN = true, NEW_PROVEN = true},
  NEW_PROVEN = {COMMIT_UNCERTAIN = true},
  COMMIT_UNCERTAIN = {
    COMMIT_UNCERTAIN = true, FINALIZE_PENDING = true,
  },
  FINALIZE_PENDING = {},
}

local function attempt_refresh(previous, candidate)
  return previous.phase == candidate.phase
      and CONTROLLER_ROTATION_ATTEMPT[previous.phase] ~= nil
      and candidate.attempt_generation ==
        uint.increment(previous.attempt_generation)
      and previous.rotation_id == candidate.rotation_id
      and previous.rotation_hash == candidate.rotation_hash
      and equal_value(previous.candidate, candidate.candidate)
      and equal_value(previous.retiring, candidate.retiring)
end

local function controller_rotation_transition(
    previous_body, candidate_body, board_id)
  local previous = previous_body.controller_rotation or false
  local candidate = candidate_body.controller_rotation or false
  if equal_value(previous, candidate) then return false, false end
  if candidate ~= false
      and not validate_controller_rotation(candidate, board_id) then
    return nil, nil, "controller_rotation_invalid"
  end
  if previous == false then
    if candidate == false or candidate.phase ~= "PREPARE_UNCERTAIN"
        or not equal_value(candidate.retiring, previous_body.controller)
        or not equal_value(candidate_body.controller,
          previous_body.controller) then
      return nil, nil, "controller_rotation_begin_invalid"
    end
    return true, false
  end
  if candidate == false then
    if previous.phase ~= "FINALIZE_PENDING"
        or not equal_value(previous.candidate, candidate_body.controller) then
      return nil, nil, "controller_rotation_finalize_invalid"
    end
    return true, false
  end
  if not (CONTROLLER_ROTATION_NEXT[previous.phase] or {})[candidate.phase]
      and not attempt_refresh(previous, candidate) then
    return nil, nil, "controller_rotation_phase_invalid"
  end
  local same_plan = previous.rotation_id == candidate.rotation_id
      and previous.rotation_hash == candidate.rotation_hash
      and equal_value(previous.candidate, candidate.candidate)
      and equal_value(previous.retiring, candidate.retiring)
      and uint.compare(candidate.attempt_generation,
        previous.attempt_generation) >= 0
  if not same_plan then
    return nil, nil, "controller_rotation_plan_changed"
  end
  local promotes = previous.phase == "COMMIT_UNCERTAIN"
      and candidate.phase == "FINALIZE_PENDING"
  if promotes then
    if not equal_value(previous_body.controller, previous.retiring)
        or not equal_value(candidate_body.controller, candidate.candidate) then
      return nil, nil, "controller_rotation_promotion_invalid"
    end
  elseif not equal_value(previous_body.controller,
      candidate_body.controller) then
    return nil, nil, "controller_rotation_controller_changed_early"
  end
  return true, promotes
end

local function controller_rotation_body_isolated(previous, candidate, promotes)
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  local rotation = candidate.controller_rotation
  if type(rotation) == "table"
      and CONTROLLER_ROTATION_ATTEMPT[rotation.phase] ~= nil
      and candidate.control.last_reserved_sequence ==
        uint.increment(previous.control.last_reserved_sequence) then
    right.control.last_reserved_sequence = left.control.last_reserved_sequence
  end
  right.controller_rotation = left.controller_rotation
  if promotes then right.controller = left.controller end
  return equal_value(left, right)
end

local function identity_pin_promoted(previous, candidate, tls_rotation)
  if type(tls_rotation) ~= "table"
      or candidate.pin_sha256 ~= tls_rotation.candidate.certificate_sha256
      or candidate.tls_spki_sha256 ~= tls_rotation.candidate.spki_sha256 then
    return false
  end
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right.pin_sha256 = left.pin_sha256
  right.tls_spki_sha256 = left.tls_spki_sha256
  return equal_value(left, right)
end

local function tls_rotation_transition(previous_body, candidate_body)
  local previous = previous_body.tls_rotation or false
  local candidate = candidate_body.tls_rotation or false
  if equal_value(previous, candidate) then return false, false end
  if previous == false then
    if candidate == false or candidate.phase ~= "StagedNew"
        or candidate.retiring.certificate_sha256 ~=
          previous_body.identity.pin_sha256
        or (previous_body.identity.tls_spki_sha256 ~= nil
          and candidate.retiring.spki_sha256 ~=
            previous_body.identity.tls_spki_sha256)
        or not equal_value(previous_body.identity,
          candidate_body.identity) then
      return nil, nil, "tls_identity_rotation_begin_invalid"
    end
    return true, false
  end
  if candidate == false then
    local aborted = (previous.phase == "StagedNew"
        or previous.phase == "ProbeNew")
      and equal_value(previous_body.identity, candidate_body.identity)
    local finalized = previous.phase == "Finalized"
      and identity_pin_promoted(
        previous_body.identity, candidate_body.identity, previous)
    if not aborted and not finalized then
      return nil, nil, "tls_identity_rotation_finish_invalid"
    end
    return true, finalized
  end
  local changed, promoted, transition_err =
    tls_identity_rotation.transition(previous, candidate)
  if changed == nil then return nil, nil, transition_err end
  if promoted then
    if not identity_pin_promoted(
        previous_body.identity, candidate_body.identity, candidate) then
      return nil, nil, "tls_identity_rotation_pin_promotion_invalid"
    end
  elseif not equal_value(previous_body.identity, candidate_body.identity) then
    return nil, nil, "tls_identity_rotation_identity_changed_early"
  end
  return changed, promoted
end

local function tls_rotation_body_isolated(previous, candidate, promotes)
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right.tls_rotation = left.tls_rotation
  if promotes then right.identity = left.identity end
  -- Opening or replacing a TLS rotation attempt atomically reserves exactly
  -- one outbound sequence in the same capsule successor.  Snapshot-driven
  -- phase changes and terminal cleanup leave the control floor unchanged.
  if not equal_value(left.control, right.control) then
    local expected_sequence = uint.increment(
      left.control.last_reserved_sequence)
    if right.control.last_reserved_sequence ~= expected_sequence then
      return false
    end
    right.control.last_reserved_sequence =
      left.control.last_reserved_sequence
  end
  return equal_value(left, right)
end

local function controller_credential_hardening_body_transition(
    previous, candidate, board_id)
  if equal_value(previous.controller, candidate.controller) then return false end
  local expected = schema.harden_controller_credential(
    previous.controller, board_id)
  if not expected or not equal_value(expected, candidate.controller) then
    return false
  end
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right.controller = left.controller
  return equal_value(left, right)
end

local function application_hello_successor(previous, candidate)
  local produced
  if previous.application_journal == false then
    produced = lan_version.reserve_application_hello(
      previous, candidate.application_journal, false)
  else
    produced = lan_version.refresh_application_hello(
      previous, candidate.application_journal, false)
  end
  return produced ~= nil and equal_value(produced, candidate)
end

-- These pure classifiers retain no authority or storage handles.
application_hello_successor = canonical.memoize(application_hello_successor)

local function lan_state_transition(previous, candidate, candidate_inbound_epoch)
  if equal_value(previous, candidate) then return true end
  local left = lan_version.validate(previous)
  local right = lan_version.validate(candidate)
  if not left or not right then return false end
  local established = lan_version.establish_compatibility(left)
  local established_initialized = established and
    lan_version.initialize_controller_identity(
      established, right.controller_epoch) or nil
  if established_initialized and equal_value(
      established_initialized, right) then return true end
  if right.transition_generation ~= uint.increment(
      left.transition_generation) then return false end
  local transitions = {
    function()
      return lan_version.initialize_controller_identity(
        left, right.controller_epoch)
    end,
    function()
      return lan_version.reserve_application_hello(
        left, right.application_journal, false)
    end,
    function()
      return lan_version.refresh_application_hello(
        left, right.application_journal, false)
    end,
    function()
      return lan_version.record_application_hello_result(
        left, right.application_result_journal, false)
    end,
    function() return lan_version.clear_application_hello(left, false) end,
    function() return lan_version.establish_compatibility(left) end,
    function()
      return lan_version.reserve_upgrade_transition(
        left, false, right.transition_descriptor)
    end,
    function() return lan_version.request_legacy_fallback(left) end,
    function() return lan_version.finish_legacy_fallback_attempt(left) end,
    function() return lan_version.confirm_legacy_fallback(left, false) end,
    function()
      return lan_version.prepare_target(
        left, right.receipt_epoch, candidate_inbound_epoch,
        right.transition_descriptor)
    end,
    function() return lan_version.reserve_target_commit(left) end,
    function()
      return lan_version.commit_target(
        left, right.receipt_epoch, right.transition_descriptor)
    end,
    function()
      return lan_version.advance_receipt_ack(
        left, right.receipt_epoch,
        right.acknowledged_receipt_generation)
    end,
    function()
      return lan_version.apply_receipt_snapshot(
        left, right.receipt_epoch,
        right.acknowledged_receipt_generation)
    end,
  }
  for _, transition in ipairs(transitions) do
    local ok, produced = pcall(transition)
    if ok and produced and equal_value(produced, right) then return true end
  end
  return false
end

lan_state_transition = canonical.memoize(lan_state_transition)

local function control_transition(previous, candidate)
  return epoch_sequence_not_decreased(
      previous.inbound_epoch, previous.last_inbound_sequence,
      candidate.inbound_epoch, candidate.last_inbound_sequence)
    and epoch_sequence_not_decreased(
      previous.outbound_epoch, previous.last_reserved_sequence,
      candidate.outbound_epoch, candidate.last_reserved_sequence)
    and not_decreased(previous.last_board_revision,
      candidate.last_board_revision)
    and not_decreased(previous.last_policy_revision,
      candidate.last_policy_revision)
    and not_decreased(previous.snapshot_generation,
      candidate.snapshot_generation)
    and lan_state_transition(previous.lan_version, candidate.lan_version,
      candidate.inbound_epoch)
end

local MIGRATION_TRANSITION = {
  ABSENT = {ABSENT = true, COPIED_UNVERIFIED = true, QUARANTINED = true},
  COPIED_UNVERIFIED = {
    COPIED_UNVERIFIED = true, VALIDATED = true, QUARANTINED = true,
  },
  VALIDATED = {VALIDATED = true, QUARANTINED = true},
  QUARANTINED = {QUARANTINED = true},
}

local function migration_transition(previous, candidate, entering_purged)
  if entering_purged then
    return exact_keys(candidate, {phase = true, reason_code = true})
        and candidate.phase == schema.MIGRATION_PHASE.QUARANTINED
        and candidate.reason_code == "purged"
  end
  if not (MIGRATION_TRANSITION[previous.phase] or {})[candidate.phase] then
    return false
  end
  for _, key in ipairs({"source_schema", "source_digest", "projection_digest"}) do
    if previous[key] ~= nil and candidate[key] ~= previous[key] then return false end
  end
  if previous.reason_code ~= nil and candidate.reason_code ~= previous.reason_code then
    return false
  end
  if previous.phase == candidate.phase then return equal_value(previous, candidate) end
  return true
end

local function migration_validation_transition(
    anchor, previous, candidate, proof_validator, candidate_body)
  if previous.phase ~= schema.MIGRATION_PHASE.COPIED_UNVERIFIED
      or candidate.phase ~= schema.MIGRATION_PHASE.VALIDATED then return true end
  local authentication, authentication_err = validate_new_proof(
    proof_validator, candidate.authentication_proof,
    capsule_proof.TYPE.AUTHENTICATION, anchor, nil, nil)
  if not authentication then
    return nil, authentication_err or "migration_authentication_proof_invalid"
  end
  local snapshot, snapshot_err = validate_new_proof(
    proof_validator, candidate.snapshot_proof,
    capsule_proof.TYPE.SNAPSHOT, anchor, nil, authentication)
  if not snapshot then
    return nil, snapshot_err or "migration_snapshot_proof_invalid"
  end
  local validation, validation_err = validate_new_proof(
    proof_validator, candidate.validation_proof,
    capsule_proof.TYPE.MIGRATION, anchor, nil, snapshot)
  local expected_projection_digest =
    schema.copied_migration_projection_digest(anchor.body)
  local expected_snapshot_digest = schema.snapshot_projection_digest(candidate_body)
  local controller = anchor.body.controller
  if not validation then
    return nil, validation_err or "migration_validation_proof_invalid"
  end
  if next(controller) == nil
      or authentication.controller_generation ~= controller.generation
      or authentication.board_epoch ~= controller.epoch then
    return nil, "migration_controller_binding_invalid"
  end
  if not capsule_proof.matches_anchor(authentication, anchor)
      or not capsule_proof.matches_anchor(snapshot, anchor)
      or not capsule_proof.matches_anchor(validation, anchor) then
    return nil, "migration_anchor_binding_invalid"
  end
  if snapshot.previous_proof_digest ~= authentication.proof_digest
      or snapshot.authentication_proof_digest ~= authentication.proof_digest
      or snapshot.authentication_generation ~= authentication.authentication_generation
      or validation.previous_proof_digest ~= snapshot.proof_digest
      or validation.authentication_proof_digest ~= authentication.proof_digest
      or validation.authentication_generation ~= authentication.authentication_generation
      or validation.snapshot_proof_digest ~= snapshot.proof_digest
      or validation.snapshot_generation ~= snapshot.snapshot_generation then
    return nil, "migration_proof_chain_invalid"
  end
  if validation.source_schema ~= candidate.source_schema
      or validation.source_digest ~= candidate.source_digest
      or validation.projection_digest ~= candidate.projection_digest
      or candidate.projection_digest ~= expected_projection_digest then
    return nil, "migration_source_binding_invalid"
  end
  if snapshot.snapshot_payload_digest ~= expected_snapshot_digest then
    return nil, "migration_snapshot_projection_invalid"
  end
  return true
end

local function snapshot_authority_transition(
    anchor, previous, candidate, proof_validator)
  if equal_value(previous.snapshot_authority, candidate.snapshot_authority) then
    return false
  end
  if candidate.snapshot_authority == nil then
    return nil, "snapshot_authority_removed"
  end
  local authentication = validate_new_proof(
    proof_validator, candidate.snapshot_authority.authentication_proof,
    capsule_proof.TYPE.AUTHENTICATION, anchor, nil, nil)
  if not authentication then return nil, "snapshot_authentication_proof_invalid" end
  local snapshot = validate_new_proof(
    proof_validator, candidate.snapshot_authority.snapshot_proof,
    capsule_proof.TYPE.SNAPSHOT, anchor, nil, authentication)
  if not snapshot then return nil, "snapshot_proof_invalid" end
  local projection_digest = schema.snapshot_projection_digest(candidate)
  if not projection_digest or snapshot.snapshot_payload_digest ~= projection_digest
      or snapshot.snapshot_generation ~= candidate.control.snapshot_generation
      or snapshot.board_revision ~= candidate.control.last_board_revision
      or snapshot.policy_revision ~= candidate.control.last_policy_revision then
    return nil, "snapshot_projection_mismatch"
  end
  local expected_controller_generation = "0"
  local expected_board_epoch = candidate.control.inbound_epoch
  if next(candidate.controller) ~= nil then
    expected_controller_generation = candidate.controller.generation
    expected_board_epoch = candidate.controller.epoch
  end
  if authentication.controller_generation ~= expected_controller_generation
      or authentication.board_epoch ~= expected_board_epoch then
    return nil, "snapshot_controller_binding_mismatch"
  end
  if uint.compare(snapshot.snapshot_generation,
      previous.control.snapshot_generation) <= 0 then
    return nil, "snapshot_generation_not_advanced"
  end
  if previous.snapshot_authority ~= nil then
    local previous_authentication = previous.snapshot_authority.authentication_proof
    if uint.compare(authentication.authentication_generation,
        previous_authentication.authentication_generation) <= 0 then
      return nil, "authentication_generation_not_advanced"
    end
  end
  return true
end

local function migration_authorizes_control(previous, candidate)
  if previous.migration.phase ~= schema.MIGRATION_PHASE.COPIED_UNVERIFIED
      or candidate.migration.phase ~= schema.MIGRATION_PHASE.VALIDATED then
    return false
  end
  local snapshot = candidate.migration.snapshot_proof
  local inbound_floor_preserved = previous.control.last_inbound_sequence ==
      candidate.control.last_inbound_sequence
  local first_snapshot_floor = candidate.control.inbound_epoch ==
        previous.control.inbound_epoch
      and candidate.control.last_inbound_sequence == uint.increment(
        uint.increment(previous.control.last_inbound_sequence))
  local completed_compatibility = lan_version.establish_compatibility(
    previous.control.lan_version)
  local initialized_previous = lan_version.initialize_controller_identity(
    previous.control.lan_version,
    candidate.control.lan_version.controller_epoch)
  local initialized_compatibility = completed_compatibility and
    lan_version.initialize_controller_identity(
      completed_compatibility,
      candidate.control.lan_version.controller_epoch) or nil
  local lan_completion_exact = equal_value(
    previous.control.lan_version, candidate.control.lan_version)
      or (completed_compatibility ~= nil and equal_value(
        completed_compatibility, candidate.control.lan_version))
      or (initialized_previous ~= nil and equal_value(
        initialized_previous, candidate.control.lan_version))
      or (initialized_compatibility ~= nil and equal_value(
        initialized_compatibility, candidate.control.lan_version))
  return equal_value(previous.controller, candidate.controller)
      and equal_value(previous.records, candidate.records)
      and equal_value(previous.tombstones, candidate.tombstones)
      and previous.control.inbound_epoch == candidate.control.inbound_epoch
      and (inbound_floor_preserved or first_snapshot_floor)
      and previous.control.outbound_epoch == candidate.control.outbound_epoch
      and previous.control.last_reserved_sequence ==
        candidate.control.last_reserved_sequence
      and lan_completion_exact
      and snapshot.snapshot_generation == candidate.control.snapshot_generation
      and snapshot.board_revision == candidate.control.last_board_revision
      and snapshot.policy_revision == candidate.control.last_policy_revision
end

local function lifecycle_transition(previous, candidate)
  if previous.state == candidate.state then
    return previous.generation == candidate.generation
  end
  local allowed = (previous.state == "ACTIVE" and candidate.state == "STOPPING")
      or (previous.state == "STOPPING" and candidate.state == "PURGED")
  return allowed and candidate.generation == uint.increment(previous.generation)
end

local function equal_except(previous, candidate, field)
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right[field] = left[field]
  return equal_value(left, right)
end

local function local_lan_reservation_body_transition(previous, candidate)
  if equal_value(previous.control.lan_version,
      candidate.control.lan_version) then return false end
  local left_lan = previous.control.lan_version
  local right_lan = candidate.control.lan_version
  -- Application hello reservation advances the durable outbound replay floor
  -- in the same capsule transition. It is admitted only by the stricter
  -- application_hello_body_transition below, never by this LAN-only escape.
  if application_hello_successor(left_lan, right_lan) then return false end
  local local_reservations = {
    function() return lan_version.request_legacy_fallback(left_lan) end,
    function() return lan_version.finish_legacy_fallback_attempt(left_lan) end,
    function() return lan_version.reserve_target_commit(left_lan) end,
  }
  local permitted = false
  for _, transition in ipairs(local_reservations) do
    local ok, produced = pcall(transition)
    if ok and produced and equal_value(produced, right_lan) then
      permitted = true
      break
    end
  end
  if not permitted then return false end
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right.control.lan_version = left.control.lan_version
  return equal_value(left, right)
end

local function application_hello_body_transition(previous, candidate)
  local left_control = previous.control
  local right_control = candidate.control
  local right_journal = right_control.lan_version.application_journal
  local next_sequence = uint.increment(left_control.last_reserved_sequence)
  if right_journal == false
      or right_control.outbound_epoch ~= left_control.outbound_epoch
      or right_control.last_reserved_sequence ~= next_sequence
      or right_journal.sequence ~= next_sequence
      or not application_hello_successor(
        left_control.lan_version, right_control.lan_version) then
    return false
  end
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right.control.lan_version = left.control.lan_version
  right.control.last_reserved_sequence = left.control.last_reserved_sequence
  return equal_value(left, right)
end


local function lan_controller_initialization(previous, candidate)
  local expected = lan_version.initialize_controller_identity(
    previous.control.lan_version,
    candidate.control.lan_version.controller_epoch)
  if not expected
      or not equal_value(expected, candidate.control.lan_version) then
    return false
  end
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right.control.lan_version = left.control.lan_version
  return equal_value(left, right)
end

local function lan_upgrade_reservation(previous, candidate)
  local expected = lan_version.reserve_upgrade_transition(
    previous.control.lan_version, false,
    candidate.control.lan_version.transition_descriptor)
  if not expected
      or not equal_value(expected, candidate.control.lan_version) then
    return false
  end
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right.control.lan_version = left.control.lan_version
  return equal_value(left, right)
end

local function lan_result_floor_body_transition(previous, candidate)
  local left_lan = previous.control.lan_version
  local right_lan = candidate.control.lan_version
  if left_lan.application_result_journal ~= false
      or right_lan.application_result_journal == false
      or previous.control.inbound_epoch ~= candidate.control.inbound_epoch
      or candidate.control.last_inbound_sequence ~=
        right_lan.application_result_journal.sequence
      or candidate.control.last_inbound_sequence ~=
        uint.increment(previous.control.last_inbound_sequence) then
    return false
  end
  local produced = lan_version.record_application_hello_result(
    left_lan, right_lan.application_result_journal, false)
  if not produced or not equal_value(produced, right_lan) then return false end
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right.control.lan_version = left.control.lan_version
  right.control.last_inbound_sequence = left.control.last_inbound_sequence
  return equal_value(left, right)
end

local function authenticated_lan_control_body_transition(
    anchor, previous, candidate, proof_validator)
  local left_lan = previous.control.lan_version
  local right_lan = candidate.control.lan_version
  local prepared = lan_version.prepare_target(
    left_lan, right_lan.receipt_epoch,
    candidate.control.inbound_epoch, right_lan.transition_descriptor)
  local committed = lan_version.commit_target(
    left_lan, right_lan.receipt_epoch, right_lan.transition_descriptor)
  if not ((prepared and equal_value(prepared, right_lan))
      or (committed and equal_value(committed, right_lan))) then
    return false
  end
  local authority = validate_new_proof(
    proof_validator, candidate.control_authority,
    capsule_proof.TYPE.LAN_CONTROL, anchor, nil, nil)
  local descriptor = right_lan.transition_descriptor
  if not authority or type(descriptor) ~= "table"
      or authority.request_digest == authority.result_digest
      or authority.transition_id ~= descriptor.transition_id
      or authority.transition_hash ~= descriptor.transition_hash
      or authority.controller_epoch ~= descriptor.controller_epoch
      or authority.controller_generation ~= descriptor.controller_generation
      or authority.receipt_epoch ~= right_lan.receipt_epoch
      or authority.target_minor ~= descriptor.target_minor
      or authority.transition_state ~= right_lan.transition_state then
    return false
  end
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right.control.lan_version = left.control.lan_version
  right.control_authority = left.control_authority
  return equal_value(left, right)
end

local RECORD_STATUS_TRANSITION = {
  pending = {
    pending = true, approved = true, rejected = true, expired = true,
    revoked = true, deleted = true,
  },
  approved = {approved = true, expired = true, revoked = true, deleted = true},
  rejected = {rejected = true, deleted = true},
  expired = {expired = true, deleted = true},
  revoked = {revoked = true, deleted = true},
  deleted = {deleted = true},
}

local function optional_uint_not_decreased(previous, candidate)
  if previous == nil then return true end
  return candidate ~= nil and not_decreased(previous, candidate)
end

local function record_transition(previous, candidate)
  for _, key in ipairs({"record_id", "registration_id", "device_id", "fingerprint"}) do
    if previous[key] ~= candidate[key] then return false end
  end
  if not (RECORD_STATUS_TRANSITION[previous.authorization_status] or {})[
      candidate.authorization_status] then return false end
  for _, key in ipairs({
    "status_generation", "credential_generation", "board_revision",
    "policy_revision",
  }) do
    if not not_decreased(previous[key], candidate[key]) then return false end
  end
  if previous.local_authorization_blocked == true
      and candidate.local_authorization_blocked ~= true then return false end
  return true
end

local function tombstone_transition(previous, candidate)
  if candidate == nil then return false end
  if previous.record_id ~= candidate.record_id then return false end
  if previous.operation == "deleteRegistration"
      and candidate.operation ~= "deleteRegistration" then return false end
  if previous.operation == "revoke" and candidate.operation ~= "revoke"
      and candidate.operation ~= "deleteRegistration" then return false end
  if previous.operation == candidate.operation
      and previous.intent_id ~= nil and candidate.intent_id ~= previous.intent_id then
    return false
  end
  if previous.operation == "revoke" and candidate.operation == "deleteRegistration"
      and candidate.intent_id == nil then
    return false
  end
  if previous.board_state == "deleted" and candidate.board_state ~= "deleted" then
    return false
  end
  for _, key in ipairs({
    "acknowledged_revision", "board_revision", "tombstone_generation",
    "credential_generation", "revoked_at_ms",
  }) do
    if not optional_uint_not_decreased(previous[key], candidate[key]) then
      return false
    end
  end
  if previous.reason_code ~= nil and candidate.reason_code ~= previous.reason_code then
    return false
  end
  return true
end

local INTENT_NEXT_PHASE = {
  PENDING = {ATTEMPT_UNCERTAIN = true},
  ATTEMPT_UNCERTAIN = {
    CANCELLED = true,
    RETRY_AUTHORIZED = true,
    RESULT_CHECKPOINTED = true,
    CONFIRMED = true,
  },
  RETRY_AUTHORIZED = {ATTEMPT_UNCERTAIN = true},
  RESULT_CHECKPOINTED = {TRANSPORT_CLOSED = true, CONFIRMED = true},
  TRANSPORT_CLOSED = {CONFIRMED = true},
}

local function intent_core_equal(previous, candidate)
  return previous.intent_id == candidate.intent_id
      and previous.record_id == candidate.record_id
      and previous.operation == candidate.operation
      and previous.arguments_digest == candidate.arguments_digest
      and previous.created_order == candidate.created_order
      and previous.operation_type == candidate.operation_type
      and previous.operation_hash == candidate.operation_hash
      and equal_value(previous.arguments, candidate.arguments)
end

local function proof_snapshot_authority_matches(
    anchor, candidate_proof, proof_validator, require_snapshot_predecessor)
  local authority = anchor.body.snapshot_authority
  if type(authority) ~= "table" then return false end
  local authentication = validate_new_proof(
    proof_validator, authority.authentication_proof,
    capsule_proof.TYPE.AUTHENTICATION, nil, nil, nil)
  if not authentication then return false end
  local snapshot = validate_new_proof(
    proof_validator, authority.snapshot_proof,
    capsule_proof.TYPE.SNAPSHOT, nil, nil, authentication)
  return snapshot ~= nil
      and capsule_proof.same_anchor(authentication, snapshot)
      and snapshot.previous_proof_digest == authentication.proof_digest
      and candidate_proof.authentication_proof_digest ==
        authentication.proof_digest
      and candidate_proof.snapshot_proof_digest == snapshot.proof_digest
      and candidate_proof.authentication_generation ==
        authentication.authentication_generation
      and candidate_proof.snapshot_generation == snapshot.snapshot_generation
      and (not require_snapshot_predecessor
        or candidate_proof.previous_proof_digest == snapshot.proof_digest)
end

local function proof_transition(previous, candidate, anchor, proof_validator)
  local candidate_proof = capsule_proof.validate(candidate.proof)
  local allowed_types = INTENT_PROOF_TYPE[candidate.recovery_phase]
  if not candidate_proof or not allowed_types
      or allowed_types[candidate_proof.proof_type] ~= true then return false end
  local issued = validate_new_proof(
    proof_validator, candidate.proof,
    candidate_proof.proof_type, anchor, candidate,
    previous.proof)
  if not issued then return false end
  if not capsule_proof.matches_anchor(candidate.proof, anchor) then return false end
  if candidate.operation == "setThreshold" then
    local expected = candidate.arguments.threshold_mm
    if candidate.recovery_phase == schema.INTENT_PHASE.RESULT_CHECKPOINTED
        and candidate.proof.threshold_mm ~= expected then return false end
    if candidate.recovery_phase == schema.INTENT_PHASE.CONFIRMED
        and candidate.proof.observed_threshold_mm ~= expected then return false end
  end
  if previous.proof == nil then
    return candidate.recovery_phase == schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
        and candidate_proof.proof_type == capsule_proof.TYPE.ATTEMPT
        and candidate.proof.previous_proof_digest ==
          candidate.proof.snapshot_proof_digest
        and proof_snapshot_authority_matches(
          anchor, candidate.proof, proof_validator, true)
  end
  if candidate.proof.previous_proof_digest ~= previous.proof.proof_digest then
    return false
  end
  local previous_proof = capsule_proof.validate(previous.proof)
  if not previous_proof then return false end
  local typed_recovery = candidate_proof.proof_type == capsule_proof.TYPE.RECEIPT
      or candidate_proof.proof_type == capsule_proof.TYPE.CANCELLATION
      or candidate_proof.proof_type == capsule_proof.TYPE.RETRY_ATTEMPT
      or candidate_proof.proof_type ==
        capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION
  if typed_recovery and (candidate.operation_type == nil
      or candidate.proof.operation_type ~= candidate.operation_type
      or candidate.proof.operation_hash ~= candidate.operation_hash) then
    return false
  end
  if candidate.recovery_phase == schema.INTENT_PHASE.RETRY_AUTHORIZED
      or candidate.recovery_phase == schema.INTENT_PHASE.CANCELLED then
    local cancelled = candidate.recovery_phase == schema.INTENT_PHASE.CANCELLED
    return previous.recovery_phase == schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
        and candidate_proof.proof_type == (cancelled and capsule_proof.TYPE.CANCELLATION
          or capsule_proof.TYPE.RECEIPT)
        and candidate.proof.disposition == (cancelled and "cancelled" or "notApplied")
        and (not cancelled or ((candidate.operation == "revoke" or candidate.operation == "setThreshold"
          or candidate.operation == "deleteRegistration")
          and type(anchor.body.records[candidate.record_id]) == "table"
          and anchor.body.records[candidate.record_id].authorization_status == "approved"))
        and candidate.proof.attempt_proof_digest == previous.proof.proof_digest
        and candidate.proof.attempt_generation == previous.proof.attempt_generation
        and candidate.proof.application_request_digest ==
          previous.proof.request_digest
        and candidate.proof.previous_snapshot_generation ==
          previous.proof.snapshot_generation
        and uint.compare(candidate.proof.authentication_generation,
          previous.proof.authentication_generation) > 0
        and uint.compare(candidate.proof.snapshot_generation,
          previous.proof.snapshot_generation) > 0
        and candidate.proof.uncertain_authentication_proof_digest ==
          previous.proof.authentication_proof_digest
        and candidate.proof.uncertain_session_binding_digest ==
          previous.proof.session_binding_digest
        and candidate.proof.uncertain_session_binding_digest ~=
          candidate.proof.recovery_session_binding_digest
        and candidate.proof.pre_mutation_subject_digest == canonical.digest(
          anchor.body.records[candidate.record_id]
            or anchor.body.tombstones[candidate.record_id])
  end
  if previous.recovery_phase == schema.INTENT_PHASE.RETRY_AUTHORIZED
      and candidate.recovery_phase == schema.INTENT_PHASE.ATTEMPT_UNCERTAIN then
    return candidate_proof.proof_type == capsule_proof.TYPE.RETRY_ATTEMPT
        and previous_proof.proof_type == capsule_proof.TYPE.RECEIPT
        and candidate.proof.receipt_proof_digest == previous.proof.proof_digest
        and candidate.proof.authentication_proof_digest ==
          previous.proof.recovery_authentication_proof_digest
        and candidate.proof.snapshot_proof_digest ==
          previous.proof.snapshot_proof_digest
        and candidate.proof.authentication_generation ==
          previous.proof.authentication_generation
        and candidate.proof.snapshot_generation ==
          previous.proof.snapshot_generation
        and candidate.proof.session_binding_digest ==
          previous.proof.recovery_session_binding_digest
        and candidate.proof.receipt_epoch == previous.proof.receipt_epoch
        and candidate.proof.receipt_generation == previous.proof.receipt_generation
        and candidate.proof.attempt_generation == uint.increment(
          previous.proof.attempt_generation)
        and candidate.proof.request_digest ~=
          previous.proof.application_request_digest
        and proof_snapshot_authority_matches(
          anchor, candidate.proof, proof_validator, false)
  end
  if candidate.recovery_phase == schema.INTENT_PHASE.RESULT_CHECKPOINTED then
    return candidate.proof.attempt_proof_digest == previous.proof.proof_digest
        and candidate.proof.authentication_proof_digest ==
          previous.proof.authentication_proof_digest
        and candidate.proof.authentication_generation ==
          previous.proof.authentication_generation
        and candidate.proof.snapshot_generation ==
          previous.proof.snapshot_generation
        and candidate.proof.attempt_generation ==
          previous.proof.attempt_generation
        and candidate.proof.request_digest == previous.proof.request_digest
  end
  if candidate.recovery_phase == schema.INTENT_PHASE.TRANSPORT_CLOSED then
    return candidate.proof.result_proof_digest == previous.proof.proof_digest
        and candidate.proof.attempt_proof_digest ==
          previous.proof.attempt_proof_digest
        and candidate.proof.authentication_proof_digest ==
          previous.proof.authentication_proof_digest
        and candidate.proof.authentication_generation ==
          previous.proof.authentication_generation
        and candidate.proof.snapshot_generation ==
          previous.proof.snapshot_generation
        and candidate.proof.result_state == previous.proof.result_state
        and candidate.proof.board_revision == previous.proof.board_revision
        and candidate.proof.policy_revision == previous.proof.policy_revision
        and candidate.proof.status_generation == previous.proof.status_generation
        and candidate.proof.credential_generation ==
          previous.proof.credential_generation
        and candidate.proof.threshold_mm == previous.proof.threshold_mm
        and candidate.proof.close_generation ==
          previous.proof.attempt_generation
        and candidate.proof.request_digest == previous.proof.request_digest
  end
  if candidate.recovery_phase == schema.INTENT_PHASE.CONFIRMED
      and previous.recovery_phase == schema.INTENT_PHASE.ATTEMPT_UNCERTAIN then
    return candidate_proof.proof_type ==
          capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION
        and candidate.proof.disposition == "applied"
        and candidate.proof.attempt_proof_digest == previous.proof.proof_digest
        and candidate.proof.attempt_generation == previous.proof.attempt_generation
        and candidate.proof.application_request_digest ==
          previous.proof.request_digest
        and candidate.proof.previous_snapshot_generation ==
          previous.proof.snapshot_generation
        and uint.compare(candidate.proof.authentication_generation,
          previous.proof.authentication_generation) > 0
        and uint.compare(candidate.proof.snapshot_generation,
          previous.proof.snapshot_generation) > 0
        and candidate.proof.uncertain_authentication_proof_digest ==
          previous.proof.authentication_proof_digest
        and candidate.proof.uncertain_session_binding_digest ==
          previous.proof.session_binding_digest
        and candidate.proof.uncertain_session_binding_digest ~=
          candidate.proof.recovery_session_binding_digest
        and candidate.proof.pre_mutation_subject_digest == canonical.digest(
          anchor.body.records[candidate.record_id]
            or anchor.body.tombstones[candidate.record_id])
  end
  if candidate.recovery_phase == schema.INTENT_PHASE.CONFIRMED then
    local direct = previous.recovery_phase == schema.INTENT_PHASE.RESULT_CHECKPOINTED
    local chain_exact = (direct and candidate_proof.proof_type == capsule_proof.TYPE.RESULT_CONFIRMATION
          and candidate.operation == "deleteRegistration"
          and candidate.proof.result_payload_digest == previous.proof.result_payload_digest
        or not direct and candidate_proof.proof_type == capsule_proof.TYPE.CONFIRMATION
          and candidate.proof.transport_close_proof_digest == previous.proof.proof_digest)
        and candidate.proof.result_proof_digest ==
          (direct and previous.proof.proof_digest or previous.proof.result_proof_digest)
        and candidate.proof.attempt_proof_digest ==
          previous.proof.attempt_proof_digest
        and candidate.proof.previous_snapshot_generation ==
          previous.proof.snapshot_generation
        and uint.compare(candidate.proof.snapshot_generation,
          previous.proof.snapshot_generation) > 0
        and candidate.proof.observed_result_state == previous.proof.result_state
        and not_decreased(previous.proof.authentication_generation,
          candidate.proof.authentication_generation)
        and candidate.proof.authentication_generation ~=
          previous.proof.authentication_generation
        and not_decreased(previous.proof.board_revision,
          candidate.proof.confirmed_board_revision)
        and not_decreased(previous.proof.policy_revision,
          candidate.proof.confirmed_policy_revision)
        and not_decreased(previous.proof.status_generation,
          candidate.proof.observed_status_generation)
        and candidate.proof.observed_threshold_mm == previous.proof.threshold_mm
    if previous.proof.credential_generation ~= nil then
      chain_exact = chain_exact
          and candidate.proof.observed_credential_generation ~= nil
          and not_decreased(previous.proof.credential_generation,
            candidate.proof.observed_credential_generation)
    end
    return chain_exact
  end
  return false
end

local function records_and_tombstones_transition(previous, candidate, fresh_snapshot)
  for record_id, previous_record in pairs(previous.records) do
    local candidate_record = candidate.records[record_id]
    if candidate_record ~= nil then
      if not record_transition(previous_record, candidate_record) then return false end
    elseif candidate.tombstones[record_id] == nil then
      return false
    end
  end
  for record_id in pairs(candidate.records) do
    if previous.tombstones[record_id] ~= nil then return false end
  end
  for record_id, previous_tombstone in pairs(previous.tombstones) do
    local current = candidate.tombstones[record_id]
    if current then
      if not tombstone_transition(previous_tombstone, current) then return false end
    else
      -- validate_tombstone already requires deleteRegistration for deleted.
      if not fresh_snapshot or previous_tombstone.board_state ~= "deleted"
          or uint.compare(candidate.control.last_board_revision, previous.control.last_board_revision) <= 0 then
        return false
      end
      for _, body in ipairs({previous, candidate}) do
        for _, intent in pairs(body.intents) do
          if intent.record_id == record_id and intent.recovery_phase ~= "CONFIRMED"
              and intent.recovery_phase ~= "CANCELLED" then return false end
        end
      end
    end
  end
  return true
end

local function confirmation_subject_matches(intent, body)
  local confirmation = intent.proof
  local proof_type = type(confirmation) == "table" and confirmation.proof_type
  local authority = body.snapshot_authority
  local authentication_digest = confirmation.authentication_proof_digest
  if proof_type == capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION then
    authentication_digest = confirmation.recovery_authentication_proof_digest
  end
  if type(authority) ~= "table"
      or authority.authentication_proof.proof_digest ~=
        authentication_digest
      or authority.snapshot_proof.proof_digest ~=
        confirmation.snapshot_proof_digest
      or authority.snapshot_proof.board_revision ~=
        confirmation.confirmed_board_revision
      or authority.snapshot_proof.policy_revision ~=
        confirmation.confirmed_policy_revision then
    return false
  end
  local operation = intent.operation
  local subject = body.records[intent.record_id]
      or body.tombstones[intent.record_id]
  if proof_type == capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION
      and confirmation.observed_subject_digest ~= canonical.digest(subject) then
    return false
  end
  if operation == "revoke" or operation == "deleteRegistration" then
    local tombstone = body.tombstones[intent.record_id]
    local expected_state = operation == "revoke" and "revoked" or "deleted"
    return type(tombstone) == "table"
        and tombstone.operation == operation
        and tombstone.intent_id == intent.intent_id
        and tombstone.board_state == expected_state
        and tombstone.tombstone_generation ==
          confirmation.observed_status_generation
        and tombstone.credential_generation ==
          confirmation.observed_credential_generation
        and not_decreased(tombstone.board_revision,
          confirmation.confirmed_board_revision)
        and tombstone.acknowledged_revision == tombstone.board_revision
  end
  local record = body.records[intent.record_id]
  if type(record) ~= "table"
      or record.status_generation ~= confirmation.observed_status_generation
      or not not_decreased(record.board_revision,
        confirmation.confirmed_board_revision)
      or not not_decreased(record.policy_revision,
        confirmation.confirmed_policy_revision) then
    return false
  end
  if operation == "setThreshold" then
    return record.authorization_status == "approved"
        and record.threshold_mm == intent.arguments.threshold_mm
        and record.threshold_mm == confirmation.observed_threshold_mm
  end
  return record.authorization_status == capsule_proof.EXPECTED_RESULT[operation]
      and record.credential_generation ==
        confirmation.observed_credential_generation
end

local function receipt_retry_snapshot_matches(intent, body)
  local evidence = intent.proof
  if type(evidence) ~= "table" then return false end
  local authentication_digest
  if evidence.proof_type == capsule_proof.TYPE.RECEIPT
      or evidence.proof_type == capsule_proof.TYPE.CANCELLATION then
    authentication_digest = evidence.recovery_authentication_proof_digest
    local subject = body.records[intent.record_id]
        or body.tombstones[intent.record_id]
    if evidence.pre_mutation_subject_digest ~= canonical.digest(subject) then
      return false
    end
  elseif evidence.proof_type == capsule_proof.TYPE.RETRY_ATTEMPT then
    authentication_digest = evidence.authentication_proof_digest
  else
    return false
  end
  local authority = body.snapshot_authority
  return type(authority) == "table"
      and authority.authentication_proof.proof_digest == authentication_digest
      and authority.snapshot_proof.proof_digest == evidence.snapshot_proof_digest
end

local function snapshot_retires_intent(intent, body)
  local tombstone = body.tombstones[intent.record_id]
  if tombstone ~= nil then
    if tombstone.operation == "deleteRegistration"
        or tombstone.board_state == "deleted" then
      return intent.operation ~= "deleteRegistration"
    end
    return intent.operation ~= "revoke"
        and intent.operation ~= "deleteRegistration"
  end
  local record = body.records[intent.record_id]
  if type(record) ~= "table" then return false end
  local status = record.authorization_status
  if intent.operation == "setThreshold" then return status ~= "approved" end
  if intent.operation == "approve" then
    return status ~= "pending" and status ~= "approved"
  end
  if intent.operation == "reject" then
    return status ~= "pending" and status ~= "rejected"
  end
  if intent.operation == "revoke" then
    return status == "deleted"
  end
  return false
end

local function intents_transition(
    previous, candidate, anchor, proof_validator, snapshot_retirement_allowed)
  for intent_id, previous_intent in pairs(previous.intents) do
    local candidate_intent = candidate.intents[intent_id]
    if candidate_intent == nil then
      if previous_intent.recovery_phase ~= schema.INTENT_PHASE.CONFIRMED
          and previous_intent.recovery_phase ~= schema.INTENT_PHASE.CANCELLED then
        if not snapshot_retirement_allowed
            or not snapshot_retires_intent(previous_intent, candidate) then
          return false
        end
      end
    elseif not intent_core_equal(previous_intent, candidate_intent) then
      return false
    elseif previous_intent.recovery_phase == candidate_intent.recovery_phase then
      if not equal_value(previous_intent, candidate_intent) then return false end
    elseif not (INTENT_NEXT_PHASE[previous_intent.recovery_phase] or {})[
        candidate_intent.recovery_phase]
        or not proof_transition(
          previous_intent, candidate_intent, anchor, proof_validator) then
      return false
    elseif candidate_intent.recovery_phase == schema.INTENT_PHASE.CONFIRMED
        and not confirmation_subject_matches(candidate_intent, candidate) then
      return false
    elseif (candidate_intent.recovery_phase ==
          schema.INTENT_PHASE.RETRY_AUTHORIZED
        or candidate_intent.recovery_phase == schema.INTENT_PHASE.CANCELLED
        or (previous_intent.recovery_phase ==
            schema.INTENT_PHASE.RETRY_AUTHORIZED
          and candidate_intent.recovery_phase ==
            schema.INTENT_PHASE.ATTEMPT_UNCERTAIN))
        and not receipt_retry_snapshot_matches(candidate_intent, candidate) then
      return false
    end
  end
  for intent_id, candidate_intent in pairs(candidate.intents) do
    if previous.intents[intent_id] == nil
        and candidate_intent.recovery_phase ~= schema.INTENT_PHASE.PENDING then
      return false
    end
  end
  return true
end

local function local_attempt_reservation_body_transition(previous, candidate)
  if candidate.control.outbound_epoch ~= previous.control.outbound_epoch
      or candidate.control.last_reserved_sequence ~= uint.increment(
        previous.control.last_reserved_sequence) then
    return false
  end
  local changed
  for intent_id, prior in pairs(previous.intents) do
    local next_intent = candidate.intents[intent_id]
    if next_intent == nil then return false end
    if not equal_value(prior, next_intent) then
      if changed ~= nil or not intent_core_equal(prior, next_intent)
          or next_intent.recovery_phase ~= schema.INTENT_PHASE.ATTEMPT_UNCERTAIN then
        return false
      end
      local expected_type
      if prior.recovery_phase == schema.INTENT_PHASE.PENDING then
        expected_type = capsule_proof.TYPE.ATTEMPT
      elseif prior.recovery_phase == schema.INTENT_PHASE.RETRY_AUTHORIZED then
        expected_type = capsule_proof.TYPE.RETRY_ATTEMPT
      else
        return false
      end
      local attempt = capsule_proof.validate(next_intent.proof, expected_type)
      if not attempt
          or attempt.outbound_epoch ~= previous.control.outbound_epoch
          or attempt.reserved_sequence ~=
            candidate.control.last_reserved_sequence then
        return false
      end
      changed = intent_id
    end
  end
  if changed == nil then return false end
  for intent_id in pairs(candidate.intents) do
    if previous.intents[intent_id] == nil then return false end
  end
  local left = canonical.snapshot(previous)
  local right = canonical.snapshot(candidate)
  right.intents = left.intents
  right.control.last_reserved_sequence =
    left.control.last_reserved_sequence
  return equal_value(left, right)
end

function schema.validate_semantic_successor(previous, candidate, proof_validator)
  local stable_previous, previous_snapshot_err = canonical.snapshot(previous)
  if not stable_previous then return nil, previous_snapshot_err end
  local stable_candidate, candidate_snapshot_err = canonical.snapshot(candidate)
  if not stable_candidate then return nil, candidate_snapshot_err end
  local previous_valid, previous_err = schema.validate_capsule(stable_previous)
  if not previous_valid then return nil, previous_err end
  local candidate_valid, candidate_err = schema.validate_capsule(
    stable_candidate, stable_previous.board_id, stable_previous.parent_id)
  if not candidate_valid then return nil, candidate_err end
  local previous_body, candidate_body = stable_previous.body, stable_candidate.body
  if stable_candidate.generation ~= uint.increment(stable_previous.generation)
      or stable_candidate.predecessor_digest ~= stable_previous.digest then
    return nil, "capsule_not_adjacent"
  end
  if previous_body.lifecycle.state == "PURGED" then
    return nil, "purged_capsule_terminal"
  end
  local entering_purged = candidate_body.lifecycle.state == "PURGED"
  if not lifecycle_transition(
      previous_body.lifecycle, candidate_body.lifecycle) then
    return nil, "lifecycle_transition_invalid"
  end
  if previous_body.lifecycle.state == "ACTIVE"
      and candidate_body.lifecycle.state == "STOPPING"
      and not equal_except(
        previous_body, candidate_body, "lifecycle") then
    return nil, "stopping_transition_not_isolated"
  end
  if previous_body.lifecycle.state == "STOPPING"
      and candidate_body.lifecycle.state ~= "PURGED" then
    return nil, "stopping_capsule_requires_purge"
  end
  if previous_body.migration.phase == schema.MIGRATION_PHASE.QUARANTINED
      and candidate_body.lifecycle.state ~= "PURGED" then
    local previous_without_lifecycle = canonical.snapshot(previous_body)
    local candidate_without_lifecycle = canonical.snapshot(candidate_body)
    candidate_without_lifecycle.lifecycle = previous_without_lifecycle.lifecycle
    if previous_body.lifecycle.state ~= "ACTIVE"
        or candidate_body.lifecycle.state ~= "STOPPING"
        or not equal_value(previous_without_lifecycle,
          candidate_without_lifecycle) then
      return nil, "quarantined_capsule_frozen"
    end
  end
  if not entering_purged and not control_transition(
      previous_body.control, candidate_body.control) then
    return nil, "control_rollback"
  end
  if not not_decreased(previous_body.rollback.behavior_floor,
      candidate_body.rollback.behavior_floor) then
    return nil, "behavior_floor_rollback"
  end
  if not migration_transition(
      previous_body.migration, candidate_body.migration,
      entering_purged) then
    return nil, "migration_transition_invalid"
  end
  if previous_body.migration.phase ~= schema.MIGRATION_PHASE.QUARANTINED
      and candidate_body.migration.phase ==
        schema.MIGRATION_PHASE.QUARANTINED
      and not entering_purged
      and not equal_except(
        previous_body, candidate_body, "migration") then
    return nil, "quarantine_transition_not_isolated"
  end
  local migration_valid, migration_err = migration_validation_transition(
      stable_previous, previous_body.migration,
      candidate_body.migration, proof_validator, candidate_body)
  if not migration_valid then
    return nil, migration_err or "migration_proof_invalid"
  end
  local validating_migration =
      previous_body.migration.phase ==
        schema.MIGRATION_PHASE.COPIED_UNVERIFIED
      and candidate_body.migration.phase ==
        schema.MIGRATION_PHASE.VALIDATED
  if validating_migration and not migration_authorizes_control(
      previous_body, candidate_body) then
    return nil, "migration_projection_changed"
  end
  if not entering_purged then
    local new_snapshot_authority, snapshot_authority_err =
      snapshot_authority_transition(
        stable_previous, previous_body, candidate_body,
        proof_validator)
    if new_snapshot_authority == nil then
      return nil, snapshot_authority_err
    end
    local controller_rotation_changed, controller_promoted,
      controller_rotation_err = controller_rotation_transition(
        previous_body, candidate_body,
        stable_previous.board_id)
    if controller_rotation_changed == nil then
      return nil, controller_rotation_err
    end
    local controller_rotation_isolated = controller_rotation_changed and
      controller_rotation_body_isolated(
        previous_body, candidate_body, controller_promoted)
    local tls_rotation_changed, tls_promoted, tls_rotation_err =
      tls_rotation_transition(previous_body, candidate_body)
    if tls_rotation_changed == nil then return nil, tls_rotation_err end
    local tls_rotation_isolated = tls_rotation_changed and
      tls_rotation_body_isolated(
        previous_body, candidate_body, tls_promoted)
    if not identity_transition(
        previous_body.identity, candidate_body.identity)
        and not tls_promoted then
      return nil, "identity_changed"
    end
    if not controller_transition(
          previous_body.controller, candidate_body.controller,
          stable_previous.board_id)
        and not controller_promoted then
      return nil, "controller_rollback"
    end
    if not records_and_tombstones_transition(
        previous_body, candidate_body, new_snapshot_authority) then
      return nil, "record_or_tombstone_transition_invalid"
    end
    local authoritative_changed =
        not equal_value(previous_body.controller,
          candidate_body.controller)
        or not equal_value(previous_body.control,
          candidate_body.control)
        or not equal_value(previous_body.records,
          candidate_body.records)
        or not equal_value(previous_body.tombstones,
          candidate_body.tombstones)
        or not equal_value(previous_body.controller_rotation,
          candidate_body.controller_rotation)
        or not equal_value(previous_body.tls_rotation,
          candidate_body.tls_rotation)
        or not equal_value(previous_body.control_authority,
          candidate_body.control_authority)
    local authenticated_lan_control = authenticated_lan_control_body_transition(
      stable_previous, previous_body, candidate_body,
      proof_validator)
    if not equal_value(previous_body.control_authority,
        candidate_body.control_authority)
        and not authenticated_lan_control then
      return nil, "lan_control_authority_invalid"
    end
    -- These alternative transition classifiers are pure. Once a fresh
    -- authenticated snapshot admits the change, recomputing every unrelated
    -- alternative only delays telemetry. Proof validation above and intent
    -- validation below still run for each fresh authority read.
    if authoritative_changed and not new_snapshot_authority
        and not local_lan_reservation_body_transition(
          previous_body, candidate_body)
        and not application_hello_body_transition(
          previous_body, candidate_body)
        and not lan_result_floor_body_transition(
          previous_body, candidate_body)
        and not authenticated_lan_control
        and not lan_controller_initialization(
          previous_body, candidate_body)
        and not lan_upgrade_reservation(
          previous_body, candidate_body)
        and not local_attempt_reservation_body_transition(
          previous_body, candidate_body)
        and not controller_credential_hardening_body_transition(
          previous_body, candidate_body,
          stable_previous.board_id)
        and not controller_rotation_isolated
        and not tls_rotation_isolated
        and not (validating_migration and migration_authorizes_control(
          previous_body, candidate_body)) then
      return nil, "authenticated_snapshot_required"
    end
    if not intents_transition(
        previous_body, candidate_body, stable_previous,
        proof_validator, new_snapshot_authority) then
      return nil, "intent_transition_invalid"
    end
  end
  return true
end

function schema.genesis(board_id, parent_id, body)
  return schema.seal_capsule({
    schema_version = schema.VERSION,
    board_id = board_id,
    parent_id = parent_id,
    generation = "0",
    predecessor_digest = schema.ZERO_DIGEST,
    body = body or schema.new_body(board_id),
  })
end

function schema.successor(previous, body, proof_validator)
  local stable, snapshot_err = canonical.snapshot(previous)
  if not stable then return nil, snapshot_err end
  local valid, err = schema.validate_capsule(stable)
  if not valid then return nil, err end
  local candidate, seal_err = schema.seal_capsule({
    schema_version = schema.VERSION,
    board_id = stable.board_id,
    parent_id = stable.parent_id,
    generation = uint.increment(stable.generation),
    predecessor_digest = stable.digest,
    body = body,
  })
  if not candidate then return nil, seal_err end
  local adjacent, adjacent_err = schema.validate_semantic_successor(
    stable, candidate, proof_validator)
  if not adjacent then return nil, adjacent_err end
  return candidate
end

function schema.validate_adjacency(previous, candidate, proof_validator)
  return schema.validate_semantic_successor(
    previous, candidate, proof_validator)
end

local function validate_index_entry(entry, board_id)
  return exact_keys(entry, {
    board_id = true, parent_id = true, capsule_generation = true,
    capsule_digest = true, state = true, migration_phase = true,
  }) and entry.board_id == board_id and board_identity.valid(board_id)
      and schema.valid_parent_id(entry.parent_id)
      and uint_string(entry.capsule_generation, 20)
      and digest(entry.capsule_digest) and INDEX_STATE[entry.state] == true
      and schema.MIGRATION_PHASE[entry.migration_phase] ~= nil
end

local function validate_index_entries(entries)
  local parents = {}
  for board_id, entry in pairs(entries) do
    if not validate_index_entry(entry, board_id) then return nil, "invalid_index_entry" end
    if entry.state ~= "PURGED" then
      if parents[entry.parent_id] then return nil, "duplicate_index_parent" end
      parents[entry.parent_id] = board_id
    end
  end
  return true
end

function schema.seal_index(unsigned)
  local stable, snapshot_err = canonical.snapshot(unsigned)
  if not stable then return nil, snapshot_err end
  unsigned = stable
  local allowed = {
    schema_version = true, generation = true, predecessor_digest = true,
    entries = true,
  }
  if not exact_keys(unsigned, allowed) or unsigned.schema_version ~= schema.VERSION
      or not uint_string(unsigned.generation, 20) or not digest(unsigned.predecessor_digest)
      or not bounded_map(unsigned.entries, 256) then return nil, "invalid_index_envelope" end
  if unsigned.generation == "0" and unsigned.predecessor_digest ~= schema.ZERO_DIGEST then
    return nil, "invalid_index_genesis_predecessor"
  end
  local entries_valid, entries_err = validate_index_entries(unsigned.entries)
  if not entries_valid then return nil, entries_err end
  local calculated, digest_err = canonical.digest(unsigned)
  if not calculated then return nil, digest_err end
  unsigned.digest = calculated
  return unsigned
end

function schema.validate_index(index)
  local stable, snapshot_err = canonical.snapshot(index)
  if not stable then return nil, snapshot_err end
  index = stable
  local allowed = {
    schema_version = true, generation = true, predecessor_digest = true,
    entries = true, digest = true,
  }
  if not exact_keys(index, allowed) or index.schema_version ~= schema.VERSION
      or not uint_string(index.generation, 20) or not digest(index.predecessor_digest)
      or not digest(index.digest) or not bounded_map(index.entries, 256) then
    return nil, "invalid_index_envelope"
  end
  if index.generation == "0" and index.predecessor_digest ~= schema.ZERO_DIGEST then
    return nil, "invalid_index_genesis_predecessor"
  end
  local entries_valid, entries_err = validate_index_entries(index.entries)
  if not entries_valid then return nil, entries_err end
  local calculated, digest_err = digest_without_field(index, "digest")
  if not calculated then return nil, digest_err end
  if calculated ~= index.digest then return nil, "index_digest_mismatch" end
  return true
end

-- Internal comparison after validate_index/validate_capsule. Both validators
-- reject extra fields and metatables; all six row fields are compared here.
function schema.index_entry_matches(capsule, entry)
  local state = "ACTIVE"
  if capsule.body.lifecycle.state == "PURGED" then state = "PURGED"
  elseif capsule.body.migration.phase == schema.MIGRATION_PHASE.QUARANTINED then
    state = "QUARANTINED"
  end
  return type(entry) == "table" and entry.board_id == capsule.board_id
      and entry.parent_id == capsule.parent_id
      and entry.capsule_generation == capsule.generation
      and entry.capsule_digest == capsule.digest and entry.state == state
      and entry.migration_phase == capsule.body.migration.phase
end

function schema.index_genesis(entries)
  return schema.seal_index({
    schema_version = schema.VERSION,
    generation = "0",
    predecessor_digest = schema.ZERO_DIGEST,
    entries = entries or {},
  })
end

local INDEX_STATE_TRANSITION = {
  ACTIVE = {ACTIVE = true, QUARANTINED = true, PURGED = true},
  QUARANTINED = {QUARANTINED = true, PURGED = true},
  PURGED = {PURGED = true},
}

local function validate_index_entries_successor(previous, candidate)
  for board_id, previous_entry in pairs(previous) do
    local candidate_entry = candidate[board_id]
    if candidate_entry == nil then return nil, "index_entry_deleted" end
    if not equal_value(previous_entry, candidate_entry) then
      if previous_entry.state == "PURGED" then
        return nil, "purged_index_entry_terminal"
      end
      if candidate_entry.parent_id ~= previous_entry.parent_id then
        return nil, "index_parent_remap"
      end
      if candidate_entry.capsule_generation ~=
          uint.increment(previous_entry.capsule_generation)
          or candidate_entry.capsule_digest == previous_entry.capsule_digest then
        return nil, "index_capsule_not_adjacent"
      end
      if not (INDEX_STATE_TRANSITION[previous_entry.state] or {})[
          candidate_entry.state] then
        return nil, "index_state_rollback"
      end
      if candidate_entry.state == "PURGED" then
        if candidate_entry.migration_phase ~= schema.MIGRATION_PHASE.QUARANTINED then
          return nil, "purged_index_migration_invalid"
        end
      elseif not (MIGRATION_TRANSITION[previous_entry.migration_phase] or {})[
          candidate_entry.migration_phase] then
        return nil, "index_migration_rollback"
      end
    end
  end
  for board_id, candidate_entry in pairs(candidate) do
    if previous[board_id] == nil then
      if candidate_entry.capsule_generation ~= "0"
          or candidate_entry.state == "PURGED" then
        return nil, "index_entry_genesis_invalid"
      end
    end
  end
  return true
end

function schema.index_successor(previous, entries)
  local stable, snapshot_err = canonical.snapshot(previous)
  if not stable then return nil, snapshot_err end
  local valid, err = schema.validate_index(stable)
  if not valid then return nil, err end
  local candidate, seal_err = schema.seal_index({
    schema_version = schema.VERSION,
    generation = uint.increment(stable.generation),
    predecessor_digest = stable.digest,
    entries = entries,
  })
  if not candidate then return nil, seal_err end
  local entries_valid, entries_err = validate_index_entries_successor(
    stable.entries, candidate.entries)
  if not entries_valid then return nil, entries_err end
  return candidate
end

function schema.validate_index_successor(previous, candidate)
  local stable_previous, previous_snapshot_err = canonical.snapshot(previous)
  if not stable_previous then return nil, previous_snapshot_err end
  local stable_candidate, candidate_snapshot_err = canonical.snapshot(candidate)
  if not stable_candidate then return nil, candidate_snapshot_err end
  local previous_valid, previous_err = schema.validate_index(stable_previous)
  if not previous_valid then return nil, previous_err end
  local candidate_valid, candidate_err = schema.validate_index(stable_candidate)
  if not candidate_valid then return nil, candidate_err end
  if stable_candidate.generation ~= uint.increment(stable_previous.generation)
      or stable_candidate.predecessor_digest ~= stable_previous.digest then
    return nil, "index_not_adjacent"
  end
  return validate_index_entries_successor(
    stable_previous.entries, stable_candidate.entries)
end

schema.validate_body = canonical.memoize(schema.validate_body)
schema.validate_capsule = canonical.memoize(schema.validate_capsule)
schema.validate_index = canonical.memoize(schema.validate_index)

return schema
