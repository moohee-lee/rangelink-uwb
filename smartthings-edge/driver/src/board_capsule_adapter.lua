-- Per-parent production adapter between the BoardContext actor contract and
-- the schema-v5 A/B capsule store.  All controller key material stays inside
-- this module/store boundary; public load outcomes are deliberately projected.
local board_capsule_backend = require "board_capsule_backend"
local board_capsule_index = require "board_capsule_index"
local board_identity = require "domain.board_identity"
local legacy_state_reader = require "domain.legacy_state_reader"
local canonical = require "domain.canonical"
local capsule_proof = require "domain.capsule_proof"
local capsule_schema = require "domain.capsule_schema"
local capsule_store = require "domain.capsule_store"
local capsule_terminal = require "domain.capsule_terminal"
local controller_challenge = require "domain.controller_challenge"
local controller_rotation_domain = require "domain.controller_rotation"
local tls_identity_rotation = require "domain.tls_identity_rotation"
local frame = require "domain.frame"
local envelope_json = require "envelope_json"
local forward_rollback = require "domain.forward_rollback"
local lan_operation_hash = require "domain.lan_operation_hash"
local lan_reconciliation = require "domain.lan_reconciliation"
local lan_transition_hash = require "domain.lan_transition_hash"
local lan_version = require "domain.lan_version"
local ids = require "domain.ids"
local protocol_contract = require "protocol_contract"
local sha256 = require "domain.sha256"
local uint = require "domain.uint"
local owner_cancellation = require "owner_cancellation"

local adapter = {}
adapter.__index = adapter

local LEGACY_KEY = "uwb_registry_v2"
local MAX_RECOVERY_STEPS = 8
local MAX_EXACT_REQUEST_BYTES = 65536
local MAX_EXACT_EVIDENCE_BYTES = 65536

local function snapshot(value)
  local ok, stable, err = pcall(canonical.snapshot, value)
  if not ok or stable == nil then return nil, err or "canonical_snapshot_failed" end
  return stable
end

local function exact_equal(left, right)
  local ok, equal = pcall(canonical.equal, left, right)
  return ok and equal == true
end

local exact_keys = canonical.exact_keys

local digest = canonical.is_digest

local function id32(value)
  return type(value) == "string" and #value == 43
      and string.match(value, "^[A-Za-z0-9_-]+$") ~= nil
      and string.find("AEIMQUYcgkosw048", string.sub(value, -1), 1, true) ~= nil
end

local function controller_epoch_for(board_id, controller)
  if not board_identity.valid(board_id) or type(controller) ~= "table"
      or not board_identity.valid(controller.credential_id)
      or not id32(controller.credential_material) then
    return nil, "controller_epoch_input_invalid"
  end
  local hexadecimal = sha256.hex(
    "RangeLink-v2/edge-controller-epoch-v1\0" .. board_id
      .. controller.credential_id .. controller.credential_material)
  local raw = string.gsub(string.sub(hexadecimal, 1, 32), "..", function(byte)
    return string.char(tonumber(byte, 16))
  end)
  local epoch = uint.from_be_bytes(string.sub(raw, 1, 8))
  if epoch == "0" then epoch = uint.from_be_bytes(string.sub(raw, 9, 16)) end
  return epoch ~= nil and epoch ~= "0" and epoch
      or nil, "controller_epoch_derivation_failed"
end

local function parse_physical_claim(self, nonce, pin)
  local preferences = self._parent.preferences
  local value = type(preferences) == "table" and preferences.physicalClaimCode or nil
  if value == nil or value == "" then
    return nonce, nil, pin
  end
  if type(value) ~= "string" or #value > 192 then
    return nil, "physical_claim_required"
  end
  local board_id, credential_id, claim_code, tls_leaf_sha256 = string.match(
    value, "^rl1%.([A-Za-z0-9_-]+)%.([A-Za-z0-9_-]+)%.([A-Za-z0-9_-]+)%.([0-9a-f]+)$")
  -- prepare_claim matches the exact verified pin and validates both IDs/code
  -- through the closed frame schema before any wire request is emitted.
  if board_id ~= self._board_id then
    return nil, "physical_claim_invalid"
  end
  return credential_id, claim_code, tls_leaf_sha256
end

local function decode_exact_evidence(self, encoded, expected_digest, label)
  if type(encoded) ~= "string" or #encoded < 2
      or #encoded > MAX_EXACT_EVIDENCE_BYTES
      or not digest(expected_digest)
      or sha256.hex(encoded) ~= expected_digest
      or type(self._decode_json) ~= "function" then
    return nil, label .. "_wire_invalid"
  end
  local ok, value = pcall(self._decode_json, encoded)
  if not ok or type(value) ~= "table" then
    return nil, label .. "_decode_failed"
  end
  return value
end

local function nonnegative_integer(value)
  return type(value) == "number" and value == math.floor(value) and value >= 0
end

local function sorted_unique_intent_ids(value)
  if type(value) ~= "table" or getmetatable(value) ~= nil
      or #value > MAX_RECOVERY_STEPS then return nil end
  local previous
  for index, intent_id in ipairs(value) do
    if not capsule_schema.valid_parent_id(intent_id)
        or (previous ~= nil and intent_id <= previous) then return nil end
    previous = intent_id
    if value[index] ~= intent_id then return nil end
  end
  for key in pairs(value) do
    if type(key) ~= "number" or key ~= math.floor(key)
        or key < 1 or key > #value then return nil end
  end
  return true
end

local function scope_ok(self, scope)
  if type(scope) ~= "table" or type(scope.assert_actor) ~= "function"
      or type(scope.parent_id) ~= "function" then
    return nil, "capsule_actor_scope_required"
  end
  local actor_ok, actor_value, actor_err = pcall(scope.assert_actor, scope)
  if not actor_ok or actor_value ~= true then
    return nil, actor_err or "capsule_actor_scope_required"
  end
  local parent_ok, parent_id = pcall(scope.parent_id, scope)
  if not parent_ok or parent_id ~= self._parent_id then
    return nil, "capsule_actor_parent_mismatch"
  end
  if type(scope.expected_board_id) == "function" then
    local board_ok, board_id = pcall(scope.expected_board_id, scope)
    if not board_ok or (board_id ~= nil and board_id ~= self._board_id) then
      return nil, "capsule_actor_board_mismatch"
    end
  end
  return true
end

local function proof_projection(intent)
  local proof = type(intent.proof) == "table" and intent.proof or nil
  local proof_type = proof and proof.proof_type or nil
  local attempt_proof_digest = proof and (
      (proof_type == capsule_proof.TYPE.ATTEMPT
        or proof_type == capsule_proof.TYPE.RETRY_ATTEMPT)
        and proof.proof_digest or proof.attempt_proof_digest) or false
  local result_proof_digest = proof and (
      proof_type == capsule_proof.TYPE.RESULT and proof.proof_digest
        or proof.result_proof_digest) or false
  local transport_close_proof_digest = proof and (
      proof_type == capsule_proof.TYPE.TRANSPORT_CLOSED and proof.proof_digest
        or proof.transport_close_proof_digest) or false
  return {
    intent_id = intent.intent_id,
    record_id = intent.record_id,
    operation = intent.operation,
    arguments = assert(snapshot(intent.arguments)),
    created_order = intent.created_order,
    recovery_phase = intent.recovery_phase,
    operation_type = intent.operation_type or false,
    operation_hash = intent.operation_hash or false,
    proof_digest = proof and proof.proof_digest or false,
    attempt_proof_digest = attempt_proof_digest or false,
    result_proof_digest = result_proof_digest or false,
    transport_close_proof_digest = transport_close_proof_digest or false,
    attempt_generation = proof
        and (proof.attempt_generation or proof.close_generation) or false,
    request_digest = proof
        and (proof.request_digest or proof.application_request_digest) or false,
  }
end

local function projected_intents(capsule)
  local values = {}
  for _, intent in pairs(capsule.body.intents) do
    values[#values + 1] = proof_projection(intent)
  end
  table.sort(values, function(left, right)
    local relation = uint.compare(left.created_order, right.created_order)
    if relation ~= 0 then return relation < 0 end
    return left.intent_id < right.intent_id
  end)
  return values
end

local function load_projection(kind, capsule, extra)
  local value = {
    kind = kind,
    board_id = capsule.board_id,
    parent_id = capsule.parent_id,
    capsule_generation = capsule.generation,
    capsule_digest = capsule.digest,
    lifecycle_state = capsule.body.lifecycle.state,
    migration_phase = capsule.body.migration.phase,
    identity_pin_sha256 = capsule.body.identity.pin_sha256 or false,
    intents = projected_intents(capsule),
  }
  for key, item in pairs(extra or {}) do value[key] = item end
  return value
end

local function read_terminal_exact(self)
  local ok, observation, err = pcall(
    self._backend.read_terminal_latch, self._backend, self._parent_id)
  if not ok or not observation then return nil, err or "terminal_latch_read_failed" end
  if observation.status ~= "VALID" then return nil, "terminal_latch_not_committed" end
  local stable, terminal_err = capsule_terminal.validate(
    observation.value, self._board_id, self._parent_id)
  if not stable then return nil, terminal_err end
  return stable
end

local function read_exact_capsule(self)
  local capsule, recovery
  if self._store.read_exact_authority then
    capsule, recovery = self._store:read_exact_authority(self._parent_id, self._board_id)
  else
    recovery = self._store:recover(self._parent_id, self._board_id)
  end
  if recovery.status == capsule_store.RECOVERY.VERIFIED then
    capsule = capsule or self._store:read_capsule(self._parent_id, self._board_id)
  elseif recovery.status == capsule_store.RECOVERY.QUARANTINED then
    capsule = self._store:read_quarantined_capsule_for_recovery(
      self._parent_id, self._board_id)
  else
    return nil, recovery.reason_code or "capsule_authority_not_exact"
  end
  local valid, valid_err = capsule_schema.validate_capsule(
    capsule, self._board_id, self._parent_id)
  if not valid then return nil, valid_err end
  return capsule, recovery
end

local function authority_for(capsule)
  local controller = capsule.body.controller
  if type(controller) ~= "table" or next(controller) == nil then
    return nil, nil, "capsule_controller_authority_absent"
  end
  local authority_material = controller.credential_material
  local legacy_anchor_material
  if controller.credential_kind == "legacy_token" then
    -- A copied legacy token is retained only until the authenticated snapshot
    -- proves the imported projection.  Even during that interval, durable
    -- capsule proofs use the same board-scoped proof key that survives the
    -- adjacent legacy-token -> proof-key hardening commit.  Otherwise the
    -- snapshot proof written immediately before hardening becomes impossible
    -- to validate immediately after hardening.
    local token = lan_operation_hash.base64url_decode(
      controller.credential_material, 32)
    local board = lan_operation_hash.base64url_decode(capsule.board_id, 16)
    local credential = lan_operation_hash.base64url_decode(
      controller.credential_id, 16)
    local proof_key, proof_key_err = controller_challenge.derive_proof_key(
      token, board, credential)
    if not proof_key then return nil, nil, proof_key_err end
    authority_material = lan_operation_hash.base64url_encode(proof_key)
    legacy_anchor_material = controller.credential_material
  elseif controller.credential_kind ~= "proof_key" then
    return nil, nil, "capsule_controller_authority_kind_invalid"
  end
  local issuer, validator = capsule_proof.new_authority(
    controller.credential_id, authority_material,
    controller.generation, legacy_anchor_material)
  if not issuer then return nil, nil, validator end
  return issuer, validator
end

local function commit_body(self, current, body)
  local _, validator, authority_err = authority_for(current)
  if not validator and next(current.body.controller) ~= nil then
    return nil, authority_err
  end
  local candidate, candidate_err = capsule_schema.successor(
    current, body, validator)
  if not candidate then return nil, candidate_err end
  local committed, commit_err = self._store:save_with_readback(
    self._parent_id, self._board_id, current, body)
  if not committed then
    local recovery = self._store:recover(self._parent_id, self._board_id)
    if recovery.status == capsule_store.RECOVERY.UNINDEXED_SUCCESSOR
        and recovery.digest == candidate.digest then
      local resumed, resume_err = self._store:resume_with_readback(
        self._parent_id, self._board_id)
      if not resumed then return nil, resume_err end
    end
  end
  local actual, read_err = read_exact_capsule(self)
  if not actual then return nil, commit_err or read_err end
  if not exact_equal(actual, candidate) then
    return nil, commit_err or "capsule_commit_readback_mismatch"
  end
  local classification, classify_err = forward_rollback.classify(
    current, actual, validator)
  if classification ~= forward_rollback.CLASSIFICATION.ADJACENT_SUCCESSOR then
    return nil, classify_err or "capsule_commit_not_adjacent"
  end
  return actual
end

local function confirmed_intent_ids(capsule)
  local values = {}
  for intent_id, intent in pairs(capsule.body.intents) do
    if intent.recovery_phase == capsule_schema.INTENT_PHASE.CONFIRMED
        or intent.recovery_phase == capsule_schema.INTENT_PHASE.CANCELLED then
      values[#values + 1] = intent_id
    end
  end
  table.sort(values)
  return values
end

-- Confirmation is only an intermediate durable checkpoint. Each retirement is
-- its own adjacent capsule commit so a cut at any A/B slot or index publication
-- boundary resumes from an exact, already-validated head on the next inspect.
local function retire_confirmed_heads(self, current)
  local retired = {}
  for _ = 1, MAX_RECOVERY_STEPS do
    local intent_ids = confirmed_intent_ids(current)
    if #intent_ids == 0 then return current, retired end
    local intent_id = intent_ids[1]
    local body = assert(snapshot(current.body))
    body.intents[intent_id] = nil
    local committed, commit_err = commit_body(self, current, body)
    if not committed then return nil, nil, commit_err end
    if committed.body.intents[intent_id] ~= nil then
      return nil, nil, "confirmed_intent_retirement_readback_mismatch"
    end
    retired[#retired + 1] = intent_id
    current = committed
  end
  if #confirmed_intent_ids(current) ~= 0 then
    return nil, nil, "confirmed_intent_retirement_limit"
  end
  return current, retired
end

local function legacy_root(self)
  local ok, value = pcall(function()
    return self._driver.datastore[LEGACY_KEY]
  end)
  if not ok then return nil, "legacy_datastore_read_failed" end
  return self._index:plain_stored(value)
end

local function inspect_legacy_boundary(self)
  if self._fresh_parent_scope then
    return {kind = "FRESH_ABSENT", board_id = self._board_id, parent_id = self._parent_id}
  end
  local root, root_err = legacy_root(self)
  if root_err then
    return {kind = "QUARANTINED", board_id = self._board_id,
      parent_id = self._parent_id, capsule_generation = false,
      capsule_digest = false, lifecycle_state = false,
      migration_phase = false, intents = {}, reason_code = root_err}
  end
  if root == nil or self._fresh_parent_scope then
    return {kind = "FRESH_ABSENT", board_id = self._board_id,
      parent_id = self._parent_id}
  end
  -- Schema 4 is a shared inventory.  Exact absence of this board is fresh
  -- absence; never traverse or quarantine because of a foreign sibling row.
  if type(root) == "table" and getmetatable(root) == nil
      and rawget(root, "schema_version") == 4 then
    local boards = rawget(root, "boards")
    if type(boards) == "table" and getmetatable(boards) == nil
        and rawget(boards, self._board_id) == nil then
      return {kind = "FRESH_ABSENT", board_id = self._board_id,
        parent_id = self._parent_id}
    end
  end
  -- The reader selects only the exact stored board identity and never writes
  -- the shared legacy root. Publish its untrusted projection through the same
  -- A/B/readback path as every subsequent mutation. No approval or application
  -- write is enabled until an adjacent authenticated snapshot validates it.
  local projection = legacy_state_reader.read(root, self._board_id)
  local committed, commit_err = self._store:save_with_readback(
    self._parent_id, self._board_id, nil, projection.body)
  if not committed then
    local recovered = self._store:recover(self._parent_id, self._board_id)
    if recovered.status ~= capsule_store.RECOVERY.UNINDEXED_SUCCESSOR then
      return nil, commit_err or "legacy_import_readback_failed"
    end
  end
  -- Re-enter normal recovery, including interrupted index publication and
  -- durable quarantine. Never return the reader's secret/PII-bearing body.
  return nil
end

function adapter.new(options)
  if type(options) ~= "table" or type(options.driver) ~= "table"
      or type(options.driver.datastore) ~= "table"
      or type(options.parent) ~= "table" then
    return nil, "capsule_adapter_options_invalid"
  end
  local parent_id = options.parent.id
  local board_id = board_identity.from_parent(options.parent)
  if not capsule_schema.valid_parent_id(parent_id)
      or not board_identity.valid(board_id)
      or (options.expected_board_id ~= nil
        and options.expected_board_id ~= board_id) then
    return nil, "capsule_adapter_binding_invalid"
  end
  local shared_index, index_err, fresh_scope = board_capsule_index.for_parent(options.driver, options.parent)
  if not shared_index then return nil, index_err end
  if options.index ~= nil and options.index ~= shared_index then
    return nil, "capsule_adapter_index_mismatch"
  end
  local index = options.index or shared_index
  local backend, backend_err = board_capsule_backend.new(
    options.parent, index, nil)
  if not backend then return nil, backend_err end
  local decode_json = options.decode_json
  local encode_json = options.encode_json
  if decode_json == nil then
    local json_ok, json = pcall(require, "st.json")
    if json_ok and type(json) == "table" and type(json.decode) == "function" then
      decode_json = json.decode
      if encode_json == nil and type(json.encode) == "function" then
        encode_json = function(value)
          return envelope_json.encode(value, json, MAX_EXACT_REQUEST_BYTES)
        end
      end
    end
  end
  if decode_json ~= nil and type(decode_json) ~= "function" then
    return nil, "capsule_adapter_json_decoder_invalid"
  end
  if encode_json ~= nil and type(encode_json) ~= "function" then
    return nil, "capsule_adapter_json_encoder_invalid"
  end
  return setmetatable({
    _driver = options.driver,
    _parent = options.parent,
    _parent_id = parent_id,
    _board_id = board_id,
    _index = index,
    _fresh_parent_scope = fresh_scope,
    _backend = backend,
    _store = capsule_store.new(backend),
    _session_by_proof = {},
    _claim_by_session = {},
    _hello_by_session = {},
    _authentication_by_digest = {},
    _rotation_candidate_probe_next = true,
    _decode_json = decode_json,
    _encode_json = encode_json,
  }, adapter)
end

function adapter:inspect_and_recover(scope)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  for _ = 1, MAX_RECOVERY_STEPS do
    local recovered = self._store:recover(self._parent_id, self._board_id)
    if recovered.status == capsule_store.RECOVERY.ABSENT then
      local imported, import_err = inspect_legacy_boundary(self)
      if import_err then return nil, import_err end
      if imported then
        return imported
      end
    elseif recovered.status == capsule_store.RECOVERY.UNINDEXED_SUCCESSOR then
      local resumed, resume_err = self._store:resume_with_readback(
        self._parent_id, self._board_id)
      if not resumed then return nil, resume_err end
    elseif recovered.status == capsule_store.RECOVERY.PURGE_PENDING then
      local finished, finish_err = self._store:finish_purge_with_readback(
        self._parent_id, self._board_id)
      if not finished then return nil, finish_err end
    elseif recovered.status == capsule_store.RECOVERY.PURGED then
      local terminal, terminal_err = read_terminal_exact(self)
      if not terminal then return nil, terminal_err end
      return {kind = "PURGED", terminal = terminal}
    elseif recovered.status == capsule_store.RECOVERY.ROLLBACK_DETECTED then
      return {
        kind = "ROLLBACK_DETECTED", board_id = self._board_id,
        parent_id = self._parent_id,
        reason_code = recovered.reason_code or "capsule_rollback_detected",
      }
    elseif recovered.status == capsule_store.RECOVERY.VERIFIED
        or recovered.status == capsule_store.RECOVERY.QUARANTINED then
      local current, current_err = read_exact_capsule(self)
      if not current then
        return {kind = "QUARANTINED", board_id = self._board_id,
          parent_id = self._parent_id, capsule_generation = false,
          capsule_digest = false, lifecycle_state = false,
          migration_phase = false, intents = {},
          reason_code = current_err or recovered.reason_code}
      end
      if recovered.purge_resume_required
          and current.body.lifecycle.state == "ACTIVE" then
        local begun, begin_err = self._store:begin_purge_with_readback(
          self._parent_id, self._board_id)
        if not begun then return nil, begin_err end
        current, current_err = read_exact_capsule(self)
        if not current then return nil, current_err end
      end
      if current.body.lifecycle.state == "ACTIVE"
          and current.body.migration.phase ~= capsule_schema.MIGRATION_PHASE.QUARANTINED
          and #confirmed_intent_ids(current) > 0 then
        local retired, _, retire_err = retire_confirmed_heads(self, current)
        if not retired then return nil, retire_err end
        current = retired
      end
      if require("config").timing_diagnostics
          and self._parent:get_field("rangelink_cancelled_requests_v1") then
        require("safe_log")(self._parent, next(current.body.intents) == nil
          and "Cancelled; empty"
          or "Cancelled; pending")
      end
      -- A legacy capsule may contain either a raw controller token or an exact
      -- token-bearing hello journal from the pre-proof protocol. Never replay
      -- either. First retire the uncertain hello descriptor (the next fresh,
      -- proof-authenticated hello uses the existing reserved-sequence gap
      -- recovery), then perform the schema-authorized one-way key hardening in
      -- its own adjacent A/B commit. A cut at either commit is idempotently
      -- resumed on the next inspection.
      if current.body.lifecycle.state == "ACTIVE"
          and current.body.migration.phase ~= capsule_schema.MIGRATION_PHASE.QUARANTINED
          and current.body.migration.phase ~= capsule_schema.MIGRATION_PHASE.COPIED_UNVERIFIED
          and next(current.body.controller) ~= nil
          and current.body.controller.credential_kind == "legacy_token" then
        if current.body.control.lan_version.application_journal ~= false then
          local _, unresolved, collect_err = lan_reconciliation.collect_capsule(
            current.body.intents)
          if unresolved == nil then return nil, collect_err end
          local cleared, clear_err = lan_version.clear_application_hello(
            current.body.control.lan_version, unresolved)
          if not cleared then return nil, clear_err end
          local cleared_body = assert(snapshot(current.body))
          cleared_body.control.lan_version = cleared
          local committed, commit_err = commit_body(
            self, current, cleared_body)
          if not committed then return nil, commit_err end
          current = committed
        end
        local hardened, harden_err = capsule_schema.harden_controller_credential(
          current.body.controller, self._board_id)
        if not hardened then return nil, harden_err end
        local hardened_body = assert(snapshot(current.body))
        hardened_body.controller = hardened
        local committed, commit_err = commit_body(
          self, current, hardened_body)
        if not committed then return nil, commit_err end
        current = committed
      end
      if current.body.lifecycle.state == "ACTIVE"
          and (current.body.migration.phase == capsule_schema.MIGRATION_PHASE.ABSENT
            or current.body.migration.phase == capsule_schema.MIGRATION_PHASE.VALIDATED)
          and next(current.body.controller) ~= nil
          and current.body.control.lan_version.controller_identity_initialized ~= true
          and current.body.control.lan_version.application_journal == false
          and current.body.control.lan_version.application_result_journal == false then
        local controller_epoch, controller_epoch_err = controller_epoch_for(
          self._board_id, current.body.controller)
        if not controller_epoch then return nil, controller_epoch_err end
        local initialized_lan, initialized_lan_err =
          lan_version.initialize_controller_identity(
            current.body.control.lan_version, controller_epoch)
        if not initialized_lan then return nil, initialized_lan_err end
        local body = assert(snapshot(current.body))
        body.control.lan_version = initialized_lan
        local committed, commit_err = commit_body(self, current, body)
        if not committed then return nil, commit_err end
        current = committed
      end
      if #confirmed_intent_ids(current) > 0 then
        return nil, "confirmed_intent_retirement_lifecycle_blocked"
      end
      if current.body.lifecycle.state == "STOPPING" then
        return load_projection("PURGE_RESUME", current, {
          recovery_status = recovered.purge_resume_required and "HELD" or "STOPPING",
        })
      end
      if recovered.status == capsule_store.RECOVERY.QUARANTINED
          or current.body.migration.phase == capsule_schema.MIGRATION_PHASE.QUARANTINED then
        return load_projection("QUARANTINED", current, {
          reason_code = recovered.reason_code or current.body.migration.reason_code,
        })
      end
      return load_projection("ACTIVE", current)
    else
      return {kind = "QUARANTINED", board_id = self._board_id,
        parent_id = self._parent_id, capsule_generation = false,
        capsule_digest = false, lifecycle_state = false,
        migration_phase = false, intents = {},
        reason_code = recovered.reason_code or "capsule_recovery_failed"}
    end
  end
  return nil, "capsule_recovery_limit"
end

local marker_current

local HELLO_MARKER = {
  board_id = true, parent_id = true,
  capsule_generation = true, capsule_digest = true,
}

local HELLO_PROPOSAL = {
  message_id = true, session_nonce = true,
  sent_at_ms = true, expires_at_ms = true,
  socket_marker = true, transport_generation = true,
  tls_leaf_sha256 = true,
}

local function capsule_reconcile_intents(capsule)
  local values, unresolved, collect_err = lan_reconciliation.collect_capsule(
    capsule.body.intents)
  if not values then return nil, nil, collect_err end
  return values, unresolved
end

local function encode_exact(self, value)
  if type(self._encode_json) ~= "function" then
    return nil, "capsule_adapter_json_encoder_unavailable"
  end
  local ok, encoded = pcall(self._encode_json, value)
  if not ok or type(encoded) ~= "string" or #encoded < 2
      or #encoded > MAX_EXACT_REQUEST_BYTES then
    return nil, "hello_json_encode_failed"
  end
  local decoded_ok, decoded = pcall(self._decode_json, encoded)
  if not decoded_ok or not exact_equal(decoded, value) then
    return nil, "hello_json_roundtrip_mismatch"
  end
  return encoded
end

local CLAIM_PROPOSAL = {
  message_id = true, session_nonce = true,
  sent_at_ms = true, expires_at_ms = true,
  socket_marker = true, transport_generation = true,
  tls_leaf_sha256 = true,
}

local CLAIM_EVIDENCE = {
  session_binding = true, exact_claim_result = true,
  claim_result_digest = true,
}

function adapter:prepare_claim(scope, proposal)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local value, proposal_err = snapshot(proposal)
  if not value or not exact_keys(value, CLAIM_PROPOSAL)
      or not capsule_schema.valid_parent_id(value.message_id)
      or not board_identity.valid(value.session_nonce)
      or not uint.valid(value.sent_at_ms, 20)
      or not uint.valid(value.expires_at_ms, 20)
      or uint.compare(value.expires_at_ms, value.sent_at_ms) <= 0
      or type(value.socket_marker) ~= "string" or #value.socket_marker == 0
      or #value.socket_marker > 128
      or not nonnegative_integer(value.transport_generation)
      or value.transport_generation < 1
      or not digest(value.tls_leaf_sha256) then
    return nil, proposal_err or "claim_proposal_invalid"
  end

  local absent, absent_err = self._store:recover(self._parent_id, self._board_id)
  if type(absent) ~= "table" or absent.status ~= capsule_store.RECOVERY.ABSENT then
    return nil, absent_err or "claim_requires_fresh_absence"
  end
  local credential, code, pin = parse_physical_claim(
    self, value.session_nonce, value.tls_leaf_sha256)
  if not credential then return nil, code end
  if pin ~= value.tls_leaf_sha256 then
    return nil, "physical_claim_tls_pin_mismatch"
  end

  local request = {
    protocol = {major = 2, minor = 0},
    type = code and "pairing.claim.request" or "pairing.button.request",
    messageId = value.message_id,
    boardId = self._board_id,
    pairingCredentialId = credential,
    keyId = "0",
    epoch = "0",
    sequence = "0",
    sessionNonce = value.session_nonce,
    sentAtMs = value.sent_at_ms,
    expiresAtMs = value.expires_at_ms,
    payload = {
      pairingCredentialId = credential,
      claimCode = code,
      challengeNonce = value.session_nonce,
      supportedProtocol = {major = 2, minor = 0},
    },
  }
  local valid, valid_err = frame.validate(
    request, self._board_id, credential,
    {expected_minor = 0})
  if valid ~= true then return nil, valid_err or "claim_request_invalid" end
  local wire, wire_err = encode_exact(self, request)
  if not wire then return nil, wire_err end
  local request_digest = sha256.hex(wire)

  -- Retain only non-secret correlation evidence.  The one-time code exists in
  -- the exact transient request returned below and is never copied into a
  -- capsule, marker, log, callback payload, or replay journal.
  self._claim_by_session = {
    [value.session_nonce] = {
      pairing_credential_id = credential,
      message_id = value.message_id,
      session_binding = value.session_nonce,
      sent_at_ms = value.sent_at_ms,
      expires_at_ms = value.expires_at_ms,
      socket_marker = value.socket_marker,
      transport_generation = value.transport_generation,
      tls_leaf_sha256 = value.tls_leaf_sha256,
      request_digest = request_digest,
    },
  }
  return {
    kind = "CLAIM_PREPARED",
    board_id = self._board_id,
    parent_id = self._parent_id,
    pairing_credential_id = credential,
    message_id = value.message_id,
    session_binding = value.session_nonce,
    socket_marker = value.socket_marker,
    transport_generation = value.transport_generation,
    tls_leaf_sha256 = value.tls_leaf_sha256,
    request_digest = request_digest,
    exact_request = wire,
  }
end

function adapter:apply_claim(scope, evidence)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local stable, evidence_err = snapshot(evidence)
  if not stable or not exact_keys(stable, CLAIM_EVIDENCE)
      or not board_identity.valid(stable.session_binding)
      or type(stable.exact_claim_result) ~= "string"
      or #stable.exact_claim_result < 2
      or #stable.exact_claim_result > MAX_EXACT_EVIDENCE_BYTES
      or not digest(stable.claim_result_digest)
      or sha256.hex(stable.exact_claim_result) ~= stable.claim_result_digest then
    return nil, evidence_err or "claim_evidence_invalid"
  end
  local retained = self._claim_by_session[stable.session_binding]
  self._claim_by_session = {}
  if type(retained) ~= "table" then return nil, "claim_session_not_retained" end

  local result, decode_err = decode_exact_evidence(
    self, stable.exact_claim_result, stable.claim_result_digest, "claim_result")
  if not result then return nil, decode_err end
  local valid, valid_err = frame.validate(
    result, self._board_id, retained.pairing_credential_id,
    {expected_minor = 0})
  local payload = type(result.payload) == "table" and result.payload or {}
  if valid ~= true or result.type ~= "pairing.claim.result"
      or result.correlationId ~= retained.message_id
      or result.sessionNonce ~= retained.session_binding
      or result.epoch ~= "0" or result.sequence ~= "0"
      or result.keyId ~= payload.keyId
      or payload.pairingCredentialId ~= retained.pairing_credential_id
      or payload.challengeNonce ~= retained.session_binding
      or not id32(payload.pairingToken)
      or not uint.valid(payload.keyId, 10) or payload.keyId == "0"
      or not uint.valid(payload.boardEpoch, 20) or payload.boardEpoch == "0"
      or not uint.valid(payload.credentialGeneration, 10)
      or payload.credentialGeneration == "0"
      or not frame.claim_time_valid(payload.claimedAtMs, result.sentAtMs,
        retained.sent_at_ms, retained.expires_at_ms)
      or uint.compare(payload.claimedAtMs, result.expiresAtMs) > 0 then
    return nil, valid_err or "claim_result_binding_failed"
  end

  local body = capsule_schema.new_body(self._board_id)
  body.identity = {
    board_id = self._board_id,
    pin_sha256 = retained.tls_leaf_sha256,
    legacy_forbidden = true,
  }
  local raw_token = lan_operation_hash.base64url_decode(
    payload.pairingToken, 32)
  local raw_board = lan_operation_hash.base64url_decode(self._board_id, 16)
  local raw_credential = lan_operation_hash.base64url_decode(
    retained.pairing_credential_id, 16)
  local proof_key, proof_key_err = controller_challenge.derive_proof_key(
    raw_token, raw_board, raw_credential)
  if not proof_key then return nil, proof_key_err end
  body.controller = {
    credential_id = retained.pairing_credential_id,
    key_id = payload.keyId,
    generation = payload.credentialGeneration,
    epoch = payload.boardEpoch,
    credential_kind = "proof_key",
    credential_material = lan_operation_hash.base64url_encode(proof_key),
  }
  body.control.inbound_epoch = payload.boardEpoch
  body.control.outbound_epoch = payload.boardEpoch
  local controller_epoch, controller_epoch_err = controller_epoch_for(
    self._board_id, body.controller)
  if not controller_epoch then return nil, controller_epoch_err end
  local initialized_lan, initialized_lan_err =
    lan_version.initialize_controller_identity(
      body.control.lan_version, controller_epoch)
  if not initialized_lan then return nil, initialized_lan_err end
  if payload.lanResume ~= nil then
    if payload.lanResume.receiptEpoch ~= payload.boardEpoch then return nil, "claim_receipt_epoch_mismatch" end
    initialized_lan, initialized_lan_err = lan_version.resume_physical_pairing(initialized_lan, payload.lanResume)
    if not initialized_lan then return nil, initialized_lan_err end
  end
  body.control.lan_version = initialized_lan
  local expected, genesis_err = capsule_schema.genesis(
    self._board_id, self._parent_id, body)
  if not expected then return nil, genesis_err end

  local committed, commit_err = self._store:save_with_readback(
    self._parent_id, self._board_id, nil, body)
  if not committed then
    local recovered = self._store:recover(self._parent_id, self._board_id)
    if type(recovered) == "table"
        and recovered.status == capsule_store.RECOVERY.UNINDEXED_SUCCESSOR then
      local resumed, resume_err = self._store:resume_with_readback(
        self._parent_id, self._board_id)
      if not resumed then commit_err = resume_err or commit_err end
    end
  end
  local actual, read_err = read_exact_capsule(self)
  if not actual or not exact_equal(actual, expected) then
    return nil, read_err or commit_err or "claim_genesis_commit_failed"
  end
  return {
    kind = "CLAIM_COMMITTED",
    board_id = self._board_id,
    parent_id = self._parent_id,
    capsule_generation = actual.generation,
    capsule_digest = actual.digest,
    lifecycle_state = actual.body.lifecycle.state,
    migration_phase = actual.body.migration.phase,
    tls_leaf_sha256 = retained.tls_leaf_sha256,
  }
end

local function make_hello_envelope(
    capsule, plan, proposal, intents, sequence, controller)
  controller = controller or capsule.body.controller
  local payload = {
    pairingCredentialId = controller.credential_id,
    controllerProof = string.rep("A", 43),
    challengeNonce = proposal.session_nonce,
    supportedProtocol = assert(snapshot(plan.supported_protocol)),
  }
  if plan.envelope_minor == 1 then
    payload.receiptEpoch = plan.receipt_epoch
    payload.acknowledgedReceiptGeneration = plan.control and "0"
        or capsule.body.control.lan_version.acknowledged_receipt_generation
    payload.reconcileIntents = plan.control and {} or intents
  end
  if plan.control then
    local descriptor = plan.descriptor
    payload.transitionId = descriptor.transition_id
    payload.transitionHash = descriptor.transition_hash
    payload.controllerEpoch = descriptor.controller_epoch
    payload.controllerGeneration = descriptor.controller_generation
    payload.credentialGeneration = descriptor.credential_generation
  end
  return {
    protocol = {major = 2, minor = plan.envelope_minor},
    type = "hello.request",
    messageId = proposal.message_id,
    boardId = capsule.board_id,
    pairingCredentialId = controller.credential_id,
    keyId = controller.key_id,
    epoch = controller.epoch,
    sequence = sequence,
    sessionNonce = proposal.session_nonce,
    sentAtMs = proposal.sent_at_ms,
    expiresAtMs = proposal.expires_at_ms,
    payload = payload,
  }
end

local function redact_hello_wire(wire_body, encoded_proof)
  local field = '"controllerProof":"' .. encoded_proof .. '"'
  local replacement = '"controllerProof":"'
      .. lan_version.CONTROLLER_PROOF_MARKER .. '"'
  local first, last = string.find(wire_body, field, 1, true)
  if not first or string.find(wire_body, field, last + 1, true) then
    return nil, "hello_wire_proof_field_invalid"
  end
  return string.sub(wire_body, 1, first - 1) .. replacement
      .. string.sub(wire_body, last + 1),
    first + #'"controllerProof":"'
end

local function decode_hex_digest(value)
  if not digest(value) then return nil end
  return (string.gsub(value, "..", function(byte)
    return string.char(tonumber(byte, 16))
  end))
end

local function materialize_controller_request(
    self, capsule, controller, tls_leaf_sha256, envelope)
  local placeholder = envelope.payload.controllerProof
  local placeholder_wire, encode_err = encode_exact(self, envelope)
  if not placeholder_wire then return nil, nil, nil, encode_err end
  local template, offset_or_err = redact_hello_wire(
    placeholder_wire, placeholder)
  if not template then return nil, nil, nil, offset_or_err end
  local transcript, transcript_err = controller_challenge.request_transcript(
    template)
  local board = lan_operation_hash.base64url_decode(capsule.board_id, 16)
  local credential = lan_operation_hash.base64url_decode(
    controller.credential_id, 16)
  local proof_key
  if controller.credential_kind == "proof_key" then
    proof_key = lan_operation_hash.base64url_decode(
      controller.credential_material, 32)
  elseif controller.credential_kind == "legacy_token" then
    local token = lan_operation_hash.base64url_decode(
      controller.credential_material, 32)
    proof_key = controller_challenge.derive_proof_key(
      token, board, credential)
  end
  local session = lan_operation_hash.base64url_decode(
    envelope.sessionNonce, 16)
  local message = lan_operation_hash.base64url_decode(
    ids.nonce_from_uuid(envelope.messageId), 16)
  local tls_leaf = decode_hex_digest(tls_leaf_sha256)
  if not transcript or not proof_key or not board or not credential
      or not session or not message or not tls_leaf then
    return nil, nil, nil,
      transcript_err or "hello_controller_proof_binding_invalid"
  end
  local proof, proof_err = controller_challenge.compute(proof_key, {
    board_id = board,
    credential_id = credential,
    key_id = controller.key_id,
    board_epoch = controller.epoch,
    credential_generation = controller.generation,
    session_nonce = session,
    message_id = message,
    tls_leaf_sha256 = tls_leaf,
    request_transcript_sha256 = transcript,
  })
  if not proof then return nil, nil, nil, proof_err end
  local encoded_proof = lan_operation_hash.base64url_encode(proof)
  envelope.payload.controllerProof = encoded_proof
  local wire, wire_err = encode_exact(self, envelope)
  if not wire then return nil, nil, nil, wire_err end
  local final_template, final_offset = redact_hello_wire(wire, encoded_proof)
  local reconstructed, reconstruct_err = controller_challenge.materialize_request(
    template, encoded_proof)
  if final_template ~= template or final_offset ~= offset_or_err
      or reconstructed ~= wire then
    return nil, nil, nil,
      reconstruct_err or "hello_controller_proof_materialization_mismatch"
  end
  return wire, template, offset_or_err
end

local function materialize_new_hello(
    self, capsule, proposal, envelope, controller)
  return materialize_controller_request(
    self, capsule, controller or capsule.body.controller,
    proposal.tls_leaf_sha256, envelope)
end

local function hello_journal(
    capsule, plan, envelope, wire, template, proof_offset, generation,
    controller)
  controller = controller or capsule.body.controller
  return lan_version.application_journal({
    wire_template = template,
    wire_template_sha256 = sha256.hex(template),
    wire_sha256 = sha256.hex(wire),
    wire_length = tostring(#wire),
    token_value_offset = proof_offset,
    pairing_credential_id = controller.credential_id,
    credential_generation = controller.generation,
    sequence = envelope.sequence,
    message_id = envelope.messageId,
    session_nonce = envelope.sessionNonce,
    sent_at_ms = envelope.sentAtMs,
    expires_at_ms = envelope.expiresAtMs,
    kind = plan.kind,
    protocol_minor = plan.envelope_minor,
    transition_generation = generation,
  })
end

local function controller_for_credential(capsule, credential_id)
  local controller = capsule.body.controller
  if controller.credential_id == credential_id then return controller end
  local rotation = capsule.body.controller_rotation
  if type(rotation) == "table" then
    if rotation.candidate.credential_id == credential_id then
      return rotation.candidate
    end
    if rotation.retiring.credential_id == credential_id then
      return rotation.retiring
    end
  end
  return nil
end

local function materialized_hello(self, capsule, journal)
  local controller = controller_for_credential(
    capsule, journal.pairing_credential_id)
  if not controller then return nil, nil, "hello_journal_controller_absent" end
  local proof_material = controller.credential_material
  if controller.credential_kind == "legacy_token" then
    local token = lan_operation_hash.base64url_decode(proof_material, 32)
    local board = lan_operation_hash.base64url_decode(capsule.board_id, 16)
    local credential = lan_operation_hash.base64url_decode(
      controller.credential_id, 16)
    local proof_key, proof_err = controller_challenge.derive_proof_key(
      token, board, credential)
    if not proof_key then return nil, nil, proof_err end
    proof_material = lan_operation_hash.base64url_encode(proof_key)
  elseif controller.credential_kind ~= "proof_key" then
    return nil, nil, "hello_controller_proof_key_required"
  end
  local wire, wire_err = lan_version.materialize_application_hello(
    journal, capsule.board_id, controller.key_id,
    controller.epoch, controller.credential_id,
    controller.generation, proof_material,
    capsule.body.identity.pin_sha256)
  if not wire then return nil, nil, wire_err end
  local decoded, decode_err = decode_exact_evidence(
    self, wire, journal.wire_sha256, "hello_request")
  if not decoded then return nil, nil, decode_err end
  local valid, valid_err = frame.validate(
    decoded, capsule.board_id, controller.credential_id,
    {expected_minor = journal.protocol_minor})
  if valid ~= true or decoded.type ~= "hello.request"
      or decoded.messageId ~= journal.message_id
      or decoded.sequence ~= journal.sequence
      or decoded.sessionNonce ~= journal.session_nonce then
    return nil, nil, valid_err or "hello_journal_readback_mismatch"
  end
  return wire, decoded
end

local function hello_result_descriptor(capsule, plan, wire, envelope, proposal)
  return {
    kind = "HELLO_COMMITTED",
    board_id = capsule.board_id,
    parent_id = capsule.parent_id,
    capsule_generation = capsule.generation,
    capsule_digest = capsule.digest,
    hello_kind = plan.kind,
    protocol_minor = plan.envelope_minor,
    pairing_credential_id = envelope.pairingCredentialId,
    message_id = envelope.messageId,
    sent_at_ms = envelope.sentAtMs,
    sequence = envelope.sequence,
    epoch = envelope.epoch,
    session_binding = envelope.sessionNonce,
    socket_marker = proposal.socket_marker,
    transport_generation = proposal.transport_generation,
    request_digest = sha256.hex(wire),
    exact_request = wire,
  }
end

local function reserve_upgrade_if_ready(
    self, current, proposal, unresolved)
  local state = current.body.control.lan_version
  if unresolved or current.body.migration.phase ==
      capsule_schema.MIGRATION_PHASE.COPIED_UNVERIFIED
      or state.compatibility_established ~= true
      or state.transition_state ~= lan_version.STATE.ACTIVE_BASELINE
      or state.legacy_peer_confirmed == true
      or state.application_journal ~= false
      or state.application_result_journal ~= false then
    return current
  end
  if state.controller_identity_initialized ~= true
      or state.controller_epoch == "0"
      or state.controller_generation == "0" then
    return nil, "lan_controller_identity_unavailable"
  end
  local next_controller_generation = uint.increment(
    state.controller_generation)
  if not uint.valid(next_controller_generation, 20) then
    return nil, "lan_controller_generation_exhausted"
  end
  local descriptor = {
    transition_id = proposal.message_id,
    transition_hash = "pending",
    controller_epoch = state.controller_epoch,
    controller_generation = next_controller_generation,
    board_id = current.board_id,
    pairing_credential_id = current.body.controller.credential_id,
    key_id = current.body.controller.key_id,
    board_epoch = current.body.controller.epoch,
    credential_generation = current.body.controller.generation,
    target_minor = protocol_contract.v2.lan.current_minor,
  }
  descriptor.transition_hash = lan_transition_hash.calculate({
    transition_id = descriptor.transition_id,
    pairing_credential_id = descriptor.pairing_credential_id,
    board_id = descriptor.board_id,
    controller_epoch = descriptor.controller_epoch,
    controller_generation = descriptor.controller_generation,
    board_epoch = descriptor.board_epoch,
    key_id = descriptor.key_id,
    credential_generation = descriptor.credential_generation,
  })
  if not descriptor.transition_hash then
    return nil, "lan_transition_hash_failed"
  end
  local reserved, reserve_err = lan_version.reserve_upgrade_transition(
    state, false, descriptor)
  if not reserved then return nil, reserve_err end
  local body = assert(snapshot(current.body))
  body.control.lan_version = reserved
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return committed
end

local function reserve_target_commit_if_ready(self, current)
  local state = current.body.control.lan_version
  if state.transition_state ~= lan_version.STATE.PREPARED_TARGET
      or state.commit_intent == true then
    return current
  end
  local reserved, reserve_err = lan_version.reserve_target_commit(state)
  if not reserved then return nil, reserve_err end
  local body = assert(snapshot(current.body))
  body.control.lan_version = reserved
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return committed
end

local function retain_hello(self, proposal, envelope, wire, plan)
  self._hello_by_session = {
    [proposal.session_nonce] = {
      request = assert(snapshot(envelope)),
      plan = assert(snapshot(plan)),
      request_digest = sha256.hex(wire),
      message_id = envelope.messageId,
      socket_marker = proposal.socket_marker,
      transport_generation = proposal.transport_generation,
    },
  }
end

function adapter:prepare_hello(scope, proposal, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(self, marker, HELLO_MARKER)
  if not current then return nil, stable_marker end
  if current.body.lifecycle.state ~= "ACTIVE"
      or current.body.migration.phase == capsule_schema.MIGRATION_PHASE.QUARANTINED
      or next(current.body.controller) == nil then
    return nil, "hello_capsule_not_ready"
  end
  local value, proposal_err = snapshot(proposal)
  if not value or not exact_keys(value, HELLO_PROPOSAL)
      or not capsule_schema.valid_parent_id(value.message_id)
      or not board_identity.valid(value.session_nonce)
      or not uint.valid(value.sent_at_ms, 20)
      or not uint.valid(value.expires_at_ms, 20)
      or uint.compare(value.expires_at_ms, value.sent_at_ms) <= 0
      or type(value.socket_marker) ~= "string"
      or not nonnegative_integer(value.transport_generation) then
    return nil, proposal_err or "hello_proposal_invalid"
  end
  local tls_rotation = current.body.tls_rotation or false
  local active_tls_pin = current.body.identity.pin_sha256
  local probe_tls_pin = type(tls_rotation) == "table"
      and tls_rotation.phase == "ProbeNew"
      and tls_rotation.candidate.certificate_sha256 or nil
  if not digest(value.tls_leaf_sha256)
      or (active_tls_pin ~= value.tls_leaf_sha256
        and probe_tls_pin ~= value.tls_leaf_sha256) then
    return nil, "hello_tls_leaf_binding_invalid"
  end
  local intents, unresolved, intents_err = capsule_reconcile_intents(current)
  if not intents then return nil, intents_err end
  local advanced, advance_err = reserve_upgrade_if_ready(
    self, current, value, unresolved)
  if not advanced then return nil, advance_err end
  current = advanced
  advanced, advance_err = reserve_target_commit_if_ready(self, current)
  if not advanced then return nil, advance_err end
  current = advanced
  local plan, plan_err = lan_version.hello_plan(
    current.body.control.lan_version, unresolved)
  if not plan then return nil, plan_err end

  if plan.control then
    local envelope = make_hello_envelope(
      current, plan, value, {},
      tostring(protocol_contract.v2.lan.control_sequence))
    local valid, valid_err = lan_version.validate_hello_request(
      plan, envelope.payload, current.body.controller.epoch,
      current.body.controller.generation)
    if not valid then return nil, valid_err end
    local wire, _, _, wire_err = materialize_new_hello(
      self, current, value, envelope)
    if not wire then return nil, wire_err end
    local frame_ok, frame_err = frame.validate(
      envelope, self._board_id, current.body.controller.credential_id,
      {expected_minor = plan.envelope_minor})
    if frame_ok ~= true then return nil, frame_err end
    retain_hello(self, value, envelope, wire, plan)
    return hello_result_descriptor(current, plan, wire, envelope, value)
  end

  local state = current.body.control.lan_version
  local journal = state.application_journal ~= false
      and lan_version.application_journal(state.application_journal) or nil
  if journal and (journal.kind ~= plan.kind
      or journal.protocol_minor ~= plan.envelope_minor) then
    return nil, "hello_journal_plan_mismatch"
  end
  local needs_write = journal == nil
      or uint.compare(value.sent_at_ms, journal.expires_at_ms) > 0
  if needs_write then
    local hello_controller = current.body.controller
    local rotation = current.body.controller_rotation
    if type(rotation) == "table"
        and rotation.phase == "COMMIT_UNCERTAIN" then
      if self._rotation_candidate_probe_next ~= false then
        hello_controller = rotation.candidate
        self._rotation_candidate_probe_next = false
      else
        hello_controller = rotation.retiring
        self._rotation_candidate_probe_next = true
      end
    end
    local sequence = uint.increment(current.body.control.last_reserved_sequence)
    local envelope = make_hello_envelope(
      current, plan, value, intents, sequence, hello_controller)
    local valid, valid_err = lan_version.validate_hello_request(
      plan, envelope.payload, hello_controller.epoch,
      hello_controller.generation)
    if not valid then return nil, valid_err end
    local wire, template, proof_offset, wire_err = materialize_new_hello(
      self, current, value, envelope, hello_controller)
    if not wire then return nil, wire_err end
    local frame_ok, frame_err = frame.validate(
      envelope, self._board_id, hello_controller.credential_id,
      {expected_minor = plan.envelope_minor})
    if frame_ok ~= true then return nil, frame_err end
    local next_generation = uint.increment(state.transition_generation)
    local candidate_journal, journal_err = hello_journal(
      current, plan, envelope, wire, template, proof_offset,
      next_generation, hello_controller)
    if not candidate_journal then return nil, journal_err end
    local next_state
    if journal == nil then
      next_state, journal_err = lan_version.reserve_application_hello(
        state, candidate_journal, unresolved)
    else
      next_state, journal_err = lan_version.refresh_application_hello(
        state, candidate_journal, unresolved)
    end
    if not next_state then return nil, journal_err end
    local body = assert(snapshot(current.body))
    body.control.lan_version = next_state
    body.control.last_reserved_sequence = sequence
    local committed, commit_err = commit_body(self, current, body)
    if not committed then return nil, commit_err end
    current = committed
    journal = assert(lan_version.application_journal(
      current.body.control.lan_version.application_journal))
  end
  local wire, envelope, materialize_err = materialized_hello(
    self, current, journal)
  if not wire then return nil, materialize_err end
  retain_hello(self, value, envelope, wire, plan)
  return hello_result_descriptor(current, plan, wire, envelope, value)
end

marker_current = function(self, marker, allowed)
  local stable, marker_err = snapshot(marker)
  if not stable or not exact_keys(stable, allowed)
      or (allowed.board_id and stable.board_id ~= self._board_id)
      or (allowed.parent_id and stable.parent_id ~= self._parent_id)
      or not uint.valid(stable.capsule_generation, 20)
      or not digest(stable.capsule_digest) then
    return nil, marker_err or "capsule_marker_invalid"
  end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  if current.generation ~= stable.capsule_generation
      or current.digest ~= stable.capsule_digest then
    return nil, "capsule_marker_stale"
  end
  return current, stable
end

local ROTATION_MARKER = {
  actor_generation = true, context_incarnation = true,
  verified_board_id = true, capsule_generation = true,
  capsule_digest = true, session_binding = true, socket_marker = true,
  transport_generation = true,
}

local ROTATION_PROPOSAL = {
  kind = true, stage = true, message_id = true,
  sent_at_ms = true, expires_at_ms = true,
  rotation_id = true, candidate_credential_id = true,
}

local ROTATION_STAGE = {
  prepare = {
    uncertain = "PREPARE_UNCERTAIN", result = "BOARD_PREPARED",
    request_type = "controller.rotate.prepare",
  },
  prove = {
    uncertain = "PROVE_UNCERTAIN", result = "NEW_PROVEN",
    request_type = "controller.rotate.prove",
  },
  commit = {
    uncertain = "COMMIT_UNCERTAIN", result = "FINALIZE_PENDING",
    request_type = "controller.rotate.commit",
  },
}

local function rotation_attempt_generation(rotation)
  return type(rotation) == "table"
      and uint.increment(rotation.attempt_generation) or "1"
end

local function stable_rotation_proposal(value, expected_stage)
  local stable, proposal_err = snapshot(value)
  if not stable or not exact_keys(stable, ROTATION_PROPOSAL)
      or stable.kind ~= "ROTATION_PROPOSAL"
      or stable.stage ~= expected_stage
      or not capsule_schema.valid_parent_id(stable.message_id)
      or not uint.valid(stable.sent_at_ms, 20)
      or not uint.valid(stable.expires_at_ms, 20)
      or uint.compare(stable.expires_at_ms, stable.sent_at_ms) <= 0 then
    return nil, proposal_err or "controller_rotation_proposal_invalid"
  end
  if expected_stage == "prepare" then
    if not capsule_schema.valid_parent_id(stable.rotation_id)
        or not board_identity.valid(stable.candidate_credential_id) then
      return nil, "controller_rotation_identity_invalid"
    end
  elseif stable.rotation_id ~= false
      or stable.candidate_credential_id ~= false then
    return nil, "controller_rotation_proposal_identity_unexpected"
  end
  return stable
end

local function rotation_request(
    self, current, stage, proposal, marker, transaction)
  local controller = current.body.controller
  local proof_controller = stage == "prepare"
      and controller or transaction.candidate
  local sequence = uint.increment(current.body.control.last_reserved_sequence)
  local minor = lan_version.expected_minor(current.body.control.lan_version)
  if minor ~= protocol_contract.v2.lan.current_minor or sequence == nil
      or current.body.control.outbound_epoch ~= controller.epoch then
    return nil, nil, "controller_rotation_protocol_not_ready"
  end
  local payload = {
    proofCredentialId = proof_controller.credential_id,
    controllerProof = string.rep("A", 43),
    challengeNonce = marker.session_binding,
    rotationId = transaction.rotation_id,
    rotationHash = transaction.rotation_hash,
  }
  if stage == "prepare" then
    payload.candidateCredentialId = transaction.candidate.credential_id
    payload.candidateKeyId = transaction.candidate.key_id
    payload.candidateGeneration = transaction.candidate.generation
  end
  local envelope = {
    protocol = {major = 2, minor = minor},
    type = ROTATION_STAGE[stage].request_type,
    messageId = proposal.message_id,
    boardId = current.board_id,
    pairingCredentialId = controller.credential_id,
    keyId = controller.key_id,
    epoch = current.body.control.outbound_epoch,
    sequence = sequence,
    sessionNonce = marker.session_binding,
    sentAtMs = proposal.sent_at_ms,
    expiresAtMs = proposal.expires_at_ms,
    payload = payload,
  }
  local wire, _, _, wire_err = materialize_controller_request(
    self, current, proof_controller,
    current.body.identity.pin_sha256, envelope)
  if not wire then return nil, nil, wire_err end
  local decoded_ok, decoded = pcall(self._decode_json, wire)
  if not decoded_ok or type(decoded) ~= "table"
      or type(decoded.payload) ~= "table" then
    return nil, nil, "controller_rotation_request_decode_failed"
  end
  envelope.payload.controllerProof = decoded.payload.controllerProof
  local valid, valid_err = frame.validate(
    envelope, self._board_id, controller.credential_id,
    {expected_minor = minor})
  if valid ~= true then return nil, nil, valid_err end
  return {
    message_id = proposal.message_id,
    sequence = sequence,
    epoch = current.body.control.outbound_epoch,
    request_digest = sha256.hex(wire),
    exact_request = wire,
  }, envelope
end

function adapter:prepare_controller_rotation(
    scope, stage, proposal, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local definition = ROTATION_STAGE[stage]
  if not definition then return nil, "controller_rotation_stage_invalid" end
  local current, stable_marker = marker_current(
    self, marker, ROTATION_MARKER)
  if not current then return nil, stable_marker end
  local stable, proposal_err = stable_rotation_proposal(proposal, stage)
  if not stable then return nil, proposal_err end
  if stable_marker.verified_board_id ~= self._board_id
      or type(stable_marker.session_binding) ~= "string"
      or #stable_marker.session_binding == 0
      or type(stable_marker.socket_marker) ~= "string"
      or #stable_marker.socket_marker == 0
      or not nonnegative_integer(stable_marker.transport_generation)
      or current.body.lifecycle.state ~= "ACTIVE"
      or current.body.controller.credential_kind ~= "proof_key"
      or next(current.body.intents) ~= nil then
    return nil, "controller_rotation_precondition_failed"
  end
  local transaction = current.body.controller_rotation
  if stage == "prepare" and transaction == false then
    local candidate_key_id = uint.increment(current.body.controller.key_id)
    local candidate_generation = uint.increment(
      current.body.controller.generation)
    if not candidate_key_id or not candidate_generation then
      return nil, "controller_rotation_generation_exhausted"
    end
    local plan, plan_err = controller_rotation_domain.plan(
      self._board_id, current.body.controller,
      stable.rotation_id, stable.candidate_credential_id,
      candidate_key_id, candidate_generation)
    if not plan then return nil, plan_err end
    transaction = {
      phase = definition.uncertain,
      rotation_id = plan.rotation_id,
      rotation_hash = plan.rotation_hash,
      candidate = plan.candidate,
      retiring = plan.active,
      attempt_generation = "1",
      attempt_kind = stage,
      message_id = stable.message_id,
      request_digest = string.rep("0", 64),
    }
  elseif type(transaction) ~= "table"
      or (transaction.phase ~= definition.uncertain
        and not (stage == "prove" and transaction.phase == "BOARD_PREPARED")
        and not (stage == "commit" and transaction.phase == "NEW_PROVEN")) then
    return nil, "controller_rotation_phase_invalid"
  else
    transaction = assert(snapshot(transaction))
    transaction.phase = definition.uncertain
    transaction.attempt_generation = assert(
      rotation_attempt_generation(current.body.controller_rotation))
    transaction.attempt_kind = stage
    transaction.message_id = stable.message_id
    transaction.request_digest = string.rep("0", 64)
  end
  local request, _, request_err = rotation_request(
    self, current, stage, stable, stable_marker, transaction)
  if not request then return nil, request_err end
  transaction.request_digest = request.request_digest
  local body = assert(snapshot(current.body))
  body.controller_rotation = transaction
  body.control.last_reserved_sequence = request.sequence
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return {
    kind = "CONTROLLER_ROTATION_ATTEMPT_COMMITTED",
    board_id = self._board_id,
    parent_id = self._parent_id,
    capsule_generation = committed.generation,
    capsule_digest = committed.digest,
    rotation_phase = transaction.phase,
    rotation_id = transaction.rotation_id,
    rotation_hash = transaction.rotation_hash,
    attempt_generation = transaction.attempt_generation,
    message_id = request.message_id,
    sequence = request.sequence,
    epoch = request.epoch,
    request_digest = request.request_digest,
    exact_request = request.exact_request,
  }
end

function adapter:apply_controller_rotation_result(scope, evidence, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(
    self, marker, ROTATION_MARKER)
  if not current then return nil, stable_marker end
  local transaction = current.body.controller_rotation
  local stable, evidence_err = snapshot(evidence)
  if not stable or not exact_keys(stable, {
      exact_result = true, result_payload_digest = true,
      stage = true, message_id = true,
    }) or not ROTATION_STAGE[stable.stage]
      or type(transaction) ~= "table"
      or stable.message_id ~= transaction.message_id
      or type(stable.exact_result) ~= "string"
      or not digest(stable.result_payload_digest)
      or sha256.hex(stable.exact_result) ~= stable.result_payload_digest then
    return nil, evidence_err or "controller_rotation_result_evidence_invalid"
  end
  local definition = ROTATION_STAGE[stable.stage]
  if type(transaction) ~= "table"
      or transaction.phase ~= definition.uncertain then
    return nil, "controller_rotation_result_phase_invalid"
  end
  local result, decode_err = decode_exact_evidence(
    self, stable.exact_result, stable.result_payload_digest,
    "controller_rotation_result")
  if not result then return nil, decode_err end
  local controller = current.body.controller
  local valid, valid_err = frame.validate(
    result, self._board_id, controller.credential_id,
    {expected_minor = protocol_contract.v2.lan.current_minor})
  local expected_type = definition.request_type .. ".result"
  if valid ~= true or result.type ~= expected_type
      or result.correlationId ~= stable.message_id
      or result.sessionNonce ~= stable_marker.session_binding
      or result.pairingCredentialId ~= controller.credential_id
      or result.keyId ~= controller.key_id
      or result.epoch ~= controller.epoch
      or not controller_rotation_domain.result_matches(
        {rotation_id = transaction.rotation_id,
         rotation_hash = transaction.rotation_hash,
         active = transaction.retiring,
         candidate = transaction.candidate},
        result.payload,
        stable.stage == "prepare" and "PREPARED"
          or stable.stage == "prove" and "NEW_PROVEN"
          or "COMMIT_REBOOT_REQUIRED") then
    return nil, valid_err or "controller_rotation_result_binding_invalid"
  end
  local body = assert(snapshot(current.body))
  body.controller_rotation.phase = definition.result
  body.controller_rotation.attempt_kind = false
  body.controller_rotation.message_id = false
  body.controller_rotation.request_digest = false
  if stable.stage == "commit" then
    body.controller = assert(snapshot(transaction.candidate))
  end
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return {
    kind = "CONTROLLER_ROTATION_RESULT_APPLIED",
    board_id = self._board_id,
    parent_id = self._parent_id,
    capsule_generation = committed.generation,
    capsule_digest = committed.digest,
    rotation_phase = body.controller_rotation.phase,
    rotation_id = transaction.rotation_id,
    rotation_hash = transaction.rotation_hash,
    reboot_required = stable.stage == "commit",
  }
end

function adapter:controller_rotation_status(scope)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  local value = current.body.controller_rotation
  return value == false and {
    phase = false,
    capsule_generation = current.generation,
    capsule_digest = current.digest,
  } or {
    phase = value.phase,
    rotation_id = value.rotation_id,
    rotation_hash = value.rotation_hash,
    attempt_generation = value.attempt_generation,
    capsule_generation = current.generation,
    capsule_digest = current.digest,
  }
end

function adapter:tls_identity_rotation_status(scope)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  local value = current.body.tls_rotation or false
  if value == false then
    return {
      phase = false,
      active_pin_sha256 = current.body.identity.pin_sha256 or false,
      active_spki_sha256 = current.body.identity.tls_spki_sha256 or false,
      capsule_generation = current.generation,
      capsule_digest = current.digest,
    }
  end
  local stable_attempt = false
  if value.attempt ~= false then
    stable_attempt = assert(snapshot(value.attempt))
  end
  return {
    phase = value.phase,
    rotation_id = value.rotation_id,
    rotation_hash = value.rotation_hash,
    active_pin_sha256 = current.body.identity.pin_sha256,
    active_spki_sha256 = current.body.identity.tls_spki_sha256 or false,
    candidate = assert(snapshot(value.candidate)),
    retiring = assert(snapshot(value.retiring)),
    probe_deadline_epoch_ms = value.probe_deadline_epoch_ms,
    grace_deadline_epoch_ms = value.grace_deadline_epoch_ms,
    attempt = stable_attempt,
    capsule_generation = current.generation,
    capsule_digest = current.digest,
  }
end

function adapter:begin_tls_identity_rotation(scope, plan)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  if current.body.lifecycle.state ~= "ACTIVE"
      or (current.body.tls_rotation ~= nil
        and current.body.tls_rotation ~= false)
      or type(current.body.identity.pin_sha256) ~= "string" then
    return nil, "tls_identity_rotation_precondition_failed"
  end
  local transaction, transaction_err = tls_identity_rotation.begin(
    current.body.identity, plan)
  if not transaction then return nil, transaction_err end
  local body = assert(snapshot(current.body))
  body.tls_rotation = transaction
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return self:tls_identity_rotation_status(scope)
end

function adapter:advance_tls_identity_rotation(
    scope, expected_phase, next_phase, deadline_epoch_ms)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  local transaction = current.body.tls_rotation or false
  if type(transaction) ~= "table" or transaction.phase ~= expected_phase then
    return nil, "tls_identity_rotation_phase_stale"
  end
  local advanced, advance_err = tls_identity_rotation.advance(
    transaction, next_phase, deadline_epoch_ms)
  if not advanced then return nil, advance_err end
  local body = assert(snapshot(current.body))
  body.tls_rotation = advanced
  if next_phase == "GraceOld" then
    body.identity.pin_sha256 = advanced.candidate.certificate_sha256
    body.identity.tls_spki_sha256 = advanced.candidate.spki_sha256
  end
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return self:tls_identity_rotation_status(scope)
end

function adapter:finish_tls_identity_rotation(scope, abort_unproven)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  local transaction = current.body.tls_rotation or false
  local abort_allowed = abort_unproven == true and type(transaction) == "table"
      and (transaction.phase == "StagedNew"
        or transaction.phase == "ProbeNew")
  local finalize_allowed = abort_unproven ~= true
      and type(transaction) == "table" and transaction.phase == "Finalized"
  if not abort_allowed and not finalize_allowed then
    return nil, "tls_identity_rotation_finish_invalid"
  end
  local body = assert(snapshot(current.body))
  body.tls_rotation = false
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return self:tls_identity_rotation_status(scope)
end

local TLS_ROTATION_MARKER = {
  actor_generation = true, context_incarnation = true,
  verified_board_id = true, tls_leaf_sha256 = true,
  capsule_generation = true, capsule_digest = true,
  session_binding = true, socket_marker = true,
  transport_generation = true,
}

local TLS_ROTATION_PROPOSAL = {
  kind = true, stage = true, message_id = true,
  sent_at_ms = true, expires_at_ms = true,
}

local TLS_ROTATION_RESULT_STATE = {
  stage = "STAGED_NEW", probe = "PROBE_NEW",
  activate = "GRACE_OLD", finalize = "FINALIZED",
}

local TLS_STAGE_PACKAGE_FIELDS = {
  fromGeneration = true, candidateGeneration = true,
  candidateCertificateSha256 = true, candidateSpkiSha256 = true,
  candidatePrivateKeySha256 = true, candidateNotBeforeEpochMs = true,
  candidateNotAfterEpochMs = true, activationNotBeforeEpochMs = true,
  activationNotAfterEpochMs = true, vendorSignature = true,
  certificateDer = true, senderEphemeralPublicKey = true,
  wrapNonce = true, encryptedPrivateKey = true, authenticationTag = true,
}

local function tls_digest_b64(hexadecimal)
  local raw = decode_hex_digest(hexadecimal)
  return raw and lan_operation_hash.base64url_encode(raw) or nil
end

local function tls_rotation_proposal(value, stage)
  local stable, proposal_err = snapshot(value)
  if not stable or not exact_keys(stable, TLS_ROTATION_PROPOSAL)
      or stable.kind ~= "TLS_ROTATION_PROPOSAL"
      or stable.stage ~= stage
      or not capsule_schema.valid_parent_id(stable.message_id)
      or not uint.valid(stable.sent_at_ms, 20)
      or not uint.valid(stable.expires_at_ms, 20)
      or uint.compare(stable.expires_at_ms, stable.sent_at_ms) <= 0 then
    return nil, proposal_err or "tls_identity_rotation_proposal_invalid"
  end
  return stable
end

function adapter:prepare_tls_identity_rotation_attempt(
    scope, stage, proposal, command, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  if stage ~= "stage" and stage ~= "probe"
      and stage ~= "activate" and stage ~= "finalize" then
    return nil, "tls_identity_rotation_stage_invalid"
  end
  local current, stable_marker = marker_current(
    self, marker, TLS_ROTATION_MARKER)
  if not current then return nil, stable_marker end
  local stable_proposal, proposal_err = tls_rotation_proposal(proposal, stage)
  local stable_command, command_err = snapshot(command)
  if not stable_proposal or not stable_command
      or stable_marker.verified_board_id ~= self._board_id
      or not digest(stable_marker.tls_leaf_sha256)
      or current.body.lifecycle.state ~= "ACTIVE"
      or current.body.controller.credential_kind ~= "proof_key"
      or next(current.body.intents) ~= nil then
    return nil, proposal_err or command_err
      or "tls_identity_rotation_precondition_failed"
  end
  local transaction = current.body.tls_rotation or false
  local package
  if stage == "stage" then
    if transaction ~= false or not exact_keys(stable_command, {
        plan = true, package = true,
      }) or type(stable_command.plan) ~= "table"
        or not exact_keys(stable_command.package, TLS_STAGE_PACKAGE_FIELDS) then
      return nil, "tls_identity_rotation_stage_command_invalid"
    end
    transaction, command_err = tls_identity_rotation.begin(
      current.body.identity, stable_command.plan)
    if not transaction then return nil, command_err end
    package = assert(snapshot(stable_command.package))
    if package.fromGeneration ~= transaction.retiring.generation
        or package.candidateGeneration ~= transaction.candidate.generation
        or package.candidateCertificateSha256 ~=
          tls_digest_b64(transaction.candidate.certificate_sha256)
        or package.candidateSpkiSha256 ~=
          tls_digest_b64(transaction.candidate.spki_sha256)
        or package.candidateNotBeforeEpochMs ~=
          transaction.candidate.not_before_epoch_ms
        or package.candidateNotAfterEpochMs ~=
          transaction.candidate.not_after_epoch_ms then
      return nil, "tls_identity_rotation_package_plan_mismatch"
    end
  else
    if type(transaction) ~= "table" or transaction.attempt ~= false
        or not exact_keys(stable_command,
          stage == "finalize" and {} or {deadline_epoch_ms = true})
        or (stage ~= "finalize"
          and (not uint.valid(stable_command.deadline_epoch_ms, 20)
            or stable_command.deadline_epoch_ms == "0")) then
      return nil, "tls_identity_rotation_command_invalid"
    end
    local expected = stage == "probe" and "StagedNew"
      or stage == "activate" and "NewAuthenticated"
      or "GraceOld"
    if transaction.phase ~= expected then
      return nil, "tls_identity_rotation_phase_stale"
    end
    if stage == "probe" then
      transaction, command_err = tls_identity_rotation.advance(
        transaction, "ProbeNew", stable_command.deadline_epoch_ms)
    elseif stage == "activate" then
      transaction, command_err = tls_identity_rotation.advance(
        transaction, "GraceOld", stable_command.deadline_epoch_ms)
    end
    if not transaction then return nil, command_err end
  end
  local sequence = uint.increment(current.body.control.last_reserved_sequence)
  local minor = lan_version.expected_minor(current.body.control.lan_version)
  if sequence == nil or minor ~= protocol_contract.v2.lan.current_minor then
    return nil, "tls_identity_rotation_protocol_not_ready"
  end
  local payload = package or {}
  payload.proofCredentialId = current.body.controller.credential_id
  payload.controllerProof = string.rep("A", 43)
  payload.challengeNonce = stable_marker.session_binding
  payload.rotationId = transaction.rotation_id
  payload.rotationHash = tls_digest_b64(transaction.rotation_hash)
  if stage == "probe" then
    payload.probeDeadlineEpochMs = stable_command.deadline_epoch_ms
  elseif stage == "activate" then
    payload.graceDeadlineEpochMs = stable_command.deadline_epoch_ms
  end
  local envelope = {
    protocol = {major = 2, minor = minor},
    type = "tls.rotate." .. stage,
    messageId = stable_proposal.message_id,
    boardId = current.board_id,
    pairingCredentialId = current.body.controller.credential_id,
    keyId = current.body.controller.key_id,
    epoch = current.body.control.outbound_epoch,
    sequence = sequence,
    sessionNonce = stable_marker.session_binding,
    sentAtMs = stable_proposal.sent_at_ms,
    expiresAtMs = stable_proposal.expires_at_ms,
    payload = payload,
  }
  local wire, _, _, wire_err = materialize_controller_request(
    self, current, current.body.controller,
    stable_marker.tls_leaf_sha256, envelope)
  if not wire then return nil, wire_err end
  local decoded_ok, decoded = pcall(self._decode_json, wire)
  if not decoded_ok or type(decoded) ~= "table"
      or type(decoded.payload) ~= "table" then
    return nil, "tls_identity_rotation_request_decode_failed"
  end
  envelope.payload.controllerProof = decoded.payload.controllerProof
  local valid, valid_err = frame.validate(
    envelope, self._board_id, current.body.controller.credential_id,
    {expected_minor = minor})
  if valid ~= true then return nil, valid_err end
  transaction, command_err = tls_identity_rotation.with_attempt(
    transaction, stage, stable_proposal.message_id, wire)
  if not transaction then return nil, command_err end
  local body = assert(snapshot(current.body))
  body.tls_rotation = transaction
  body.control.last_reserved_sequence = sequence
  if stage == "activate" then
    body.identity.pin_sha256 = transaction.candidate.certificate_sha256
    body.identity.tls_spki_sha256 = transaction.candidate.spki_sha256
  end
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return {
    kind = "TLS_ROTATION_ATTEMPT_COMMITTED",
    board_id = self._board_id,
    parent_id = self._parent_id,
    capsule_generation = committed.generation,
    capsule_digest = committed.digest,
    stage = stage,
    rotation_id = transaction.rotation_id,
    rotation_hash = transaction.rotation_hash,
    message_id = stable_proposal.message_id,
    sequence = sequence,
    epoch = current.body.control.outbound_epoch,
    request_digest = transaction.attempt.request_digest,
    exact_request = transaction.attempt.exact_request,
  }
end

function adapter:retry_tls_identity_rotation_attempt(
    scope, proposal, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(
    self, marker, TLS_ROTATION_MARKER)
  if not current then return nil, stable_marker end
  local transaction = current.body.tls_rotation or false
  local attempt = type(transaction) == "table" and transaction.attempt or false
  local stage = type(attempt) == "table" and attempt.kind or nil
  local stable_proposal, proposal_err = tls_rotation_proposal(proposal, stage)
  local expected_phase = stage == "stage" and "StagedNew"
      or stage == "probe" and "ProbeNew"
      or stage == "activate" and "GraceOld"
      or stage == "finalize" and "GraceOld" or nil
  if not stable_proposal or expected_phase == nil
      or transaction.phase ~= expected_phase
      or stable_marker.verified_board_id ~= self._board_id
      or not digest(stable_marker.tls_leaf_sha256)
      or current.body.lifecycle.state ~= "ACTIVE"
      or current.body.controller.credential_kind ~= "proof_key"
      or next(current.body.intents) ~= nil then
    return nil, proposal_err or "tls_identity_rotation_retry_precondition_failed"
  end
  local old_ok, old_request = pcall(
    self._decode_json, attempt.exact_request)
  local payload = old_ok and type(old_request) == "table"
      and snapshot(old_request.payload) or nil
  if not payload or payload.rotationId ~= transaction.rotation_id
      or payload.rotationHash ~= tls_digest_b64(transaction.rotation_hash) then
    return nil, "tls_identity_rotation_retry_request_lost"
  end
  payload.proofCredentialId = current.body.controller.credential_id
  payload.controllerProof = string.rep("A", 43)
  payload.challengeNonce = stable_marker.session_binding
  local sequence = uint.increment(current.body.control.last_reserved_sequence)
  local minor = lan_version.expected_minor(current.body.control.lan_version)
  if sequence == nil or minor ~= protocol_contract.v2.lan.current_minor then
    return nil, "tls_identity_rotation_protocol_not_ready"
  end
  local envelope = {
    protocol = {major = 2, minor = minor},
    type = "tls.rotate." .. stage,
    messageId = stable_proposal.message_id,
    boardId = current.board_id,
    pairingCredentialId = current.body.controller.credential_id,
    keyId = current.body.controller.key_id,
    epoch = current.body.control.outbound_epoch,
    sequence = sequence,
    sessionNonce = stable_marker.session_binding,
    sentAtMs = stable_proposal.sent_at_ms,
    expiresAtMs = stable_proposal.expires_at_ms,
    payload = payload,
  }
  local wire, _, _, wire_err = materialize_controller_request(
    self, current, current.body.controller,
    stable_marker.tls_leaf_sha256, envelope)
  if not wire then return nil, wire_err end
  local decoded_ok, decoded = pcall(self._decode_json, wire)
  if not decoded_ok or type(decoded) ~= "table"
      or type(decoded.payload) ~= "table" then
    return nil, "tls_identity_rotation_retry_decode_failed"
  end
  envelope.payload.controllerProof = decoded.payload.controllerProof
  local valid, valid_err = frame.validate(
    envelope, self._board_id, current.body.controller.credential_id,
    {expected_minor = minor})
  if valid ~= true then return nil, valid_err end
  local retried, retry_err = tls_identity_rotation.replace_attempt(
    transaction, stable_proposal.message_id, wire)
  if not retried then return nil, retry_err end
  local body = assert(snapshot(current.body))
  body.tls_rotation = retried
  body.control.last_reserved_sequence = sequence
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return {
    kind = "TLS_ROTATION_ATTEMPT_COMMITTED",
    board_id = self._board_id,
    parent_id = self._parent_id,
    capsule_generation = committed.generation,
    capsule_digest = committed.digest,
    stage = stage,
    rotation_id = retried.rotation_id,
    rotation_hash = retried.rotation_hash,
    message_id = stable_proposal.message_id,
    sequence = sequence,
    epoch = current.body.control.outbound_epoch,
    request_digest = retried.attempt.request_digest,
    exact_request = retried.attempt.exact_request,
  }
end

function adapter:apply_tls_identity_rotation_result(scope, evidence, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(
    self, marker, TLS_ROTATION_MARKER)
  if not current then return nil, stable_marker end
  local transaction = current.body.tls_rotation or false
  local stable, evidence_err = snapshot(evidence)
  if type(transaction) ~= "table" or type(transaction.attempt) ~= "table"
      or not stable or not exact_keys(stable, {
        exact_result = true, result_payload_digest = true,
        stage = true, message_id = true,
      }) or stable.stage ~= transaction.attempt.kind
      or stable.message_id ~= transaction.attempt.message_id
      or type(stable.exact_result) ~= "string"
      or not digest(stable.result_payload_digest)
      or sha256.hex(stable.exact_result) ~= stable.result_payload_digest then
    return nil, evidence_err or "tls_identity_rotation_result_invalid"
  end
  local result, decode_err = decode_exact_evidence(
    self, stable.exact_result, stable.result_payload_digest,
    "tls_identity_rotation_result")
  local request_ok, request = pcall(
    self._decode_json, transaction.attempt.exact_request)
  if not result or not request_ok or type(request) ~= "table"
      or type(request.payload) ~= "table" then
    return nil, decode_err or "tls_identity_rotation_request_lost"
  end
  local valid, valid_err = frame.validate(
    result, self._board_id, current.body.controller.credential_id,
    {expected_minor = protocol_contract.v2.lan.current_minor})
  local expected_state = TLS_ROTATION_RESULT_STATE[stable.stage]
  local candidate = transaction.candidate
  local expected_active_generation =
    (stable.stage == "activate" or stable.stage == "finalize")
      and candidate.generation or transaction.retiring.generation
  if valid ~= true or result.type ~= "tls.rotate." .. stable.stage .. ".result"
      or result.correlationId ~= stable.message_id
      or result.sessionNonce ~= stable_marker.session_binding
      or result.payload.rotationId ~= transaction.rotation_id
      or result.payload.rotationHash ~= tls_digest_b64(transaction.rotation_hash)
      or result.payload.activeGeneration ~= expected_active_generation
      or result.payload.candidateGeneration ~= candidate.generation
      or result.payload.candidateCertificateSha256 ~=
        tls_digest_b64(candidate.certificate_sha256)
      or result.payload.candidateSpkiSha256 ~=
        tls_digest_b64(candidate.spki_sha256)
      or result.payload.rotationState ~= expected_state
      or result.payload.rebootRequired ~=
        (stable.stage == "probe" or stable.stage == "activate") then
    return nil, valid_err or "tls_identity_rotation_result_binding_invalid"
  end
  local next_transaction
  if stable.stage == "stage" or stable.stage == "probe"
      or stable.stage == "activate" then
    next_transaction = tls_identity_rotation.clear_attempt(transaction)
  else
    next_transaction = tls_identity_rotation.advance(
      transaction, "Finalized")
  end
  if not next_transaction then
    return nil, "tls_identity_rotation_result_transition_invalid"
  end
  local body = assert(snapshot(current.body))
  body.tls_rotation = next_transaction
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return {
    kind = "TLS_ROTATION_RESULT_APPLIED",
    board_id = self._board_id,
    parent_id = self._parent_id,
    capsule_generation = committed.generation,
    capsule_digest = committed.digest,
    stage = stable.stage,
    rotation_phase = next_transaction.phase,
    rotation_id = next_transaction.rotation_id,
    rotation_hash = next_transaction.rotation_hash,
    reboot_required = stable.stage == "probe" or stable.stage == "activate",
  }
end

local function operation_payload(intent, record)
  if type(record) ~= "table" or record.record_id ~= intent.record_id
      or record.registration_id == nil or record.device_id == nil then
    return nil, "intent_record_not_actionable"
  end
  local common = {
    recordId = intent.record_id,
    registrationId = record.registration_id,
    deviceId = record.device_id,
    expectedStatusGeneration = record.status_generation,
    policyRevision = record.policy_revision,
  }
  if intent.operation == "setThreshold" then
    common.requestId = intent.intent_id
    common.thresholdMm = intent.arguments.threshold_mm
  else
    local action = {
      approve = "approve", reject = "reject", revoke = "revoke",
      deleteRegistration = "delete",
    }
    common.decisionId = intent.intent_id
    common.action = action[intent.operation]
  end
  local hash, operation_type, operation_id = lan_operation_hash.calculate(common)
  if not hash or operation_id ~= intent.intent_id then
    return nil, operation_type or "intent_operation_hash_failed"
  end
  return common, operation_type, hash
end

local function intent_descriptor(capsule, intent)
  return {
    intent_id = intent.intent_id,
    record_id = intent.record_id,
    recovery_phase = intent.recovery_phase,
    capsule_generation = capsule.generation,
    capsule_digest = capsule.digest,
  }
end

function adapter:enqueue_intent(scope, logical)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local intent_value, intent_err = snapshot(logical)
  if not intent_value or not exact_keys(intent_value, {
      intent_id = true, record_id = true, operation = true,
      arguments = true, created_order = true,
    }) then return nil, intent_err or "logical_intent_invalid" end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  if current.body.lifecycle.state ~= "ACTIVE"
      or current.body.migration.phase == capsule_schema.MIGRATION_PHASE.QUARANTINED then
    return nil, "capsule_not_mutable"
  end
  local existing = current.body.intents[intent_value.intent_id]
  if existing then
    for _, key in ipairs({
      "intent_id", "record_id", "operation", "arguments", "created_order",
    }) do
      if not exact_equal(existing[key], intent_value[key]) then
        return nil, "logical_intent_id_collision"
      end
    end
    return intent_descriptor(current, existing)
  end
  local payload, operation_type, operation_hash_value = operation_payload(
    intent_value, current.body.records[intent_value.record_id])
  if not payload then return nil, operation_type end
  local intent, new_err = capsule_schema.new_intent(
    intent_value.intent_id, intent_value.record_id, intent_value.operation,
    intent_value.arguments, intent_value.created_order,
    operation_type, operation_hash_value)
  if not intent then return nil, new_err end
  local body = assert(snapshot(current.body))
  body.intents[intent.intent_id] = intent
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return intent_descriptor(committed, committed.body.intents[intent.intent_id])
end

local function proof_common(capsule, proof_type)
  return {
    proof_type = proof_type,
    proof_version = capsule_proof.VERSION,
    board_id = capsule.board_id,
    parent_id = capsule.parent_id,
    capsule_generation = capsule.generation,
    capsule_digest = capsule.digest,
  }
end

local function intent_proof_common(capsule, proof_type, intent)
  local value = proof_common(capsule, proof_type)
  value.intent_id = intent.intent_id
  value.record_id = intent.record_id
  value.operation = intent.operation
  value.arguments_digest = intent.arguments_digest
  return value
end

-- Only currently durable intent/authentication proofs and the newly issued
-- proof can need this transient socket-to-session projection.
local function remember_session(self, proof_digest, session_binding, capsule)
  local retained = {}
  for _, intent in pairs(capsule.body.intents) do
    if intent.proof then
      local key = intent.proof.proof_digest
      retained[key] = self._session_by_proof[key]
    end
  end
  local authority = capsule.body.snapshot_authority or capsule.body.migration
  if authority and authority.authentication_proof then
    local key = authority.authentication_proof.proof_digest
    retained[key] = self._session_by_proof[key]
  end
  retained[proof_digest] = session_binding
  self._session_by_proof = retained
end

local function binding_digest(marker)
  return canonical.digest({
    session_binding = marker.session_binding,
    socket_marker = marker.socket_marker,
    transport_generation = marker.transport_generation,
  })
end

local function issue_authentication(anchor, issuer, generation, controller_generation, epoch, binding)
  local unsigned = proof_common(anchor, capsule_proof.TYPE.AUTHENTICATION)
  unsigned.authentication_generation = generation
  unsigned.controller_generation = controller_generation
  unsigned.board_epoch = epoch
  unsigned.session_binding_digest = binding
  return issuer:issue_authentication(unsigned)
end

local ATTEMPT_MARKER = {
  actor_generation = true, context_incarnation = true,
  verified_board_id = true, capsule_generation = true,
  capsule_digest = true, session_binding = true, socket_marker = true,
  transport_generation = true,
}

local REQUEST_PROPOSAL = {
  kind = true, intent_id = true, record_id = true, message_id = true,
  sent_at_ms = true, expires_at_ms = true,
}

local function application_request(self, current, intent, proposal, marker)
  local stable, proposal_err = snapshot(proposal)
  if not stable or not exact_keys(stable, REQUEST_PROPOSAL)
      or stable.kind ~= "REQUEST_PROPOSAL"
      or stable.intent_id ~= intent.intent_id
      or stable.record_id ~= intent.record_id
      or not capsule_schema.valid_parent_id(stable.message_id)
      or not uint.valid(stable.sent_at_ms, 20)
      or not uint.valid(stable.expires_at_ms, 20)
      or uint.compare(stable.expires_at_ms, stable.sent_at_ms) <= 0 then
    return nil, nil, proposal_err or "request_proposal_invalid"
  end
  local record = current.body.records[intent.record_id]
  local payload, operation_type, operation_hash_value = operation_payload(
    intent, record)
  if not payload then return nil, nil, operation_type end
  -- The record status/policy and operation hash are capsule-local authority.
  -- A proposal can never override them, and a stale intent is rejected before
  -- the outbound floor or intent phase is mutated.
  if operation_type ~= intent.operation_type
      or operation_hash_value ~= intent.operation_hash then
    return nil, nil, "request_operation_authority_stale"
  end
  local minor = lan_version.expected_minor(current.body.control.lan_version)
  local sequence = uint.increment(current.body.control.last_reserved_sequence)
  if minor == nil or sequence == nil then
    return nil, nil, "request_sequence_authority_invalid"
  end
  local controller = current.body.controller
  local envelope = {
    protocol = {major = 2, minor = minor},
    type = operation_type,
    messageId = stable.message_id,
    boardId = current.board_id,
    pairingCredentialId = controller.credential_id,
    keyId = controller.key_id,
    epoch = current.body.control.outbound_epoch,
    sequence = sequence,
    sessionNonce = marker.session_binding,
    sentAtMs = stable.sent_at_ms,
    expiresAtMs = stable.expires_at_ms,
    payload = payload,
  }
  local frame_ok, frame_err = frame.validate(
    envelope, self._board_id, controller.credential_id,
    {expected_minor = minor})
  if frame_ok ~= true then return nil, nil, frame_err end
  local wire, wire_err = encode_exact(self, envelope)
  if not wire then return nil, nil, wire_err end
  return {
    intent_id = intent.intent_id,
    record_id = intent.record_id,
    message_id = stable.message_id,
    sequence = sequence,
    epoch = current.body.control.outbound_epoch,
    operation_type = operation_type,
    operation_hash = operation_hash_value,
    request_digest = sha256.hex(wire),
    exact_request = wire,
  }, envelope
end

function adapter:prepare_attempt(scope, logical, proposal, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(
    self, marker, ATTEMPT_MARKER)
  if not current then return nil, stable_marker end
  if stable_marker.verified_board_id ~= self._board_id
      or type(stable_marker.session_binding) ~= "string"
      or type(stable_marker.socket_marker) ~= "string"
      or not nonnegative_integer(stable_marker.transport_generation) then
    return nil, "attempt_marker_invalid"
  end
  local logical_value = snapshot(logical)
  local intent = logical_value and current.body.intents[logical_value.intent_id]
  if not intent or logical_value.record_id ~= intent.record_id
      or logical_value.operation ~= intent.operation
      or not exact_equal(logical_value.arguments, intent.arguments)
      or logical_value.created_order ~= intent.created_order then
    return nil, "attempt_intent_mismatch"
  end
  local stable_request, request_envelope_or_err = application_request(
    self, current, intent, proposal, stable_marker)
  if not stable_request then return nil, request_envelope_or_err end
  local issuer, validator, authority_err = authority_for(current)
  if not issuer then return nil, authority_err end
  local next_intent
  local issued
  local body = assert(snapshot(current.body))
  if intent.recovery_phase == capsule_schema.INTENT_PHASE.PENDING then
    local snapshot_authority = current.body.snapshot_authority
    if type(snapshot_authority) ~= "table" then
      return nil, "attempt_authenticated_snapshot_required"
    end
    local authentication, authentication_err = capsule_proof.validate_new(
      validator, snapshot_authority.authentication_proof,
      capsule_proof.TYPE.AUTHENTICATION, nil, nil, nil)
    if not authentication then return nil, authentication_err end
    local snapshot_proof, snapshot_err = capsule_proof.validate_new(
      validator, snapshot_authority.snapshot_proof,
      capsule_proof.TYPE.SNAPSHOT, nil, nil, authentication)
    if not snapshot_proof then return nil, snapshot_err end
    if authentication.session_binding_digest ~= binding_digest(stable_marker)
        or snapshot_proof.authentication_proof_digest ~= authentication.proof_digest
        or snapshot_proof.snapshot_generation ~=
          current.body.control.snapshot_generation then
      return nil, "attempt_snapshot_authority_mismatch"
    end
    local unsigned = intent_proof_common(
      current, capsule_proof.TYPE.ATTEMPT, intent)
    unsigned.previous_proof_digest = snapshot_proof.proof_digest
    unsigned.authentication_proof_digest = authentication.proof_digest
    unsigned.snapshot_proof_digest = snapshot_proof.proof_digest
    unsigned.authentication_generation = authentication.authentication_generation
    unsigned.snapshot_generation = snapshot_proof.snapshot_generation
    unsigned.attempt_generation = "1"
    unsigned.request_digest = stable_request.request_digest
    unsigned.outbound_epoch = stable_request.epoch
    unsigned.reserved_sequence = stable_request.sequence
    unsigned.session_binding_digest = authentication.session_binding_digest
    issued = assert(issuer:issue_attempt(unsigned, authentication, snapshot_proof))
    next_intent = assert(forward_rollback.mark_attempt_uncertain(
      current, intent, issued, validator))
    body.intents[intent.intent_id] = next_intent
    body.control.last_reserved_sequence = stable_request.sequence
  elseif intent.recovery_phase == capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED then
    local receipt = capsule_proof.validate(intent.proof, capsule_proof.TYPE.RECEIPT)
    if not receipt then return nil, "retry_receipt_invalid" end
    if binding_digest(stable_marker) ~= receipt.recovery_session_binding_digest then
      return nil, "retry_session_binding_mismatch"
    end
    local unsigned = intent_proof_common(
      current, capsule_proof.TYPE.RETRY_ATTEMPT, intent)
    unsigned.previous_proof_digest = receipt.proof_digest
    unsigned.receipt_proof_digest = receipt.proof_digest
    unsigned.authentication_proof_digest =
      receipt.recovery_authentication_proof_digest
    unsigned.snapshot_proof_digest = receipt.snapshot_proof_digest
    unsigned.authentication_generation = receipt.authentication_generation
    unsigned.snapshot_generation = receipt.snapshot_generation
    unsigned.attempt_generation = uint.increment(receipt.attempt_generation)
    unsigned.request_digest = stable_request.request_digest
    unsigned.outbound_epoch = stable_request.epoch
    unsigned.reserved_sequence = stable_request.sequence
    unsigned.operation_type = intent.operation_type
    unsigned.operation_hash = intent.operation_hash
    unsigned.session_binding_digest = receipt.recovery_session_binding_digest
    unsigned.receipt_epoch = receipt.receipt_epoch
    unsigned.receipt_generation = receipt.receipt_generation
    issued = assert(issuer:issue_retry_attempt(unsigned, receipt))
    next_intent = assert(forward_rollback.mark_retry_attempt_uncertain(
      current, intent, issued, validator))
    body.intents[intent.intent_id] = next_intent
    body.control.last_reserved_sequence = stable_request.sequence
  else
    return nil, "intent_not_attemptable"
  end
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  remember_session(self, issued.proof_digest, stable_marker.session_binding, committed)
  return {
    kind = "ATTEMPT_COMMITTED",
    intent_id = intent.intent_id,
    record_id = intent.record_id,
    recovery_phase = capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN,
    capsule_generation = committed.generation,
    capsule_digest = committed.digest,
    attempt_proof_digest = issued.proof_digest,
    attempt_proof = issued,
    attempt_generation = issued.attempt_generation,
    request_digest = issued.request_digest,
    operation_type = intent.operation_type,
    operation_hash = intent.operation_hash,
    message_id = stable_request.message_id,
    sequence = stable_request.sequence,
    epoch = stable_request.epoch,
    session_binding = stable_marker.session_binding,
    socket_marker = stable_marker.socket_marker,
    exact_request = stable_request.exact_request,
  }
end

local AUTH_MARKER = {
  board_id = true, parent_id = true, capsule_generation = true,
  capsule_digest = true, session_binding = true, socket_marker = true,
  transport_generation = true, hello_message_id = true,
  hello_request_digest = true,
}

function adapter:apply_control_result(scope, evidence, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(self, marker, AUTH_MARKER)
  if not current then return nil, stable_marker end
  if type(stable_marker.session_binding) ~= "string"
      or type(stable_marker.socket_marker) ~= "string"
      or not nonnegative_integer(stable_marker.transport_generation)
      or not capsule_schema.valid_parent_id(stable_marker.hello_message_id)
      or not digest(stable_marker.hello_request_digest) then
    return nil, "control_result_marker_invalid"
  end
  local raw, evidence_err = snapshot(evidence)
  if not raw or not exact_keys(raw, {
      hello_request_digest = true,
      hello_result_digest = true, exact_hello_result = true,
    }) or raw.hello_request_digest ~= stable_marker.hello_request_digest
      or not digest(raw.hello_result_digest) then
    return nil, evidence_err or "control_result_evidence_invalid"
  end
  local result, decode_err = decode_exact_evidence(
    self, raw.exact_hello_result, raw.hello_result_digest,
    "control_hello_result")
  if not result then return nil, decode_err end
  local retained = self._hello_by_session[stable_marker.session_binding]
  local plan = type(retained) == "table" and retained.plan or nil
  if type(retained) ~= "table" or type(plan) ~= "table"
      or plan.control ~= true
      or retained.request_digest ~= raw.hello_request_digest
      or retained.message_id ~= stable_marker.hello_message_id
      or retained.socket_marker ~= stable_marker.socket_marker
      or retained.transport_generation ~= stable_marker.transport_generation then
    return nil, "control_result_request_unavailable"
  end
  local result_ok, result_validation_err = frame.validate(
    result, self._board_id, current.body.controller.credential_id,
    {expected_minor = plan.envelope_minor})
  local payload = type(result.payload) == "table" and result.payload or {}
  if result_ok ~= true or result.type ~= "hello.result"
      or result.keyId ~= current.body.controller.key_id
      or result.epoch ~= current.body.controller.epoch
      or result.sequence ~= tostring(protocol_contract.v2.lan.control_sequence)
      or result.correlationId ~= stable_marker.hello_message_id
      or result.sessionNonce ~= stable_marker.session_binding
      or payload.pairingAuthenticated ~= true
      or payload.boardEpoch ~= current.body.controller.epoch
      or payload.credentialGeneration ~= current.body.controller.generation then
    return nil, result_validation_err or "control_result_binding_mismatch"
  end
  local validated, validation_err = lan_version.validate_hello_result(
    plan, payload, current.body.controller.epoch)
  if not validated then return nil, validation_err end
  local state = current.body.control.lan_version
  local candidate, candidate_err
  if plan.kind == "control_probe" then
    candidate, candidate_err = lan_version.prepare_target(
      state, payload.receiptEpoch, current.body.controller.epoch,
      plan.descriptor)
  elseif plan.kind == "control_commit" then
    candidate, candidate_err = lan_version.commit_target(
      state, payload.receiptEpoch, plan.descriptor)
  else
    return nil, "control_result_kind_invalid"
  end
  if not candidate then return nil, candidate_err end
  local issuer, _, authority_err = authority_for(current)
  if not issuer then return nil, authority_err end
  local descriptor = candidate.transition_descriptor
  local control_value = proof_common(current, capsule_proof.TYPE.LAN_CONTROL)
  control_value.request_message_id = retained.request.messageId
  control_value.result_message_id = result.messageId
  control_value.request_digest = raw.hello_request_digest
  control_value.result_digest = raw.hello_result_digest
  control_value.session_binding_digest = binding_digest(stable_marker)
  control_value.transition_id = descriptor.transition_id
  control_value.transition_hash = descriptor.transition_hash
  control_value.controller_epoch = descriptor.controller_epoch
  control_value.controller_generation = descriptor.controller_generation
  control_value.receipt_epoch = candidate.receipt_epoch
  control_value.target_minor = descriptor.target_minor
  control_value.transition_state = candidate.transition_state
  local control_proof, control_proof_err = issuer:issue_lan_control(
    control_value)
  if not control_proof then return nil, control_proof_err end
  local body = assert(snapshot(current.body))
  body.control.lan_version = candidate
  body.control_authority = control_proof
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  self._hello_by_session = {}
  return {
    kind = "CONTROL_RESULT_APPLIED",
    board_id = committed.board_id,
    parent_id = committed.parent_id,
    capsule_generation = committed.generation,
    capsule_digest = committed.digest,
    transition_state = candidate.transition_state,
    reconnect_required = true,
  }
end

function adapter:authenticate_board(scope, evidence, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(self, marker, AUTH_MARKER)
  if not current then return nil, stable_marker end
  if type(stable_marker.session_binding) ~= "string"
      or type(stable_marker.socket_marker) ~= "string"
      or not nonnegative_integer(stable_marker.transport_generation)
      or not capsule_schema.valid_parent_id(stable_marker.hello_message_id)
      or not digest(stable_marker.hello_request_digest) then
    return nil, "authentication_marker_invalid"
  end
  local raw, evidence_err = snapshot(evidence)
  if not raw or not exact_keys(raw, {
      hello_request_digest = true,
      hello_result_digest = true, exact_hello_result = true,
    }) or raw.hello_request_digest ~= stable_marker.hello_request_digest
      or not digest(raw.hello_result_digest) then
    return nil, evidence_err or "authentication_evidence_invalid"
  end
  local hello_result, hello_err = decode_exact_evidence(
    self, raw.exact_hello_result, raw.hello_result_digest, "hello_result")
  if not hello_result then return nil, hello_err end
  local prepared_hello = self._hello_by_session[stable_marker.session_binding]
  if type(prepared_hello) ~= "table"
      or prepared_hello.request_digest ~= raw.hello_request_digest
      or prepared_hello.message_id ~= stable_marker.hello_message_id
      or prepared_hello.socket_marker ~= stable_marker.socket_marker
      or prepared_hello.transport_generation ~= stable_marker.transport_generation then
    return nil, "authentication_hello_request_unavailable"
  end
  local expected_minor = lan_version.expected_minor(
    current.body.control.lan_version)
  if expected_minor == nil then return nil, "lan_version_state_invalid" end
  local hello_controller = controller_for_credential(
    current, prepared_hello.request.pairingCredentialId)
  if not hello_controller then
    return nil, "authentication_controller_unavailable"
  end
  local hello_ok, hello_validation_err = frame.validate(
    hello_result, self._board_id, hello_controller.credential_id,
    {expected_minor = expected_minor})
  local hello_payload = hello_result.payload
  if hello_ok ~= true or hello_result.type ~= "hello.result"
      or hello_result.keyId ~= hello_controller.key_id
      or hello_result.epoch ~= hello_controller.epoch
      or hello_result.correlationId ~= stable_marker.hello_message_id
      -- Only this request-correlated first result can catch up after loss.
      -- Subsequent snapshot/event records still require exact adjacency.
      or uint.compare(hello_result.sequence,
        current.body.control.last_inbound_sequence) <= 0
      or hello_result.sessionNonce ~= stable_marker.session_binding
      or type(hello_payload) ~= "table"
      or hello_payload.pairingAuthenticated ~= true
      or hello_payload.boardEpoch ~= hello_controller.epoch
      or hello_payload.credentialGeneration ~= hello_controller.generation then
    return nil, hello_validation_err or "authentication_hello_binding_mismatch"
  end
  local promoted = false
  local rotation = current.body.controller_rotation
  if type(rotation) == "table"
      and rotation.phase == "COMMIT_UNCERTAIN"
      and hello_controller.credential_id == rotation.candidate.credential_id then
    local body = assert(snapshot(current.body))
    body.controller = assert(snapshot(rotation.candidate))
    body.controller_rotation.phase = "FINALIZE_PENDING"
    body.controller_rotation.attempt_kind = false
    body.controller_rotation.message_id = false
    body.controller_rotation.request_digest = false
    local promoted_capsule, promote_err = commit_body(self, current, body)
    if not promoted_capsule then return nil, promote_err end
    current = promoted_capsule
    hello_controller = current.body.controller
    promoted = true
  end
  local previous = current.body.snapshot_authority
      and current.body.snapshot_authority.authentication_proof or nil
  local authentication_generation = previous
      and uint.increment(previous.authentication_generation) or "1"
  if authentication_generation == nil then
    return nil, "authentication_generation_exhausted"
  end
  local issuer, _, authority_err = authority_for(current)
  if not issuer then return nil, authority_err end
  local proof, proof_err = issue_authentication(current, issuer, authentication_generation,
    hello_controller.generation, hello_controller.epoch, assert(binding_digest(stable_marker)))
  if not proof then return nil, proof_err end
  if proof.controller_generation ~= hello_controller.generation
      or proof.board_epoch ~= hello_controller.epoch then
    return nil, "authentication_binding_mismatch"
  end
  remember_session(self, proof.proof_digest, stable_marker.session_binding, current)
  self._authentication_by_digest = {
    [proof.proof_digest] = {
      proof = assert(snapshot(proof)),
      hello_request_digest = raw.hello_request_digest,
      hello_result_digest = raw.hello_result_digest,
      hello_result_message_id = hello_result.messageId,
      hello_result_sequence = hello_result.sequence,
      hello_request_envelope = assert(snapshot(prepared_hello.request)),
      hello_result_envelope = assert(snapshot(hello_result)),
      session_binding = stable_marker.session_binding,
      socket_marker = stable_marker.socket_marker,
      transport_generation = stable_marker.transport_generation,
    },
  }
  local descriptor = {
    kind = "BOARD_AUTHENTICATED", board_id = self._board_id,
    parent_id = self._parent_id, capsule_generation = current.generation,
    capsule_digest = current.digest,
    session_binding = stable_marker.session_binding,
    socket_marker = stable_marker.socket_marker,
    transport_generation = stable_marker.transport_generation,
    authentication_proof = proof,
  }
  if promoted then descriptor.controller_rotation_promoted = true end
  return descriptor
end

local function snapshot_transitions(previous, candidate)
  local result = {}
  for intent_id, next_intent in pairs(candidate.body.intents) do
    local prior = previous.body.intents[intent_id]
    if prior and prior.recovery_phase ~= next_intent.recovery_phase
        and (next_intent.recovery_phase == capsule_schema.INTENT_PHASE.CONFIRMED
          or next_intent.recovery_phase == capsule_schema.INTENT_PHASE.CANCELLED
          or next_intent.recovery_phase == capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED) then
      result[#result + 1] = {
        intent_id = intent_id, record_id = next_intent.record_id,
        recovery_phase = next_intent.recovery_phase,
        proof = assert(snapshot(next_intent.proof)),
      }
    end
  end
  table.sort(result, function(left, right) return left.intent_id < right.intent_id end)
  return result
end

local SNAPSHOT_MARKER = {
  board_id = true, parent_id = true, capsule_generation = true,
  capsule_digest = true, session_binding = true, socket_marker = true,
  transport_generation = true, authentication_proof_digest = true,
  verified_tls_leaf_sha256 = true,
}

local apply_receipt_snapshot

local function completed_application_hello_state(state, envelope)
  local journal = state.application_journal ~= false
      and lan_version.application_journal(state.application_journal) or nil
  if journal == nil then return state end
  if journal.kind == "compatibility" then
    return lan_version.establish_compatibility(state)
  end
  if journal.kind == "baseline" then
    return lan_version.clear_application_hello(state, false)
  end
  if journal.kind == "fallback" then
    return lan_version.confirm_legacy_fallback(state, false)
  end
  if journal.kind == "target" then
    local payload = envelope.payload
    return lan_version.apply_receipt_snapshot(
      state, payload.receiptEpoch, payload.receiptGeneration)
  end
  return nil, "application_hello_kind_invalid"
end

local function snapshot_record(anchor, raw)
  local previous = anchor.body.records[raw.recordId]
  local value = {
    record_id = raw.recordId,
    registration_id = raw.registrationId,
    device_id = raw.deviceId,
    fingerprint = raw.fingerprint,
    alias = raw.alias,
    authorization_status = raw.state,
    status_generation = raw.statusGeneration,
    credential_generation = raw.credentialGeneration,
    board_revision = raw.boardRevision,
    policy_revision = raw.policyRevision,
    threshold_mm = raw.thresholdMm,
  }
  if previous then
    value.local_authorization_blocked = previous.local_authorization_blocked
    value.capabilities_digest = previous.capabilities_digest
  end
  return value
end

local function snapshot_tombstone(anchor, raw)
  local previous = anchor.body.tombstones[raw.recordId]
  local operation = raw.state == "deleted" and "deleteRegistration" or "revoke"
  local intent_id = previous and previous.intent_id or nil
  for candidate_id, intent in pairs(anchor.body.intents) do
    if intent.record_id == raw.recordId and intent.operation == operation then
      intent_id = candidate_id
      break
    end
  end
  return {
    record_id = raw.recordId,
    operation = previous and previous.operation or operation,
    intent_id = intent_id,
    acknowledged_revision = raw.boardRevision,
    board_state = raw.state,
    board_revision = raw.boardRevision,
    tombstone_generation = raw.tombstoneGeneration,
    credential_generation = raw.credentialGeneration,
    revoked_at_ms = raw.revokedAtMs,
    reason_code = raw.reasonCode,
  }
end

local function body_from_snapshot(anchor, envelope, snapshot_generation)
  local body = assert(snapshot(anchor.body))
  body.records = {}
  body.tombstones = {}
  for _, raw in ipairs(envelope.payload.registrations) do
    if body.records[raw.recordId] or body.tombstones[raw.recordId] then
      return nil, "snapshot_duplicate_subject"
    end
    body.records[raw.recordId] = snapshot_record(anchor, raw)
  end
  for _, raw in ipairs(envelope.payload.revocationTombstones) do
    if body.records[raw.recordId] or body.tombstones[raw.recordId] then
      return nil, "snapshot_duplicate_subject"
    end
    body.tombstones[raw.recordId] = snapshot_tombstone(anchor, raw)
  end
  body.control.inbound_epoch = envelope.epoch
  body.control.last_inbound_sequence = envelope.sequence
  body.control.last_board_revision = envelope.payload.boardRevision
  body.control.last_policy_revision = envelope.payload.policyRevision
  body.control.snapshot_generation = snapshot_generation
  body.snapshot_authority = nil
  return body
end

local function issue_snapshot_proof(
    anchor, body, authentication, snapshot_generation, issuer)
  local value = proof_common(anchor, capsule_proof.TYPE.SNAPSHOT)
  value.previous_proof_digest = authentication.proof_digest
  value.authentication_proof_digest = authentication.proof_digest
  value.authentication_generation = authentication.authentication_generation
  value.snapshot_generation = snapshot_generation
  value.snapshot_payload_digest = assert(
    capsule_schema.snapshot_projection_digest(body))
  value.board_revision = body.control.last_board_revision
  value.policy_revision = body.control.last_policy_revision
  return issuer:issue_snapshot(value, authentication)
end

local function confirmation_observation(intent, body)
  local closed = capsule_proof.validate(intent.proof,
    intent.recovery_phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED
      and capsule_proof.TYPE.RESULT or capsule_proof.TYPE.TRANSPORT_CLOSED)
  if not closed then return nil end
  local subject = body.records[intent.record_id]
      or body.tombstones[intent.record_id]
  if type(subject) ~= "table"
      or uint.compare(body.control.last_board_revision,
        closed.board_revision) < 0
      or uint.compare(body.control.last_policy_revision,
        closed.policy_revision) < 0 then
    return nil
  end
  local value = {
    observed_result_state = closed.result_state,
    confirmed_board_revision = body.control.last_board_revision,
    confirmed_policy_revision = body.control.last_policy_revision,
  }
  if intent.operation == "revoke" or intent.operation == "deleteRegistration" then
    local expected_state = intent.operation == "revoke" and "revoked" or "deleted"
    if body.tombstones[intent.record_id] ~= subject
        or subject.operation ~= intent.operation
        or subject.intent_id ~= intent.intent_id
        or subject.board_state ~= expected_state
        or uint.compare(subject.tombstone_generation,
          closed.status_generation) < 0
        or uint.compare(subject.credential_generation,
          closed.credential_generation) < 0 then
      return nil
    end
    value.observed_status_generation = subject.tombstone_generation
    value.observed_credential_generation = subject.credential_generation
    return value
  end
  local expected_status = intent.operation == "setThreshold"
      and "approved" or capsule_proof.EXPECTED_RESULT[intent.operation]
  if body.records[intent.record_id] ~= subject
      or subject.authorization_status ~= expected_status
      or uint.compare(subject.status_generation, closed.status_generation) < 0 then
    return nil
  end
  value.observed_status_generation = subject.status_generation
  if intent.operation == "setThreshold" then
    if subject.threshold_mm ~= intent.arguments.threshold_mm
        or closed.threshold_mm ~= intent.arguments.threshold_mm then
      return nil
    end
    value.observed_threshold_mm = subject.threshold_mm
  else
    if uint.compare(subject.credential_generation,
        closed.credential_generation) < 0 then return nil end
    value.observed_credential_generation = subject.credential_generation
  end
  return value
end

local function project_confirmable_intents(anchor, body)
  local projected = {}
  for intent_id, intent in pairs(anchor.body.intents) do
    if intent.recovery_phase == capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED
        or (intent.operation == "deleteRegistration"
          and intent.recovery_phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED) then
      local observed = confirmation_observation(intent, body)
      if observed then
        projected[#projected + 1] = {
          intent_id = intent_id,
          intent = intent,
          observed = observed,
        }
        local next_intent = assert(snapshot(intent))
        next_intent.recovery_phase = capsule_schema.INTENT_PHASE.CONFIRMED
        next_intent.proof = nil
        body.intents[intent_id] = next_intent
      end
    end
  end
  table.sort(projected, function(left, right)
    return left.intent_id < right.intent_id
  end)
  return projected
end

local function issue_snapshot_confirmations(
    anchor, body, projected, authentication, snapshotted, issuer, validator, envelope_digest)
  for _, candidate in ipairs(projected) do
    local closed = candidate.intent.proof
    local direct = closed.proof_type == capsule_proof.TYPE.RESULT
    local unsigned = intent_proof_common(anchor,
      direct and capsule_proof.TYPE.RESULT_CONFIRMATION or capsule_proof.TYPE.CONFIRMATION, candidate.intent)
    unsigned.previous_proof_digest = closed.proof_digest
    unsigned.attempt_proof_digest = closed.attempt_proof_digest
    unsigned.result_proof_digest = direct and closed.proof_digest or closed.result_proof_digest
    if direct then
      unsigned.result_payload_digest = closed.result_payload_digest
      unsigned.snapshot_envelope_digest = envelope_digest
    else unsigned.transport_close_proof_digest = closed.proof_digest end
    unsigned.authentication_proof_digest = authentication.proof_digest
    unsigned.snapshot_proof_digest = snapshotted.proof_digest
    unsigned.authentication_generation = authentication.authentication_generation
    unsigned.previous_snapshot_generation = closed.snapshot_generation
    unsigned.snapshot_generation = snapshotted.snapshot_generation
    for key, value in pairs(candidate.observed) do unsigned[key] = value end
    local proof, proof_err = issuer:issue_confirmation(
      unsigned, closed, authentication, snapshotted)
    if not proof then return nil, proof_err end
    local confirmed, confirm_err = forward_rollback.confirm_from_adjacent_snapshot(
      anchor, candidate.intent, proof, validator)
    if not confirmed then return nil, confirm_err end
    body.intents[candidate.intent_id] = confirmed
  end
  return true
end

local function snapshot_result(self, final, authentication, snapshotted, transitions, retired_intent_ids)
  return {
    kind = "SNAPSHOT_APPLIED", board_id = self._board_id,
    parent_id = self._parent_id, capsule_generation = final.generation,
    capsule_digest = final.digest, migration_phase = final.body.migration.phase,
    authentication_proof = authentication, snapshot_proof = snapshotted,
    intent_transitions = transitions, retired_intent_ids = retired_intent_ids,
  }
end

function adapter:apply_snapshot(scope, evidence, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local stable_evidence, evidence_err = snapshot(evidence)
  if not stable_evidence or not exact_keys(stable_evidence, {
      snapshot = true, snapshot_envelope_digest = true,
    }) or type(stable_evidence.snapshot) ~= "table"
      or not digest(stable_evidence.snapshot_envelope_digest) then
    return nil, evidence_err or "snapshot_evidence_invalid"
  end
  local marker_value, marker_err = snapshot(marker)
  if not marker_value or not exact_keys(marker_value, SNAPSHOT_MARKER)
      or not digest(marker_value.authentication_proof_digest)
      or not digest(marker_value.verified_tls_leaf_sha256) then
    return nil, marker_err or "snapshot_marker_invalid"
  end
  local anchor, current_marker = marker_current(
    self, marker_value, SNAPSHOT_MARKER)
  if not anchor then return nil, current_marker end
  local issuer, validator, authority_err = authority_for(anchor)
  if not issuer then return nil, authority_err end
  local cached = self._authentication_by_digest[
    marker_value.authentication_proof_digest]
  if type(cached) ~= "table" or cached.session_binding ~= marker_value.session_binding
      or cached.socket_marker ~= marker_value.socket_marker
      or cached.transport_generation ~= marker_value.transport_generation then
    return nil, "snapshot_authentication_evidence_unavailable"
  end
  local envelope = stable_evidence.snapshot
  local result = self._pending_result
  local following_result = type(result) == "table" and envelope.correlationId == result.message_id
  local live = envelope.correlationId == nil or following_result
  local authentication, auth_err = capsule_proof.validate_new(
    validator, cached.proof,
    capsule_proof.TYPE.AUTHENTICATION, not live and anchor or nil, nil, nil)
  if not authentication then return nil, auth_err end
  if authentication.session_binding_digest ~= binding_digest(marker_value) then
    return nil, "snapshot_session_binding_mismatch"
  end
  local snapshot_generation = uint.increment(
    anchor.body.control.snapshot_generation)
  if snapshot_generation == nil then return nil, "snapshot_generation_exhausted" end
  local expected_minor = lan_version.expected_minor(
    anchor.body.control.lan_version)
  local envelope_ok, envelope_err = frame.validate(
    envelope, self._board_id, anchor.body.controller.credential_id,
    {expected_minor = expected_minor})
  if envelope_ok ~= true or envelope.type ~= "snapshot"
      or canonical.digest(envelope) ~= stable_evidence.snapshot_envelope_digest
      or envelope.keyId ~= anchor.body.controller.key_id
      or envelope.epoch ~= anchor.body.controller.epoch
      or envelope.sessionNonce ~= marker_value.session_binding
      or (not live and (envelope.correlationId ~= cached.hello_result_message_id
        or envelope.sequence ~= uint.increment(cached.hello_result_sequence))) then
    return nil, envelope_err or "snapshot_envelope_binding_mismatch"
  end
  if live then
    local authority = anchor.body.snapshot_authority
    local lan = anchor.body.control.lan_version
    -- Renew local proof anchors only on the same authenticated, idle TLS
    -- session. Unsolicited observations never reconcile uncertain commands,
    -- acknowledge receipts, finish migration, or promote rotated credentials.
    if not authority or authority.authentication_proof.proof_digest ~= cached.proof.proof_digest
        or (not following_result and next(anchor.body.intents) ~= nil)
        or anchor.body.migration.phase == capsule_schema.MIGRATION_PHASE.COPIED_UNVERIFIED
        or anchor.body.controller_rotation ~= false or anchor.body.tls_rotation ~= false
        or lan.application_journal ~= false or lan.application_result_journal ~= false
        or uint.compare(envelope.sequence, anchor.body.control.last_inbound_sequence) <= 0
        or uint.compare(envelope.payload.boardRevision, anchor.body.control.last_board_revision)
          < (following_result and 0 or 1)
        or (envelope.protocol.minor == 1 and (
          #envelope.payload.intentReceipts ~= 0 or envelope.payload.receiptEpoch ~= lan.receipt_epoch
          or envelope.payload.receiptGeneration ~= (following_result
            and uint.increment(lan.acknowledged_receipt_generation) or lan.acknowledged_receipt_generation))) then
      return nil, "snapshot_envelope_binding_mismatch"
    end
  end
  if following_result then
    local intent = anchor.body.intents[result.intent_id]
    if result.session_binding ~= marker_value.session_binding or result.socket_marker ~= marker_value.socket_marker
        or result.transport_generation ~= marker_value.transport_generation
        or envelope.sequence ~= uint.increment(result.sequence)
        or not intent or intent.operation ~= "deleteRegistration"
        or intent.recovery_phase ~= capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED
        or intent.proof.proof_digest ~= result.proof_digest then
      return nil, "snapshot_result_binding_mismatch"
    end
    for id, other in pairs(anchor.body.intents) do
      if id ~= result.intent_id and other.recovery_phase ~= capsule_schema.INTENT_PHASE.PENDING then
        return nil, "snapshot_result_binding_mismatch"
      end
    end
  end
  if live then
    authentication, auth_err = issue_authentication(anchor, issuer,
      uint.increment(authentication.authentication_generation), authentication.controller_generation,
      authentication.board_epoch, authentication.session_binding_digest)
    if not authentication then return nil, auth_err end
  end
  if type(envelope.payload.intentReceipts) == "table"
      and #envelope.payload.intentReceipts > 0 then
    return apply_receipt_snapshot(
      self, anchor, stable_evidence, marker_value, cached,
      authentication, issuer, validator, snapshot_generation)
  end
  local observed_body, snapshot_err = body_from_snapshot(
    anchor, envelope, snapshot_generation)
  if not observed_body then return nil, snapshot_err end
  local body, snapshotted, projected_confirmations
  if anchor.body.migration.phase == capsule_schema.MIGRATION_PHASE.COPIED_UNVERIFIED then
    local completed_lan, lan_err = completed_application_hello_state(
      anchor.body.control.lan_version, envelope)
    if not completed_lan then return nil, lan_err end
    if completed_lan.controller_identity_initialized ~= true then
      local controller_epoch, epoch_err = controller_epoch_for(
        self._board_id, anchor.body.controller)
      if not controller_epoch then return nil, epoch_err end
      completed_lan, lan_err = lan_version.initialize_controller_identity(
        completed_lan, controller_epoch)
      if not completed_lan then return nil, lan_err end
    end
    observed_body.control.lan_version = completed_lan
    observed_body.migration.phase = capsule_schema.MIGRATION_PHASE.VALIDATED
    snapshotted, snapshot_err = issue_snapshot_proof(
      anchor, observed_body, authentication, snapshot_generation, issuer)
    if not snapshotted then return nil, snapshot_err end
    local value = proof_common(anchor, capsule_proof.TYPE.MIGRATION)
    value.previous_proof_digest = snapshotted.proof_digest
    value.source_schema = anchor.body.migration.source_schema
    value.source_digest = anchor.body.migration.source_digest
    value.projection_digest = anchor.body.migration.projection_digest
    value.authentication_proof_digest = authentication.proof_digest
    value.authentication_generation = authentication.authentication_generation
    value.snapshot_proof_digest = snapshotted.proof_digest
    value.snapshot_generation = snapshot_generation
    local migration, migration_err = issuer:issue_migration(
      value, authentication, snapshotted)
    if not migration then return nil, migration_err end
    body, snapshot_err = legacy_state_reader.mark_validated(
      anchor, authentication, snapshotted, migration, validator, {
        inbound_epoch = envelope.epoch,
        last_inbound_sequence = envelope.sequence,
        completed_lan_version = completed_lan,
      })
  else
    body = observed_body
    if type(anchor.body.controller_rotation) == "table"
        and anchor.body.controller_rotation.phase == "FINALIZE_PENDING" then
      -- The candidate controller authenticated this hello and snapshot after
      -- the board's reboot-time authority CAS. Retire the Edge rollback copy
      -- only in the same candidate-authenticated snapshot successor.
      body.controller_rotation = false
    end
    if type(anchor.body.tls_rotation) == "table"
        and anchor.body.tls_rotation.phase == "ProbeNew"
        and marker_value.verified_tls_leaf_sha256 ==
          anchor.body.tls_rotation.candidate.certificate_sha256 then
      local authenticated_tls, tls_err = tls_identity_rotation.advance(
        anchor.body.tls_rotation, "NewAuthenticated")
      if not authenticated_tls then return nil, tls_err end
      body.tls_rotation = authenticated_tls
    end
    local completed_lan, lan_err = completed_application_hello_state(
      anchor.body.control.lan_version, envelope)
    if not completed_lan then return nil, lan_err end
    if completed_lan.controller_identity_initialized ~= true then
      local controller_epoch, controller_epoch_err = controller_epoch_for(
        self._board_id, body.controller)
      if not controller_epoch then return nil, controller_epoch_err end
      completed_lan, lan_err = lan_version.initialize_controller_identity(
        completed_lan, controller_epoch)
      if not completed_lan then return nil, lan_err end
    end
    body.control.lan_version = completed_lan
    if following_result and envelope.protocol.minor == 1 then
      local advanced, advance_err = lan_version.advance_receipt_ack(completed_lan,
        envelope.payload.receiptEpoch, envelope.payload.receiptGeneration)
      if not advanced then return nil, advance_err end
      body.control.lan_version = advanced
    end
    projected_confirmations = project_confirmable_intents(anchor, body)
    if following_result and (not body.intents[result.intent_id]
        or body.intents[result.intent_id].recovery_phase ~= capsule_schema.INTENT_PHASE.CONFIRMED) then
      return nil, "snapshot_result_not_confirmed"
    end
    snapshotted, snapshot_err = issue_snapshot_proof(
      anchor, body, authentication,
      snapshot_generation, issuer)
    if snapshotted then
      local confirmed, confirm_err = issue_snapshot_confirmations(
        anchor, body, projected_confirmations, authentication,
        snapshotted, issuer, validator, stable_evidence.snapshot_envelope_digest)
      if not confirmed then return nil, confirm_err end
    end
  end
  if not body or not snapshotted then return nil, snapshot_err end
  if body.lifecycle.state ~= "ACTIVE" then return nil, "snapshot_lifecycle_invalid" end
  body.snapshot_authority = {
    authentication_proof = authentication,
    snapshot_proof = snapshotted,
  }
  for intent_id, prior in pairs(anchor.body.intents) do
    if prior.recovery_phase ~= capsule_schema.INTENT_PHASE.CONFIRMED
        and body.intents[intent_id] == nil then
      return nil, "snapshot_cannot_retire_live_intent"
    end
  end
  local committed, commit_err = commit_body(self, anchor, body)
  if not committed then return nil, commit_err end
  if anchor.body.migration.phase ==
          capsule_schema.MIGRATION_PHASE.COPIED_UNVERIFIED
      and committed.body.migration.phase ==
          capsule_schema.MIGRATION_PHASE.VALIDATED
      and committed.body.controller.credential_kind == "legacy_token" then
    local hardened, harden_err = capsule_schema.harden_controller_credential(
      committed.body.controller, self._board_id)
    if not hardened then return nil, harden_err end
    local hardened_body = assert(snapshot(committed.body))
    hardened_body.controller = hardened
    local hardened_commit
    hardened_commit, harden_err = commit_body(
      self, committed, hardened_body)
    if not hardened_commit then return nil, harden_err end
    committed = hardened_commit
  end
  local transitions = snapshot_transitions(anchor, committed)
  local final, retired_intent_ids, retire_err =
    retire_confirmed_heads(self, committed)
  if not final then return nil, retire_err end
  if live then
    cached.proof = assert(snapshot(authentication))
    self._authentication_by_digest = {[authentication.proof_digest] = cached}
    remember_session(self, authentication.proof_digest, marker_value.session_binding, final)
  end
  local descriptor = snapshot_result(self, final, authentication, snapshotted, transitions, retired_intent_ids)
  if following_result then
    self._pending_result = nil
    if envelope.protocol.minor == 1 then descriptor.receipt_ack = {
      epoch = envelope.payload.receiptEpoch, generation = envelope.payload.receiptGeneration} end
  end
  return descriptor
end

local CHECKPOINT_MARKER = {
  capsule_generation = true, capsule_digest = true,
  intent_id = true, record_id = true, previous_proof_digest = true,
  attempt_generation = true, request_digest = true, operation_hash = true,
  message_id = true, session_binding = true, socket_marker = true,
  transport_generation = true,
}

local function checkpoint_marker_matches(intent, marker, require_message_binding)
  if marker.intent_id ~= intent.intent_id
      or marker.record_id ~= intent.record_id
      or marker.previous_proof_digest ~= intent.proof.proof_digest
      or marker.operation_hash ~= intent.operation_hash
      or not uint.valid(marker.attempt_generation, 20)
      or not digest(marker.request_digest)
      or (require_message_binding and (
        not capsule_schema.valid_parent_id(marker.message_id)
          or type(marker.session_binding) ~= "string"
          or type(marker.socket_marker) ~= "string"
          or not nonnegative_integer(marker.transport_generation))) then
    return nil, "intent_checkpoint_marker_mismatch"
  end
  local proof = intent.proof
  if marker.attempt_generation ~= proof.attempt_generation then
    return nil, "intent_checkpoint_attempt_generation_mismatch"
  end
  if not digest(proof.request_digest)
      or marker.request_digest ~= proof.request_digest then
    return nil, "intent_checkpoint_request_mismatch"
  end
  return true
end

local function checkpoint_descriptor(
    committed, intent, proof, kind, marker)
  return {
    kind = kind, intent_id = intent.intent_id, record_id = intent.record_id,
    recovery_phase = kind, capsule_generation = committed.generation,
    capsule_digest = committed.digest, proof = proof,
    attempt_proof_digest = proof.attempt_proof_digest,
    attempt_generation = proof.attempt_generation or proof.close_generation
      or marker.attempt_generation,
    request_digest = proof.request_digest,
    operation_type = intent.operation_type,
    operation_hash = intent.operation_hash,
  }
end

function adapter:checkpoint_result(scope, intent_id, evidence, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(self, marker, CHECKPOINT_MARKER)
  if not current then return nil, stable_marker end
  local intent = current.body.intents[intent_id]
  if not intent or intent.recovery_phase ~=
      capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN then
    return nil, "intent_recovery_phase_invalid"
  end
  local marker_ok, marker_err = checkpoint_marker_matches(
    intent, stable_marker, true)
  if not marker_ok then return nil, marker_err end
  local raw, evidence_err = snapshot(evidence)
  if not raw or not exact_keys(raw, {
      message_id = true, exact_result = true, result_payload_digest = true,
    }) or raw.message_id ~= stable_marker.message_id
      or not digest(raw.result_payload_digest) then
    return nil, evidence_err or "result_evidence_invalid"
  end
  local envelope, envelope_err = decode_exact_evidence(
    self, raw.exact_result, raw.result_payload_digest, "result")
  if not envelope then return nil, envelope_err end
  local envelope_ok, validation_err = frame.validate(
    envelope, self._board_id, current.body.controller.credential_id, {
      expected_minor = lan_version.expected_minor(
        current.body.control.lan_version),
    })
  local expected_type = intent.operation == "setThreshold"
      and "threshold.result" or "registration.result"
  local payload = envelope.payload
  local operation_id = type(payload) == "table"
      and (payload.requestId or payload.decisionId) or nil
  local subject = current.body.records[intent.record_id]
      or current.body.tombstones[intent.record_id]
  local attempted_authentication = type(current.body.snapshot_authority) == "table"
      and current.body.snapshot_authority.authentication_proof or nil
  local expected_session_digest = intent.proof.session_binding_digest
      or (type(attempted_authentication) == "table"
        and attempted_authentication.session_binding_digest or nil)
  if envelope_ok ~= true or envelope.type ~= expected_type
      or envelope.keyId ~= current.body.controller.key_id
      or envelope.epoch ~= current.body.controller.epoch
      or expected_session_digest ~= binding_digest(stable_marker)
      or envelope.correlationId ~= raw.message_id
      or envelope.sessionNonce ~= stable_marker.session_binding
      or operation_id ~= intent.intent_id
      or type(subject) ~= "table"
      or payload.recordId ~= intent.record_id
      or payload.registrationId ~= subject.registration_id
      or payload.deviceId ~= subject.device_id then
    return nil, validation_err or "result_envelope_binding_mismatch"
  end
  local result_state = intent.operation == "setThreshold"
      and capsule_proof.EXPECTED_RESULT.setThreshold or payload.state
  local credential_generation = intent.operation == "setThreshold"
      and nil or payload.credentialGeneration
  local threshold_mm = intent.operation == "setThreshold"
      and payload.thresholdMm or nil
  if result_state ~= capsule_proof.EXPECTED_RESULT[intent.operation]
      or not uint.valid(payload.boardRevision, 20)
      or not uint.valid(payload.policyRevision, 20)
      or not uint.valid(payload.statusGeneration, 20)
      or (credential_generation ~= nil
        and not uint.valid(credential_generation, 10))
      or (intent.operation == "setThreshold"
        and threshold_mm ~= intent.arguments.threshold_mm) then
    return nil, "result_payload_binding_mismatch"
  end
  local issuer, validator, authority_err = authority_for(current)
  if not issuer then return nil, authority_err end
  local unsigned = intent_proof_common(
    current, capsule_proof.TYPE.RESULT, intent)
  unsigned.previous_proof_digest = intent.proof.proof_digest
  unsigned.attempt_proof_digest = intent.proof.proof_digest
  unsigned.authentication_proof_digest = intent.proof.authentication_proof_digest
  unsigned.authentication_generation = intent.proof.authentication_generation
  unsigned.snapshot_generation = intent.proof.snapshot_generation
  unsigned.attempt_generation = intent.proof.attempt_generation
  unsigned.request_digest = intent.proof.request_digest
  unsigned.result_payload_digest = raw.result_payload_digest
  unsigned.result_state = result_state
  unsigned.board_revision = payload.boardRevision
  unsigned.policy_revision = payload.policyRevision
  unsigned.status_generation = payload.statusGeneration
  unsigned.credential_generation = credential_generation
  unsigned.threshold_mm = threshold_mm
  local result_proof, proof_err = issuer:issue_result(unsigned, intent.proof)
  if not result_proof then return nil, proof_err end
  local next_intent, transition_err = forward_rollback.checkpoint_result(
    current, intent, result_proof, validator)
  if not next_intent then return nil, transition_err end
  local body = assert(snapshot(current.body))
  body.intents[intent_id] = next_intent
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  if intent.operation == "deleteRegistration" then
    self._pending_result = {intent_id = intent_id, proof_digest = result_proof.proof_digest,
      message_id = envelope.messageId, sequence = envelope.sequence,
      session_binding = stable_marker.session_binding, socket_marker = stable_marker.socket_marker,
      transport_generation = stable_marker.transport_generation}
  end
  return checkpoint_descriptor(committed, intent, result_proof,
    capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED, stable_marker)
end

function adapter:checkpoint_transport_closed(scope, intent_id, evidence, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(self, marker, CHECKPOINT_MARKER)
  if not current then return nil, stable_marker end
  local intent = current.body.intents[intent_id]
  if not intent or intent.recovery_phase ~=
      capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED then
    return nil, "intent_recovery_phase_invalid"
  end
  local marker_ok, marker_err = checkpoint_marker_matches(
    intent, stable_marker, true)
  if not marker_ok then return nil, marker_err end
  local raw, evidence_err = snapshot(evidence)
  if not raw or not exact_keys(raw, {
      message_id = true, close_generation = true,
      request_digest = true, close_event_digest = true,
    }) or not uint.valid(raw.close_generation, 20)
      or raw.message_id ~= stable_marker.message_id
      or raw.request_digest ~= stable_marker.request_digest
      or not digest(raw.close_event_digest) then
    return nil, evidence_err or "transport_close_evidence_invalid"
  end
  local expected_close_digest = canonical.digest({
    kind = "TRANSPORT_CLOSED",
    board_id = self._board_id,
    parent_id = self._parent_id,
    session_binding = stable_marker.session_binding,
    socket_marker = stable_marker.socket_marker,
    transport_generation = stable_marker.transport_generation,
    message_id = stable_marker.message_id,
    intent_id = intent.intent_id,
    record_id = intent.record_id,
    attempt_generation = stable_marker.attempt_generation,
    request_digest = stable_marker.request_digest,
  })
  if raw.close_event_digest ~= expected_close_digest then
    return nil, "transport_close_event_binding_mismatch"
  end
  if not uint.valid(intent.proof.attempt_generation, 20)
      or raw.close_generation ~= intent.proof.attempt_generation
      or stable_marker.attempt_generation ~= intent.proof.attempt_generation then
    return nil, "transport_close_generation_mismatch"
  end
  local issuer, validator, authority_err = authority_for(current)
  if not issuer then return nil, authority_err end
  local unsigned = intent_proof_common(
    current, capsule_proof.TYPE.TRANSPORT_CLOSED, intent)
  unsigned.previous_proof_digest = intent.proof.proof_digest
  unsigned.attempt_proof_digest = intent.proof.attempt_proof_digest
  unsigned.result_proof_digest = intent.proof.proof_digest
  unsigned.close_generation = intent.proof.attempt_generation
  unsigned.request_digest = intent.proof.request_digest
  for _, key in ipairs({
    "authentication_proof_digest", "authentication_generation",
    "snapshot_generation", "result_state", "board_revision",
    "policy_revision", "status_generation", "credential_generation",
    "threshold_mm",
  }) do
    unsigned[key] = intent.proof[key]
  end
  local close_proof, proof_err = issuer:issue_transport_closed(
    unsigned, intent.proof)
  if not close_proof then return nil, proof_err end
  local next_intent, transition_err = forward_rollback.mark_transport_closed(
    current, intent, close_proof, validator)
  if not next_intent then return nil, transition_err end
  local body = assert(snapshot(current.body))
  body.intents[intent_id] = next_intent
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return checkpoint_descriptor(committed, intent, close_proof,
    capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED, stable_marker)
end

local RECEIPT_MARKER = {
  capsule_generation = true, capsule_digest = true,
  intent_id = true, record_id = true, previous_proof_digest = true,
  attempt_generation = true, request_digest = true, operation_hash = true,
  session_binding = true, socket_marker = true, transport_generation = true,
  authentication_proof_digest = true,
}

local function receipt_for_intent(envelope, intent)
  local found
  for _, value in ipairs(envelope.payload.intentReceipts or {}) do
    if value.operationId == intent.intent_id then
      if found ~= nil then return nil, "duplicate_intent_receipt" end
      found = value
    end
  end
  if not found or found.operationType ~= intent.operation_type
      or found.operationHash ~= intent.operation_hash then
    return nil, "intent_receipt_binding_mismatch"
  end
  return found
end

local function receipt_observation(intent, body)
  local subject = body.records[intent.record_id]
      or body.tombstones[intent.record_id]
  if type(subject) ~= "table" then return nil, "receipt_subject_absent" end
  local value = {
    observed_subject_digest = assert(canonical.digest(subject)),
    observed_result_state = capsule_proof.EXPECTED_RESULT[intent.operation],
    confirmed_board_revision = body.control.last_board_revision,
    confirmed_policy_revision = body.control.last_policy_revision,
  }
  if body.tombstones[intent.record_id] then
    value.observed_status_generation = subject.tombstone_generation
    value.observed_credential_generation = subject.credential_generation
  else
    value.observed_status_generation = subject.status_generation
    if intent.operation == "setThreshold" then
      value.observed_threshold_mm = subject.threshold_mm
    else
      value.observed_credential_generation = subject.credential_generation
    end
  end
  return value
end

local function receipt_pending_projection(capsule)
  local pending = {}
  for intent_id, intent in pairs(capsule.body.intents) do
    if intent.recovery_phase == capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
        or intent.recovery_phase == capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED
        or (intent.operation == "deleteRegistration"
          and intent.recovery_phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED) then
      local payload, operation_type, operation_hash_value = operation_payload(
        intent, capsule.body.records[intent.record_id])
      if not payload then return nil, operation_type end
      if operation_type ~= intent.operation_type
          or operation_hash_value ~= intent.operation_hash then
        return nil, "receipt_operation_authority_stale"
      end
      pending[intent_id] = {
        intent_id = intent_id,
        recovery_phase = intent.recovery_phase,
        created_order = intent.created_order,
        application_payload = payload,
        operation_hash = operation_hash_value,
      }
    end
  end
  return pending
end

apply_receipt_snapshot = function(
    self, current, evidence, _marker, cached, authentication,
    issuer, validator, snapshot_generation)
  if type(cached.hello_request_envelope) ~= "table"
      or type(cached.hello_result_envelope) ~= "table" then
    return nil, "receipt_hello_evidence_unavailable"
  end
  local envelope = evidence.snapshot
  local pending, pending_err = receipt_pending_projection(current)
  if not pending then return nil, pending_err end
  local cancellations, cancellation_count = {}, 0
  for intent_id, intent in pairs(current.body.intents) do
    local request = owner_cancellation.request(require("config").owner_cancellation,
      self._board_id, self._parent_id, intent, current.body.records[intent.record_id])
    if request then cancellations[intent_id] = request; cancellation_count = cancellation_count + 1 end
  end
  if cancellation_count > 1 then return nil, "cancellation_request_ambiguous" end
  local plan, plan_err = lan_reconciliation.validate_snapshot(
    current.body.control.lan_version,
    cached.hello_request_envelope, cached.hello_result_envelope,
    envelope, pending,
    cached.hello_request_envelope.payload.reconcileIntents, cancellations)
  if not plan then return nil, plan_err end
  if #plan.entries == 0 then return nil, "receipt_plan_empty" end
  local body, body_err = body_from_snapshot(
    current, envelope, snapshot_generation)
  if not body then return nil, body_err end
  local receipt_lan, receipt_lan_err = lan_version.apply_receipt_snapshot(
    current.body.control.lan_version,
    plan.receipt_epoch, plan.receipt_generation)
  if not receipt_lan then return nil, receipt_lan_err end
  body.control.lan_version = receipt_lan

  local confirmations = project_confirmable_intents(current, body)
  local entries = {}
  for _, entry in ipairs(plan.entries) do
    local intent = current.body.intents[entry.operation_id]
    if intent and (intent.recovery_phase == capsule_schema.INTENT_PHASE.TRANSPORT_CLOSED
        or intent.recovery_phase == capsule_schema.INTENT_PHASE.RESULT_CHECKPOINTED) then
      if entry.disposition ~= "applied"
          or body.intents[intent.intent_id].recovery_phase ~= capsule_schema.INTENT_PHASE.CONFIRMED then
        return nil, "receipt_known_result_mismatch"
      end
    else
      local attempted = type(intent) == "table" and capsule_proof.validate(
        intent.proof) or nil
      if not intent or intent.recovery_phase ~=
          capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN
          or not attempted
          or (attempted.proof_type ~= capsule_proof.TYPE.ATTEMPT
            and attempted.proof_type ~= capsule_proof.TYPE.RETRY_ATTEMPT)
          or attempted.proof_digest ~= intent.proof.proof_digest
          or attempted.session_binding_digest == authentication.session_binding_digest then
        return nil, "receipt_attempt_authority_invalid"
      end
      local previous_subject = current.body.records[intent.record_id]
          or current.body.tombstones[intent.record_id]
      local candidate_subject = body.records[intent.record_id]
          or body.tombstones[intent.record_id]
      local pre_mutation_digest = canonical.digest(previous_subject)
      if not pre_mutation_digest or type(candidate_subject) ~= "table"
          or ((entry.disposition == "notApplied" or entry.disposition == "cancelled")
            and canonical.digest(candidate_subject) ~= pre_mutation_digest) then
        return nil, "receipt_subject_witness_mismatch"
      end
      local projected = assert(snapshot(intent))
      projected.recovery_phase = entry.disposition == "cancelled"
          and capsule_schema.INTENT_PHASE.CANCELLED or entry.disposition == "applied"
          and capsule_schema.INTENT_PHASE.CONFIRMED
          or capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED
      projected.proof = nil
      body.intents[intent.intent_id] = projected
      entries[#entries + 1] = {
        plan = entry, intent = intent, attempted = attempted,
        pre_mutation_digest = pre_mutation_digest,
      }
    end
  end

  local snapshotted, snapshot_err = issue_snapshot_proof(
    current, body, authentication, snapshot_generation, issuer)
  if not snapshotted then return nil, snapshot_err end
  local confirmed, confirm_err = issue_snapshot_confirmations(
    current, body, confirmations, authentication, snapshotted, issuer, validator, evidence.snapshot_envelope_digest)
  if not confirmed then return nil, confirm_err end
  for _, item in ipairs(entries) do
    local intent = item.intent
    local attempted = item.attempted
    local entry = item.plan
    local applied = entry.disposition == "applied"
    local cancelled = entry.disposition == "cancelled"
    local unsigned = intent_proof_common(current, cancelled
        and capsule_proof.TYPE.CANCELLATION or applied
        and capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION
        or capsule_proof.TYPE.RECEIPT, intent)
    unsigned.previous_proof_digest = attempted.proof_digest
    unsigned.attempt_proof_digest = attempted.proof_digest
    unsigned.uncertain_authentication_proof_digest =
      attempted.authentication_proof_digest
    unsigned.recovery_authentication_proof_digest = authentication.proof_digest
    unsigned.snapshot_proof_digest = snapshotted.proof_digest
    unsigned.authentication_generation = authentication.authentication_generation
    unsigned.previous_snapshot_generation = attempted.snapshot_generation
    unsigned.snapshot_generation = snapshotted.snapshot_generation
    unsigned.attempt_generation = attempted.attempt_generation
    unsigned.uncertain_session_binding_digest = attempted.session_binding_digest
    unsigned.recovery_session_binding_digest = authentication.session_binding_digest
    unsigned.hello_request_digest = cached.hello_request_digest
    unsigned.hello_result_digest = cached.hello_result_digest
    unsigned.application_request_digest = attempted.request_digest
    unsigned.snapshot_envelope_digest = evidence.snapshot_envelope_digest
    unsigned.operation_type = intent.operation_type
    unsigned.operation_hash = intent.operation_hash
    unsigned.receipt_epoch = plan.receipt_epoch
    unsigned.receipt_generation = plan.receipt_generation
    unsigned.disposition = entry.disposition
    unsigned.cancellation_request_digest = entry.cancellation_request_digest
    unsigned.pre_mutation_subject_digest = item.pre_mutation_digest
    if applied then
      local observed, observed_err = receipt_observation(intent, body)
      if not observed then return nil, observed_err end
      for key, value in pairs(observed) do unsigned[key] = value end
    end
    local receipt_proof, proof_err
    if cancelled then
      receipt_proof, proof_err = issuer:issue_cancellation(
        unsigned, attempted, authentication, snapshotted)
    elseif applied then
      receipt_proof, proof_err = issuer:issue_receipt_applied_confirmation(
        unsigned, attempted, nil, authentication, snapshotted)
    else
      receipt_proof, proof_err = issuer:issue_receipt(
        unsigned, attempted, nil, authentication, snapshotted)
    end
    if not receipt_proof then return nil, proof_err end
    local next_intent, transition_err
    if cancelled then
      next_intent = assert(snapshot(intent))
      next_intent.recovery_phase = capsule_schema.INTENT_PHASE.CANCELLED
      next_intent.proof = receipt_proof
      local archived, archive_err = owner_cancellation.archive(self._parent, receipt_proof, self._index)
      if not archived then return nil, archive_err end
    elseif applied then
      next_intent, transition_err = forward_rollback.confirm_applied_from_receipt(
        current, intent, receipt_proof, validator)
    else
      next_intent, transition_err = forward_rollback.authorize_retry_from_receipt(
        current, intent, receipt_proof, validator)
    end
    if not next_intent then return nil, transition_err end
    body.intents[intent.intent_id] = next_intent
  end
  body.snapshot_authority = {
    authentication_proof = authentication,
    snapshot_proof = snapshotted,
  }
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  local transitions = snapshot_transitions(current, committed)
  local final, retired_intent_ids, retire_err =
    retire_confirmed_heads(self, committed)
  if not final then return nil, retire_err end
  if cancellation_count > 0 then
    require("safe_log")(self._parent, "Cancelled")
  end
  return snapshot_result(self, final, authentication, snapshotted, transitions, retired_intent_ids)
end

local function receipt_checkpoint(self, scope, intent_id, evidence, marker, applied)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(self, marker, RECEIPT_MARKER)
  local marker_err = stable_marker
  if not current then return nil, marker_err end
  local stable, evidence_err = snapshot(evidence)
  if not stable or not exact_keys(stable, {
      snapshot = true, snapshot_envelope_digest = true,
      snapshot_generation = true,
    }) or type(stable.snapshot) ~= "table"
      or not digest(stable.snapshot_envelope_digest)
      or not uint.valid(stable.snapshot_generation, 20) then
    return nil, evidence_err or "receipt_evidence_invalid"
  end
  local intent = current.body.intents[intent_id]
  if not intent or intent.recovery_phase ~= capsule_schema.INTENT_PHASE.ATTEMPT_UNCERTAIN then
    return nil, "intent_recovery_phase_invalid"
  end
  local marker_ok, marker_binding_err = checkpoint_marker_matches(
    intent, stable_marker)
  if not marker_ok then return nil, marker_binding_err end
  if type(stable_marker.session_binding) ~= "string"
      or type(stable_marker.socket_marker) ~= "string"
      or not nonnegative_integer(stable_marker.transport_generation)
      or not digest(stable_marker.authentication_proof_digest) then
    return nil, "receipt_marker_invalid"
  end
  local cached = self._authentication_by_digest[
    stable_marker.authentication_proof_digest]
  if type(cached) ~= "table" or cached.session_binding ~= stable_marker.session_binding
      or cached.socket_marker ~= stable_marker.socket_marker
      or cached.transport_generation ~= stable_marker.transport_generation then
    return nil, "receipt_authentication_evidence_unavailable"
  end
  local issuer, validator, authority_err = authority_for(current)
  if not issuer then return nil, authority_err end
  local authentication, auth_err = capsule_proof.validate_new(
    validator, cached.proof, capsule_proof.TYPE.AUTHENTICATION,
    current, nil, nil)
  if not authentication then return nil, auth_err end
  if authentication.session_binding_digest ~= binding_digest(stable_marker) then
    return nil, "receipt_session_binding_mismatch"
  end
  local uncertain_authority = current.body.snapshot_authority
  local uncertain_authentication = type(uncertain_authority) == "table"
      and uncertain_authority.authentication_proof or nil
  uncertain_authentication = uncertain_authentication and capsule_proof.validate_new(
    validator, uncertain_authentication, capsule_proof.TYPE.AUTHENTICATION,
    nil, nil, nil) or nil
  if not uncertain_authentication
      or uncertain_authentication.proof_digest ~= intent.proof.authentication_proof_digest then
    return nil, "receipt_uncertain_authentication_unavailable"
  end
  local envelope = stable.snapshot
  local expected_minor = lan_version.expected_minor(
    current.body.control.lan_version)
  local envelope_ok, envelope_err = frame.validate(
    envelope, self._board_id, current.body.controller.credential_id,
    {expected_minor = expected_minor})
  if envelope_ok ~= true or envelope.type ~= "snapshot"
      or canonical.digest(envelope) ~= stable.snapshot_envelope_digest
      or envelope.protocol.minor ~= 1
      or envelope.keyId ~= current.body.controller.key_id
      or envelope.epoch ~= current.body.controller.epoch
      or envelope.sessionNonce ~= stable_marker.session_binding
      or envelope.correlationId ~= cached.hello_result_message_id
      or envelope.sequence ~= uint.increment(cached.hello_result_sequence)
      or stable.snapshot_generation ~= uint.increment(
        current.body.control.snapshot_generation) then
    return nil, envelope_err or "receipt_snapshot_binding_mismatch"
  end
  local receipt, receipt_err = receipt_for_intent(envelope, intent)
  if not receipt then return nil, receipt_err end
  local expected_disposition = applied and "applied" or "notApplied"
  if receipt.disposition ~= expected_disposition then
    return nil, "receipt_disposition_mismatch"
  end
  local body, body_err = body_from_snapshot(
    current, envelope, stable.snapshot_generation)
  if not body then return nil, body_err end
  local receipt_lan, receipt_lan_err = lan_version.apply_receipt_snapshot(
    current.body.control.lan_version,
    envelope.payload.receiptEpoch, envelope.payload.receiptGeneration)
  if not receipt_lan then return nil, receipt_lan_err end
  body.control.lan_version = receipt_lan
  local previous_subject = current.body.records[intent.record_id]
      or current.body.tombstones[intent.record_id]
  local candidate_subject = body.records[intent.record_id]
      or body.tombstones[intent.record_id]
  local pre_mutation_digest = canonical.digest(previous_subject)
  if not pre_mutation_digest or type(candidate_subject) ~= "table"
      or (not applied and canonical.digest(candidate_subject) ~= pre_mutation_digest) then
    return nil, "receipt_subject_witness_mismatch"
  end
  local projected_intent = assert(snapshot(intent))
  projected_intent.recovery_phase = applied
      and capsule_schema.INTENT_PHASE.CONFIRMED
      or capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED
  projected_intent.proof = nil
  body.intents[intent_id] = projected_intent
  local snapshotted, snapshot_err = issue_snapshot_proof(
    current, body, authentication, stable.snapshot_generation, issuer)
  if not snapshotted then return nil, snapshot_err end
  local unsigned = intent_proof_common(current, applied
      and capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION
      or capsule_proof.TYPE.RECEIPT, intent)
  unsigned.previous_proof_digest = intent.proof.proof_digest
  unsigned.attempt_proof_digest = intent.proof.proof_digest
  unsigned.uncertain_authentication_proof_digest =
    uncertain_authentication.proof_digest
  unsigned.recovery_authentication_proof_digest = authentication.proof_digest
  unsigned.snapshot_proof_digest = snapshotted.proof_digest
  unsigned.authentication_generation = authentication.authentication_generation
  unsigned.previous_snapshot_generation = intent.proof.snapshot_generation
  unsigned.snapshot_generation = snapshotted.snapshot_generation
  unsigned.attempt_generation = intent.proof.attempt_generation
  unsigned.uncertain_session_binding_digest =
    uncertain_authentication.session_binding_digest
  unsigned.recovery_session_binding_digest = authentication.session_binding_digest
  unsigned.hello_request_digest = cached.hello_request_digest
  unsigned.hello_result_digest = cached.hello_result_digest
  unsigned.application_request_digest = intent.proof.request_digest
  unsigned.snapshot_envelope_digest = stable.snapshot_envelope_digest
  unsigned.operation_type = intent.operation_type
  unsigned.operation_hash = intent.operation_hash
  unsigned.receipt_epoch = envelope.payload.receiptEpoch
  unsigned.receipt_generation = envelope.payload.receiptGeneration
  unsigned.disposition = expected_disposition
  unsigned.pre_mutation_subject_digest = pre_mutation_digest
  if applied then
    local observed, observed_err = receipt_observation(intent, body)
    if not observed then return nil, observed_err end
    for key, value in pairs(observed) do unsigned[key] = value end
  end
  local receipt_proof, proof_err
  if applied then
    receipt_proof, proof_err = issuer:issue_receipt_applied_confirmation(
      unsigned, intent.proof, uncertain_authentication,
      authentication, snapshotted)
  else
    receipt_proof, proof_err = issuer:issue_receipt(
      unsigned, intent.proof, uncertain_authentication,
      authentication, snapshotted)
  end
  if not receipt_proof then return nil, proof_err end
  local next_intent, transition_err
  if applied then
    next_intent, transition_err = forward_rollback.confirm_applied_from_receipt(
      current, intent, receipt_proof, validator)
  else
    next_intent, transition_err = forward_rollback.authorize_retry_from_receipt(
      current, intent, receipt_proof, validator)
  end
  if not next_intent then return nil, transition_err end
  body.intents[intent_id] = next_intent
  body.snapshot_authority = {
    authentication_proof = authentication,
    snapshot_proof = snapshotted,
  }
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  local final = committed
  local retired_intent_ids = {}
  if applied then
    local retire_err
    final, retired_intent_ids, retire_err =
      retire_confirmed_heads(self, committed)
    if not final then return nil, retire_err end
  end
  return {
    kind = applied and capsule_schema.INTENT_PHASE.CONFIRMED
      or capsule_schema.INTENT_PHASE.RETRY_AUTHORIZED,
    intent_id = intent_id, record_id = intent.record_id,
    recovery_phase = next_intent.recovery_phase,
    capsule_generation = final.generation,
    capsule_digest = final.digest,
    proof = receipt_proof,
    retired_intent_ids = retired_intent_ids,
  }
end

function adapter:checkpoint_receipt_not_applied(scope, intent_id, evidence, marker)
  return receipt_checkpoint(self, scope, intent_id, evidence, marker, false)
end

function adapter:checkpoint_receipt_applied(scope, intent_id, evidence, marker)
  return receipt_checkpoint(self, scope, intent_id, evidence, marker, true)
end

function adapter:retire_confirmed_intent(scope, intent_id, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local stable_marker, marker_err = snapshot(marker)
  if not stable_marker or not exact_keys(stable_marker, CHECKPOINT_MARKER)
      or not capsule_schema.valid_parent_id(stable_marker.intent_id)
      or stable_marker.intent_id ~= intent_id
      or not capsule_schema.valid_parent_id(stable_marker.record_id)
      or not digest(stable_marker.previous_proof_digest)
      or not uint.valid(stable_marker.attempt_generation, 20)
      or not digest(stable_marker.request_digest)
      or type(stable_marker.operation_hash) ~= "string" then
    return nil, marker_err or "confirmed_retirement_marker_invalid"
  end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  local intent = current.body.intents[intent_id]
  if not intent then
    return {intent_id = intent_id, record_id = stable_marker.record_id,
      capsule_generation = current.generation, capsule_digest = current.digest,
      already_absent = true}
  end
  if current.generation ~= stable_marker.capsule_generation
      or current.digest ~= stable_marker.capsule_digest
      or intent.recovery_phase ~= capsule_schema.INTENT_PHASE.CONFIRMED then
    return nil, "confirmed_retirement_marker_stale"
  end
  local proof = capsule_proof.validate(intent.proof)
  if not proof or (proof.proof_type ~= capsule_proof.TYPE.CONFIRMATION
        and proof.proof_type ~= capsule_proof.TYPE.RECEIPT_APPLIED_CONFIRMATION)
      or stable_marker.intent_id ~= intent.intent_id
      or stable_marker.record_id ~= intent.record_id
      or stable_marker.previous_proof_digest ~= proof.proof_digest
      or stable_marker.operation_hash ~= intent.operation_hash then
    return nil, "confirmed_retirement_marker_mismatch"
  end
  local body = assert(snapshot(current.body))
  body.intents[intent_id] = nil
  local committed, commit_err = commit_body(self, current, body)
  if not committed then return nil, commit_err end
  return {intent_id = intent_id, record_id = intent.record_id,
    capsule_generation = committed.generation,
    capsule_digest = committed.digest, already_absent = false}
end

local QUARANTINE_MARKER = {
  actor_generation = true, board_id = true, parent_id = true,
  reason = true, capsule_generation = true, capsule_digest = true,
}

local function normalized_reason(value)
  if type(value) ~= "string" then return "runtime_quarantine" end
  local normalized = string.lower(string.gsub(value, "[^A-Za-z0-9]+", "_"))
  normalized = string.gsub(normalized, "^_+", "")
  normalized = string.gsub(normalized, "_+$", "")
  if normalized == "" then normalized = "runtime_quarantine" end
  return string.sub(normalized, 1, 64)
end

function adapter:quarantine(scope, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local current, stable_marker = marker_current(
    self, marker, QUARANTINE_MARKER)
  if not current then return nil, stable_marker end
  if current.body.lifecycle.state ~= "ACTIVE" then
    return nil, "quarantine_lifecycle_invalid"
  end
  if current.body.migration.phase ~= capsule_schema.MIGRATION_PHASE.QUARANTINED then
    local body = assert(snapshot(current.body))
    body.migration = {phase = capsule_schema.MIGRATION_PHASE.QUARANTINED,
      reason_code = normalized_reason(stable_marker.reason)}
    local committed, commit_err = commit_body(self, current, body)
    if not committed then return nil, commit_err end
    current = committed
  end
  return {board_id = self._board_id, parent_id = self._parent_id,
    lifecycle_state = "ACTIVE", quarantined = true,
    capsule_generation = current.generation,
    capsule_digest = current.digest}
end

function adapter:begin_purge(scope, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local stable, marker_err = snapshot(marker)
  if not stable or not exact_keys(stable, QUARANTINE_MARKER)
      or stable.board_id ~= self._board_id
      or stable.parent_id ~= self._parent_id then
    return nil, marker_err or "purge_marker_invalid"
  end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  local marker_exact = current.generation == stable.capsule_generation
      and current.digest == stable.capsule_digest
  local resumed_stopping = current.body.lifecycle.state == "STOPPING"
      and current.generation == uint.increment(stable.capsule_generation)
      and current.predecessor_digest == stable.capsule_digest
  if not marker_exact and not resumed_stopping then return nil, "purge_marker_stale" end
  local begun, begin_err = self._store:begin_purge_with_readback(
    self._parent_id, self._board_id)
  if not begun then return nil, begin_err end
  local stopped, stopped_err = read_exact_capsule(self)
  if not stopped or stopped.body.lifecycle.state ~= "STOPPING" then
    return nil, stopped_err or "purge_stopping_readback_mismatch"
  end
  return {board_id = self._board_id, parent_id = self._parent_id,
    lifecycle_state = "STOPPING", capsule_generation = stopped.generation,
    capsule_digest = stopped.digest}
end

function adapter:finish_purge(scope, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local stable, marker_err = snapshot(marker)
  if not stable or not exact_keys(stable, QUARANTINE_MARKER)
      or stable.board_id ~= self._board_id
      or stable.parent_id ~= self._parent_id
      or not nonnegative_integer(stable.actor_generation) then
    return nil, marker_err or "purge_marker_invalid"
  end
  local recovered = self._store:recover(self._parent_id, self._board_id)
  if recovered.status ~= capsule_store.RECOVERY.PURGED
      and recovered.status ~= capsule_store.RECOVERY.PURGE_PENDING then
    local current, current_err = read_exact_capsule(self)
    if not current then return nil, current_err end
    if current.body.lifecycle.state ~= "STOPPING"
        or current.generation ~= stable.capsule_generation
        or current.digest ~= stable.capsule_digest then
      return nil, "purge_finish_marker_stale"
    end
  end
  local finished, finish_err = self._store:finish_purge_with_readback(
    self._parent_id, self._board_id)
  if not finished then return nil, finish_err end
  local terminal, terminal_err = read_terminal_exact(self)
  if not terminal then return nil, terminal_err end
  return terminal
end

function adapter:read_terminal(scope, expected)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local stable, expected_err = snapshot(expected)
  if not stable or stable.board_id ~= self._board_id
      or stable.parent_id ~= self._parent_id then
    return nil, expected_err or "terminal_read_binding_invalid"
  end
  local terminal, terminal_err = read_terminal_exact(self)
  if not terminal then return nil, terminal_err end
  if stable.state ~= nil and stable.state ~= terminal.state then
    return nil, "terminal_readback_mismatch"
  end
  if stable.terminal_digest ~= nil
      and stable.terminal_digest ~= terminal.latch_digest then
    return nil, "terminal_readback_mismatch"
  end
  return terminal
end

local VERIFY_EXPECTED = {
  proof_type = true, descriptor_kind = true,
  board_id = true, parent_id = true,
  anchor_generation = true, anchor_digest = true,
  committed_generation = true, committed_digest = true,
  intent_id = true, record_id = true, proof_digest = true,
  attempt_generation = true, request_digest = true,
}

local VERIFY_PROOF_TYPE = {}
for _, proof_type in pairs(capsule_proof.TYPE) do
  VERIFY_PROOF_TYPE[proof_type] = true
end

-- Defense-in-depth verification boundary used by BoardContext before it adopts
-- any proof-bearing descriptor.  The controller credential and validator never
-- leave this adapter; callers receive only a boolean decision.
function adapter:verify_checkpoint(scope, descriptor, expected)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local stable_descriptor, descriptor_err = snapshot(descriptor)
  local stable_expected, expected_err = snapshot(expected)
  if not stable_descriptor or not stable_expected
      or not exact_keys(stable_expected, VERIFY_EXPECTED)
      or VERIFY_PROOF_TYPE[stable_expected.proof_type] ~= true
      or type(stable_expected.descriptor_kind) ~= "string"
      or stable_expected.board_id ~= self._board_id
      or stable_expected.parent_id ~= self._parent_id
      or not uint.valid(stable_expected.anchor_generation, 20)
      or not digest(stable_expected.anchor_digest)
      or not uint.valid(stable_expected.committed_generation, 20)
      or not digest(stable_expected.committed_digest)
      or not digest(stable_expected.proof_digest) then
    return nil, descriptor_err or expected_err or "checkpoint_verification_invalid"
  end
  if stable_descriptor.kind ~= stable_expected.descriptor_kind
      or stable_descriptor.capsule_generation ~= stable_expected.committed_generation
      or stable_descriptor.capsule_digest ~= stable_expected.committed_digest then
    return nil, "checkpoint_descriptor_binding_mismatch"
  end
  local proof_value
  if stable_expected.proof_type == capsule_proof.TYPE.AUTHENTICATION then
    proof_value = stable_descriptor.authentication_proof
  elseif stable_expected.proof_type == capsule_proof.TYPE.SNAPSHOT then
    proof_value = stable_descriptor.snapshot_proof
  elseif stable_expected.proof_type == capsule_proof.TYPE.ATTEMPT
      or stable_expected.proof_type == capsule_proof.TYPE.RETRY_ATTEMPT then
    proof_value = stable_descriptor.attempt_proof
  else
    proof_value = stable_descriptor.proof
  end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  if current.generation ~= stable_expected.committed_generation
      or current.digest ~= stable_expected.committed_digest then
    return nil, "checkpoint_durable_head_mismatch"
  end
  local _, validator, authority_err = authority_for(current)
  if not validator then return nil, authority_err end
  local verified, proof_err = capsule_proof.validate_new(
    validator, proof_value, stable_expected.proof_type, nil, nil, nil)
  if not verified then return nil, proof_err end
  if verified.proof_digest ~= stable_expected.proof_digest
      or verified.board_id ~= self._board_id
      or verified.parent_id ~= self._parent_id
      or verified.capsule_generation ~= stable_expected.anchor_generation
      or verified.capsule_digest ~= stable_expected.anchor_digest
      or (stable_expected.intent_id ~= nil
        and verified.intent_id ~= stable_expected.intent_id)
      or (stable_expected.record_id ~= nil
        and verified.record_id ~= stable_expected.record_id)
      or (stable_expected.attempt_generation ~= nil
        and (verified.attempt_generation or verified.close_generation)
          ~= stable_expected.attempt_generation)
      or (stable_expected.request_digest ~= nil
        and verified.request_digest ~= stable_expected.request_digest) then
    return nil, "checkpoint_proof_binding_mismatch"
  end
  if stable_expected.proof_type ~= capsule_proof.TYPE.AUTHENTICATION then
    local durable
    if stable_expected.proof_type == capsule_proof.TYPE.SNAPSHOT then
      local authority = current.body.snapshot_authority
      if not authority and current.body.migration.phase ==
          capsule_schema.MIGRATION_PHASE.VALIDATED then
        authority = {snapshot_proof = current.body.migration.snapshot_proof}
      end
      durable = type(authority) == "table" and authority.snapshot_proof or nil
    else
      local durable_intent = current.body.intents[stable_expected.intent_id]
      durable = type(durable_intent) == "table" and durable_intent.proof or nil
    end
    if not exact_equal(durable, verified) then
      return nil, "checkpoint_proof_not_durable"
    end
  end
  return true
end

local function session_binding_matches(self, capsule, value, session_binding)
  if type(session_binding) ~= "string" then return false end
  local proof = value.proof
  if proof and self._session_by_proof[proof.proof_digest] == session_binding then
    return true
  end
  local expected = canonical.digest({session_binding = session_binding})
  local digest_value = proof and (proof.session_binding_digest
      or proof.recovery_session_binding_digest) or nil
  if digest_value == expected then return true end
  local authority = capsule.body.snapshot_authority
  return type(authority) == "table"
      and authority.authentication_proof.session_binding_digest == expected
end

function adapter:read_committed(scope, request)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local stable, request_err = snapshot(request)
  if not stable or stable.board_id ~= self._board_id
      or stable.parent_id ~= self._parent_id
      or not uint.valid(stable.capsule_generation, 20)
      or not digest(stable.capsule_digest) then
    return nil, request_err or "committed_read_binding_invalid"
  end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  if current.generation ~= stable.capsule_generation
      or current.digest ~= stable.capsule_digest then
    return nil, "committed_readback_mismatch"
  end
  local result = {board_id = self._board_id, parent_id = self._parent_id,
    capsule_generation = current.generation, capsule_digest = current.digest,
    lifecycle_state = current.body.lifecycle.state}
  -- Public application-WAL fields only. Socket identity is always newly minted.
  if stable.hello_replay_requested == true then
    result.hello_replay_requested = true
    local journal = current.body.control.lan_version.application_journal
    if type(journal) == "table" then
      result.hello_replay = {message_id = journal.message_id,
        session_nonce = journal.session_nonce, sent_at_ms = journal.sent_at_ms,
        expires_at_ms = journal.expires_at_ms}
    end
  end
  if stable.migration_phase ~= nil then
    result.migration_phase = current.body.migration.phase
  end
  if stable.quarantined ~= nil then
    result.quarantined = current.body.migration.phase ==
      capsule_schema.MIGRATION_PHASE.QUARANTINED
  end
  if stable.authentication_proof_digest ~= nil
      or stable.snapshot_proof_digest ~= nil then
    local authority = current.body.snapshot_authority
    if not authority and current.body.migration.phase ==
        capsule_schema.MIGRATION_PHASE.VALIDATED then
      authority = {authentication_proof = current.body.migration.authentication_proof,
        snapshot_proof = current.body.migration.snapshot_proof}
    end
    if not authority then return nil, "snapshot_authority_absent" end
    result.authentication_proof_digest =
      authority.authentication_proof.proof_digest
    result.snapshot_proof_digest = authority.snapshot_proof.proof_digest
  end
  if stable.receipt_ack ~= nil then
    local lan = current.body.control.lan_version
    result.receipt_ack = {epoch = lan.receipt_epoch, generation = lan.acknowledged_receipt_generation}
  end
  if stable.retired_intent_ids ~= nil then
    if not sorted_unique_intent_ids(stable.retired_intent_ids) then
      return nil, "committed_retirement_binding_invalid"
    end
    result.retired_intent_ids = assert(snapshot(stable.retired_intent_ids))
    for _, intent_id in ipairs(result.retired_intent_ids) do
      if current.body.intents[intent_id] ~= nil then
        return nil, "committed_intent_retirement_incomplete"
      end
    end
  end
  if stable.intent_id ~= nil then
    local intent = current.body.intents[stable.intent_id]
    if not intent then return nil, "committed_intent_absent" end
    local proof = intent.proof
    result.intent_id = intent.intent_id
    result.record_id = intent.record_id
    result.intent_phase = intent.recovery_phase
    result.operation_type = intent.operation_type
    result.operation_hash = intent.operation_hash
    if proof then
      result.proof_digest = proof.proof_digest
      result.attempt_generation = proof.attempt_generation
          or proof.close_generation
      result.request_digest = proof.request_digest
          or proof.application_request_digest
      result.sequence = proof.reserved_sequence
      result.epoch = proof.outbound_epoch
      result.attempt_proof_digest =
        (proof.proof_type == capsule_proof.TYPE.ATTEMPT
          or proof.proof_type == capsule_proof.TYPE.RETRY_ATTEMPT)
        and proof.proof_digest or proof.attempt_proof_digest
      result.authentication_proof_digest = proof.authentication_proof_digest
          or proof.recovery_authentication_proof_digest
      result.snapshot_proof_digest = proof.snapshot_proof_digest
      result.result_proof_digest = proof.result_proof_digest
      result.transport_close_proof_digest = proof.transport_close_proof_digest
      result.close_generation = proof.close_generation
    end
    if stable.session_binding ~= nil then
      if not session_binding_matches(self, current, intent, stable.session_binding) then
        return nil, "committed_session_binding_mismatch"
      end
      result.session_binding = stable.session_binding
    end
  end
  for key, expected in pairs(stable) do
    if key ~= "board_id" and key ~= "parent_id"
        and key ~= "capsule_generation" and key ~= "capsule_digest"
        and not (type(expected) == "table"
          and exact_equal(result[key], expected) or result[key] == expected) then
      return nil, "committed_readback_mismatch"
    end
  end
  return result
end

function adapter:registration_projection(scope, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local stable, marker_err = snapshot(marker)
  if not stable or not exact_keys(stable, {
      board_id = true, parent_id = true, capsule_generation = true,
      capsule_digest = true, snapshot_proof_digest = true,
    }) or stable.board_id ~= self._board_id
      or stable.parent_id ~= self._parent_id
      or not uint.valid(stable.capsule_generation, 20)
      or not digest(stable.capsule_digest)
      or not digest(stable.snapshot_proof_digest) then
    return nil, marker_err or "registration_projection_marker_invalid"
  end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  if current.generation ~= stable.capsule_generation
      or current.digest ~= stable.capsule_digest
      or current.body.lifecycle.state ~= "ACTIVE" then
    return nil, "registration_projection_anchor_mismatch"
  end
  local authority = current.body.snapshot_authority
  if not authority and current.body.migration.phase ==
      capsule_schema.MIGRATION_PHASE.VALIDATED then
    authority = {snapshot_proof = current.body.migration.snapshot_proof}
  end
  if type(authority) ~= "table"
      or type(authority.snapshot_proof) ~= "table"
      or authority.snapshot_proof.proof_digest ~= stable.snapshot_proof_digest then
    return nil, "registration_projection_proof_mismatch"
  end
  local records = {}
  for record_id, record in pairs(current.body.records) do
    records[#records + 1] = {
      record_id = record_id,
      alias = record.alias,
      fingerprint = record.fingerprint,
      authorization_status = record.authorization_status,
      credential_generation = record.credential_generation,
      status_generation = record.status_generation,
      board_revision = record.board_revision,
      policy_revision = record.policy_revision,
      local_authorization_blocked = record.local_authorization_blocked == true,
      threshold_mm = record.threshold_mm,
    }
  end
  table.sort(records, function(left, right)
    return left.record_id < right.record_id
  end)
  local tombstones = {}
  for record_id, tombstone in pairs(current.body.tombstones) do
    tombstones[#tombstones + 1] = {
      record_id = record_id,
      authorization_status = tombstone.board_state,
      credential_generation = tombstone.credential_generation,
      board_revision = tombstone.board_revision,
      operation = tombstone.operation,
    }
  end
  table.sort(tombstones, function(left, right)
    return left.record_id < right.record_id
  end)
  return {
    board_id = self._board_id,
    parent_id = self._parent_id,
    capsule_generation = current.generation,
    capsule_digest = current.digest,
    snapshot_proof_digest = stable.snapshot_proof_digest,
    records = records,
    tombstones = tombstones,
  }
end

local function project_telemetry(self, stable, anchor, current, payload)
  local record = type(payload) == "table"
      and current.body.records[payload.recordId] or nil
  if type(record) ~= "table"
      or record.authorization_status ~= "approved"
      or record.local_authorization_blocked == true
      or record.registration_id ~= payload.registrationId
      or record.device_id ~= payload.deviceId
      or record.credential_generation ~= payload.credentialGeneration
      or record.status_generation ~= payload.statusGeneration
      or record.board_revision ~= payload.boardRevision
      or record.policy_revision ~= payload.policyRevision
      or payload.securityMode ~= "productionProvisionedSts"
      or payload.authenticated ~= true or payload.qualityValid ~= true
      or not uint.valid(payload.measuredAtMs, 20)
      or type(payload.distanceMm) ~= "number"
      or payload.distanceMm ~= math.floor(payload.distanceMm)
      or payload.distanceMm < -1000 or payload.distanceMm > 99000
      or type(payload.quality) ~= "number"
      or payload.quality ~= math.floor(payload.quality)
      or payload.quality < 0 or payload.quality > 100 then
    return nil, "telemetry_registration_not_authorized"
  end
  if stable.message_type == "presence.changed"
      and payload.state ~= "present" and payload.state ~= "notPresent" then
    return nil, "telemetry_presence_state_invalid"
  end
  return {
    board_id = self._board_id,
    parent_id = self._parent_id,
    record_id = record.record_id,
    authorization_status = record.authorization_status,
    credential_generation = record.credential_generation,
    message_type = stable.message_type == "ranging.batch" and "ranging.sample" or stable.message_type,
    message_id = stable.message_id,
    sequence = stable.sequence,
    sent_at_ms = stable.sent_at_ms,
    measured_at_ms = payload.measuredAtMs,
    distance_mm = payload.distanceMm,
    quality = payload.quality,
    presence = stable.message_type == "presence.changed"
        and payload.state or false,
    snapshot_proof_digest = anchor.snapshot_proof_digest,
    capsule_generation = current.generation,
    capsule_digest = current.digest,
  }
end

local TELEMETRY_KEYS = {
  message_type = true, message_id = true, epoch = true, sequence = true,
  sent_at_ms = true, payload = true, payload_encoding = true,
}
local TELEMETRY_ANCHOR_KEYS = {
  board_id = true, parent_id = true, capsule_generation = true,
  capsule_digest = true, snapshot_proof_digest = true,
}

function adapter:authorize_telemetry(scope, evidence, marker)
  local scoped, scope_err = scope_ok(self, scope)
  if not scoped then return nil, scope_err end
  local stable, evidence_err = snapshot(evidence)
  local anchor, marker_err = snapshot(marker)
  if not stable or not exact_keys(stable, TELEMETRY_KEYS) or (stable.message_type ~= "ranging.sample"
      and stable.message_type ~= "presence.changed" and stable.message_type ~= "ranging.batch")
      or type(stable.payload_encoding) ~= "string"
      or #stable.payload_encoding > 4096
      or canonical.encode(stable.payload) ~= stable.payload_encoding then
    return nil, evidence_err or "telemetry_evidence_invalid"
  end
  if not anchor or not exact_keys(anchor, TELEMETRY_ANCHOR_KEYS) or anchor.board_id ~= self._board_id
      or anchor.parent_id ~= self._parent_id
      or not uint.valid(anchor.capsule_generation, 20)
      or not digest(anchor.capsule_digest)
      or not digest(anchor.snapshot_proof_digest) then
    return nil, marker_err or "telemetry_anchor_invalid"
  end
  local current, current_err = read_exact_capsule(self)
  if not current then return nil, current_err end
  local authority = current.body.snapshot_authority
  if not authority and current.body.migration.phase ==
      capsule_schema.MIGRATION_PHASE.VALIDATED then
    authority = {snapshot_proof = current.body.migration.snapshot_proof}
  end
  if current.generation ~= anchor.capsule_generation
      or current.digest ~= anchor.capsule_digest
      or current.body.lifecycle.state ~= "ACTIVE"
      or stable.epoch ~= current.body.control.inbound_epoch
      or uint.compare(stable.sequence,
        current.body.control.last_inbound_sequence) <= 0
      or type(authority) ~= "table"
      or type(authority.snapshot_proof) ~= "table"
      or authority.snapshot_proof.proof_digest ~= anchor.snapshot_proof_digest then
    return nil, "telemetry_anchor_mismatch"
  end
  if stable.message_type ~= "ranging.batch" then
    return project_telemetry(self, stable, anchor, current, stable.payload)
  end
  local valid, reason = require("domain.schema").validate("ranging.batch", stable.payload)
  if not valid then return nil, reason end
  local result = {samples={}}
  for _, payload in ipairs(stable.payload.samples) do
    local event = project_telemetry(self, stable, anchor, current, payload)
    -- A revoked or replaced phone cannot suppress another authorized member.
    -- Structural errors and duplicate IDs were rejected before this loop.
    if event then result.samples[#result.samples + 1] = event end
  end
  return result
end

adapter.LEGACY_KEY = LEGACY_KEY

return adapter
