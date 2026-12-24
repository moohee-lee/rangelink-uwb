local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root .. "/driver/src/?/init.lua;" .. package.path
package.path = edge_root .. "/../protocol/generated/lua/?.lua;" .. package.path

local frame = require "domain.frame"
local alias = require "domain.alias"
local discovery_guard = require "domain.discovery_guard"
local handshake_limiter = require "domain.handshake_limiter"
local ids = require "domain.ids"
local mdns_txt = require "domain.mdns_txt"
local schema = require "domain.schema"
local sha256 = require "domain.sha256"
local board_identity = require "domain.board_identity"
local uint = require "domain.uint"

local completed = 0

local function test(name, body)
  local ok, err = pcall(body)
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end

local function equal(actual, expected)
  assert(actual == expected, "expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

test("uint decimal comparison and increment avoid float precision", function()
  assert(uint.valid("18446744073709551615", 20))
  assert(not uint.valid("01", 20))
  equal(uint.compare("9999999999999999999", "10000000000000000000"), -1)
  equal(uint.increment("9999999999999999999"), "10000000000000000000")
end)

test("UUIDv4 controller epoch conversion preserves all 64 bits", function()
  equal(assert(ids.controller_epoch_from_uuid(
    "00000000-0000-4000-8000-000000000000")), "16384")
  equal(assert(ids.controller_epoch_from_uuid(
    "ffffffff-ffff-4fff-bfff-ffffffffffff")),
    "18446744073709506559")
  assert(not ids.controller_epoch_from_uuid(
    "00000000-0000-0000-8000-000000000000"))
  assert(not ids.controller_epoch_from_uuid("not-a-uuid"))
end)

test("product certificate URI SAN binds exactly one board identity", function()
  local board_id = "AAAAAAAAAAAAAAAAAAAAAA"
  assert(board_identity.valid(board_id))
  equal(board_identity.from_network_id("uwb:" .. board_id), board_id)
  local certificate = {extensions = function()
    return { ["2.5.29.17"] = {
      uniformResourceIdentifier = {"urn:uwb-board:" .. board_id},
    }}
  end}
  local ok, err = board_identity.certificate_matches(certificate, board_id)
  assert(ok, err)
  certificate.extensions = function()
    return { ["2.5.29.17"] = {
      uniformResourceIdentifier = {
        "urn:uwb-board:" .. board_id,
        "urn:uwb-board:BBBBBBBBBBBBBBBBBBBBBA",
      },
    }}
  end
  ok, err = board_identity.certificate_matches(certificate, board_id)
  assert(not ok); equal(err, "peer_certificate_board_san_mismatch")
end)

test("SHA-256 matches NIST vectors and detects one-byte mutation", function()
  equal(sha256.hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
  equal(sha256.hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
  equal(sha256.hex(string.rep("a", 1000000)),
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
  assert(sha256.hex("canonical-body") ~= sha256.hex("canonical-bodz"))
end)

test("board-validated alias accepts Korean Latin emoji and rejects unsafe edges", function()
  assert(alias.validate("Galaxy 테스트 🚀", true))
  assert(not alias.validate("Galaxy 테스트 🚀", false))
  assert(not alias.validate(" leading", true))
  assert(not alias.validate("trailing　", true))
  assert(not alias.validate("bidirectional\226\128\174override", true))
end)

test("mDNS TXT requires exact protocol and rejects duplicate identity keys", function()
  local parsed, err = mdns_txt.parse({text = {
    "board_id=AAAAAAAAAAAAAAAAAAAAAA", "protocol=2.0",
  }}, 16, 256)
  assert(parsed, err)
  assert(mdns_txt.protocol_matches(parsed, 2))
  assert(not mdns_txt.protocol_matches(parsed, 3))
  for _, protocol in ipairs({"2.0", "2.1", "2.0-2.1"}) do
    assert(mdns_txt.protocol_matches({protocol = protocol}, 2))
  end
  for _, protocol in ipairs({"1.0", "2", "2.2", "2.0-3.0", "2.0-2.1 ", " 2.1", "2.1-2.0"}) do
    assert(not mdns_txt.protocol_matches({protocol = protocol}, 2))
  end
  assert(not mdns_txt.protocol_matches({}, 2))
  parsed, err = mdns_txt.parse({text = {
    "board_id=AAAAAAAAAAAAAAAAAAAAAA",
    "board_id=BBBBBBBBBBBBBBBBBBBBBA",
    "protocol=2.0",
  }}, 16, 256)
  assert(not parsed); equal(err, "duplicate_txt_key")
end)

test("mDNS TXT accepts SDK byte arrays with the same duplicate and size limits", function()
  local function bytes(value)
    local result = {}
    for index = 1, #value do result[index] = string.byte(value, index) end
    return result
  end
  local parsed, err = mdns_txt.parse({text = {
    bytes("board_id=AAAAAAAAAAAAAAAAAAAAAA"), bytes("protocol=2.0-2.1"),
  }}, 16, 256)
  assert(parsed, err)
  equal(parsed.board_id, "AAAAAAAAAAAAAAAAAAAAAA")
  assert(mdns_txt.protocol_matches(parsed, 2))
  parsed, err = mdns_txt.parse({text = {
    bytes("board_id=AAAAAAAAAAAAAAAAAAAAAA"), "board_id=AAAAAAAAAAAAAAAAAAAAAA",
  }}, 16, 256)
  assert(not parsed); equal(err, "duplicate_txt_key")
  for _, invalid in ipairs({
    {-1}, {256}, {1.5}, {"65"}, {[0] = 65, 65}, {[1] = 65, [3] = 66},
    {65, unexpected = 66}, bytes(string.rep("x", 257)),
  }) do
    parsed, err = mdns_txt.parse({text = {invalid}}, 16, 256)
    assert(not parsed); equal(err, "txt_entry_out_of_bounds")
  end
end)

test("mDNS guard bounds rotating windows and quarantines endpoint ambiguity", function()
  local items = {}
  for index = 1, 100 do items[index] = {index = index} end
  local selected, next_cursor, inspected = discovery_guard.window(items, 8, 1)
  equal(#selected, 8)
  equal(inspected, 8)
  equal(selected[1].index, 1)
  equal(selected[8].index, 8)
  equal(next_cursor, 9)
  selected, next_cursor = discovery_guard.window(items, 8, next_cursor)
  equal(selected[1].index, 9)
  equal(next_cursor, 17)

  local known = "AAAAAAAAAAAAAAAAAAAAAA"
  local conflicting = "BBBBBBBBBBBBBBBBBBBBBA"
  local shared = "DDDDDDDDDDDDDDDDDDDDDA"
  local candidates = {
    {board_id = "CCCCCCCCCCCCCCCCCCCCCA", endpoint = {address = "10.0.0.1", port = 1}},
    {board_id = known, endpoint = {address = "10.0.0.2", port = 2}},
    {board_id = known, endpoint = {address = "10.0.0.2", port = 2}},
    {board_id = conflicting, endpoint = {address = "10.0.0.3", port = 3}},
    {board_id = conflicting, endpoint = {address = "10.0.0.4", port = 4}},
    {board_id = shared, endpoint = {address = "10.0.0.4", port = 4}},
  }
  local prioritized, ambiguous = discovery_guard.prioritize(candidates, {[known] = {}})
  equal(prioritized[1].board_id, known)
  equal(#prioritized, 2)
  assert(ambiguous[conflicting])
  assert(ambiguous[shared])
end)

test("mDNS identity-route negative and creation caches have TTL capacity bounds", function()
  local state = discovery_guard.new_state()
  for index = 1, 20 do
    discovery_guard.remember_identity_route(
      state,
      "board-" .. tostring(index),
      {address = "10.0.0.1", port = index},
      index,
      100,
      4
    )
  end
  equal(discovery_guard.cache_size(state.identity_routes), 4)
  assert(not discovery_guard.identity_route_matches(
    state, "board-1", {address = "10.0.0.1", port = 1}, 20))
  assert(discovery_guard.identity_route_matches(
    state, "board-20", {address = "10.0.0.1", port = 20}, 20))

  local candidate_key = "board@10.0.0.1:1"
  discovery_guard.record_failure(state, candidate_key, 0, 10, 40, 100, 5, 1)
  assert(not discovery_guard.negative_allows(state, candidate_key, 9))
  assert(discovery_guard.negative_allows(state, candidate_key, 10))
  discovery_guard.record_failure(state, candidate_key, 10, 10, 40, 100, 5, 1)
  assert(not discovery_guard.negative_allows(state, candidate_key, 29))
  assert(discovery_guard.negative_allows(state, candidate_key, 30))
  for index = 1, 20 do
    discovery_guard.record_failure(
      state, "negative-" .. tostring(index), index, 10, 40, 100, 5, 1)
  end
  equal(discovery_guard.cache_size(state.negative), 5)

  for index = 1, 3 do
    assert(discovery_guard.mark_creating(
      state, "creating-" .. tostring(index), index, 100, 3))
  end
  local admitted, capacity_err = discovery_guard.mark_creating(
    state, "creating-4", 4, 100, 3)
  assert(not admitted); equal(capacity_err, "creating_capacity_reached")
  equal(discovery_guard.cache_size(state.creating), 3)
  assert(discovery_guard.is_creating(state, "creating-1", 10))
  assert(not discovery_guard.is_creating(state, "creating-4", 10))
  assert(not discovery_guard.is_creating(state, "creating-1", 101))

  for _ = 1, 8 do assert(discovery_guard.reserve_tls_attempt(state, 1000, 60000, 8)) end
  local reserved, rate_err = discovery_guard.reserve_tls_attempt(state, 1000, 60000, 8)
  assert(not reserved); equal(rate_err, "tls_attempt_rate_limited")
  assert(discovery_guard.reserve_tls_attempt(state, 61001, 60000, 8))
end)

test("global TLS handshake limiter never exceeds its configured concurrency", function()
  local state = handshake_limiter.new_state()
  local first = assert(handshake_limiter.acquire(state, 2))
  local second = assert(handshake_limiter.acquire(state, 2))
  local third, err = handshake_limiter.acquire(state, 2)
  assert(not third); equal(err, "tls_handshake_capacity_reached")
  equal(state.active_count, 2)
  assert(handshake_limiter.release(state, first))
  assert(handshake_limiter.acquire(state, 2))
  assert(handshake_limiter.release(state, second))
  equal(state.active_count, 1)
end)

test("mDNS flood is fail-closed and bounded batches preserve parent and onboarding fairness", function()
  local saved = {
    mdns = package.loaded["st.mdns"],
    socket = package.loaded["cosock.socket"],
    log = package.loaded.log,
    net_utils = package.loaded["st.net_utils"],
    production_runtime = package.loaded.production_runtime,
    discovery = package.loaded.discovery,
  }
  local ok, failure = pcall(function()
    local config = require "config"
    local existing_legitimate = "AAAAAAAAAAAAAAAAAAAAAA"
    local new_legitimate = string.rep("G", 21) .. "A"
    local transport_attempts = {}
    local observed = {}
    package.loaded.log = {info = function() end}
    local sleeps = 0
    package.loaded["cosock.socket"] = {sleep = function(seconds) equal(seconds, 1); sleeps = sleeps + 1 end}
    package.loaded["st.mdns"] = {discover = function() return {} end}
    package.loaded["st.net_utils"] = {
      validate_ipv4_string = function(address)
        return type(address) == "string" and string.match(address, "^10%.") ~= nil
      end,
    }
    local runtime_owner, contexts = {}, {}
    function runtime_owner.context_for_parent(_, id) return contexts[id] end
    function runtime_owner.preflight_candidate(_self, candidate)
      local board_id = candidate.board_id
      transport_attempts[#transport_attempts + 1] = board_id
      if board_id == existing_legitimate or board_id == new_legitimate then
        return true
      end
      return nil, "refused"
    end
    function runtime_owner.observe_candidate(_self, parent_id, candidate)
      observed[#observed + 1] = {
        parent_id = parent_id,
        address = candidate.address,
        port = candidate.port,
      }
      return true
    end
    package.loaded.production_runtime = {
      for_driver = function() return runtime_owner end,
    }
    package.loaded.discovery = nil
    local runtime = require "discovery"

    local parent = {
      id = "parent-a",
      device_network_id = "uwb:" .. existing_legitimate,
    }
    local driver = {datastore = {}, created = 0}
    function driver.get_devices(_self) return {parent} end
    function driver:try_create_device(_metadata)
      self.created = self.created + 1
      return true
    end
    local function advertisement(board_id, port)
      local function bytes(value)
        local result = {}
        for index = 1, #value do result[index] = string.byte(value, index) end
        return result
      end
      return {
        service_info = {service_type = config.mdns_service},
        host_info = {address = "10.0.0.1", port = port},
        -- Match an actual unclaimed board's transition advertisement.
        txt = {text = {bytes("board_id=" .. board_id), bytes("protocol=2.0-2.1")}},
      }
    end

    local bounded = {}
    for index = 1, config.mdns_max_records_per_scan - 1 do
      bounded[#bounded + 1] = advertisement(string.format("%021dA", index), 10000 + index)
    end
    bounded[#bounded + 1] = advertisement(existing_legitimate, 8443)
    local stats = runtime.process_response(driver, {found = bounded}, 1000)
    equal(stats.processed, config.mdns_max_records_per_scan)
    assert(stats.tls_attempts <= config.mdns_max_tls_attempts_per_scan)
    equal(#observed, 1)
    equal(observed[1].parent_id, parent.id)
    equal(observed[1].port, 8443)
    equal(driver.created, 0)
    for _, board_id in ipairs(transport_attempts) do
      assert(board_id ~= existing_legitimate)
    end
    equal(discovery_guard.cache_size(driver._uwb_discovery_guard.identity_routes), 0)
    assert(driver._uwb_endpoint_candidates == nil)

    local oversized = {}
    for index = 1, config.mdns_max_records_per_scan + 1 do
      oversized[index] = advertisement(string.format("%021dA", 1000 + index), 20000 + index)
    end
    local attempts_before_oversized = #transport_attempts
    local oversized_stats = runtime.process_response(driver, {found = oversized}, 2000)
    assert(oversized_stats.rejected_oversized)
    equal(oversized_stats.processed, 0)
    equal(oversized_stats.tls_attempts, 0)
    equal(#transport_attempts, attempts_before_oversized)

    local onboarding_driver = {datastore = {}, created = 0}
    function onboarding_driver.get_devices(_self) return {} end
    function onboarding_driver:try_create_device(metadata)
      self.created = self.created + 1
      self.created_network_id = metadata.device_network_id
      return true
    end
    local onboarding = {}
    for index = 1, config.mdns_max_records_per_scan - 1 do
      onboarding[index] = advertisement(string.format("%021dA", 2000 + index), 30000 + index)
    end
    onboarding[config.mdns_max_records_per_scan] = advertisement(new_legitimate, 9443)
    for scan = 1, 32 do
      local scan_stats = runtime.process_response(
        onboarding_driver, {found = onboarding}, scan * 61001)
      assert(scan_stats.processed <= config.mdns_max_records_per_scan)
      assert(scan_stats.tls_attempts <= config.mdns_max_tls_attempts_per_scan)
      assert(discovery_guard.cache_size(onboarding_driver._uwb_discovery_guard.negative)
        <= config.mdns_negative_cache_entries)
      assert(discovery_guard.cache_size(onboarding_driver._uwb_discovery_guard.identity_routes)
        <= config.mdns_identity_route_cache_entries)
      assert(discovery_guard.cache_size(onboarding_driver._uwb_discovery_guard.creating)
        <= config.mdns_creating_cache_entries)
    end
    equal(onboarding_driver.created, 1)
    equal(onboarding_driver.created_network_id, "uwb:" .. new_legitimate)
    local window_driver = {created = 0}
    function window_driver.get_devices(_self) return {} end
    function window_driver:try_create_device() self.created = self.created + 1; return true end
    for _, state in ipairs({"closed", "paired", "unknown"}) do
      local found = advertisement(new_legitimate, 9443)
      found.txt.text[#found.txt.text + 1] = "pairing=" .. state
      local result = runtime.process_response(window_driver, {found = {found}}, 5000000)
      equal(result.tls_attempts, 0); equal(window_driver.created, 0)
    end
    local open = advertisement(new_legitimate, 9443)
    open.txt.text[#open.txt.text + 1] = "pairing=button"
    runtime.process_response(window_driver, {found = {open}}, 5000001)
    equal(window_driver.created, 1)
    local existing = advertisement(existing_legitimate, 8443)
    existing.txt.text[#existing.txt.text + 1] = "pairing=paired"
    local before = #observed
    runtime.process_response(driver, {found = {existing}}, 5000002)
    equal(#observed, before + 1)
    existing.txt.text[#existing.txt.text] = "pairing=button"
    local before_created, before_tls = driver.created, #transport_attempts
    runtime.process_response(driver, {found = {existing}}, 5000003)
    equal(#observed, before + 2)
    equal(driver.created, before_created)
    equal(#transport_attempts, before_tls)
    local pending_tls = #transport_attempts
    runtime.process_response(window_driver, {found = {open}}, 5000004)
    equal(window_driver.created, 1)
    equal(#transport_attempts, pending_tls)
    runtime.created(window_driver, new_legitimate)
    runtime.process_response(window_driver, {found = {open}}, 5000005)
    equal(window_driver.created, 2)
    equal(#transport_attempts, pending_tls + 1)
    local scheduled, mdns_calls, warnings = {}, 0, 0
    function driver.call_on_schedule(_self, interval, callback)
      equal(interval, 10)
      scheduled[#scheduled + 1] = callback
      return {callback=callback}
    end
    package.loaded.log.warn = function() warnings = warnings + 1 end
    local mdns_failure = false
    package.loaded["st.mdns"].discover = function()
      mdns_calls = mdns_calls + 1
      if mdns_failure then error("temporary discovery failure") end
      return {found={advertisement(existing_legitimate, 9443), advertisement(new_legitimate, 9444)}}
    end
    local scans = 0
    runtime.start(driver, nil, function() scans = scans + 1; return scans <= 3 end)
    equal(sleeps, 3)
    mdns_calls = 0
    local timer = assert(runtime.install_recovery(driver))
    equal(runtime.install_recovery(driver), timer)
    equal(#scheduled, 1)
    observed = {}
    local attempts_before, created_before = #transport_attempts, driver.created
    scheduled[1]()
    equal(#observed, 1)
    equal(observed[1].parent_id, parent.id)
    equal(#transport_attempts, attempts_before)
    equal(driver.created, created_before)
    mdns_failure = true
    scheduled[1]()
    equal(warnings, 1)
    mdns_failure = false
    scheduled[1]()
    equal(#observed, 2)
    local calls_before = mdns_calls
    local ready = true
    contexts[parent.id] = {is_ready = function() return ready end}
    scheduled[1]()
    equal(mdns_calls, calls_before, "READY parents must not run blocking discovery")
    ready = false
    scheduled[1]()
    equal(mdns_calls, calls_before + 1, "recovery must resume at the next tick")
    ready = true
    local second = {id = "parent-b", device_network_id = "uwb:" .. new_legitimate}
    function driver.get_devices() return {parent, second} end
    scheduled[1]()
    equal(mdns_calls, calls_before + 2, "one missing context still needs discovery")
    contexts[second.id] = {is_ready = function() return true end}
    scheduled[1]()
    equal(mdns_calls, calls_before + 2, "two READY parents skip the same query")
    function driver.get_devices() return {} end
    scheduled[1]()
    equal(mdns_calls, calls_before + 2)
  end)
  package.loaded["st.mdns"] = saved.mdns
  package.loaded["cosock.socket"] = saved.socket
  package.loaded.log = saved.log
  package.loaded["st.net_utils"] = saved.net_utils
  package.loaded.production_runtime = saved.production_runtime
  package.loaded.discovery = saved.discovery
  assert(ok, failure)
end)

test("canonical frame validates bounded schema and rejects identity drift", function()
  local message = {
    protocol = {major = 2, minor = 0}, type = "heartbeat",
    messageId = "12345678-1234-1234-1234-123456789abc", correlationId = nil,
    boardId = "AAAAAAAAAAAAAAAAAAAAAA", pairingCredentialId = "BBBBBBBBBBBBBBBBBBBBBA",
    keyId = "1", epoch = "1", sequence = "1", sessionNonce = "CCCCCCCCCCCCCCCCCCCCCA",
    sentAtMs = "1000", expiresAtMs = "2000", payload = {boardRevision = "1", uptimeMs = "10"},
  }
  local ok, err = frame.validate(message, message.boardId, message.pairingCredentialId,
    {max_depth = 8, max_nodes = 64, max_string_bytes = 128})
  assert(ok, err)
  local altered = {}
  for key, value in pairs(message) do altered[key] = value end
  altered.boardId = "DDDDDDDDDDDDDDDDDDDDDA"
  ok, err = frame.validate(altered, message.boardId, message.pairingCredentialId,
    {max_depth = 8, max_nodes = 64, max_string_bytes = 128})
  assert(not ok); equal(err, "board_identity_mismatch")
  message.payload.safeDetail = string.rep("x", 129)
  ok, err = frame.validate(message, message.boardId, message.pairingCredentialId,
    {max_depth = 8, max_nodes = 64, max_string_bytes = 128})
  assert(not ok); equal(err, "string_too_long")
end)

test("LAN challenge nonce is exactly the envelope session nonce", function()
  local nonce = "CCCCCCCCCCCCCCCCCCCCCA"
  local message = {
    protocol = {major = 2, minor = 0}, type = "hello.request",
    messageId = "12345678-1234-4234-8234-123456789abc", correlationId = nil,
    boardId = "AAAAAAAAAAAAAAAAAAAAAA", pairingCredentialId = "BBBBBBBBBBBBBBBBBBBBBA",
    keyId = "1", epoch = "1", sequence = "1", sessionNonce = nonce,
    sentAtMs = "1000", expiresAtMs = "2000",
    payload = {
      pairingCredentialId = "BBBBBBBBBBBBBBBBBBBBBA",
      controllerProof = string.rep("D", 42) .. "A",
      challengeNonce = nonce,
      supportedProtocol = {major = 2, minor = 0},
    },
  }
  local ok, err = frame.validate(message, message.boardId, message.pairingCredentialId,
    {max_depth = 8, max_nodes = 64, max_string_bytes = 128})
  assert(ok, err)
  message.payload.challengeNonce = "EEEEEEEEEEEEEEEEEEEEEA"
  ok, err = frame.validate(message, message.boardId, message.pairingCredentialId,
    {max_depth = 8, max_nodes = 64, max_string_bytes = 128})
  assert(not ok); equal(err, "challenge_session_nonce_mismatch")
end)

test("controller rotation schemas reject identity reuse and impossible results", function()
  local proof_credential = "BBBBBBBBBBBBBBBBBBBBBA"
  local candidate_credential = "CCCCCCCCCCCCCCCCCCCCCA"
  local prepare = {
    proofCredentialId = proof_credential,
    controllerProof = string.rep("D", 42) .. "A",
    challengeNonce = "EEEEEEEEEEEEEEEEEEEEEA",
    rotationId = "12345678-1234-4234-8234-123456789abc",
    candidateCredentialId = candidate_credential,
    candidateKeyId = "2",
    candidateGeneration = "2",
    rotationHash = string.rep("F", 42) .. "A",
  }
  assert(schema.validate("controller.rotate.prepare", prepare))
  prepare.candidateCredentialId = proof_credential
  local ok, err = schema.validate("controller.rotate.prepare", prepare)
  assert(not ok); equal(err, "rotation_candidate_credential_unchanged")
  prepare.candidateCredentialId = candidate_credential
  prepare.candidateGeneration = "0"
  ok, err = schema.validate("controller.rotate.prepare", prepare)
  assert(not ok); equal(err, "rotation_candidate_identity_zero")

  local result = {
    rotationId = prepare.rotationId,
    rotationHash = prepare.rotationHash,
    activeCredentialId = proof_credential,
    activeKeyId = "1",
    activeGeneration = "1",
    rotationState = "PREPARED",
    rebootRequired = false,
  }
  assert(schema.validate("controller.rotate.prepare.result", result))
  ok, err = schema.validate("controller.rotate.commit.result", result)
  assert(not ok); equal(err, "rotation_result_state_invalid")
  result.rotationState = "COMMIT_REBOOT_REQUIRED"
  ok, err = schema.validate("controller.rotate.commit.result", result)
  assert(not ok); equal(err, "rotation_result_reboot_mismatch")
  result.rebootRequired = true
  assert(schema.validate("controller.rotate.commit.result", result))
end)

test("snapshot schema is exact, alias-marked, and capped at eight records", function()
  local function record(index)
    return {
      recordId = string.format("00000000-0000-4000-8000-%012x", index),
      registrationId = "AAAAAAAAAAAAAAAAAAAAAA",
      deviceId = "BBBBBBBBBBBBBBBBBBBBBA",
      fingerprint = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA",
      alias = "Galaxy 테스트 🚀",
      aliasValidated = true,
      state = "pending",
      statusGeneration = "1",
      credentialGeneration = "1",
      boardRevision = "1",
      policyRevision = "1",
      thresholdMm = 1000,
      updatedAtMs = "1",
    }
  end
  local payload = {
    boardRevision = "1",
    policyRevision = "1",
    registrations = {},
    revocationTombstones = {},
  }
  for index = 1, 8 do payload.registrations[index] = record(index) end
  assert(schema.validate("snapshot", payload))
  payload.registrations[9] = record(9)
  assert(not schema.validate("snapshot", payload))
  payload.registrations[9] = nil
  payload.unnegotiatedCritical = true
  local ok, err = schema.validate("snapshot", payload)
  assert(not ok); equal(err, "unexpected_unnegotiatedCritical")
end)

test("preference change requests actor refresh without credential mutation", function()
  local refreshes = 0
  local clears = 0
  local warnings = 0
  package.loaded.log = {info=function() end, warn = function() warnings = warnings + 1 end}
  package.loaded["st.capabilities"] = {}
  package.loaded["st.device"] = {NETWORK_TYPE_CHILD="DEVICE_EDGE_CHILD", NETWORK_TYPE_LAN="DEVICE_LAN"}
  package.loaded.commands = {on_child_removed = function() end}
  package.loaded.production_runtime = {
    for_driver = function()
      return {refresh_parent = function(_, parent_id)
        equal(parent_id, "10000000-0000-4000-8000-000000000001")
        refreshes = refreshes + 1
        return true
      end}
    end,
  }
  package.loaded.pairing_store = {clear = function() clears = clears + 1 end}
  package.loaded.lifecycle = nil
  local lifecycle = require "lifecycle"
  local active_token = string.rep("t", 43)
  local driver = {active_token = active_token}
  local device = {
    id = "10000000-0000-4000-8000-000000000001",
    type = "LAN",
    device_network_id = "uwb:AAAAAAAAAAAAAAAAAAAAAA",
    log = {warn = function() end},
    preferences = {physicalClaimCode = string.rep("B", 21) .. "A." .. string.rep("C", 21) .. "A"},
  }
  lifecycle.info_changed(driver, device, nil, {
    old_st_store = {preferences = {
      physicalClaimCode = string.rep("D", 21) .. "A." .. string.rep("E", 21) .. "A",
    }},
  })
  equal(refreshes, 1)
  equal(clears, 0)
  equal(warnings, 0)
  equal(driver.active_token, active_token)
end)

io.write(string.format("Lua domain tests passed: %d\n", completed))
