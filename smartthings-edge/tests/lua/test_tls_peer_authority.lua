local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/driver/src/?/init.lua;" .. package.path
package.path = edge_root .. "/../protocol/generated/lua/?.lua;" .. package.path

local BOARD_A = "AAAAAAAAAAAAAAAAAAAAAA"
local BOARD_B = "BBBBBBBBBBBBBBBBBBBBBA"
local PARENT_A = "10000000-0000-4000-8000-000000000001"
local PARENT_B = "10000000-0000-4000-8000-000000000002"

local state = {}

local function reset_state()
  state.next_descriptor = 10
  state.tcp_count = 0
  state.last_tcp = nil
  state.last_tls = nil
  state.last_ssl_options = nil
  state.connect_error = nil
  state.wrap_error = nil
  state.handshake_error = nil
  state.certificate_error = nil
  state.certificate_digest = nil
  state.certificate_pem = nil
  state.hide_tls_fd = false
  state.now, state.connect_delay, state.handshake_delay = 1000, 0, 0
  state.certificate_uris = {"urn:uwb-board:" .. BOARD_A}
end

reset_state()
package.loaded["runtime_clock"] = {now_ms = function() return state.now end}

package.preload["cosock.socket"] = function()
  return {tcp = function()
    state.tcp_count = state.tcp_count + 1
    state.next_descriptor = state.next_descriptor + 1
    local tcp = {closed = false, descriptor = state.next_descriptor}
    function tcp:settimeout(timeout) self.timeout = timeout; return true end
    function tcp:connect(address, port)
      state.now = state.now + state.connect_delay
      self.address = address
      self.port = port
      if state.connect_error then return nil, state.connect_error end
      return true
    end
    function tcp:close() self.closed = true; self.descriptor = -1; return true end
    function tcp:getfd() return self.descriptor end
    state.last_tcp = tcp
    return tcp
  end}
end

package.preload["cosock.ssl"] = function()
  return {wrap = function(tcp, options)
    state.last_ssl_options = options
    if state.wrap_error then return nil, state.wrap_error end
    local tls = {closed = false, descriptor = tcp.descriptor, tcp = tcp}
    function tls:settimeout(timeout) self.timeout = timeout; return true end
    function tls:dohandshake()
      state.handshake_timeout = self.timeout
      state.now = state.now + state.handshake_delay
      if state.handshake_error then return nil, state.handshake_error end
      return true
    end
    function tls.getpeercertificate(_)
      if tls.closed then return nil end
      if state.certificate_error then error(state.certificate_error, 0) end
      local uris = state.certificate_uris
      return {
        extensions = function()
          if state.certificate_pem then error("SDK extensions unavailable") end
          return { ["2.5.29.17"] = {uniformResourceIdentifier = uris} }
        end,
        pem = function() return state.certificate_pem end,
        digest = function(_, algorithm)
          assert(algorithm == "sha256")
          if state.certificate_digest == nil then error("digest unavailable") end
          return state.certificate_digest
        end,
      }
    end
    function tls:close()
      self.closed = true
      self.descriptor = -1
      self.tcp:close()
      return true
    end
    function tls:getfd() return self.descriptor end
    if state.hide_tls_fd then tls.getfd = nil end
    state.last_tls = tls
    return tls
  end}
end

local transport = require "transport"

local CONFIG = {
  root_ca_file = "/run/secrets/rangelink-product-ca.pem",
  connect_timeout_seconds = 8,
  io_timeout_seconds = 5,
}

local completed = 0

local function test(name, body)
  reset_state()
  local ok, err = pcall(body)
  if not ok then error("FAILED " .. name .. ": " .. tostring(err), 0) end
  completed = completed + 1
end

local function equal(actual, expected)
  assert(actual == expected,
    "expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

local function candidate(board_id, host, port)
  return {board_id = board_id, host = host or "192.0.2.10", port = port or 51837}
end

local function connector_for(parent_id, authority)
  authority = authority or assert(transport.new_peer_authority())
  local connector, verifier = transport.new_connector({
    authority = authority,
    parent_id = parent_id,
    config = CONFIG,
  })
  assert(connector and verifier)
  return connector, verifier
end

test("production connector requires a runtime-shared authority", function()
  local connector, connector_err = transport.new_connector({
    parent_id = PARENT_A,
    config = CONFIG,
  })
  assert(not connector)
  equal(connector_err, "invalid_tls_peer_authority")
end)

test("verified connector returns a fieldless one-shot proof", function()
  local connector, verifier = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  local socket, proof = connector:connect(endpoint, BOARD_A)
  assert(socket and proof)
  equal(type(proof), "table")
  equal(next(proof), nil)
  equal(getmetatable(proof), false)
  local mutable = pcall(function() proof.evidence = "forged" end)
  assert(not mutable)
  equal(state.last_ssl_options.verify, "peer")
  equal(state.last_ssl_options.cafile, CONFIG.root_ca_file)

  assert(verifier:consume(proof, socket, BOARD_A, endpoint))
end)

test("legacy transport.connect remains socket-only compatible", function()
  local socket, connect_err = transport.connect(
    {address = "192.0.2.10", port = 51837}, CONFIG, BOARD_A)
  assert(socket, connect_err)
  equal(socket.timeout, CONFIG.io_timeout_seconds)
end)

test("certificate SHA-256 is normalized and proof-bound when LuaSec exposes it", function()
  state.certificate_digest = string.rep("AB:", 31) .. "AB"
  local connector, verifier = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  local socket, proof, identity = connector:connect(endpoint, BOARD_A)
  assert(socket and proof and identity)
  equal(identity.tls_leaf_sha256, string.rep("ab", 32))
  local pinned = candidate(BOARD_A)
  pinned.tls_leaf_sha256 = identity.tls_leaf_sha256
  assert(verifier:consume(proof, socket, BOARD_A, pinned))

  socket, proof = connector:connect(endpoint, BOARD_A)
  local missing_pin, missing_err = verifier:consume(
    proof, socket, BOARD_A, endpoint)
  assert(not missing_pin)
  equal(missing_err, "tls_peer_proof_invalid")
end)

test("SDK PEM fallback binds independently checked DER SHA256 to the peer proof", function()
  local file = assert(io.open(edge_root .. "/tests/fixtures/board-uri.pem", "rb"))
  state.certificate_pem = file:read("*a")
  file:close()
  local connector, verifier = connector_for(PARENT_A)
  local socket, proof, identity = connector:connect(candidate(BOARD_A), BOARD_A)
  assert(socket and proof and identity)
  equal(identity.tls_leaf_sha256,
    "f33d690b776928a85cb311b9270ae8002e7c0556ac6a2d1a49631f50b0acbae1")
  local endpoint = candidate(BOARD_A)
  endpoint.tls_leaf_sha256 = identity.tls_leaf_sha256
  assert(verifier:consume(proof, socket, BOARD_A, endpoint))
  local wrong_socket = connector:connect(candidate(BOARD_B), BOARD_B)
  assert(not wrong_socket and state.last_tls.closed)
end)

test("SDK TLS sockets without descriptors accept only live peer certificates", function()
  state.hide_tls_fd = true
  local connector, verifier = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  local socket, proof = connector:connect(endpoint, BOARD_A)
  assert(socket and proof and socket.getfd == nil)
  assert(verifier:consume(proof, socket, BOARD_A, endpoint))
  socket, proof = connector:connect(endpoint, BOARD_A)
  socket:close()
  assert(socket:getpeercertificate() == nil)
  local accepted, err = verifier:consume(proof, socket, BOARD_A, endpoint)
  assert(not accepted)
  equal(err, "tls_peer_proof_invalid")
  assert(not verifier:consume(proof, socket, BOARD_A, endpoint))
  socket, proof = connector:connect(endpoint, BOARD_A)
  socket.getpeercertificate = function() return "invalid certificate" end
  assert(not verifier:consume(proof, socket, BOARD_A, endpoint))
end)

test("a closed native descriptor cannot fall back to cached certificate metadata", function()
  local connector, verifier = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  local socket, proof = connector:connect(endpoint, BOARD_A)
  socket:close()
  socket.getpeercertificate = function() error("must not fall back for a closed descriptor") end
  assert(not verifier:consume(proof, socket, BOARD_A, endpoint))
end)

test("a successfully consumed proof cannot be consumed twice", function()
  local connector, verifier = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  local socket, proof = assert(connector:connect(endpoint, BOARD_A))
  assert(verifier:consume(proof, socket, BOARD_A, endpoint))
  local replayed, replay_err = verifier:consume(proof, socket, BOARD_A, endpoint)
  assert(not replayed)
  equal(replay_err, "tls_peer_proof_invalid")
end)

test("a board or endpoint mismatch burns the proof before validation", function()
  local connector, verifier = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  local socket, proof = assert(connector:connect(endpoint, BOARD_A))
  local accepted, mismatch_err = verifier:consume(proof, socket, BOARD_B, endpoint)
  assert(not accepted)
  equal(mismatch_err, "tls_peer_proof_invalid")
  accepted = verifier:consume(proof, socket, BOARD_A, endpoint)
  assert(not accepted)

  socket, proof = assert(connector:connect(endpoint, BOARD_A))
  accepted = verifier:consume(
    proof, socket, BOARD_A, candidate(BOARD_A, "192.0.2.11"))
  assert(not accepted)
  accepted = verifier:consume(proof, socket, BOARD_A, endpoint)
  assert(not accepted)
end)

test("a forged empty token is rejected", function()
  local connector, verifier = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  local socket, proof = assert(connector:connect(endpoint, BOARD_A))
  local accepted, forged_err = verifier:consume({}, socket, BOARD_A, endpoint)
  assert(not accepted)
  equal(forged_err, "tls_peer_proof_invalid")
  assert(verifier:consume(proof, socket, BOARD_A, endpoint))
end)

test("CA handshake and exact board SAN failures close without a proof", function()
  local connector = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  state.handshake_error = "certificate verify failed"
  local socket, failure, proof = connector:connect(endpoint, BOARD_A)
  assert(socket == nil and proof == nil)
  equal(failure, state.handshake_error)
  assert(state.last_tls.closed)

  state.handshake_error = nil
  state.certificate_uris = {"urn:uwb-board:" .. BOARD_B}
  socket, failure, proof = connector:connect(endpoint, BOARD_A)
  assert(socket == nil and proof == nil)
  equal(failure, "peer_certificate_board_san_mismatch")
  assert(state.last_tls.closed)

  state.certificate_uris = {
    "urn:uwb-board:" .. BOARD_A,
    "urn:unrelated-service:still-not-allowed",
  }
  socket, failure, proof = connector:connect(endpoint, BOARD_A)
  assert(socket == nil and proof == nil)
  equal(failure, "peer_certificate_board_san_mismatch")
  assert(state.last_tls.closed)
end)

test("proof binds the exact socket and a mismatch consumes it", function()
  local connector, verifier = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  local first_socket, first_proof = assert(connector:connect(endpoint, BOARD_A))
  local second_socket, second_proof = assert(connector:connect(endpoint, BOARD_A))
  local accepted = verifier:consume(
    first_proof, second_socket, BOARD_A, endpoint)
  assert(not accepted)
  accepted = verifier:consume(first_proof, first_socket, BOARD_A, endpoint)
  assert(not accepted)
  assert(verifier:consume(second_proof, second_socket, BOARD_A, endpoint))
end)

test("one shared authority isolates two parents and burns cross-parent use", function()
  local authority = assert(transport.new_peer_authority())
  local connector_a, verifier_a = connector_for(PARENT_A, authority)
  local _, verifier_b = connector_for(PARENT_B, authority)
  local endpoint = candidate(BOARD_A)
  local socket, proof = assert(connector_a:connect(endpoint, BOARD_A))
  local accepted = verifier_b:consume(proof, socket, BOARD_A, endpoint)
  assert(not accepted)
  accepted = verifier_a:consume(proof, socket, BOARD_A, endpoint)
  assert(not accepted)

  socket, proof = assert(connector_a:connect(endpoint, BOARD_A))
  assert(verifier_a:consume(proof, socket, BOARD_A, endpoint))
end)

test("closing the socket makes an outstanding proof stale and spent", function()
  local connector, verifier = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  local socket, proof = assert(connector:connect(endpoint, BOARD_A))
  assert(socket:close())
  local accepted, stale_err = verifier:consume(proof, socket, BOARD_A, endpoint)
  assert(not accepted)
  equal(stale_err, "tls_peer_proof_invalid")
  accepted = verifier:consume(proof, socket, BOARD_A, endpoint)
  assert(not accepted)
end)

test("ambiguous candidate endpoints fail before opening a socket", function()
  local connector = connector_for(PARENT_A)
  local endpoint = candidate(BOARD_A)
  endpoint.address = "192.0.2.99"
  local socket, endpoint_err = connector:connect(endpoint, BOARD_A)
  assert(not socket)
  equal(endpoint_err, "invalid_transport_candidate")
  equal(state.tcp_count, 0)
end)

test("TCP and TLS share one total connection budget", function()
  reset_state()
  state.connect_delay, state.handshake_delay = 6000, 1000
  local socket = assert(transport.connect({address="192.0.2.1",port=51837}, CONFIG, BOARD_A))
  equal(state.handshake_timeout, 2); equal(socket.timeout, CONFIG.io_timeout_seconds)
  socket:close()
  reset_state()
  state.connect_delay, state.handshake_delay = 6000, 2500
  local accepted, err = transport.connect({address="192.0.2.1",port=51837}, CONFIG, BOARD_A)
  assert(not accepted); equal(err, "timeout"); assert(state.last_tls.closed)
end)

io.write(string.format("TLS peer authority tests passed: %d\n", completed))
