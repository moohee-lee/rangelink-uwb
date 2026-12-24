local socket = require "cosock.socket"
local ssl = require "cosock.ssl"
local board_identity = require "domain.board_identity"
local tls_peer_authority = require "tls_peer_authority"
local sha256 = require "domain.sha256"
local now_ms = require("runtime_clock").now_ms

local transport = {}

local function normalized_certificate_sha256(value)
  if type(value) ~= "string" then return nil end
  if #value == 32 then
    return (string.gsub(value, ".", function(byte)
      return string.format("%02x", string.byte(byte))
    end))
  end
  if #value == 64 and string.match(value, "^[0-9A-Fa-f]+$") ~= nil then
    return string.lower(value)
  end
  if #value ~= 95 or string.match(value, "^[0-9A-Fa-f:]+$") == nil then
    return nil
  end
  local octets = {}
  for octet in string.gmatch(value, "[^:]+") do
    if #octet ~= 2 or string.match(octet, "^[0-9A-Fa-f]+$") == nil then
      return nil
    end
    octets[#octets + 1] = string.lower(octet)
  end
  if #octets ~= 32 or table.concat(octets, ":") ~= string.lower(value) then
    return nil
  end
  return table.concat(octets)
end

local function certificate_sha256(certificate)
  local ok, value = pcall(function()
    return certificate:digest("sha256")
  end)
  if not ok then return nil end
  return normalized_certificate_sha256(value)
end

local function bind_peer_identity(tls_socket, expected_board_id)
  local cert_ok, certificate = pcall(function()
    return tls_socket:getpeercertificate()
  end)
  if not cert_ok or certificate == nil then
    return nil, "peer_certificate_unavailable"
  end
  local matched, match_err, der = board_identity.certificate_matches(
    certificate, expected_board_id)
  if not matched then return nil, match_err end
  -- SmartThings documents only a subset of LuaSec.  Active, already-paired
  -- boards retain CA + exact URI-SAN verification when digest() is absent, but
  -- initial pairing additionally requires the DER-certificate SHA-256 for
  -- its durable pin. Legacy label claims also require an exact QR pin match.
  return {tls_leaf_sha256 = certificate_sha256(certificate)
    or (der and sha256.hex(der)) or false}
end

local function connect_verified(endpoint, config, expected_board_id)
  if type(endpoint) ~= "table" or type(endpoint.address) ~= "string"
      or type(endpoint.port) ~= "number" then
    return nil, "invalid_endpoint"
  end
  if not board_identity.valid(expected_board_id) then
    return nil, "invalid_board_identity"
  end

  local deadline = now_ms() + config.connect_timeout_seconds * 1000
  local tcp, socket_err = socket.tcp()
  if not tcp then
    return nil, socket_err
  end
  tcp:settimeout(config.connect_timeout_seconds)
  local connected, connect_err = tcp:connect(endpoint.address, endpoint.port)
  if not connected then
    tcp:close()
    return nil, connect_err
  end

  local tls, wrap_err = ssl.wrap(tcp, {
    mode = "client",
    protocol = "any",
    verify = "peer",
    cafile = config.root_ca_file,
    depth = 2,
    options = {
      "all",
      "no_sslv2",
      "no_sslv3",
      "no_tlsv1",
      "no_tlsv1_1",
      "no_compression",
    },
  })
  if not tls then
    tcp:close()
    return nil, wrap_err
  end
  local remaining = (deadline - now_ms()) / 1000
  if remaining <= 0 then tls:close(); return nil, "timeout" end
  tls:settimeout(remaining)
  local handshaken, handshake_err = tls:dohandshake()
  if not handshaken then
    tls:close()
    return nil, handshake_err
  end

  local identity, identity_err = bind_peer_identity(tls, expected_board_id)
  if now_ms() >= deadline then tls:close(); return nil, "timeout" end
  if not identity then
    tls:close()
    return nil, identity_err
  end
  tls:settimeout(config.io_timeout_seconds)
  return tls, identity
end

local function nonempty(value, maximum_length)
  return type(value) == "string" and #value > 0 and #value <= maximum_length
end

local function finite_timeout(value)
  return type(value) == "number" and value == value and value >= 0 and value <= 300
end

local function config_snapshot(config)
  if type(config) ~= "table" or not nonempty(config.root_ca_file, 4096)
      or not finite_timeout(config.connect_timeout_seconds)
      or not finite_timeout(config.io_timeout_seconds) then
    return nil
  end
  return {
    root_ca_file = config.root_ca_file,
    connect_timeout_seconds = config.connect_timeout_seconds,
    io_timeout_seconds = config.io_timeout_seconds,
  }
end

local function candidate_endpoint(candidate, expected_board_id)
  if type(candidate) ~= "table" or candidate.board_id ~= expected_board_id then
    return nil, "invalid_transport_candidate"
  end
  local address
  for _, key in ipairs({"host", "address", "ip"}) do
    local value = candidate[key]
    if value ~= nil then
      if not nonempty(value, 255) or (address ~= nil and address ~= value) then
        return nil, "invalid_transport_candidate"
      end
      address = value
    end
  end
  local port = candidate.port
  if address == nil or type(port) ~= "number" or port ~= math.floor(port)
      or port < 1 or port > 65535 then
    return nil, "invalid_transport_candidate"
  end
  return {address = address, port = port}
end

local function close_socket(tls_socket)
  if tls_socket == nil then return end
  pcall(function() tls_socket:close() end)
end

function transport.connect(endpoint, config, expected_board_id)
  return connect_verified(endpoint, config, expected_board_id)
end

function transport.new_peer_authority(options)
  options = options or {}
  if type(options) ~= "table" then return nil, "invalid_tls_peer_authority_options" end
  return tls_peer_authority.new({
    socket_is_open = options.socket_is_open,
    board_id_valid = board_identity.valid,
  })
end

function transport.new_connector(options)
  if type(options) ~= "table" then return nil, "invalid_tls_connector_options" end
  local config = config_snapshot(options.config)
  if config == nil then return nil, "invalid_tls_connector_config" end

  -- Production creates one authority inside the runtime composition closure and
  -- injects it into every parent connector.  There is deliberately no implicit
  -- per-parent fallback: sharing is what makes a wrong-parent presentation burn
  -- the token in the same private registry.
  local authority = options.authority
  if type(authority) ~= "table" or type(authority.capabilities) ~= "function" then
    return nil, "invalid_tls_peer_authority"
  end

  local capability_ok, issuer, verifier, capability_err = pcall(
    authority.capabilities, authority, options.parent_id)
  if not capability_ok then return nil, "invalid_tls_peer_authority" end
  if issuer == nil or verifier == nil or type(issuer.issue) ~= "function"
      or type(verifier.consume) ~= "function" then
    return nil, capability_err or "invalid_tls_peer_parent"
  end

  local connector = {}

  function connector.connect(_, candidate, expected_board_id)
    if not board_identity.valid(expected_board_id) then
      return nil, "invalid_board_identity"
    end
    local endpoint, endpoint_err = candidate_endpoint(candidate, expected_board_id)
    if endpoint == nil then return nil, endpoint_err end

    local tls_socket, identity_or_err = connect_verified(
      endpoint, config, expected_board_id)
    if tls_socket == nil then return nil, identity_or_err end

    local verified_endpoint = {
      address = endpoint.address,
      port = endpoint.port,
    }
    if type(identity_or_err) == "table"
        and type(identity_or_err.tls_leaf_sha256) == "string" then
      verified_endpoint.tls_leaf_sha256 = identity_or_err.tls_leaf_sha256
    end

    local issued, proof, issue_err = pcall(
      issuer.issue, issuer, tls_socket, expected_board_id, verified_endpoint)
    if not issued or proof == nil then
      close_socket(tls_socket)
      return nil, issue_err or "tls_peer_proof_issue_failed"
    end
    return tls_socket, proof, identity_or_err
  end

  return connector, verifier
end

transport.bind_peer_identity = bind_peer_identity

return transport
