local tls_peer_authority = {}
local capsule_schema = require "domain.capsule_schema"

local function nonempty(value, maximum_length)
  return type(value) == "string" and #value > 0 and #value <= maximum_length
end

local function digest(value)
  return type(value) == "string" and #value == 64
      and string.match(value, "^[0-9a-f]+$") ~= nil
end

local function endpoint_snapshot(endpoint)
  if type(endpoint) ~= "table" then return nil end
  local address
  for _, key in ipairs({"host", "address", "ip"}) do
    local value = endpoint[key]
    if value ~= nil then
      if not nonempty(value, 255) or (address ~= nil and address ~= value) then
        return nil
      end
      address = value
    end
  end
  local port = endpoint.port
  if address == nil or type(port) ~= "number" or port ~= math.floor(port)
      or port < 1 or port > 65535 then
    return nil
  end
  local tls_leaf_sha256 = endpoint.tls_leaf_sha256
  if tls_leaf_sha256 ~= nil and not digest(tls_leaf_sha256) then return nil end
  return {
    address = address,
    port = port,
    tls_leaf_sha256 = tls_leaf_sha256 or false,
  }
end

local function same_endpoint(first, second)
  return first.address == second.address and first.port == second.port
      and first.tls_leaf_sha256 == second.tls_leaf_sha256
end

local function default_socket_is_open(socket)
  if type(socket) ~= "table" and type(socket) ~= "userdata" then return false end
  local member_ok, getfd = pcall(function() return socket.getfd end)
  if not member_ok then return false end
  if type(getfd) == "function" then
    local fd_ok, descriptor = pcall(getfd, socket)
    return fd_ok and type(descriptor) == "number" and descriptor >= 0
  end
  -- API 20's cosock TLS wrapper omits getfd. Its peer-certificate accessor
  -- returns nil after close (verified on the hub). This checks only lifetime;
  -- the connector has already verified CA, exact URI and leaf digest.
  local peer_ok, certificate = pcall(function() return socket:getpeercertificate() end)
  return peer_ok and (type(certificate) == "table" or type(certificate) == "userdata")
end

function tls_peer_authority.new(options)
  options = options or {}
  if type(options) ~= "table" then return nil, "invalid_tls_peer_authority_options" end
  local socket_is_open = options.socket_is_open or default_socket_is_open
  local board_id_valid = options.board_id_valid
  if type(socket_is_open) ~= "function" or type(board_id_valid) ~= "function" then
    return nil, "invalid_tls_peer_authority_options"
  end

  -- Tokens are deliberately empty and branded only by their identity in this
  -- authority's weak registry.  The protected metatable carries no evidence a
  -- caller can copy into a forged token.
  local proof_metatable = {
    __metatable = false,
    __newindex = function() error("tls_peer_proof_is_opaque", 2) end,
  }
  local proofs = setmetatable({}, {__mode = "k"})
  local socket_generations = setmetatable({}, {__mode = "k"})
  local issuance_generation = 0

  local owner = {}

  function owner.capabilities(_, parent_id)
    if not capsule_schema.valid_parent_id(parent_id) then
      return nil, nil, "invalid_tls_peer_parent"
    end

    local issuer = {}
    local verifier = {}

    function issuer.issue(_, verified_socket, board_id, endpoint)
      if not board_id_valid(board_id) then return nil, "invalid_board_identity" end
      local bound_endpoint = endpoint_snapshot(endpoint)
      if not bound_endpoint then return nil, "invalid_endpoint" end
      local open_ok, is_open = pcall(socket_is_open, verified_socket)
      if not open_ok or not is_open then return nil, "tls_peer_socket_closed" end
      if issuance_generation == math.maxinteger then
        return nil, "tls_peer_generation_exhausted"
      end

      issuance_generation = issuance_generation + 1
      local proof = setmetatable({}, proof_metatable)
      socket_generations[verified_socket] = issuance_generation
      proofs[proof] = {
        socket = verified_socket,
        board_id = board_id,
        parent_id = parent_id,
        endpoint = bound_endpoint,
        generation = issuance_generation,
      }
      return proof
    end

    function verifier.consume(_, proof, expected_socket, expected_board_id, expected_endpoint)
      -- Lookup and deletion intentionally precede every validation.  A token
      -- presented with the wrong socket, board, parent, endpoint, or lifecycle
      -- state is spent just as surely as a successful token.
      local evidence
      if proof ~= nil then
        evidence = proofs[proof]
        proofs[proof] = nil
      end
      if evidence == nil then return nil, "tls_peer_proof_invalid" end

      local current_generation = socket_generations[evidence.socket]
      if current_generation == evidence.generation then
        socket_generations[evidence.socket] = nil
      end

      local bound_endpoint = endpoint_snapshot(expected_endpoint)
      local open_ok, is_open = pcall(socket_is_open, evidence.socket)
      if evidence.socket ~= expected_socket
          or evidence.board_id ~= expected_board_id
          or evidence.parent_id ~= parent_id
          or bound_endpoint == nil
          or not same_endpoint(evidence.endpoint, bound_endpoint)
          or current_generation ~= evidence.generation
          or not open_ok or not is_open then
        return nil, "tls_peer_proof_invalid"
      end
      return true
    end

    return issuer, verifier
  end

  return owner
end

return tls_peer_authority
