local identity = {}
local x509_san = require "domain.x509_san"

local BOARD_URI_PREFIX = "urn:uwb-board:"
local SUBJECT_ALT_NAME_OID = "2.5.29.17"

function identity.valid(board_id)
  return type(board_id) == "string"
      and #board_id == 22
      and string.match(board_id, "^[A-Za-z0-9_-]+$") ~= nil
      and string.find("AQgw", string.sub(board_id, -1), 1, true) ~= nil
end

function identity.from_network_id(device_network_id)
  if type(device_network_id) ~= "string" then return nil end
  local board_id = string.match(device_network_id, "^uwb:([A-Za-z0-9_-]+)$")
  if not identity.valid(board_id) then return nil end
  return board_id
end

function identity.from_parent(parent)
  return parent and identity.from_network_id(parent.device_network_id) or nil
end

function identity.certificate_matches(certificate, board_id)
  if not identity.valid(board_id) then return nil, "invalid_board_identity" end
  if certificate == nil then
    return nil, "peer_certificate_extensions_unavailable"
  end

  local extensions_ok, extensions = pcall(function()
    return certificate:extensions()
  end)
  local uris, der
  if extensions_ok and type(extensions) == "table" then
    local subject_alt_name = extensions[SUBJECT_ALT_NAME_OID]
    uris = type(subject_alt_name) == "table" and subject_alt_name.uniformResourceIdentifier
  else
    local pem_ok, pem = pcall(function() return certificate:pem() end)
    if pem_ok then uris, der = x509_san.uris_from_pem(pem) end
    if uris == nil then return nil, "peer_certificate_extensions_unavailable" end
  end
  if type(uris) ~= "table" then return nil, "peer_certificate_board_san_missing" end

  local expected = BOARD_URI_PREFIX .. board_id
  local count = 0
  for key, uri in pairs(uris) do
    if type(key) ~= "number" or key ~= math.floor(key) or key < 1 or uri ~= expected then
      return nil, "peer_certificate_board_san_mismatch"
    end
    count = count + 1
  end
  if count ~= 1 or uris[1] ~= expected then
    return nil, "peer_certificate_board_san_mismatch"
  end
  return true, nil, der
end

return identity
