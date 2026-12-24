-- Read only URI subjectAltNames from the CA-verified peer's exported leaf.
-- TLS remains responsible for certificate signatures, chain and validity.
local base64 = require "domain.lan_operation_hash"

local x509 = {}

local function tlv(der, position, limit)
  if position + 1 > limit then return nil end
  local tag, length = der:byte(position, position + 1)
  if tag % 32 == 31 then return nil end
  local first = position + 2
  if length >= 128 then
    local count = length - 128
    if count < 1 or count > 2 or first + count - 1 > limit
        or der:byte(first) == 0 then return nil end
    length = 0
    for index = first, first + count - 1 do length = length * 256 + der:byte(index) end
    if length < 128 then return nil end
    first = first + count
  end
  local after = first + length
  if after > limit + 1 then return nil end
  return tag, first, after
end

local function pem_der(pem)
  if type(pem) ~= "string" or #pem > 8192 then return nil end
  local body = pem:match("^%s*-----BEGIN CERTIFICATE-----%s*([A-Za-z0-9+/=%s]+)-----END CERTIFICATE-----%s*$")
  if not body then return nil end
  body = body:gsub("%s", "")
  local encoded, padding = body:match("^([A-Za-z0-9+/]+)(=*)$")
  if not encoded or #padding > 2 or #body % 4 ~= 0 then return nil end
  local size = math.floor(#encoded * 6 / 8)
  if size < 1 or size > 4096 then return nil end
  return base64.base64url_decode(encoded:gsub("%+", "-"):gsub("/", "_"), size)
end

function x509.uris_from_pem(pem)
  local der = pem_der(pem)
  if not der then return nil end
  local tag, first, after = tlv(der, 1, #der)
  if tag ~= 0x30 or after ~= #der + 1 then return nil end
  local tbs_tag, cursor, tbs_after = tlv(der, first, after - 1)
  if tbs_tag ~= 0x30 then return nil end
  local algorithm, _, signature = tlv(der, tbs_after, after - 1)
  if algorithm ~= 0x30 then return nil end
  local bits, bit_start, end_bits = tlv(der, signature, after - 1)
  if bits ~= 0x03 or bit_start == end_bits or end_bits ~= after then return nil end
  local uris, seen_extensions, seen_san = {}, false, false
  while cursor < tbs_after do
    local field, start, next_field = tlv(der, cursor, tbs_after - 1)
    if not field then return nil end
    if field == 0xa3 then
      if seen_extensions then return nil end
      seen_extensions = true
      local sequence, extension, end_extensions = tlv(der, start, next_field - 1)
      if sequence ~= 0x30 or end_extensions ~= next_field then return nil end
      while extension < end_extensions do
        local item, oid, end_item = tlv(der, extension, end_extensions - 1)
        if item ~= 0x30 then return nil end
        local oid_tag, oid_start, value = tlv(der, oid, end_item - 1)
        if oid_tag ~= 0x06 then return nil end
        local is_san = der:sub(oid_start, value - 1) == "\85\29\17"
        local value_tag, value_start, end_value = tlv(der, value, end_item - 1)
        if value_tag == 0x01 then
          if end_value - value_start ~= 1
              or (der:byte(value_start) ~= 0 and der:byte(value_start) ~= 255) then return nil end
          value_tag, value_start, end_value = tlv(der, end_value, end_item - 1)
        end
        if value_tag ~= 0x04 or end_value ~= end_item then return nil end
        if is_san then
          if seen_san then return nil end
          seen_san = true
          local names, name, end_names = tlv(der, value_start, end_value - 1)
          if names ~= 0x30 or end_names ~= end_value then return nil end
          while name < end_names do
            local kind, text, end_name = tlv(der, name, end_names - 1)
            if not kind or not ({[0xa0]=true, [0x81]=true, [0x82]=true,
                [0xa3]=true, [0xa4]=true, [0xa5]=true, [0x86]=true,
                [0x87]=true, [0x88]=true})[kind] then return nil end
            if kind == 0x86 then uris[#uris + 1] = der:sub(text, end_name - 1) end
            name = end_name
          end
        end
        extension = end_item
      end
    end
    cursor = next_field
  end
  return uris, der
end

return x509
