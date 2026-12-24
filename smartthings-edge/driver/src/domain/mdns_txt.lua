local mdns_txt = {}

local function entry_string(entry, maximum_bytes)
  if type(entry) == "string" then
    return #entry <= maximum_bytes and entry or nil
  end
  -- Current Hub SDKs deliver TXT bytes as dense numeric arrays, while older
  -- SDKs and the public API example use strings. Validate before decoding.
  if type(entry) ~= "table" or #entry > maximum_bytes then return nil end
  local count = 0
  for index, byte in pairs(entry) do
    if type(index) ~= "number" or index ~= math.floor(index)
        or index < 1 or index > #entry
        or type(byte) ~= "number" or byte ~= math.floor(byte)
        or byte < 0 or byte > 255 then return nil end
    count = count + 1
    if count > maximum_bytes then return nil end
  end
  if count ~= #entry then return nil end
  local bytes = {}
  for index = 1, count do bytes[index] = string.char(entry[index]) end
  return table.concat(bytes)
end

function mdns_txt.parse(raw_txt, maximum_entries, maximum_entry_bytes)
  local result = {}
  local entries = raw_txt and raw_txt.text or {}
  if type(entries) ~= "table" or #entries > maximum_entries then
    return nil, "txt_entry_count_out_of_bounds"
  end
  for _, entry in ipairs(entries) do
    entry = entry_string(entry, maximum_entry_bytes)
    if entry == nil then
      return nil, "txt_entry_out_of_bounds"
    end
    local separator = string.find(entry, "=", 1, true)
    if separator and separator > 1 then
      local key = string.sub(entry, 1, separator - 1)
      local value = string.sub(entry, separator + 1)
      if result[key] ~= nil then return nil, "duplicate_txt_key" end
      result[key] = value
    end
  end
  return result
end

function mdns_txt.protocol_matches(txt, protocol_major)
  -- Boards advertise the supported LAN dialects, including the transition
  -- from 2.0 to 2.1. Discovery remains a hint; TLS and the authenticated
  -- protocol exchange decide the actual board identity and active dialect.
  if type(txt) ~= "table" or protocol_major ~= 2 then return false end
  return txt.protocol == "2.0" or txt.protocol == "2.1"
      or txt.protocol == "2.0-2.1"
end

return mdns_txt
