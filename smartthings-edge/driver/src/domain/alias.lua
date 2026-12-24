local alias = {}

local function unicode_whitespace(codepoint)
  return (codepoint >= 0x0009 and codepoint <= 0x000D)
      or codepoint == 0x0020
      or codepoint == 0x0085
      or codepoint == 0x00A0
      or codepoint == 0x1680
      or (codepoint >= 0x2000 and codepoint <= 0x200A)
      or codepoint == 0x2028
      or codepoint == 0x2029
      or codepoint == 0x202F
      or codepoint == 0x205F
      or codepoint == 0x3000
end

local function forbidden(codepoint)
  return codepoint < 0x0020
      or (codepoint >= 0x007F and codepoint <= 0x009F)
      or codepoint == 0x061C
      or (codepoint >= 0x200E and codepoint <= 0x200F)
      or (codepoint >= 0x2028 and codepoint <= 0x202E)
      or (codepoint >= 0x2066 and codepoint <= 0x2069)
      or (codepoint >= 0xD800 and codepoint <= 0xDFFF)
      or (codepoint >= 0xFDD0 and codepoint <= 0xFDEF)
      or codepoint > 0x10FFFF
      or codepoint % 0x10000 == 0xFFFE
      or codepoint % 0x10000 == 0xFFFF
end

function alias.validate(value, board_validated)
  if type(value) ~= "string" or #value < 1 or #value > 64 then
    return false, "alias_byte_length"
  end
  if board_validated ~= true then return false, "alias_not_board_validated" end
  local codepoints = {}
  local valid_utf8, decode_error = pcall(function()
    for _, codepoint in utf8.codes(value) do
      codepoints[#codepoints + 1] = codepoint
    end
  end)
  if not valid_utf8 then return false, "alias_invalid_utf8_" .. tostring(decode_error) end
  if #codepoints < 1 or #codepoints > 32 then return false, "alias_scalar_length" end
  if unicode_whitespace(codepoints[1]) or unicode_whitespace(codepoints[#codepoints]) then
    return false, "alias_edge_whitespace"
  end
  for _, codepoint in ipairs(codepoints) do
    if forbidden(codepoint) then return false, "alias_forbidden_codepoint" end
  end
  -- The authenticated board owns Unicode NFC normalization and asserts it with
  -- aliasValidated. Lua's standard utf8 module validates encoding/scalars but
  -- intentionally has no normalization database.
  return true
end

return alias
