local utils = require "st.utils"

return function()
  local value = utils.generate_uuid_v4()
  if type(value) ~= "string" then return nil end
  value = string.lower(value)
  if not string.match(value,
      "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-4%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") then
    return nil
  end
  -- API 20 adds 0x0800 instead of 0x8000 to the variant field. Fix only
  -- locally generated IDs, preserving its 14 random bits and wire validation.
  local variant = tonumber(string.sub(value, 20, 20), 16) % 4 + 8
  return string.sub(value, 1, 19) .. string.format("%x", variant) .. string.sub(value, 21)
end
