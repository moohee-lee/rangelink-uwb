local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. package.path
local raw
local sdk = {generate_uuid_v4=function() return raw end}
package.preload["st.utils"] = function() return sdk end
local generate = require "sdk_uuid"

-- Cover the full vendor field range without reducing its 14 random bits.
for field = 0x0800, 0x47ff do
  raw = string.format("00112233-4455-4677-%04x-8899aabbccdd", field)
  local value = assert(generate())
  assert(value:match("^00112233%-4455%-4677%-[89ab]%x%x%x%-8899aabbccdd$"))
  assert(tonumber(value:sub(20, 23), 16) % 0x4000 == field % 0x4000)
  assert(sdk.generate_uuid_v4() == raw, "must not patch the vendor module")
end
for field = 0x8000, 0xbfff, 257 do
  raw = string.format("00112233-4455-4677-%04x-8899aabbccdd", field)
  assert(generate() == raw)
end
for _, bad in ipairs({false, 42, {}, "", "not-a-uuid",
    "00112233-4455-1677-8899-aabbccddeeff"}) do
  raw = bad
  assert(generate() == nil)
end
raw = nil
assert(generate() == nil)
print("SDK UUID tests: PASS (all 16384 vendor variant values; canonical and invalid inputs)")
