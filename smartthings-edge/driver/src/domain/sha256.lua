local sha256 = {}
local computation_cache = require "domain.computation_cache"

local MASK = 0xFFFFFFFF
local INITIAL = {
  0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
  0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}
local CONSTANTS = {
  0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
  0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
  0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
  0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
  0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
  0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
  0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
  0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
  0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
  0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
  0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
  0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
  0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
  0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
  0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
  0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
}

-- Preserve SHA-256 padding and word order without a byte table.
local function padded_bytes(message)
  return message .. string.char(128) .. string.rep(string.char(0), (55 - #message) % 64)
      .. string.pack(">I8", #message * 8)
end

function sha256.hex(message)
  assert(type(message) == "string", "SHA-256 input must be a string")
  local bytes = padded_bytes(message)
  local hash = {}
  for index = 1, 8 do hash[index] = INITIAL[index] end
  for offset = 1, #bytes, 64 do
    -- unpack also returns the next offset; expansion overwrites slot 17.
    local words = {string.unpack(">I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4", bytes, offset)}
    for index = 17, 64 do
      local left = words[index - 15]
      local right = words[index - 2]
      local sigma_zero = (((left >> 7) | (left << 25)) & MASK)
          ~ (((left >> 18) | (left << 14)) & MASK)
          ~ (left >> 3)
      local sigma_one = (((right >> 17) | (right << 15)) & MASK)
          ~ (((right >> 19) | (right << 13)) & MASK)
          ~ (right >> 10)
      words[index] = (words[index - 16] + sigma_zero + words[index - 7] + sigma_one) & MASK
    end
    local a, b, c, d = hash[1], hash[2], hash[3], hash[4]
    local e, f, g, h = hash[5], hash[6], hash[7], hash[8]
    for index = 1, 64 do
      local sum_one = (((e >> 6) | (e << 26)) & MASK)
          ~ (((e >> 11) | (e << 21)) & MASK)
          ~ (((e >> 25) | (e << 7)) & MASK)
      local choice = (e & f) ~ ((~e) & g)
      local temporary_one = (h + sum_one + choice + CONSTANTS[index] + words[index]) & MASK
      local sum_zero = (((a >> 2) | (a << 30)) & MASK)
          ~ (((a >> 13) | (a << 19)) & MASK)
          ~ (((a >> 22) | (a << 10)) & MASK)
      local majority = (a & b) ~ (a & c) ~ (b & c)
      local temporary_two = (sum_zero + majority) & MASK
      h, g, f, e = g, f, e, (d + temporary_one) & MASK
      d, c, b, a = c, b, a, (temporary_one + temporary_two) & MASK
    end
    hash[1] = (hash[1] + a) & MASK
    hash[2] = (hash[2] + b) & MASK
    hash[3] = (hash[3] + c) & MASK
    hash[4] = (hash[4] + d) & MASK
    hash[5] = (hash[5] + e) & MASK
    hash[6] = (hash[6] + f) & MASK
    hash[7] = (hash[7] + g) & MASK
    hash[8] = (hash[8] + h) & MASK
  end
  local output = {}
  for index = 1, 8 do output[index] = string.format("%08x", hash[index]) end
  return table.concat(output)
end

-- Credentials must never become keys retained by the general computation cache.
sha256.uncached_hex = sha256.hex
sha256.hex = computation_cache.wrap(sha256.hex, function(message) return message end)

return sha256
