local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/../protocol/generated/lua/?.lua;" .. package.path
local x509 = require "domain.x509_san"
local identity = require "domain.board_identity"
local hash = require "domain.lan_operation_hash"
local sha256 = require "domain.sha256"
local BOARD = "AAAAAAAAAAAAAAAAAAAAAA"
local URI = "urn:uwb-board:" .. BOARD
local completed = 0
local function test(name, body)
  local ok, err = pcall(body)
  assert(ok, name .. ": " .. tostring(err))
  completed = completed + 1
end
local function field(tag, body)
  local size = #body
  local length = size < 128 and string.char(size)
      or size < 256 and string.char(0x81, size)
      or string.char(0x82, math.floor(size / 256), size % 256)
  return string.char(tag) .. length .. body
end
local function pem(der)
  local encoded = hash.base64url_encode(der):gsub("-", "+"):gsub("_", "/")
  return "-----BEGIN CERTIFICATE-----\n" .. encoded
      .. string.rep("=", (4 - #encoded % 4) % 4) .. "\n-----END CERTIFICATE-----\n"
end
local function san(names, critical)
  return field(0x30, field(0x06, "\85\29\17") .. (critical or "")
      .. field(0x04, field(0x30, names)))
end
-- These synthetic envelopes exercise parsing only, never TLS trust validation.
local function certificate(extensions, extra)
  return field(0x30, field(0x30, field(0xa3, field(0x30, extensions)) .. (extra or ""))
      .. field(0x30, "") .. field(0x03, "\0\1"))
end
local function matches(value, board)
  return identity.certificate_matches({
    extensions = function() error("SDK extensions unavailable") end,
    pem = function() return value end,
  }, board or BOARD)
end
local fixture = assert(io.open(edge_root .. "/tests/fixtures/board-uri.pem", "rb"))
local real_pem = fixture:read("*a")
fixture:close()

test("OpenSSL public certificate yields its exact URI and independent DER digest", function()
  local names, der = x509.uris_from_pem(real_pem)
  assert(names and #names == 1 and names[1] == URI)
  assert(#der == 461)
  assert(sha256.hex(der) == "f33d690b776928a85cb311b9270ae8002e7c0556ac6a2d1a49631f50b0acbae1")
  assert(matches(real_pem))
  assert(not matches(real_pem, "BBBBBBBBBBBBBBBBBBBBBA"))
end)
test("native SDK extension verification remains strict", function()
  for _, values in ipairs({{URI, URI}, {URI, "https://example.invalid"}, {[2]=URI}, {}}) do
    assert(not identity.certificate_matches({extensions=function()
      return {["2.5.29.17"]={uniformResourceIdentifier=values}}
    end}, BOARD))
  end
  assert(not identity.certificate_matches({extensions=function()
    return {["2.5.29.17"]=42}
  end}, BOARD))
end)
test("critical SAN and unrelated names preserve the one exact URI", function()
  assert(matches(pem(certificate(san(field(0x82, "example.invalid")
      .. field(0x86, URI), field(0x01, "\255"))))))
end)
test("missing, duplicate, foreign, empty and suffixed URI names fail", function()
  for _, names in ipairs({"", field(0x82, URI), field(0x86, ""),
      field(0x86, URI .. "x"), field(0x86, URI) .. field(0x86, URI),
      field(0x86, URI) .. field(0x86, "https://example.invalid"),
      field(0x86, URI .. "\0")}) do
    assert(not matches(pem(certificate(san(names)))))
  end
end)
test("duplicate SAN extensions and extensions containers fail", function()
  local extension = san(field(0x86, URI))
  assert(not x509.uris_from_pem(pem(certificate(extension .. extension))))
  assert(not x509.uris_from_pem(pem(certificate(extension,
      field(0xa3, field(0x30, extension))))))
end)
test("URI text in another extension is not interpreted as SAN", function()
  local other = field(0x30, field(0x06, "\85\29\19")
      .. field(0x04, field(0x30, field(0x86, URI))))
  assert(not matches(pem(certificate(other))))
end)
test("every truncated DER prefix is rejected without throwing", function()
  local _, der = x509.uris_from_pem(real_pem)
  for size = 1, #der - 1 do assert(not x509.uris_from_pem(pem(der:sub(1, size)))) end
  assert(not x509.uris_from_pem(pem(der .. "\0")))
end)
test("indefinite, overlong, overflowing and noncanonical DER lengths fail", function()
  for _, der in ipairs({"\48\128\0\0", "\48\129\1\0", "\48\130\0\128",
      "\48\131\0\1\0", "\48\130\255\255", "\63\0", "\48\0"}) do
    assert(not x509.uris_from_pem(pem(der)))
  end
end)
test("malformed SAN tags, boolean encoding and extension tails fail", function()
  for _, extension in ipairs({san(field(0x89, URI)),
      san(field(0x86, URI), field(0x01, "\1")),
      field(0x30, field(0x06, "\85\29\17") .. field(0x04, "\48\0\0")),
      field(0x30, field(0x06, "\85\29\17") .. field(0x04, "\48\0") .. "\0")}) do
    assert(not x509.uris_from_pem(pem(certificate(extension))))
  end
end)
test("PEM size, alphabet, padding, second certificate and DER size are bounded", function()
  for _, value in ipairs({"", string.rep("x", 8193), real_pem .. real_pem,
      real_pem:gsub("\n", "!", 1), pem(string.rep("x", 4097)),
      "-----BEGIN CERTIFICATE-----\nAB==\n-----END CERTIFICATE-----",
      "-----BEGIN CERTIFICATE-----\nAAA===\n-----END CERTIFICATE-----"}) do
    assert(not x509.uris_from_pem(value))
  end
  assert(not x509.uris_from_pem({}))
end)
print("X509 SAN tests: PASS (" .. completed .. ")")
