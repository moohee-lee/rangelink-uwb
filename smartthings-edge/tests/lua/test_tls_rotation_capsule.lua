local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/driver/src/?/init.lua;" .. edge_root
    .. "/../protocol/generated/lua/?.lua;" .. package.path

local canonical = require "domain.canonical"
local schema = require "domain.capsule_schema"
local tls_rotation = require "domain.tls_identity_rotation"

local BOARD = "AAAAAAAAAAAAAAAAAAAAAA"
local PARENT = "10000000-0000-4000-8000-000000000001"

local function descriptor(generation, byte)
  return {
    generation = generation,
    certificate_sha256 = string.rep(byte, 64),
    spki_sha256 = string.rep(byte, 64),
    not_before_epoch_ms = "1704067200000",
    not_after_epoch_ms = "1800000000000",
  }
end

local body = schema.new_body(BOARD)
body.identity.pin_sha256 = string.rep("a", 64)
body.identity.tls_spki_sha256 = string.rep("a", 64)
body.identity.legacy_forbidden = true
local capsule = assert(schema.genesis(BOARD, PARENT, body))

-- Existing schema-v5 capsules that predate the optional journal remain valid.
local legacy = assert(canonical.snapshot(capsule))
legacy.body.tls_rotation = nil
legacy.digest = nil
legacy = assert(schema.seal_capsule(legacy))
assert(schema.validate_capsule(legacy))

local staged_body = assert(canonical.snapshot(capsule.body))
staged_body.tls_rotation = assert(tls_rotation.begin(staged_body.identity, {
  rotation_id = "12345678-1234-4234-8234-123456789abc",
  rotation_hash = string.rep("c", 64),
  active = descriptor("1", "a"),
  candidate = descriptor("2", "b"),
}))
capsule = assert(schema.successor(capsule, staged_body))

local probe_body = assert(canonical.snapshot(capsule.body))
probe_body.tls_rotation = assert(tls_rotation.advance(
  probe_body.tls_rotation, "ProbeNew", "1704067500000"))
capsule = assert(schema.successor(capsule, probe_body))

local authenticated_body = assert(canonical.snapshot(capsule.body))
authenticated_body.tls_rotation = assert(tls_rotation.advance(
  authenticated_body.tls_rotation, "NewAuthenticated"))
capsule = assert(schema.successor(capsule, authenticated_body))

local grace_body = assert(canonical.snapshot(capsule.body))
grace_body.tls_rotation = assert(tls_rotation.advance(
  grace_body.tls_rotation, "GraceOld", "1704672300000"))
grace_body.identity.pin_sha256 =
  grace_body.tls_rotation.candidate.certificate_sha256
grace_body.identity.tls_spki_sha256 =
  grace_body.tls_rotation.candidate.spki_sha256
capsule = assert(schema.successor(capsule, grace_body))

local finalized_body = assert(canonical.snapshot(capsule.body))
finalized_body.tls_rotation = assert(tls_rotation.advance(
  finalized_body.tls_rotation, "Finalized"))
capsule = assert(schema.successor(capsule, finalized_body))

local cleared_body = assert(canonical.snapshot(capsule.body))
cleared_body.tls_rotation = false
capsule = assert(schema.successor(capsule, cleared_body))
assert(capsule.body.identity.pin_sha256 == string.rep("b", 64))

-- Pin changes outside the journal are rejected.
local forged = assert(canonical.snapshot(capsule.body))
forged.identity.pin_sha256 = string.rep("d", 64)
assert(not schema.successor(capsule, forged))

io.write("TLS identity rotation capsule tests passed: 1\n")
