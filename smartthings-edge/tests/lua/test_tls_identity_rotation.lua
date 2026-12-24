local edge_root = string.match(arg[0], "^(.*)/tests/lua/") or "smartthings-edge"
package.path = edge_root .. "/driver/src/?.lua;" .. edge_root
    .. "/driver/src/?/init.lua;" .. edge_root
    .. "/../protocol/generated/lua/?.lua;" .. package.path

local rotation = require "domain.tls_identity_rotation"

local function descriptor(generation, byte)
  return {
    generation = generation,
    certificate_sha256 = string.rep(byte, 64),
    spki_sha256 = string.rep(byte, 64),
    not_before_epoch_ms = "1704067200000",
    not_after_epoch_ms = "1800000000000",
  }
end

local identity = {
  pin_sha256 = string.rep("a", 64),
  tls_spki_sha256 = string.rep("a", 64),
}
local staged = assert(rotation.begin(identity, {
  rotation_id = "12345678-1234-4234-8234-123456789abc",
  rotation_hash = string.rep("c", 64),
  active = descriptor("1", "a"),
  candidate = descriptor("2", "b"),
}))
assert(staged.phase == "StagedNew")
assert(rotation.maximum_probe_window_ms() == 300000)
assert(rotation.old_identity_grace_ms() == 604800000)

local probe = assert(rotation.advance(staged, "ProbeNew", "1704067500000"))
local changed, promoted = rotation.transition(staged, probe)
assert(changed and not promoted)
local authenticated = assert(rotation.advance(probe, "NewAuthenticated"))
changed, promoted = rotation.transition(probe, authenticated)
assert(changed and not promoted)
local grace = assert(rotation.advance(
  authenticated, "GraceOld", "1704672300000"))
changed, promoted = rotation.transition(authenticated, grace)
assert(changed and promoted)
local finalized = assert(rotation.advance(grace, "Finalized"))
changed, promoted = rotation.transition(grace, finalized)
assert(changed and not promoted)

assert(not rotation.advance(staged, "GraceOld", "1704067500000"))
local attempted = assert(rotation.with_attempt(
  staged, "stage", "22345678-1234-4234-8234-123456789abc",
  '{"attempt":1}'))
changed, promoted = rotation.transition(staged, attempted)
assert(changed and not promoted and attempted.attempt.generation == "1")
local retried = assert(rotation.replace_attempt(
  attempted, "32345678-1234-4234-8234-123456789abc",
  '{"attempt":2}'))
changed, promoted = rotation.transition(attempted, retried)
assert(changed and not promoted and retried.attempt.generation == "2")
assert(not rotation.replace_attempt(
  staged, "42345678-1234-4234-8234-123456789abc", '{}'))
local tampered = assert(require("domain.canonical").snapshot(probe))
tampered.candidate.certificate_sha256 = string.rep("d", 64)
assert(not rotation.transition(staged, tampered))

io.write("TLS identity rotation domain tests passed: 1\n")
