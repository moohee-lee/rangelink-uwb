local canonical = require "domain.canonical"
local operation_hash = require "domain.lan_operation_hash"
local capsule_proof = require "domain.capsule_proof"
local cancellation = {}
local ARCHIVE = "rangelink_cancelled_requests_v1"

-- This plan is an explicit owner-selected recovery input, never a network
-- field or an inference from an ambiguous board receipt.
function cancellation.request(plan, board_id, parent_id, intent, record)
  if type(plan) ~= "table" or plan[1] ~= board_id or type(record) ~= "table"
      or (intent.operation ~= "revoke" and intent.operation ~= "setThreshold"
        and intent.operation ~= "deleteRegistration")
      or intent.operation ~= (plan[4] or "revoke") or intent.created_order ~= plan[2]
      or intent.recovery_phase ~= "ATTEMPT_UNCERTAIN"
      or record.authorization_status ~= "approved" then return nil end
  local raw = operation_hash.base64url_decode(record.fingerprint, 32)
  local code = raw and (raw:sub(1, 6):gsub(".", function(byte)
    return string.format("%02x", byte:byte())
  end))
  if code ~= plan[3] then return nil end
  return canonical.digest({"owner-cancel", board_id, parent_id, intent.intent_id,
    intent.operation_hash, plan[2], code})
end

function cancellation.archive(parent, proof, index)
  local ok, result = pcall(function()
    local records = assert(index:snapshot_stored(parent:get_field(ARCHIVE) or {}))
    local count = 0
    for intent_id, record in pairs(records) do
      assert(capsule_proof.validate(record, capsule_proof.TYPE.CANCELLATION)
        and record.intent_id == intent_id and record.board_id == proof.board_id
        and record.parent_id == proof.parent_id)
      count = count + 1
    end
    assert(records[proof.intent_id] ~= nil or count < 8)
    records[proof.intent_id] = proof
    -- The SDK adopts/mutates assigned tables into private datastore proxies.
    -- Keep the signed proof and expected readback plain and independent.
    parent:set_field(ARCHIVE, assert(canonical.snapshot(records)), {persist = true})
    return canonical.equal(records, assert(index:snapshot_stored(parent:get_field(ARCHIVE)))) == true
  end)
  if not ok or not result then return nil, "cancellation_archive_readback_failed" end
  return true
end

return cancellation
