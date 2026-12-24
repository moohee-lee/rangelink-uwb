-- Generated from protocol/contract.json by tools/protocol_codegen.py.
-- Registry SHA-256: c1c2df8f89195135e771b4145c8b86e23a4d65c71361ac06f84d930bb1e9a033
-- DO NOT EDIT.

local contract = {}
contract.registry_sha256 = "c1c2df8f89195135e771b4145c8b86e23a4d65c71361ac06f84d930bb1e9a033"
contract.v2 = { lan = {
  major = 2,
  baseline_minor = 0,
  current_minor = 1,
  max_message_bytes = 65536,
  max_reconcile_intents = 8,
  default_expiry_ms = 30000,
  maximum_clock_skew_ms = 120000,
  sequence_decimal_digits = 20,
  json_max_depth = 8,
  json_max_string_bytes = 4096,
  json_max_nodes_minor_0 = 256,
  json_max_nodes_minor_1 = 320,
  production_inbound_request_bytes = 4096,
  controller_challenge_mode = 1,
  controller_proof_key_domain = "RangeLink-v2/pairing-token-verifier",
  controller_request_transcript_domain = "RangeLink-v2/controller-request-transcript-v1",
  controller_proof_marker = "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
  controller_challenge_proof_domain = "RangeLink-v2/controller-challenge-proof-v1",
  controller_rotation_hash_domain = "RangeLink-v2/controller-credential-rotation-v1",
  controller_rotated_proof_key_domain = "RangeLink-v2/controller-rotated-proof-key-v1",
  tls_identity_rotation_maximum_probe_window_ms = 300000,
  tls_identity_rotation_old_identity_grace_ms = 604800000,
  threshold_min_mm = 100,
  threshold_max_mm = 30000,
  operation_hash_domain = {
    registration_decision = "RangeLink-v2/lan-registration-decision-payload",
    threshold_set = "RangeLink-v2/lan-threshold-set-payload",
    upgrade_transition = "RangeLink-v2/lan-upgrade-transition",
  },
  control_sequence = 0,
  decision_action = {
    approve = 0,
    reject = 1,
    revoke = 2,
    delete = 3,
  },
} }
return contract
