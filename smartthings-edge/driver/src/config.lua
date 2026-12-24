-- This source tree is a template. scripts/prepare_driver.py replaces every token.
return {
  protocol_version = 2,
  namespace = "__NAMESPACE__",
  product_ca_sha256 = "__CA_CERT_SHA256__",
  root_ca_file = "./board-root-ca.pem",
  mdns_service = "_uwb-access._tcp",
  mdns_domain = "local",
  -- Phase-1 resource-isolation ceilings. These are conservative safety bounds,
  -- not a measured product B_MAX; validate and tune them on target Hubs before GA.
  mdns_max_records_per_scan = 64,
  mdns_max_tls_attempts_per_scan = 2,
  mdns_max_tls_attempts_per_window = 8,
  mdns_tls_attempt_window_ms = 60000,
  mdns_identity_route_cache_entries = 16,
  mdns_identity_route_ttl_ms = 60000,
  mdns_negative_cache_entries = 64,
  mdns_negative_ttl_ms = 300000,
  mdns_negative_backoff_base_ms = 2000,
  mdns_negative_backoff_max_ms = 60000,
  mdns_creating_cache_entries = 16,
  mdns_creating_ttl_ms = 120000,
  maximum_concurrent_tls_handshakes = 2,
  max_frame_bytes = 65536,
  max_json_depth = 8,
  max_json_nodes = 256,
  max_string_bytes = 4096,
  connect_timeout_seconds = 8,
  io_timeout_seconds = 5,
  reconnect_min_seconds = 2,
  reconnect_max_seconds = 120,
  stale_after_ms = 5000,
  timing_diagnostics = false, -- false: off, "summary": CPU totals, true: frame timing
  failure_diagnostics = false, -- bounded persistent incident journal; explicitly enabled for diagnosis
  owner_cancellation = false,
  -- Drain obsolete queued samples before costly durable authorization,
  -- leaving time inside the 5 s display limit.
  sample_age_ms = 1000,
  future_clock_skew_ms = 2000,
  maximum_clock_skew_ms = 120000,
  message_expiry_ms = 30000,
  duplicate_cache_entries = 64,
  max_registrations_per_snapshot = 8,
  -- Legacy state-adapter pacing. The current phone child adapter publishes
  -- every authorized sample; the board bounds the incoming reporting cadence.
  distance_emit_interval_ms = 500,
  detail_emit_interval_ms = 5000,
  -- Retained solely for the legacy state adapter; the current actor publishes
  -- the authenticated distance without flooring across a Routine threshold.
  distance_bucket_mm = 500,
  pending_profile = "uwb-registration-pending",
  approved_profile = "uwb-registration-approved",
  phone_profile = "uwb-phone",
  terminal_profile = "uwb-registration-terminal",
  bridge_profile = "uwb-bridge",
}
