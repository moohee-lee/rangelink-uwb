#!/usr/bin/env python3
"""Source-bound adapter checks for trusted time and SoftAP result UX."""

from __future__ import annotations

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3]
CLOCK = ROOT / "firmware/lib/rangelink_production/src/platform_clock.cpp"
MAIN = ROOT / "firmware/src/production_main.cpp"
SETUP = ROOT / (
    "firmware/lib/rangelink_production/src/platform_wifi_setup_service.cpp"
)
WIFI = ROOT / "firmware/lib/rangelink_production/src/platform_wifi.cpp"


def block(source: str, marker: str) -> str:
    start = source.index(marker)
    brace = source.index("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
    raise AssertionError(f"unterminated source block: {marker}")


class PlatformTimeAndWifiSetupTest(unittest.TestCase):
    def test_physical_setup_ap_is_open_without_reading_a_saved_ap_password(self) -> None:
        source = block(SETUP.read_text(), "bool WifiSoftApSetupService::begin(")
        self.assertIn("service_name, nullptr, 1, false, 1", source)
        self.assertIn("ap.ap.authmode = WIFI_AUTH_OPEN", source)
        self.assertIn("memset(ap.ap.password, 0, sizeof(ap.ap.password))", source)
        self.assertIn("ap.ap.pmf_cfg.required = false", source)
        self.assertIn("ap.ap.max_connection = 1", source)
        self.assertNotIn("readWifiSetupSecret", source)
        self.assertIn("impl_->session.open(now_ms, duration_ms, token)", source)
        client = (ROOT / "android/app/src/main/java/com/astrix/rangelink/wifi/AndroidWifiSetupClient.kt").read_text()
        self.assertIn(".setSsid(claim.setupSsid)", client)
        self.assertNotIn(".setWpa2Passphrase(", client)
        self.assertIn("BoardTlsVerifier(claim)", client)

    def test_unauthenticated_sntp_never_becomes_operational_epoch(self) -> None:
        now_epoch = block(
            CLOCK.read_text(encoding="utf-8"),
            "uint64_t ProductionEpochClock::nowEpochMs(",
        )
        observation = now_epoch.index("observeUnauthenticatedNetworkTime")
        tail = now_epoch[observation:]
        integration = tail.index("#if defined(RANGELINK_INTEGRATION)")
        integration_end = tail.index("#endif", integration)
        production_tail = tail[:integration] + tail[integration_end + len("#endif") :]
        self.assertIn("synchronized_ = false;", production_tail)
        self.assertIn("return 0;", production_tail)
        self.assertNotIn("return epoch_ms;", production_tail)

    def test_epoch_zero_runtime_is_bootstrap_only_and_zeroizes_ranging(self) -> None:
        runtime = MAIN.read_text(encoding="utf-8")
        boundary = runtime.index("if (epoch_ms == 0)")
        trusted = runtime.index("ble_gatt.loop(now_ms, epoch_ms);", boundary)
        bootstrap = runtime[boundary:trusted]
        self.assertIn("ble_gatt.stop();", bootstrap)
        self.assertIn("stopAndZeroizeAllRangingRecords", bootstrap)
        self.assertIn("lan_bridge.loop(now_ms, 0, &epoch_clock);", bootstrap)
        self.assertNotIn("uwb_radio.reconcile", bootstrap)

    def test_softap_page_polls_safe_status_and_reenables_retry(self) -> None:
        source = SETUP.read_text(encoding="utf-8")
        page = source[source.index("const char kSetupPage[]") : source.index("void setSecurityHeaders")]
        self.assertIn("get('/v1/status'", page)
        self.assertIn("'X-RangeLink-Setup-Token':t", page)
        self.assertIn("x.status=='FAILED'||x.status=='RATE_LIMITED'", page)
        self.assertIn("b.disabled=false", page)
        headers = block(source, "void setSecurityHeaders")
        self.assertIn("connect-src 'self'", headers)

    def test_storage_failure_is_observable_without_more_credential_writes(self) -> None:
        source = WIFI.read_text(encoding="utf-8")
        failure = block(source, "void WifiProvisioningRecovery::failCredentialStorage(")
        self.assertIn("softap_service_.markFailure(last_failure_)", failure)
        self.assertIn("softap_accepting_credentials_ = false", failure)
        self.assertIn("softap_failure_shutdown_at_ms_", failure)
        runtime = block(source, "void WifiProvisioningRecovery::loop(uint64_t now_ms)")
        self.assertLess(runtime.index("ProductionWifiState::PersistenceError"),
                        runtime.index("processCredentialQueue()"))

    def test_initial_claim_bootstrap_cannot_promote_operational_time(self) -> None:
        source = (ROOT / "firmware/lib/rangelink_production/src/platform_lan.cpp").read_text()
        claim = block(source, "void processClaim(")
        self.assertIn("claimPhysicalBootstrap", claim)
        self.assertIn("TrustedTimeState::RollbackDetected", claim)
        self.assertNotIn("acceptAuthenticatedControllerTime", claim)
        self.assertNotIn("now_epoch_ms =", claim.replace("now_epoch_ms ==", "epoch_is_zero"))

    def test_physical_receipt_retirement_follows_durable_authority(self) -> None:
        source = (ROOT / "firmware/lib/rangelink_production/src/platform_lan.cpp").read_text()
        claim = block(source, "void processClaim(")
        self.assertLess(claim.index("if (claimed != LanStatus::Ok)"),
                        claim.index("receipt_journal.retireForPhysicalPairing"))
        self.assertLess(claim.index("receipt_journal.retireForPhysicalPairing"),
                        claim.index("result.receipt_generation ="))
        hello = block(source, "void processHello(")
        self.assertLess(hello.index("authenticateHelloRequest"),
                        hello.index("receipt_journal.retireForPhysicalPairing"))
        self.assertLess(hello.index("inspectLanReplay"),
                        hello.index("receipt_journal.retireForPhysicalPairing"))
        recovery = hello[hello.index("const bool repaired ="):hello.index("if (repaired)")]
        self.assertIn("request.reconcile_intent_count == 0", recovery)
        self.assertIn("pairing_claim->windowOpen(now_monotonic_ms)", recovery)
        self.assertIn("pairing_claim->closePhysicalWindow()", hello)

    def test_every_partial_softap_start_is_owned_before_cleanup(self) -> None:
        source = SETUP.read_text(encoding="utf-8")
        mode = source.index("WiFi.mode(WIFI_AP_STA)")
        owned = source.index("impl_->ap_started = true", mode)
        configured = source.index("WiFi.softAP(", mode)
        hardened = source.index("esp_wifi_get_config(WIFI_IF_AP", configured)
        self.assertLess(mode, owned)
        self.assertLess(owned, configured)
        self.assertLess(configured, hardened)
        stop = source[source.index("void WifiSoftApSetupService::stop()") :]
        self.assertIn("if (!stopAccessPointSafely()) return", stop)
        callback = block(source, "void stopApOnEventLoop(")
        self.assertIn("WiFi.softAPdisconnect(true)", callback)
        teardown = block(source, "bool stopAccessPointSafely()")
        self.assertIn("esp_event_post(", teardown)
        self.assertLess(teardown.index("esp_event_handler_instance_unregister"),
                        teardown.rindex("vSemaphoreDelete"))
        for safe_failure in (
            "AUTH_FAILED",
            "SSID_NOT_FOUND",
            "DHCP_TIMEOUT",
            "NETWORK_UNREACHABLE",
            "STORAGE_ERROR",
            "INTERNAL_RETRY",
        ):
            self.assertIn(f'"{safe_failure}"', source)

    def test_stored_sta_attempt_is_not_reconfigured_while_connecting(self) -> None:
        source = WIFI.read_text(encoding="utf-8")
        start = block(source, "bool WifiProvisioningRecovery::startStoredConnection()")
        self.assertIn(
            "if (state_value_ == ProductionWifiState::Connecting) return true;",
            start,
        )
        loop = block(source, "void WifiProvisioningRecovery::loop(uint64_t now_ms)")
        connecting = loop.index(
            "if (state_value_ == ProductionWifiState::Connecting)"
        )
        retry = loop.index("if (startStoredConnection()) return;", connecting)
        connecting_block = loop[connecting:retry]
        self.assertIn("kStoredStaAssociationTimeoutMs", connecting_block)
        self.assertIn("scheduleStoredConnectionRetry(now_ms)", connecting_block)
        self.assertIn("return;", connecting_block)

    def test_wifi_is_connected_only_after_dhcp_assigns_ipv4(self) -> None:
        source = WIFI.read_text(encoding="utf-8")
        ready = block(source, "bool stationHasIpv4()")
        self.assertIn("WiFi.status() == WL_CONNECTED", ready)
        self.assertIn("static_cast<uint32_t>(WiFi.localIP()) != 0", ready)
        queue = block(
            source,
            "void WifiProvisioningRecovery::processCredentialQueue()",
        )
        runtime = block(source, "void WifiProvisioningRecovery::loop(uint64_t now_ms)")
        self.assertIn("softap_connect_started_ && stationHasIpv4()", queue)
        self.assertIn("if (stationHasIpv4())", runtime)

    def test_initial_wifi_setup_bootstraps_only_after_connection_success(self) -> None:
        queue = block(
            WIFI.read_text(encoding="utf-8"),
            "void WifiProvisioningRecovery::processCredentialQueue()",
        )
        success = queue.index("if (!success)")
        bootstrap = queue.index("bootstrapWifiCredentialRuntime", success)
        capture = queue.index("stored_sta_credentials_.capture", bootstrap)
        self.assertLess(success, bootstrap)
        self.assertLess(bootstrap, capture)
        self.assertIn("if (!credential_journal_ready_)", queue[success:bootstrap])
        scratch = queue.index("AtomicPersistentStore::ScratchLease")
        self.assertLess(success, scratch)
        self.assertLess(scratch, bootstrap)
        self.assertIn("detail::WifiCredentialWork working", queue[:success])
        self.assertIn(
            "candidate->generation = credential_journal_ready_",
            queue,
        )
        self.assertIn(
            "if (credential_journal_ready_ && !credential_staged_)",
            queue,
        )

    def test_store_reserves_codec_after_dhcp_and_retries_before_any_commit(self) -> None:
        queue = block(WIFI.read_text(encoding="utf-8"),
                      "void WifiProvisioningRecovery::processCredentialQueue()")
        wait = block(queue, "if (!commit_scratch.valid())")
        self.assertIn("credential_commit_deadline_ms_", wait)
        self.assertIn("current_now_ms_, 5000", wait)
        self.assertIn("current_now_ms_, 50", wait)
        self.assertNotIn("bootstrapWifiCredentialRuntime", wait)
        self.assertNotIn("synchronizeLegacyWifiMirror", wait)
        self.assertLess(queue.index("commit_scratch.release()"),
                        queue.index("synchronizeLegacyWifiMirror()"))
        rejected = block(queue, "if (failure)")
        self.assertIn("credential_commit_retry_at_ms_ = 0", rejected)
        self.assertIn("credential_commit_deadline_ms_ = 0", rejected)
        stop = block(WIFI.read_text(encoding="utf-8"),
                     "void WifiProvisioningRecovery::stopProvisioning()")
        self.assertIn("credential_commit_deadline_ms_ = 0", stop)

    def test_setup_releases_tls_after_each_response_but_preserves_logical_session(self) -> None:
        source = SETUP.read_text(encoding="utf-8")
        headers = block(source, "void setSecurityHeaders(")
        self.assertIn('"Connection", "close"', headers)
        self.assertIn("httpd_sess_trigger_close", headers)
        self.assertNotIn("session.close()", headers)
        self.assertIn("configuration.httpd.max_open_sockets = 1", source)
        for name in ("pageHandler", "sessionHandler", "statusHandler", "wifiHandler"):
            handler = block(source, "static esp_err_t " + name + "(")
            self.assertIn("setSecurityHeaders(request)", handler)

    def test_repeated_physical_softap_gesture_restarts_the_window(self) -> None:
        source = WIFI.read_text(encoding="utf-8")
        window = block(
            source,
            "bool WifiProvisioningRecovery::openPhysicalSoftApWindow(",
        )
        guard = window[: window.index("stopProvisioning();")]
        self.assertNotIn("provisioning_active_", guard)
        self.assertNotIn("softap_service_.active()", guard)
        self.assertLess(
            window.index("stopProvisioning();"),
            window.index("softap_service_.begin("),
        )

    def test_button_pairing_opens_once_only_after_committed_physical_setup(self) -> None:
        source = WIFI.read_text()
        commit = block(source, "void WifiProvisioningRecovery::processCredentialQueue()")
        self.assertLess(commit.index("if (!synchronizeLegacyWifiMirror())"),
                        commit.index("physical_setup_completed_ = softap_service_.active()"))
        take = block(source, "bool WifiProvisioningRecovery::takePhysicalSetupCompletion()")
        self.assertLess(take.index("if (provisioning_active_) return false"),
                        take.index("physical_setup_completed_ = false"))
        self.assertIn("physical_setup_completed_ = false", block(source,
            "bool WifiProvisioningRecovery::openPhysicalSoftApWindow("))
        self.assertIn("physical_setup_completed_ = false", block(source,
            "void WifiProvisioningRecovery::shutdown()"))
        # Ordinary reconnects must never synthesize physical ownership.
        self.assertEqual(source.count("physical_setup_completed_ = softap_service_.active()"), 1)
        main = MAIN.read_text()
        helper = block(main, "void openPairingAfterPhysicalWifiSetup(uint64_t now_ms)")
        self.assertIn("wifi.takePhysicalSetupCompletion() && wifi.connected()", helper)
        self.assertEqual(main.count("openPairingAfterPhysicalWifiSetup(now_ms);"), 2)
        for owner in ("void runIntegrationLoop(uint64_t now_ms)", "void loop()"):
            runtime = block(main, owner)
            self.assertIn("wifi.loop(now_ms);\n    openPairingAfterPhysicalWifiSetup(now_ms);", runtime)
        claim = (WIFI.parent / "pairing.cpp").read_text()
        window = block(claim, "LanStatus PairingClaimController::openInitialClaimWindow(")
        self.assertIn("state.pairing.pairing_provisioned", window)

    def test_top_level_loop_always_yields_to_idle_task(self) -> None:
        runtime_loop = block(MAIN.read_text(encoding="utf-8"), "void loop()")
        self.assertLess(runtime_loop.index("delay(1);"), runtime_loop.index("millis()"))

    def test_flash_gestures_route_to_registration_and_nondestructive_wifi(self) -> None:
        source = MAIN.read_text(encoding="utf-8")
        handler = block(source, "void handlePhysicalButton(uint64_t now_ms)")
        self.assertIn("physical_button.update(", handler)
        self.assertIn("PhysicalButtonAction::ConfigureWifi", handler)
        self.assertIn("openPhysicalWifiSetupWindow(now_ms)", handler)
        self.assertIn("PhysicalButtonAction::OpenRegistration", handler)
        self.assertIn("registration_access.openWindow()", handler)
        self.assertNotIn("clearWifiCredentialsFromPhysicalReset", handler)

    def test_integration_setup_releases_lan_then_codec_then_https(self) -> None:
        setup = block(MAIN.read_text(encoding="utf-8"),
                      "bool openPhysicalWifiSetupWindow(uint64_t now_ms)")
        operations = ["stopAuthorizationPlaneForTrustLoss()",
                      "releaseIntegrationWifiSetupResources()",
                      "releaseRuntimeScratchBacking()", "openPhysicalSoftApWindow("]
        positions = [setup.index(name) for name in operations]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("clearWifiCredentialsFromPhysicalReset", setup)
        self.assertIn("integration_lan_needs_preflight = true", setup)

    def test_lan_release_is_integration_only_and_detaches_callback_before_free(self) -> None:
        source = (WIFI.parent / "platform_lan.cpp").read_text(encoding="utf-8")
        signature = "bool ProductionLanBridge::releaseIntegrationWifiSetupResources()"
        self.assertIn("#if defined(RANGELINK_INTEGRATION)\n" + signature, source)
        release = block(source, signature)
        for guard in ("server_running", "client_fd >= 0", "tls != nullptr",
                      "migration_transport != nullptr", "cutover_ingress != nullptr",
                      "controller_rotation_store != nullptr", "owner_recovery_store != nullptr",
                      "tls_identity_rotation_store != nullptr", "receipt_preflight_failed"):
            self.assertIn(guard, release)
        ordering = [release.index(token) for token in (
            "setRangingAuthorizationTerminator", "idle->~Impl()",
            "CryptoProvider::secureZero(storage", "heap_caps_free(storage)")]
        self.assertEqual(ordering, sorted(ordering))

    def test_lan_restore_requires_wifi_completion_and_fresh_receipt_validation(self) -> None:
        loop = block(MAIN.read_text(encoding="utf-8"), "void runIntegrationLoop(")
        restore = block(loop, "if (integration_lan_needs_preflight)")
        self.assertIn("if (!wifi.connected())", restore)
        self.assertIn("preflightMaintenanceReceiptRecovery(", restore)
        self.assertIn("runtime_ready = false;", restore)
        self.assertLess(restore.index("preflightMaintenanceReceiptRecovery("),
                        restore.index("prepareRuntimeMutationStorage()"))
        self.assertLess(restore.index("integration_lan_needs_preflight = false"),
                        restore.index("prepareRuntimeMutationStorage()"))
        self.assertLess(loop.index("wifi.provisioningActive()"),
                        loop.index("if (integration_lan_needs_preflight)"))
        self.assertLess(loop.index("preflightMaintenanceReceiptRecovery("),
                        loop.index("ble_gatt.begin("))

    def test_wifi_restore_reserves_lan_owner_before_runtime_codec(self) -> None:
        source = block(MAIN.read_text(), "bool prepareRuntimeMutationStorage()")
        guard = "if (integration_lan_needs_preflight) return releaseRuntimeScratchBacking();"
        self.assertIn(guard, source)
        self.assertLess(source.index(guard), source.index("reserveScratchBackingForRuntime()"))

    def test_reset_stops_old_https_and_keeps_pending_journal_until_finalized(self) -> None:
        reset = block(WIFI.read_text(encoding="utf-8"),
                      "bool WifiProvisioningRecovery::clearWifiCredentialsFromPhysicalReset()")
        self.assertLess(reset.index("stopProvisioning()"),
                        reset.index("acquireScratchLease()"))
        self.assertIn("credential_journal_.phase == WifiCredentialPhase::ResetPending", reset)
        self.assertLess(reset.index("finalizeWifiCredentialReset("),
                        reset.index("credential_journal_ready_ = false"))
        self.assertIn("return failPhysicalWifiReset(3)", reset)
        failure = block(WIFI.read_text(encoding="utf-8"),
                        "bool WifiProvisioningRecovery::failPhysicalWifiReset(")
        self.assertIn("ProductionWifiState::PersistenceError", failure)
        self.assertIn("stage=%u internal=%u largest=%u", failure)


if __name__ == "__main__":
    unittest.main()
