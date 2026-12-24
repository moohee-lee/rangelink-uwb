#!/usr/bin/env python3
"""Verify the pinned ESP-IDF OTA allocation/mutation contract used by Role 2."""

from __future__ import annotations

import argparse
from pathlib import Path


def function_body(source: str, signature: str) -> str:
    cursor = 0
    while True:
        start = source.find(signature, cursor)
        if start < 0:
            raise AssertionError(f"missing function signature: {signature}")
        opening = source.find("{", start)
        if opening < 0:
            raise AssertionError(f"missing function body: {signature}")
        semicolon = source.find(";", start, opening)
        if semicolon < 0:
            break
        cursor = semicolon + 1
    depth = 0
    for index in range(opening, len(source)):
        character = source[index]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
    raise AssertionError(f"unterminated function body: {signature}")


def require(text: str, token: str, scope: str) -> None:
    if token not in text:
        raise AssertionError(f"{scope}: missing {token!r}")


def forbid(text: str, token: str, scope: str) -> None:
    if token in text:
        raise AssertionError(f"{scope}: forbidden {token!r}")


def verify(idf_root: Path, adapter: Path, migration_adapter: Path) -> None:
    ota_path = idf_root / "components/app_update/esp_ota_ops.c"
    image_path = (
        idf_root / "components/bootloader_support/src/esp_image_format.c"
    )
    sha_path = idf_root / "components/bootloader_support/src/bootloader_sha.c"
    for path in (ota_path, image_path, sha_path, adapter, migration_adapter):
        if not path.is_file():
            raise AssertionError(f"required source is absent: {path}")

    ota = ota_path.read_text(encoding="utf-8")
    image = image_path.read_text(encoding="utf-8")
    sha = sha_path.read_text(encoding="utf-8")
    role2 = adapter.read_text(encoding="utf-8")
    migration = migration_adapter.read_text(encoding="utf-8")

    init_entry = function_body(ota, "static ota_ops_entry_t* esp_ota_init_entry")
    resume = function_body(ota, "esp_err_t esp_ota_resume")
    write = function_body(ota, "esp_err_t esp_ota_write(")
    abort = function_body(ota, "esp_err_t esp_ota_abort")
    end = function_body(ota, "esp_err_t esp_ota_end")
    process_header = function_body(image, "static esp_err_t process_image_header")

    require(init_entry, "calloc(1, sizeof(ota_ops_entry_t))", "init entry")
    require(resume, "esp_ota_init_entry(partition)", "resume")
    require(resume, "new_entry->wrote_size = image_offset", "resume")
    require(
        resume,
        "new_entry->need_erase = (erase_size == OTA_WITH_SEQUENTIAL_WRITES)",
        "resume",
    )
    for token in (
        "esp_partition_erase_range",
        "esp_partition_write",
        "esp_ota_invalidate_inactive_ota_data_slot",
        "rewrite_ota_seq",
    ):
        forbid(resume, token, "resume")

    require(write, "if (it->need_erase)", "write")
    require(write, "esp_partition_erase_range", "write")
    require(write, "esp_partition_write", "write")
    for token in ("malloc(", "calloc(", "realloc("):
        forbid(write, token, "write")
        forbid(abort, token, "abort")
        forbid(end, token, "end direct body")
    require(abort, "free(it)", "abort")
    require(end, "ota_verify_partition(it)", "end")
    require(end, "free(it)", "end")
    require(process_header, "bootloader_sha256_start()", "image verification")
    require(process_header, "return ESP_ERR_NO_MEM", "image verification")
    require(
        sha,
        "malloc(sizeof(mbedtls_sha256_context))",
        "application SHA verification path",
    )

    installer_begin = function_body(
        role2,
        "RescueOtaInstallerStatus ProductionRescueOtaInstaller::beginInstall(",
    )
    installer_write = function_body(
        role2,
        "RescueOtaInstallerStatus ProductionRescueOtaInstaller::writeImage(",
    )
    installer_end = function_body(
        role2, "RescueOtaInstallerStatus ProductionRescueOtaInstaller::endImageStream"
    )
    adapter_begin = function_body(
        role2, "bool EspRescueOtaPlatformOps::beginFlash"
    )
    adapter_arm = function_body(
        role2, "bool EspRescueOtaPlatformOps::armFlashMutation"
    )
    reserve_position = installer_begin.find("platform_.beginFlash(")
    initial_intent_position = installer_begin.find(
        "beginRescueToOperationalJournal("
    )
    retry_intent_position = installer_begin.find(
        "resumeRescueToOperationalJournal("
    )
    arm_position = installer_begin.find("platform_.armFlashMutation()")
    end_positions = [
        installer_end.find("platform_.finishFlash("),
        installer_end.find("platform_.fullReadback("),
        installer_end.find("completeTargetWriteIntent(intent_readback)"),
    ]
    if any(
        position < 0
        for position in (
            reserve_position,
            initial_intent_position,
            retry_intent_position,
            arm_position,
            *end_positions,
        )
    ):
        raise AssertionError("Role2 adapter is missing a required OTA phase")
    if not (
        reserve_position < initial_intent_position < arm_position
        and reserve_position < retry_intent_position < arm_position
    ):
        raise AssertionError(
            "begin phase is not reserve->typed initial/retry intent->arm"
        )
    if end_positions != sorted(end_positions):
        raise AssertionError("end phase is not finish->readback->complete")
    require(installer_write, "platform_.writeFlash(", "Role2 stream mutation")
    require(adapter_begin, "esp_ota_resume(", "Role2 handle reservation")
    require(
        adapter_arm,
        "inactiveTargetStateAccepted(",
        "Role2 inactive-target state projection",
    )
    for state in (
        "ESP_OTA_IMG_VALID",
        "ESP_OTA_IMG_UNDEFINED",
        "ESP_OTA_IMG_INVALID",
        "ESP_OTA_IMG_ABORTED",
    ):
        require(
            adapter_arm,
            state,
            "Role2 inactive-target disposable-state allowlist",
        )
    require(
        adapter_arm,
        "ESP_ERR_NOT_FOUND",
        "Role2 absent inactive-slot evidence",
    )
    require(
        role2,
        "esp_ota_resume(\n            partition, OTA_WITH_SEQUENTIAL_WRITES, 0",
        "Role2 handle reservation",
    )
    require(
        role2,
        "heap_caps_get_largest_free_block(",
        "Role2 INTERNAL-memory telemetry",
    )

    retry_stage = function_body(
        role2,
        "stageTargetWriteRetry(",
    )
    require(
        retry_stage,
        "target_write_intent.phase != OtaJournalPhase::TargetWriteIntent",
        "Role2 typed retry stage",
    )
    require(
        retry_stage,
        "maintenance_receipt_ = nullptr",
        "Role2 typed retry stage",
    )
    require(
        retry_stage,
        "acceptance_ = nullptr",
        "Role2 typed retry stage",
    )

    authenticated_install = function_body(
        migration,
        "ProductionMigrationBootGuard::beginAuthenticatedInstall(",
    )
    service_start = function_body(
        migration,
        "ProductionMigrationBootGuard::startRescueMaintenanceService(",
    )
    start_probe = service_start.find(
        "ota_boot_guard.prepareFreshMaintenanceObservationPlatform("
    )
    start_release = service_start.find(
        "observation_workspace_probe.endScratchSession()"
    )
    start_authority_read = service_start.find("impl_->authority_store.load(")
    listener_handoff = service_start.find("service.consumeAdmissionAndStart(")
    if any(
        position < 0
        for position in (
            start_probe,
            start_release,
            start_authority_read,
            listener_handoff,
        )
    ) or not (
        start_probe < start_release < start_authority_read < listener_handoff
    ):
        raise AssertionError(
            "Role2 service start is not probe->release->fresh-read->listener"
        )
    require(
        service_start,
        "impl_->ota_observation_workspace_owner = &ota_boot_guard",
        "Role2 concrete observation owner binding",
    )
    require(
        service_start,
        "impl_->ota_observation_workspace_owner != nullptr",
        "Role2 observation-owner reentry rejection",
    )
    start_retain = service_start.find("observation_owner_binding.retained = true")
    if start_retain < listener_handoff:
        raise AssertionError(
            "Role2 observation owner is retained before listener handoff succeeds"
        )

    post_auth_prepare = authenticated_install.find(
        "prepareFreshMaintenanceObservationPlatform("
    )
    post_auth_begin = authenticated_install.find(
        "observation_platform.beginV5Maintenance("
    )
    post_auth_observe = authenticated_install.find(
        "observation_platform.buildObservation("
    )
    if any(
        position < 0
        for position in (post_auth_prepare, post_auth_begin, post_auth_observe)
    ) or not post_auth_prepare < post_auth_begin < post_auth_observe:
        raise AssertionError(
            "Role2 post-auth observation is not borrow->begin->observe"
        )
    require(
        authenticated_install,
        "platform.endScratchSession()",
        "Role2 post-auth observation RAII release",
    )
    require(
        authenticated_install,
        "impl_->ota_observation_workspace_owner = nullptr",
        "Role2 one-shot observation owner consumption",
    )
    require(
        authenticated_install,
        "authorization.invalidate()",
        "Role2 post-auth authorization cleanup",
    )
    authorization_scope = authenticated_install.find(
        "ScopedManifestAuthorizationInvalidation"
    )
    admission_check = authenticated_install.find(
        "readyForAuthenticatedInstall()"
    )
    if authorization_scope < 0 or admission_check < 0 or not (
        authorization_scope < admission_check < post_auth_prepare
    ):
        raise AssertionError(
            "Role2 authorization invalidation is not armed before admission"
        )
    one_shot_capture = authenticated_install.find(
        "impl_->ota_observation_workspace_owner;"
    )
    one_shot_clear = authenticated_install.find(
        "impl_->ota_observation_workspace_owner = nullptr"
    )
    if any(position < 0 for position in (one_shot_capture, one_shot_clear)) or not (
        one_shot_capture < one_shot_clear < post_auth_prepare
    ):
        raise AssertionError(
            "Role2 same-instance observation authority is not consumed before borrow"
        )
    prepare_failure = authenticated_install[
        post_auth_prepare : post_auth_begin
    ]
    require(
        prepare_failure,
        "abortAuthenticatedInstall()",
        "Role2 post-auth borrow failure",
    )
    require(
        prepare_failure,
        "RescueOtaSessionStatus::ResourceLimit",
        "Role2 post-auth borrow failure",
    )

    # The borrow is a prerequisite for any terminal receipt, authority
    # acceptance, durable handoff, or coordinator dispatch. Read-only journal
    # classification may occur first, but no permit or mutation may do so.
    protected_after_borrow = (
        "makeOtaTerminalReceipt(",
        "makeVerifiedTerminalReceipt(",
        "impl_->authority_store.load(",
        "issueOtaDurableAuthorityAcceptance(",
        "coordinator.resumeTargetWriteInstall(",
        "coordinator.beginInstall(",
    )
    for token in protected_after_borrow:
        position = authenticated_install.find(token)
        if position < post_auth_prepare:
            raise AssertionError(
                f"Role2 protected operation precedes post-auth borrow: {token}"
            )

    abort_install = function_body(
        migration,
        "ProductionMigrationBootGuard::abortAuthenticatedInstall()",
    )
    require(
        abort_install,
        "impl_->ota_observation_workspace_owner = nullptr",
        "Role2 abort stale-owner cleanup",
    )
    native_fixture_marker = (
        "#if defined(RANGELINK_NATIVE_TESTING) && "
        "!defined(ARDUINO_ARCH_ESP32)"
    )
    native_fixture = migration.find(native_fixture_marker)
    if native_fixture < 0:
        raise AssertionError("Role2 migration native lifecycle fixture missing")
    production_migration = migration[:native_fixture]
    if not production_migration.rstrip().endswith("#endif"):
        raise AssertionError(
            "Role2 migration native fixture is not outside the ESP source gate"
        )
    forbid(
        production_migration,
        "RANGELINK_NATIVE_TESTING",
        "Role2 migration production path",
    )
    forbid(
        production_migration,
        "ForTesting",
        "Role2 migration production path",
    )
    retry_classification = authenticated_install.find(
        "fresh_journal.phase == OtaJournalPhase::TargetWriteIntent"
    )
    receipt_guard = authenticated_install.find("if (!target_write_retry)")
    terminal_receipt = authenticated_install.find("makeOtaTerminalReceipt(")
    retry_dispatch = authenticated_install.find(
        "coordinator.resumeTargetWriteInstall("
    )
    initial_dispatch = authenticated_install.find("coordinator.beginInstall(")
    if any(
        position < 0
        for position in (
            retry_classification,
            receipt_guard,
            terminal_receipt,
            retry_dispatch,
            initial_dispatch,
        )
    ) or not retry_classification < receipt_guard < terminal_receipt:
        raise AssertionError(
            "BootGuard retry is not classified before terminal-receipt logic"
        )
    require(
        authenticated_install,
        "if (target_write_retry)",
        "BootGuard typed retry dispatch",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--idf-root", required=True, type=Path)
    parser.add_argument("--adapter", required=True, type=Path)
    parser.add_argument("--migration-adapter", required=True, type=Path)
    arguments = parser.parse_args()
    verify(
        arguments.idf_root.resolve(),
        arguments.adapter.resolve(),
        arguments.migration_adapter.resolve(),
    )
    print("role2 ESP-IDF OTA source contract: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
