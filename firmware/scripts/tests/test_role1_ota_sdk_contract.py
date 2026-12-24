#!/usr/bin/env python3
"""Pin Role-1 phase-12 OTA ordering to the bundled ESP-IDF 5.5.5 code."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path


EXPECTED_IDF_VERSION = "5.5.5"
EXPECTED_SOURCE_SHA256 = {
    "components/app_update/esp_ota_ops.c":
        "600bc528a175642dfb98ed0bbbc79ffa36a8928a31354f872955c5e06f04275d",
    "components/bootloader_support/src/esp_image_format.c":
        "b46d3aae0d71de96acb9b880c4159bce2b60ae0b5f98ef43c0b55e46bae69875",
    "components/bootloader_support/src/bootloader_sha.c":
        "6a484ea3293b06f37e8e18c9c53f877bd1cae94738c74a9b1c6eef71171e2199",
}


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


def ordered(text: str, tokens: tuple[str, ...], scope: str) -> None:
    positions = [text.find(token) for token in tokens]
    if any(position < 0 for position in positions) or positions != sorted(positions):
        raise AssertionError(f"{scope}: wrong order for {tokens!r}")


def read_pinned_idf_source(idf_root: Path, relative: str) -> str:
    path = idf_root / relative
    if not path.is_file():
        raise AssertionError(f"required ESP-IDF source is absent: {path}")
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED_SOURCE_SHA256[relative]:
        raise AssertionError(
            f"unapproved ESP-IDF source digest for {relative}: {digest}"
        )
    return raw.decode("utf-8")


def verify(
    idf_root: Path,
    adapter_path: Path,
    runtime_path: Path,
    continuation_path: Path,
    plan_path: Path,
) -> None:
    version_path = idf_root / "version.txt"
    if not version_path.is_file() or version_path.read_text(
        encoding="utf-8"
    ).strip() != EXPECTED_IDF_VERSION:
        raise AssertionError("Role1 OTA requires the pinned ESP-IDF 5.5.5 tree")
    ota = read_pinned_idf_source(
        idf_root, "components/app_update/esp_ota_ops.c"
    )
    image = read_pinned_idf_source(
        idf_root, "components/bootloader_support/src/esp_image_format.c"
    )
    sha = read_pinned_idf_source(
        idf_root, "components/bootloader_support/src/bootloader_sha.c"
    )
    for path in (adapter_path, runtime_path, continuation_path, plan_path):
        if not path.is_file():
            raise AssertionError(f"required Role1 source is absent: {path}")
    adapter = adapter_path.read_text(encoding="utf-8")
    runtime = runtime_path.read_text(encoding="utf-8")
    continuation = continuation_path.read_text(encoding="utf-8")
    plan = plan_path.read_text(encoding="utf-8")

    init_entry = function_body(ota, "static ota_ops_entry_t* esp_ota_init_entry")
    resume = function_body(ota, "esp_err_t esp_ota_resume")
    write = function_body(ota, "esp_err_t esp_ota_write(")
    abort = function_body(ota, "esp_err_t esp_ota_abort")
    end = function_body(ota, "esp_err_t esp_ota_end")
    process_header = function_body(image, "static esp_err_t process_image_header")
    require(init_entry, "calloc(1, sizeof(ota_ops_entry_t))", "IDF init entry")
    require(resume, "esp_ota_init_entry(partition)", "IDF resume")
    require(resume, "new_entry->wrote_size = image_offset", "IDF resume")
    require(
        resume,
        "new_entry->need_erase = (erase_size == OTA_WITH_SEQUENTIAL_WRITES)",
        "IDF resume",
    )
    for token in (
        "esp_partition_erase_range",
        "esp_partition_write",
        "esp_ota_invalidate_inactive_ota_data_slot",
        "rewrite_ota_seq",
    ):
        forbid(resume, token, "IDF allocation-only resume")
    require(write, "if (it->need_erase)", "IDF first write")
    require(write, "esp_partition_erase_range", "IDF first write")
    require(write, "esp_partition_write", "IDF first write")
    for token in ("malloc(", "calloc(", "realloc("):
        forbid(write, token, "IDF streaming write")
        forbid(abort, token, "IDF abort")
        forbid(end, token, "IDF end direct body")
    require(abort, "free(it)", "IDF abort handle consumption")
    require(end, "ota_verify_partition(it)", "IDF end verification")
    require(end, "free(it)", "IDF end handle consumption")
    require(process_header, "bootloader_sha256_start()", "IDF end verifier")
    require(process_header, "return ESP_ERR_NO_MEM", "IDF end verifier")
    require(
        sha,
        "malloc(sizeof(mbedtls_sha256_context))",
        "IDF end verifier allocation",
    )

    reserve = function_body(
        adapter, "bool EspRole1RescueInstallerPlatformOps::reserveFlash("
    )
    arm = function_body(
        adapter, "bool EspRole1RescueInstallerPlatformOps::armFlashMutation("
    )
    adapter_write = function_body(
        adapter, "bool EspRole1RescueInstallerPlatformOps::writeFlash("
    )
    finish = function_body(
        adapter, "bool EspRole1RescueInstallerPlatformOps::finishFlash("
    )
    clear = function_body(adapter, "void clear(bool abort_flash)")
    require(
        reserve,
        "esp_ota_resume(selected, OTA_WITH_SEQUENTIAL_WRITES, 0,",
        "Role1 plan-specific reservation",
    )
    for token in (
        "esp_ota_invalidate_inactive_ota_data_slot",
        "esp_ota_write(",
        "esp_ota_end(",
    ):
        forbid(reserve, token, "Role1 mutation-free reservation")
    ordered(
        arm,
        (
            "esp_ota_invalidate_inactive_ota_data_slot()",
            "esp_ota_get_state_partition(impl_->target, &target_state)",
            "role1RescuePreWriteTargetIsDisposable(target_class)",
            "source_still_exact",
        ),
        "Role1 invalidate and fresh source/target projection",
    )
    for token in (
        "ESP_OTA_IMG_VALID",
        "ESP_OTA_IMG_UNDEFINED",
        "ESP_OTA_IMG_INVALID",
        "ESP_OTA_IMG_ABORTED",
        "ESP_ERR_NOT_FOUND",
    ):
        require(arm, token, "Role1 disposable target allowlist")
    for token in ("ESP_OTA_IMG_NEW", "ESP_OTA_IMG_PENDING_VERIFY"):
        require(arm, token, "Role1 selected target rejection projection")
    require(adapter_write, "offset != impl_->written", "Role1 offset-zero stream")
    require(adapter_write, "esp_ota_write(impl_->handle", "Role1 stream mutation")
    ordered(
        finish,
        (
            "const esp_ota_handle_t completed = impl_->handle",
            "impl_->handle = 0",
            "esp_ota_end(completed)",
        ),
        "Role1 end handle one-shot",
    )
    forbid(finish, "esp_ota_abort(completed)", "Role1 completed handle")
    require(clear, "if (abort_flash && handle != 0)", "Role1 abort guard")
    require(clear, "esp_ota_abort(handle)", "Role1 live handle abort")

    open_authenticated = function_body(
        runtime,
        "ProductionRole1MigrationRuntimeFacade::openAuthenticated(",
    )
    ordered(
        open_authenticated,
        (
            "owner_.prepareSignedRescueArtifact(plan)",
            "continuation_.prepareRescueInstallPublication(",
            "owner_.beginSignedRescueArtifact()",
        ),
        "Role1 reserve->durable intent->writer",
    )
    owner_publication = function_body(
        plan,
        "TrustedRole1MigrationPlanCoordinator::beginOrResumeRescueValidation(",
    )
    ordered(
        owner_publication,
        (
            "ota_journal.beginRescueValidationTargetWriteIntent(",
            "installer.bindTargetWriteIntent(",
        ),
        "Role1 durable phase12->volatile permit binding",
    )
    continuation_prepare = function_body(
        continuation,
        "ProductionRole1MigrationLocalContinuation::\nprepareRescueInstallPublication(",
    )
    publication_position = continuation_prepare.find("runOwnerPublication(owner, false)")
    latch_position = continuation_prepare.find("owner.rescueArtifactTargetWriteIntentReady()")
    if publication_position < 0 or latch_position < publication_position:
        raise AssertionError("Role1 phase12 owner publication is not retained exactly")
    forbid(
        continuation_prepare[publication_position:latch_position],
        "ota_journal_.load(",
        "Role1 post-permit self-invalidation",
    )
    finish_and_readback = function_body(
        adapter,
        "ProductionRole1RescueInstaller::finishAndReadback("
    )
    ordered(
        finish_and_readback,
        (
            "platform_.finishFlash(streaming_digest)",
            "readAndValidateFullReadback(streaming_digest, readback)",
            "completeTargetWriteIntent(readback)",
        ),
        "Role1 end->full readback->ImageVerified",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--idf-root", required=True, type=Path)
    parser.add_argument("--adapter", required=True, type=Path)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--continuation", required=True, type=Path)
    parser.add_argument("--plan", required=True, type=Path)
    arguments = parser.parse_args()
    verify(
        arguments.idf_root.resolve(),
        arguments.adapter.resolve(),
        arguments.runtime.resolve(),
        arguments.continuation.resolve(),
        arguments.plan.resolve(),
    )
    print("role1 ESP-IDF OTA source and phase12 order contract: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
