#!/usr/bin/env python3
"""Shared, hardware-write-free helpers for RangeLink factory dry-runs."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO, Iterator


SCRIPT_DIR = Path(__file__).resolve().parent
FIRMWARE_DIR = SCRIPT_DIR.parent
REPOSITORY_DIR = FIRMWARE_DIR.parent
PARTITION_TABLE = FIRMWARE_DIR / "partitions_rangelink_16mb.csv"
FLASH_SIZE = 0x1000000
BOOTLOADER_OFFSET = 0x1000
PARTITION_TABLE_OFFSET = 0x10000
NVS_KEYS_OFFSET = 0x17000
BOOT_APP0_OFFSET = 0x18000
APPLICATION_OFFSET = 0x30000
PROTECTED_NVS_OFFSET = 0x830000
FLASH_CRYPT_CONFIG = 0xF
FACTORY_POLICY_ID = "rangelink-factory-first-uart-lockdown-v2"
FACTORY_RUNTIME_RECEIPT_DOMAIN = "RangeLink-v2/post-lock-runtime-acceptance-v1"
FACTORY_READBACK_SIGNATURE_DOMAIN = "RangeLink-v2/device-production-readback-v2"
FACTORY_SIGNED_READBACK_STAGE = "deviceProductionReady-post-lock"
FACTORY_WR_DIS_PREFINAL_MASK = 0xF589
FACTORY_WR_DIS_FINAL_MASK = 0xF58D
FACTORY_WR_DIS_FORBIDDEN_MASK = 1 << 9
FACTORY_FINAL_EFUSE_FIELDS = (
    "ABS_DONE_0",
    "ABS_DONE_1",
    "BLOCK1",
    "BLOCK2",
    "CONSOLE_DEBUG_DISABLE",
    "DISABLE_DL_CACHE",
    "DISABLE_DL_DECRYPT",
    "DISABLE_DL_ENCRYPT",
    "DIS_CACHE",
    "FLASH_CRYPT_CONFIG",
    "FLASH_CRYPT_CNT",
    "JTAG_DISABLE",
    "MAC",
    "RD_DIS",
    "SECURE_VERSION",
    "UART_DOWNLOAD_DIS",
    "WAFER_VERSION_MAJOR",
    "WR_DIS",
    "CODING_SCHEME",
)
FACTORY_RUNTIME_SECURITY_STATUS_FIELDS = (
    "downloadCacheDisabled",
    "downloadDecryptDisabled",
    "downloadEncryptDisabled",
    "flashEncryptionEnabled",
    "flashEncryptionReleaseConfigurationValid",
    "flashEncryptionReleaseMode",
    "jtagDisabled",
    "nvsKeysLoaded",
    "nvsKeysPartitionPresent",
    "otaNamespaceOpen",
    "protectedStateInitialized",
    "protectedStatePartitionPresent",
    "secureBootEnabled",
    "secureBootReleaseConfigurationValid",
    "state5NamespaceOpen",
    "stateNamespaceOpen",
    "uartRomDownloadDisabled",
)


def factory_required_execution_order() -> list[str]:
    """Return the only accepted target-unit production transition order."""

    return [
        "rom-read-only-identity-preflight-reset-held",
        "approved-release-build-and-signatures-bound",
        "approved-security-and-anti-rollback-floor-preburn",
        "signed-prelock-efuse-key-floor-readback",
        "address-bound-encrypted-flash-write-readback",
        "uart-open-unshippable-second-stage-acceptance",
        "uart-download-disable-last",
        "final-all-efuse-readback",
        "board-signed-post-lock-runtime-acceptance",
        "signed-device-production-readback",
        "release-or-quarantine",
    ]


def factory_lifecycle_policy() -> dict[str, object]:
    """Return the versioned artifact/device boundary shared by all tooling."""

    return {
        "antiRollbackFloorPolicy": {
            "factoryApprovalRequiredBeforeFirstConfirmation": True,
            "finalFloorMustEqualReleaseSecureVersion": True,
            "packagingAuthorizesMutation": False,
            "runtimeConfirmationMayIrreversiblyBurnFloor": True,
        },
        "finalUartEfuseBatch": {
            "atomicFields": ["UART_DOWNLOAD_DIS", "WR_DIS.bit2"],
            "failureAction": "quarantine",
            "immediateAllEfuseReadbackRequired": True,
            "requiredFinalWrDisMask": FACTORY_WR_DIS_FINAL_MASK,
            "secureVersionWriteDisableBitMustRemainClear": True,
        },
        "artifactState": "productionDeployable",
        "approvedRelease": {
            "exactExternallySignedBootloaderRequired": True,
            "exactExternallySignedOta0ImageRequired": True,
            "exactProductionBuildOutputRequired": True,
            "factoryBundleSoftwareAndSecureVersionsMustMatch": True,
            "productionReleaseAttestationRequired": True,
        },
        "automaticRomDownloadEfuseBurn": False,
        "bootControl": {
            "approvedPreburnAndReadbackRequiredBeforeSecondStageBoot": True,
            "modeBeforeApprovedPreburn": "en-reset-held-rom-factory-only",
            "secondStageBootBeforeApprovedPreburnForbidden": True,
        },
        "deviceProductionReadyEffectiveAfter": "signed-device-production-readback",
        "deviceProductionReadyRequiresPostLockRuntimeAcceptance": True,
        "deviceProductionReadyRequiresSignedReadback": True,
        "factoryAcceptance": {
            "allSecurityExceptFinalUartLockRequired": True,
            "productionAuthOrCredentialsAllowed": False,
            "state": "uart-open-unshippable-second-stage",
            "uartDownloadDisabled": False,
        },
        "finalEfuseFields": {
            "ABS_DONE_0": False,
            "ABS_DONE_1": True,
            "BLOCK1": "nonempty-read-protected-write-protected",
            "BLOCK2": "release-sbv2-digest-readable-write-protected",
            "CONSOLE_DEBUG_DISABLE": True,
            "DISABLE_DL_CACHE": True,
            "DISABLE_DL_DECRYPT": True,
            "DISABLE_DL_ENCRYPT": True,
            "DIS_CACHE": False,
            "FLASH_CRYPT_CONFIG": FLASH_CRYPT_CONFIG,
            "FLASH_CRYPT_CNT": 0x7F,
            "JTAG_DISABLE": True,
            "MAC": "board-identity-mac-readable",
            "RD_DIS": "block1-only-read-disabled",
            "SECURE_VERSION": "release-build-secure-version-readable-writable",
            "UART_DOWNLOAD_DIS": True,
            "WAFER_VERSION_MAJOR": "supported-esp32-revision-readable",
            "WR_DIS": (
                "security-key-count-config-digest-protected-"
                "secure-version-writable"
            ),
            "CODING_SCHEME": "none-0-readable",
        },
        "ordinalSerialGate12PermittedOnlyPostLock": True,
        "ordinalSerialGateAuthoritative": False,
        "policyId": FACTORY_POLICY_ID,
        "postLockFailureAction": "quarantine",
        "readbackSignatureDomain": FACTORY_READBACK_SIGNATURE_DOMAIN,
        "requiredSequence": factory_required_execution_order(),
        "runtimeAcceptanceProof": {
            "mustFollowFinalEfuseReadback": True,
            "postLockBootRequired": True,
            "transcriptSha256Required": True,
        },
        "runtimeSecurityStatus": {
            name: True for name in FACTORY_RUNTIME_SECURITY_STATUS_FIELDS
        },
        "runtimeAcceptanceReceiptDomain": FACTORY_RUNTIME_RECEIPT_DOMAIN,
        "signedReadbackAloneAuthorizesShipment": False,
        "signedReadbackStage": FACTORY_SIGNED_READBACK_STAGE,
        "uartOpenDuringFactoryAcceptance": True,
    }

ESPSECURE_COMMANDS = frozenset(
    {
        "decrypt-flash-data",
        "digest-sbv2-public-key",
        "encrypt-flash-data",
        "sign-data",
        "signature-info-v2",
        "verify-signature",
    }
)
ESPEFUSE_READ_COMMAND = "summary"
ESPTOOL_READ_COMMAND = "flash-id"

EFUSE_FIELDS = (
    "MAC",
    "WAFER_VERSION_MAJOR",
    "CODING_SCHEME",
    "ABS_DONE_0",
    "ABS_DONE_1",
    "FLASH_CRYPT_CNT",
    "FLASH_CRYPT_CONFIG",
    "SECURE_VERSION",
    "BLOCK1",
    "BLOCK2",
    "RD_DIS",
    "WR_DIS",
    "DISABLE_DL_ENCRYPT",
    "DISABLE_DL_DECRYPT",
    "DISABLE_DL_CACHE",
    "JTAG_DISABLE",
    "CONSOLE_DEBUG_DISABLE",
    "DIS_CACHE",
    "UART_DOWNLOAD_DIS",
)


class FactoryDryRunError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise FactoryDryRunError(message)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_json_sha256(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return sha256_bytes(encoded)


def is_inside_repository(path: Path) -> bool:
    repository = REPOSITORY_DIR.resolve(strict=True)
    candidate = path.expanduser().resolve(strict=False)
    return candidate == repository or candidate.is_relative_to(repository)


def require_regular_file(
    path: Path,
    label: str,
    *,
    private: bool = False,
    outside_repository: bool = False,
) -> Path:
    if path.is_symlink():
        fail(f"{label} must not be a symlink")
    try:
        resolved = path.expanduser().resolve(strict=True)
    except OSError as error:
        fail(f"{label} is missing: {error}")
    if not resolved.is_file() or resolved.stat().st_size == 0:
        fail(f"{label} must be a nonempty regular file")
    status = resolved.stat()
    if status.st_uid != os.getuid():
        fail(f"{label} must be owned by the current user")
    if private and stat.S_IMODE(status.st_mode) & 0o077:
        fail(f"{label} must have mode 600 or stricter")
    if outside_repository and is_inside_repository(resolved):
        fail(f"{label} must be stored outside the Git repository")
    return resolved


def ensure_secure_output_root(path: Path) -> Path:
    if path.is_symlink():
        fail("output root must not be a symlink")
    unresolved = path.expanduser().absolute()
    if is_inside_repository(unresolved):
        fail("factory dry-run output must be written outside the Git repository")
    if unresolved.exists():
        resolved = unresolved.resolve(strict=True)
        if not resolved.is_dir():
            fail("output root must be a directory")
    else:
        unresolved.mkdir(mode=0o700, parents=True)
        resolved = unresolved.resolve(strict=True)
        os.chmod(resolved, 0o700)
    status = resolved.stat()
    if status.st_uid != os.getuid() or stat.S_IMODE(status.st_mode) != 0o700:
        fail("output root must be owned by this user with mode 700")
    if is_inside_repository(resolved):
        fail("factory dry-run output must be written outside the Git repository")
    return resolved


def write_file_exclusive(path: Path, value: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    failed = True
    try:
        cursor = 0
        while cursor < len(value):
            written = os.write(descriptor, value[cursor:])
            if written <= 0:
                fail(f"short write while creating {path}")
            cursor += written
        os.fsync(descriptor)
        failed = False
    finally:
        try:
            os.close(descriptor)
        finally:
            if failed:
                path.unlink(missing_ok=True)
    os.chmod(path, mode)


def write_text_exclusive(path: Path, value: str, mode: int = 0o600) -> None:
    write_file_exclusive(path, value.encode("utf-8"), mode)


def locate_tool(name: str, explicit: Path | None = None) -> Path:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(explicit.expanduser())
    environment_name = f"RANGELINK_{name.upper()}"
    if os.environ.get(environment_name):
        candidates.append(Path(os.environ[environment_name]).expanduser())
    candidates.append(
        Path.home()
        / ".cache/rangelink-platformio/rangelink_production/penv/bin"
        / name
    )
    discovered = shutil.which(name)
    if discovered:
        candidates.append(Path(discovered))
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if resolved.is_file() and os.access(resolved, os.X_OK):
            return resolved
    fail(
        f"{name} executable not found; run firmware/scripts/build_production.sh "
        f"or pass --{name}"
    )


@contextmanager
def anonymous_binary_file(value: bytes = b"") -> Iterator[BinaryIO]:
    """Expose immutable captured bytes to a child only through an inherited FD."""

    with tempfile.TemporaryFile(mode="w+b") as stream:
        if value:
            stream.write(value)
            stream.flush()
        stream.seek(0)
        yield stream


def anonymous_fd_path(stream: BinaryIO) -> str:
    return f"/dev/fd/{stream.fileno()}"


def read_anonymous_file(stream: BinaryIO, maximum: int, label: str) -> bytes:
    stream.flush()
    stream.seek(0)
    value = stream.read(maximum + 1)
    if len(value) > maximum:
        fail(f"{label} exceeds {maximum} bytes")
    return value


def reset_anonymous_file(stream: BinaryIO) -> None:
    stream.seek(0)
    stream.truncate(0)
    stream.flush()


def run_espsecure(
    tool: Path,
    command: str,
    arguments: list[str],
    *,
    pass_fds: tuple[int, ...] = (),
) -> str:
    if command not in ESPSECURE_COMMANDS:
        fail(f"refusing non-read/transform espsecure command: {command}")
    completed = subprocess.run(
        [str(tool), command, *arguments],
        text=True,
        capture_output=True,
        check=False,
        stdin=subprocess.DEVNULL,
        pass_fds=pass_fds,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "no diagnostic"
        fail(f"espsecure {command} failed: {detail}")
    return completed.stdout


def extract_json_object(text: str) -> dict[str, Any]:
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        fail("eFuse summary did not contain JSON")
    try:
        value = json.loads(text[start : end + 1])
    except json.JSONDecodeError as error:
        fail(f"eFuse summary JSON is invalid: {error}")
    if not isinstance(value, dict):
        fail("eFuse summary must be a JSON object")
    return value


def read_efuse_summary(
    *,
    port: str | None,
    summary_file: Path | None,
    espefuse: Path | None,
) -> tuple[dict[str, Any], dict[str, object]]:
    if (port is None) == (summary_file is None):
        fail("choose exactly one of --port or --efuse-summary-file")
    if summary_file is not None:
        source = require_regular_file(summary_file, "eFuse summary file")
        try:
            summary = extract_json_object(source.read_text(encoding="utf-8"))
        except UnicodeError as error:
            fail(f"eFuse summary file is not UTF-8: {error}")
        source_record: dict[str, object] = {
            "kind": "operator-supplied-json",
            "path": str(source),
            "serialReadOnlyOperationPerformed": False,
        }
    else:
        assert port is not None
        if not port.startswith("/dev/") or "\x00" in port:
            fail("--port must be an explicit /dev/... serial path")
        tool = locate_tool("espefuse", espefuse)
        # This is the only hardware command allowed by the dry-run generator.
        # The fixed subcommand is read-only; no caller-controlled subcommand is accepted.
        completed = subprocess.run(
            [
                str(tool),
                "--chip",
                "esp32",
                "--port",
                port,
                ESPEFUSE_READ_COMMAND,
                "--format",
                "json",
            ],
            text=True,
            capture_output=True,
            check=False,
            stdin=subprocess.DEVNULL,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip() or "no diagnostic"
            fail(
                "read-only eFuse summary failed (close PlatformIO monitor first): "
                + detail
            )
        summary = extract_json_object(completed.stdout)
        source_record = {
            "kind": "live-espefuse-summary",
            "port": port,
            "tool": str(tool),
            "serialReadOnlyOperationPerformed": True,
        }
    return summary, source_record


def read_flash_identity(
    *,
    port: str | None,
    flash_size_mib: int | None,
    esptool: Path | None,
) -> dict[str, object]:
    if port is None:
        if flash_size_mib != 16:
            fail("offline eFuse snapshots require --flash-size-mib 16")
        return {
            "kind": "operator-supplied-offline-size",
            "sizeBytes": FLASH_SIZE,
            "serialReadOnlyOperationPerformed": False,
        }
    if flash_size_mib is not None:
        fail("--flash-size-mib is only valid with --efuse-summary-file")
    tool = locate_tool("esptool", esptool)
    # Fixed read-only command. --no-stub avoids loading executable helper code
    # into RAM and no caller-controlled esptool subcommand is accepted.
    completed = subprocess.run(
        [
            str(tool),
            "--chip",
            "esp32",
            "--port",
            port,
            "--no-stub",
            ESPTOOL_READ_COMMAND,
        ],
        text=True,
        capture_output=True,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "no diagnostic"
        fail("read-only flash-id failed: " + detail)
    size_match = re.search(r"Detected flash size:\s*(\d+)MB", completed.stdout)
    chip_match = re.search(r"Chip type:\s*([^\r\n]+)", completed.stdout)
    mac_match = re.search(
        r"MAC:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", completed.stdout
    )
    if size_match is None or chip_match is None or mac_match is None:
        fail("read-only flash-id output is incomplete")
    size_bytes = int(size_match.group(1)) * 1024 * 1024
    if size_bytes != FLASH_SIZE:
        fail(f"physical flash is {size_bytes} bytes; approved layout requires 16 MiB")
    return {
        "kind": "live-esptool-no-stub-flash-id",
        "port": port,
        "tool": str(tool),
        "chipType": chip_match.group(1).strip(),
        "mac": mac_match.group(1).upper(),
        "sizeBytes": size_bytes,
        "serialReadOnlyOperationPerformed": True,
    }


def _entry(summary: dict[str, Any], name: str) -> dict[str, Any]:
    value = summary.get(name)
    if not isinstance(value, dict):
        fail(f"eFuse summary is missing {name}")
    return value


def _integer_value(entry: dict[str, Any], name: str) -> int:
    value = entry.get("value")
    if type(value) is int:
        return value
    if isinstance(value, bool) or isinstance(value, float):
        fail(f"eFuse {name} integer value has a forbidden JSON numeric type")
    raw = entry.get("raw_value")
    if isinstance(raw, str):
        try:
            return int(raw, 0)
        except ValueError:
            pass
    fail(f"eFuse {name} does not contain an integer value")


def _boolean_value(entry: dict[str, Any], name: str) -> bool:
    value = entry.get("value")
    if isinstance(value, bool):
        return value
    raw = entry.get("raw_value")
    if raw in {"0x0", "0x00", 0}:
        return False
    if raw in {"0x1", "0x01", 1}:
        return True
    fail(f"eFuse {name} does not contain a boolean value")


def _block_is_zero(entry: dict[str, Any], name: str) -> bool:
    raw = entry.get("raw_value")
    if not isinstance(raw, str) or not raw.startswith("0x"):
        fail(f"eFuse {name} raw value is unavailable")
    try:
        return int(raw, 16) == 0
    except ValueError:
        fail(f"eFuse {name} raw value is invalid")


def validate_pristine_esp32_efuses(summary: dict[str, Any]) -> dict[str, object]:
    for name in EFUSE_FIELDS:
        _entry(summary, name)

    revision = _integer_value(_entry(summary, "WAFER_VERSION_MAJOR"), "WAFER_VERSION_MAJOR")
    if revision < 3:
        fail("Secure Boot v2 requires an ESP32 ECO3/revision 3 or newer")
    coding = str(_entry(summary, "CODING_SCHEME").get("value", ""))
    if not coding.upper().startswith("NONE"):
        fail("Secure Boot v2 factory flow requires CODING_SCHEME=None")

    boolean_zero = ("ABS_DONE_0", "ABS_DONE_1", "UART_DOWNLOAD_DIS")
    for name in boolean_zero:
        entry = _entry(summary, name)
        if _boolean_value(entry, name):
            fail(f"eFuse {name} is already set; this dry-run only accepts a pristine board")
        if entry.get("writeable") is not True:
            fail(f"eFuse {name} is not writable")

    # A module vendor may already disable individual debug/download features.
    # Those one-way hardening bits are compatible and must be reported as
    # already satisfied instead of treated as a conflict.
    for name in (
        "DISABLE_DL_ENCRYPT",
        "DISABLE_DL_DECRYPT",
        "DISABLE_DL_CACHE",
        "JTAG_DISABLE",
        "CONSOLE_DEBUG_DISABLE",
    ):
        entry = _entry(summary, name)
        current = _boolean_value(entry, name)
        if not current and entry.get("writeable") is not True:
            fail(f"eFuse {name} is false but not writable")

    dis_cache = _entry(summary, "DIS_CACHE")
    if _boolean_value(dis_cache, "DIS_CACHE"):
        fail("eFuse DIS_CACHE unexpectedly disables the cache")
    if dis_cache.get("writeable") is not True:
        fail("eFuse DIS_CACHE security configuration group is not writable")

    for name in (
        "FLASH_CRYPT_CNT",
        "FLASH_CRYPT_CONFIG",
        "RD_DIS",
        "SECURE_VERSION",
        "WR_DIS",
    ):
        entry = _entry(summary, name)
        if _integer_value(entry, name) != 0:
            fail(f"eFuse {name} is not at its pristine zero value")
        if entry.get("writeable") is not True:
            fail(f"eFuse {name} is not writable")

    for name in ("BLOCK1", "BLOCK2"):
        entry = _entry(summary, name)
        if not _block_is_zero(entry, name):
            fail(f"eFuse {name} is not empty")
        if entry.get("readable") is not True or entry.get("writeable") is not True:
            fail(f"eFuse {name} is not readable and writable")

    mac_text = str(_entry(summary, "MAC").get("value", ""))
    match = re.search(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", mac_text)
    if match is None or match.group(0) == "00:00:00:00:00:00":
        fail("eFuse MAC address is missing or invalid")
    mac = match.group(0).upper()

    normalized: dict[str, object] = {
        "mac": mac,
        "chipRevisionMajor": revision,
        "codingScheme": coding,
        "fields": {},
    }
    fields = normalized["fields"]
    assert isinstance(fields, dict)
    for name in EFUSE_FIELDS:
        entry = _entry(summary, name)
        if name in {"BLOCK1", "BLOCK2"}:
            public_value: object = {"empty": _block_is_zero(entry, name)}
        elif name == "MAC":
            public_value = mac
        else:
            public_value = entry.get("value")
        fields[name] = {
            "value": public_value,
            "readable": entry.get("readable") is True,
            "writeable": entry.get("writeable") is True,
        }
    normalized["snapshotSha256"] = canonical_json_sha256(normalized)
    return normalized


def validate_normalized_efuse_snapshot(snapshot: object) -> dict[str, object]:
    if not isinstance(snapshot, dict):
        fail("normalized eFuse snapshot must be an object")
    if set(snapshot) != {
        "chipRevisionMajor",
        "codingScheme",
        "fields",
        "mac",
        "snapshotSha256",
    }:
        fail("normalized eFuse snapshot key allowlist mismatch")
    snapshot_copy = dict(snapshot)
    expected_hash = snapshot_copy.pop("snapshotSha256", None)
    if not isinstance(expected_hash, str) or not re.fullmatch(
        r"[0-9a-f]{64}", expected_hash
    ):
        fail("normalized eFuse snapshot hash is invalid")
    if canonical_json_sha256(snapshot_copy) != expected_hash:
        fail("normalized eFuse snapshot hash mismatch")
    if not isinstance(snapshot.get("mac"), str) or not re.fullmatch(
        r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}", str(snapshot.get("mac"))
    ):
        fail("normalized eFuse MAC is invalid")
    revision = snapshot.get("chipRevisionMajor")
    if type(revision) is not int or revision < 3:
        fail("normalized eFuse chip revision is invalid")
    coding = snapshot.get("codingScheme")
    if not isinstance(coding, str) or not coding.upper().startswith("NONE"):
        fail("normalized eFuse coding scheme is invalid")
    fields = snapshot.get("fields")
    if not isinstance(fields, dict) or set(fields) != set(EFUSE_FIELDS):
        fail("normalized eFuse field set is incomplete")
    for name, value in fields.items():
        if not isinstance(value, dict) or set(value) != {
            "readable",
            "value",
            "writeable",
        }:
            fail(f"normalized eFuse field is invalid: {name}")
        if not isinstance(value.get("readable"), bool) or not isinstance(
            value.get("writeable"), bool
        ):
            fail(f"normalized eFuse permissions are invalid: {name}")
    if fields["MAC"].get("value") != snapshot["mac"]:
        fail("normalized eFuse MAC fields disagree")
    if fields["WAFER_VERSION_MAJOR"].get("value") != revision:
        fail("normalized eFuse revision fields disagree")
    for name in ("BLOCK1", "BLOCK2"):
        block = fields[name].get("value")
        if block != {"empty": True}:
            fail(f"normalized eFuse {name} is not pristine")
        if fields[name].get("readable") is not True or fields[name].get(
            "writeable"
        ) is not True:
            fail(f"normalized eFuse {name} is not readable/writable")
    for name in ("ABS_DONE_0", "ABS_DONE_1", "UART_DOWNLOAD_DIS"):
        if fields[name].get("value") is not False or fields[name].get(
            "writeable"
        ) is not True:
            fail(f"normalized eFuse {name} is not pristine/writable")
    for name in (
        "DISABLE_DL_ENCRYPT",
        "DISABLE_DL_DECRYPT",
        "DISABLE_DL_CACHE",
        "JTAG_DISABLE",
        "CONSOLE_DEBUG_DISABLE",
    ):
        if not isinstance(fields[name].get("value"), bool):
            fail(f"normalized eFuse {name} is not boolean")
        if fields[name].get("value") is False and fields[name].get(
            "writeable"
        ) is not True:
            fail(f"normalized eFuse {name} is false but not writable")
    if fields["DIS_CACHE"].get("value") is not False or fields[
        "DIS_CACHE"
    ].get("writeable") is not True:
        fail("normalized eFuse DIS_CACHE is not false/writable")
    for name in (
        "FLASH_CRYPT_CNT",
        "FLASH_CRYPT_CONFIG",
        "RD_DIS",
        "SECURE_VERSION",
        "WR_DIS",
    ):
        if (
            type(fields[name].get("value")) is not int
            or fields[name].get("value") != 0
            or fields[name].get("writeable") is not True
        ):
            fail(f"normalized eFuse {name} is not zero/writable")
    return snapshot


def planned_efuse_changes(
    snapshot: dict[str, object],
    flash_encryption_key_sha256: str,
    secure_boot_digest_hex: str,
    release_secure_version: int,
) -> list[dict[str, object]]:
    fields = snapshot.get("fields")
    if not isinstance(fields, dict):
        fail("normalized eFuse snapshot fields are missing")
    if (
        not isinstance(release_secure_version, int)
        or isinstance(release_secure_version, bool)
        or release_secure_version < 1
        or release_secure_version > 32
    ):
        fail("release secure version must be a plain integer in ESP32 range 1..32")
    secure_version_field = fields.get("SECURE_VERSION")
    if (
        not isinstance(secure_version_field, dict)
        or type(secure_version_field.get("value")) is not int
        or secure_version_field.get("value") != 0
        or secure_version_field.get("readable") is not True
        or secure_version_field.get("writeable") is not True
    ):
        fail("factory input SECURE_VERSION must be readable, writable, and zero")

    def planned_bit(
        order: int,
        phase: str,
        field: str,
        *,
        condition: str | None = None,
    ) -> dict[str, object]:
        metadata = fields.get(field)
        if not isinstance(metadata, dict) or not isinstance(
            metadata.get("value"), bool
        ):
            fail(f"normalized eFuse bit is missing: {field}")
        current = bool(metadata["value"])
        result: dict[str, object] = {
            "order": order,
            "phase": phase,
            "field": field,
            "operation": "already-satisfied" if current else "burn-bit",
            "current": current,
            "planned": True,
            "changeRequired": not current,
            "irreversible": True,
        }
        if condition is not None:
            result["condition"] = condition
        return result

    uart_final = planned_bit(
        90,
        "final-uart-lockdown-atomic-batch",
        "UART_DOWNLOAD_DIS",
        condition=(
            "single audited eFuse batch with WR_DIS bit2, after UART-open "
            "unshippable acceptance; immediately read back all eFuses and "
            "quarantine on any mismatch"
        ),
    )
    uart_final.update(
        {
            "atomicBatchId": "final-uart-and-shared-write-protect-v1",
            "operation": "burn-final-atomic-batch",
        }
    )

    return [
        {
            "order": 10,
            "phase": "flash-encryption-key",
            "field": "BLOCK1",
            "operation": "burn-key:flash_encryption",
            "current": "empty/readable/writable",
            "planned": "per-device AES key; read- and write-protected",
            "keySha256": flash_encryption_key_sha256,
            "changeRequired": True,
            "irreversible": True,
        },
        {
            "order": 20,
            "phase": "flash-encryption-release",
            "field": "FLASH_CRYPT_CNT",
            "operation": "burn-value",
            "current": 0,
            "planned": 0x7F,
            "changeRequired": True,
            "irreversible": True,
        },
        {
            "order": 21,
            "phase": "flash-encryption-release",
            "field": "FLASH_CRYPT_CONFIG",
            "operation": "burn-value",
            "current": 0,
            "planned": FLASH_CRYPT_CONFIG,
            "changeRequired": True,
            "irreversible": True,
        },
        *[
            planned_bit(order, "flash-encryption-hardening", field)
            for order, field in (
                (30, "DISABLE_DL_ENCRYPT"),
                (31, "DISABLE_DL_DECRYPT"),
                (32, "DISABLE_DL_CACHE"),
                (33, "JTAG_DISABLE"),
            )
        ],
        {
            "order": 40,
            "phase": "secure-boot-v2-key",
            "field": "BLOCK2",
            "operation": "burn-key:secure_boot_v2",
            "current": "empty/readable/writable",
            "planned": "RSA-3072 public-key digest; readable/write-protected",
            "digestHex": secure_boot_digest_hex,
            "changeRequired": True,
            "irreversible": True,
        },
        {
            "order": 45,
            "phase": "approved-anti-rollback-floor-preburn",
            "field": "SECURE_VERSION",
            "operation": "burn-popcount-floor",
            "current": {"rawValue": 0, "effectiveVersion": 0},
            "planned": {
                "rawValue": (1 << release_secure_version) - 1,
                "effectiveVersion": release_secure_version,
            },
            "condition": (
                "separately approved irreversible preburn; read back exact floor "
                "before any second-stage boot or runtime confirmation"
            ),
            "changeRequired": True,
            "irreversible": True,
        },
        planned_bit(50, "secure-boot-v2-enable", "ABS_DONE_1"),
        planned_bit(51, "secure-boot-v2-hardening", "CONSOLE_DEBUG_DISABLE"),
        {
            "order": 60,
            "phase": "efuse-write-protection",
            "field": "RD_DIS",
            "operation": "write-protect-field",
            "current": "writeable",
            "planned": "write-protected after Flash Encryption key read protection",
            "changeRequired": True,
            "irreversible": True,
        },
        {
            "order": 61,
            "phase": "efuse-write-protection",
            "field": "DIS_CACHE",
            "operation": "write-protect-field",
            "current": "writeable",
            "planned": "write-protected security configuration group",
            "changeRequired": True,
            "irreversible": True,
        },
        {
            "order": 70,
            "phase": "security-field-write-protection-before-uart",
            "field": "WR_DIS",
            "operation": "burn-required-mask",
            "current": 0,
            "planned": {
                "requiredMask": FACTORY_WR_DIS_PREFINAL_MASK,
                "forbiddenMask": FACTORY_WR_DIS_FORBIDDEN_MASK,
                "protectedFields": [
                    "RD_DIS",
                    "DIS_CACHE",
                    "BLOCK1",
                    "BLOCK2",
                    "FLASH_CRYPT_CONFIG",
                    "ABS_DONE_0",
                    "ABS_DONE_1",
                    "JTAG_DISABLE",
                    "CONSOLE_DEBUG_DISABLE",
                    "DISABLE_DL_ENCRYPT",
                    "DISABLE_DL_DECRYPT",
                    "DISABLE_DL_CACHE",
                ],
            },
            "condition": (
                "complete before UART-open second-stage acceptance; bit2 remains "
                "clear until the final atomic UART batch and bit9 remains clear "
                "for future approved SECURE_VERSION increments"
            ),
            "changeRequired": True,
            "irreversible": True,
        },
        uart_final,
        {
            "order": 90,
            "phase": "final-uart-lockdown-atomic-batch",
            "field": "WR_DIS.bit2",
            "operation": "burn-final-atomic-batch",
            "atomicBatchId": "final-uart-and-shared-write-protect-v1",
            "current": False,
            "planned": True,
            "requiredFinalMask": FACTORY_WR_DIS_FINAL_MASK,
            "forbiddenMask": FACTORY_WR_DIS_FORBIDDEN_MASK,
            "protects": ["FLASH_CRYPT_CNT", "UART_DOWNLOAD_DIS"],
            "condition": (
                "commit in the same eFuse batch as UART_DOWNLOAD_DIS; immediate "
                "all-eFuse readback is mandatory and failure quarantines the unit"
            ),
            "changeRequired": True,
            "irreversible": True,
        },
    ]


def _parse_int(value: str) -> int:
    return int(value.strip(), 0)


def parse_partition_table() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    with PARTITION_TABLE.open("r", encoding="utf-8", newline="") as stream:
        for raw in csv.reader(stream):
            if not raw or raw[0].strip().startswith("#"):
                continue
            if len(raw) < 5:
                fail("production partition table contains an incomplete row")
            name, partition_type, subtype, offset, size = (
                cell.strip() for cell in raw[:5]
            )
            flags = [flag.strip() for flag in raw[5:] if flag.strip()]
            rows.append(
                {
                    "name": name,
                    "type": partition_type,
                    "subtype": subtype,
                    "offset": _parse_int(offset),
                    "size": _parse_int(size),
                    "flags": flags,
                }
            )
    expected = {
        "nvs": (0x11000, 0x6000),
        "nvs_keys": (NVS_KEYS_OFFSET, 0x1000),
        "otadata": (BOOT_APP0_OFFSET, 0x2000),
        "phy_init": (0x1A000, 0x1000),
        "coredump": (0x1B000, 0x10000),
        "ota_0": (APPLICATION_OFFSET, 0x400000),
        "ota_1": (0x430000, 0x400000),
        "rangelink": (PROTECTED_NVS_OFFSET, 0x40000),
    }
    actual = {str(row["name"]): (row["offset"], row["size"]) for row in rows}
    if actual != expected:
        fail("production partition table no longer matches the approved 16 MiB layout")
    return rows


def complete_flash_layout() -> list[dict[str, object]]:
    entries: list[dict[str, object]] = [
        {
            "name": "reserved-before-bootloader",
            "type": "reserved",
            "subtype": "gap",
            "offset": 0,
            "size": BOOTLOADER_OFFSET,
            "flags": [],
            "initialAction": "leave-erased",
            "flashEncrypted": False,
        },
        {
            "name": "bootloader",
            "type": "bootloader",
            "subtype": "secure-boot-v2",
            "offset": BOOTLOADER_OFFSET,
            "size": PARTITION_TABLE_OFFSET - BOOTLOADER_OFFSET,
            "flags": [],
            "initialAction": "write",
            "flashEncrypted": True,
        },
        {
            "name": "partition-table",
            "type": "partition-table",
            "subtype": "esp-idf",
            "offset": PARTITION_TABLE_OFFSET,
            "size": 0x1000,
            "flags": [],
            "initialAction": "write",
            "flashEncrypted": True,
        },
    ]
    actions = {
        "nvs": "leave-erased",
        "nvs_keys": "write",
        "otadata": "write",
        "phy_init": "leave-erased",
        "coredump": "leave-erased",
        "ota_0": "write",
        "ota_1": "leave-erased",
        "rangelink": "write",
    }
    for row in parse_partition_table():
        row = dict(row)
        name = str(row["name"])
        row["initialAction"] = actions[name]
        row["flashEncrypted"] = (
            row["type"] == "app" or "encrypted" in row["flags"]
        )
        row["nvsEncrypted"] = name == "rangelink"
        entries.append(row)
    tail = PROTECTED_NVS_OFFSET + 0x40000
    entries.append(
        {
            "name": "unallocated-tail",
            "type": "reserved",
            "subtype": "gap",
            "offset": tail,
            "size": FLASH_SIZE - tail,
            "flags": [],
            "initialAction": "leave-erased",
            "flashEncrypted": False,
        }
    )
    entries.sort(key=lambda item: int(item["offset"]))
    completed: list[dict[str, object]] = []
    cursor = 0
    for entry in entries:
        offset = int(entry["offset"])
        size = int(entry["size"])
        if offset < cursor or size <= 0:
            fail("complete flash layout has an overlap or empty region")
        if offset > cursor:
            completed.append(
                {
                    "name": f"reserved-gap-0x{cursor:06x}",
                    "type": "reserved",
                    "subtype": "gap",
                    "offset": cursor,
                    "size": offset - cursor,
                    "flags": [],
                    "initialAction": "leave-erased",
                    "flashEncrypted": False,
                    "endExclusive": offset,
                }
            )
        entry["endExclusive"] = offset + size
        completed.append(entry)
        cursor = offset + size
    if cursor != FLASH_SIZE:
        fail("complete flash layout does not cover exactly 16 MiB")
    return completed


def reject_reused_binding(
    output_root: Path,
    *,
    board_id: str,
    mac: str,
    flash_key_sha256: str,
) -> None:
    for plan_path in output_root.rglob("factory-dry-run.json"):
        if plan_path.is_symlink() or not plan_path.is_file():
            fail("existing dry-run tree contains an unsafe plan path")
        try:
            if plan_path.stat().st_size > 2 * 1024 * 1024:
                fail("existing factory dry-run manifest is unexpectedly large")
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            existing_board = str(plan["board"]["boardId"])
            existing_mac = str(plan["board"]["mac"])
            existing_key = str(plan["keys"]["flashEncryptionKeySha256"])
        except (KeyError, TypeError, json.JSONDecodeError, UnicodeError) as error:
            fail(f"existing factory dry-run manifest is invalid: {plan_path}: {error}")
        if existing_key == flash_key_sha256 and existing_board != board_id:
            fail("per-device Flash Encryption key was already used for another board")
        if existing_mac == mac and existing_board != board_id:
            fail("physical MAC was already bound to a different boardId")
        if existing_board == board_id and existing_mac != mac:
            fail("boardId was already bound to a different physical MAC")
