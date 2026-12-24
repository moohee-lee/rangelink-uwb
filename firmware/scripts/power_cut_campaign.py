#!/usr/bin/env python3
"""Fail-closed hardware power-cut campaign coordinator and verifier.

The physical adapter is deliberately outside this repository.  It receives one
canonical JSON request on stdin and must return one canonical JSON result on
stdout.  It is always executed as an argv vector with ``shell=False``.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable


MANIFEST_SCHEMA_V1 = "rangelink.power-cut-campaign.manifest.v1"
ADAPTER_CONFIG_SCHEMA_V1 = "rangelink.power-cut-adapter.config.v1"
ADAPTER_REQUEST_SCHEMA_V1 = "rangelink.power-cut-adapter.request.v1"
ADAPTER_RESULT_SCHEMA_V1 = "rangelink.power-cut-adapter.result.v1"
RECORD_SCHEMA_V1 = "rangelink.power-cut-campaign.record.v1"
SUMMARY_SCHEMA_V1 = "rangelink.power-cut-campaign.summary.v1"
MANIFEST_SCHEMA_V2 = "rangelink.power-cut-campaign.manifest.v2"
ADAPTER_CONFIG_SCHEMA_V2 = "rangelink.power-cut-adapter.config.v2"
ADAPTER_REQUEST_SCHEMA_V2 = "rangelink.power-cut-adapter.request.v2"
ADAPTER_RESULT_SCHEMA_V2 = "rangelink.power-cut-adapter.result.v2"
RECORD_SCHEMA_V2 = "rangelink.power-cut-campaign.record.v2"
SUMMARY_SCHEMA_V2 = "rangelink.power-cut-campaign.summary.v2"
QUALIFICATION_MATRIX_SCHEMA_V2 = "rangelink.phase2-power-cut-matrix.v2"
ROLE_PAIR_RECEIPT_SCHEMA_V1 = "rangelink.production-role-pair.receipt.v1"
RANGELINK_PRODUCT_ID_HEX = "524c320045535033325752564457334b"
ROLE_READABLE_SCHEMA_MASKS_V2 = {1: 0x18, 2: 0x38}
# Unversioned aliases intentionally point at the default production-facing v2
# protocol. Legacy code below always names its explicit v1 constants.
MANIFEST_SCHEMA = MANIFEST_SCHEMA_V2
ADAPTER_CONFIG_SCHEMA = ADAPTER_CONFIG_SCHEMA_V2
ADAPTER_REQUEST_SCHEMA = ADAPTER_REQUEST_SCHEMA_V2
ADAPTER_RESULT_SCHEMA = ADAPTER_RESULT_SCHEMA_V2
RECORD_SCHEMA = RECORD_SCHEMA_V2
SUMMARY_SCHEMA = SUMMARY_SCHEMA_V2
MINIMUM_REPETITIONS = 100
PRODUCTION_TUPLE_COUNT = 101
PRODUCTION_CASE_COUNT = PRODUCTION_TUPLE_COUNT * MINIMUM_REPETITIONS
MAX_ADAPTER_OUTPUT_BYTES = 65_536
ZERO_DIGEST = "0" * 64
BOUNDARY_ID_RE = re.compile(r"^[a-z0-9]+(?:[.-][a-z0-9]+)*$")
ADAPTER_ID_RE = re.compile(r"^[a-z][a-z0-9.-]{2,63}$")
ADAPTER_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.-]+)?$")
FORBIDDEN_LAUNCHERS = {
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "env",
    "java", "osascript", "pwsh", "powershell",
}
INTERPRETER_RE = re.compile(r"^(?:python(?:[0-9]+(?:\.[0-9]+)*)?|perl|ruby|node|nodejs|php|lua)$")

# These are the minimum Phase-2 target boundaries.  A product may add more
# boundaries, but it may not omit or rename these without a schema revision.
REQUIRED_BOUNDARIES: tuple[tuple[str, str], ...] = (
    ("storage.persistent.before-inactive-write", "storage"),
    ("storage.persistent.after-inactive-write-before-commit", "storage"),
    ("storage.persistent.after-commit-before-readback", "storage"),
    ("storage.persistent.commit-succeeded-api-failed", "storage"),
    ("ota.before-image-verification", "ota"),
    ("ota.after-image-verification-before-journal", "ota"),
    ("ota.after-image-verified-before-boot-selection", "ota"),
    ("ota.after-boot-selection-before-reboot", "ota"),
    ("ota.first-boot-before-running-pending", "ota"),
    ("ota.after-running-pending-before-health", "ota"),
    ("ota.after-health-before-mark-valid", "ota"),
    ("ota.after-mark-valid-before-confirmed", "ota"),
    ("ota.rollback-before-journal-reset", "ota"),
    ("ota.rollback-after-journal-reset", "ota"),
)


WRITER_BINDINGS_V2: tuple[tuple[int, str, str, str], ...] = (
    (1, "legacy-root", "commit-generation", "compatibility-storage"),
    (1, "ota-journal", "commit-phase", "phase2-ota"),
    (1, "v5-capsule", "commit-shadow", "v5-migration"),
    (1, "migration-authority", "commit-root", "v5-migration"),
    (1, "migration-authority-commit", "commit-transaction-journal", "v5-migration"),
    (1, "migration-lifecycle", "forbid-legacy", "v5-migration"),
    (1, "legacy-ota-bridge", "stage-legacy-ota", "v5-migration"),
    (1, "migration-operational-intent", "stage-operational", "v5-migration"),
    (1, "role1-compatibility-checkpoint", "save-or-consume", "rescue-validation"),
    (2, "ota-journal", "commit-phase", "phase2-ota"),
    (2, "migration-authority", "commit-root", "v5-migration"),
    (2, "migration-authority-commit", "commit-transaction-journal", "v5-migration"),
)

WRITER_CUTPOINTS_V2: tuple[tuple[str, str, bool, tuple[str, ...], tuple[str, ...]], ...] = (
    ("before-set-blob", "power-loss", True, ("complete-old",), ("complete-old",)),
    (
        "after-set-before-nvs-commit",
        "power-loss",
        True,
        ("complete-old", "complete-new"),
        ("complete-old", "complete-new"),
    ),
    (
        "after-nvs-commit-before-full-readback",
        "power-loss",
        True,
        ("complete-new",),
        ("complete-new",),
    ),
    (
        "after-full-readback-before-owner-promotion",
        "power-loss",
        True,
        ("complete-new",),
        ("complete-new",),
    ),
    (
        "commit-succeeded-api-failed",
        "ambiguous-commit-result",
        False,
        ("complete-new",),
        ("complete-new",),
    ),
)

WORKFLOW_CUTPOINTS_V2: tuple[str, ...] = (
    "shadow.after-capsule-before-authority-shadow-written",
    "shadow.after-authority-shadow-written-before-capsule-validation",
    "shadow.after-capsule-validation-before-authority-shadow-validated",
    "rescue.after-partition-readback-before-checkpoint-save",
    "rescue.after-checkpoint-before-journal-image-verified",
    "rescue.after-terminal-before-authority-rescue-verified",
    "rescue.after-authority-before-checkpoint-consume",
    "cutover.after-intent-replication-before-first-authority-arm",
    "cutover.after-first-arm-before-authority-peer-replication",
    "cutover.after-peer-replication-before-lifecycle-forbid",
    "cutover.after-lifecycle-first-peer-before-second-peer",
)

OTA_CUTPOINTS_V2: tuple[str, ...] = (
    "before-target-erase",
    "after-erase-before-first-chunk",
    "after-first-chunk",
    "after-midpoint-chunk",
    "after-final-chunk-before-full-verify",
    "after-full-verify-before-image-verified-journal",
    "after-image-verified-journal-before-boot-select",
    "after-boot-select-before-boot-selected-journal",
    "after-boot-selected-before-reboot",
    "first-role2-boot-before-running-pending",
    "after-running-pending-before-local-health",
    "after-health-before-mark-valid",
    "after-mark-valid-before-terminal-journal",
    "after-terminal-before-source-return-select",
    "after-source-return-select-before-reboot",
    "first-role1-return-before-rescue-parked",
    "rollback-before-journal-reset",
    "rollback-after-journal-reset",
)

# Role-2 RescueToOperational streaming acquired a durable write-intent seam
# after the original OTA census was drafted. These cutpoints make the handle
# reservation, inactive-otadata invalidation, every target write, and the
# full-readback-to-ImageVerified boundary explicit. The two pre-intent cuts
# must recover to the old rescue terminal; once TargetWriteIntent is durable,
# recovery requires fresh authentication and exact offset-zero retry to the
# new operational terminal.
ROLE2_TARGET_WRITE_CUTPOINTS_V2: tuple[
    tuple[str, tuple[str, ...], tuple[str, ...]], ...
] = (
    (
        "operational-return.before-handle-resume-no-durable-intent",
        ("complete-old",),
        ("complete-old",),
    ),
    (
        "operational-return.after-handle-resume-before-target-write-intent",
        ("complete-old",),
        ("complete-old",),
    ),
    (
        "operational-return.after-target-write-intent-before-inactive-otadata-invalidate",
        ("complete-new",),
        ("complete-new",),
    ),
    (
        "operational-return.after-inactive-otadata-invalidate-before-target-erase",
        ("complete-new",),
        ("complete-new",),
    ),
    (
        "operational-return.after-each-target-write-before-next-write",
        ("complete-new",),
        ("complete-new",),
    ),
    (
        "operational-return.after-full-target-readback-before-image-verified",
        ("complete-new",),
        ("complete-new",),
    ),
)

# Role-1 compatibility -> rescue validation uses a distinct durable phase and
# recovery authority from Role-2 rescue -> operational. The pre-intent handle
# is volatile and leaves the old terminal intact. Once phase 12 is durable,
# every reboot must stay in authenticated rescue-validation write recovery,
# invalidate the inactive target, rewrite from offset zero, and complete only
# after a fresh full readback. It may never borrow Role-2 permits or receipts.
ROLE1_RESCUE_VALIDATION_TARGET_WRITE_CUTPOINTS_V2: tuple[
    tuple[str, tuple[str, ...], tuple[str, ...]], ...
] = (
    (
        "role1-rv-handle-reserved-before-intent",
        ("complete-old",),
        ("complete-old",),
    ),
    (
        "role1-rv-intent-before-invalidate",
        ("complete-new",),
        ("complete-new",),
    ),
    (
        "role1-rv-invalidated-before-first-write",
        ("complete-new",),
        ("complete-new",),
    ),
    (
        "role1-rv-offset0-write-progress",
        ("complete-new",),
        ("complete-new",),
    ),
    (
        "role1-rv-full-write-before-readback",
        ("complete-new",),
        ("complete-new",),
    ),
    (
        "role1-rv-readback-before-image-verified",
        ("complete-new",),
        ("complete-new",),
    ),
)

# The v2 qualification matrix above is an immutable, already SHA-bound
# contract.  Role-1 cutover/parking acquired a stricter write-ahead protocol
# after that contract was issued, so its new physical campaign is versioned
# independently instead of silently reinterpreting any v2 OTA tuple.  Each
# entry is:
#   id, fault mode, interrupted, recovery policy, request-media policy,
#   authority phase, both authority peers armed, lifecycle, OTA phase,
#   physical selection state, final boot role.
CUTOVER_WRITE_AHEAD_SCHEMA_V1 = (
    "rangelink.role1-cutover-power-cut-matrix.v1"
)
CUTOVER_REBOOT_OBSERVATION_SCHEMA_V1 = (
    "rangelink.role1-cutover-reboot-observation.v1"
)
CUTOVER_EVIDENCE_FRAME_SCHEMA_V1 = (
    "rangelink.role1-cutover-evidence-frame.v1"
)
CUTOVER_WRITE_AHEAD_CUTPOINTS_V1: tuple[
    tuple[str, str, bool, str, str, str, bool, str, str, str, int], ...
] = (
    (
        "request.after-boundary-latch-before-slot-stage",
        "power-loss", True, "safe-pre-latch", "empty",
        "rescue-verified", False, "legacy-permitted", "none",
        "not-attempted", 1,
    ),
    (
        "request.after-slot-stage-before-nvs-commit",
        "power-loss", True, "safe-or-recovered", "empty-or-fresh-reopened",
        "rescue-verified", False, "legacy-permitted", "none",
        "not-attempted", 1,
    ),
    (
        "request.after-nvs-commit-before-full-readback",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "rescue-verified", False, "legacy-permitted", "none",
        "not-attempted", 1,
    ),
    (
        "request.after-full-readback-before-fresh-reopen",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "rescue-verified", False, "legacy-permitted", "none",
        "not-attempted", 1,
    ),
    (
        "request.after-fresh-reopen-before-result-ack",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "rescue-verified", False, "legacy-permitted", "none",
        "not-attempted", 1,
    ),
    (
        "request.after-result-ack-before-intent-replication",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "rescue-verified", False, "legacy-permitted", "none",
        "not-attempted", 1,
    ),
    (
        "authority.after-intent-replication-before-first-cutover-arm",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "rescue-verified", False, "legacy-permitted", "none",
        "not-attempted", 1,
    ),
    (
        "authority.after-first-cutover-arm-before-peer-replication",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "cutover-armed", False, "legacy-permitted", "none",
        "not-attempted", 1,
    ),
    (
        "authority.after-cutover-armed-peer-before-legacy-forbid",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "cutover-armed", True, "legacy-permitted", "none",
        "not-attempted", 1,
    ),
    (
        "lifecycle.after-first-legacy-forbidden-peer-before-second-peer",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "cutover-armed", True, "legacy-forbidden", "none",
        "not-attempted", 1,
    ),
    (
        "lifecycle.after-legacy-forbidden-before-parking-image-verified",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "cutover-armed", True, "legacy-forbidden", "none",
        "not-attempted", 1,
    ),
    (
        "parking.after-image-verified-before-boot-selected-journal",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "cutover-armed", True, "legacy-forbidden", "image-verified",
        "not-attempted", 1,
    ),
    (
        "parking.after-boot-selected-journal-before-physical-selection",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "cutover-armed", True, "legacy-forbidden", "boot-selected",
        "not-attempted", 1,
    ),
    (
        "selection.ambiguous-return-before-exact-readback",
        "ambiguous-selection-result", False, "request-recovered",
        "fresh-reopened", "cutover-armed", True, "legacy-forbidden",
        "boot-selected", "ambiguous-readback-new", 1,
    ),
    (
        "selection.after-exact-readback-before-safe-restart",
        "power-loss", True, "request-recovered", "fresh-reopened",
        "cutover-armed", True, "legacy-forbidden", "boot-selected",
        "selected-new", 1,
    ),
    (
        "restart.after-safe-restart-before-rescue-boot",
        "power-loss", True, "rescue-target-booted", "fresh-reopened",
        "cutover-armed", True, "legacy-forbidden", "boot-selected",
        "selected-new", 2,
    ),
    (
        "restart.first-rescue-boot-after-exact-new-target",
        "power-loss", True, "rescue-target-booted", "fresh-reopened",
        "cutover-armed", True, "legacy-forbidden", "boot-selected",
        "selected-new", 2,
    ),
)


class ContractError(RuntimeError):
    """A contract or evidence validation failure safe to show to operators."""


def _canonical_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _digest_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _object_digest(value: Any) -> str:
    return _digest_bytes(_canonical_bytes(value))


def _qualification_tuples_v2() -> list[dict[str, Any]]:
    """Return the immutable, ordered Phase-2 qualification matrix."""
    tuples: list[dict[str, Any]] = []
    for role, store_id, operation_id, transaction_kind in WRITER_BINDINGS_V2:
        role_token = f"role{role}"
        for cutpoint_id, fault_mode, interrupted, allowed, required in WRITER_CUTPOINTS_V2:
            tuples.append(
                {
                    "tupleId": f"writer.{role_token}.{store_id}.{cutpoint_id}",
                    "domain": "persistent-writer",
                    "executorRole": role,
                    "transactionKind": transaction_kind,
                    "storeId": store_id,
                    "operationId": operation_id,
                    "transitionId": f"{store_id}.{operation_id}",
                    "cutpointId": cutpoint_id,
                    "faultMode": fault_mode,
                    "powerInterrupted": interrupted,
                    "allowedTerminalStates": list(allowed),
                    "requiredObservedTerminalStates": list(required),
                }
            )
    for transition in WORKFLOW_CUTPOINTS_V2:
        cutpoint_id = transition.split(".", 1)[1]
        tuples.append(
            {
                "tupleId": f"workflow.{transition}",
                "domain": "workflow",
                "executorRole": 1,
                "transactionKind": "migration-workflow",
                "storeId": "cross-store",
                "operationId": transition,
                "transitionId": transition,
                "cutpointId": cutpoint_id,
                "faultMode": "power-loss",
                "powerInterrupted": True,
                "allowedTerminalStates": ["complete-old", "complete-new"],
                "requiredObservedTerminalStates": ["complete-old", "complete-new"],
            }
        )
    for cutpoint_id in OTA_CUTPOINTS_V2:
        tuples.append(
            {
                "tupleId": f"ota.role1-role2.{cutpoint_id}",
                "domain": "ota-role-transition",
                "executorRole": 1,
                "transactionKind": "rescue-validation",
                "storeId": "ota-partition-journal",
                "operationId": "role1-role2-role1",
                "transitionId": "role1-role2-role1",
                "cutpointId": cutpoint_id,
                "faultMode": "power-loss",
                "powerInterrupted": True,
                "allowedTerminalStates": ["complete-old", "complete-new"],
                "requiredObservedTerminalStates": ["complete-old", "complete-new"],
            }
        )
    for (
        cutpoint_id,
        allowed,
        required,
    ) in ROLE1_RESCUE_VALIDATION_TARGET_WRITE_CUTPOINTS_V2:
        tuples.append(
            {
                "tupleId": f"ota.role1-rescue-validation.{cutpoint_id}",
                "domain": "ota-role-transition",
                "executorRole": 1,
                "transactionKind": "rescue-validation",
                "storeId": "ota-partition-journal",
                "operationId": "role1-rescue-validation-target-write",
                "transitionId": "role1-rescue-validation-target-write",
                "cutpointId": cutpoint_id,
                "faultMode": "power-loss",
                "powerInterrupted": True,
                "allowedTerminalStates": list(allowed),
                "requiredObservedTerminalStates": list(required),
            }
        )
    for cutpoint_id, allowed, required in ROLE2_TARGET_WRITE_CUTPOINTS_V2:
        tuples.append(
            {
                "tupleId": f"ota.role2-rescue-operational.{cutpoint_id}",
                "domain": "ota-role-transition",
                "executorRole": 2,
                "transactionKind": "phase2-ota",
                "storeId": "ota-partition-journal",
                "operationId": "role2-rescue-to-operational",
                "transitionId": "role2-rescue-to-operational",
                "cutpointId": cutpoint_id,
                "faultMode": "power-loss",
                "powerInterrupted": True,
                "allowedTerminalStates": list(allowed),
                "requiredObservedTerminalStates": list(required),
            }
        )
    if len(tuples) != PRODUCTION_TUPLE_COUNT or len({item["tupleId"] for item in tuples}) != len(tuples):
        raise RuntimeError(
            f"internal Phase-2 qualification matrix is not the immutable {PRODUCTION_TUPLE_COUNT}-tuple census"
        )
    return tuples


def _qualification_matrix_v2() -> dict[str, Any]:
    return {
        "schema": QUALIFICATION_MATRIX_SCHEMA_V2,
        "matrixVersion": 2,
        "minimumRepetitionsPerTuple": MINIMUM_REPETITIONS,
        "tupleCount": PRODUCTION_TUPLE_COUNT,
        "boundedCaseCount": PRODUCTION_CASE_COUNT,
        "tuples": _qualification_tuples_v2(),
    }


PRODUCTION_BOUNDARY_MATRIX = tuple(_qualification_tuples_v2())
QUALIFICATION_MATRIX_SHA256_V2 = _object_digest(_qualification_matrix_v2())


def _reject_duplicate_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ContractError("duplicate JSON object key")
        result[key] = value
    return result


def _parse_json_bytes(raw: bytes, *, label: str, require_canonical: bool = True) -> Any:
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_object,
            parse_float=lambda _: (_ for _ in ()).throw(ContractError("floating-point JSON is forbidden")),
            parse_constant=lambda _: (_ for _ in ()).throw(ContractError("non-finite JSON is forbidden")),
        )
    except ContractError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ContractError(f"{label} is not valid UTF-8 JSON") from exc
    if require_canonical and raw != _canonical_bytes(value):
        raise ContractError(f"{label} is not canonical JSON")
    return value


def _lexical_absolute(value: str, *, label: str, leaf_may_be_missing: bool = False) -> Path:
    path = Path(os.path.abspath(os.path.expanduser(value)))
    current = Path(path.anchor)
    parts = path.parts[1:] if path.is_absolute() else path.parts
    for index, part in enumerate(parts):
        current = current / part
        if leaf_may_be_missing and not current.exists():
            break
        try:
            info = current.lstat()
        except OSError as exc:
            raise ContractError(f"{label} has an unavailable lexical path component") from exc
        if stat.S_ISLNK(info.st_mode):
            raise ContractError(f"{label} may not traverse a symbolic link")
    return path


def _read_regular(
    path: Path, *, label: str, maximum: int = 1_048_576, require_private: bool = False
) -> bytes:
    try:
        before = path.lstat()
    except OSError as exc:
        raise ContractError(f"cannot read {label}") from exc
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise ContractError(f"{label} must be a regular non-symlink file")
    if require_private and stat.S_IMODE(before.st_mode) & 0o022:
        raise ContractError(f"{label} may not be group- or world-writable")
    if before.st_size > maximum:
        raise ContractError(f"{label} exceeds its size limit")
    try:
        raw = path.read_bytes()
        after = path.stat()
    except OSError as exc:
        raise ContractError(f"cannot read {label}") from exc
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise ContractError(f"{label} changed while it was read")
    return raw


def _file_receipt(path: Path, *, label: str) -> dict[str, Any]:
    raw = _read_regular(path, label=label, maximum=256 * 1024 * 1024, require_private=True)
    return {"byteLength": len(raw), "sha256": _digest_bytes(raw)}


def _expect_object(value: Any, *, label: str, keys: Iterable[str]) -> dict[str, Any]:
    if type(value) is not dict:
        raise ContractError(f"{label} must be an object")
    expected = set(keys)
    if set(value) != expected:
        raise ContractError(f"{label} has missing or unknown fields")
    return value


def _expect_string(value: Any, *, label: str, minimum: int = 1, maximum: int = 256) -> str:
    if type(value) is not str or not minimum <= len(value) <= maximum or "\x00" in value:
        raise ContractError(f"{label} must be a bounded string")
    return value


def _expect_int(value: Any, *, label: str, minimum: int = 0, maximum: int = 2**63 - 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ContractError(f"{label} must be an integer in range")
    return value


def _expect_bool(value: Any, *, label: str) -> bool:
    if type(value) is not bool:
        raise ContractError(f"{label} must be a boolean")
    return value


def _expect_hex(value: Any, *, label: str, length: int) -> str:
    text = _expect_string(value, label=label, minimum=length, maximum=length)
    if any(character not in "0123456789abcdef" for character in text):
        raise ContractError(f"{label} must be lowercase hexadecimal")
    return text


def _cutover_write_ahead_cutpoints_v1() -> list[dict[str, Any]]:
    """Return the ordered Role-1 cutover/parking durable-boundary census."""
    cutpoints: list[dict[str, Any]] = []
    for ordinal, entry in enumerate(CUTOVER_WRITE_AHEAD_CUTPOINTS_V1):
        (
            cutpoint_id,
            fault_mode,
            power_interrupted,
            recovery_policy,
            request_media_policy,
            authority_phase,
            authority_peers_armed,
            lifecycle_state,
            ota_journal_phase,
            physical_selection_state,
            boot_image_role,
        ) = entry
        cutpoints.append(
            {
                "ordinal": ordinal,
                "cutpointId": cutpoint_id,
                "faultMode": fault_mode,
                "powerInterrupted": power_interrupted,
                "recoveryPolicy": recovery_policy,
                "requestMediaPolicy": request_media_policy,
                "authorityPhase": authority_phase,
                "authorityPeersArmed": authority_peers_armed,
                "lifecycleState": lifecycle_state,
                "otaJournalPhase": ota_journal_phase,
                "physicalSelectionState": physical_selection_state,
                "bootImageRole": boot_image_role,
            }
        )
    if len(cutpoints) != len({item["cutpointId"] for item in cutpoints}):
        raise RuntimeError("duplicate Role-1 cutover power-cut boundary")
    return cutpoints


def _cutover_write_ahead_matrix_v1() -> dict[str, Any]:
    cutpoints = _cutover_write_ahead_cutpoints_v1()
    return {
        "schema": CUTOVER_WRITE_AHEAD_SCHEMA_V1,
        "matrixVersion": 1,
        "cutpointCount": len(cutpoints),
        "cutpoints": cutpoints,
    }


CUTOVER_WRITE_AHEAD_MATRIX_SHA256_V1 = _object_digest(
    _cutover_write_ahead_matrix_v1()
)


def _cutover_cutpoint_v1(cutpoint_id: str) -> dict[str, Any]:
    matches = [
        item for item in _cutover_write_ahead_cutpoints_v1()
        if item["cutpointId"] == cutpoint_id
    ]
    if len(matches) != 1:
        raise ContractError("unknown Role-1 cutover write-ahead cutpoint")
    return matches[0]


def _make_cutover_evidence_trace_v1(
    cutpoint_id: str,
    campaign_operation_id_sha256: str,
    target_image_sha256: str,
) -> list[dict[str, Any]]:
    """Build the canonical, campaign/target-bound prefix used by lab adapters."""
    campaign = _expect_hex(
        campaign_operation_id_sha256,
        label="campaignOperationIdSha256",
        length=64,
    )
    target = _expect_hex(
        target_image_sha256, label="targetImageSha256", length=64
    )
    if campaign == ZERO_DIGEST or target == ZERO_DIGEST:
        raise ContractError("cutover campaign and target digests must be non-zero")
    final = _cutover_cutpoint_v1(cutpoint_id)
    previous = ZERO_DIGEST
    trace: list[dict[str, Any]] = []
    for sequence, item in enumerate(
        _cutover_write_ahead_cutpoints_v1()[: final["ordinal"] + 1]
    ):
        base = {
            "schema": CUTOVER_EVIDENCE_FRAME_SCHEMA_V1,
            "matrixSha256": CUTOVER_WRITE_AHEAD_MATRIX_SHA256_V1,
            "cutpointId": cutpoint_id,
            "sequence": sequence,
            "evidenceKind": item["cutpointId"],
            "campaignOperationIdSha256": campaign,
            "targetImageSha256": target,
            "previousEvidenceSha256": previous,
        }
        frame = {**base, "evidenceSha256": _object_digest(base)}
        trace.append(frame)
        previous = frame["evidenceSha256"]
    return trace


def _validate_cutover_evidence_trace_v1(
    value: Any,
    *,
    cutpoint_id: str,
    campaign_operation_id_sha256: str,
    target_image_sha256: str,
) -> list[dict[str, Any]]:
    if type(value) is not list:
        raise ContractError("cutover evidence trace must be an array")
    expected = _make_cutover_evidence_trace_v1(
        cutpoint_id, campaign_operation_id_sha256, target_image_sha256
    )
    if len(value) != len(expected):
        raise ContractError("cutover evidence trace is incomplete or duplicated")
    checked: list[dict[str, Any]] = []
    for index, (raw, wanted) in enumerate(zip(value, expected, strict=True)):
        frame = _expect_object(
            raw,
            label=f"cutover evidence frame {index}",
            keys=(
                "schema",
                "matrixSha256",
                "cutpointId",
                "sequence",
                "evidenceKind",
                "campaignOperationIdSha256",
                "targetImageSha256",
                "previousEvidenceSha256",
                "evidenceSha256",
            ),
        )
        for key in (
            "matrixSha256",
            "campaignOperationIdSha256",
            "targetImageSha256",
            "previousEvidenceSha256",
            "evidenceSha256",
        ):
            _expect_hex(frame[key], label=f"evidence[{index}].{key}", length=64)
        _expect_int(
            frame["sequence"],
            label=f"evidence[{index}].sequence",
            minimum=0,
            maximum=len(expected) - 1,
        )
        if frame != wanted:
            raise ContractError(
                "cutover evidence was duplicated, reordered, or spliced"
            )
        checked.append(frame)
    return checked


def _validate_cutover_reboot_observation_v1(value: Any) -> dict[str, Any]:
    """Validate one reboot at a cutover write-ahead boundary fail closed."""
    observation = _expect_object(
        value,
        label="Role-1 cutover reboot observation",
        keys=(
            "schema",
            "matrixSha256",
            "cutpointId",
            "campaignOperationIdSha256",
            "requestMediaState",
            "recoveryDisposition",
            "role1BoundaryLatched",
            "authorityPhase",
            "authorityPeersArmed",
            "lifecycleState",
            "otaJournalPhase",
            "physicalSelectionState",
            "bootImageRole",
            "bootImageSha256",
            "targetImageSha256",
            "role1NormalPlaneStarted",
            "quarantined",
            "evidenceTrace",
        ),
    )
    if observation["schema"] != CUTOVER_REBOOT_OBSERVATION_SCHEMA_V1:
        raise ContractError("cutover reboot observation schema mismatch")
    if observation["matrixSha256"] != CUTOVER_WRITE_AHEAD_MATRIX_SHA256_V1:
        raise ContractError("cutover reboot observation matrix mismatch")
    cutpoint = _cutover_cutpoint_v1(
        _expect_string(
            observation["cutpointId"], label="cutpointId", maximum=160
        )
    )
    campaign = _expect_hex(
        observation["campaignOperationIdSha256"],
        label="campaignOperationIdSha256",
        length=64,
    )
    target = _expect_hex(
        observation["targetImageSha256"],
        label="targetImageSha256",
        length=64,
    )
    boot_image = _expect_hex(
        observation["bootImageSha256"],
        label="bootImageSha256",
        length=64,
    )
    if campaign == ZERO_DIGEST or target == ZERO_DIGEST or boot_image == ZERO_DIGEST:
        raise ContractError("cutover reboot identity digest must be non-zero")
    _validate_cutover_evidence_trace_v1(
        observation["evidenceTrace"],
        cutpoint_id=cutpoint["cutpointId"],
        campaign_operation_id_sha256=campaign,
        target_image_sha256=target,
    )

    request_media = observation["requestMediaState"]
    recovery = observation["recoveryDisposition"]
    boundary_latched = _expect_bool(
        observation["role1BoundaryLatched"], label="role1BoundaryLatched"
    )
    normal_started = _expect_bool(
        observation["role1NormalPlaneStarted"],
        label="role1NormalPlaneStarted",
    )
    quarantined = _expect_bool(observation["quarantined"], label="quarantined")
    peers_armed = _expect_bool(
        observation["authorityPeersArmed"], label="authorityPeersArmed"
    )
    boot_role = _expect_int(
        observation["bootImageRole"], label="bootImageRole", minimum=1, maximum=2
    )

    forbidden_role1_phases = {
        "running-pending",
        "health-passed",
        "rescue-maintenance",
    }
    if boot_role == 1 and observation["otaJournalPhase"] in forbidden_role1_phases:
        if (
            request_media != "fresh-reopened"
            or recovery != "request-recovered"
            or not boundary_latched
            or normal_started
            or not quarantined
        ):
            raise ContractError(
                "later rescue phase on Role-1 did not quarantine before normal runtime"
            )
        return observation

    policy = cutpoint["recoveryPolicy"]
    if policy == "safe-pre-latch":
        recovery_exact = (
            request_media == "empty"
            and recovery == "safe-pre-latch"
            and not boundary_latched
        )
    elif policy == "safe-or-recovered":
        recovery_exact = (
            request_media == "empty"
            and recovery == "safe-pre-latch"
            and not boundary_latched
        ) or (
            request_media == "fresh-reopened"
            and recovery == "request-recovered"
            and boundary_latched
            and not normal_started
        )
    elif policy == "request-recovered":
        recovery_exact = (
            request_media == "fresh-reopened"
            and recovery == "request-recovered"
            and boundary_latched
            and not normal_started
        )
    elif policy == "rescue-target-booted":
        recovery_exact = (
            request_media == "fresh-reopened"
            and recovery == "rescue-target-booted"
            and not boundary_latched
            and not normal_started
        )
    else:
        raise RuntimeError("unknown cutover recovery policy")
    if not recovery_exact:
        raise ContractError(
            "cutover reboot is neither exact request recovery nor safe pre-latch"
        )

    exact_state = (
        observation["authorityPhase"] == cutpoint["authorityPhase"]
        and peers_armed is cutpoint["authorityPeersArmed"]
        and observation["lifecycleState"] == cutpoint["lifecycleState"]
        and observation["otaJournalPhase"] == cutpoint["otaJournalPhase"]
        and observation["physicalSelectionState"]
        == cutpoint["physicalSelectionState"]
        and boot_role == cutpoint["bootImageRole"]
    )
    if not exact_state or quarantined:
        raise ContractError("cutover reboot durable state is not the exact ordered prefix")
    if boot_role == 2:
        if boot_image != target:
            raise ContractError("rescue boot did not execute the exact New target")
    elif boot_image == target:
        raise ContractError("New target executed before the safe restart boundary")
    return observation


def _validate_manifest(value: Any) -> dict[str, Any]:
    manifest = _expect_object(
        value,
        label="manifest",
        keys=(
            "schema",
            "campaignId",
            "devicePseudonym",
            "adapterConfigSha256",
            "adapterId",
            "adapterVersion",
            "sourceImageSha256",
            "targetImageSha256",
            "sourceSecureVersion",
            "targetSecureVersion",
            "credentialBaselineSha256",
            "credentialGeneration",
            "minimumRepetitionsPerBoundary",
            "boundaries",
            "evidencePolicy",
        ),
    )
    if manifest["schema"] != MANIFEST_SCHEMA_V1:
        raise ContractError("unsupported manifest schema")
    campaign_id = _expect_hex(manifest["campaignId"], label="campaignId", length=32)
    pseudonym = _expect_hex(manifest["devicePseudonym"], label="devicePseudonym", length=32)
    if campaign_id == "0" * 32 or pseudonym == "0" * 32:
        raise ContractError("campaignId and devicePseudonym must be non-zero random values")
    _expect_hex(manifest["adapterConfigSha256"], label="adapterConfigSha256", length=64)
    adapter_id = _expect_string(manifest["adapterId"], label="adapterId", maximum=64)
    adapter_version = _expect_string(manifest["adapterVersion"], label="adapterVersion", maximum=64)
    if ADAPTER_ID_RE.fullmatch(adapter_id) is None or ADAPTER_VERSION_RE.fullmatch(adapter_version) is None:
        raise ContractError("adapter identity or semantic version is invalid")
    source = _expect_hex(manifest["sourceImageSha256"], label="sourceImageSha256", length=64)
    target = _expect_hex(manifest["targetImageSha256"], label="targetImageSha256", length=64)
    if source == ZERO_DIGEST or target == ZERO_DIGEST or source == target:
        raise ContractError("source and target image digests must be non-zero and differ")
    source_secure = _expect_int(manifest["sourceSecureVersion"], label="sourceSecureVersion", maximum=2**32 - 1)
    target_secure = _expect_int(manifest["targetSecureVersion"], label="targetSecureVersion", maximum=2**32 - 1)
    if target_secure < source_secure:
        raise ContractError("targetSecureVersion may not be lower than sourceSecureVersion")
    credential_baseline = _expect_hex(
        manifest["credentialBaselineSha256"], label="credentialBaselineSha256", length=64
    )
    if credential_baseline == ZERO_DIGEST:
        raise ContractError("credentialBaselineSha256 must not be the zero digest")
    _expect_int(manifest["credentialGeneration"], label="credentialGeneration", minimum=1, maximum=2**63 - 1)
    repetitions = _expect_int(
        manifest["minimumRepetitionsPerBoundary"],
        label="minimumRepetitionsPerBoundary",
        minimum=MINIMUM_REPETITIONS,
        maximum=100_000,
    )
    policy = _expect_object(
        manifest["evidencePolicy"],
        label="evidencePolicy",
        keys=("policy", "rawEvidenceInCampaignBundle", "adapterStderrInCampaignBundle"),
    )
    if policy != {
        "policy": "privacy-safe-digest-only-v1",
        "rawEvidenceInCampaignBundle": False,
        "adapterStderrInCampaignBundle": False,
    }:
        raise ContractError("manifest evidence policy is not the required fail-closed policy")
    boundaries = manifest["boundaries"]
    if type(boundaries) is not list or not len(REQUIRED_BOUNDARIES) <= len(boundaries) <= 64:
        raise ContractError("boundaries must be a bounded array")
    required = dict(REQUIRED_BOUNDARIES)
    seen: set[str] = set()
    for index, item in enumerate(boundaries):
        boundary = _expect_object(item, label=f"boundary[{index}]", keys=("id", "domain", "repetitions"))
        boundary_id = _expect_string(boundary["id"], label=f"boundary[{index}].id", maximum=96)
        if BOUNDARY_ID_RE.fullmatch(boundary_id) is None:
            raise ContractError("boundary ids must use lowercase dotted or hyphenated tokens")
        domain = _expect_string(boundary["domain"], label=f"boundary[{index}].domain", maximum=16)
        _expect_int(boundary["repetitions"], label=f"boundary[{index}].repetitions", minimum=repetitions, maximum=100_000)
        if boundary_id in seen:
            raise ContractError("boundary ids must be unique")
        if boundary_id in required and domain != required[boundary_id]:
            raise ContractError("required boundary domain mismatch")
        if domain not in {"ota", "storage"}:
            raise ContractError("boundary domain must be ota or storage")
        seen.add(boundary_id)
    if not set(required).issubset(seen):
        raise ContractError("manifest omits a required Phase-2 boundary")
    if sum(item["repetitions"] for item in boundaries) > 100_000:
        raise ContractError("campaign exceeds the maximum bounded invocation count")
    return manifest


def _validate_adapter_config(value: Any) -> tuple[list[str], int, str, str]:
    config = _expect_object(
        value,
        label="adapter config",
        keys=("schema", "adapterId", "adapterVersion", "argv", "fileReceipts", "timeoutSeconds"),
    )
    if config["schema"] != ADAPTER_CONFIG_SCHEMA_V1:
        raise ContractError("unsupported adapter config schema")
    adapter_id = _expect_string(config["adapterId"], label="adapterId", maximum=64)
    adapter_version = _expect_string(config["adapterVersion"], label="adapterVersion", maximum=64)
    if ADAPTER_ID_RE.fullmatch(adapter_id) is None or ADAPTER_VERSION_RE.fullmatch(adapter_version) is None:
        raise ContractError("adapter identity or semantic version is invalid")
    argv = config["argv"]
    if type(argv) is not list or not 1 <= len(argv) <= 64:
        raise ContractError("adapter argv must be a non-empty bounded array")
    checked = [_expect_string(item, label=f"adapter argv[{index}]", maximum=4096) for index, item in enumerate(argv)]
    executable = Path(checked[0])
    if not executable.is_absolute():
        raise ContractError("adapter executable must be an absolute path")
    _lexical_absolute(checked[0], label="adapter executable")
    try:
        executable_stat = executable.lstat()
    except OSError as exc:
        raise ContractError("adapter executable is unavailable") from exc
    if (
        stat.S_ISLNK(executable_stat.st_mode)
        or not stat.S_ISREG(executable_stat.st_mode)
        or not os.access(executable, os.X_OK)
        or stat.S_IMODE(executable_stat.st_mode) & 0o022
    ):
        raise ContractError("adapter executable must be a private immutable executable regular file")
    if executable.name.lower() in FORBIDDEN_LAUNCHERS:
        raise ContractError("general-purpose shell and env launchers are forbidden")
    if INTERPRETER_RE.fullmatch(executable.name.lower()) is not None:
        if len(checked) < 2 or checked[1].startswith("-") or not Path(checked[1]).is_absolute():
            raise ContractError("interpreter adapters require an absolute regular script at argv[1]")
        script_path = Path(checked[1])
        try:
            script_stat = script_path.lstat()
        except OSError as exc:
            raise ContractError("interpreter adapter script is unavailable") from exc
        if stat.S_ISLNK(script_stat.st_mode) or not stat.S_ISREG(script_stat.st_mode):
            raise ContractError("interpreter adapter script must be a regular non-symlink file")
    receipts = config["fileReceipts"]
    if type(receipts) is not list or not 1 <= len(receipts) <= len(checked):
        raise ContractError("adapter fileReceipts must be a bounded non-empty array")
    expected_receipts: dict[int, dict[str, Any]] = {}
    for index, argument in enumerate(checked):
        candidate = Path(argument)
        if not candidate.is_absolute():
            if candidate.exists() and candidate.is_file():
                raise ContractError("adapter regular-file arguments must use absolute paths")
            continue
        try:
            candidate_stat = candidate.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(candidate_stat.st_mode):
            raise ContractError("adapter argv may not contain a symbolic-link file")
        if stat.S_ISREG(candidate_stat.st_mode):
            _lexical_absolute(argument, label=f"adapter argv[{index}]")
            receipt = _file_receipt(candidate, label=f"adapter argv[{index}] file")
            expected_receipts[index] = {"argumentIndex": index, **receipt}
    supplied_receipts: dict[int, dict[str, Any]] = {}
    for receipt_index, raw_receipt in enumerate(receipts):
        receipt = _expect_object(
            raw_receipt,
            label=f"fileReceipts[{receipt_index}]",
            keys=("argumentIndex", "byteLength", "sha256"),
        )
        argument_index = _expect_int(
            receipt["argumentIndex"], label=f"fileReceipts[{receipt_index}].argumentIndex", maximum=len(checked) - 1
        )
        _expect_int(receipt["byteLength"], label=f"fileReceipts[{receipt_index}].byteLength", minimum=1)
        _expect_hex(receipt["sha256"], label=f"fileReceipts[{receipt_index}].sha256", length=64)
        if argument_index in supplied_receipts:
            raise ContractError("adapter file receipt argument indices must be unique")
        supplied_receipts[argument_index] = receipt
    if supplied_receipts != expected_receipts:
        raise ContractError("adapter executable or supporting-file receipt mismatch")
    timeout = _expect_int(config["timeoutSeconds"], label="adapter timeoutSeconds", minimum=1, maximum=3600)
    return checked, timeout, adapter_id, adapter_version


def _revalidate_adapter_binding(
    path: Path, expected_raw: bytes, expected_value: dict[str, Any], manifest: dict[str, Any]
) -> tuple[list[str], int]:
    current_raw = _read_regular(path, label="adapter config", require_private=True)
    if current_raw != expected_raw:
        raise ContractError("adapter config changed after campaign authorization")
    current_value = _parse_json_bytes(current_raw, label="adapter config")
    if current_value != expected_value:
        raise ContractError("adapter config changed after campaign authorization")
    argv, timeout, adapter_id, adapter_version = _validate_adapter_config(current_value)
    if (
        _digest_bytes(current_raw) != manifest["adapterConfigSha256"]
        or adapter_id != manifest["adapterId"]
        or adapter_version != manifest["adapterVersion"]
    ):
        raise ContractError("adapter config is not the exact manifest-authorized adapter")
    return argv, timeout


def _validate_adapter_result(value: Any, request: dict[str, Any]) -> dict[str, Any]:
    result = _expect_object(
        value,
        label="adapter result",
        keys=(
            "schema",
            "invocationId",
            "terminalState",
            "observedImageSha256",
            "observedSecureVersion",
            "observedCredentialContinuitySha256",
            "observedCredentialGeneration",
            "recoveryState",
            "retiredOldAccepted",
            "bootCount",
            "durationMs",
            "evidenceDigestSha256",
            "evidenceByteLength",
        ),
    )
    if result["schema"] != ADAPTER_RESULT_SCHEMA_V1:
        raise ContractError("unsupported adapter result schema")
    if _expect_hex(result["invocationId"], label="invocationId", length=64) != request["invocationId"]:
        raise ContractError("adapter result is not bound to the pending invocation")
    if result["terminalState"] not in {"complete-old", "complete-new"}:
        raise ContractError("terminalState is not complete-old or complete-new")
    observed_image = _expect_hex(result["observedImageSha256"], label="observedImageSha256", length=64)
    observed_secure = _expect_int(
        result["observedSecureVersion"], label="observedSecureVersion", maximum=2**32 - 1
    )
    expected_image_key = "sourceImageSha256" if result["terminalState"] == "complete-old" else "targetImageSha256"
    expected_secure_key = "sourceSecureVersion" if result["terminalState"] == "complete-old" else "targetSecureVersion"
    if observed_image != request[expected_image_key] or observed_secure != request[expected_secure_key]:
        raise ContractError("terminalState is not bound to the exact observed release image")
    observed_credential = _expect_hex(
        result["observedCredentialContinuitySha256"], label="observedCredentialContinuitySha256", length=64
    )
    if observed_credential == ZERO_DIGEST:
        raise ContractError("observed credential continuity digest must not be zero")
    _expect_int(
        result["observedCredentialGeneration"],
        label="observedCredentialGeneration",
        minimum=1,
        maximum=2**63 - 1,
    )
    if result["recoveryState"] not in {"clear", "sticky"}:
        raise ContractError("recoveryState is invalid")
    _expect_bool(result["retiredOldAccepted"], label="retiredOldAccepted")
    _expect_int(result["bootCount"], label="bootCount", minimum=1, maximum=10_000)
    _expect_int(result["durationMs"], label="durationMs", minimum=1, maximum=86_400_000)
    evidence_digest = _expect_hex(result["evidenceDigestSha256"], label="evidenceDigestSha256", length=64)
    if evidence_digest == ZERO_DIGEST:
        raise ContractError("evidenceDigestSha256 must not be the zero digest")
    _expect_int(result["evidenceByteLength"], label="evidenceByteLength", minimum=1, maximum=2**63 - 1)
    return result


def _expected_cases(manifest: dict[str, Any]) -> list[tuple[str, str, int]]:
    cases: list[tuple[str, str, int]] = []
    for boundary in manifest["boundaries"]:
        for repetition in range(1, boundary["repetitions"] + 1):
            cases.append((boundary["id"], boundary["domain"], repetition))
    return cases


def _make_request(
    manifest: dict[str, Any], manifest_digest: str, sequence: int, boundary_id: str, domain: str, repetition: int, previous: str
) -> dict[str, Any]:
    base = {
        "schema": ADAPTER_REQUEST_SCHEMA_V1,
        "manifestDigestSha256": manifest_digest,
        "campaignId": manifest["campaignId"],
        "devicePseudonym": manifest["devicePseudonym"],
        "adapterConfigSha256": manifest["adapterConfigSha256"],
        "adapterId": manifest["adapterId"],
        "adapterVersion": manifest["adapterVersion"],
        "sourceImageSha256": manifest["sourceImageSha256"],
        "targetImageSha256": manifest["targetImageSha256"],
        "sourceSecureVersion": manifest["sourceSecureVersion"],
        "targetSecureVersion": manifest["targetSecureVersion"],
        "credentialBaselineSha256": manifest["credentialBaselineSha256"],
        "credentialGeneration": manifest["credentialGeneration"],
        "sequence": sequence,
        "boundaryId": boundary_id,
        "domain": domain,
        "repetition": repetition,
        "previousRecordDigestSha256": previous,
    }
    return {**base, "invocationId": _object_digest(base)}


def _make_record(request: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    credential_retained = (
        result["observedCredentialContinuitySha256"] == request["credentialBaselineSha256"]
        and result["observedCredentialGeneration"] == request["credentialGeneration"]
    )
    passed = (
        result["terminalState"] in {"complete-old", "complete-new"}
        and credential_retained
        and result["recoveryState"] == "clear"
        and result["retiredOldAccepted"] is False
    )
    base = {
        "schema": RECORD_SCHEMA_V1,
        "manifestDigestSha256": request["manifestDigestSha256"],
        "campaignId": request["campaignId"],
        "adapterConfigSha256": request["adapterConfigSha256"],
        "adapterId": request["adapterId"],
        "adapterVersion": request["adapterVersion"],
        "sequence": request["sequence"],
        "boundaryId": request["boundaryId"],
        "domain": request["domain"],
        "repetition": request["repetition"],
        "invocationId": request["invocationId"],
        "previousRecordDigestSha256": request["previousRecordDigestSha256"],
        "terminalState": result["terminalState"],
        "observedImageSha256": result["observedImageSha256"],
        "observedSecureVersion": result["observedSecureVersion"],
        "observedCredentialContinuitySha256": result["observedCredentialContinuitySha256"],
        "observedCredentialGeneration": result["observedCredentialGeneration"],
        "credentialRetained": credential_retained,
        "recoveryState": result["recoveryState"],
        "retiredOldAccepted": result["retiredOldAccepted"],
        "bootCount": result["bootCount"],
        "durationMs": result["durationMs"],
        "evidenceDigestSha256": result["evidenceDigestSha256"],
        "evidenceByteLength": result["evidenceByteLength"],
        "passed": passed,
    }
    return {**base, "recordDigestSha256": _object_digest(base)}


def _validate_record(value: Any, request: dict[str, Any]) -> dict[str, Any]:
    expected_keys = {
        "schema", "manifestDigestSha256", "campaignId", "adapterConfigSha256", "adapterId", "adapterVersion",
        "sequence", "boundaryId", "domain", "repetition", "invocationId", "previousRecordDigestSha256",
        "terminalState", "observedImageSha256", "observedSecureVersion", "observedCredentialContinuitySha256",
        "observedCredentialGeneration", "credentialRetained", "recoveryState",
        "retiredOldAccepted", "bootCount", "durationMs", "evidenceDigestSha256", "evidenceByteLength", "passed",
        "recordDigestSha256",
    }
    record = _expect_object(value, label="campaign record", keys=expected_keys)
    for key in (
        "manifestDigestSha256", "campaignId", "adapterConfigSha256", "adapterId", "adapterVersion",
        "sequence", "boundaryId", "domain", "repetition", "invocationId",
        "previousRecordDigestSha256",
    ):
        if record[key] != request[key]:
            raise ContractError("campaign record does not match its expected request")
    result = {
        "schema": ADAPTER_RESULT_SCHEMA_V1,
        "invocationId": record["invocationId"],
        "terminalState": record["terminalState"],
        "observedImageSha256": record["observedImageSha256"],
        "observedSecureVersion": record["observedSecureVersion"],
        "observedCredentialContinuitySha256": record["observedCredentialContinuitySha256"],
        "observedCredentialGeneration": record["observedCredentialGeneration"],
        "recoveryState": record["recoveryState"],
        "retiredOldAccepted": record["retiredOldAccepted"],
        "bootCount": record["bootCount"],
        "durationMs": record["durationMs"],
        "evidenceDigestSha256": record["evidenceDigestSha256"],
        "evidenceByteLength": record["evidenceByteLength"],
    }
    _validate_adapter_result(result, request)
    expected = _make_record(request, result)
    if record != expected:
        raise ContractError("campaign record digest or derived pass result is invalid")
    return record


def _read_manifest(path: Path) -> tuple[dict[str, Any], bytes, str]:
    raw = _read_regular(path, label="campaign manifest")
    manifest = _validate_manifest(_parse_json_bytes(raw, label="campaign manifest"))
    return manifest, raw, _digest_bytes(raw)


def _read_records(path: Path, manifest: dict[str, Any], manifest_digest: str) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    raw = _read_regular(path, label="campaign record chain", maximum=256 * 1024 * 1024)
    if raw and not raw.endswith(b"\n"):
        raise ContractError("campaign record chain has a truncated final record")
    lines = raw.splitlines(keepends=True)
    cases = _expected_cases(manifest)
    if len(lines) > len(cases):
        raise ContractError("campaign record chain contains excess records")
    records: list[dict[str, Any]] = []
    evidence_digests: set[str] = set()
    previous = ZERO_DIGEST
    for sequence, line in enumerate(lines):
        boundary_id, domain, repetition = cases[sequence]
        request = _make_request(manifest, manifest_digest, sequence, boundary_id, domain, repetition, previous)
        value = _parse_json_bytes(line, label="campaign record")
        record = _validate_record(value, request)
        if record["evidenceDigestSha256"] in evidence_digests:
            raise ContractError("sanitized evidence digest was reused for a distinct invocation")
        evidence_digests.add(record["evidenceDigestSha256"])
        records.append(record)
        previous = record["recordDigestSha256"]
    return records


def _atomic_write(path: Path, raw: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_descriptor = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _append_record(path: Path, record: dict[str, Any]) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ContractError("campaign record chain is not a regular file")
        raw = _canonical_bytes(record)
        written = os.write(descriptor, raw)
        if written != len(raw):
            raise ContractError("campaign record append was incomplete")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _load_pending(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    raw = _read_regular(path, label="pending request")
    value = _parse_json_bytes(raw, label="pending request")
    return _expect_object(
        value,
        label="pending request",
        keys=(
            "schema", "manifestDigestSha256", "campaignId", "devicePseudonym", "adapterConfigSha256", "adapterId",
            "adapterVersion", "sourceImageSha256", "targetImageSha256", "sourceSecureVersion",
            "targetSecureVersion", "credentialBaselineSha256", "credentialGeneration", "sequence", "boundaryId",
            "domain", "repetition", "previousRecordDigestSha256", "invocationId",
        ),
    )


def _run_adapter(argv: list[str], timeout: int, request: dict[str, Any]) -> dict[str, Any]:
    safe_environment = {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
    try:
        completed = subprocess.run(
            argv,
            input=_canonical_bytes(request),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=safe_environment,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ContractError("adapter execution failed or timed out; no adapter output was retained") from exc
    if len(completed.stdout) > MAX_ADAPTER_OUTPUT_BYTES or len(completed.stderr) > MAX_ADAPTER_OUTPUT_BYTES:
        raise ContractError("adapter output exceeded the privacy-safe size bound; no adapter output was retained")
    if completed.returncode != 0:
        # Never echo adapter output: it may contain a serial number, PSK, token,
        # alias, address, or precise distance.
        raise ContractError("adapter returned failure; stdout and stderr were discarded without logging")
    result = _parse_json_bytes(completed.stdout, label="adapter result")
    return _validate_adapter_result(result, request)


def _prepare_output(output: Path, manifest_raw: bytes) -> tuple[Path, Path, Path]:
    manifest_copy = output / "manifest.json"
    if output.exists():
        if output.is_symlink() or not output.is_dir():
            raise ContractError("campaign output must be a non-symlink directory")
        # Preflight the entire existing directory before writing anything.
        _check_output_allowlist(output)
        if not manifest_copy.exists():
            raise ContractError("existing campaign output is not a resumable bundle")
        if _read_regular(manifest_copy, label="campaign manifest copy") != manifest_raw:
            raise ContractError("campaign output is bound to a different manifest")
    else:
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
        if output.is_symlink() or not output.is_dir():
            raise ContractError("campaign output must be a non-symlink directory")
        _atomic_write(manifest_copy, manifest_raw)
    _check_output_allowlist(output)
    return output / "records.jsonl", output / "pending-request.json", output / "summary.json"


def _open_existing_output(output: Path, manifest_raw: bytes) -> tuple[Path, Path, Path]:
    if not output.exists() or output.is_symlink() or not output.is_dir():
        raise ContractError("campaign output must be an existing non-symlink directory")
    manifest_copy = output / "manifest.json"
    if _read_regular(manifest_copy, label="campaign manifest copy") != manifest_raw:
        raise ContractError("campaign output is bound to a different manifest")
    _check_output_allowlist(output)
    return output / "records.jsonl", output / "pending-request.json", output / "summary.json"


def _check_output_allowlist(output: Path) -> None:
    directory_stat = output.stat()
    if stat.S_IMODE(directory_stat.st_mode) & 0o077:
        raise ContractError("campaign output directory must not grant group or other access")
    allowed = {"manifest.json", "records.jsonl", "pending-request.json", "summary.json", "campaign.lock"}
    for entry in output.iterdir():
        if entry.name not in allowed:
            raise ContractError("campaign output contains a non-allowlisted entry")
        entry_stat = entry.lstat()
        if stat.S_ISLNK(entry_stat.st_mode) or not stat.S_ISREG(entry_stat.st_mode):
            raise ContractError("campaign output entries must be regular non-symlink files")
        if stat.S_IMODE(entry_stat.st_mode) & 0o077:
            raise ContractError("campaign output files must not grant group or other access")


def _summary(manifest: dict[str, Any], manifest_digest: str, records: list[dict[str, Any]]) -> dict[str, Any]:
    last_digest = records[-1]["recordDigestSha256"] if records else ZERO_DIGEST
    return {
        "schema": SUMMARY_SCHEMA_V1,
        "manifestDigestSha256": manifest_digest,
        "campaignId": manifest["campaignId"],
        "recordCount": len(records),
        "expectedRecordCount": len(_expected_cases(manifest)),
        "lastRecordDigestSha256": last_digest,
        "completeOldCount": sum(record["terminalState"] == "complete-old" for record in records),
        "completeNewCount": sum(record["terminalState"] == "complete-new" for record in records),
        "credentialLossCount": sum(not record["credentialRetained"] for record in records),
        "stickyRecoveryCount": sum(record["recoveryState"] != "clear" for record in records),
        "retiredOldAcceptanceCount": sum(record["retiredOldAccepted"] for record in records),
        "passed": len(records) == len(_expected_cases(manifest)) and all(record["passed"] for record in records),
    }


def command_init(arguments: argparse.Namespace) -> int:
    output = _lexical_absolute(arguments.output, label="manifest output", leaf_may_be_missing=True)
    adapter_path = _lexical_absolute(arguments.adapter_config, label="adapter config")
    adapter_raw = _read_regular(adapter_path, label="adapter config", require_private=True)
    adapter_value = _parse_json_bytes(adapter_raw, label="adapter config")
    _, _, adapter_id, adapter_version = _validate_adapter_config(adapter_value)
    boundaries = [
        {"id": boundary_id, "domain": domain, "repetitions": arguments.repetitions}
        for boundary_id, domain in REQUIRED_BOUNDARIES
    ]
    manifest = {
        "schema": MANIFEST_SCHEMA_V1,
        "campaignId": secrets.token_hex(16),
        "devicePseudonym": secrets.token_hex(16),
        "adapterConfigSha256": _digest_bytes(adapter_raw),
        "adapterId": adapter_id,
        "adapterVersion": adapter_version,
        "sourceImageSha256": arguments.source_image_sha256,
        "targetImageSha256": arguments.target_image_sha256,
        "sourceSecureVersion": arguments.source_secure_version,
        "targetSecureVersion": arguments.target_secure_version,
        "credentialBaselineSha256": arguments.credential_baseline_sha256,
        "credentialGeneration": arguments.credential_generation,
        "minimumRepetitionsPerBoundary": arguments.repetitions,
        "boundaries": boundaries,
        "evidencePolicy": {
            "policy": "privacy-safe-digest-only-v1",
            "rawEvidenceInCampaignBundle": False,
            "adapterStderrInCampaignBundle": False,
        },
    }
    _validate_manifest(manifest)
    if output.exists():
        raise ContractError("refusing to overwrite an existing manifest")
    output.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(output, _canonical_bytes(manifest))
    print(f"created canonical campaign manifest: {output}")
    return 0


def command_adapter_config(arguments: argparse.Namespace) -> int:
    output = _lexical_absolute(arguments.output, label="adapter config output", leaf_may_be_missing=True)
    argv = list(arguments.argv)
    if argv and argv[0] == "--":
        argv = argv[1:]
    receipts = []
    for index, argument in enumerate(argv):
        candidate = Path(argument)
        if candidate.is_absolute():
            try:
                candidate_stat = candidate.lstat()
            except OSError:
                continue
            if stat.S_ISREG(candidate_stat.st_mode):
                receipts.append({"argumentIndex": index, **_file_receipt(candidate, label=f"adapter argv[{index}] file")})
    value = {
        "schema": ADAPTER_CONFIG_SCHEMA_V1,
        "adapterId": arguments.adapter_id,
        "adapterVersion": arguments.adapter_version,
        "argv": argv,
        "fileReceipts": receipts,
        "timeoutSeconds": arguments.timeout_seconds,
    }
    _validate_adapter_config(value)
    if output.exists():
        raise ContractError("refusing to overwrite an existing adapter config")
    output.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(output, _canonical_bytes(value))
    print(f"created canonical adapter config: {output}")
    return 0


def command_run(arguments: argparse.Namespace) -> int:
    manifest_path = _lexical_absolute(arguments.manifest, label="campaign manifest")
    adapter_path = _lexical_absolute(arguments.adapter_config, label="adapter config")
    manifest, manifest_raw, manifest_digest = _read_manifest(manifest_path)
    adapter_raw = _read_regular(adapter_path, label="adapter config", require_private=True)
    adapter_value = _parse_json_bytes(adapter_raw, label="adapter config")
    adapter_argv, adapter_timeout = _revalidate_adapter_binding(
        adapter_path, adapter_raw, adapter_value, manifest
    )
    output = _lexical_absolute(arguments.output, label="campaign output", leaf_may_be_missing=True)
    records_path, pending_path, summary_path = _prepare_output(output, manifest_raw)
    lock_path = output / "campaign.lock"
    lock_flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        lock_flags |= os.O_NOFOLLOW
    lock_descriptor = os.open(lock_path, lock_flags, 0o600)
    try:
        lock_stat = os.fstat(lock_descriptor)
        if not stat.S_ISREG(lock_stat.st_mode) or stat.S_IMODE(lock_stat.st_mode) & 0o077:
            raise ContractError("campaign lock must be a private regular file")
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ContractError("another campaign process owns this output directory") from exc
        records = _read_records(records_path, manifest, manifest_digest)
        evidence_digests = {record["evidenceDigestSha256"] for record in records}
        if any(not record["passed"] for record in records):
            raise ContractError("campaign contains a failed invariant and cannot resume")
        cases = _expected_cases(manifest)
        pending = _load_pending(pending_path)
        if pending is not None and pending["sequence"] == len(records) - 1 and records:
            last = records[-1]
            expected_stale = _make_request(
                manifest,
                manifest_digest,
                last["sequence"],
                last["boundaryId"],
                last["domain"],
                last["repetition"],
                last["previousRecordDigestSha256"],
            )
            if pending != expected_stale:
                raise ContractError("stale pending request does not match the committed record")
            pending_path.unlink()
            pending = None
        if len(records) == len(cases):
            if pending is not None:
                raise ContractError("completed campaign has an unexpected pending request")
            summary = _summary(manifest, manifest_digest, records)
            _atomic_write(summary_path, _canonical_bytes(summary))
            print(f"campaign already complete: {summary_path}")
            return 0
        invocation_limit = arguments.max_invocations
        invoked = 0
        while len(records) < len(cases) and (invocation_limit is None or invoked < invocation_limit):
            sequence = len(records)
            boundary_id, domain, repetition = cases[sequence]
            previous = records[-1]["recordDigestSha256"] if records else ZERO_DIGEST
            expected_request = _make_request(
                manifest, manifest_digest, sequence, boundary_id, domain, repetition, previous
            )
            if pending is None:
                _atomic_write(pending_path, _canonical_bytes(expected_request))
                pending = expected_request
            elif pending != expected_request:
                raise ContractError("pending request is not the exact next campaign invocation")
            adapter_argv, adapter_timeout = _revalidate_adapter_binding(
                adapter_path, adapter_raw, adapter_value, manifest
            )
            result = _run_adapter(adapter_argv, adapter_timeout, expected_request)
            _revalidate_adapter_binding(adapter_path, adapter_raw, adapter_value, manifest)
            if result["evidenceDigestSha256"] in evidence_digests:
                raise ContractError("sanitized evidence digest was reused for a distinct invocation")
            record = _make_record(expected_request, result)
            _append_record(records_path, record)
            records.append(record)
            evidence_digests.add(record["evidenceDigestSha256"])
            pending_path.unlink()
            pending = None
            invoked += 1
            if not record["passed"]:
                raise ContractError("hardware observation violated a Phase-2 safety invariant")
        if len(records) != len(cases):
            print(f"campaign checkpoint: {len(records)}/{len(cases)} records; resume with the same command")
            return 75
        summary = _summary(manifest, manifest_digest, records)
        _atomic_write(summary_path, _canonical_bytes(summary))
        print(f"campaign complete and locally verified: {summary_path}")
        return 0
    finally:
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
        finally:
            os.close(lock_descriptor)


def command_verify(arguments: argparse.Namespace) -> int:
    manifest_path = _lexical_absolute(arguments.manifest, label="campaign manifest")
    output = _lexical_absolute(arguments.output, label="campaign output")
    manifest, manifest_raw, manifest_digest = _read_manifest(manifest_path)
    records_path, pending_path, summary_path = _open_existing_output(output, manifest_raw)
    records = _read_records(records_path, manifest, manifest_digest)
    if pending_path.exists():
        raise ContractError("campaign has a pending physical invocation")
    expected_count = len(_expected_cases(manifest))
    if len(records) != expected_count:
        raise ContractError("campaign is incomplete")
    if any(not record["passed"] for record in records):
        raise ContractError("campaign contains a failed safety invariant")
    expected_summary = _summary(manifest, manifest_digest, records)
    if not summary_path.exists():
        raise ContractError("campaign summary is missing")
    summary_raw = _read_regular(summary_path, label="campaign summary")
    summary = _parse_json_bytes(summary_raw, label="campaign summary")
    if summary != expected_summary or summary["passed"] is not True:
        raise ContractError("campaign summary does not match the verified record chain")
    print(
        "PASS: complete-old-or-new only; "
        f"records={expected_count}, credential_loss=0, sticky_recovery=0, retired_old_acceptance=0"
    )
    return 0


# Version 2 is the only production-facing protocol. Version 1 remains readable
# solely through ``verify-legacy`` and can never produce qualifying evidence.
def _checked_in_qualification_matrix_v2() -> dict[str, Any]:
    expected = _qualification_matrix_v2()
    matrix_path = Path(__file__).resolve().parents[1] / "contracts" / "phase2-power-cut-matrix-v2.json"
    raw = _read_regular(matrix_path, label="checked-in Phase-2 qualification matrix")
    observed = _parse_json_bytes(raw, label="checked-in Phase-2 qualification matrix", require_canonical=False)
    if observed != expected:
        raise ContractError("checked-in Phase-2 qualification matrix differs from the immutable coordinator census")
    if _object_digest(observed) != QUALIFICATION_MATRIX_SHA256_V2:
        raise ContractError("checked-in Phase-2 qualification matrix digest mismatch")
    return expected


def _validate_tuple_v2(value: Any, *, label: str) -> dict[str, Any]:
    item = _expect_object(
        value,
        label=label,
        keys=(
            "tupleId", "domain", "executorRole", "transactionKind", "storeId", "operationId",
            "transitionId", "cutpointId", "faultMode", "powerInterrupted", "allowedTerminalStates",
            "requiredObservedTerminalStates",
        ),
    )
    for key in ("tupleId", "domain", "transactionKind", "storeId", "operationId", "transitionId", "cutpointId"):
        text = _expect_string(item[key], label=f"{label}.{key}", maximum=160)
        if BOUNDARY_ID_RE.fullmatch(text) is None:
            raise ContractError(f"{label}.{key} is not a lowercase token sequence")
    _expect_int(item["executorRole"], label=f"{label}.executorRole", minimum=1, maximum=2)
    if item["faultMode"] not in {"power-loss", "ambiguous-commit-result"}:
        raise ContractError(f"{label}.faultMode is invalid")
    _expect_bool(item["powerInterrupted"], label=f"{label}.powerInterrupted")
    if item["powerInterrupted"] is not (item["faultMode"] == "power-loss"):
        raise ContractError(f"{label} fault mode and power interruption disagree")
    for key in ("allowedTerminalStates", "requiredObservedTerminalStates"):
        states = item[key]
        if type(states) is not list or not 1 <= len(states) <= 2 or len(states) != len(set(states)):
            raise ContractError(f"{label}.{key} must be a unique bounded array")
        if any(state not in {"complete-old", "complete-new"} for state in states):
            raise ContractError(f"{label}.{key} contains an invalid terminal state")
    if not set(item["requiredObservedTerminalStates"]).issubset(item["allowedTerminalStates"]):
        raise ContractError(f"{label} requires a terminal state that is not allowed")
    return item


def _validate_terminal_v2(value: Any, *, label: str) -> dict[str, Any]:
    terminal = _expect_object(
        value,
        label=label,
        keys=(
            "imageRole", "installedImageSha256", "secureVersion", "selectedPartition", "protectedRootKind",
            "protectedRootGeneration", "otaJournalPhase", "storeGeneration", "stateCommitmentSha256",
        ),
    )
    role = _expect_int(terminal["imageRole"], label=f"{label}.imageRole", minimum=1, maximum=2)
    _expect_hex(terminal["installedImageSha256"], label=f"{label}.installedImageSha256", length=64)
    _expect_int(
        terminal["secureVersion"], label=f"{label}.secureVersion", minimum=1, maximum=32
    )
    if terminal["selectedPartition"] != ("ota_0" if role == 1 else "ota_1"):
        raise ContractError(f"{label}.selectedPartition is not bound to imageRole")
    if terminal["protectedRootKind"] not in {"legacy-v4", "v5-capsule-read-only"}:
        raise ContractError(f"{label}.protectedRootKind is invalid")
    _expect_int(
        terminal["protectedRootGeneration"],
        label=f"{label}.protectedRootGeneration",
        minimum=1,
    )
    if terminal["otaJournalPhase"] not in {
        "none", "image-verified", "boot-selected", "running-pending", "health-passed", "confirmed",
        "rescue-return-prepared", "rescue-parked", "rescue-maintenance", "rescue-recovery-maintenance",
        "rescue-return-recovery-maintenance",
    }:
        raise ContractError(f"{label}.otaJournalPhase is invalid")
    _expect_int(terminal["storeGeneration"], label=f"{label}.storeGeneration", minimum=1)
    commitment = _expect_hex(
        terminal["stateCommitmentSha256"], label=f"{label}.stateCommitmentSha256", length=64
    )
    if commitment == ZERO_DIGEST:
        raise ContractError(f"{label}.stateCommitmentSha256 must not be zero")
    return terminal


def _validate_role_pair_member_v2(value: Any, *, expected_role: int, label: str) -> dict[str, Any]:
    role = _expect_object(
        value,
        label=label,
        keys=(
            "imageRole", "releaseSpecSha256", "buildEvidenceSha256", "logicalFirmwareSha256",
            "installedImageSha256", "firmwareSize", "softwareVersion", "secureVersion", "targetPartition",
            "readableSchemaMask",
        ),
    )
    if _expect_int(role["imageRole"], label=f"{label}.imageRole", minimum=1, maximum=2) != expected_role:
        raise ContractError(f"{label}.imageRole is swapped")
    for key in (
        "releaseSpecSha256", "buildEvidenceSha256", "logicalFirmwareSha256", "installedImageSha256"
    ):
        if _expect_hex(role[key], label=f"{label}.{key}", length=64) == ZERO_DIGEST:
            raise ContractError(f"{label}.{key} must not be zero")
    _expect_int(role["firmwareSize"], label=f"{label}.firmwareSize", minimum=1, maximum=32 * 1024 * 1024)
    _expect_int(role["softwareVersion"], label=f"{label}.softwareVersion", minimum=1, maximum=2**64 - 1)
    _expect_int(
        role["secureVersion"], label=f"{label}.secureVersion", minimum=1, maximum=32
    )
    readable_mask = _expect_int(
        role["readableSchemaMask"], label=f"{label}.readableSchemaMask", maximum=2**32 - 1
    )
    if readable_mask != ROLE_READABLE_SCHEMA_MASKS_V2[expected_role]:
        raise ContractError(f"{label}.readableSchemaMask violates the exact image-role contract")
    if role["targetPartition"] != ("ota_0" if expected_role == 1 else "ota_1"):
        raise ContractError(f"{label}.targetPartition is invalid")
    if role["installedImageSha256"] != role["logicalFirmwareSha256"]:
        raise ContractError(f"{label} preproduction installed image must equal the logical image")
    return role


def _validate_pair_receipt_v1(value: Any) -> dict[str, Any]:
    receipt = _expect_object(
        value,
        label="preproduction Role pair receipt",
        keys=(
            "schema", "evidenceClass", "sourceInputManifestSha256", "sourceDateEpoch",
            "toolchainManifestSha256", "productionSignable", "externallySecureBootSigned", "productId",
            "readerAbi", "writerSchema", "journalAbi", "authorityAbi", "featureMask", "sourceSecureVersion",
            "productTrustAnchorSha256", "commonArtifactsSha256", "role1", "role2",
        ),
    )
    if receipt["schema"] != ROLE_PAIR_RECEIPT_SCHEMA_V1:
        raise ContractError("Role pair receipt v1 schema is required for preproduction contract testing")
    if receipt["evidenceClass"] != "preproduction":
        raise ContractError("Role pair receipt v1 is preproduction-only; production-final requires signed receipt v2")
    if receipt["productionSignable"] is not False or receipt["externallySecureBootSigned"] is not False:
        raise ContractError("Role pair receipt v1 must remain preproduction and nonsignable")
    product_id = _expect_hex(receipt["productId"], label="productId", length=32)
    if product_id != RANGELINK_PRODUCT_ID_HEX:
        raise ContractError("Role pair receipt productId is not the exact RangeLink product")
    exact_compatibility = {
        "readerAbi": 5,
        "writerSchema": 4,
        "journalAbi": 1,
        "authorityAbi": 1,
        "featureMask": 0,
    }
    for key, expected in exact_compatibility.items():
        maximum = 2**32 - 1 if key == "featureMask" else 2**16 - 1
        minimum = 0 if key == "featureMask" else 1
        if _expect_int(receipt[key], label=key, minimum=minimum, maximum=maximum) != expected:
            raise ContractError(f"Role pair receipt {key} violates the exact Phase-2 contract")
    source_secure_version = _expect_int(
        receipt["sourceSecureVersion"], label="sourceSecureVersion", minimum=1, maximum=32
    )
    for key in (
        "sourceInputManifestSha256", "toolchainManifestSha256", "productTrustAnchorSha256",
        "commonArtifactsSha256",
    ):
        if _expect_hex(receipt[key], label=key, length=64) == ZERO_DIGEST:
            raise ContractError(f"{key} must not be zero")
    epoch = _expect_string(receipt["sourceDateEpoch"], label="sourceDateEpoch", maximum=12)
    if re.fullmatch(r"[1-9][0-9]{0,11}", epoch) is None:
        raise ContractError("sourceDateEpoch must be a positive canonical decimal string")
    role1 = _validate_role_pair_member_v2(receipt["role1"], expected_role=1, label="role1")
    role2 = _validate_role_pair_member_v2(receipt["role2"], expected_role=2, label="role2")
    if role1["installedImageSha256"] == role2["installedImageSha256"]:
        raise ContractError("Role-1 and Role-2 installed images must differ")
    if role1["secureVersion"] != role2["secureVersion"]:
        raise ContractError("Role pair secureVersion must match")
    if role1["secureVersion"] != source_secure_version:
        raise ContractError("Role pair secureVersion must equal sourceSecureVersion")
    return receipt


def _validate_adapter_config_v2(value: Any) -> tuple[list[str], int, str, str]:
    config = _expect_object(
        value,
        label="adapter config v2",
        keys=(
            "schema", "adapterId", "adapterVersion", "argv", "fileReceipts", "timeoutSeconds",
            "supportedRequestSchemas", "qualificationMatrixSha256", "calibrationReceiptArgumentIndex",
            "calibrationReceiptSha256",
        ),
    )
    if config["schema"] != ADAPTER_CONFIG_SCHEMA_V2:
        raise ContractError("adapter config v2 schema is required")
    legacy_view = {
        "schema": ADAPTER_CONFIG_SCHEMA_V1,
        "adapterId": config["adapterId"],
        "adapterVersion": config["adapterVersion"],
        "argv": config["argv"],
        "fileReceipts": config["fileReceipts"],
        "timeoutSeconds": config["timeoutSeconds"],
    }
    argv, timeout, adapter_id, adapter_version = _validate_adapter_config(legacy_view)
    if config["supportedRequestSchemas"] != [ADAPTER_REQUEST_SCHEMA_V2]:
        raise ContractError("adapter does not exclusively support the required v2 request schema")
    if _expect_hex(
        config["qualificationMatrixSha256"], label="qualificationMatrixSha256", length=64
    ) != QUALIFICATION_MATRIX_SHA256_V2:
        raise ContractError("adapter is not calibrated for the immutable Phase-2 qualification matrix")
    calibration_index = _expect_int(
        config["calibrationReceiptArgumentIndex"],
        label="calibrationReceiptArgumentIndex",
        maximum=len(argv) - 1,
    )
    calibration_digest = _expect_hex(
        config["calibrationReceiptSha256"], label="calibrationReceiptSha256", length=64
    )
    if calibration_digest == ZERO_DIGEST:
        raise ContractError("calibrationReceiptSha256 must not be zero")
    matching = [
        receipt for receipt in config["fileReceipts"]
        if receipt["argumentIndex"] == calibration_index and receipt["sha256"] == calibration_digest
    ]
    if len(matching) != 1:
        raise ContractError("calibration receipt is not an immutable adapter argv file")
    return argv, timeout, adapter_id, adapter_version


def _terminal_binding_v2(
    *, role: dict[str, Any], tuple_sha256: str, release_pair_sha256: str,
    credential_continuity: str, credential_generation: int, terminal_state: str
) -> dict[str, Any]:
    image_role = role["imageRole"]
    commitment = _object_digest(
        {
            "schema": "rangelink.power-cut-terminal-binding.v2",
            "releasePairReceiptSha256": release_pair_sha256,
            "tupleSha256": tuple_sha256,
            "terminalState": terminal_state,
            "credentialContinuitySha256": credential_continuity,
            "credentialGeneration": credential_generation,
        }
    )
    return {
        "imageRole": image_role,
        "installedImageSha256": role["installedImageSha256"],
        "secureVersion": role["secureVersion"],
        "selectedPartition": role["targetPartition"],
        "protectedRootKind": "legacy-v4" if terminal_state == "complete-old" else "v5-capsule-read-only",
        "protectedRootGeneration": 1 if terminal_state == "complete-old" else 2,
        "otaJournalPhase": "confirmed",
        "storeGeneration": 1 if terminal_state == "complete-old" else 2,
        "stateCommitmentSha256": commitment,
    }


def _terminal_roles_for_tuple_v2(
    item: dict[str, Any], release_pair: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    if item["domain"] == "persistent-writer":
        role = release_pair[f"role{item['executorRole']}"]
        return role, role
    if item["domain"] == "workflow":
        return release_pair["role1"], release_pair["role1"]
    cutpoint = item["cutpointId"]
    if "return" in cutpoint or cutpoint.startswith("rollback-"):
        return release_pair["role2"], release_pair["role1"]
    return release_pair["role1"], release_pair["role2"]


def _validate_manifest_v2(value: Any) -> dict[str, Any]:
    _checked_in_qualification_matrix_v2()
    manifest = _expect_object(
        value,
        label="manifest v2",
        keys=(
            "schema", "campaignId", "devicePseudonym", "adapterBinding", "releasePair",
            "credentialBaseline", "qualificationMatrix", "evidencePolicy",
        ),
    )
    if manifest["schema"] != MANIFEST_SCHEMA_V2:
        raise ContractError("manifest v2 schema is required")
    campaign_id = _expect_hex(manifest["campaignId"], label="campaignId", length=32)
    pseudonym = _expect_hex(manifest["devicePseudonym"], label="devicePseudonym", length=32)
    if campaign_id == "0" * 32 or pseudonym == "0" * 32:
        raise ContractError("campaignId and devicePseudonym must be non-zero random values")
    adapter = _expect_object(
        manifest["adapterBinding"],
        label="adapterBinding",
        keys=("configSha256", "id", "version", "calibrationReceiptSha256"),
    )
    for key in ("configSha256", "calibrationReceiptSha256"):
        if _expect_hex(adapter[key], label=f"adapterBinding.{key}", length=64) == ZERO_DIGEST:
            raise ContractError(f"adapterBinding.{key} must not be zero")
    adapter_id = _expect_string(adapter["id"], label="adapterBinding.id", maximum=64)
    adapter_version = _expect_string(adapter["version"], label="adapterBinding.version", maximum=64)
    if ADAPTER_ID_RE.fullmatch(adapter_id) is None or ADAPTER_VERSION_RE.fullmatch(adapter_version) is None:
        raise ContractError("adapter binding identity or semantic version is invalid")

    release_pair = _expect_object(
        manifest["releasePair"],
        label="releasePair",
        keys=(
            "receiptSha256", "schema", "evidenceClass", "sourceInputManifestSha256", "sourceDateEpoch",
            "toolchainManifestSha256", "productionSignable", "externallySecureBootSigned", "productId",
            "readerAbi", "writerSchema", "journalAbi", "authorityAbi", "featureMask", "sourceSecureVersion",
            "productTrustAnchorSha256", "commonArtifactsSha256", "role1", "role2",
        ),
    )
    receipt_sha256 = _expect_hex(release_pair["receiptSha256"], label="releasePair.receiptSha256", length=64)
    receipt_value = {key: release_pair[key] for key in release_pair if key != "receiptSha256"}
    _validate_pair_receipt_v1(receipt_value)
    if _object_digest(receipt_value) != receipt_sha256:
        raise ContractError("releasePair receipt digest does not bind its exact canonical content")

    credential = _expect_object(
        manifest["credentialBaseline"],
        label="credentialBaseline",
        keys=("continuitySha256", "generation"),
    )
    continuity = _expect_hex(
        credential["continuitySha256"], label="credentialBaseline.continuitySha256", length=64
    )
    if continuity == ZERO_DIGEST:
        raise ContractError("credentialBaseline.continuitySha256 must not be zero")
    generation = _expect_int(
        credential["generation"], label="credentialBaseline.generation", minimum=1
    )

    qualification = _expect_object(
        manifest["qualificationMatrix"],
        label="qualificationMatrix",
        keys=("schema", "matrixSha256", "minimumRepetitionsPerTuple", "tupleBindings"),
    )
    if qualification["schema"] != QUALIFICATION_MATRIX_SCHEMA_V2:
        raise ContractError("qualification matrix schema is invalid")
    if _expect_hex(
        qualification["matrixSha256"], label="qualificationMatrix.matrixSha256", length=64
    ) != QUALIFICATION_MATRIX_SHA256_V2:
        raise ContractError(
            f"manifest is not bound to the immutable {PRODUCTION_TUPLE_COUNT}-tuple matrix"
        )
    if _expect_int(
        qualification["minimumRepetitionsPerTuple"],
        label="qualificationMatrix.minimumRepetitionsPerTuple",
        minimum=MINIMUM_REPETITIONS,
        maximum=MINIMUM_REPETITIONS,
    ) != MINIMUM_REPETITIONS:
        raise ContractError("v2 qualification requires exactly 100 repetitions per tuple")
    bindings = qualification["tupleBindings"]
    expected_tuples = _qualification_tuples_v2()
    if type(bindings) is not list or len(bindings) != len(expected_tuples):
        raise ContractError(
            f"manifest must bind the exact {PRODUCTION_TUPLE_COUNT}-tuple census"
        )
    for index, (raw_binding, expected_tuple) in enumerate(zip(bindings, expected_tuples, strict=True)):
        binding = _expect_object(
            raw_binding,
            label=f"tupleBindings[{index}]",
            keys=("tupleId", "tupleSha256", "repetitions", "oldTerminal", "newTerminal"),
        )
        tuple_sha256 = _object_digest(expected_tuple)
        if binding["tupleId"] != expected_tuple["tupleId"] or binding["tupleSha256"] != tuple_sha256:
            raise ContractError("manifest tuple binding differs from the immutable ordered matrix")
        if _expect_int(
            binding["repetitions"], label=f"tupleBindings[{index}].repetitions",
            minimum=MINIMUM_REPETITIONS, maximum=MINIMUM_REPETITIONS,
        ) != MINIMUM_REPETITIONS:
            raise ContractError("every v2 tuple must have exactly 100 repetitions")
        old_terminal = _validate_terminal_v2(binding["oldTerminal"], label=f"tupleBindings[{index}].oldTerminal")
        new_terminal = _validate_terminal_v2(binding["newTerminal"], label=f"tupleBindings[{index}].newTerminal")
        old_role, new_role = _terminal_roles_for_tuple_v2(expected_tuple, release_pair)
        expected_old = _terminal_binding_v2(
            role=old_role,
            tuple_sha256=tuple_sha256,
            release_pair_sha256=receipt_sha256,
            credential_continuity=continuity,
            credential_generation=generation,
            terminal_state="complete-old",
        )
        expected_new = _terminal_binding_v2(
            role=new_role,
            tuple_sha256=tuple_sha256,
            release_pair_sha256=receipt_sha256,
            credential_continuity=continuity,
            credential_generation=generation,
            terminal_state="complete-new",
        )
        if old_terminal != expected_old or new_terminal != expected_new or old_terminal == new_terminal:
            raise ContractError("manifest terminal profiles are not deterministically bound to tuple and release pair")
    policy = _expect_object(
        manifest["evidencePolicy"],
        label="evidencePolicy",
        keys=("policy", "rawEvidenceInCampaignBundle", "adapterStderrInCampaignBundle"),
    )
    if policy != {
        "policy": "privacy-safe-digest-only-v2",
        "rawEvidenceInCampaignBundle": False,
        "adapterStderrInCampaignBundle": False,
    }:
        raise ContractError("manifest evidence policy is not the required v2 fail-closed policy")
    return manifest


def _read_manifest_v2(path: Path, *, allow_preproduction_pair: bool) -> tuple[dict[str, Any], bytes, str]:
    raw = _read_regular(path, label="campaign manifest v2")
    manifest = _validate_manifest_v2(_parse_json_bytes(raw, label="campaign manifest v2"))
    if manifest["releasePair"]["evidenceClass"] == "preproduction" and not allow_preproduction_pair:
        raise ContractError(
            "preproduction Role pair requires explicit --allow-preproduction-pair and is never production qualifying"
        )
    return manifest, raw, _digest_bytes(raw)


def _revalidate_adapter_binding_v2(
    path: Path, expected_raw: bytes, expected_value: dict[str, Any], manifest: dict[str, Any]
) -> tuple[list[str], int]:
    current_raw = _read_regular(path, label="adapter config v2", require_private=True)
    if current_raw != expected_raw:
        raise ContractError("adapter config changed after campaign authorization")
    current_value = _parse_json_bytes(current_raw, label="adapter config v2")
    if current_value != expected_value:
        raise ContractError("adapter config changed after campaign authorization")
    argv, timeout, adapter_id, adapter_version = _validate_adapter_config_v2(current_value)
    binding = manifest["adapterBinding"]
    if (
        _digest_bytes(current_raw) != binding["configSha256"]
        or adapter_id != binding["id"]
        or adapter_version != binding["version"]
        or current_value["calibrationReceiptSha256"] != binding["calibrationReceiptSha256"]
        or current_value["qualificationMatrixSha256"] != manifest["qualificationMatrix"]["matrixSha256"]
    ):
        raise ContractError("adapter config is not the exact manifest-authorized calibrated adapter")
    return argv, timeout


def _expected_cases_v2(
    manifest: dict[str, Any]
) -> list[tuple[dict[str, Any], dict[str, Any], int]]:
    cases: list[tuple[dict[str, Any], dict[str, Any], int]] = []
    tuples = _qualification_tuples_v2()
    bindings = manifest["qualificationMatrix"]["tupleBindings"]
    for item, binding in zip(tuples, bindings, strict=True):
        for repetition in range(1, binding["repetitions"] + 1):
            cases.append((item, binding, repetition))
    if len(cases) != PRODUCTION_CASE_COUNT:
        raise ContractError(
            f"v2 campaign does not contain the exact bounded {PRODUCTION_CASE_COUNT:,} cases"
        )
    return cases


def _make_request_v2(
    manifest: dict[str, Any], manifest_digest: str, sequence: int, item: dict[str, Any],
    binding: dict[str, Any], repetition: int, previous: str
) -> dict[str, Any]:
    adapter = manifest["adapterBinding"]
    credential = manifest["credentialBaseline"]
    base = {
        "schema": ADAPTER_REQUEST_SCHEMA_V2,
        "manifestDigestSha256": manifest_digest,
        "campaignId": manifest["campaignId"],
        "devicePseudonym": manifest["devicePseudonym"],
        "adapterConfigSha256": adapter["configSha256"],
        "adapterId": adapter["id"],
        "adapterVersion": adapter["version"],
        "releasePairReceiptSha256": manifest["releasePair"]["receiptSha256"],
        "qualificationMatrixSha256": manifest["qualificationMatrix"]["matrixSha256"],
        "credentialContinuitySha256": credential["continuitySha256"],
        "credentialGeneration": credential["generation"],
        "sequence": sequence,
        "tuple": item,
        "tupleSha256": binding["tupleSha256"],
        "repetition": repetition,
        "oldTerminal": binding["oldTerminal"],
        "newTerminal": binding["newTerminal"],
        "previousRecordDigestSha256": previous,
    }
    return {**base, "invocationId": _object_digest(base)}


def _boundary_witness_digest_v2(result: dict[str, Any]) -> str:
    return _object_digest(
        {
            "schema": "rangelink.power-cut-boundary-witness.v2",
            "invocationId": result["invocationId"],
            "tupleSha256": result["tupleSha256"],
            "faultModeObserved": result["faultModeObserved"],
            "boundaryReached": result["boundaryReached"],
            "faultApplied": result["faultApplied"],
            "powerInterrupted": result["powerInterrupted"],
            "observedTerminal": result["observedTerminal"],
            "observedCredentialContinuitySha256": result["observedCredentialContinuitySha256"],
            "observedCredentialGeneration": result["observedCredentialGeneration"],
            "recoveryState": result["recoveryState"],
            "retiredOldAccepted": result["retiredOldAccepted"],
            "evidenceDigestSha256": result["evidenceDigestSha256"],
            "evidenceByteLength": result["evidenceByteLength"],
        }
    )


def _validate_adapter_result_v2(value: Any, request: dict[str, Any]) -> tuple[dict[str, Any], str]:
    result = _expect_object(
        value,
        label="adapter result v2",
        keys=(
            "schema", "invocationId", "tupleSha256", "faultModeObserved", "boundaryReached", "faultApplied",
            "powerInterrupted", "boundaryWitnessSha256", "observedTerminal",
            "observedCredentialContinuitySha256", "observedCredentialGeneration", "recoveryState",
            "retiredOldAccepted", "bootCount", "durationMs", "evidenceDigestSha256", "evidenceByteLength",
        ),
    )
    if result["schema"] != ADAPTER_RESULT_SCHEMA_V2:
        raise ContractError("adapter result v2 schema is required")
    if _expect_hex(result["invocationId"], label="invocationId", length=64) != request["invocationId"]:
        raise ContractError("adapter result is not bound to the pending invocation")
    if _expect_hex(result["tupleSha256"], label="tupleSha256", length=64) != request["tupleSha256"]:
        raise ContractError("adapter result is not bound to the pending immutable tuple")
    if result["faultModeObserved"] != request["tuple"]["faultMode"]:
        raise ContractError("adapter did not report the requested fault mode")
    boundary_reached = _expect_bool(result["boundaryReached"], label="boundaryReached")
    fault_applied = _expect_bool(result["faultApplied"], label="faultApplied")
    interrupted = _expect_bool(result["powerInterrupted"], label="powerInterrupted")
    if interrupted is not request["tuple"]["powerInterrupted"]:
        raise ContractError("adapter power interruption does not match the tuple contract")
    witness = _expect_hex(result["boundaryWitnessSha256"], label="boundaryWitnessSha256", length=64)
    if witness == ZERO_DIGEST or witness != _boundary_witness_digest_v2(result):
        raise ContractError("boundary witness is missing or is not derived from the physical fault observation")
    observed_terminal = _validate_terminal_v2(result["observedTerminal"], label="observedTerminal")
    if observed_terminal == request["oldTerminal"]:
        terminal_state = "complete-old"
    elif observed_terminal == request["newTerminal"]:
        terminal_state = "complete-new"
    else:
        raise ContractError("observed terminal is neither the exact old nor exact new committed state")
    observed_credential = _expect_hex(
        result["observedCredentialContinuitySha256"],
        label="observedCredentialContinuitySha256",
        length=64,
    )
    if observed_credential == ZERO_DIGEST:
        raise ContractError("observed credential continuity digest must not be zero")
    _expect_int(
        result["observedCredentialGeneration"],
        label="observedCredentialGeneration",
        minimum=1,
    )
    if result["recoveryState"] not in {"clear", "sticky"}:
        raise ContractError("recoveryState is invalid")
    _expect_bool(result["retiredOldAccepted"], label="retiredOldAccepted")
    _expect_int(result["bootCount"], label="bootCount", minimum=1, maximum=10_000)
    _expect_int(result["durationMs"], label="durationMs", minimum=1, maximum=86_400_000)
    evidence_digest = _expect_hex(result["evidenceDigestSha256"], label="evidenceDigestSha256", length=64)
    if evidence_digest == ZERO_DIGEST:
        raise ContractError("evidenceDigestSha256 must not be zero")
    _expect_int(result["evidenceByteLength"], label="evidenceByteLength", minimum=1)
    if not boundary_reached or not fault_applied:
        # These values are retained in the record so the failed physical
        # observation remains auditable, but it can never pass qualification.
        return result, terminal_state
    return result, terminal_state


def _make_record_v2(request: dict[str, Any], result: dict[str, Any], terminal_state: str) -> dict[str, Any]:
    credential_retained = (
        result["observedCredentialContinuitySha256"] == request["credentialContinuitySha256"]
        and result["observedCredentialGeneration"] == request["credentialGeneration"]
    )
    passed = (
        result["boundaryReached"] is True
        and result["faultApplied"] is True
        and result["powerInterrupted"] is request["tuple"]["powerInterrupted"]
        and terminal_state in request["tuple"]["allowedTerminalStates"]
        and credential_retained
        and result["recoveryState"] == "clear"
        and result["retiredOldAccepted"] is False
    )
    base = {
        "schema": RECORD_SCHEMA_V2,
        "manifestDigestSha256": request["manifestDigestSha256"],
        "campaignId": request["campaignId"],
        "devicePseudonym": request["devicePseudonym"],
        "adapterConfigSha256": request["adapterConfigSha256"],
        "adapterId": request["adapterId"],
        "adapterVersion": request["adapterVersion"],
        "releasePairReceiptSha256": request["releasePairReceiptSha256"],
        "qualificationMatrixSha256": request["qualificationMatrixSha256"],
        "credentialContinuitySha256": request["credentialContinuitySha256"],
        "credentialGeneration": request["credentialGeneration"],
        "sequence": request["sequence"],
        "tuple": request["tuple"],
        "tupleSha256": request["tupleSha256"],
        "repetition": request["repetition"],
        "oldTerminal": request["oldTerminal"],
        "newTerminal": request["newTerminal"],
        "previousRecordDigestSha256": request["previousRecordDigestSha256"],
        "invocationId": request["invocationId"],
        "faultModeObserved": result["faultModeObserved"],
        "boundaryReached": result["boundaryReached"],
        "faultApplied": result["faultApplied"],
        "powerInterrupted": result["powerInterrupted"],
        "boundaryWitnessSha256": result["boundaryWitnessSha256"],
        "observedTerminal": result["observedTerminal"],
        "terminalState": terminal_state,
        "observedCredentialContinuitySha256": result["observedCredentialContinuitySha256"],
        "observedCredentialGeneration": result["observedCredentialGeneration"],
        "credentialRetained": credential_retained,
        "recoveryState": result["recoveryState"],
        "retiredOldAccepted": result["retiredOldAccepted"],
        "bootCount": result["bootCount"],
        "durationMs": result["durationMs"],
        "evidenceDigestSha256": result["evidenceDigestSha256"],
        "evidenceByteLength": result["evidenceByteLength"],
        "passed": passed,
    }
    return {**base, "recordDigestSha256": _object_digest(base)}


def _validate_record_v2(value: Any, request: dict[str, Any]) -> dict[str, Any]:
    request_keys = set(request) - {"schema"}
    result_keys = {
        "faultModeObserved", "boundaryReached", "faultApplied", "powerInterrupted", "boundaryWitnessSha256",
        "observedTerminal", "observedCredentialContinuitySha256", "observedCredentialGeneration",
        "recoveryState", "retiredOldAccepted", "bootCount", "durationMs", "evidenceDigestSha256",
        "evidenceByteLength",
    }
    derived_keys = {"terminalState", "credentialRetained", "passed", "recordDigestSha256"}
    record = _expect_object(
        value,
        label="campaign record v2",
        keys={"schema"} | request_keys | result_keys | derived_keys,
    )
    if record["schema"] != RECORD_SCHEMA_V2:
        raise ContractError("campaign record v2 schema is required")
    for key in request_keys:
        if record[key] != request[key]:
            raise ContractError("campaign record does not match its exact expected v2 request")
    result = {"schema": ADAPTER_RESULT_SCHEMA_V2, **{key: record[key] for key in result_keys}}
    result["invocationId"] = record["invocationId"]
    result["tupleSha256"] = record["tupleSha256"]
    validated_result, terminal_state = _validate_adapter_result_v2(result, request)
    expected = _make_record_v2(request, validated_result, terminal_state)
    if record != expected:
        raise ContractError("campaign record digest or derived v2 result is invalid")
    return record


def _read_records_v2(path: Path, manifest: dict[str, Any], manifest_digest: str) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    raw = _read_regular(path, label="campaign record chain v2", maximum=256 * 1024 * 1024)
    if raw and not raw.endswith(b"\n"):
        raise ContractError("campaign record chain has a truncated final record")
    lines = raw.splitlines(keepends=True)
    cases = _expected_cases_v2(manifest)
    if len(lines) > len(cases):
        raise ContractError("campaign record chain contains excess records")
    records: list[dict[str, Any]] = []
    evidence_digests: set[str] = set()
    witness_digests: set[str] = set()
    previous = ZERO_DIGEST
    for sequence, line in enumerate(lines):
        item, binding, repetition = cases[sequence]
        request = _make_request_v2(
            manifest, manifest_digest, sequence, item, binding, repetition, previous
        )
        record = _validate_record_v2(_parse_json_bytes(line, label="campaign record v2"), request)
        if record["evidenceDigestSha256"] in evidence_digests:
            raise ContractError("sanitized evidence digest was reused for a distinct invocation")
        if record["boundaryWitnessSha256"] in witness_digests:
            raise ContractError("boundary witness digest was reused for a distinct invocation")
        evidence_digests.add(record["evidenceDigestSha256"])
        witness_digests.add(record["boundaryWitnessSha256"])
        records.append(record)
        previous = record["recordDigestSha256"]
    return records


def _load_pending_v2(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    value = _parse_json_bytes(_read_regular(path, label="pending request v2"), label="pending request v2")
    expected_keys = {
        "schema", "manifestDigestSha256", "campaignId", "devicePseudonym", "adapterConfigSha256",
        "adapterId", "adapterVersion", "releasePairReceiptSha256", "qualificationMatrixSha256",
        "credentialContinuitySha256", "credentialGeneration", "sequence", "tuple", "tupleSha256",
        "repetition", "oldTerminal", "newTerminal", "previousRecordDigestSha256", "invocationId",
    }
    pending = _expect_object(value, label="pending request v2", keys=expected_keys)
    if pending["schema"] != ADAPTER_REQUEST_SCHEMA_V2:
        raise ContractError("pending request is not v2")
    return pending


def _run_adapter_v2(argv: list[str], timeout: int, request: dict[str, Any]) -> tuple[dict[str, Any], str]:
    safe_environment = {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
    try:
        completed = subprocess.run(
            argv,
            input=_canonical_bytes(request),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=safe_environment,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ContractError("adapter execution failed or timed out; no adapter output was retained") from exc
    if len(completed.stdout) > MAX_ADAPTER_OUTPUT_BYTES or len(completed.stderr) > MAX_ADAPTER_OUTPUT_BYTES:
        raise ContractError("adapter output exceeded the privacy-safe size bound; no adapter output was retained")
    if completed.returncode != 0:
        raise ContractError("adapter returned failure; stdout and stderr were discarded without logging")
    result = _parse_json_bytes(completed.stdout, label="adapter result v2")
    return _validate_adapter_result_v2(result, request)


def _summary_v2(
    manifest: dict[str, Any], manifest_digest: str, records: list[dict[str, Any]]
) -> dict[str, Any]:
    coverage: list[dict[str, Any]] = []
    by_tuple: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        by_tuple.setdefault(record["tupleSha256"], []).append(record)
    for item, binding in zip(
        _qualification_tuples_v2(), manifest["qualificationMatrix"]["tupleBindings"], strict=True
    ):
        matching = by_tuple.get(binding["tupleSha256"], [])
        complete_old = sum(record["terminalState"] == "complete-old" for record in matching)
        complete_new = sum(record["terminalState"] == "complete-new" for record in matching)
        passed_count = sum(record["passed"] is True for record in matching)
        observed = {
            terminal for terminal, count in (
                ("complete-old", complete_old), ("complete-new", complete_new)
            ) if count > 0
        }
        coverage_passed = (
            len(matching) == binding["repetitions"]
            and passed_count == len(matching)
            and set(item["requiredObservedTerminalStates"]).issubset(observed)
        )
        coverage.append(
            {
                "tupleId": item["tupleId"],
                "tupleSha256": binding["tupleSha256"],
                "repetitions": len(matching),
                "completeOldCount": complete_old,
                "completeNewCount": complete_new,
                "passedCount": passed_count,
                "requiredObservedTerminalStates": item["requiredObservedTerminalStates"],
                "coveragePassed": coverage_passed,
            }
        )
    expected_count = PRODUCTION_CASE_COUNT
    passed_count = sum(record["passed"] is True for record in records)
    campaign_passed = (
        len(records) == expected_count
        and passed_count == expected_count
        and all(item["coveragePassed"] for item in coverage)
    )
    return {
        "schema": SUMMARY_SCHEMA_V2,
        "manifestDigestSha256": manifest_digest,
        "campaignId": manifest["campaignId"],
        "devicePseudonym": manifest["devicePseudonym"],
        "adapterConfigSha256": manifest["adapterBinding"]["configSha256"],
        "adapterId": manifest["adapterBinding"]["id"],
        "adapterVersion": manifest["adapterBinding"]["version"],
        "releasePairReceiptSha256": manifest["releasePair"]["receiptSha256"],
        "qualificationMatrixSha256": manifest["qualificationMatrix"]["matrixSha256"],
        "totalTuples": PRODUCTION_TUPLE_COUNT,
        "minimumRepetitionsPerTuple": MINIMUM_REPETITIONS,
        "expectedRecordCount": expected_count,
        "recordCount": len(records),
        "passedCount": passed_count,
        "failedCount": len(records) - passed_count,
        "firstRecordDigestSha256": records[0]["recordDigestSha256"] if records else ZERO_DIGEST,
        "finalRecordDigestSha256": records[-1]["recordDigestSha256"] if records else ZERO_DIGEST,
        "coverage": coverage,
        "productionQualification": False,
        "passed": campaign_passed,
    }


def command_adapter_config_v2(arguments: argparse.Namespace) -> int:
    _checked_in_qualification_matrix_v2()
    output = _lexical_absolute(arguments.output, label="adapter config output", leaf_may_be_missing=True)
    calibration_path = _lexical_absolute(arguments.calibration_receipt, label="adapter calibration receipt")
    calibration_receipt = _file_receipt(calibration_path, label="adapter calibration receipt")
    argv = list(arguments.argv)
    if argv and argv[0] == "--":
        argv = argv[1:]
    indices = [index for index, value in enumerate(argv) if value == str(calibration_path)]
    if len(indices) != 1:
        raise ContractError("the calibration receipt must appear exactly once as an absolute adapter argv file")
    calibration_index = indices[0]
    receipts: list[dict[str, Any]] = []
    for index, argument in enumerate(argv):
        candidate = Path(argument)
        if candidate.is_absolute():
            try:
                candidate_stat = candidate.lstat()
            except OSError:
                continue
            if stat.S_ISREG(candidate_stat.st_mode):
                receipts.append(
                    {"argumentIndex": index, **_file_receipt(candidate, label=f"adapter argv[{index}] file")}
                )
    value = {
        "schema": ADAPTER_CONFIG_SCHEMA_V2,
        "adapterId": arguments.adapter_id,
        "adapterVersion": arguments.adapter_version,
        "argv": argv,
        "fileReceipts": receipts,
        "timeoutSeconds": arguments.timeout_seconds,
        "supportedRequestSchemas": [ADAPTER_REQUEST_SCHEMA_V2],
        "qualificationMatrixSha256": QUALIFICATION_MATRIX_SHA256_V2,
        "calibrationReceiptArgumentIndex": calibration_index,
        "calibrationReceiptSha256": calibration_receipt["sha256"],
    }
    _validate_adapter_config_v2(value)
    if output.exists():
        raise ContractError("refusing to overwrite an existing adapter config")
    output.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(output, _canonical_bytes(value))
    print(f"created canonical v2 adapter config: {output}")
    return 0


def command_init_v2(arguments: argparse.Namespace) -> int:
    _checked_in_qualification_matrix_v2()
    if arguments.repetitions != MINIMUM_REPETITIONS:
        raise ContractError(
            f"v2 has an immutable {PRODUCTION_CASE_COUNT:,}-case census: exactly 100 repetitions per tuple"
        )
    output = _lexical_absolute(arguments.output, label="manifest output", leaf_may_be_missing=True)
    adapter_path = _lexical_absolute(arguments.adapter_config, label="adapter config v2")
    adapter_raw = _read_regular(adapter_path, label="adapter config v2", require_private=True)
    adapter_value = _parse_json_bytes(adapter_raw, label="adapter config v2")
    _, _, adapter_id, adapter_version = _validate_adapter_config_v2(adapter_value)
    receipt_path = _lexical_absolute(arguments.release_pair_receipt, label="Role pair receipt")
    receipt_raw = _read_regular(receipt_path, label="Role pair receipt", require_private=True)
    receipt_value = _validate_pair_receipt_v1(
        _parse_json_bytes(receipt_raw, label="Role pair receipt")
    )
    if not arguments.allow_preproduction_pair:
        raise ContractError(
            "Role pair receipt v1 is preproduction-only; use --allow-preproduction-pair only for nonqualifying contract tests"
        )
    receipt_sha256 = _digest_bytes(receipt_raw)
    credential_continuity = _expect_hex(
        arguments.credential_baseline_sha256,
        label="credential baseline SHA-256",
        length=64,
    )
    if credential_continuity == ZERO_DIGEST:
        raise ContractError("credential baseline SHA-256 must not be zero")
    credential_generation = _expect_int(
        arguments.credential_generation,
        label="credential generation",
        minimum=1,
    )
    release_pair = {"receiptSha256": receipt_sha256, **receipt_value}
    bindings: list[dict[str, Any]] = []
    for item in _qualification_tuples_v2():
        tuple_sha256 = _object_digest(item)
        old_role, new_role = _terminal_roles_for_tuple_v2(item, release_pair)
        bindings.append(
            {
                "tupleId": item["tupleId"],
                "tupleSha256": tuple_sha256,
                "repetitions": MINIMUM_REPETITIONS,
                "oldTerminal": _terminal_binding_v2(
                    role=old_role,
                    tuple_sha256=tuple_sha256,
                    release_pair_sha256=receipt_sha256,
                    credential_continuity=credential_continuity,
                    credential_generation=credential_generation,
                    terminal_state="complete-old",
                ),
                "newTerminal": _terminal_binding_v2(
                    role=new_role,
                    tuple_sha256=tuple_sha256,
                    release_pair_sha256=receipt_sha256,
                    credential_continuity=credential_continuity,
                    credential_generation=credential_generation,
                    terminal_state="complete-new",
                ),
            }
        )
    manifest = {
        "schema": MANIFEST_SCHEMA_V2,
        "campaignId": secrets.token_hex(16),
        "devicePseudonym": secrets.token_hex(16),
        "adapterBinding": {
            "configSha256": _digest_bytes(adapter_raw),
            "id": adapter_id,
            "version": adapter_version,
            "calibrationReceiptSha256": adapter_value["calibrationReceiptSha256"],
        },
        "releasePair": release_pair,
        "credentialBaseline": {
            "continuitySha256": credential_continuity,
            "generation": credential_generation,
        },
        "qualificationMatrix": {
            "schema": QUALIFICATION_MATRIX_SCHEMA_V2,
            "matrixSha256": QUALIFICATION_MATRIX_SHA256_V2,
            "minimumRepetitionsPerTuple": MINIMUM_REPETITIONS,
            "tupleBindings": bindings,
        },
        "evidencePolicy": {
            "policy": "privacy-safe-digest-only-v2",
            "rawEvidenceInCampaignBundle": False,
            "adapterStderrInCampaignBundle": False,
        },
    }
    _validate_manifest_v2(manifest)
    if output.exists():
        raise ContractError("refusing to overwrite an existing manifest")
    output.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(output, _canonical_bytes(manifest))
    print(f"created canonical nonqualifying v2 contract-test manifest: {output}")
    return 0


def command_run_v2(arguments: argparse.Namespace) -> int:
    manifest_path = _lexical_absolute(arguments.manifest, label="campaign manifest v2")
    adapter_path = _lexical_absolute(arguments.adapter_config, label="adapter config v2")
    manifest, manifest_raw, manifest_digest = _read_manifest_v2(
        manifest_path, allow_preproduction_pair=arguments.allow_preproduction_pair
    )
    adapter_raw = _read_regular(adapter_path, label="adapter config v2", require_private=True)
    adapter_value = _parse_json_bytes(adapter_raw, label="adapter config v2")
    adapter_argv, adapter_timeout = _revalidate_adapter_binding_v2(
        adapter_path, adapter_raw, adapter_value, manifest
    )
    output = _lexical_absolute(arguments.output, label="campaign output", leaf_may_be_missing=True)
    records_path, pending_path, summary_path = _prepare_output(output, manifest_raw)
    lock_path = output / "campaign.lock"
    lock_flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        lock_flags |= os.O_NOFOLLOW
    lock_descriptor = os.open(lock_path, lock_flags, 0o600)
    try:
        lock_stat = os.fstat(lock_descriptor)
        if not stat.S_ISREG(lock_stat.st_mode) or stat.S_IMODE(lock_stat.st_mode) & 0o077:
            raise ContractError("campaign lock must be a private regular file")
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ContractError("another campaign process owns this output directory") from exc
        records = _read_records_v2(records_path, manifest, manifest_digest)
        evidence_digests = {record["evidenceDigestSha256"] for record in records}
        witness_digests = {record["boundaryWitnessSha256"] for record in records}
        if any(not record["passed"] for record in records):
            raise ContractError("campaign contains a failed invariant and cannot resume")
        cases = _expected_cases_v2(manifest)
        pending = _load_pending_v2(pending_path)
        if pending is not None and pending["sequence"] == len(records) - 1 and records:
            last = records[-1]
            item, binding, repetition = cases[last["sequence"]]
            expected_stale = _make_request_v2(
                manifest,
                manifest_digest,
                last["sequence"],
                item,
                binding,
                repetition,
                last["previousRecordDigestSha256"],
            )
            if pending != expected_stale:
                raise ContractError("stale pending request does not match the committed v2 record")
            pending_path.unlink()
            pending = None
        if len(records) == len(cases):
            if pending is not None:
                raise ContractError("completed campaign has an unexpected pending request")
            summary = _summary_v2(manifest, manifest_digest, records)
            _atomic_write(summary_path, _canonical_bytes(summary))
            if not summary["passed"]:
                raise ContractError("completed campaign lacks required per-tuple terminal outcome coverage")
            print(f"nonqualifying preproduction campaign already complete: {summary_path}")
            return 0
        invocation_limit = arguments.max_invocations
        invoked = 0
        while len(records) < len(cases) and (invocation_limit is None or invoked < invocation_limit):
            sequence = len(records)
            item, binding, repetition = cases[sequence]
            previous = records[-1]["recordDigestSha256"] if records else ZERO_DIGEST
            expected_request = _make_request_v2(
                manifest, manifest_digest, sequence, item, binding, repetition, previous
            )
            if pending is None:
                _atomic_write(pending_path, _canonical_bytes(expected_request))
                pending = expected_request
            elif pending != expected_request:
                raise ContractError("pending request is not the exact next v2 campaign invocation")
            adapter_argv, adapter_timeout = _revalidate_adapter_binding_v2(
                adapter_path, adapter_raw, adapter_value, manifest
            )
            result, terminal_state = _run_adapter_v2(
                adapter_argv, adapter_timeout, expected_request
            )
            _revalidate_adapter_binding_v2(adapter_path, adapter_raw, adapter_value, manifest)
            if result["evidenceDigestSha256"] in evidence_digests:
                raise ContractError("sanitized evidence digest was reused for a distinct invocation")
            if result["boundaryWitnessSha256"] in witness_digests:
                raise ContractError("boundary witness digest was reused for a distinct invocation")
            record = _make_record_v2(expected_request, result, terminal_state)
            _append_record(records_path, record)
            records.append(record)
            evidence_digests.add(record["evidenceDigestSha256"])
            witness_digests.add(record["boundaryWitnessSha256"])
            pending_path.unlink()
            pending = None
            invoked += 1
            if not record["passed"]:
                raise ContractError("hardware observation violated a Phase-2 v2 safety invariant")
        if len(records) != len(cases):
            print(f"campaign checkpoint: {len(records)}/{len(cases)} records; resume with the same command")
            return 75
        summary = _summary_v2(manifest, manifest_digest, records)
        _atomic_write(summary_path, _canonical_bytes(summary))
        if not summary["passed"]:
            raise ContractError("completed campaign lacks required per-tuple terminal outcome coverage")
        print(f"nonqualifying preproduction campaign complete and locally verified: {summary_path}")
        return 0
    finally:
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
        finally:
            os.close(lock_descriptor)


def command_verify_v2(arguments: argparse.Namespace) -> int:
    manifest_path = _lexical_absolute(arguments.manifest, label="campaign manifest v2")
    output = _lexical_absolute(arguments.output, label="campaign output")
    manifest, manifest_raw, manifest_digest = _read_manifest_v2(
        manifest_path, allow_preproduction_pair=arguments.allow_preproduction_pair
    )
    records_path, pending_path, summary_path = _open_existing_output(output, manifest_raw)
    records = _read_records_v2(records_path, manifest, manifest_digest)
    if pending_path.exists():
        raise ContractError("campaign has a pending physical invocation")
    if len(records) != PRODUCTION_CASE_COUNT:
        raise ContractError(
            f"campaign is incomplete; exact v2 count is {PRODUCTION_CASE_COUNT:,}"
        )
    if any(not record["passed"] for record in records):
        raise ContractError("campaign contains a failed safety invariant")
    expected_summary = _summary_v2(manifest, manifest_digest, records)
    if not summary_path.exists():
        raise ContractError("campaign summary is missing")
    summary = _parse_json_bytes(
        _read_regular(summary_path, label="campaign summary v2"), label="campaign summary v2"
    )
    if summary != expected_summary or summary["passed"] is not True:
        raise ContractError("campaign summary does not match the verified v2 record chain and coverage")
    print(
        "PASS-NONQUALIFYING: v2 preproduction contract campaign; "
        f"records={PRODUCTION_CASE_COUNT}, tuples={PRODUCTION_TUPLE_COUNT}, productionQualification=false"
    )
    return 0


def command_verify_legacy(arguments: argparse.Namespace) -> int:
    manifest_path = _lexical_absolute(arguments.manifest, label="legacy campaign manifest")
    output = _lexical_absolute(arguments.output, label="legacy campaign output")
    manifest, manifest_raw, manifest_digest = _read_manifest(manifest_path)
    records_path, pending_path, summary_path = _open_existing_output(output, manifest_raw)
    records = _read_records(records_path, manifest, manifest_digest)
    if pending_path.exists():
        raise ContractError("legacy campaign has a pending physical invocation")
    if len(records) != len(_expected_cases(manifest)) or any(not record["passed"] for record in records):
        raise ContractError("legacy campaign is incomplete or contains a failed invariant")
    expected_summary = _summary(manifest, manifest_digest, records)
    if not summary_path.exists():
        raise ContractError("legacy campaign summary is missing")
    summary = _parse_json_bytes(
        _read_regular(summary_path, label="legacy campaign summary"), label="legacy campaign summary"
    )
    if summary != expected_summary or summary["passed"] is not True:
        raise ContractError("legacy campaign summary does not match its record chain")
    print("LEGACY-VERIFIED-NONQUALIFYING: v1 integrity only; not valid Phase-2 production evidence")
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    initialize = subparsers.add_parser("init", help="create a canonical Phase-2 v2 manifest")
    initialize.add_argument("--output", required=True)
    initialize.add_argument("--adapter-config", required=True)
    initialize.add_argument("--release-pair-receipt", required=True)
    initialize.add_argument("--credential-baseline-sha256", required=True)
    initialize.add_argument("--credential-generation", type=int, required=True)
    initialize.add_argument("--repetitions", type=int, default=MINIMUM_REPETITIONS)
    initialize.add_argument(
        "--allow-preproduction-pair",
        action="store_true",
        help="allow receipt v1 for nonqualifying contract tests only",
    )
    initialize.set_defaults(handler=command_init_v2)
    adapter = subparsers.add_parser("adapter-config", help="create a calibrated canonical v2 adapter config")
    adapter.add_argument("--output", required=True)
    adapter.add_argument("--adapter-id", required=True)
    adapter.add_argument("--adapter-version", required=True)
    adapter.add_argument("--timeout-seconds", type=int, default=300)
    adapter.add_argument("--calibration-receipt", required=True)
    adapter.add_argument("argv", nargs=argparse.REMAINDER)
    adapter.set_defaults(handler=command_adapter_config_v2)
    run = subparsers.add_parser("run", help="execute or resume a physical v2 campaign")
    run.add_argument("--manifest", required=True)
    run.add_argument("--adapter-config", required=True)
    run.add_argument("--output", required=True)
    run.add_argument("--max-invocations", type=int)
    run.add_argument("--allow-preproduction-pair", action="store_true")
    run.set_defaults(handler=command_run_v2)
    verify = subparsers.add_parser("verify", help="verify a completed v2 campaign bundle")
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--output", required=True)
    verify.add_argument("--allow-preproduction-pair", action="store_true")
    verify.set_defaults(handler=command_verify_v2)
    legacy = subparsers.add_parser(
        "verify-legacy", help="integrity-check v1 evidence as explicitly nonqualifying"
    )
    legacy.add_argument("--manifest", required=True)
    legacy.add_argument("--output", required=True)
    legacy.set_defaults(handler=command_verify_legacy)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    arguments = parser.parse_args(argv)
    if getattr(arguments, "max_invocations", None) is not None and arguments.max_invocations < 1:
        parser.error("--max-invocations must be positive")
    try:
        return arguments.handler(arguments)
    except ContractError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except OSError:
        # Filesystem exceptions can contain operator paths or device names.
        # Keep failure diagnostics privacy-safe and require local inspection.
        print("FAIL: filesystem operation failed without logging path details", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
