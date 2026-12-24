#!/usr/bin/env python3
"""Fail-closed coherence gate for one Role-1/Role-2/Role-3 release triad."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import os
import secrets
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from check_build_flash_layout import (
    LayoutError,
    PUBLISHED_OUTPUT_LIMITS,
    check_published_production_output,
)
from ota_release_common import (
    OtaReleaseError,
    ProductionBuildEvidence,
    ReleaseSpec,
    TOOLCHAIN_POLICY_LOCAL_AUDIT,
    _decode_json_object,
    _fsync_directory,
    _rename_noreplace,
    _secure_output_parent,
    _write_exclusive,
    canonical_json,
    load_build_evidence,
    parse_release_spec,
)
from scons_execution_trace_consumer import (
    SconsExecutionTraceValidationError,
    _private_directory,
    _read_regular,
)
from verify_production_role_pair import (
    ProductionRolePairError,
    _read_output_receipts,
    _snapshot_published_output,
    _snapshot_regular_file,
)


TRIAD_RECEIPT_SCHEMA = "rangelink.production-role-triad.receipt.v1"
ROLE_POLICIES = (
    ("role1", "rangelink_production", 1, 5, 4, 0x18, 1, 1, 0, "ota_0"),
    (
        "role2",
        "rangelink_production_rescue",
        2,
        5,
        4,
        0x38,
        1,
        1,
        0,
        "ota_1",
    ),
    ("role3", "rangelink_production_v5", 3, 5, 5, 0x30, 1, 1, 0, "ota_0"),
)
TRIAD_SHARED_FILES = (
    "boot_app0.bin",
    "generated-product-trust-anchor.h",
    "partitions.bin",
    "resolved-toolchain-manifest.json",
    "source-input-manifest.json",
)
TRIAD_SHARED_EVIDENCE_FIELDS = (
    "buildRootPolicy",
    "externallySecureBootSigned",
    "factoryPolicy",
    "productTrustAnchor",
    "source",
    "toolchain",
)
SPEC_MAX_BYTES = 128 * 1024
TRIAD_RECEIPT_MAX_BYTES = 128 * 1024
PREPRODUCTION_EVIDENCE_POLICY = (
    "owner-controlled-preproduction-nonsignable"
)
_ROLE_RECEIPT_KEYS = frozenset(
    {
        "authorityAbi",
        "buildEvidenceSha256",
        "environment",
        "featureMask",
        "firmwareSha256",
        "firmwareSize",
        "imageRole",
        "journalAbi",
        "outputArtifacts",
        "outputSetSha256",
        "readableSchemaMask",
        "readerAbi",
        "releaseSpecSha256",
        "secureVersion",
        "softwareVersion",
        "targetPartition",
        "writerSchema",
    }
)
_TRIAD_RECEIPT_KEYS = frozenset(
    {
        "authorityAbi",
        "evidenceClass",
        "externallySecureBootSigned",
        "featureMask",
        "journalAbi",
        "productId",
        "productTrustAnchorSha256",
        "productionSignable",
        "readerAbi",
        "role1",
        "role2",
        "role3",
        "schema",
        "sharedArtifactsSha256",
        "sourceDateEpoch",
        "sourceInputManifestSha256",
        "sourceSecureVersion",
        "toolchainManifestSha256",
    }
)


class ProductionRoleTriadError(RuntimeError):
    pass


@dataclass(frozen=True)
class _RoleSnapshot:
    label: str
    environment: str
    spec: ReleaseSpec
    spec_sha256: str
    evidence: ProductionBuildEvidence
    shared_files: dict[str, bytes]
    output_receipts: dict[str, tuple[int, str]]


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _is_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_exact_keys(
    value: object, expected: frozenset[str] | set[str], label: str
) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != set(expected):
        raise ProductionRoleTriadError(f"{label} key allowlist differs")
    return value


def _require_digest(value: object, label: str, *, nonzero: bool = False) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or (nonzero and value == "0" * 64)
    ):
        raise ProductionRoleTriadError(
            f"{label} is not an exact lowercase SHA-256 digest"
        )
    return value


def _require_uint(
    value: object,
    maximum: int,
    label: str,
    *,
    minimum: int = 0,
) -> int:
    if not _is_plain_int(value) or value < minimum or value > maximum:
        raise ProductionRoleTriadError(f"{label} is outside its exact range")
    return value


def _output_artifact_record(
    receipts: dict[str, tuple[int, str]], label: str
) -> dict[str, dict[str, object]]:
    if set(receipts) != set(PUBLISHED_OUTPUT_LIMITS):
        raise ProductionRoleTriadError(
            f"{label} complete output artifact census differs"
        )
    return {
        name: {"sha256": value[1], "size": value[0]}
        for name, value in sorted(receipts.items())
    }


def _validate_output_artifacts(
    value: object, label: str
) -> dict[str, object]:
    artifacts = _require_exact_keys(
        value, set(PUBLISHED_OUTPUT_LIMITS), f"{label} output artifacts"
    )
    for name, maximum in PUBLISHED_OUTPUT_LIMITS.items():
        artifact = _require_exact_keys(
            artifacts[name], {"sha256", "size"}, f"{label} {name} artifact"
        )
        _require_digest(artifact["sha256"], f"{label} {name} sha256")
        _require_uint(
            artifact["size"], maximum, f"{label} {name} size", minimum=1
        )
    return artifacts


def _validate_triad_receipt_record(value: object) -> dict[str, object]:
    """Validate the complete path-free preproduction receipt schema."""

    receipt = _require_exact_keys(
        value, _TRIAD_RECEIPT_KEYS, "production triad receipt"
    )
    if receipt["schema"] != TRIAD_RECEIPT_SCHEMA:
        raise ProductionRoleTriadError("production triad receipt schema differs")
    if (
        receipt["evidenceClass"] != "preproduction"
        or receipt["productionSignable"] is not False
        or receipt["externallySecureBootSigned"] is not False
    ):
        raise ProductionRoleTriadError(
            "production triad receipt preproduction markers differ"
        )
    product_id = receipt["productId"]
    if (
        not isinstance(product_id, str)
        or len(product_id) != 32
        or any(character not in "0123456789abcdef" for character in product_id)
    ):
        raise ProductionRoleTriadError(
            "production triad receipt productId is invalid"
        )
    _require_digest(
        receipt["productTrustAnchorSha256"],
        "production triad receipt product trust anchor",
        nonzero=True,
    )
    _require_digest(
        receipt["sharedArtifactsSha256"],
        "production triad receipt shared artifact set",
    )
    _require_digest(
        receipt["sourceInputManifestSha256"],
        "production triad receipt source input manifest",
    )
    _require_digest(
        receipt["toolchainManifestSha256"],
        "production triad receipt toolchain manifest",
    )
    source_date_epoch = receipt["sourceDateEpoch"]
    if (
        not isinstance(source_date_epoch, str)
        or not source_date_epoch.isdigit()
        or source_date_epoch.startswith("0")
        or len(source_date_epoch) > 12
    ):
        raise ProductionRoleTriadError(
            "production triad receipt sourceDateEpoch is not canonical"
        )
    if any(
        type(actual) is not type(expected) or actual != expected
        for actual, expected in (
            (receipt["readerAbi"], 5),
            (receipt["journalAbi"], 1),
            (receipt["authorityAbi"], 1),
            (receipt["featureMask"], 0),
        )
    ):
        raise ProductionRoleTriadError(
            "production triad receipt shared ABI policy differs"
        )
    source_secure_version = _require_uint(
        receipt["sourceSecureVersion"],
        32,
        "production triad receipt source secure version",
        minimum=1,
    )

    role_records: list[dict[str, object]] = []
    role_artifacts: list[dict[str, object]] = []
    for key, policy in zip(
        ("role1", "role2", "role3"), ROLE_POLICIES, strict=True
    ):
        role = _require_exact_keys(
            receipt[key], _ROLE_RECEIPT_KEYS, f"production triad receipt {key}"
        )
        (
            _policy_label,
            environment,
            image_role,
            reader_abi,
            writer_schema,
            readable_schema_mask,
            journal_abi,
            authority_abi,
            feature_mask,
            target_partition,
        ) = policy
        observed = (
            role["environment"],
            role["imageRole"],
            role["readerAbi"],
            role["writerSchema"],
            role["readableSchemaMask"],
            role["journalAbi"],
            role["authorityAbi"],
            role["featureMask"],
            role["targetPartition"],
        )
        expected = (
            environment,
            image_role,
            reader_abi,
            writer_schema,
            readable_schema_mask,
            journal_abi,
            authority_abi,
            feature_mask,
            target_partition,
        )
        if any(
            type(actual) is not type(required) or actual != required
            for actual, required in zip(observed, expected, strict=True)
        ):
            raise ProductionRoleTriadError(
                f"production triad receipt {key} role/ABI/partition policy differs"
            )
        _require_digest(
            role["buildEvidenceSha256"], f"production triad receipt {key} evidence"
        )
        firmware_sha256 = _require_digest(
            role["firmwareSha256"], f"production triad receipt {key} firmware"
        )
        firmware_size = _require_uint(
            role["firmwareSize"],
            PUBLISHED_OUTPUT_LIMITS["firmware.bin"],
            f"production triad receipt {key} firmware size",
            minimum=1,
        )
        _require_digest(
            role["releaseSpecSha256"], f"production triad receipt {key} release spec"
        )
        role_secure_version = _require_uint(
            role["secureVersion"],
            32,
            f"production triad receipt {key} secure version",
            minimum=1,
        )
        if role_secure_version != source_secure_version:
            raise ProductionRoleTriadError(
                f"production triad receipt {key} secure-version relation differs"
            )
        _require_uint(
            role["softwareVersion"],
            (1 << 64) - 1,
            f"production triad receipt {key} software version",
            minimum=1,
        )
        artifacts = _validate_output_artifacts(
            role["outputArtifacts"], f"production triad receipt {key}"
        )
        firmware_artifact = artifacts["firmware.bin"]
        evidence_artifact = artifacts["production-build-contract.json"]
        if (
            firmware_artifact["sha256"] != firmware_sha256
            or firmware_artifact["size"] != firmware_size
            or evidence_artifact["sha256"] != role["buildEvidenceSha256"]
        ):
            raise ProductionRoleTriadError(
                f"production triad receipt {key} artifact binding differs"
            )
        output_set_sha256 = _require_digest(
            role["outputSetSha256"],
            f"production triad receipt {key} output set",
        )
        if output_set_sha256 != _sha256(canonical_json(artifacts)):
            raise ProductionRoleTriadError(
                f"production triad receipt {key} output-set digest differs"
            )
        role_records.append(role)
        role_artifacts.append(artifacts)

    versions = tuple(role["softwareVersion"] for role in role_records)
    if not versions[0] < versions[1] < versions[2]:  # type: ignore[operator]
        raise ProductionRoleTriadError(
            "production triad receipt software versions are not strictly increasing"
        )
    for name in TRIAD_SHARED_FILES:
        observed = tuple(artifacts[name] for artifacts in role_artifacts)
        if observed[1:] != observed[:-1]:
            raise ProductionRoleTriadError(
                f"production triad receipt shared artifact differs: {name}"
            )
    shared_artifacts = {
        name: role_artifacts[0][name] for name in sorted(TRIAD_SHARED_FILES)
    }
    if receipt["sharedArtifactsSha256"] != _sha256(
        canonical_json(shared_artifacts)
    ):
        raise ProductionRoleTriadError(
            "production triad receipt shared-artifact digest differs"
        )
    if any(
        artifacts["source-input-manifest.json"]["sha256"]
        != receipt["sourceInputManifestSha256"]
        for artifacts in role_artifacts
    ):
        raise ProductionRoleTriadError(
            "production triad receipt source-manifest binding differs"
        )
    if any(
        artifacts["resolved-toolchain-manifest.json"]["sha256"]
        != receipt["toolchainManifestSha256"]
        for artifacts in role_artifacts
    ):
        raise ProductionRoleTriadError(
            "production triad receipt toolchain-manifest binding differs"
        )
    return receipt


def verify_production_role_triad_receipt(
    path: Path, expected: dict[str, object] | None = None
) -> dict[str, object]:
    """Read and exactly validate one canonical mode-0600 triad receipt."""

    provided = Path(os.path.abspath(os.fspath(path)))
    try:
        lexical = provided.lstat()
        resolved = provided.resolve(strict=True)
    except OSError as error:
        raise ProductionRoleTriadError(
            "production triad receipt cannot be inspected"
        ) from error
    if (
        provided != resolved
        or stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISREG(lexical.st_mode)
        or lexical.st_uid != os.getuid()
        or lexical.st_nlink != 1
        or stat.S_IMODE(lexical.st_mode) != 0o600
    ):
        raise ProductionRoleTriadError(
            "production triad receipt is not an exact owner mode-0600 regular file"
        )
    try:
        encoded, opened = _read_regular(
            resolved,
            "published production role-triad receipt",
            TRIAD_RECEIPT_MAX_BYTES,
            private=True,
        )
        if stat.S_IMODE(opened.st_mode) != 0o600:
            raise ProductionRoleTriadError(
                "production triad receipt mode changed during readback"
            )
        value = _decode_json_object(encoded, "production role-triad receipt")
    except (OtaReleaseError, SconsExecutionTraceValidationError) as error:
        raise ProductionRoleTriadError(str(error)) from error
    if canonical_json(value) != encoded:
        raise ProductionRoleTriadError(
            "production triad receipt is not canonical JSON"
        )
    receipt = _validate_triad_receipt_record(value)
    if expected is not None:
        expected_receipt = _validate_triad_receipt_record(expected)
        if canonical_json(expected_receipt) != encoded:
            raise ProductionRoleTriadError(
                "published production role-triad receipt readback differs"
            )
    return receipt


def _stable_status(status: os.stat_result) -> tuple[int, ...]:
    return (
        status.st_dev,
        status.st_ino,
        status.st_uid,
        status.st_mode,
        status.st_nlink,
        status.st_size,
        status.st_mtime_ns,
    )


def _authority_status(status: os.stat_result) -> tuple[int, ...]:
    return (status.st_dev, status.st_ino, status.st_uid, status.st_mode)


def _secure_temporary_parent() -> tuple[Path, tuple[int, ...]]:
    requested = Path(os.path.abspath(tempfile.gettempdir()))
    try:
        lexical = requested.lstat()
        physical = requested.resolve(strict=True)
        before = physical.stat()
    except OSError as error:
        raise ProductionRoleTriadError(
            "triad temporary parent is unavailable"
        ) from error
    mode = stat.S_IMODE(before.st_mode)
    allowed = (
        before.st_uid == os.getuid() and mode == 0o700
    ) or (before.st_uid == 0 and mode == 0o1777)
    if (
        stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISDIR(before.st_mode)
        or not allowed
    ):
        raise ProductionRoleTriadError(
            "triad temporary parent is not private or root-sticky"
        )
    after = physical.stat()
    if _stable_status(after) != _stable_status(before):
        raise ProductionRoleTriadError(
            "triad temporary parent changed during validation"
        )
    return physical, _authority_status(before)


def _create_snapshot_root() -> Path:
    parent, parent_status = _secure_temporary_parent()
    candidate = Path(
        tempfile.mkdtemp(prefix="rangelink-role-triad-snapshot.", dir=parent)
    )
    try:
        resolved = candidate.resolve(strict=True)
        status = candidate.lstat()
        parent_after = parent.stat()
        if (
            candidate != resolved
            or candidate.parent != parent
            or stat.S_ISLNK(status.st_mode)
            or not stat.S_ISDIR(status.st_mode)
            or status.st_uid != os.getuid()
            or stat.S_IMODE(status.st_mode) != 0o700
            or _authority_status(parent_after) != parent_status
        ):
            raise ProductionRoleTriadError(
                "triad snapshot root creation changed authority"
            )
        return resolved
    except BaseException as validation_error:
        try:
            candidate.rmdir()
        except FileNotFoundError:
            pass
        except OSError as cleanup_error:
            raise ProductionRoleTriadError(
                "invalid triad snapshot root cleanup failed; quarantine the "
                "exact generated path"
            ) from validation_error
        raise


def _remove_snapshot_root(snapshot_root: Path) -> None:
    """Remove exactly one validated private snapshot or fail closed."""

    try:
        shutil.rmtree(snapshot_root)
    except OSError as error:
        raise ProductionRoleTriadError(
            "triad snapshot cleanup failed; quarantine the exact private "
            "snapshot path"
        ) from error
    try:
        snapshot_root.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise ProductionRoleTriadError(
            "triad snapshot cleanup readback is uncertain; quarantine the "
            "exact private snapshot path"
        ) from error
    raise ProductionRoleTriadError(
        "triad snapshot remains after cleanup; quarantine the exact private "
        "snapshot path"
    )


def _is_within(path: Path, root: Path) -> bool:
    try:
        candidate = path.resolve(strict=True)
        boundary = root.resolve(strict=True)
    except OSError as error:
        raise ProductionRoleTriadError(
            "triad receipt containment path cannot be resolved"
        ) from error
    try:
        candidate.relative_to(boundary)
        return True
    except ValueError:
        return False


def _publish_triad_receipt(
    destination: Path,
    receipt: dict[str, object],
    forbidden_roots: tuple[Path, Path, Path],
) -> Path:
    """Durably publish once, then verify the exact canonical readback."""

    validated = _validate_triad_receipt_record(receipt)
    value = canonical_json(validated)
    try:
        parent, name = _secure_output_parent(destination)
    except OtaReleaseError as error:
        raise ProductionRoleTriadError(str(error)) from error
    for root in forbidden_roots:
        if _is_within(parent, root):
            raise ProductionRoleTriadError(
                "triad receipt may not be published inside a build output"
            )
    temporary = parent / f".{name}.triad-{secrets.token_hex(16)}.tmp"
    final = parent / name
    published = False
    try:
        _write_exclusive(temporary, value, 0o600)
        _rename_noreplace(temporary, final)
        published = True
        _fsync_directory(parent)
        verify_production_role_triad_receipt(final, expected=validated)
        return final
    except (
        OSError,
        OtaReleaseError,
        ProductionRoleTriadError,
        SconsExecutionTraceValidationError,
    ) as error:
        if published:
            raise ProductionRoleTriadError(
                "triad receipt was published but durability/readback is "
                "uncertain; quarantine that exact path before retry"
            ) from error
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        except OSError as cleanup_error:
            raise ProductionRoleTriadError(
                "triad receipt staging cleanup failed; quarantine the exact "
                "staging path"
            ) from cleanup_error
        if isinstance(error, ProductionRoleTriadError):
            raise
        raise ProductionRoleTriadError(str(error)) from error


def _read_shared_files(root: Path, label: str) -> dict[str, bytes]:
    try:
        directory = _private_directory(root, label)
        values: dict[str, bytes] = {}
        for name in TRIAD_SHARED_FILES:
            value, _ = _read_regular(
                directory / name,
                f"{label} {name}",
                PUBLISHED_OUTPUT_LIMITS[name],
                private=True,
            )
            values[name] = value
        return values
    except SconsExecutionTraceValidationError as error:
        raise ProductionRoleTriadError(str(error)) from error


def _validate_role_policy(spec: ReleaseSpec, policy: tuple[object, ...]) -> None:
    (
        label,
        environment,
        image_role,
        reader_abi,
        writer_schema,
        readable_schema_mask,
        journal_abi,
        authority_abi,
        feature_mask,
        target_partition,
    ) = policy
    observed = (
        spec.environment,
        spec.image_role,
        spec.reader_abi,
        spec.writer_schema,
        spec.readable_schema_mask,
        spec.journal_abi,
        spec.authority_abi,
        spec.feature_mask,
        spec.target_partition_name,
    )
    expected = (
        environment,
        image_role,
        reader_abi,
        writer_schema,
        readable_schema_mask,
        journal_abi,
        authority_abi,
        feature_mask,
        target_partition,
    )
    if any(
        type(actual) is not type(required) or actual != required
        for actual, required in zip(observed, expected, strict=True)
    ):
        raise ProductionRoleTriadError(
            f"production triad {label} role/ABI/partition policy differs"
        )


def _validate_triad_semantics(
    specs: tuple[ReleaseSpec, ReleaseSpec, ReleaseSpec],
    evidence_records: tuple[
        dict[str, object], dict[str, object], dict[str, object]
    ],
    shared_files: tuple[
        dict[str, bytes], dict[str, bytes], dict[str, bytes]
    ],
) -> None:
    role1, role2, role3 = specs
    common_fields = (
        "product_id",
        "reader_abi",
        "journal_abi",
        "authority_abi",
        "feature_mask",
        "source_secure_version",
        "secure_version",
    )
    for name in common_fields:
        values = tuple(getattr(spec, name) for spec in specs)
        if any(
            type(left) is not type(right) or left != right
            for left, right in zip(values[:-1], values[1:], strict=True)
        ):
            raise ProductionRoleTriadError(
                f"production triad shared release contract differs: {name}"
            )
    for index, spec in enumerate(specs, start=1):
        if (
            spec.source_secure_version <= 0
            or spec.source_secure_version != spec.secure_version
        ):
            raise ProductionRoleTriadError(
                f"production triad Role-{index} secure-version relation differs"
            )
    anchors = tuple(spec.product_trust_anchor.record() for spec in specs)
    if anchors[1:] != anchors[:-1]:
        raise ProductionRoleTriadError(
            "production triad product trust anchors differ"
        )
    if not (
        role1.software_version
        < role2.software_version
        < role3.software_version
    ):
        raise ProductionRoleTriadError(
            "production triad software versions are not strictly increasing"
        )

    for spec, policy in zip(specs, ROLE_POLICIES, strict=True):
        _validate_role_policy(spec, policy)

    for name in TRIAD_SHARED_EVIDENCE_FIELDS:
        values = tuple(record.get(name) for record in evidence_records)
        if values[1:] != values[:-1]:
            raise ProductionRoleTriadError(
                f"production triad shared build evidence differs: {name}"
            )

    expected_files = set(TRIAD_SHARED_FILES)
    for index, values in enumerate(shared_files, start=1):
        if set(values) != expected_files:
            raise ProductionRoleTriadError(
                f"production triad Role-{index} shared-file census differs"
            )
    for name in TRIAD_SHARED_FILES:
        values = tuple(files[name] for files in shared_files)
        if values[1:] != values[:-1]:
            raise ProductionRoleTriadError(
                f"production triad shared artifact differs: {name}"
            )


def _validate_published_role(
    environment: str, release_spec: Path, output: Path
) -> None:
    with contextlib.redirect_stdout(io.StringIO()):
        check_published_production_output(
            environment,
            release_spec_path=release_spec,
            build_output=output,
        )


def _load_role_snapshot(
    label: str,
    environment: str,
    release_spec: Path,
    output: Path,
) -> _RoleSnapshot:
    _validate_published_role(environment, release_spec, output)
    spec, spec_sha256 = parse_release_spec(release_spec)
    evidence = load_build_evidence(
        output / "production-build-contract.json",
        spec,
        spec_sha256,
        allow_preproduction=True,
    )
    return _RoleSnapshot(
        label=label,
        environment=environment,
        spec=spec,
        spec_sha256=spec_sha256,
        evidence=evidence,
        shared_files=_read_shared_files(output, f"{label} published output"),
        output_receipts=_read_output_receipts(
            output, f"{label} published output"
        ),
    )


def _validate_preproduction_evidence(
    roles: tuple[_RoleSnapshot, ...]
) -> None:
    for role in roles:
        execution = role.evidence.execution_evidence
        if (
            execution.get("localEvidencePolicy")
            != PREPRODUCTION_EVIDENCE_POLICY
            or execution.get("productionSignable") is not False
            or role.evidence.toolchain_execution_policy
            != TOOLCHAIN_POLICY_LOCAL_AUDIT
            or role.evidence.record.get("externallySecureBootSigned") is not False
            or role.evidence.trusted_builder_attestation is not None
            or role.evidence.trusted_builder_authority_policy is not None
        ):
            raise ProductionRoleTriadError(
                f"{role.label} cannot be represented by preproduction triad "
                "receipt v1"
            )


def _triad_receipt(roles: tuple[_RoleSnapshot, ...]) -> dict[str, object]:
    if len(roles) != 3:
        raise ProductionRoleTriadError(
            "production triad receipt requires exactly three roles"
        )
    _validate_preproduction_evidence(roles)
    first = roles[0]
    shared_artifacts = {
        name: {
            "sha256": _sha256(first.shared_files[name]),
            "size": len(first.shared_files[name]),
        }
        for name in sorted(TRIAD_SHARED_FILES)
    }

    def role_record(role: _RoleSnapshot) -> dict[str, object]:
        output_set = _output_artifact_record(
            role.output_receipts, f"{role.label} published output"
        )
        spec = role.spec
        return {
            "authorityAbi": spec.authority_abi,
            "buildEvidenceSha256": role.evidence.sha256,
            "environment": spec.environment,
            "featureMask": spec.feature_mask,
            "firmwareSha256": role.evidence.firmware_sha256,
            "firmwareSize": role.evidence.firmware_size,
            "imageRole": spec.image_role,
            "journalAbi": spec.journal_abi,
            "outputArtifacts": output_set,
            "outputSetSha256": _sha256(canonical_json(output_set)),
            "readableSchemaMask": spec.readable_schema_mask,
            "readerAbi": spec.reader_abi,
            "releaseSpecSha256": role.spec_sha256,
            "secureVersion": spec.secure_version,
            "softwareVersion": spec.software_version,
            "targetPartition": spec.target_partition_name,
            "writerSchema": spec.writer_schema,
        }

    source = first.evidence.record.get("source")
    toolchain = first.evidence.record.get("toolchain")
    if not isinstance(source, dict) or not isinstance(toolchain, dict):
        raise ProductionRoleTriadError(
            "production triad source/toolchain evidence is malformed"
        )
    source_manifest_sha256 = _sha256(
        first.shared_files["source-input-manifest.json"]
    )
    toolchain_manifest_sha256 = _sha256(
        first.shared_files["resolved-toolchain-manifest.json"]
    )
    if (
        source.get("inputManifestSha256") != source_manifest_sha256
        or toolchain.get("resolvedPackagesSha256")
        != toolchain_manifest_sha256
    ):
        raise ProductionRoleTriadError(
            "production triad manifest bytes do not match build evidence"
        )
    source_date_epoch = source.get("sourceDateEpoch")
    if (
        not isinstance(source_date_epoch, str)
        or not source_date_epoch.isdigit()
        or source_date_epoch.startswith("0")
        or len(source_date_epoch) > 12
    ):
        raise ProductionRoleTriadError(
            "production triad sourceDateEpoch is not canonical"
        )
    receipt = {
        "authorityAbi": first.spec.authority_abi,
        "evidenceClass": "preproduction",
        "externallySecureBootSigned": False,
        "featureMask": first.spec.feature_mask,
        "journalAbi": first.spec.journal_abi,
        "productId": first.spec.product_id.hex(),
        "productTrustAnchorSha256": _sha256(
            canonical_json(first.spec.product_trust_anchor.record())
        ),
        "productionSignable": False,
        "readerAbi": first.spec.reader_abi,
        "role1": role_record(roles[0]),
        "role2": role_record(roles[1]),
        "role3": role_record(roles[2]),
        "schema": TRIAD_RECEIPT_SCHEMA,
        "sharedArtifactsSha256": _sha256(canonical_json(shared_artifacts)),
        "sourceDateEpoch": source_date_epoch,
        "sourceInputManifestSha256": source_manifest_sha256,
        "sourceSecureVersion": first.spec.source_secure_version,
        "toolchainManifestSha256": toolchain_manifest_sha256,
    }
    return _validate_triad_receipt_record(receipt)


def _verify_snapshotted_triad(
    *,
    role1_release_spec: Path,
    role1_output: Path,
    role2_release_spec: Path,
    role2_output: Path,
    role3_release_spec: Path,
    role3_output: Path,
) -> dict[str, object]:
    inputs = (
        ("Role-1", ROLE_POLICIES[0][1], role1_release_spec, role1_output),
        ("Role-2", ROLE_POLICIES[1][1], role2_release_spec, role2_output),
        ("Role-3", ROLE_POLICIES[2][1], role3_release_spec, role3_output),
    )
    first = tuple(
        _load_role_snapshot(label, str(environment), spec, output)
        for label, environment, spec, output in inputs
    )
    _validate_triad_semantics(
        tuple(role.spec for role in first),  # type: ignore[arg-type]
        tuple(role.evidence.record for role in first),  # type: ignore[arg-type]
        tuple(role.shared_files for role in first),  # type: ignore[arg-type]
    )

    final = tuple(
        _load_role_snapshot(label, str(environment), spec, output)
        for label, environment, spec, output in inputs
    )
    if first != final:
        raise ProductionRoleTriadError(
            "production triad inputs changed during final revalidation"
        )
    return _triad_receipt(first)


def verify_production_role_triad(
    *,
    role1_release_spec: Path,
    role1_output: Path,
    role2_release_spec: Path,
    role2_output: Path,
    role3_release_spec: Path,
    role3_output: Path,
    receipt_output: Path | None = None,
) -> dict[str, object]:
    """Validate one immutable private snapshot of all three role outputs."""

    supplied = (
        ("Role-1", role1_release_spec, role1_output),
        ("Role-2", role2_release_spec, role2_output),
        ("Role-3", role3_release_spec, role3_output),
    )
    try:
        source_directories = tuple(
            _private_directory(output, f"{label} published output source")
            for label, _spec, output in supplied
        )
        directory_status = tuple(
            _stable_status(directory.stat()) for directory in source_directories
        )
        identities = tuple((value[0], value[1]) for value in directory_status)
        if len(set(identities)) != 3:
            raise ProductionRoleTriadError(
                "production triad requires three distinct published outputs"
            )
        initial_specs = tuple(
            _read_regular(
                spec, f"{label} release spec source", SPEC_MAX_BYTES,
                private=True,
            )
            for label, spec, _output in supplied
        )
        initial_receipts = tuple(
            _read_output_receipts(
                directory, f"{label} published output source"
            )
            for (label, _spec, _output), directory in zip(
                supplied, source_directories, strict=True
            )
        )
    except (
        OSError,
        ProductionRolePairError,
        SconsExecutionTraceValidationError,
    ) as error:
        raise ProductionRoleTriadError(str(error)) from error

    snapshot_root = _create_snapshot_root()
    try:
        specs = snapshot_root / "specs"
        specs.mkdir(mode=0o700)
        snapshot_specs: list[Path] = []
        snapshot_outputs: list[Path] = []
        for index, ((label, source_spec, _), source_output) in enumerate(
            zip(supplied, source_directories, strict=True), start=1
        ):
            destination_spec = specs / f"role{index}-release-spec.json"
            _snapshot_regular_file(
                source_spec,
                destination_spec,
                f"{label} release spec source",
                SPEC_MAX_BYTES,
            )
            copied, _ = _read_regular(
                destination_spec,
                f"{label} release spec snapshot",
                SPEC_MAX_BYTES,
                private=True,
            )
            if copied != initial_specs[index - 1][0]:
                raise ProductionRoleTriadError(
                    f"{label} release spec changed while snapshotting"
                )
            destination_output = snapshot_root / f"role{index}"
            _snapshot_published_output(
                source_output,
                destination_output,
                f"{label} published output source",
            )
            snapshot_specs.append(destination_spec)
            snapshot_outputs.append(destination_output)

        try:
            final_specs = tuple(
                _read_regular(
                    spec, f"{label} release spec source final recheck",
                    SPEC_MAX_BYTES, private=True,
                )
                for label, spec, _output in supplied
            )
            final_receipts = tuple(
                _read_output_receipts(
                    directory,
                    f"{label} published output source final recheck",
                )
                for (label, _spec, _output), directory in zip(
                    supplied, source_directories, strict=True
                )
            )
            final_directory_status = tuple(
                _stable_status(directory.stat())
                for directory in source_directories
            )
        except (
            OSError,
            ProductionRolePairError,
            SconsExecutionTraceValidationError,
        ) as error:
            raise ProductionRoleTriadError(str(error)) from error
        if (
            initial_specs != final_specs
            or initial_receipts != final_receipts
            or directory_status != final_directory_status
        ):
            raise ProductionRoleTriadError(
                "production triad sources changed while snapshotting"
            )

        receipt = _verify_snapshotted_triad(
            role1_release_spec=snapshot_specs[0],
            role1_output=snapshot_outputs[0],
            role2_release_spec=snapshot_specs[1],
            role2_output=snapshot_outputs[1],
            role3_release_spec=snapshot_specs[2],
            role3_output=snapshot_outputs[2],
        )
        encoded = canonical_json(receipt)
        role1 = receipt["role1"]
        role2 = receipt["role2"]
        role3 = receipt["role3"]
        assert isinstance(role1, dict)
        assert isinstance(role2, dict)
        assert isinstance(role3, dict)
    except BaseException as validation_error:
        try:
            _remove_snapshot_root(snapshot_root)
        except ProductionRoleTriadError as cleanup_error:
            raise cleanup_error from validation_error
        raise

    # A cleanup uncertainty is a failed gate, and PASS is deliberately emitted
    # only after absence of the private snapshot has been read back.
    _remove_snapshot_root(snapshot_root)
    if receipt_output is not None:
        _publish_triad_receipt(
            receipt_output,
            receipt,
            (
                source_directories[0],
                source_directories[1],
                source_directories[2],
            ),
        )
    print(
        "production Role-1/Role-2/Role-3 triad: PASS "
        f"(source={receipt['sourceInputManifestSha256']}, "
        f"toolchain={receipt['toolchainManifestSha256']}, "
        f"software={role1['softwareVersion']}<"
        f"{role2['softwareVersion']}<{role3['softwareVersion']}, "
        f"receipt={_sha256(encoded)}, evidenceClass=preproduction)"
    )
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--role1-release-spec", required=True, type=Path)
    parser.add_argument("--role1-output", required=True, type=Path)
    parser.add_argument("--role2-release-spec", required=True, type=Path)
    parser.add_argument("--role2-output", required=True, type=Path)
    parser.add_argument("--role3-release-spec", required=True, type=Path)
    parser.add_argument("--role3-output", required=True, type=Path)
    parser.add_argument("--receipt-output", type=Path)
    args = parser.parse_args()
    try:
        verify_production_role_triad(
            role1_release_spec=args.role1_release_spec,
            role1_output=args.role1_output,
            role2_release_spec=args.role2_release_spec,
            role2_output=args.role2_output,
            role3_release_spec=args.role3_release_spec,
            role3_output=args.role3_output,
            receipt_output=args.receipt_output,
        )
    except (
        LayoutError,
        OSError,
        OtaReleaseError,
        ProductionRolePairError,
        ProductionRoleTriadError,
        SconsExecutionTraceValidationError,
    ) as error:
        print(f"Production role triad: FAIL - {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
