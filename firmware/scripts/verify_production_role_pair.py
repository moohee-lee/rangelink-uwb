#!/usr/bin/env python3
"""Fail-closed compatibility gate for one Role-1/Role-2 build pair."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import os
import secrets
import shutil
import sys
import tempfile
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
    canonical_json,
    load_build_evidence,
    parse_release_spec,
    _fsync_directory,
    _rename_noreplace,
    _secure_output_parent,
    _write_exclusive,
)
from scons_execution_trace_consumer import (
    SconsExecutionTraceValidationError,
    _private_directory,
    _read_regular,
)


ROLE1_ENVIRONMENT = "rangelink_production"
ROLE2_ENVIRONMENT = "rangelink_production_rescue"
PAIR_RECEIPT_SCHEMA = "rangelink.production-role-pair.receipt.v1"
COMMON_FILES = (
    "boot_app0.bin",
    "bootloader.bin",
    "bootloader.elf",
    "generated-product-trust-anchor.h",
    "generated-sdkconfig",
    "partitions.bin",
    "resolved-toolchain-manifest.json",
    "source-input-manifest.json",
)


class ProductionRolePairError(RuntimeError):
    pass


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _is_within(path: Path, root: Path) -> bool:
    try:
        candidate = path.resolve(strict=True)
        boundary = root.resolve(strict=True)
    except OSError as error:
        raise ProductionRolePairError(
            "pair receipt containment path cannot be resolved"
        ) from error
    try:
        candidate.relative_to(boundary)
        return True
    except ValueError:
        return False


def _snapshot_regular_file(
    source: Path, destination: Path, label: str, maximum: int
) -> None:
    try:
        value, _ = _read_regular(source, label, maximum, private=True)
        _write_exclusive(destination, value)
    except (OSError, OtaReleaseError, SconsExecutionTraceValidationError) as error:
        raise ProductionRolePairError(str(error)) from error


def _snapshot_published_output(
    source: Path, destination: Path, label: str
) -> None:
    try:
        root = _private_directory(source, label)
        if set(os.listdir(root)) != set(PUBLISHED_OUTPUT_LIMITS):
            raise ProductionRolePairError(
                f"{label} published file allowlist differs"
            )
        destination.mkdir(mode=0o700)
        for name, maximum in sorted(PUBLISHED_OUTPUT_LIMITS.items()):
            _snapshot_regular_file(
                root / name,
                destination / name,
                f"{label} {name}",
                maximum,
            )
        _fsync_directory(destination)
    except (OSError, OtaReleaseError, SconsExecutionTraceValidationError) as error:
        raise ProductionRolePairError(str(error)) from error


def _publish_pair_receipt(
    destination: Path,
    value: bytes,
    forbidden_roots: tuple[Path, Path],
) -> Path:
    try:
        parent, name = _secure_output_parent(destination)
    except OtaReleaseError as error:
        raise ProductionRolePairError(str(error)) from error
    for root in forbidden_roots:
        if _is_within(parent, root):
            raise ProductionRolePairError(
                "pair receipt may not be published inside a build output"
            )
    temporary = parent / f".{name}.pair-{secrets.token_hex(16)}.tmp"
    final = parent / name
    published = False
    try:
        _write_exclusive(temporary, value)
        _rename_noreplace(temporary, final)
        published = True
        _fsync_directory(parent)
        readback, _ = _read_regular(
            final, "published production role-pair receipt", 128 * 1024,
            private=True,
        )
        if readback != value:
            raise ProductionRolePairError(
                "published production role-pair receipt readback differs"
            )
        return final
    except (OSError, OtaReleaseError, SconsExecutionTraceValidationError) as error:
        if published:
            raise ProductionRolePairError(
                "role-pair receipt was published but durability/readback is "
                "uncertain; quarantine that exact path before retry"
            ) from error
        raise ProductionRolePairError(str(error)) from error
    finally:
        if not published:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def _read_common_files(root: Path, label: str) -> dict[str, bytes]:
    try:
        directory = _private_directory(root, label)
        values: dict[str, bytes] = {}
        for name in COMMON_FILES:
            value, _ = _read_regular(
                directory / name,
                f"{label} {name}",
                PUBLISHED_OUTPUT_LIMITS[name],
                private=True,
            )
            values[name] = value
        return values
    except SconsExecutionTraceValidationError as error:
        raise ProductionRolePairError(str(error)) from error


def _read_output_receipts(
    root: Path, label: str
) -> dict[str, tuple[int, str]]:
    """Capture every published byte without retaining large ELF/map files."""

    try:
        directory = _private_directory(root, label)
        if set(os.listdir(directory)) != set(PUBLISHED_OUTPUT_LIMITS):
            raise ProductionRolePairError(
                f"{label} published file allowlist differs"
            )
        receipts: dict[str, tuple[int, str]] = {}
        for name, maximum in sorted(PUBLISHED_OUTPUT_LIMITS.items()):
            value, _ = _read_regular(
                directory / name,
                f"{label} {name}",
                maximum,
                private=True,
            )
            receipts[name] = (len(value), _sha256(value))
        return receipts
    except SconsExecutionTraceValidationError as error:
        raise ProductionRolePairError(str(error)) from error


def _validate_pair_semantics(
    role1_spec: ReleaseSpec,
    role1_record: dict[str, object],
    role1_files: dict[str, bytes],
    role2_spec: ReleaseSpec,
    role2_record: dict[str, object],
    role2_files: dict[str, bytes],
) -> None:
    expected_roles = (
        (role1_spec, ROLE1_ENVIRONMENT, 1, "ota_0"),
        (role2_spec, ROLE2_ENVIRONMENT, 2, "ota_1"),
    )
    for spec, environment, image_role, partition in expected_roles:
        if (
            spec.environment != environment
            or spec.image_role != image_role
            or spec.target_partition_name != partition
        ):
            raise ProductionRolePairError(
                "production role pair has a swapped or invalid role/partition"
            )

    common_spec_values = (
        "product_id",
        "reader_abi",
        "writer_schema",
        "journal_abi",
        "authority_abi",
        "feature_mask",
        "source_secure_version",
        "secure_version",
    )
    for name in common_spec_values:
        if getattr(role1_spec, name) != getattr(role2_spec, name):
            raise ProductionRolePairError(
                f"production role pair release contract differs: {name}"
            )
    if role1_spec.product_trust_anchor.record() != (
        role2_spec.product_trust_anchor.record()
    ):
        raise ProductionRolePairError(
            "production role pair product trust anchors differ"
        )

    common_record_fields = (
        "buildRootPolicy",
        "externallySecureBootSigned",
        "factoryPolicy",
        "productTrustAnchor",
        "source",
        "toolchain",
    )
    for name in common_record_fields:
        if role1_record.get(name) != role2_record.get(name):
            raise ProductionRolePairError(
                f"production role pair build evidence differs: {name}"
            )

    if set(role1_files) != set(COMMON_FILES) or set(role2_files) != set(
        COMMON_FILES
    ):
        raise ProductionRolePairError(
            "production role pair common-file census is invalid"
        )
    for name in COMMON_FILES:
        if role1_files[name] != role2_files[name]:
            raise ProductionRolePairError(
                f"production role pair common artifact differs: {name}"
            )


def _validate_published_role(
    environment: str, release_spec: Path, output: Path
) -> None:
    # Pair verification has one final result. Suppress the two component PASS
    # lines while retaining the complete component validation on both sides.
    with contextlib.redirect_stdout(io.StringIO()):
        check_published_production_output(
            environment,
            release_spec_path=release_spec,
            build_output=output,
        )


def _build_preproduction_pair_receipt(
    *,
    role1_spec: ReleaseSpec,
    role1_spec_sha256: str,
    role1_evidence: ProductionBuildEvidence,
    role1_files: dict[str, bytes],
    role2_spec: ReleaseSpec,
    role2_spec_sha256: str,
    role2_evidence: ProductionBuildEvidence,
    role2_files: dict[str, bytes],
) -> dict[str, object]:
    """Build the non-promotable local pair receipt.

    Published build outputs contain the logical unsigned ESP application, not
    the externally Secure-Boot-signed bytes installed in production.  Schema
    v1 is therefore deliberately preproduction-only.  A future production
    receipt needs a distinct authenticated schema that binds both approved
    release bundles and their installed signed-image digests.
    """

    for label, evidence in (
        ("Role-1", role1_evidence),
        ("Role-2", role2_evidence),
    ):
        execution = evidence.execution_evidence
        if (
            execution.get("productionSignable") is not False
            or execution.get("localEvidencePolicy")
            != "owner-controlled-preproduction-nonsignable"
            or evidence.trusted_builder_attestation is not None
            or evidence.trusted_builder_authority_policy is not None
        ):
            raise ProductionRolePairError(
                f"{label} cannot be represented by preproduction pair receipt v1"
            )

    source_manifest_sha256 = _sha256(
        role1_files["source-input-manifest.json"]
    )
    toolchain_manifest_sha256 = _sha256(
        role1_files["resolved-toolchain-manifest.json"]
    )
    role1_source = role1_evidence.record["source"]
    role1_toolchain = role1_evidence.record["toolchain"]
    if not isinstance(role1_source, dict) or not isinstance(role1_toolchain, dict):
        raise ProductionRolePairError("production role pair source metadata is invalid")
    if (
        role1_source.get("inputManifestSha256") != source_manifest_sha256
        or role1_toolchain.get("resolvedPackagesSha256")
        != toolchain_manifest_sha256
    ):
        raise ProductionRolePairError(
            "production role pair manifest bytes do not match build evidence"
        )
    source_date_epoch = role1_source.get("sourceDateEpoch")
    if (
        type(source_date_epoch) is not str
        or not source_date_epoch.isdigit()
        or source_date_epoch == "0"
        or source_date_epoch.startswith("0")
    ):
        raise ProductionRolePairError(
            "production role pair sourceDateEpoch is not canonical"
        )

    def role_record(
        spec: ReleaseSpec,
        spec_sha256: str,
        evidence: ProductionBuildEvidence,
    ) -> dict[str, object]:
        return {
            "buildEvidenceSha256": evidence.sha256,
            "firmwareSize": evidence.firmware_size,
            "imageRole": spec.image_role,
            # Local build output is the only installed-image candidate this
            # non-qualifying receipt is allowed to describe.
            "installedImageSha256": evidence.firmware_sha256,
            "logicalFirmwareSha256": evidence.firmware_sha256,
            "readableSchemaMask": spec.readable_schema_mask,
            "releaseSpecSha256": spec_sha256,
            "secureVersion": spec.secure_version,
            "softwareVersion": spec.software_version,
            "targetPartition": spec.target_partition_name,
        }

    common_artifacts = {
        name: {"sha256": _sha256(role1_files[name]), "size": len(role1_files[name])}
        for name in sorted(COMMON_FILES)
    }
    return {
        "authorityAbi": role1_spec.authority_abi,
        "commonArtifactsSha256": _sha256(canonical_json(common_artifacts)),
        "evidenceClass": "preproduction",
        "externallySecureBootSigned": False,
        "featureMask": role1_spec.feature_mask,
        "journalAbi": role1_spec.journal_abi,
        "productId": role1_spec.product_id.hex(),
        "productTrustAnchorSha256": _sha256(
            canonical_json(role1_spec.product_trust_anchor.record())
        ),
        "productionSignable": False,
        "readerAbi": role1_spec.reader_abi,
        "role1": role_record(
            role1_spec, role1_spec_sha256, role1_evidence
        ),
        "role2": role_record(
            role2_spec, role2_spec_sha256, role2_evidence
        ),
        "schema": PAIR_RECEIPT_SCHEMA,
        "sourceDateEpoch": source_date_epoch,
        "sourceInputManifestSha256": source_manifest_sha256,
        "sourceSecureVersion": role1_spec.source_secure_version,
        "toolchainManifestSha256": toolchain_manifest_sha256,
        "writerSchema": role1_spec.writer_schema,
    }


def _verify_snapshotted_pair(
    *,
    role1_release_spec: Path,
    role1_output: Path,
    role2_release_spec: Path,
    role2_output: Path,
) -> dict[str, object]:
    if role1_output == role2_output:
        raise ProductionRolePairError(
            "production role pair must use two distinct published outputs"
        )
    _validate_published_role(
        ROLE1_ENVIRONMENT, role1_release_spec, role1_output
    )
    _validate_published_role(
        ROLE2_ENVIRONMENT, role2_release_spec, role2_output
    )
    role1_output_receipts = _read_output_receipts(
        role1_output, "Role-1 published output"
    )
    role2_output_receipts = _read_output_receipts(
        role2_output, "Role-2 published output"
    )

    role1_spec, role1_spec_sha256 = parse_release_spec(role1_release_spec)
    role2_spec, role2_spec_sha256 = parse_release_spec(role2_release_spec)
    role1_evidence: ProductionBuildEvidence = load_build_evidence(
        role1_output / "production-build-contract.json",
        role1_spec,
        role1_spec_sha256,
        allow_preproduction=True,
    )
    role2_evidence: ProductionBuildEvidence = load_build_evidence(
        role2_output / "production-build-contract.json",
        role2_spec,
        role2_spec_sha256,
        allow_preproduction=True,
    )
    role1_files = _read_common_files(role1_output, "Role-1 published output")
    role2_files = _read_common_files(role2_output, "Role-2 published output")
    _validate_pair_semantics(
        role1_spec,
        role1_evidence.record,
        role1_files,
        role2_spec,
        role2_evidence.record,
        role2_files,
    )

    # Revalidate every file after the comparison. This rejects a directory or
    # non-common artifact changed while the pair gate was consuming inputs.
    _validate_published_role(
        ROLE1_ENVIRONMENT, role1_release_spec, role1_output
    )
    _validate_published_role(
        ROLE2_ENVIRONMENT, role2_release_spec, role2_output
    )
    final_role1_spec, final_role1_spec_sha256 = parse_release_spec(
        role1_release_spec
    )
    final_role2_spec, final_role2_spec_sha256 = parse_release_spec(
        role2_release_spec
    )
    final_role1_evidence = load_build_evidence(
        role1_output / "production-build-contract.json",
        final_role1_spec,
        final_role1_spec_sha256,
        allow_preproduction=True,
    )
    final_role2_evidence = load_build_evidence(
        role2_output / "production-build-contract.json",
        final_role2_spec,
        final_role2_spec_sha256,
        allow_preproduction=True,
    )
    final_role1_files = _read_common_files(
        role1_output, "Role-1 published output final recheck"
    )
    final_role2_files = _read_common_files(
        role2_output, "Role-2 published output final recheck"
    )
    final_role1_output_receipts = _read_output_receipts(
        role1_output, "Role-1 published output final recheck"
    )
    final_role2_output_receipts = _read_output_receipts(
        role2_output, "Role-2 published output final recheck"
    )
    if (
        final_role1_spec_sha256 != role1_spec_sha256
        or final_role2_spec_sha256 != role2_spec_sha256
        or final_role1_spec != role1_spec
        or final_role2_spec != role2_spec
        or final_role1_evidence.value != role1_evidence.value
        or final_role2_evidence.value != role2_evidence.value
        or final_role1_files != role1_files
        or final_role2_files != role2_files
        or final_role1_output_receipts != role1_output_receipts
        or final_role2_output_receipts != role2_output_receipts
    ):
        raise ProductionRolePairError(
            "production role pair inputs changed during final revalidation"
        )

    receipt = _build_preproduction_pair_receipt(
        role1_spec=role1_spec,
        role1_spec_sha256=role1_spec_sha256,
        role1_evidence=role1_evidence,
        role1_files=role1_files,
        role2_spec=role2_spec,
        role2_spec_sha256=role2_spec_sha256,
        role2_evidence=role2_evidence,
        role2_files=role2_files,
    )
    receipt_bytes = canonical_json(receipt)
    return receipt


def verify_production_role_pair(
    *,
    role1_release_spec: Path,
    role1_output: Path,
    role2_release_spec: Path,
    role2_output: Path,
    receipt_output: Path | None = None,
) -> dict[str, object]:
    """Validate one coherent private snapshot of both published outputs."""

    try:
        source_role1 = _private_directory(
            role1_output, "Role-1 published output source"
        )
        source_role2 = _private_directory(
            role2_output, "Role-2 published output source"
        )
    except SconsExecutionTraceValidationError as error:
        raise ProductionRolePairError(str(error)) from error
    role1_status = source_role1.stat()
    role2_status = source_role2.stat()
    if (role1_status.st_dev, role1_status.st_ino) == (
        role2_status.st_dev,
        role2_status.st_ino,
    ):
        raise ProductionRolePairError(
            "production role pair must use two distinct published outputs"
        )

    temporary_parent = Path(tempfile.gettempdir()).resolve(strict=True)
    snapshot_root = Path(
        tempfile.mkdtemp(
            prefix="rangelink-role-pair-snapshot.",
            dir=temporary_parent,
        )
    )
    os.chmod(snapshot_root, 0o700)
    try:
        specs = snapshot_root / "specs"
        specs.mkdir(mode=0o700)
        snapshot_role1_spec = specs / "role1-release-spec.json"
        snapshot_role2_spec = specs / "role2-release-spec.json"
        _snapshot_regular_file(
            role1_release_spec,
            snapshot_role1_spec,
            "Role-1 release spec source",
            128 * 1024,
        )
        _snapshot_regular_file(
            role2_release_spec,
            snapshot_role2_spec,
            "Role-2 release spec source",
            128 * 1024,
        )
        snapshot_role1 = snapshot_root / "role1"
        snapshot_role2 = snapshot_root / "role2"
        _snapshot_published_output(
            source_role1, snapshot_role1, "Role-1 published output source"
        )
        _snapshot_published_output(
            source_role2, snapshot_role2, "Role-2 published output source"
        )
        receipt = _verify_snapshotted_pair(
            role1_release_spec=snapshot_role1_spec,
            role1_output=snapshot_role1,
            role2_release_spec=snapshot_role2_spec,
            role2_output=snapshot_role2,
        )
        receipt_bytes = canonical_json(receipt)
        if receipt_output is not None:
            _publish_pair_receipt(
                receipt_output,
                receipt_bytes,
                (source_role1, source_role2),
            )
        role1_receipt = receipt["role1"]
        role2_receipt = receipt["role2"]
        assert isinstance(role1_receipt, dict)
        assert isinstance(role2_receipt, dict)
        print(
            "production Role-1/Role-2 pair: PASS "
            f"(source={receipt['sourceInputManifestSha256']}, "
            f"toolchain={receipt['toolchainManifestSha256']}, "
            f"role1Software={role1_receipt['softwareVersion']}, "
            f"role2Software={role2_receipt['softwareVersion']}, "
            f"receipt={_sha256(receipt_bytes)}, "
            "evidenceClass=preproduction)"
        )
        return receipt
    finally:
        shutil.rmtree(snapshot_root, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--role1-release-spec", required=True, type=Path)
    parser.add_argument("--role1-output", required=True, type=Path)
    parser.add_argument("--role2-release-spec", required=True, type=Path)
    parser.add_argument("--role2-output", required=True, type=Path)
    parser.add_argument("--receipt-output", type=Path)
    args = parser.parse_args()
    try:
        verify_production_role_pair(
            role1_release_spec=args.role1_release_spec,
            role1_output=args.role1_output,
            role2_release_spec=args.role2_release_spec,
            role2_output=args.role2_output,
            receipt_output=args.receipt_output,
        )
    except (
        LayoutError,
        OSError,
        OtaReleaseError,
        ProductionRolePairError,
        SconsExecutionTraceValidationError,
    ) as error:
        print(f"Production role pair: FAIL - {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
