from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


import sys

SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import verify_production_role_triad as triad  # noqa: E402


class _Anchor:
    def __init__(self, marker: str = "shared") -> None:
        self.marker = marker

    def record(self) -> dict[str, str]:
        return {"marker": self.marker}


def _spec(role: int, software: int | None = None) -> SimpleNamespace:
    values = {
        1: ("rangelink_production", 4, 0x18, "ota_0", 7),
        2: ("rangelink_production_rescue", 4, 0x38, "ota_1", 9),
        3: ("rangelink_production_v5", 5, 0x30, "ota_0", 10),
    }
    environment, writer, readable, partition, default_software = values[role]
    return SimpleNamespace(
        environment=environment,
        image_role=role,
        reader_abi=5,
        writer_schema=writer,
        readable_schema_mask=readable,
        journal_abi=1,
        authority_abi=1,
        feature_mask=0,
        target_partition_name=partition,
        product_id=b"RangeLinkProduct",
        software_version=(default_software if software is None else software),
        source_secure_version=3,
        secure_version=3,
        product_trust_anchor=_Anchor(),
    )


def _record() -> dict[str, object]:
    return {
        "buildRootPolicy": "working-tree-evidence",
        "externallySecureBootSigned": False,
        "factoryPolicy": {"uart": "factory-first"},
        "productTrustAnchor": {"sha256": "11" * 32},
        "source": {
            "gitHead": "22" * 20,
            "inputManifestSha256": "33" * 32,
            "sourceDateEpoch": "1",
        },
        "toolchain": {
            "executionPolicy": "owner-cache-prepost-audited",
            "resolvedPackagesSha256": "44" * 32,
        },
    }


def _shared_files() -> dict[str, bytes]:
    return {
        name: f"shared:{name}".encode("ascii")
        for name in triad.TRIAD_SHARED_FILES
    }


def _digest(marker: str) -> str:
    return hashlib.sha256(marker.encode("utf-8")).hexdigest()


def _output_artifacts(role: int) -> dict[str, dict[str, object]]:
    values: dict[str, dict[str, object]] = {}
    for name in sorted(triad.PUBLISHED_OUTPUT_LIMITS):
        marker = (
            f"shared:{name}"
            if name in triad.TRIAD_SHARED_FILES
            else f"role{role}:{name}"
        )
        values[name] = {"sha256": _digest(marker), "size": len(marker)}
    return values


def _receipt() -> dict[str, object]:
    roles: dict[str, dict[str, object]] = {}
    for role, policy in enumerate(triad.ROLE_POLICIES, start=1):
        artifacts = _output_artifacts(role)
        roles[f"role{role}"] = {
            "authorityAbi": policy[7],
            "buildEvidenceSha256": artifacts[
                "production-build-contract.json"
            ]["sha256"],
            "environment": policy[1],
            "featureMask": policy[8],
            "firmwareSha256": artifacts["firmware.bin"]["sha256"],
            "firmwareSize": artifacts["firmware.bin"]["size"],
            "imageRole": policy[2],
            "journalAbi": policy[6],
            "outputArtifacts": artifacts,
            "outputSetSha256": hashlib.sha256(
                triad.canonical_json(artifacts)
            ).hexdigest(),
            "readableSchemaMask": policy[5],
            "readerAbi": policy[3],
            "releaseSpecSha256": _digest(f"role{role}:release-spec"),
            "secureVersion": 3,
            "softwareVersion": (7, 9, 10)[role - 1],
            "targetPartition": policy[9],
            "writerSchema": policy[4],
        }
    shared_artifacts = {
        name: roles["role1"]["outputArtifacts"][name]  # type: ignore[index]
        for name in sorted(triad.TRIAD_SHARED_FILES)
    }
    return {
        "authorityAbi": 1,
        "evidenceClass": "preproduction",
        "externallySecureBootSigned": False,
        "featureMask": 0,
        "journalAbi": 1,
        "productId": "52" * 16,
        "productTrustAnchorSha256": _digest("trust-anchor"),
        "productionSignable": False,
        "readerAbi": 5,
        **roles,
        "schema": triad.TRIAD_RECEIPT_SCHEMA,
        "sharedArtifactsSha256": hashlib.sha256(
            triad.canonical_json(shared_artifacts)
        ).hexdigest(),
        "sourceDateEpoch": "1700000000",
        "sourceInputManifestSha256": shared_artifacts[
            "source-input-manifest.json"
        ]["sha256"],
        "sourceSecureVersion": 3,
        "toolchainManifestSha256": shared_artifacts[
            "resolved-toolchain-manifest.json"
        ]["sha256"],
    }


def _write_receipt(path: Path, value: dict[str, object]) -> None:
    path.write_bytes(triad.canonical_json(value))
    path.chmod(0o600)


def _role_snapshots() -> list[triad._RoleSnapshot]:
    result: list[triad._RoleSnapshot] = []
    shared_files = _shared_files()
    source_sha256 = hashlib.sha256(
        shared_files["source-input-manifest.json"]
    ).hexdigest()
    toolchain_sha256 = hashlib.sha256(
        shared_files["resolved-toolchain-manifest.json"]
    ).hexdigest()
    for role in (1, 2, 3):
        artifacts = _output_artifacts(role)
        evidence = SimpleNamespace(
            sha256=artifacts["production-build-contract.json"]["sha256"],
            firmware_sha256=artifacts["firmware.bin"]["sha256"],
            firmware_size=artifacts["firmware.bin"]["size"],
            execution_evidence={
                "localEvidencePolicy": triad.PREPRODUCTION_EVIDENCE_POLICY,
                "productionSignable": False,
            },
            toolchain_execution_policy=triad.TOOLCHAIN_POLICY_LOCAL_AUDIT,
            record={
                "externallySecureBootSigned": False,
                "source": {
                    "inputManifestSha256": source_sha256,
                    "sourceDateEpoch": "1700000000",
                },
                "toolchain": {"resolvedPackagesSha256": toolchain_sha256},
            },
            trusted_builder_attestation=None,
            trusted_builder_authority_policy=None,
        )
        result.append(
            triad._RoleSnapshot(
                label=f"Role-{role}",
                environment=_spec(role).environment,
                spec=_spec(role),  # type: ignore[arg-type]
                spec_sha256=_digest(f"role{role}:release-spec"),
                evidence=evidence,  # type: ignore[arg-type]
                shared_files=shared_files,
                output_receipts={
                    name: (int(value["size"]), str(value["sha256"]))
                    for name, value in artifacts.items()
                },
            )
        )
    return result


def _validate(
    specs: tuple[SimpleNamespace, SimpleNamespace, SimpleNamespace] | None = None,
    records: tuple[
        dict[str, object], dict[str, object], dict[str, object]
    ] | None = None,
    files: tuple[
        dict[str, bytes], dict[str, bytes], dict[str, bytes]
    ] | None = None,
) -> None:
    triad._validate_triad_semantics(
        specs or (_spec(1), _spec(2), _spec(3)),  # type: ignore[arg-type]
        records or (_record(), _record(), _record()),
        files or (_shared_files(), _shared_files(), _shared_files()),
    )


class ProductionRoleTriadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="rangelink-role-triad-test."
        )
        self.work = Path(self.temporary.name).resolve()
        self.work.chmod(0o700)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_exact_role_contract_and_strict_version_order_pass(self) -> None:
        _validate()

    def test_software_versions_are_ordered_not_hardcoded(self) -> None:
        _validate(
            tuple(
                _spec(role, version)
                for role, version in ((1, 41), (2, 73), (3, 104))
            )  # type: ignore[arg-type]
        )

    def test_every_role_policy_field_is_exact(self) -> None:
        mutations = (
            ("environment", "wrong"),
            ("image_role", 3),
            ("reader_abi", 4),
            ("writer_schema", 99),
            ("readable_schema_mask", 0),
            ("journal_abi", 2),
            ("authority_abi", 2),
            ("feature_mask", 1),
            ("target_partition_name", "ota_1"),
        )
        for role in (1, 2, 3):
            for field, changed in mutations:
                if field == "image_role" and role == 3:
                    changed = 1
                if field == "target_partition_name" and role == 2:
                    changed = "ota_0"
                with self.subTest(role=role, field=field):
                    specs = [_spec(1), _spec(2), _spec(3)]
                    setattr(specs[role - 1], field, changed)
                    expected_error = (
                        field
                        if field
                        in {
                            "reader_abi",
                            "journal_abi",
                            "authority_abi",
                            "feature_mask",
                        }
                        else "role/ABI/partition"
                    )
                    with self.assertRaisesRegex(
                        triad.ProductionRoleTriadError,
                        expected_error,
                    ):
                        _validate(tuple(specs))  # type: ignore[arg-type]

    def test_equal_or_regressing_software_versions_fail(self) -> None:
        for versions in ((7, 7, 8), (7, 9, 9), (9, 8, 10)):
            with self.subTest(versions=versions):
                with self.assertRaisesRegex(
                    triad.ProductionRoleTriadError,
                    "strictly increasing",
                ):
                    _validate(
                        tuple(
                            _spec(role, versions[role - 1])
                            for role in (1, 2, 3)
                        )  # type: ignore[arg-type]
                    )

    def test_every_shared_release_field_is_exact(self) -> None:
        fields = (
            "product_id",
            "reader_abi",
            "journal_abi",
            "authority_abi",
            "feature_mask",
            "source_secure_version",
            "secure_version",
        )
        for field in fields:
            with self.subTest(field=field):
                specs = [_spec(1), _spec(2), _spec(3)]
                current = getattr(specs[2], field)
                setattr(
                    specs[2], field,
                    b"different" if isinstance(current, bytes) else current + 1,
                )
                with self.assertRaisesRegex(
                    triad.ProductionRoleTriadError, field
                ):
                    _validate(tuple(specs))  # type: ignore[arg-type]

    def test_each_role_requires_equal_source_and_target_secure_version(self) -> None:
        specs = [_spec(1), _spec(2), _spec(3)]
        for role in range(3):
            with self.subTest(role=role + 1):
                changed = copy.deepcopy(specs)
                changed[role].source_secure_version = 2
                # Keep cross-role source floor equal so this reaches the local
                # relation check rather than relying only on cross-role drift.
                for value in changed:
                    value.source_secure_version = 2
                with self.assertRaisesRegex(
                    triad.ProductionRoleTriadError,
                    "secure-version relation",
                ):
                    _validate(tuple(changed))  # type: ignore[arg-type]

    def test_shared_secure_version_floor_must_be_nonzero(self) -> None:
        specs = [_spec(1), _spec(2), _spec(3)]
        for spec in specs:
            spec.source_secure_version = 0
            spec.secure_version = 0
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "secure-version relation"
        ):
            _validate(tuple(specs))  # type: ignore[arg-type]

    def test_role3_trust_anchor_drift_fails(self) -> None:
        specs = [_spec(1), _spec(2), _spec(3)]
        specs[2].product_trust_anchor = _Anchor("other")
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "trust anchors"
        ):
            _validate(tuple(specs))  # type: ignore[arg-type]

    def test_every_shared_evidence_field_is_exact(self) -> None:
        for field in triad.TRIAD_SHARED_EVIDENCE_FIELDS:
            with self.subTest(field=field):
                records = [_record(), _record(), _record()]
                records[2][field] = {"changed": True}
                with self.assertRaisesRegex(
                    triad.ProductionRoleTriadError, field
                ):
                    _validate(records=tuple(records))  # type: ignore[arg-type]

    def test_every_shared_artifact_is_byte_exact(self) -> None:
        for name in triad.TRIAD_SHARED_FILES:
            with self.subTest(name=name):
                files = [_shared_files(), _shared_files(), _shared_files()]
                files[2][name] += b"tamper"
                with self.assertRaisesRegex(
                    triad.ProductionRoleTriadError, name
                ):
                    _validate(files=tuple(files))  # type: ignore[arg-type]

    def test_shared_file_census_is_exact(self) -> None:
        files = [_shared_files(), _shared_files(), _shared_files()]
        files[1].pop(triad.TRIAD_SHARED_FILES[0])
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "census"
        ):
            _validate(files=tuple(files))  # type: ignore[arg-type]

    def test_role_policy_projection_has_exactly_one_journal_abi(self) -> None:
        for policy in triad.ROLE_POLICIES:
            with self.subTest(role=policy[0]):
                self.assertEqual(len(policy), 10)
                # The label is excluded; observed and expected policy tuples
                # must both contain exactly nine semantic fields.
                triad._validate_role_policy(
                    _spec(int(policy[2])), policy  # type: ignore[arg-type]
                )

    def test_receipt_is_path_free_and_carries_every_output_digest(self) -> None:
        receipt = _receipt()
        self.assertIs(triad._validate_triad_receipt_record(receipt), receipt)
        encoded = triad.canonical_json(receipt)
        self.assertNotIn(os.fsencode(str(self.work)), encoded)
        for role in ("role1", "role2", "role3"):
            artifacts = receipt[role]["outputArtifacts"]  # type: ignore[index]
            self.assertEqual(set(artifacts), set(triad.PUBLISHED_OUTPUT_LIMITS))
            for name, artifact in artifacts.items():
                self.assertEqual(set(artifact), {"sha256", "size"})
                self.assertNotIn("path", artifact)
                self.assertIn(os.fsencode(name), encoded)

    def test_checked_in_schema_matches_runtime_receipt_census(self) -> None:
        schema_path = (
            SCRIPT_DIR.parent
            / "contracts"
            / "production-role-triad-receipt-v1.schema.json"
        )
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(
            set(schema["required"]), set(triad._TRIAD_RECEIPT_KEYS)
        )
        output_schema = schema["$defs"]["outputArtifacts"]
        self.assertFalse(output_schema["additionalProperties"])
        self.assertEqual(
            set(output_schema["required"]), set(triad.PUBLISHED_OUTPUT_LIMITS)
        )
        self.assertEqual(
            set(output_schema["properties"]), set(triad.PUBLISHED_OUTPUT_LIMITS)
        )
        self.assertEqual(
            set(schema["$defs"]["roleBase"]["required"]),
            set(triad._ROLE_RECEIPT_KEYS),
        )

    def test_receipt_rejects_every_promotable_preproduction_marker(self) -> None:
        mutations = (
            ("evidenceClass", "production"),
            ("productionSignable", True),
            ("externallySecureBootSigned", True),
        )
        for field, changed in mutations:
            with self.subTest(field=field):
                receipt = _receipt()
                receipt[field] = changed
                with self.assertRaisesRegex(
                    triad.ProductionRoleTriadError, "preproduction markers"
                ):
                    triad._validate_triad_receipt_record(receipt)

    def test_receipt_rejects_role_policy_and_artifact_binding_drift(self) -> None:
        mutations = (
            ("environment", "wrong", "role/ABI/partition"),
            ("imageRole", 1, "role/ABI/partition"),
            ("writerSchema", 4, "role/ABI/partition"),
            ("targetPartition", "ota_1", "role/ABI/partition"),
        )
        for field, changed, message in mutations:
            with self.subTest(field=field):
                receipt = _receipt()
                receipt["role3"][field] = changed  # type: ignore[index]
                with self.assertRaisesRegex(
                    triad.ProductionRoleTriadError, message
                ):
                    triad._validate_triad_receipt_record(receipt)

        receipt = _receipt()
        artifacts = receipt["role3"]["outputArtifacts"]  # type: ignore[index]
        artifacts["firmware.bin"]["sha256"] = _digest("tampered")
        receipt["role3"]["outputSetSha256"] = hashlib.sha256(  # type: ignore[index]
            triad.canonical_json(artifacts)
        ).hexdigest()
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "artifact binding"
        ):
            triad._validate_triad_receipt_record(receipt)

    def test_receipt_rejects_boolean_integer_aliases(self) -> None:
        mutations = (
            ("top", "authorityAbi", True),
            ("role1", "imageRole", True),
            ("role1", "journalAbi", True),
            ("role1", "secureVersion", True),
            ("role1", "softwareVersion", True),
        )
        for owner, field, changed in mutations:
            with self.subTest(owner=owner, field=field):
                receipt = _receipt()
                if owner == "top":
                    receipt[field] = changed
                else:
                    receipt[owner][field] = changed  # type: ignore[index]
                with self.assertRaises(triad.ProductionRoleTriadError):
                    triad._validate_triad_receipt_record(receipt)

    def test_receipt_rejects_incomplete_or_path_bearing_output_census(self) -> None:
        for mutation in ("missing", "extra"):
            with self.subTest(mutation=mutation):
                receipt = _receipt()
                artifacts = receipt["role2"]["outputArtifacts"]  # type: ignore[index]
                if mutation == "missing":
                    artifacts.pop("firmware.map")
                else:
                    artifacts["/private/tmp/firmware.map"] = {
                        "sha256": _digest("injected"),
                        "size": 8,
                    }
                with self.assertRaisesRegex(
                    triad.ProductionRoleTriadError,
                    "output artifacts key allowlist",
                ):
                    triad._validate_triad_receipt_record(receipt)

    def test_exact_receipt_readback_requires_canonical_owner_mode_0600(
        self,
    ) -> None:
        receipt = _receipt()
        path = self.work / "triad-receipt.json"
        _write_receipt(path, receipt)
        self.assertEqual(
            triad.verify_production_role_triad_receipt(path, receipt), receipt
        )

        path.chmod(0o640)
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "mode-0600"
        ):
            triad.verify_production_role_triad_receipt(path)
        path.chmod(0o600)

        path.write_text(
            json.dumps(receipt, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
        path.chmod(0o600)
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "canonical JSON"
        ):
            triad.verify_production_role_triad_receipt(path)

    def test_exact_receipt_readback_rejects_duplicate_and_expected_drift(
        self,
    ) -> None:
        receipt = _receipt()
        path = self.work / "triad-receipt.json"
        encoded = triad.canonical_json(receipt)
        duplicate = encoded.replace(
            b'{"authorityAbi":1,',
            b'{"authorityAbi":1,"authorityAbi":1,',
            1,
        )
        path.write_bytes(duplicate)
        path.chmod(0o600)
        with self.assertRaises(triad.ProductionRoleTriadError):
            triad.verify_production_role_triad_receipt(path)

        _write_receipt(path, receipt)
        expected = _receipt()
        expected["sourceDateEpoch"] = "1700000001"
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "readback differs"
        ):
            triad.verify_production_role_triad_receipt(path, expected)

    def test_preproduction_builder_policy_is_exact_for_all_roles(self) -> None:
        triad._validate_preproduction_evidence(tuple(_role_snapshots()))
        mutations = (
            ("policy", "trusted"),
            ("signable", True),
            ("toolchain", "hermetic-readonly-attested"),
            ("externally_signed", True),
            ("attestation", object()),
            ("authority_policy", object()),
        )
        for field, changed in mutations:
            with self.subTest(field=field):
                values = _role_snapshots()
                evidence = values[1].evidence
                if field == "policy":
                    evidence.execution_evidence["localEvidencePolicy"] = changed
                elif field == "signable":
                    evidence.execution_evidence["productionSignable"] = changed
                elif field == "toolchain":
                    evidence.toolchain_execution_policy = changed
                elif field == "externally_signed":
                    evidence.record["externallySecureBootSigned"] = changed
                elif field == "attestation":
                    evidence.trusted_builder_attestation = changed
                else:
                    evidence.trusted_builder_authority_policy = changed
                with self.assertRaisesRegex(
                    triad.ProductionRoleTriadError,
                    "cannot be represented by preproduction",
                ):
                    triad._validate_preproduction_evidence(tuple(values))

    def test_receipt_binds_manifest_bytes_and_canonical_source_epoch(self) -> None:
        values = _role_snapshots()
        receipt = triad._triad_receipt(tuple(values))
        self.assertEqual(receipt["evidenceClass"], "preproduction")
        self.assertIs(receipt["productionSignable"], False)
        self.assertEqual(
            receipt["sourceInputManifestSha256"],
            hashlib.sha256(
                values[0].shared_files["source-input-manifest.json"]
            ).hexdigest(),
        )

        for field, changed, message in (
            ("inputManifestSha256", "00" * 32, "manifest bytes"),
            ("sourceDateEpoch", "01700000000", "sourceDateEpoch"),
        ):
            with self.subTest(field=field):
                drifted = _role_snapshots()
                for value in drifted:
                    value.evidence.record["source"][field] = changed
                with self.assertRaisesRegex(
                    triad.ProductionRoleTriadError, message
                ):
                    triad._triad_receipt(tuple(drifted))

        drifted = _role_snapshots()
        for value in drifted:
            value.evidence.record["toolchain"][
                "resolvedPackagesSha256"
            ] = "00" * 32
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "manifest bytes"
        ):
            triad._triad_receipt(tuple(drifted))

    def _source_fixture(self) -> tuple[list[Path], list[Path]]:
        outputs: list[Path] = []
        specs: list[Path] = []
        for role in (1, 2, 3):
            output = self.work / f"role{role}"
            output.mkdir(mode=0o700)
            for name in triad.PUBLISHED_OUTPUT_LIMITS:
                path = output / name
                path.write_bytes(f"role{role}:{name}".encode("ascii"))
                path.chmod(0o600)
            spec = self.work / f"role{role}-spec.json"
            spec.write_bytes(f'{{"role":{role}}}\n'.encode("ascii"))
            spec.chmod(0o600)
            outputs.append(output)
            specs.append(spec)
        return outputs, specs

    def test_full_gate_uses_one_private_snapshot_and_leaves_sources_clean(
        self,
    ) -> None:
        outputs, specs = self._source_fixture()
        observed: list[Path] = []
        expected = {
            "schema": triad.TRIAD_RECEIPT_SCHEMA,
            "sourceInputManifestSha256": "11" * 32,
            "toolchainManifestSha256": "22" * 32,
            "role1": {"softwareVersion": 7},
            "role2": {"softwareVersion": 9},
            "role3": {"softwareVersion": 10},
        }

        def fake_verify(**kwargs: object) -> dict[str, object]:
            for role in (1, 2, 3):
                output = Path(str(kwargs[f"role{role}_output"]))
                spec = Path(str(kwargs[f"role{role}_release_spec"]))
                observed.extend((output, spec))
                self.assertNotEqual(output, outputs[role - 1])
                self.assertEqual(
                    set(path.name for path in output.iterdir()),
                    set(triad.PUBLISHED_OUTPUT_LIMITS),
                )
                self.assertTrue(spec.is_file())
            return expected

        with mock.patch.object(
            triad, "_verify_snapshotted_triad", side_effect=fake_verify
        ):
            actual = triad.verify_production_role_triad(
                role1_release_spec=specs[0], role1_output=outputs[0],
                role2_release_spec=specs[1], role2_output=outputs[1],
                role3_release_spec=specs[2], role3_output=outputs[2],
            )
        self.assertIs(actual, expected)
        self.assertTrue(observed)
        self.assertTrue(all(not path.exists() for path in observed))
        for output in outputs:
            self.assertEqual(
                set(path.name for path in output.iterdir()),
                set(triad.PUBLISHED_OUTPUT_LIMITS),
            )

    def test_receipt_is_published_after_snapshot_cleanup_before_pass(self) -> None:
        outputs, specs = self._source_fixture()
        receipt = _receipt()
        destination = self.work / "published-triad-receipt.json"
        events: list[str] = []
        original_remove = triad._remove_snapshot_root
        original_publish = triad._publish_triad_receipt

        def remove(snapshot: Path) -> None:
            original_remove(snapshot)
            events.append("cleanup")

        def publish(*args: object, **kwargs: object) -> Path:
            self.assertEqual(events, ["cleanup"])
            result = original_publish(*args, **kwargs)
            events.append("publish")
            return result

        captured = io.StringIO()
        with (
            mock.patch.object(
                triad, "_verify_snapshotted_triad", return_value=receipt
            ),
            mock.patch.object(
                triad, "_remove_snapshot_root", side_effect=remove
            ),
            mock.patch.object(
                triad, "_publish_triad_receipt", side_effect=publish
            ),
            mock.patch("sys.stdout", captured),
        ):
            actual = triad.verify_production_role_triad(
                role1_release_spec=specs[0], role1_output=outputs[0],
                role2_release_spec=specs[1], role2_output=outputs[1],
                role3_release_spec=specs[2], role3_output=outputs[2],
                receipt_output=destination,
            )
        self.assertEqual(actual, receipt)
        self.assertEqual(events, ["cleanup", "publish"])
        self.assertIn("PASS", captured.getvalue())
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
        self.assertEqual(
            triad.verify_production_role_triad_receipt(destination, receipt),
            receipt,
        )

    def test_receipt_publication_is_no_replace_and_outside_role_outputs(
        self,
    ) -> None:
        outputs, _specs = self._source_fixture()
        receipt = _receipt()
        forbidden = (outputs[0], outputs[1], outputs[2])
        destination = self.work / "triad-receipt.json"
        triad._publish_triad_receipt(destination, receipt, forbidden)
        original = destination.read_bytes()
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "must not already exist"
        ):
            triad._publish_triad_receipt(destination, receipt, forbidden)
        self.assertEqual(destination.read_bytes(), original)

        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "inside a build output"
        ):
            triad._publish_triad_receipt(
                outputs[0] / "receipt.json", receipt, forbidden
            )

        private = self.work / "private-parent"
        private.mkdir(mode=0o700)
        alias = self.work / "parent-alias"
        alias.symlink_to(private, target_is_directory=True)
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "parent must not be a symlink"
        ):
            triad._publish_triad_receipt(
                alias / "receipt.json", receipt, forbidden
            )

    def test_published_but_unverifiable_receipt_fails_with_quarantine(
        self,
    ) -> None:
        outputs, _specs = self._source_fixture()
        receipt = _receipt()
        destination = self.work / "uncertain-receipt.json"
        with (
            mock.patch.object(
                triad,
                "verify_production_role_triad_receipt",
                side_effect=triad.ProductionRoleTriadError("injected"),
            ),
            self.assertRaisesRegex(
                triad.ProductionRoleTriadError,
                "published but durability/readback is uncertain",
            ),
        ):
            triad._publish_triad_receipt(
                destination, receipt, (outputs[0], outputs[1], outputs[2])
            )
        self.assertTrue(destination.is_file())
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)

        durability_destination = self.work / "uncertain-fsync-receipt.json"
        with (
            mock.patch.object(
                triad, "_fsync_directory", side_effect=OSError("injected")
            ),
            self.assertRaisesRegex(
                triad.ProductionRoleTriadError,
                "published but durability/readback is uncertain",
            ),
        ):
            triad._publish_triad_receipt(
                durability_destination,
                receipt,
                (outputs[0], outputs[1], outputs[2]),
            )
        self.assertTrue(durability_destination.is_file())
        self.assertEqual(
            stat.S_IMODE(durability_destination.stat().st_mode), 0o600
        )

    def test_publication_failure_suppresses_pass(self) -> None:
        outputs, specs = self._source_fixture()
        receipt = _receipt()
        output = io.StringIO()
        with (
            mock.patch.object(
                triad, "_verify_snapshotted_triad", return_value=receipt
            ),
            mock.patch.object(
                triad,
                "_publish_triad_receipt",
                side_effect=triad.ProductionRoleTriadError("injected"),
            ),
            mock.patch("sys.stdout", output),
            self.assertRaisesRegex(triad.ProductionRoleTriadError, "injected"),
        ):
            triad.verify_production_role_triad(
                role1_release_spec=specs[0], role1_output=outputs[0],
                role2_release_spec=specs[1], role2_output=outputs[1],
                role3_release_spec=specs[2], role3_output=outputs[2],
                receipt_output=self.work / "receipt.json",
            )
        self.assertNotIn("PASS", output.getvalue())

    def test_cli_routes_optional_receipt_output_without_breaking_default(
        self,
    ) -> None:
        base = [
            "verify_production_role_triad.py",
            "--role1-release-spec", "r1.json",
            "--role1-output", "r1",
            "--role2-release-spec", "r2.json",
            "--role2-output", "r2",
            "--role3-release-spec", "r3.json",
            "--role3-output", "r3",
        ]
        for extra, expected in (
            ([], None),
            (["--receipt-output", "receipt.json"], Path("receipt.json")),
        ):
            with self.subTest(receipt_output=expected):
                with (
                    mock.patch("sys.argv", base + extra),
                    mock.patch.object(
                        triad, "verify_production_role_triad"
                    ) as verify,
                ):
                    triad.main()
                self.assertEqual(
                    verify.call_args.kwargs["receipt_output"], expected
                )

    def test_cleanup_failure_suppresses_pass_and_fails_closed(self) -> None:
        outputs, specs = self._source_fixture()
        snapshot_root = self.work / "forced-snapshot"
        expected = {
            "schema": triad.TRIAD_RECEIPT_SCHEMA,
            "sourceInputManifestSha256": "11" * 32,
            "toolchainManifestSha256": "22" * 32,
            "role1": {"softwareVersion": 7},
            "role2": {"softwareVersion": 9},
            "role3": {"softwareVersion": 10},
        }

        def create_snapshot() -> Path:
            snapshot_root.mkdir(mode=0o700)
            return snapshot_root

        output = io.StringIO()
        with (
            mock.patch.object(
                triad, "_create_snapshot_root", side_effect=create_snapshot
            ),
            mock.patch.object(
                triad, "_verify_snapshotted_triad", return_value=expected
            ),
            mock.patch.object(
                triad.shutil, "rmtree", side_effect=OSError("injected")
            ),
            mock.patch("sys.stdout", output),
            self.assertRaisesRegex(
                triad.ProductionRoleTriadError, "cleanup failed"
            ),
        ):
            triad.verify_production_role_triad(
                role1_release_spec=specs[0], role1_output=outputs[0],
                role2_release_spec=specs[1], role2_output=outputs[1],
                role3_release_spec=specs[2], role3_output=outputs[2],
            )
        self.assertNotIn("PASS", output.getvalue())
        shutil.rmtree(snapshot_root)

    def test_duplicate_symlink_and_contaminated_outputs_fail_closed(self) -> None:
        outputs, specs = self._source_fixture()
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "three distinct"
        ):
            triad.verify_production_role_triad(
                role1_release_spec=specs[0], role1_output=outputs[0],
                role2_release_spec=specs[1], role2_output=outputs[1],
                role3_release_spec=specs[2], role3_output=outputs[1],
            )

        alias = self.work / "role3-alias"
        alias.symlink_to(outputs[2], target_is_directory=True)
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "exact private directory"
        ):
            triad.verify_production_role_triad(
                role1_release_spec=specs[0], role1_output=outputs[0],
                role2_release_spec=specs[1], role2_output=outputs[1],
                role3_release_spec=specs[2], role3_output=alias,
            )

        extra = outputs[2] / "unexpected"
        extra.write_bytes(b"contamination")
        extra.chmod(0o600)
        with self.assertRaisesRegex(
            triad.ProductionRoleTriadError, "allowlist differs"
        ):
            triad.verify_production_role_triad(
                role1_release_spec=specs[0], role1_output=outputs[0],
                role2_release_spec=specs[1], role2_output=outputs[1],
                role3_release_spec=specs[2], role3_output=outputs[2],
            )

    def test_source_mutation_during_snapshot_is_rejected(self) -> None:
        outputs, specs = self._source_fixture()
        original = triad._snapshot_published_output
        calls = 0

        def mutate_after_copy(*args: object, **kwargs: object) -> None:
            nonlocal calls
            original(*args, **kwargs)
            calls += 1
            if calls == 1:
                target = outputs[0] / "firmware.bin"
                target.write_bytes(b"changed-during-snapshot")
                target.chmod(0o600)

        with mock.patch.object(
            triad, "_snapshot_published_output", side_effect=mutate_after_copy
        ):
            with self.assertRaisesRegex(
                triad.ProductionRoleTriadError,
                "sources changed while snapshotting",
            ):
                triad.verify_production_role_triad(
                    role1_release_spec=specs[0], role1_output=outputs[0],
                    role2_release_spec=specs[1], role2_output=outputs[1],
                    role3_release_spec=specs[2], role3_output=outputs[2],
                )

    def test_unsafe_or_leaf_symlink_temp_parent_is_rejected(self) -> None:
        unsafe = self.work / "unsafe"
        unsafe.mkdir(mode=0o755)
        unsafe.chmod(0o755)
        with mock.patch.object(tempfile, "gettempdir", return_value=str(unsafe)):
            with self.assertRaisesRegex(
                triad.ProductionRoleTriadError, "not private"
            ):
                triad._create_snapshot_root()

        private = self.work / "private"
        private.mkdir(mode=0o700)
        alias = self.work / "temp-alias"
        alias.symlink_to(private, target_is_directory=True)
        with mock.patch.object(tempfile, "gettempdir", return_value=str(alias)):
            with self.assertRaisesRegex(
                triad.ProductionRoleTriadError, "not private"
            ):
                triad._create_snapshot_root()


if __name__ == "__main__":
    unittest.main()
