from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import verify_production_role_pair as pair  # noqa: E402
from verify_production_role_pair import (  # noqa: E402
    COMMON_FILES,
    PAIR_RECEIPT_SCHEMA,
    ProductionRolePairError,
    _build_preproduction_pair_receipt,
    _validate_pair_semantics,
)


class _Anchor:
    def __init__(self, marker: str = "shared") -> None:
        self.marker = marker

    def record(self) -> dict[str, str]:
        return {"marker": self.marker}


def _spec(*, role: int, software_version: int = 1) -> SimpleNamespace:
    return SimpleNamespace(
        environment=(
            "rangelink_production"
            if role == 1
            else "rangelink_production_rescue"
        ),
        image_role=role,
        target_partition_name="ota_0" if role == 1 else "ota_1",
        product_id=b"RangeLinkProduct",
        reader_abi=5,
        writer_schema=4,
        readable_schema_mask=0x18 if role == 1 else 0x38,
        journal_abi=1,
        authority_abi=1,
        feature_mask=0,
        software_version=software_version,
        source_secure_version=1,
        secure_version=1,
        product_trust_anchor=_Anchor(),
    )


def _record() -> dict[str, object]:
    return {
        "buildRootPolicy": "working-tree-evidence",
        "externallySecureBootSigned": False,
        "factoryPolicy": {"uart": "factory-first"},
        "productTrustAnchor": {"sha256": "11" * 32},
        "source": {
            "dirtyTreeSha256": "22" * 32,
            "gitHead": "33" * 20,
            "inputManifestSha256": "44" * 32,
            "sourceDateEpoch": "1",
        },
        "toolchain": {
            "builderImageDigest": "not-applicable-owner-controlled-cache",
            "executionPolicy": "owner-cache-prepost-audited",
            "packageLockSha256": "55" * 32,
            "platformioVersion": "PlatformIO Core 6.1.19",
            "pythonVersion": "Python 3.14.7",
            "resolvedPackagesSha256": "66" * 32,
        },
    }


def _files() -> dict[str, bytes]:
    values = {
        name: f"shared:{name}".encode("ascii") for name in COMMON_FILES
    }
    return values


def _receipt_record(files: dict[str, bytes]) -> dict[str, object]:
    record = _record()
    source = record["source"]
    toolchain = record["toolchain"]
    assert isinstance(source, dict)
    assert isinstance(toolchain, dict)
    source["inputManifestSha256"] = hashlib.sha256(
        files["source-input-manifest.json"]
    ).hexdigest()
    toolchain["resolvedPackagesSha256"] = hashlib.sha256(
        files["resolved-toolchain-manifest.json"]
    ).hexdigest()
    return record


def _evidence(files: dict[str, bytes], *, production_signable: bool = False) -> SimpleNamespace:
    record = _receipt_record(files)
    return SimpleNamespace(
        sha256="77" * 32,
        firmware_size=1234,
        firmware_sha256="88" * 32,
        record=record,
        execution_evidence={
            "localEvidencePolicy": (
                "hermetic-readonly-attested"
                if production_signable
                else "owner-controlled-preproduction-nonsignable"
            ),
            "productionSignable": production_signable,
        },
        trusted_builder_attestation=(object() if production_signable else None),
        trusted_builder_authority_policy=(object() if production_signable else None),
    )


class ProductionRolePairTests(unittest.TestCase):
    def setUp(self) -> None:
        parent = Path(tempfile.gettempdir()).resolve(strict=True)
        self.work = Path(
            tempfile.mkdtemp(prefix="rangelink-role-pair-test.", dir=parent)
        )
        os.chmod(self.work, 0o700)

    def tearDown(self) -> None:
        shutil.rmtree(self.work, ignore_errors=True)

    def test_receipt_publish_rejects_ancestor_symlink_into_build_output(self) -> None:
        role1 = self.work / "role1"
        role2 = self.work / "role2"
        role1.mkdir(mode=0o700)
        role2.mkdir(mode=0o700)
        alias = self.work / "alias"
        alias.symlink_to(self.work, target_is_directory=True)
        with self.assertRaisesRegex(
            ProductionRolePairError, "inside a build output"
        ):
            pair._publish_pair_receipt(
                alias / "role1" / "receipt.json",
                b"{}\n",
                (role1, role2),
            )
        self.assertEqual(list(role1.iterdir()), [])

    def test_receipt_publish_is_no_replace_and_readback_exact(self) -> None:
        role1 = self.work / "role1"
        role2 = self.work / "role2"
        output = self.work / "receipts"
        role1.mkdir(mode=0o700)
        role2.mkdir(mode=0o700)
        output.mkdir(mode=0o700)
        destination = output / "pair.json"
        value = b'{"schema":"test"}\n'
        published = pair._publish_pair_receipt(
            destination, value, (role1, role2)
        )
        self.assertEqual(published, destination)
        self.assertEqual(destination.read_bytes(), value)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(
            ProductionRolePairError, "must not already exist"
        ):
            pair._publish_pair_receipt(
                destination, b"changed\n", (role1, role2)
            )
        self.assertEqual(destination.read_bytes(), value)

    def test_post_rename_durability_failure_is_explicitly_uncertain(self) -> None:
        role1 = self.work / "role1"
        role2 = self.work / "role2"
        output = self.work / "receipts"
        role1.mkdir(mode=0o700)
        role2.mkdir(mode=0o700)
        output.mkdir(mode=0o700)
        destination = output / "pair.json"
        with mock.patch.object(
            pair, "_fsync_directory", side_effect=OSError("injected")
        ):
            with self.assertRaisesRegex(
                ProductionRolePairError, "durability/readback is uncertain"
            ):
                pair._publish_pair_receipt(
                    destination, b"{}\n", (role1, role2)
                )
        self.assertEqual(destination.read_bytes(), b"{}\n")

    def test_full_gate_validates_private_snapshots_not_live_outputs(self) -> None:
        role1 = self.work / "role1"
        role2 = self.work / "role2"
        role1.mkdir(mode=0o700)
        role2.mkdir(mode=0o700)
        for root in (role1, role2):
            for name in pair.PUBLISHED_OUTPUT_LIMITS:
                path = root / name
                path.write_bytes(f"fixture:{name}".encode("ascii"))
                path.chmod(0o600)
        role1_spec = self.work / "role1-spec.json"
        role2_spec = self.work / "role2-spec.json"
        for path, value in (
            (role1_spec, b'{"role":1}\n'),
            (role2_spec, b'{"role":2}\n'),
        ):
            path.write_bytes(value)
            path.chmod(0o600)
        receipt = {
            "sourceInputManifestSha256": "11" * 32,
            "toolchainManifestSha256": "22" * 32,
            "role1": {"softwareVersion": 7},
            "role2": {"softwareVersion": 9},
        }
        observed: list[Path] = []

        def fake_gate(**kwargs: object) -> dict[str, object]:
            snapshot_role1 = Path(str(kwargs["role1_output"]))
            snapshot_role2 = Path(str(kwargs["role2_output"]))
            observed.extend((snapshot_role1, snapshot_role2))
            self.assertNotEqual(snapshot_role1, role1)
            self.assertNotEqual(snapshot_role2, role2)
            self.assertEqual(
                set(path.name for path in snapshot_role1.iterdir()),
                set(pair.PUBLISHED_OUTPUT_LIMITS),
            )
            self.assertEqual(
                set(path.name for path in snapshot_role2.iterdir()),
                set(pair.PUBLISHED_OUTPUT_LIMITS),
            )
            return receipt

        with mock.patch.object(
            pair, "_verify_snapshotted_pair", side_effect=fake_gate
        ):
            self.assertIs(
                pair.verify_production_role_pair(
                    role1_release_spec=role1_spec,
                    role1_output=role1,
                    role2_release_spec=role2_spec,
                    role2_output=role2,
                ),
                receipt,
            )
        self.assertTrue(observed)
        self.assertTrue(all(not path.exists() for path in observed))
        self.assertEqual(
            set(path.name for path in role1.iterdir()),
            set(pair.PUBLISHED_OUTPUT_LIMITS),
        )
        self.assertEqual(
            set(path.name for path in role2.iterdir()),
            set(pair.PUBLISHED_OUTPUT_LIMITS),
        )

    def test_preproduction_receipt_is_exact_and_canonical(self) -> None:
        files = _files()
        receipt = _build_preproduction_pair_receipt(
            role1_spec=_spec(role=1, software_version=7),
            role1_spec_sha256="11" * 32,
            role1_evidence=_evidence(files),
            role1_files=files,
            role2_spec=_spec(role=2, software_version=19),
            role2_spec_sha256="22" * 32,
            role2_evidence=_evidence(files),
            role2_files=files,
        )
        self.assertEqual(
            set(receipt),
            {
                "schema", "evidenceClass", "productionSignable",
                "externallySecureBootSigned", "productId", "readerAbi",
                "writerSchema", "journalAbi", "authorityAbi", "featureMask",
                "sourceSecureVersion", "productTrustAnchorSha256",
                "commonArtifactsSha256", "sourceInputManifestSha256",
                "sourceDateEpoch", "toolchainManifestSha256", "role1", "role2",
            },
        )
        self.assertEqual(receipt["schema"], PAIR_RECEIPT_SCHEMA)
        self.assertEqual(receipt["evidenceClass"], "preproduction")
        self.assertIs(receipt["productionSignable"], False)
        self.assertIs(receipt["externallySecureBootSigned"], False)
        self.assertEqual(receipt["productId"], _spec(role=1).product_id.hex())
        expected_role_keys = {
            "imageRole", "releaseSpecSha256", "buildEvidenceSha256",
            "logicalFirmwareSha256", "installedImageSha256", "firmwareSize",
            "softwareVersion", "secureVersion", "targetPartition",
            "readableSchemaMask",
        }
        self.assertEqual(set(receipt["role1"]), expected_role_keys)
        self.assertEqual(set(receipt["role2"]), expected_role_keys)
        encoded = (
            json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode("ascii")
        self.assertEqual(json.loads(encoded), receipt)

    def test_receipt_cannot_promote_production_evidence(self) -> None:
        files = _files()
        with self.assertRaisesRegex(
            ProductionRolePairError, "preproduction pair receipt"
        ):
            _build_preproduction_pair_receipt(
                role1_spec=_spec(role=1),
                role1_spec_sha256="11" * 32,
                role1_evidence=_evidence(files, production_signable=True),
                role1_files=files,
                role2_spec=_spec(role=2),
                role2_spec_sha256="22" * 32,
                role2_evidence=_evidence(files),
                role2_files=files,
            )

    def test_receipt_binds_actual_manifest_bytes(self) -> None:
        files = _files()
        evidence = _evidence(files)
        changed = dict(files)
        changed["source-input-manifest.json"] += b"tamper"
        with self.assertRaisesRegex(
            ProductionRolePairError, "manifest bytes"
        ):
            _build_preproduction_pair_receipt(
                role1_spec=_spec(role=1),
                role1_spec_sha256="11" * 32,
                role1_evidence=evidence,
                role1_files=changed,
                role2_spec=_spec(role=2),
                role2_spec_sha256="22" * 32,
                role2_evidence=_evidence(files),
                role2_files=files,
            )

    def test_expected_role_deltas_are_allowed(self) -> None:
        _validate_pair_semantics(
            _spec(role=1, software_version=7),
            _record(),
            _files(),
            _spec(role=2, software_version=19),
            _record(),
            _files(),
        )

    def test_role_or_partition_swap_is_rejected(self) -> None:
        for name, mutate in (
            (
                "environment",
                lambda value: setattr(
                    value, "environment", "rangelink_production_rescue"
                ),
            ),
            (
                "role",
                lambda value: setattr(value, "image_role", 2),
            ),
            (
                "partition",
                lambda value: setattr(value, "target_partition_name", "ota_1"),
            ),
        ):
            with self.subTest(name=name):
                role1 = _spec(role=1)
                mutate(role1)
                with self.assertRaisesRegex(
                    ProductionRolePairError, "role/partition"
                ):
                    _validate_pair_semantics(
                        role1, _record(), _files(),
                        _spec(role=2), _record(), _files(),
                    )

    def test_every_common_release_contract_field_is_bound(self) -> None:
        fields = (
            "product_id",
            "reader_abi",
            "writer_schema",
            "journal_abi",
            "authority_abi",
            "feature_mask",
            "source_secure_version",
            "secure_version",
        )
        for name in fields:
            with self.subTest(name=name):
                role2 = _spec(role=2)
                current = getattr(role2, name)
                setattr(role2, name, b"different" if isinstance(current, bytes) else current + 1)
                with self.assertRaisesRegex(ProductionRolePairError, name):
                    _validate_pair_semantics(
                        _spec(role=1), _record(), _files(),
                        role2, _record(), _files(),
                    )

    def test_trust_anchor_record_is_bound(self) -> None:
        role2 = _spec(role=2)
        role2.product_trust_anchor = _Anchor("other")
        with self.assertRaisesRegex(ProductionRolePairError, "trust anchors"):
            _validate_pair_semantics(
                _spec(role=1), _record(), _files(),
                role2, _record(), _files(),
            )

    def test_every_common_evidence_field_is_bound(self) -> None:
        for name in (
            "buildRootPolicy",
            "externallySecureBootSigned",
            "factoryPolicy",
            "productTrustAnchor",
            "source",
            "toolchain",
        ):
            with self.subTest(name=name):
                role2_record = copy.deepcopy(_record())
                role2_record[name] = {"changed": True}
                with self.assertRaisesRegex(ProductionRolePairError, name):
                    _validate_pair_semantics(
                        _spec(role=1), _record(), _files(),
                        _spec(role=2), role2_record, _files(),
                    )

    def test_every_common_artifact_is_byte_bound(self) -> None:
        for name in COMMON_FILES:
            with self.subTest(name=name):
                role2_files = _files()
                role2_files[name] += b"changed"
                with self.assertRaisesRegex(ProductionRolePairError, name):
                    _validate_pair_semantics(
                        _spec(role=1), _record(), _files(),
                        _spec(role=2), _record(), role2_files,
                    )

    def test_common_file_census_is_exact(self) -> None:
        role2_files = _files()
        role2_files.pop(COMMON_FILES[0])
        with self.assertRaisesRegex(ProductionRolePairError, "census"):
            _validate_pair_semantics(
                _spec(role=1), _record(), _files(),
                _spec(role=2), _record(), role2_files,
            )


if __name__ == "__main__":
    unittest.main()
