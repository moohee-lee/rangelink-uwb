from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "power_cut_campaign.py"
FAKE = Path(__file__).resolve().with_name("power_cut_fake_runner.py")
SPEC = importlib.util.spec_from_file_location("power_cut_campaign", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
campaign = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(campaign)


def canonical(value: object) -> bytes:
    return campaign._canonical_bytes(value)


def role_pair_receipt() -> dict[str, object]:
    def role(number: int, image: str, partition: str) -> dict[str, object]:
        return {
            "imageRole": number,
            "releaseSpecSha256": str(number + 2) * 64,
            "buildEvidenceSha256": str(number + 4) * 64,
            "logicalFirmwareSha256": image,
            "installedImageSha256": image,
            "firmwareSize": 1_200_000 + number,
            "softwareVersion": 40 + number,
            "secureVersion": 7,
            "targetPartition": partition,
            "readableSchemaMask": campaign.ROLE_READABLE_SCHEMA_MASKS_V2[number],
        }

    return {
        "schema": campaign.ROLE_PAIR_RECEIPT_SCHEMA_V1,
        "evidenceClass": "preproduction",
        "sourceInputManifestSha256": "a" * 64,
        "sourceDateEpoch": "1787836800",
        "toolchainManifestSha256": "b" * 64,
        "productionSignable": False,
        "externallySecureBootSigned": False,
        "productId": campaign.RANGELINK_PRODUCT_ID_HEX,
        "readerAbi": 5,
        "writerSchema": 4,
        "journalAbi": 1,
        "authorityAbi": 1,
        "featureMask": 0,
        "sourceSecureVersion": 7,
        "productTrustAnchorSha256": "c" * 64,
        "commonArtifactsSha256": "d" * 64,
        "role1": role(1, "1" * 64, "ota_0"),
        "role2": role(2, "2" * 64, "ota_1"),
    }


def cutover_reboot_observation(
    cutpoint_id: str, *, mixed_safe_pre_latch: bool = False
) -> dict[str, object]:
    item = campaign._cutover_cutpoint_v1(cutpoint_id)
    target = "9" * 64
    operation = "8" * 64
    recovery_policy = item["recoveryPolicy"]
    if recovery_policy == "safe-pre-latch" or (
        recovery_policy == "safe-or-recovered" and mixed_safe_pre_latch
    ):
        request_media = "empty"
        recovery = "safe-pre-latch"
        boundary_latched = False
    elif recovery_policy == "rescue-target-booted":
        request_media = "fresh-reopened"
        recovery = "rescue-target-booted"
        boundary_latched = False
    else:
        request_media = "fresh-reopened"
        recovery = "request-recovered"
        boundary_latched = True
    boot_role = item["bootImageRole"]
    return {
        "schema": campaign.CUTOVER_REBOOT_OBSERVATION_SCHEMA_V1,
        "matrixSha256": campaign.CUTOVER_WRITE_AHEAD_MATRIX_SHA256_V1,
        "cutpointId": cutpoint_id,
        "campaignOperationIdSha256": operation,
        "requestMediaState": request_media,
        "recoveryDisposition": recovery,
        "role1BoundaryLatched": boundary_latched,
        "authorityPhase": item["authorityPhase"],
        "authorityPeersArmed": item["authorityPeersArmed"],
        "lifecycleState": item["lifecycleState"],
        "otaJournalPhase": item["otaJournalPhase"],
        "physicalSelectionState": item["physicalSelectionState"],
        "bootImageRole": boot_role,
        "bootImageSha256": target if boot_role == 2 else "7" * 64,
        "targetImageSha256": target,
        "role1NormalPlaneStarted": recovery == "safe-pre-latch",
        "quarantined": False,
        "evidenceTrace": campaign._make_cutover_evidence_trace_v1(
            cutpoint_id, operation, target
        ),
    }


class PowerCutCampaignTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(dir="/private/tmp")
        self.root = Path(self.temporary.name)
        self.control = self.root / "control"
        self.control.mkdir(mode=0o700)
        self.mode_file = self.control / "mode"
        self.mode_file.write_text("pass", encoding="ascii")
        self.mode_file.chmod(0o600)

        self.calibration = self.root / "calibration.json"
        self.calibration.write_bytes(
            canonical(
                {
                    "schema": "rangelink.test-fixture.power-cut-calibration.v1",
                    "fixtureId": "fixture-a",
                    "matrixSha256": campaign.QUALIFICATION_MATRIX_SHA256_V2,
                    "passed": True,
                }
            )
        )
        self.calibration.chmod(0o600)

        self.adapter_config = self.root / "adapter.json"
        completed = self.make_adapter_config(self.adapter_config, self.calibration)
        self.assertEqual(completed.returncode, 0, completed.stderr)

        self.pair_receipt = self.root / "role-pair.json"
        self.pair_receipt.write_bytes(canonical(role_pair_receipt()))
        self.pair_receipt.chmod(0o600)

        self.manifest = self.root / "manifest.json"
        completed = self.init_manifest(self.manifest, self.adapter_config, self.pair_receipt)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def cli(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *arguments],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def make_adapter_config(
        self, output: Path, calibration: Path, *, runner: Path = FAKE, mode: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        runner_arguments = [
            "/usr/bin/python3",
            str(runner),
            "--control-dir",
            str(self.control),
            "--calibration-receipt",
            str(calibration),
        ]
        if mode is not None:
            runner_arguments = [
                "/usr/bin/python3",
                str(runner),
                "--mode",
                mode,
                "--calibration-receipt",
                str(calibration),
            ]
        return self.cli(
            "adapter-config",
            "--output",
            str(output),
            "--adapter-id",
            "rangelink.test-adapter",
            "--adapter-version",
            "2.0.0",
            "--timeout-seconds",
            "5",
            "--calibration-receipt",
            str(calibration),
            "--",
            *runner_arguments,
        )

    def init_manifest(
        self, output: Path, adapter_config: Path, pair_receipt: Path, *, allow: bool = True
    ) -> subprocess.CompletedProcess[str]:
        arguments = [
            "init",
            "--output",
            str(output),
            "--adapter-config",
            str(adapter_config),
            "--release-pair-receipt",
            str(pair_receipt),
            "--credential-baseline-sha256",
            "3" * 64,
            "--credential-generation",
            "7",
        ]
        if allow:
            arguments.append("--allow-preproduction-pair")
        return self.cli(*arguments)

    def adapter(self, mode: str = "pass") -> Path:
        self.mode_file.write_text(mode, encoding="ascii")
        self.mode_file.chmod(0o600)
        return self.adapter_config

    def run_one(self, output: Path, mode: str = "pass") -> subprocess.CompletedProcess[str]:
        return self.cli(
            "run",
            "--manifest",
            str(self.manifest),
            "--adapter-config",
            str(self.adapter(mode)),
            "--output",
            str(output),
            "--max-invocations",
            "1",
            "--allow-preproduction-pair",
        )

    def verify(self, output: Path) -> subprocess.CompletedProcess[str]:
        return self.cli(
            "verify",
            "--manifest",
            str(self.manifest),
            "--output",
            str(output),
            "--allow-preproduction-pair",
        )

    @staticmethod
    def result_for(request: dict[str, object], *, force_state: str | None = None) -> dict[str, object]:
        item = request["tuple"]
        assert isinstance(item, dict)
        allowed = item["allowedTerminalStates"]
        assert isinstance(allowed, list)
        if force_state is not None:
            terminal_state = force_state
        elif len(allowed) == 1:
            terminal_state = allowed[0]
        else:
            terminal_state = "complete-old" if int(request["repetition"]) % 2 else "complete-new"
        terminal_key = "oldTerminal" if terminal_state == "complete-old" else "newTerminal"
        result: dict[str, object] = {
            "schema": campaign.ADAPTER_RESULT_SCHEMA_V2,
            "invocationId": request["invocationId"],
            "tupleSha256": request["tupleSha256"],
            "faultModeObserved": item["faultMode"],
            "boundaryReached": True,
            "faultApplied": True,
            "powerInterrupted": item["powerInterrupted"],
            "boundaryWitnessSha256": campaign.ZERO_DIGEST,
            "observedTerminal": request[terminal_key],
            "observedCredentialContinuitySha256": request["credentialContinuitySha256"],
            "observedCredentialGeneration": request["credentialGeneration"],
            "recoveryState": "clear",
            "retiredOldAccepted": False,
            "bootCount": 2,
            "durationMs": 10,
            "evidenceDigestSha256": campaign._object_digest(
                {"kind": "sanitized-test-evidence", "invocationId": request["invocationId"]}
            ),
            "evidenceByteLength": 64,
        }
        result["boundaryWitnessSha256"] = campaign._boundary_witness_digest_v2(result)
        return result

    def build_complete_v2(self, output: Path) -> list[dict[str, object]]:
        manifest, raw, digest = campaign._read_manifest_v2(
            self.manifest, allow_preproduction_pair=True
        )
        records_path, _, summary_path = campaign._prepare_output(output, raw)
        records: list[dict[str, object]] = []
        encoded: list[bytes] = []
        previous = campaign.ZERO_DIGEST
        for sequence, (item, binding, repetition) in enumerate(campaign._expected_cases_v2(manifest)):
            request = campaign._make_request_v2(
                manifest, digest, sequence, item, binding, repetition, previous
            )
            result, state = campaign._validate_adapter_result_v2(self.result_for(request), request)
            record = campaign._make_record_v2(request, result, state)
            records.append(record)
            encoded.append(canonical(record))
            previous = record["recordDigestSha256"]
        records_path.write_bytes(b"".join(encoded))
        records_path.chmod(0o600)
        campaign._atomic_write(summary_path, canonical(campaign._summary_v2(manifest, digest, records)))
        return records

    @staticmethod
    def legacy_manifest() -> dict[str, object]:
        return {
            "schema": campaign.MANIFEST_SCHEMA_V1,
            "campaignId": "1" * 32,
            "devicePseudonym": "2" * 32,
            "adapterConfigSha256": "3" * 64,
            "adapterId": "rangelink.legacy-adapter",
            "adapterVersion": "1.0.0",
            "sourceImageSha256": "4" * 64,
            "targetImageSha256": "5" * 64,
            "sourceSecureVersion": 1,
            "targetSecureVersion": 2,
            "credentialBaselineSha256": "6" * 64,
            "credentialGeneration": 7,
            "minimumRepetitionsPerBoundary": 100,
            "boundaries": [
                {"id": boundary_id, "domain": domain, "repetitions": 100}
                for boundary_id, domain in campaign.REQUIRED_BOUNDARIES
            ],
            "evidencePolicy": {
                "policy": "privacy-safe-digest-only-v1",
                "rawEvidenceInCampaignBundle": False,
                "adapterStderrInCampaignBundle": False,
            },
        }

    def build_complete_v1(self, manifest_path: Path, output: Path) -> None:
        manifest = self.legacy_manifest()
        campaign._validate_manifest(manifest)
        raw = canonical(manifest)
        manifest_path.write_bytes(raw)
        manifest_path.chmod(0o600)
        digest = campaign._digest_bytes(raw)
        records_path, _, summary_path = campaign._prepare_output(output, raw)
        records: list[dict[str, object]] = []
        encoded: list[bytes] = []
        previous = campaign.ZERO_DIGEST
        for sequence, (boundary_id, domain, repetition) in enumerate(campaign._expected_cases(manifest)):
            request = campaign._make_request(
                manifest, digest, sequence, boundary_id, domain, repetition, previous
            )
            terminal = "complete-old" if repetition % 2 else "complete-new"
            result = {
                "schema": campaign.ADAPTER_RESULT_SCHEMA_V1,
                "invocationId": request["invocationId"],
                "terminalState": terminal,
                "observedImageSha256": manifest[
                    "sourceImageSha256" if terminal == "complete-old" else "targetImageSha256"
                ],
                "observedSecureVersion": manifest[
                    "sourceSecureVersion" if terminal == "complete-old" else "targetSecureVersion"
                ],
                "observedCredentialContinuitySha256": manifest["credentialBaselineSha256"],
                "observedCredentialGeneration": manifest["credentialGeneration"],
                "recoveryState": "clear",
                "retiredOldAccepted": False,
                "bootCount": 2,
                "durationMs": 10,
                "evidenceDigestSha256": campaign._object_digest(
                    {"legacyInvocationId": request["invocationId"]}
                ),
                "evidenceByteLength": 64,
            }
            record = campaign._make_record(request, result)
            records.append(record)
            encoded.append(canonical(record))
            previous = record["recordDigestSha256"]
        records_path.write_bytes(b"".join(encoded))
        records_path.chmod(0o600)
        campaign._atomic_write(summary_path, canonical(campaign._summary(manifest, digest, records)))

    def test_default_init_binds_exact_101_tuple_10100_case_matrix_and_release_pair(self) -> None:
        raw = self.manifest.read_bytes()
        value = json.loads(raw)
        self.assertEqual(raw, canonical(value))
        self.assertEqual(value["schema"], campaign.MANIFEST_SCHEMA_V2)
        qualification = value["qualificationMatrix"]
        self.assertEqual(qualification["matrixSha256"], campaign.QUALIFICATION_MATRIX_SHA256_V2)
        self.assertEqual(qualification["minimumRepetitionsPerTuple"], 100)
        self.assertEqual(len(qualification["tupleBindings"]), 101)
        self.assertTrue(all(item["repetitions"] == 100 for item in qualification["tupleBindings"]))
        self.assertEqual(len(campaign._expected_cases_v2(value)), 10_100)
        self.assertEqual(
            value["releasePair"]["receiptSha256"],
            campaign._digest_bytes(self.pair_receipt.read_bytes()),
        )
        self.assertEqual(value["releasePair"]["role1"]["imageRole"], 1)
        self.assertEqual(value["releasePair"]["role2"]["imageRole"], 2)

        matrix_path = SCRIPT.parents[1] / "contracts" / "phase2-power-cut-matrix-v2.json"
        checked_in = json.loads(matrix_path.read_bytes())
        self.assertEqual(checked_in, campaign._qualification_matrix_v2())
        self.assertEqual(checked_in["tupleCount"], 101)
        self.assertEqual(checked_in["boundedCaseCount"], 10_100)
        for binding, item in zip(
            qualification["tupleBindings"], checked_in["tuples"], strict=True
        ):
            self.assertEqual(binding["tupleId"], item["tupleId"])
            self.assertEqual(binding["tupleSha256"], campaign._object_digest(item))

        role1_streaming = checked_in["tuples"][-12:-6]
        role1_expected = (
            campaign.ROLE1_RESCUE_VALIDATION_TARGET_WRITE_CUTPOINTS_V2
        )
        self.assertEqual(
            [item["cutpointId"] for item in role1_streaming],
            [item[0] for item in role1_expected],
        )
        self.assertTrue(
            all(item["executorRole"] == 1 for item in role1_streaming)
        )
        self.assertEqual(
            role1_streaming[0]["requiredObservedTerminalStates"],
            ["complete-old"],
        )
        self.assertTrue(
            all(
                item["requiredObservedTerminalStates"] == ["complete-new"]
                for item in role1_streaming[1:]
            )
        )

        role2_streaming = checked_in["tuples"][-6:]
        self.assertEqual(
            [item["cutpointId"] for item in role2_streaming],
            [item[0] for item in campaign.ROLE2_TARGET_WRITE_CUTPOINTS_V2],
        )
        self.assertTrue(
            all(item["executorRole"] == 2 for item in role2_streaming)
        )
        self.assertEqual(
            role2_streaming[0]["requiredObservedTerminalStates"],
            ["complete-old"],
        )
        self.assertEqual(
            role2_streaming[1]["requiredObservedTerminalStates"],
            ["complete-old"],
        )
        self.assertTrue(
            all(
                item["requiredObservedTerminalStates"] == ["complete-new"]
                for item in role2_streaming[2:]
            )
        )

    def test_cutover_write_ahead_matrix_remains_separately_versioned(self) -> None:
        self.assertEqual(len(campaign._qualification_tuples_v2()), 101)
        self.assertEqual(campaign.PRODUCTION_CASE_COUNT, 10_100)
        matrix = campaign._cutover_write_ahead_matrix_v1()
        cutpoints = matrix["cutpoints"]
        self.assertEqual(matrix["schema"], campaign.CUTOVER_WRITE_AHEAD_SCHEMA_V1)
        self.assertEqual(matrix["cutpointCount"], 17)
        self.assertEqual(
            campaign._object_digest(matrix),
            campaign.CUTOVER_WRITE_AHEAD_MATRIX_SHA256_V1,
        )
        ids = [item["cutpointId"] for item in cutpoints]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertLess(
            ids.index("request.after-slot-stage-before-nvs-commit"),
            ids.index("request.after-nvs-commit-before-full-readback"),
        )
        self.assertLess(
            ids.index("request.after-nvs-commit-before-full-readback"),
            ids.index("request.after-full-readback-before-fresh-reopen"),
        )
        self.assertLess(
            ids.index(
                "parking.after-boot-selected-journal-before-physical-selection"
            ),
            ids.index("selection.ambiguous-return-before-exact-readback"),
        )
        self.assertFalse(
            any("physical-selection-before-boot-selected" in value for value in ids)
        )

    def test_every_cutover_reboot_is_request_recovery_or_safe_pre_latch(self) -> None:
        for item in campaign._cutover_write_ahead_cutpoints_v1():
            with self.subTest(cutpoint=item["cutpointId"]):
                observed = cutover_reboot_observation(item["cutpointId"])
                self.assertEqual(
                    campaign._validate_cutover_reboot_observation_v1(observed),
                    observed,
                )

        mixed_id = "request.after-slot-stage-before-nvs-commit"
        safe = cutover_reboot_observation(
            mixed_id, mixed_safe_pre_latch=True
        )
        recovered = cutover_reboot_observation(mixed_id)
        campaign._validate_cutover_reboot_observation_v1(safe)
        campaign._validate_cutover_reboot_observation_v1(recovered)

        invalid = cutover_reboot_observation(
            "request.after-nvs-commit-before-full-readback"
        )
        invalid["requestMediaState"] = "empty"
        invalid["recoveryDisposition"] = "safe-pre-latch"
        invalid["role1BoundaryLatched"] = False
        with self.assertRaisesRegex(campaign.ContractError, "neither exact request"):
            campaign._validate_cutover_reboot_observation_v1(invalid)

    def test_role1_later_rescue_phases_must_quarantine_before_normal_plane(self) -> None:
        cutpoint_id = (
            "parking.after-boot-selected-journal-before-physical-selection"
        )
        for phase in ("running-pending", "health-passed", "rescue-maintenance"):
            with self.subTest(phase=phase):
                observed = cutover_reboot_observation(cutpoint_id)
                observed["otaJournalPhase"] = phase
                observed["quarantined"] = True
                campaign._validate_cutover_reboot_observation_v1(observed)

                bypass = copy.deepcopy(observed)
                bypass["quarantined"] = False
                with self.assertRaisesRegex(campaign.ContractError, "did not quarantine"):
                    campaign._validate_cutover_reboot_observation_v1(bypass)

                started = copy.deepcopy(observed)
                started["role1NormalPlaneStarted"] = True
                with self.assertRaisesRegex(campaign.ContractError, "did not quarantine"):
                    campaign._validate_cutover_reboot_observation_v1(started)

    def test_cutover_rescue_boot_requires_exact_new_target(self) -> None:
        for cutpoint_id in (
            "restart.after-safe-restart-before-rescue-boot",
            "restart.first-rescue-boot-after-exact-new-target",
        ):
            with self.subTest(cutpoint=cutpoint_id):
                observed = cutover_reboot_observation(cutpoint_id)
                campaign._validate_cutover_reboot_observation_v1(observed)
                wrong = copy.deepcopy(observed)
                wrong["bootImageSha256"] = "6" * 64
                with self.assertRaisesRegex(campaign.ContractError, "exact New target"):
                    campaign._validate_cutover_reboot_observation_v1(wrong)

    def test_cutover_evidence_duplicate_reorder_and_splice_fail_closed(self) -> None:
        cutpoint_id = "selection.after-exact-readback-before-safe-restart"
        observed = cutover_reboot_observation(cutpoint_id)
        campaign._validate_cutover_reboot_observation_v1(observed)

        duplicated = copy.deepcopy(observed)
        duplicated["evidenceTrace"][4] = copy.deepcopy(  # type: ignore[index]
            duplicated["evidenceTrace"][3]  # type: ignore[index]
        )
        with self.assertRaisesRegex(campaign.ContractError, "duplicated, reordered, or spliced"):
            campaign._validate_cutover_reboot_observation_v1(duplicated)

        reordered = copy.deepcopy(observed)
        reordered["evidenceTrace"][6], reordered["evidenceTrace"][7] = (  # type: ignore[index]
            reordered["evidenceTrace"][7],  # type: ignore[index]
            reordered["evidenceTrace"][6],  # type: ignore[index]
        )
        with self.assertRaisesRegex(campaign.ContractError, "duplicated, reordered, or spliced"):
            campaign._validate_cutover_reboot_observation_v1(reordered)

        spliced = copy.deepcopy(observed)
        foreign = campaign._make_cutover_evidence_trace_v1(
            cutpoint_id, "5" * 64, observed["targetImageSha256"]
        )
        spliced["evidenceTrace"][9] = foreign[9]  # type: ignore[index]
        with self.assertRaisesRegex(campaign.ContractError, "duplicated, reordered, or spliced"):
            campaign._validate_cutover_reboot_observation_v1(spliced)

    def test_cutover_durable_prefix_cannot_be_reordered(self) -> None:
        later = cutover_reboot_observation(
            "parking.after-image-verified-before-boot-selected-journal"
        )
        later["authorityPhase"] = "rescue-verified"
        with self.assertRaisesRegex(campaign.ContractError, "exact ordered prefix"):
            campaign._validate_cutover_reboot_observation_v1(later)

    def test_manifest_matrix_missing_extra_reordered_tampered_and_99_are_rejected(self) -> None:
        base = json.loads(self.manifest.read_bytes())

        def missing(value: dict[str, object]) -> None:
            value["qualificationMatrix"]["tupleBindings"].pop()  # type: ignore[index]

        def extra(value: dict[str, object]) -> None:
            bindings = value["qualificationMatrix"]["tupleBindings"]  # type: ignore[index]
            bindings.append(copy.deepcopy(bindings[-1]))

        def reordered(value: dict[str, object]) -> None:
            bindings = value["qualificationMatrix"]["tupleBindings"]  # type: ignore[index]
            bindings[0], bindings[1] = bindings[1], bindings[0]

        def tuple_tamper(value: dict[str, object]) -> None:
            value["qualificationMatrix"]["tupleBindings"][0]["tupleSha256"] = "f" * 64  # type: ignore[index]

        def repetition_99(value: dict[str, object]) -> None:
            value["qualificationMatrix"]["tupleBindings"][0]["repetitions"] = 99  # type: ignore[index]

        def matrix_tamper(value: dict[str, object]) -> None:
            value["qualificationMatrix"]["matrixSha256"] = "f" * 64  # type: ignore[index]

        for mutation in (missing, extra, reordered, tuple_tamper, repetition_99, matrix_tamper):
            value = copy.deepcopy(base)
            mutation(value)
            with self.assertRaises(campaign.ContractError):
                campaign._validate_manifest_v2(value)

    def test_adapter_config_binds_v2_capability_matrix_and_calibration_receipt(self) -> None:
        value = json.loads(self.adapter_config.read_bytes())
        self.assertEqual(value["schema"], campaign.ADAPTER_CONFIG_SCHEMA_V2)
        self.assertEqual(value["supportedRequestSchemas"], [campaign.ADAPTER_REQUEST_SCHEMA_V2])
        self.assertEqual(value["qualificationMatrixSha256"], campaign.QUALIFICATION_MATRIX_SHA256_V2)
        index = value["calibrationReceiptArgumentIndex"]
        self.assertEqual(value["argv"][index], str(self.calibration))
        self.assertEqual(value["calibrationReceiptSha256"], campaign._digest_bytes(self.calibration.read_bytes()))
        receipt = next(item for item in value["fileReceipts"] if item["argumentIndex"] == index)
        self.assertEqual(receipt["sha256"], value["calibrationReceiptSha256"])

        for key, replacement in (
            ("supportedRequestSchemas", [campaign.ADAPTER_REQUEST_SCHEMA_V1]),
            ("qualificationMatrixSha256", "f" * 64),
            ("calibrationReceiptArgumentIndex", 0),
            ("calibrationReceiptSha256", "f" * 64),
        ):
            changed = copy.deepcopy(value)
            changed[key] = replacement
            with self.assertRaises(campaign.ContractError):
                campaign._validate_adapter_config_v2(changed)

    def test_calibration_and_release_pair_binding_tamper_fail_closed(self) -> None:
        calibration_raw = self.calibration.read_bytes()
        self.calibration.write_bytes(calibration_raw + b"tampered\n")
        self.calibration.chmod(0o600)
        rejected = self.run_one(self.root / "calibration-tamper")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("receipt mismatch", rejected.stderr)
        self.calibration.write_bytes(calibration_raw)
        self.calibration.chmod(0o600)

        manifest = json.loads(self.manifest.read_bytes())
        manifest["releasePair"]["role1"]["installedImageSha256"] = "f" * 64
        with self.assertRaises(campaign.ContractError):
            campaign._validate_manifest_v2(manifest)

        denied_manifest = self.root / "denied-manifest.json"
        denied = self.init_manifest(denied_manifest, self.adapter_config, self.pair_receipt, allow=False)
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn("preproduction", denied.stderr)
        self.assertFalse(denied_manifest.exists())

    def test_role_pair_receipt_freezes_compatibility_and_version_widths(self) -> None:
        base = role_pair_receipt()
        self.assertEqual(campaign._validate_pair_receipt_v1(copy.deepcopy(base)), base)

        top_level_tamper = {
            "productionSignable": True,
            "externallySecureBootSigned": True,
            "productId": "f" * 32,
            "readerAbi": 6,
            "writerSchema": 5,
            "journalAbi": 2,
            "authorityAbi": 2,
            "featureMask": 1,
            "sourceSecureVersion": 8,
            "productTrustAnchorSha256": campaign.ZERO_DIGEST,
            "commonArtifactsSha256": campaign.ZERO_DIGEST,
        }
        for key, replacement in top_level_tamper.items():
            with self.subTest(field=key):
                changed = copy.deepcopy(base)
                changed[key] = replacement
                with self.assertRaises(campaign.ContractError):
                    campaign._validate_pair_receipt_v1(changed)

        for role_name, replacement in (("role1", 0x38), ("role2", 0x18)):
            with self.subTest(role=role_name, field="readableSchemaMask"):
                changed = copy.deepcopy(base)
                changed[role_name]["readableSchemaMask"] = replacement
                with self.assertRaises(campaign.ContractError):
                    campaign._validate_pair_receipt_v1(changed)

        wide = copy.deepcopy(base)
        wide["role1"]["softwareVersion"] = 2**32
        wide["role2"]["softwareVersion"] = 2**64 - 1
        self.assertEqual(campaign._validate_pair_receipt_v1(wide), wide)
        overflow = copy.deepcopy(wide)
        overflow["role2"]["softwareVersion"] = 2**64
        with self.assertRaises(campaign.ContractError):
            campaign._validate_pair_receipt_v1(overflow)

        secure_max = copy.deepcopy(base)
        secure_max["sourceSecureVersion"] = 32
        secure_max["role1"]["secureVersion"] = 32
        secure_max["role2"]["secureVersion"] = 32
        self.assertEqual(campaign._validate_pair_receipt_v1(secure_max), secure_max)
        secure_overflow = copy.deepcopy(secure_max)
        secure_overflow["sourceSecureVersion"] = 33
        secure_overflow["role1"]["secureVersion"] = 33
        secure_overflow["role2"]["secureVersion"] = 33
        with self.assertRaises(campaign.ContractError):
            campaign._validate_pair_receipt_v1(secure_overflow)

    def test_adapter_config_requires_calibration_as_exact_argv_file(self) -> None:
        for argv in (
            ["/usr/bin/python3", str(FAKE)],
            ["/usr/bin/python3", str(FAKE), str(self.calibration), str(self.calibration)],
        ):
            output = self.root / f"bad-calibration-{len(argv)}.json"
            completed = self.cli(
                "adapter-config",
                "--output",
                str(output),
                "--adapter-id",
                "rangelink.bad-adapter",
                "--adapter-version",
                "2.0.0",
                "--calibration-receipt",
                str(self.calibration),
                "--",
                *argv,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertFalse(output.exists())

    def test_shell_env_and_interpreter_eval_launchers_remain_rejected(self) -> None:
        commands = (
            ("/bin/sh", "-c", "true", str(self.calibration)),
            ("/usr/bin/env", "true", str(self.calibration)),
            ("/usr/bin/python3", "-c", "print('unsafe')", str(self.calibration)),
        )
        for index, argv in enumerate(commands):
            output = self.root / f"bad-launcher-{index}.json"
            completed = self.cli(
                "adapter-config",
                "--output",
                str(output),
                "--adapter-id",
                "rangelink.bad-adapter",
                "--adapter-version",
                "2.0.0",
                "--calibration-receipt",
                str(self.calibration),
                "--",
                *argv,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertFalse(output.exists())

    def test_positive_run_derives_terminal_and_boundary_witness(self) -> None:
        output = self.root / "one-record"
        completed = self.run_one(output)
        self.assertEqual(completed.returncode, 75, completed.stderr)
        record = json.loads((output / "records.jsonl").read_bytes())
        self.assertEqual(record["schema"], campaign.RECORD_SCHEMA_V2)
        self.assertEqual(record["terminalState"], "complete-old")
        self.assertEqual(record["observedTerminal"], record["oldTerminal"])
        self.assertEqual(
            record["boundaryWitnessSha256"], campaign._boundary_witness_digest_v2(record)
        )
        self.assertTrue(record["passed"])

    def test_checkpoint_resume_uses_exact_v2_chain_order(self) -> None:
        output = self.root / "resume"
        self.assertEqual(self.run_one(output).returncode, 75)
        first = json.loads((output / "records.jsonl").read_text().splitlines()[0])
        self.assertEqual(self.run_one(output).returncode, 75)
        records = [json.loads(line) for line in (output / "records.jsonl").read_text().splitlines()]
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1]["sequence"], 1)
        self.assertEqual(records[1]["previousRecordDigestSha256"], first["recordDigestSha256"])

    def test_terminal_spoof_tuple_fault_and_witness_defects_are_rejected_before_record(self) -> None:
        for mode in (
            "terminal-spoof",
            "wrong-tuple",
            "wrong-fault-mode",
            "power-not-interrupted",
            "missing-witness",
            "duplicate-witness",
            "wrong-invocation",
            "unknown-field",
            "noncanonical",
        ):
            output = self.root / mode
            completed = self.run_one(output, mode)
            self.assertNotEqual(completed.returncode, 0, mode)
            self.assertFalse((output / "records.jsonl").exists(), mode)
            self.assertTrue((output / "pending-request.json").exists(), mode)
            self.assertNotIn("SECRET-SERIAL", completed.stdout + completed.stderr)

    def test_failed_physical_observation_and_safety_invariants_stop_campaign(self) -> None:
        for mode in (
            "boundary-not-reached",
            "fault-not-applied",
            "credential-lost",
            "sticky-recovery",
            "retired-old",
        ):
            output = self.root / mode
            completed = self.run_one(output, mode)
            self.assertNotEqual(completed.returncode, 0, mode)
            record = json.loads((output / "records.jsonl").read_bytes())
            self.assertFalse(record["passed"])
            resumed = self.run_one(output, "pass")
            self.assertNotEqual(resumed.returncode, 0)
            self.assertIn("cannot resume", resumed.stderr)

    def test_adapter_failure_keeps_pending_and_never_logs_secret(self) -> None:
        output = self.root / "adapter-failure"
        completed = self.run_one(output, "exit-secret")
        self.assertNotEqual(completed.returncode, 0)
        self.assertNotIn("DO_NOT_EXPOSE", completed.stdout + completed.stderr)
        self.assertTrue((output / "pending-request.json").exists())
        resumed = self.run_one(output, "pass")
        self.assertEqual(resumed.returncode, 75, resumed.stderr)
        self.assertFalse((output / "pending-request.json").exists())

    def test_evidence_digest_and_boundary_witness_cannot_be_reused(self) -> None:
        output = self.root / "duplicate-evidence"
        self.assertEqual(self.run_one(output, "duplicate-evidence").returncode, 75)
        second = self.run_one(output, "duplicate-evidence")
        self.assertNotEqual(second.returncode, 0)
        self.assertIn("reused", second.stderr)

        manifest, raw, digest = campaign._read_manifest_v2(
            self.manifest, allow_preproduction_pair=True
        )
        witness_output = self.root / "duplicate-witness-chain"
        records_path, _, _ = campaign._prepare_output(witness_output, raw)
        previous = campaign.ZERO_DIGEST
        records: list[dict[str, object]] = []
        constant_witness = "c" * 64
        with mock.patch.object(
            campaign, "_boundary_witness_digest_v2", return_value=constant_witness
        ):
            for sequence, (item, binding, repetition) in enumerate(
                campaign._expected_cases_v2(manifest)[:2]
            ):
                request = campaign._make_request_v2(
                    manifest, digest, sequence, item, binding, repetition, previous
                )
                result = self.result_for(request)
                result["boundaryWitnessSha256"] = constant_witness
                checked, state = campaign._validate_adapter_result_v2(result, request)
                record = campaign._make_record_v2(request, checked, state)
                records.append(record)
                previous = record["recordDigestSha256"]
            records_path.write_bytes(b"".join(canonical(record) for record in records))
            records_path.chmod(0o600)
            with self.assertRaisesRegex(campaign.ContractError, "witness.*reused"):
                campaign._read_records_v2(records_path, manifest, digest)

    def test_summary_requires_each_tuples_declared_old_and_new_coverage(self) -> None:
        manifest, _, digest = campaign._read_manifest_v2(
            self.manifest, allow_preproduction_pair=True
        )

        def records_for(*, cover_required: bool) -> list[dict[str, object]]:
            records: list[dict[str, object]] = []
            sequence = 0
            for item, binding in zip(
                campaign._qualification_tuples_v2(),
                manifest["qualificationMatrix"]["tupleBindings"],
                strict=True,
            ):
                required = item["requiredObservedTerminalStates"]
                for repetition in range(100):
                    state = required[repetition % len(required)] if cover_required else "complete-old"
                    records.append(
                        {
                            "tupleSha256": binding["tupleSha256"],
                            "terminalState": state,
                            "passed": True,
                            "recordDigestSha256": f"{sequence:064x}",
                        }
                    )
                    sequence += 1
            return records

        missing_new = campaign._summary_v2(manifest, digest, records_for(cover_required=False))
        self.assertFalse(missing_new["passed"])
        self.assertTrue(any(not item["coveragePassed"] for item in missing_new["coverage"]))
        complete = campaign._summary_v2(manifest, digest, records_for(cover_required=True))
        self.assertTrue(complete["passed"])
        self.assertEqual(complete["recordCount"], 10_100)
        self.assertTrue(all(item["coveragePassed"] for item in complete["coverage"]))

    def test_verify_accepts_only_complete_10100_record_v2_bundle_as_nonqualifying(self) -> None:
        output = self.root / "complete-v2"
        records = self.build_complete_v2(output)
        self.assertEqual(len(records), 10_100)
        completed = self.verify(output)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("PASS-NONQUALIFYING", completed.stdout)
        self.assertIn("records=10100", completed.stdout)
        summary = json.loads((output / "summary.json").read_bytes())
        self.assertTrue(summary["passed"])
        self.assertFalse(summary["productionQualification"])
        self.assertEqual(summary["totalTuples"], 101)

        summary["recordCount"] -= 1
        (output / "summary.json").write_bytes(canonical(summary))
        forged = self.verify(output)
        self.assertNotEqual(forged.returncode, 0)

    def test_incomplete_tampered_and_reordered_v2_chains_are_rejected(self) -> None:
        incomplete = self.root / "incomplete"
        self.assertEqual(self.run_one(incomplete).returncode, 75)
        self.assertNotEqual(self.verify(incomplete).returncode, 0)

        for defect in ("tamper", "reorder"):
            output = self.root / defect
            self.assertEqual(self.run_one(output).returncode, 75)
            self.assertEqual(self.run_one(output).returncode, 75)
            lines = (output / "records.jsonl").read_bytes().splitlines(keepends=True)
            if defect == "tamper":
                record = json.loads(lines[0])
                record["durationMs"] += 1
                lines[0] = canonical(record)
            else:
                lines[0], lines[1] = lines[1], lines[0]
            (output / "records.jsonl").write_bytes(b"".join(lines))
            completed = self.verify(output)
            self.assertNotEqual(completed.returncode, 0)

    def test_v1_is_rejected_by_default_and_only_explicit_legacy_integrity_verifies(self) -> None:
        legacy_manifest = self.root / "legacy-manifest.json"
        legacy_output = self.root / "legacy-output"
        self.build_complete_v1(legacy_manifest, legacy_output)

        default_verify = self.cli(
            "verify",
            "--manifest",
            str(legacy_manifest),
            "--output",
            str(legacy_output),
            "--allow-preproduction-pair",
        )
        self.assertNotEqual(default_verify.returncode, 0)
        self.assertNotIn("PASS", default_verify.stdout)
        default_run = self.cli(
            "run",
            "--manifest",
            str(legacy_manifest),
            "--adapter-config",
            str(self.adapter_config),
            "--output",
            str(self.root / "legacy-default-run"),
            "--allow-preproduction-pair",
        )
        self.assertNotEqual(default_run.returncode, 0)

        explicit = self.cli(
            "verify-legacy",
            "--manifest",
            str(legacy_manifest),
            "--output",
            str(legacy_output),
        )
        self.assertEqual(explicit.returncode, 0, explicit.stderr)
        self.assertIn("LEGACY-VERIFIED-NONQUALIFYING", explicit.stdout)
        self.assertIn("integrity only", explicit.stdout)
        self.assertIn("not valid Phase-2 production evidence", explicit.stdout)

    def test_machine_readable_v2_schemas_match_runtime_top_level_fields(self) -> None:
        contracts = SCRIPT.parents[1] / "contracts"
        artifacts = {
            "phase2-power-cut-matrix-v2.schema.json": campaign._qualification_matrix_v2(),
            "power-cut-adapter-config-v2.schema.json": json.loads(self.adapter_config.read_bytes()),
            "power-cut-campaign-manifest-v2.schema.json": json.loads(self.manifest.read_bytes()),
            "production-role-pair-receipt-v1.schema.json": json.loads(self.pair_receipt.read_bytes()),
        }
        for schema_name, artifact in artifacts.items():
            schema = json.loads((contracts / schema_name).read_bytes())
            self.assertEqual(set(artifact), set(schema["properties"]), schema_name)

        output = self.root / "schema-record"
        self.assertEqual(self.run_one(output).returncode, 75)
        record = json.loads((output / "records.jsonl").read_bytes())
        record_schema = json.loads(
            (contracts / "power-cut-campaign-record-v2.schema.json").read_bytes()
        )
        self.assertEqual(set(record), set(record_schema["properties"]))

    def test_output_bundle_rejects_raw_files_symlinks_and_public_permissions(self) -> None:
        for defect in ("raw", "symlink", "public"):
            output = self.root / defect
            self.assertEqual(self.run_one(output).returncode, 75)
            if defect == "raw":
                extra = output / "serial.log"
                extra.write_text("wifi_psk=forbidden", encoding="utf-8")
                extra.chmod(0o600)
            elif defect == "symlink":
                (output / "serial.log").symlink_to(self.manifest)
            else:
                output.chmod(0o755)
            completed = self.verify(output)
            self.assertNotEqual(completed.returncode, 0)
            self.assertNotIn("forbidden", completed.stdout + completed.stderr)


if __name__ == "__main__":
    unittest.main()
