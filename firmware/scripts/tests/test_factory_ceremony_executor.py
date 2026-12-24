from __future__ import annotations

import ast
import copy
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from factory_ceremony_contract import (  # noqa: E402
    ACTION_FINAL,
    ACTION_FLASH,
    ACTION_FLOOR,
    ACTION_PRELOCK,
    ACTION_RELEASE,
    FINAL_WR_DIS,
    PHASE_AUTHORITY_CONFIRMED,
    PHASE_FINAL_CONFIRMED,
    PHASE_FINAL_PENDING,
    PHASE_FLASH_CONFIRMED,
    PHASE_FLASH_PENDING,
    PHASE_FLOOR_CONFIRMED,
    PHASE_FLOOR_PENDING,
    PHASE_IDENTITY_CONFIRMED,
    PHASE_PLAN_BOUND,
    PHASE_PRELOCK_CONFIRMED,
    PHASE_PRELOCK_PENDING,
    PHASE_QUARANTINED,
    PHASE_RELEASED,
    PHASE_RUNTIME_CONFIRMED,
    PHASE_UART_ACCEPTED,
    PLAN_KEYS,
    RUNTIME_SECURITY_FIELDS,
    CeremonyContractError,
    SignedMismatch,
    action_semantic_intention,
    canonical_json,
    runtime_receipt_binding_digests,
    sha256_bytes,
    validate_plan,
)
from factory_ceremony_executor import (  # noqa: E402
    CeremonyJournalError,
    CeremonyQuarantined,
    FactoryCeremonyExecutor,
    summarize,
)
from factory_runtime_receipt_frame import (  # noqa: E402
    FactoryRuntimeReceiptFrameError,
    verify_and_bind_runtime_receipt_frame,
    verify_and_project_runtime_receipt_frame,
)
from ota_release_common import canonical_json as release_canonical_json  # noqa: E402
from tests.factory_ceremony_mock import MockCeremonyBackend  # noqa: E402


class FactoryCeremonyExecutorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rangelink-ceremony-")
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        self.now = datetime(2026, 8, 27, 12, 0, 0, tzinfo=UTC)
        self.mock = MockCeremonyBackend(self.now)
        self.journal = self.root / "ceremony.jsonl"
        self.executor = FactoryCeremonyExecutor.initialize(
            self.mock.plan_bytes,
            self.mock.authorities,
            self.journal,
            now=self.mock.now,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def reopen(self) -> FactoryCeremonyExecutor:
        self.executor = FactoryCeremonyExecutor(
            self.mock.plan_bytes, self.mock.authorities, self.journal
        )
        return self.executor

    def identity(self) -> None:
        evidence = self.mock.evidence(
            self.executor, "identity-preflight", self.mock.identity_payload()
        )
        self.executor.record_identity_preflight(evidence, now=self.mock.now)

    def mutate(self, action: str, *, invoke: bool = True) -> None:
        fixture, approval = self.mock.mutation_inputs(self.executor, action)
        intent = self.executor.issue_mutation_intent(
            action, fixture, approval, now=self.mock.now
        )
        if invoke:
            self.mock.invoke_mock(intent, self.executor)
        # A newly constructed reducer observes pending as RECOVERY_REQUIRED and
        # still cannot issue the action again.
        self.reopen()
        self.assertTrue(self.executor.snapshot.recovery_required)
        evidence, recovery = self.mock.readback_inputs(self.executor, action)
        self.executor.confirm_mutation_readback(
            evidence, recovery, now=self.mock.now
        )

    def through_flash(self) -> None:
        self.identity()
        self.mutate(ACTION_FLOOR)
        self.mutate(ACTION_PRELOCK)
        self.mutate(ACTION_FLASH)

    def through_final_pending(self) -> None:
        self.through_flash()
        self.mock.tick()
        acceptance = self.mock.evidence(
            self.executor,
            "uart-open-acceptance",
            self.mock.uart_acceptance_payload(),
        )
        self.executor.record_uart_open_acceptance(acceptance, now=self.mock.now)
        fixture, approval = self.mock.mutation_inputs(self.executor, ACTION_FINAL)
        intent = self.executor.issue_mutation_intent(
            ACTION_FINAL, fixture, approval, now=self.mock.now
        )
        self.mock.invoke_mock(intent, self.executor)
        self.reopen()

    def finish_to_runtime(self) -> bytes:
        self.through_final_pending()
        final_evidence, recovery = self.mock.readback_inputs(
            self.executor, ACTION_FINAL
        )
        self.executor.confirm_mutation_readback(
            final_evidence, recovery, now=self.mock.now
        )
        self.mock.tick()
        runtime = self.mock.evidence(
            self.executor,
            "post-lock-runtime-acceptance",
            self.mock.runtime_payload(),
        )
        self.executor.record_post_lock_runtime_acceptance(runtime, now=self.mock.now)
        return runtime

    def finish_to_authority(self) -> tuple[bytes, bytes]:
        runtime = self.finish_to_runtime()
        self.mock.tick()
        authority = self.mock.evidence(
            self.executor,
            "factory-authority-readback",
            self.mock.authority_payload(
                sha256_bytes(runtime), json.loads(runtime)["payload"]
            ),
        )
        self.executor.record_factory_authority_readback(authority, now=self.mock.now)
        return runtime, authority

    def release(self) -> None:
        evidence_sha = self.executor.snapshot.latest_authority_evidence_sha256
        self.assertIsNotNone(evidence_sha)
        semantic = {
            "action": ACTION_RELEASE,
            "factoryAuthorityEvidenceSha256": evidence_sha,
            "terminalJournalHeadSha256": self.executor.snapshot.head_sha256,
        }
        semantic_sha = sha256_bytes(
            b"RangeLink-v2/factory-release-intention-v1\x00"
            + canonical_json(semantic)
        )
        approval = self.mock.approval(
            self.executor,
            action=ACTION_RELEASE,
            kind="release",
            evidence_sha256=str(evidence_sha),
            semantic_sha256=semantic_sha,
        )
        self.executor.release(approval, now=self.mock.now)

    def test_complete_ceremony_reloads_at_every_phase_and_invokes_mock_only(self) -> None:
        expected = [PHASE_PLAN_BOUND]
        self.assertEqual(self.reopen().snapshot.phase, expected[-1])
        self.identity()
        expected.append(PHASE_IDENTITY_CONFIRMED)
        self.assertEqual(self.reopen().snapshot.phase, expected[-1])
        for action, pending, confirmed in (
            (ACTION_FLOOR, PHASE_FLOOR_PENDING, PHASE_FLOOR_CONFIRMED),
            (ACTION_PRELOCK, PHASE_PRELOCK_PENDING, PHASE_PRELOCK_CONFIRMED),
            (ACTION_FLASH, PHASE_FLASH_PENDING, PHASE_FLASH_CONFIRMED),
        ):
            fixture, approval = self.mock.mutation_inputs(self.executor, action)
            intent = self.executor.issue_mutation_intent(
                action, fixture, approval, now=self.mock.now
            )
            self.mock.invoke_mock(intent, self.executor)
            expected.append(pending)
            self.assertEqual(self.reopen().snapshot.phase, pending)
            with self.assertRaisesRegex(CeremonyContractError, "out of order"):
                fixture2, approval2 = self.mock.mutation_inputs(self.executor, action)
                self.executor.issue_mutation_intent(
                    action, fixture2, approval2, now=self.mock.now
                )
            evidence, recovery = self.mock.readback_inputs(self.executor, action)
            self.executor.confirm_mutation_readback(
                evidence, recovery, now=self.mock.now
            )
            expected.append(confirmed)
            self.assertEqual(self.reopen().snapshot.phase, confirmed)
        self.mock.tick()
        uart = self.mock.evidence(
            self.executor,
            "uart-open-acceptance",
            self.mock.uart_acceptance_payload(),
        )
        self.executor.record_uart_open_acceptance(uart, now=self.mock.now)
        expected.append(PHASE_UART_ACCEPTED)
        self.assertEqual(self.reopen().snapshot.phase, PHASE_UART_ACCEPTED)
        self.mutate(ACTION_FINAL)
        expected.extend([PHASE_FINAL_PENDING, PHASE_FINAL_CONFIRMED])
        self.assertEqual(self.reopen().snapshot.phase, PHASE_FINAL_CONFIRMED)
        self.mock.tick()
        runtime = self.mock.evidence(
            self.executor,
            "post-lock-runtime-acceptance",
            self.mock.runtime_payload(),
        )
        self.executor.record_post_lock_runtime_acceptance(runtime, now=self.mock.now)
        expected.append(PHASE_RUNTIME_CONFIRMED)
        self.assertEqual(self.reopen().snapshot.phase, PHASE_RUNTIME_CONFIRMED)
        self.mock.tick()
        authority = self.mock.evidence(
            self.executor,
            "factory-authority-readback",
            self.mock.authority_payload(
                sha256_bytes(runtime), json.loads(runtime)["payload"]
            ),
        )
        self.executor.record_factory_authority_readback(authority, now=self.mock.now)
        expected.append(PHASE_AUTHORITY_CONFIRMED)
        self.assertEqual(self.reopen().snapshot.phase, PHASE_AUTHORITY_CONFIRMED)
        self.release()
        expected.append(PHASE_RELEASED)
        self.assertEqual(self.reopen().snapshot.phase, PHASE_RELEASED)
        self.assertEqual(
            self.mock.backend_invocations,
            [ACTION_FLOOR, ACTION_PRELOCK, ACTION_FLASH, ACTION_FINAL],
        )
        status = summarize(self.executor)
        self.assertFalse(status["hardwareBackendIncluded"])
        self.assertFalse(status["recoveryRequired"])

    def test_floor_power_cut_requires_new_recovery_and_bad_floor_quarantines(self) -> None:
        self.identity()
        fixture, approval = self.mock.mutation_inputs(self.executor, ACTION_FLOOR)
        self.executor.issue_mutation_intent(
            ACTION_FLOOR, fixture, approval, now=self.mock.now
        )
        # Power cut: reload loses all ephemeral process state. Pending is still
        # durable, and an action token can never be interpreted as recovery.
        self.reopen()
        exact_evidence, _ = self.mock.readback_inputs(self.executor, ACTION_FLOOR)
        _, semantic = action_semantic_intention(self.executor.plan, ACTION_FLOOR)
        wrong_kind = self.mock.approval(
            self.executor,
            action=ACTION_FLOOR,
            kind="mutation",
            evidence_sha256=sha256_bytes(exact_evidence),
            semantic_sha256=semantic,
        )
        with self.assertRaisesRegex(CeremonyContractError, "binding mismatch"):
            self.executor.confirm_mutation_readback(
                exact_evidence, wrong_kind, now=self.mock.now
            )
        exact_evidence, recovery = self.mock.readback_inputs(
            self.executor, ACTION_FLOOR
        )
        self.executor.confirm_mutation_readback(
            exact_evidence, recovery, now=self.mock.now
        )
        self.assertEqual(self.reopen().snapshot.phase, PHASE_FLOOR_CONFIRMED)

        for label, raw, effective in (
            ("lower", 0x3, 2),
            ("higher", 0xF, 4),
            ("noncontiguous", 0xB, 3),
        ):
            with self.subTest(label=label):
                other_root = self.root / label
                other_root.mkdir(mode=0o700)
                other_mock = MockCeremonyBackend(self.now)
                other = FactoryCeremonyExecutor.initialize(
                    other_mock.plan_bytes,
                    other_mock.authorities,
                    other_root / "journal.jsonl",
                    now=other_mock.now,
                )
                identity = other_mock.evidence(
                    other, "identity-preflight", other_mock.identity_payload()
                )
                other.record_identity_preflight(identity, now=other_mock.now)
                fixture2, approval2 = other_mock.mutation_inputs(other, ACTION_FLOOR)
                other.issue_mutation_intent(
                    ACTION_FLOOR, fixture2, approval2, now=other_mock.now
                )
                payload = other_mock.exact_readback_payload(other, ACTION_FLOOR)
                payload["secureVersionRaw"] = raw
                payload["secureVersionEffective"] = effective
                evidence2, recovery2 = other_mock.readback_inputs(
                    other, ACTION_FLOOR, payload
                )
                with self.assertRaises(CeremonyQuarantined):
                    other.confirm_mutation_readback(
                        evidence2, recovery2, now=other_mock.now
                    )
                self.assertEqual(
                    FactoryCeremonyExecutor(
                        other_mock.plan_bytes,
                        other_mock.authorities,
                        other_root / "journal.jsonl",
                    ).snapshot.phase,
                    PHASE_QUARANTINED,
                )

    def test_final_uart_pair_partial_or_extra_outcomes_quarantine(self) -> None:
        cases = {
            "neither": (0xF589, False, False, False),
            "uart-only": (0xF589, False, False, True),
            "wrdis-only": (0xF58D, True, False, False),
            "extra-bit9": (0xF78D, True, True, True),
        }
        for label, (wr_dis, bit2, bit9, uart) in cases.items():
            with self.subTest(label=label):
                case_root = self.root / label
                case_root.mkdir(mode=0o700)
                case_mock = MockCeremonyBackend(self.now)
                case = FactoryCeremonyExecutor.initialize(
                    case_mock.plan_bytes,
                    case_mock.authorities,
                    case_root / "journal.jsonl",
                    now=case_mock.now,
                )
                original_executor, original_mock, original_journal = (
                    self.executor,
                    self.mock,
                    self.journal,
                )
                self.executor, self.mock, self.journal = (
                    case,
                    case_mock,
                    case_root / "journal.jsonl",
                )
                try:
                    self.through_final_pending()
                    payload = self.mock.exact_readback_payload(
                        self.executor, ACTION_FINAL
                    )
                    payload["wrDisValue"] = wr_dis
                    payload["wrDisBit2Set"] = bit2
                    payload["wrDisBit9Set"] = bit9
                    payload["uartDownloadDisabled"] = uart
                    evidence, recovery = self.mock.readback_inputs(
                        self.executor, ACTION_FINAL, payload
                    )
                    with self.assertRaises(CeremonyQuarantined):
                        self.executor.confirm_mutation_readback(
                            evidence, recovery, now=self.mock.now
                        )
                    self.assertEqual(self.reopen().snapshot.phase, PHASE_QUARANTINED)
                finally:
                    self.executor, self.mock, self.journal = (
                        original_executor,
                        original_mock,
                        original_journal,
                    )

    def test_wrong_board_stale_wrong_key_wrong_head_and_out_of_order_fail_closed(self) -> None:
        with self.assertRaisesRegex(CeremonyContractError, "out of order"):
            fixture, approval = self.mock.mutation_inputs(
                self.executor, ACTION_FLOOR
            )
            self.executor.issue_mutation_intent(
                ACTION_FLOOR, fixture, approval, now=self.mock.now
            )
        wrong_board = self.mock.evidence(
            self.executor,
            "identity-preflight",
            self.mock.identity_payload(),
            board_id_hex="ff" * 16,
        )
        with self.assertRaisesRegex(CeremonyContractError, "binding mismatch"):
            self.executor.record_identity_preflight(wrong_board, now=self.mock.now)
        stale = self.mock.evidence(
            self.executor,
            "identity-preflight",
            self.mock.identity_payload(),
            observed=self.mock.now - timedelta(minutes=6),
        )
        with self.assertRaisesRegex(CeremonyContractError, "stale"):
            self.executor.record_identity_preflight(stale, now=self.mock.now)
        wrong_private = ec.generate_private_key(ec.SECP256R1())
        wrong_key = self.mock.evidence(
            self.executor,
            "identity-preflight",
            self.mock.identity_payload(),
            private=wrong_private,
        )
        with self.assertRaisesRegex(CeremonyContractError, "not plan-anchored"):
            self.executor.record_identity_preflight(wrong_key, now=self.mock.now)
        wrong_head = self.mock.evidence(
            self.executor,
            "identity-preflight",
            self.mock.identity_payload(),
            head="ff" * 32,
        )
        with self.assertRaisesRegex(CeremonyContractError, "binding mismatch"):
            self.executor.record_identity_preflight(wrong_head, now=self.mock.now)
        self.assertEqual(self.reopen().snapshot.phase, PHASE_PLAN_BOUND)

    def test_capability_replay_wrong_action_expiry_and_head_are_rejected(self) -> None:
        self.identity()
        fixture, approval = self.mock.mutation_inputs(self.executor, ACTION_FLOOR)
        copied = json.loads(approval)
        copied["action"] = ACTION_PRELOCK
        bad_action = self.mock._sign(
            {key: value for key, value in copied.items() if key != "signatureHex"},
            self.mock.approval_private,
            copied["domain"],
        )
        with self.assertRaises(CeremonyContractError):
            self.executor.issue_mutation_intent(
                ACTION_FLOOR, fixture, bad_action, now=self.mock.now
            )
        _, semantic = action_semantic_intention(self.executor.plan, ACTION_FLOOR)
        expired = self.mock.approval(
            self.executor,
            action=ACTION_FLOOR,
            kind="mutation",
            evidence_sha256=sha256_bytes(fixture),
            semantic_sha256=semantic,
            issued=self.mock.now - timedelta(minutes=10),
            expires=self.mock.now - timedelta(minutes=5),
        )
        with self.assertRaisesRegex(CeremonyContractError, "stale"):
            self.executor.issue_mutation_intent(
                ACTION_FLOOR, fixture, expired, now=self.mock.now
            )
        self.executor.issue_mutation_intent(
            ACTION_FLOOR, fixture, approval, now=self.mock.now
        )
        with self.assertRaises(CeremonyContractError):
            self.executor.issue_mutation_intent(
                ACTION_FLOOR, fixture, approval, now=self.mock.now
            )
        self.assertEqual(self.reopen().snapshot.phase, PHASE_FLOOR_PENDING)

    def test_future_backend_contract_rejects_intent_tamper_before_mock_invocation(self) -> None:
        self.identity()
        fixture, approval = self.mock.mutation_inputs(self.executor, ACTION_FLOOR)
        intent = self.executor.issue_mutation_intent(
            ACTION_FLOOR, fixture, approval, now=self.mock.now
        )
        tampered = json.loads(intent)
        tampered["noHardwareBackendIncluded"] = False
        with self.assertRaises(CeremonyContractError):
            self.mock.invoke_mock(canonical_json(tampered), self.executor)
        self.assertEqual(self.mock.backend_invocations, [])
        self.mock.invoke_mock(intent, self.executor)
        self.assertEqual(self.mock.backend_invocations, [ACTION_FLOOR])

    def test_release_is_impossible_without_complete_runtime_and_outer_readback(self) -> None:
        with self.assertRaisesRegex(CeremonyContractError, "complete signed"):
            self.executor.release(b"{}", now=self.mock.now)
        runtime, authority = self.finish_to_authority()
        self.assertEqual(self.executor.snapshot.phase, PHASE_AUTHORITY_CONFIRMED)
        self.release()
        self.assertEqual(self.reopen().snapshot.phase, PHASE_RELEASED)
        with self.assertRaises(CeremonyContractError):
            self.executor.release(b"{}", now=self.mock.now)
        self.assertNotEqual(sha256_bytes(runtime), sha256_bytes(authority))

    def test_release_after_plan_expiry_is_rejected(self) -> None:
        self.finish_to_authority()
        plan_expiry = datetime.fromisoformat(
            str(self.executor.plan["expiresAtUtc"]).replace("Z", "+00:00")
        )
        self.mock.now = plan_expiry + timedelta(seconds=1)
        with self.assertRaisesRegex(CeremonyContractError, "plan validity"):
            self.release()
        self.assertEqual(
            self.reopen().snapshot.phase, PHASE_AUTHORITY_CONFIRMED
        )

    def test_factory_authority_runtime_frame_or_projection_mismatch_quarantines(self) -> None:
        for field in (
            "boardRuntimeReceiptFrameSha256",
            "boardRuntimeReceiptProjectionSha256",
        ):
            with self.subTest(field=field):
                case_root = self.root / field
                case_root.mkdir(mode=0o700)
                case_mock = MockCeremonyBackend(self.now)
                case = FactoryCeremonyExecutor.initialize(
                    case_mock.plan_bytes,
                    case_mock.authorities,
                    case_root / "journal.jsonl",
                    now=case_mock.now,
                )
                original_executor, original_mock, original_journal = (
                    self.executor,
                    self.mock,
                    self.journal,
                )
                self.executor, self.mock, self.journal = (
                    case,
                    case_mock,
                    case_root / "journal.jsonl",
                )
                try:
                    runtime = self.finish_to_runtime()
                    case = self.executor
                    case_mock.tick()
                    payload = case_mock.authority_payload(
                        sha256_bytes(runtime), json.loads(runtime)["payload"]
                    )
                    payload[field] = "ff" * 32
                    authority = case_mock.evidence(
                        case, "factory-authority-readback", payload
                    )
                    with self.assertRaises(CeremonyQuarantined):
                        case.record_factory_authority_readback(
                            authority, now=case_mock.now
                        )
                    self.assertEqual(
                        FactoryCeremonyExecutor(
                            case_mock.plan_bytes,
                            case_mock.authorities,
                            case_root / "journal.jsonl",
                        ).snapshot.phase,
                        PHASE_QUARANTINED,
                    )
                finally:
                    self.executor, self.mock, self.journal = (
                        original_executor,
                        original_mock,
                        original_journal,
                    )

    def test_transcript_delete_duplicate_reorder_splice_truncate_permissions_and_symlink_fail(self) -> None:
        self.identity()
        original = self.journal.read_bytes()
        lines = original.splitlines(keepends=True)
        self.assertEqual(len(lines), 2)
        variants = {
            "delete": lines[1],
            "duplicate": b"".join([lines[0], lines[1], lines[1]]),
            "reorder": b"".join(reversed(lines)),
            "splice": lines[0] + lines[1].replace(b"identity-confirmed", b"released", 1),
            "truncate": original[:-1],
        }
        for label, value in variants.items():
            with self.subTest(label=label):
                path = self.root / f"{label}.jsonl"
                path.write_bytes(value)
                path.chmod(0o600)
                with self.assertRaises(CeremonyJournalError):
                    FactoryCeremonyExecutor(
                        self.mock.plan_bytes, self.mock.authorities, path
                    )
        bad_mode = self.root / "bad-mode.jsonl"
        bad_mode.write_bytes(original)
        bad_mode.chmod(0o644)
        with self.assertRaises(CeremonyJournalError):
            FactoryCeremonyExecutor(
                self.mock.plan_bytes, self.mock.authorities, bad_mode
            )
        link = self.root / "link.jsonl"
        link.symlink_to(self.journal)
        with self.assertRaises(CeremonyJournalError):
            FactoryCeremonyExecutor(self.mock.plan_bytes, self.mock.authorities, link)

    def test_plan_schema_is_canonical_exact_and_type_safe(self) -> None:
        schema = json.loads(
            (SCRIPT_DIR / "schemas/factory-ceremony-plan-v1.schema.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["required"]), PLAN_KEYS)
        self.assertEqual(set(schema["properties"]), PLAN_KEYS)
        validate_plan(self.mock.plan_bytes, self.mock.authorities)
        plan = json.loads(self.mock.plan_bytes)
        plan["release"]["secureVersion"] = True
        confused = self.mock.resign_plan(plan)
        with self.assertRaisesRegex(CeremonyContractError, "plain unsigned"):
            validate_plan(confused, self.mock.authorities)
        plan = json.loads(self.mock.plan_bytes)
        plan["unknown"] = 1
        with self.assertRaisesRegex(CeremonyContractError, "allowlist"):
            validate_plan(self.mock.resign_plan(plan), self.mock.authorities)
        noncanonical = json.dumps(json.loads(self.mock.plan_bytes), indent=2).encode()
        with self.assertRaisesRegex(CeremonyContractError, "canonical"):
            validate_plan(noncanonical, self.mock.authorities)
        duplicate = self.mock.plan_bytes[:-1] + b',"schema":1}'
        with self.assertRaisesRegex(CeremonyContractError, "duplicate"):
            validate_plan(duplicate, self.mock.authorities)
        plan = json.loads(self.mock.plan_bytes)
        nvs_keys = next(
            artifact
            for artifact in plan["artifacts"]
            if artifact["name"] == "nvsKeysCiphertext"
        )
        nvs_keys["requiresAddressBoundEncryption"] = False
        with self.assertRaisesRegex(CeremonyContractError, "encryption policy"):
            validate_plan(self.mock.resign_plan(plan), self.mock.authorities)

    def test_signed_nonpristine_identity_quarantines_before_any_mock_invocation(self) -> None:
        payload = self.mock.identity_payload()
        payload["observedWrDis"] = 1
        evidence = self.mock.evidence(
            self.executor, "identity-preflight", payload
        )
        with self.assertRaises(CeremonyQuarantined):
            self.executor.record_identity_preflight(evidence, now=self.mock.now)
        self.assertEqual(self.mock.backend_invocations, [])
        self.assertEqual(self.reopen().snapshot.phase, PHASE_QUARANTINED)

    def test_signed_wrong_floor_or_final_wrdis_precondition_quarantines_before_intent(self) -> None:
        cases = (
            (ACTION_FLOOR, "observedSecureVersionRaw", 1),
            (ACTION_FINAL, "observedWrDis", FINAL_WR_DIS),
        )
        for action, field, wrong_value in cases:
            with self.subTest(action=action, field=field):
                case_root = self.root / f"interlock-{action}"
                case_root.mkdir(mode=0o700)
                case_mock = MockCeremonyBackend(self.now)
                case = FactoryCeremonyExecutor.initialize(
                    case_mock.plan_bytes,
                    case_mock.authorities,
                    case_root / "journal.jsonl",
                    now=case_mock.now,
                )
                if action == ACTION_FLOOR:
                    identity = case_mock.evidence(
                        case, "identity-preflight", case_mock.identity_payload()
                    )
                    case.record_identity_preflight(identity, now=case_mock.now)
                else:
                    original_executor, original_mock, original_journal = (
                        self.executor,
                        self.mock,
                        self.journal,
                    )
                    self.executor, self.mock, self.journal = (
                        case,
                        case_mock,
                        case_root / "journal.jsonl",
                    )
                    try:
                        self.through_flash()
                        case = self.executor
                        case_mock.tick()
                        acceptance = case_mock.evidence(
                            case,
                            "uart-open-acceptance",
                            case_mock.uart_acceptance_payload(),
                        )
                        case.record_uart_open_acceptance(
                            acceptance, now=case_mock.now
                        )
                    finally:
                        self.executor, self.mock, self.journal = (
                            original_executor,
                            original_mock,
                            original_journal,
                        )
                invocations_before = tuple(case_mock.backend_invocations)
                payload = case_mock.interlock_payload(action)
                payload[field] = wrong_value
                fixture = case_mock.evidence(case, "mutation-interlock", payload)
                _, semantic = action_semantic_intention(case.plan, action)
                approval = case_mock.approval(
                    case,
                    action=action,
                    kind="mutation",
                    evidence_sha256=sha256_bytes(fixture),
                    semantic_sha256=semantic,
                )
                with self.assertRaises(CeremonyQuarantined):
                    case.issue_mutation_intent(
                        action, fixture, approval, now=case_mock.now
                    )
                self.assertEqual(
                    tuple(case_mock.backend_invocations), invocations_before
                )
                self.assertEqual(
                    FactoryCeremonyExecutor(
                        case_mock.plan_bytes,
                        case_mock.authorities,
                        case_root / "journal.jsonl",
                    ).snapshot.phase,
                    PHASE_QUARANTINED,
                )

    def test_production_modules_have_no_hardware_backend_or_mutation_tooling(self) -> None:
        paths = [
            SCRIPT_DIR / "factory_ceremony_contract.py",
            SCRIPT_DIR / "factory_ceremony_executor.py",
            SCRIPT_DIR / "factory_runtime_receipt_frame.py",
        ]
        forbidden_imports = {"serial", "subprocess", "esptool", "espefuse"}
        forbidden_commands = {
            "write_flash",
            "write-flash",
            "burn_efuse",
            "burn-efuse",
            "burn_key",
            "burn-key",
        }
        for path in paths:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
            imports = {
                alias.name.split(".")[0]
                for node in ast.walk(tree)
                if isinstance(node, (ast.Import, ast.ImportFrom))
                for alias in (
                    node.names if isinstance(node, ast.Import) else [ast.alias(node.module or "")]
                )
            }
            self.assertTrue(imports.isdisjoint(forbidden_imports), path)
            for command in forbidden_commands:
                self.assertNotIn(command, source, path)
            self.assertNotIn("class Mock", source, path)

    def test_board_receipt_frame_projects_to_exact_canonical_runtime_record(self) -> None:
        runtime = self.mock.runtime_payload()
        signature = bytes.fromhex(str(runtime.pop("boardSignatureHex")))
        tbs = release_canonical_json(runtime)
        frame = (
            b"RFR1"
            + (1).to_bytes(2, "big")
            + len(tbs).to_bytes(2, "big")
            + tbs
            + signature
        )
        projected = verify_and_project_runtime_receipt_frame(
            frame, self.mock.board_private.public_key()
        )
        self.assertEqual(projected["boardSignatureHex"], signature.hex())
        self.assertEqual(
            release_canonical_json(
                {key: value for key, value in projected.items() if key != "boardSignatureHex"}
            ),
            tbs,
        )
        binding = verify_and_bind_runtime_receipt_frame(
            frame, self.mock.board_private.public_key()
        )
        self.assertEqual(binding["runtimeAcceptance"], projected)
        self.assertEqual(
            binding["boardRuntimeReceiptFrameSha256"], sha256_bytes(frame)
        )
        self.assertEqual(
            binding["boardRuntimeReceiptProjectionSha256"],
            sha256_bytes(release_canonical_json(projected)),
        )
        self.assertEqual(
            runtime_receipt_binding_digests(projected),
            (
                binding["boardRuntimeReceiptFrameSha256"],
                binding["boardRuntimeReceiptProjectionSha256"],
            ),
        )
        tampered = bytearray(frame)
        tampered[20] ^= 1
        with self.assertRaises(FactoryRuntimeReceiptFrameError):
            verify_and_project_runtime_receipt_frame(
                bytes(tampered), self.mock.board_private.public_key()
            )

    def test_python_host_canonical_bytes_match_cpp_receipt_golden(self) -> None:
        receipt = {
            "boardIdHex": "14" * 16,
            "bootCounter": 8,
            "bootNonceHex": "19" * 32,
            "ceremonyIdHex": "10" * 32,
            "challengeNonceHex": "11" * 32,
            "hardwareSecureFloor": 3,
            "hardwareSecurity": {
                name: True for name in sorted(RUNTIME_SECURITY_FIELDS)
            },
            "observedAtUtc": "2026-08-27T12:34:56Z",
            "offlineHealthPassed": True,
            "persistentInstalledSoftwareVersion": 7,
            "persistentMinimumSecureVersion": 3,
            "receiptDomain": "RangeLink-v2/post-lock-runtime-acceptance-v1",
            "releaseJsonSha256": "16" * 32,
            "result": "passed",
            "runningImageSha256": "18" * 32,
            "runningOtaState": "VALID",
            "runningSecureVersion": 3,
            "runtimeTranscriptSha256": "1d" * 32,
        }
        self.assertEqual(
            sha256_bytes(release_canonical_json(receipt)),
            "f213b9be41bb7c0160a76e7ecd349bdf39ac225f24b1f1cd0fe98ea3d21cef67",
        )


if __name__ == "__main__":
    unittest.main()
