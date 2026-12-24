#!/usr/bin/env python3
"""Intent-only RangeLink factory ceremony state machine and durable journal.

The executor name refers to execution of the *ceremony protocol*.  This file
cannot flash a board or write an eFuse: it owns no hardware backend and emits
only a cryptographically bound mutation-intent document.  Any later physical
executor is an external, approval-gated deliverable and must keep a durable
intent-consumption ledger of its own.
"""

from __future__ import annotations

import fcntl
import os
import secrets
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Mapping

from factory_ceremony_contract import (
    ACTION_CAPABILITIES,
    ACTION_FINAL,
    ACTION_FLASH,
    ACTION_FLOOR,
    ACTION_PRELOCK,
    ACTION_RELEASE,
    ACTION_TRANSITIONS,
    ALL_PHASES,
    PHASE_AUTHORITY_CONFIRMED,
    PHASE_FINAL_CONFIRMED,
    PHASE_FLASH_CONFIRMED,
    PHASE_IDENTITY_CONFIRMED,
    PHASE_PLAN_BOUND,
    PHASE_QUARANTINED,
    PHASE_RELEASED,
    PHASE_RUNTIME_CONFIRMED,
    PHASE_UART_ACCEPTED,
    ZERO_SHA256,
    CeremonyContractError,
    SignedMismatch,
    TrustedAuthorities,
    _require_hex,
    _require_keys,
    _require_sha256,
    _utc_seconds,
    action_semantic_intention,
    canonical_json,
    confirmed_phase_for_action,
    decode_canonical_object,
    make_event,
    make_mutation_intent,
    pending_action_for_phase,
    readback_kind_for_action,
    runtime_receipt_binding_digests,
    sha256_bytes,
    utc_text,
    validate_approval,
    validate_evidence,
    validate_event_shape,
    validate_plan,
    validate_signed_readback_payload,
)


MAX_TRANSCRIPT_BYTES = 32 * 1024 * 1024
MAX_EVENTS = 4096


class CeremonyJournalError(CeremonyContractError):
    """The append-only transcript cannot be trusted."""


class CeremonyQuarantined(CeremonyContractError):
    """A signed physical observation forced terminal quarantine."""


def _journal_fail(message: str) -> None:
    raise CeremonyJournalError(message)


def _safe_parent(path: Path) -> Path:
    parent = path.parent
    if parent.is_symlink():
        _journal_fail("ceremony journal parent must not be a symlink")
    try:
        resolved = parent.resolve(strict=True)
        status = resolved.stat()
    except OSError as error:
        _journal_fail(f"ceremony journal parent is unavailable: {error}")
    if (
        not stat.S_ISDIR(status.st_mode)
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) != 0o700
    ):
        _journal_fail("ceremony journal parent must be current-user-owned mode 700")
    return resolved


def _journal_flags(base: int) -> int:
    if not hasattr(os, "O_NOFOLLOW"):
        _journal_fail("host cannot safely open a ceremony journal")
    return base | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _validate_journal_stat(status: os.stat_result) -> None:
    if (
        not stat.S_ISREG(status.st_mode)
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) != 0o600
        or status.st_nlink != 1
    ):
        _journal_fail("ceremony journal must be a single-link current-user mode-600 file")
    if status.st_size <= 0 or status.st_size > MAX_TRANSCRIPT_BYTES:
        _journal_fail("ceremony journal size is invalid")


def _read_all(descriptor: int, expected_size: int) -> bytes:
    os.lseek(descriptor, 0, os.SEEK_SET)
    blocks: list[bytes] = []
    remaining = expected_size
    while remaining:
        block = os.read(descriptor, min(remaining, 1024 * 1024))
        if not block:
            _journal_fail("ceremony journal was truncated during read")
        blocks.append(block)
        remaining -= len(block)
    if os.read(descriptor, 1):
        _journal_fail("ceremony journal changed during read")
    return b"".join(blocks)


def _decode_lines(encoded: bytes) -> list[dict[str, object]]:
    if not encoded.endswith(b"\n"):
        _journal_fail("ceremony journal has a truncated or uncommitted tail")
    raw_lines = encoded.splitlines(keepends=True)
    if not raw_lines or len(raw_lines) > MAX_EVENTS:
        _journal_fail("ceremony journal event count is invalid")
    records: list[dict[str, object]] = []
    for index, raw in enumerate(raw_lines):
        if not raw.endswith(b"\n") or raw == b"\n":
            _journal_fail(f"ceremony journal line {index} is malformed")
        try:
            records.append(decode_canonical_object(raw[:-1], f"ceremony journal event {index}"))
        except CeremonyContractError as error:
            _journal_fail(str(error))
    return records


class AppendOnlyCeremonyJournal:
    """Owner-only, symlink-safe, fsynced JSONL append log."""

    def __init__(self, path: Path):
        self.path = path.expanduser()

    def create(self, genesis: Mapping[str, object]) -> None:
        parent = _safe_parent(self.path)
        destination = parent / self.path.name
        flags = _journal_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            descriptor = os.open(destination, flags, 0o600)
        except OSError as error:
            _journal_fail(f"ceremony journal cannot be exclusively created: {error}")
        try:
            encoded = canonical_json(genesis) + b"\n"
            if os.write(descriptor, encoded) != len(encoded):
                _journal_fail("ceremony journal genesis append was incomplete")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        directory_descriptor = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
        self.path = destination

    def read(self) -> list[dict[str, object]]:
        flags = _journal_flags(os.O_RDONLY)
        try:
            descriptor = os.open(self.path, flags)
        except OSError as error:
            _journal_fail(f"ceremony journal cannot be securely opened: {error}")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_SH)
            before = os.fstat(descriptor)
            _validate_journal_stat(before)
            encoded = _read_all(descriptor, before.st_size)
            after = os.fstat(descriptor)
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
            ):
                _journal_fail("ceremony journal changed during verified read")
            return _decode_lines(encoded)
        finally:
            os.close(descriptor)

    def append(self, event: Mapping[str, object], *, expected_sequence: int, expected_head: str) -> None:
        flags = _journal_flags(os.O_RDWR | os.O_APPEND)
        try:
            descriptor = os.open(self.path, flags)
        except OSError as error:
            _journal_fail(f"ceremony journal cannot be securely opened for append: {error}")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            status = os.fstat(descriptor)
            _validate_journal_stat(status)
            records = _decode_lines(_read_all(descriptor, status.st_size))
            last = records[-1]
            if (
                type(last.get("sequence")) is not int
                or last.get("sequence") + 1 != expected_sequence
                or last.get("eventSha256") != expected_head
            ):
                _journal_fail("ceremony journal append lost a concurrency/head race")
            encoded = canonical_json(event) + b"\n"
            if os.write(descriptor, encoded) != len(encoded):
                _journal_fail("ceremony journal append was incomplete; quarantine is mandatory")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


@dataclass(frozen=True)
class CeremonySnapshot:
    phase: str
    sequence: int
    head_sha256: str
    used_token_ids: frozenset[str]
    used_evidence_nonces: frozenset[str]
    pending_action: str | None
    pending_intent_sha256: str | None
    pending_intent: Mapping[str, object] | None
    latest_runtime_evidence_sha256: str | None
    latest_runtime_frame_sha256: str | None
    latest_runtime_projection_sha256: str | None
    latest_authority_evidence_sha256: str | None

    @property
    def recovery_required(self) -> bool:
        return self.pending_action is not None


class FactoryCeremonyExecutor:
    """Strict reducer over signed evidence; emits intents but invokes nothing."""

    def __init__(
        self,
        plan_bytes: bytes,
        authorities: TrustedAuthorities,
        journal_path: Path,
    ):
        self.authorities = authorities
        self.plan, self.plan_sha256 = validate_plan(plan_bytes, authorities)
        self.journal = AppendOnlyCeremonyJournal(journal_path)
        try:
            self.snapshot = self._replay()
        except CeremonyJournalError:
            raise
        except CeremonyContractError as error:
            raise CeremonyJournalError(str(error)) from error

    @classmethod
    def initialize(
        cls,
        plan_bytes: bytes,
        authorities: TrustedAuthorities,
        journal_path: Path,
        *,
        now: datetime,
    ) -> "FactoryCeremonyExecutor":
        plan, plan_sha256 = validate_plan(plan_bytes, authorities)
        normalized_now = now.astimezone(UTC)
        created = _utc_seconds(plan["createdAtUtc"], "plan createdAtUtc")
        expires = _utc_seconds(plan["expiresAtUtc"], "plan expiresAtUtc")
        if normalized_now < created or normalized_now > expires:
            raise CeremonyContractError("cannot initialize outside the ceremony plan validity window")
        signature = plan["signatureHex"]
        assert isinstance(signature, str)
        genesis = make_event(
            ceremony_id=str(plan["ceremonyIdHex"]),
            plan_sha256=plan_sha256,
            sequence=0,
            previous_digest=ZERO_SHA256,
            phase_before="none",
            phase_after=PHASE_PLAN_BOUND,
            kind="plan-bound",
            recorded_at=normalized_now,
            event_nonce_hex=secrets.token_hex(32),
            payload={
                "planSignatureSha256": sha256_bytes(bytes.fromhex(signature)),
                "planTbsSha256": sha256_bytes(
                    canonical_json({key: value for key, value in plan.items() if key != "signatureHex"})
                ),
            },
        )
        AppendOnlyCeremonyJournal(journal_path).create(genesis)
        return cls(plan_bytes, authorities, journal_path)

    def reload(self) -> CeremonySnapshot:
        self.snapshot = self._replay()
        return self.snapshot

    def _append(
        self,
        *,
        phase_after: str,
        kind: str,
        payload: Mapping[str, object],
        now: datetime,
    ) -> dict[str, object]:
        current = self.snapshot
        event = make_event(
            ceremony_id=str(self.plan["ceremonyIdHex"]),
            plan_sha256=self.plan_sha256,
            sequence=current.sequence + 1,
            previous_digest=current.head_sha256,
            phase_before=current.phase,
            phase_after=phase_after,
            kind=kind,
            recorded_at=now.astimezone(UTC),
            event_nonce_hex=secrets.token_hex(32),
            payload=payload,
        )
        self.journal.append(
            event,
            expected_sequence=current.sequence + 1,
            expected_head=current.head_sha256,
        )
        self.snapshot = self._replay()
        return event

    def record_identity_preflight(self, evidence_bytes: bytes, *, now: datetime) -> None:
        if self.snapshot.phase != PHASE_PLAN_BOUND:
            raise CeremonyContractError("identity preflight is out of order")
        try:
            evidence, _ = validate_evidence(
                evidence_bytes,
                self.plan,
                self.plan_sha256,
                self.authorities,
                expected_kind="identity-preflight",
                expected_head=self.snapshot.head_sha256,
                expected_sequence=self.snapshot.sequence + 1,
                now=now,
            )
        except SignedMismatch as error:
            self._quarantine_signed_input(evidence_bytes, str(error), now=now)
            raise CeremonyQuarantined(str(error))
        self._reject_replayed_evidence(evidence)
        self._append(
            phase_after=PHASE_IDENTITY_CONFIRMED,
            kind="identity-preflight-confirmed",
            payload={"evidence": evidence},
            now=now,
        )

    def issue_mutation_intent(
        self,
        action: str,
        fixture_evidence_bytes: bytes,
        approval_bytes: bytes,
        *,
        now: datetime,
    ) -> bytes:
        if action not in ACTION_TRANSITIONS:
            raise CeremonyContractError("unknown factory mutation action")
        required_phase, pending_phase = ACTION_TRANSITIONS[action]
        if self.snapshot.phase != required_phase:
            raise CeremonyContractError("factory mutation action is out of order or already pending")
        try:
            fixture, fixture_sha256 = validate_evidence(
                fixture_evidence_bytes,
                self.plan,
                self.plan_sha256,
                self.authorities,
                expected_kind="mutation-interlock",
                expected_head=self.snapshot.head_sha256,
                expected_sequence=self.snapshot.sequence + 1,
                now=now,
                expected_action=action,
            )
        except SignedMismatch as error:
            self._quarantine_signed_input(
                fixture_evidence_bytes, str(error), now=now
            )
            raise CeremonyQuarantined(str(error))
        self._reject_replayed_evidence(fixture)
        _, semantic_sha256 = action_semantic_intention(self.plan, action)
        approval, _ = validate_approval(
            approval_bytes,
            self.plan,
            self.plan_sha256,
            self.authorities,
            action=action,
            approval_kind="mutation",
            expected_phase=required_phase,
            expected_head=self.snapshot.head_sha256,
            expected_sequence=self.snapshot.sequence + 1,
            evidence_sha256=fixture_sha256,
            semantic_intention_sha256=semantic_sha256,
            now=now,
            used_token_ids=set(self.snapshot.used_token_ids),
        )
        previous_head = self.snapshot.head_sha256
        event = self._append(
            phase_after=pending_phase,
            kind="mutation-intent-started",
            payload={
                "action": action,
                "approvalCapability": approval,
                "fixtureEvidence": fixture,
                "semanticIntentionSha256": semantic_sha256,
            },
            now=now,
        )
        _, intent_bytes, _ = make_mutation_intent(
            self.plan,
            self.plan_sha256,
            action=action,
            event_sequence=int(event["sequence"]),
            event_sha256=str(event["eventSha256"]),
            previous_head=previous_head,
            approval=approval,
            fixture_evidence=fixture,
        )
        return intent_bytes

    def confirm_mutation_readback(
        self,
        evidence_bytes: bytes,
        recovery_approval_bytes: bytes,
        *,
        now: datetime,
    ) -> None:
        action = self.snapshot.pending_action
        intent_sha256 = self.snapshot.pending_intent_sha256
        if action is None or intent_sha256 is None:
            raise CeremonyContractError("no irreversible mutation is awaiting recovery readback")
        kind = readback_kind_for_action(action)
        evidence, evidence_sha256 = validate_evidence(
            evidence_bytes,
            self.plan,
            self.plan_sha256,
            self.authorities,
            expected_kind=kind,
            expected_head=self.snapshot.head_sha256,
            expected_sequence=self.snapshot.sequence + 1,
            now=now,
        )
        self._reject_replayed_evidence(evidence)
        try:
            validate_signed_readback_payload(
                kind,
                evidence["payload"],
                self.plan,
                action=action,
                intent_sha256=intent_sha256,
            )
        except SignedMismatch as error:
            self._append(
                phase_after=PHASE_QUARANTINED,
                kind="signed-physical-mismatch-quarantine",
                payload={
                    "evidence": evidence,
                    "reasonCode": "SIGNED_PHYSICAL_READBACK_MISMATCH",
                    "reasonSha256": sha256_bytes(str(error).encode("utf-8")),
                },
                now=now,
            )
            raise CeremonyQuarantined(str(error))
        _, semantic_sha256 = action_semantic_intention(self.plan, action)
        recovery, _ = validate_approval(
            recovery_approval_bytes,
            self.plan,
            self.plan_sha256,
            self.authorities,
            action=action,
            approval_kind="recovery",
            expected_phase=self.snapshot.phase,
            expected_head=self.snapshot.head_sha256,
            expected_sequence=self.snapshot.sequence + 1,
            evidence_sha256=evidence_sha256,
            semantic_intention_sha256=semantic_sha256,
            now=now,
            used_token_ids=set(self.snapshot.used_token_ids),
        )
        self._append(
            phase_after=confirmed_phase_for_action(action),
            kind="mutation-readback-confirmed",
            payload={
                "action": action,
                "evidence": evidence,
                "intentSha256": intent_sha256,
                "recoveryCapability": recovery,
            },
            now=now,
        )

    def record_uart_open_acceptance(self, evidence_bytes: bytes, *, now: datetime) -> None:
        self._record_signed_transition(
            evidence_bytes,
            now=now,
            required_phase=PHASE_FLASH_CONFIRMED,
            phase_after=PHASE_UART_ACCEPTED,
            evidence_kind="uart-open-acceptance",
            event_kind="uart-open-acceptance-confirmed",
        )

    def record_post_lock_runtime_acceptance(self, evidence_bytes: bytes, *, now: datetime) -> None:
        self._record_signed_transition(
            evidence_bytes,
            now=now,
            required_phase=PHASE_FINAL_CONFIRMED,
            phase_after=PHASE_RUNTIME_CONFIRMED,
            evidence_kind="post-lock-runtime-acceptance",
            event_kind="post-lock-runtime-confirmed",
        )

    def record_factory_authority_readback(self, evidence_bytes: bytes, *, now: datetime) -> None:
        self._record_signed_transition(
            evidence_bytes,
            now=now,
            required_phase=PHASE_RUNTIME_CONFIRMED,
            phase_after=PHASE_AUTHORITY_CONFIRMED,
            evidence_kind="factory-authority-readback",
            event_kind="factory-authority-readback-confirmed",
        )

    def _record_signed_transition(
        self,
        evidence_bytes: bytes,
        *,
        now: datetime,
        required_phase: str,
        phase_after: str,
        evidence_kind: str,
        event_kind: str,
    ) -> None:
        if self.snapshot.phase != required_phase:
            raise CeremonyContractError(f"{evidence_kind} is out of order")
        evidence, evidence_sha256 = validate_evidence(
            evidence_bytes,
            self.plan,
            self.plan_sha256,
            self.authorities,
            expected_kind=evidence_kind,
            expected_head=self.snapshot.head_sha256,
            expected_sequence=self.snapshot.sequence + 1,
            now=now,
        )
        self._reject_replayed_evidence(evidence)
        try:
            validate_signed_readback_payload(
                evidence_kind,
                evidence["payload"],
                self.plan,
                authorities=self.authorities,
            )
            if evidence_kind == "post-lock-runtime-acceptance":
                payload = evidence["payload"]
                assert isinstance(payload, dict)
                if payload["observedAtUtc"] != evidence["observedAtUtc"]:
                    raise SignedMismatch("runtime receipt and evidence observation times differ")
            if evidence_kind == "factory-authority-readback":
                payload = evidence["payload"]
                assert isinstance(payload, dict)
                if payload["runtimeReceiptEvidenceSha256"] != self.snapshot.latest_runtime_evidence_sha256:
                    raise SignedMismatch("factory authority readback is bound to a different runtime receipt")
                if (
                    payload["boardRuntimeReceiptFrameSha256"]
                    != self.snapshot.latest_runtime_frame_sha256
                    or payload["boardRuntimeReceiptProjectionSha256"]
                    != self.snapshot.latest_runtime_projection_sha256
                ):
                    raise SignedMismatch(
                        "factory authority readback claims a different runtime frame or projection"
                    )
        except SignedMismatch as error:
            self._append(
                phase_after=PHASE_QUARANTINED,
                kind="signed-physical-mismatch-quarantine",
                payload={
                    "evidence": evidence,
                    "reasonCode": "SIGNED_ACCEPTANCE_MISMATCH",
                    "reasonSha256": sha256_bytes(str(error).encode("utf-8")),
                },
                now=now,
            )
            raise CeremonyQuarantined(str(error))
        self._append(
            phase_after=phase_after,
            kind=event_kind,
            payload={"evidence": evidence, "evidenceSha256": evidence_sha256},
            now=now,
        )

    def release(self, approval_bytes: bytes, *, now: datetime) -> None:
        if self.snapshot.phase != PHASE_AUTHORITY_CONFIRMED:
            raise CeremonyContractError("shipment release requires the complete signed post-lock chain")
        evidence_sha256 = self.snapshot.latest_authority_evidence_sha256
        if evidence_sha256 is None:
            raise CeremonyContractError("factory authority readback evidence is missing")
        semantic = {
            "action": ACTION_RELEASE,
            "factoryAuthorityEvidenceSha256": evidence_sha256,
            "terminalJournalHeadSha256": self.snapshot.head_sha256,
        }
        semantic_sha256 = sha256_bytes(
            b"RangeLink-v2/factory-release-intention-v1\x00" + canonical_json(semantic)
        )
        approval, _ = validate_approval(
            approval_bytes,
            self.plan,
            self.plan_sha256,
            self.authorities,
            action=ACTION_RELEASE,
            approval_kind="release",
            expected_phase=PHASE_AUTHORITY_CONFIRMED,
            expected_head=self.snapshot.head_sha256,
            expected_sequence=self.snapshot.sequence + 1,
            evidence_sha256=evidence_sha256,
            semantic_intention_sha256=semantic_sha256,
            now=now,
            used_token_ids=set(self.snapshot.used_token_ids),
        )
        self._append(
            phase_after=PHASE_RELEASED,
            kind="shipment-release-authorized",
            payload={"approvalCapability": approval, "semanticIntention": semantic},
            now=now,
        )

    def quarantine(self, reason_code: str, input_sha256: str, *, now: datetime) -> None:
        if self.snapshot.phase in {PHASE_RELEASED, PHASE_QUARANTINED}:
            raise CeremonyContractError("terminal ceremony state cannot transition again")
        if reason_code not in {
            "OPERATOR_ABORT",
            "FIXTURE_FAULT",
            "POWER_CUT_AMBIGUOUS",
            "EXTERNAL_EXECUTOR_FAULT",
            "SIGNED_PHYSICAL_PRECONDITION_MISMATCH",
        }:
            raise CeremonyContractError("quarantine reason code is not allowlisted")
        self._append(
            phase_after=PHASE_QUARANTINED,
            kind="explicit-quarantine",
            payload={"inputSha256": _require_sha256(input_sha256, "quarantine input"), "reasonCode": reason_code},
            now=now,
        )

    def _quarantine_signed_input(
        self, encoded: bytes, reason: str, *, now: datetime
    ) -> None:
        self._append(
            phase_after=PHASE_QUARANTINED,
            kind="explicit-quarantine",
            payload={
                "inputSha256": sha256_bytes(encoded),
                "reasonCode": "SIGNED_PHYSICAL_PRECONDITION_MISMATCH",
                "reasonSha256": sha256_bytes(reason.encode("utf-8")),
            },
            now=now,
        )

    def _reject_replayed_evidence(self, evidence: Mapping[str, object]) -> None:
        nonce = evidence["nonceHex"]
        assert isinstance(nonce, str)
        if nonce in self.snapshot.used_evidence_nonces:
            raise CeremonyContractError("factory evidence nonce was already consumed")

    def _replay(self) -> CeremonySnapshot:
        records = self.journal.read()
        phase = "none"
        head = ZERO_SHA256
        used_tokens: set[str] = set()
        used_nonces: set[str] = set()
        pending_action: str | None = None
        pending_intent: Mapping[str, object] | None = None
        pending_intent_sha256: str | None = None
        latest_runtime: str | None = None
        latest_runtime_frame: str | None = None
        latest_runtime_projection: str | None = None
        latest_authority: str | None = None
        previous_time: datetime | None = None

        for index, raw in enumerate(records):
            event = validate_event_shape(
                raw,
                ceremony_id=str(self.plan["ceremonyIdHex"]),
                plan_sha256=self.plan_sha256,
                sequence=index,
                previous_digest=head,
            )
            event_time = _utc_seconds(event["recordedAtUtc"], "event recordedAtUtc")
            if previous_time is not None and event_time < previous_time:
                _journal_fail("ceremony journal time moved backwards")
            previous_time = event_time
            if event["phaseBefore"] != phase:
                _journal_fail("ceremony journal phase chain is discontinuous")
            kind = event["eventKind"]
            payload = event["payload"]
            try:
                if index == 0:
                    self._replay_genesis(event, payload)
                elif kind == "identity-preflight-confirmed":
                    if phase != PHASE_PLAN_BOUND or event["phaseAfter"] != PHASE_IDENTITY_CONFIRMED:
                        fail("identity preflight phase transition is invalid")
                    evidence = self._replay_evidence(event, payload, "identity-preflight", event_time)
                    self._consume_evidence_nonce(evidence, used_nonces)
                elif kind == "mutation-intent-started":
                    action = payload.get("action") if isinstance(payload, dict) else None
                    if not isinstance(action, str) or action not in ACTION_TRANSITIONS:
                        fail("mutation intent action is invalid")
                    required, pending = ACTION_TRANSITIONS[action]
                    if phase != required or event["phaseAfter"] != pending or pending_action is not None:
                        fail("mutation intent phase transition is invalid")
                    expected_payload = {
                        "action",
                        "approvalCapability",
                        "fixtureEvidence",
                        "semanticIntentionSha256",
                    }
                    record = _require_keys(payload, expected_payload, "mutation intent event payload")
                    fixture_bytes = canonical_json(record["fixtureEvidence"])
                    fixture, fixture_sha = validate_evidence(
                        fixture_bytes,
                        self.plan,
                        self.plan_sha256,
                        self.authorities,
                        expected_kind="mutation-interlock",
                        expected_head=head,
                        expected_sequence=index,
                        now=event_time,
                        expected_action=action,
                    )
                    self._consume_evidence_nonce(fixture, used_nonces)
                    _, semantic_sha = action_semantic_intention(self.plan, action)
                    if record["semanticIntentionSha256"] != semantic_sha:
                        fail("mutation intent semantic digest mismatch")
                    approval, _ = validate_approval(
                        canonical_json(record["approvalCapability"]),
                        self.plan,
                        self.plan_sha256,
                        self.authorities,
                        action=action,
                        approval_kind="mutation",
                        expected_phase=required,
                        expected_head=head,
                        expected_sequence=index,
                        evidence_sha256=fixture_sha,
                        semantic_intention_sha256=semantic_sha,
                        now=event_time,
                        used_token_ids=used_tokens,
                    )
                    self._consume_token(approval, used_tokens)
                    pending_intent, _, pending_intent_sha256 = make_mutation_intent(
                        self.plan,
                        self.plan_sha256,
                        action=action,
                        event_sequence=index,
                        event_sha256=str(event["eventSha256"]),
                        previous_head=head,
                        approval=approval,
                        fixture_evidence=fixture,
                    )
                    pending_action = action
                elif kind == "mutation-readback-confirmed":
                    if pending_action is None or pending_intent_sha256 is None:
                        fail("mutation readback has no pending intent")
                    if event["phaseAfter"] != confirmed_phase_for_action(pending_action):
                        fail("mutation readback phase transition is invalid")
                    record = _require_keys(
                        payload,
                        {"action", "evidence", "intentSha256", "recoveryCapability"},
                        "mutation readback event payload",
                    )
                    if record["action"] != pending_action or record["intentSha256"] != pending_intent_sha256:
                        fail("mutation readback intent binding is invalid")
                    evidence_bytes = canonical_json(record["evidence"])
                    evidence, evidence_sha = validate_evidence(
                        evidence_bytes,
                        self.plan,
                        self.plan_sha256,
                        self.authorities,
                        expected_kind=readback_kind_for_action(pending_action),
                        expected_head=head,
                        expected_sequence=index,
                        now=event_time,
                    )
                    self._consume_evidence_nonce(evidence, used_nonces)
                    validate_signed_readback_payload(
                        readback_kind_for_action(pending_action),
                        evidence["payload"],
                        self.plan,
                        action=pending_action,
                        intent_sha256=pending_intent_sha256,
                    )
                    _, semantic_sha = action_semantic_intention(self.plan, pending_action)
                    recovery, _ = validate_approval(
                        canonical_json(record["recoveryCapability"]),
                        self.plan,
                        self.plan_sha256,
                        self.authorities,
                        action=pending_action,
                        approval_kind="recovery",
                        expected_phase=phase,
                        expected_head=head,
                        expected_sequence=index,
                        evidence_sha256=evidence_sha,
                        semantic_intention_sha256=semantic_sha,
                        now=event_time,
                        used_token_ids=used_tokens,
                    )
                    self._consume_token(recovery, used_tokens)
                    pending_action = None
                    pending_intent = None
                    pending_intent_sha256 = None
                elif kind in {
                    "uart-open-acceptance-confirmed",
                    "post-lock-runtime-confirmed",
                    "factory-authority-readback-confirmed",
                }:
                    transition = {
                        "uart-open-acceptance-confirmed": (
                            PHASE_FLASH_CONFIRMED,
                            PHASE_UART_ACCEPTED,
                            "uart-open-acceptance",
                        ),
                        "post-lock-runtime-confirmed": (
                            PHASE_FINAL_CONFIRMED,
                            PHASE_RUNTIME_CONFIRMED,
                            "post-lock-runtime-acceptance",
                        ),
                        "factory-authority-readback-confirmed": (
                            PHASE_RUNTIME_CONFIRMED,
                            PHASE_AUTHORITY_CONFIRMED,
                            "factory-authority-readback",
                        ),
                    }[kind]
                    required, after, evidence_kind = transition
                    if phase != required or event["phaseAfter"] != after:
                        fail("signed acceptance phase transition is invalid")
                    evidence = self._replay_evidence(event, payload, evidence_kind, event_time)
                    self._consume_evidence_nonce(evidence, used_nonces)
                    validate_signed_readback_payload(
                        evidence_kind,
                        evidence["payload"],
                        self.plan,
                        authorities=self.authorities,
                    )
                    evidence_sha = sha256_bytes(canonical_json(evidence))
                    if evidence_kind == "post-lock-runtime-acceptance":
                        receipt = evidence["payload"]
                        assert isinstance(receipt, dict)
                        if receipt["observedAtUtc"] != evidence["observedAtUtc"]:
                            fail("runtime receipt/evidence times differ")
                        latest_runtime = evidence_sha
                        (
                            latest_runtime_frame,
                            latest_runtime_projection,
                        ) = runtime_receipt_binding_digests(receipt)
                    elif evidence_kind == "factory-authority-readback":
                        receipt = evidence["payload"]
                        assert isinstance(receipt, dict)
                        if receipt["runtimeReceiptEvidenceSha256"] != latest_runtime:
                            fail("factory authority readback runtime receipt link differs")
                        if (
                            receipt["boardRuntimeReceiptFrameSha256"]
                            != latest_runtime_frame
                            or receipt["boardRuntimeReceiptProjectionSha256"]
                            != latest_runtime_projection
                        ):
                            fail(
                                "factory authority readback runtime frame/projection link differs"
                            )
                        latest_authority = evidence_sha
                elif kind == "shipment-release-authorized":
                    if phase != PHASE_AUTHORITY_CONFIRMED or event["phaseAfter"] != PHASE_RELEASED:
                        fail("shipment release phase transition is invalid")
                    record = _require_keys(
                        payload,
                        {"approvalCapability", "semanticIntention"},
                        "shipment release event payload",
                    )
                    semantic = _require_keys(
                        record["semanticIntention"],
                        {"action", "factoryAuthorityEvidenceSha256", "terminalJournalHeadSha256"},
                        "shipment release intention",
                    )
                    if (
                        semantic["action"] != ACTION_RELEASE
                        or semantic["factoryAuthorityEvidenceSha256"] != latest_authority
                        or semantic["terminalJournalHeadSha256"] != head
                    ):
                        fail("shipment release intention binding is invalid")
                    semantic_sha = sha256_bytes(
                        b"RangeLink-v2/factory-release-intention-v1\x00" + canonical_json(semantic)
                    )
                    approval, _ = validate_approval(
                        canonical_json(record["approvalCapability"]),
                        self.plan,
                        self.plan_sha256,
                        self.authorities,
                        action=ACTION_RELEASE,
                        approval_kind="release",
                        expected_phase=PHASE_AUTHORITY_CONFIRMED,
                        expected_head=head,
                        expected_sequence=index,
                        evidence_sha256=str(latest_authority),
                        semantic_intention_sha256=semantic_sha,
                        now=event_time,
                        used_token_ids=used_tokens,
                    )
                    self._consume_token(approval, used_tokens)
                elif kind in {"explicit-quarantine", "signed-physical-mismatch-quarantine"}:
                    if phase in {PHASE_RELEASED, PHASE_QUARANTINED} or event["phaseAfter"] != PHASE_QUARANTINED:
                        fail("quarantine phase transition is invalid")
                    if kind == "explicit-quarantine":
                        if (
                            isinstance(payload, dict)
                            and payload.get("reasonCode")
                            == "SIGNED_PHYSICAL_PRECONDITION_MISMATCH"
                        ):
                            record = _require_keys(
                                payload,
                                {"inputSha256", "reasonCode", "reasonSha256"},
                                "signed precondition quarantine payload",
                            )
                            _require_sha256(record["reasonSha256"], "quarantine reason")
                        else:
                            record = _require_keys(
                                payload,
                                {"inputSha256", "reasonCode"},
                                "quarantine payload",
                            )
                        _require_sha256(record["inputSha256"], "quarantine input")
                    else:
                        record = _require_keys(
                            payload,
                            {"evidence", "reasonCode", "reasonSha256"},
                            "signed mismatch quarantine payload",
                        )
                        _require_sha256(record["reasonSha256"], "quarantine reason")
                        # The event is terminal even if a newer implementation no
                        # longer understands the mismatching payload semantics.
                else:
                    fail("ceremony journal event kind is unknown")
            except SignedMismatch as error:
                _journal_fail(f"journal contains an unquarantined signed mismatch: {error}")
            except CeremonyContractError as error:
                _journal_fail(str(error))
            phase = str(event["phaseAfter"])
            head = str(event["eventSha256"])

        return CeremonySnapshot(
            phase=phase,
            sequence=len(records) - 1,
            head_sha256=head,
            used_token_ids=frozenset(used_tokens),
            used_evidence_nonces=frozenset(used_nonces),
            pending_action=pending_action,
            pending_intent_sha256=pending_intent_sha256,
            pending_intent=pending_intent,
            latest_runtime_evidence_sha256=latest_runtime,
            latest_runtime_frame_sha256=latest_runtime_frame,
            latest_runtime_projection_sha256=latest_runtime_projection,
            latest_authority_evidence_sha256=latest_authority,
        )

    def _replay_genesis(self, event: Mapping[str, object], payload: object) -> None:
        if (
            event["sequence"] != 0
            or event["previousEventSha256"] != ZERO_SHA256
            or event["phaseBefore"] != "none"
            or event["phaseAfter"] != PHASE_PLAN_BOUND
            or event["eventKind"] != "plan-bound"
        ):
            fail("ceremony journal genesis is invalid")
        record = _require_keys(payload, {"planSignatureSha256", "planTbsSha256"}, "genesis payload")
        signature = self.plan["signatureHex"]
        assert isinstance(signature, str)
        expected_tbs = {key: value for key, value in self.plan.items() if key != "signatureHex"}
        if (
            record["planSignatureSha256"] != sha256_bytes(bytes.fromhex(signature))
            or record["planTbsSha256"] != sha256_bytes(canonical_json(expected_tbs))
        ):
            fail("ceremony journal genesis plan binding mismatch")

    def _replay_evidence(
        self,
        event: Mapping[str, object],
        payload: object,
        kind: str,
        now: datetime,
    ) -> dict[str, object]:
        expected_keys = {"evidence"} if kind == "identity-preflight" else {"evidence", "evidenceSha256"}
        record = _require_keys(payload, expected_keys, f"{kind} event payload")
        encoded = canonical_json(record["evidence"])
        evidence, digest = validate_evidence(
            encoded,
            self.plan,
            self.plan_sha256,
            self.authorities,
            expected_kind=kind,
            expected_head=str(event["previousEventSha256"]),
            expected_sequence=int(event["sequence"]),
            now=now,
        )
        if "evidenceSha256" in record and record["evidenceSha256"] != digest:
            fail("signed acceptance event evidence digest mismatch")
        return evidence

    @staticmethod
    def _consume_evidence_nonce(evidence: Mapping[str, object], used: set[str]) -> None:
        nonce = evidence["nonceHex"]
        assert isinstance(nonce, str)
        if nonce in used:
            fail("ceremony journal reuses an evidence nonce")
        used.add(nonce)

    @staticmethod
    def _consume_token(token: Mapping[str, object], used: set[str]) -> None:
        token_id = token["tokenIdHex"]
        assert isinstance(token_id, str)
        if token_id in used:
            fail("ceremony journal reuses an approval token")
        used.add(token_id)


def summarize(executor: FactoryCeremonyExecutor) -> dict[str, object]:
    snapshot = executor.snapshot
    return {
        "ceremonyIdHex": executor.plan["ceremonyIdHex"],
        "headSha256": snapshot.head_sha256,
        "hardwareBackendIncluded": False,
        "pendingAction": snapshot.pending_action,
        "phase": snapshot.phase,
        "planSha256": executor.plan_sha256,
        "recoveryRequired": snapshot.recovery_required,
        "sequence": snapshot.sequence,
    }
