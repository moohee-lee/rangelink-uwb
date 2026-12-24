from __future__ import annotations

import copy
import json
import sys
import unittest
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from protocol.reference.errors import (  # noqa: E402
    ConflictError,
    ExpiredError,
    OutOfOrderError,
    ReplayError,
    ValidationError,
)
from protocol.reference.lan import (  # noqa: E402
    EnvelopeValidator,
    LanVersionState,
    LanReplayGuard,
    OperationCache,
    PairingClaimStore,
    ReceiptWal,
    RegistrationReconciler,
    b64url_encode,
    canonical_json,
    json_node_count,
    lan_operation_hash,
    materialize_controller_proof,
    parse_json,
    registration_decision_operation_preimage,
    select_lan_protocol,
    threshold_set_operation_preimage,
    upgrade_transition_hash,
    upgrade_transition_preimage,
    validate_claim_result_binding,
    validate_hello_result_binding,
    validate_post_hello_snapshot,
)


NOW = 1_000_000
BOARD_ID = b"B" * 16
PAIRING_ID = b"P" * 16
PAIRING_TOKEN = b"T" * 32
SESSION_NONCE = b"N" * 16
CLAIM_CODE = b"C" * 16


def uid(number: int) -> str:
    return str(uuid.UUID(int=number))


def envelope(
    message_type: str,
    payload: dict,
    *,
    sequence: int,
    epoch: int = 7,
    key_id: int = 3,
    message_id: int = 1,
    correlation_id: str | None = None,
    session_nonce: bytes = SESSION_NONCE,
    sent_at: int = NOW,
    expires_at: int = NOW + 30_000,
    minor: int = 0,
) -> dict:
    return {
        "protocol": {"major": 2, "minor": minor},
        "type": message_type,
        "messageId": uid(message_id),
        "correlationId": correlation_id,
        "boardId": b64url_encode(BOARD_ID),
        "pairingCredentialId": b64url_encode(PAIRING_ID),
        "keyId": str(key_id),
        "epoch": str(epoch),
        "sequence": str(sequence),
        "sessionNonce": b64url_encode(session_nonce),
        "sentAtMs": str(sent_at),
        "expiresAtMs": str(expires_at),
        "payload": payload,
    }


def hello_request(
    *,
    sequence: int = 1,
    message_id: int = 10,
    token: bytes = PAIRING_TOKEN,
    minor: int = 0,
    supported_protocol: dict | None = None,
    receipt_epoch: int = 7,
    acknowledged_generation: int = 0,
    reconcile_intents: list[dict] | None = None,
    session_nonce: bytes = SESSION_NONCE,
    sent_at: int = NOW,
    expires_at: int = NOW + 30_000,
) -> dict:
    payload = {
        "pairingCredentialId": b64url_encode(PAIRING_ID),
        "controllerProof": b64url_encode(b"\0" * 32),
        "challengeNonce": b64url_encode(session_nonce),
        "supportedProtocol": supported_protocol or {"major": 2, "minor": 0},
    }
    if minor == 1:
        payload.update(
            receiptEpoch=str(receipt_epoch),
            acknowledgedReceiptGeneration=str(acknowledged_generation),
            reconcileIntents=reconcile_intents or [],
        )
    value = envelope(
        "hello.request",
        payload,
        sequence=sequence,
        message_id=message_id,
        minor=minor,
        session_nonce=session_nonce,
        sent_at=sent_at,
        expires_at=expires_at,
    )
    return materialize_controller_proof(
        value, pairing_token=token, credential_generation=1
    )


def control_hello_request(
    *,
    minor: int = 0,
    message_id: int = 10,
    transition_id: str = "00000000-0000-4000-8000-000000000900",
    controller_epoch: int = 11,
    controller_generation: int = 12,
    credential_generation: int = 1,
    receipt_epoch: int = 7,
    acknowledged_generation: int = 0,
    reconcile_intents: list[dict] | None = None,
    session_nonce: bytes = SESSION_NONCE,
    sent_at: int = NOW,
    expires_at: int = NOW + 30_000,
) -> dict:
    value = hello_request(
        sequence=0,
        message_id=message_id,
        minor=minor,
        supported_protocol={"major": 2, "baselineMinor": 0, "maxMinor": 1},
        receipt_epoch=receipt_epoch,
        acknowledged_generation=acknowledged_generation,
        reconcile_intents=reconcile_intents,
        session_nonce=session_nonce,
        sent_at=sent_at,
        expires_at=expires_at,
    )
    value["payload"].update(
        transitionId=transition_id,
        transitionHash="pending",
        controllerEpoch=str(controller_epoch),
        controllerGeneration=str(controller_generation),
        credentialGeneration=str(credential_generation),
    )
    value["payload"]["transitionHash"] = b64url_encode(upgrade_transition_hash(value))
    return materialize_controller_proof(
        value,
        pairing_token=PAIRING_TOKEN,
        credential_generation=credential_generation,
    )


def registration_record(
    *,
    state: str,
    status_generation: int,
    record_id: int = 100,
    registration_id: bytes = b"R" * 16,
    device_id: bytes = b"D" * 16,
) -> dict:
    return {
        "recordId": uid(record_id),
        "registrationId": b64url_encode(registration_id),
        "deviceId": b64url_encode(device_id),
        "fingerprint": b64url_encode(b"F" * 32),
        "alias": "Garage Door",
        "aliasValidated": True,
        "state": state,
        "statusGeneration": str(status_generation),
        "credentialGeneration": "1" if state == "approved" else "0",
        "boardRevision": str(status_generation),
        "policyRevision": str(status_generation),
        "thresholdMm": 1500,
        "updatedAtMs": str(NOW),
    }


def threshold_payload(*, request_id: int = 200, threshold: int = 1500) -> dict:
    return {
        "recordId": uid(201),
        "requestId": uid(request_id),
        "registrationId": b64url_encode(b"R" * 16),
        "deviceId": b64url_encode(b"D" * 16),
        "thresholdMm": threshold,
        "expectedStatusGeneration": "2",
        "policyRevision": "2",
    }


class PairingClaimAndHelloTests(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = EnvelopeValidator(
            expected_board_id=BOARD_ID,
            expected_pairing_credential_id=PAIRING_ID,
            expected_pairing_token=PAIRING_TOKEN,
        )

    def test_button_pairing_has_no_code_and_preserves_one_owner_and_window(self) -> None:
        value = envelope("pairing.button.request", {
            "pairingCredentialId": b64url_encode(PAIRING_ID),
            "challengeNonce": b64url_encode(SESSION_NONCE),
            "supportedProtocol": {"major": 2, "minor": 0},
        }, sequence=0, epoch=0, key_id=0)
        request = self.validator.validate(value, now_ms=NOW)
        store = PairingClaimStore(pairing_credential_id=b"F" * 16,
                                  claim_code=CLAIM_CODE, window_expires_at_ms=NOW + 100)
        kwargs = dict(pairing_token=PAIRING_TOKEN, key_id=3, board_epoch=7, credential_generation=1)
        with self.assertRaises(ExpiredError):
            store.consume(request, now_ms=NOW + 101, **kwargs)
        payload = store.consume(request, now_ms=NOW + 1, **kwargs)
        self.assertEqual(payload["pairingCredentialId"], b64url_encode(PAIRING_ID))
        with self.assertRaises(ReplayError):
            store.consume(request, now_ms=NOW + 2, **kwargs)
        result = self.validator.validate(envelope("pairing.claim.result", payload,
            sequence=0, epoch=0, key_id=3, correlation_id=value["messageId"]), now_ms=NOW + 1)
        validate_claim_result_binding(request, result)
        forbidden = copy.deepcopy(value)
        forbidden["payload"]["claimCode"] = b64url_encode(CLAIM_CODE)
        with self.assertRaises(ValidationError):
            self.validator.validate(forbidden, now_ms=NOW)
        for field, invalid in (("keyId", "1"), ("sequence", "1"),
                               ("correlationId", uid(9))):
            changed = copy.deepcopy(value); changed[field] = invalid
            with self.assertRaises(ValidationError):
                self.validator.validate(changed, now_ms=NOW)

    def test_physical_claim_is_single_use_bound_and_then_hello_authenticates(self) -> None:
        challenge = b"Q" * 16
        claim_request_value = envelope(
            "pairing.claim.request",
            {
                "pairingCredentialId": b64url_encode(PAIRING_ID),
                "claimCode": b64url_encode(CLAIM_CODE),
                "challengeNonce": b64url_encode(challenge),
                "supportedProtocol": {"major": 2, "minor": 0},
            },
            sequence=0,
            epoch=0,
            key_id=0,
            message_id=1,
            session_nonce=challenge,
        )
        request = self.validator.validate(claim_request_value, now_ms=NOW)
        store = PairingClaimStore(
            pairing_credential_id=PAIRING_ID,
            claim_code=CLAIM_CODE,
            window_expires_at_ms=NOW + 120_000,
        )
        result_payload = store.consume(
            request,
            now_ms=NOW + 1,
            pairing_token=PAIRING_TOKEN,
            key_id=3,
            board_epoch=7,
            credential_generation=1,
        )
        self.assertTrue(store.consumed)
        with self.assertRaises(ReplayError):
            store.consume(
                request,
                now_ms=NOW + 2,
                pairing_token=PAIRING_TOKEN,
                key_id=3,
                board_epoch=7,
                credential_generation=1,
            )

        claim_result = envelope(
            "pairing.claim.result",
            result_payload,
            sequence=0,
            epoch=0,
            key_id=3,
            message_id=2,
            correlation_id=claim_request_value["messageId"],
            session_nonce=challenge,
        )
        validated_result = self.validator.validate(claim_result, now_ms=NOW + 1)
        self.assertEqual(validated_result.sequence, 0)
        validate_claim_result_binding(request, validated_result)

        hello_request_value = hello_request()
        authenticated_hello = self.validator.validate(hello_request_value, now_ms=NOW)
        self.assertEqual(authenticated_hello.sequence, 1)
        hello_result = envelope(
            "hello.result",
            {
                "pairingCredentialId": b64url_encode(PAIRING_ID),
                "challengeNonce": b64url_encode(SESSION_NONCE),
                "pairingAuthenticated": True,
                "boardEpoch": "7",
                "boardRevision": "10",
                "credentialGeneration": "1",
                "supportedProtocol": {"major": 2, "minor": 0},
            },
            sequence=1,
            message_id=11,
            correlation_id=hello_request_value["messageId"],
        )
        validated_hello_result = self.validator.validate(hello_result, now_ms=NOW)
        self.assertEqual(validated_hello_result.epoch, 7)
        validate_hello_result_binding(authenticated_hello, validated_hello_result)

        snapshot_value = envelope(
            "snapshot",
            {
                "boardRevision": "10",
                "policyRevision": "4",
                "registrations": [],
                "revocationTombstones": [],
            },
            sequence=2,
            message_id=12,
            correlation_id=hello_result["messageId"],
        )
        validated_snapshot = self.validator.validate(snapshot_value, now_ms=NOW)
        validate_post_hello_snapshot(validated_hello_result, validated_snapshot)

        wrong_binding = copy.deepcopy(snapshot_value)
        wrong_binding["correlationId"] = uid(999)
        with self.assertRaises(ValidationError):
            validate_post_hello_snapshot(
                validated_hello_result,
                self.validator.validate(wrong_binding, now_ms=NOW),
            )

    def test_wrong_claim_rate_limit_expiry_token_size_and_binding_fail(self) -> None:
        challenge = b"Q" * 16
        wrong_request = envelope(
            "pairing.claim.request",
            {
                "pairingCredentialId": b64url_encode(PAIRING_ID),
                "claimCode": b64url_encode(b"X" * 16),
                "challengeNonce": b64url_encode(challenge),
                "supportedProtocol": {"major": 2, "minor": 0},
            },
            sequence=0,
            epoch=0,
            key_id=0,
            session_nonce=challenge,
        )
        validated = self.validator.validate(wrong_request, now_ms=NOW)
        store = PairingClaimStore(
            pairing_credential_id=PAIRING_ID,
            claim_code=CLAIM_CODE,
            window_expires_at_ms=NOW + 10,
            maximum_failed_attempts=2,
        )
        for _ in range(2):
            with self.assertRaises(ValidationError):
                store.consume(
                    validated,
                    now_ms=NOW,
                    pairing_token=PAIRING_TOKEN,
                    key_id=3,
                    board_epoch=7,
                    credential_generation=1,
                )
        with self.assertRaises(ExpiredError):
            store.consume(
                validated,
                now_ms=NOW,
                pairing_token=PAIRING_TOKEN,
                key_id=3,
                board_epoch=7,
                credential_generation=1,
            )

        short_token = hello_request()
        short_token["payload"]["controllerProof"] = b64url_encode(b"S" * 16)
        with self.assertRaises(ValidationError):
            self.validator.validate(short_token, now_ms=NOW)
        wrong_challenge = hello_request()
        wrong_challenge["payload"]["challengeNonce"] = b64url_encode(b"Z" * 16)
        with self.assertRaises(ValidationError):
            self.validator.validate(wrong_challenge, now_ms=NOW)

    def test_token_is_forbidden_recursively_outside_two_message_types(self) -> None:
        payload = {
            "recordId": uid(20),
            "requestId": uid(21),
            "registrationId": b64url_encode(b"R" * 16),
            "deviceId": b64url_encode(b"D" * 16),
            "fingerprint": b64url_encode(b"F" * 32),
            "alias": "Door",
            "aliasValidated": True,
            "capabilities": {"pairingToken": b64url_encode(PAIRING_TOKEN)},
            "statusGeneration": "1",
            "boardRevision": "1",
        }
        with self.assertRaises(ValidationError):
            self.validator.validate(
                envelope("registration.pending", payload, sequence=2, message_id=22),
                now_ms=NOW,
            )


class Lan21NegotiationAndReceiptTests(unittest.TestCase):
    RANGE = {"major": 2, "baselineMinor": 0, "maxMinor": 1}

    def _hello_result(
        self,
        request: dict,
        *,
        minor: int,
        selected_minor: int | None,
        message_id: int,
        server_supported: dict | None = None,
        receipt_epoch: int = 7,
        session_nonce: bytes = SESSION_NONCE,
        sent_at: int = NOW,
        expires_at: int = NOW + 30_000,
        transition_state: str | None = None,
        result_sequence: int | None = None,
    ) -> dict:
        payload = {
            "pairingCredentialId": b64url_encode(PAIRING_ID),
            "challengeNonce": b64url_encode(session_nonce),
            "pairingAuthenticated": True,
            "boardEpoch": "7",
            "boardRevision": "10",
            "credentialGeneration": "1",
            "supportedProtocol": server_supported or self.RANGE,
        }
        if selected_minor is not None:
            payload["selectedProtocol"] = {"major": 2, "minor": selected_minor}
            payload["receiptEpoch"] = str(receipt_epoch)
        request_sequence = int(request["sequence"])
        sequence = 0 if request_sequence == 0 else (result_sequence or 1)
        if request_sequence == 0:
            for field in (
                "transitionId", "transitionHash", "controllerEpoch",
                "controllerGeneration",
            ):
                payload[field] = request["payload"][field]
            payload["transitionState"] = transition_state or (
                "PREPARED_TARGET" if minor == 0 else "ACTIVE_TARGET"
            )
        return envelope(
            "hello.result",
            payload,
            sequence=sequence,
            message_id=message_id,
            correlation_id=request["messageId"],
            minor=minor,
            session_nonce=session_nonce,
            sent_at=sent_at,
            expires_at=expires_at,
        )

    @staticmethod
    def _intent(number: int, operation_type: str = "registration.decision") -> dict:
        return {
            "operationType": operation_type,
            "operationId": uid(number),
            "operationHash": b64url_encode(bytes([number % 251 + 1]) * 32),
        }

    def test_bootstrap_selects_highest_persists_closes_and_reconnects_at_21(self) -> None:
        validator20 = EnvelopeValidator(
            expected_board_id=BOARD_ID,
            expected_pairing_credential_id=PAIRING_ID,
            expected_pairing_token=PAIRING_TOKEN,
        )
        compatibility_value = hello_request(message_id=298)
        compatibility = validator20.validate(compatibility_value, now_ms=NOW)
        compatibility_result = validator20.validate(
            self._hello_result(
                compatibility_value,
                minor=0,
                selected_minor=None,
                message_id=299,
                server_supported={"major": 2, "minor": 0},
            ),
            now_ms=NOW,
        )
        compatibility_snapshot = validator20.validate(
            envelope(
                "snapshot",
                {
                    "boardRevision": "10",
                    "policyRevision": "10",
                    "registrations": [],
                    "revocationTombstones": [],
                },
                sequence=2,
                message_id=297,
                correlation_id=compatibility_result.message_id,
            ),
            now_ms=NOW,
        )
        state = LanVersionState()
        state.establish_compatibility(
            compatibility, compatibility_result, compatibility_snapshot
        )
        self.assertEqual(state.transition_state, "ACTIVE_BASELINE")

        bootstrap_value = control_hello_request(message_id=300)
        bootstrap = validator20.validate(bootstrap_value, now_ms=NOW)
        state.begin_upgrade_probe(bootstrap)
        self.assertEqual(state.transition_state, "PROBE_IN_FLIGHT")
        result_value = self._hello_result(
            bootstrap_value, minor=0, selected_minor=1, message_id=301
        )
        result = validator20.validate(result_value, now_ms=NOW)
        decision = state.complete_authenticated_hello(bootstrap, result)
        self.assertEqual(decision.selected_minor, 1)
        self.assertEqual(decision.receipt_epoch, 7)
        self.assertTrue(decision.reconnect_required)
        self.assertEqual(state.persisted_minor, 1)
        self.assertEqual(state.receipt_epoch, 7)
        self.assertEqual(state.transition_state, "PREPARED_TARGET")
        self.assertEqual(state.accepted_hello_minors, frozenset((0, 1)))

        forbidden_snapshot = validator20.validate(
            envelope(
                "snapshot",
                {
                    "boardRevision": "10",
                    "policyRevision": "10",
                    "registrations": [],
                    "revocationTombstones": [],
                },
                sequence=2,
                message_id=302,
                correlation_id=result_value["messageId"],
            ),
            now_ms=NOW,
        )
        with self.assertRaisesRegex(ValidationError, "sequence-zero"):
            validate_post_hello_snapshot(result, forbidden_snapshot)

        validator21 = EnvelopeValidator(
            expected_board_id=BOARD_ID,
            expected_pairing_credential_id=PAIRING_ID,
            expected_pairing_token=PAIRING_TOKEN,
            expected_lan_minor=1,
        )
        commit_value = control_hello_request(
            minor=1,
            message_id=303,
            transition_id=bootstrap_value["payload"]["transitionId"],
            receipt_epoch=7,
            acknowledged_generation=0,
            reconcile_intents=[],
        )
        commit = validator21.validate(commit_value, now_ms=NOW)
        commit_result_value = self._hello_result(
            commit_value, minor=1, selected_minor=1, message_id=304
        )
        commit_result = validator21.validate(commit_result_value, now_ms=NOW)
        decision = state.complete_authenticated_hello(commit, commit_result)
        self.assertFalse(decision.reconnect_required)
        self.assertTrue(decision.close_required)
        self.assertEqual(decision.receipt_epoch, 7)
        self.assertEqual(state.transition_state, "ACTIVE_TARGET")

        application_value = hello_request(
            sequence=2,
            minor=1,
            supported_protocol=self.RANGE,
            message_id=320,
            receipt_epoch=7,
            acknowledged_generation=4,
            reconcile_intents=[],
        )
        application = validator21.validate(application_value, now_ms=NOW)
        application_result_value = self._hello_result(
            application_value,
            minor=1,
            selected_minor=1,
            message_id=321,
            result_sequence=3,
        )
        application_result = validator21.validate(application_result_value, now_ms=NOW)
        state.complete_authenticated_hello(application, application_result)
        snapshot = validator21.validate(
            envelope(
                "snapshot",
                {
                    "boardRevision": "10",
                    "policyRevision": "10",
                    "registrations": [],
                    "revocationTombstones": [],
                    "receiptEpoch": "7",
                    "receiptGeneration": "4",
                    "intentReceipts": [],
                },
                sequence=4,
                message_id=305,
                correlation_id=application_result_value["messageId"],
                minor=1,
            ),
            now_ms=NOW,
        )
        validate_post_hello_snapshot(application_result, snapshot, application)

    def test_sequence_zero_transition_survives_result_loss_expiry_and_restart(self) -> None:
        validator20 = EnvelopeValidator(
            expected_pairing_token=PAIRING_TOKEN, expected_lan_minor=0
        )
        validator21 = EnvelopeValidator(
            expected_pairing_token=PAIRING_TOKEN, expected_lan_minor=1
        )
        board = LanVersionState(role="board", persisted_minor=0)
        edge = LanVersionState(persisted_minor=0)
        c2_value = control_hello_request(message_id=360)
        c2 = validator20.validate(c2_value, now_ms=NOW)
        edge.begin_upgrade_probe(c2)
        c2_result_value = self._hello_result(
            c2_value, minor=0, selected_minor=1, message_id=361
        )
        c2_result = validator20.validate(c2_result_value, now_ms=NOW)

        request_floor = LanReplayGuard(b64url_encode(PAIRING_ID), 7, next_sequence=2)
        with self.assertRaisesRegex(ValidationError, "outside application"):
            request_floor.accept(c2)
        self.assertEqual(request_floor.next_sequence, 2)

        board.complete_authenticated_hello(c2, c2_result)
        self.assertEqual(board.transition_state, "PREPARED_TARGET")
        self.assertEqual(edge.transition_state, "PROBE_IN_FLIGHT")

        later = NOW + 31_000
        fresh_nonce = b"X" * 16
        c2_retry_value = control_hello_request(
            message_id=362,
            transition_id=c2_value["payload"]["transitionId"],
            session_nonce=fresh_nonce,
            sent_at=later,
            expires_at=later + 30_000,
        )
        self.assertEqual(
            c2_retry_value["payload"]["transitionHash"],
            c2_value["payload"]["transitionHash"],
        )
        c2_retry = validator20.validate(c2_retry_value, now_ms=later)
        c2_retry_result_value = self._hello_result(
            c2_retry_value,
            minor=0,
            selected_minor=1,
            message_id=363,
            session_nonce=fresh_nonce,
            sent_at=later,
            expires_at=later + 30_000,
        )
        c2_retry_result = validator20.validate(c2_retry_result_value, now_ms=later)

        board = LanVersionState.restore(board.export_state())
        edge = LanVersionState.restore(edge.export_state())
        board.complete_authenticated_hello(c2_retry, c2_retry_result)
        edge.complete_authenticated_hello(c2_retry, c2_retry_result)
        self.assertEqual(board.transition_state, "PREPARED_TARGET")
        self.assertEqual(edge.transition_state, "PREPARED_TARGET")

        c3_time = later + 1_000
        c3_nonce = b"Y" * 16
        c3_value = control_hello_request(
            minor=1,
            message_id=364,
            transition_id=c2_value["payload"]["transitionId"],
            receipt_epoch=7,
            session_nonce=c3_nonce,
            sent_at=c3_time,
            expires_at=c3_time + 30_000,
        )
        self.assertEqual(
            c3_value["payload"]["transitionHash"],
            c2_value["payload"]["transitionHash"],
        )
        c3 = validator21.validate(c3_value, now_ms=c3_time)
        c3_with_intent = control_hello_request(
            minor=1,
            message_id=369,
            transition_id=c2_value["payload"]["transitionId"],
            receipt_epoch=7,
            reconcile_intents=[self._intent(369)],
            session_nonce=c3_nonce,
            sent_at=c3_time,
            expires_at=c3_time + 30_000,
        )
        with self.assertRaisesRegex(ValidationError, "cannot acknowledge or reconcile"):
            validator21.validate(c3_with_intent, now_ms=c3_time)
        c3_result_value = self._hello_result(
            c3_value,
            minor=1,
            selected_minor=1,
            message_id=365,
            session_nonce=c3_nonce,
            sent_at=c3_time,
            expires_at=c3_time + 30_000,
        )
        c3_result = validator21.validate(c3_result_value, now_ms=c3_time)
        board.complete_authenticated_hello(c3, c3_result)
        self.assertEqual(board.transition_state, "ACTIVE_TARGET")
        self.assertEqual(edge.transition_state, "PREPARED_TARGET")

        status_time = c3_time + 31_000
        status_nonce = b"Z" * 16
        c3_status_value = control_hello_request(
            minor=1,
            message_id=366,
            transition_id=c2_value["payload"]["transitionId"],
            receipt_epoch=7,
            session_nonce=status_nonce,
            sent_at=status_time,
            expires_at=status_time + 30_000,
        )
        c3_status = validator21.validate(c3_status_value, now_ms=status_time)
        c3_status_result_value = self._hello_result(
            c3_status_value,
            minor=1,
            selected_minor=1,
            message_id=367,
            session_nonce=status_nonce,
            sent_at=status_time,
            expires_at=status_time + 30_000,
        )
        c3_status_result = validator21.validate(
            c3_status_result_value, now_ms=status_time
        )
        board = LanVersionState.restore(board.export_state())
        edge = LanVersionState.restore(edge.export_state())
        board.complete_authenticated_hello(c3_status, c3_status_result)
        edge.complete_authenticated_hello(c3_status, c3_status_result)
        self.assertEqual(board.transition_state, "ACTIVE_TARGET")
        self.assertEqual(edge.transition_state, "ACTIVE_TARGET")
        self.assertEqual(request_floor.next_sequence, 2)

        stale_edge = LanVersionState(persisted_minor=0)
        stale_edge.begin_upgrade_probe(c2)
        active_status_value = self._hello_result(
            c2_retry_value,
            minor=0,
            selected_minor=1,
            message_id=368,
            transition_state="ACTIVE_TARGET",
            session_nonce=fresh_nonce,
            sent_at=later,
            expires_at=later + 30_000,
        )
        active_status = validator20.validate(active_status_value, now_ms=later)
        stale_edge.complete_authenticated_hello(c2_retry, active_status)
        self.assertEqual(stale_edge.transition_state, "PREPARED_TARGET")
        stale_edge.complete_authenticated_hello(c3_status, c3_status_result)
        self.assertEqual(stale_edge.transition_state, "ACTIVE_TARGET")

        unarmed_edge = LanVersionState(persisted_minor=0)
        with self.assertRaisesRegex(ValidationError, "PROBE_IN_FLIGHT"):
            unarmed_edge.complete_authenticated_hello(c2, c2_result)

        baseline_board = LanVersionState(role="board", persisted_minor=0)
        with self.assertRaisesRegex(ValidationError, "skipped"):
            baseline_board.complete_authenticated_hello(c2_retry, active_status)

        with self.assertRaisesRegex(ValidationError, "PREPARED_TARGET"):
            LanVersionState(role="board", persisted_minor=0).complete_authenticated_hello(
                c3, c3_result
            )
        with self.assertRaisesRegex(ValidationError, "PREPARED_TARGET"):
            LanVersionState(persisted_minor=0).complete_authenticated_hello(
                c3, c3_result
            )

        lost_terminal = board.export_state()
        lost_terminal["transitionDescriptor"] = None
        with self.assertRaisesRegex(ValidationError, "terminal descriptor"):
            LanVersionState.restore(lost_terminal)

        changed_binding = control_hello_request(
            message_id=369,
            transition_id=c2_value["payload"]["transitionId"],
            controller_generation=13,
        )
        changed = validator20.validate(changed_binding, now_ms=NOW)
        changed_result = validator20.validate(
            self._hello_result(
                changed_binding,
                minor=0,
                selected_minor=1,
                message_id=370,
                transition_state="ACTIVE_TARGET",
            ),
            now_ms=NOW,
        )
        binding_edge = LanVersionState(persisted_minor=0)
        binding_edge.begin_upgrade_probe(c2)
        with self.assertRaisesRegex(ConflictError, "durable transition"):
            binding_edge.complete_authenticated_hello(changed, changed_result)

    def test_application_hello_gap_recovery_never_accepts_control_sequence(self) -> None:
        validator = EnvelopeValidator(
            expected_pairing_credential_id=PAIRING_ID,
            expected_pairing_token=PAIRING_TOKEN,
            expected_lan_minor=0,
        )
        control = validator.validate(control_hello_request(message_id=370), now_ms=NOW)
        guard = LanReplayGuard(b64url_encode(PAIRING_ID), 7, next_sequence=2)
        with self.assertRaisesRegex(ValidationError, "outside application"):
            guard.accept_authenticated_hello(control, now_ms=NOW)
        self.assertEqual(guard.next_sequence, 2)

        original_value = hello_request(sequence=2, message_id=371)
        original = validator.validate(original_value, now_ms=NOW)
        guard.accept_authenticated_hello(original, now_ms=NOW, result={"ok": True})
        with self.assertRaises(ExpiredError):
            guard.accept_authenticated_hello(original, now_ms=NOW + 30_001)

        later = NOW + 31_000
        fresh_value = hello_request(
            sequence=3,
            message_id=372,
            session_nonce=b"Q" * 16,
            sent_at=later,
            expires_at=later + 30_000,
        )
        fresh = validator.validate(fresh_value, now_ms=later)
        self.assertFalse(
            guard.accept_authenticated_hello(fresh, now_ms=later).forward_gap_recovered
        )
        missed_guard = LanReplayGuard(
            b64url_encode(PAIRING_ID), 7, next_sequence=2
        )
        recovered = missed_guard.accept_authenticated_hello(fresh, now_ms=later)
        self.assertTrue(recovered.forward_gap_recovered)
        self.assertEqual(missed_guard.next_sequence, 4)

        result_value = self._hello_result(
            fresh_value,
            minor=0,
            selected_minor=None,
            message_id=373,
            server_supported={"major": 2, "minor": 0},
            result_sequence=5,
            session_nonce=b"Q" * 16,
            sent_at=later,
            expires_at=later + 30_000,
        )
        result = validator.validate(result_value, now_ms=later)
        board_to_edge = LanReplayGuard(
            b64url_encode(PAIRING_ID), 7, next_sequence=3
        )
        result_recovery = board_to_edge.accept_correlated_hello_result(
            fresh, result, now_ms=later
        )
        self.assertTrue(result_recovery.forward_gap_recovered)
        self.assertEqual(board_to_edge.next_sequence, 6)

        unsolicited_value = copy.deepcopy(result_value)
        unsolicited_value["correlationId"] = uid(999)
        unsolicited = validator.validate(unsolicited_value, now_ms=later)
        with self.assertRaisesRegex(ValidationError, "correlate"):
            LanReplayGuard(
                b64url_encode(PAIRING_ID), 7, next_sequence=3
            ).accept_correlated_hello_result(fresh, unsolicited, now_ms=later)

    def test_old_peer_fallback_preserves_application_floor_and_needs_snapshot(self) -> None:
        validator = EnvelopeValidator(
            expected_pairing_token=PAIRING_TOKEN, expected_lan_minor=0
        )
        legacy_request_value = hello_request(sequence=2, message_id=312)
        legacy_request = validator.validate(legacy_request_value, now_ms=NOW)
        bad_range_result_value = self._hello_result(
            legacy_request_value, minor=0, selected_minor=0, message_id=313
        )
        with self.assertRaisesRegex(ValidationError, "fields differ"):
            validator.validate(bad_range_result_value, now_ms=NOW)

        control_value = control_hello_request(message_id=314)
        control = validator.validate(control_value, now_ms=NOW)
        bad_legacy_result_value = self._hello_result(
            control_value,
            minor=0,
            selected_minor=None,
            message_id=315,
            server_supported={"major": 2, "minor": 0},
        )
        with self.assertRaisesRegex(ValidationError, "fields differ"):
            validator.validate(bad_legacy_result_value, now_ms=NOW)

        old_peer_floor = LanReplayGuard(
            b64url_encode(PAIRING_ID), 7, next_sequence=2
        )
        with self.assertRaisesRegex(ValidationError, "outside application"):
            old_peer_floor.accept(control)
        self.assertEqual(old_peer_floor.next_sequence, 2)
        self.assertFalse(old_peer_floor.accept(legacy_request).duplicate)
        self.assertEqual(old_peer_floor.next_sequence, 3)

        state = LanVersionState(persisted_minor=0)
        state.begin_upgrade_probe(control)
        fallback_result_value = self._hello_result(
            legacy_request_value,
            minor=0,
            selected_minor=None,
            message_id=316,
            server_supported={"major": 2, "minor": 0},
        )
        fallback_result = validator.validate(fallback_result_value, now_ms=NOW)
        fallback_snapshot = validator.validate(
            envelope(
                "snapshot",
                {
                    "boardRevision": "10",
                    "policyRevision": "10",
                    "registrations": [],
                    "revocationTombstones": [],
                },
                sequence=2,
                message_id=317,
                correlation_id=fallback_result_value["messageId"],
            ),
            now_ms=NOW,
        )
        state = LanVersionState.restore(state.export_state())
        state.confirm_legacy_fallback(
            legacy_request, fallback_result, fallback_snapshot
        )
        self.assertEqual(state.transition_state, "ACTIVE_BASELINE")
        self.assertIsNone(state.transition_descriptor)

        prepared_board = LanVersionState(role="board", persisted_minor=0)
        prepared_result = validator.validate(
            self._hello_result(
                control_value, minor=0, selected_minor=1, message_id=318
            ),
            now_ms=NOW,
        )
        prepared_board.complete_authenticated_hello(control, prepared_result)
        with self.assertRaisesRegex(ValidationError, "sequence-zero"):
            prepared_board.complete_authenticated_hello(
                legacy_request, fallback_result
            )

    def test_invalid_selection_downgrade_and_unknown_minor_fields_fail_closed(self) -> None:
        validator20 = EnvelopeValidator(
            expected_pairing_token=PAIRING_TOKEN, expected_lan_minor=0
        )
        request_value = control_hello_request(message_id=310)
        request = validator20.validate(request_value, now_ms=NOW)
        non_highest = validator20.validate(
            self._hello_result(request_value, minor=0, selected_minor=0, message_id=311),
            now_ms=NOW,
        )
        with self.assertRaisesRegex(ValidationError, "non-highest"):
            validate_hello_result_binding(request, non_highest)

        wrong_receipt_result = self._hello_result(
            request_value, minor=0, selected_minor=1, message_id=317, receipt_epoch=8
        )
        with self.assertRaisesRegex(ValidationError, "receipt epoch"):
            validator20.validate(wrong_receipt_result, now_ms=NOW)
        with self.assertRaisesRegex(ValidationError, "receipt epoch"):
            EnvelopeValidator(expected_lan_minor=1).validate(
                hello_request(
                    minor=1,
                    supported_protocol=self.RANGE,
                    receipt_epoch=8,
                    message_id=317,
                ),
                now_ms=NOW,
            )

        persisted = LanVersionState(
            persisted_minor=1, receipt_epoch=7, unresolved_intents=True
        )
        legacy_value = hello_request(message_id=318)
        legacy = validator20.validate(legacy_value, now_ms=NOW)
        legacy_result = validator20.validate(
            self._hello_result(
                legacy_value,
                minor=0,
                selected_minor=None,
                message_id=319,
                server_supported={"major": 2, "minor": 0},
            ),
            now_ms=NOW,
        )
        with self.assertRaisesRegex(ValidationError, "downgrade|invalid transition"):
            persisted.complete_authenticated_hello(legacy, legacy_result)

        with self.assertRaisesRegex(ValidationError, "persisted selected minor"):
            EnvelopeValidator(expected_lan_minor=1).validate(request_value, now_ms=NOW)

        baseline_extra = hello_request(message_id=312)
        baseline_extra["payload"]["receiptEpoch"] = "1"
        with self.assertRaisesRegex(ValidationError, "fields differ"):
            validator20.validate(baseline_extra, now_ms=NOW)

        boolean_minor = hello_request(message_id=312)
        boolean_minor["protocol"]["minor"] = False
        with self.assertRaisesRegex(ValidationError, "version mismatch"):
            validator20.validate(boolean_minor, now_ms=NOW)
        boolean_legacy = hello_request(message_id=312)
        boolean_legacy["payload"]["supportedProtocol"]["minor"] = False
        with self.assertRaisesRegex(ValidationError, "version or LAN range"):
            validator20.validate(boolean_legacy, now_ms=NOW)
        boolean_range = hello_request(
            supported_protocol={"major": 2, "baselineMinor": False, "maxMinor": True},
            message_id=312,
        )
        with self.assertRaisesRegex(ValidationError, "range is invalid"):
            validator20.validate(boolean_range, now_ms=NOW)

        current = hello_request(
            minor=1, supported_protocol=self.RANGE, message_id=313
        )
        current["payload"]["unknownCritical"] = True
        with self.assertRaisesRegex(ValidationError, "fields differ"):
            EnvelopeValidator(expected_lan_minor=1).validate(current, now_ms=NOW)

        missing_receipts = hello_request(message_id=314)
        missing_receipts["protocol"]["minor"] = 1
        missing_receipts["payload"]["supportedProtocol"] = self.RANGE
        with self.assertRaisesRegex(ValidationError, "missing"):
            EnvelopeValidator(expected_lan_minor=1).validate(missing_receipts, now_ms=NOW)

        maintenance = envelope(
            "migration.open", {}, sequence=2, message_id=315
        )
        with self.assertRaisesRegex(ValidationError, "outside the application"):
            validator20.validate(maintenance, now_ms=NOW)

        self.assertEqual(select_lan_protocol({"major": 2, "minor": 0}), {"major": 2, "minor": 0})

    def test_negotiated_json_node_budgets_are_enforced(self) -> None:
        payload = {
            "recordId": uid(316),
            "requestId": uid(317),
            "registrationId": b64url_encode(b"R" * 16),
            "deviceId": b64url_encode(b"D" * 16),
            "fingerprint": b64url_encode(b"F" * 32),
            "alias": "Door",
            "aliasValidated": True,
            "capabilities": {"items": [0] * 300},
            "statusGeneration": "1",
            "boardRevision": "1",
        }
        with self.assertRaisesRegex(ValidationError, "node bound"):
            EnvelopeValidator(expected_lan_minor=0).validate(
                envelope("registration.pending", payload, sequence=2, message_id=318),
                now_ms=NOW,
            )
        with self.assertRaisesRegex(ValidationError, "node bound"):
            EnvelopeValidator(expected_lan_minor=1).validate(
                envelope(
                    "registration.pending", payload, sequence=2, message_id=319, minor=1
                ),
                now_ms=NOW,
            )

    def test_receipts_bind_epoch_generation_count_order_and_combined_capacity(self) -> None:
        intents = [self._intent(320), self._intent(321, "threshold.set")]
        validator = EnvelopeValidator(expected_lan_minor=1)
        request_value = hello_request(
            minor=1,
            supported_protocol=self.RANGE,
            message_id=322,
            receipt_epoch=7,
            acknowledged_generation=5,
            reconcile_intents=intents,
        )
        request = validator.validate(request_value, now_ms=NOW)
        result_value = self._hello_result(
            request_value, minor=1, selected_minor=1, message_id=323
        )
        result = validator.validate(result_value, now_ms=NOW)
        receipts = [dict(intent, disposition="applied") for intent in intents]
        snapshot_value = envelope(
            "snapshot",
            {
                "boardRevision": "10",
                "policyRevision": "10",
                "registrations": [],
                "revocationTombstones": [],
                "receiptEpoch": "7",
                "receiptGeneration": "6",
                "intentReceipts": receipts,
            },
            sequence=2,
            message_id=324,
            correlation_id=result_value["messageId"],
            minor=1,
        )
        snapshot = validator.validate(snapshot_value, now_ms=NOW)
        validate_post_hello_snapshot(result, snapshot, request)
        wrong_request_value = copy.deepcopy(request_value)
        wrong_request_value["messageId"] = uid(399)
        wrong_request = validator.validate(wrong_request_value, now_ms=NOW)
        with self.assertRaisesRegex(ValidationError, "correlate"):
            validate_post_hello_snapshot(result, snapshot, wrong_request)

        for mutation in (
            lambda item: item["payload"].update(receiptEpoch="8"),
            lambda item: item["payload"].update(receiptGeneration="4"),
            lambda item: item["payload"].update(intentReceipts=list(reversed(receipts))),
            lambda item: item["payload"].update(intentReceipts=receipts[:1]),
        ):
            changed = copy.deepcopy(snapshot_value)
            mutation(changed)
            with self.assertRaises((ValidationError, OutOfOrderError)):
                changed_snapshot = validator.validate(changed, now_ms=NOW)
                validate_post_hello_snapshot(result, changed_snapshot, request)

        records = [
            registration_record(
                state="approved",
                status_generation=2,
                record_id=400 + index,
                registration_id=bytes([index + 1]) * 16,
                device_id=bytes([index + 20]) * 16,
            )
            for index in range(5)
        ]
        tombstones = [
            {
                "recordId": uid(500 + index),
                "registrationId": b64url_encode(bytes([index + 100]) * 16),
                "deviceId": b64url_encode(bytes([index + 120]) * 16),
                "state": "revoked",
                "tombstoneGeneration": "2",
                "credentialGeneration": "1",
                "boardRevision": "10",
                "revokedAtMs": str(NOW),
                "reasonCode": "revoked",
            }
            for index in range(4)
        ]
        too_many_subjects = copy.deepcopy(snapshot_value)
        too_many_subjects["payload"]["registrations"] = records
        too_many_subjects["payload"]["revocationTombstones"] = tombstones
        with self.assertRaisesRegex(ValidationError, "combined capacity"):
            validator.validate(too_many_subjects, now_ms=NOW)

    def test_durable_wal_never_infers_not_applied_from_cache_miss(self) -> None:
        intent = self._intent(330)
        wal = ReceiptWal(receipt_epoch=17)
        generation, receipts = wal.receipts(
            [intent], receipt_epoch=17, acknowledged_generation=0
        )
        self.assertEqual(generation, 0)
        self.assertEqual(receipts[0]["disposition"], "conflict")
        with self.assertRaisesRegex(ReplayError, "epoch"):
            wal.receipts([intent], receipt_epoch=18, acknowledged_generation=0)

        wal.witness_not_applied(intent)
        generation, receipts = wal.receipts(
            [intent], receipt_epoch=17, acknowledged_generation=0
        )
        self.assertEqual(receipts[0]["disposition"], "notApplied")
        restored = ReceiptWal.restore(wal.export_state())
        restored.begin_applying(intent["operationId"], intent["operationHash"])
        applying_generation, receipts = restored.receipts(
            [intent], receipt_epoch=17, acknowledged_generation=0
        )
        self.assertEqual(receipts[0]["disposition"], "conflict")
        applying_state = ReceiptWal.restore(restored.export_state())
        _, receipts = applying_state.receipts(
            [intent], receipt_epoch=17, acknowledged_generation=applying_generation
        )
        self.assertEqual(receipts[0]["disposition"], "conflict")
        restored.mark_applied(intent["operationId"], intent["operationHash"])
        applied_generation, receipts = restored.receipts(
            [intent], receipt_epoch=17, acknowledged_generation=0
        )
        self.assertEqual(receipts[0]["disposition"], "applied")

        _, receipts = restored.receipts(
            [intent], receipt_epoch=17, acknowledged_generation=applied_generation
        )
        self.assertEqual(receipts[0]["disposition"], "conflict")

        capacity = ReceiptWal(receipt_epoch=18)
        for number in range(340, 348):
            capacity.witness_not_applied(self._intent(number))
        with self.assertRaisesRegex(ConflictError, "capacity"):
            capacity.witness_not_applied(self._intent(348))


class Lan21KnownAnswerAndBudgetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        fixture_root = ROOT / "protocol" / "fixtures"
        cls.operation_fixture = json.loads(
            (fixture_root / "lan_operation_hash_vectors.json").read_text(encoding="utf-8")
        )
        cls.budget_fixture = json.loads(
            (fixture_root / "lan_frame_budget_vectors.json").read_text(encoding="utf-8")
        )
        cls.transition_fixture = json.loads(
            (fixture_root / "lan_transition_hash_vectors.json").read_text(encoding="utf-8")
        )

    @staticmethod
    def _maximum_registration(index: int) -> dict:
        return {
            "recordId": uid(index + 1),
            "registrationId": b64url_encode(bytes([index + 1]) * 16),
            "deviceId": b64url_encode(bytes([index + 20]) * 16),
            "fingerprint": b64url_encode(bytes([index + 40]) * 32),
            "alias": "\u07ff" * 32,
            "aliasValidated": True,
            "state": "approved",
            "statusGeneration": "18446744073709551615",
            "credentialGeneration": "4294967295",
            "boardRevision": "18446744073709551615",
            "policyRevision": "18446744073709551615",
            "thresholdMm": 30000,
            "updatedAtMs": "18446744073709551615",
        }

    @staticmethod
    def _maximum_intent(index: int) -> dict:
        return {
            "operationType": "registration.decision",
            "operationId": uid(100 + index),
            "operationHash": b64url_encode(bytes([80 + index]) * 32),
        }

    @staticmethod
    def _maximum_envelope(
        message_type: str,
        payload: dict,
        minor: int,
        *,
        sequence: int = 18446744073709551615,
    ) -> dict:
        value = envelope(
            message_type,
            payload,
            sequence=sequence,
            epoch=18446744073709551615,
            key_id=4294967295,
            message_id=200,
            correlation_id=(
                None if message_type in {
                    "hello.request", "migration.resume", "migration.open",
                    "migration.cutover",
                } else uid(201)
            ),
            sent_at=18446744073709551614,
            expires_at=18446744073709551615,
            minor=minor,
        )
        return value

    def test_operation_hash_vectors_match_exact_firmware_typed_preimages(self) -> None:
        for vector in self.operation_fixture["vectors"]:
            payload = {
                "recordId": vector["record_id"],
                "registrationId": b64url_encode(bytes.fromhex(vector["registration_id_hex"])),
                "deviceId": b64url_encode(bytes.fromhex(vector["device_id_hex"])),
                "expectedStatusGeneration": str(vector["expected_status_generation"]),
                "policyRevision": str(vector["policy_revision"]),
            }
            if vector["kind"] == "registration.decision":
                payload.update(decisionId=vector["operation_id"], action=vector["action"])
                preimage = registration_decision_operation_preimage(payload)
            else:
                payload.update(
                    requestId=vector["operation_id"], thresholdMm=vector["threshold_mm"]
                )
                preimage = threshold_set_operation_preimage(payload)
            digest = lan_operation_hash(payload)
            with self.subTest(vector=vector["name"]):
                self.assertEqual(preimage.hex(), vector["preimage_hex"])
                self.assertEqual(digest.hex(), vector["sha256_hex"])
                self.assertEqual(b64url_encode(digest), vector["sha256_base64url"])

    def test_upgrade_transition_hash_matches_typed_binary_fixture(self) -> None:
        vector = self.transition_fixture["vector"]
        value = control_hello_request(
            transition_id=vector["transition_id"],
            controller_epoch=vector["controller_epoch"],
            controller_generation=vector["controller_generation"],
            credential_generation=vector["credential_generation"],
        )
        value["pairingCredentialId"] = b64url_encode(
            bytes.fromhex(vector["pairing_credential_id_hex"])
        )
        value["payload"]["pairingCredentialId"] = value["pairingCredentialId"]
        value["boardId"] = b64url_encode(bytes.fromhex(vector["board_id_hex"]))
        value["epoch"] = str(vector["board_epoch"])
        value["keyId"] = str(vector["key_id"])
        value["payload"]["transitionHash"] = "ignored-by-preimage"
        preimage = upgrade_transition_preimage(value)
        digest = upgrade_transition_hash(value)
        self.assertEqual(preimage.hex(), vector["preimage_hex"])
        self.assertEqual(digest.hex(), vector["sha256_hex"])
        self.assertEqual(b64url_encode(digest), vector["sha256_base64url"])

    def test_measured_maximum_frames_and_nodes_match_frozen_budget_fixture(self) -> None:
        records = [self._maximum_registration(index) for index in range(8)]
        intents = [self._maximum_intent(index) for index in range(8)]
        receipts = [dict(intent, disposition="notApplied") for intent in intents]
        bootstrap20 = self._maximum_envelope(
            "hello.request",
            {
                "pairingCredentialId": b64url_encode(PAIRING_ID),
                "controllerProof": b64url_encode(PAIRING_TOKEN),
                "challengeNonce": b64url_encode(SESSION_NONCE),
                "supportedProtocol": {"major": 2, "baselineMinor": 0, "maxMinor": 1},
                "transitionId": uid(202),
                "transitionHash": b64url_encode(b"H" * 32),
                "controllerEpoch": "18446744073709551615",
                "controllerGeneration": "18446744073709551615",
                "credentialGeneration": "4294967295",
            },
            0,
            sequence=0,
        )
        prepared_result20 = self._maximum_envelope(
            "hello.result",
            {
                "pairingCredentialId": b64url_encode(PAIRING_ID),
                "challengeNonce": b64url_encode(SESSION_NONCE),
                "pairingAuthenticated": True,
                "boardEpoch": "18446744073709551615",
                "boardRevision": "18446744073709551615",
                "credentialGeneration": "4294967295",
                "supportedProtocol": {
                    "major": 2, "baselineMinor": 0, "maxMinor": 1,
                },
                "selectedProtocol": {"major": 2, "minor": 1},
                "receiptEpoch": "18446744073709551615",
                "transitionId": uid(202),
                "transitionHash": b64url_encode(b"H" * 32),
                "controllerEpoch": "18446744073709551615",
                "controllerGeneration": "18446744073709551615",
                "transitionState": "PREPARED_TARGET",
            },
            0,
            sequence=0,
        )
        maintenance_common = {
            "pairingCredentialId": b64url_encode(PAIRING_ID),
            "controllerProof": b64url_encode(PAIRING_TOKEN),
            "challengeNonce": b64url_encode(SESSION_NONCE),
            "supportedProtocol": {"major": 2, "minor": 0},
            "credentialGeneration": "4294967295",
            "campaignOperationId": uid(202),
        }
        maintenance_resume20 = self._maximum_envelope(
            "migration.resume",
            {
                **maintenance_common,
                "attemptOperationId": uid(203),
                "signedManifest": b64url_encode(b"M" * 192),
            },
            0,
        )
        maintenance_open20 = self._maximum_envelope(
            "migration.open",
            {
                **maintenance_common,
                "attemptOperationId": uid(200),
                "signedManifest": b64url_encode(b"M" * 192),
            },
            0,
        )
        maintenance_cutover20 = self._maximum_envelope(
            "migration.cutover",
            {
                **maintenance_common,
                "attemptOperationId": uid(200),
                "signedOperationalManifest": b64url_encode(b"O" * 192),
            },
            0,
        )
        snapshot20 = self._maximum_envelope(
            "snapshot",
            {
                "boardRevision": "18446744073709551615",
                "policyRevision": "18446744073709551615",
                "registrations": records,
                "revocationTombstones": [],
            },
            0,
        )
        commit21 = self._maximum_envelope(
            "hello.request",
            {
                "pairingCredentialId": b64url_encode(PAIRING_ID),
                "controllerProof": b64url_encode(PAIRING_TOKEN),
                "challengeNonce": b64url_encode(SESSION_NONCE),
                "supportedProtocol": {"major": 2, "baselineMinor": 0, "maxMinor": 1},
                "receiptEpoch": "18446744073709551615",
                "acknowledgedReceiptGeneration": "0",
                "reconcileIntents": [],
                "transitionId": uid(202),
                "transitionHash": b64url_encode(b"H" * 32),
                "controllerEpoch": "18446744073709551615",
                "controllerGeneration": "18446744073709551615",
                "credentialGeneration": "4294967295",
            },
            1,
            sequence=0,
        )
        hello21 = self._maximum_envelope(
            "hello.request",
            {
                "pairingCredentialId": b64url_encode(PAIRING_ID),
                "controllerProof": b64url_encode(PAIRING_TOKEN),
                "challengeNonce": b64url_encode(SESSION_NONCE),
                "supportedProtocol": {
                    "major": 2, "baselineMinor": 0, "maxMinor": 1,
                },
                "receiptEpoch": "18446744073709551615",
                "acknowledgedReceiptGeneration": "18446744073709551615",
                "reconcileIntents": intents,
            },
            1,
        )
        active_result21 = self._maximum_envelope(
            "hello.result",
            {
                "pairingCredentialId": b64url_encode(PAIRING_ID),
                "challengeNonce": b64url_encode(SESSION_NONCE),
                "pairingAuthenticated": True,
                "boardEpoch": "18446744073709551615",
                "boardRevision": "18446744073709551615",
                "credentialGeneration": "4294967295",
                "supportedProtocol": {
                    "major": 2, "baselineMinor": 0, "maxMinor": 1,
                },
                "selectedProtocol": {"major": 2, "minor": 1},
                "receiptEpoch": "18446744073709551615",
                "transitionId": uid(202),
                "transitionHash": b64url_encode(b"H" * 32),
                "controllerEpoch": "18446744073709551615",
                "controllerGeneration": "18446744073709551615",
                "transitionState": "ACTIVE_TARGET",
            },
            1,
            sequence=0,
        )
        snapshot21 = self._maximum_envelope(
            "snapshot",
            {
                "boardRevision": "18446744073709551615",
                "policyRevision": "18446744073709551615",
                "registrations": records,
                "revocationTombstones": [],
                "receiptEpoch": "18446744073709551615",
                "receiptGeneration": "18446744073709551615",
                "intentReceipts": receipts,
            },
            1,
        )
        measured = {
            "lan_2_0_c2_upgrade_control_request": bootstrap20,
            "lan_2_0_c2_prepared_control_result": prepared_result20,
            "lan_2_0_self_authenticated_migration_resume_request":
                maintenance_resume20,
            "lan_2_0_self_authenticated_migration_open_request":
                maintenance_open20,
            "lan_2_0_self_authenticated_migration_cutover_request":
                maintenance_cutover20,
            "lan_2_0_snapshot_eight_live_records": snapshot20,
            "lan_2_1_c3_commit_control_empty_reconciliation": commit21,
            "lan_2_1_c3_active_control_result": active_result21,
            "lan_2_1_c4_application_hello_eight_reconcile_intents": hello21,
            "lan_2_1_snapshot_eight_live_records_and_receipts": snapshot21,
        }
        for vector in self.budget_fixture["vectors"]:
            value = measured[vector["name"]]
            with self.subTest(vector=vector["name"]):
                self.assertEqual(len(canonical_json(value)), vector["canonical_json_bytes"])
                self.assertEqual(json_node_count(value), vector["json_nodes"])
                budget = 256 if vector["minor"] == 0 else 320
                self.assertLessEqual(vector["json_nodes"], budget)
        self.assertLessEqual(len(canonical_json(hello21)), 4096)
        self.assertEqual(len(canonical_json(prepared_result20)), 1044)
        self.assertLessEqual(len(canonical_json(prepared_result20)) + 4, 8192)
        self.assertLessEqual(len(canonical_json(snapshot21)) + 4, 8192)


class LanEnvelopeReplayAndSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = EnvelopeValidator(
            expected_board_id=BOARD_ID,
            expected_pairing_credential_id=PAIRING_ID,
            expected_pairing_token=PAIRING_TOKEN,
        )

    def test_validation_detaches_and_freezes_the_complete_input_tree(self) -> None:
        source = hello_request(message_id=29)
        validated = self.validator.validate(source, now_ms=NOW)
        original_supported = dict(validated.value["payload"]["supportedProtocol"])
        source["protocol"]["minor"] = False
        source["payload"]["supportedProtocol"]["minor"] = False
        source["payload"]["challengeNonce"] = b64url_encode(b"Z" * 16)
        self.assertEqual(validated.protocol_minor, 0)
        self.assertEqual(validated.value["payload"]["supportedProtocol"], original_supported)
        self.assertEqual(
            validated.value["payload"]["challengeNonce"], b64url_encode(SESSION_NONCE)
        )
        with self.assertRaises(TypeError):
            validated.value["payload"]["challengeNonce"] = b64url_encode(b"X" * 16)

        current_source = hello_request(
            minor=1,
            supported_protocol={"major": 2, "baselineMinor": 0, "maxMinor": 1},
            message_id=28,
            reconcile_intents=[{
                "operationType": "registration.decision",
                "operationId": uid(28),
                "operationHash": b64url_encode(b"H" * 32),
            }],
        )
        current_validated = EnvelopeValidator(expected_lan_minor=1).validate(
            current_source, now_ms=NOW
        )
        self.assertIsInstance(
            current_validated.value["payload"]["reconcileIntents"], tuple
        )
        self.assertEqual(
            json_node_count(current_validated.value), json_node_count(current_source)
        )

    def test_canonical_json_duplicate_unknown_decimal_uuid_expiry_and_size(self) -> None:
        value = hello_request()
        canonical = canonical_json(value)
        self.assertEqual(canonical_json(parse_json(canonical)), canonical)
        duplicate = canonical.decode().replace('"type":"hello.request"', '"type":"hello.request","type":"hello.result"')
        with self.assertRaises(ValidationError):
            parse_json(duplicate)

        for mutation in (
            lambda item: item.update(extra=True),
            lambda item: item.update(sequence="01"),
            lambda item: item.update(messageId=item["messageId"].upper()),
            lambda item: item.update(expiresAtMs=str(NOW - 1)),
        ):
            changed = copy.deepcopy(value)
            mutation(changed)
            with self.assertRaises((ValidationError, ExpiredError)):
                self.validator.validate(changed, now_ms=NOW)
        with self.assertRaises(ValidationError):
            parse_json(b"{" + b" " * 65536 + b"}")

    def test_strict_exact_next_duplicate_cache_conflict_gap_and_epoch(self) -> None:
        first = self.validator.validate(hello_request(sequence=1, message_id=30), now_ms=NOW)
        guard = LanReplayGuard(b64url_encode(PAIRING_ID), 7)
        mutable_result = {"ok": True, "details": {"items": [1]}}
        self.assertFalse(guard.accept(first, result=mutable_result).duplicate)
        mutable_result["ok"] = False
        mutable_result["details"]["items"].append(2)
        duplicate = guard.accept(first)
        self.assertTrue(duplicate.duplicate)
        self.assertTrue(duplicate.cached_result["ok"])
        self.assertEqual(duplicate.cached_result["details"]["items"], (1,))
        with self.assertRaises(TypeError):
            duplicate.cached_result["ok"] = False

        changed_value = hello_request(sequence=1, message_id=30)
        changed_nonce = b"Z" * 16
        changed_value["sessionNonce"] = b64url_encode(changed_nonce)
        changed_value["payload"]["challengeNonce"] = b64url_encode(changed_nonce)
        changed_value = materialize_controller_proof(
            changed_value, pairing_token=PAIRING_TOKEN
        )
        changed = self.validator.validate(changed_value, now_ms=NOW)
        with self.assertRaises(ConflictError):
            guard.accept(changed)

        third_payload = threshold_payload(request_id=33)
        third = self.validator.validate(
            envelope("threshold.set", third_payload, sequence=3, message_id=33), now_ms=NOW
        )
        with self.assertRaises(OutOfOrderError):
            guard.accept(third)
        second = self.validator.validate(
            envelope("threshold.set", threshold_payload(request_id=32), sequence=2, message_id=32),
            now_ms=NOW,
        )
        guard.accept(second)
        guard.accept(third)
        with self.assertRaises(ReplayError):
            guard.advance_epoch(7)
        guard.advance_epoch(8)
        self.assertEqual(guard.next_sequence, 1)

    def test_threshold_application_idempotency_survives_new_envelope_and_conflicts(self) -> None:
        payload = threshold_payload(request_id=40)
        first = self.validator.validate(
            envelope("threshold.set", payload, sequence=2, message_id=41), now_ms=NOW
        )
        cache = OperationCache()
        result, duplicate = cache.apply(
            payload["requestId"], first.value["payload"], {"thresholdMm": 1500}
        )
        self.assertFalse(duplicate)
        retry_value = envelope(
            "threshold.set",
            copy.deepcopy(payload),
            sequence=9,
            epoch=8,
            message_id=42,
            session_nonce=b"X" * 16,
        )
        retry = self.validator.validate(retry_value, now_ms=NOW)
        retry_result, duplicate = cache.apply(payload["requestId"], retry.value["payload"], None)
        self.assertTrue(duplicate)
        self.assertEqual(retry_result, result)
        conflict = copy.deepcopy(payload)
        conflict["thresholdMm"] = 1600
        with self.assertRaises(ConflictError):
            cache.apply(payload["requestId"], conflict, None)

    def test_threshold_sample_presence_production_bounds(self) -> None:
        threshold = threshold_payload(request_id=50)
        self.validator.validate(
            envelope("threshold.set", threshold, sequence=2, message_id=50), now_ms=NOW
        )
        for bad in (99, 30001):
            changed = copy.deepcopy(threshold)
            changed["thresholdMm"] = bad
            with self.assertRaises(ValidationError):
                self.validator.validate(
                    envelope("threshold.set", changed, sequence=2, message_id=51), now_ms=NOW
                )

        sample = {
            "recordId": uid(60),
            "registrationId": b64url_encode(b"R" * 16),
            "deviceId": b64url_encode(b"D" * 16),
            "credentialGeneration": "1",
            "statusGeneration": "2",
            "boardRevision": "4",
            "policyRevision": "3",
            "sampleSequence": "1",
            "distanceMm": 1234,
            "quality": 90,
            "qualityValid": True,
            "securityMode": "productionProvisionedSts",
            "authenticated": True,
            "measuredAtMs": str(NOW),
        }
        self.validator.validate(
            envelope("ranging.sample", sample, sequence=2, message_id=60), now_ms=NOW
        )
        for field, bad in (("quality", 101), ("qualityValid", False), ("authenticated", False), ("securityMode", "staticSts")):
            changed = copy.deepcopy(sample)
            changed[field] = bad
            with self.assertRaises(ValidationError):
                self.validator.validate(
                    envelope("ranging.sample", changed, sequence=2, message_id=61), now_ms=NOW
                )

        presence = dict(sample)
        del presence["sampleSequence"]
        presence.update(recordId=uid(62), eventId=uid(63), state="present")
        self.validator.validate(
            envelope("presence.changed", presence, sequence=3, message_id=62), now_ms=NOW
        )
        presence["state"] = "unknown"
        with self.assertRaises(ValidationError):
            self.validator.validate(
                envelope("presence.changed", presence, sequence=3, message_id=63), now_ms=NOW
            )

    def test_ack_and_error_bind_correlation_without_fake_generation(self) -> None:
        target = uid(64)
        ack = envelope(
            "ack",
            {"ackedMessageId": target},
            sequence=2,
            message_id=65,
            correlation_id=target,
        )
        self.validator.validate(ack, now_ms=NOW)
        fake_generation = copy.deepcopy(ack)
        fake_generation["payload"]["resultGeneration"] = "1"
        with self.assertRaises(ValidationError):
            self.validator.validate(fake_generation, now_ms=NOW)

        error = envelope(
            "error",
            {
                "failedMessageId": target,
                "errorCode": "invalidState",
                "retryable": False,
                "safeDetail": "request rejected",
            },
            sequence=3,
            message_id=66,
            correlation_id=target,
        )
        self.validator.validate(error, now_ms=NOW)
        error["correlationId"] = uid(67)
        with self.assertRaises(ValidationError):
            self.validator.validate(error, now_ms=NOW)


class SnapshotApprovalRevocationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = EnvelopeValidator(
            expected_board_id=BOARD_ID,
            expected_pairing_credential_id=PAIRING_ID,
        )

    def _snapshot(self, record: dict, revision: int, tombstones: list[dict] | None = None) -> dict:
        return {
            "boardRevision": str(revision),
            "policyRevision": str(revision),
            "registrations": [record],
            "revocationTombstones": tombstones or [],
        }

    def test_snapshot_approve_revoke_tombstone_delete_and_stale(self) -> None:
        reconciler = RegistrationReconciler()
        pending = registration_record(state="pending", status_generation=1)
        snapshot1 = self._snapshot(pending, 1)
        self.validator.validate(
            envelope("snapshot", snapshot1, sequence=2, message_id=71), now_ms=NOW
        )
        reconciler.apply_snapshot(snapshot1)

        approve = {
            "recordId": uid(80),
            "decisionId": uid(81),
            "registrationId": pending["registrationId"],
            "deviceId": pending["deviceId"],
            "action": "approve",
            "expectedStatusGeneration": "1",
            "policyRevision": "1",
        }
        self.validator.validate(
            envelope("registration.decision", approve, sequence=2, message_id=80), now_ms=NOW
        )
        reconciler.validate_decision(approve)
        stale = dict(approve, expectedStatusGeneration="0")
        with self.assertRaises(ConflictError):
            reconciler.validate_decision(stale)

        approved = registration_record(state="approved", status_generation=2, record_id=101)
        snapshot2 = self._snapshot(approved, 2)
        reconciler.apply_snapshot(snapshot2)
        revoke = dict(
            approve,
            recordId=uid(82),
            decisionId=uid(83),
            action="revoke",
            expectedStatusGeneration="2",
            policyRevision="2",
        )
        reconciler.validate_decision(revoke)

        tombstone = {
            "recordId": uid(90),
            "registrationId": approved["registrationId"],
            "deviceId": approved["deviceId"],
            "state": "revoked",
            "tombstoneGeneration": "3",
            "credentialGeneration": "2",
            "boardRevision": "3",
            "revokedAtMs": str(NOW),
            "reasonCode": "userRevoked",
        }
        snapshot3 = self._snapshot(approved, 3, [tombstone])
        self.validator.validate(
            envelope("snapshot", snapshot3, sequence=3, message_id=90), now_ms=NOW
        )
        reconciler.apply_snapshot(snapshot3)
        self.assertNotIn(approved["registrationId"], reconciler.records)
        self.assertIn(approved["registrationId"], reconciler.tombstones)

        delete = dict(
            revoke,
            recordId=uid(91),
            decisionId=uid(92),
            action="delete",
            expectedStatusGeneration="3",
            policyRevision="3",
        )
        reconciler.validate_decision(delete)
        with self.assertRaises(OutOfOrderError):
            reconciler.apply_snapshot(snapshot2)

    def test_snapshot_accepts_eight_records_and_rejects_nine(self) -> None:
        records = [
            registration_record(
                state="approved",
                status_generation=2,
                record_id=200 + index,
                registration_id=bytes([index + 1]) * 16,
                device_id=bytes([index + 17]) * 16,
            )
            for index in range(9)
        ]
        accepted = {
            "boardRevision": "2",
            "policyRevision": "2",
            "registrations": records[:8],
            "revocationTombstones": [],
        }
        self.validator.validate(
            envelope("snapshot", accepted, sequence=2, message_id=210), now_ms=NOW
        )
        rejected = dict(accepted, registrations=records)
        with self.assertRaises(ValidationError):
            self.validator.validate(
                envelope("snapshot", rejected, sequence=2, message_id=211), now_ms=NOW
            )


if __name__ == "__main__":
    unittest.main()
