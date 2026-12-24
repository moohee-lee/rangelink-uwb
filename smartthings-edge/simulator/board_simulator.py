#!/usr/bin/env python3
"""TEST-ONLY TLS board simulator for the exact SmartThings Edge LAN contract."""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import re
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unicodedata
import uuid
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from protocol.reference.lan import (  # noqa: E402
    EnvelopeValidator, ReceiptWal, b64url_decode as reference_b64url_decode,
    b64url_encode as reference_b64url_encode, lan_operation_hash,
    upgrade_transition_hash,
)
from protocol.reference.errors import ProtocolError as ReferenceProtocolError  # noqa: E402

MAX_FRAME = 65536
PROTOCOL = {"major": 2, "minor": 0}
PROTOCOL_21 = {"major": 2, "minor": 1}
LAN_RANGE = {"major": 2, "baselineMinor": 0, "maxMinor": 1}
ENVELOPE_FIELDS = {
    "protocol", "type", "messageId", "correlationId", "boardId",
    "pairingCredentialId", "keyId", "epoch", "sequence", "sessionNonce",
    "sentAtMs", "expiresAtMs", "payload",
}
RECORD_ID = "11111111-1111-4111-8111-111111111111"


class ProtocolError(Exception):
    pass


class SimulatedPowerCut(ProtocolError):
    pass


def b64value(raw: bytes, expected_size: int) -> str:
    if len(raw) != expected_size:
        raise ValueError(f"value must be {expected_size} bytes")
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def b64id(raw: bytes) -> str:
    return b64value(raw, 16)


def b64token(raw: bytes) -> str:
    return b64value(raw, 32)


def canonical(message: dict[str, Any]) -> bytes:
    return json.dumps(message, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def send_frame(sock: ssl.SSLSocket | socket.socket, message: dict[str, Any]) -> None:
    body = canonical(message)
    if not 2 <= len(body) <= MAX_FRAME:
        raise ProtocolError("frame_size_out_of_bounds")
    sock.sendall(struct.pack(">I", len(body)) + body)


def receive_exact(sock: ssl.SSLSocket | socket.socket, size: int) -> bytes:
    output = bytearray()
    while len(output) < size:
        chunk = sock.recv(size - len(output))
        if not chunk:
            raise EOFError("connection closed")
        output.extend(chunk)
    return bytes(output)


def receive_frame(sock: ssl.SSLSocket | socket.socket) -> tuple[dict[str, Any], bytes]:
    length = struct.unpack(">I", receive_exact(sock, 4))[0]
    if not 2 <= length <= MAX_FRAME:
        raise ProtocolError("frame_size_out_of_bounds")
    raw = receive_exact(sock, length)
    try:
        decoded = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("invalid_json") from exc
    if not isinstance(decoded, dict):
        raise ProtocolError("message_not_object")
    return decoded, raw


def edge_presence(registration: dict[str, Any], signal: dict[str, Any],
                  current_generation: str, now_ms: int, stale_after_ms: int = 5000) -> str:
    """Reference mirror of the fail-closed Lua presence gate."""
    try:
        age = now_ms - int(signal["measuredAtMs"])
    except (KeyError, TypeError, ValueError):
        return "not present"
    eligible = registration.get("state") == "approved" \
        and signal.get("credentialGeneration") == registration.get("credentialGeneration") \
        and signal.get("credentialGeneration") == current_generation \
        and signal.get("statusGeneration") == registration.get("statusGeneration") \
        and signal.get("boardRevision") == registration.get("boardRevision") \
        and signal.get("policyRevision") == registration.get("policyRevision") \
        and signal.get("securityMode") == "productionProvisionedSts" \
        and signal.get("authenticated") is True and signal.get("qualityValid") is True \
        and 0 <= age <= stale_after_ms
    return "present" if eligible and signal.get("state") == "present" else "not present"


def generate_test_pki(directory: Path, board_id: str) -> dict[str, Path]:
    """Generate ephemeral one-day TEST ONLY certificates; never reuse them."""
    directory.mkdir(parents=True, exist_ok=True)
    ca_key, ca_cert = directory / "test-ca.key", directory / "test-ca.pem"
    key, csr, cert = directory / "test-board.key", directory / "test-board.csr", directory / "test-board.pem"
    ext = directory / "test-board.ext"
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName=URI:urn:uwb-board:{board_id}\n",
        encoding="ascii",
    )
    commands = [
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=TEST ONLY UWB CA", "-keyout", str(ca_key), "-out", str(ca_cert),
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
        ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=TEST ONLY UWB BOARD",
         "-keyout", str(key), "-out", str(csr)],
        ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
         "-CAcreateserial", "-days", "1", "-sha256", "-extfile", str(ext), "-out", str(cert)],
    ]
    for command in commands:
        subprocess.run(command, check=True, capture_output=True)
    return {"ca": ca_cert, "ca_key": ca_key, "cert": cert, "key": key}


class BoardModel:
    PAYLOAD_FIELDS = {
        "pairing.button.request": {"pairingCredentialId", "challengeNonce", "supportedProtocol"},
        "pairing.claim.request": {
            "pairingCredentialId", "claimCode", "challengeNonce", "supportedProtocol",
        },
        "hello.request": {
            "pairingCredentialId", "controllerProof", "challengeNonce", "supportedProtocol",
        },
        "registration.decision": {
            "recordId", "decisionId", "registrationId", "deviceId", "action",
            "expectedStatusGeneration", "policyRevision",
        },
        "threshold.set": {
            "recordId", "requestId", "registrationId", "deviceId", "thresholdMm",
            "expectedStatusGeneration", "policyRevision",
        },
    }
    HELLO_21_FIELDS = PAYLOAD_FIELDS["hello.request"] | {
        "receiptEpoch", "acknowledgedReceiptGeneration", "reconcileIntents",
    }
    TRANSITION_CONTROL_FIELDS = {
        "transitionId", "transitionHash", "controllerEpoch",
        "controllerGeneration", "credentialGeneration",
    }
    HELLO_C2_FIELDS = PAYLOAD_FIELDS["hello.request"] | TRANSITION_CONTROL_FIELDS
    HELLO_C3_FIELDS = HELLO_21_FIELDS | TRANSITION_CONTROL_FIELDS
    TRANSITION_DESCRIPTOR_FIELDS = {
        "transitionId", "transitionHash", "controllerEpoch",
        "controllerGeneration", "boardId", "pairingCredentialId", "keyId",
        "boardEpoch", "credentialGeneration", "targetMinor", "receiptEpoch",
    }

    def __init__(self, board_id: str, credential_id: str, pairing_token: str | None,
                 claim_code: str | None = None, *, lan_max_minor: int = 1) -> None:
        if lan_max_minor not in (0, 1):
            raise ValueError("simulator LAN minor must be 0 or 1")
        self.board_id = board_id
        self.credential_id = credential_id
        self.pairing_token = pairing_token
        self.claim_code = claim_code
        self.claim_consumed = pairing_token is not None
        self.claim_window_opened_ms = int(time.time() * 1000)
        self.claim_failures = 0
        self.epoch = "1"
        self.pairing_credential_generation = "1"
        self.lan_max_minor = lan_max_minor
        self.lan_transition_state = "ACTIVE_BASELINE"
        self.lan_compatibility_established = False
        self.lan_transition_descriptor: dict[str, Any] | None = None
        self.receipt_wal = ReceiptWal(receipt_epoch=int(self.epoch))
        self.close_after_response = False
        self.key_id = "1"
        self.board_revision = "1"
        self.policy_revision = "1"
        self.out_sequence = 0
        self.in_sequence: dict[str, int] = {}
        self.duplicate_cache: OrderedDict[
            tuple[str, str, str], tuple[bytes, list[dict[str, Any]]]
        ] = OrderedDict()
        self.sessions: dict[str, int] = {}
        self.application_results: dict[tuple[str, str], tuple[bytes, str, dict[str, Any]]] = {}
        self.cut_after_stage: str | None = None
        self.cut_after_lan_stage: str | None = None
        self.registration = {
            "recordId": RECORD_ID,
            "registrationId": b64id(bytes(range(80, 96)),),
            "deviceId": b64id(bytes(range(96, 112))),
            "fingerprint": b64token(bytes(range(112, 144))),
            "alias": unicodedata.normalize("NFC", "Galaxy 테스트 🚀"),
            "aliasValidated": True,
            "state": "pending",
            "statusGeneration": "1",
            "credentialGeneration": "1",
            "boardRevision": self.board_revision,
            "policyRevision": self.policy_revision,
            "thresholdMm": 1800,
            "updatedAtMs": str(int(time.time() * 1000)),
        }
        self.tombstones: list[dict[str, Any]] = []
        self.board_presence = "notPresent"
        self.last_signal: dict[str, Any] | None = None
        self.sample_sequence = 0

    def _envelope(self, message_type: str, session_nonce: str, payload: dict[str, Any],
                  correlation_id: str | None = None, *, minor: int | None = None,
                  control: bool = False) -> dict[str, Any]:
        if not control:
            self.out_sequence += 1
        now = int(time.time() * 1000)
        if minor is None:
            minor = self.sessions.get(session_nonce, 0)
        return {
            "protocol": {"major": 2, "minor": minor},
            "type": message_type, "messageId": str(uuid.uuid4()),
            "correlationId": correlation_id, "boardId": self.board_id,
            "pairingCredentialId": self.credential_id, "keyId": self.key_id, "epoch": self.epoch,
            "sequence": "0" if control else str(self.out_sequence),
            "sessionNonce": session_nonce,
            "sentAtMs": str(now), "expiresAtMs": str(now + 30000), "payload": payload,
        }

    def _claim_result(self, request: dict[str, Any]) -> dict[str, Any]:
        now = int(time.time() * 1000)
        challenge = request["payload"]["challengeNonce"]
        return {
            "protocol": PROTOCOL, "type": "pairing.claim.result", "messageId": str(uuid.uuid4()),
            "correlationId": request["messageId"], "boardId": self.board_id,
            "pairingCredentialId": self.credential_id, "keyId": self.key_id,
            "epoch": "0", "sequence": "0", "sessionNonce": challenge,
            "sentAtMs": str(now), "expiresAtMs": str(now + 30000),
            "payload": {
                "pairingCredentialId": self.credential_id,
                "pairingToken": self.pairing_token,
                "keyId": self.key_id,
                "boardEpoch": self.epoch,
                "credentialGeneration": self.pairing_credential_generation,
                "challengeNonce": challenge,
                "claimedAtMs": str(now),
            },
        }

    def snapshot(self, session_nonce: str, correlation_id: str | None = None, *,
                 minor: int | None = None,
                 receipt_generation: int | None = None,
                 intent_receipts: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        registrations = [] if self.registration["state"] == "deleted" else [copy.deepcopy(self.registration)]
        if minor is None:
            minor = self.sessions.get(session_nonce, 0)
        payload: dict[str, Any] = {
            "boardRevision": self.board_revision,
            "policyRevision": self.policy_revision,
            "registrations": registrations,
            "revocationTombstones": copy.deepcopy(self.tombstones),
        }
        if minor == 1:
            if receipt_generation is None or intent_receipts is None:
                raise ProtocolError("receipt_snapshot_context_missing")
            payload.update({
                "receiptEpoch": self.epoch,
                "receiptGeneration": str(receipt_generation),
                "intentReceipts": copy.deepcopy(intent_receipts),
            })
        return self._envelope("snapshot", session_nonce, payload,
                              correlation_id, minor=minor)

    def _signal_payload(self, distance_mm: int, quality: int, measured: str) -> dict[str, Any]:
        return {
            "recordId": self.registration["recordId"],
            "registrationId": self.registration["registrationId"],
            "deviceId": self.registration["deviceId"],
            "credentialGeneration": self.registration["credentialGeneration"],
            "statusGeneration": self.registration["statusGeneration"],
            "boardRevision": self.registration["boardRevision"],
            "policyRevision": self.registration["policyRevision"],
            "distanceMm": distance_mm,
            "quality": quality,
            "qualityValid": True,
            "securityMode": "productionProvisionedSts",
            "authenticated": True,
            "measuredAtMs": measured,
        }

    def set_distance(self, session_nonce: str, distance_mm: int,
                     quality: int = 90) -> list[dict[str, Any]]:
        """Emit raw ranging plus an event only on a threshold transition."""
        if not 0 <= quality <= 100:
            raise ProtocolError("quality_bounds")
        self.sample_sequence += 1
        measured = str(int(time.time() * 1000))
        previous = self.board_presence
        current = "present" if distance_mm <= self.registration["thresholdMm"] else "notPresent"
        base = self._signal_payload(distance_mm, quality, measured)
        sample = copy.deepcopy(base)
        sample["sampleSequence"] = str(self.sample_sequence)
        output = [self._envelope("ranging.sample", session_nonce, sample)]
        self.last_signal = {**base, "state": current}
        self.board_presence = current
        if current != previous:
            transition = copy.deepcopy(base)
            transition.update({"eventId": str(uuid.uuid4()), "state": current})
            output.append(self._envelope("presence.changed", session_nonce, transition))
        return output

    @staticmethod
    def _decimal(value: Any, digits: int) -> bool:
        return isinstance(value, str) and re.fullmatch(
            r"0|[1-9][0-9]{0,%d}" % (digits - 1), value
        ) is not None

    def _validate_envelope(self, message: dict[str, Any]) -> None:
        protocol = message.get("protocol")
        if set(message) != ENVELOPE_FIELDS or not isinstance(protocol, dict) \
                or set(protocol) != {"major", "minor"} \
                or type(protocol["major"]) is not int or type(protocol["minor"]) is not int \
                or protocol["major"] != 2 or protocol["minor"] not in (0, 1):
            raise ProtocolError("invalid_envelope")
        if not isinstance(message["type"], str):
            raise ProtocolError("invalid_message_type")
        try:
            uuid.UUID(message["messageId"])
        except (ValueError, TypeError, AttributeError) as exc:
            raise ProtocolError("invalid_message_id") from exc
        if message["boardId"] != self.board_id or (
                message["type"] != "pairing.button.request" and
                message["pairingCredentialId"] != self.credential_id):
            raise ProtocolError("identity_mismatch")
        for field, digits in (("keyId", 10), ("epoch", 20), ("sequence", 20),
                              ("sentAtMs", 20), ("expiresAtMs", 20)):
            if not self._decimal(message[field], digits):
                raise ProtocolError("invalid_decimal")
        is_claim = message["type"].startswith("pairing.claim.") or message["type"] == "pairing.button.request"
        is_control = not is_claim and message["sequence"] == "0"
        expected = self.PAYLOAD_FIELDS.get(message["type"])
        if message["type"] == "hello.request":
            if is_control:
                expected = self.HELLO_C2_FIELDS if protocol["minor"] == 0 \
                    else self.HELLO_C3_FIELDS
            elif protocol["minor"] == 1:
                expected = self.HELLO_21_FIELDS
        if expected is None or not isinstance(message["payload"], dict) \
                or set(message["payload"]) != expected:
            raise ProtocolError("invalid_payload_fields")
        payload = message["payload"]
        if payload.get("challengeNonce") is not None \
                and payload["challengeNonce"] != message["sessionNonce"]:
            raise ProtocolError("challenge_session_nonce_mismatch")
        if is_claim:
            if protocol["minor"] != 0 or message["epoch"] != "0" or message["sequence"] != "0":
                raise ProtocolError("claim_plane_mismatch")
        elif message["epoch"] == "0" or message["keyId"] == "0":
            raise ProtocolError("authenticated_zero_floor")
        elif is_control:
            if message["type"] != "hello.request" or message["correlationId"] is not None:
                raise ProtocolError("control_plane_type_invalid")
            if not self._range_supported(payload.get("supportedProtocol")):
                raise ProtocolError("control_range_required")
            try:
                transition_id = str(uuid.UUID(payload["transitionId"]))
            except (ValueError, TypeError, AttributeError) as exc:
                raise ProtocolError("transition_id_invalid") from exc
            if transition_id != payload["transitionId"]:
                raise ProtocolError("transition_id_not_canonical")
            for field, digits in (("controllerEpoch", 20),
                                  ("controllerGeneration", 20),
                                  ("credentialGeneration", 10)):
                if not self._decimal(payload[field], digits) or int(payload[field]) == 0:
                    raise ProtocolError("transition_generation_invalid")
            try:
                expected_hash = reference_b64url_encode(upgrade_transition_hash(message))
            except ReferenceProtocolError as exc:
                raise ProtocolError("transition_binding_invalid") from exc
            if payload["transitionHash"] != expected_hash:
                raise ProtocolError("transition_hash_mismatch")
            if protocol["minor"] == 1 and (
                    payload["receiptEpoch"] != message["epoch"]
                    or payload["acknowledgedReceiptGeneration"] != "0"
                    or payload["reconcileIntents"] != []):
                raise ProtocolError("target_control_application_fields_invalid")
        if self.lan_transition_state == "ACTIVE_TARGET" and protocol["minor"] == 0 \
                and not is_claim and not is_control:
            raise ProtocolError("lan_downgrade")
        if int(message["expiresAtMs"]) < int(time.time() * 1000):
            raise ProtocolError("expired")

    def _handle_claim(self, message: dict[str, Any]) -> list[dict[str, Any]]:
        payload = message["payload"]
        now = int(time.time() * 1000)
        valid_binding = message["epoch"] == message["sequence"] == message["keyId"] == "0" \
            and message["correlationId"] is None \
            and message["sessionNonce"] == payload.get("challengeNonce") \
            and payload.get("pairingCredentialId") == message["pairingCredentialId"] \
            and payload.get("supportedProtocol") == PROTOCOL
        valid_window = now - self.claim_window_opened_ms <= 120000 and self.claim_failures < 5
        button = message["type"] == "pairing.button.request"
        nonzero_id = any(reference_b64url_decode(message["pairingCredentialId"], size=16))
        if not valid_binding or not valid_window or self.claim_consumed or not nonzero_id \
                or (not button and payload.get("claimCode") != self.claim_code):
            self.claim_failures += 1
            raise ProtocolError("claim_rejected")
        self.claim_consumed = True
        self.credential_id = message["pairingCredentialId"]
        if self.pairing_token is None:
            self.pairing_token = b64token(bytes(range(32, 64)))
        # Token-bearing claim results are deliberately never replay-cached.
        return [self._claim_result(message)]

    @staticmethod
    def _legacy_supported(value: Any) -> bool:
        return type(value) is dict and value == PROTOCOL \
            and all(type(item) is int for item in value.values())

    @staticmethod
    def _range_supported(value: Any) -> bool:
        return type(value) is dict and value == LAN_RANGE \
            and all(type(item) is int for item in value.values())

    def _transition_descriptor(self, message: dict[str, Any]) -> dict[str, Any]:
        payload = message["payload"]
        return {
            "transitionId": payload["transitionId"],
            "transitionHash": payload["transitionHash"],
            "controllerEpoch": payload["controllerEpoch"],
            "controllerGeneration": payload["controllerGeneration"],
            "boardId": message["boardId"],
            "pairingCredentialId": message["pairingCredentialId"],
            "keyId": message["keyId"],
            "boardEpoch": message["epoch"],
            "credentialGeneration": payload["credentialGeneration"],
            "targetMinor": 1,
            "receiptEpoch": self.epoch,
        }

    def _bind_transition(self, message: dict[str, Any]) -> dict[str, Any]:
        descriptor = self._transition_descriptor(message)
        if descriptor["credentialGeneration"] != self.pairing_credential_generation:
            raise ProtocolError("transition_credential_generation_mismatch")
        if self.lan_transition_descriptor is None:
            if self.lan_transition_state != "ACTIVE_BASELINE":
                raise ProtocolError("transition_descriptor_missing")
            self.lan_transition_descriptor = copy.deepcopy(descriptor)
        elif self.lan_transition_descriptor != descriptor:
            raise ProtocolError("transition_descriptor_conflict")
        return descriptor

    def _control_result(self, message: dict[str, Any], state: str) -> dict[str, Any]:
        payload = message["payload"]
        result_payload = {
            "pairingCredentialId": self.credential_id,
            "challengeNonce": payload["challengeNonce"],
            "pairingAuthenticated": True,
            "boardEpoch": self.epoch,
            "boardRevision": self.board_revision,
            "credentialGeneration": payload["credentialGeneration"],
            "supportedProtocol": LAN_RANGE,
            "selectedProtocol": PROTOCOL_21,
            "receiptEpoch": self.epoch,
            "transitionId": payload["transitionId"],
            "transitionHash": payload["transitionHash"],
            "controllerEpoch": payload["controllerEpoch"],
            "controllerGeneration": payload["controllerGeneration"],
            "transitionState": state,
        }
        return self._envelope(
            "hello.result", message["sessionNonce"], result_payload,
            message["messageId"], minor=message["protocol"]["minor"], control=True,
        )

    def _handle_control_hello(self, message: dict[str, Any]) -> list[dict[str, Any]]:
        if self.lan_max_minor == 0:
            # A legacy peer rejects this unknown control plane before looking
            # at its ordinary application replay floor.
            raise ProtocolError("legacy_peer_does_not_parse_control")
        minor = message["protocol"]["minor"]
        if minor == 0:
            if not self.lan_compatibility_established:
                raise ProtocolError("control_probe_before_compatibility")
            self._bind_transition(message)
            if self.lan_transition_state == "ACTIVE_BASELINE":
                # PREPARED and its descriptor are durable before any response.
                self.lan_transition_state = "PREPARED_TARGET"
            elif self.lan_transition_state not in {"PREPARED_TARGET", "ACTIVE_TARGET"}:
                raise ProtocolError("control_probe_state_invalid")
            if self.cut_after_lan_stage == "PREPARED_BEFORE_RESPONSE":
                raise SimulatedPowerCut("cut_after_durable_prepared_target")
            self.close_after_response = True
            return [self._control_result(message, self.lan_transition_state)]
        if minor != 1:
            raise ProtocolError("control_minor_invalid")
        if self.lan_transition_descriptor is None:
            raise ProtocolError("target_control_without_preparation")
        descriptor = self._bind_transition(message)
        if self.lan_transition_state not in {"PREPARED_TARGET", "ACTIVE_TARGET"}:
            raise ProtocolError("target_control_without_preparation")
        if descriptor["receiptEpoch"] != message["payload"]["receiptEpoch"]:
            raise ProtocolError("receipt_epoch_mismatch")
        if self.lan_transition_state == "PREPARED_TARGET":
            # ACTIVE and the terminal descriptor are durable before response.
            self.lan_transition_state = "ACTIVE_TARGET"
        if self.cut_after_lan_stage == "ACTIVE_BEFORE_RESPONSE":
            raise SimulatedPowerCut("cut_after_durable_active_target")
        self.close_after_response = True
        return [self._control_result(message, "ACTIVE_TARGET")]

    def _handle_hello(self, message: dict[str, Any]) -> list[dict[str, Any]]:
        payload = message["payload"]
        minor = message["protocol"]["minor"]
        if message["epoch"] != self.epoch or message["keyId"] != self.key_id \
                or payload.get("pairingCredentialId") != self.credential_id:
            raise ProtocolError("pairing_failed")

        if message["sequence"] == "0":
            return self._handle_control_hello(message)

        if minor == 0 and self._legacy_supported(payload.get("supportedProtocol")):
            if self.lan_transition_state in {"PREPARED_TARGET", "ACTIVE_TARGET"}:
                raise ProtocolError("prepared_target_rejects_legacy")
            self.lan_compatibility_established = True
            self.sessions[message["sessionNonce"]] = 0
            hello_payload = {
                "pairingCredentialId": self.credential_id,
                "challengeNonce": payload.get("challengeNonce"),
                "pairingAuthenticated": True,
                "boardEpoch": self.epoch,
                "boardRevision": self.board_revision,
                "credentialGeneration": self.pairing_credential_generation,
                "supportedProtocol": PROTOCOL,
            }
            hello = self._envelope("hello.result", message["sessionNonce"],
                                   hello_payload, message["messageId"], minor=0)
            return [hello, self.snapshot(message["sessionNonce"], hello["messageId"], minor=0)]

        if minor == 1 and self._range_supported(payload.get("supportedProtocol")):
            if self.lan_max_minor != 1 or self.lan_transition_state != "ACTIVE_TARGET":
                raise ProtocolError("target_application_hello_before_commit")
            if payload.get("receiptEpoch") != self.epoch:
                raise ProtocolError("receipt_epoch_mismatch")
            try:
                acknowledged = int(payload["acknowledgedReceiptGeneration"])
            except (TypeError, ValueError) as exc:
                raise ProtocolError("receipt_ack_invalid") from exc
            intents = payload.get("reconcileIntents")
            if not isinstance(intents, list) or len(intents) > 8:
                raise ProtocolError("reconcile_intent_capacity")
            generation, receipts = self.receipt_wal.receipts(
                intents, receipt_epoch=int(self.epoch),
                acknowledged_generation=acknowledged,
            )
            self.sessions[message["sessionNonce"]] = 1
            hello_payload = {
                "pairingCredentialId": self.credential_id,
                "challengeNonce": payload.get("challengeNonce"),
                "pairingAuthenticated": True,
                "boardEpoch": self.epoch,
                "boardRevision": self.board_revision,
                "credentialGeneration": self.pairing_credential_generation,
                "supportedProtocol": LAN_RANGE,
                "selectedProtocol": PROTOCOL_21,
                "receiptEpoch": self.epoch,
            }
            hello = self._envelope("hello.result", message["sessionNonce"],
                                   hello_payload, message["messageId"], minor=1)
            return [hello, self.snapshot(
                message["sessionNonce"], hello["messageId"], minor=1,
                receipt_generation=generation, intent_receipts=receipts,
            )]
        raise ProtocolError("hello_protocol_shape_invalid")

    def _authenticated_hello_catchup_allowed(self, message: dict[str, Any]) -> bool:
        if message.get("type") != "hello.request":
            return False
        payload = message.get("payload")
        if not isinstance(payload, dict) or message.get("sequence") == "0":
            return False
        if message.get("boardId") != self.board_id \
                or message.get("pairingCredentialId") != self.credential_id \
                or message.get("keyId") != self.key_id \
                or message.get("epoch") != self.epoch \
                or payload.get("pairingCredentialId") != self.credential_id:
            return False
        minor = message["protocol"]["minor"]
        if minor == 0:
            return self._legacy_supported(payload.get("supportedProtocol")) \
                and self.lan_transition_state == "ACTIVE_BASELINE"
        if minor == 1:
            return self._range_supported(payload.get("supportedProtocol")) \
                and self.lan_transition_state == "ACTIVE_TARGET" \
                and payload.get("receiptEpoch") == self.epoch \
                and isinstance(payload.get("reconcileIntents"), list)
        return False

    def handle(self, message: dict[str, Any], raw: bytes) -> list[dict[str, Any]]:
        self._validate_envelope(message)
        if message["type"] in ("pairing.claim.request", "pairing.button.request"):
            return self._handle_claim(message)

        if message["type"] == "hello.request":
            if self.pairing_token is None:
                raise ProtocolError("controller_proof_authority_absent")
            try:
                EnvelopeValidator(
                    expected_board_id=reference_b64url_decode(
                        self.board_id, size=16),
                    expected_pairing_credential_id=reference_b64url_decode(
                        self.credential_id, size=16),
                    expected_pairing_token=reference_b64url_decode(
                        self.pairing_token, size=32),
                    expected_credential_generation=int(
                        self.pairing_credential_generation),
                    expected_lan_minor=None,
                ).validate(raw, now_ms=int(time.time() * 1000))
            except Exception as exc:
                raise ProtocolError("controller_proof_failed") from exc

        if message["type"] == "hello.request" and message["sequence"] == "0":
            # Upgrade control has a separate, descriptor-bound replay domain.
            # It never reads or writes application floors or duplicate caches.
            return self._handle_hello(message)

        cache_key = (message["epoch"], message["sequence"], message["messageId"])
        body_hash = hashlib.sha256(canonical(message)).digest()
        expected = self.in_sequence.get(message["epoch"], 0) + 1
        sequence = int(message["sequence"])
        catchup = False
        if sequence != expected:
            if sequence > expected and self._authenticated_hello_catchup_allowed(message):
                # The floor advances only after _handle_hello has validated the
                # transition and produced its durable result below. Commands
                # and unauthenticated/legacy hellos never enter this branch.
                catchup = True
            else:
                cached = self.duplicate_cache.get(cache_key)
                if cached and cached[0] == body_hash:
                    return copy.deepcopy(cached[1])
                raise ProtocolError("modified_duplicate" if cached else "sequence_gap_or_replay")

        payload = message["payload"]
        if message["type"] == "hello.request":
            responses = self._handle_hello(message)
        else:
            if self.sessions.get(message["sessionNonce"]) != message["protocol"]["minor"]:
                raise ProtocolError("session_not_authenticated")
            responses = self._handle_authenticated(message)
        if catchup:
            self.duplicate_cache.clear()
        self.in_sequence[message["epoch"]] = sequence
        self.duplicate_cache[cache_key] = (body_hash, copy.deepcopy(responses))
        while len(self.duplicate_cache) > 64:
            self.duplicate_cache.popitem(last=False)
        return responses

    def _cached_application_result(self, message: dict[str, Any], operation_id: str,
                                   result_type: str) -> list[dict[str, Any]] | None:
        key = (message["type"], operation_id)
        payload_hash = lan_operation_hash(message["payload"])
        saved = self.application_results.get(key)
        if not saved:
            return None
        saved_hash, saved_type, saved_payload = saved
        if saved_hash != payload_hash or saved_type != result_type:
            raise ProtocolError("application_idempotency_conflict")
        result = self._envelope(saved_type, message["sessionNonce"], copy.deepcopy(saved_payload),
                                message["messageId"])
        if message["protocol"]["minor"] == 1:
            self.close_after_response = True
            return [result]
        return [result, self.snapshot(message["sessionNonce"], minor=0)]

    def _persist_application_result(self, message: dict[str, Any], operation_id: str,
                                    result_type: str, result_payload: dict[str, Any]) -> None:
        self.application_results[(message["type"], operation_id)] = (
            lan_operation_hash(message["payload"]),
            result_type,
            copy.deepcopy(result_payload),
        )

    @staticmethod
    def _reconcile_intent(message: dict[str, Any], operation_id: str) -> dict[str, Any]:
        return {
            "operationType": message["type"],
            "operationId": operation_id,
            "operationHash": reference_b64url_encode(lan_operation_hash(message["payload"])),
        }

    def _begin_operation(self, message: dict[str, Any], operation_id: str) -> dict[str, Any]:
        intent = self._reconcile_intent(message, operation_id)
        self.receipt_wal.witness_not_applied(intent)
        if self.cut_after_stage == "WITNESSED_NOT_APPLIED":
            raise SimulatedPowerCut("cut_after_durable_not_applied_witness")
        self.receipt_wal.begin_applying(operation_id, intent["operationHash"])
        if self.cut_after_stage == "APPLYING_BEFORE_MUTATION":
            raise SimulatedPowerCut("cut_after_durable_applying_before_mutation")
        return intent

    def _complete_operation(self, intent: dict[str, Any]) -> None:
        if self.cut_after_stage == "APPLYING_AFTER_MUTATION":
            raise SimulatedPowerCut("cut_after_mutation_before_applied_checkpoint")
        self.receipt_wal.mark_applied(intent["operationId"], intent["operationHash"])

    def recover_applying_operation(self, message_type: str, operation_id: str,
                                   payload: dict[str, Any]) -> None:
        """Advance APPLYING only when the durable typed result proves the effect."""
        saved = self.application_results.get((message_type, operation_id))
        operation_digest = lan_operation_hash(payload)
        if saved is None or saved[0] != operation_digest:
            raise ProtocolError("applying_recovery_lacks_authoritative_result")
        operation_hash_text = reference_b64url_encode(operation_digest)
        self.receipt_wal.mark_applied(operation_id, operation_hash_text)

    def _handle_authenticated(self, message: dict[str, Any]) -> list[dict[str, Any]]:
        payload = message["payload"]
        if message["type"] == "registration.decision":
            decision_id = payload["decisionId"]
            cached = self._cached_application_result(message, decision_id, "registration.result")
            if cached:
                return cached
            action_map = {"approve": "approved", "reject": "rejected",
                          "revoke": "revoked", "delete": "deleted"}
            if payload.get("recordId") != self.registration["recordId"] \
                    or payload.get("registrationId") != self.registration["registrationId"] \
                    or payload.get("deviceId") != self.registration["deviceId"] \
                    or payload.get("expectedStatusGeneration") != self.registration["statusGeneration"] \
                    or payload.get("policyRevision") != self.registration["policyRevision"] \
                    or payload.get("action") not in action_map:
                raise ProtocolError("decision_precondition_failed")
            intent = self._begin_operation(message, decision_id)
            self.registration["state"] = action_map[payload["action"]]
            self.registration["statusGeneration"] = str(int(self.registration["statusGeneration"]) + 1)
            if payload["action"] in {"approve", "revoke", "delete"}:
                self.registration["credentialGeneration"] = str(
                    int(self.registration["credentialGeneration"]) + 1
                )
            self._advance_revision()
            if payload["action"] in {"revoke", "delete"}:
                self.tombstones = [{
                    "recordId": self.registration["recordId"],
                    "registrationId": self.registration["registrationId"],
                    "deviceId": self.registration["deviceId"],
                    "state": self.registration["state"],
                    "tombstoneGeneration": self.registration["statusGeneration"],
                    "credentialGeneration": self.registration["credentialGeneration"],
                    "boardRevision": self.board_revision,
                    "revokedAtMs": str(int(time.time() * 1000)),
                    "reasonCode": "edgeDecision",
                }]
            result_payload = {
                "recordId": self.registration["recordId"],
                "decisionId": decision_id,
                "registrationId": self.registration["registrationId"],
                "deviceId": self.registration["deviceId"],
                "state": self.registration["state"],
                "statusGeneration": self.registration["statusGeneration"],
                "credentialGeneration": self.registration["credentialGeneration"],
                "boardRevision": self.board_revision,
                "policyRevision": self.policy_revision,
            }
            self._persist_application_result(message, decision_id, "registration.result", result_payload)
            self._complete_operation(intent)
            result = self._envelope("registration.result", message["sessionNonce"], result_payload,
                                    message["messageId"])
            if message["protocol"]["minor"] == 1:
                self.close_after_response = True
                return [result]
            return [result, self.snapshot(message["sessionNonce"], minor=0)]

        if message["type"] == "threshold.set":
            request_id = payload["requestId"]
            cached = self._cached_application_result(message, request_id, "threshold.result")
            if cached:
                return cached
            if payload.get("recordId") != self.registration["recordId"] \
                    or payload.get("registrationId") != self.registration["registrationId"] \
                    or payload.get("deviceId") != self.registration["deviceId"] \
                    or payload.get("expectedStatusGeneration") != self.registration["statusGeneration"] \
                    or payload.get("policyRevision") != self.registration["policyRevision"]:
                raise ProtocolError("threshold_precondition_failed")
            threshold = payload.get("thresholdMm")
            if not isinstance(threshold, int) or not 100 <= threshold <= 30000:
                raise ProtocolError("threshold_bounds")
            intent = self._begin_operation(message, request_id)
            self.registration["thresholdMm"] = threshold
            self.registration["statusGeneration"] = str(int(self.registration["statusGeneration"]) + 1)
            self._advance_revision()
            result_payload = {
                "recordId": self.registration["recordId"],
                "requestId": request_id,
                "registrationId": self.registration["registrationId"],
                "deviceId": self.registration["deviceId"],
                "thresholdMm": threshold,
                "statusGeneration": self.registration["statusGeneration"],
                "boardRevision": self.board_revision,
                "policyRevision": self.policy_revision,
            }
            self._persist_application_result(message, request_id, "threshold.result", result_payload)
            self._complete_operation(intent)
            result = self._envelope("threshold.result", message["sessionNonce"], result_payload,
                                    message["messageId"])
            if message["protocol"]["minor"] == 1:
                self.close_after_response = True
                return [result]
            return [result, self.snapshot(message["sessionNonce"], minor=0)]
        raise ProtocolError("unsupported_client_message")

    def _advance_revision(self) -> None:
        self.board_revision = str(int(self.board_revision) + 1)
        self.policy_revision = str(int(self.policy_revision) + 1)
        self.registration["boardRevision"] = self.board_revision
        self.registration["policyRevision"] = self.policy_revision
        self.registration["updatedAtMs"] = str(int(time.time() * 1000))

    def export(self) -> dict[str, Any]:
        return {
            "epoch": self.epoch,
            "pairing_credential_generation": self.pairing_credential_generation,
            "board_revision": self.board_revision,
            "policy_revision": self.policy_revision,
            "registration": copy.deepcopy(self.registration),
            "tombstones": copy.deepcopy(self.tombstones),
            "application_results": copy.deepcopy(self.application_results),
            "lan_max_minor": self.lan_max_minor,
            "lan_transition_state": self.lan_transition_state,
            "lan_compatibility_established": self.lan_compatibility_established,
            "lan_transition_descriptor": copy.deepcopy(
                self.lan_transition_descriptor),
            "receipt_wal": self.receipt_wal.export_state(),
            "in_sequence": copy.deepcopy(self.in_sequence),
            "out_sequence": self.out_sequence,
            "duplicate_cache": copy.deepcopy(self.duplicate_cache),
        }

    def restore(self, state: dict[str, Any]) -> None:
        self.epoch = state["epoch"]
        self.pairing_credential_generation = state.get(
            "pairing_credential_generation", "1")
        self.board_revision = state["board_revision"]
        self.policy_revision = state["policy_revision"]
        self.registration = copy.deepcopy(state["registration"])
        self.tombstones = copy.deepcopy(state["tombstones"])
        self.application_results = copy.deepcopy(state["application_results"])
        self.lan_max_minor = state.get("lan_max_minor", self.lan_max_minor)
        self.lan_transition_state = state.get(
            "lan_transition_state", "ACTIVE_BASELINE")
        self.lan_compatibility_established = state.get(
            "lan_compatibility_established", False)
        if type(self.lan_compatibility_established) is not bool:
            raise ProtocolError("persisted_compatibility_state_invalid")
        descriptor = copy.deepcopy(state.get("lan_transition_descriptor"))
        if self.lan_transition_state not in {
                "ACTIVE_BASELINE", "PREPARED_TARGET", "ACTIVE_TARGET"}:
            raise ProtocolError("persisted_transition_state_invalid")
        if self.lan_transition_state == "ACTIVE_BASELINE":
            if descriptor is not None:
                raise ProtocolError("baseline_has_transition_descriptor")
        else:
            if not self.lan_compatibility_established:
                raise ProtocolError("transition_without_compatibility")
            if not isinstance(descriptor, dict) \
                    or set(descriptor) != self.TRANSITION_DESCRIPTOR_FIELDS:
                raise ProtocolError("persisted_transition_descriptor_invalid")
            if descriptor != {
                    **descriptor,
                    "boardId": self.board_id,
                    "pairingCredentialId": self.credential_id,
                    "boardEpoch": self.epoch,
                    "keyId": self.key_id,
                    "targetMinor": 1,
                    "receiptEpoch": self.epoch,
                    "credentialGeneration": self.pairing_credential_generation,
            }:
                raise ProtocolError("persisted_transition_binding_mismatch")
            synthetic = {
                "boardId": descriptor["boardId"],
                "pairingCredentialId": descriptor["pairingCredentialId"],
                "keyId": descriptor["keyId"],
                "epoch": descriptor["boardEpoch"],
                "payload": {
                    "transitionId": descriptor["transitionId"],
                    "controllerEpoch": descriptor["controllerEpoch"],
                    "controllerGeneration": descriptor["controllerGeneration"],
                    "credentialGeneration": descriptor["credentialGeneration"],
                },
            }
            try:
                expected_hash = reference_b64url_encode(
                    upgrade_transition_hash(synthetic))
            except ReferenceProtocolError as exc:
                raise ProtocolError("persisted_transition_binding_invalid") from exc
            if descriptor["transitionHash"] != expected_hash:
                raise ProtocolError("persisted_transition_hash_mismatch")
        self.lan_transition_descriptor = descriptor
        self.receipt_wal = ReceiptWal.restore(state.get("receipt_wal", {
            "receiptEpoch": int(self.epoch), "generation": 0, "entries": [],
        }))
        if self.receipt_wal.receipt_epoch != int(self.epoch):
            raise ProtocolError("persisted_receipt_epoch_mismatch")
        self.in_sequence = copy.deepcopy(state.get("in_sequence", {}))
        self.out_sequence = state.get("out_sequence", 0)
        self.duplicate_cache = copy.deepcopy(
            state.get("duplicate_cache", OrderedDict()))
        self.sessions = {}


class TLSSimulator:
    def __init__(self, model: BoardModel, cert: Path, key: Path) -> None:
        self.model, self.cert, self.key = model, cert, key
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(5)
        self.port = self.listener.getsockname()[1]
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "TLSSimulator":
        self.thread.start()
        return self

    def close(self) -> None:
        self.stop_event.set()
        try:
            socket.create_connection(("127.0.0.1", self.port), timeout=.2).close()
        except OSError:
            pass
        self.thread.join(timeout=2)
        self.listener.close()

    def _run(self) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.cert, self.key)
        while not self.stop_event.is_set():
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(raw, server_side=True) as conn:
                    conn.settimeout(2)
                    while not self.stop_event.is_set():
                        message, body = receive_frame(conn)
                        for response in self.model.handle(message, body):
                            send_frame(conn, response)
                        if self.model.close_after_response:
                            self.model.close_after_response = False
                            break
            except (OSError, EOFError, ssl.SSLError, ProtocolError,
                    ReferenceProtocolError, json.JSONDecodeError):
                raw.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-only-generate-pki", action="store_true", required=True)
    parser.add_argument("--board-id", default=b64id(bytes(range(16))))
    parser.add_argument("--credential-id", default=b64id(bytes(range(16, 32))))
    parser.add_argument("--pairing-token", default=b64token(bytes(range(32, 64))))
    args = parser.parse_args()
    temporary = tempfile.TemporaryDirectory(prefix="uwb-edge-test-only-")
    pki = generate_test_pki(Path(temporary.name), args.board_id)
    model = BoardModel(args.board_id, args.credential_id, args.pairing_token)
    server = TLSSimulator(model, pki["cert"], pki["key"]).start()
    print(f"TEST ONLY simulator listening on 127.0.0.1:{server.port}")
    print(f"TEST ONLY CA: {pki['ca']}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.close()
        temporary.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
