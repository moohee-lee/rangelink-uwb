"""Small production-state oracle layered over authenticated BLE records."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from .errors import ConflictError, ExpiredError, ValidationError
from .handshake import registration_operation_hash, verify_register_proof, verify_session_hash
from .record import Record


@dataclass
class RegistrationEntry:
    device_id: bytes
    registration_id: bytes
    operation_id: bytes
    state: str
    status_generation: int
    credential_generation: int
    expires_at_ms: int | None


@dataclass
class ActiveSession:
    device_id: bytes
    registration_id: bytes
    credential_generation: int
    session_handle: bytes
    offer_hash: bytes
    expires_at_ms: int
    accepted: bool = False
    started: bool = False


class BoardStateOracle:
    """Enforces approval, generation, offer, and authorized telemetry invariants."""

    _TRANSITIONS = {
        "pending": {"approved", "rejected", "expired"},
        "approved": {"revoked"},
    }

    def __init__(self) -> None:
        self.registrations: dict[bytes, RegistrationEntry] = {}
        self.registration_operations: dict[bytes, tuple[bytes, RegistrationEntry]] = {}
        self.session: ActiveSession | None = None

    def register_pending(
        self,
        record: Record,
        *,
        identity_public_key: ec.EllipticCurvePublicKey | bytes,
        channel_binding: bytes,
        registration_id: bytes,
        now_ms: int,
        expires_at_ms: int,
    ) -> RegistrationEntry:
        if len(registration_id) != 16 or expires_at_ms <= now_ms:
            raise ValidationError("registration ID/expiry is invalid")
        verify_register_proof(record, identity_public_key, channel_binding)
        body = record.body
        operation_id = body["registration_operation_id"]
        operation_hash = registration_operation_hash(body)
        existing_operation = self.registration_operations.get(operation_id)
        if existing_operation is not None:
            prior_hash, prior_entry = existing_operation
            if prior_hash != operation_hash:
                raise ConflictError("registration operation ID was reused with changed content")
            return prior_entry
        if body["device_id"] in self.registrations:
            raise ConflictError("device is already registered under another operation")
        entry = RegistrationEntry(
            body["device_id"], registration_id, operation_id, "pending", 1, 0, expires_at_ms
        )
        self.registrations[entry.device_id] = entry
        self.registration_operations[operation_id] = (operation_hash, entry)
        return entry

    def transition(self, device_id: bytes, target: str, *, now_ms: int) -> RegistrationEntry:
        try:
            entry = self.registrations[device_id]
        except KeyError as error:
            raise ValidationError("registration does not exist") from error
        if target not in self._TRANSITIONS.get(entry.state, set()):
            raise ConflictError(f"invalid registration transition {entry.state}->{target}")
        if entry.state == "pending" and entry.expires_at_ms is not None and now_ms > entry.expires_at_ms:
            if target != "expired":
                raise ExpiredError("pending registration expired")
        entry.state = target
        entry.status_generation += 1
        if target in ("approved", "revoked"):
            entry.credential_generation += 1
        if target != "pending":
            entry.expires_at_ms = None
        if target == "revoked" and self.session is not None and self.session.device_id == device_id:
            self.session = None
        return entry

    @staticmethod
    def status_body(entry: RegistrationEntry, *, updated_at_ms: int) -> dict[str, Any]:
        state_values = {
            "pending": 1,
            "approved": 2,
            "rejected": 3,
            "expired": 4,
            "revoked": 5,
        }
        return {
            "device_id": entry.device_id,
            "registration_id": entry.registration_id,
            "state": state_values[entry.state],
            "status_generation": entry.status_generation,
            "credential_generation": entry.credential_generation,
            "reason_code": None,
            "updated_at_ms": updated_at_ms,
            "expires_at_ms": entry.expires_at_ms,
            "retry_after_ms": None,
            "registration_operation_id": entry.operation_id,
        }

    def validate_status_query(self, record: Record) -> RegistrationEntry:
        if record.message_name != "status_query":
            raise ValidationError("expected status_query")
        body = record.body
        operation = self.registration_operations.get(body["registration_operation_id"])
        if operation is None or operation[1].device_id != body["device_id"]:
            raise ValidationError("status query registration operation/device mismatch")
        return operation[1]

    def validate_session_request(self, record: Record) -> RegistrationEntry:
        if record.message_name != "session_request":
            raise ValidationError("expected session_request")
        body = record.body
        try:
            entry = self.registrations[body["device_id"]]
        except KeyError as error:
            raise ValidationError("session device is unregistered") from error
        if entry.state != "approved":
            raise ConflictError("production session requires approved registration")
        if (body["registration_id"] != entry.registration_id
                or body["credential_generation"] != entry.credential_generation):
            raise ConflictError("session request credential generation/ID is stale")
        return entry

    def accept_session_offer(self, record: Record, *, now_ms: int) -> ActiveSession:
        if record.message_name != "session_offer":
            raise ValidationError("expected session_offer")
        verify_session_hash(record)
        body = record.body
        try:
            entry = self.registrations[body["device_id"]]
        except KeyError as error:
            raise ValidationError("session offer device is unregistered") from error
        if entry.state != "approved" or body["registration_id"] != entry.registration_id:
            raise ConflictError("session offer is not for an approved registration")
        if body["credential_generation"] != entry.credential_generation:
            raise ConflictError("session offer credential generation is stale")
        if body["expires_at_ms"] <= now_ms:
            raise ExpiredError("session offer expired")
        self.session = ActiveSession(
            entry.device_id,
            entry.registration_id,
            entry.credential_generation,
            body["session_handle"],
            body["offer_hash"],
            body["expires_at_ms"],
        )
        return self.session

    def validate_session_accept(self, record: Record, *, now_ms: int) -> None:
        if self.session is None or record.message_name != "session_accept":
            raise ConflictError("no session offer is active")
        verify_session_hash(record)
        body = record.body
        if now_ms >= self.session.expires_at_ms:
            raise ExpiredError("session offer expired before acceptance")
        if (body["session_handle"] != self.session.session_handle
                or body["offer_hash"] != self.session.offer_hash
                or body["credential_generation"] != self.session.credential_generation):
            raise ConflictError("session acceptance does not bind active offer/generation")
        self.session.accepted = True

    def validate_session_start(self, record: Record, *, now_ms: int) -> None:
        if (self.session is None or not self.session.accepted
                or record.message_name != "session_start"):
            raise ConflictError("no accepted session is active")
        body = record.body
        if (body["session_handle"] != self.session.session_handle
                or body["offer_hash"] != self.session.offer_hash
                or body["credential_generation"] != self.session.credential_generation):
            raise ConflictError("session start does not bind active offer/generation")
        if now_ms > body["start_deadline_ms"] or now_ms >= self.session.expires_at_ms:
            raise ExpiredError("session start deadline expired")
        self.session.started = True

    def validate_telemetry(self, record: Record) -> None:
        if self.session is None or not self.session.started or record.message_name != "telemetry":
            raise ConflictError("telemetry requires an active started session")
        body = record.body
        entry = self.registrations.get(body["device_id"])
        if entry is None or entry.state != "approved":
            raise ConflictError("telemetry device is not currently approved")
        if (body["registration_id"] != entry.registration_id
                or body["credential_generation"] != entry.credential_generation
                or body["session_handle"] != self.session.session_handle
                or body["authorized"] is not True
                or body["sts_mode"] != "provisioned"):
            raise ConflictError("telemetry authorization/session/generation mismatch")
