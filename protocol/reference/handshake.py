"""Executable BLE v2 handshake and transcript-bound proof helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from .cbor import SCHEMA
from .crypto import (
    KeySchedule,
    derive_key_schedule_ecdh,
    domain_bytes,
    domain_hash,
    fingerprint,
    load_public_key,
    public_key_bytes,
    sign_raw,
    verify_raw,
)
from .errors import ConflictError, CryptoError, ExpiredError, ValidationError
from .record import (
    FLAG_ENCRYPTED,
    FLAG_RESPONSE,
    Record,
    SecureReceiver,
    SecureSender,
    decode_record,
    encode_record,
    tbs_record_image,
)


PROTOCOL_VERSION = [2, 0]


class ConnectionIdRegistry:
    """Tracks active server connection IDs to make nonce-domain reuse explicit."""

    def __init__(self) -> None:
        self._active: set[bytes] = set()

    def reserve(self, connection_id: bytes) -> None:
        if not isinstance(connection_id, bytes) or len(connection_id) != 4:
            raise ValidationError("connection ID must be four bytes")
        if connection_id in self._active:
            raise ConflictError("connection ID is already active")
        self._active.add(connection_id)

    def release(self, connection_id: bytes) -> None:
        self._active.discard(connection_id)


@dataclass(frozen=True)
class EstablishedChannel:
    sender: SecureSender
    receiver: SecureReceiver
    binding: bytes
    schedule: KeySchedule
    peer_identity_public_key: ec.EllipticCurvePublicKey


class ClientHandshake:
    def __init__(
        self,
        *,
        identity_private_key: ec.EllipticCurvePrivateKey,
        ephemeral_private_key: ec.EllipticCurvePrivateKey,
        device_id: bytes,
        client_nonce: bytes,
        capabilities: dict[str, Any],
        expected_board_identity_fingerprint: bytes,
        supported_versions: list[list[int]] | None = None,
    ) -> None:
        if len(device_id) != 16 or len(client_nonce) != 32:
            raise ValidationError("client device ID/nonce length is invalid")
        if len(expected_board_identity_fingerprint) != 32:
            raise ValidationError("expected board fingerprint must be 32 bytes")
        self.identity_private_key = identity_private_key
        self.ephemeral_private_key = ephemeral_private_key
        self.device_id = device_id
        self.client_nonce = client_nonce
        self.capabilities = capabilities
        self.expected_board_fingerprint = expected_board_identity_fingerprint
        self.supported_versions = supported_versions or [PROTOCOL_VERSION]
        self.client_hello: Record | None = None
        self.server_hello: Record | None = None
        self.client_finish: Record | None = None
        self.server_finish: Record | None = None
        self.schedule: KeySchedule | None = None
        self.sender: SecureSender | None = None
        self.receiver: SecureReceiver | None = None
        self.peer_identity_public_key: ec.EllipticCurvePublicKey | None = None
        self.hello_hash: bytes | None = None
        self.client_finish_hash: bytes | None = None
        self.binding: bytes | None = None

    def create_client_hello(self, request_id: bytes) -> Record:
        if self.client_hello is not None:
            if self.client_hello.header.request_id != request_id:
                raise ConflictError("client hello already exists under another request ID")
            return self.client_hello
        body = {
            "supported_versions": self.supported_versions,
            "client_nonce": self.client_nonce,
            "device_id": self.device_id,
            "identity_public_key": public_key_bytes(self.identity_private_key),
            "ephemeral_public_key": public_key_bytes(self.ephemeral_private_key),
            "capabilities": self.capabilities,
            "expected_board_identity_fingerprint": self.expected_board_fingerprint,
        }
        self.client_hello = encode_record("client_hello", body, request_id, 0)
        return self.client_hello

    def accept_server_hello(self, wire: bytes) -> Record:
        if self.client_hello is None:
            raise ValidationError("client hello must be sent first")
        record = decode_record(wire)
        if record.message_name != "server_hello" or not record.header.flags & FLAG_RESPONSE:
            raise ValidationError("expected server_hello response")
        if record.header.request_id != self.client_hello.header.request_id:
            raise ValidationError("server hello request ID does not correlate")
        body = record.body
        if body["selected_version"] not in self.supported_versions or body["selected_version"] != PROTOCOL_VERSION:
            raise CryptoError("server selected an unsupported/downgraded version")
        expected_client_hash = domain_hash("client_hello_hash", self.client_hello.wire)
        if body["client_hello_hash"] != expected_client_hash:
            raise CryptoError("server hello does not bind the client hello")
        if body["board_identity_fingerprint"] != self.expected_board_fingerprint:
            raise CryptoError("server identity fingerprint is not pinned")
        board_identity = load_public_key(body["board_identity_public_key"])
        if fingerprint(board_identity) != body["board_identity_fingerprint"]:
            raise CryptoError("server public key/fingerprint mismatch")
        tbs = tbs_record_image(
            "server_hello",
            body,
            record.header.request_id,
            record.header.sequence,
            flags=record.header.flags,
            omitted_field="transcript_signature",
        )
        verify_raw(
            board_identity,
            domain_bytes("server_hello_signature") + self.client_hello.wire + tbs,
            body["transcript_signature"],
        )
        hello_hash = domain_hash("hello_transcript_hash", self.client_hello.wire, record.wire)
        schedule = derive_key_schedule_ecdh(
            self.ephemeral_private_key,
            body["ephemeral_public_key"],
            client_nonce=self.client_nonce,
            server_nonce=body["server_nonce"],
            connection_id=body["connection_id"],
            hello_transcript_hash=hello_hash,
        )
        self.server_hello = record
        self.peer_identity_public_key = board_identity
        self.hello_hash = hello_hash
        self.schedule = schedule
        self.sender = SecureSender(schedule.client_to_server_write_key, body["connection_id"])
        self.receiver = SecureReceiver(schedule.server_to_client_write_key, body["connection_id"])
        return record

    def create_client_finish(self, request_id: bytes) -> Record:
        if self.sender is None or self.schedule is None or self.hello_hash is None:
            raise ValidationError("authenticated server hello is required")
        if self.client_finish is not None:
            if self.client_finish.header.request_id != request_id:
                raise ConflictError("client finish already exists under another request ID")
            return self.client_finish
        body = {
            "transcript_hash": self.hello_hash,
            "identity_proof_signature": bytes(64),
            "client_key_fingerprint": fingerprint(self.identity_private_key),
        }
        tbs = self.sender.preview_tbs(
            "client_finish", body, request_id, omitted_field="identity_proof_signature"
        )
        body["identity_proof_signature"] = sign_raw(
            self.identity_private_key,
            domain_bytes("client_finish_signature") + self.hello_hash
            + self.schedule.secure_channel_id + tbs,
        )
        self.client_finish = self.sender.encode("client_finish", body, request_id)
        self.client_finish_hash = domain_hash(
            "client_finish_transcript_hash", self.hello_hash, self.client_finish.plaintext_image
        )
        return self.client_finish

    def accept_server_finish(self, wire: bytes, *, now_ms: int) -> EstablishedChannel:
        if (self.receiver is None or self.schedule is None or self.hello_hash is None
                or self.client_finish is None or self.client_finish_hash is None
                or self.peer_identity_public_key is None):
            raise ValidationError("client finish must be sent before server finish")
        received = self.receiver.decode(wire)
        if received.duplicate:
            raise ValidationError("initial server finish cannot be a duplicate")
        record = received.record
        if record.message_name != "server_finish" or not record.header.flags & FLAG_RESPONSE:
            raise ValidationError("expected server_finish response")
        if record.header.request_id != self.client_finish.header.request_id:
            raise ValidationError("server finish request ID does not correlate")
        body = record.body
        if body["transcript_hash"] != self.client_finish_hash:
            raise CryptoError("server finish transcript hash mismatch")
        if body["secure_channel_id"] != self.schedule.secure_channel_id:
            raise CryptoError("server finish secure channel ID mismatch")
        if body["secure_channel_expires_at_ms"] <= now_ms:
            raise ExpiredError("secure channel expired before confirmation")
        tbs = tbs_record_image(
            "server_finish",
            body,
            record.header.request_id,
            record.header.sequence,
            flags=record.header.flags,
            omitted_field="server_confirmation_signature",
        )
        verify_raw(
            self.peer_identity_public_key,
            domain_bytes("server_finish_signature") + self.client_finish_hash + tbs,
            body["server_confirmation_signature"],
        )
        self.server_finish = record
        self.binding = domain_hash(
            "secure_channel_binding",
            self.hello_hash,
            self.client_finish.plaintext_image,
            record.plaintext_image,
        )
        return EstablishedChannel(
            self.sender,
            self.receiver,
            self.binding,
            self.schedule,
            self.peer_identity_public_key,
        )


class ServerHandshake:
    def __init__(
        self,
        *,
        identity_private_key: ec.EllipticCurvePrivateKey,
        ephemeral_private_key: ec.EllipticCurvePrivateKey,
        board_id: bytes,
        server_nonce: bytes,
        connection_id: bytes,
        capabilities: dict[str, Any],
        connection_registry: ConnectionIdRegistry | None = None,
    ) -> None:
        if len(board_id) != 16 or len(server_nonce) != 32 or len(connection_id) != 4:
            raise ValidationError("server board ID/nonce/connection ID length is invalid")
        self.identity_private_key = identity_private_key
        self.ephemeral_private_key = ephemeral_private_key
        self.board_id = board_id
        self.server_nonce = server_nonce
        self.connection_id = connection_id
        self.capabilities = capabilities
        self.connection_registry = connection_registry
        if connection_registry is not None:
            connection_registry.reserve(connection_id)
        self.client_hello: Record | None = None
        self.server_hello: Record | None = None
        self.client_finish: Record | None = None
        self.server_finish: Record | None = None
        self.client_identity_public_key: ec.EllipticCurvePublicKey | None = None
        self.schedule: KeySchedule | None = None
        self.sender: SecureSender | None = None
        self.receiver: SecureReceiver | None = None
        self.hello_hash: bytes | None = None
        self.client_finish_hash: bytes | None = None
        self.binding: bytes | None = None

    def accept_client_hello(self, wire: bytes) -> Record:
        record = decode_record(wire)
        if record.message_name != "client_hello" or record.header.flags != 0:
            raise ValidationError("expected unflagged client_hello")
        body = record.body
        if PROTOCOL_VERSION not in body["supported_versions"]:
            raise ValidationError("client does not offer protocol 2.0")
        if body["expected_board_identity_fingerprint"] != fingerprint(self.identity_private_key):
            raise CryptoError("client expected a different board identity")
        client_identity = load_public_key(body["identity_public_key"])
        load_public_key(body["ephemeral_public_key"])
        if body["identity_public_key"] == body["ephemeral_public_key"]:
            raise CryptoError("client identity and ephemeral keys must be distinct")
        self.client_hello = record
        self.client_identity_public_key = client_identity
        return record

    def create_server_hello(self, *, certificate_chain_der: list[bytes] | None = None) -> Record:
        if self.client_hello is None:
            raise ValidationError("client hello must be accepted first")
        if self.server_hello is not None:
            return self.server_hello
        client_body = self.client_hello.body
        body: dict[str, Any] = {
            "selected_version": PROTOCOL_VERSION,
            "server_nonce": self.server_nonce,
            "board_id": self.board_id,
            "board_identity_public_key": public_key_bytes(self.identity_private_key),
            "board_identity_fingerprint": fingerprint(self.identity_private_key),
            "ephemeral_public_key": public_key_bytes(self.ephemeral_private_key),
            "capabilities": self.capabilities,
            "connection_id": self.connection_id,
            "client_hello_hash": domain_hash("client_hello_hash", self.client_hello.wire),
            "transcript_signature": bytes(64),
        }
        if certificate_chain_der is not None:
            body["certificate_chain_der"] = certificate_chain_der
        tbs = tbs_record_image(
            "server_hello",
            body,
            self.client_hello.header.request_id,
            0,
            flags=FLAG_RESPONSE,
            omitted_field="transcript_signature",
        )
        body["transcript_signature"] = sign_raw(
            self.identity_private_key,
            domain_bytes("server_hello_signature") + self.client_hello.wire + tbs,
        )
        self.server_hello = encode_record(
            "server_hello", body, self.client_hello.header.request_id, 0, flags=FLAG_RESPONSE
        )
        self.hello_hash = domain_hash(
            "hello_transcript_hash", self.client_hello.wire, self.server_hello.wire
        )
        self.schedule = derive_key_schedule_ecdh(
            self.ephemeral_private_key,
            client_body["ephemeral_public_key"],
            client_nonce=client_body["client_nonce"],
            server_nonce=self.server_nonce,
            connection_id=self.connection_id,
            hello_transcript_hash=self.hello_hash,
        )
        self.receiver = SecureReceiver(self.schedule.client_to_server_write_key, self.connection_id)
        self.sender = SecureSender(self.schedule.server_to_client_write_key, self.connection_id)
        return self.server_hello

    def accept_client_finish(self, wire: bytes) -> Record:
        if (self.receiver is None or self.schedule is None or self.hello_hash is None
                or self.client_hello is None or self.client_identity_public_key is None):
            raise ValidationError("server hello must be sent first")
        received = self.receiver.decode(wire)
        if received.duplicate:
            raise ValidationError("initial client finish cannot be a duplicate")
        record = received.record
        if record.message_name != "client_finish" or record.header.flags != FLAG_ENCRYPTED:
            raise ValidationError("expected client_finish")
        body = record.body
        if body["transcript_hash"] != self.hello_hash:
            raise CryptoError("client finish transcript hash mismatch")
        if body["client_key_fingerprint"] != fingerprint(self.client_identity_public_key):
            raise CryptoError("client finish identity fingerprint mismatch")
        tbs = tbs_record_image(
            "client_finish",
            body,
            record.header.request_id,
            record.header.sequence,
            flags=record.header.flags,
            omitted_field="identity_proof_signature",
        )
        verify_raw(
            self.client_identity_public_key,
            domain_bytes("client_finish_signature") + self.hello_hash
            + self.schedule.secure_channel_id + tbs,
            body["identity_proof_signature"],
        )
        self.client_finish = record
        self.client_finish_hash = domain_hash(
            "client_finish_transcript_hash", self.hello_hash, record.plaintext_image
        )
        return record

    def create_server_finish(self, *, expires_at_ms: int) -> Record:
        if (self.sender is None or self.schedule is None or self.client_finish_hash is None
                or self.client_finish is None or self.hello_hash is None):
            raise ValidationError("client finish must be accepted first")
        if self.server_finish is not None:
            return self.server_finish
        body = {
            "transcript_hash": self.client_finish_hash,
            "server_confirmation_signature": bytes(64),
            "secure_channel_id": self.schedule.secure_channel_id,
            "secure_channel_expires_at_ms": expires_at_ms,
        }
        tbs = self.sender.preview_tbs(
            "server_finish",
            body,
            self.client_finish.header.request_id,
            flags=FLAG_RESPONSE,
            omitted_field="server_confirmation_signature",
        )
        body["server_confirmation_signature"] = sign_raw(
            self.identity_private_key,
            domain_bytes("server_finish_signature") + self.client_finish_hash + tbs,
        )
        self.server_finish = self.sender.encode(
            "server_finish", body, self.client_finish.header.request_id, flags=FLAG_RESPONSE
        )
        self.binding = domain_hash(
            "secure_channel_binding",
            self.hello_hash,
            self.client_finish.plaintext_image,
            self.server_finish.plaintext_image,
        )
        return self.server_finish

    def established_channel(self) -> EstablishedChannel:
        if (self.sender is None or self.receiver is None or self.binding is None
                or self.schedule is None or self.client_identity_public_key is None):
            raise ValidationError("server handshake is not established")
        return EstablishedChannel(
            self.sender,
            self.receiver,
            self.binding,
            self.schedule,
            self.client_identity_public_key,
        )


def capability_digest(capabilities: dict[str, Any]) -> bytes:
    return domain_hash("capability_digest", SCHEMA.encode_capabilities(capabilities))


def registration_operation_hash(body: dict[str, Any]) -> bytes:
    if "proof_of_possession_signature" not in body:
        raise ValidationError("registration operation hash requires the full register body")
    operation_body = dict(body)
    del operation_body["proof_of_possession_signature"]
    encoded = SCHEMA.encode_body(
        "register_request",
        operation_body,
        omit_required=("proof_of_possession_signature",),
    )
    return domain_hash("registration_operation_hash", encoded)


def add_register_proof(
    sender: SecureSender,
    body: dict[str, Any],
    request_id: bytes,
    identity_private_key: ec.EllipticCurvePrivateKey,
    channel_binding: bytes,
) -> dict[str, Any]:
    result = dict(body)
    result["proof_of_possession_signature"] = bytes(64)
    tbs = sender.preview_tbs(
        "register_request", result, request_id, omitted_field="proof_of_possession_signature"
    )
    result["proof_of_possession_signature"] = sign_raw(
        identity_private_key,
        domain_bytes("register_proof_of_possession_signature") + channel_binding + tbs,
    )
    return result


def verify_register_proof(
    record: Record,
    identity_public_key: ec.EllipticCurvePublicKey | bytes,
    channel_binding: bytes,
) -> None:
    if record.message_name != "register_request":
        raise ValidationError("register proof requires register_request")
    tbs = tbs_record_image(
        record.message_name,
        record.body,
        record.header.request_id,
        record.header.sequence,
        flags=record.header.flags,
        omitted_field="proof_of_possession_signature",
    )
    verify_raw(
        identity_public_key,
        domain_bytes("register_proof_of_possession_signature") + channel_binding + tbs,
        record.body["proof_of_possession_signature"],
    )


def add_session_hash(
    sender: SecureSender,
    message_name: str,
    body: dict[str, Any],
    request_id: bytes,
    *,
    response: bool,
) -> dict[str, Any]:
    definitions = {
        "session_offer": ("offer_hash", "session_offer_hash"),
        "session_accept": ("acceptance_hash", "session_acceptance_hash"),
    }
    try:
        field, domain = definitions[message_name]
    except KeyError as error:
        raise ValidationError("session hash helper supports offer/accept only") from error
    result = dict(body)
    result[field] = bytes(32)
    tbs = sender.preview_tbs(
        message_name,
        result,
        request_id,
        flags=FLAG_RESPONSE if response else 0,
        omitted_field=field,
    )
    result[field] = domain_hash(domain, tbs)
    return result


def verify_session_hash(record: Record) -> None:
    definitions = {
        "session_offer": ("offer_hash", "session_offer_hash"),
        "session_accept": ("acceptance_hash", "session_acceptance_hash"),
    }
    try:
        field, domain = definitions[record.message_name]
    except KeyError as error:
        raise ValidationError("session hash helper supports offer/accept only") from error
    tbs = tbs_record_image(
        record.message_name,
        record.body,
        record.header.request_id,
        record.header.sequence,
        flags=record.header.flags,
        omitted_field=field,
    )
    if record.body[field] != domain_hash(domain, tbs):
        raise CryptoError(f"{record.message_name} {field} mismatch")
