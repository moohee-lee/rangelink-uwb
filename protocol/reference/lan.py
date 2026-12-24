"""Canonical LAN JSON, physical claim, replay, and reconciliation oracle."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import re
import struct
import threading
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from .cbor import validate_alias
from .contract import lan
from .errors import (
    ConflictError,
    ExpiredError,
    OutOfOrderError,
    ReplayError,
    ValidationError,
)


_LAN = lan()
MAX_MESSAGE_BYTES = _LAN["limits"]["max_message_bytes"]
MAX_SKEW_MS = _LAN["limits"]["maximum_clock_skew_ms"]
LAN_MAJOR = _LAN["version"]["major"]
LAN_BASELINE_MINOR = _LAN["version"]["baselineMinor"]
LAN_CURRENT_MINOR = _LAN["version"]["currentMinor"]
DECIMAL = re.compile(r"0|[1-9][0-9]*")
B64URL = re.compile(r"[A-Za-z0-9_-]+")
REFERENCE_TLS_LEAF_SHA256 = hashlib.sha256(
    b"RangeLink-reference-test-tls-leaf"
).digest()
_CONTROLLER_CHALLENGE = _LAN["staged_controller_challenge_proof"]
_CONTROLLER_PROOF_MARKER = _CONTROLLER_CHALLENGE["request_transcript"][
    "controller_proof_marker_ascii"
]


class _FrozenDict(dict[Any, Any]):
    @staticmethod
    def _immutable(*_args: Any, **_kwargs: Any) -> None:
        raise TypeError("validated LAN envelope is immutable")

    __setitem__ = _immutable
    __delitem__ = _immutable
    clear = _immutable
    pop = _immutable
    popitem = _immutable
    setdefault = _immutable
    update = _immutable
    __ior__ = _immutable


def _freeze_json(value: Any) -> Any:
    if isinstance(value, dict):
        return _FrozenDict({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_json(item) for item in value)
    return value


def b64url_encode(value: bytes) -> str:
    if not isinstance(value, bytes):
        raise TypeError("base64url source must be bytes")
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def b64url_decode(value: Any, *, size: int | None = None, name: str = "value") -> bytes:
    if not isinstance(value, str) or not B64URL.fullmatch(value) or "=" in value:
        raise ValidationError(f"{name} must be unpadded base64url")
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise ValidationError(f"{name} is malformed base64url") from error
    if b64url_encode(decoded) != value:
        raise ValidationError(f"{name} base64url is non-canonical")
    if size is not None and len(decoded) != size:
        raise ValidationError(f"{name} must decode to {size} bytes")
    return decoded


def controller_proof_key(
    pairing_token: bytes, board_id: bytes, pairing_credential_id: bytes
) -> bytes:
    if (len(pairing_token) != 32 or len(board_id) != 16
            or len(pairing_credential_id) != 16):
        raise ValidationError("controller proof key input has invalid width")
    domain = _CONTROLLER_CHALLENGE["proof_key"]["domain_ascii"].encode("ascii")
    return hashlib.sha256(
        domain + board_id + pairing_credential_id + pairing_token
    ).digest()


def materialize_controller_proof(
    envelope: dict[str, Any],
    *,
    pairing_token: bytes,
    tls_leaf_sha256: bytes = REFERENCE_TLS_LEAF_SHA256,
    credential_generation: int = 1,
) -> dict[str, Any]:
    if len(tls_leaf_sha256) != 32 or credential_generation <= 0:
        raise ValidationError("controller proof authority is invalid")
    value = copy.deepcopy(envelope)
    payload = value.get("payload")
    if not isinstance(payload, dict):
        raise ValidationError("controller proof payload is invalid")
    payload["controllerProof"] = _CONTROLLER_PROOF_MARKER
    template = canonical_json(value)
    transcript_domain = _CONTROLLER_CHALLENGE["request_transcript"][
        "domain_ascii"
    ].encode("ascii") + b"\0"
    transcript = hashlib.sha256(transcript_domain + template).digest()
    board_id = b64url_decode(value["boardId"], size=16, name="boardId")
    credential_id = b64url_decode(
        value["pairingCredentialId"], size=16, name="pairingCredentialId"
    )
    session_nonce = b64url_decode(
        value["sessionNonce"], size=16, name="sessionNonce"
    )
    message_id = uuid.UUID(value["messageId"]).bytes
    numeric = struct.pack(
        ">IQQ", int(value["keyId"]), int(value["epoch"]), credential_generation
    )
    proof_domain = _CONTROLLER_CHALLENGE["challenge_proof"][
        "domain_ascii"
    ].encode("ascii") + b"\0"
    preimage = (
        proof_domain
        + bytes([_CONTROLLER_CHALLENGE["challenge_proof"]["mode"]])
        + board_id + credential_id + numeric + session_nonce + message_id
        + tls_leaf_sha256 + transcript
    )
    proof = hmac.new(
        controller_proof_key(pairing_token, board_id, credential_id),
        preimage,
        hashlib.sha256,
    ).digest()
    payload["controllerProof"] = b64url_encode(proof)
    return value


def decimal_uint(value: Any, *, max_digits: int, name: str) -> int:
    if not isinstance(value, str) or len(value) > max_digits or not DECIMAL.fullmatch(value):
        raise ValidationError(f"{name} must be canonical unsigned-decimal text")
    decoded = int(value)
    if decoded > 0xFFFFFFFFFFFFFFFF:
        raise ValidationError(f"{name} exceeds u64")
    return decoded


def _reject_constant(value: str) -> None:
    raise ValidationError(f"non-finite JSON number {value} is forbidden")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError(f"duplicate JSON member {key}")
        result[key] = value
    return result


def parse_json(data: bytes | str) -> dict[str, Any]:
    if isinstance(data, str):
        try:
            raw = data.encode("utf-8", "strict")
        except UnicodeEncodeError as error:
            raise ValidationError("LAN JSON text contains invalid Unicode") from error
    elif isinstance(data, bytes):
        raw = data
    else:
        raise TypeError("LAN JSON input must be bytes or text")
    if len(raw) > MAX_MESSAGE_BYTES:
        raise ValidationError("LAN JSON exceeds message bound")
    try:
        text = raw.decode("utf-8", "strict")
        value = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValidationError("LAN JSON is malformed UTF-8 JSON") from error
    if not isinstance(value, dict):
        raise ValidationError("LAN envelope must be a JSON object")
    _reject_floats(value)
    return value


def _reject_floats(value: Any) -> None:
    if isinstance(value, float):
        raise ValidationError("floating-point JSON is outside the LAN schema")
    if isinstance(value, list):
        for item in value:
            _reject_floats(item)
    elif isinstance(value, dict):
        for item in value.values():
            _reject_floats(item)


def canonical_json(value: dict[str, Any]) -> bytes:
    _reject_floats(value)
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8", "strict")
    except (TypeError, ValueError, UnicodeEncodeError) as error:
        raise ValidationError("LAN value is not canonicalizable JSON") from error
    if len(encoded) > MAX_MESSAGE_BYTES:
        raise ValidationError("canonical LAN JSON exceeds message bound")
    return encoded


def json_node_count(value: Any) -> int:
    """Count JSON values exactly as the negotiated LAN tree budget does."""

    if isinstance(value, dict):
        return 1 + sum(json_node_count(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return 1 + sum(json_node_count(item) for item in value)
    return 1


def _validate_json_tree(value: Any, *, minor: int, depth: int = 0) -> None:
    limits = _LAN["limits"]
    if depth > limits["json_max_depth"]:
        raise ValidationError("LAN JSON exceeds negotiated depth bound")
    if json_node_count(value) > limits["json_max_nodes_by_minor"][str(minor)]:
        raise ValidationError("LAN JSON exceeds negotiated node bound")
    if isinstance(value, str):
        try:
            encoded = value.encode("utf-8", "strict")
        except UnicodeEncodeError as error:
            raise ValidationError("LAN JSON string contains invalid Unicode") from error
        if len(encoded) > limits["json_max_string_bytes"]:
            raise ValidationError("LAN JSON string exceeds negotiated byte bound")
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValidationError("LAN JSON object keys must be text")
            _validate_json_tree(item, minor=minor, depth=depth + 1)
    elif isinstance(value, list):
        for item in value:
            _validate_json_tree(item, minor=minor, depth=depth + 1)


def _uuid(value: Any, name: str, *, nullable: bool = False) -> str | None:
    if nullable and value is None:
        return None
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be a lowercase UUID")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as error:
        raise ValidationError(f"{name} is not a UUID") from error
    if str(parsed) != value:
        raise ValidationError(f"{name} UUID must be canonical lowercase")
    return value


def _validate_object(
    value: Any,
    schema: dict[str, dict[str, Any]],
    *,
    name: str,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be an object")
    if set(value) != set(schema):
        raise ValidationError(
            f"{name} fields differ; missing={sorted(set(schema)-set(value))}, "
            f"unknown={sorted(set(value)-set(schema))}"
        )
    for field_name, definition in schema.items():
        _validate_value(value[field_name], definition, f"{name}.{field_name}")
    return value


def _is_legacy_protocol(value: Any) -> bool:
    legacy = _LAN["version_negotiation"]["legacy_advertisement"]
    return (isinstance(value, dict) and set(value) == {"major", "minor"}
            and type(value["major"]) is int and type(value["minor"]) is int
            and value["major"] == legacy["major"] and value["minor"] == legacy["minor"])


def _supported_protocol_range(value: Any, name: str) -> tuple[int, int, int]:
    legacy = _LAN["version_negotiation"]["legacy_advertisement"]
    if _is_legacy_protocol(value):
        return legacy["major"], legacy["minor"], legacy["minor"]
    if not isinstance(value, dict) or set(value) != {"major", "baselineMinor", "maxMinor"}:
        raise ValidationError(f"{name} must be a legacy version or LAN range advertisement")
    major = value["major"]
    baseline = value["baselineMinor"]
    maximum = value["maxMinor"]
    if (type(major) is not int or type(baseline) is not int or type(maximum) is not int
            or major != LAN_MAJOR or baseline != LAN_BASELINE_MINOR
            or maximum < baseline or maximum > LAN_CURRENT_MINOR):
        raise ValidationError(f"{name} LAN version range is invalid")
    return major, baseline, maximum


def select_lan_protocol(
    client_supported: Any,
    server_supported: Any | None = None,
) -> dict[str, int]:
    """Select the highest common authenticated LAN minor."""

    if server_supported is None:
        server_supported = _LAN["version_negotiation"]["local_advertisement"]
    client_major, client_minimum, client_maximum = _supported_protocol_range(
        client_supported, "client supportedProtocol"
    )
    server_major, server_minimum, server_maximum = _supported_protocol_range(
        server_supported, "server supportedProtocol"
    )
    if client_major != server_major:
        raise ValidationError("LAN peers do not share a protocol major")
    minimum = max(client_minimum, server_minimum)
    maximum = min(client_maximum, server_maximum)
    if minimum > maximum:
        raise ValidationError("LAN peers have no common protocol minor")
    return {"major": client_major, "minor": maximum}


def _payload_schema(
    message_type: str,
    minor: int,
    payload: Any,
    *,
    sequence: int = 1,
) -> dict[str, dict[str, Any]]:
    schema = dict(_LAN["payload_schemas"][message_type])
    if minor == LAN_CURRENT_MINOR:
        schema.update(_LAN["minor_payload_extensions"][str(minor)].get(message_type, {}))
    if (message_type == "pairing.claim.result" and isinstance(payload, dict)
            and "lanResume" in payload):
        schema.update(_LAN["bootstrap_payload_extensions"][message_type])
    if sequence == 0 and message_type in ("hello.request", "hello.result"):
        if minor == LAN_BASELINE_MINOR:
            schema.update(_LAN["bootstrap_payload_extensions"][message_type])
        elif minor == LAN_CURRENT_MINOR:
            schema.update(_LAN["target_control_payload_extensions"][message_type])
    return schema


def _validate_value(value: Any, definition: dict[str, Any], name: str) -> Any:
    kind = definition["type"]
    if kind == "pairing_lan_resume":
        if not isinstance(value, dict) or set(value) != {"receiptEpoch", "receiptGeneration"}:
            raise ValidationError(f"{name} pairing LAN resume shape is invalid")
        for key in value:
            decimal_uint(value[key], name=f"{name}.{key}", max_digits=20)
        if value["receiptEpoch"] == "0":
            raise ValidationError(f"{name} receipt epoch must be nonzero")
        return value
    if kind == "uuid_lowercase":
        return _uuid(value, name)
    if kind == "base64url_no_padding":
        return b64url_decode(value, size=definition.get("decoded_size_bytes"), name=name)
    if kind == "uint_decimal_string":
        return decimal_uint(value, max_digits=definition["max_digits"], name=name)
    if kind == "protocol_version_2_0":
        if (not isinstance(value, dict) or set(value) != {"major", "minor"}
                or type(value["major"]) is not int or type(value["minor"]) is not int
                or value["major"] != 2 or value["minor"] != 0):
            raise ValidationError(f"{name} must be protocol 2.0")
        return value
    if kind == "lan_supported_protocol":
        _supported_protocol_range(value, name)
        return value
    if kind == "lan_selected_protocol":
        if (not isinstance(value, dict) or set(value) != {"major", "minor"}
                or type(value["major"]) is not int or type(value["minor"]) is not int
                or value["major"] != LAN_MAJOR
                or not LAN_BASELINE_MINOR <= value["minor"] <= LAN_CURRENT_MINOR):
            raise ValidationError(f"{name} must be a supported selected LAN version")
        if "const" in definition and value != definition["const"]:
            raise ValidationError(f"{name} does not equal its protocol constant")
        return value
    if kind == "boolean":
        if type(value) is not bool:
            raise ValidationError(f"{name} must be boolean")
    elif kind == "integer":
        if type(value) is not int or not definition["minimum"] <= value <= definition["maximum"]:
            raise ValidationError(f"{name} integer is outside bounds")
    elif kind == "enum_text":
        if not isinstance(value, str) or value not in definition["values"]:
            raise ValidationError(f"{name} is outside its text enum")
    elif kind == "string":
        if not isinstance(value, str):
            raise ValidationError(f"{name} must be text")
        try:
            encoded = value.encode("utf-8", "strict")
        except UnicodeEncodeError as error:
            raise ValidationError(f"{name} has invalid Unicode") from error
        maximum = definition.get("max_utf8_bytes")
        if maximum is None and "max_utf8_bytes_ref" in definition:
            maximum = _LAN["limits"][definition["max_utf8_bytes_ref"]]
        if maximum is not None and len(encoded) > maximum:
            raise ValidationError(f"{name} exceeds UTF-8 bound")
    elif kind == "alias":
        validate_alias(value)
    elif kind == "object":
        if not isinstance(value, dict):
            raise ValidationError(f"{name} must be an object")
        if len(canonical_json(value)) > definition["max_serialized_bytes"]:
            raise ValidationError(f"{name} exceeds object bound")
    elif kind == "array_object_ref":
        if not isinstance(value, (list, tuple)):
            raise ValidationError(f"{name} must be an array")
        maximum = _LAN["limits"][definition["max_items_ref"]]
        if len(value) > maximum:
            raise ValidationError(f"{name} exceeds item bound")
        nested = _LAN["payload_object_schemas"][definition["schema_ref"]]
        for index, item in enumerate(value):
            _validate_object(item, nested, name=f"{name}[{index}]")
    else:
        raise ValidationError(f"unsupported LAN schema type {kind}")
    if "const" in definition and value != definition["const"]:
        raise ValidationError(f"{name} does not equal its protocol constant")
    return value


def _contains_secret_name(value: Any, secret_name: str) -> bool:
    if isinstance(value, dict):
        return secret_name in value or any(_contains_secret_name(item, secret_name) for item in value.values())
    if isinstance(value, list):
        return any(_contains_secret_name(item, secret_name) for item in value)
    return False


@dataclass(frozen=True)
class ValidatedEnvelope:
    value: dict[str, Any]
    canonical: bytes
    message_type: str
    message_id: str
    pairing_credential_id: str
    protocol_minor: int
    pairing_token_authenticated: bool
    epoch: int
    sequence: int
    body_hash: bytes
    envelope_hash: bytes


class EnvelopeValidator:
    def __init__(
        self,
        *,
        expected_board_id: bytes | None = None,
        expected_pairing_credential_id: bytes | None = None,
        expected_pairing_token: bytes | None = None,
        expected_tls_leaf_sha256: bytes = REFERENCE_TLS_LEAF_SHA256,
        expected_credential_generation: int = 1,
        expected_lan_minor: int | tuple[int, ...] | set[int] | frozenset[int] | None =
        LAN_BASELINE_MINOR,
    ) -> None:
        self.expected_board_id = (
            None if expected_board_id is None else b64url_encode(expected_board_id)
        )
        self.expected_pairing_id = (
            None if expected_pairing_credential_id is None
            else b64url_encode(expected_pairing_credential_id)
        )
        if expected_pairing_token is not None and len(expected_pairing_token) != 32:
            raise ValueError("expected pairing token must be exactly 32 bytes")
        if len(expected_tls_leaf_sha256) != 32:
            raise ValueError("expected TLS leaf digest must be exactly 32 bytes")
        if type(expected_credential_generation) is not int or expected_credential_generation <= 0:
            raise ValueError("expected credential generation must be positive")
        self.expected_pairing_token = expected_pairing_token
        self.expected_tls_leaf_sha256 = expected_tls_leaf_sha256
        self.expected_credential_generation = expected_credential_generation
        if expected_lan_minor is None:
            self.expected_lan_minors: frozenset[int] | None = None
        else:
            values = ((expected_lan_minor,) if type(expected_lan_minor) is int
                      else tuple(expected_lan_minor))
            if (not values or any(
                type(value) is not int
                or value not in range(LAN_BASELINE_MINOR, LAN_CURRENT_MINOR + 1)
                for value in values
            )):
                raise ValueError("expected LAN minor set is outside the local range")
            self.expected_lan_minors = frozenset(values)

    def validate(self, source: bytes | str | dict[str, Any], *, now_ms: int) -> ValidatedEnvelope:
        # Dict callers receive the same canonical detach as wire callers; no
        # post-validation mutation of the source can alter a binding decision.
        value = (parse_json(canonical_json(source))
                 if isinstance(source, dict) else parse_json(source))
        required = _LAN["envelope"]["required_fields"]
        if set(value) != set(required):
            raise ValidationError("LAN envelope fields do not exactly match the protocol schema")
        protocol = value["protocol"]
        if (not isinstance(protocol, dict) or set(protocol) != {"major", "minor"}
                or type(protocol["major"]) is not int or type(protocol["minor"]) is not int
                or protocol["major"] != LAN_MAJOR
                or protocol["minor"] not in range(LAN_BASELINE_MINOR, LAN_CURRENT_MINOR + 1)):
            raise ValidationError("LAN protocol version mismatch/downgrade")
        protocol_minor = protocol["minor"]
        if (self.expected_lan_minors is not None
                and protocol_minor not in self.expected_lan_minors):
            raise ValidationError("LAN envelope does not use the persisted selected minor")
        _validate_json_tree(value, minor=protocol_minor)
        message_type = value["type"]
        if message_type not in _LAN["message_types"]:
            if message_type in _LAN["protocol_planes"]["maintenance_migration"]["message_types"]:
                raise ValidationError("maintenance message is outside the application LAN parser")
            raise ValidationError("unknown LAN message type")
        message_id = _uuid(value["messageId"], "messageId")
        _uuid(value["correlationId"], "correlationId", nullable=True)
        for name in ("boardId", "pairingCredentialId", "sessionNonce"):
            definition = _LAN["envelope"]["fields"][name]
            b64url_decode(value[name], size=definition["decoded_size_bytes"], name=name)
        if self.expected_board_id is not None and value["boardId"] != self.expected_board_id:
            raise ValidationError("LAN board ID is not the paired board")
        if self.expected_pairing_id is not None and value["pairingCredentialId"] != self.expected_pairing_id:
            raise ValidationError("LAN pairing credential ID mismatch")
        for name in ("keyId", "epoch", "sequence", "sentAtMs", "expiresAtMs"):
            definition = _LAN["envelope"]["fields"][name]
            decimal_uint(value[name], max_digits=definition["max_digits"], name=name)
        epoch = int(value["epoch"])
        sequence = int(value["sequence"])
        sent_at, expires_at = int(value["sentAtMs"]), int(value["expiresAtMs"])
        if expires_at <= sent_at:
            raise ValidationError("LAN expiry must be after sent time")
        if now_ms > expires_at:
            raise ExpiredError("LAN envelope expired")
        if abs(now_ms - sent_at) > MAX_SKEW_MS:
            raise ExpiredError("LAN sent time exceeds maximum clock skew")
        payload = _validate_object(
            value["payload"],
            _payload_schema(
                message_type,
                protocol_minor,
                value["payload"],
                sequence=sequence,
            ),
            name=f"payload[{message_type}]",
        )
        self._validate_cross_fields(
            value, payload, message_type, protocol_minor, epoch, sequence
        )
        canonical = canonical_json(value)
        return ValidatedEnvelope(
            value=_freeze_json(value),
            canonical=canonical,
            message_type=message_type,
            message_id=message_id,
            pairing_credential_id=value["pairingCredentialId"],
            protocol_minor=protocol_minor,
            pairing_token_authenticated=(
                message_type == "hello.request" and self.expected_pairing_token is not None
            ),
            epoch=epoch,
            sequence=sequence,
            body_hash=hashlib.sha256(canonical_json(payload)).digest(),
            envelope_hash=hashlib.sha256(canonical).digest(),
        )

    def _validate_cross_fields(
        self,
        envelope: dict[str, Any],
        payload: dict[str, Any],
        message_type: str,
        protocol_minor: int,
        epoch: int,
        sequence: int,
    ) -> None:
        allowed_token_types = {"pairing.claim.result"}
        if message_type not in allowed_token_types and _contains_secret_name(payload, "pairingToken"):
            raise ValidationError("pairingToken is forbidden outside the claim result")
        if message_type != "hello.request" and _contains_secret_name(payload, "controllerProof"):
            raise ValidationError("controllerProof is forbidden outside hello.request")
        if message_type != "pairing.claim.request" and _contains_secret_name(payload, "claimCode"):
            raise ValidationError("claimCode is forbidden outside claim request")
        if "pairingCredentialId" in payload and payload["pairingCredentialId"] != envelope["pairingCredentialId"]:
            raise ValidationError("payload/envelope pairing credential ID mismatch")
        if "challengeNonce" in payload and payload["challengeNonce"] != envelope["sessionNonce"]:
            raise ValidationError("payload challenge must exactly equal envelope session nonce")
        if message_type.startswith("pairing.claim.") or message_type == "pairing.button.request":
            if protocol_minor != LAN_BASELINE_MINOR:
                raise ValidationError("physical claim is restricted to LAN 2.0")
            if epoch != 0 or sequence != 0:
                raise ValidationError("pre-auth claim must use epoch/sequence zero")
            if message_type in ("pairing.claim.request", "pairing.button.request"):
                if envelope["keyId"] != "0" or envelope["correlationId"] is not None:
                    raise ValidationError("claim request keyId/correlationId semantics violated")
            else:
                if envelope["correlationId"] is None or payload["keyId"] != envelope["keyId"]:
                    raise ValidationError("claim result correlation/keyId semantics violated")
                if int(payload["boardEpoch"]) == 0 or int(payload["credentialGeneration"]) == 0:
                    raise ValidationError("claim result must create nonzero epoch/generation")
            return
        transition_control = sequence == 0
        if epoch == 0 or envelope["keyId"] == "0":
            raise ValidationError("authenticated LAN records require nonzero epoch/keyId")
        if transition_control and message_type not in ("hello.request", "hello.result"):
            raise ValidationError("sequence zero is reserved for hello transition control")
        if transition_control:
            if message_type == "hello.request" and self.expected_pairing_token is None:
                raise ValidationError("transition control requires controller-proof authentication")
            if (_is_legacy_protocol(payload["supportedProtocol"])
                    or int(payload["controllerEpoch"]) == 0
                    or int(payload["controllerGeneration"]) == 0
                    or int(payload["credentialGeneration"]) == 0):
                raise ValidationError("transition control has invalid stable binding fields")
            expected_hash = b64url_encode(upgrade_transition_hash(envelope))
            if payload["transitionHash"] != expected_hash:
                raise ValidationError("transitionHash does not match the typed control binding")
        if message_type == "hello.request":
            if envelope["correlationId"] is not None:
                raise ValidationError("hello request correlationId must be null")
            if (protocol_minor == LAN_BASELINE_MINOR and not transition_control
                    and not _is_legacy_protocol(payload["supportedProtocol"])):
                raise ValidationError("LAN 2.0 range advertisement requires sequence-zero control")
            if protocol_minor == LAN_CURRENT_MINOR:
                if int(payload["receiptEpoch"]) != epoch:
                    raise ValidationError("LAN 2.1 receipt epoch must equal authenticated board epoch")
                if (transition_control and
                        (payload["acknowledgedReceiptGeneration"] != "0"
                         or payload["reconcileIntents"])):
                    raise ValidationError(
                        "C3 transition control cannot acknowledge or reconcile application intents"
                    )
                operation_ids = [item["operationId"] for item in payload["reconcileIntents"]]
                if len(operation_ids) != len(set(operation_ids)):
                    raise ValidationError("LAN 2.1 reconcile intents contain duplicate operation IDs")
            if self.expected_pairing_token is not None:
                supplied = b64url_decode(
                    payload["controllerProof"], size=32, name="controllerProof"
                )
                generation = int(payload.get(
                    "credentialGeneration", self.expected_credential_generation
                ))
                expected_envelope = materialize_controller_proof(
                    envelope,
                    pairing_token=self.expected_pairing_token,
                    tls_leaf_sha256=self.expected_tls_leaf_sha256,
                    credential_generation=generation,
                )
                expected = b64url_decode(
                    expected_envelope["payload"]["controllerProof"],
                    size=32,
                    name="controllerProof",
                )
                if not hmac.compare_digest(supplied, expected):
                    raise ValidationError("controller proof authentication failed")
        elif message_type == "hello.result":
            if envelope["correlationId"] is None:
                raise ValidationError("hello result must correlate hello request")
            if int(payload["boardEpoch"]) != epoch:
                raise ValidationError("hello result boardEpoch/envelope epoch mismatch")
            if ("receiptEpoch" in payload and int(payload["receiptEpoch"]) != epoch):
                raise ValidationError("hello result receipt epoch must equal authenticated board epoch")
            if transition_control:
                expected_state = (
                    "PREPARED_TARGET"
                    if protocol_minor == LAN_BASELINE_MINOR
                    else "ACTIVE_TARGET"
                )
                if payload["transitionState"] not in (expected_state, "ACTIVE_TARGET"):
                    raise ValidationError("transition control result has an invalid durable phase")
        elif message_type == "snapshot":
            registrations = payload["registrations"]
            tombstones = payload["revocationTombstones"]
            maximum = _LAN["limits"]["max_registration_subjects_per_snapshot"]
            if len(registrations) + len(tombstones) > maximum:
                raise ValidationError("snapshot live records plus tombstones exceed combined capacity")
            if protocol_minor == LAN_CURRENT_MINOR:
                if int(payload["receiptEpoch"]) != epoch:
                    raise ValidationError(
                        "LAN 2.1 snapshot receipt epoch must equal authenticated board epoch"
                    )
                operation_ids = [item["operationId"] for item in payload["intentReceipts"]]
                if len(operation_ids) != len(set(operation_ids)):
                    raise ValidationError("LAN 2.1 receipts contain duplicate operation IDs")
        elif message_type == "ack":
            if envelope["correlationId"] is None \
                    or payload["ackedMessageId"] != envelope["correlationId"]:
                raise ValidationError("ack target must exactly equal correlationId")
        elif message_type == "error":
            if envelope["correlationId"] is None \
                    or payload["failedMessageId"] != envelope["correlationId"]:
                raise ValidationError("error target must exactly equal correlationId")


def _validate_response_binding(
    request: ValidatedEnvelope,
    result: ValidatedEnvelope,
    *,
    request_type: str,
    result_type: str,
) -> None:
    if request.message_type != request_type or result.message_type != result_type:
        raise ValidationError(f"expected {request_type}/{result_type} exchange")
    if result.value["correlationId"] != request.message_id:
        raise ValidationError(f"{result_type} does not correlate its request")
    for field in ("boardId", "pairingCredentialId", "sessionNonce"):
        if request.value[field] != result.value[field]:
            raise ValidationError(f"{result_type} changed bound {field}")
    if request.value["payload"]["challengeNonce"] != result.value["payload"]["challengeNonce"]:
        raise ValidationError(f"{result_type} challenge does not echo its request")


def validate_claim_result_binding(
    request: ValidatedEnvelope,
    result: ValidatedEnvelope,
) -> None:
    """Bind the one-time token response to the exact physical claim challenge."""

    _validate_response_binding(
        request,
        result,
        request_type=("pairing.button.request" if request.message_type == "pairing.button.request"
                      else "pairing.claim.request"),
        result_type="pairing.claim.result",
    )
    if result.value["payload"]["pairingCredentialId"] != request.pairing_credential_id:
        raise ValidationError("claim result changed pairing credential ID")


def validate_hello_result_binding(
    request: ValidatedEnvelope,
    result: ValidatedEnvelope,
) -> "LanNegotiationDecision":
    """Bind authenticated hello response to the token-bearing request."""

    _validate_response_binding(
        request,
        result,
        request_type="hello.request",
        result_type="hello.result",
    )
    if request.epoch != result.epoch or request.value["keyId"] != result.value["keyId"]:
        raise ValidationError("hello result changed authenticated epoch/keyId")
    if request.protocol_minor != result.protocol_minor:
        raise ValidationError("hello result changed the connection envelope minor")
    transition_control = request.sequence == 0 or result.sequence == 0
    if transition_control:
        if request.sequence != 0 or result.sequence != 0:
            raise ValidationError("hello transition request/result must both use sequence zero")
        for field in (
            "transitionId", "transitionHash", "controllerEpoch", "controllerGeneration",
        ):
            if request.value["payload"][field] != result.value["payload"][field]:
                raise ValidationError(f"hello transition result changed {field}")
        if (request.value["payload"]["credentialGeneration"]
                != result.value["payload"]["credentialGeneration"]):
            raise ValidationError("hello transition changed credential generation")
    if int(result.value["expiresAtMs"]) < int(request.value["expiresAtMs"]):
        raise ValidationError("hello result expires before its replayable request image")
    client_supported = request.value["payload"]["supportedProtocol"]
    server_supported = result.value["payload"]["supportedProtocol"]
    selected = select_lan_protocol(client_supported, server_supported)
    selected_wire = result.value["payload"].get("selectedProtocol")
    receipt_epoch_wire = result.value["payload"].get("receiptEpoch")
    client_is_legacy = _is_legacy_protocol(client_supported)
    server_is_legacy = _is_legacy_protocol(server_supported)
    if client_is_legacy:
        if not server_is_legacy or selected_wire is not None or receipt_epoch_wire is not None:
            raise ValidationError("legacy hello must receive an exact legacy-shaped result")
    else:
        if server_is_legacy or selected_wire is None or receipt_epoch_wire is None:
            raise ValidationError(
                "range hello requires a range result, selectedProtocol, and receiptEpoch"
            )
        if selected_wire != selected:
            raise ValidationError("hello result selected a non-highest or unadvertised LAN minor")
        if int(receipt_epoch_wire) != result.epoch:
            raise ValidationError("range hello receipt epoch is not the authenticated board epoch")
        if request.protocol_minor == LAN_CURRENT_MINOR:
            if request.value["payload"]["receiptEpoch"] != receipt_epoch_wire:
                raise ValidationError("LAN 2.1 hello changed the persisted receipt epoch")
    if request.protocol_minor == LAN_CURRENT_MINOR and selected["minor"] != LAN_CURRENT_MINOR:
        raise ValidationError("LAN 2.1 hello attempted a downgrade")
    return LanNegotiationDecision(
        selected_minor=selected["minor"],
        reconnect_required=selected["minor"] != request.protocol_minor,
        receipt_epoch=None if receipt_epoch_wire is None else int(receipt_epoch_wire),
        transition_state=(
            result.value["payload"].get("transitionState")
            if transition_control else None
        ),
        close_required=transition_control,
    )


@dataclass(frozen=True)
class LanNegotiationDecision:
    selected_minor: int
    reconnect_required: bool
    receipt_epoch: int | None
    transition_state: str | None = None
    close_required: bool = False


class LanVersionState:
    """Crash-recoverable client/board LAN-minor transition journal oracle."""

    def __init__(
        self,
        *,
        role: str = "edge",
        persisted_minor: int | None = None,
        prepared_minor: int | None = None,
        receipt_epoch: int | None = None,
        probe_in_flight: bool = False,
        unresolved_intents: bool = False,
    ) -> None:
        if role not in ("edge", "board"):
            raise ValueError("LAN version journal role must be edge or board")
        if (persisted_minor is not None
                and persisted_minor not in range(LAN_BASELINE_MINOR, LAN_CURRENT_MINOR + 1)):
            raise ValueError("persisted LAN minor is outside the local range")
        if (prepared_minor is not None
                and (persisted_minor != LAN_BASELINE_MINOR
                     or prepared_minor != LAN_CURRENT_MINOR)):
            raise ValueError("prepared LAN transition must be baseline to current")
        if probe_in_flight and role != "edge":
            raise ValueError("only Edge may own an outbound upgrade probe")
        if probe_in_flight and persisted_minor != LAN_BASELINE_MINOR:
            raise ValueError("upgrade probe requires a persisted active baseline")
        if probe_in_flight and prepared_minor is not None:
            raise ValueError("probe and prepared transition states are mutually exclusive")
        needs_receipt_epoch = prepared_minor is not None or persisted_minor == LAN_CURRENT_MINOR
        if (needs_receipt_epoch and
                (type(receipt_epoch) is not int or not 0 < receipt_epoch <= 0xFFFFFFFFFFFFFFFF)):
            raise ValueError("prepared/current LAN state requires a durable receipt epoch")
        if not needs_receipt_epoch and receipt_epoch is not None:
            raise ValueError("baseline LAN state cannot own a 2.1 receipt epoch")
        if unresolved_intents and persisted_minor is None:
            raise ValueError("unresolved intents require a persisted LAN minor")
        if unresolved_intents and (prepared_minor is not None or probe_in_flight):
            raise ValueError("unresolved intents forbid a LAN upgrade transition")
        self.role = role
        self.active_minor = persisted_minor
        self.prepared_minor = prepared_minor
        self.receipt_epoch = receipt_epoch
        self.probe_in_flight = probe_in_flight
        self.transition_descriptor: dict[str, Any] | None = None
        self.unresolved_intents = unresolved_intents

    @property
    def expected_hello_minor(self) -> int:
        """Preferred next minor; use accepted_hello_minors for validation."""

        if self.prepared_minor is not None:
            return self.prepared_minor
        return LAN_BASELINE_MINOR if self.active_minor is None else self.active_minor

    @property
    def accepted_hello_minors(self) -> frozenset[int]:
        if self.prepared_minor is not None:
            return frozenset((LAN_BASELINE_MINOR, self.prepared_minor))
        return frozenset((self.expected_hello_minor,))

    @property
    def persisted_minor(self) -> int | None:
        return self.prepared_minor if self.prepared_minor is not None else self.active_minor

    @property
    def transition_state(self) -> str:
        if self.prepared_minor is not None:
            return "PREPARED_TARGET"
        if self.probe_in_flight:
            return "PROBE_IN_FLIGHT"
        if self.active_minor == LAN_CURRENT_MINOR:
            return "ACTIVE_TARGET"
        return "ACTIVE_BASELINE"

    @staticmethod
    @staticmethod
    def _descriptor(request: ValidatedEnvelope) -> dict[str, Any]:
        payload = request.value["payload"]
        return {
            "transitionId": payload["transitionId"],
            "transitionHash": payload["transitionHash"],
            "controllerEpoch": payload["controllerEpoch"],
            "controllerGeneration": payload["controllerGeneration"],
            "boardId": request.value["boardId"],
            "pairingCredentialId": request.value["pairingCredentialId"],
            "keyId": request.value["keyId"],
            "boardEpoch": request.value["epoch"],
            "credentialGeneration": payload["credentialGeneration"],
            "targetMinor": LAN_CURRENT_MINOR,
        }

    def _bind_transition(self, request: ValidatedEnvelope) -> None:
        descriptor = self._descriptor(request)
        if self.transition_descriptor is None:
            self.transition_descriptor = descriptor
        elif self.transition_descriptor != descriptor:
            raise ConflictError("hello control changed the durable transition binding")

    def begin_upgrade_probe(self, probe: ValidatedEnvelope) -> None:
        if self.role != "edge":
            raise ValidationError("board prepares only after receiving an authenticated probe")
        if self.active_minor != LAN_BASELINE_MINOR or self.prepared_minor is not None:
            raise ValidationError("range probe requires active baseline without a prepared target")
        if self.unresolved_intents:
            raise ValidationError("unresolved intent forbids LAN upgrade probe")
        if (probe.message_type != "hello.request"
                or probe.protocol_minor != LAN_BASELINE_MINOR
                or probe.sequence != 0
                or not probe.pairing_token_authenticated
                or _is_legacy_protocol(probe.value["payload"]["supportedProtocol"])):
            raise ValidationError(
                "upgrade journal requires controller-proof-authenticated sequence-zero range hello"
            )
        self._bind_transition(probe)
        self.probe_in_flight = True

    def _clear_transition(self) -> None:
        self.probe_in_flight = False
        self.transition_descriptor = None

    def establish_compatibility(
        self,
        request: ValidatedEnvelope,
        result: ValidatedEnvelope,
        snapshot: ValidatedEnvelope,
    ) -> None:
        if self.active_minor is not None or self.prepared_minor is not None:
            raise ValidationError("LAN compatibility state is already established")
        if not _is_legacy_protocol(request.value["payload"]["supportedProtocol"]):
            raise ValidationError("first compatibility exchange must use exact legacy shape")
        decision = validate_hello_result_binding(request, result)
        if decision.selected_minor != LAN_BASELINE_MINOR or decision.reconnect_required:
            raise ValidationError("first compatibility exchange did not select baseline")
        validate_post_hello_snapshot(result, snapshot, request)
        self.active_minor = LAN_BASELINE_MINOR

    def confirm_legacy_fallback(
        self,
        request: ValidatedEnvelope,
        result: ValidatedEnvelope,
        snapshot: ValidatedEnvelope,
    ) -> None:
        if self.role != "edge":
            raise ValidationError("only Edge may prove legacy fallback")
        if not self.probe_in_flight or self.prepared_minor is not None:
            raise ValidationError("no unresolved control probe can be cleared by baseline proof")
        if (request.sequence == 0
                or not _is_legacy_protocol(request.value["payload"]["supportedProtocol"])):
            raise ValidationError("fallback proof must be a normal exact-legacy application hello")
        decision = validate_hello_result_binding(request, result)
        if decision.selected_minor != LAN_BASELINE_MINOR or decision.reconnect_required:
            raise ValidationError("fallback proof did not authenticate baseline selection")
        validate_post_hello_snapshot(result, snapshot, request)
        self._clear_transition()

    def complete_authenticated_hello(
        self,
        request: ValidatedEnvelope,
        result: ValidatedEnvelope,
    ) -> LanNegotiationDecision:
        decision = validate_hello_result_binding(request, result)
        supported = request.value["payload"]["supportedProtocol"]
        legacy = _is_legacy_protocol(supported)

        if self.active_minor is None:
            raise ValidationError(
                "first compatibility hello requires establish_compatibility with its snapshot"
            )

        if request.sequence == 0:
            if not request.pairing_token_authenticated or legacy:
                raise ValidationError("transition control requires authenticated range hello")
            is_c2 = request.protocol_minor == LAN_BASELINE_MINOR
            is_c3 = request.protocol_minor == LAN_CURRENT_MINOR
            if not (is_c2 or is_c3):
                raise ValidationError("transition control used an unsupported request minor")

            if self.role == "edge":
                if is_c2:
                    c2_authorized = (
                        self.active_minor == LAN_BASELINE_MINOR
                        and self.prepared_minor is None
                        and self.probe_in_flight
                    )
                    if not c2_authorized:
                        raise ValidationError(
                            "Edge C2 result lacks durable PROBE_IN_FLIGHT authority"
                        )
                elif (self.prepared_minor != LAN_CURRENT_MINOR
                      and self.active_minor != LAN_CURRENT_MINOR):
                    raise ValidationError(
                        "Edge C3 result lacks durable PREPARED_TARGET authority"
                    )
            else:
                if is_c2:
                    expected_phase = (
                        "ACTIVE_TARGET"
                        if self.active_minor == LAN_CURRENT_MINOR
                        else "PREPARED_TARGET"
                    )
                    if decision.transition_state != expected_phase:
                        raise ValidationError(
                            "Board C2 result skipped or regressed its durable phase"
                        )
                elif (self.prepared_minor != LAN_CURRENT_MINOR
                      and self.active_minor != LAN_CURRENT_MINOR):
                    raise ValidationError(
                        "Board C3 requires exact PREPARED_TARGET authority"
                    )

            self._bind_transition(request)
            if (decision.selected_minor != LAN_CURRENT_MINOR
                    or decision.receipt_epoch is None):
                raise ValidationError("transition control did not bind target and receipt epoch")
            if (self.receipt_epoch is not None
                    and decision.receipt_epoch != self.receipt_epoch):
                raise ConflictError("transition control changed durable receipt epoch")

            if is_c2:
                if self.role == "edge" and decision.transition_state in (
                    "PREPARED_TARGET", "ACTIVE_TARGET",
                ):
                    # Even an ACTIVE board status only recovers the controller's
                    # missing PREPARED write. C3 remains the sole terminal authority.
                    self.prepared_minor = LAN_CURRENT_MINOR
                    self.receipt_epoch = decision.receipt_epoch
                    self.probe_in_flight = False
                    return decision
                if (self.role == "board"
                        and decision.transition_state == "PREPARED_TARGET"):
                    self.prepared_minor = LAN_CURRENT_MINOR
                    self.receipt_epoch = decision.receipt_epoch
                    return decision
                if (self.role == "board"
                        and self.active_minor == LAN_CURRENT_MINOR
                        and decision.transition_state == "ACTIVE_TARGET"):
                    return decision
                raise ValidationError("C2 result omitted its authorized durable phase")

            if (decision.transition_state != "ACTIVE_TARGET"
                    or (self.prepared_minor != LAN_CURRENT_MINOR
                        and self.active_minor != LAN_CURRENT_MINOR)):
                raise ValidationError("C3 commit/status is invalid for the durable transition")
            self.active_minor = LAN_CURRENT_MINOR
            self.prepared_minor = None
            self.receipt_epoch = decision.receipt_epoch
            self.probe_in_flight = False
            return decision

        if self.prepared_minor is not None:
            raise ValidationError("prepared target accepts only sequence-zero transition control")

        if self.active_minor == LAN_BASELINE_MINOR:
            if request.protocol_minor != LAN_BASELINE_MINOR or not legacy:
                raise ValidationError("baseline peer requires an exact-legacy application hello")
            if self.role == "edge" and self.probe_in_flight:
                raise ValidationError(
                    "ambiguous control fallback requires its mandatory snapshot proof"
                )
            if decision.selected_minor != LAN_BASELINE_MINOR:
                raise ValidationError("legacy hello cannot change the LAN minor")
            return decision

        if (self.active_minor == LAN_CURRENT_MINOR
                and request.protocol_minor == LAN_CURRENT_MINOR and not legacy
                and decision.selected_minor == LAN_CURRENT_MINOR
                and decision.receipt_epoch == self.receipt_epoch):
            return decision
        raise ValidationError("authenticated hello attempted LAN downgrade or invalid transition")

    @staticmethod
    def _validate_persisted_descriptor(value: Any) -> dict[str, Any]:
        expected = {
            "transitionId", "transitionHash", "controllerEpoch",
            "controllerGeneration", "boardId", "pairingCredentialId", "keyId",
            "boardEpoch", "credentialGeneration", "targetMinor",
        }
        if not isinstance(value, dict) or set(value) != expected:
            raise ValidationError("LAN transition descriptor is malformed")
        _uuid(value["transitionId"], "transitionId")
        b64url_decode(value["transitionHash"], size=32, name="transitionHash")
        b64url_decode(value["boardId"], size=16, name="boardId")
        b64url_decode(value["pairingCredentialId"], size=16, name="pairingCredentialId")
        for name, digits in (
            ("controllerEpoch", 20), ("controllerGeneration", 20),
            ("boardEpoch", 20), ("keyId", 10), ("credentialGeneration", 10),
        ):
            if decimal_uint(value[name], max_digits=digits, name=name) == 0:
                raise ValidationError("LAN transition descriptor contains zero generation")
        if type(value["targetMinor"]) is not int or value["targetMinor"] != LAN_CURRENT_MINOR:
            raise ValidationError("LAN transition descriptor target is invalid")
        return copy.deepcopy(value)

    def export_state(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "activeMinor": self.active_minor,
            "preparedMinor": self.prepared_minor,
            "receiptEpoch": self.receipt_epoch,
            "probeInFlight": self.probe_in_flight,
            "transitionDescriptor": copy.deepcopy(self.transition_descriptor),
            "unresolvedIntents": self.unresolved_intents,
        }

    @classmethod
    def restore(cls, state: dict[str, Any]) -> "LanVersionState":
        if not isinstance(state, dict) or set(state) != {
            "role", "activeMinor", "preparedMinor", "receiptEpoch", "probeInFlight",
            "transitionDescriptor", "unresolvedIntents",
        }:
            raise ValidationError("LAN version journal is malformed")
        if (type(state["probeInFlight"]) is not bool
                or type(state["unresolvedIntents"]) is not bool):
            raise ValidationError("LAN version journal flags are malformed")
        restored = cls(
            role=state["role"],
            persisted_minor=state["activeMinor"],
            prepared_minor=state["preparedMinor"],
            receipt_epoch=state["receiptEpoch"],
            probe_in_flight=state["probeInFlight"],
            unresolved_intents=state["unresolvedIntents"],
        )
        descriptor = state["transitionDescriptor"]
        if descriptor is not None:
            restored.transition_descriptor = cls._validate_persisted_descriptor(descriptor)
        if ((restored.probe_in_flight or restored.prepared_minor is not None
             or restored.active_minor == LAN_CURRENT_MINOR)
                and restored.transition_descriptor is None):
            raise ValidationError("LAN transition state lost its durable terminal descriptor")
        return restored

def validate_post_hello_snapshot(
    hello_result: ValidatedEnvelope,
    snapshot: ValidatedEnvelope,
    hello_request: ValidatedEnvelope | None = None,
) -> None:
    """Require the adjacent board-authoritative snapshot after every successful hello."""

    if hello_result.message_type != "hello.result" or snapshot.message_type != "snapshot":
        raise ValidationError("successful hello must be immediately followed by snapshot")
    if hello_result.sequence == 0:
        raise ValidationError("sequence-zero transition control closes without snapshot")
    if hello_request is not None:
        validate_hello_result_binding(hello_request, hello_result)
    if hello_result.protocol_minor != snapshot.protocol_minor:
        raise ValidationError("post-hello snapshot changed the negotiated LAN minor")
    selected = hello_result.value["payload"].get("selectedProtocol")
    if selected is not None and selected["minor"] != hello_result.protocol_minor:
        raise ValidationError("minor transition requires close/reconnect before snapshot")
    for field in ("boardId", "pairingCredentialId", "keyId", "epoch", "sessionNonce"):
        if hello_result.value[field] != snapshot.value[field]:
            raise ValidationError(f"post-hello snapshot changed bound {field}")
    if snapshot.value["correlationId"] != hello_result.message_id:
        raise ValidationError("post-hello snapshot must correlate hello.result")
    if snapshot.sequence != hello_result.sequence + 1:
        raise OutOfOrderError("post-hello snapshot is not the adjacent board sequence")
    if int(snapshot.value["payload"]["boardRevision"]) < int(
        hello_result.value["payload"]["boardRevision"]
    ):
        raise OutOfOrderError("post-hello snapshot board revision is stale")
    if snapshot.protocol_minor == LAN_CURRENT_MINOR:
        if hello_request is None or hello_request.message_type != "hello.request":
            raise ValidationError("LAN 2.1 receipt binding requires the triggering hello request")
        if hello_request.protocol_minor != LAN_CURRENT_MINOR:
            raise ValidationError("LAN 2.1 snapshot cannot bind a baseline hello")
        request_payload = hello_request.value["payload"]
        snapshot_payload = snapshot.value["payload"]
        if snapshot_payload["receiptEpoch"] != request_payload["receiptEpoch"]:
            raise ValidationError("snapshot receipt epoch does not echo hello request")
        if int(snapshot_payload["receiptGeneration"]) < int(
            request_payload["acknowledgedReceiptGeneration"]
        ):
            raise OutOfOrderError("snapshot receipt generation predates acknowledged generation")
        intents = request_payload["reconcileIntents"]
        receipts = snapshot_payload["intentReceipts"]
        if len(receipts) != len(intents):
            raise ValidationError("snapshot receipt count does not match reconcile intents")
        for intent, receipt in zip(intents, receipts):
            for field in ("operationType", "operationId", "operationHash"):
                if receipt[field] != intent[field]:
                    raise ValidationError("snapshot receipts do not preserve request order/binding")


@dataclass(frozen=True)
class ReplayDecision:
    duplicate: bool
    cached_result: Any = None
    forward_gap_recovered: bool = False


def _detach_replay_result(result: Any) -> Any:
    if result is None:
        return None
    if isinstance(result, dict):
        return _freeze_json(parse_json(canonical_json(result)))
    if isinstance(result, (bytes, bytearray, memoryview)):
        return bytes(result)
    raise TypeError("LAN replay result must be an encoded byte string or JSON object")


class LanReplayGuard:
    """Strict exact-next sequencing for one authenticated direction and epoch."""

    def __init__(
        self,
        pairing_credential_id: str,
        epoch: int,
        *,
        next_sequence: int = 1,
        cache_entries: int | None = None,
    ) -> None:
        b64url_decode(pairing_credential_id, size=16, name="pairingCredentialId")
        if epoch <= 0 or next_sequence <= 0:
            raise ValueError("authenticated replay state requires positive epoch/sequence")
        self.pairing_credential_id = pairing_credential_id
        self.epoch = epoch
        self.next_sequence = next_sequence
        self.cache_entries = cache_entries or _LAN["limits"]["exact_duplicate_result_cache_entries"]
        self._sequences: OrderedDict[int, tuple[str, bytes, Any]] = OrderedDict()
        self._message_ids: OrderedDict[str, tuple[int, bytes]] = OrderedDict()

    def accept(self, envelope: ValidatedEnvelope, *, result: Any = None) -> ReplayDecision:
        if envelope.message_type.startswith("pairing.claim."):
            raise ValidationError("claim messages are outside authenticated replay state")
        if envelope.sequence == 0:
            raise ValidationError("transition control is outside application replay state")
        if envelope.pairing_credential_id != self.pairing_credential_id or envelope.epoch != self.epoch:
            raise ReplayError("credential/epoch does not match replay state")
        if envelope.sequence < self.next_sequence:
            cached = self._sequences.get(envelope.sequence)
            if cached is None:
                raise ReplayError("sequence is older than duplicate cache")
            message_id, envelope_hash, cached_result = cached
            if (message_id == envelope.message_id
                    and hmac.compare_digest(envelope_hash, envelope.envelope_hash)):
                return ReplayDecision(True, cached_result)
            raise ConflictError("replayed LAN sequence was modified")
        if envelope.sequence > self.next_sequence:
            raise OutOfOrderError(
                f"expected LAN sequence {self.next_sequence}, found {envelope.sequence}"
            )
        prior = self._message_ids.get(envelope.message_id)
        if prior is not None:
            prior_sequence, prior_hash = prior
            if hmac.compare_digest(prior_hash, envelope.body_hash):
                raise ReplayError(f"messageId replay moved from sequence {prior_sequence}")
            raise ConflictError("LAN messageId was reused with another body")
        detached_result = _detach_replay_result(result)
        self._sequences[envelope.sequence] = (
            envelope.message_id,
            envelope.envelope_hash,
            detached_result,
        )
        self._message_ids[envelope.message_id] = (envelope.sequence, envelope.body_hash)
        self.next_sequence += 1
        while len(self._sequences) > self.cache_entries:
            self._sequences.popitem(last=False)
        while len(self._message_ids) > self.cache_entries:
            self._message_ids.popitem(last=False)
        return ReplayDecision(False, detached_result)

    def accept_authenticated_hello(
        self,
        envelope: ValidatedEnvelope,
        *,
        now_ms: int,
        result: Any = None,
    ) -> ReplayDecision:
        """Catch up only a fresh, controller-proof-authenticated hello gap."""

        if envelope.sequence == 0:
            raise ValidationError("transition control is outside application replay state")
        if (envelope.message_type != "hello.request"
                or not envelope.pairing_token_authenticated):
            raise ValidationError(
                "forward-gap recovery requires controller-proof-authenticated hello"
            )
        sent_at = int(envelope.value["sentAtMs"])
        expires_at = int(envelope.value["expiresAtMs"])
        if now_ms > expires_at or abs(now_ms - sent_at) > MAX_SKEW_MS:
            raise ExpiredError("authenticated hello is not fresh enough for replay recovery")
        if envelope.sequence <= self.next_sequence:
            return self.accept(envelope, result=result)
        if (envelope.pairing_credential_id != self.pairing_credential_id
                or envelope.epoch != self.epoch):
            raise ReplayError("credential/epoch does not match replay state")
        if envelope.message_id in self._message_ids:
            raise ReplayError("fresh hello gap recovery reused an earlier messageId")
        _detach_replay_result(result)
        self._sequences.clear()
        self._message_ids.clear()
        self.next_sequence = envelope.sequence
        decision = self.accept(envelope, result=result)
        return ReplayDecision(
            duplicate=decision.duplicate,
            cached_result=decision.cached_result,
            forward_gap_recovered=True,
        )

    def accept_correlated_hello_result(
        self,
        request: ValidatedEnvelope,
        result: ValidatedEnvelope,
        *,
        now_ms: int,
    ) -> ReplayDecision:
        """Catch up the board-to-Edge floor only to a bound application hello result."""

        if request.sequence == 0 or result.sequence == 0:
            raise ValidationError("transition control is outside application replay state")
        if not request.pairing_token_authenticated:
            raise ValidationError("result-floor recovery requires authenticated hello request")
        validate_hello_result_binding(request, result)
        sent_at = int(result.value["sentAtMs"])
        expires_at = int(result.value["expiresAtMs"])
        if now_ms > expires_at or abs(now_ms - sent_at) > MAX_SKEW_MS:
            raise ExpiredError("correlated hello result is not fresh enough for floor recovery")
        if result.sequence <= self.next_sequence:
            return self.accept(result)
        if (result.pairing_credential_id != self.pairing_credential_id
                or result.epoch != self.epoch):
            raise ReplayError("credential/epoch does not match replay state")
        if result.message_id in self._message_ids:
            raise ReplayError("hello result gap recovery reused an earlier messageId")
        self._sequences.clear()
        self._message_ids.clear()
        self.next_sequence = result.sequence
        decision = self.accept(result)
        return ReplayDecision(
            duplicate=decision.duplicate,
            cached_result=decision.cached_result,
            forward_gap_recovered=True,
        )

    def advance_epoch(self, new_epoch: int) -> None:
        if new_epoch <= self.epoch:
            raise ReplayError("LAN epoch must advance monotonically")
        self.epoch = new_epoch
        self.next_sequence = 1
        self._sequences.clear()
        self._message_ids.clear()


class PairingClaimStore:
    """Thread-safe single-use physical claim-code oracle (token is caller-supplied)."""

    def __init__(
        self,
        *,
        pairing_credential_id: bytes,
        claim_code: bytes,
        window_expires_at_ms: int,
        maximum_failed_attempts: int = 5,
    ) -> None:
        if len(pairing_credential_id) != 16 or len(claim_code) != 16:
            raise ValueError("claim credential/code must each be 16 bytes")
        self.pairing_credential_id = pairing_credential_id
        self.claim_code = claim_code
        self.window_expires_at_ms = window_expires_at_ms
        self.maximum_failed_attempts = maximum_failed_attempts
        self.failed_attempts = 0
        self.consumed = False
        self._lock = threading.Lock()

    def consume(
        self,
        request: ValidatedEnvelope,
        *,
        now_ms: int,
        pairing_token: bytes,
        key_id: int,
        board_epoch: int,
        credential_generation: int,
    ) -> dict[str, Any]:
        if request.message_type not in ("pairing.claim.request", "pairing.button.request"):
            raise ValidationError("claim store requires an initial pairing request")
        if len(pairing_token) != 32 or key_id <= 0 or board_epoch <= 0 or credential_generation <= 0:
            raise ValidationError("claim result credential values are invalid")
        with self._lock:
            if self.consumed:
                raise ReplayError("physical claim code was already consumed")
            if now_ms > self.window_expires_at_ms:
                raise ExpiredError("physical claim window expired")
            if self.failed_attempts >= self.maximum_failed_attempts:
                raise ExpiredError("physical claim attempt limit reached")
            payload = request.value["payload"]
            supplied_id = b64url_decode(payload["pairingCredentialId"], size=16)
            button = request.message_type == "pairing.button.request"
            valid = any(supplied_id) if button else (
                hmac.compare_digest(supplied_id, self.pairing_credential_id)
                and hmac.compare_digest(b64url_decode(payload["claimCode"], size=16), self.claim_code))
            if not valid:
                self.failed_attempts += 1
                raise ValidationError("physical claim credential is invalid")
            self.consumed = True
            self.pairing_credential_id = supplied_id
            # No token/result is retained: replaying a token-bearing claim is forbidden.
            return {
                "pairingCredentialId": b64url_encode(self.pairing_credential_id),
                "pairingToken": b64url_encode(pairing_token),
                "keyId": str(key_id),
                "boardEpoch": str(board_epoch),
                "credentialGeneration": str(credential_generation),
                "challengeNonce": payload["challengeNonce"],
                "claimedAtMs": str(now_ms),
            }


class RegistrationReconciler:
    """Minimal board-authoritative snapshot/result and tombstone state oracle."""

    def __init__(self) -> None:
        self.board_revision = -1
        self.policy_revision = -1
        self.records: dict[str, dict[str, Any]] = {}
        self.tombstones: dict[str, dict[str, Any]] = {}

    def apply_snapshot(self, payload: dict[str, Any]) -> None:
        minor = LAN_CURRENT_MINOR if "intentReceipts" in payload else LAN_BASELINE_MINOR
        _validate_object(payload, _payload_schema("snapshot", minor, payload), name="snapshot")
        if (len(payload["registrations"]) + len(payload["revocationTombstones"]) >
                _LAN["limits"]["max_registration_subjects_per_snapshot"]):
            raise ValidationError("snapshot live records plus tombstones exceed combined capacity")
        revision = int(payload["boardRevision"])
        policy = int(payload["policyRevision"])
        if revision < self.board_revision or policy < self.policy_revision:
            raise OutOfOrderError("stale board snapshot")
        incoming_records = {item["registrationId"]: dict(item) for item in payload["registrations"]}
        incoming_tombstones = {
            item["registrationId"]: dict(item) for item in payload["revocationTombstones"]
        }
        # Persisted tombstones and incoming tombstones always defeat live records.
        for registration_id, tombstone in self.tombstones.items():
            current = incoming_tombstones.get(registration_id)
            if current is None or int(current["tombstoneGeneration"]) < int(tombstone["tombstoneGeneration"]):
                incoming_tombstones[registration_id] = tombstone
        for registration_id in incoming_tombstones:
            incoming_records.pop(registration_id, None)
        self.records = incoming_records
        self.tombstones = incoming_tombstones
        self.board_revision = revision
        self.policy_revision = policy

    def validate_decision(self, payload: dict[str, Any]) -> None:
        _validate_object(
            payload, _LAN["payload_schemas"]["registration.decision"], name="registration.decision"
        )
        registration_id = payload["registrationId"]
        action = payload["action"]
        record = self.records.get(registration_id)
        tombstone = self.tombstones.get(registration_id)
        if int(payload["policyRevision"]) < self.policy_revision:
            raise OutOfOrderError("decision policy revision is stale")
        if record is not None and int(payload["expectedStatusGeneration"]) != int(record["statusGeneration"]):
            raise ConflictError("decision status generation is stale")
        if action in ("approve", "reject"):
            if record is None or record["state"] != "pending":
                raise ConflictError("approve/reject requires pending registration")
        elif action == "revoke":
            if record is None or record["state"] != "approved":
                raise ConflictError("revoke requires approved registration")
        elif action == "delete":
            if tombstone is None:
                raise ConflictError("delete requires a revocation tombstone")


def _uuid_bytes(value: Any, name: str) -> bytes:
    canonical = _uuid(value, name)
    assert canonical is not None
    return uuid.UUID(canonical).bytes


def upgrade_transition_preimage(envelope: dict[str, Any]) -> bytes:
    """Build the stable typed-binary C2/C3 transaction binding."""

    if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict):
        raise ValidationError("upgrade transition envelope is malformed")
    payload = envelope["payload"]
    required = {
        "transitionId", "controllerEpoch", "controllerGeneration",
        "credentialGeneration",
    }
    if not required.issubset(payload):
        raise ValidationError("upgrade transition binding fields are incomplete")
    controller_epoch = decimal_uint(
        payload["controllerEpoch"], max_digits=20, name="controllerEpoch"
    )
    controller_generation = decimal_uint(
        payload["controllerGeneration"], max_digits=20, name="controllerGeneration"
    )
    board_epoch = decimal_uint(envelope.get("epoch"), max_digits=20, name="epoch")
    key_id = decimal_uint(envelope.get("keyId"), max_digits=10, name="keyId")
    credential_generation = decimal_uint(
        payload["credentialGeneration"], max_digits=10, name="credentialGeneration"
    )
    if (controller_epoch == 0 or controller_generation == 0 or board_epoch == 0
            or key_id == 0 or key_id > 0xFFFFFFFF
            or credential_generation == 0 or credential_generation > 0xFFFFFFFF):
        raise ValidationError("upgrade transition integer binding is outside bounds")
    definition = _LAN["operation_hashes"]["upgrade_transition"]
    return b"".join((
        definition["domain_ascii"].encode("ascii"),
        _uuid_bytes(payload["transitionId"], "transitionId"),
        b64url_decode(
            envelope.get("pairingCredentialId"), size=16, name="pairingCredentialId"
        ),
        b64url_decode(envelope.get("boardId"), size=16, name="boardId"),
        struct.pack(
            ">QQQIIBB",
            controller_epoch,
            controller_generation,
            board_epoch,
            key_id,
            credential_generation,
            LAN_BASELINE_MINOR,
            LAN_CURRENT_MINOR,
        ),
    ))


def upgrade_transition_hash(envelope: dict[str, Any]) -> bytes:
    return hashlib.sha256(upgrade_transition_preimage(envelope)).digest()


def registration_decision_operation_preimage(payload: dict[str, Any]) -> bytes:
    """Build the exact firmware-compatible decision hash preimage."""

    schema = _LAN["payload_schemas"]["registration.decision"]
    _validate_object(payload, schema, name="registration.decision")
    definition = _LAN["operation_hashes"]["decision"]
    action = definition["action_codes"][payload["action"]]
    expected = decimal_uint(
        payload["expectedStatusGeneration"], max_digits=20,
        name="expectedStatusGeneration",
    )
    policy = decimal_uint(payload["policyRevision"], max_digits=20, name="policyRevision")
    return b"".join((
        definition["domain_ascii"].encode("ascii"),
        _uuid_bytes(payload["recordId"], "recordId"),
        _uuid_bytes(payload["decisionId"], "decisionId"),
        b64url_decode(payload["registrationId"], size=16, name="registrationId"),
        b64url_decode(payload["deviceId"], size=16, name="deviceId"),
        struct.pack(">BQQ", action, expected, policy),
    ))


def threshold_set_operation_preimage(payload: dict[str, Any]) -> bytes:
    """Build the exact firmware-compatible threshold hash preimage."""

    schema = _LAN["payload_schemas"]["threshold.set"]
    _validate_object(payload, schema, name="threshold.set")
    definition = _LAN["operation_hashes"]["threshold"]
    expected = decimal_uint(
        payload["expectedStatusGeneration"], max_digits=20,
        name="expectedStatusGeneration",
    )
    policy = decimal_uint(payload["policyRevision"], max_digits=20, name="policyRevision")
    return b"".join((
        definition["domain_ascii"].encode("ascii"),
        _uuid_bytes(payload["recordId"], "recordId"),
        _uuid_bytes(payload["requestId"], "requestId"),
        b64url_decode(payload["registrationId"], size=16, name="registrationId"),
        b64url_decode(payload["deviceId"], size=16, name="deviceId"),
        struct.pack(">IQQ", payload["thresholdMm"], expected, policy),
    ))


def lan_operation_hash(payload: dict[str, Any]) -> bytes:
    """Hash the two supported logical command payloads without JSON ambiguity."""

    if "decisionId" in payload or "action" in payload:
        preimage = registration_decision_operation_preimage(payload)
    elif "requestId" in payload or "thresholdMm" in payload:
        preimage = threshold_set_operation_preimage(payload)
    else:
        raise ValidationError("payload is not a supported LAN logical operation")
    return hashlib.sha256(preimage).digest()


@dataclass
class _ReceiptWalEntry:
    operation_type: str
    operation_id: str
    operation_hash: str
    stage: str
    reported_generation: int | None = None


class ReceiptWal:
    """Bounded durable-state oracle for LAN 2.1 intent receipts."""

    def __init__(self, *, receipt_epoch: int, generation: int = 0) -> None:
        if receipt_epoch <= 0 or generation < 0 or generation > 0xFFFFFFFFFFFFFFFF:
            raise ValueError("receipt WAL epoch/generation is invalid")
        self.receipt_epoch = receipt_epoch
        self.generation = generation
        self._entries: OrderedDict[str, _ReceiptWalEntry] = OrderedDict()

    def _advance_generation(self) -> None:
        if self.generation == 0xFFFFFFFFFFFFFFFF:
            raise ConflictError("receipt WAL generation is exhausted")
        self.generation += 1

    @staticmethod
    def _validate_intent(intent: dict[str, Any]) -> None:
        _validate_object(intent, _LAN["payload_object_schemas"]["reconcileIntent"], name="intent")

    def witness_not_applied(self, intent: dict[str, Any]) -> None:
        """Persist the only state from which `notApplied` may be emitted."""

        self._validate_intent(intent)
        operation_id = intent["operationId"]
        current = self._entries.get(operation_id)
        if current is not None:
            if (current.operation_type != intent["operationType"]
                    or not hmac.compare_digest(current.operation_hash, intent["operationHash"])):
                raise ConflictError("receipt WAL operation ID/hash conflict")
            return
        if len(self._entries) >= _LAN["limits"]["max_receipt_wal_entries"]:
            raise ConflictError("receipt WAL capacity is exhausted before mutation")
        self._advance_generation()
        self._entries[operation_id] = _ReceiptWalEntry(
            operation_type=intent["operationType"],
            operation_id=operation_id,
            operation_hash=intent["operationHash"],
            stage="WITNESSED_NOT_APPLIED",
        )

    def begin_applying(self, operation_id: str, operation_hash: str) -> None:
        entry = self._matching_entry(operation_id, operation_hash)
        if entry.stage != "WITNESSED_NOT_APPLIED":
            raise ConflictError("receipt WAL may enter APPLYING only from durable witness")
        self._advance_generation()
        entry.stage = "APPLYING"
        entry.reported_generation = None

    def mark_applied(self, operation_id: str, operation_hash: str) -> None:
        entry = self._matching_entry(operation_id, operation_hash)
        if entry.stage != "APPLYING":
            raise ConflictError("receipt WAL may enter APPLIED only from APPLYING")
        self._advance_generation()
        entry.stage = "APPLIED"
        entry.reported_generation = None

    def _matching_entry(self, operation_id: str, operation_hash: str) -> _ReceiptWalEntry:
        _uuid(operation_id, "operationId")
        b64url_decode(operation_hash, size=32, name="operationHash")
        entry = self._entries.get(operation_id)
        if entry is None or not hmac.compare_digest(entry.operation_hash, operation_hash):
            raise ConflictError("receipt WAL operation is absent or hash-conflicted")
        return entry

    def receipts(
        self,
        intents: list[dict[str, Any]],
        *,
        receipt_epoch: int,
        acknowledged_generation: int,
    ) -> tuple[int, list[dict[str, Any]]]:
        if receipt_epoch != self.receipt_epoch:
            raise ReplayError("receipt acknowledgement epoch does not match durable WAL epoch")
        if (acknowledged_generation < 0
                or acknowledged_generation > self.generation):
            raise OutOfOrderError("receipt acknowledgement exceeds durable generation")
        for operation_id, entry in list(self._entries.items()):
            if (entry.reported_generation is not None
                    and entry.stage != "APPLYING"
                    and entry.reported_generation <= acknowledged_generation):
                del self._entries[operation_id]
        if len(intents) > _LAN["limits"]["max_reconcile_intents"]:
            raise ValidationError("too many reconciliation intents")
        seen: set[str] = set()
        result: list[dict[str, Any]] = []
        for intent in intents:
            self._validate_intent(intent)
            operation_id = intent["operationId"]
            if operation_id in seen:
                raise ValidationError("duplicate reconciliation operation ID")
            seen.add(operation_id)
            entry = self._entries.get(operation_id)
            disposition = "conflict"
            if (entry is not None
                    and entry.operation_type == intent["operationType"]
                    and hmac.compare_digest(entry.operation_hash, intent["operationHash"])):
                if entry.stage == "WITNESSED_NOT_APPLIED":
                    disposition = "notApplied"
                    entry.reported_generation = self.generation
                elif entry.stage == "APPLIED":
                    disposition = "applied"
                    entry.reported_generation = self.generation
                # APPLYING is mutation-uncertain. Report conflict but retain it
                # without an acknowledgeable generation until recovery proves
                # and persists APPLIED.
            result.append({
                "operationType": intent["operationType"],
                "operationId": operation_id,
                "operationHash": intent["operationHash"],
                "disposition": disposition,
            })
        return self.generation, result

    def export_state(self) -> dict[str, Any]:
        return {
            "receiptEpoch": self.receipt_epoch,
            "generation": self.generation,
            "entries": [copy.deepcopy(entry.__dict__) for entry in self._entries.values()],
        }

    @classmethod
    def restore(cls, state: dict[str, Any]) -> "ReceiptWal":
        if not isinstance(state, dict) or set(state) != {"receiptEpoch", "generation", "entries"}:
            raise ValidationError("receipt WAL state is malformed")
        wal = cls(receipt_epoch=state["receiptEpoch"], generation=state["generation"])
        entries = state["entries"]
        if not isinstance(entries, list) or len(entries) > _LAN["limits"]["max_receipt_wal_entries"]:
            raise ValidationError("receipt WAL restored capacity is invalid")
        allowed_stages = set(_LAN["receipt_reconciliation"]["wal_stages"])
        for value in entries:
            if not isinstance(value, dict) or set(value) != {
                "operation_type", "operation_id", "operation_hash", "stage",
                "reported_generation",
            }:
                raise ValidationError("receipt WAL entry is malformed")
            intent = {
                "operationType": value["operation_type"],
                "operationId": value["operation_id"],
                "operationHash": value["operation_hash"],
            }
            cls._validate_intent(intent)
            if value["stage"] not in allowed_stages:
                raise ValidationError("receipt WAL stage is invalid")
            reported = value["reported_generation"]
            if reported is not None and (type(reported) is not int or not 0 <= reported <= wal.generation):
                raise ValidationError("receipt WAL reported generation is invalid")
            if value["stage"] == "APPLYING" and reported is not None:
                raise ValidationError("mutation-uncertain WAL entry cannot be acknowledgeable")
            if value["operation_id"] in wal._entries:
                raise ValidationError("receipt WAL has duplicate operation IDs")
            wal._entries[value["operation_id"]] = _ReceiptWalEntry(**value)
        return wal


class OperationCache:
    """Persistent typed-operation idempotency oracle across LAN/TLS sessions."""

    def __init__(self, *, max_entries: int = 64) -> None:
        if max_entries <= 0:
            raise ValueError("operation cache must be bounded")
        self.max_entries = max_entries
        self._entries: OrderedDict[str, tuple[bytes, Any]] = OrderedDict()

    def apply(self, operation_id: str, payload: dict[str, Any], result_factory: Any) -> tuple[Any, bool]:
        _uuid(operation_id, "operationId")
        payload_operation_id = payload.get("decisionId", payload.get("requestId"))
        if payload_operation_id != operation_id:
            raise ValidationError("operation cache key does not equal the payload operation ID")
        body_hash = lan_operation_hash(payload)
        cached = self._entries.get(operation_id)
        if cached is not None:
            cached_hash, result = cached
            if not hmac.compare_digest(cached_hash, body_hash):
                raise ConflictError("operation ID was reused with a different typed operation hash")
            self._entries.move_to_end(operation_id)
            return result, True
        result = result_factory() if callable(result_factory) else result_factory
        self._entries[operation_id] = (body_hash, result)
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)
        return result, False
