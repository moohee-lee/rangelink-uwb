#!/usr/bin/env python3
"""Validate the protocol registry and generate language-neutral constants.

`protocol/contract.json` is the only editable registry. Generated Kotlin, C++,
and Lua files are committed so each runtime can consume the same numeric and
string constants without parsing JSON on-device.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = ROOT / "protocol/contract.json"
GENERATED_ROOT = ROOT / "protocol/generated"


class RegistryError(ValueError):
    pass


def load_registry(path: Path = REGISTRY_PATH) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RegistryError(f"cannot read {path}: {error}") from error
    if not isinstance(value, dict):
        raise RegistryError("registry root must be a JSON object")
    validate_registry(value)
    return value


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RegistryError(message)


def _strict_equal(actual: Any, expected: Any) -> bool:
    """JSON equality that never treats booleans as integers."""

    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return (actual.keys() == expected.keys()
                and all(_strict_equal(actual[key], value) for key, value in expected.items()))
    if isinstance(expected, list):
        return (len(actual) == len(expected)
                and all(_strict_equal(left, right) for left, right in zip(actual, expected)))
    return bool(actual == expected)


def _validate_enum(name: str, values: dict[str, Any], minimum: int, maximum: int) -> None:
    _require(bool(values), f"{name} must not be empty")
    integers = list(values.values())
    _require(all(type(value) is int for value in integers), f"{name} values must be integers")
    _require(len(integers) == len(set(integers)), f"{name} values must be unique")
    _require(all(minimum <= value <= maximum for value in integers), f"{name} value out of range")


def _validate_layout(name: str, layout: dict[str, Any]) -> None:
    size = layout.get("size_bytes", layout.get("header_size_bytes"))
    fields = layout.get("fields")
    _require(type(size) is int and size > 0, f"{name} size must be positive")
    _require(isinstance(fields, list) and fields, f"{name} fields must not be empty")
    covered: list[int] = []
    names: set[str] = set()
    for field in fields:
        _require(isinstance(field, dict), f"{name} field must be an object")
        field_name = field.get("name")
        offset = field.get("offset")
        field_size = field.get("size")
        _require(isinstance(field_name, str) and field_name, f"{name} field name is invalid")
        _require(field_name not in names, f"{name} duplicate field {field_name}")
        _require(type(offset) is int and type(field_size) is int, f"{name}.{field_name} layout invalid")
        _require(offset >= 0 and field_size > 0 and offset + field_size <= size,
                 f"{name}.{field_name} falls outside {size}-byte layout")
        names.add(field_name)
        covered.extend(range(offset, offset + field_size))
    _require(len(covered) == len(set(covered)), f"{name} fields overlap")
    _require(set(covered) == set(range(size)), f"{name} fields must cover every header byte")


def _validate_cbor_fields(name: str, fields: Any) -> None:
    _require(isinstance(fields, list) and fields, f"{name} fields must not be empty")
    keys: list[int] = []
    field_names: list[str] = []
    allowed_types = {
        "array_bytes",
        "array_uint",
        "array_version_pair",
        "boolean",
        "bytes",
        "capability_map",
        "enum",
        "int",
        "nullable_bytes",
        "nullable_enum",
        "nullable_uint",
        "opaque_uwb_address",
        "semantic_fira_configuration",
        "semantic_fira_profile",
        "text",
        "uint",
        "version_pair",
    }
    for field in fields:
        _require(isinstance(field, dict), f"{name} field must be an object")
        key = field.get("key")
        field_name = field.get("name")
        _require(type(key) is int and 0 <= key <= 0xFF, f"{name} field key is invalid")
        _require(isinstance(field_name, str) and field_name, f"{name} field name is invalid")
        _require(field.get("type") in allowed_types, f"{name}.{field_name} type is invalid")
        _require(type(field.get("required")) is bool, f"{name}.{field_name} required marker is missing")
        if "size_bytes" in field:
            _require(type(field["size_bytes"]) is int and field["size_bytes"] > 0,
                     f"{name}.{field_name} byte size is invalid")
        if "allowed_sizes_bytes" in field:
            _require(field["allowed_sizes_bytes"] == [2, 8],
                     f"{name}.{field_name} address sizes must be [2, 8]")
        if field["type"] == "opaque_uwb_address":
            _require(field.get("allowed_sizes_bytes") == [2, 8],
                     f"{name}.{field_name} must explicitly permit opaque 2/8-byte addresses")
        keys.append(key)
        field_names.append(field_name)
    _require(len(keys) == len(set(keys)), f"{name} CBOR keys must be unique")
    _require(keys == list(range(len(keys))), f"{name} CBOR keys must be contiguous from zero")
    _require(len(field_names) == len(set(field_names)), f"{name} field names must be unique")


def _canonical_json_sha256(value: Any) -> str:
    canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _lan_operation_preimage(
    vector: dict[str, Any],
    operation_hashes: dict[str, Any],
) -> bytes:
    try:
        kind = vector["kind"]
        definition = operation_hashes[
            "decision" if kind == "registration.decision" else "threshold"
        ]
        if kind not in ("registration.decision", "threshold.set"):
            raise KeyError(kind)
        prefix = (
            definition["domain_ascii"].encode("ascii")
            + uuid.UUID(vector["record_id"]).bytes
            + uuid.UUID(vector["operation_id"]).bytes
            + bytes.fromhex(vector["registration_id_hex"])
            + bytes.fromhex(vector["device_id_hex"])
        )
        expected_generation = vector["expected_status_generation"]
        policy_revision = vector["policy_revision"]
        if not (0 <= expected_generation <= 0xFFFFFFFFFFFFFFFF
                and 0 <= policy_revision <= 0xFFFFFFFFFFFFFFFF):
            raise ValueError("u64 out of range")
        if kind == "registration.decision":
            action = operation_hashes["decision"]["action_codes"][vector["action"]]
            suffix = (
                bytes((action,))
                + expected_generation.to_bytes(8, "big")
                + policy_revision.to_bytes(8, "big")
            )
        else:
            threshold = vector["threshold_mm"]
            if not 0 <= threshold <= 0xFFFFFFFF:
                raise ValueError("u32 out of range")
            suffix = (
                threshold.to_bytes(4, "big")
                + expected_generation.to_bytes(8, "big")
                + policy_revision.to_bytes(8, "big")
            )
    except (KeyError, TypeError, ValueError, UnicodeEncodeError) as error:
        raise RegistryError(f"invalid LAN operation-hash vector: {error}") from error
    _require(len(bytes.fromhex(vector["registration_id_hex"])) == 16,
             "LAN operation vector registration ID must be 16 bytes")
    _require(len(bytes.fromhex(vector["device_id_hex"])) == 16,
             "LAN operation vector device ID must be 16 bytes")
    return prefix + suffix


def _lan_transition_preimage(
    vector: dict[str, Any],
    definition: dict[str, Any],
) -> bytes:
    try:
        pairing_id = bytes.fromhex(vector["pairing_credential_id_hex"])
        board_id = bytes.fromhex(vector["board_id_hex"])
        integers = [
            vector["controller_epoch"], vector["controller_generation"],
            vector["board_epoch"], vector["key_id"],
            vector["credential_generation"], vector["baseline_minor"],
            vector["target_minor"],
        ]
        if len(pairing_id) != 16 or len(board_id) != 16:
            raise ValueError("transition IDs must be 16 bytes")
        if not all(type(value) is int and value >= 0 for value in integers):
            raise ValueError("transition integers must be unsigned")
        return b"".join((
            definition["domain_ascii"].encode("ascii"),
            uuid.UUID(vector["transition_id"]).bytes,
            pairing_id,
            board_id,
            integers[0].to_bytes(8, "big"),
            integers[1].to_bytes(8, "big"),
            integers[2].to_bytes(8, "big"),
            integers[3].to_bytes(4, "big"),
            integers[4].to_bytes(4, "big"),
            integers[5].to_bytes(1, "big"),
            integers[6].to_bytes(1, "big"),
        ))
    except (KeyError, OverflowError, TypeError, ValueError, UnicodeEncodeError) as error:
        raise RegistryError(f"invalid LAN transition-hash vector: {error}") from error


def _lan_maintenance_auth_preimage(
    vector: dict[str, Any],
    definitions: dict[str, Any],
) -> tuple[bytes, bytes]:
    try:
        kind = vector["kind"]
        definition = definitions[kind]
        domain = definition["domain_ascii"]
        board_id = bytes.fromhex(vector["board_id_hex"])
        pairing_id = bytes.fromhex(vector["pairing_credential_id_hex"])
        session_nonce = bytes.fromhex(vector["session_nonce_hex"])
        encoded_artifact = vector["artifact_base64url"]
        artifact = base64.urlsafe_b64decode(
            encoded_artifact + "=" * ((4 - len(encoded_artifact) % 4) % 4)
        )
        artifact_digest = hashlib.sha256(artifact).digest()
        campaign_id = uuid.UUID(vector["campaign_operation_id"])
        attempt_id = uuid.UUID(vector["attempt_operation_id"])
        integers = (
            vector["protocol_major"],
            vector["protocol_minor"],
            vector["key_id"],
            vector["credential_epoch"],
            vector["maintenance_sequence"],
            vector["credential_generation"],
        )
        if (
            vector["domain_ascii"] != domain
            or vector["artifact_field"] != definition["artifact_field"]
            or len(board_id) != 16
            or len(pairing_id) != 16
            or len(session_nonce) != 16
            or len(artifact) != 192
            or str(campaign_id) != vector["campaign_operation_id"]
            or str(attempt_id) != vector["attempt_operation_id"]
            or not all(type(value) is int and value >= 0 for value in integers)
            or integers[0] > 0xFF
            or integers[1] > 0xFF
            or integers[2] > 0xFFFFFFFF
            or integers[3] > 0xFFFFFFFFFFFFFFFF
            or integers[4] == 0
            or integers[4] > 0xFFFFFFFFFFFFFFFF
            or integers[5] > 0xFFFFFFFF
            or base64.urlsafe_b64encode(artifact).decode("ascii").rstrip("=")
            != encoded_artifact
        ):
            raise ValueError("maintenance request binding is invalid")
        preimage = b"".join((
            domain.encode("ascii"),
            integers[0].to_bytes(1, "big"),
            integers[1].to_bytes(1, "big"),
            board_id,
            pairing_id,
            integers[2].to_bytes(4, "big"),
            integers[3].to_bytes(8, "big"),
            integers[4].to_bytes(8, "big"),
            session_nonce,
            integers[5].to_bytes(4, "big"),
            campaign_id.bytes,
            attempt_id.bytes,
            artifact_digest,
        ))
        return preimage, artifact_digest
    except (
        KeyError, OverflowError, TypeError, ValueError,
        UnicodeEncodeError, base64.binascii.Error,
    ) as error:
        raise RegistryError(
            f"invalid LAN maintenance authenticated-request vector: {error}"
        ) from error


def validate_registry(registry: dict[str, Any]) -> None:
    _require(registry.get("contract_revision") == 1, "unsupported contract_revision")
    _require(registry.get("source_of_truth") is True, "registry must declare source_of_truth")

    fixtures = registry.get("fixtures")
    _require(isinstance(fixtures, dict) and fixtures, "normative fixture manifest is required")
    for name, fixture in fixtures.items():
        relative_path = Path(fixture["path"])
        _require(not relative_path.is_absolute() and ".." not in relative_path.parts,
                 f"{name} fixture path must stay inside the repository")
        path = ROOT / relative_path
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise RegistryError(f"cannot read {name} fixture: {error}") from error
        _require(_canonical_json_sha256(document) == fixture["canonical_json_sha256"],
                 f"{name} fixture changed without an explicit registry digest update")

    crypto_fixture = json.loads(
        (ROOT / fixtures["fira_crypto_vectors"]["path"]).read_text(encoding="utf-8")
    )
    crypto_names = [vector["name"] for vector in crypto_fixture["vectors"]]
    _require("legacy_ch9_p11_interop_fixture" in crypto_names,
             "neutral legacy CH9/P11 fixture is required")
    _require("qorvo_fira_1_3_provisioned_sts_no_rotation" in crypto_names,
             "Qorvo FiRa 1.3 Provisioned-STS fixture is required")
    for token in ("s25", "galaxy", "samsung"):
        _require(all(token not in name.lower() for name in crypto_names),
                 f"crypto fixture label contains model token {token}")

    v1 = registry.get("v1")
    v2 = registry.get("v2")
    _require(isinstance(v1, dict) and isinstance(v2, dict), "v1 and v2 registries are required")
    _require(v1.get("protocol_version") == 1, "legacy wire version must remain 1")
    _require(_strict_equal(v2.get("version"), {"major": 2, "minor": 0}),
             "production wire version must be 2.0")

    uuid_pattern = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
    v1_uuids = v1["ble"]["uuids"]
    v2_uuids = v2["ble"]["uuids"]
    all_uuids = list(v1_uuids.values()) + list(v2_uuids.values())
    _require(all(uuid_pattern.fullmatch(value) for value in all_uuids), "BLE UUID is not canonical")
    _require(len(all_uuids) == len(set(all_uuids)), "v1 and v2 BLE UUIDs must be distinct")

    _validate_layout("v1.board_info", v1["ble"]["board_info"])
    _validate_layout("v1.session", v1["ble"]["session"])
    _validate_layout("v1.telemetry", v1["ble"]["telemetry"])
    _validate_layout("v2.fragment", v2["ble"]["fragment"])
    _validate_layout("v2.record", v2["ble"]["record"])
    _require(v1["ble"]["session"]["size_bytes"] == 21, "legacy session must remain 21 bytes")
    _require(v1["ble"]["telemetry"]["size_bytes"] == 20, "legacy telemetry must remain 20 bytes")

    fragment = v2["ble"]["fragment"]
    record = v2["ble"]["record"]
    _require(fragment["header_size_bytes"] == 12, "v2 fragment header must be 12 bytes")
    _require(record["header_size_bytes"] == 36, "v2 record header must be 36 bytes")
    _require(bytes.fromhex(fragment["magic_hex"]) == b"UW", "v2 fragment magic must be UW")
    _require(bytes.fromhex(record["magic_hex"]) == b"UW", "v2 record magic must be UW")
    _require(fragment["max_record_bytes"] <= 0xFFFF, "fragment total_length cannot encode max record")
    maximum_encrypted_body = (
        fragment["max_record_bytes"] - record["header_size_bytes"] - record["aead_tag_bytes"]
    )
    _require(record["max_body_bytes"] == maximum_encrypted_body,
             "max_body_bytes must reserve the record header and AEAD tag")
    _require(fragment["max_inflight_per_direction"] == 1, "only one bounded reassembly is allowed")
    _require(fragment["require_contiguous_offsets"] is True, "fragment gaps must fail closed")

    security = v2["ble"]["security"]
    key_schedule = security.get("key_schedule", {})
    labels = key_schedule.get("expand_labels_ascii", {})
    output_lengths = key_schedule.get("output_lengths_bytes", {})
    _require(security.get("ecdh_shared_secret_encoding") ==
             "32-byte big-endian P-256 affine x-coordinate, left-zero-padded",
             "P-256 ECDH shared-secret serialization drifted")
    _require(key_schedule.get("extract_salt", {}).get("domain_ascii") ==
             "RangeLink-v2/handshake-salt",
             "handshake HKDF salt domain drifted")
    _require(labels == {
        "client_to_server_write_key": "RangeLink-v2/client-write-key",
        "server_to_client_write_key": "RangeLink-v2/server-write-key",
        "secure_channel_id": "RangeLink-v2/secure-channel-id",
    }, "directional HKDF labels drifted")
    _require(output_lengths == {
        "client_to_server_write_key": 32,
        "server_to_client_write_key": 32,
        "secure_channel_id": 16,
    }, "HKDF output lengths drifted")
    _require(len(set(labels.values())) == len(labels), "directional HKDF labels must be distinct")
    _require(security.get("aead_directional_keys") == {
        "client_to_server": "client_to_server_write_key",
        "server_to_client": "server_to_client_write_key",
    }, "AES-GCM direction-to-key mapping drifted")
    _require(security.get("identity_signature_rules", {}).get("canonical_s") == "low_s_required",
             "ECDSA raw-RS signatures must require low-S")
    transcript_domains = {
        name: definition.get("domain_ascii")
        for name, definition in security.get("transcripts", {}).items()
    }
    expected_transcript_names = {
        "client_hello_hash", "server_hello_signature", "hello_transcript_hash",
        "client_finish_signature", "client_finish_transcript_hash", "server_finish_signature",
        "secure_channel_binding", "register_proof_of_possession_signature",
        "capability_digest", "registration_operation_hash", "session_offer_hash", "session_acceptance_hash",
        "idempotency_body_hash",
    }
    _require(set(transcript_domains) == expected_transcript_names and
             all(isinstance(value, str) and value.startswith("RangeLink-v2/")
                 for value in transcript_domains.values()) and
             len(set(transcript_domains.values())) == len(transcript_domains),
             "security transcript domains must be complete and distinct")

    _validate_enum("v1.commands", v1["ble"]["commands"], 0, 0xFF)
    _validate_enum("v1.telemetry.states", v1["ble"]["telemetry"]["states"], 0, 0xFF)
    _validate_enum("v2.messages", v2["ble"]["messages"], 0, 0xFFFF)
    _validate_enum("v2.registration.states", v2["registration"]["states"], 0, 0xFF)
    _validate_enum("v2.errors", v2["errors"], 1, 0xFFFF)

    body_schemas = v2["ble"].get("body_schemas")
    body_encoding = v2["ble"].get("body_encoding_rules")
    _require(isinstance(body_encoding, dict) and
             body_encoding.get("encoding") == "deterministic_cbor_rfc8949" and
             body_encoding.get("container") == "map_with_unsigned_integer_keys" and
             body_encoding.get("duplicate_keys") == "reject",
             "v2 bodies must use deterministic RFC 8949 CBOR maps and reject duplicates")
    _require(isinstance(body_schemas, dict), "v2 deterministic-CBOR body schemas are required")
    _require(set(body_schemas) == set(v2["ble"]["messages"]),
             "every BLE message type must have exactly one body schema")
    for message_name, schema in body_schemas.items():
        _require(isinstance(schema.get("record_security"), str),
                 f"{message_name} record security is missing")
        _validate_cbor_fields(f"v2.body_schemas.{message_name}", schema.get("fields"))
    _validate_cbor_fields("v2.capability_map_schema", v2["ble"]["capability_map_schema"]["fields"])

    required_body_fields = {
        "client_hello": {"client_nonce", "device_id", "identity_public_key", "ephemeral_public_key"},
        "server_hello": {"server_nonce", "board_id", "client_hello_hash", "transcript_signature"},
        "client_finish": {"transcript_hash", "identity_proof_signature"},
        "server_finish": {"transcript_hash", "server_confirmation_signature", "secure_channel_expires_at_ms"},
        "register_request": {"alias", "capability_digest", "registration_nonce",
                             "proof_of_possession_signature", "registration_operation_id"},
        "registration_status": {"state", "status_generation", "credential_generation", "expires_at_ms",
                                "registration_operation_id"},
        "status_query": {"device_id", "known_status_generation", "registration_operation_id"},
        "session_request": {"credential_generation", "client_session_nonce", "phone_address",
                            "supported_config_ids", "requested_fira_profile"},
        "session_offer": {"credential_generation", "session_nonce", "phone_address", "board_address",
                          "fira_profile", "fira_configuration", "androidx_config_id",
                          "provisioned_sts_session_key", "expires_at_ms", "offer_hash"},
        "session_accept": {"offer_hash", "credential_generation", "acceptance_hash"},
        "session_start": {"offer_hash", "credential_generation", "start_generation", "start_deadline_ms"},
        "session_stop": {"stop_generation", "reason_code", "stopped_at_ms"},
        "telemetry": {"credential_generation", "distance_mm", "authorized", "sts_mode", "fira_profile"},
        "ack": {"acked_request_id", "acked_sequence", "result_generation"},
        "error": {"error_code", "failed_request_id", "safe_detail", "current_generation"},
    }
    for message_name, expected_names in required_body_fields.items():
        fields = {field["name"]: field for field in body_schemas[message_name]["fields"]}
        _require(expected_names <= set(fields), f"{message_name} is missing security/state fields")
        _require(all(fields[name]["required"] for name in expected_names),
                 f"{message_name} critical fields must be required")

    offer_fields = {field["name"]: field for field in body_schemas["session_offer"]["fields"]}
    _require(offer_fields["provisioned_sts_session_key"]["size_bytes"] == 16,
             "AndroidX production SessionOffer P-STS key must be exactly 16 bytes")
    _require(offer_fields["androidx_config_id"]["const"] == 4,
             "production SessionOffer must select AndroidX config ID 4")
    _require(offer_fields["fira_profile"]["const"] ==
             "production_provisioned_sts_deferred_ds_twr_6slot_v1",
             "SessionOffer semantic FiRa profile drifted")
    telemetry_fields = {field["name"]: field for field in body_schemas["telemetry"]["fields"]}
    _require(telemetry_fields["authorized"]["const"] is True and
             telemetry_fields["sts_mode"]["const"] == "provisioned",
             "production telemetry must be authorized Provisioned-STS only")

    states = v2["registration"]["states"]
    for source, target in v2["registration"]["allowed_transitions"]:
        _require(source in states and target in states, f"unknown registration transition {source}->{target}")
    _require(v2["registration"]["alias_is_identity"] is False, "aliases must never be identity")

    limits = v2["limits"]
    alias = limits["alias"]
    _require(alias["normalization"] == "NFC", "alias normalization must be NFC")
    _require(alias["min_unicode_scalars"] == 1 and alias["max_unicode_scalars"] == 32,
             "alias scalar bounds drifted")
    _require(alias["max_utf8_bytes"] == 64, "alias byte bound drifted")
    _require(alias["reject_leading_or_trailing_unicode_whitespace"] is True,
             "alias edge whitespace must be rejected")
    _require(alias["collapse_whitespace"] is False, "alias whitespace must not be collapsed")
    _require(limits["supported_uwb_address_lengths_bytes"] == [2, 8],
             "UWB address negotiation must support explicit 2/8-byte lengths")
    _require(limits["provisioned_sts_key_lengths_bytes"] == [16, 32],
             "FiRa P-STS key bounds drifted")
    _require(limits["androidx_uwb_1_0_provisioned_sts_key_lengths_bytes"] == [16],
             "AndroidX UWB 1.0 production P-STS key must be exactly 16 bytes")

    configurations = registry["fira_configurations"]
    profiles = registry["fira_profiles"]
    _require(configurations["unicast_deferred_ds_twr_static_sts"]["androidx_config_id"] == 1,
             "legacy AndroidX config ID drifted")
    _require(configurations["unicast_deferred_ds_twr_provisioned_sts"]["androidx_config_id"] == 4,
             "production AndroidX P-STS config ID drifted")
    expected_schedule = ["control", "rim", "rrm", "rfm", "mrm", "rrrm"]
    for profile_name, profile in profiles.items():
        _require(profile["configuration"] in configurations, f"{profile_name} has unknown configuration")
        schedule = profile["schedule"]
        _require([entry["slot"] for entry in schedule] == list(range(6)),
                 f"{profile_name} must retain slots 0..5")
        _require([entry["message"] for entry in schedule] == expected_schedule,
                 f"{profile_name} six-slot schedule drifted")
        _require(profile["android_role"] == "controller_initiator", "Android role drifted")
        _require(profile["board_role"] == "controlee_responder", "board role drifted")
    production = profiles["production_provisioned_sts_deferred_ds_twr_6slot_v1"]
    _require(production["authorization_required"] == "approved", "production must require approval")
    _require(production["presence_events_allowed"] is True, "production profile must own presence")
    legacy = profiles["legacy_static_sts_deferred_ds_twr_6slot_v1"]
    _require(legacy["presence_events_allowed"] is False, "legacy Static STS must not emit presence")

    lan = v2["lan"]
    lan_version = lan.get("version")
    _require(_strict_equal(
        lan_version, {"major": 2, "baselineMinor": 0, "currentMinor": 1}),
             "LAN-only wire version axis must be exactly 2.[0,1]")
    challenge = lan.get("staged_controller_challenge_proof")
    _require(isinstance(challenge, dict) and set(challenge) == {
        "activation_minor", "activation_policy", "proof_key",
        "request_transcript", "challenge_proof", "rotation_hash",
        "rotated_proof_key", "known_answer",
    } and challenge["activation_minor"] == 0 and
        "Raw-token hello is forbidden" in challenge["activation_policy"],
        "active controller challenge activation contract is invalid")
    proof_key = challenge["proof_key"]
    request_transcript = challenge["request_transcript"]
    challenge_proof = challenge["challenge_proof"]
    rotation_hash = challenge["rotation_hash"]
    rotated_proof_key = challenge["rotated_proof_key"]
    known_answer = challenge["known_answer"]
    _require(set(proof_key) == {
        "algorithm", "domain_ascii", "domain_terminator", "preimage",
        "output_bytes", "board_storage",
    } and proof_key["algorithm"] == "SHA-256" and
        proof_key["domain_ascii"] == "RangeLink-v2/pairing-token-verifier" and
        proof_key["domain_terminator"] == "none" and
        proof_key["preimage"] == [
            "domain_ascii", "boardId_16", "pairingCredentialId_16",
            "pairingToken_32",
        ] and proof_key["output_bytes"] == 32 and
        "never store the raw pairing token" in proof_key["board_storage"],
        "controller proof-key derivation contract is invalid")
    _require(set(request_transcript) == {
        "algorithm", "domain_ascii", "domain_terminator",
        "controller_proof_marker_ascii", "preimage", "output_bytes", "security",
    } and request_transcript["algorithm"] == "SHA-256" and
        request_transcript["domain_ascii"] ==
            "RangeLink-v2/controller-request-transcript-v1" and
        request_transcript["domain_terminator"] == "single_nul" and
        request_transcript["controller_proof_marker_ascii"] == "!" * 43 and
        request_transcript["preimage"] == [
            "domain_ascii_nul",
            "exact_utf8_request_with_controllerProof_value_replaced_by_marker",
        ] and request_transcript["output_bytes"] == 32 and
        "parser-captured controllerProof value" in request_transcript["security"],
        "controller request-transcript contract is invalid")
    _require(set(challenge_proof) == {
        "algorithm", "mode", "domain_ascii", "domain_terminator",
        "preimage", "output_bytes", "security",
    } and challenge_proof["algorithm"] == "HMAC-SHA256" and
        challenge_proof["mode"] == 1 and
        challenge_proof["domain_ascii"] ==
            "RangeLink-v2/controller-challenge-proof-v1" and
        challenge_proof["domain_terminator"] == "single_nul" and
        challenge_proof["preimage"] == [
            "domain_ascii_nul", "mode_u8", "boardId_16",
            "pairingCredentialId_16", "keyId_u32be", "boardEpoch_u64be",
            "credentialGeneration_u64be", "sessionNonce_16",
            "messageId_uuid16", "tlsLeafSha256_32",
            "requestTranscriptSha256_32",
        ] and challenge_proof["output_bytes"] == 32 and
        "failed presentation never advances replay state" in
            challenge_proof["security"],
        "controller challenge-proof contract is invalid")
    _require(set(rotation_hash) == {
        "algorithm", "domain_ascii", "domain_terminator", "preimage",
        "output_bytes",
    } and rotation_hash["algorithm"] == "SHA-256" and
        rotation_hash["domain_ascii"] ==
            "RangeLink-v2/controller-credential-rotation-v1" and
        rotation_hash["domain_terminator"] == "single_nul" and
        rotation_hash["preimage"] == [
            "domain_ascii_nul", "boardId_16", "controllerEpoch_u64be",
            "rotationId_uuid16", "activeCredentialId_16", "activeKeyId_u32be",
            "activeGeneration_u64be", "candidateCredentialId_16",
            "candidateKeyId_u32be", "candidateGeneration_u64be",
            "candidateProofKey_32",
        ] and rotation_hash["output_bytes"] == 32,
        "controller credential rotation hash contract is invalid")
    _require(set(rotated_proof_key) == {
        "algorithm", "domain_ascii", "domain_terminator", "preimage",
        "output_bytes", "security",
    } and rotated_proof_key["algorithm"] == "SHA-256" and
        rotated_proof_key["domain_ascii"] ==
            "RangeLink-v2/controller-rotated-proof-key-v1" and
        rotated_proof_key["domain_terminator"] == "single_nul" and
        rotated_proof_key["preimage"] == [
            "domain_ascii_nul", "activeProofKey_32", "boardId_16",
            "rotationId_uuid16", "candidateCredentialId_16",
            "candidateKeyId_u32be", "candidateGeneration_u64be",
        ] and rotated_proof_key["output_bytes"] == 32 and
        "never transmitted" in rotated_proof_key["security"],
        "rotated controller proof-key derivation contract is invalid")
    expected_vector_fields = {
        "pairingTokenHex", "boardIdHex", "pairingCredentialIdHex", "keyId",
        "boardEpoch", "credentialGeneration", "sessionNonceHex",
        "messageIdHex", "tlsLeafSha256", "requestTemplateUtf8",
        "requestTranscriptSha256",
        "proofKeySha256", "controllerProofSha256",
        "rotationIdHex", "candidateCredentialIdHex", "candidateKeyId",
        "candidateGeneration", "rotatedProofKeySha256",
        "rotationHashSha256",
    }
    _require(isinstance(known_answer, dict) and
        set(known_answer) == expected_vector_fields,
        "controller challenge known-answer fields drifted")
    try:
        token = bytes.fromhex(known_answer["pairingTokenHex"])
        board = bytes.fromhex(known_answer["boardIdHex"])
        credential = bytes.fromhex(known_answer["pairingCredentialIdHex"])
        nonce = bytes.fromhex(known_answer["sessionNonceHex"])
        message_id = bytes.fromhex(known_answer["messageIdHex"])
        leaf = bytes.fromhex(known_answer["tlsLeafSha256"])
        request_template = known_answer["requestTemplateUtf8"].encode("utf-8")
        transcript = bytes.fromhex(known_answer["requestTranscriptSha256"])
        key_id = int(known_answer["keyId"])
        board_epoch = int(known_answer["boardEpoch"])
        credential_generation = int(known_answer["credentialGeneration"])
        rotation_id = bytes.fromhex(known_answer["rotationIdHex"])
        candidate_credential = bytes.fromhex(
            known_answer["candidateCredentialIdHex"])
        candidate_key_id = int(known_answer["candidateKeyId"])
        candidate_generation = int(known_answer["candidateGeneration"])
    except (TypeError, ValueError) as error:
        raise RegistryError("controller challenge known-answer encoding is invalid") from error
    derived_key = hashlib.sha256(
        proof_key["domain_ascii"].encode("ascii") + board + credential + token
    ).digest()
    derived_transcript = hashlib.sha256(
        request_transcript["domain_ascii"].encode("ascii") + b"\0" +
        request_template
    ).digest()
    proof_preimage = (
        challenge_proof["domain_ascii"].encode("ascii") + b"\0" +
        bytes([challenge_proof["mode"]]) + board + credential +
        key_id.to_bytes(4, "big") + board_epoch.to_bytes(8, "big") +
        credential_generation.to_bytes(8, "big") + nonce + message_id +
        leaf + transcript
    )
    rotated_key = hashlib.sha256(
        rotated_proof_key["domain_ascii"].encode("ascii") + b"\0" +
        derived_key + board + rotation_id + candidate_credential +
        candidate_key_id.to_bytes(4, "big") +
        candidate_generation.to_bytes(8, "big")
    ).digest()
    derived_rotation_hash = hashlib.sha256(
        rotation_hash["domain_ascii"].encode("ascii") + b"\0" + board +
        board_epoch.to_bytes(8, "big") + rotation_id + credential +
        key_id.to_bytes(4, "big") +
        credential_generation.to_bytes(8, "big") + candidate_credential +
        candidate_key_id.to_bytes(4, "big") +
        candidate_generation.to_bytes(8, "big") + rotated_key
    ).hexdigest()
    _require(len(token) == 32 and len(board) == 16 and len(credential) == 16 and
        len(nonce) == 16 and len(message_id) == 16 and len(leaf) == 32 and
        len(transcript) == 32 and
        len(rotation_id) == 16 and len(candidate_credential) == 16 and
        request_template.count(
            request_transcript["controller_proof_marker_ascii"].encode("ascii")) == 1 and
        derived_transcript == transcript and
        derived_key.hex() == known_answer["proofKeySha256"] and
        rotated_key.hex() == known_answer["rotatedProofKeySha256"] and
        derived_rotation_hash == known_answer["rotationHashSha256"] and
        hmac.new(derived_key, proof_preimage, hashlib.sha256).hexdigest() ==
            known_answer["controllerProofSha256"],
        "controller challenge known-answer does not match the contract")
    owner_recovery = lan.get("owner_recovery_policy")
    _require(isinstance(owner_recovery, dict) and
        set(owner_recovery) == {
            "physical_window_ms", "maximum_failed_attempts",
            "proof_domain_ascii", "proof_domain_terminator",
            "proof_algorithm", "proof_preimage", "transport", "challenge",
            "authorization", "success_effect",
        } and owner_recovery["physical_window_ms"] == 120000 and
        owner_recovery["maximum_failed_attempts"] == 5 and
        owner_recovery["proof_domain_ascii"] ==
            "RangeLink-v2/owner-recovery-proof-v1" and
        owner_recovery["proof_domain_terminator"] == "single_nul" and
        owner_recovery["proof_algorithm"] ==
            "ECDSA P-256 SHA-256 raw low-S" and
        owner_recovery["proof_preimage"] == [
            "domain_ascii_nul", "boardId_16", "windowGeneration_u64be",
            "messageId_uuid16", "challengeNonce_16",
            "priorBoardEpoch_u64be", "nextBoardEpoch_u64be",
            "priorControllerEpoch_u64be", "nextControllerEpoch_u64be",
            "candidateCredentialId_16", "candidateKeyId_u32be",
            "candidateGeneration_u64be", "candidateProofKey_32",
        ], "owner recovery contract is invalid")
    tls_rotation = lan.get("tls_identity_rotation_policy")
    _require(isinstance(tls_rotation, dict) and
        set(tls_rotation) == {
            "phases", "manifest_domain_ascii",
            "manifest_domain_terminator", "manifest_algorithm",
            "manifest_preimage", "key_wrap_domain_ascii",
            "key_wrap_algorithm", "key_wrap_aad", "maximum_probe_window_ms",
            "old_identity_grace_ms", "staging", "pin_policy", "power_loss",
        } and tls_rotation["phases"] == [
            "ActiveOld", "StagedNew", "ProbeNew", "NewAuthenticated",
            "GraceOld", "Finalized",
        ] and tls_rotation["manifest_domain_ascii"] ==
            "RangeLink-v2/tls-identity-rotation-manifest-v1" and
        tls_rotation["manifest_domain_terminator"] == "single_nul" and
        tls_rotation["manifest_algorithm"] ==
            "ECDSA P-256 SHA-256 raw low-S" and
        tls_rotation["manifest_preimage"] == [
            "domain_ascii_nul", "boardId_16", "rotationId_uuid16",
            "fromGeneration_u64be", "candidateGeneration_u64be",
            "candidateCertificateSha256_32", "candidateSpkiSha256_32",
            "candidatePrivateKeySha256_32",
            "candidateNotBeforeEpochMs_u64be",
            "candidateNotAfterEpochMs_u64be",
            "activationNotBeforeEpochMs_u64be",
            "activationNotAfterEpochMs_u64be",
        ] and tls_rotation["key_wrap_domain_ascii"] ==
            "RangeLink-v2/tls-identity-key-wrap-v1" and
        tls_rotation["key_wrap_algorithm"] ==
            "P-256 ECDH HKDF-SHA256 AES-256-GCM" and
        tls_rotation["key_wrap_aad"] == "rotationHash_32" and
        tls_rotation["maximum_probe_window_ms"] == 300000 and
        tls_rotation["old_identity_grace_ms"] == 604800000,
        "TLS identity rotation contract is invalid")
    negotiation = lan.get("version_negotiation", {})
    control = negotiation.get("control_transaction", {})
    hello_recovery = negotiation.get("application_hello_recovery", {})
    connection_sequence = negotiation.get("connection_sequence", [])
    _require(_strict_equal(
                 negotiation.get("bootstrap_envelope"), {"major": 2, "minor": 0}) and
             _strict_equal(
                 negotiation.get("legacy_advertisement"), {"major": 2, "minor": 0}) and
             _strict_equal(negotiation.get("local_advertisement"),
                           {"major": 2, "baselineMinor": 0, "maxMinor": 1}) and
             "highest minor" in negotiation.get("selection_rule", "") and
             "exact legacy" in negotiation.get("legacy_first_exchange", "") and
             negotiation.get("transition_states") ==
             ["ACTIVE_BASELINE", "PROBE_IN_FLIGHT", "PREPARED_TARGET", "ACTIVE_TARGET"] and
             len(connection_sequence) == 4 and
             all(connection_sequence[index].startswith(f"C{index + 1}:")
                 for index in range(4)) and
             set(control) == {
                 "identity", "fresh_retry", "atomic_board_journal", "edge_journal",
                 "idempotent_status", "legacy_fallback", "unresolved_intents",
             } and
             "sequence=0" in control.get("identity", "") and
             "outside both application replay floors" in control.get("identity", "") and
             "fresh messageId" in control.get("fresh_retry", "") and
             "A/B commits and readback-verifies" in
             control.get("atomic_board_journal", "") and
             "Before C2" in control.get("edge_journal", "") and
             "never authorizes Edge to mark ACTIVE_TARGET or skip C3" in
             control.get("idempotent_status", "") and
             "unchanged next sequence" in control.get("legacy_fallback", "") and
             "C4 includes every ATTEMPT_UNCERTAIN and TRANSPORT_CLOSED intent" in
             control.get("unresolved_intents", "") and
             "C2 selects the highest common minor" in
             negotiation.get("authenticated_transition", "") and
             "Fresh sequence-0 control retries" in
             negotiation.get("transition_recovery", "") and
             "only an exact C3 retry returns terminal ACTIVE authority" in
             negotiation.get("transition_recovery", "") and
             set(hello_recovery) == {
                 "sender", "board_request_floor", "edge_result_floor",
                 "unresolved_intents",
             } and
             "already-reserved next application sequence" in
             hello_recovery.get("sender", "") and
             "only for an application hello.request" in
             hello_recovery.get("board_request_floor", "") and
             "exactly correlates" in hello_recovery.get("edge_result_floor", "") and
             "ATTEMPT_UNCERTAIN and TRANSPORT_CLOSED intent" in
             hello_recovery.get("unresolved_intents", "") and
             "unresolved logical intent" in negotiation.get("downgrade_policy", ""),
             "LAN 2.1 control negotiation/downgrade contract is incomplete")
    planes = lan.get("protocol_planes", {})
    maintenance = planes.get("maintenance_migration", {})
    expected_maintenance_types = [
        "migration.resume", "migration.open", "migration.ready", "migration.result",
        "migration.cutover", "migration.cutover.result",
    ]
    first_records = maintenance.get("self_authenticated_first_records", {})
    direct_fields = {
        "migration.resume": [
            "pairingCredentialId", "controllerProof", "challengeNonce",
            "supportedProtocol", "credentialGeneration", "campaignOperationId",
            "attemptOperationId", "signedManifest",
        ],
        "migration.open": [
            "pairingCredentialId", "controllerProof", "challengeNonce",
            "supportedProtocol", "credentialGeneration", "campaignOperationId",
            "attemptOperationId", "signedManifest",
        ],
        "migration.cutover": [
            "pairingCredentialId", "controllerProof", "challengeNonce",
            "supportedProtocol", "credentialGeneration", "campaignOperationId",
            "attemptOperationId", "signedOperationalManifest",
        ],
    }
    direct_schemas = first_records.get("payload_schemas", {})
    maintenance_hashes = maintenance.get("authenticated_request_hashes", {})
    expected_maintenance_hash_preimage = [
        "domain_ascii", "protocolMajor_u8", "protocolMinor_u8", "boardId_16",
        "pairingCredentialId_16", "keyId_u32be", "credentialEpoch_u64be",
        "maintenanceSequence_u64be", "sessionNonce_16",
        "credentialGeneration_u32be", "campaignOperationId_uuid16",
        "attemptOperationId_uuid16", "artifactSha256_32",
    ]
    maintenance_replay = maintenance.get("replay_policy", {})
    _require(_strict_equal(
                 planes.get("application", {}).get("allowed_envelope_minors"), [0, 1]) and
             type(maintenance.get("envelope_minor")) is int and
             maintenance.get("envelope_minor") == 0 and
             maintenance.get("message_types") == expected_maintenance_types and
             all(value not in lan["message_types"] for value in expected_maintenance_types) and
             first_records.get("message_types") ==
             ["migration.resume", "migration.open", "migration.cutover"] and
             _strict_equal(first_records.get("required_payload_fields"), direct_fields) and
             set(direct_schemas) == set(direct_fields) and
             all(list(direct_schemas[name]) == direct_fields[name]
                 for name in direct_fields) and
             all(direct_schemas[name]["controllerProof"] == {
                 "type": "base64url_no_padding", "decoded_size_bytes": 32,
                 "secret": True, "exact_wire_capture": True,
             } for name in direct_fields) and
             all(direct_schemas[name]["pairingCredentialId"].get(
                 "decoded_size_bytes") == 16 for name in direct_fields) and
             all(direct_schemas[name]["challengeNonce"].get(
                 "decoded_size_bytes") == 16 for name in direct_fields) and
             all(direct_schemas[name]["supportedProtocol"] == {
                 "type": "protocol_version_2_0"
             } for name in direct_fields) and
             all(direct_schemas[name]["credentialGeneration"] == {
                 "type": "uint_decimal_string", "max_digits": 10
             } for name in direct_fields) and
             direct_schemas["migration.open"]["signedManifest"].get(
                 "decoded_size_bytes") == 192 and
             direct_schemas["migration.cutover"]["signedOperationalManifest"].get(
                 "decoded_size_bytes") == 192 and
             "attemptOperationId exactly equals envelope messageId" in
             first_records.get("identity_constraints", "") and
             "challengeNonce exactly equals sessionNonce" in
             first_records.get("identity_constraints", "") and
             "purpose-specific durable maintenance admission cursor" in
             first_records.get("envelope_constraints", "") and
             "No hello.result or application snapshot appears on the direct" in
             first_records.get("response_order", "") and
             set(maintenance_hashes) == {
                 "algorithm", "concatenation", "artifact_digest", "layering",
                 "common_preimage", "migration.resume", "migration.open",
                 "migration.cutover", "fixture_ref",
             } and
             maintenance_hashes.get("algorithm") == "SHA-256" and
             "Exact transport replay is a separate digest/journal layer" in
             maintenance_hashes.get("layering", "") and
             maintenance_hashes.get("common_preimage") ==
             expected_maintenance_hash_preimage and
             maintenance_hashes.get("migration.resume") == {
                 "domain_ascii":
                     "RangeLink-v2/lan-migration-resume-authenticated-request",
                 "artifact_field": "signedManifest",
             } and
             maintenance_hashes.get("migration.open") == {
                 "domain_ascii":
                     "RangeLink-v2/lan-migration-open-authenticated-request",
                 "artifact_field": "signedManifest",
             } and
             maintenance_hashes.get("migration.cutover") == {
                 "domain_ascii":
                     "RangeLink-v2/lan-migration-cutover-authenticated-request",
                 "artifact_field": "signedOperationalManifest",
             } and
             maintenance_hashes.get("fixture_ref") ==
             "lan_maintenance_auth_hash_vectors" and
             set(maintenance_replay) == {
                 "fresh_attempt", "admission_fingerprint", "initial_open",
                 "resume", "cutover", "isolation",
                 "maximum_authenticated_forward_gap",
             } and
             maintenance_replay.get(
                 "maximum_authenticated_forward_gap") ==
             lan.get("limits", {}).get(
                 "maintenance_maximum_authenticated_forward_gap") and
             "exact received UTF-8 JSON body" in
             maintenance_replay.get("admission_fingerprint", "") and
             "beginFreshAttempt" in maintenance_replay.get("resume", "") and
             "application replay cache" in maintenance.get("separation", "") and
             "No direct maintenance request is inspected" in
             maintenance_replay.get("isolation", "") and
             lan.get("limits", {}).get(
                 "maintenance_maximum_authenticated_forward_gap") == 32,
             "maintenance/migration messages must remain a separate LAN 2.0 plane")
    _require(lan["transport"] ==
             "server_authenticated_tls_1_2_raw_length_prefixed_json_plus_exact_wire_controller_proof" and
             lan["minimum_tls_version"] == "1.2" and
             lan["server_certificate_chain_verification_required"] is True and
             lan["client_certificate_required"] is False,
             "LAN must use verified server TLS 1.2+ without an Edge client certificate")
    framing = lan.get("framing")
    _require(isinstance(framing, dict) and
             framing.get("encoding") == "utf8_json" and
             framing.get("length_prefix_bytes") == 4 and
             framing.get("length_prefix_endian") == "big" and
             framing.get("http_used") is False,
             "LAN must use raw four-byte big-endian length-prefixed JSON, not HTTP")
    application_authentication = lan.get("application_authentication")
    _require(isinstance(application_authentication, dict) and
             application_authentication.get("mode") ==
             "board_issued_physical_pairing_token_derived_controller_proof" and
             application_authentication.get("pairing_token_bytes") == 32 and
             "raw pairing token crosses the wire exactly once" in
             application_authentication.get("token_transmission", "").lower() and
             "neither token nor proof key is transmitted" in
             application_authentication.get("token_transmission", "") and
             application_authentication.get("edge_driver_client_private_key_assets") == "forbidden",
             "LAN application authentication must derive exact-wire proofs and use no driver private key")
    _require(len(lan["message_types"]) == len(set(lan["message_types"])),
             "LAN message types must be unique")
    _require(lan["limits"]["max_message_bytes"] <= 65536, "LAN messages are not bounded")
    envelope = lan.get("envelope")
    _require(isinstance(envelope, dict), "LAN envelope schema is required")
    required_envelope = envelope.get("required_fields")
    envelope_fields = envelope.get("fields")
    _require(isinstance(required_envelope, list) and len(required_envelope) == len(set(required_envelope)),
             "LAN envelope required fields must be unique")
    _require(isinstance(envelope_fields, dict) and set(required_envelope) == set(envelope_fields),
             "LAN envelope must define every required field and no implicit field")
    _require(_strict_equal(
                 envelope_fields["protocol"]["required_members"], {"major": 2}) and
             _strict_equal(envelope_fields["protocol"]["allowed_minor_values"], [0, 1]),
             "LAN envelope must use the selected LAN-only 2.0/2.1 minor")
    _require(envelope_fields["boardId"]["decoded_size_bytes"] == 16 and
             envelope_fields["pairingCredentialId"]["decoded_size_bytes"] == 16 and
             envelope_fields["sessionNonce"]["decoded_size_bytes"] == 16,
             "LAN board/pairing/session identifier bounds drifted")
    payload_fields = lan.get("payload_required_fields")
    _require(isinstance(payload_fields, dict) and set(payload_fields) == set(lan["message_types"]),
             "every LAN message type must define required payload fields")
    for message_name, names in payload_fields.items():
        _require(isinstance(names, list) and names and len(names) == len(set(names)),
                 f"LAN {message_name} payload fields must be non-empty and unique")
    payload_schemas = lan.get("payload_schemas")
    _require(isinstance(payload_schemas, dict) and set(payload_schemas) == set(lan["message_types"]),
             "every LAN message type must define a concrete payload schema")
    for message_name, schema in payload_schemas.items():
        _require(isinstance(schema, dict) and list(schema) == payload_fields[message_name],
                 f"LAN {message_name} required fields and schema must agree exactly")
        _require(all(isinstance(definition, dict) and isinstance(definition.get("type"), str)
                     for definition in schema.values()),
                 f"LAN {message_name} field types are incomplete")
    bootstrap_extensions = lan.get("bootstrap_payload_extensions")
    control_request_fields = {
        "transitionId", "transitionHash", "controllerEpoch",
        "controllerGeneration", "credentialGeneration",
    }
    control_result_fields = {
        "transitionId", "transitionHash", "controllerEpoch",
        "controllerGeneration", "transitionState",
    }
    _require(isinstance(bootstrap_extensions, dict) and
             set(bootstrap_extensions) == {"hello.request", "hello.result", "pairing.claim.result"} and
             bootstrap_extensions["pairing.claim.result"]["lanResume"]["type"] == "pairing_lan_resume" and
             set(bootstrap_extensions["hello.request"]) == control_request_fields and
             set(bootstrap_extensions["hello.result"]) ==
             control_result_fields | {"selectedProtocol", "receiptEpoch"} and
             bootstrap_extensions["hello.result"]["selectedProtocol"].get("type") ==
             "lan_selected_protocol" and
             bootstrap_extensions["hello.result"]["receiptEpoch"].get("type") ==
             "uint_decimal_string",
             "LAN C2 sequence-zero control extensions are incomplete")
    target_control_extensions = lan.get("target_control_payload_extensions")
    _require(isinstance(target_control_extensions, dict) and
             set(target_control_extensions) == {"hello.request", "hello.result"} and
             set(target_control_extensions["hello.request"]) == control_request_fields and
             set(target_control_extensions["hello.result"]) == control_result_fields and
             target_control_extensions["hello.result"]["transitionState"].get("values") ==
             ["ACTIVE_TARGET"],
             "LAN C3 sequence-zero control extensions are incomplete")
    minor_extensions = lan.get("minor_payload_extensions")
    _require(isinstance(minor_extensions, dict) and set(minor_extensions) == {"1"},
             "LAN minor payload extensions must define only current minor 1")
    expected_minor_one_fields = {
        "hello.request": {
            "receiptEpoch", "acknowledgedReceiptGeneration", "reconcileIntents",
        },
        "hello.result": {"selectedProtocol", "receiptEpoch"},
        "snapshot": {"receiptEpoch", "receiptGeneration", "intentReceipts"},
    }
    _require(set(minor_extensions["1"]) == set(expected_minor_one_fields),
             "LAN 2.1 extension message set drifted")
    for message_name, expected_names in expected_minor_one_fields.items():
        extension = minor_extensions["1"][message_name]
        _require(set(extension) == expected_names and
                 not (set(extension) & set(payload_schemas[message_name])) and
                 all(isinstance(definition, dict) and
                     isinstance(definition.get("type"), str)
                     for definition in extension.values()),
                 f"LAN 2.1 {message_name} extension schema drifted")
    _require(_strict_equal(
                 minor_extensions["1"]["hello.result"]["selectedProtocol"].get("const"),
                 {"major": 2, "minor": 1}),
             "LAN 2.1 hello.result selectedProtocol constant must be exactly 2.1")
    _require("recordId" not in payload_schemas["snapshot"] and
             payload_fields["snapshot"] == ["boardRevision", "policyRevision",
                                             "registrations", "revocationTombstones"],
             "LAN snapshot identity is its envelope messageId, not a fabricated payload recordId")
    identity_semantics = lan.get("payload_identity_semantics", {})
    _require("sole identity of a snapshot" in identity_semantics.get("envelope.messageId", "") and
             "no payload-level recordId" in identity_semantics.get("snapshot", "") and
             "MUST NOT be generated per message" in identity_semantics.get("recordId", ""),
             "LAN payload identity fields need explicit non-fabricated semantics")
    _require(payload_schemas["pairing.claim.request"]["claimCode"]["decoded_size_bytes"] == 16 and
             payload_schemas["pairing.claim.result"]["pairingToken"]["decoded_size_bytes"] == 32 and
             payload_schemas["hello.request"]["controllerProof"] == {
                 "type": "base64url_no_padding", "decoded_size_bytes": 32,
                 "secret": True, "exact_wire_capture": True,
             },
             "LAN physical claim/controller-proof byte bounds drifted")
    _require(payload_schemas["pairing.claim.request"]["supportedProtocol"] ==
             {"type": "protocol_version_2_0"} and
             payload_schemas["hello.request"]["supportedProtocol"] ==
             {"type": "lan_supported_protocol"} and
             payload_schemas["hello.result"]["supportedProtocol"] ==
             {"type": "lan_supported_protocol"},
             "LAN hello supportedProtocol range/legacy compatibility drifted")
    _require({"pairingCredentialId", "controllerProof"} <=
             set(payload_fields["hello.request"]),
             "LAN hello.request must carry the exact-wire controller proof")
    _require({"pairingCredentialId", "pairingAuthenticated", "boardEpoch",
              "credentialGeneration"} <= set(payload_fields["hello.result"]),
             "LAN hello.result must bind authenticated pairing state and generations")
    _require(payload_schemas.get("pairing.button.request") == {
                 name: definition for name, definition in
                 payload_schemas["pairing.claim.request"].items() if name != "claimCode"
             } and lan["pairing_claim_policy"].get("claim_window_ms") == 120000 and
             lan["pairing_claim_policy"].get("button_pairing", {}).get("request_type") ==
                 "pairing.button.request",
             "button pairing requires an explicit code-free schema and bounded physical window")
    token_locations = {
        message_name for message_name, schema in payload_schemas.items() if "pairingToken" in schema
    }
    _require(token_locations == {"pairing.claim.result"},
             "pairingToken must be forbidden outside the one-time claim result")
    for message_name in ("threshold.set", "threshold.result"):
        threshold = payload_schemas[message_name]["thresholdMm"]
        _require(threshold.get("minimum") == 100 and threshold.get("maximum") == 30000,
                 f"LAN {message_name} threshold bounds drifted")
    protected_payloads = ("ranging.sample", "presence.changed")
    protected_required = {
        "recordId", "registrationId", "deviceId", "credentialGeneration", "statusGeneration",
        "boardRevision", "policyRevision", "quality", "qualityValid", "securityMode",
        "authenticated", "measuredAtMs",
    }
    for message_name in protected_payloads:
        schema = payload_schemas[message_name]
        _require(protected_required <= set(schema) and
                 schema["quality"] == {"type": "integer", "minimum": 0, "maximum": 100} and
                 schema["qualityValid"].get("const") is True and
                 schema["authenticated"].get("const") is True and
                 schema["securityMode"].get("const") == "productionProvisionedSts",
                 f"LAN {message_name} production authorization/quality fields drifted")
    object_schemas = lan.get("payload_object_schemas", {})
    _require({"registrationRecord", "revocationTombstone", "reconcileIntent",
              "intentReceipt", "rangingSample"} == set(object_schemas) and
             {"recordId", "registrationId", "deviceId"} <= set(object_schemas["registrationRecord"]) and
             {"recordId", "registrationId", "deviceId", "tombstoneGeneration"} <=
             set(object_schemas["revocationTombstone"]),
             "LAN snapshot record/tombstone schemas are incomplete")
    _require(object_schemas["rangingSample"] == payload_schemas["ranging.sample"] and
             payload_fields["ranging.batch"] == ["samples"] and
             payload_schemas["ranging.batch"] == {"samples": {
                 "type": "array_object_ref", "schema_ref": "rangingSample",
                 "max_items_ref": "max_registrations_per_snapshot", "min_items": 1,
             }}, "LAN batch must preserve the complete authorized single-sample schema")
    batch = lan.get("telemetry_batch_extension", {})
    _require(all(batch.get(key) == value for key, value in {
        "version": 1, "request_magic": "RLT1", "reply_magic": "RLU1",
        "retirement_version": 2, "retirement_request_magic": "RLT2",
        "retirement_reply_magic": "RLU2",
        "result_confirmation_version": 3,
        "result_confirmation_request_magic": "RLT3", "result_confirmation_reply_magic": "RLU3",
        "receipt_ack_request_magic": "RLA3", "receipt_ack_reply_magic": "RLK3",
        "receipt_ack_request_bytes": 66, "receipt_ack_reply_bytes": 67,
        "request_bytes": 26, "reply_bytes": 27, "flush_interval_ms": 240,
        "maximum_records": 8, "maximum_payload_canonical_nodes": 128,
        "maximum_payload_canonical_bytes": 4096,
    }.items()), "LAN connection-bound batch negotiation/budgets drifted")
    _require(object_schemas["reconcileIntent"] == {
        "operationType": {"type": "enum_text", "values": [
            "registration.decision", "threshold.set",
        ]},
        "operationId": {"type": "uuid_lowercase"},
        "operationHash": {"type": "base64url_no_padding", "decoded_size_bytes": 32},
    } and object_schemas["intentReceipt"] == {
        **object_schemas["reconcileIntent"],
        "disposition": {"type": "enum_text", "values": [
            "applied", "notApplied", "conflict",
        ]},
    }, "LAN 2.1 intent/receipt object schemas drifted")
    object_refs = {
        definition["schema_ref"]
        for schema in list(payload_schemas.values()) + list(minor_extensions["1"].values())
        for definition in schema.values()
        if definition.get("type") == "array_object_ref"
    }
    _require(object_refs == set(object_schemas),
             "every LAN payload object schema must be referenced exactly by a payload array")
    for schema in list(payload_schemas.values()) + list(minor_extensions["1"].values()):
        for definition in schema.values():
            if definition.get("type") == "array_object_ref":
                _require(definition.get("max_items_ref") in lan["limits"],
                         "LAN array schema limit reference is unresolved")
            if "max_utf8_bytes_ref" in definition:
                _require(definition["max_utf8_bytes_ref"] in lan["limits"],
                         "LAN string schema limit reference is unresolved")
    record_id_messages = {
        message_name for message_name, schema in payload_schemas.items() if "recordId" in schema
    }
    _require(record_id_messages == {
        "registration.pending", "registration.decision", "registration.result",
        "threshold.set", "threshold.result", "ranging.sample", "presence.changed",
    }, "LAN payload recordId is allowed only when it targets a stable registration record")
    _require(set(payload_schemas["ack"]) == {"ackedMessageId"} and
             "resultGeneration" not in payload_schemas["ack"] and
             "exactly equals" in identity_semantics.get("ack.ackedMessageId", "") and
             "exactly equals" in identity_semantics.get("error.failedMessageId", ""),
             "LAN ack/error targets must bind correlationId without a fake generic generation")
    _require(object_schemas["registrationRecord"].get("aliasValidated") ==
             {"type": "boolean", "const": True} and
             payload_schemas["registration.pending"].get("aliasValidated") ==
             {"type": "boolean", "const": True} and
             "NFC-normalize" in lan.get("alias_emission_policy", ""),
             "LAN board-authenticated aliases must carry the canonical validation marker")
    post_hello = lan.get("post_hello_snapshot_policy", {})
    _require("immediately followed" in post_hello.get("requirement", "") and
             "sequence hello.result.sequence + 1" in post_hello.get("binding", "") and
             "reconnects" in post_hello.get("refresh", ""),
             "LAN hello must require an adjacent authenticated snapshot for refresh")
    _require(lan["limits"].get("max_registrations_per_snapshot") == 8,
             "LAN snapshot capacity must match the eight-record board limit")
    receipt = lan.get("receipt_reconciliation", {})
    _require(type(receipt.get("maximum_intents")) is int and
             receipt.get("maximum_intents") == 8 and
             receipt.get("receipt_eligible_intent_phases") ==
             ["ATTEMPT_UNCERTAIN"] and
             receipt.get("dispositions") == ["applied", "notApplied", "conflict"] and
             receipt.get("wal_stages") ==
             ["WITNESSED_NOT_APPLIED", "APPLYING", "APPLIED"] and
             "durable WITNESSED_NOT_APPLIED" in receipt.get("not_applied_semantics", "") and
             "authenticated board epoch" in receipt.get("epoch_ownership", "") and
             "advertised in the PREPARED_TARGET" in receipt.get("epoch_ownership", "") and
             "exactly the same length and order" in receipt.get("snapshot_binding", "") and
             "identical durable WAL epoch" in receipt.get("retention", "") and
             "APPLYING is never acknowledgeable" in receipt.get("retention", "") and
             "authoritative state proves" in receipt.get("applying_recovery", ""),
             "LAN 2.1 durable receipt/WAL semantics drifted")
    lan_limits = lan["limits"]
    _require(all(type(lan_limits.get(name)) is int and lan_limits.get(name) == 8 for name in (
                 "max_registration_subjects_per_snapshot", "max_reconcile_intents",
                 "max_receipt_wal_entries")),
             "LAN 2.1 combined subject/intent/WAL capacities must be eight")
    _require(type(lan_limits.get("max_active_upgrade_transitions_per_credential")) is int and
             lan_limits.get("max_active_upgrade_transitions_per_credential") == 1,
             "LAN control plane permits exactly one active upgrade transition")
    _require(lan_limits.get("json_max_depth") == 8 and
             lan_limits.get("json_max_string_bytes") == 4096 and
             _strict_equal(lan_limits.get("json_max_nodes_by_minor"), {"0": 256, "1": 320}),
             "LAN JSON tree limits must preserve 2.0/2.1 node budgets")
    _require(lan_limits.get("production_inbound_request_bytes") == 4096 and
             lan_limits.get("production_outbound_minimum_frame_bytes") == 8192 and
             _strict_equal(lan_limits.get("maximum_canonical_hello_request_bytes_by_minor"),
                           {"0": 857, "1": 2006}) and
             _strict_equal(
                 lan_limits.get("maximum_canonical_control_hello_result_bytes_by_minor"),
                 {"0": 1044, "1": 1042}) and
             _strict_equal(
                 lan_limits.get(
                     "maximum_canonical_self_authenticated_maintenance_request_bytes"),
                 {"migration.resume": 1051, "migration.open": 1049,
                  "migration.cutover": 1063}) and
             _strict_equal(
                 lan_limits.get(
                     "maximum_self_authenticated_maintenance_request_json_nodes"),
                 {"migration.resume": 26, "migration.open": 26,
                  "migration.cutover": 26}) and
             _strict_equal(lan_limits.get("maximum_canonical_snapshot_bytes_by_minor"),
                           {"0": 4732, "1": 6304}) and
             _strict_equal(lan_limits.get("maximum_snapshot_json_nodes_by_minor"),
                           {"0": 132, "1": 175}) and
             2006 <= 4096 and
             1063 <= 4096 and
             1044 + framing["length_prefix_bytes"] <= 8192 and
             6304 + framing["length_prefix_bytes"] <= 8192,
             "LAN measured request/result/snapshot frame budgets drifted")
    operation_hashes = lan.get("operation_hashes", {})
    expected_decision_preimage = [
        "domain_ascii", "recordId_uuid16", "decisionId_uuid16", "registrationId_16",
        "deviceId_16", "action_u8", "expectedStatusGeneration_u64be",
        "policyRevision_u64be",
    ]
    expected_threshold_preimage = [
        "domain_ascii", "recordId_uuid16", "requestId_uuid16", "registrationId_16",
        "deviceId_16", "thresholdMm_u32be", "expectedStatusGeneration_u64be",
        "policyRevision_u64be",
    ]
    expected_transition_preimage = [
        "domain_ascii", "transitionId_uuid16", "pairingCredentialId_16",
        "boardId_16", "controllerEpoch_u64be", "controllerGeneration_u64be",
        "boardEpoch_u64be", "keyId_u32be", "credentialGeneration_u32be",
        "baselineMinor_u8", "targetMinor_u8",
    ]
    _require(operation_hashes.get("algorithm") == "SHA-256" and
             operation_hashes.get("decision", {}).get("domain_ascii") ==
             "RangeLink-v2/lan-registration-decision-payload" and
             operation_hashes.get("threshold", {}).get("domain_ascii") ==
             "RangeLink-v2/lan-threshold-set-payload" and
             _strict_equal(operation_hashes.get("decision", {}).get("action_codes"),
                           {"approve": 0, "reject": 1, "revoke": 2, "delete": 3}) and
             operation_hashes.get("decision", {}).get("preimage") ==
             expected_decision_preimage and
             operation_hashes.get("threshold", {}).get("preimage") ==
             expected_threshold_preimage and
             operation_hashes.get("upgrade_transition", {}).get("domain_ascii") ==
             "RangeLink-v2/lan-upgrade-transition" and
             operation_hashes.get("upgrade_transition", {}).get("preimage") ==
             expected_transition_preimage and
             operation_hashes.get("upgrade_transition", {}).get("fixture_ref") ==
             "lan_transition_hash_vectors" and
             operation_hashes.get("fixture_ref") == "lan_operation_hash_vectors",
             "LAN typed operation-hash contract drifted")
    operation_fixture = json.loads(
        (ROOT / fixtures[operation_hashes["fixture_ref"]]["path"]).read_text(encoding="utf-8")
    )
    _require(len(operation_fixture.get("vectors", [])) == 2,
             "LAN operation-hash fixture must contain decision and threshold vectors")
    for vector in operation_fixture["vectors"]:
        preimage = _lan_operation_preimage(vector, operation_hashes)
        digest = hashlib.sha256(preimage).digest()
        encoded = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        _require(preimage.hex() == vector.get("preimage_hex") and
                 digest.hex() == vector.get("sha256_hex") and
                 encoded == vector.get("sha256_base64url"),
                 f"LAN typed operation-hash KAT failed for {vector.get('name')}")
    transition_fixture = json.loads(
        (ROOT / fixtures[operation_hashes["upgrade_transition"]["fixture_ref"]]["path"])
        .read_text(encoding="utf-8")
    )
    transition_vector = transition_fixture.get("vector", {})
    transition_preimage = _lan_transition_preimage(
        transition_vector, operation_hashes["upgrade_transition"]
    )
    transition_digest = hashlib.sha256(transition_preimage).digest()
    _require(
        transition_preimage.hex() == transition_vector.get("preimage_hex") and
        transition_digest.hex() == transition_vector.get("sha256_hex") and
        base64.urlsafe_b64encode(transition_digest).decode("ascii").rstrip("=") ==
        transition_vector.get("sha256_base64url"),
        "LAN upgrade transition-hash KAT failed",
    )
    maintenance_fixture_ref = maintenance_hashes.get("fixture_ref")
    _require(maintenance_fixture_ref in fixtures,
             "LAN maintenance authenticated-request fixture is missing")
    maintenance_fixture = json.loads(
        (ROOT / fixtures[maintenance_fixture_ref]["path"]).read_text(encoding="utf-8")
    )
    maintenance_vectors = maintenance_fixture.get("vectors", [])
    _require(
        maintenance_fixture.get("schema") ==
        "rangelink-lan-maintenance-auth-hash-v1" and
        [vector.get("kind") for vector in maintenance_vectors] == [
            "migration.resume", "migration.open", "migration.cutover",
        ],
        "LAN maintenance authenticated-request fixture shape drifted",
    )
    for vector in maintenance_vectors:
        preimage, artifact_digest = _lan_maintenance_auth_preimage(
            vector, maintenance_hashes
        )
        digest = hashlib.sha256(preimage).digest()
        _require(
            artifact_digest.hex() == vector.get("artifact_sha256_hex") and
            preimage.hex() == vector.get("preimage_hex") and
            digest.hex() == vector.get("sha256_hex") and
            base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=") ==
            vector.get("sha256_base64url"),
            f"LAN {vector.get('kind')} authenticated-request hash KAT failed",
        )
    frame_fixture_ref = lan_limits.get("frame_budget_fixture_ref")
    _require(frame_fixture_ref == "lan_frame_budget_vectors" and
             frame_fixture_ref in fixtures,
             "LAN frame-budget fixture reference is missing")
    frame_fixture = json.loads(
        (ROOT / fixtures[frame_fixture_ref]["path"]).read_text(encoding="utf-8")
    )
    frame_vectors = {vector.get("name"): vector for vector in frame_fixture.get("vectors", [])}
    _require(_strict_equal(
                 frame_vectors.get("lan_2_0_c2_prepared_control_result"),
                 {
                     "name": "lan_2_0_c2_prepared_control_result",
                     "minor": 0,
                     "live_registration_count": 0,
                     "tombstone_count": 0,
                     "reconcile_intent_count": 0,
                     "canonical_json_bytes": 1044,
                     "json_nodes": 35,
                 }),
             "LAN PREPARED_TARGET hello-result frame fixture drifted")
    for message_name, byte_count in (
        ("migration.resume", 1051),
        ("migration.open", 1049),
        ("migration.cutover", 1063),
    ):
        fixture_name = (
            "lan_2_0_self_authenticated_" + message_name.replace(".", "_") +
            "_request"
        )
        _require(_strict_equal(
            frame_vectors.get(fixture_name),
            {
                "name": fixture_name,
                "minor": 0,
                "live_registration_count": 0,
                "tombstone_count": 0,
                "reconcile_intent_count": 0,
                "canonical_json_bytes": byte_count,
                "json_nodes": 26,
            }), f"LAN {message_name} frame fixture drifted")
    _require(lan["limits"]["exact_duplicate_result_cache_entries"] == 64 and
             "exact next sequence" in lan["replay_policy"] and
             "canonical entire envelope" in lan["replay_policy"] and
             "only application forward-gap exceptions" in lan["replay_policy"] and
             "sequence-0 control transactions" in lan["replay_policy"],
             "LAN replay policy must reject out-of-order/gapped messages and cache exact retries")
    _require("typed-binary SHA-256" in lan.get("application_idempotency", "") and
             "never canonical JSON" in lan.get("application_idempotency", ""),
             "LAN application idempotency must use firmware-compatible typed hashes")

    production_text = json.dumps(v2, ensure_ascii=False).lower()
    for forbidden in ("s25", "galaxy", "samsung", "mvp"):
        _require(forbidden not in production_text, f"production v2 registry contains model token {forbidden}")


def _upper(name: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")


def _pascal(name: str) -> str:
    return "".join(part.capitalize() for part in re.split(r"[^A-Za-z0-9]+", name) if part)


def _registry_digest(registry: dict[str, Any]) -> str:
    return _canonical_json_sha256(registry)


def _generated_banner(prefix: str, digest: str) -> list[str]:
    return [
        f"{prefix} Generated from protocol/contract.json by tools/protocol_codegen.py.",
        f"{prefix} Registry SHA-256: {digest}",
        f"{prefix} DO NOT EDIT.",
        "",
    ]


def generate_kotlin(registry: dict[str, Any], digest: str) -> str:
    v1 = registry["v1"]
    v2 = registry["v2"]
    lines = _generated_banner("//", digest)
    lines += [
        "package com.astrix.rangelink.protocol.generated",
        "",
        "object ProtocolContract {",
        f"    const val REGISTRY_SHA256: String = \"{digest}\"",
        f"    const val CONTRACT_REVISION: Int = {registry['contract_revision']}",
        "",
        "    object LegacyV1 {",
        f"        const val VERSION: Int = {v1['protocol_version']}",
        f"        const val SESSION_PACKET_BYTES: Int = {v1['ble']['session']['size_bytes']}",
        f"        const val TELEMETRY_PACKET_BYTES: Int = {v1['ble']['telemetry']['size_bytes']}",
    ]
    for name, value in v1["ble"]["uuids"].items():
        lines.append(f"        const val {_upper(name)}_UUID: String = \"{value}\"")
    lines += ["    }", "", "    object V2 {"]
    lines += [
        f"        const val MAJOR: Int = {v2['version']['major']}",
        f"        const val MINOR: Int = {v2['version']['minor']}",
    ]
    for name, value in v2["ble"]["uuids"].items():
        lines.append(f"        const val {_upper(name)}_UUID: String = \"{value}\"")
    fragment = v2["ble"]["fragment"]
    record = v2["ble"]["record"]
    security = v2["ble"]["security"]
    lines += [
        "",
        "        object Fragment {",
        f"            const val MAGIC: Int = 0x{fragment['magic_hex']}",
        f"            const val HEADER_BYTES: Int = {fragment['header_size_bytes']}",
        f"            const val MAX_RECORD_BYTES: Int = {fragment['max_record_bytes']}",
        f"            const val REASSEMBLY_TIMEOUT_MS: Long = {fragment['reassembly_timeout_ms']}L",
    ]
    for field in fragment["fields"]:
        lines.append(f"            const val OFFSET_{_upper(field['name'])}: Int = {field['offset']}")
    for name, value in fragment["flags"].items():
        lines.append(f"            const val FLAG_{_upper(name)}: Int = 0x{value:02X}")
    lines += ["        }", "", "        object Record {"]
    lines += [
        f"            const val MAGIC: Int = 0x{record['magic_hex']}",
        f"            const val HEADER_BYTES: Int = {record['header_size_bytes']}",
        f"            const val AEAD_TAG_BYTES: Int = {record['aead_tag_bytes']}",
        f"            const val MAX_BODY_BYTES: Int = {record['max_body_bytes']}",
    ]
    for field in record["fields"]:
        lines.append(f"            const val OFFSET_{_upper(field['name'])}: Int = {field['offset']}")
    for name, value in record["flags"].items():
        lines.append(f"            const val FLAG_{_upper(name)}: Int = 0x{value:04X}")
    lines += ["        }", "", "        object Security {"]
    lines += [
        "            const val ECDH_SHARED_SECRET_BYTES: Int = 32",
        f"            const val HKDF_SALT_DOMAIN: String = \"{security['key_schedule']['extract_salt']['domain_ascii']}\"",
    ]
    for name, value in security["key_schedule"]["expand_labels_ascii"].items():
        lines.append(f"            const val HKDF_{_upper(name)}_LABEL: String = \"{value}\"")
    for name, definition in security["transcripts"].items():
        lines.append(f"            const val {_upper(name)}_DOMAIN: String = \"{definition['domain_ascii']}\"")
    lines += ["        }", "", "        object MessageType {"]
    for name, value in v2["ble"]["messages"].items():
        lines.append(f"            const val {_upper(name)}: Int = 0x{value:04X}")
    lines += ["        }", "", "        object BodyKey {"]
    for message_name, schema in v2["ble"]["body_schemas"].items():
        lines.append(f"            object {_pascal(message_name)} {{")
        for field in schema["fields"]:
            lines.append(f"                const val {_upper(field['name'])}: Int = {field['key']}")
        lines.append("            }")
    lines += ["        }", "", "        object RegistrationState {"]
    for name, value in v2["registration"]["states"].items():
        lines.append(f"            const val {_upper(name)}: Int = {value}")
    lines += ["        }", "", "        object ErrorCode {"]
    for name, value in v2["errors"].items():
        lines.append(f"            const val {_upper(name)}: Int = {value}")
    limits = v2["limits"]
    alias = limits["alias"]
    address_lengths = ", ".join(str(value) for value in limits["supported_uwb_address_lengths_bytes"])
    key_lengths = ", ".join(str(value) for value in limits["provisioned_sts_key_lengths_bytes"])
    lines += [
        "        }",
        "",
        "        object Limits {",
        f"            const val REQUEST_ID_BYTES: Int = {limits['request_id_bytes']}",
        f"            const val DEVICE_ID_BYTES: Int = {limits['device_id_bytes']}",
        f"            const val BOARD_ID_BYTES: Int = {limits['board_id_bytes']}",
        f"            const val NONCE_BYTES: Int = {limits['nonce_bytes']}",
        f"            const val FINGERPRINT_SHA256_BYTES: Int = {limits['fingerprint_sha256_bytes']}",
        f"            const val ALIAS_MAX_UNICODE_SCALARS: Int = {alias['max_unicode_scalars']}",
        f"            const val ALIAS_MAX_UTF8_BYTES: Int = {alias['max_utf8_bytes']}",
        f"            val SUPPORTED_UWB_ADDRESS_LENGTHS_BYTES: IntArray = intArrayOf({address_lengths})",
        f"            val PROVISIONED_STS_KEY_LENGTHS_BYTES: IntArray = intArrayOf({key_lengths})",
        "            const val ANDROIDX_UWB_1_0_PROVISIONED_STS_KEY_BYTES: Int = 16",
        "        }",
        "",
        "        object Lan {",
        f"            const val MAJOR: Int = {v2['lan']['version']['major']}",
        f"            const val BASELINE_MINOR: Int = {v2['lan']['version']['baselineMinor']}",
        f"            const val CURRENT_MINOR: Int = {v2['lan']['version']['currentMinor']}",
        f"            const val FRAME_LENGTH_PREFIX_BYTES: Int = {v2['lan']['framing']['length_prefix_bytes']}",
        f"            const val FRAME_LENGTH_PREFIX_ENDIAN: String = \"{v2['lan']['framing']['length_prefix_endian']}\"",
        f"            const val MAX_MESSAGE_BYTES: Int = {v2['lan']['limits']['max_message_bytes']}",
        f"            const val MAX_REGISTRATIONS_PER_SNAPSHOT: Int = {v2['lan']['limits']['max_registrations_per_snapshot']}",
        f"            const val MAX_REGISTRATION_SUBJECTS_PER_SNAPSHOT: Int = {v2['lan']['limits']['max_registration_subjects_per_snapshot']}",
        f"            const val MAX_RECONCILE_INTENTS: Int = {v2['lan']['limits']['max_reconcile_intents']}",
        f"            const val MAX_RECEIPT_WAL_ENTRIES: Int = {v2['lan']['limits']['max_receipt_wal_entries']}",
        f"            const val MAX_ACTIVE_UPGRADE_TRANSITIONS_PER_CREDENTIAL: Int = {v2['lan']['limits']['max_active_upgrade_transitions_per_credential']}",
        f"            const val MAX_SAMPLES_PER_BATCH: Int = {v2['lan']['limits']['max_samples_per_batch']}",
        f"            const val MAX_ERROR_DETAIL_UTF8_BYTES: Int = {v2['lan']['limits']['max_error_detail_utf8_bytes']}",
        f"            const val DEFAULT_EXPIRY_MS: Long = {v2['lan']['limits']['default_expiry_ms']}L",
        f"            const val MAXIMUM_CLOCK_SKEW_MS: Long = {v2['lan']['limits']['maximum_clock_skew_ms']}L",
        f"            const val MAINTENANCE_MAXIMUM_AUTHENTICATED_FORWARD_GAP: Long = {v2['lan']['limits']['maintenance_maximum_authenticated_forward_gap']}L",
        f"            const val EXACT_DUPLICATE_RESULT_CACHE_ENTRIES: Int = {v2['lan']['limits']['exact_duplicate_result_cache_entries']}",
        f"            const val SEQUENCE_DECIMAL_DIGITS: Int = {v2['lan']['limits']['sequence_decimal_digits']}",
        f"            const val JSON_MAX_DEPTH: Int = {v2['lan']['limits']['json_max_depth']}",
        f"            const val JSON_MAX_STRING_BYTES: Int = {v2['lan']['limits']['json_max_string_bytes']}",
        f"            const val JSON_MAX_NODES_MINOR_0: Int = {v2['lan']['limits']['json_max_nodes_by_minor']['0']}",
        f"            const val JSON_MAX_NODES_MINOR_1: Int = {v2['lan']['limits']['json_max_nodes_by_minor']['1']}",
        f"            const val PRODUCTION_INBOUND_REQUEST_BYTES: Int = {v2['lan']['limits']['production_inbound_request_bytes']}",
        f"            const val PRODUCTION_OUTBOUND_MINIMUM_FRAME_BYTES: Int = {v2['lan']['limits']['production_outbound_minimum_frame_bytes']}",
        f"            const val MAX_CANONICAL_HELLO_REQUEST_MINOR_0_BYTES: Int = {v2['lan']['limits']['maximum_canonical_hello_request_bytes_by_minor']['0']}",
        f"            const val MAX_CANONICAL_HELLO_REQUEST_MINOR_1_BYTES: Int = {v2['lan']['limits']['maximum_canonical_hello_request_bytes_by_minor']['1']}",
        f"            const val MAX_CANONICAL_CONTROL_HELLO_RESULT_MINOR_0_BYTES: Int = {v2['lan']['limits']['maximum_canonical_control_hello_result_bytes_by_minor']['0']}",
        f"            const val MAX_CANONICAL_CONTROL_HELLO_RESULT_MINOR_1_BYTES: Int = {v2['lan']['limits']['maximum_canonical_control_hello_result_bytes_by_minor']['1']}",
        f"            const val MAX_CANONICAL_AUTHENTICATED_MIGRATION_RESUME_BYTES: Int = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.resume']}",
        f"            const val MAX_CANONICAL_AUTHENTICATED_MIGRATION_OPEN_BYTES: Int = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.open']}",
        f"            const val MAX_CANONICAL_AUTHENTICATED_MIGRATION_CUTOVER_BYTES: Int = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.cutover']}",
        f"            const val MAX_CANONICAL_SNAPSHOT_MINOR_0_BYTES: Int = {v2['lan']['limits']['maximum_canonical_snapshot_bytes_by_minor']['0']}",
        f"            const val MAX_CANONICAL_SNAPSHOT_MINOR_1_BYTES: Int = {v2['lan']['limits']['maximum_canonical_snapshot_bytes_by_minor']['1']}",
        f"            const val MAX_SNAPSHOT_JSON_NODES_MINOR_0: Int = {v2['lan']['limits']['maximum_snapshot_json_nodes_by_minor']['0']}",
        f"            const val MAX_SNAPSHOT_JSON_NODES_MINOR_1: Int = {v2['lan']['limits']['maximum_snapshot_json_nodes_by_minor']['1']}",
        f"            const val PAIRING_TOKEN_BYTES: Int = {v2['lan']['application_authentication']['pairing_token_bytes']}",
        f"            const val CONTROLLER_CHALLENGE_ACTIVATION_MINOR: Int = {v2['lan']['staged_controller_challenge_proof']['activation_minor']}",
        f"            const val CONTROLLER_CHALLENGE_MODE: Int = {v2['lan']['staged_controller_challenge_proof']['challenge_proof']['mode']}",
        f"            const val CONTROLLER_PROOF_KEY_DOMAIN: String = \"{v2['lan']['staged_controller_challenge_proof']['proof_key']['domain_ascii']}\"",
        f"            const val CONTROLLER_REQUEST_TRANSCRIPT_DOMAIN: String = \"{v2['lan']['staged_controller_challenge_proof']['request_transcript']['domain_ascii']}\"",
        f"            const val CONTROLLER_PROOF_MARKER: String = \"{v2['lan']['staged_controller_challenge_proof']['request_transcript']['controller_proof_marker_ascii']}\"",
        f"            const val CONTROLLER_CHALLENGE_PROOF_DOMAIN: String = \"{v2['lan']['staged_controller_challenge_proof']['challenge_proof']['domain_ascii']}\"",
        f"            const val CONTROLLER_ROTATION_HASH_DOMAIN: String = \"{v2['lan']['staged_controller_challenge_proof']['rotation_hash']['domain_ascii']}\"",
        f"            const val CONTROLLER_ROTATED_PROOF_KEY_DOMAIN: String = \"{v2['lan']['staged_controller_challenge_proof']['rotated_proof_key']['domain_ascii']}\"",
        f"            const val OWNER_RECOVERY_PROOF_DOMAIN: String = \"{v2['lan']['owner_recovery_policy']['proof_domain_ascii']}\"",
        f"            const val OWNER_RECOVERY_WINDOW_MS: Long = {v2['lan']['owner_recovery_policy']['physical_window_ms']}L",
        f"            const val OWNER_RECOVERY_MAXIMUM_FAILURES: Int = {v2['lan']['owner_recovery_policy']['maximum_failed_attempts']}",
        f"            const val TLS_IDENTITY_ROTATION_MANIFEST_DOMAIN: String = \"{v2['lan']['tls_identity_rotation_policy']['manifest_domain_ascii']}\"",
        f"            const val TLS_IDENTITY_ROTATION_KEY_WRAP_DOMAIN: String = \"{v2['lan']['tls_identity_rotation_policy']['key_wrap_domain_ascii']}\"",
        f"            const val TLS_IDENTITY_ROTATION_MAXIMUM_PROBE_WINDOW_MS: Long = {v2['lan']['tls_identity_rotation_policy']['maximum_probe_window_ms']}L",
        f"            const val TLS_IDENTITY_ROTATION_OLD_IDENTITY_GRACE_MS: Long = {v2['lan']['tls_identity_rotation_policy']['old_identity_grace_ms']}L",
        f"            const val PAIRING_CLAIM_WINDOW_MS: Long = {v2['lan']['pairing_claim_policy']['claim_window_ms']}L",
        f"            const val PAIRING_CLAIM_MAX_FAILED_ATTEMPTS: Int = {v2['lan']['pairing_claim_policy']['maximum_failed_attempts_per_window']}",
        f"            const val THRESHOLD_MIN_MM: Int = {v2['lan']['payload_schemas']['threshold.set']['thresholdMm']['minimum']}",
        f"            const val THRESHOLD_MAX_MM: Int = {v2['lan']['payload_schemas']['threshold.set']['thresholdMm']['maximum']}",
        f"            const val DECISION_OPERATION_HASH_DOMAIN: String = \"{v2['lan']['operation_hashes']['decision']['domain_ascii']}\"",
        f"            const val THRESHOLD_OPERATION_HASH_DOMAIN: String = \"{v2['lan']['operation_hashes']['threshold']['domain_ascii']}\"",
        f"            const val UPGRADE_TRANSITION_HASH_DOMAIN: String = \"{v2['lan']['operation_hashes']['upgrade_transition']['domain_ascii']}\"",
        f"            const val MIGRATION_RESUME_AUTH_HASH_DOMAIN: String = \"{v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.resume']['domain_ascii']}\"",
        f"            const val MIGRATION_OPEN_AUTH_HASH_DOMAIN: String = \"{v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.open']['domain_ascii']}\"",
        f"            const val MIGRATION_CUTOVER_AUTH_HASH_DOMAIN: String = \"{v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.cutover']['domain_ascii']}\"",
        "            const val CONTROL_SEQUENCE: Long = 0L",
        f"            const val DECISION_ACTION_APPROVE: Int = {v2['lan']['operation_hashes']['decision']['action_codes']['approve']}",
        f"            const val DECISION_ACTION_REJECT: Int = {v2['lan']['operation_hashes']['decision']['action_codes']['reject']}",
        f"            const val DECISION_ACTION_REVOKE: Int = {v2['lan']['operation_hashes']['decision']['action_codes']['revoke']}",
        f"            const val DECISION_ACTION_DELETE: Int = {v2['lan']['operation_hashes']['decision']['action_codes']['delete']}",
        "            val NEGOTIATION_TRANSITION_STATES: List<String> = listOf(",
    ]
    for value in v2["lan"]["version_negotiation"]["transition_states"]:
        lines.append(f"                \"{value}\",")
    lines += [
        "            )",
        "            val RECEIPT_DISPOSITIONS: Set<String> = setOf(",
    ]
    for value in v2["lan"]["receipt_reconciliation"]["dispositions"]:
        lines.append(f"                \"{value}\",")
    lines += [
        "            )",
        "            val RECEIPT_WAL_STAGES: List<String> = listOf(",
    ]
    for value in v2["lan"]["receipt_reconciliation"]["wal_stages"]:
        lines.append(f"                \"{value}\",")
    lines += [
        "            )",
        "            val MAINTENANCE_MESSAGE_TYPES: Set<String> = setOf(",
    ]
    for value in v2["lan"]["protocol_planes"]["maintenance_migration"]["message_types"]:
        lines.append(f"                \"{value}\",")
    lines += [
        "            )",
        "            val MESSAGE_TYPES: Set<String> = setOf(",
    ]
    for value in v2["lan"]["message_types"]:
        lines.append(f"                \"{value}\",")
    lines += [
        "            )",
        "            val REQUIRED_ENVELOPE_FIELDS: Set<String> = setOf(",
    ]
    for value in v2["lan"]["envelope"]["required_fields"]:
        lines.append(f"                \"{value}\",")
    static_config = registry["fira_configurations"]["unicast_deferred_ds_twr_static_sts"]
    production_config = registry["fira_configurations"]["unicast_deferred_ds_twr_provisioned_sts"]
    lines += [
        "            )",
        "        }",
        "",
        "        object Fira {",
        "            const val LEGACY_CONFIG_NAME: String = \"unicast_deferred_ds_twr_static_sts\"",
        f"            const val LEGACY_ANDROIDX_CONFIG_ID: Int = {static_config['androidx_config_id']}",
        "            const val PRODUCTION_CONFIG_NAME: String = \"unicast_deferred_ds_twr_provisioned_sts\"",
        f"            const val PRODUCTION_ANDROIDX_CONFIG_ID: Int = {production_config['androidx_config_id']}",
        "            const val LEGACY_PROFILE: String = \"legacy_static_sts_deferred_ds_twr_6slot_v1\"",
        "            const val PRODUCTION_PROFILE: String = \"production_provisioned_sts_deferred_ds_twr_6slot_v1\"",
        "        }",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


def generate_kotlin_production_v2(registry: dict[str, Any], digest: str) -> str:
    """Generate the Android production source without any legacy-v1 constants."""
    v2 = registry["v2"]
    fragment = v2["ble"]["fragment"]
    record = v2["ble"]["record"]
    security = v2["ble"]["security"]
    limits = v2["limits"]
    alias = limits["alias"]
    address_lengths = ", ".join(str(value) for value in limits["supported_uwb_address_lengths_bytes"])
    key_lengths = ", ".join(str(value) for value in limits["provisioned_sts_key_lengths_bytes"])
    production_config = registry["fira_configurations"]["unicast_deferred_ds_twr_provisioned_sts"]

    lines = _generated_banner("//", digest)
    lines += [
        "package com.astrix.rangelink.protocol.generated",
        "",
        "object ProductionProtocolV2 {",
        f"    const val REGISTRY_SHA256: String = \"{digest}\"",
        f"    const val CONTRACT_REVISION: Int = {registry['contract_revision']}",
        f"    const val MAJOR: Int = {v2['version']['major']}",
        f"    const val MINOR: Int = {v2['version']['minor']}",
    ]
    for name, value in v2["ble"]["uuids"].items():
        lines.append(f"    const val {_upper(name)}_UUID: String = \"{value}\"")
    renewal = v2["ble"]["channel_renewal"]
    lines += ["", "    object ChannelRenewal {"]
    for name in ("version", "channel_lifetime_ms", "renew_ahead_ms",
                 "transaction_lifetime_ms", "inner_record_max_bytes"):
        lines.append(f"        const val {_upper(name)}: Long = {renewal[name]}L")
    for name in ("context", "client_signature", "server_signature", "transcript", "binding"):
        lines.append(f"        const val {_upper(name)}_DOMAIN: String = \"{renewal[name + '_domain_ascii']}\"")
    lines += ["    }", "", "    object Fragment {"]
    lines += [
        f"        const val MAGIC: Int = 0x{fragment['magic_hex']}",
        f"        const val HEADER_BYTES: Int = {fragment['header_size_bytes']}",
        f"        const val MAX_RECORD_BYTES: Int = {fragment['max_record_bytes']}",
        f"        const val REASSEMBLY_TIMEOUT_MS: Long = {fragment['reassembly_timeout_ms']}L",
    ]
    for field in fragment["fields"]:
        lines.append(f"        const val OFFSET_{_upper(field['name'])}: Int = {field['offset']}")
    for name, value in fragment["flags"].items():
        lines.append(f"        const val FLAG_{_upper(name)}: Int = 0x{value:02X}")
    lines += ["    }", "", "    object Record {"]
    lines += [
        f"        const val MAGIC: Int = 0x{record['magic_hex']}",
        f"        const val HEADER_BYTES: Int = {record['header_size_bytes']}",
        f"        const val AEAD_TAG_BYTES: Int = {record['aead_tag_bytes']}",
        f"        const val MAX_BODY_BYTES: Int = {record['max_body_bytes']}",
    ]
    for field in record["fields"]:
        lines.append(f"        const val OFFSET_{_upper(field['name'])}: Int = {field['offset']}")
    for name, value in record["flags"].items():
        lines.append(f"        const val FLAG_{_upper(name)}: Int = 0x{value:04X}")
    lines += ["    }", "", "    object Security {"]
    lines += [
        "        const val ECDH_SHARED_SECRET_BYTES: Int = 32",
        f"        const val HKDF_SALT_DOMAIN: String = \"{security['key_schedule']['extract_salt']['domain_ascii']}\"",
    ]
    for name, value in security["key_schedule"]["expand_labels_ascii"].items():
        lines.append(f"        const val HKDF_{_upper(name)}_LABEL: String = \"{value}\"")
    for name, definition in security["transcripts"].items():
        lines.append(f"        const val {_upper(name)}_DOMAIN: String = \"{definition['domain_ascii']}\"")
    lines += ["    }", "", "    object MessageType {"]
    for name, value in v2["ble"]["messages"].items():
        lines.append(f"        const val {_upper(name)}: Int = 0x{value:04X}")
    lines += ["    }", "", "    object BodyKey {"]
    for message_name, schema in v2["ble"]["body_schemas"].items():
        lines.append(f"        object {_pascal(message_name)} {{")
        for field in schema["fields"]:
            lines.append(f"            const val {_upper(field['name'])}: Int = {field['key']}")
        lines.append("        }")
    lines += ["    }", "", "    object RegistrationState {"]
    for name, value in v2["registration"]["states"].items():
        lines.append(f"        const val {_upper(name)}: Int = {value}")
    lines += ["    }", "", "    object ErrorCode {"]
    for name, value in v2["errors"].items():
        lines.append(f"        const val {_upper(name)}: Int = {value}")
    lines += [
        "    }",
        "",
        "    object Limits {",
        f"        const val REQUEST_ID_BYTES: Int = {limits['request_id_bytes']}",
        f"        const val DEVICE_ID_BYTES: Int = {limits['device_id_bytes']}",
        f"        const val BOARD_ID_BYTES: Int = {limits['board_id_bytes']}",
        f"        const val NONCE_BYTES: Int = {limits['nonce_bytes']}",
        f"        const val FINGERPRINT_SHA256_BYTES: Int = {limits['fingerprint_sha256_bytes']}",
        f"        const val ALIAS_MAX_UNICODE_SCALARS: Int = {alias['max_unicode_scalars']}",
        f"        const val ALIAS_MAX_UTF8_BYTES: Int = {alias['max_utf8_bytes']}",
        f"        val SUPPORTED_UWB_ADDRESS_LENGTHS_BYTES: IntArray = intArrayOf({address_lengths})",
        f"        val PROVISIONED_STS_KEY_LENGTHS_BYTES: IntArray = intArrayOf({key_lengths})",
        "        const val ANDROIDX_UWB_1_0_PROVISIONED_STS_KEY_BYTES: Int = 16",
        "    }",
        "",
        "    object Lan {",
        f"        const val MAJOR: Int = {v2['lan']['version']['major']}",
        f"        const val BASELINE_MINOR: Int = {v2['lan']['version']['baselineMinor']}",
        f"        const val CURRENT_MINOR: Int = {v2['lan']['version']['currentMinor']}",
        f"        const val FRAME_LENGTH_PREFIX_BYTES: Int = {v2['lan']['framing']['length_prefix_bytes']}",
        f"        const val FRAME_LENGTH_PREFIX_ENDIAN: String = \"{v2['lan']['framing']['length_prefix_endian']}\"",
        f"        const val MAX_MESSAGE_BYTES: Int = {v2['lan']['limits']['max_message_bytes']}",
        f"        const val MAX_REGISTRATIONS_PER_SNAPSHOT: Int = {v2['lan']['limits']['max_registrations_per_snapshot']}",
        f"        const val MAX_REGISTRATION_SUBJECTS_PER_SNAPSHOT: Int = {v2['lan']['limits']['max_registration_subjects_per_snapshot']}",
        f"        const val MAX_RECONCILE_INTENTS: Int = {v2['lan']['limits']['max_reconcile_intents']}",
        f"        const val MAX_RECEIPT_WAL_ENTRIES: Int = {v2['lan']['limits']['max_receipt_wal_entries']}",
        f"        const val MAX_ACTIVE_UPGRADE_TRANSITIONS_PER_CREDENTIAL: Int = {v2['lan']['limits']['max_active_upgrade_transitions_per_credential']}",
        f"        const val MAX_SAMPLES_PER_BATCH: Int = {v2['lan']['limits']['max_samples_per_batch']}",
        f"        const val MAX_ERROR_DETAIL_UTF8_BYTES: Int = {v2['lan']['limits']['max_error_detail_utf8_bytes']}",
        f"        const val DEFAULT_EXPIRY_MS: Long = {v2['lan']['limits']['default_expiry_ms']}L",
        f"        const val MAXIMUM_CLOCK_SKEW_MS: Long = {v2['lan']['limits']['maximum_clock_skew_ms']}L",
        f"        const val MAINTENANCE_MAXIMUM_AUTHENTICATED_FORWARD_GAP: Long = {v2['lan']['limits']['maintenance_maximum_authenticated_forward_gap']}L",
        f"        const val EXACT_DUPLICATE_RESULT_CACHE_ENTRIES: Int = {v2['lan']['limits']['exact_duplicate_result_cache_entries']}",
        f"        const val SEQUENCE_DECIMAL_DIGITS: Int = {v2['lan']['limits']['sequence_decimal_digits']}",
        f"        const val JSON_MAX_DEPTH: Int = {v2['lan']['limits']['json_max_depth']}",
        f"        const val JSON_MAX_STRING_BYTES: Int = {v2['lan']['limits']['json_max_string_bytes']}",
        f"        const val JSON_MAX_NODES_MINOR_0: Int = {v2['lan']['limits']['json_max_nodes_by_minor']['0']}",
        f"        const val JSON_MAX_NODES_MINOR_1: Int = {v2['lan']['limits']['json_max_nodes_by_minor']['1']}",
        f"        const val PRODUCTION_INBOUND_REQUEST_BYTES: Int = {v2['lan']['limits']['production_inbound_request_bytes']}",
        f"        const val PRODUCTION_OUTBOUND_MINIMUM_FRAME_BYTES: Int = {v2['lan']['limits']['production_outbound_minimum_frame_bytes']}",
        f"        const val MAX_CANONICAL_HELLO_REQUEST_MINOR_0_BYTES: Int = {v2['lan']['limits']['maximum_canonical_hello_request_bytes_by_minor']['0']}",
        f"        const val MAX_CANONICAL_HELLO_REQUEST_MINOR_1_BYTES: Int = {v2['lan']['limits']['maximum_canonical_hello_request_bytes_by_minor']['1']}",
        f"        const val MAX_CANONICAL_CONTROL_HELLO_RESULT_MINOR_0_BYTES: Int = {v2['lan']['limits']['maximum_canonical_control_hello_result_bytes_by_minor']['0']}",
        f"        const val MAX_CANONICAL_CONTROL_HELLO_RESULT_MINOR_1_BYTES: Int = {v2['lan']['limits']['maximum_canonical_control_hello_result_bytes_by_minor']['1']}",
        f"        const val MAX_CANONICAL_AUTHENTICATED_MIGRATION_RESUME_BYTES: Int = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.resume']}",
        f"        const val MAX_CANONICAL_AUTHENTICATED_MIGRATION_OPEN_BYTES: Int = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.open']}",
        f"        const val MAX_CANONICAL_AUTHENTICATED_MIGRATION_CUTOVER_BYTES: Int = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.cutover']}",
        f"        const val MAX_CANONICAL_SNAPSHOT_MINOR_0_BYTES: Int = {v2['lan']['limits']['maximum_canonical_snapshot_bytes_by_minor']['0']}",
        f"        const val MAX_CANONICAL_SNAPSHOT_MINOR_1_BYTES: Int = {v2['lan']['limits']['maximum_canonical_snapshot_bytes_by_minor']['1']}",
        f"        const val MAX_SNAPSHOT_JSON_NODES_MINOR_0: Int = {v2['lan']['limits']['maximum_snapshot_json_nodes_by_minor']['0']}",
        f"        const val MAX_SNAPSHOT_JSON_NODES_MINOR_1: Int = {v2['lan']['limits']['maximum_snapshot_json_nodes_by_minor']['1']}",
        f"        const val PAIRING_TOKEN_BYTES: Int = {v2['lan']['application_authentication']['pairing_token_bytes']}",
        f"        const val CONTROLLER_CHALLENGE_ACTIVATION_MINOR: Int = {v2['lan']['staged_controller_challenge_proof']['activation_minor']}",
        f"        const val CONTROLLER_CHALLENGE_MODE: Int = {v2['lan']['staged_controller_challenge_proof']['challenge_proof']['mode']}",
        f"        const val CONTROLLER_PROOF_KEY_DOMAIN: String = \"{v2['lan']['staged_controller_challenge_proof']['proof_key']['domain_ascii']}\"",
        f"        const val CONTROLLER_REQUEST_TRANSCRIPT_DOMAIN: String = \"{v2['lan']['staged_controller_challenge_proof']['request_transcript']['domain_ascii']}\"",
        f"        const val CONTROLLER_PROOF_MARKER: String = \"{v2['lan']['staged_controller_challenge_proof']['request_transcript']['controller_proof_marker_ascii']}\"",
        f"        const val CONTROLLER_CHALLENGE_PROOF_DOMAIN: String = \"{v2['lan']['staged_controller_challenge_proof']['challenge_proof']['domain_ascii']}\"",
        f"        const val CONTROLLER_ROTATION_HASH_DOMAIN: String = \"{v2['lan']['staged_controller_challenge_proof']['rotation_hash']['domain_ascii']}\"",
        f"        const val CONTROLLER_ROTATED_PROOF_KEY_DOMAIN: String = \"{v2['lan']['staged_controller_challenge_proof']['rotated_proof_key']['domain_ascii']}\"",
        f"        const val OWNER_RECOVERY_PROOF_DOMAIN: String = \"{v2['lan']['owner_recovery_policy']['proof_domain_ascii']}\"",
        f"        const val OWNER_RECOVERY_WINDOW_MS: Long = {v2['lan']['owner_recovery_policy']['physical_window_ms']}L",
        f"        const val OWNER_RECOVERY_MAXIMUM_FAILURES: Int = {v2['lan']['owner_recovery_policy']['maximum_failed_attempts']}",
        f"        const val TLS_IDENTITY_ROTATION_MANIFEST_DOMAIN: String = \"{v2['lan']['tls_identity_rotation_policy']['manifest_domain_ascii']}\"",
        f"        const val TLS_IDENTITY_ROTATION_KEY_WRAP_DOMAIN: String = \"{v2['lan']['tls_identity_rotation_policy']['key_wrap_domain_ascii']}\"",
        f"        const val TLS_IDENTITY_ROTATION_MAXIMUM_PROBE_WINDOW_MS: Long = {v2['lan']['tls_identity_rotation_policy']['maximum_probe_window_ms']}L",
        f"        const val TLS_IDENTITY_ROTATION_OLD_IDENTITY_GRACE_MS: Long = {v2['lan']['tls_identity_rotation_policy']['old_identity_grace_ms']}L",
        f"        const val PAIRING_CLAIM_WINDOW_MS: Long = {v2['lan']['pairing_claim_policy']['claim_window_ms']}L",
        f"        const val PAIRING_CLAIM_MAX_FAILED_ATTEMPTS: Int = {v2['lan']['pairing_claim_policy']['maximum_failed_attempts_per_window']}",
        f"        const val THRESHOLD_MIN_MM: Int = {v2['lan']['payload_schemas']['threshold.set']['thresholdMm']['minimum']}",
        f"        const val THRESHOLD_MAX_MM: Int = {v2['lan']['payload_schemas']['threshold.set']['thresholdMm']['maximum']}",
        f"        const val DECISION_OPERATION_HASH_DOMAIN: String = \"{v2['lan']['operation_hashes']['decision']['domain_ascii']}\"",
        f"        const val THRESHOLD_OPERATION_HASH_DOMAIN: String = \"{v2['lan']['operation_hashes']['threshold']['domain_ascii']}\"",
        f"        const val UPGRADE_TRANSITION_HASH_DOMAIN: String = \"{v2['lan']['operation_hashes']['upgrade_transition']['domain_ascii']}\"",
        f"        const val MIGRATION_RESUME_AUTH_HASH_DOMAIN: String = \"{v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.resume']['domain_ascii']}\"",
        f"        const val MIGRATION_OPEN_AUTH_HASH_DOMAIN: String = \"{v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.open']['domain_ascii']}\"",
        f"        const val MIGRATION_CUTOVER_AUTH_HASH_DOMAIN: String = \"{v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.cutover']['domain_ascii']}\"",
        "        const val CONTROL_SEQUENCE: Long = 0L",
        f"        const val DECISION_ACTION_APPROVE: Int = {v2['lan']['operation_hashes']['decision']['action_codes']['approve']}",
        f"        const val DECISION_ACTION_REJECT: Int = {v2['lan']['operation_hashes']['decision']['action_codes']['reject']}",
        f"        const val DECISION_ACTION_REVOKE: Int = {v2['lan']['operation_hashes']['decision']['action_codes']['revoke']}",
        f"        const val DECISION_ACTION_DELETE: Int = {v2['lan']['operation_hashes']['decision']['action_codes']['delete']}",
        "        val NEGOTIATION_TRANSITION_STATES: List<String> = listOf(",
    ]
    for value in v2["lan"]["version_negotiation"]["transition_states"]:
        lines.append(f"            \"{value}\",")
    lines += [
        "        )",
        "        val RECEIPT_DISPOSITIONS: Set<String> = setOf(",
    ]
    for value in v2["lan"]["receipt_reconciliation"]["dispositions"]:
        lines.append(f"            \"{value}\",")
    lines += [
        "        )",
        "        val RECEIPT_WAL_STAGES: List<String> = listOf(",
    ]
    for value in v2["lan"]["receipt_reconciliation"]["wal_stages"]:
        lines.append(f"            \"{value}\",")
    lines += [
        "        )",
        "        val MAINTENANCE_MESSAGE_TYPES: Set<String> = setOf(",
    ]
    for value in v2["lan"]["protocol_planes"]["maintenance_migration"]["message_types"]:
        lines.append(f"            \"{value}\",")
    lines += [
        "        )",
        "        val MESSAGE_TYPES: Set<String> = setOf(",
    ]
    for value in v2["lan"]["message_types"]:
        lines.append(f"            \"{value}\",")
    lines += ["        )", "        val REQUIRED_ENVELOPE_FIELDS: Set<String> = setOf("]
    for value in v2["lan"]["envelope"]["required_fields"]:
        lines.append(f"            \"{value}\",")
    lines += [
        "        )",
        "    }",
        "",
        "    object Fira {",
        "        const val CONFIG_NAME: String = \"unicast_deferred_ds_twr_provisioned_sts\"",
        f"        const val ANDROIDX_CONFIG_ID: Int = {production_config['androidx_config_id']}",
        "        const val PROFILE: String = \"production_provisioned_sts_deferred_ds_twr_6slot_v1\"",
        "    }",
        "}",
        "",
    ]
    result = "\n".join(lines)
    forbidden_values = list(registry["v1"]["ble"]["uuids"].values())
    forbidden_values += ["LegacyV1", "legacy_static_sts", "unicast_deferred_ds_twr_static_sts"]
    if any(value.lower() in result.lower() for value in forbidden_values):
        raise RegistryError("production Kotlin v2 output contains a legacy contract value")
    return result


def generate_cpp(registry: dict[str, Any], digest: str) -> str:
    v1 = registry["v1"]
    v2 = registry["v2"]
    fragment = v2["ble"]["fragment"]
    record = v2["ble"]["record"]
    security = v2["ble"]["security"]
    limits = v2["limits"]
    lines = _generated_banner("//", digest)
    lines += [
        "#pragma once",
        "",
        "#include <array>",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace rangelink {",
        "namespace protocol {",
        f"constexpr char kRegistrySha256[] = \"{digest}\";",
        f"constexpr std::uint8_t kLegacyV1Version = {v1['protocol_version']};",
        f"constexpr std::size_t kLegacyV1SessionPacketBytes = {v1['ble']['session']['size_bytes']};",
        f"constexpr std::size_t kLegacyV1TelemetryPacketBytes = {v1['ble']['telemetry']['size_bytes']};",
        f"constexpr std::uint8_t kV2Major = {v2['version']['major']};",
        f"constexpr std::uint8_t kV2Minor = {v2['version']['minor']};",
        f"constexpr std::uint8_t kBleRenewalVersion = {v2['ble']['channel_renewal']['version']};",
        f"constexpr std::uint64_t kBleChannelLifetimeMs = {v2['ble']['channel_renewal']['channel_lifetime_ms']}ULL;",
        f"constexpr std::uint64_t kBleRenewAheadMs = {v2['ble']['channel_renewal']['renew_ahead_ms']}ULL;",
        f"constexpr std::uint64_t kBleRenewalTransactionLifetimeMs = {v2['ble']['channel_renewal']['transaction_lifetime_ms']}ULL;",
        f"constexpr std::size_t kBleRenewalInnerRecordMaxBytes = {v2['ble']['channel_renewal']['inner_record_max_bytes']};",
        f"constexpr char kBleRenewalContextDomain[] = \"{v2['ble']['channel_renewal']['context_domain_ascii']}\";",
        f"constexpr char kBleRenewalClientSignatureDomain[] = \"{v2['ble']['channel_renewal']['client_signature_domain_ascii']}\";",
        f"constexpr char kBleRenewalServerSignatureDomain[] = \"{v2['ble']['channel_renewal']['server_signature_domain_ascii']}\";",
        f"constexpr char kBleRenewalTranscriptDomain[] = \"{v2['ble']['channel_renewal']['transcript_domain_ascii']}\";",
        f"constexpr char kBleRenewalBindingDomain[] = \"{v2['ble']['channel_renewal']['binding_domain_ascii']}\";",
    ]
    for name, value in v2["ble"]["uuids"].items():
        camel = "".join(part.capitalize() for part in name.split("_"))
        lines.append(f"constexpr char kV2{camel}Uuid[] = \"{value}\";")
    lines += [
        f"constexpr std::uint16_t kWireMagic = 0x{fragment['magic_hex']};",
        f"constexpr std::size_t kFragmentHeaderBytes = {fragment['header_size_bytes']};",
        f"constexpr std::size_t kRecordHeaderBytes = {record['header_size_bytes']};",
        f"constexpr std::size_t kAeadTagBytes = {record['aead_tag_bytes']};",
        f"constexpr std::size_t kMaxRecordBytes = {fragment['max_record_bytes']};",
        f"constexpr std::size_t kMaxBodyBytes = {record['max_body_bytes']};",
        f"constexpr std::uint16_t kMinimumAttMtu = {fragment['minimum_att_mtu']};",
        f"constexpr std::uint32_t kReassemblyTimeoutMs = {fragment['reassembly_timeout_ms']};",
        "constexpr std::size_t kEcdhSharedSecretBytes = 32;",
        f"constexpr char kHkdfSaltDomain[] = \"{security['key_schedule']['extract_salt']['domain_ascii']}\";",
        "",
        "enum class FragmentFlag : std::uint8_t {",
    ]
    for name, value in fragment["flags"].items():
        lines.append(f"    {_upper(name).title().replace('_', '')} = 0x{value:02X},")
    lines += ["};", "", "enum class RecordFlag : std::uint16_t {"]
    for name, value in record["flags"].items():
        lines.append(f"    {_upper(name).title().replace('_', '')} = 0x{value:04X},")
    lines += ["};", "", "enum class MessageType : std::uint16_t {"]
    for name, value in v2["ble"]["messages"].items():
        lines.append(f"    {_upper(name).title().replace('_', '')} = 0x{value:04X},")
    lines += ["};", "", "namespace body_key {"]
    for message_name, schema in v2["ble"]["body_schemas"].items():
        lines.append(f"namespace {message_name} {{")
        for field in schema["fields"]:
            lines.append(f"constexpr std::uint8_t k{_pascal(field['name'])} = {field['key']};")
        lines.append(f"}}  // namespace {message_name}")
    lines += ["}  // namespace body_key", "", "enum class RegistrationState : std::uint8_t {"]
    for name, value in v2["registration"]["states"].items():
        lines.append(f"    {_upper(name).title().replace('_', '')} = {value},")
    lines += ["};", "", "enum class ErrorCode : std::uint16_t {"]
    for name, value in v2["errors"].items():
        lines.append(f"    {_upper(name).title().replace('_', '')} = {value},")
    lines += ["};", ""]
    for name, value in security["key_schedule"]["expand_labels_ascii"].items():
        lines.append(f"constexpr char kHkdf{_pascal(name)}Label[] = \"{value}\";")
    for name, definition in security["transcripts"].items():
        lines.append(f"constexpr char k{_pascal(name)}Domain[] = \"{definition['domain_ascii']}\";")
    addresses = ", ".join(str(value) for value in limits["supported_uwb_address_lengths_bytes"])
    keys = ", ".join(str(value) for value in limits["provisioned_sts_key_lengths_bytes"])
    lines += [
        f"constexpr std::array<std::uint8_t, 2> kSupportedUwbAddressLengths = {{{{{addresses}}}}};",
        f"constexpr std::array<std::uint8_t, 2> kProvisionedStsKeyLengths = {{{{{keys}}}}};",
        "constexpr std::size_t kAndroidxUwb10ProvisionedStsKeyBytes = 16;",
        f"constexpr std::size_t kAliasMaxUnicodeScalars = {limits['alias']['max_unicode_scalars']};",
        f"constexpr std::size_t kAliasMaxUtf8Bytes = {limits['alias']['max_utf8_bytes']};",
        f"constexpr std::uint8_t kLanMajor = {v2['lan']['version']['major']};",
        f"constexpr std::uint8_t kLanBaselineMinor = {v2['lan']['version']['baselineMinor']};",
        f"constexpr std::uint8_t kLanCurrentMinor = {v2['lan']['version']['currentMinor']};",
        f"constexpr std::size_t kLanFrameLengthPrefixBytes = {v2['lan']['framing']['length_prefix_bytes']};",
        f"constexpr std::size_t kLanMaxMessageBytes = {v2['lan']['limits']['max_message_bytes']};",
        f"constexpr std::size_t kLanMaxRegistrationsPerSnapshot = {v2['lan']['limits']['max_registrations_per_snapshot']};",
        f"constexpr std::size_t kLanMaxRegistrationSubjectsPerSnapshot = {v2['lan']['limits']['max_registration_subjects_per_snapshot']};",
        f"constexpr std::size_t kLanMaxReconcileIntents = {v2['lan']['limits']['max_reconcile_intents']};",
        f"constexpr std::size_t kLanMaxReceiptWalEntries = {v2['lan']['limits']['max_receipt_wal_entries']};",
        f"constexpr std::size_t kLanMaxActiveUpgradeTransitionsPerCredential = {v2['lan']['limits']['max_active_upgrade_transitions_per_credential']};",
        f"constexpr std::size_t kLanMaxSamplesPerBatch = {v2['lan']['limits']['max_samples_per_batch']};",
        f"constexpr std::size_t kLanMaxErrorDetailUtf8Bytes = {v2['lan']['limits']['max_error_detail_utf8_bytes']};",
        f"constexpr std::uint32_t kLanDefaultExpiryMs = {v2['lan']['limits']['default_expiry_ms']};",
        f"constexpr std::uint32_t kLanMaximumClockSkewMs = {v2['lan']['limits']['maximum_clock_skew_ms']};",
        f"constexpr std::uint64_t kLanMaintenanceMaximumAuthenticatedForwardGap = {v2['lan']['limits']['maintenance_maximum_authenticated_forward_gap']};",
        f"constexpr std::size_t kLanExactDuplicateResultCacheEntries = {v2['lan']['limits']['exact_duplicate_result_cache_entries']};",
        f"constexpr std::size_t kLanSequenceDecimalDigits = {v2['lan']['limits']['sequence_decimal_digits']};",
        f"constexpr std::size_t kLanJsonMaxDepth = {v2['lan']['limits']['json_max_depth']};",
        f"constexpr std::size_t kLanJsonMaxStringBytes = {v2['lan']['limits']['json_max_string_bytes']};",
        f"constexpr std::size_t kLanJsonMaxNodesMinor0 = {v2['lan']['limits']['json_max_nodes_by_minor']['0']};",
        f"constexpr std::size_t kLanJsonMaxNodesMinor1 = {v2['lan']['limits']['json_max_nodes_by_minor']['1']};",
        f"constexpr std::size_t kLanProductionInboundRequestBytes = {v2['lan']['limits']['production_inbound_request_bytes']};",
        f"constexpr std::size_t kLanProductionOutboundMinimumFrameBytes = {v2['lan']['limits']['production_outbound_minimum_frame_bytes']};",
        f"constexpr std::size_t kLanMaxCanonicalHelloRequestMinor0Bytes = {v2['lan']['limits']['maximum_canonical_hello_request_bytes_by_minor']['0']};",
        f"constexpr std::size_t kLanMaxCanonicalHelloRequestMinor1Bytes = {v2['lan']['limits']['maximum_canonical_hello_request_bytes_by_minor']['1']};",
        f"constexpr std::size_t kLanMaxCanonicalControlHelloResultMinor0Bytes = {v2['lan']['limits']['maximum_canonical_control_hello_result_bytes_by_minor']['0']};",
        f"constexpr std::size_t kLanMaxCanonicalControlHelloResultMinor1Bytes = {v2['lan']['limits']['maximum_canonical_control_hello_result_bytes_by_minor']['1']};",
        f"constexpr std::size_t kLanMaxCanonicalAuthenticatedMigrationResumeBytes = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.resume']};",
        f"constexpr std::size_t kLanMaxCanonicalAuthenticatedMigrationOpenBytes = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.open']};",
        f"constexpr std::size_t kLanMaxCanonicalAuthenticatedMigrationCutoverBytes = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.cutover']};",
        f"constexpr std::size_t kLanMaxCanonicalSnapshotMinor0Bytes = {v2['lan']['limits']['maximum_canonical_snapshot_bytes_by_minor']['0']};",
        f"constexpr std::size_t kLanMaxCanonicalSnapshotMinor1Bytes = {v2['lan']['limits']['maximum_canonical_snapshot_bytes_by_minor']['1']};",
        f"constexpr std::size_t kLanMaxSnapshotJsonNodesMinor0 = {v2['lan']['limits']['maximum_snapshot_json_nodes_by_minor']['0']};",
        f"constexpr std::size_t kLanMaxSnapshotJsonNodesMinor1 = {v2['lan']['limits']['maximum_snapshot_json_nodes_by_minor']['1']};",
        f"constexpr std::size_t kLanPairingTokenBytes = {v2['lan']['application_authentication']['pairing_token_bytes']};",
        f"constexpr std::uint8_t kLanControllerChallengeActivationMinor = {v2['lan']['staged_controller_challenge_proof']['activation_minor']};",
        f"constexpr std::uint8_t kLanControllerChallengeMode = {v2['lan']['staged_controller_challenge_proof']['challenge_proof']['mode']};",
        f"constexpr char kLanControllerProofKeyDomain[] = \"{v2['lan']['staged_controller_challenge_proof']['proof_key']['domain_ascii']}\";",
        f"constexpr char kLanControllerRequestTranscriptDomain[] = \"{v2['lan']['staged_controller_challenge_proof']['request_transcript']['domain_ascii']}\";",
        f"constexpr char kLanControllerProofMarker[] = \"{v2['lan']['staged_controller_challenge_proof']['request_transcript']['controller_proof_marker_ascii']}\";",
        f"constexpr char kLanControllerChallengeProofDomain[] = \"{v2['lan']['staged_controller_challenge_proof']['challenge_proof']['domain_ascii']}\";",
        f"constexpr char kLanControllerRotationHashDomain[] = \"{v2['lan']['staged_controller_challenge_proof']['rotation_hash']['domain_ascii']}\";",
        f"constexpr char kLanControllerRotatedProofKeyDomain[] = \"{v2['lan']['staged_controller_challenge_proof']['rotated_proof_key']['domain_ascii']}\";",
        f"constexpr char kLanOwnerRecoveryProofDomain[] = \"{v2['lan']['owner_recovery_policy']['proof_domain_ascii']}\";",
        f"constexpr std::uint64_t kLanOwnerRecoveryWindowMs = {v2['lan']['owner_recovery_policy']['physical_window_ms']}ULL;",
        f"constexpr std::uint8_t kLanOwnerRecoveryMaximumFailures = {v2['lan']['owner_recovery_policy']['maximum_failed_attempts']};",
        f"constexpr char kLanTlsIdentityRotationManifestDomain[] = \"{v2['lan']['tls_identity_rotation_policy']['manifest_domain_ascii']}\";",
        f"constexpr char kLanTlsIdentityRotationKeyWrapDomain[] = \"{v2['lan']['tls_identity_rotation_policy']['key_wrap_domain_ascii']}\";",
        f"constexpr std::uint64_t kLanTlsIdentityRotationMaximumProbeWindowMs = {v2['lan']['tls_identity_rotation_policy']['maximum_probe_window_ms']}ULL;",
        f"constexpr std::uint64_t kLanTlsIdentityRotationOldIdentityGraceMs = {v2['lan']['tls_identity_rotation_policy']['old_identity_grace_ms']}ULL;",
        f"constexpr std::uint32_t kLanPairingClaimWindowMs = {v2['lan']['pairing_claim_policy']['claim_window_ms']};",
        f"constexpr std::size_t kLanPairingClaimMaxFailedAttempts = {v2['lan']['pairing_claim_policy']['maximum_failed_attempts_per_window']};",
        f"constexpr std::uint32_t kLanThresholdMinMm = {v2['lan']['payload_schemas']['threshold.set']['thresholdMm']['minimum']};",
        f"constexpr std::uint32_t kLanThresholdMaxMm = {v2['lan']['payload_schemas']['threshold.set']['thresholdMm']['maximum']};",
        f"constexpr char kLanDecisionOperationHashDomain[] = \"{v2['lan']['operation_hashes']['decision']['domain_ascii']}\";",
        f"constexpr char kLanThresholdOperationHashDomain[] = \"{v2['lan']['operation_hashes']['threshold']['domain_ascii']}\";",
        f"constexpr char kLanUpgradeTransitionHashDomain[] = \"{v2['lan']['operation_hashes']['upgrade_transition']['domain_ascii']}\";",
        f"constexpr char kLanMigrationResumeAuthenticationHashDomain[] = \"{v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.resume']['domain_ascii']}\";",
        f"constexpr char kLanMigrationOpenAuthenticationHashDomain[] = \"{v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.open']['domain_ascii']}\";",
        f"constexpr char kLanMigrationCutoverAuthenticationHashDomain[] = \"{v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.cutover']['domain_ascii']}\";",
        "constexpr std::uint64_t kLanControlSequence = 0;",
        f"constexpr std::uint8_t kLanDecisionActionApprove = {v2['lan']['operation_hashes']['decision']['action_codes']['approve']};",
        f"constexpr std::uint8_t kLanDecisionActionReject = {v2['lan']['operation_hashes']['decision']['action_codes']['reject']};",
        f"constexpr std::uint8_t kLanDecisionActionRevoke = {v2['lan']['operation_hashes']['decision']['action_codes']['revoke']};",
        f"constexpr std::uint8_t kLanDecisionActionDelete = {v2['lan']['operation_hashes']['decision']['action_codes']['delete']};",
        "constexpr char kLanReceiptDispositionApplied[] = \"applied\";",
        "constexpr char kLanReceiptDispositionNotApplied[] = \"notApplied\";",
        "constexpr char kLanReceiptDispositionConflict[] = \"conflict\";",
        "constexpr char kLanReceiptWalStageWitnessedNotApplied[] = \"WITNESSED_NOT_APPLIED\";",
        "constexpr char kLanReceiptWalStageApplying[] = \"APPLYING\";",
        "constexpr char kLanReceiptWalStageApplied[] = \"APPLIED\";",
        "constexpr char kLanTransitionActiveBaseline[] = \"ACTIVE_BASELINE\";",
        "constexpr char kLanTransitionProbeInFlight[] = \"PROBE_IN_FLIGHT\";",
        "constexpr char kLanTransitionPreparedTarget[] = \"PREPARED_TARGET\";",
        "constexpr char kLanTransitionActiveTarget[] = \"ACTIVE_TARGET\";",
        "constexpr char kLanMaintenanceMigrationResume[] = \"migration.resume\";",
        "constexpr char kLanMaintenanceMigrationOpen[] = \"migration.open\";",
        "constexpr char kLanMaintenanceMigrationReady[] = \"migration.ready\";",
        "constexpr char kLanMaintenanceMigrationResult[] = \"migration.result\";",
        "constexpr char kLanMaintenanceMigrationCutover[] = \"migration.cutover\";",
        "constexpr char kLanMaintenanceMigrationCutoverResult[] = \"migration.cutover.result\";",
        "constexpr char kLegacyFiraConfigName[] = \"unicast_deferred_ds_twr_static_sts\";",
        "constexpr std::uint8_t kLegacyAndroidxConfigId = 1;",
        "constexpr char kProductionFiraConfigName[] = \"unicast_deferred_ds_twr_provisioned_sts\";",
        "constexpr std::uint8_t kProductionAndroidxConfigId = 4;",
        "constexpr char kLegacyFiraProfile[] = \"legacy_static_sts_deferred_ds_twr_6slot_v1\";",
        "constexpr char kProductionFiraProfile[] = \"production_provisioned_sts_deferred_ds_twr_6slot_v1\";",
        "}  // namespace protocol",
        "}  // namespace rangelink",
        "",
    ]
    return "\n".join(lines)


def _lua_quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def generate_lua(registry: dict[str, Any], digest: str) -> str:
    v1 = registry["v1"]
    v2 = registry["v2"]
    lines = _generated_banner("--", digest)
    lines += [
        "local contract = {}",
        f"contract.registry_sha256 = {_lua_quote(digest)}",
        f"contract.contract_revision = {registry['contract_revision']}",
        "contract.legacy_v1 = {",
        f"  version = {v1['protocol_version']},",
        f"  session_packet_bytes = {v1['ble']['session']['size_bytes']},",
        f"  telemetry_packet_bytes = {v1['ble']['telemetry']['size_bytes']},",
        "}",
        "contract.v2 = {",
        f"  major = {v2['version']['major']},",
        f"  minor = {v2['version']['minor']},",
        "  uuids = {",
    ]
    for name, value in v2["ble"]["uuids"].items():
        lines.append(f"    {name} = {_lua_quote(value)},")
    fragment = v2["ble"]["fragment"]
    record = v2["ble"]["record"]
    security = v2["ble"]["security"]
    lines += [
        "  },",
        "  fragment = {",
        f"    magic = 0x{fragment['magic_hex']},",
        f"    header_bytes = {fragment['header_size_bytes']},",
        f"    max_record_bytes = {fragment['max_record_bytes']},",
        f"    reassembly_timeout_ms = {fragment['reassembly_timeout_ms']},",
        "    flags = {",
    ]
    for name, value in fragment["flags"].items():
        lines.append(f"      [{_lua_quote(name)}] = 0x{value:02X},")
    lines += ["    },", "  },", "  record = {"]
    lines += [
        f"    magic = 0x{record['magic_hex']},",
        f"    header_bytes = {record['header_size_bytes']},",
        f"    aead_tag_bytes = {record['aead_tag_bytes']},",
        f"    max_body_bytes = {record['max_body_bytes']},",
        "    flags = {",
    ]
    for name, value in record["flags"].items():
        lines.append(f"      {name} = 0x{value:04X},")
    lines += ["    },", "  },", "  security = {"]
    lines += [
        "    ecdh_shared_secret_bytes = 32,",
        f"    hkdf_salt_domain = {_lua_quote(security['key_schedule']['extract_salt']['domain_ascii'])},",
        "    hkdf_label = {",
    ]
    for name, value in security["key_schedule"]["expand_labels_ascii"].items():
        lines.append(f"      {name} = {_lua_quote(value)},")
    lines += ["    },", "    transcript_domain = {"]
    for name, definition in security["transcripts"].items():
        lines.append(f"      {name} = {_lua_quote(definition['domain_ascii'])},")
    lines += ["    },", "  },", "  message_type = {"]
    for name, value in v2["ble"]["messages"].items():
        lines.append(f"    {name} = 0x{value:04X},")
    lines += ["  },", "  body_key = {"]
    for message_name, schema in v2["ble"]["body_schemas"].items():
        lines.append(f"    {message_name} = {{")
        for field in schema["fields"]:
            lines.append(f"      {field['name']} = {field['key']},")
        lines.append("    },")
    lines += ["  },", "  registration_state = {"]
    for name, value in v2["registration"]["states"].items():
        lines.append(f"    {name} = {value},")
    lines += ["  },", "  error_code = {"]
    for name, value in v2["errors"].items():
        lines.append(f"    {name} = {value},")
    lines += [
        "  },",
        "  lan = {",
        f"    major = {v2['lan']['version']['major']},",
        f"    baseline_minor = {v2['lan']['version']['baselineMinor']},",
        f"    current_minor = {v2['lan']['version']['currentMinor']},",
        f"    frame_length_prefix_bytes = {v2['lan']['framing']['length_prefix_bytes']},",
        f"    frame_length_prefix_endian = {_lua_quote(v2['lan']['framing']['length_prefix_endian'])},",
        f"    max_message_bytes = {v2['lan']['limits']['max_message_bytes']},",
        f"    max_registrations_per_snapshot = {v2['lan']['limits']['max_registrations_per_snapshot']},",
        f"    max_registration_subjects_per_snapshot = {v2['lan']['limits']['max_registration_subjects_per_snapshot']},",
        f"    max_reconcile_intents = {v2['lan']['limits']['max_reconcile_intents']},",
        f"    max_receipt_wal_entries = {v2['lan']['limits']['max_receipt_wal_entries']},",
        f"    max_active_upgrade_transitions_per_credential = {v2['lan']['limits']['max_active_upgrade_transitions_per_credential']},",
        f"    max_samples_per_batch = {v2['lan']['limits']['max_samples_per_batch']},",
        f"    max_error_detail_utf8_bytes = {v2['lan']['limits']['max_error_detail_utf8_bytes']},",
        f"    default_expiry_ms = {v2['lan']['limits']['default_expiry_ms']},",
        f"    maximum_clock_skew_ms = {v2['lan']['limits']['maximum_clock_skew_ms']},",
        f"    maintenance_maximum_authenticated_forward_gap = {v2['lan']['limits']['maintenance_maximum_authenticated_forward_gap']},",
        f"    exact_duplicate_result_cache_entries = {v2['lan']['limits']['exact_duplicate_result_cache_entries']},",
        f"    sequence_decimal_digits = {v2['lan']['limits']['sequence_decimal_digits']},",
        f"    json_max_depth = {v2['lan']['limits']['json_max_depth']},",
        f"    json_max_string_bytes = {v2['lan']['limits']['json_max_string_bytes']},",
        f"    json_max_nodes_minor_0 = {v2['lan']['limits']['json_max_nodes_by_minor']['0']},",
        f"    json_max_nodes_minor_1 = {v2['lan']['limits']['json_max_nodes_by_minor']['1']},",
        f"    production_inbound_request_bytes = {v2['lan']['limits']['production_inbound_request_bytes']},",
        f"    production_outbound_minimum_frame_bytes = {v2['lan']['limits']['production_outbound_minimum_frame_bytes']},",
        f"    max_canonical_hello_request_minor_0_bytes = {v2['lan']['limits']['maximum_canonical_hello_request_bytes_by_minor']['0']},",
        f"    max_canonical_hello_request_minor_1_bytes = {v2['lan']['limits']['maximum_canonical_hello_request_bytes_by_minor']['1']},",
        f"    max_canonical_control_hello_result_minor_0_bytes = {v2['lan']['limits']['maximum_canonical_control_hello_result_bytes_by_minor']['0']},",
        f"    max_canonical_control_hello_result_minor_1_bytes = {v2['lan']['limits']['maximum_canonical_control_hello_result_bytes_by_minor']['1']},",
        f"    max_canonical_authenticated_migration_resume_bytes = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.resume']},",
        f"    max_canonical_authenticated_migration_open_bytes = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.open']},",
        f"    max_canonical_authenticated_migration_cutover_bytes = {v2['lan']['limits']['maximum_canonical_self_authenticated_maintenance_request_bytes']['migration.cutover']},",
        f"    max_canonical_snapshot_minor_0_bytes = {v2['lan']['limits']['maximum_canonical_snapshot_bytes_by_minor']['0']},",
        f"    max_canonical_snapshot_minor_1_bytes = {v2['lan']['limits']['maximum_canonical_snapshot_bytes_by_minor']['1']},",
        f"    max_snapshot_json_nodes_minor_0 = {v2['lan']['limits']['maximum_snapshot_json_nodes_by_minor']['0']},",
        f"    max_snapshot_json_nodes_minor_1 = {v2['lan']['limits']['maximum_snapshot_json_nodes_by_minor']['1']},",
        f"    pairing_token_bytes = {v2['lan']['application_authentication']['pairing_token_bytes']},",
        f"    controller_challenge_activation_minor = {v2['lan']['staged_controller_challenge_proof']['activation_minor']},",
        f"    controller_challenge_mode = {v2['lan']['staged_controller_challenge_proof']['challenge_proof']['mode']},",
        f"    controller_proof_key_domain = {_lua_quote(v2['lan']['staged_controller_challenge_proof']['proof_key']['domain_ascii'])},",
        f"    controller_request_transcript_domain = {_lua_quote(v2['lan']['staged_controller_challenge_proof']['request_transcript']['domain_ascii'])},",
        f"    controller_proof_marker = {_lua_quote(v2['lan']['staged_controller_challenge_proof']['request_transcript']['controller_proof_marker_ascii'])},",
        f"    controller_challenge_proof_domain = {_lua_quote(v2['lan']['staged_controller_challenge_proof']['challenge_proof']['domain_ascii'])},",
        f"    controller_rotation_hash_domain = {_lua_quote(v2['lan']['staged_controller_challenge_proof']['rotation_hash']['domain_ascii'])},",
        f"    controller_rotated_proof_key_domain = {_lua_quote(v2['lan']['staged_controller_challenge_proof']['rotated_proof_key']['domain_ascii'])},",
        f"    owner_recovery_proof_domain = {_lua_quote(v2['lan']['owner_recovery_policy']['proof_domain_ascii'])},",
        f"    owner_recovery_window_ms = {v2['lan']['owner_recovery_policy']['physical_window_ms']},",
        f"    owner_recovery_maximum_failures = {v2['lan']['owner_recovery_policy']['maximum_failed_attempts']},",
        f"    tls_identity_rotation_manifest_domain = {_lua_quote(v2['lan']['tls_identity_rotation_policy']['manifest_domain_ascii'])},",
        f"    tls_identity_rotation_key_wrap_domain = {_lua_quote(v2['lan']['tls_identity_rotation_policy']['key_wrap_domain_ascii'])},",
        f"    tls_identity_rotation_maximum_probe_window_ms = {v2['lan']['tls_identity_rotation_policy']['maximum_probe_window_ms']},",
        f"    tls_identity_rotation_old_identity_grace_ms = {v2['lan']['tls_identity_rotation_policy']['old_identity_grace_ms']},",
        f"    pairing_claim_window_ms = {v2['lan']['pairing_claim_policy']['claim_window_ms']},",
        f"    pairing_claim_max_failed_attempts = {v2['lan']['pairing_claim_policy']['maximum_failed_attempts_per_window']},",
        f"    threshold_min_mm = {v2['lan']['payload_schemas']['threshold.set']['thresholdMm']['minimum']},",
        f"    threshold_max_mm = {v2['lan']['payload_schemas']['threshold.set']['thresholdMm']['maximum']},",
        "    operation_hash_domain = {",
        f"      registration_decision = {_lua_quote(v2['lan']['operation_hashes']['decision']['domain_ascii'])},",
        f"      threshold_set = {_lua_quote(v2['lan']['operation_hashes']['threshold']['domain_ascii'])},",
        f"      upgrade_transition = {_lua_quote(v2['lan']['operation_hashes']['upgrade_transition']['domain_ascii'])},",
        f"      migration_resume_auth = {_lua_quote(v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.resume']['domain_ascii'])},",
        f"      migration_open_auth = {_lua_quote(v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.open']['domain_ascii'])},",
        f"      migration_cutover_auth = {_lua_quote(v2['lan']['protocol_planes']['maintenance_migration']['authenticated_request_hashes']['migration.cutover']['domain_ascii'])},",
        "    },",
        "    control_sequence = 0,",
        "    decision_action = {",
    ]
    for name, value in v2["lan"]["operation_hashes"]["decision"]["action_codes"].items():
        lines.append(f"      {name} = {value},")
    lines += [
        "    },",
        "    negotiation_transition_state = {",
    ]
    for value in v2["lan"]["version_negotiation"]["transition_states"]:
        lines.append(f"      [{_lua_quote(value)}] = true,")
    lines += [
        "    },",
        "    receipt_disposition = {",
    ]
    for value in v2["lan"]["receipt_reconciliation"]["dispositions"]:
        lines.append(f"      [{_lua_quote(value)}] = true,")
    lines += [
        "    },",
        "    receipt_wal_stage = {",
    ]
    for value in v2["lan"]["receipt_reconciliation"]["wal_stages"]:
        lines.append(f"      [{_lua_quote(value)}] = true,")
    lines += [
        "    },",
        "    maintenance_message_types = {",
    ]
    for value in v2["lan"]["protocol_planes"]["maintenance_migration"]["message_types"]:
        lines.append(f"      [{_lua_quote(value)}] = true,")
    lines += [
        "    },",
        "    message_types = {",
    ]
    for value in v2["lan"]["message_types"]:
        lines.append(f"      [{_lua_quote(value)}] = true,")
    lines += ["    },", "    required_envelope_fields = {"]
    for value in v2["lan"]["envelope"]["required_fields"]:
        lines.append(f"      [{_lua_quote(value)}] = true,")
    limits = v2["limits"]
    lines += [
        "    },",
        "  },",
        "  limits = {",
        f"    alias_max_unicode_scalars = {limits['alias']['max_unicode_scalars']},",
        f"    alias_max_utf8_bytes = {limits['alias']['max_utf8_bytes']},",
        "    supported_uwb_address_lengths_bytes = { 2, 8 },",
        "    provisioned_sts_key_lengths_bytes = { 16, 32 },",
        "    androidx_uwb_1_0_provisioned_sts_key_bytes = 16,",
        "  },",
        "  fira = {",
        "    legacy_config_name = \"unicast_deferred_ds_twr_static_sts\",",
        "    legacy_androidx_config_id = 1,",
        "    production_config_name = \"unicast_deferred_ds_twr_provisioned_sts\",",
        "    production_androidx_config_id = 4,",
        "    legacy_profile = \"legacy_static_sts_deferred_ds_twr_6slot_v1\",",
        "    production_profile = \"production_provisioned_sts_deferred_ds_twr_6slot_v1\",",
        "  },",
        "}",
        "return contract",
        "",
    ]
    return "\n".join(lines)


def generate_edge_lua(registry: dict[str, Any], digest: str) -> str:
    """Emit only constants reachable from the SmartThings Edge runtime.

    The full Lua contract also serves BLE tooling and exceeds the Edge driver's
    strict 640 KiB uncompressed package ceiling once the fail-closed v5 runtime
    is included. Keep this projection generated from the same registry rather
    than maintaining a second hand-written protocol source of truth.
    """
    lan = registry["v2"]["lan"]
    lines = _generated_banner("--", digest)
    lines += [
        "local contract = {}",
        f"contract.registry_sha256 = {_lua_quote(digest)}",
        "contract.v2 = { lan = {",
        f"  major = {lan['version']['major']},",
        f"  baseline_minor = {lan['version']['baselineMinor']},",
        f"  current_minor = {lan['version']['currentMinor']},",
        f"  max_message_bytes = {lan['limits']['max_message_bytes']},",
        f"  max_reconcile_intents = {lan['limits']['max_reconcile_intents']},",
        f"  default_expiry_ms = {lan['limits']['default_expiry_ms']},",
        f"  maximum_clock_skew_ms = {lan['limits']['maximum_clock_skew_ms']},",
        f"  sequence_decimal_digits = {lan['limits']['sequence_decimal_digits']},",
        f"  json_max_depth = {lan['limits']['json_max_depth']},",
        f"  json_max_string_bytes = {lan['limits']['json_max_string_bytes']},",
        f"  json_max_nodes_minor_0 = {lan['limits']['json_max_nodes_by_minor']['0']},",
        f"  json_max_nodes_minor_1 = {lan['limits']['json_max_nodes_by_minor']['1']},",
        f"  production_inbound_request_bytes = {lan['limits']['production_inbound_request_bytes']},",
        f"  controller_challenge_mode = {lan['staged_controller_challenge_proof']['challenge_proof']['mode']},",
        f"  controller_proof_key_domain = {_lua_quote(lan['staged_controller_challenge_proof']['proof_key']['domain_ascii'])},",
        f"  controller_request_transcript_domain = {_lua_quote(lan['staged_controller_challenge_proof']['request_transcript']['domain_ascii'])},",
        f"  controller_proof_marker = {_lua_quote(lan['staged_controller_challenge_proof']['request_transcript']['controller_proof_marker_ascii'])},",
        f"  controller_challenge_proof_domain = {_lua_quote(lan['staged_controller_challenge_proof']['challenge_proof']['domain_ascii'])},",
        f"  controller_rotation_hash_domain = {_lua_quote(lan['staged_controller_challenge_proof']['rotation_hash']['domain_ascii'])},",
        f"  controller_rotated_proof_key_domain = {_lua_quote(lan['staged_controller_challenge_proof']['rotated_proof_key']['domain_ascii'])},",
        f"  tls_identity_rotation_maximum_probe_window_ms = {lan['tls_identity_rotation_policy']['maximum_probe_window_ms']},",
        f"  tls_identity_rotation_old_identity_grace_ms = {lan['tls_identity_rotation_policy']['old_identity_grace_ms']},",
        f"  threshold_min_mm = {lan['payload_schemas']['threshold.set']['thresholdMm']['minimum']},",
        f"  threshold_max_mm = {lan['payload_schemas']['threshold.set']['thresholdMm']['maximum']},",
        "  operation_hash_domain = {",
        f"    registration_decision = {_lua_quote(lan['operation_hashes']['decision']['domain_ascii'])},",
        f"    threshold_set = {_lua_quote(lan['operation_hashes']['threshold']['domain_ascii'])},",
        f"    upgrade_transition = {_lua_quote(lan['operation_hashes']['upgrade_transition']['domain_ascii'])},",
        "  },",
        "  control_sequence = 0,",
        "  decision_action = {",
    ]
    for name, value in lan["operation_hashes"]["decision"]["action_codes"].items():
        lines.append(f"    {name} = {value},")
    lines += ["  },", "} }", "return contract", ""]
    return "\n".join(lines)


def generated_files(registry: dict[str, Any]) -> dict[Path, str]:
    digest = _registry_digest(registry)
    return {
        GENERATED_ROOT / "kotlin/com/astrix/rangelink/protocol/generated/ProtocolContract.kt":
            generate_kotlin(registry, digest),
        GENERATED_ROOT / "kotlin-v2/com/astrix/rangelink/protocol/generated/ProductionProtocolV2.kt":
            generate_kotlin_production_v2(registry, digest),
        GENERATED_ROOT / "cpp/protocol_contract.hpp": generate_cpp(registry, digest),
        GENERATED_ROOT / "lua/protocol_contract.lua": generate_lua(registry, digest),
        GENERATED_ROOT / "lua/edge_protocol_contract.lua": generate_edge_lua(registry, digest),
    }


def sync_generated(registry: dict[str, Any], check_only: bool) -> list[Path]:
    stale: list[Path] = []
    for path, expected in generated_files(registry).items():
        actual = path.read_text(encoding="utf-8") if path.exists() else None
        if actual == expected:
            continue
        stale.append(path)
        if not check_only:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(expected, encoding="utf-8")
    return stale


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail instead of rewriting stale output")
    parser.add_argument("--registry", type=Path, default=REGISTRY_PATH)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    try:
        registry = load_registry(args.registry)
        stale = sync_generated(registry, args.check)
    except RegistryError as error:
        print(f"Protocol registry: FAIL - {error}", file=sys.stderr)
        raise SystemExit(1) from error
    if args.check and stale:
        for path in stale:
            print(f"stale generated protocol file: {path.relative_to(ROOT)}", file=sys.stderr)
        raise SystemExit(1)
    action = "verified" if args.check else "generated"
    print(f"Protocol registry: PASS ({action} {len(generated_files(registry))} language files)")


if __name__ == "__main__":
    main()
