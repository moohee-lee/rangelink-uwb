#!/usr/bin/env python3
"""RangeLink role-2 rescue OTA reference controller.

The controller validates one production release snapshot and one board-scoped
maintenance credential, authenticates an exact RLCH-v3 challenge inside the
product-CA TLS channel, streams the complete R2OT transaction, validates RLCO,
and reciprocates TLS close_notify.  It deliberately exposes no offline
challenge-signing mode.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import stat
import struct
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Iterator, Protocol

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ota_release_common import (
    BUNDLE_FILES,
    MANIFEST_BYTES,
    OtaReleaseError,
    _read_integrity_file,
    _write_exclusive,
    canonical_json,
    locate_tool,
    validate_release_directory,
)
from product_trust_anchor import (
    ProductTrustAnchorError,
    product_trust_anchor_from_certificate_bytes,
)
from validate_factory_bundle import BundleValidationError, validate_board_tls_profile


TRANSPORT_VERSION = 3
TRANSPORT_PORT = 51838
CHALLENGE_BYTES = 216
AUTHENTICATION_BYTES = 48
COMPLETED_BYTES = 16
PROOF_CONTEXT_BYTES = 208
SESSION_VERSION = 1
SESSION_HEADER_BYTES = 16
SESSION_MAXIMUM_PAYLOAD_BYTES = 4096
SESSION_CHUNK_BYTES = 2048
MAXIMUM_CHALLENGE_LIFETIME_MS = 10_000
AUTHENTICATION_PROOF_DOMAIN = (
    b"RangeLink-v2/rescue-authentication-proof-v3\x00"
)
DISCOVERY_SCOPE_DOMAIN = b"RangeLink-v2/rescue-discovery-scope-v1\x00"

MAINTENANCE_CREDENTIAL_KEYS = frozenset(
    {
        "authoritySerial",
        "boardEpoch",
        "boardId",
        "controllerCredentialId",
        "controllerProofKeySha256",
        "credentialEpoch",
        "credentialGeneration",
        "credentialKeyId",
        "discoveryScopeSha256",
        "maintenanceIntentGeneration",
        "manifestSha256",
        "productCaSha256",
        "productCaSpkiSha256",
        "protocolVersion",
        "releaseSpecSha256",
        "schema",
        "targetPartition",
        "targetSecureVersion",
        "targetSoftwareVersion",
    }
)

_RELEASE_LIMITS = {
    "image.sbv2.bin": 8 * 1024 * 1024,
    "manifest-v2.tbs.bin": 4096,
    "manifest-v2.bin": 4096,
    "production-build-contract.json": 128 * 1024,
    "trusted-builder-attestation.json": 16 * 1024,
    "trusted-builder-authority-policy.json": 16 * 1024,
    "release-attestation.tbs.json": 128 * 1024,
    "release-attestation.sig": 4096,
    "release.json": 128 * 1024,
}
REPOSITORY_DIR = Path(__file__).resolve().parents[2]


class RescueClientError(RuntimeError):
    """A fail-closed local, TLS, or rescue-wire validation failure."""


class _SocketLike(Protocol):
    def recv(self, size: int) -> bytes: ...

    def send(self, value: bytes | bytearray | memoryview) -> int: ...


def fail(message: str) -> None:
    raise RescueClientError(message)


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    output: dict[str, object] = {}
    for key, value in pairs:
        if key in output:
            fail(f"maintenance credential contains duplicate key: {key}")
        output[key] = value
    return output


def _decode_id(value: object, label: str) -> bytes:
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9_-]{22}", value) is None:
        fail(f"{label} must be canonical 22-character base64url")
    try:
        decoded = base64.urlsafe_b64decode(value + "==")
    except (TypeError, ValueError) as error:
        fail(f"{label} is invalid: {error}")
    if len(decoded) != 16 or not any(decoded):
        fail(f"{label} must decode to nonzero 16 bytes")
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        fail(f"{label} is not canonical base64url")
    return decoded


def _decimal(value: object, bits: int, label: str) -> int:
    if (
        not isinstance(value, str)
        or re.fullmatch(r"[1-9][0-9]{0,19}", value) is None
    ):
        fail(f"{label} must be canonical nonzero decimal text")
    parsed = int(value, 10)
    if parsed > (1 << bits) - 1:
        fail(f"{label} exceeds uint{bits}")
    return parsed


def _sha256_hex(value: object, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        fail(f"{label} must be lowercase SHA-256 hex")
    if value == "0" * 64:
        fail(f"{label} must be nonzero")
    return value


@dataclass(frozen=True)
class MaintenanceCredential:
    board_id: bytes
    controller_credential_id: bytes
    authority_serial: int
    board_epoch: int
    credential_epoch: int
    credential_generation: int
    credential_key_id: int
    maintenance_intent_generation: int
    discovery_scope_sha256: bytes
    controller_proof_key_sha256: bytes
    release_spec_sha256: str
    manifest_sha256: str
    product_ca_sha256: str
    product_ca_spki_sha256: str
    target_software_version: int
    target_secure_version: int
    target_partition: str


@dataclass(frozen=True)
class Challenge:
    canonical_context: bytes
    client_id: int
    issued_at_ms: int
    expires_at_ms: int
    authority_serial: int
    board_epoch: int
    boot_session_nonce: int
    credential_epoch: int
    credential_generation: int
    maintenance_intent_generation: int
    credential_key_id: int
    resolved_peer_ipv4: int
    board_id: bytes
    controller_credential_id: bytes
    discovery_scope_sha256: bytes
    proof_context_sha256: bytes
    challenge_nonce: bytes


@dataclass(frozen=True)
class ValidatedInstall:
    release_record: dict[str, object]
    manifest: bytes
    image: bytes
    credential: MaintenanceCredential
    proof_key: bytearray
    product_ca: x509.Certificate


def load_maintenance_credential_bytes(encoded: bytes) -> MaintenanceCredential:
    try:
        value = json.loads(
            encoded,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=lambda item: fail(
                f"maintenance credential contains non-finite number: {item}"
            ),
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"maintenance credential is invalid JSON: {error}")
    if not isinstance(value, dict) or frozenset(value) != MAINTENANCE_CREDENTIAL_KEYS:
        fail("maintenance credential key allowlist mismatch")
    if canonical_json(value) != encoded:
        fail("maintenance credential must be canonical JSON")
    if type(value.get("schema")) is not int or value.get("schema") != 2:
        fail("maintenance credential schema must be plain integer 2")
    if (
        type(value.get("protocolVersion")) is not int
        or value.get("protocolVersion") != TRANSPORT_VERSION
    ):
        fail("maintenance credential protocolVersion must be plain integer 3")
    target_partition = value.get("targetPartition")
    if target_partition not in {"ota_0", "ota_1"}:
        fail("maintenance credential targetPartition is invalid")
    credential = MaintenanceCredential(
        board_id=_decode_id(value.get("boardId"), "boardId"),
        controller_credential_id=_decode_id(
            value.get("controllerCredentialId"), "controllerCredentialId"
        ),
        authority_serial=_decimal(value.get("authoritySerial"), 64, "authoritySerial"),
        board_epoch=_decimal(value.get("boardEpoch"), 64, "boardEpoch"),
        credential_epoch=_decimal(value.get("credentialEpoch"), 64, "credentialEpoch"),
        credential_generation=_decimal(
            value.get("credentialGeneration"), 64, "credentialGeneration"
        ),
        credential_key_id=_decimal(
            value.get("credentialKeyId"), 32, "credentialKeyId"
        ),
        maintenance_intent_generation=_decimal(
            value.get("maintenanceIntentGeneration"),
            64,
            "maintenanceIntentGeneration",
        ),
        discovery_scope_sha256=bytes.fromhex(
            _sha256_hex(value.get("discoveryScopeSha256"), "discoveryScopeSha256")
        ),
        controller_proof_key_sha256=bytes.fromhex(
            _sha256_hex(
                value.get("controllerProofKeySha256"),
                "controllerProofKeySha256",
            )
        ),
        release_spec_sha256=_sha256_hex(
            value.get("releaseSpecSha256"), "releaseSpecSha256"
        ),
        manifest_sha256=_sha256_hex(value.get("manifestSha256"), "manifestSha256"),
        product_ca_sha256=_sha256_hex(value.get("productCaSha256"), "productCaSha256"),
        product_ca_spki_sha256=_sha256_hex(
            value.get("productCaSpkiSha256"), "productCaSpkiSha256"
        ),
        target_software_version=_decimal(
            value.get("targetSoftwareVersion"), 64, "targetSoftwareVersion"
        ),
        target_secure_version=_decimal(
            value.get("targetSecureVersion"), 32, "targetSecureVersion"
        ),
        target_partition=str(target_partition),
    )
    expected_scope = hashlib.sha256(
        DISCOVERY_SCOPE_DOMAIN
        + credential.board_id
        + struct.pack(
            ">QQQ",
            credential.board_epoch,
            credential.credential_epoch,
            credential.credential_generation,
        )
        + struct.pack(">Q", credential.maintenance_intent_generation)
    ).digest()
    if not hmac.compare_digest(expected_scope, credential.discovery_scope_sha256):
        fail("maintenance credential discovery scope does not match its selectors")
    if credential.target_secure_version > 32:
        fail("maintenance credential targetSecureVersion must be in ESP32 range 1..32")
    return credential


def validate_controller_proof_key(
    credential: MaintenanceCredential, proof_key: bytes | bytearray
) -> None:
    if len(proof_key) != 32 or not any(proof_key):
        fail("controller proof key must be exactly 32 nonzero raw bytes")
    if not hmac.compare_digest(
        hashlib.sha256(proof_key).digest(),
        credential.controller_proof_key_sha256,
    ):
        fail("controller proof key does not match the approved credential digest")


def _read_private(path: Path, label: str, maximum: int) -> bytes:
    try:
        _, value = _read_integrity_file(
            path,
            label,
            maximum=maximum,
            private=True,
            outside_repository=True,
        )
        return value
    except OtaReleaseError as error:
        fail(str(error))


def _read_controller_proof_key(path: Path) -> bytearray:
    """Read the proof key directly into its sole zeroizable Python buffer."""

    if not hasattr(os, "O_NOFOLLOW"):
        fail("this host cannot safely open the controller proof key")
    requested = path.expanduser()
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(requested, flags)
    except OSError as error:
        fail(f"controller proof key cannot be securely opened: {error.strerror}")
    proof_key = bytearray(32)
    extra = bytearray(1)
    stream = None
    try:
        before = os.fstat(descriptor)
        mode = stat.S_IMODE(before.st_mode)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_size != 32
            or before.st_uid != os.getuid()
            or mode & 0o077
        ):
            fail(
                "controller proof key must be an exact 32-byte current-user-owned "
                "regular file with mode 600 or stricter"
            )
        try:
            resolved = requested.resolve(strict=True)
            named = resolved.stat()
        except OSError as error:
            fail(f"controller proof key changed while opening: {error.strerror}")
        if (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino):
            fail("controller proof key changed while opening")
        repository = REPOSITORY_DIR.resolve(strict=True)
        if resolved == repository or resolved.is_relative_to(repository):
            fail("controller proof key must be stored outside the Git repository")
        stream = os.fdopen(descriptor, "rb", buffering=0)
        descriptor = -1
        if stream.readinto(proof_key) != 32 or stream.readinto(extra) != 0:
            fail("controller proof key changed while it was being read")
        after = os.fstat(stream.fileno())
        for field in (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        ):
            if getattr(before, field) != getattr(after, field):
                fail("controller proof key changed while it was being read")
        if not any(proof_key):
            fail("controller proof key must be exactly 32 nonzero raw bytes")
        return proof_key
    except BaseException:
        for index in range(len(proof_key)):
            proof_key[index] = 0
        raise
    finally:
        extra[0] = 0
        if stream is not None:
            stream.close()
        elif descriptor >= 0:
            os.close(descriptor)


@contextmanager
def controller_proof_key_buffer(path: Path) -> Iterator[bytearray]:
    proof_key = _read_controller_proof_key(path)
    try:
        yield proof_key
    finally:
        for index in range(len(proof_key)):
            proof_key[index] = 0


def _read_public(path: Path, label: str, maximum: int) -> bytes:
    try:
        _, value = _read_integrity_file(path, label, maximum=maximum)
        return value
    except OtaReleaseError as error:
        fail(str(error))


def _snapshot_release_directory(source: Path, destination: Path) -> None:
    if source.is_symlink():
        fail("release bundle directory must not be a symlink")
    try:
        root = source.expanduser().resolve(strict=True)
        before = root.stat()
    except OSError as error:
        fail(f"release bundle directory is unavailable: {error}")
    if (
        not root.is_dir()
        or before.st_uid != os.getuid()
        or stat.S_IMODE(before.st_mode) != 0o700
        or {entry.name for entry in root.iterdir()} != BUNDLE_FILES
    ):
        fail("release bundle directory ownership or file allowlist is invalid")
    destination.mkdir(mode=0o700)
    for name in sorted(BUNDLE_FILES):
        maximum = _RELEASE_LIMITS.get(name)
        if maximum is None:
            fail(f"internal release snapshot limit is missing: {name}")
        value = _read_public(root / name, f"release bundle {name}", maximum)
        _write_exclusive(destination / name, value, 0o600)
    after = root.stat()
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
        fail("release bundle directory changed during snapshot")


def _validate_release_credential_binding(
    record: dict[str, object],
    credential: MaintenanceCredential,
    product_ca_der: bytes,
) -> x509.Certificate:
    contract = record.get("buildContract")
    manifest = record.get("manifest")
    target = record.get("targetPartition")
    trust = record.get("productTrustAnchor")
    if not all(isinstance(item, dict) for item in (contract, manifest, target, trust)):
        fail("validated release is missing its typed install binding")
    assert isinstance(contract, dict)
    assert isinstance(manifest, dict)
    assert isinstance(target, dict)
    assert isinstance(trust, dict)
    if contract.get("imageRole") != 3 or contract.get("environment") != "rangelink_production_v5":
        fail("rescue controller accepts only the V5 operational image role")
    expected = {
        "releaseSpecSha256": record.get("releaseSpecSha256"),
        "manifestSha256": manifest.get("sha256"),
        "productCaSha256": trust.get("certificateSha256"),
        "productCaSpkiSha256": trust.get("spkiSha256"),
        "targetSoftwareVersion": contract.get("softwareVersion"),
        "targetSecureVersion": contract.get("secureVersion"),
        "targetPartition": target.get("name"),
    }
    actual = {
        "releaseSpecSha256": credential.release_spec_sha256,
        "manifestSha256": credential.manifest_sha256,
        "productCaSha256": credential.product_ca_sha256,
        "productCaSpkiSha256": credential.product_ca_spki_sha256,
        "targetSoftwareVersion": credential.target_software_version,
        "targetSecureVersion": credential.target_secure_version,
        "targetPartition": credential.target_partition,
    }
    if actual != expected:
        fail("maintenance credential does not bind the exact approved release")
    try:
        anchor = product_trust_anchor_from_certificate_bytes(product_ca_der)
        certificate = x509.load_der_x509_certificate(anchor.certificate_der)
    except (ProductTrustAnchorError, ValueError) as error:
        fail(f"product CA certificate is invalid: {error}")
    if (
        anchor.certificate_sha256 != credential.product_ca_sha256
        or anchor.spki_sha256 != credential.product_ca_spki_sha256
        or trust.get("certificateDerHex") != anchor.certificate_der.hex()
    ):
        fail("product CA certificate does not match release/credential trust anchor")
    return certificate


@contextmanager
def validated_install_snapshot(
    *,
    release_bundle: Path,
    secure_boot_public_key: Path,
    ota_public_key: Path,
    trusted_builder_authority_public_key: Path,
    product_ca_certificate: Path,
    maintenance_credential: Path,
    proof_key_file: Path,
    espsecure: Path,
) -> Iterator[ValidatedInstall]:
    """Capture once, validate once, and stream only private snapshot bytes."""

    with tempfile.TemporaryDirectory(prefix="rangelink-rescue-client-") as temporary:
        root = Path(temporary)
        os.chmod(root, 0o700)
        release = root / "release"
        _snapshot_release_directory(release_bundle, release)
        secure_key = root / "secure-boot-public.pem"
        ota_key = root / "ota-public.pem"
        builder_key = root / "trusted-builder-public.pem"
        ca_file = root / "product-ca.der"
        credential_file = root / "maintenance-credential.json"
        for destination, value in (
            (
                secure_key,
                _read_public(secure_boot_public_key, "Secure Boot public key", 64 * 1024),
            ),
            (ota_key, _read_public(ota_public_key, "OTA public key", 64 * 1024)),
            (
                builder_key,
                _read_public(
                    trusted_builder_authority_public_key,
                    "trusted-builder authority public key",
                    64 * 1024,
                ),
            ),
            (
                ca_file,
                _read_public(product_ca_certificate, "product CA certificate", 64 * 1024),
            ),
            (
                credential_file,
                _read_private(
                    maintenance_credential, "maintenance credential", 64 * 1024
                ),
            ),
        ):
            _write_exclusive(destination, value, 0o600)
        with controller_proof_key_buffer(proof_key_file) as proof_key:
            credential = load_maintenance_credential_bytes(
                credential_file.read_bytes()
            )
            validate_controller_proof_key(credential, proof_key)
            record = validate_release_directory(
                release,
                secure_key,
                ota_key,
                espsecure,
                trusted_builder_authority_public_key_path=builder_key,
            )
            product_ca = _validate_release_credential_binding(
                record, credential, ca_file.read_bytes()
            )
            manifest = (release / "manifest-v2.bin").read_bytes()
            image = (release / "image.sbv2.bin").read_bytes()
            if len(manifest) != MANIFEST_BYTES:
                fail("validated release manifest length changed")
            yield ValidatedInstall(
                release_record=record,
                manifest=manifest,
                image=image,
                credential=credential,
                proof_key=proof_key,
                product_ca=product_ca,
            )


def decode_challenge(
    wire: bytes,
    credential: MaintenanceCredential,
    local_ipv4: int,
) -> Challenge:
    if (
        len(wire) != CHALLENGE_BYTES
        or wire[:4] != b"RLCH"
        or wire[4] != TRANSPORT_VERSION
        or wire[5] != 1
        or struct.unpack_from(">H", wire, 6)[0] != CHALLENGE_BYTES
    ):
        fail("server challenge is not canonical RLCH v3")
    context = wire[8:]
    scalars = struct.unpack_from(">QQQQQQQQQII", context, 0)
    challenge = Challenge(
        canonical_context=context,
        client_id=scalars[0],
        issued_at_ms=scalars[1],
        expires_at_ms=scalars[2],
        authority_serial=scalars[3],
        board_epoch=scalars[4],
        boot_session_nonce=scalars[5],
        credential_epoch=scalars[6],
        credential_generation=scalars[7],
        maintenance_intent_generation=scalars[8],
        credential_key_id=scalars[9],
        resolved_peer_ipv4=scalars[10],
        board_id=context[80:96],
        controller_credential_id=context[96:112],
        discovery_scope_sha256=context[112:144],
        proof_context_sha256=context[144:176],
        challenge_nonce=context[176:208],
    )
    if (
        challenge.client_id == 0
        or challenge.issued_at_ms >= challenge.expires_at_ms
        or challenge.expires_at_ms - challenge.issued_at_ms
        > MAXIMUM_CHALLENGE_LIFETIME_MS
        or challenge.boot_session_nonce == 0
        or challenge.resolved_peer_ipv4 != local_ipv4
        or not all(
            any(value)
            for value in (
                challenge.board_id,
                challenge.controller_credential_id,
                challenge.discovery_scope_sha256,
                challenge.proof_context_sha256,
                challenge.challenge_nonce,
            )
        )
    ):
        fail("server challenge freshness, peer, or nonzero contract is invalid")
    exact_selectors = (
        challenge.authority_serial == credential.authority_serial
        and challenge.board_epoch == credential.board_epoch
        and challenge.credential_epoch == credential.credential_epoch
        and challenge.credential_generation == credential.credential_generation
        and challenge.credential_key_id == credential.credential_key_id
        and challenge.maintenance_intent_generation
        == credential.maintenance_intent_generation
        and hmac.compare_digest(challenge.board_id, credential.board_id)
        and hmac.compare_digest(
            challenge.controller_credential_id,
            credential.controller_credential_id,
        )
        and hmac.compare_digest(
            challenge.discovery_scope_sha256,
            credential.discovery_scope_sha256,
        )
    )
    if not exact_selectors:
        fail("server challenge does not match the selected maintenance credential")
    return challenge


def _authentication_frame(
    challenge: Challenge, proof_key: bytearray
) -> bytearray:
    proof = bytearray(
        hmac.digest(
            proof_key,
            AUTHENTICATION_PROOF_DOMAIN + challenge.canonical_context,
            "sha256",
        )
    )
    output = bytearray(AUTHENTICATION_BYTES)
    output[:4] = b"RLRA"
    output[4] = TRANSPORT_VERSION
    output[5] = 2
    struct.pack_into(">Q", output, 8, challenge.client_id)
    output[16:48] = proof
    for index in range(len(proof)):
        proof[index] = 0
    return output


def validate_completed_frame(wire: bytes, client_id: int) -> None:
    expected = (
        b"RLCO"
        + bytes((TRANSPORT_VERSION, 3, 0, 0))
        + struct.pack(">Q", client_id)
    )
    if not hmac.compare_digest(wire, expected):
        fail("server completion frame is not canonical RLCO v3")


def success_summary(install: ValidatedInstall) -> str:
    image = install.release_record.get("image")
    if not isinstance(image, dict):
        fail("validated release image record is unavailable")
    board_scope = hashlib.sha256(install.credential.board_id).hexdigest()[:12]
    return (
        "Rescue OTA: PASS "
        f"(boardScope={board_scope}, "
        f"credentialGeneration={install.credential.credential_generation}, "
        f"bytes={image['size']}, sha256={image['sha256']})"
    )


def encode_session_frame(frame_type: int, sequence: int, payload: bytes) -> bytes:
    if (
        frame_type not in {1, 2, 3}
        or sequence < 0
        or sequence > 0xFFFFFFFF
        or len(payload) > SESSION_MAXIMUM_PAYLOAD_BYTES
        or (frame_type == 1 and len(payload) != MANIFEST_BYTES)
        or (frame_type == 2 and not 1 <= len(payload) <= SESSION_CHUNK_BYTES)
        or (frame_type == 3 and payload)
    ):
        fail("R2OT frame arguments violate the frozen wire contract")
    header = bytearray(SESSION_HEADER_BYTES)
    header[:4] = b"R2OT"
    header[4] = SESSION_VERSION
    header[5] = frame_type
    struct.pack_into(">I", header, 8, sequence)
    struct.pack_into(">H", header, 12, len(payload))
    return bytes(header) + payload


def _recv_exact(stream: _SocketLike, length: int) -> bytes:
    if length <= 0:
        fail("internal receive length is invalid")
    output = bytearray()
    while len(output) < length:
        block = stream.recv(length - len(output))
        if not block:
            fail("TLS peer closed before the expected protocol frame")
        output.extend(block)
    return bytes(output)


def _send_all(stream: _SocketLike, value: bytes | bytearray) -> None:
    view = memoryview(value)
    sent = 0
    while sent < len(view):
        count = stream.send(view[sent:])
        if count <= 0 or count > len(view) - sent:
            fail("TLS stream failed before the complete protocol frame was sent")
        sent += count


def _validate_tls_peer(
    peer_der: bytes,
    product_ca: x509.Certificate,
    board_id_text: str,
    now: datetime,
) -> None:
    try:
        peer = x509.load_der_x509_certificate(peer_der)
        validate_board_tls_profile(
            peer, product_ca, f"urn:uwb-board:{board_id_text}"
        )
    except (ValueError, BundleValidationError) as error:
        fail(f"TLS board certificate profile rejected: {error}")
    if now.tzinfo is None:
        fail("trusted certificate time must be timezone-aware")
    current = now.astimezone(UTC)
    if not (
        product_ca.not_valid_before_utc <= current < product_ca.not_valid_after_utc
        and peer.not_valid_before_utc <= current < peer.not_valid_after_utc
    ):
        fail("trusted wall clock is outside product CA or board certificate validity")


def _tls_context(product_ca: x509.Certificate) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = False
    context.load_verify_locations(
        cadata=product_ca.public_bytes(serialization.Encoding.PEM).decode("ascii")
    )
    return context


class RescueOtaController:
    def __init__(self) -> None:
        self._seen_challenges: set[bytes] = set()

    def _remember_challenge(self, challenge: Challenge) -> None:
        replay_key = hashlib.sha256(challenge.canonical_context).digest()
        if replay_key in self._seen_challenges:
            fail("server repeated a challenge within this controller run")
        self._seen_challenges.add(replay_key)

    def install(
        self,
        address: str,
        port: int,
        timeout_seconds: float,
        install: ValidatedInstall,
        *,
        now: datetime | None = None,
    ) -> None:
        try:
            remote = str(ipaddress.IPv4Address(address))
        except ipaddress.AddressValueError as error:
            fail(f"rescue address must be an explicit IPv4 address: {error}")
        if type(port) is not int or not 1 <= port <= 65535:
            fail("rescue port must be a plain integer 1..65535")
        if not isinstance(timeout_seconds, (int, float)) or not 1 <= timeout_seconds <= 60:
            fail("timeout must be between 1 and 60 seconds")
        board_id_text = base64.urlsafe_b64encode(
            install.credential.board_id
        ).rstrip(b"=").decode("ascii")
        context = _tls_context(install.product_ca)
        raw: socket.socket | None = None
        tls: ssl.SSLSocket | None = None
        try:
            raw = socket.create_connection((remote, port), timeout=timeout_seconds)
            raw.settimeout(timeout_seconds)
            local_address = raw.getsockname()[0]
            local_ipv4 = int(ipaddress.IPv4Address(local_address))
            tls = context.wrap_socket(raw, server_hostname=None)
            raw = None
            peer = tls.getpeercert(binary_form=True)
            if not peer:
                fail("TLS peer did not provide a board certificate")
            _validate_tls_peer(peer, install.product_ca, board_id_text, now or datetime.now(UTC))
            challenge = decode_challenge(
                _recv_exact(tls, CHALLENGE_BYTES), install.credential, local_ipv4
            )
            self._remember_challenge(challenge)
            authentication = _authentication_frame(
                challenge, install.proof_key
            )
            try:
                _send_all(tls, authentication)
            finally:
                for index in range(len(authentication)):
                    authentication[index] = 0

            sequence = 0
            _send_all(tls, encode_session_frame(1, sequence, install.manifest))
            sequence += 1
            for offset in range(0, len(install.image), SESSION_CHUNK_BYTES):
                _send_all(
                    tls,
                    encode_session_frame(
                        2,
                        sequence,
                        install.image[offset : offset + SESSION_CHUNK_BYTES],
                    ),
                )
                sequence += 1
            _send_all(tls, encode_session_frame(3, sequence, b""))
            completed = _recv_exact(tls, COMPLETED_BYTES)
            validate_completed_frame(completed, challenge.client_id)
            if tls.pending() != 0:
                fail("server sent unexpected application data after RLCO")
            try:
                raw_after_close = tls.unwrap()
            except (OSError, ssl.SSLError) as error:
                fail(f"TLS reciprocal close_notify failed: {error}")
            tls = None
            raw_after_close.close()
        finally:
            if tls is not None:
                tls.close()
            if raw is not None:
                raw.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "검증된 production V5 release를 RangeLink role-2 rescue TLS wire v3로 "
            "한 번에 전송합니다. resume/offline-signing 기능은 제공하지 않습니다."
        )
    )
    parser.add_argument("--address", required=True, help="명시적인 보드 IPv4 주소")
    parser.add_argument("--port", type=int, default=TRANSPORT_PORT)
    parser.add_argument("--release-bundle", required=True, type=Path)
    parser.add_argument("--secure-boot-public-key", required=True, type=Path)
    parser.add_argument("--ota-public-key", required=True, type=Path)
    parser.add_argument(
        "--trusted-builder-authority-public-key", required=True, type=Path
    )
    parser.add_argument("--product-ca-cert", required=True, type=Path)
    parser.add_argument("--maintenance-credential", required=True, type=Path)
    parser.add_argument("--proof-key-file", required=True, type=Path)
    parser.add_argument("--espsecure", type=Path)
    parser.add_argument("--timeout-seconds", type=float, default=15.0)
    args = parser.parse_args(argv)
    try:
        espsecure = locate_tool("espsecure", args.espsecure)
        with validated_install_snapshot(
            release_bundle=args.release_bundle,
            secure_boot_public_key=args.secure_boot_public_key,
            ota_public_key=args.ota_public_key,
            trusted_builder_authority_public_key=(
                args.trusted_builder_authority_public_key
            ),
            product_ca_certificate=args.product_ca_cert,
            maintenance_credential=args.maintenance_credential,
            proof_key_file=args.proof_key_file,
            espsecure=espsecure,
        ) as install:
            RescueOtaController().install(
                args.address,
                args.port,
                args.timeout_seconds,
                install,
            )
            print(success_summary(install))
        return 0
    except (
        RescueClientError,
        OtaReleaseError,
        OSError,
        ssl.SSLError,
        ValueError,
    ) as error:
        print(f"Rescue OTA: FAIL - {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
