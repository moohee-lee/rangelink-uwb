#!/usr/bin/env python3
"""Prepare and assemble manufacturer-signed Android onboarding claims.

The tool never reads a private key. ``prepare`` binds an exact binary claim to
an already sealed factory bundle. An offline, purpose-limited manufacturer HSM
signs the emitted payload with SHA-256/ECDSA. ``assemble`` accepts only a
canonical low-S raw P-256 signature, verifies it, and converts it to the DER
signature consumed by the Android ``rlc1`` verifier.

No command in this module accesses a board, serial port, network, or HSM.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


SCHEMA = 1
DOMAIN = "RangeLink-v2/android-onboarding-claim-request-v1"
MAGIC = b"RLC1"
VERSION = 1
PRODUCT_CODE = 1
PROVENANCE_FACTORY_QR = 1
FIXED_PAYLOAD_BYTES = 112
SOFT_AP_PASSWORD_BYTES = 24
P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)
ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{22}")
HEX_64_PATTERN = re.compile(r"[0-9a-f]{64}")
SOFT_AP_SSID_PATTERN = re.compile(r"RL-SETUP-[0-9A-F]{6}")
SOFT_AP_PASSWORD_PATTERN = re.compile(r"[A-Za-z0-9_-]{24}")
REQUEST_FIELDS = {
    "baseFactoryBundleJsonSha256",
    "boardId",
    "domain",
    "payloadBase64Url",
    "schema",
    "signatureAlgorithm",
    "signaturePreimageSha256",
}


class AndroidOnboardingClaimError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise AndroidOnboardingClaimError(message)


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def decode_base64url(value: object, label: str) -> bytes:
    if not isinstance(value, str) or not value or re.search(r"[^A-Za-z0-9_-]", value):
        fail(f"{label} is not canonical base64url")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (TypeError, ValueError) as error:
        fail(f"{label} is invalid: {error}")
    if base64url(decoded) != value:
        fail(f"{label} is not canonical base64url")
    return decoded


def decode_board_id(value: object) -> bytes:
    if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
        fail("board ID is invalid")
    decoded = decode_base64url(value, "board ID")
    if len(decoded) != 16 or not any(decoded):
        fail("board ID must be nonzero 16 bytes")
    return decoded


def read_regular(path: Path, label: str, maximum: int) -> bytes:
    if path.is_symlink():
        fail(f"{label} must not be a symlink")
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        )
    except OSError as error:
        fail(f"{label} cannot be opened: {error}")
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or before.st_size <= 0
            or before.st_size > maximum
            or before.st_mode & 0o022
        ):
            fail(f"{label} must be a bounded caller-owned non-writable regular file")
        value = bytearray()
        while len(value) < before.st_size:
            block = os.read(descriptor, before.st_size - len(value))
            if not block:
                fail(f"{label} was truncated while reading")
            value.extend(block)
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev,
            item.st_ino,
            item.st_size,
            item.st_mtime_ns,
            item.st_ctime_ns,
        )
        if identity(before) != identity(after):
            fail(f"{label} changed while reading")
        return bytes(value)
    finally:
        os.close(descriptor)


def write_fresh(path: Path, value: bytes, mode: int) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        offset = 0
        while offset < len(value):
            offset += os.write(descriptor, value[offset:])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    if read_regular(path, f"output {path.name}", len(value)) != value:
        fail(f"output readback differs: {path.name}")


def artifact(
    bundle: Path,
    manifest: dict[str, Any],
    relative: str,
    maximum: int,
) -> bytes:
    artifacts = manifest.get("artifacts")
    metadata = artifacts.get(relative) if isinstance(artifacts, dict) else None
    if not isinstance(metadata, dict) or set(metadata) != {"sensitivity", "sha256", "size"}:
        fail(f"sealed bundle artifact metadata is missing: {relative}")
    expected_size = metadata.get("size")
    expected_sha = metadata.get("sha256")
    if (
        type(expected_size) is not int
        or expected_size <= 0
        or expected_size > maximum
        or not isinstance(expected_sha, str)
        or not HEX_64_PATTERN.fullmatch(expected_sha)
    ):
        fail(f"sealed bundle artifact metadata is invalid: {relative}")
    expected_sensitivity = "secret" if relative.startswith("private/") else "public"
    if metadata.get("sensitivity") != expected_sensitivity:
        fail(f"sealed bundle artifact sensitivity differs: {relative}")
    value = read_regular(bundle / relative, relative, maximum)
    if len(value) != expected_size or hashlib.sha256(value).hexdigest() != expected_sha:
        fail(f"sealed bundle artifact differs from manifest: {relative}")
    return value


def load_bundle(bundle: Path) -> tuple[dict[str, Any], bytes]:
    if bundle.is_symlink() or not bundle.is_dir():
        fail("base factory bundle must be a real directory")
    manifest_bytes = read_regular(
        bundle / "factory-bundle.json", "factory bundle manifest", 4 * 1024 * 1024
    )
    try:
        manifest = json.loads(manifest_bytes)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"factory bundle manifest is invalid: {error}")
    if (
        not isinstance(manifest, dict)
        or manifest.get("status") != "prepared-not-flashed"
        or manifest.get("schema") != 1
        or manifest.get("hardwareMutationsPerformed") is not False
    ):
        fail("factory bundle is not an exact prepared, non-flashed bundle")
    board_id = manifest.get("boardId")
    decode_board_id(board_id)
    if bundle.name != board_id:
        fail("factory bundle directory does not match its board ID")
    return manifest, manifest_bytes


def bundle_claim_material(
    bundle: Path, manifest: dict[str, Any]
) -> tuple[str, bytes, bytes, bytes, bytes]:
    board_id_text = str(manifest["boardId"])
    board_id = decode_board_id(board_id_text)
    identity_public = artifact(
        bundle, manifest, "public/board-identity-public.bin", 1024
    )
    if len(identity_public) != 65 or identity_public[0] != 0x04:
        fail("board identity public key is not uncompressed P-256")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), identity_public)
    except ValueError as error:
        fail(f"board identity public key is invalid: {error}")
    fingerprint = hashlib.sha256(identity_public).digest()
    tls_certificate = artifact(bundle, manifest, "public/board-tls.der", 64 * 1024)
    tls_digest = hashlib.sha256(tls_certificate).digest()
    label_bytes = artifact(bundle, manifest, "private/device-label.json", 64 * 1024)
    try:
        label = json.loads(label_bytes)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"device label is invalid: {error}")
    try:
        soft_ap = label["wifiProvisioning"]["softAp"]
        ssid = soft_ap["serviceName"]
        password = soft_ap["password"]
    except (KeyError, TypeError) as error:
        fail(f"device label SoftAP claim is missing: {error}")
    if (
        label.get("schema") != 3
        or label.get("boardId") != board_id_text
        or label.get("boardIdentityFingerprintSha256") != fingerprint.hex()
        or label.get("boardTlsCertificateSha256") != tls_digest.hex()
        or manifest.get("boardIdentityFingerprintSha256") != fingerprint.hex()
        or manifest.get("boardTlsCertificateSha256") != tls_digest.hex()
    ):
        fail("device label identity differs from sealed factory artifacts")
    if (
        not isinstance(ssid, str)
        or not SOFT_AP_SSID_PATTERN.fullmatch(ssid)
        or not isinstance(password, str)
        or not SOFT_AP_PASSWORD_PATTERN.fullmatch(password)
        or soft_ap.get("authentication") != "WPA2-PSK"
        or soft_ap.get("transport") != "HTTPS"
    ):
        fail("device label SoftAP profile is invalid")
    return (
        board_id_text,
        board_id,
        fingerprint,
        tls_digest,
        ssid.encode("ascii") + b"\x00" + password.encode("ascii"),
    )


def build_payload(bundle: Path, now_epoch_ms: int | None = None) -> tuple[bytes, str, str]:
    manifest, manifest_bytes = load_bundle(bundle)
    board_id_text, board_id, fingerprint, tls_digest, setup = bundle_claim_material(
        bundle, manifest
    )
    ssid_bytes, password_bytes = setup.split(b"\x00", 1)
    issued_at = int(time.time() * 1000) if now_epoch_ms is None else now_epoch_ms
    if issued_at < 1_704_067_200_000 or issued_at > 0x7FFFFFFFFFFFFFFF:
        fail("claim issue time is outside the supported epoch range")
    claim_id = os.urandom(16)
    if not any(claim_id):
        fail("operating-system CSPRNG returned an all-zero claim ID")
    payload = b"".join(
        (
            MAGIC,
            bytes((VERSION, PRODUCT_CODE, PROVENANCE_FACTORY_QR, 0)),
            board_id,
            fingerprint,
            tls_digest,
            claim_id,
            struct.pack(">Q", issued_at),
            bytes((len(ssid_bytes),)),
            ssid_bytes,
            bytes((len(password_bytes),)),
            password_bytes,
        )
    )
    if len(payload) != FIXED_PAYLOAD_BYTES + 1 + len(ssid_bytes) + 1 + SOFT_AP_PASSWORD_BYTES:
        fail("Android onboarding claim payload size invariant failed")
    return payload, board_id_text, hashlib.sha256(manifest_bytes).hexdigest()


def validate_payload_against_bundle(
    payload: bytes, bundle: Path, manifest: dict[str, Any]
) -> None:
    board_id_text, board_id, fingerprint, tls_digest, setup = bundle_claim_material(
        bundle, manifest
    )
    ssid, password = setup.split(b"\x00", 1)
    if (
        len(payload) != FIXED_PAYLOAD_BYTES + 1 + len(ssid) + 1 + len(password)
        or payload[:8]
        != MAGIC + bytes((VERSION, PRODUCT_CODE, PROVENANCE_FACTORY_QR, 0))
        or payload[8:24] != board_id
        or payload[24:56] != fingerprint
        or payload[56:88] != tls_digest
        or not any(payload[88:104])
        or struct.unpack_from(">Q", payload, 104)[0] < 1_704_067_200_000
        or payload[112] != len(ssid)
        or payload[113 : 113 + len(ssid)] != ssid
        or payload[113 + len(ssid)] != len(password)
        or payload[114 + len(ssid) :] != password
        or manifest.get("boardId") != board_id_text
    ):
        fail("Android onboarding claim payload differs from sealed factory bundle")


def prepare(args: argparse.Namespace) -> None:
    payload, board_id, bundle_sha = build_payload(args.base_bundle.resolve(strict=True))
    request = {
        "baseFactoryBundleJsonSha256": bundle_sha,
        "boardId": board_id,
        "domain": DOMAIN,
        "payloadBase64Url": base64url(payload),
        "schema": SCHEMA,
        "signatureAlgorithm": "SHA256withECDSA-P256-raw-low-S",
        "signaturePreimageSha256": hashlib.sha256(payload).hexdigest(),
    }
    write_fresh(args.output_request, canonical_json(request), 0o600)


def load_request(path: Path) -> tuple[dict[str, Any], bytes]:
    encoded = read_regular(path, "Android onboarding claim request", 4096)
    try:
        request = json.loads(encoded)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"Android onboarding claim request is invalid: {error}")
    if (
        not isinstance(request, dict)
        or set(request) != REQUEST_FIELDS
        or canonical_json(request) != encoded
        or request.get("schema") != SCHEMA
        or request.get("domain") != DOMAIN
        or request.get("signatureAlgorithm") != "SHA256withECDSA-P256-raw-low-S"
        or not HEX_64_PATTERN.fullmatch(str(request.get("baseFactoryBundleJsonSha256")))
    ):
        fail("Android onboarding claim request is not exact canonical schema 1")
    board_id = decode_board_id(request.get("boardId"))
    payload = decode_base64url(request.get("payloadBase64Url"), "claim payload")
    if (
        len(payload) < FIXED_PAYLOAD_BYTES + 2 + SOFT_AP_PASSWORD_BYTES
        or payload[:8] != MAGIC + bytes((VERSION, PRODUCT_CODE, PROVENANCE_FACTORY_QR, 0))
        or payload[8:24] != board_id
        or request.get("signaturePreimageSha256") != hashlib.sha256(payload).hexdigest()
    ):
        fail("Android onboarding claim request payload binding differs")
    return request, payload


def load_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    value = read_regular(path, "manufacturer claim authority", 64 * 1024)
    loaders = (serialization.load_der_public_key, serialization.load_pem_public_key)
    key: object | None = None
    for loader in loaders:
        try:
            key = loader(value)
            break
        except (TypeError, ValueError):
            continue
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        fail("manufacturer claim authority must be a P-256 public key")
    return key


def assemble(args: argparse.Namespace) -> None:
    request, payload = load_request(args.request)
    manifest, manifest_bytes = load_bundle(args.base_bundle.resolve(strict=True))
    if (
        manifest.get("boardId") != request["boardId"]
        or hashlib.sha256(manifest_bytes).hexdigest()
        != request["baseFactoryBundleJsonSha256"]
    ):
        fail("factory bundle changed after the claim request was prepared")
    validate_payload_against_bundle(payload, args.base_bundle.resolve(strict=True), manifest)
    signature_text = read_regular(args.signature, "manufacturer claim signature", 1024)
    if not re.fullmatch(rb"[0-9a-f]{128}\n?", signature_text):
        fail("manufacturer claim signature must be canonical raw lowercase P-256 hex")
    raw_signature = bytes.fromhex(signature_text.strip().decode("ascii"))
    r = int.from_bytes(raw_signature[:32], "big")
    s = int.from_bytes(raw_signature[32:], "big")
    if r == 0 or r >= P256_ORDER or s == 0 or s > P256_ORDER // 2:
        fail("manufacturer claim signature is not canonical low-S P-256")
    der_signature = encode_dss_signature(r, s)
    authority = load_public_key(args.manufacturer_claim_authority)
    try:
        authority.verify(der_signature, payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as error:
        raise AndroidOnboardingClaimError(
            "manufacturer claim signature is invalid"
        ) from error
    authority_der = authority.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    compact = f"rlc1.{base64url(payload)}.{base64url(der_signature)}\n".encode("ascii")
    output = args.output_dir
    if output.exists() or output.is_symlink():
        fail("claim output directory must not already exist")
    output.mkdir(mode=0o700, parents=False)
    try:
        write_fresh(
            output / "private/android-onboarding-claim.txt", compact, 0o600
        )
        write_fresh(
            output / "public/manufacturer-claim-public-key.der", authority_der, 0o644
        )
        receipt = {
            "baseFactoryBundleJsonSha256": request["baseFactoryBundleJsonSha256"],
            "boardId": request["boardId"],
            "claimSha256": hashlib.sha256(compact).hexdigest(),
            "manufacturerClaimAuthoritySpkiSha256": hashlib.sha256(
                authority_der
            ).hexdigest(),
            "payloadSha256": hashlib.sha256(payload).hexdigest(),
            "schema": SCHEMA,
        }
        write_fresh(
            output / "android-onboarding-claim-receipt.json",
            canonical_json(receipt),
            0o600,
        )
    except Exception:
        if output.exists():
            shutil.rmtree(output)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--base-bundle", required=True, type=Path)
    prepare_parser.add_argument("--output-request", required=True, type=Path)
    assemble_parser = subparsers.add_parser("assemble")
    assemble_parser.add_argument("--base-bundle", required=True, type=Path)
    assemble_parser.add_argument("--request", required=True, type=Path)
    assemble_parser.add_argument("--signature", required=True, type=Path)
    assemble_parser.add_argument(
        "--manufacturer-claim-authority", required=True, type=Path
    )
    assemble_parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args)
    else:
        assemble(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
