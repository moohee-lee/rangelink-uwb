"""P-256, HKDF-SHA256, transcript hashing, and raw-RS helpers."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from .contract import ble
from .errors import CryptoError, ValidationError


P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
SECURITY = ble()["security"]
TRANSCRIPTS = SECURITY["transcripts"]
KEY_SCHEDULE = SECURITY["key_schedule"]


def sha256(*parts: bytes) -> bytes:
    digest = hashlib.sha256()
    for part in parts:
        if not isinstance(part, bytes):
            raise TypeError("hash parts must be bytes")
        digest.update(part)
    return digest.digest()


def domain_bytes(name: str) -> bytes:
    try:
        return TRANSCRIPTS[name]["domain_ascii"].encode("ascii")
    except (KeyError, UnicodeEncodeError) as error:
        raise ValidationError(f"unknown/non-ASCII transcript domain {name}") from error


def domain_hash(name: str, *parts: bytes) -> bytes:
    return sha256(domain_bytes(name), *parts)


def public_key_bytes(key: ec.EllipticCurvePublicKey | ec.EllipticCurvePrivateKey) -> bytes:
    public = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    if not isinstance(public.curve, ec.SECP256R1):
        raise ValidationError("only P-256 keys are allowed")
    return public.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )


def load_public_key(encoded: bytes) -> ec.EllipticCurvePublicKey:
    if not isinstance(encoded, bytes) or len(encoded) != 65 or encoded[:1] != b"\x04":
        raise CryptoError("P-256 public key must be 65-byte SEC1 uncompressed")
    try:
        result = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), encoded)
    except ValueError as error:
        raise CryptoError("P-256 public point is invalid") from error
    if public_key_bytes(result) != encoded:
        raise CryptoError("P-256 public key encoding is non-canonical")
    return result


def fingerprint(key_or_bytes: ec.EllipticCurvePublicKey | ec.EllipticCurvePrivateKey | bytes) -> bytes:
    encoded = key_or_bytes if isinstance(key_or_bytes, bytes) else public_key_bytes(key_or_bytes)
    if len(encoded) != 65:
        raise ValidationError("identity fingerprint requires a P-256 SEC1 public key")
    return sha256(encoded)


def ecdh_shared_secret(
    private_key: ec.EllipticCurvePrivateKey,
    peer_public_key: ec.EllipticCurvePublicKey | bytes,
) -> bytes:
    if not isinstance(private_key.curve, ec.SECP256R1):
        raise ValidationError("ECDH private key must use P-256")
    peer = load_public_key(peer_public_key) if isinstance(peer_public_key, bytes) else peer_public_key
    try:
        secret = private_key.exchange(ec.ECDH(), peer)
    except ValueError as error:
        raise CryptoError("P-256 ECDH failed") from error
    if len(secret) != 32:
        raise CryptoError("P-256 ECDH x-coordinate was not 32 bytes")
    return secret


def sign_raw(private_key: ec.EllipticCurvePrivateKey, preimage: bytes) -> bytes:
    if not isinstance(private_key.curve, ec.SECP256R1):
        raise ValidationError("signature private key must use P-256")
    der = private_key.sign(preimage, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    if s > P256_ORDER // 2:
        s = P256_ORDER - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_raw(
    public_key: ec.EllipticCurvePublicKey | bytes,
    preimage: bytes,
    signature: bytes,
) -> None:
    public = load_public_key(public_key) if isinstance(public_key, bytes) else public_key
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise CryptoError("ECDSA signature must be raw 64-byte r||s")
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        raise CryptoError("ECDSA signature scalar is invalid or not low-S")
    try:
        public.verify(encode_dss_signature(r, s), preimage, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as error:
        raise CryptoError("ECDSA signature verification failed") from error


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if not 0 < length <= 255 * hashlib.sha256().digest_size:
        raise ValidationError("HKDF output length is invalid")
    output, block = bytearray(), b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hashlib.sha256).digest()
        output.extend(block)
        counter += 1
    return bytes(output[:length])


@dataclass(frozen=True)
class KeySchedule:
    client_to_server_write_key: bytes
    server_to_client_write_key: bytes
    secure_channel_id: bytes
    extract_salt: bytes
    hello_transcript_hash: bytes


def derive_key_schedule(
    shared_secret: bytes,
    client_nonce: bytes,
    server_nonce: bytes,
    connection_id: bytes,
    hello_transcript_hash: bytes,
) -> KeySchedule:
    for name, value, size in (
        ("shared secret", shared_secret, 32),
        ("client nonce", client_nonce, 32),
        ("server nonce", server_nonce, 32),
        ("connection ID", connection_id, 4),
        ("hello transcript hash", hello_transcript_hash, 32),
    ):
        if not isinstance(value, bytes) or len(value) != size:
            raise ValidationError(f"{name} must be {size} bytes")
    salt_label = KEY_SCHEDULE["extract_salt"]["domain_ascii"].encode("ascii")
    salt = sha256(salt_label, client_nonce, server_nonce, connection_id, hello_transcript_hash)
    prk = hkdf_extract(salt, shared_secret)
    labels: dict[str, str] = KEY_SCHEDULE["expand_labels_ascii"]
    lengths: dict[str, int] = KEY_SCHEDULE["output_lengths_bytes"]

    def expand(name: str) -> bytes:
        info = labels[name].encode("ascii") + hello_transcript_hash
        return hkdf_expand(prk, info, lengths[name])

    result = KeySchedule(
        expand("client_to_server_write_key"),
        expand("server_to_client_write_key"),
        expand("secure_channel_id"),
        salt,
        hello_transcript_hash,
    )
    if result.client_to_server_write_key == result.server_to_client_write_key:
        raise CryptoError("directional HKDF keys collided")
    return result


def derive_key_schedule_ecdh(
    private_key: ec.EllipticCurvePrivateKey,
    peer_public_key: ec.EllipticCurvePublicKey | bytes,
    **parameters: Any,
) -> KeySchedule:
    return derive_key_schedule(ecdh_shared_secret(private_key, peer_public_key), **parameters)
