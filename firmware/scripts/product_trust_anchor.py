#!/usr/bin/env python3
"""Canonical RangeLink product-CA trust-anchor build artifact helpers."""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from datetime import timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, SignatureAlgorithmOID


TRUST_ANCHOR_MAGIC = b"RLTA"
TRUST_ANCHOR_SCHEMA = 1
TRUST_ANCHOR_HEADER_BYTES = 112
TRUST_ANCHOR_MAX_CERTIFICATE_BYTES = 4096
TRUST_ANCHOR_EVIDENCE_DOMAIN = b"RangeLink-v2/product-trust-anchor-v1\x00"
TRUST_ANCHOR_SECTION = ".rangelink.product_trust_anchor"
TRUST_ANCHOR_RECORD_KEYS = frozenset(
    {
        "certificateDerHex",
        "certificateSha256",
        "evidenceSha256",
        "spkiSha256",
        "trustedTimePolicy",
    }
)
TRUSTED_TIME_POLICY = "trusted-clock-required-fail-closed"
FACTORY_IDENTITY_AUTHORITY_EVIDENCE_DOMAIN = (
    b"RangeLink-v2/factory-identity-authority-v1\x00"
)
FACTORY_IDENTITY_AUTHORITY_PURPOSE = "factory-identity-binding-only"
FACTORY_IDENTITY_AUTHORITY_ALGORITHM = "ECDSA P-256 SHA-256 raw low-S"
FACTORY_IDENTITY_AUTHORITY_RECORD_KEYS = frozenset(
    {
        "algorithm",
        "evidenceSha256",
        "publicKeySec1Hex",
        "purpose",
        "spkiSha256",
    }
)


class ProductTrustAnchorError(RuntimeError):
    """A product trust anchor is malformed or violates the frozen contract."""


def fail(message: str) -> None:
    raise ProductTrustAnchorError(message)


@dataclass(frozen=True)
class FactoryIdentityAuthority:
    """Release-bound public identity for the factory FIB signing key.

    The corresponding private key is deliberately absent from release specs,
    build inputs, and firmware.  It is a distinct offline/HSM-held authority;
    the production spec parser rejects reuse of the TLS product-CA key.
    """

    public_key_sec1: bytes
    spki_der: bytes
    spki_sha256: str
    evidence_sha256: str

    def record(self) -> dict[str, object]:
        return {
            "algorithm": FACTORY_IDENTITY_AUTHORITY_ALGORITHM,
            "evidenceSha256": self.evidence_sha256,
            "publicKeySec1Hex": self.public_key_sec1.hex(),
            "purpose": FACTORY_IDENTITY_AUTHORITY_PURPOSE,
            "spkiSha256": self.spki_sha256,
        }


def factory_identity_authority_from_public_key(
    public_key: ec.EllipticCurvePublicKey,
) -> FactoryIdentityAuthority:
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        fail("factory identity authority public key must use P-256")
    sec1 = public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    if len(sec1) != 65 or sec1[0] != 0x04:
        fail("factory identity authority SEC1 point is not canonical uncompressed P-256")
    spki = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return FactoryIdentityAuthority(
        public_key_sec1=sec1,
        spki_der=spki,
        spki_sha256=_sha256(spki),
        evidence_sha256=_sha256(
            FACTORY_IDENTITY_AUTHORITY_EVIDENCE_DOMAIN + sec1
        ),
    )


def factory_identity_authority_from_record(
    value: object,
) -> FactoryIdentityAuthority:
    if (
        not isinstance(value, dict)
        or frozenset(value) != FACTORY_IDENTITY_AUTHORITY_RECORD_KEYS
    ):
        fail("factory identity authority record key allowlist mismatch")
    sec1_hex = value.get("publicKeySec1Hex")
    if (
        not isinstance(sec1_hex, str)
        or len(sec1_hex) != 130
        or re.fullmatch(r"04[0-9a-f]{128}", sec1_hex) is None
    ):
        fail("factory identity authority publicKeySec1Hex is invalid")
    try:
        public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), bytes.fromhex(sec1_hex)
        )
    except ValueError as error:
        fail(f"factory identity authority public key is invalid: {error}")
    authority = factory_identity_authority_from_public_key(public_key)
    for name in ("spkiSha256", "evidenceSha256"):
        _require_sha256(value.get(name), f"factory identity authority {name}")
    if (
        value.get("algorithm") != FACTORY_IDENTITY_AUTHORITY_ALGORITHM
        or value.get("purpose") != FACTORY_IDENTITY_AUTHORITY_PURPOSE
        or value != authority.record()
    ):
        fail("factory identity authority record differs from its exact public key")
    return authority


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _require_sha256(value: object, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        fail(f"{label} must be lowercase SHA-256 hex")
    return value


def _canonical_certificate(certificate_der: bytes) -> tuple[x509.Certificate, bytes]:
    if not 1 <= len(certificate_der) <= TRUST_ANCHOR_MAX_CERTIFICATE_BYTES:
        fail("product CA certificate DER length is outside 1..4096")
    try:
        certificate = x509.load_der_x509_certificate(certificate_der)
        if certificate.public_bytes(serialization.Encoding.DER) != certificate_der:
            fail("product CA certificate DER is not canonical")
        constraints_extension = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        )
        usage_extension = certificate.extensions.get_extension_for_class(x509.KeyUsage)
        subject_key_identifier = certificate.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        )
        authority_key_identifier = certificate.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        )
    except (ValueError, x509.ExtensionNotFound) as error:
        fail(f"product CA certificate is invalid: {error}")
    if certificate.version is not x509.Version.v3 or certificate.serial_number <= 0:
        fail("product CA certificate must be X.509 v3 with a positive serial number")
    constraints = constraints_extension.value
    usage = usage_extension.value
    if (
        not constraints_extension.critical
        or not constraints.ca
        or constraints.path_length != 0
    ):
        fail("product CA BasicConstraints must be critical CA:TRUE pathLen:0")
    if (
        not usage_extension.critical
        or not usage.digital_signature
        or usage.content_commitment
        or usage.key_encipherment
        or usage.data_encipherment
        or usage.key_agreement
        or not usage.key_cert_sign
        or not usage.crl_sign
    ):
        fail(
            "product CA KeyUsage must be critical exact "
            "digitalSignature/keyCertSign/cRLSign"
        )
    if certificate.subject != certificate.issuer:
        fail("product CA trust anchor must be a self-issued root certificate")
    if certificate.not_valid_after_utc <= certificate.not_valid_before_utc:
        fail("product CA validity interval is invalid")
    if certificate.not_valid_after_utc - certificate.not_valid_before_utc > timedelta(
        days=366 * 20
    ):
        fail("product CA validity interval exceeds the 20-year policy maximum")
    if set(extension.oid for extension in certificate.extensions) != {
        ExtensionOID.BASIC_CONSTRAINTS,
        ExtensionOID.KEY_USAGE,
        ExtensionOID.SUBJECT_KEY_IDENTIFIER,
        ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
    }:
        fail("product CA extension allowlist is invalid")
    if subject_key_identifier.critical or authority_key_identifier.critical:
        fail("product CA SKI/AKI must be noncritical")

    public_key = certificate.public_key()
    signature_hash = certificate.signature_hash_algorithm
    if not isinstance(signature_hash, hashes.SHA256):
        fail("product CA signature hash must be SHA-256")
    if certificate.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA256:
        fail("product CA signature algorithm must be ECDSA-with-SHA256")
    try:
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            if not isinstance(public_key.curve, ec.SECP256R1):
                fail("product CA EC public key must use P-256")
            public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                ec.ECDSA(signature_hash),
            )
        else:
            fail("product CA public key/signature must be P-256 ECDSA")
    except (InvalidSignature, UnsupportedAlgorithm, ValueError) as error:
        fail(f"product CA self-signature verification failed: {error}")

    spki_der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if not spki_der:
        fail("product CA certificate has no public-key identity")
    expected_key_identifier = x509.SubjectKeyIdentifier.from_public_key(
        public_key
    ).digest
    authority = authority_key_identifier.value
    if (
        subject_key_identifier.value.digest != expected_key_identifier
        or authority.key_identifier != expected_key_identifier
        or authority.authority_cert_issuer is not None
        or authority.authority_cert_serial_number is not None
    ):
        fail("product CA SKI/AKI does not match the self-signed public key")
    return certificate, spki_der


@dataclass(frozen=True)
class ProductTrustAnchor:
    certificate_der: bytes
    certificate_sha256: str
    spki_der: bytes
    spki_sha256: str
    evidence_sha256: str

    def record(self) -> dict[str, object]:
        return {
            "certificateDerHex": self.certificate_der.hex(),
            "certificateSha256": self.certificate_sha256,
            "evidenceSha256": self.evidence_sha256,
            "spkiSha256": self.spki_sha256,
            "trustedTimePolicy": TRUSTED_TIME_POLICY,
        }

    def descriptor(self) -> bytes:
        total_length = TRUST_ANCHOR_HEADER_BYTES + len(self.certificate_der)
        return b"".join(
            (
                TRUST_ANCHOR_MAGIC,
                struct.pack(">H", TRUST_ANCHOR_SCHEMA),
                struct.pack(">H", TRUST_ANCHOR_HEADER_BYTES),
                struct.pack(">I", total_length),
                struct.pack(">I", len(self.certificate_der)),
                bytes.fromhex(self.certificate_sha256),
                bytes.fromhex(self.spki_sha256),
                bytes.fromhex(self.evidence_sha256),
                self.certificate_der,
            )
        )


def product_trust_anchor_from_der(certificate_der: bytes) -> ProductTrustAnchor:
    _, spki_der = _canonical_certificate(certificate_der)
    return ProductTrustAnchor(
        certificate_der=certificate_der,
        certificate_sha256=_sha256(certificate_der),
        spki_der=spki_der,
        spki_sha256=_sha256(spki_der),
        evidence_sha256=_sha256(TRUST_ANCHOR_EVIDENCE_DOMAIN + certificate_der),
    )


def product_trust_anchor_from_certificate_bytes(
    encoded: bytes,
) -> ProductTrustAnchor:
    try:
        if encoded.startswith(b"-----BEGIN CERTIFICATE-----"):
            certificate = x509.load_pem_x509_certificate(encoded)
            certificate_der = certificate.public_bytes(serialization.Encoding.DER)
        else:
            certificate_der = encoded
    except ValueError as error:
        fail(f"product CA certificate cannot be decoded: {error}")
    return product_trust_anchor_from_der(certificate_der)


def product_trust_anchor_from_record(value: object) -> ProductTrustAnchor:
    if not isinstance(value, dict) or frozenset(value) != TRUST_ANCHOR_RECORD_KEYS:
        fail("product trust-anchor record key allowlist mismatch")
    certificate_hex = value.get("certificateDerHex")
    if (
        not isinstance(certificate_hex, str)
        or len(certificate_hex) < 2
        or len(certificate_hex) > TRUST_ANCHOR_MAX_CERTIFICATE_BYTES * 2
        or len(certificate_hex) % 2
        or re.fullmatch(r"[0-9a-f]+", certificate_hex) is None
    ):
        fail("product CA certificateDerHex must be canonical lowercase DER hex")
    anchor = product_trust_anchor_from_der(bytes.fromhex(certificate_hex))
    if value.get("trustedTimePolicy") != TRUSTED_TIME_POLICY:
        fail("product trust-anchor trusted-time policy is invalid")
    expected = anchor.record()
    for name in ("certificateSha256", "spkiSha256", "evidenceSha256"):
        _require_sha256(value.get(name), f"product trust anchor {name}")
    if value != expected:
        fail("product trust-anchor record does not match its exact certificate DER")
    return anchor


def parse_product_trust_anchor_descriptor(encoded: bytes) -> ProductTrustAnchor:
    if len(encoded) < TRUST_ANCHOR_HEADER_BYTES:
        fail("product trust-anchor descriptor is truncated")
    if encoded[:4] != TRUST_ANCHOR_MAGIC:
        fail("product trust-anchor descriptor magic is invalid")
    schema, header_length, total_length, certificate_length = struct.unpack_from(
        ">HHII", encoded, 4
    )
    if schema != TRUST_ANCHOR_SCHEMA:
        fail("product trust-anchor descriptor schema is unsupported")
    if header_length != TRUST_ANCHOR_HEADER_BYTES:
        fail("product trust-anchor descriptor header length is invalid")
    if (
        certificate_length < 1
        or certificate_length > TRUST_ANCHOR_MAX_CERTIFICATE_BYTES
        or total_length != TRUST_ANCHOR_HEADER_BYTES + certificate_length
        or len(encoded) != total_length
    ):
        fail("product trust-anchor descriptor length is invalid")
    certificate_der = encoded[TRUST_ANCHOR_HEADER_BYTES:]
    anchor = product_trust_anchor_from_der(certificate_der)
    if encoded[16:48] != bytes.fromhex(anchor.certificate_sha256):
        fail("product trust-anchor descriptor certificate digest mismatch")
    if encoded[48:80] != bytes.fromhex(anchor.spki_sha256):
        fail("product trust-anchor descriptor SPKI digest mismatch")
    if encoded[80:112] != bytes.fromhex(anchor.evidence_sha256):
        fail("product trust-anchor descriptor evidence digest mismatch")
    return anchor


def find_exact_product_trust_anchor_descriptor(
    image: bytes,
) -> tuple[ProductTrustAnchor, bytes]:
    offsets: list[int] = []
    cursor = 0
    while True:
        offset = image.find(TRUST_ANCHOR_MAGIC, cursor)
        if offset < 0:
            break
        offsets.append(offset)
        cursor = offset + 1
    if len(offsets) != 1:
        fail(
            "firmware must contain exactly one product trust-anchor magic, "
            f"found {len(offsets)}"
        )
    offset = offsets[0]
    if offset + 16 > len(image):
        fail("product trust-anchor descriptor header is truncated in firmware")
    total_length = struct.unpack_from(">I", image, offset + 8)[0]
    if total_length < TRUST_ANCHOR_HEADER_BYTES or offset + total_length > len(image):
        fail("product trust-anchor descriptor extends beyond firmware")
    descriptor = image[offset : offset + total_length]
    return parse_product_trust_anchor_descriptor(descriptor), descriptor


def generated_product_trust_anchor_header(
    anchor: ProductTrustAnchor,
    factory_identity_authority: FactoryIdentityAuthority,
) -> bytes:
    descriptor = anchor.descriptor()
    rows: list[str] = []
    for cursor in range(0, len(descriptor), 12):
        block = descriptor[cursor : cursor + 12]
        rows.append("    " + ", ".join(f"0x{byte:02x}" for byte in block) + ",")
    authority_rows: list[str] = []
    for cursor in range(0, len(factory_identity_authority.public_key_sec1), 12):
        block = factory_identity_authority.public_key_sec1[cursor : cursor + 12]
        authority_rows.append(
            "    " + ", ".join(f"0x{byte:02x}" for byte in block) + ","
        )
    authority_spki_rows: list[str] = []
    authority_spki = bytes.fromhex(factory_identity_authority.spki_sha256)
    for cursor in range(0, len(authority_spki), 12):
        block = authority_spki[cursor : cursor + 12]
        authority_spki_rows.append(
            "    " + ", ".join(f"0x{byte:02x}" for byte in block) + ","
        )
    authority_evidence_rows: list[str] = []
    authority_evidence = bytes.fromhex(factory_identity_authority.evidence_sha256)
    for cursor in range(0, len(authority_evidence), 12):
        block = authority_evidence[cursor : cursor + 12]
        authority_evidence_rows.append(
            "    " + ", ".join(f"0x{byte:02x}" for byte in block) + ","
        )
    text = "\n".join(
        (
            "#pragma once",
            "",
            "#include <stddef.h>",
            "#include <stdint.h>",
            "",
            "namespace rangelink {",
            "namespace production {",
            "",
            "__attribute__((used, aligned(4), section(\".rangelink.product_trust_anchor\")))",
            "inline constexpr uint8_t kCompiledProductTrustAnchorDescriptor[] = {",
            *rows,
            "};",
            "inline constexpr size_t kCompiledProductTrustAnchorDescriptorSize =",
            "    sizeof(kCompiledProductTrustAnchorDescriptor);",
            "",
            "// Purpose-limited factory identity authority. Its private key is",
            "// offline/HSM-held and must be distinct from the TLS product CA.",
            "__attribute__((used, aligned(4), section(\".rangelink.product_trust_anchor\")))",
            "inline constexpr uint8_t kCompiledFactoryIdentityAuthorityPublicKey[] = {",
            *authority_rows,
            "};",
            "inline constexpr uint8_t kCompiledFactoryIdentityAuthoritySpkiSha256[] = {",
            *authority_spki_rows,
            "};",
            "inline constexpr uint8_t kCompiledFactoryIdentityAuthorityEvidenceSha256[] = {",
            *authority_evidence_rows,
            "};",
            "",
            "} // namespace production",
            "} // namespace rangelink",
            "",
        )
    )
    return text.encode("ascii")
