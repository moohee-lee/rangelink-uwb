#!/usr/bin/env python3
"""Validate a generated RangeLink factory bundle without touching hardware."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import (
    ExtendedKeyUsageOID,
    ExtensionOID,
    NameOID,
    SignatureAlgorithmOID,
)

from product_trust_anchor import (
    ProductTrustAnchorError,
    product_trust_anchor_from_certificate_bytes,
)
from ota_release_common import OtaReleaseError, _read_integrity_file
from factory_nvs_semantics import (
    FactoryNvsSemanticError,
    parse_factory_plaintext_nvs,
)
from factory_release_binding import (
    FactoryDryRunError,
    factory_release_binding_sha256,
    parse_factory_release_binding,
    validate_approved_factory_release,
    validate_factory_release_build_binding,
)
from factory_dry_run_common import locate_tool
from prepare_factory_bundle import (
    FactoryPreparationError,
    MIGRATION_SEED_OUTPUTS,
    _build_factory_state_binary,
    build_migration_seed_tool,
)


SCHEMA = 1
MANIFEST_KEYS = {
    "approvedRelease",
    "artifacts",
    "boardEpoch",
    "boardId",
    "boardIdentityFingerprintSha256",
    "boardTlsCertificateSha256",
    "createdAt",
    "decryptedNvsSha256",
    "flashLayout",
    "factoryReleaseBindingSha256",
    "generator",
    "generatorVersion",
    "hardwareMutationsPerformed",
    "initialState",
    "initialStateSha256",
    "minimumSecureVersion",
    "migrationSeed",
    "productCaSha256",
    "productCaSpkiSha256",
    "productTrustAnchorEvidenceSha256",
    "recoveryPublicKeySha256",
    "releaseSpecSha256",
    "remainingExternalGates",
    "schema",
    "softwareVersion",
    "status",
    "wifiSetupSecretSha256",
}
ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{22}")
PAIRING_PATTERN = re.compile(
    r"rl1\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{22})\."
    r"([A-Za-z0-9_-]{22})\.([0-9a-f]{64})"
)
RECOVERY_PATTERN = re.compile(
    r"rlr1\.([A-Za-z0-9_-]{22})\.([0-9a-f]{64})\.([A-Za-z0-9_-]{43})"
)
NVS_KEYS_OFFSET = 0x17000
NVS_KEYS_SIZE = 0x1000
PROTECTED_NVS_OFFSET = 0x830000
PROTECTED_NVS_SIZE = 0x40000
P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)
BUNDLE_ARTIFACT_FILES = frozenset(
    {
        "public/product-root-ca.pem",
        "public/product-root-ca.der",
        "public/approved-compatibility.sbv2.bin",
        "public/ota-update-public.bin",
        "public/board-tls.pem",
        "public/board-tls.der",
        "public/board-id.txt",
        "public/board-identity-public.bin",
        "public/board-identity-fingerprint.txt",
        "public/owner-recovery-public.spki.der",
        "public/owner-recovery-public-sha256.txt",
        "private/nvs-keys.bin",
        "private/rangelink-nvs.bin",
        "private/migration-seed/migration-authority-root-a.bin",
        "private/migration-seed/migration-authority-commit-a.bin",
        "private/migration-seed/migration-authority-commit-b.bin",
        "private/migration-seed/migration-lifecycle-a.bin",
        "private/migration-seed/migration-lifecycle-b.bin",
        "private/migration-seed-source-manifest.json",
        "private/factory-state-source-manifest.json",
        "private/pairing-qr-payload.txt",
        "private/owner-recovery-private.bin",
        "private/owner-recovery-qr-payload.txt",
        "private/device-label.json",
    }
)


class BundleValidationError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise BundleValidationError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def decode_id(value: object, label: str) -> bytes:
    if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
        fail(f"{label} must be a 22-character unpadded base64url identifier")
    try:
        decoded = base64.urlsafe_b64decode(value + "==")
    except (ValueError, TypeError) as error:
        fail(f"{label} is not valid base64url: {error}")
    if len(decoded) != 16 or not any(decoded):
        fail(f"{label} must decode to nonzero 16 bytes")
    canonical = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if value != canonical:
        fail(f"{label} must use canonical unpadded base64url")
    return decoded


def safe_artifact_path(bundle: Path, relative: object) -> Path:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        fail(f"unsafe artifact path: {relative!r}")
    candidate = bundle / relative
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        fail(f"artifact is missing: {relative}: {error}")
    if not resolved.is_relative_to(bundle):
        fail(f"artifact escapes bundle: {relative}")
    if candidate.is_symlink() or not resolved.is_file():
        fail(f"artifact must be a regular non-symlink file: {relative}")
    return resolved


def run_checked(command: list[str]) -> None:
    completed = subprocess.run(command, text=True, capture_output=True, check=False)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "no diagnostic"
        fail(f"command failed: {command[0]}: {detail}")


def certificate_uri_sans(certificate: x509.Certificate) -> list[str]:
    try:
        san = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except x509.ExtensionNotFound:
        return []
    return san.get_values_for_type(x509.UniformResourceIdentifier)


def validate_board_tls_profile(
    leaf: x509.Certificate,
    ca: x509.Certificate,
    expected_uri: str,
) -> None:
    if leaf.version is not x509.Version.v3 or leaf.serial_number <= 0:
        fail("board TLS certificate must be X.509 v3 with a positive serial")
    expected_board_id = expected_uri.removeprefix("urn:uwb-board:")
    expected_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RangeLink"),
            x509.NameAttribute(
                NameOID.ORGANIZATIONAL_UNIT_NAME, "PREPRODUCTION Device"
            ),
            x509.NameAttribute(NameOID.COMMON_NAME, expected_board_id),
        ]
    )
    if leaf.subject != expected_subject:
        fail("board TLS subject does not match the frozen board identity profile")
    if leaf.issuer != ca.subject:
        fail("board TLS issuer does not match product CA subject")
    if not isinstance(leaf.signature_hash_algorithm, hashes.SHA256):
        fail("board TLS certificate signature must use ECDSA with SHA-256")
    if leaf.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA256:
        fail("board TLS signature algorithm must be ECDSA-with-SHA256")
    ca_public = ca.public_key()
    if not isinstance(ca_public, ec.EllipticCurvePublicKey) or not isinstance(
        ca_public.curve, ec.SECP256R1
    ):
        fail("product CA must use the frozen P-256 profile")
    try:
        ca_public.verify(
            leaf.signature,
            leaf.tbs_certificate_bytes,
            ec.ECDSA(leaf.signature_hash_algorithm),
        )
    except InvalidSignature:
        fail("board TLS certificate signature is invalid")
    if not isinstance(leaf.public_key(), ec.EllipticCurvePublicKey) or not isinstance(
        leaf.public_key().curve, ec.SECP256R1
    ):
        fail("board TLS certificate must use a P-256 public key")
    try:
        basic = leaf.extensions.get_extension_for_class(x509.BasicConstraints)
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage)
        extended = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        subject_key_identifier = leaf.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        )
        authority_key_identifier = leaf.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        )
    except x509.ExtensionNotFound as error:
        fail(f"board TLS certificate is missing a required extension: {error}")
    if not basic.critical or basic.value.ca or basic.value.path_length is not None:
        fail("board TLS BasicConstraints must be critical CA:FALSE")
    key_usage = usage.value
    if (
        not usage.critical
        or not key_usage.digital_signature
        or key_usage.content_commitment
        or key_usage.key_encipherment
        or key_usage.data_encipherment
        or key_usage.key_agreement
        or key_usage.key_cert_sign
        or key_usage.crl_sign
    ):
        fail("board TLS KeyUsage must be critical digitalSignature-only")
    if extended.critical or list(extended.value) != [ExtendedKeyUsageOID.SERVER_AUTH]:
        fail("board TLS EKU must be noncritical exact serverAuth-only")
    general_names = list(san.value)
    if (
        san.critical
        or len(general_names) != 1
        or not isinstance(general_names[0], x509.UniformResourceIdentifier)
        or general_names[0].value != expected_uri
    ):
        fail("board TLS SAN must be one noncritical exact board-ID URI")
    if set(extension.oid for extension in leaf.extensions) != {
        ExtensionOID.BASIC_CONSTRAINTS,
        ExtensionOID.KEY_USAGE,
        ExtensionOID.EXTENDED_KEY_USAGE,
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
        ExtensionOID.SUBJECT_KEY_IDENTIFIER,
        ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
    }:
        fail("board TLS certificate extension allowlist is invalid")
    if subject_key_identifier.critical or authority_key_identifier.critical:
        fail("board TLS SKI/AKI must be noncritical")
    expected_leaf_ski = x509.SubjectKeyIdentifier.from_public_key(
        leaf.public_key()
    ).digest
    expected_ca_aki = x509.SubjectKeyIdentifier.from_public_key(ca.public_key()).digest
    authority = authority_key_identifier.value
    if (
        subject_key_identifier.value.digest != expected_leaf_ski
        or authority.key_identifier != expected_ca_aki
        or authority.authority_cert_issuer is not None
        or authority.authority_cert_serial_number is not None
    ):
        fail("board TLS SKI/AKI does not match the leaf/product CA keys")
    if (
        leaf.not_valid_before_utc < ca.not_valid_before_utc
        or leaf.not_valid_after_utc > ca.not_valid_after_utc
        or leaf.not_valid_after_utc <= leaf.not_valid_before_utc
        or leaf.not_valid_after_utc - leaf.not_valid_before_utc
        > timedelta(days=825, minutes=5)
    ):
        fail("board TLS validity is outside the CA and 825-day profile")


def validate_bundle(bundle_path: Path) -> dict[str, object]:
    if bundle_path.is_symlink():
        fail("bundle directory must not be a symlink")
    bundle = bundle_path.resolve(strict=True)
    if not bundle.is_dir():
        fail("bundle path must be a directory")
    bundle_status = bundle.stat()
    bundle_mode = stat.S_IMODE(bundle_status.st_mode)
    if bundle_status.st_uid != os.getuid() or bundle_mode != 0o700:
        fail("bundle directory must be owned by this user with mode 700")
    manifest_path = bundle / "factory-bundle.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        fail("factory-bundle.json is missing")
    if stat.S_IMODE(manifest_path.stat().st_mode) & 0o077:
        fail("factory-bundle.json must not be accessible by group/others")
    try:
        _, manifest_bytes = _read_integrity_file(
            manifest_path,
            "factory bundle manifest",
            maximum=2 * 1024 * 1024,
            private=True,
        )
        manifest = json.loads(manifest_bytes)
    except (OtaReleaseError, OSError, UnicodeError, json.JSONDecodeError) as error:
        fail(f"factory-bundle.json is invalid: {error}")
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_KEYS:
        fail("factory bundle manifest key allowlist mismatch")
    if type(manifest.get("schema")) is not int or manifest.get("schema") != SCHEMA:
        fail(f"unsupported factory bundle schema: {manifest.get('schema')!r}")
    if manifest.get("status") != "prepared-not-flashed":
        fail("bundle status must remain prepared-not-flashed")
    if manifest.get("hardwareMutationsPerformed") is not False:
        fail("bundle must attest that no hardware mutation was performed")
    minimum_secure_version = manifest.get("minimumSecureVersion")
    if (
        type(minimum_secure_version) is not int
        or minimum_secure_version < 1
        or minimum_secure_version > 32
    ):
        fail("factory bundle minimumSecureVersion must be a plain ESP32 value 1..32")
    software_version = manifest.get("softwareVersion")
    if (
        not isinstance(software_version, str)
        or not re.fullmatch(r"[1-9][0-9]{0,19}", software_version)
        or int(software_version) > 0xFFFFFFFFFFFFFFFF
    ):
        fail("factory bundle softwareVersion must be canonical uint64 text")

    board_id = manifest.get("boardId")
    board_id_bytes = decode_id(board_id, "boardId")
    board_epoch_text = manifest.get("boardEpoch")
    if (
        not isinstance(board_epoch_text, str)
        or re.fullmatch(r"[1-9][0-9]{0,19}", board_epoch_text) is None
        or int(board_epoch_text) > 0xFFFFFFFFFFFFFFFF
    ):
        fail("factory bundle boardEpoch must be canonical nonzero uint64 text")
    board_epoch = int(board_epoch_text)
    if bundle.name != board_id:
        fail("bundle directory name must equal manifest boardId")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict) or frozenset(artifacts) != BUNDLE_ARTIFACT_FILES:
        fail("manifest artifact allowlist mismatch")
    artifact_paths: dict[str, Path] = {}
    artifact_values: dict[str, bytes] = {}
    for relative, metadata in artifacts.items():
        path = safe_artifact_path(bundle, relative)
        if not isinstance(metadata, dict) or set(metadata) != {
            "sensitivity",
            "sha256",
            "size",
        }:
            fail(f"artifact metadata is invalid: {relative}")
        expected_size = metadata.get("size")
        expected_sha = metadata.get("sha256")
        if (
            type(expected_size) is not int
            or expected_size <= 0
            or expected_size > 16 * 1024 * 1024
        ):
            fail(f"artifact size is invalid: {relative}")
        expected_sensitivity = (
            "secret" if relative.startswith("private/") else "public"
        )
        if metadata.get("sensitivity") != expected_sensitivity:
            fail(f"artifact sensitivity is invalid: {relative}")
        if not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            fail(f"artifact SHA-256 is invalid: {relative}")
        try:
            _, captured = _read_integrity_file(
                path,
                f"factory bundle artifact {relative}",
                maximum=expected_size,
                private=relative.startswith("private/"),
            )
        except OtaReleaseError as error:
            fail(str(error))
        if len(captured) != expected_size or hashlib.sha256(captured).hexdigest() != expected_sha:
            fail(f"artifact hash/size mismatch: {relative}")
        if relative.startswith("private/") and stat.S_IMODE(path.stat().st_mode) & 0o077:
            fail(f"private artifact has group/world permissions: {relative}")
        artifact_paths[relative] = path
        artifact_values[relative] = captured
    discovered_files = {
        path.relative_to(bundle).as_posix()
        for path in bundle.rglob("*")
        if path.is_file() and path != manifest_path
    }
    unexpected = discovered_files - artifact_paths.keys()
    if unexpected:
        fail("unlisted artifact(s) present: " + ", ".join(sorted(unexpected)))
    private_directory = bundle / "private"
    if private_directory.is_symlink() or not private_directory.is_dir():
        fail("private artifact directory is missing")
    private_status = private_directory.stat()
    if private_status.st_uid != os.getuid() or stat.S_IMODE(
        private_status.st_mode
    ) != 0o700:
        fail("private artifact directory must be owned by this user with mode 700")
    for path in bundle.rglob("*"):
        if path.is_symlink():
            fail(f"symlink is forbidden in bundle: {path.relative_to(bundle)}")
        if path.is_dir() and (
            path.stat().st_uid != os.getuid()
            or stat.S_IMODE(path.stat().st_mode) != 0o700
        ):
            fail(f"bundle directory must be current-user mode 700: {path.relative_to(bundle)}")
        if path.is_file() and ("PRIVATE KEY" in path.name.upper() or path.suffix == ".key"):
            fail(f"plaintext private-key file is forbidden: {path.relative_to(bundle)}")
        if path.is_file() and path.stat().st_size <= 1024 * 1024:
            relative = path.relative_to(bundle).as_posix()
            contents = (
                manifest_bytes
                if relative == "factory-bundle.json"
                else artifact_values[relative]
            )
            if re.search(br"-----BEGIN [^-\r\n]*PRIVATE KEY-----", contents):
                fail(
                    "plaintext PEM private key is forbidden: "
                    f"{path.relative_to(bundle)}"
                )

    board_id_file = artifact_values["public/board-id.txt"].decode("ascii").strip()
    if board_id_file != board_id:
        fail("public board-id.txt does not match manifest boardId")

    ca_pem_value = artifact_values["public/product-root-ca.pem"]
    ca_der_value = artifact_values["public/product-root-ca.der"]
    leaf_pem_value = artifact_values["public/board-tls.pem"]
    ca = x509.load_pem_x509_certificate(ca_pem_value)
    canonical_ca_der = ca.public_bytes(serialization.Encoding.DER)
    if ca_der_value != canonical_ca_der:
        fail("PEM and DER product CA certificates differ")
    try:
        product_trust_anchor = product_trust_anchor_from_certificate_bytes(
            canonical_ca_der
        )
    except ProductTrustAnchorError as error:
        fail(str(error))
    leaf = x509.load_pem_x509_certificate(leaf_pem_value)
    now = datetime.now(UTC)
    if not (ca.not_valid_before_utc <= now <= ca.not_valid_after_utc):
        fail("product CA is not currently valid")
    if not (leaf.not_valid_before_utc <= now <= leaf.not_valid_after_utc):
        fail("board TLS certificate is not currently valid")
    expected_uri = f"urn:uwb-board:{board_id}"
    validate_board_tls_profile(leaf, ca, expected_uri)
    with tempfile.TemporaryDirectory(prefix="rangelink-factory-cert-oracle-") as temporary:
        oracle_root = Path(temporary)
        os.chmod(oracle_root, 0o700)
        ca_snapshot = oracle_root / "product-ca.pem"
        leaf_snapshot = oracle_root / "board-tls.pem"
        for snapshot, encoded in (
            (ca_snapshot, ca_pem_value),
            (leaf_snapshot, leaf_pem_value),
        ):
            snapshot.write_bytes(encoded)
            os.chmod(snapshot, 0o600)
        run_checked(
            ["openssl", "verify", "-CAfile", str(ca_snapshot), str(leaf_snapshot)]
        )
    if leaf.public_bytes(serialization.Encoding.DER) != artifact_values[
        "public/board-tls.der"
    ]:
        fail("PEM and DER board TLS certificates differ")

    identity_public = artifact_values["public/board-identity-public.bin"]
    if len(identity_public) != 65 or identity_public[0] != 0x04:
        fail("board identity public key is not an uncompressed P-256 point")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), identity_public)
    except ValueError as error:
        fail(f"board identity public key is invalid: {error}")
    expected_fingerprint = hashlib.sha256(identity_public).hexdigest()
    stored_fingerprint = artifact_values[
        "public/board-identity-fingerprint.txt"
    ].decode("ascii").strip().lower()
    if stored_fingerprint != expected_fingerprint:
        fail("board identity fingerprint does not match its public key")
    if manifest.get("boardIdentityFingerprintSha256") != expected_fingerprint:
        fail("manifest board identity fingerprint does not match its public key")
    if manifest.get("productCaSha256") != product_trust_anchor.certificate_sha256:
        fail("manifest product CA fingerprint does not match the certificate")
    if manifest.get("productCaSpkiSha256") != product_trust_anchor.spki_sha256:
        fail("manifest product CA SPKI fingerprint does not match the certificate")
    if (
        manifest.get("productTrustAnchorEvidenceSha256")
        != product_trust_anchor.evidence_sha256
    ):
        fail("manifest product trust-anchor evidence digest does not match the certificate")
    release_spec_sha256 = manifest.get("releaseSpecSha256")
    if not isinstance(release_spec_sha256, str) or not re.fullmatch(
        r"[0-9a-f]{64}", release_spec_sha256
    ):
        fail("manifest releaseSpecSha256 is invalid")
    try:
        approved_release = parse_factory_release_binding(manifest.get("approvedRelease"))
        expected_binding_sha256 = factory_release_binding_sha256(approved_release)
    except FactoryDryRunError as error:
        fail(str(error))
    if (
        manifest.get("factoryReleaseBindingSha256") != expected_binding_sha256
        or release_spec_sha256 != approved_release.get("releaseSpecSha256")
        or manifest.get("softwareVersion") != str(approved_release.get("softwareVersion"))
        or minimum_secure_version != approved_release.get("secureVersion")
        or approved_release.get("productTrustAnchor") != product_trust_anchor.record()
    ):
        fail("factory bundle release/build/trust-anchor binding is inconsistent")

    ota_public_sec1 = artifact_values["public/ota-update-public.bin"]
    if len(ota_public_sec1) != 65 or ota_public_sec1[0] != 0x04:
        fail("factory OTA update key must be uncompressed P-256 SEC1")
    try:
        ota_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), ota_public_sec1
        )
    except ValueError as error:
        fail(f"factory OTA update public key is invalid: {error}")
    ota_public_spki = ota_public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    initial_state = manifest.get("initialState")
    initial_state_keys = {
        "compilerIdentitySha256",
        "otaPublicKeySec1Sha256",
        "otaPublicKeySpkiSha256",
        "schema",
        "sourceManifestSha256",
        "wifiPskSha256",
        "wifiSecurity2SaltSha256",
        "wifiSecurity2VerifierSha256",
        "wifiSsidSha256",
    }
    if not isinstance(initial_state, dict) or set(initial_state) != initial_state_keys:
        fail("initialState semantic contract key allowlist mismatch")
    if type(initial_state.get("schema")) is not int or initial_state.get("schema") != 1:
        fail("initialState semantic contract schema is invalid")
    for name in initial_state_keys - {"schema"}:
        if not isinstance(initial_state.get(name), str) or re.fullmatch(
            r"[0-9a-f]{64}", str(initial_state.get(name))
        ) is None:
            fail(f"initialState {name} is invalid")
    if (
        initial_state.get("otaPublicKeySec1Sha256") != hashlib.sha256(ota_public_sec1).hexdigest()
        or initial_state.get("otaPublicKeySpkiSha256") != hashlib.sha256(ota_public_spki).hexdigest()
        or approved_release.get("otaPublicKeySec1Sha256")
        != initial_state.get("otaPublicKeySec1Sha256")
        or approved_release.get("otaPublicKeySpkiSha256")
        != initial_state.get("otaPublicKeySpkiSha256")
    ):
        fail("initial state OTA verification key differs from the approved release")

    state_source_manifest_bytes = artifact_values[
        "private/factory-state-source-manifest.json"
    ]
    try:
        state_source_manifest = json.loads(state_source_manifest_bytes)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"factory state source manifest is invalid: {error}")
    if (
        json.dumps(
            state_source_manifest,
            allow_nan=False,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        + b"\n"
        != state_source_manifest_bytes
        or not isinstance(state_source_manifest, dict)
        or set(state_source_manifest) != {"files", "schema"}
        or state_source_manifest.get("schema") != 1
        or not isinstance(state_source_manifest.get("files"), list)
        or not state_source_manifest["files"]
        or hashlib.sha256(state_source_manifest_bytes).hexdigest()
        != initial_state.get("sourceManifestSha256")
    ):
        fail("factory state source manifest contract is invalid")
    previous_state_source_path = ""
    for record in state_source_manifest["files"]:
        if not isinstance(record, dict) or set(record) != {"path", "sha256", "size"}:
            fail("factory state source file record is invalid")
        relative = record.get("path")
        if (
            not isinstance(relative, str)
            or relative <= previous_state_source_path
            or Path(relative).is_absolute()
            or ".." in Path(relative).parts
            or type(record.get("size")) is not int
            or record.get("size") <= 0
            or not isinstance(record.get("sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", str(record.get("sha256"))) is None
        ):
            fail("factory state source file record is noncanonical")
        previous_state_source_path = relative

    migration_seed = manifest.get("migrationSeed")
    if not isinstance(migration_seed, dict) or set(migration_seed) != {
        "compilerIdentitySha256",
        "factoryReleaseBindingSha256",
        "forbiddenAbsentKeys",
        "records",
        "schema",
        "signedCompatibilityAppSha256",
        "sourceManifestSha256",
    }:
        fail("migrationSeed key allowlist mismatch")
    if type(migration_seed.get("schema")) is not int or migration_seed.get("schema") != 1:
        fail("migrationSeed schema is invalid")
    for name in (
        "compilerIdentitySha256",
        "factoryReleaseBindingSha256",
        "signedCompatibilityAppSha256",
        "sourceManifestSha256",
    ):
        if not isinstance(migration_seed.get(name), str) or re.fullmatch(
            r"[0-9a-f]{64}", str(migration_seed.get(name))
        ) is None:
            fail(f"migrationSeed {name} is invalid")
    if (
        migration_seed.get("factoryReleaseBindingSha256") != expected_binding_sha256
        or migration_seed.get("signedCompatibilityAppSha256")
        != approved_release.get("signedImageSha256")
        or migration_seed.get("forbiddenAbsentKeys")
        != [
            "ota/ota_a",
            "ota/ota_b",
            "state/state_b",
            "state5/op_a",
            "state5/op_b",
            "state5/root_b",
        ]
    ):
        fail("migrationSeed release or absence policy binding mismatch")
    signed_compatibility_app = artifact_values[
        "public/approved-compatibility.sbv2.bin"
    ]
    if (
        len(signed_compatibility_app) != approved_release.get("signedImageSize")
        or hashlib.sha256(signed_compatibility_app).hexdigest()
        != approved_release.get("signedImageSha256")
    ):
        fail("retained signed compatibility app does not match approved release")
    seed_records = migration_seed.get("records")
    expected_seed_names = {
        "state/life_a": "migration-lifecycle-a.bin",
        "state/life_b": "migration-lifecycle-b.bin",
        "state5/cut_a": "migration-authority-commit-a.bin",
        "state5/cut_b": "migration-authority-commit-b.bin",
        "state5/root_a": "migration-authority-root-a.bin",
    }
    if not isinstance(seed_records, dict) or set(seed_records) != set(expected_seed_names):
        fail("migrationSeed record allowlist mismatch")
    seed_values: dict[str, bytes] = {}
    for nvs_key, name in expected_seed_names.items():
        record = seed_records.get(nvs_key)
        relative = f"private/migration-seed/{name}"
        if not isinstance(record, dict) or set(record) != {"artifact", "sha256", "size"}:
            fail(f"migrationSeed record is invalid: {nvs_key}")
        path = artifact_paths.get(relative)
        if (
            path is None
            or record.get("artifact") != relative
            or type(record.get("size")) is not int
            or record.get("size") <= 0
            or not isinstance(record.get("sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", str(record.get("sha256"))) is None
        ):
            fail(f"migrationSeed artifact binding is invalid: {nvs_key}")
        value = artifact_values[relative]
        if len(value) != record["size"] or hashlib.sha256(value).hexdigest() != record["sha256"]:
            fail(f"migrationSeed artifact bytes changed: {nvs_key}")
        seed_values[nvs_key] = value
    if seed_values["state/life_a"] != seed_values["state/life_b"]:
        fail("factory lifecycle seed peers differ")
    if seed_values["state5/cut_a"] != seed_values["state5/cut_b"]:
        fail("factory authority commit peers differ")
    source_manifest_bytes = artifact_values[
        "private/migration-seed-source-manifest.json"
    ]
    try:
        source_manifest = json.loads(source_manifest_bytes)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"migration seed source manifest is invalid: {error}")
    if (
        json.dumps(source_manifest, allow_nan=False, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        .encode("utf-8")
        + b"\n"
        != source_manifest_bytes
        or not isinstance(source_manifest, dict)
        or set(source_manifest) != {"files", "schema"}
        or source_manifest.get("schema") != 1
        or not isinstance(source_manifest.get("files"), list)
        or not source_manifest["files"]
        or hashlib.sha256(source_manifest_bytes).hexdigest()
        != migration_seed.get("sourceManifestSha256")
    ):
        fail("migration seed source manifest contract is invalid")
    previous_source_path = ""
    for record in source_manifest["files"]:
        if not isinstance(record, dict) or set(record) != {"path", "sha256", "size"}:
            fail("migration seed source file record is invalid")
        relative = record.get("path")
        if (
            not isinstance(relative, str)
            or relative <= previous_source_path
            or Path(relative).is_absolute()
            or ".." in Path(relative).parts
            or type(record.get("size")) is not int
            or record.get("size") <= 0
            or not isinstance(record.get("sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", str(record.get("sha256"))) is None
        ):
            fail("migration seed source file record is noncanonical")
        previous_source_path = relative
    if manifest.get("boardTlsCertificateSha256") != leaf.fingerprint(
        hashes.SHA256()
    ).hex():
        fail("manifest board TLS fingerprint does not match the certificate")

    pairing_payload = artifact_values["private/pairing-qr-payload.txt"].decode(
        "ascii"
    ).strip()
    pairing_match = PAIRING_PATTERN.fullmatch(pairing_payload)
    if not pairing_match:
        fail(
            "pairing QR payload must be "
            "rl1.boardId.pairingCredentialId.claimCode.tlsLeafSha256"
        )
    if pairing_match.group(1) != board_id:
        fail("pairing QR boardId does not match the bundle")
    pairing_id = decode_id(pairing_match.group(2), "pairingCredentialId")
    claim_code = decode_id(pairing_match.group(3), "claimCode")
    if pairing_match.group(4) != leaf.fingerprint(hashes.SHA256()).hex():
        fail("pairing QR TLS leaf fingerprint does not match the certificate")
    if pairing_id == board_id_bytes:
        fail("pairingCredentialId must be independent from boardId")
    if claim_code in {board_id_bytes, pairing_id}:
        fail("claimCode must be independent from board and pairing identifiers")

    recovery_spki = artifact_values["public/owner-recovery-public.spki.der"]
    try:
        recovery_public = serialization.load_der_public_key(recovery_spki)
    except (TypeError, ValueError) as error:
        fail(f"owner recovery public key is invalid: {error}")
    if (
        not isinstance(recovery_public, ec.EllipticCurvePublicKey)
        or not isinstance(recovery_public.curve, ec.SECP256R1)
        or recovery_public.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        != recovery_spki
    ):
        fail("owner recovery public key must be canonical P-256 SPKI")
    recovery_public_sha256 = hashlib.sha256(recovery_spki).hexdigest()
    if (
        manifest.get("recoveryPublicKeySha256") != recovery_public_sha256
        or artifact_values[
            "public/owner-recovery-public-sha256.txt"
        ].decode("ascii").strip()
        != recovery_public_sha256
    ):
        fail("owner recovery public-key digest differs")
    recovery_private = artifact_values["private/owner-recovery-private.bin"]
    recovery_scalar = int.from_bytes(recovery_private, "big")
    if len(recovery_private) != 32 or not (1 <= recovery_scalar < P256_ORDER):
        fail("owner recovery private key is not a canonical P-256 scalar")
    derived_recovery_spki = ec.derive_private_key(
        recovery_scalar, ec.SECP256R1()
    ).public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if derived_recovery_spki != recovery_spki:
        fail("owner recovery public/private key pair differs")
    recovery_qr_payload = artifact_values[
        "private/owner-recovery-qr-payload.txt"
    ].decode("ascii").strip()
    recovery_match = RECOVERY_PATTERN.fullmatch(recovery_qr_payload)
    if recovery_match is None or recovery_match.group(1) != board_id or (
        recovery_match.group(2) != recovery_public_sha256
    ):
        fail("owner recovery QR identity binding differs")
    try:
        recovery_qr_private = base64.urlsafe_b64decode(
            recovery_match.group(3) + "="
        )
    except (TypeError, ValueError) as error:
        fail(f"owner recovery QR private key is invalid: {error}")
    if (
        recovery_qr_private != recovery_private
        or base64.urlsafe_b64encode(recovery_qr_private)
        .rstrip(b"=")
        .decode("ascii")
        != recovery_match.group(3)
    ):
        fail("owner recovery QR private key differs")
    try:
        device_label = json.loads(
            artifact_values["private/device-label.json"].decode("utf-8")
        )
        wifi_label = device_label["wifiProvisioning"]
    except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError) as error:
        fail(f"private device label is invalid: {error}")
    if not isinstance(device_label, dict) or not isinstance(wifi_label, dict):
        fail("private device label must contain JSON objects")
    if set(device_label) != {
        "boardId",
        "boardIdentityFingerprintSha256",
        "boardTlsCertificateSha256",
        "claimCode",
        "ownerRecoveryQrPayload",
        "pairingCredentialId",
        "pairingQrPayload",
        "recoveryPublicKeySha256",
        "schema",
        "wifiProvisioning",
    } or set(wifi_label) != {
        "password",
        "securityVersion",
        "serviceName",
        "softAp",
        "username",
    }:
        fail("private device label key allowlist mismatch")
    if (
        type(device_label.get("schema")) is not int
        or device_label.get("schema") != 3
        or device_label.get("boardId") != board_id
        or device_label.get("boardIdentityFingerprintSha256")
        != expected_fingerprint
        or device_label.get("boardTlsCertificateSha256")
        != pairing_match.group(4)
        or device_label.get("recoveryPublicKeySha256")
        != recovery_public_sha256
        or device_label.get("ownerRecoveryQrPayload")
        != recovery_qr_payload
        or device_label.get("pairingCredentialId") != pairing_match.group(2)
        or device_label.get("claimCode") != pairing_match.group(3)
        or device_label.get("pairingQrPayload") != pairing_payload
    ):
        fail("private device label does not match the bundle identity/pairing data")
    security2_password = wifi_label.get("password")
    if (
        type(wifi_label.get("securityVersion")) is not int
        or wifi_label.get("securityVersion") != 2
        or wifi_label.get("username") != "rangelink"
        or wifi_label.get("serviceName")
        != f"RL2-{board_id_bytes[-3:].hex().upper()}"
        or not isinstance(security2_password, str)
        or not ID_PATTERN.fullmatch(security2_password)
    ):
        fail("Wi-Fi Security-2 label is invalid")
    security2_password_bytes = decode_id(
        security2_password, "Wi-Fi Security-2 password"
    )
    if security2_password_bytes in {board_id_bytes, pairing_id, claim_code}:
        fail("Wi-Fi Security-2 password must be independently generated")
    softap = wifi_label.get("softAp")
    if not isinstance(softap, dict) or set(softap) != {
        "authentication",
        "password",
        "serviceName",
        "transport",
    }:
        fail("Wi-Fi SoftAP label key allowlist mismatch")
    softap_password = softap.get("password")
    if (
        softap.get("authentication") != "WPA2-PSK"
        or softap.get("transport") != "HTTPS"
        or softap.get("serviceName")
        != f"RL-SETUP-{board_id_bytes[-3:].hex().upper()}"
        or not isinstance(softap_password, str)
        or re.fullmatch(r"[A-Za-z0-9_-]{24}", softap_password) is None
    ):
        fail("Wi-Fi SoftAP label is invalid")
    softap_password_bytes = softap_password.encode("ascii")
    if softap_password == security2_password or softap_password_bytes in {
        board_id_bytes,
        pairing_id,
        claim_code,
    }:
        fail("Wi-Fi SoftAP password must be independently generated")
    if manifest.get("wifiSetupSecretSha256") != hashlib.sha256(
        softap_password_bytes
    ).hexdigest():
        fail("Wi-Fi SoftAP secret digest differs from the private label")

    key_partition_value = artifact_values["private/nvs-keys.bin"]
    encrypted_nvs_value = artifact_values["private/rangelink-nvs.bin"]
    flash_layout = manifest.get("flashLayout")
    if not isinstance(flash_layout, dict) or set(flash_layout) != {
        "nvsKeys",
        "protectedState",
    }:
        fail("flashLayout is missing")
    key_layout = flash_layout.get("nvsKeys")
    state_layout = flash_layout.get("protectedState")
    if (
        not isinstance(key_layout, dict)
        or set(key_layout) != {
            "offset",
            "requiresFlashEncryption",
            "size",
            "source",
        }
        or not isinstance(state_layout, dict)
        or set(state_layout) != {"nvsEncrypted", "offset", "size", "source"}
    ):
        fail("flashLayout entries are missing")
    if (
        type(key_layout.get("offset")) is not int
        or key_layout.get("offset") != NVS_KEYS_OFFSET
        or type(key_layout.get("size")) is not int
        or key_layout.get("size") != NVS_KEYS_SIZE
        or key_layout.get("source") != "private/nvs-keys.bin"
        or key_layout.get("requiresFlashEncryption") is not True
    ):
        fail("NVS key flash layout is invalid")
    if (
        type(state_layout.get("offset")) is not int
        or state_layout.get("offset") != PROTECTED_NVS_OFFSET
        or type(state_layout.get("size")) is not int
        or state_layout.get("size") != PROTECTED_NVS_SIZE
        or state_layout.get("source") != "private/rangelink-nvs.bin"
        or state_layout.get("nvsEncrypted") is not True
    ):
        fail("protected NVS flash layout is invalid")
    if (
        len(key_partition_value) != key_layout.get("size")
        or len(encrypted_nvs_value) != state_layout.get("size")
    ):
        fail("NVS artifact size does not match flash layout")
    expected_plain_sha = manifest.get("decryptedNvsSha256")
    if not isinstance(expected_plain_sha, str) or not re.fullmatch(
        r"[0-9a-f]{64}", expected_plain_sha
    ):
        fail("decryptedNvsSha256 is invalid")
    with tempfile.TemporaryDirectory(prefix="rangelink-factory-validate-") as temporary:
        temporary_root = Path(temporary)
        os.chmod(temporary_root, 0o700)
        key_partition = temporary_root / "nvs-keys.snapshot.bin"
        encrypted_nvs = temporary_root / "rangelink-nvs.snapshot.bin"
        for snapshot, encoded in (
            (key_partition, key_partition_value),
            (encrypted_nvs, encrypted_nvs_value),
        ):
            snapshot.write_bytes(encoded)
            os.chmod(snapshot, 0o600)
        output_name = "decrypted-rangelink-nvs.bin"
        run_checked(
            [
                sys.executable,
                "-m",
                "esp_idf_nvs_partition_gen",
                "decrypt",
                str(encrypted_nvs),
                str(key_partition),
                output_name,
                "--outdir",
                temporary,
            ]
        )
        decrypted = temporary_root / output_name
        if not decrypted.is_file() or sha256_file(decrypted) != expected_plain_sha:
            fail("NVS decryption/readback hash verification failed")
        plaintext_nvs = decrypted.read_bytes()
        try:
            decoded_nvs = parse_factory_plaintext_nvs(plaintext_nvs)
        except FactoryNvsSemanticError as error:
            fail(f"factory plaintext NVS semantic contract failed: {error}")
        state_a = decoded_nvs["state"].get("state_a")
        if decoded_nvs["state5"].get("wap_psk") != softap_password_bytes:
            fail("protected Wi-Fi SoftAP secret differs from the private label")
        if (
            state_a is None
            or len(state_a) != 17785
            or hashlib.sha256(state_a).hexdigest() != manifest.get("initialStateSha256")
        ):
            fail(
                "factory NVS state/state_a does not match the generated v4 state "
                f"(length={0 if state_a is None else len(state_a)}, "
                f"sha256={None if state_a is None else hashlib.sha256(state_a).hexdigest()})"
            )

        state_inspector_root = temporary_root / "state-semantic-inspection"
        state_inspector_root.mkdir(mode=0o700)
        state_inspector = state_inspector_root / "factory-state-inspector-tool"
        try:
            rebuilt_state_manifest, rebuilt_state_compiler = (
                _build_factory_state_binary(
                    state_inspector,
                    state_inspector_root,
                    inspector=True,
                )
            )
        except FactoryPreparationError as error:
            fail(f"factory state inspector build failed: {error}")
        if rebuilt_state_manifest != state_source_manifest_bytes:
            fail("factory state inspector source differs from creation")
        if rebuilt_state_compiler != initial_state.get("compilerIdentitySha256"):
            fail("factory state inspector compiler identity differs from creation")
        state_inputs = {
            "state-a.bin": state_a,
            "board-id.bin": board_id_bytes,
            "board-identity-public.bin": identity_public,
            "board-identity-fingerprint.bin": bytes.fromhex(expected_fingerprint),
            "board-tls.der": leaf.public_bytes(serialization.Encoding.DER),
            "ota-public.bin": ota_public_sec1,
            "pairing-credential-id.bin": pairing_id,
            "claim-code.bin": claim_code,
            "wifi-ssid-sha256.bin": bytes.fromhex(initial_state["wifiSsidSha256"]),
            "wifi-psk-sha256.bin": bytes.fromhex(initial_state["wifiPskSha256"]),
            "wifi-security2-salt-sha256.bin": bytes.fromhex(
                initial_state["wifiSecurity2SaltSha256"]
            ),
            "wifi-security2-verifier-sha256.bin": bytes.fromhex(
                initial_state["wifiSecurity2VerifierSha256"]
            ),
        }
        for name, value in state_inputs.items():
            target = state_inspector_root / name
            target.write_bytes(value)
            os.chmod(target, 0o600)
        run_checked(
            [
                str(state_inspector),
                "--state-a",
                str(state_inspector_root / "state-a.bin"),
                "--board-id",
                str(state_inspector_root / "board-id.bin"),
                "--board-identity-public",
                str(state_inspector_root / "board-identity-public.bin"),
                "--board-identity-fingerprint",
                str(state_inspector_root / "board-identity-fingerprint.bin"),
                "--tls-certificate",
                str(state_inspector_root / "board-tls.der"),
                "--ota-public-key",
                str(state_inspector_root / "ota-public.bin"),
                "--pairing-credential-id",
                str(state_inspector_root / "pairing-credential-id.bin"),
                "--claim-code",
                str(state_inspector_root / "claim-code.bin"),
                "--wifi-ssid-sha256",
                str(state_inspector_root / "wifi-ssid-sha256.bin"),
                "--wifi-psk-sha256",
                str(state_inspector_root / "wifi-psk-sha256.bin"),
                "--wifi-security2-salt-sha256",
                str(state_inspector_root / "wifi-security2-salt-sha256.bin"),
                "--wifi-security2-verifier-sha256",
                str(state_inspector_root / "wifi-security2-verifier-sha256.bin"),
                "--board-epoch",
                str(board_epoch),
                "--minimum-secure-version",
                str(minimum_secure_version),
                "--installed-software-version",
                str(approved_release["softwareVersion"]),
            ]
        )
        for nvs_key, expected_value in seed_values.items():
            namespace, key = nvs_key.split("/", 1)
            if decoded_nvs[namespace].get(key) != expected_value:
                fail(f"factory NVS seed bytes do not match retained artifact: {nvs_key}")

        # Rebuild the deterministic seed from the exact decrypted v4 state,
        # retained signed app, identity, floor/version, and binding digest.
        # This uses the same production decoders/load invariants as firmware;
        # comparing all five outputs prevents a manifest+NVS co-tamper from
        # turning opaque arbitrary blobs into an accepted factory bootstrap.
        replay_root = Path(temporary) / "seed-semantic-replay"
        replay_root.mkdir(mode=0o700)
        replay_tool = replay_root / "factory-migration-seed-tool"
        replay_source_manifest, _ = build_migration_seed_tool(
            replay_tool, replay_root
        )
        if replay_source_manifest != source_manifest_bytes:
            fail("factory seed production source differs from the captured manifest")
        replay_state = replay_root / "state-a.bin"
        replay_board = replay_root / "board-id.bin"
        replay_app = replay_root / "signed-compatibility.sbv2.bin"
        replay_binding = replay_root / "factory-release-binding.sha256.bin"
        for path, value in (
            (replay_state, state_a),
            (replay_board, board_id_bytes),
            (replay_app, signed_compatibility_app),
            (replay_binding, bytes.fromhex(expected_binding_sha256)),
        ):
            path.write_bytes(value)
            os.chmod(path, 0o600)
        replay_outputs = replay_root / "outputs"
        replay_outputs.mkdir(mode=0o700)
        run_checked(
            [
                str(replay_tool),
                "--state-a",
                str(replay_state),
                "--signed-compatibility-app",
                str(replay_app),
                "--board-id",
                str(replay_board),
                "--board-epoch",
                str(board_epoch),
                "--installed-software-version",
                str(approved_release["softwareVersion"]),
                "--source-secure-version",
                str(approved_release["secureVersion"]),
                "--hardware-secure-floor",
                str(approved_release["secureVersion"]),
                "--factory-release-binding-sha256",
                str(replay_binding),
                "--output-directory",
                str(replay_outputs),
            ]
        )
        if {path.name for path in replay_outputs.iterdir()} != set(
            MIGRATION_SEED_OUTPUTS.values()
        ):
            fail("factory seed semantic replay output allowlist mismatch")
        for nvs_key, name in MIGRATION_SEED_OUTPUTS.items():
            if replay_outputs.joinpath(name).read_bytes() != seed_values[nvs_key]:
                fail(f"factory seed semantic replay mismatch: {nvs_key}")

    return manifest


def validate_bundle_against_approved_release(
    bundle_path: Path,
    approved_release_bundle: Path,
    approved_build_output: Path,
    approved_signed_bootloader: Path,
    secure_boot_public_key: Path,
    ota_public_key: Path,
    espsecure: Path,
    trusted_builder_authority_public_key: Path | None = None,
) -> dict[str, object]:
    """Validate bundle semantics and the external production trust boundary.

    ``validate_bundle`` remains the reusable, read-only semantic decoder used by
    the later dry-run/readback stages, which independently bind their external
    approved inputs.  The public CLI must additionally prove that this bundle
    was derived from the exact release/build/signature set selected by the
    operator; an internally self-consistent directory is not an approval.
    """

    manifest = validate_bundle(bundle_path)
    approved = validate_approved_factory_release(
        approved_release_bundle,
        approved_build_output,
        approved_signed_bootloader,
        secure_boot_public_key,
        ota_public_key,
        espsecure,
        trusted_builder_authority_public_key=(
            trusted_builder_authority_public_key
        ),
    )
    validate_factory_release_build_binding(approved, manifest)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(
        description="생성된 RangeLink factory bundle을 읽기 전용으로 검증합니다."
    )
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--approved-release-bundle", required=True, type=Path)
    parser.add_argument("--approved-build-output", required=True, type=Path)
    parser.add_argument("--approved-signed-bootloader", required=True, type=Path)
    parser.add_argument("--secure-boot-public-key", required=True, type=Path)
    parser.add_argument("--ota-public-key", required=True, type=Path)
    parser.add_argument(
        "--trusted-builder-authority-public-key", required=True, type=Path
    )
    parser.add_argument("--espsecure", type=Path)
    args = parser.parse_args()
    try:
        manifest = validate_bundle_against_approved_release(
            args.bundle,
            args.approved_release_bundle,
            args.approved_build_output,
            args.approved_signed_bootloader,
            args.secure_boot_public_key,
            args.ota_public_key,
            locate_tool("espsecure", args.espsecure),
            trusted_builder_authority_public_key=(
                args.trusted_builder_authority_public_key
            ),
        )
    except (BundleValidationError, FactoryDryRunError, OSError, ValueError) as error:
        print(f"Factory bundle validation: FAIL - {error}", file=sys.stderr)
        return 1
    print(
        "Factory bundle validation: PASS "
        f"(boardId={manifest['boardId']}, hardware unchanged)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
