#!/usr/bin/env python3
"""Create a per-board PREPRODUCTION credential and encrypted-NVS bundle.

This command is deliberately offline-only. It never opens a serial port,
flashes a board, signs a boot image, or changes an eFuse.
"""

from __future__ import annotations

import argparse
import base64
import csv
import getpass
import hashlib
import json
import os
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_IMPORT_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_IMPORT_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_IMPORT_SCRIPT_DIR))

from factory_release_binding import (
    FactoryDryRunError,
    factory_release_binding_sha256,
    validate_approved_factory_release,
)
from factory_dry_run_common import locate_tool
from ota_release_common import (
    OtaReleaseError,
    _fsync_directory,
    _read_integrity_file,
    _rename_noreplace,
    canonical_json,
)
from product_trust_anchor import (
    ProductTrustAnchorError,
    product_trust_anchor_from_certificate_bytes,
)


SCRIPT_DIR = Path(__file__).resolve().parent
FIRMWARE_DIR = SCRIPT_DIR.parent
REPOSITORY_DIR = FIRMWARE_DIR.parent
PARTITION_TABLE = FIRMWARE_DIR / "partitions_rangelink_16mb.csv"
STATE_TOOL_SOURCE = FIRMWARE_DIR / "tools" / "factory_state_tool.cpp"
STATE_INSPECTOR_TOOL_SOURCE = (
    FIRMWARE_DIR / "tools" / "factory_state_inspector_tool.cpp"
)
MIGRATION_SEED_TOOL_SOURCE = FIRMWARE_DIR / "tools" / "factory_migration_seed_tool.cpp"
VALIDATOR = SCRIPT_DIR / "validate_factory_bundle.py"
SCHEMA = 1
TOOL_VERSION = "2.0"
WIFI_SECURITY2_USERNAME = "rangelink"
MIGRATION_SEED_OUTPUTS = {
    "state5/root_a": "migration-authority-root-a.bin",
    "state5/cut_a": "migration-authority-commit-a.bin",
    "state5/cut_b": "migration-authority-commit-b.bin",
    "state/life_a": "migration-lifecycle-a.bin",
    "state/life_b": "migration-lifecycle-b.bin",
}
MIGRATION_SEED_SOURCES = (
    "firmware/tools/factory_migration_seed_tool.cpp",
    "firmware/lib/rangelink_core/src/alias.cpp",
    "firmware/lib/rangelink_production/src/crypto_provider.cpp",
    "firmware/lib/rangelink_production/src/persistent_state.cpp",
    "firmware/lib/rangelink_production/src/signed_ota.cpp",
    "firmware/lib/rangelink_production/src/ota_image_descriptor.cpp",
    "firmware/lib/rangelink_production/src/ota_installer_contract.cpp",
    "firmware/lib/rangelink_production/src/ota_factory_normalization.cpp",
    "firmware/lib/rangelink_production/src/ota_transaction_contract.cpp",
    "firmware/lib/rangelink_production/src/ota_journal.cpp",
    "firmware/lib/rangelink_production/src/ota_reconciliation.cpp",
    "firmware/lib/rangelink_production/src/ota_coordinator.cpp",
    "firmware/lib/rangelink_production/src/legacy_ota_bridge.cpp",
    "firmware/lib/rangelink_production/src/rescue_ota_session.cpp",
    "firmware/lib/rangelink_production/src/state_capsule_v5.cpp",
    "firmware/lib/rangelink_production/src/migration_authority.cpp",
    "firmware/lib/rangelink_production/src/migration_lifecycle.cpp",
    "firmware/lib/rangelink_production/src/migration_operational_intent.cpp",
    "firmware/lib/rangelink_production/src/factory_migration_seed.cpp",
)
STATE_TOOL_SOURCES = (
    "firmware/tools/factory_state_tool.cpp",
    "firmware/lib/rangelink_core/src/alias.cpp",
    "firmware/lib/rangelink_production/src/persistent_state.cpp",
    "firmware/lib/rangelink_production/src/pairing.cpp",
    "firmware/lib/rangelink_production/src/lan_protocol.cpp",
    "firmware/lib/rangelink_production/src/controller_challenge.cpp",
    "firmware/lib/rangelink_production/src/tls_identity_rotation.cpp",
    "firmware/lib/rangelink_production/src/signed_ota.cpp",
    "firmware/lib/rangelink_production/src/crypto_provider.cpp",
)
STATE_INSPECTOR_SOURCES = (
    "firmware/tools/factory_state_inspector_tool.cpp",
    "firmware/lib/rangelink_core/src/alias.cpp",
    "firmware/lib/rangelink_production/src/persistent_state.cpp",
    "firmware/lib/rangelink_production/src/crypto_provider.cpp",
)

# Espressif protocomm Security 2 defaults: RFC 5054 3072-bit group, g=5,
# SHA-512. The verifier is always serialized to the full 384-byte group width.
SRP_3072_N = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E"
    "3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5"
    "CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A6"
    "9163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA1821"
    "7C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA9"
    "56AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA7157"
    "5D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D876"
    "02733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B"
    "82D120A93AD2CAFFFFFFFFFFFFFFFF",
    16,
)
SRP_3072_G = 5
SRP_VERIFIER_BYTES = 384


class FactoryPreparationError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise FactoryPreparationError(message)


def run(command: list[str], *, cwd: Path | None = None) -> str:
    completed = subprocess.run(
        command,
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "no diagnostic"
        fail(f"command failed ({command[0]}): {detail}")
    return completed.stdout


def _publish_validated_stage(
    stage: Path,
    final: Path,
    parent: Path,
    validate: Callable[[], None],
) -> None:
    """Validate private staging, durably seal it, then publish no-replace."""

    if not hasattr(os, "O_NOFOLLOW"):
        fail("host cannot safely seal factory bundle staging")

    def reject_walk(error: OSError) -> None:
        fail(f"factory bundle staging cannot be traversed: {error}")

    def directory_status(path: Path) -> os.stat_result:
        try:
            status = path.lstat()
        except OSError as error:
            fail(f"factory bundle staging directory is unavailable: {error}")
        if (
            not stat.S_ISDIR(status.st_mode)
            or status.st_uid != os.getuid()
            or stat.S_IMODE(status.st_mode) != 0o700
        ):
            fail(
                "factory bundle staging directories must be real "
                "current-user-owned mode-700 directories"
            )
        return status

    def file_status(path: Path) -> os.stat_result:
        try:
            status = path.lstat()
        except OSError as error:
            fail(f"factory bundle staging file is unavailable: {error}")
        mode = stat.S_IMODE(status.st_mode)
        if (
            not stat.S_ISREG(status.st_mode)
            or status.st_uid != os.getuid()
            or status.st_nlink != 1
            or mode not in (0o600, 0o644)
        ):
            fail(
                "factory bundle staging files must be current-user-owned "
                "single-link regular files without unsafe mode bits"
            )
        return status

    def stable_identity(status: os.stat_result) -> tuple[int, ...]:
        return (
            status.st_dev,
            status.st_ino,
            status.st_uid,
            status.st_mode,
            status.st_nlink,
            status.st_size,
            status.st_mtime_ns,
            status.st_ctime_ns,
        )

    def relative_name(path: Path) -> str:
        return "." if path == stage else path.relative_to(stage).as_posix()

    def capture_stage_snapshot(*, flush: bool) -> bytes:
        entries: list[dict[str, object]] = []
        directory_status(stage)
        walked = False
        for directory, directories, files in os.walk(
            stage,
            topdown=False,
            followlinks=False,
            onerror=reject_walk,
        ):
            walked = True
            directory_path = Path(directory)
            expected_directory = directory_status(directory_path)
            for name in sorted(directories):
                directory_status(directory_path / name)
            directory_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(
                os, "O_CLOEXEC", 0
            )
            directory_flags |= getattr(os, "O_DIRECTORY", 0)
            try:
                descriptor = os.open(directory_path, directory_flags)
            except OSError as error:
                fail(f"factory bundle staging directory cannot be sealed: {error}")
            try:
                expected_identity = stable_identity(expected_directory)
                if stable_identity(os.fstat(descriptor)) != expected_identity:
                    fail("factory bundle staging directory changed while being sealed")
                if flush:
                    os.fsync(descriptor)
                if (
                    stable_identity(os.fstat(descriptor)) != expected_identity
                    or stable_identity(directory_status(directory_path))
                    != expected_identity
                ):
                    fail("factory bundle staging directory changed while being sealed")
            finally:
                os.close(descriptor)
            entries.append(
                {
                    "device": expected_directory.st_dev,
                    "inode": expected_directory.st_ino,
                    "kind": "directory",
                    "mode": stat.S_IMODE(expected_directory.st_mode),
                    "modifiedNs": expected_directory.st_mtime_ns,
                    "changedNs": expected_directory.st_ctime_ns,
                    "links": expected_directory.st_nlink,
                    "ownerUid": expected_directory.st_uid,
                    "path": relative_name(directory_path),
                    "size": expected_directory.st_size,
                }
            )
            for name in sorted(files):
                file_path = directory_path / name
                expected_file = file_status(file_path)
                expected_identity = stable_identity(expected_file)
                flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
                flags |= getattr(os, "O_NONBLOCK", 0)
                try:
                    descriptor = os.open(file_path, flags)
                except OSError as error:
                    fail(f"factory bundle staging file cannot be sealed: {error}")
                try:
                    if stable_identity(os.fstat(descriptor)) != expected_identity:
                        fail("factory bundle staging file changed while being sealed")
                    digest = hashlib.sha256()
                    captured_size = 0
                    while True:
                        block = os.read(descriptor, 1024 * 1024)
                        if not block:
                            break
                        captured_size += len(block)
                        digest.update(block)
                    if captured_size != expected_file.st_size:
                        fail("factory bundle staging file changed while being sealed")
                    if flush:
                        os.fsync(descriptor)
                    if (
                        stable_identity(os.fstat(descriptor)) != expected_identity
                        or stable_identity(file_status(file_path)) != expected_identity
                    ):
                        fail("factory bundle staging file changed while being sealed")
                finally:
                    os.close(descriptor)
                entries.append(
                    {
                        "changedNs": expected_file.st_ctime_ns,
                        "device": expected_file.st_dev,
                        "inode": expected_file.st_ino,
                        "kind": "file",
                        "links": expected_file.st_nlink,
                        "mode": stat.S_IMODE(expected_file.st_mode),
                        "modifiedNs": expected_file.st_mtime_ns,
                        "ownerUid": expected_file.st_uid,
                        "path": relative_name(file_path),
                        "sha256": digest.hexdigest(),
                        "size": expected_file.st_size,
                    }
                )
        if not walked:
            fail("factory bundle staging cannot be traversed")
        entries.sort(key=lambda entry: (str(entry["path"]), str(entry["kind"])))
        return canonical_json({"entries": entries, "schema": 1})

    prevalidation_snapshot = capture_stage_snapshot(flush=False)
    validate()
    if capture_stage_snapshot(flush=True) != prevalidation_snapshot:
        fail("factory bundle staging changed during semantic validation")
    _fsync_directory(parent)
    if capture_stage_snapshot(flush=False) != prevalidation_snapshot:
        fail("factory bundle staging changed after semantic validation")
    _rename_noreplace(stage, final)
    _fsync_directory(parent)


def base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def random_nonzero(length: int) -> bytes:
    for _ in range(8):
        value = secrets.token_bytes(length)
        if any(value):
            return value
    fail("operating-system CSPRNG returned repeated all-zero values")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_file(path: Path, value: bytes, mode: int) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    failed = True
    try:
        cursor = 0
        while cursor < len(value):
            written = os.write(descriptor, value[cursor:])
            if written <= 0:
                fail(f"short write while creating {path}")
            cursor += written
        os.fsync(descriptor)
        failed = False
    finally:
        try:
            os.close(descriptor)
        except OSError:
            failed = True
            raise
        finally:
            if failed:
                path.unlink(missing_ok=True)
    os.chmod(path, mode)


def write_text(path: Path, value: str, mode: int) -> None:
    write_file(path, value.encode("utf-8"), mode)


def require_regular_file(path: Path, label: str, *, private: bool = False) -> Path:
    if path.is_symlink():
        fail(f"{label} must not be a symlink")
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        fail(f"{label} is missing: {error}")
    if not resolved.is_file():
        fail(f"{label} must be a regular file")
    if private and stat.S_IMODE(resolved.stat().st_mode) & 0o077:
        fail(f"{label} must not be readable or writable by group/others (chmod 600)")
    return resolved


def read_secret_file(path: Path, label: str, maximum: int = 4096) -> bytes:
    resolved = require_regular_file(path, label, private=True)
    value = resolved.read_bytes()
    if len(value) > maximum:
        fail(f"{label} is unexpectedly large")
    return value.rstrip(b"\r\n")


def ensure_output_root(path: Path) -> Path:
    if path.is_symlink():
        fail("output root must not be a symlink")
    unresolved = path.expanduser().absolute()
    repository = REPOSITORY_DIR.resolve(strict=True)
    candidate = unresolved.resolve(strict=False)
    if candidate == repository or candidate.is_relative_to(repository):
        fail("factory bundles must be written outside the Git repository")
    if unresolved.exists():
        resolved = unresolved.resolve(strict=True)
        if not resolved.is_dir():
            fail("output root must be a directory")
        root_status = resolved.stat()
        root_mode = stat.S_IMODE(root_status.st_mode)
        if root_status.st_uid != os.getuid() or root_mode & 0o077 or (
            root_mode & 0o700
        ) != 0o700:
            fail("output root must be owned by this user with mode 700")
    else:
        unresolved.mkdir(mode=0o700, parents=True)
        resolved = unresolved.resolve(strict=True)
        os.chmod(resolved, 0o700)
    if resolved == repository or resolved.is_relative_to(repository):
        fail("factory bundles must be written outside the Git repository")
    return resolved


def load_ca_certificate(path: Path) -> tuple[x509.Certificate, object]:
    try:
        _, encoded = _read_integrity_file(
            path,
            "product CA certificate",
            maximum=8192,
            outside_repository=True,
        )
        anchor = product_trust_anchor_from_certificate_bytes(encoded)
        certificate = x509.load_der_x509_certificate(anchor.certificate_der)
    except (OtaReleaseError, ProductTrustAnchorError, ValueError) as error:
        fail(f"product CA certificate is invalid: {error}")
    now = datetime.now(UTC)
    if not (certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc):
        fail("product CA is not currently valid")
    return certificate, anchor


def load_ca_private_key(path: Path, password_file: Path | None) -> object:
    key_path = require_regular_file(path, "product CA private key", private=True)
    data = key_path.read_bytes()
    password = (
        read_secret_file(password_file, "CA password file", 1024)
        if password_file is not None
        else None
    )
    if password_file is None:
        try:
            serialization.load_pem_private_key(data, password=None)
        except TypeError:
            entered = getpass.getpass("Product CA private-key password: ")
            password = entered.encode("utf-8")
            entered = ""
        except ValueError as error:
            fail(f"product CA private key cannot be read: {error}")
        else:
            fail("unencrypted CA private keys are refused; encrypt it with AES-256")
    if not password:
        fail("CA private-key password must not be empty")
    try:
        private_key = serialization.load_pem_private_key(data, password=password)
    except (TypeError, ValueError) as error:
        fail(f"product CA private key/password is invalid: {error}")
    if not isinstance(private_key, (ec.EllipticCurvePrivateKey, rsa.RSAPrivateKey)):
        fail("product CA key must be an EC or RSA private key")
    return private_key


def public_key_bytes(key: object) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def ensure_ca_key_matches(certificate: x509.Certificate, private_key: object) -> None:
    if public_key_bytes(certificate.public_key()) != public_key_bytes(
        private_key.public_key()
    ):
        fail("product CA certificate and private key do not match")


def load_ota_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    try:
        _, encoded = _read_integrity_file(
            path,
            "OTA public key",
            maximum=64 * 1024,
            outside_repository=True,
        )
        key = serialization.load_pem_public_key(encoded)
    except (OtaReleaseError, ValueError) as error:
        fail(f"OTA public key is invalid: {error}")
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        fail("OTA public key must be a P-256 public key")
    return key


def raw_p256_public(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )


def raw_p256_private(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_numbers().private_value.to_bytes(32, "big")


def build_leaf_certificate(
    board_id: str,
    ca: x509.Certificate,
    ca_key: object,
    days: int,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    if days < 1 or days > 825:
        fail("board TLS lifetime must be between 1 and 825 days")
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    not_before = now - timedelta(minutes=5)
    not_after = min(now + timedelta(days=days), ca.not_valid_after_utc)
    if not_after <= now:
        fail("product CA expires too soon to issue a board certificate")
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RangeLink"),
            x509.NameAttribute(
                NameOID.ORGANIZATIONAL_UNIT_NAME, "PREPRODUCTION Device"
            ),
            x509.NameAttribute(NameOID.COMMON_NAME, board_id),
        ]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(f"urn:uwb-board:{board_id}")]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return leaf_key, certificate


def srp_security2_verifier(username: str, password: str, salt: bytes) -> bytes:
    if len(salt) != 16 or not username or not password:
        fail("Security-2 username/password/salt is invalid")
    inner_digest = hashlib.sha512(f"{username}:{password}".encode("utf-8")).digest()
    # Espressif's reference helper converts the inner hash through an integer,
    # which drops only leading zero octets before the outer hash.
    inner_integer = int.from_bytes(inner_digest, "big")
    inner_minimal = inner_integer.to_bytes(
        max(1, (inner_integer.bit_length() + 7) // 8), "big"
    )
    x_value = int.from_bytes(hashlib.sha512(salt + inner_minimal).digest(), "big")
    verifier = pow(SRP_3072_G, x_value, SRP_3072_N)
    return verifier.to_bytes(SRP_VERIFIER_BYTES, "big")


def parse_partition_layout() -> dict[str, dict[str, object]]:
    partitions: dict[str, dict[str, object]] = {}
    with PARTITION_TABLE.open(encoding="utf-8", newline="") as stream:
        rows = csv.reader(line for line in stream if not line.lstrip().startswith("#"))
        for row in rows:
            if len(row) < 5:
                continue
            name = row[0].strip()
            if name not in {"nvs_keys", "rangelink"}:
                continue
            partitions[name] = {
                "offset": int(row[3].strip(), 0),
                "size": int(row[4].strip(), 0),
                "flags": row[5].strip() if len(row) > 5 else "",
            }
    if set(partitions) != {"nvs_keys", "rangelink"}:
        fail("production partition table is missing nvs_keys or rangelink")
    if partitions["nvs_keys"]["size"] != 0x1000 or "encrypted" not in str(
        partitions["nvs_keys"]["flags"]
    ):
        fail("nvs_keys must be a 0x1000 flash-encrypted partition")
    if int(partitions["rangelink"]["size"]) < 0x6000:
        fail("rangelink protected NVS partition is too small")
    return partitions


def _build_factory_state_binary(
    output: Path,
    work: Path,
    *,
    inspector: bool = False,
) -> tuple[bytes, str]:
    snapshot, source_manifest = _capture_factory_tool_source(
        work,
        "factory-state-inspector-source" if inspector else "factory-state-source",
    )
    cxx = shlex.split(os.environ.get("CXX", "c++"))
    if not cxx:
        fail("CXX is empty")
    compiler = shutil.which(cxx[0])
    if compiler is None:
        fail("factory state C++ compiler is unavailable")
    cxx[0] = compiler
    compiler_version = run([*cxx, "--version"]).splitlines()[0].strip()
    if not compiler_version or len(compiler_version) > 512:
        fail("factory state compiler version is invalid")
    openssl_cflags = shlex.split(run(["pkg-config", "--cflags", "openssl"]))
    openssl_libraries = shlex.split(run(["pkg-config", "--libs", "openssl"]))
    sources = STATE_INSPECTOR_SOURCES if inspector else STATE_TOOL_SOURCES
    command = [
        *cxx,
        "-std=c++17",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        "-Wno-deprecated-declarations",
        f"-I{snapshot / 'protocol/generated/cpp'}",
        f"-I{snapshot / 'firmware/lib/rangelink_core/src'}",
        f"-I{snapshot / 'firmware/lib/rangelink_production/src'}",
        *openssl_cflags,
        *(str(snapshot / relative) for relative in sources),
        *openssl_libraries,
        "-o",
        str(output),
    ]
    run(command, cwd=snapshot)
    os.chmod(output, 0o500)
    compiler_identity = sha256_bytes(
        (compiler_version + "\n").encode("utf-8")
        + canonical_json({"cflags": openssl_cflags, "libraries": openssl_libraries})
    )
    for path in snapshot.rglob("*"):
        if path.is_file():
            os.chmod(path, 0o600)
    for directory in sorted(
        (path for path in snapshot.rglob("*") if path.is_dir()),
        key=lambda item: len(item.parts),
        reverse=True,
    ):
        os.chmod(directory, 0o700)
    os.chmod(snapshot, 0o700)
    return source_manifest, compiler_identity


def _factory_seed_source_paths() -> list[str]:
    roots = (
        "protocol/generated/cpp",
        "firmware/lib/rangelink_core/src",
        "firmware/lib/rangelink_production/src",
    )
    paths = set(MIGRATION_SEED_SOURCES) | set(STATE_TOOL_SOURCES) | set(
        STATE_INSPECTOR_SOURCES
    )
    for relative_root in roots:
        root = REPOSITORY_DIR / relative_root
        if root.is_symlink() or not root.is_dir():
            fail(f"factory seed source root is invalid: {relative_root}")
        for path in root.rglob("*"):
            if path.is_symlink():
                fail(f"factory seed source contains symlink: {path}")
            if path.is_file() and path.suffix in {".h", ".hpp"}:
                paths.add(path.relative_to(REPOSITORY_DIR).as_posix())
    return sorted(paths)


def _capture_factory_tool_source(
    work: Path, snapshot_name: str
) -> tuple[Path, bytes]:
    snapshot = work / snapshot_name
    snapshot.mkdir(mode=0o700)
    records: list[dict[str, object]] = []
    for relative in _factory_seed_source_paths():
        source = REPOSITORY_DIR / relative
        try:
            _, value = _read_integrity_file(
                source, f"factory seed source {relative}", maximum=8 * 1024 * 1024
            )
        except OtaReleaseError as error:
            fail(str(error))
        destination = snapshot / relative
        write_file(destination, value, 0o400)
        records.append(
            {"path": relative, "sha256": sha256_bytes(value), "size": len(value)}
        )
    manifest = canonical_json({"files": records, "schema": 1})
    for directory in sorted(
        (path for path in snapshot.rglob("*") if path.is_dir()),
        key=lambda item: len(item.parts),
        reverse=True,
    ):
        os.chmod(directory, 0o500)
    os.chmod(snapshot, 0o500)
    return snapshot, manifest


def _capture_factory_seed_source(work: Path) -> tuple[Path, bytes]:
    return _capture_factory_tool_source(work, "factory-seed-source")


def build_migration_seed_tool(output: Path, work: Path) -> tuple[bytes, str]:
    snapshot, source_manifest = _capture_factory_seed_source(work)
    cxx = shlex.split(os.environ.get("CXX", "c++"))
    if not cxx:
        fail("CXX is empty")
    compiler = shutil.which(cxx[0])
    if compiler is None:
        fail("factory seed C++ compiler is unavailable")
    cxx[0] = compiler
    compiler_version = run([*cxx, "--version"]).splitlines()[0].strip()
    if not compiler_version or len(compiler_version) > 512:
        fail("factory seed compiler version is invalid")
    openssl_cflags = shlex.split(run(["pkg-config", "--cflags", "openssl"]))
    openssl_libraries = shlex.split(run(["pkg-config", "--libs", "openssl"]))
    command = [
        *cxx,
        "-std=c++17",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        "-Wno-deprecated-declarations",
        "-DRANGELINK_FACTORY_PROVISIONING_TOOL=1",
        f"-I{snapshot / 'firmware/lib/rangelink_production/src'}",
        f"-I{snapshot / 'firmware/lib/rangelink_core/src'}",
        f"-I{snapshot / 'protocol/generated/cpp'}",
        *openssl_cflags,
        *(str(snapshot / relative) for relative in MIGRATION_SEED_SOURCES),
        *openssl_libraries,
        "-o",
        str(output),
    ]
    run(command, cwd=snapshot)
    os.chmod(output, 0o500)
    compiler_identity = sha256_bytes(
        (compiler_version + "\n").encode("utf-8")
        + canonical_json({"cflags": openssl_cflags, "libraries": openssl_libraries})
    )
    # The tree was read-only for the entire compiler invocation. Restore only
    # after the tool exists so TemporaryDirectory can clean the private stage.
    for path in snapshot.rglob("*"):
        if path.is_file():
            os.chmod(path, 0o600)
    for directory in sorted(
        (path for path in snapshot.rglob("*") if path.is_dir()),
        key=lambda item: len(item.parts),
        reverse=True,
    ):
        os.chmod(directory, 0o700)
    os.chmod(snapshot, 0o700)
    return source_manifest, compiler_identity


def generate_migration_seed(
    work: Path,
    state_image: Path,
    board_id_path: Path,
    board_epoch: int,
    release_binding: dict[str, object],
    signed_compatibility_app: bytes,
) -> tuple[dict[str, Path], dict[str, object], bytes]:
    tool = work / "factory-migration-seed-tool"
    source_manifest, compiler_identity = build_migration_seed_tool(tool, work)
    binding_encoded = canonical_json(release_binding)
    binding_digest = bytes.fromhex(factory_release_binding_sha256(release_binding))
    signed_app_path = work / "signed-compatibility-app.sbv2.bin"
    binding_digest_path = work / "factory-release-binding.sha256.bin"
    write_file(signed_app_path, signed_compatibility_app, 0o400)
    write_file(binding_digest_path, binding_digest, 0o400)
    seed_output = work / "migration-seed"
    seed_output.mkdir(mode=0o700)
    run(
        [
            str(tool),
            "--state-a",
            str(state_image),
            "--signed-compatibility-app",
            str(signed_app_path),
            "--board-id",
            str(board_id_path),
            "--board-epoch",
            str(board_epoch),
            "--installed-software-version",
            str(release_binding["softwareVersion"]),
            "--source-secure-version",
            str(release_binding["secureVersion"]),
            "--hardware-secure-floor",
            str(release_binding["secureVersion"]),
            "--factory-release-binding-sha256",
            str(binding_digest_path),
            "--output-directory",
            str(seed_output),
        ],
        cwd=work,
    )
    expected_names = set(MIGRATION_SEED_OUTPUTS.values())
    if {path.name for path in seed_output.iterdir()} != expected_names:
        fail("factory migration seed output allowlist mismatch")
    outputs: dict[str, Path] = {}
    records: dict[str, object] = {}
    for nvs_key, name in MIGRATION_SEED_OUTPUTS.items():
        path = seed_output / name
        value = path.read_bytes()
        if not value:
            fail(f"factory migration seed output is empty: {name}")
        outputs[nvs_key] = path
        records[nvs_key] = {
            "artifact": f"private/migration-seed/{name}",
            "sha256": sha256_bytes(value),
            "size": len(value),
        }
    if records["state5/cut_a"] != {
        **records["state5/cut_b"],
        "artifact": records["state5/cut_a"]["artifact"],
    } or records["state/life_a"] != {
        **records["state/life_b"],
        "artifact": records["state/life_a"]["artifact"],
    }:
        fail("factory migration seed replicated peers are not byte-identical")
    seed_contract = {
        "compilerIdentitySha256": compiler_identity,
        "factoryReleaseBindingSha256": binding_digest.hex(),
        "forbiddenAbsentKeys": [
            "ota/ota_a",
            "ota/ota_b",
            "state/state_b",
            "state5/op_a",
            "state5/op_b",
            "state5/root_b",
        ],
        "records": records,
        "schema": 1,
        "signedCompatibilityAppSha256": sha256_bytes(signed_compatibility_app),
        "sourceManifestSha256": sha256_bytes(source_manifest),
    }
    return outputs, seed_contract, source_manifest


def generate_encrypted_nvs(
    work: Path,
    state_image: Path,
    migration_seed: dict[str, Path],
    wifi_setup_secret: Path,
    partition_size: int,
) -> tuple[Path, Path, str]:
    csv_path = work / "protected-state.csv"
    with csv_path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["key", "type", "encoding", "value"])
        writer.writerow(["state", "namespace", "", ""])
        writer.writerow(["state_a", "file", "binary", str(state_image)])
        writer.writerow(
            ["life_a", "file", "binary", str(migration_seed["state/life_a"])]
        )
        writer.writerow(
            ["life_b", "file", "binary", str(migration_seed["state/life_b"])]
        )
        writer.writerow(["state5", "namespace", "", ""])
        writer.writerow(
            ["root_a", "file", "binary", str(migration_seed["state5/root_a"])]
        )
        writer.writerow(
            ["cut_a", "file", "binary", str(migration_seed["state5/cut_a"])]
        )
        writer.writerow(
            ["cut_b", "file", "binary", str(migration_seed["state5/cut_b"])]
        )
        writer.writerow(["wap_psk", "file", "binary", str(wifi_setup_secret)])
        writer.writerow(["ota", "namespace", "", ""])
    os.chmod(csv_path, 0o600)

    run(
        [
            sys.executable,
            "-m",
            "esp_idf_nvs_partition_gen",
            "generate-key",
            "--outdir",
            str(work),
            "--keyfile",
            "nvs-keys.bin",
        ]
    )
    key_path = work / "keys" / "nvs-keys.bin"
    if not key_path.is_file():
        fail("NVS generator did not create the key partition")
    os.chmod(key_path, 0o600)

    encrypted_name = "rangelink-nvs.bin"
    run(
        [
            sys.executable,
            "-m",
            "esp_idf_nvs_partition_gen",
            "encrypt",
            str(csv_path),
            encrypted_name,
            hex(partition_size),
            "--inputkey",
            str(key_path),
            "--outdir",
            str(work),
        ]
    )
    encrypted_path = work / encrypted_name
    if not encrypted_path.is_file():
        fail("NVS generator did not create the encrypted protected-state partition")
    os.chmod(encrypted_path, 0o600)

    plain_name = "rangelink-nvs-reference.bin"
    run(
        [
            sys.executable,
            "-m",
            "esp_idf_nvs_partition_gen",
            "generate",
            str(csv_path),
            plain_name,
            hex(partition_size),
            "--outdir",
            str(work),
        ]
    )
    decrypted_name = "rangelink-nvs-readback.bin"
    run(
        [
            sys.executable,
            "-m",
            "esp_idf_nvs_partition_gen",
            "decrypt",
            str(encrypted_path),
            str(key_path),
            decrypted_name,
            "--outdir",
            str(work),
        ]
    )
    plain_path = work / plain_name
    decrypted_path = work / decrypted_name
    if not plain_path.is_file() or not decrypted_path.is_file():
        fail("NVS generator did not produce readback files")
    plain_hash = sha256_file(plain_path)
    if plain_hash != sha256_file(decrypted_path):
        fail("encrypted NVS readback does not match the generated plaintext partition")
    if key_path.stat().st_size != 0x1000 or encrypted_path.stat().st_size != partition_size:
        fail("generated NVS artifacts have unexpected sizes")
    return key_path, encrypted_path, plain_hash


def read_wifi_password(args: argparse.Namespace) -> bytes:
    if args.wifi_open:
        return b""
    if args.wifi_password_file is not None:
        value = read_secret_file(args.wifi_password_file, "Wi-Fi password file", 128)
    else:
        entered = getpass.getpass("Board Wi-Fi password (not logged): ")
        value = entered.encode("utf-8")
        entered = ""
    if len(value) < 8 or len(value) > 64:
        fail("secured Wi-Fi password must be 8-64 bytes; use --wifi-open explicitly otherwise")
    if b"\x00" in value:
        fail("Wi-Fi password must not contain a NUL byte")
    if len(value) == 64 and any(byte not in b"0123456789abcdefABCDEF" for byte in value):
        fail("a 64-byte Wi-Fi PSK must contain hexadecimal characters only")
    return value


def artifact_manifest(stage: Path) -> dict[str, dict[str, object]]:
    artifacts: dict[str, dict[str, object]] = {}
    for path in sorted(stage.rglob("*")):
        if not path.is_file() or path.name == "factory-bundle.json":
            continue
        relative = path.relative_to(stage).as_posix()
        artifacts[relative] = {
            "size": path.stat().st_size,
            "sha256": sha256_file(path),
            "sensitivity": "secret" if relative.startswith("private/") else "public",
        }
    return artifacts


def prepare(args: argparse.Namespace) -> Path:
    os.umask(0o077)
    output_root = ensure_output_root(args.output_root)
    try:
        approved_release = validate_approved_factory_release(
            args.approved_release_bundle,
            args.approved_build_output,
            args.approved_signed_bootloader,
            args.secure_boot_public_key,
            args.ota_public_key,
            args.espsecure_resolved,
            trusted_builder_authority_public_key=(
                args.trusted_builder_authority_public_key
            ),
        )
    except FactoryDryRunError as error:
        fail(f"approved factory release/build/signatures are invalid: {error}")
    release_binding = approved_release.binding
    signed_compatibility_app = approved_release.signed_image_bytes
    installed_software_version = int(release_binding["softwareVersion"])
    minimum_secure_version = int(release_binding["secureVersion"])
    if (
        args.minimum_secure_version is not None
        and args.minimum_secure_version != minimum_secure_version
    ) or (
        args.installed_software_version is not None
        and args.installed_software_version != installed_software_version
    ):
        fail("explicit factory versions must exactly match the approved release binding")
    ca, product_trust_anchor = load_ca_certificate(args.product_ca_cert)
    if release_binding.get("productTrustAnchor") != product_trust_anchor.record():
        fail("product CA certificate does not match the approved release trust anchor")
    ca_key = load_ca_private_key(args.product_ca_key, args.ca_key_password_file)
    ensure_ca_key_matches(ca, ca_key)
    ota_public_key = load_ota_public_key(args.ota_public_key)
    ota_spki = public_key_bytes(ota_public_key)
    ota_sec1 = raw_p256_public(ota_public_key)
    if (
        release_binding.get("otaPublicKeySpkiSha256")
        != hashlib.sha256(ota_spki).hexdigest()
        or release_binding.get("otaPublicKeySec1Sha256")
        != hashlib.sha256(ota_sec1).hexdigest()
    ):
        fail("OTA public key does not match the approved release binding")

    wifi_ssid = args.wifi_ssid.encode("utf-8")
    if len(wifi_ssid) < 1 or len(wifi_ssid) > 32:
        fail("Wi-Fi SSID must encode to 1-32 UTF-8 bytes")
    wifi_password = read_wifi_password(args)

    board_id_bytes = random_nonzero(16)
    board_id = base64url(board_id_bytes)
    pairing_credential_id_bytes = random_nonzero(16)
    pairing_credential_id = base64url(pairing_credential_id_bytes)
    claim_code_bytes = random_nonzero(16)
    claim_code = base64url(claim_code_bytes)
    if len(board_id) != 22 or len(pairing_credential_id) != 22 or len(claim_code) != 22:
        fail("internal base64url length invariant failed")
    board_epoch = int.from_bytes(random_nonzero(8), "big")

    board_identity_key = ec.generate_private_key(ec.SECP256R1())
    board_identity_public = raw_p256_public(board_identity_key.public_key())
    board_identity_fingerprint = hashlib.sha256(board_identity_public).digest()
    recovery_key = ec.generate_private_key(ec.SECP256R1())
    recovery_private = raw_p256_private(recovery_key)
    recovery_public_spki = public_key_bytes(recovery_key.public_key())
    recovery_public_key_sha256 = hashlib.sha256(recovery_public_spki).hexdigest()
    recovery_qr_payload = (
        f"rlr1.{board_id}.{recovery_public_key_sha256}."
        f"{base64url(recovery_private)}"
    )
    leaf_key, leaf_certificate = build_leaf_certificate(
        board_id, ca, ca_key, args.leaf_days
    )
    leaf_pem = leaf_certificate.public_bytes(serialization.Encoding.PEM)
    leaf_der = leaf_certificate.public_bytes(serialization.Encoding.DER)
    leaf_key_der = leaf_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    if len(leaf_der) > 2048 or len(leaf_key_der) > 512:
        fail("board TLS certificate/key exceeds firmware persistence limits")

    security2_password = base64url(random_nonzero(16))
    # Independent from the BLE Security2 password. Cross-protocol reuse would
    # turn disclosure of either QR field into credentials for both setup
    # transports. Eighteen random bytes encode to an exact 24-character AP PSK.
    softap_password = base64url(random_nonzero(18))
    if len(softap_password) != 24:
        fail("SoftAP password length invariant failed")
    security2_salt = random_nonzero(16)
    security2_verifier = srp_security2_verifier(
        WIFI_SECURITY2_USERNAME, security2_password, security2_salt
    )
    if len(security2_verifier) != SRP_VERIFIER_BYTES:
        fail("Security-2 verifier length invariant failed")

    partitions = parse_partition_layout()
    final = output_root / board_id
    if final.exists() or final.is_symlink():
        fail(f"refusing to overwrite existing board bundle: {final}")
    stage_root = Path(
        tempfile.mkdtemp(prefix=f".stage-{board_id}-", dir=output_root)
    )
    os.chmod(stage_root, 0o700)
    stage: Path | None = stage_root / board_id
    stage.mkdir(mode=0o700)
    final_created = False
    bundle_complete = False
    try:
        public_dir = stage / "public"
        private_dir = stage / "private"
        public_dir.mkdir(mode=0o700)
        private_dir.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(prefix=".work-", dir=output_root) as work_text:
            work = Path(work_text)
            os.chmod(work, 0o700)
            inputs = {
                "board-id.bin": board_id_bytes,
                "board-identity-private.bin": raw_p256_private(board_identity_key),
                "board-identity-public.bin": board_identity_public,
                "board-identity-fingerprint.bin": board_identity_fingerprint,
                "board-tls.der": leaf_der,
                "board-tls.key.der": leaf_key_der,
                "ota-public.bin": ota_sec1,
                "wifi-ssid.bin": wifi_ssid,
                "wifi-psk.bin": wifi_password,
                "wifi-security2-salt.bin": security2_salt,
                "wifi-security2-verifier.bin": security2_verifier,
                "wifi-softap-psk.bin": softap_password.encode("ascii"),
                "pairing-credential-id.bin": pairing_credential_id_bytes,
                "claim-code.bin": claim_code_bytes,
            }
            for name, value in inputs.items():
                write_file(work / name, value, 0o600)
            state_digest_inputs = {
                "wifi-ssid-sha256.bin": hashlib.sha256(wifi_ssid).digest(),
                "wifi-psk-sha256.bin": hashlib.sha256(wifi_password).digest(),
                "wifi-security2-salt-sha256.bin": hashlib.sha256(
                    security2_salt
                ).digest(),
                "wifi-security2-verifier-sha256.bin": hashlib.sha256(
                    security2_verifier
                ).digest(),
            }
            for name, value in state_digest_inputs.items():
                write_file(work / name, value, 0o600)
            state_tool = work / "factory-state-tool"
            state_source_manifest, state_compiler_identity = (
                _build_factory_state_binary(state_tool, work)
            )
            state_image = work / "state-a.bin"
            run(
                [
                    str(state_tool),
                    "--board-id",
                    str(work / "board-id.bin"),
                    "--board-identity-private",
                    str(work / "board-identity-private.bin"),
                    "--board-identity-public",
                    str(work / "board-identity-public.bin"),
                    "--board-identity-fingerprint",
                    str(work / "board-identity-fingerprint.bin"),
                    "--tls-certificate",
                    str(work / "board-tls.der"),
                    "--tls-private-key",
                    str(work / "board-tls.key.der"),
                    "--ota-public-key",
                    str(work / "ota-public.bin"),
                    "--wifi-ssid",
                    str(work / "wifi-ssid.bin"),
                    "--wifi-psk",
                    str(work / "wifi-psk.bin"),
                    "--wifi-security2-salt",
                    str(work / "wifi-security2-salt.bin"),
                    "--wifi-security2-verifier",
                    str(work / "wifi-security2-verifier.bin"),
                    "--pairing-credential-id",
                    str(work / "pairing-credential-id.bin"),
                    "--claim-code",
                    str(work / "claim-code.bin"),
                    "--board-epoch",
                    str(board_epoch),
                    "--minimum-secure-version",
                    str(minimum_secure_version),
                    "--installed-software-version",
                    str(installed_software_version),
                    "--output",
                    str(state_image),
                ]
            )
            if state_image.stat().st_size != 17785:
                fail("factory state tool did not emit the exact v4 image size")
            state_hash = sha256_file(state_image)
            state_inspector = work / "factory-state-inspector-tool"
            inspector_source_manifest, inspector_compiler_identity = (
                _build_factory_state_binary(state_inspector, work, inspector=True)
            )
            if (
                inspector_source_manifest != state_source_manifest
                or inspector_compiler_identity != state_compiler_identity
            ):
                fail("factory state generator/inspector source or compiler drifted")
            run(
                [
                    str(state_inspector),
                    "--state-a",
                    str(state_image),
                    "--board-id",
                    str(work / "board-id.bin"),
                    "--board-identity-public",
                    str(work / "board-identity-public.bin"),
                    "--board-identity-fingerprint",
                    str(work / "board-identity-fingerprint.bin"),
                    "--tls-certificate",
                    str(work / "board-tls.der"),
                    "--ota-public-key",
                    str(work / "ota-public.bin"),
                    "--pairing-credential-id",
                    str(work / "pairing-credential-id.bin"),
                    "--claim-code",
                    str(work / "claim-code.bin"),
                    "--wifi-ssid-sha256",
                    str(work / "wifi-ssid-sha256.bin"),
                    "--wifi-psk-sha256",
                    str(work / "wifi-psk-sha256.bin"),
                    "--wifi-security2-salt-sha256",
                    str(work / "wifi-security2-salt-sha256.bin"),
                    "--wifi-security2-verifier-sha256",
                    str(work / "wifi-security2-verifier-sha256.bin"),
                    "--board-epoch",
                    str(board_epoch),
                    "--minimum-secure-version",
                    str(minimum_secure_version),
                    "--installed-software-version",
                    str(installed_software_version),
                ]
            )
            initial_state_contract = {
                "compilerIdentitySha256": state_compiler_identity,
                "otaPublicKeySec1Sha256": hashlib.sha256(ota_sec1).hexdigest(),
                "otaPublicKeySpkiSha256": hashlib.sha256(ota_spki).hexdigest(),
                "schema": 1,
                "sourceManifestSha256": hashlib.sha256(
                    state_source_manifest
                ).hexdigest(),
                "wifiPskSha256": hashlib.sha256(wifi_password).hexdigest(),
                "wifiSecurity2SaltSha256": hashlib.sha256(
                    security2_salt
                ).hexdigest(),
                "wifiSecurity2VerifierSha256": hashlib.sha256(
                    security2_verifier
                ).hexdigest(),
                "wifiSsidSha256": hashlib.sha256(wifi_ssid).hexdigest(),
            }
            migration_seed, migration_seed_contract, seed_source_manifest = (
                generate_migration_seed(
                    work,
                    state_image,
                    work / "board-id.bin",
                    board_epoch,
                    release_binding,
                    signed_compatibility_app,
                )
            )
            key_partition, encrypted_nvs, decrypted_nvs_hash = generate_encrypted_nvs(
                work,
                state_image,
                migration_seed,
                work / "wifi-softap-psk.bin",
                int(partitions["rangelink"]["size"]),
            )
            shutil.copyfile(key_partition, private_dir / "nvs-keys.bin")
            shutil.copyfile(encrypted_nvs, private_dir / "rangelink-nvs.bin")
            os.chmod(private_dir / "nvs-keys.bin", 0o600)
            os.chmod(private_dir / "rangelink-nvs.bin", 0o600)
            seed_bundle_dir = private_dir / "migration-seed"
            seed_bundle_dir.mkdir(mode=0o700)
            for nvs_key, source in migration_seed.items():
                name = MIGRATION_SEED_OUTPUTS[nvs_key]
                write_file(seed_bundle_dir / name, source.read_bytes(), 0o600)
            write_file(
                private_dir / "migration-seed-source-manifest.json",
                seed_source_manifest,
                0o600,
            )
            write_file(
                private_dir / "factory-state-source-manifest.json",
                state_source_manifest,
                0o600,
            )

        ca_pem = ca.public_bytes(serialization.Encoding.PEM)
        write_file(public_dir / "product-root-ca.pem", ca_pem, 0o644)
        write_file(
            public_dir / "product-root-ca.der",
            product_trust_anchor.certificate_der,
            0o644,
        )
        write_file(
            public_dir / "approved-compatibility.sbv2.bin",
            signed_compatibility_app,
            0o644,
        )
        write_file(public_dir / "ota-update-public.bin", ota_sec1, 0o644)
        write_file(public_dir / "board-tls.pem", leaf_pem, 0o644)
        write_file(public_dir / "board-tls.der", leaf_der, 0o644)
        write_text(public_dir / "board-id.txt", board_id + "\n", 0o644)
        write_file(
            public_dir / "board-identity-public.bin", board_identity_public, 0o644
        )
        write_text(
            public_dir / "board-identity-fingerprint.txt",
            board_identity_fingerprint.hex() + "\n",
            0o644,
        )
        write_file(
            public_dir / "owner-recovery-public.spki.der",
            recovery_public_spki,
            0o644,
        )
        write_text(
            public_dir / "owner-recovery-public-sha256.txt",
            recovery_public_key_sha256 + "\n",
            0o644,
        )
        write_file(
            private_dir / "owner-recovery-private.bin", recovery_private, 0o600
        )
        write_text(
            private_dir / "owner-recovery-qr-payload.txt",
            recovery_qr_payload + "\n",
            0o600,
        )
        tls_leaf_sha256 = leaf_certificate.fingerprint(hashes.SHA256()).hex()
        pairing_payload = (
            f"rl1.{board_id}.{pairing_credential_id}.{claim_code}."
            f"{tls_leaf_sha256}"
        )
        write_text(
            private_dir / "pairing-qr-payload.txt", pairing_payload + "\n", 0o600
        )
        service_name = f"RL2-{board_id_bytes[-3:].hex().upper()}"
        device_label = {
            "schema": 3,
            "boardId": board_id,
            "boardIdentityFingerprintSha256": board_identity_fingerprint.hex(),
            "boardTlsCertificateSha256": tls_leaf_sha256,
            "recoveryPublicKeySha256": recovery_public_key_sha256,
            "ownerRecoveryQrPayload": recovery_qr_payload,
            "pairingCredentialId": pairing_credential_id,
            "claimCode": claim_code,
            "pairingQrPayload": pairing_payload,
            "wifiProvisioning": {
                "securityVersion": 2,
                "serviceName": service_name,
                "username": WIFI_SECURITY2_USERNAME,
                "password": security2_password,
                "softAp": {
                    "authentication": "WPA2-PSK",
                    "password": softap_password,
                    "serviceName": f"RL-SETUP-{board_id_bytes[-3:].hex().upper()}",
                    "transport": "HTTPS",
                },
            },
        }
        write_text(
            private_dir / "device-label.json",
            json.dumps(device_label, ensure_ascii=False, indent=2) + "\n",
            0o600,
        )

        manifest = {
            "schema": SCHEMA,
            "generator": "RangeLink prepare_factory_bundle.py",
            "generatorVersion": TOOL_VERSION,
            "status": "prepared-not-flashed",
            "createdAt": datetime.now(UTC).isoformat(),
            "boardId": board_id,
            "boardEpoch": str(board_epoch),
            "approvedRelease": release_binding,
            "factoryReleaseBindingSha256": factory_release_binding_sha256(
                release_binding
            ),
            "releaseSpecSha256": release_binding["releaseSpecSha256"],
            "productCaSha256": product_trust_anchor.certificate_sha256,
            "productCaSpkiSha256": product_trust_anchor.spki_sha256,
            "productTrustAnchorEvidenceSha256": product_trust_anchor.evidence_sha256,
            "boardTlsCertificateSha256": tls_leaf_sha256,
            "boardIdentityFingerprintSha256": board_identity_fingerprint.hex(),
            "recoveryPublicKeySha256": recovery_public_key_sha256,
            "initialStateSha256": state_hash,
            "initialState": initial_state_contract,
            "decryptedNvsSha256": decrypted_nvs_hash,
            "wifiSetupSecretSha256": hashlib.sha256(
                softap_password.encode("ascii")
            ).hexdigest(),
            "softwareVersion": str(installed_software_version),
            "minimumSecureVersion": minimum_secure_version,
            "migrationSeed": migration_seed_contract,
            "flashLayout": {
                "nvsKeys": {
                    "offset": partitions["nvs_keys"]["offset"],
                    "size": partitions["nvs_keys"]["size"],
                    "source": "private/nvs-keys.bin",
                    "requiresFlashEncryption": True,
                },
                "protectedState": {
                    "offset": partitions["rangelink"]["offset"],
                    "size": partitions["rangelink"]["size"],
                    "source": "private/rangelink-nvs.bin",
                    "nvsEncrypted": True,
                },
            },
            "hardwareMutationsPerformed": False,
            "remainingExternalGates": [
                "per-device Flash Encryption key preparation",
                "approved release/build/signature revalidation before factory execution",
                "authorized encrypted flash operation",
                "authorized eFuse provisioning and readback",
            ],
        }
        manifest["artifacts"] = artifact_manifest(stage)
        write_text(
            stage / "factory-bundle.json",
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            0o600,
        )
        validator_command = [
                sys.executable,
                str(VALIDATOR),
                str(stage),
                "--approved-release-bundle",
                str(args.approved_release_bundle),
                "--approved-build-output",
                str(args.approved_build_output),
                "--approved-signed-bootloader",
                str(args.approved_signed_bootloader),
                "--secure-boot-public-key",
                str(args.secure_boot_public_key),
                "--ota-public-key",
                str(args.ota_public_key),
                "--trusted-builder-authority-public-key",
                str(args.trusted_builder_authority_public_key),
                "--espsecure",
                str(args.espsecure_resolved),
            ]
        _publish_validated_stage(
            stage,
            final,
            output_root,
            lambda: run(validator_command),
        )
        stage = None
        final_created = True
        bundle_complete = True
    finally:
        if stage_root.exists():
            shutil.rmtree(stage_root)
        # A destination is never visible until the complete staged bundle has
        # passed its full validator. Once atomically published, never delete it
        # as an error-recovery shortcut; a post-rename durability error requires
        # explicit operator quarantine.

    return final


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "보드별 TLS/identity/pairing/Wi-Fi 자격 증명과 암호화된 NVS factory "
            "bundle을 생성합니다. 보드 flash와 eFuse는 변경하지 않습니다."
        )
    )
    parser.add_argument("--product-ca-cert", required=True, type=Path)
    parser.add_argument("--product-ca-key", required=True, type=Path)
    parser.add_argument("--approved-release-bundle", required=True, type=Path)
    parser.add_argument("--approved-build-output", required=True, type=Path)
    parser.add_argument("--approved-signed-bootloader", required=True, type=Path)
    parser.add_argument("--secure-boot-public-key", required=True, type=Path)
    parser.add_argument("--espsecure", type=Path)
    # Retain only enough argparse knowledge to emit a deliberate migration
    # failure.  These values are never read and cannot enable the removed,
    # self-asserted trust path.
    parser.add_argument("--approved-release-binding", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--signed-compatibility-app", type=Path, help=argparse.SUPPRESS)
    parser.add_argument(
        "--ca-key-password-file",
        type=Path,
        help="chmod 600인 CA 암호 파일. 생략하면 terminal에서 숨김 입력",
    )
    parser.add_argument("--ota-public-key", required=True, type=Path)
    parser.add_argument(
        "--trusted-builder-authority-public-key", required=True, type=Path
    )
    parser.add_argument("--wifi-ssid", required=True)
    wifi = parser.add_mutually_exclusive_group()
    wifi.add_argument(
        "--wifi-password-file",
        type=Path,
        help="chmod 600인 Wi-Fi 암호 파일. 생략하면 terminal에서 숨김 입력",
    )
    wifi.add_argument(
        "--wifi-open", action="store_true", help="암호 없는 Wi-Fi임을 명시"
    )
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--leaf-days", type=int, default=365)
    parser.add_argument("--minimum-secure-version", type=int)
    parser.add_argument("--installed-software-version", type=int)
    args = parser.parse_args()
    if (
        args.approved_release_binding is not None
        or args.signed_compatibility_app is not None
    ):
        parser.error(
            "self-asserted --approved-release-binding/--signed-compatibility-app "
            "were removed; provide the full approved release bundle, build output, "
            "externally signed bootloader, and Secure Boot/OTA public keys"
        )
    if args.minimum_secure_version is not None and (
        args.minimum_secure_version < 1 or args.minimum_secure_version > 32
    ):
        parser.error("--minimum-secure-version must be 1..32 for ESP32 SECURE_VERSION")
    if args.installed_software_version is not None and (
        args.installed_software_version < 1
        or args.installed_software_version > 0xFFFFFFFFFFFFFFFF
    ):
        parser.error("--installed-software-version must be 1..18446744073709551615")
    try:
        args.espsecure_resolved = locate_tool("espsecure", args.espsecure)
        bundle = prepare(args)
    except (FactoryPreparationError, OtaReleaseError, OSError, ValueError) as error:
        print(f"Factory bundle preparation: FAIL - {error}", file=sys.stderr)
        return 1
    print(f"Factory bundle preparation: PASS\nBundle: {bundle}")
    print(f"Board ID: {bundle.name}")
    print(f"Pairing label: {bundle / 'private/pairing-qr-payload.txt'}")
    print("Hardware unchanged: flash/eFuse 작업은 실행하지 않았습니다.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
