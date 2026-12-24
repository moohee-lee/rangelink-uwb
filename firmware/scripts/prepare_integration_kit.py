#!/usr/bin/env python3
"""Create or validate a reversible, test-only RangeLink integration kit.

The output intentionally contains plaintext lab credentials and must never be
used as production/factory evidence. It never opens a serial port or changes a
board; upload is owned by ``upload_integration.sh``.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import os
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SCRIPT_DIR = Path(__file__).resolve().parent
REPOSITORY = SCRIPT_DIR.parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from prepare_factory_bundle import (  # noqa: E402
    WIFI_SECURITY2_USERNAME,
    _build_factory_state_binary,
    base64url,
    build_leaf_certificate,
    raw_p256_private,
    raw_p256_public,
    run,
    srp_security2_verifier,
)
from product_trust_anchor import (  # noqa: E402
    factory_identity_authority_from_public_key,
    generated_product_trust_anchor_header,
    product_trust_anchor_from_der,
)

SCHEMA = 1
MODE = "integration-test-only"
PARTITION_SIZE = 0x40000
FIXED_CLAIM_BYTES = 112
P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)
DISABLED_SDKCONFIG = {
    "CONFIG_APP_ANTI_ROLLBACK",
    "CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK",
    "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE",
    "CONFIG_NVS_ENCRYPTION",
    "CONFIG_SECURE_BOOT",
    "CONFIG_SECURE_BOOT_V2_ENABLED",
    "CONFIG_SECURE_FLASH_ENC_ENABLED",
    "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE",
    "CONFIG_SECURE_SIGNED_APPS",
    "CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME",
}


class IntegrationKitError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise IntegrationKitError(message)


def write_new(path: Path, value: bytes, mode: int) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        cursor = 0
        while cursor < len(value):
            cursor += os.write(descriptor, value[cursor:])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_regular(path: Path, maximum: int = 16 * 1024 * 1024) -> bytes:
    if path.is_symlink():
        fail(f"symlink is forbidden: {path}")
    try:
        status = path.stat()
    except OSError as error:
        fail(f"required file is unavailable: {path}: {error}")
    if (
        not stat.S_ISREG(status.st_mode)
        or status.st_uid != os.getuid()
        or status.st_size < 1
        or status.st_size > maximum
        or status.st_mode & 0o022
    ):
        fail(f"unsafe integration artifact: {path}")
    return path.read_bytes()


def sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def make_root_ca(private_key: ec.EllipticCurvePrivateKey) -> x509.Certificate:
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RangeLink Lab"),
            x509.NameAttribute(
                NameOID.COMMON_NAME, "RangeLink Integration TEST Root CA"
            ),
        ]
    )
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                private_key.public_key()
            ),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )


def sdkconfig_defaults() -> bytes:
    source = (REPOSITORY / "firmware" / "sdkconfig.defaults").read_text(
        encoding="utf-8"
    )
    seen: set[str] = set()
    output: list[str] = [
        "# GENERATED TEST-ONLY CONFIG. NEVER USE FOR A PRODUCTION RELEASE.",
    ]
    for line in source.splitlines():
        key = line.split("=", 1)[0] if line.startswith("CONFIG_") else ""
        if key in DISABLED_SDKCONFIG:
            output.append(f"# {key} is not set")
            seen.add(key)
        else:
            output.append(line)
    for key in sorted(DISABLED_SDKCONFIG - seen):
        output.append(f"# {key} is not set")
    return ("\n".join(output) + "\n").encode("utf-8")


def make_android_claim(
    board_id: bytes,
    board_identity_fingerprint: bytes,
    tls_digest: bytes,
    setup_ssid: str,
    setup_password: str,
    manufacturer_key: ec.EllipticCurvePrivateKey,
) -> bytes:
    issued_at = int(time.time() * 1000)
    claim_id = secrets.token_bytes(16)
    ssid = setup_ssid.encode("ascii")
    password = setup_password.encode("ascii")
    payload = b"".join(
        (
            b"RLC1",
            bytes((1, 1, 1, 0)),
            board_id,
            board_identity_fingerprint,
            tls_digest,
            claim_id,
            struct.pack(">Q", issued_at),
            bytes((len(ssid),)),
            ssid,
            bytes((len(password),)),
            password,
        )
    )
    if len(payload) != FIXED_CLAIM_BYTES + 1 + len(ssid) + 1 + 24:
        fail("Android integration claim size invariant failed")
    signature = manufacturer_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    return f"rlc1.{base64url(payload)}.{base64url(signature)}\n".encode("ascii")


def build_plain_nvs(work: Path, state_image: Path, setup_password: bytes) -> Path:
    setup_secret = work / "wifi-softap-password.bin"
    write_new(setup_secret, setup_password, 0o600)
    csv_path = work / "integration-state.csv"
    with csv_path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["key", "type", "encoding", "value"])
        writer.writerow(["state", "namespace", "", ""])
        writer.writerow(["state_a", "file", "binary", str(state_image)])
        writer.writerow(["state5", "namespace", "", ""])
        writer.writerow(["wap_psk", "file", "binary", str(setup_secret)])
        writer.writerow(["ota", "namespace", "", ""])
    os.chmod(csv_path, 0o600)
    output_name = "integration-rangelink-nvs.bin"
    run(
        [
            sys.executable,
            "-m",
            "esp_idf_nvs_partition_gen",
            "generate",
            str(csv_path),
            output_name,
            hex(PARTITION_SIZE),
            "--outdir",
            str(work),
        ]
    )
    output = work / output_name
    if not output.is_file() or output.stat().st_size != PARTITION_SIZE:
        fail("plain integration NVS generation failed")
    os.chmod(output, 0o600)
    return output


def prepare(output_root: Path) -> Path:
    os.umask(0o077)
    output_root = output_root.expanduser().resolve()
    if output_root in {Path("/"), Path.home().resolve(), REPOSITORY.resolve()}:
        fail("unsafe integration output root")
    output_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root_status = output_root.stat()
    if root_status.st_uid != os.getuid() or stat.S_IMODE(root_status.st_mode) != 0o700:
        fail("integration output root must be current-user-owned mode 700")

    board_id = secrets.token_bytes(16)
    if not any(board_id):
        fail("CSPRNG returned an invalid board ID")
    board_id_text = base64url(board_id)
    final = output_root / board_id_text
    if final.exists() or final.is_symlink():
        fail("refusing to overwrite an integration kit")
    stage = Path(tempfile.mkdtemp(prefix=".integration-stage-", dir=output_root))
    os.chmod(stage, 0o700)
    try:
        public = stage / "public"
        private = stage / "private"
        generated = stage / "generated"
        for directory in (public, private, generated):
            directory.mkdir(mode=0o700)

        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_certificate = make_root_ca(ca_key)
        ca_der = ca_certificate.public_bytes(serialization.Encoding.DER)
        ca_pem = ca_certificate.public_bytes(serialization.Encoding.PEM)
        anchor = product_trust_anchor_from_der(ca_der)
        factory_authority_key = ec.generate_private_key(ec.SECP256R1())
        factory_authority = factory_identity_authority_from_public_key(
            factory_authority_key.public_key()
        )
        manufacturer_key = ec.generate_private_key(ec.SECP256R1())
        ota_key = ec.generate_private_key(ec.SECP256R1())
        board_identity_key = ec.generate_private_key(ec.SECP256R1())
        board_identity_public = raw_p256_public(board_identity_key.public_key())
        board_identity_fingerprint = hashlib.sha256(board_identity_public).digest()
        leaf_key, leaf_certificate = build_leaf_certificate(
            board_id_text, ca_certificate, ca_key, 365
        )
        leaf_der = leaf_certificate.public_bytes(serialization.Encoding.DER)
        leaf_key_der = leaf_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        tls_digest = hashlib.sha256(leaf_der).digest()

        pairing_id = secrets.token_bytes(16)
        claim_code = secrets.token_bytes(16)
        board_epoch = int.from_bytes(secrets.token_bytes(8), "big") or 1
        setup_password = base64url(secrets.token_bytes(18))
        setup_ssid = "RL-SETUP-" + board_id.hex()[-6:].upper()
        security2_password = base64url(secrets.token_bytes(16))
        security2_salt = secrets.token_bytes(16)
        security2_verifier = srp_security2_verifier(
            WIFI_SECURITY2_USERNAME, security2_password, security2_salt
        )

        with tempfile.TemporaryDirectory(prefix="work-", dir=stage) as work_text:
            work = Path(work_text)
            os.chmod(work, 0o700)
            inputs = {
                "board-id.bin": board_id,
                "board-identity-private.bin": raw_p256_private(board_identity_key),
                "board-identity-public.bin": board_identity_public,
                "board-identity-fingerprint.bin": board_identity_fingerprint,
                "board-tls.der": leaf_der,
                "board-tls.key.der": leaf_key_der,
                "ota-public.bin": raw_p256_public(ota_key.public_key()),
                "wifi-ssid.bin": b"RL-INTEGRATION-UNCONFIGURED",
                "wifi-psk.bin": base64url(secrets.token_bytes(16)).encode("ascii"),
                "wifi-security2-salt.bin": security2_salt,
                "wifi-security2-verifier.bin": security2_verifier,
                "pairing-credential-id.bin": pairing_id,
                "claim-code.bin": claim_code,
            }
            for name, value in inputs.items():
                write_new(work / name, value, 0o600)
            state_tool = work / "factory-state-tool"
            _build_factory_state_binary(state_tool, work)
            state_image = work / "state-a.bin"
            run(
                [
                    str(state_tool),
                    "--board-id", str(work / "board-id.bin"),
                    "--board-identity-private", str(work / "board-identity-private.bin"),
                    "--board-identity-public", str(work / "board-identity-public.bin"),
                    "--board-identity-fingerprint", str(work / "board-identity-fingerprint.bin"),
                    "--tls-certificate", str(work / "board-tls.der"),
                    "--tls-private-key", str(work / "board-tls.key.der"),
                    "--ota-public-key", str(work / "ota-public.bin"),
                    "--wifi-ssid", str(work / "wifi-ssid.bin"),
                    "--wifi-psk", str(work / "wifi-psk.bin"),
                    "--wifi-security2-salt", str(work / "wifi-security2-salt.bin"),
                    "--wifi-security2-verifier", str(work / "wifi-security2-verifier.bin"),
                    "--pairing-credential-id", str(work / "pairing-credential-id.bin"),
                    "--claim-code", str(work / "claim-code.bin"),
                    "--board-epoch", str(board_epoch),
                    "--minimum-secure-version", "1",
                    "--installed-software-version", "1",
                    "--output", str(state_image),
                ]
            )
            nvs_image = build_plain_nvs(
                work, state_image, setup_password.encode("ascii")
            )
            write_new(
                private / "integration-rangelink-nvs.bin",
                nvs_image.read_bytes(),
                0o600,
            )

        pairing_payload = (
            f"rl1.{board_id_text}.{base64url(pairing_id)}."
            f"{base64url(claim_code)}.{tls_digest.hex()}\n"
        ).encode("ascii")
        android_claim = make_android_claim(
            board_id,
            board_identity_fingerprint,
            tls_digest,
            setup_ssid,
            setup_password,
            manufacturer_key,
        )
        manufacturer_public_der = manufacturer_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        trust_properties = (
            "RANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64="
            + base64.b64encode(manufacturer_public_der).decode("ascii")
            + "\nRANGELINK_PRODUCT_CA_DER_BASE64="
            + base64.b64encode(ca_der).decode("ascii")
            + "\n"
        ).encode("ascii")

        write_new(public / "product-root-ca.pem", ca_pem, 0o644)
        write_new(public / "product-root-ca.der", ca_der, 0o644)
        write_new(public / "board-tls.der", leaf_der, 0o644)
        write_new(public / "board-id.txt", (board_id_text + "\n").encode(), 0o644)
        write_new(
            public / "manufacturer-claim-public-key.der",
            manufacturer_public_der,
            0o644,
        )
        write_new(public / "android-trust.properties", trust_properties, 0o644)
        write_new(private / "android-onboarding-claim.txt", android_claim, 0o600)
        write_new(private / "pairing-qr-payload.txt", pairing_payload, 0o600)
        write_new(
            generated / "generated_product_trust_anchor.h",
            generated_product_trust_anchor_header(anchor, factory_authority),
            0o644,
        )
        write_new(
            generated / "sdkconfig.integration.defaults",
            sdkconfig_defaults(),
            0o644,
        )

        files: dict[str, dict[str, object]] = {}
        for path in sorted(stage.rglob("*")):
            if path.is_file():
                relative = path.relative_to(stage).as_posix()
                value = path.read_bytes()
                files[relative] = {"sha256": sha256(value), "size": len(value)}
        manifest = {
            "boardId": board_id_text,
            "createdAtEpochMs": int(time.time() * 1000),
            "files": files,
            "hardwareSecurity": "intentionally-not-enabled",
            "mode": MODE,
            "nvsOffset": "0x830000",
            "nvsSize": PARTITION_SIZE,
            "schema": SCHEMA,
        }
        write_new(
            stage / "integration-kit.json",
            (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(),
            0o600,
        )
        os.rename(stage, final)
        stage = final
        validate(final)
        return final
    except Exception:
        if stage.exists() and stage != final:
            shutil.rmtree(stage, ignore_errors=True)
        raise


def validate(kit: Path) -> None:
    kit = kit.expanduser().resolve()
    if kit.is_symlink() or not kit.is_dir():
        fail("integration kit must be a real directory")
    manifest_bytes = read_regular(kit / "integration-kit.json", 1024 * 1024)
    try:
        manifest = json.loads(manifest_bytes)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"integration manifest is invalid: {error}")
    if (
        manifest.get("schema") != SCHEMA
        or manifest.get("mode") != MODE
        or manifest.get("hardwareSecurity") != "intentionally-not-enabled"
        or manifest.get("nvsOffset") != "0x830000"
        or manifest.get("nvsSize") != PARTITION_SIZE
    ):
        fail("integration manifest policy differs")
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        fail("integration manifest file set is empty")
    actual = {
        path.relative_to(kit).as_posix()
        for path in kit.rglob("*")
        if path.is_file() and path.name != "integration-kit.json"
    }
    if actual != set(files):
        fail("integration kit file allowlist differs")
    for relative, record in files.items():
        if not isinstance(record, dict) or set(record) != {"sha256", "size"}:
            fail(f"invalid integration artifact record: {relative}")
        value = read_regular(kit / relative)
        if len(value) != record["size"] or sha256(value) != record["sha256"]:
            fail(f"integration artifact changed: {relative}")
    nvs = read_regular(kit / "private/integration-rangelink-nvs.bin")
    if len(nvs) != PARTITION_SIZE:
        fail("integration NVS has the wrong size")


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    create = subparsers.add_parser("create")
    create.add_argument("--output-root", required=True, type=Path)
    create.add_argument(
        "--acknowledge-test-only",
        action="store_true",
        help="confirm that this kit is not production security evidence",
    )
    check = subparsers.add_parser("validate")
    check.add_argument("kit", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "create":
            if not args.acknowledge_test_only:
                fail("--acknowledge-test-only is required")
            kit = prepare(args.output_root)
            print("RangeLink integration kit: TEST ONLY - NOT FOR PRODUCTION")
            print(f"Kit: {kit}")
            print(f"Board ID: {(kit / 'public/board-id.txt').read_text().strip()}")
            print(f"Android claim: {kit / 'private/android-onboarding-claim.txt'}")
            print(f"Edge claim: {kit / 'private/pairing-qr-payload.txt'}")
        else:
            validate(args.kit)
            print("RangeLink integration kit validation: PASS")
    except IntegrationKitError as error:
        print(f"integration kit error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
