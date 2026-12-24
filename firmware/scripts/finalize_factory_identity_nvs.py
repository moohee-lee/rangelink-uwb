#!/usr/bin/env python3
"""Deterministically add verified FIB mirrors to a prepared factory NVS image.

The prepared bundle intentionally precedes physical chip binding.  After the
factory ledger reaches ``Provisioned`` and the external product authority signs
the exact FIB payload, this offline step decrypts the prepared logical NVS image,
adds only ``state5/fib_a`` and ``state5/fib_b``, re-encrypts it with the existing
per-device NVS key, and performs a semantic decrypt/readback.  It never accesses
hardware and never alters the base bundle.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import factory_identity_binding as fib
from factory_nvs_semantics import (
    FactoryNvsSemanticError,
    parse_factory_plaintext_nvs,
)


SCHEMA = 1
DOMAIN = "RangeLink-v2/factory-identity-nvs-finalization-v1"


class FactoryIdentityNvsFinalizationError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise FactoryIdentityNvsFinalizationError(message)


def sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def _artifact(bundle: Path, manifest: dict[str, object], relative: str) -> bytes:
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict):
        fail("base factory manifest artifacts are missing")
    metadata = artifacts.get(relative)
    if not isinstance(metadata, dict):
        fail(f"base factory artifact is absent: {relative}")
    path = bundle / relative
    value = fib._read_regular(path, relative, 16 * 1024 * 1024)
    if metadata.get("size") != len(value) or metadata.get("sha256") != sha256(value):
        fail(f"base factory artifact differs from manifest: {relative}")
    return value


def _run(command: list[str], cwd: Path) -> None:
    completed = subprocess.run(
        command,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        env={
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": str(cwd),
        },
    )
    if completed.returncode != 0:
        diagnostic = (completed.stderr or completed.stdout)[-4096:].decode(
            "utf-8", "replace"
        )
        fail(f"NVS generator failed: {diagnostic.strip()}")


def _decode_id(value: object, label: str) -> bytes:
    if not isinstance(value, str):
        fail(f"{label} is invalid")
    try:
        decoded = base64.urlsafe_b64decode(value + "==")
    except (TypeError, ValueError) as error:
        fail(f"{label} is invalid: {error}")
    if (
        len(decoded) != 16
        or not any(decoded)
        or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value
    ):
        fail(f"{label} is not canonical nonzero base64url")
    return decoded


def _verify_binding_inputs(
    payload: bytes,
    board_id: str,
    manifest: dict[str, object],
    bundle_manifest_bytes: bytes,
    board_public: bytes,
    tls_certificate: bytes,
    recovery_spki: bytes,
    device_label_bytes: bytes,
    ceremony_plan_bytes: bytes,
) -> None:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        board_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), board_public
        )
        board_spki = board_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        leaf = x509.load_der_x509_certificate(tls_certificate)
        tls_spki = leaf.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        serial = leaf.serial_number.to_bytes(
            max(1, (leaf.serial_number.bit_length() + 7) // 8), "big"
        )
        recovery_key = serialization.load_der_public_key(recovery_spki)
        if not isinstance(recovery_key, ec.EllipticCurvePublicKey) or not isinstance(
            recovery_key.curve, ec.SECP256R1
        ):
            fail("base recovery key is not P-256")
        label = json.loads(device_label_bytes)
    except (TypeError, ValueError, UnicodeError, json.JSONDecodeError) as error:
        fail(f"base identity artifact is invalid: {error}")
    if not isinstance(label, dict):
        fail("base device label is invalid")
    pairing_id = _decode_id(label.get("pairingCredentialId"), "pairing credential ID")
    try:
        plan = json.loads(ceremony_plan_bytes)
        plan_board = plan["board"]
        plan_keys = plan["keys"]
    except (UnicodeError, json.JSONDecodeError, KeyError, TypeError) as error:
        fail(f"factory ceremony plan is invalid: {error}")
    checks = {
        "board": (payload[16:32], _decode_id(board_id, "board ID")),
        "eFuse MAC": (payload[32:38], bytes.fromhex(plan_board["efuseMacHex"])),
        "chip identity": (payload[46:78], bytes.fromhex(plan_board["chipIdentitySha256"])),
        "board SPKI": (payload[78:110], hashlib.sha256(board_spki).digest()),
        "BLE SPKI": (payload[110:142], hashlib.sha256(board_spki).digest()),
        "TLS certificate": (payload[142:174], hashlib.sha256(tls_certificate).digest()),
        "TLS SPKI": (payload[174:206], hashlib.sha256(tls_spki).digest()),
        "TLS serial": (payload[206:238], hashlib.sha256(serial).digest()),
        "pairing credential": (payload[238:254], pairing_id),
        "flash key": (payload[254:286], bytes.fromhex(plan_keys["flashEncryptionKeySha256"])),
        "recovery key": (payload[286:318], hashlib.sha256(recovery_spki).digest()),
        "base bundle": (payload[318:350], hashlib.sha256(bundle_manifest_bytes).digest()),
        "ceremony plan": (payload[350:382], hashlib.sha256(ceremony_plan_bytes).digest()),
        "release binding": (
            payload[382:414],
            bytes.fromhex(str(manifest.get("factoryReleaseBindingSha256"))),
        ),
    }
    wafer, coding = int(plan_board["waferVersionMajor"]), int(plan_board["codingScheme"])
    if payload[38:46] != wafer.to_bytes(4, "big") + coding.to_bytes(4, "big"):
        fail("factory identity wafer/coding tuple differs from ceremony plan")
    for label_name, (actual, expected) in checks.items():
        if actual != expected:
            fail(f"factory identity {label_name} binding differs")


def finalize(args: argparse.Namespace) -> None:
    bundle = args.base_bundle.resolve(strict=True)
    manifest_bytes = fib._read_regular(
        bundle / "factory-bundle.json", "base factory manifest", 4 * 1024 * 1024
    )
    try:
        manifest = json.loads(manifest_bytes)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"base factory manifest is invalid: {error}")
    if not isinstance(manifest, dict) or manifest.get("status") != "prepared-not-flashed":
        fail("base factory manifest is not a prepared bundle")
    board_id = manifest.get("boardId")
    if not isinstance(board_id, str) or bundle.name != board_id:
        fail("base factory bundle board identity differs")
    key_partition = _artifact(bundle, manifest, "private/nvs-keys.bin")
    base_nvs = _artifact(bundle, manifest, "private/rangelink-nvs.bin")
    product_ca = _artifact(bundle, manifest, "public/product-root-ca.pem")
    board_public = _artifact(bundle, manifest, "public/board-identity-public.bin")
    tls_certificate = _artifact(bundle, manifest, "public/board-tls.der")
    recovery_spki = _artifact(
        bundle, manifest, "public/owner-recovery-public.spki.der"
    )
    device_label = _artifact(bundle, manifest, "private/device-label.json")
    ceremony_plan = fib._read_regular(
        args.ceremony_plan, "factory ceremony plan", 4 * 1024 * 1024
    )
    first = fib._read_regular(
        args.factory_identity_dir / "fib_a.bin", "factory identity mirror A", 4096
    )
    second = fib._read_regular(
        args.factory_identity_dir / "fib_b.bin", "factory identity mirror B", 4096
    )
    if first != second:
        fail("factory identity mirrors differ")
    authority = fib._load_factory_identity_authority(product_ca)
    payload = fib.verify_record(first, authority, expected_board_id=board_id)
    _verify_binding_inputs(
        payload,
        board_id,
        manifest,
        manifest_bytes,
        board_public,
        tls_certificate,
        recovery_spki,
        device_label,
        ceremony_plan,
    )

    output = args.output_dir
    if output.exists() or output.is_symlink():
        fail("finalization output directory must not already exist")
    output.mkdir(mode=0o700, parents=False)
    try:
        with tempfile.TemporaryDirectory(prefix=".nvs-finalize-", dir=output.parent) as text:
            work = Path(text)
            key_path = work / "nvs-keys.bin"
            base_path = work / "base-nvs.bin"
            key_path.write_bytes(key_partition)
            base_path.write_bytes(base_nvs)
            key_path.chmod(0o600)
            base_path.chmod(0o600)
            _run(
                [
                    sys.executable,
                    "-m",
                    "esp_idf_nvs_partition_gen",
                    "decrypt",
                    str(base_path),
                    str(key_path),
                    "base-plain.bin",
                    "--outdir",
                    str(work),
                ],
                work,
            )
            plain = (work / "base-plain.bin").read_bytes()
            try:
                records = parse_factory_plaintext_nvs(plain)
            except FactoryNvsSemanticError as error:
                fail(f"base plaintext NVS is invalid: {error}")
            records["state5"]["fib_a"] = first
            records["state5"]["fib_b"] = second
            csv_path = work / "final.csv"
            with csv_path.open("x", encoding="utf-8", newline="") as stream:
                writer = csv.writer(stream, lineterminator="\n")
                writer.writerow(["key", "type", "encoding", "value"])
                for namespace in ("state", "state5", "ota"):
                    writer.writerow([namespace, "namespace", "", ""])
                    for key in sorted(records[namespace]):
                        blob = work / f"{namespace}-{key}.bin"
                        blob.write_bytes(records[namespace][key])
                        blob.chmod(0o600)
                        writer.writerow([key, "file", "binary", str(blob)])
            csv_path.chmod(0o600)
            _run(
                [
                    sys.executable,
                    "-m",
                    "esp_idf_nvs_partition_gen",
                    "encrypt",
                    str(csv_path),
                    "final-nvs.bin",
                    hex(len(base_nvs)),
                    "--inputkey",
                    str(key_path),
                    "--outdir",
                    str(work),
                ],
                work,
            )
            final_nvs = (work / "final-nvs.bin").read_bytes()
            _run(
                [
                    sys.executable,
                    "-m",
                    "esp_idf_nvs_partition_gen",
                    "decrypt",
                    str(work / "final-nvs.bin"),
                    str(key_path),
                    "final-readback.bin",
                    "--outdir",
                    str(work),
                ],
                work,
            )
            final_plain = (work / "final-readback.bin").read_bytes()
            try:
                readback = parse_factory_plaintext_nvs(
                    final_plain, require_factory_identity=True
                )
            except FactoryNvsSemanticError as error:
                fail(f"final plaintext NVS is invalid: {error}")
            if (
                readback["state5"].get("fib_a") != first
                or readback["state5"].get("fib_b") != second
            ):
                fail("final factory identity readback differs")
            if len(final_nvs) != len(base_nvs):
                fail("final protected NVS partition size differs")
            fib._write_fresh(
                output / "rangelink-nvs-with-factory-identity.bin",
                final_nvs,
                0o600,
            )
            receipt = {
                "baseFactoryBundleJsonSha256": sha256(manifest_bytes),
                "baseProtectedNvsSha256": sha256(base_nvs),
                "boardId": board_id,
                "domain": DOMAIN,
                "factoryIdentityRecordSha256": sha256(first),
                "finalPlaintextNvsSha256": sha256(final_plain),
                "finalProtectedNvsSha256": sha256(final_nvs),
                "ledgerEventSha256": payload[414:446].hex(),
                "schema": SCHEMA,
            }
            fib._write_fresh(
                output / "factory-identity-nvs-finalization.json",
                canonical_json(receipt),
                0o600,
            )
    except Exception:
        if output.exists():
            shutil.rmtree(output)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-bundle", required=True, type=Path)
    parser.add_argument("--ceremony-plan", required=True, type=Path)
    parser.add_argument("--factory-identity-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    finalize(parser.parse_args())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
