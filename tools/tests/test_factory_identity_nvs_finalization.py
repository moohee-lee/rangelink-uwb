from __future__ import annotations

import base64
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
import zlib
from argparse import Namespace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "firmware" / "scripts"))

import factory_identity_binding as fib  # noqa: E402
import factory_identity_ledger as ledger  # noqa: E402
import finalize_factory_identity_nvs as finalizer  # noqa: E402
import prepare_factory_bundle as bundle_tool  # noqa: E402


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def write(path: Path, value: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(value)
    path.chmod(0o600)


class FactoryIdentityNvsFinalizationTests(unittest.TestCase):
    @staticmethod
    def low_s(key: ec.EllipticCurvePrivateKey, value: bytes) -> bytes:
        der = key.sign(value, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        if s > ledger.P256_ORDER // 2:
            s = ledger.P256_ORDER - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def create_fixture(self, root: Path) -> tuple[Path, Path, Path]:
        board_bytes = bytes(range(1, 17))
        pairing_bytes = bytes(range(33, 49))
        board_id = b64(board_bytes)
        pairing_id = b64(pairing_bytes)
        bundle = root / board_id
        product_key = ec.generate_private_key(ec.SECP256R1())
        board_key = ec.generate_private_key(ec.SECP256R1())
        recovery_key = ec.generate_private_key(ec.SECP256R1())
        product_name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "RangeLink Test Product CA")]
        )
        now = datetime.now(UTC)
        product_ca = (
            x509.CertificateBuilder()
            .subject_name(product_name)
            .issuer_name(product_name)
            .public_key(product_key.public_key())
            .serial_number(1)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .sign(product_key, hashes.SHA256())
        )
        leaf_name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, board_id)]
        )
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = (
            x509.CertificateBuilder()
            .subject_name(leaf_name)
            .issuer_name(product_name)
            .public_key(leaf_key.public_key())
            .serial_number(0x123456789ABCDEF)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .sign(product_key, hashes.SHA256())
        )
        board_public = board_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        board_spki = board_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        recovery_spki = recovery_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        leaf_der = leaf.public_bytes(serialization.Encoding.DER)
        write(
            bundle / "public/product-root-ca.pem",
            product_ca.public_bytes(serialization.Encoding.PEM),
        )
        write(bundle / "public/board-identity-public.bin", board_public)
        write(bundle / "public/board-tls.der", leaf_der)
        write(bundle / "public/owner-recovery-public.spki.der", recovery_spki)
        write(
            bundle / "private/device-label.json",
            finalizer.canonical_json({"pairingCredentialId": pairing_id}),
        )

        work = root / "nvs-work"
        work.mkdir(mode=0o700)
        state = work / "state.bin"
        write(state, b"state-a")
        migration: dict[str, Path] = {}
        for index, key in enumerate(bundle_tool.MIGRATION_SEED_OUTPUTS, 1):
            path = work / f"seed-{index}.bin"
            write(path, (key + "\n").encode("ascii"))
            migration[key] = path
        wifi_setup_secret = work / "wifi-softap-psk.bin"
        write(wifi_setup_secret, b"fixture-softap-secret-01")
        key_path, nvs_path, _ = bundle_tool.generate_encrypted_nvs(
            work, state, migration, wifi_setup_secret, 0x40000
        )
        shutil.copyfile(key_path, bundle / "private/nvs-keys.bin")
        shutil.copyfile(nvs_path, bundle / "private/rangelink-nvs.bin")
        (bundle / "private/nvs-keys.bin").chmod(0o600)
        (bundle / "private/rangelink-nvs.bin").chmod(0o600)

        release_digest = sha(b"release-binding")
        artifact_names = (
            "private/nvs-keys.bin",
            "private/rangelink-nvs.bin",
            "public/product-root-ca.pem",
            "public/board-identity-public.bin",
            "public/board-tls.der",
            "public/owner-recovery-public.spki.der",
            "private/device-label.json",
        )
        artifacts: dict[str, object] = {}
        for name in artifact_names:
            value = (bundle / name).read_bytes()
            artifacts[name] = {"size": len(value), "sha256": sha(value)}
        manifest = {
            "artifacts": artifacts,
            "boardId": board_id,
            "factoryReleaseBindingSha256": release_digest,
            "status": "prepared-not-flashed",
        }
        manifest_bytes = finalizer.canonical_json(manifest)
        write(bundle / "factory-bundle.json", manifest_bytes)

        mac = "020000000001"
        flash_digest = sha(b"flash-key")
        ceremony = root / "ceremony-plan.json"
        ceremony_bytes = finalizer.canonical_json(
            {
                "board": {
                    "chipIdentitySha256": ledger._chip_identity_sha256(
                        mac, 3, 0
                    ),
                    "codingScheme": 0,
                    "efuseMacHex": mac,
                    "waferVersionMajor": 3,
                },
                "keys": {"flashEncryptionKeySha256": flash_digest},
            }
        )
        write(ceremony, ceremony_bytes)
        binding = {
            "boardId": board_id,
            "efuseMacHex": mac,
            "waferVersionMajor": 3,
            "codingScheme": 0,
            "chipIdentitySha256": ledger._chip_identity_sha256(mac, 3, 0),
            "boardIdentitySpkiSha256": sha(board_spki),
            "bleIdentitySpkiSha256": sha(board_spki),
            "tlsCertificateSha256": sha(leaf_der),
            "tlsSpkiSha256": sha(
                leaf_key.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ),
            "tlsSerialHex": leaf.serial_number.to_bytes(8, "big").hex(),
            "pairingCredentialId": pairing_id,
            "flashEncryptionKeySha256": flash_digest,
            "recoveryPublicKeySha256": sha(recovery_spki),
            "factoryBundleJsonSha256": sha(manifest_bytes),
            "ceremonyPlanSha256": sha(ceremony_bytes),
            "releaseBindingSha256": release_digest,
        }
        record = ledger.BoardRecord(
            "Provisioned", binding, sha(b"ledger-provisioned-event")
        )
        payload = fib._binding_payload(record, board_id)
        signature = self.low_s(product_key, fib.SIGNATURE_DOMAIN + payload)
        without_crc = payload + signature
        encoded = without_crc + zlib.crc32(without_crc).to_bytes(4, "big")
        fib_dir = root / "fib"
        write(fib_dir / "fib_a.bin", encoded)
        write(fib_dir / "fib_b.bin", encoded)
        return bundle, ceremony, fib_dir

    def test_finalizer_adds_only_verified_mirrors_and_reads_back(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, ceremony, fib_dir = self.create_fixture(root)
            output = root / "final"
            finalizer.finalize(
                Namespace(
                    base_bundle=bundle,
                    ceremony_plan=ceremony,
                    factory_identity_dir=fib_dir,
                    output_dir=output,
                )
            )
            value = json.loads(
                (output / "factory-identity-nvs-finalization.json").read_bytes()
            )
            final_nvs = (
                output / "rangelink-nvs-with-factory-identity.bin"
            ).read_bytes()
            self.assertEqual(value["finalProtectedNvsSha256"], sha(final_nvs))
            self.assertEqual(value["boardId"], bundle.name)
            self.assertEqual(len(final_nvs), 0x40000)

    def test_finalizer_rejects_plan_substitution_without_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, ceremony, fib_dir = self.create_fixture(root)
            ceremony.write_bytes(ceremony.read_bytes() + b" ")
            output = root / "rejected"
            with self.assertRaisesRegex(
                finalizer.FactoryIdentityNvsFinalizationError,
                "ceremony plan",
            ):
                finalizer.finalize(
                    Namespace(
                        base_bundle=bundle,
                        ceremony_plan=ceremony,
                        factory_identity_dir=fib_dir,
                        output_dir=output,
                    )
                )
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
