from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)


REPOSITORY = Path(__file__).resolve().parents[2]
SCRIPT_DIRECTORY = REPOSITORY / "firmware/scripts"
if str(SCRIPT_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIRECTORY))

import android_onboarding_claim as claim  # noqa: E402


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class AndroidOnboardingClaimTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.bundle = self.root / b64url(bytes(range(1, 17)))
        (self.bundle / "public").mkdir(parents=True, mode=0o700)
        (self.bundle / "private").mkdir(mode=0o700)
        self.key = ec.generate_private_key(ec.SECP256R1())
        identity_key = ec.generate_private_key(ec.SECP256R1())
        identity = identity_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        tls = b"synthetic-test-board-tls-der"
        fingerprint = hashlib.sha256(identity).hexdigest()
        tls_sha = hashlib.sha256(tls).hexdigest()
        label = {
            "schema": 3,
            "boardId": self.bundle.name,
            "boardIdentityFingerprintSha256": fingerprint,
            "boardTlsCertificateSha256": tls_sha,
            "wifiProvisioning": {
                "softAp": {
                    "authentication": "WPA2-PSK",
                    "password": "abcdefghijklmnopqrstuvwx",
                    "serviceName": "RL-SETUP-A1B2C3",
                    "transport": "HTTPS",
                }
            },
        }
        artifacts = {
            "public/board-identity-public.bin": identity,
            "public/board-tls.der": tls,
            "private/device-label.json": (
                json.dumps(label, sort_keys=True) + "\n"
            ).encode(),
        }
        metadata: dict[str, object] = {}
        for relative, value in artifacts.items():
            path = self.bundle / relative
            path.write_bytes(value)
            path.chmod(0o600 if relative.startswith("private/") else 0o644)
            metadata[relative] = {
                "sensitivity": "secret" if relative.startswith("private/") else "public",
                "sha256": hashlib.sha256(value).hexdigest(),
                "size": len(value),
            }
        manifest = {
            "artifacts": metadata,
            "boardId": self.bundle.name,
            "boardIdentityFingerprintSha256": fingerprint,
            "boardTlsCertificateSha256": tls_sha,
            "hardwareMutationsPerformed": False,
            "schema": 1,
            "status": "prepared-not-flashed",
        }
        self.manifest_path = self.bundle / "factory-bundle.json"
        self.manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n")
        self.manifest_path.chmod(0o600)
        self.authority = self.root / "manufacturer-public.der"
        self.authority.write_bytes(
            self.key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        self.authority.chmod(0o600)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _prepare_and_sign(self) -> tuple[Path, Path, bytes]:
        request_path = self.root / "request.json"
        claim.prepare(
            SimpleNamespace(base_bundle=self.bundle, output_request=request_path)
        )
        request = json.loads(request_path.read_bytes())
        payload = base64.urlsafe_b64decode(
            request["payloadBase64Url"] + "=" * (-len(request["payloadBase64Url"]) % 4)
        )
        der = self.key.sign(payload, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        if s > claim.P256_ORDER // 2:
            s = claim.P256_ORDER - s
        signature = self.root / "signature.hex"
        signature.write_text(f"{r:064x}{s:064x}\n")
        signature.chmod(0o600)
        return request_path, signature, payload

    def test_hsm_flow_emits_android_verifiable_claim_and_receipt(self) -> None:
        request, signature, payload = self._prepare_and_sign()
        output = self.root / "assembled"
        claim.assemble(
            SimpleNamespace(
                base_bundle=self.bundle,
                request=request,
                signature=signature,
                manufacturer_claim_authority=self.authority,
                output_dir=output,
            )
        )
        compact = (output / "private/android-onboarding-claim.txt").read_text().strip()
        prefix, payload_text, signature_text = compact.split(".")
        self.assertEqual("rlc1", prefix)
        self.assertEqual(payload, base64.urlsafe_b64decode(payload_text + "=="))
        der_signature = base64.urlsafe_b64decode(signature_text + "==")
        self.key.public_key().verify(
            der_signature, payload, ec.ECDSA(hashes.SHA256())
        )
        self.assertEqual(0o600, stat_mode(output / "private/android-onboarding-claim.txt"))
        self.assertEqual(0o644, stat_mode(output / "public/manufacturer-claim-public-key.der"))
        receipt = json.loads(
            (output / "android-onboarding-claim-receipt.json").read_bytes()
        )
        self.assertEqual(self.bundle.name, receipt["boardId"])
        self.assertEqual(hashlib.sha256(payload).hexdigest(), receipt["payloadSha256"])

    def test_bundle_or_signature_tamper_fails_closed(self) -> None:
        request, signature, _ = self._prepare_and_sign()
        original = self.manifest_path.read_bytes()
        self.manifest_path.write_bytes(original + b" \n")
        self.manifest_path.chmod(0o600)
        with self.assertRaisesRegex(
            claim.AndroidOnboardingClaimError, "bundle changed"
        ):
            claim.assemble(
                SimpleNamespace(
                    base_bundle=self.bundle,
                    request=request,
                    signature=signature,
                    manufacturer_claim_authority=self.authority,
                    output_dir=self.root / "changed-output",
                )
            )
        self.manifest_path.write_bytes(original)
        self.manifest_path.chmod(0o600)
        signature.write_text("01" * 64 + "\n")
        signature.chmod(0o600)
        with self.assertRaises(claim.AndroidOnboardingClaimError):
            claim.assemble(
                SimpleNamespace(
                    base_bundle=self.bundle,
                    request=request,
                    signature=signature,
                    manufacturer_claim_authority=self.authority,
                    output_dir=self.root / "bad-signature-output",
                )
            )

    def test_label_identity_or_softap_profile_mismatch_is_rejected(self) -> None:
        manifest = json.loads(self.manifest_path.read_bytes())
        label_path = self.bundle / "private/device-label.json"
        label = json.loads(label_path.read_bytes())
        label["wifiProvisioning"]["softAp"]["password"] = "shared-password"
        changed = (json.dumps(label, sort_keys=True) + "\n").encode()
        label_path.write_bytes(changed)
        label_path.chmod(0o600)
        manifest["artifacts"]["private/device-label.json"].update(
            {"sha256": hashlib.sha256(changed).hexdigest(), "size": len(changed)}
        )
        self.manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n")
        self.manifest_path.chmod(0o600)
        with self.assertRaisesRegex(
            claim.AndroidOnboardingClaimError, "SoftAP profile"
        ):
            claim.build_payload(self.bundle, now_epoch_ms=1_800_000_000_000)


def stat_mode(path: Path) -> int:
    return os.stat(path).st_mode & 0o777


if __name__ == "__main__":
    unittest.main()
