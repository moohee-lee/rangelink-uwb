from __future__ import annotations

import base64
import hashlib
import json
import sys
import tempfile
import unittest
import uuid
import zlib
from argparse import Namespace
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "firmware" / "scripts"))

import factory_identity_binding as binding_tool  # noqa: E402
import factory_identity_ledger as ledger  # noqa: E402


BOARD = base64.urlsafe_b64encode(bytes(range(1, 17))).rstrip(b"=").decode()
PAIRING = base64.urlsafe_b64encode(bytes(range(33, 49))).rstrip(b"=").decode()


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class FactoryIdentityBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger_private = ec.generate_private_key(ec.SECP256R1())
        self.product_private = ec.generate_private_key(ec.SECP256R1())

    @staticmethod
    def raw_low_s_signature(
        key: ec.EllipticCurvePrivateKey, value: bytes
    ) -> bytes:
        der = key.sign(value, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        if s > ledger.P256_ORDER // 2:
            s = ledger.P256_ORDER - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def event(
        self,
        view: ledger.LedgerView,
        from_state: str | None,
        to_state: str,
        values: dict[str, object],
    ) -> bytes:
        prior = view.boards.get(BOARD)
        event: dict[str, object] = {
            "schema": ledger.SCHEMA,
            "domain": ledger.DOMAIN,
            "eventId": str(uuid.uuid4()),
            "sequence": view.sequence + 1,
            "previousLedgerHash": view.head_hash,
            "previousBoardEventHash": (
                prior.event_hash if prior is not None else ledger.ZERO_SHA256
            ),
            "boardId": BOARD,
            "fromState": from_state,
            "toState": to_state,
            "binding": values,
            "reasonCode": "",
            "authorityKeyId": "factory-ledger-test",
            "signatureHex": "",
        }
        event["signatureHex"] = self.raw_low_s_signature(
            self.ledger_private, ledger.event_preimage(event)
        ).hex()
        return ledger.canonical_json(event)

    def provisioned_ledger(self, path: Path) -> ledger.LedgerView:
        public = self.ledger_private.public_key()
        view = ledger.empty_view()
        encoded = self.event(view, None, "Reserved", {"boardId": BOARD})
        view = ledger.append_event(path, encoded, public)
        mac = "020000000001"
        chip = ledger._chip_identity_sha256(mac, 3, 0)
        chip_values = {
            "efuseMacHex": mac,
            "waferVersionMajor": 3,
            "codingScheme": 0,
            "chipIdentitySha256": chip,
        }
        encoded = self.event(view, "Reserved", "BoundToChip", chip_values)
        view = ledger.append_event(path, encoded, public)
        provisioned: dict[str, object] = {
            "boardId": BOARD,
            **chip_values,
            "boardIdentitySpkiSha256": digest("board-spki"),
            "bleIdentitySpkiSha256": digest("ble-spki"),
            "tlsCertificateSha256": digest("tls-cert"),
            "tlsSpkiSha256": digest("tls-spki"),
            "tlsSerialHex": "0123456789abcdef",
            "pairingCredentialId": PAIRING,
            "flashEncryptionKeySha256": digest("flash"),
            "recoveryPublicKeySha256": digest("recovery"),
            "factoryBundleJsonSha256": digest("base-bundle"),
            "ceremonyPlanSha256": digest("ceremony-plan"),
            "releaseBindingSha256": digest("release"),
        }
        encoded = self.event(view, "BoundToChip", "Provisioned", provisioned)
        return ledger.append_event(path, encoded, public)

    def write_public_key(self, path: Path, key: ec.EllipticCurvePublicKey) -> None:
        path.write_bytes(
            key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        path.chmod(0o600)

    def test_external_signing_round_trip_emits_exact_mirrors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ledger_path = root / "ledger.jsonl"
            view = self.provisioned_ledger(ledger_path)
            ledger_public = root / "ledger-public.pem"
            product_public = root / "product-public.pem"
            self.write_public_key(ledger_public, self.ledger_private.public_key())
            self.write_public_key(product_public, self.product_private.public_key())
            request = root / "request.json"
            binding_tool.prepare(
                Namespace(
                    ledger=ledger_path,
                    ledger_authority_public_key=ledger_public,
                    board_id=BOARD,
                    output_request=request,
                )
            )
            request_value = json.loads(request.read_bytes())
            payload = bytes.fromhex(request_value["payloadHex"])
            self.assertEqual(len(payload), binding_tool.PAYLOAD_BYTES)
            self.assertEqual(payload[:4], b"FIB1")
            self.assertEqual(payload[16:32], bytes(range(1, 17)))
            self.assertEqual(payload[-32:].hex(), view.boards[BOARD].event_hash)
            rendered = request.read_text()
            self.assertNotIn("claimCode", rendered)
            self.assertNotIn("pairingToken", rendered)

            signature = self.raw_low_s_signature(
                self.product_private, binding_tool.SIGNATURE_DOMAIN + payload
            )
            signature_path = root / "signature.hex"
            signature_path.write_text(signature.hex() + "\n")
            signature_path.chmod(0o600)
            output = root / "binding"
            binding_tool.assemble(
                Namespace(
                    request=request,
                    signature=signature_path,
                    factory_identity_authority=product_public,
                    output_dir=output,
                )
            )
            first = (output / "fib_a.bin").read_bytes()
            second = (output / "fib_b.bin").read_bytes()
            self.assertEqual(first, second)
            self.assertEqual(len(first), binding_tool.RECORD_BYTES)
            self.assertEqual(
                int.from_bytes(first[-4:], "big"), zlib.crc32(first[:-4])
            )
            self.assertEqual(first[: binding_tool.PAYLOAD_BYTES], payload)
            self.assertEqual(
                first[binding_tool.PAYLOAD_BYTES : -4], signature
            )

    def test_wrong_and_high_s_signatures_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ledger_path = root / "ledger.jsonl"
            self.provisioned_ledger(ledger_path)
            ledger_public = root / "ledger-public.pem"
            product_public = root / "product-public.pem"
            self.write_public_key(ledger_public, self.ledger_private.public_key())
            self.write_public_key(product_public, self.product_private.public_key())
            request = root / "request.json"
            binding_tool.prepare(
                Namespace(
                    ledger=ledger_path,
                    ledger_authority_public_key=ledger_public,
                    board_id=BOARD,
                    output_request=request,
                )
            )
            payload = bytes.fromhex(json.loads(request.read_bytes())["payloadHex"])
            raw = self.raw_low_s_signature(
                ec.generate_private_key(ec.SECP256R1()),
                binding_tool.SIGNATURE_DOMAIN + payload,
            )
            signature = root / "signature.hex"
            signature.write_text(raw.hex() + "\n")
            signature.chmod(0o600)
            with self.assertRaisesRegex(
                binding_tool.FactoryIdentityBindingError, "signature is invalid"
            ):
                binding_tool.assemble(
                    Namespace(
                        request=request,
                        signature=signature,
                        factory_identity_authority=product_public,
                        output_dir=root / "wrong",
                    )
                )

            valid = self.raw_low_s_signature(
                self.product_private, binding_tool.SIGNATURE_DOMAIN + payload
            )
            r = int.from_bytes(valid[:32], "big")
            s = int.from_bytes(valid[32:], "big")
            high = r.to_bytes(32, "big") + (ledger.P256_ORDER - s).to_bytes(32, "big")
            signature.write_text(high.hex() + "\n")
            with self.assertRaisesRegex(
                binding_tool.FactoryIdentityBindingError, "low-S"
            ):
                binding_tool.assemble(
                    Namespace(
                        request=request,
                        signature=signature,
                        factory_identity_authority=product_public,
                        output_dir=root / "high",
                    )
                )


if __name__ == "__main__":
    unittest.main()
