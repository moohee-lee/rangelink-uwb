from __future__ import annotations

import json
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "firmware" / "scripts"))

import factory_identity_ledger as ledger  # noqa: E402


BOARD_A = "AAAAAAAAAAAAAAAAAAAAAA"
BOARD_B = "BBBBBBBBBBBBBBBBBBBBBA"


def digest(seed: str) -> str:
    import hashlib

    return hashlib.sha256(seed.encode()).hexdigest()


class FactoryIdentityLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.public = self.private.public_key()

    def sign(self, event: dict[str, object]) -> bytes:
        unsigned = dict(event)
        unsigned["signatureHex"] = ""
        der = self.private.sign(ledger.event_preimage(unsigned), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        if s > ledger.P256_ORDER // 2:
            s = ledger.P256_ORDER - s
        unsigned["signatureHex"] = r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex()
        return ledger.canonical_json(unsigned)

    def event(
        self,
        view: ledger.LedgerView,
        board_id: str,
        from_state: str | None,
        to_state: str,
        binding: dict[str, object],
        reason: str = "",
    ) -> bytes:
        prior = view.boards.get(board_id)
        value: dict[str, object] = {
            "schema": 1,
            "domain": ledger.DOMAIN,
            "eventId": str(uuid.uuid4()),
            "sequence": view.sequence + 1,
            "previousLedgerHash": view.head_hash,
            "previousBoardEventHash": prior.event_hash if prior else ledger.ZERO_SHA256,
            "boardId": board_id,
            "fromState": from_state,
            "toState": to_state,
            "binding": binding,
            "reasonCode": reason,
            "authorityKeyId": "factory-ledger-2026",
            "signatureHex": "",
        }
        return self.sign(value)

    def apply(self, view: ledger.LedgerView, encoded: bytes) -> ledger.LedgerView:
        parsed = ledger._parse_event(encoded, self.public)
        return ledger.apply_to_view(view, parsed)

    def full_binding(self, board_id: str, suffix: str) -> dict[str, object]:
        efuse_mac = "02" + digest("mac-" + suffix)[:10]
        return {
            "boardId": board_id,
            "efuseMacHex": efuse_mac,
            "waferVersionMajor": 3,
            "codingScheme": 0,
            "chipIdentitySha256": ledger._chip_identity_sha256(
                efuse_mac, 3, 0
            ),
            "boardIdentitySpkiSha256": digest("board-spki-" + suffix),
            "bleIdentitySpkiSha256": digest("ble-spki-" + suffix),
            "tlsCertificateSha256": digest("tls-cert-" + suffix),
            "tlsSpkiSha256": digest("tls-spki-" + suffix),
            "tlsSerialHex": ("01" + digest("serial-" + suffix)[:30]),
            "pairingCredentialId": BOARD_B if board_id == BOARD_A else BOARD_A,
            "flashEncryptionKeySha256": digest("flash-" + suffix),
            "recoveryPublicKeySha256": digest("recovery-" + suffix),
            "factoryBundleJsonSha256": digest("bundle-" + suffix),
            "ceremonyPlanSha256": digest("plan-" + suffix),
            "releaseBindingSha256": digest("release-" + suffix),
        }

    def test_complete_lifecycle_is_hash_chained_and_non_secret(self) -> None:
        view = ledger.empty_view()
        encoded = self.event(view, BOARD_A, None, "Reserved", {"boardId": BOARD_A})
        view = self.apply(view, encoded)
        binding = self.full_binding(BOARD_A, "a")
        view = self.apply(
            view,
            self.event(
                view,
                BOARD_A,
                "Reserved",
                "BoundToChip",
                {
                    key: binding[key]
                    for key in (
                        "efuseMacHex",
                        "waferVersionMajor",
                        "codingScheme",
                        "chipIdentitySha256",
                    )
                },
            ),
        )
        view = self.apply(view, self.event(view, BOARD_A, "BoundToChip", "Provisioned", binding))
        verified = {
            "factoryTranscriptSha256": digest("transcript-a"),
            "runtimeReceiptSha256": digest("runtime-a"),
        }
        view = self.apply(view, self.event(view, BOARD_A, "Provisioned", "Verified", verified))
        view = self.apply(view, self.event(view, BOARD_A, "Verified", "Shipped", {}))
        self.assertEqual(view.sequence, 5)
        self.assertEqual(view.boards[BOARD_A].state, "Shipped")
        self.assertEqual(view.unique["efuseMacHex"][binding["efuseMacHex"]], BOARD_A)
        rendered = json.dumps(view.boards[BOARD_A].binding)
        self.assertNotIn("claimCode", rendered)
        self.assertNotIn("pairingToken", rendered)

    def test_duplicate_identity_is_never_reused_even_after_scrap(self) -> None:
        view = ledger.empty_view()
        view = self.apply(view, self.event(view, BOARD_A, None, "Reserved", {"boardId": BOARD_A}))
        first = self.full_binding(BOARD_A, "shared")
        view = self.apply(
            view,
            self.event(
                view,
                BOARD_A,
                "Reserved",
                "BoundToChip",
                {
                    "efuseMacHex": first["efuseMacHex"],
                    "waferVersionMajor": 3,
                    "codingScheme": 0,
                    "chipIdentitySha256": first["chipIdentitySha256"],
                },
            ),
        )
        view = self.apply(
            view,
            self.event(view, BOARD_A, "BoundToChip", "Scrapped", {}, "fixture_damage"),
        )
        view = self.apply(view, self.event(view, BOARD_B, None, "Reserved", {"boardId": BOARD_B}))
        collision = self.event(
            view,
            BOARD_B,
            "Reserved",
            "BoundToChip",
            {
                "efuseMacHex": first["efuseMacHex"],
                "waferVersionMajor": 3,
                "codingScheme": 0,
                "chipIdentitySha256": first["chipIdentitySha256"],
            },
        )
        with self.assertRaisesRegex(ledger.LedgerError, "global identity collision"):
            self.apply(view, collision)

    def test_mutation_replay_chain_and_signature_fail_closed(self) -> None:
        view = ledger.empty_view()
        encoded = self.event(view, BOARD_A, None, "Reserved", {"boardId": BOARD_A})
        accepted = self.apply(view, encoded)
        with self.assertRaises(ledger.LedgerError):
            self.apply(accepted, encoded)

        changed = json.loads(encoded)
        changed["boardId"] = BOARD_B
        with self.assertRaisesRegex(ledger.LedgerError, "signature"):
            ledger._parse_event(ledger.canonical_json(changed), self.public)

        noncanonical = json.dumps(json.loads(encoded), indent=2).encode() + b"\n"
        with self.assertRaisesRegex(ledger.LedgerError, "not canonical"):
            ledger._parse_event(noncanonical, self.public)

    def test_binding_is_immutable_and_exception_path_cannot_resume(self) -> None:
        view = ledger.empty_view()
        view = self.apply(view, self.event(view, BOARD_A, None, "Reserved", {"boardId": BOARD_A}))
        bound = {
            "efuseMacHex": "020000000001",
            "waferVersionMajor": 3,
            "codingScheme": 0,
            "chipIdentitySha256": ledger._chip_identity_sha256(
                "020000000001", 3, 0
            ),
        }
        view = self.apply(view, self.event(view, BOARD_A, "Reserved", "BoundToChip", bound))
        changed = dict(self.full_binding(BOARD_A, "a"))
        changed["efuseMacHex"] = "020000000002"
        changed["chipIdentitySha256"] = ledger._chip_identity_sha256(
            "020000000002", 3, 0
        )
        with self.assertRaisesRegex(ledger.LedgerError, "immutable binding changed"):
            self.apply(view, self.event(view, BOARD_A, "BoundToChip", "Provisioned", changed))

        view = self.apply(
            view, self.event(view, BOARD_A, "BoundToChip", "Quarantined", {}, "identity_mismatch")
        )
        with self.assertRaisesRegex(ledger.LedgerError, "state transition"):
            ledger._parse_event(
                self.event(view, BOARD_A, "Quarantined", "Provisioned", self.full_binding(BOARD_A, "a")),
                self.public,
            )

    def test_locked_append_readback_and_truncated_ledger_detection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity-ledger.jsonl"
            view = ledger.empty_view()
            first = self.event(view, BOARD_A, None, "Reserved", {"boardId": BOARD_A})
            view = ledger.append_event(path, first, self.public)
            self.assertEqual(ledger.verify_path(path, self.public), view)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

            second = self.event(view, BOARD_B, None, "Reserved", {"boardId": BOARD_B})
            view = ledger.append_event(path, second, self.public)
            self.assertEqual(view.sequence, 2)
            path.write_bytes(path.read_bytes()[:-1])
            with self.assertRaisesRegex(ledger.LedgerError, "newline framing"):
                ledger.verify_path(path, self.public)

    def test_symlink_and_relaxed_file_permissions_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.jsonl"
            target.write_bytes(b"")
            target.chmod(0o600)
            link = root / "ledger.jsonl"
            link.symlink_to(target)
            with self.assertRaisesRegex(ledger.LedgerError, "symlink"):
                ledger.verify_path(link, self.public)

            target.chmod(0o644)
            with self.assertRaisesRegex(ledger.LedgerError, "private"):
                ledger.verify_path(target, self.public)

    def test_unknown_fields_high_s_and_wrong_key_are_rejected(self) -> None:
        view = ledger.empty_view()
        encoded = self.event(view, BOARD_A, None, "Reserved", {"boardId": BOARD_A})
        value = json.loads(encoded)
        value["attacker"] = True
        with self.assertRaisesRegex(ledger.LedgerError, "fields are not exact"):
            ledger._parse_event(ledger.canonical_json(value), self.public)

        value = json.loads(encoded)
        raw = bytes.fromhex(value["signatureHex"])
        r = int.from_bytes(raw[:32], "big")
        s = int.from_bytes(raw[32:], "big")
        value["signatureHex"] = r.to_bytes(32, "big").hex() + (ledger.P256_ORDER - s).to_bytes(32, "big").hex()
        with self.assertRaisesRegex(ledger.LedgerError, "low-S"):
            ledger._parse_event(ledger.canonical_json(value), self.public)

        other = ec.generate_private_key(ec.SECP256R1()).public_key()
        with self.assertRaisesRegex(ledger.LedgerError, "signature"):
            ledger._parse_event(encoded, other)

    def test_chip_tuple_is_exact_and_digest_is_recomputed(self) -> None:
        view = ledger.empty_view()
        view = self.apply(
            view,
            self.event(view, BOARD_A, None, "Reserved", {"boardId": BOARD_A}),
        )
        incomplete = {
            "efuseMacHex": "020000000001",
            "chipIdentitySha256": digest("attacker-selected-chip"),
        }
        with self.assertRaisesRegex(ledger.LedgerError, "waferVersionMajor"):
            self.apply(
                view,
                self.event(
                    view, BOARD_A, "Reserved", "BoundToChip", incomplete
                ),
            )

        inconsistent = {
            "efuseMacHex": "020000000001",
            "waferVersionMajor": 3,
            "codingScheme": 0,
            "chipIdentitySha256": digest("attacker-selected-chip"),
        }
        with self.assertRaisesRegex(ledger.LedgerError, "inconsistent"):
            self.apply(
                view,
                self.event(
                    view, BOARD_A, "Reserved", "BoundToChip", inconsistent
                ),
            )

    def test_external_signing_request_assembles_only_current_event(self) -> None:
        view = ledger.empty_view()
        request = ledger.prepare_signing_request(
            view,
            board_id=BOARD_A,
            to_state="Reserved",
            binding={"boardId": BOARD_A},
            reason_code="",
            authority_key_id="factory-ledger-2026",
            event_id="11111111-1111-4111-8111-111111111111",
        )
        request_encoded = ledger.canonical_json(request)
        unsigned = {**request["unsignedEvent"], "signatureHex": ""}
        der = self.private.sign(
            ledger.event_preimage(unsigned), ec.ECDSA(hashes.SHA256())
        )
        r, s = decode_dss_signature(der)
        if s > ledger.P256_ORDER // 2:
            s = ledger.P256_ORDER - s
        signature = (
            r.to_bytes(32, "big").hex()
            + s.to_bytes(32, "big").hex()
            + "\n"
        ).encode()
        encoded = ledger.assemble_signed_event(
            view, request_encoded, signature, self.public
        )
        parsed = ledger._parse_event(encoded, self.public)
        accepted = ledger.apply_to_view(view, parsed)
        self.assertEqual(accepted.sequence, 1)
        self.assertEqual(accepted.boards[BOARD_A].state, "Reserved")

        with self.assertRaisesRegex(ledger.LedgerError, "stale|discontinuous"):
            ledger.assemble_signed_event(
                accepted, request_encoded, signature, self.public
            )

    def test_signing_request_rejects_terminal_reason_mismatch(self) -> None:
        view = ledger.empty_view()
        with self.assertRaisesRegex(ledger.LedgerError, "reason"):
            ledger.prepare_signing_request(
                view,
                board_id=BOARD_A,
                to_state="Reserved",
                binding={"boardId": BOARD_A},
                reason_code="unexpected",
                authority_key_id="factory-ledger-2026",
                event_id="11111111-1111-4111-8111-111111111111",
            )


if __name__ == "__main__":
    unittest.main()
