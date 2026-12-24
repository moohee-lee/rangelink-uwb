from __future__ import annotations

import base64
import hashlib
import hmac
import json
import queue
import socket
import ssl
import stat
import struct
import sys
import tempfile
import threading
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from product_trust_anchor import product_trust_anchor_from_der
from rescue_ota_client import (
    AUTHENTICATION_PROOF_DOMAIN,
    CHALLENGE_BYTES,
    COMPLETED_BYTES,
    DISCOVERY_SCOPE_DOMAIN,
    MANIFEST_BYTES,
    MaintenanceCredential,
    RescueClientError,
    RescueOtaController,
    TRANSPORT_VERSION,
    ValidatedInstall,
    _authentication_frame,
    controller_proof_key_buffer,
    _recv_exact,
    _send_all,
    _snapshot_release_directory,
    _validate_release_credential_binding,
    _validate_tls_peer,
    canonical_json,
    decode_challenge,
    encode_session_frame,
    load_maintenance_credential_bytes,
    success_summary,
    validate_completed_frame,
    validate_controller_proof_key,
)
from ota_release_common import BUNDLE_FILES


def identifier(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def make_ca_and_leaf(
    board_id: str,
    *,
    extra_san: bool = False,
    leaf_not_before: datetime | None = None,
    leaf_not_after: datetime | None = None,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, ec.EllipticCurvePrivateKey, x509.Certificate]:
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "RangeLink rescue test root")]
    )
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=2))
        .not_valid_after(now + timedelta(days=30))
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
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    sans: list[x509.GeneralName] = [
        x509.UniformResourceIdentifier(f"urn:uwb-board:{board_id}")
    ]
    if extra_san:
        sans.append(x509.DNSName("not-allowed.example"))
    leaf = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RangeLink"),
                    x509.NameAttribute(
                        NameOID.ORGANIZATIONAL_UNIT_NAME, "PREPRODUCTION Device"
                    ),
                    x509.NameAttribute(NameOID.COMMON_NAME, board_id),
                ]
            )
        )
        .issuer_name(ca.subject)
        .public_key(leaf_key.public_key())
        .serial_number(2)
        .not_valid_before(leaf_not_before or now - timedelta(minutes=5))
        .not_valid_after(leaf_not_after or now + timedelta(days=1))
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
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    product_trust_anchor_from_der(ca.public_bytes(serialization.Encoding.DER))
    return ca_key, ca, leaf_key, leaf


def make_credential(
    *,
    board_id: bytes,
    credential_id: bytes,
    proof_key: bytes,
    ca: x509.Certificate,
) -> MaintenanceCredential:
    anchor = product_trust_anchor_from_der(
        ca.public_bytes(serialization.Encoding.DER)
    )
    scope = hashlib.sha256(
        DISCOVERY_SCOPE_DOMAIN
        + board_id
        + struct.pack(">QQQQ", 11, 13, 14, 16)
    ).digest()
    proof_key_sha256 = hashlib.sha256(proof_key).digest()
    return MaintenanceCredential(
        board_id=board_id,
        controller_credential_id=credential_id,
        authority_serial=0x0102030405060708,
        board_epoch=11,
        credential_epoch=13,
        credential_generation=14,
        credential_key_id=15,
        maintenance_intent_generation=16,
        discovery_scope_sha256=scope,
        controller_proof_key_sha256=proof_key_sha256,
        release_spec_sha256="11" * 32,
        manifest_sha256="22" * 32,
        product_ca_sha256=anchor.certificate_sha256,
        product_ca_spki_sha256=anchor.spki_sha256,
        target_software_version=5,
        target_secure_version=3,
        target_partition="ota_0",
    )


def challenge_wire(
    credential: MaintenanceCredential,
    *,
    local_ipv4: int = 0x7F000001,
    client_id: int = 0x1112131415161718,
    proof_context: bytes = bytes(range(0x40, 0x60)),
    nonce: bytes = bytes(range(0x70, 0x90)),
) -> bytes:
    context = (
        struct.pack(
            ">QQQQQQQQQII",
            client_id,
            102,
            202,
            credential.authority_serial,
            credential.board_epoch,
            12,
            credential.credential_epoch,
            credential.credential_generation,
            credential.maintenance_intent_generation,
            credential.credential_key_id,
            local_ipv4,
        )
        + credential.board_id
        + credential.controller_credential_id
        + credential.discovery_scope_sha256
        + proof_context
        + nonce
    )
    return b"RLCH" + bytes((TRANSPORT_VERSION, 1)) + struct.pack(">H", 216) + context


class FragmentedStream:
    def __init__(self, incoming: bytes = b"", fragment: int = 3) -> None:
        self.incoming = bytearray(incoming)
        self.fragment = fragment
        self.sent = bytearray()

    def recv(self, size: int) -> bytes:
        if not self.incoming:
            return b""
        count = min(size, self.fragment, len(self.incoming))
        output = bytes(self.incoming[:count])
        del self.incoming[:count]
        return output

    def send(self, value: bytes | bytearray | memoryview) -> int:
        count = min(self.fragment, len(value))
        self.sent.extend(bytes(value[:count]))
        return count


class LoopbackServer:
    def __init__(
        self,
        ca: x509.Certificate,
        leaf_key: ec.EllipticCurvePrivateKey,
        leaf: x509.Certificate,
        credential: MaintenanceCredential,
        proof_key: bytes,
        manifest: bytes,
        image: bytes,
    ) -> None:
        self.ca = ca
        self.leaf_key = leaf_key
        self.leaf = leaf
        self.credential = credential
        self.proof_key = proof_key
        self.manifest = manifest
        self.image = image
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.errors: queue.Queue[BaseException] = queue.Queue()
        self.thread: threading.Thread | None = None
        self.temporary: tempfile.TemporaryDirectory[str] | None = None

    def start(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rangelink-rescue-loopback-")
        root = Path(self.temporary.name)
        cert_file = root / "leaf.pem"
        key_file = root / "leaf-key.pem"
        cert_file.write_bytes(self.leaf.public_bytes(serialization.Encoding.PEM))
        key_file.write_bytes(
            self.leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        key_file.chmod(0o600)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert_file, key_file)

        def serve() -> None:
            try:
                connection, _ = self.listener.accept()
                with connection:
                    with context.wrap_socket(connection, server_side=True) as tls:
                        challenge = challenge_wire(self.credential)
                        for cursor in range(0, len(challenge), 7):
                            _send_all(tls, challenge[cursor : cursor + 7])
                        authentication = _recv_exact(tls, 48)
                        self.assert_authentication(authentication, challenge)
                        sequence = 0
                        streamed = bytearray()
                        received_manifest = b""
                        while True:
                            header = _recv_exact(tls, 16)
                            if (
                                header[:4] != b"R2OT"
                                or header[4] != 1
                                or header[6:8] != b"\0\0"
                                or header[14:16] != b"\0\0"
                                or struct.unpack_from(">I", header, 8)[0] != sequence
                            ):
                                raise AssertionError("noncanonical R2OT header")
                            frame_type = header[5]
                            length = struct.unpack_from(">H", header, 12)[0]
                            payload = _recv_exact(tls, length) if length else b""
                            if frame_type == 1:
                                if sequence != 0 or length != MANIFEST_BYTES:
                                    raise AssertionError("bad manifest frame")
                                received_manifest = payload
                            elif frame_type == 2:
                                if not payload or len(payload) > 2048:
                                    raise AssertionError("bad image frame")
                                streamed.extend(payload)
                            elif frame_type == 3:
                                if payload:
                                    raise AssertionError("bad finish frame")
                                break
                            else:
                                raise AssertionError("bad frame type")
                            sequence += 1
                        if received_manifest != self.manifest or bytes(streamed) != self.image:
                            raise AssertionError("streamed release mismatch")
                        client_id = struct.unpack_from(">Q", challenge, 8)[0]
                        completed = b"RLCO" + bytes((3, 3, 0, 0)) + struct.pack(">Q", client_id)
                        for cursor in range(0, len(completed), 3):
                            _send_all(tls, completed[cursor : cursor + 3])
                        raw = tls.unwrap()
                        raw.close()
            except BaseException as error:  # surfaced in join()
                self.errors.put(error)

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()

    def assert_authentication(self, frame: bytes, challenge: bytes) -> None:
        if (
            frame[:4] != b"RLRA"
            or frame[4:8] != bytes((3, 2, 0, 0))
            or frame[8:16] != challenge[8:16]
        ):
            raise AssertionError("bad RLRA frame")
        expected = hmac.digest(
            self.proof_key,
            AUTHENTICATION_PROOF_DOMAIN + challenge[8:], "sha256"
        )
        if not hmac.compare_digest(frame[16:48], expected):
            raise AssertionError("bad RLRA proof")

    def join(self) -> None:
        assert self.thread is not None
        self.thread.join(timeout=10)
        self.listener.close()
        if self.thread.is_alive():
            raise AssertionError("loopback server did not terminate")
        if not self.errors.empty():
            raise self.errors.get()
        if self.temporary is not None:
            self.temporary.cleanup()


class RescueOtaClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.board_id = bytes(range(0x10, 0x20))
        self.credential_id = bytes(range(0x60, 0x70))
        self.proof_key = bytes(range(0x90, 0xB0))
        self.board_id_text = identifier(self.board_id)
        _, self.ca, self.leaf_key, self.leaf = make_ca_and_leaf(
            self.board_id_text
        )
        self.credential = make_credential(
            board_id=self.board_id,
            credential_id=self.credential_id,
            proof_key=self.proof_key,
            ca=self.ca,
        )

    def test_cpp_reference_kat_and_strict_challenge_selectors(self) -> None:
        expected_proof_context = bytes.fromhex(
            "45b411de71779700a6fbef4ef5ba5492b16e533e496d6c7980ff00d864e5e895"
        )
        wire = challenge_wire(
            self.credential,
            local_ipv4=0xC0A80102,
            proof_context=expected_proof_context,
        )
        challenge = decode_challenge(wire, self.credential, 0xC0A80102)
        authentication = _authentication_frame(
            challenge, bytearray(self.proof_key)
        )
        self.assertEqual(
            authentication[16:48].hex(),
            "84e19bee0fc9815e7da2d3d1695a23257512be6ea97849412e9543c73a9de474",
        )
        self.assertEqual(len(authentication), 48)
        self.assertNotIn(self.proof_key, authentication)

        for offset in (24, 32, 48, 56, 64, 72, 76, 80, 96, 112):
            changed = bytearray(wire)
            changed[8 + offset] ^= 1
            with self.assertRaises(RescueClientError):
                decode_challenge(bytes(changed), self.credential, 0xC0A80102)
        # boot/client/nonces and the exporter-derived proof context are opaque
        # server-owned freshness.  The client must not pretend it can
        # recompute them; their mutation instead changes the HMAC and the
        # server independently rejects it against its protected context.
        changed_opaque = bytearray(wire)
        changed_opaque[8 + 144] ^= 1
        changed_challenge = decode_challenge(
            bytes(changed_opaque), self.credential, 0xC0A80102
        )
        self.assertNotEqual(
            _authentication_frame(
                changed_challenge, bytearray(self.proof_key)
            )[16:48],
            authentication[16:48],
        )
        controller = RescueOtaController()
        controller._remember_challenge(challenge)
        with self.assertRaisesRegex(RescueClientError, "repeated"):
            controller._remember_challenge(challenge)
        legacy = bytearray(wire)
        legacy[4] = 1
        with self.assertRaisesRegex(RescueClientError, "RLCH v3"):
            decode_challenge(bytes(legacy), self.credential, 0xC0A80102)
        with self.assertRaises(RescueClientError):
            decode_challenge(wire[:-1], self.credential, 0xC0A80102)

    def test_credential_schema_proof_key_binding_and_numeric_confusion(self) -> None:
        record = {
            "authoritySerial": str(self.credential.authority_serial),
            "boardEpoch": str(self.credential.board_epoch),
            "boardId": identifier(self.credential.board_id),
            "controllerCredentialId": identifier(
                self.credential.controller_credential_id
            ),
            "controllerProofKeySha256": self.credential.controller_proof_key_sha256.hex(),
            "credentialEpoch": str(self.credential.credential_epoch),
            "credentialGeneration": str(self.credential.credential_generation),
            "credentialKeyId": str(self.credential.credential_key_id),
            "discoveryScopeSha256": self.credential.discovery_scope_sha256.hex(),
            "maintenanceIntentGeneration": str(
                self.credential.maintenance_intent_generation
            ),
            "manifestSha256": self.credential.manifest_sha256,
            "productCaSha256": self.credential.product_ca_sha256,
            "productCaSpkiSha256": self.credential.product_ca_spki_sha256,
            "protocolVersion": 3,
            "releaseSpecSha256": self.credential.release_spec_sha256,
            "schema": 2,
            "targetPartition": self.credential.target_partition,
            "targetSecureVersion": str(self.credential.target_secure_version),
            "targetSoftwareVersion": str(self.credential.target_software_version),
        }
        self.assertEqual(
            load_maintenance_credential_bytes(canonical_json(record)),
            self.credential,
        )
        for field, confused in (
            ("schema", True),
            ("protocolVersion", 3.0),
            ("credentialGeneration", 14),
        ):
            changed = dict(record)
            changed[field] = confused
            with self.assertRaises(RescueClientError):
                load_maintenance_credential_bytes(canonical_json(changed))
        extra = dict(record)
        extra["proofKey"] = self.proof_key.hex()
        with self.assertRaisesRegex(RescueClientError, "allowlist"):
            load_maintenance_credential_bytes(canonical_json(extra))
        changed_scope = dict(record)
        changed_scope["discoveryScopeSha256"] = "aa" * 32
        with self.assertRaisesRegex(RescueClientError, "discovery scope"):
            load_maintenance_credential_bytes(canonical_json(changed_scope))
        validate_controller_proof_key(self.credential, self.proof_key)
        with self.assertRaisesRegex(RescueClientError, "approved credential"):
            validate_controller_proof_key(
                self.credential, bytes(reversed(self.proof_key))
            )
        excessive_floor = dict(record)
        excessive_floor["targetSecureVersion"] = "33"
        with self.assertRaisesRegex(RescueClientError, "ESP32 range"):
            load_maintenance_credential_bytes(canonical_json(excessive_floor))

    def test_partial_io_frames_and_malformed_arguments(self) -> None:
        incoming = bytes(range(64))
        stream = FragmentedStream(incoming, fragment=2)
        self.assertEqual(_recv_exact(stream, len(incoming)), incoming)
        payload = bytes(range(100))
        _send_all(stream, payload)
        self.assertEqual(bytes(stream.sent), payload)
        self.assertEqual(
            encode_session_frame(3, 7, b""),
            b"R2OT\x01\x03\0\0\0\0\0\x07\0\0\0\0",
        )
        with self.assertRaises(RescueClientError):
            encode_session_frame(2, 0, b"")
        with self.assertRaises(RescueClientError):
            encode_session_frame(2, 0, b"x" * 2049)
        with self.assertRaises(RescueClientError):
            _recv_exact(FragmentedStream(b"x"), 2)

    def test_release_selector_and_ca_are_cross_bound(self) -> None:
        anchor = product_trust_anchor_from_der(
            self.ca.public_bytes(serialization.Encoding.DER)
        )
        record = {
            "buildContract": {
                "environment": "rangelink_production_v5",
                "imageRole": 3,
                "softwareVersion": 5,
                "secureVersion": 3,
            },
            "manifest": {"sha256": "22" * 32},
            "productTrustAnchor": {
                **anchor.record(),
                "descriptorSha256": "33" * 32,
                "descriptorSize": len(anchor.descriptor()),
            },
            "releaseSpecSha256": "11" * 32,
            "targetPartition": {"name": "ota_0"},
        }
        self.assertEqual(
            _validate_release_credential_binding(
                record,
                self.credential,
                self.ca.public_bytes(serialization.Encoding.DER),
            ),
            self.ca,
        )
        wrong_manifest = json.loads(json.dumps(record))
        wrong_manifest["manifest"]["sha256"] = "44" * 32
        with self.assertRaisesRegex(RescueClientError, "exact approved release"):
            _validate_release_credential_binding(
                wrong_manifest,
                self.credential,
                self.ca.public_bytes(serialization.Encoding.DER),
            )
        wrong_role = json.loads(json.dumps(record))
        wrong_role["buildContract"]["imageRole"] = 2
        with self.assertRaisesRegex(RescueClientError, "V5 operational"):
            _validate_release_credential_binding(
                wrong_role,
                self.credential,
                self.ca.public_bytes(serialization.Encoding.DER),
            )

    def test_release_bytes_are_consumed_only_from_private_snapshot(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-client-snapshot-") as temporary:
            root = Path(temporary)
            source = root / "source"
            destination = root / "snapshot"
            source.mkdir(mode=0o700)
            original: dict[str, bytes] = {}
            for index, name in enumerate(sorted(BUNDLE_FILES), start=1):
                value = bytes((index,)) * (index + 3)
                original[name] = value
                path = source / name
                path.write_bytes(value)
                path.chmod(0o600)
            _snapshot_release_directory(source, destination)
            for name in BUNDLE_FILES:
                (source / name).write_bytes(b"attacker-restored-different-bytes")
                (source / name).chmod(0o600)
                self.assertEqual((destination / name).read_bytes(), original[name])
                self.assertEqual(stat.S_IMODE((destination / name).stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o700)

    def test_proof_key_buffer_is_single_readinto_buffer_and_always_wiped(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-proof-key-lifecycle-") as temporary:
            proof_key_file = Path(temporary) / "proof-key.bin"
            proof_key_file.write_bytes(self.proof_key)
            proof_key_file.chmod(0o600)
            with controller_proof_key_buffer(proof_key_file) as proof_key:
                retained = proof_key
                self.assertEqual(retained, self.proof_key)
            self.assertEqual(retained, bytearray(32))
            with self.assertRaisesRegex(RescueClientError, "forced failure"):
                with controller_proof_key_buffer(proof_key_file) as proof_key:
                    failed_retained = proof_key
                    raise RescueClientError("forced failure")
            self.assertEqual(failed_retained, bytearray(32))

            source = (SCRIPT_DIR / "rescue_ota_client.py").read_text("utf-8")
            self.assertNotIn("bytes(proof_key)", source)
            self.assertNotRegex(source, r"\+\s*proof_key\b")

    def test_exact_certificate_profile_time_and_san(self) -> None:
        now = datetime.now(UTC)
        _validate_tls_peer(
            self.leaf.public_bytes(serialization.Encoding.DER),
            self.ca,
            self.board_id_text,
            now,
        )
        _, _, _, extra_leaf = make_ca_and_leaf(
            self.board_id_text, extra_san=True
        )
        with self.assertRaises(RescueClientError):
            _validate_tls_peer(
                extra_leaf.public_bytes(serialization.Encoding.DER),
                self.ca,
                self.board_id_text,
                now,
            )
        with self.assertRaisesRegex(RescueClientError, "trusted wall clock"):
            _validate_tls_peer(
                self.leaf.public_bytes(serialization.Encoding.DER),
                self.ca,
                self.board_id_text,
                now + timedelta(days=2),
            )
        with self.assertRaises(RescueClientError):
            _validate_tls_peer(
                self.leaf.public_bytes(serialization.Encoding.DER),
                self.ca,
                identifier(bytes(range(1, 17))),
                now,
            )

    def test_real_tls_loopback_stream_completed_and_close_notify(self) -> None:
        manifest = bytes((index * 7) & 0xFF for index in range(MANIFEST_BYTES))
        image = bytes((index * 11) & 0xFF for index in range(5500))
        install = ValidatedInstall(
            release_record={"image": {"size": len(image), "sha256": hashlib.sha256(image).hexdigest()}},
            manifest=manifest,
            image=image,
            credential=self.credential,
            proof_key=bytearray(self.proof_key),
            product_ca=self.ca,
        )
        server = LoopbackServer(
            self.ca,
            self.leaf_key,
            self.leaf,
            self.credential,
            self.proof_key,
            manifest,
            image,
        )
        server.start()
        RescueOtaController().install(
            "127.0.0.1", server.port, 5.0, install, now=datetime.now(UTC)
        )
        server.join()

    def test_tampered_completion_is_rejected_without_secret_diagnostic(self) -> None:
        # Wire-level proof diagnostics must never contain raw credential bytes.
        changed = bytearray(challenge_wire(self.credential))
        changed[8 + 96] ^= 1
        with self.assertRaises(RescueClientError) as caught:
            decode_challenge(bytes(changed), self.credential, 0x7F000001)
        self.assertNotIn(self.proof_key.hex(), str(caught.exception))
        self.assertNotIn(self.proof_key.decode("latin1"), str(caught.exception))
        client_id = 0x1112131415161718
        completed = (
            b"RLCO" + bytes((3, 3, 0, 0)) + struct.pack(">Q", client_id)
        )
        validate_completed_frame(completed, client_id)
        for offset in range(len(completed)):
            tampered = bytearray(completed)
            tampered[offset] ^= 1
            with self.assertRaises(RescueClientError):
                validate_completed_frame(bytes(tampered), client_id)
        self.assertEqual(COMPLETED_BYTES, 16)
        self.assertEqual(CHALLENGE_BYTES, 216)

        install = ValidatedInstall(
            release_record={"image": {"size": 9, "sha256": "55" * 32}},
            manifest=b"m" * MANIFEST_BYTES,
            image=b"image",
            credential=self.credential,
            proof_key=bytearray(self.proof_key),
            product_ca=self.ca,
        )
        summary = success_summary(install)
        self.assertNotIn(self.board_id_text, summary)
        self.assertNotIn(identifier(self.credential_id), summary)
        self.assertNotIn(self.proof_key.hex(), summary)
        self.assertIn(
            hashlib.sha256(self.board_id).hexdigest()[:12], summary
        )
        self.assertIn("credentialGeneration=14", summary)


if __name__ == "__main__":
    unittest.main()
