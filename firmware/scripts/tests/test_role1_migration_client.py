from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import stat
import struct
import sys
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import role1_migration_client as migration_client_module
from product_trust_anchor import product_trust_anchor_from_der
from role1_migration_client import (
    PLAN_KEYS,
    PLAN_TBS_KEYS,
    CAMPAIGN_PLAN_SIGNATURE_ALGORITHM,
    CAMPAIGN_PLAN_SIGNATURE_DOMAIN,
    P256_ORDER,
    RANGELINK_PRODUCT_ID,
    LAN_MAINTENANCE_MAXIMUM_AUTHENTICATED_FORWARD_GAP,
    R1OT_FINISH,
    R1OT_HEADER_BYTES,
    R1OT_IMAGE_CHUNK,
    CampaignPlanAuthorization,
    CutoverOutcome,
    MigrationPlan,
    Role1MigrationClientError,
    Role1MigrationController,
    SessionFreshness,
    UncertainWriteError,
    ValidatedMigration,
    _ExactWriteChannel,
    _canonical_json,
    _load_trusted_campaign_authority_public_key,
    _validate_manifest_and_image,
    _validate_operational_manifest,
    _public_key_spki_sha256,
    build_cutover_frame,
    build_hello_frame,
    build_open_frame,
    build_resume_frame,
    encode_r1ot_frame,
    cutover_success_summary,
    load_validated_operational_manifest,
    load_validated_migration,
    load_migration_plan_bytes,
    main,
    controller_proof_key_buffer as pairing_token_buffer,
    success_summary,
    validate_controller_proof_key as validate_pairing_token,
    validate_tls_peer,
)


NOW_MS = 1_700_000_000_000
HELLO_ID = "11111111-1111-4111-8111-111111111111"
ATTEMPT_ID = "22222222-2222-4222-8222-222222222222"
RESUME_ID = "33333333-3333-4333-8333-333333333333"
CAMPAIGN_ID = "44444444-4444-4444-8444-444444444444"
HELLO_RESULT_ID = "55555555-5555-4555-8555-555555555555"
SNAPSHOT_ID = "66666666-6666-4666-8666-666666666666"
READY_ID = "77777777-7777-4777-8777-777777777777"
RESULT_ID = "88888888-8888-4888-8888-888888888888"
CUTOVER_RESULT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def make_ca_and_leaf(
    board_id: str, *, extra_san: bool = False
) -> tuple[x509.Certificate, x509.Certificate]:
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "RangeLink migration test root")]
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
        sans.append(x509.DNSName("forbidden.invalid"))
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
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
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
    return ca, leaf


def make_manifest(image: bytes) -> bytes:
    output = bytearray(192)
    output[:4] = b"RLO2"
    struct.pack_into(">H", output, 4, 2)
    struct.pack_into(">H", output, 6, 192)
    output[24:40] = RANGELINK_PRODUCT_ID
    struct.pack_into(">Q", output, 40, 41)
    struct.pack_into(">I", output, 48, 3)
    output[52] = 0
    output[53] = 1
    output[54] = 2
    struct.pack_into(">I", output, 56, 0x00030000)
    struct.pack_into(">I", output, 60, 0x00400000)
    struct.pack_into(">I", output, 64, len(image))
    struct.pack_into(">I", output, 68, len(image))
    output[72:104] = hashlib.sha256(image).digest()
    struct.pack_into(">H", output, 104, 5)
    struct.pack_into(">H", output, 106, 4)
    struct.pack_into(">I", output, 108, (1 << 3) | (1 << 4) | (1 << 5))
    struct.pack_into(">H", output, 112, 1)
    struct.pack_into(">H", output, 114, 1)
    struct.pack_into(">I", output, 116, 0)
    output[128:] = bytes(range(1, 65))
    return bytes(output)


def make_operational_manifest(image: bytes) -> bytes:
    output = bytearray(make_manifest(image))
    output[54] = 3
    struct.pack_into(">H", output, 106, 5)
    struct.pack_into(">I", output, 108, (1 << 4) | (1 << 5))
    return bytes(output)


def make_plan_and_migration(
    image: bytes,
    token: bytes,
    *,
    campaign_private: ec.EllipticCurvePrivateKey | None = None,
    next_request_sequence: int = 7,
    minimum_board_sequence: int = 100,
    cutover_manifest_sha256: str | None = None,
    not_before_ms: int = NOW_MS - 60_000,
    not_after_ms: int = NOW_MS + 3_600_000,
    trusted_now_ms: int = NOW_MS,
) -> tuple[MigrationPlan, ValidatedMigration, x509.Certificate]:
    signer = campaign_private or ec.generate_private_key(ec.SECP256R1())
    signer_spki = _public_key_spki_sha256(signer.public_key())
    board = bytes(range(1, 17))
    credential = bytes(range(33, 49))
    board_text = b64(board)
    ca, leaf = make_ca_and_leaf(board_text)
    anchor = product_trust_anchor_from_der(
        ca.public_bytes(serialization.Encoding.DER)
    )
    leaf_spki = leaf.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    manifest = make_manifest(image)
    proof_key_sha256 = hashlib.sha256(token).digest()
    plan = MigrationPlan(
        board_id=board,
        board_id_text=board_text,
        pairing_credential_id=credential,
        pairing_credential_id_text=b64(credential),
        board_epoch=91,
        credential_epoch=91,
        credential_generation=4,
        credential_key_id=17,
        controller_proof_key_sha256=proof_key_sha256,
        campaign_operation_id=CAMPAIGN_ID,
        next_request_sequence=next_request_sequence,
        minimum_board_sequence=minimum_board_sequence,
        signed_manifest_sha256=hashlib.sha256(manifest).hexdigest(),
        image_sha256=hashlib.sha256(image).hexdigest(),
        image_bytes=len(image),
        product_ca_sha256=anchor.certificate_sha256,
        product_ca_spki_sha256=anchor.spki_sha256,
        board_certificate_sha256=hashlib.sha256(
            leaf.public_bytes(serialization.Encoding.DER)
        ).hexdigest(),
        board_certificate_spki_sha256=hashlib.sha256(leaf_spki).hexdigest(),
        campaign_authority_spki_sha256=signer_spki,
        not_before_ms=not_before_ms,
        not_after_ms=not_after_ms,
        cutover_manifest_sha256=cutover_manifest_sha256,
    )
    canonical_signed_plan = plan_json(plan, signer)
    plan = load_migration_plan_bytes(
        canonical_signed_plan,
        signer.public_key(),
        signer_spki,
        trusted_now=datetime.fromtimestamp(trusted_now_ms / 1000, UTC),
    )
    migration = ValidatedMigration(
        plan,
        manifest,
        image,
        ca,
        canonical_signed_plan,
    )
    return plan, migration, leaf


def plan_tbs(plan: MigrationPlan) -> dict[str, object]:
    return {
        "boardCertificateSha256": plan.board_certificate_sha256,
        "boardCertificateSpkiSha256": plan.board_certificate_spki_sha256,
        "boardEpoch": str(plan.board_epoch),
        "boardId": plan.board_id_text,
        "campaignAuthoritySpkiSha256": plan.campaign_authority_spki_sha256,
        "campaignOperationId": plan.campaign_operation_id,
        "credentialEpoch": str(plan.credential_epoch),
        "credentialGeneration": str(plan.credential_generation),
        "credentialKeyId": str(plan.credential_key_id),
        "cutoverManifestSha256": plan.cutover_manifest_sha256,
        "imageBytes": str(plan.image_bytes),
        "imageSha256": plan.image_sha256,
        "minimumBoardSequence": str(plan.minimum_board_sequence),
        "nextRequestSequence": str(plan.next_request_sequence),
        "notAfterMs": str(plan.not_after_ms),
        "notBeforeMs": str(plan.not_before_ms),
        "pairingCredentialId": plan.pairing_credential_id_text,
        "controllerProofKeySha256": plan.controller_proof_key_sha256.hex(),
        "productCaSha256": plan.product_ca_sha256,
        "productCaSpkiSha256": plan.product_ca_spki_sha256,
        "protocolVersion": 2,
        "schema": 3,
        "signedManifestSha256": plan.signed_manifest_sha256,
    }


def signed_plan_json(
    tbs: dict[str, object],
    private_key: ec.EllipticCurvePrivateKey,
    *,
    force_high_s: bool = False,
) -> bytes:
    der = private_key.sign(
        CAMPAIGN_PLAN_SIGNATURE_DOMAIN + b"\x00" + _canonical_json(tbs),
        ec.ECDSA(hashes.SHA256()),
    )
    r, s = decode_dss_signature(der)
    if force_high_s:
        if s <= P256_ORDER // 2:
            s = P256_ORDER - s
    elif s > P256_ORDER // 2:
        s = P256_ORDER - s
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    value = {
        "schema": 3,
        "signatureAlgorithm": CAMPAIGN_PLAN_SIGNATURE_ALGORITHM,
        "signatureDomain": CAMPAIGN_PLAN_SIGNATURE_DOMAIN.decode("ascii"),
        "signatureHex": signature.hex(),
        "tbs": tbs,
    }
    return _canonical_json(value)


def plan_json(
    plan: MigrationPlan,
    private_key: ec.EllipticCurvePrivateKey,
    *,
    force_high_s: bool = False,
) -> bytes:
    return signed_plan_json(
        plan_tbs(plan), private_key, force_high_s=force_high_s
    )


def resign_plan(
    plan: MigrationPlan,
    private_key: ec.EllipticCurvePrivateKey,
    **changes: object,
) -> tuple[MigrationPlan, bytes]:
    unsigned = replace(plan, authorization=None, **changes)
    encoded = plan_json(unsigned, private_key)
    return load_migration_plan_bytes(
        encoded,
        private_key.public_key(),
        unsigned.campaign_authority_spki_sha256,
        trusted_now=datetime.fromtimestamp(NOW_MS / 1000, UTC),
    ), encoded


def write_campaign_public_key(
    root: Path,
    private_key: ec.EllipticCurvePrivateKey,
    name: str = "campaign-authority.pem",
) -> Path:
    path = root / name
    path.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    path.chmod(0o644)
    return path


def framed_json(value: dict[str, object]) -> bytes:
    body = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def response_envelope(
    plan: MigrationPlan,
    session: bytes,
    message_type: str,
    message_id: str,
    correlation_id: str,
    sequence: int,
    payload: dict[str, object],
) -> dict[str, object]:
    return {
        "protocol": {"major": 2, "minor": 0},
        "type": message_type,
        "messageId": message_id,
        "correlationId": correlation_id,
        "boardId": plan.board_id_text,
        "pairingCredentialId": plan.pairing_credential_id_text,
        "keyId": str(plan.credential_key_id),
        "epoch": str(plan.credential_epoch),
        "sequence": str(sequence),
        "sessionNonce": b64(session),
        "sentAtMs": str(NOW_MS),
        "expiresAtMs": str(NOW_MS + 30_000),
        "payload": payload,
    }


def server_script(
    plan: MigrationPlan,
    session: bytes,
    request_id: str,
    attempt_id: str,
    *,
    first_sequence: int,
    transfer_required: bool,
    provenance: str = "streamed",
    ready_sequence: int | None = None,
    recovery_handshake: bool = False,
) -> bytes:
    selected_ready_sequence = (
        (first_sequence + 2 if recovery_handshake else first_sequence)
        if ready_sequence is None else ready_sequence
    )
    hello = response_envelope(
        plan,
        session,
        "hello.result",
        HELLO_RESULT_ID,
        request_id,
        first_sequence,
        {
            "pairingCredentialId": plan.pairing_credential_id_text,
            "challengeNonce": b64(session),
            "pairingAuthenticated": True,
            "boardEpoch": str(plan.board_epoch),
            "boardRevision": "12",
            "credentialGeneration": str(plan.credential_generation),
            "supportedProtocol": {"major": 2, "minor": 0},
        },
    )
    snapshot = response_envelope(
        plan,
        session,
        "snapshot",
        SNAPSHOT_ID,
        HELLO_RESULT_ID,
        first_sequence + 1,
        {
            "boardRevision": "12",
            "policyRevision": "12",
            "registrations": [],
            "revocationTombstones": [],
        },
    )
    ready = response_envelope(
        plan,
        session,
        "migration.ready",
        READY_ID,
        attempt_id,
        selected_ready_sequence,
        {
            "campaignOperationId": plan.campaign_operation_id,
            "attemptOperationId": attempt_id,
            "requiredOffset": "0",
            "maximumChunkBytes": 2048,
            "transferRequired": transfer_required,
        },
    )
    if provenance == "streamed":
        received = plan.image_bytes
        recovered = False
    elif provenance == "fullReadbackRecovery":
        received = 0
        recovered = True
    else:
        received = 0
        recovered = False
    result = response_envelope(
        plan,
        session,
        "migration.result",
        RESULT_ID,
        attempt_id,
        selected_ready_sequence + 1,
        {
            "campaignOperationId": plan.campaign_operation_id,
            "attemptOperationId": attempt_id,
            "status": "completed",
            "expectedImageBytes": str(plan.image_bytes),
            "receivedImageBytes": str(received),
            "completionProvenance": provenance,
            "recoveredFromFullReadback": recovered,
        },
    )
    messages = [hello, snapshot] if recovery_handshake else []
    messages.extend((ready, result))
    return b"".join(map(framed_json, messages))


def cutover_server_messages(
    plan: MigrationPlan,
    session: bytes,
    request_id: str,
    cutover_id: str,
    *,
    first_sequence: int,
    status: str = "staged",
) -> list[dict[str, object]]:
    result = response_envelope(
        plan,
        session,
        "migration.cutover.result",
        CUTOVER_RESULT_ID,
        cutover_id,
        first_sequence,
        {
            "campaignOperationId": plan.campaign_operation_id,
            "status": status,
        },
    )
    return [result]


def cutover_server_script(
    plan: MigrationPlan,
    session: bytes,
    request_id: str,
    cutover_id: str,
    *,
    first_sequence: int,
    status: str = "staged",
) -> bytes:
    return b"".join(
        framed_json(value)
        for value in cutover_server_messages(
            plan,
            session,
            request_id,
            cutover_id,
            first_sequence=first_sequence,
            status=status,
        )
    )


class FakeTls:
    def __init__(
        self,
        incoming: bytes,
        *,
        fragment: int = 11,
        short_call: int | None = None,
        zero_call: int | None = None,
        exception_call: int | None = None,
    ) -> None:
        self.incoming = bytearray(incoming)
        self.fragment = fragment
        self.short_call = short_call
        self.zero_call = zero_call
        self.exception_call = exception_call
        self.send_calls = 0
        self.sent: list[bytes] = []
        self.closed_reciprocally = False

    def recv(self, size: int) -> bytes:
        if not self.incoming:
            return b""
        count = min(size, self.fragment, len(self.incoming))
        output = bytes(self.incoming[:count])
        del self.incoming[:count]
        return output

    def send(self, value: bytes | bytearray | memoryview) -> int:
        self.send_calls += 1
        copied = bytes(value)
        if self.exception_call == self.send_calls:
            raise OSError("injected TLS write failure")
        if self.zero_call == self.send_calls:
            self.sent.append(b"")
            return 0
        if self.short_call == self.send_calls:
            count = max(0, len(copied) - 1)
            self.sent.append(copied[:count])
            return count
        self.sent.append(copied)
        return len(copied)

    def pending(self) -> int:
        return len(self.incoming)

    def reciprocal_close(self) -> bool:
        self.closed_reciprocally = True
        return True


class FakeTransportCounters:
    def __init__(self) -> None:
        self.connects = 0
        self.secret_bytes = 0

    def connect(self, *_: object, **__: object) -> object:
        self.connects += 1
        raise AssertionError("invalid campaign reached network connect")

    def secret_frame(
        self, _: MigrationPlan, __: dict[str, object], token: bytearray
    ) -> bytearray:
        self.secret_bytes += len(token)
        raise AssertionError("invalid campaign reached secret frame construction")


def decode_client_json(frame: bytes) -> dict[str, object]:
    length = struct.unpack(">I", frame[:4])[0]
    if length != len(frame) - 4:
        raise AssertionError("invalid client JSON frame length")
    value = json.loads(frame[4:])
    if not isinstance(value, dict):
        raise AssertionError("client JSON frame is not an object")
    return value


class Role1MigrationClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.token = bytearray(range(0xA0, 0xC0))
        self.session = bytes(range(0x31, 0x41))
        self.image = bytes((index % 251 for index in range(2500)))
        self.operational_manifest = make_operational_manifest(self.image)
        self.campaign_private = ec.generate_private_key(ec.SECP256R1())
        self.plan, self.migration, self.leaf = make_plan_and_migration(
            self.image,
            self.token,
            campaign_private=self.campaign_private,
            cutover_manifest_sha256=hashlib.sha256(
                self.operational_manifest
            ).hexdigest(),
        )
        _validate_manifest_and_image(
            self.plan, self.migration.signed_manifest, self.image
        )
        _validate_operational_manifest(self.operational_manifest)

    def controller(self, request_id: str = HELLO_ID) -> Role1MigrationController:
        return Role1MigrationController(
            campaign_authority_public_key=self.campaign_private.public_key(),
            expected_campaign_authority_spki_sha256=(
                self.plan.campaign_authority_spki_sha256
            ),
            now_ms=lambda: NOW_MS,
            freshness=lambda _: SessionFreshness(
                self.session, request_id, ATTEMPT_ID
            ),
        )

    def test_plan_schema_canonical_and_secret_free(self) -> None:
        encoded = plan_json(self.plan, self.campaign_private)
        signer_spki = self.plan.campaign_authority_spki_sha256

        def load(value: bytes) -> MigrationPlan:
            return load_migration_plan_bytes(
                value,
                self.campaign_private.public_key(),
                signer_spki,
                trusted_now=datetime.fromtimestamp(NOW_MS / 1000, UTC),
            )

        loaded = load(encoded)
        self.assertEqual(plan_tbs(loaded), plan_tbs(self.plan))
        self.assertEqual(set(json.loads(encoded)), PLAN_KEYS)
        self.assertEqual(set(json.loads(encoded)["tbs"]), PLAN_TBS_KEYS)
        self.assertNotIn(b"pairingToken\"", encoded)
        self.assertNotIn(base64.urlsafe_b64encode(self.token).rstrip(b"="), encoded)
        with self.assertRaises(Role1MigrationClientError):
            load(encoded + b"\n")
        duplicate = encoded[:-1] + b',"schema":3}'
        with self.assertRaises(Role1MigrationClientError):
            load(duplicate)
        unsigned_v1 = _canonical_json(
            {key: value for key, value in plan_tbs(self.plan).items()
             if key not in {
                 "campaignAuthoritySpkiSha256",
                 "cutoverManifestSha256",
                 "notAfterMs",
                 "notBeforeMs",
             }}
            | {"schema": 1}
        )
        with self.assertRaises(Role1MigrationClientError):
            load(unsigned_v1)
        self.assertEqual(
            LAN_MAINTENANCE_MAXIMUM_AUTHENTICATED_FORWARD_GAP, 32
        )
        saturated = replace(
            self.plan,
            authorization=None,
            next_request_sequence=0xFFFFFFFFFFFFFFFD,
        )
        with self.assertRaisesRegex(
            Role1MigrationClientError, "usable maintenance cursor"
        ):
            load(plan_json(saturated, self.campaign_private))

        schema_path = SCRIPT_DIR / "schemas" / "role1-migration-client-v3.schema.json"
        schema = json.loads(schema_path.read_bytes())
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["required"]), PLAN_KEYS)
        self.assertEqual(set(schema["properties"]["tbs"]["required"]), PLAN_TBS_KEYS)
        self.assertNotIn('"pairingToken"', json.dumps(schema))

    def test_untrusted_campaign_inputs_never_connect_or_construct_secret_frame(self) -> None:
        current_ms = int(datetime.now(UTC).timestamp() * 1000)
        authority = ec.generate_private_key(ec.SECP256R1())
        wrong_authority = ec.generate_private_key(ec.SECP256R1())
        operational = make_operational_manifest(self.image)
        operational_digest = hashlib.sha256(operational).hexdigest()
        plan, migration, _ = make_plan_and_migration(
            self.image,
            self.token,
            campaign_private=authority,
            cutover_manifest_sha256=operational_digest,
            not_before_ms=current_ms - 60_000,
            not_after_ms=current_ms + 3_600_000,
            trusted_now_ms=current_ms,
        )
        base_plan = plan_json(plan, authority)
        tampered = json.loads(base_plan)
        tampered["tbs"]["nextRequestSequence"] = "8"
        tampered_plan = _canonical_json(tampered)
        wrong_signature_plan = plan_json(plan, wrong_authority)
        high_s_plan = plan_json(plan, authority, force_high_s=True)
        expired_plan = plan_json(
            replace(
                plan,
                authorization=None,
                not_before_ms=current_ms - 7_200_000,
                not_after_ms=current_ms - 3_600_000,
            ),
            authority,
        )
        future_plan = plan_json(
            replace(
                plan,
                authorization=None,
                not_before_ms=current_ms + 3_600_000,
                not_after_ms=current_ms + 7_200_000,
            ),
            authority,
        )
        other_operational = bytearray(operational)
        struct.pack_into(">Q", other_operational, 40, 42)
        mismatch_plan = plan_json(
            replace(
                plan,
                authorization=None,
                cutover_manifest_sha256=hashlib.sha256(
                    other_operational
                ).hexdigest(),
            ),
            authority,
        )
        fake_ca, _ = make_ca_and_leaf(plan.board_id_text)
        valid_ca = migration.product_ca.public_bytes(serialization.Encoding.DER)
        fake_ca_bytes = fake_ca.public_bytes(serialization.Encoding.DER)
        authority_pem = authority.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        wrong_authority_pem = wrong_authority.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        expected_spki = plan.campaign_authority_spki_sha256

        scenarios = (
            ("tampered-plan", tampered_plan, authority_pem, expected_spki, valid_ca),
            ("fake-product-ca", base_plan, authority_pem, expected_spki, fake_ca_bytes),
            ("changed-key", base_plan, wrong_authority_pem, expected_spki, valid_ca),
            ("wrong-fingerprint", base_plan, authority_pem, "ab" * 32, valid_ca),
            ("wrong-signature", wrong_signature_plan, authority_pem, expected_spki, valid_ca),
            ("high-s", high_s_plan, authority_pem, expected_spki, valid_ca),
            ("expired", expired_plan, authority_pem, expected_spki, valid_ca),
            ("future", future_plan, authority_pem, expected_spki, valid_ca),
            ("cutover-digest", mismatch_plan, authority_pem, expected_spki, valid_ca),
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan_path = root / "campaign.json"
            manifest_path = root / "rescue-manifest.bin"
            image_path = root / "rescue-image.bin"
            ca_path = root / "product-ca.der"
            authority_path = root / "campaign-authority.pem"
            token_path = root / "controller-proof-key.bin"
            operational_path = root / "operational-manifest.bin"
            manifest_path.write_bytes(migration.signed_manifest)
            image_path.write_bytes(migration.image)
            token_path.write_bytes(self.token)
            token_path.chmod(0o600)
            operational_path.write_bytes(operational)

            for label, encoded_plan, encoded_key, fingerprint, encoded_ca in scenarios:
                with self.subTest(label=label):
                    plan_path.write_bytes(encoded_plan)
                    authority_path.write_bytes(encoded_key)
                    authority_path.chmod(0o644)
                    ca_path.write_bytes(encoded_ca)
                    counters = FakeTransportCounters()
                    arguments = [
                        "--cutover-manifest",
                        str(operational_path),
                        "--address",
                        "192.0.2.10",
                        "--campaign-plan",
                        str(plan_path),
                        "--signed-manifest",
                        str(manifest_path),
                        "--image",
                        str(image_path),
                        "--product-ca-cert",
                        str(ca_path),
                        "--campaign-authority-public-key",
                        str(authority_path),
                        "--campaign-authority-spki-sha256",
                        fingerprint,
                        "--proof-key-file",
                        str(token_path),
                    ]
                    stdout = io.StringIO()
                    stderr = io.StringIO()
                    with (
                        mock.patch.object(
                            migration_client_module.socket,
                            "create_connection",
                            side_effect=counters.connect,
                        ),
                        mock.patch.object(
                            migration_client_module,
                            "_controller_proof_json_frame",
                            side_effect=counters.secret_frame,
                        ),
                        contextlib.redirect_stdout(stdout),
                        contextlib.redirect_stderr(stderr),
                    ):
                        self.assertEqual(main(arguments), 2)
                    self.assertEqual(counters.connects, 0)
                    self.assertEqual(counters.secret_bytes, 0)
                    combined = stdout.getvalue() + stderr.getvalue()
                    self.assertNotIn(b64(self.token), combined)
                    self.assertNotIn(b64(operational), combined)

        tampered_in_memory = replace(
            self.migration,
            plan=replace(
                self.plan,
                next_request_sequence=self.plan.next_request_sequence + 1,
            ),
        )
        counters = FakeTransportCounters()
        stream = FakeTls(b"")
        with mock.patch.object(
            migration_client_module,
            "_controller_proof_json_frame",
            side_effect=counters.secret_frame,
        ):
            with self.assertRaises(Role1MigrationClientError):
                self.controller().run_initial_over_stream(
                    stream, tampered_in_memory, self.token
                )
        self.assertEqual(stream.send_calls, 0)
        self.assertEqual(counters.secret_bytes, 0)

    def test_controller_revalidates_plan_and_artifacts_before_every_transport(self) -> None:
        authorization = self.plan.authorization
        assert authorization is not None
        forged_authorization = CampaignPlanAuthorization(
            encoded_plan_sha256=authorization.encoded_plan_sha256,
            tbs_sha256=authorization.tbs_sha256,
            signer_spki_sha256=authorization.signer_spki_sha256,
            signature=(1).to_bytes(32, "big") + (1).to_bytes(32, "big"),
        )
        fake_ca, _ = make_ca_and_leaf(self.plan.board_id_text)
        changed_manifest = bytearray(self.migration.signed_manifest)
        changed_manifest[-1] ^= 1
        changed_image = bytearray(self.migration.image)
        changed_image[-1] ^= 1
        different_signed_plan = plan_json(
            replace(
                self.plan,
                authorization=None,
                next_request_sequence=self.plan.next_request_sequence + 2,
            ),
            self.campaign_private,
        )
        scenarios = (
            (
                "constructed-authorization",
                replace(
                    self.migration,
                    plan=replace(
                        self.plan,
                        authorization=forged_authorization,
                    ),
                ),
            ),
            (
                "replaced-plan-field",
                replace(
                    self.migration,
                    plan=replace(
                        self.plan,
                        next_request_sequence=self.plan.next_request_sequence + 1,
                    ),
                ),
            ),
            (
                "replaced-canonical-plan-bytes",
                replace(
                    self.migration,
                    canonical_signed_plan=different_signed_plan,
                ),
            ),
            ("replaced-product-ca", replace(self.migration, product_ca=fake_ca)),
            (
                "replaced-rescue-manifest",
                replace(self.migration, signed_manifest=bytes(changed_manifest)),
            ),
            (
                "replaced-rescue-image",
                replace(self.migration, image=bytes(changed_image)),
            ),
        )

        for label, migration in scenarios:
            with self.subTest(label=label, entry="network"):
                counters = FakeTransportCounters()
                with (
                    mock.patch.object(
                        migration_client_module.socket,
                        "create_connection",
                        side_effect=counters.connect,
                    ),
                    mock.patch.object(
                        migration_client_module,
                        "_controller_proof_json_frame",
                        side_effect=counters.secret_frame,
                    ),
                    self.assertRaises(Role1MigrationClientError),
                ):
                    self.controller().run_network(
                        address="192.0.2.10",
                        port=51837,
                        timeout_seconds=1,
                        migration=migration,
                        proof_key=self.token,
                        resume=False,
                    )
                self.assertEqual(counters.connects, 0)
                self.assertEqual(counters.secret_bytes, 0)

            with self.subTest(label=label, entry="over-stream"):
                counters = FakeTransportCounters()
                stream = FakeTls(b"")
                with (
                    mock.patch.object(
                        migration_client_module,
                        "_controller_proof_json_frame",
                        side_effect=counters.secret_frame,
                    ),
                    self.assertRaises(Role1MigrationClientError),
                ):
                    self.controller().run_initial_over_stream(
                        stream,
                        migration,
                        self.token,
                    )
                self.assertEqual(stream.send_calls, 0)
                self.assertEqual(counters.secret_bytes, 0)

        wrong_authority = ec.generate_private_key(ec.SECP256R1()).public_key()
        trust_contexts = (
            (
                "replaced-controller-authority-key",
                wrong_authority,
                self.plan.campaign_authority_spki_sha256,
            ),
            (
                "replaced-controller-expected-spki",
                self.campaign_private.public_key(),
                "ab" * 32,
            ),
        )
        for label, public_key, expected_spki in trust_contexts:
            with self.subTest(label=label):
                counters = FakeTransportCounters()
                stream = FakeTls(b"")
                controller = Role1MigrationController(
                    campaign_authority_public_key=public_key,
                    expected_campaign_authority_spki_sha256=expected_spki,
                    now_ms=lambda: NOW_MS,
                    freshness=lambda _: SessionFreshness(
                        self.session,
                        HELLO_ID,
                        ATTEMPT_ID,
                    ),
                )
                with (
                    mock.patch.object(
                        migration_client_module.socket,
                        "create_connection",
                        side_effect=counters.connect,
                    ),
                    mock.patch.object(
                        migration_client_module,
                        "_controller_proof_json_frame",
                        side_effect=counters.secret_frame,
                    ),
                    self.assertRaises(Role1MigrationClientError),
                ):
                    controller.run_network(
                        address="192.0.2.10",
                        port=51837,
                        timeout_seconds=1,
                        migration=self.migration,
                        proof_key=self.token,
                        resume=False,
                    )
                self.assertEqual(counters.connects, 0)
                self.assertEqual(counters.secret_bytes, 0)

                controller = Role1MigrationController(
                    campaign_authority_public_key=public_key,
                    expected_campaign_authority_spki_sha256=expected_spki,
                    now_ms=lambda: NOW_MS,
                    freshness=lambda _: SessionFreshness(
                        self.session,
                        HELLO_ID,
                        ATTEMPT_ID,
                    ),
                )
                with (
                    mock.patch.object(
                        migration_client_module,
                        "_controller_proof_json_frame",
                        side_effect=counters.secret_frame,
                    ),
                    self.assertRaises(Role1MigrationClientError),
                ):
                    controller.run_initial_over_stream(
                        stream,
                        self.migration,
                        self.token,
                    )
                self.assertEqual(stream.send_calls, 0)
                self.assertEqual(counters.secret_bytes, 0)

    def test_each_freshness_component_is_independently_single_use(self) -> None:
        new_nonce = bytes(range(0x61, 0x71))
        new_request = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        new_attempt = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        second_attempts = (
            (
                "nonce-only",
                SessionFreshness(self.session, new_request, new_attempt),
            ),
            (
                "request-id-only",
                SessionFreshness(new_nonce, HELLO_ID, new_attempt),
            ),
            (
                "attempt-id-only",
                SessionFreshness(new_nonce, new_request, ATTEMPT_ID),
            ),
        )

        for label, second in second_attempts:
            with self.subTest(label=label):
                material = iter(
                    (
                        SessionFreshness(self.session, HELLO_ID, ATTEMPT_ID),
                        second,
                    )
                )
                controller = Role1MigrationController(
                    campaign_authority_public_key=(
                        self.campaign_private.public_key()
                    ),
                    expected_campaign_authority_spki_sha256=(
                        self.plan.campaign_authority_spki_sha256
                    ),
                    now_ms=lambda: NOW_MS,
                    freshness=lambda _: next(material),
                )
                first = FakeTls(b"", zero_call=1)
                with self.assertRaises(UncertainWriteError):
                    controller.run_initial_over_stream(
                        first,
                        self.migration,
                        self.token,
                    )
                self.assertEqual(first.send_calls, 1)

                counters = FakeTransportCounters()
                second_stream = FakeTls(b"")
                with (
                    mock.patch.object(
                        migration_client_module,
                        "_controller_proof_json_frame",
                        side_effect=counters.secret_frame,
                    ),
                    self.assertRaises(Role1MigrationClientError),
                ):
                    controller.run_initial_over_stream(
                        second_stream,
                        self.migration,
                        self.token,
                    )
                self.assertEqual(second_stream.send_calls, 0)
                self.assertEqual(counters.secret_bytes, 0)

    def test_artifact_ca_manifest_and_image_are_bound_before_transport(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan_path = root / "plan.json"
            manifest_path = root / "manifest.bin"
            image_path = root / "image.bin"
            ca_path = root / "product-ca.der"
            key_path = write_campaign_public_key(root, self.campaign_private)
            plan_path.write_bytes(plan_json(self.plan, self.campaign_private))
            manifest_path.write_bytes(self.migration.signed_manifest)
            image_path.write_bytes(self.image)
            ca_path.write_bytes(
                self.migration.product_ca.public_bytes(serialization.Encoding.DER)
            )
            campaign_authority = _load_trusted_campaign_authority_public_key(
                key_path,
                self.plan.campaign_authority_spki_sha256,
            )
            loaded = load_validated_migration(
                plan_path,
                manifest_path,
                image_path,
                ca_path,
                campaign_authority,
                self.plan.campaign_authority_spki_sha256,
                trusted_now=datetime.fromtimestamp(NOW_MS / 1000, UTC),
            )
            self.assertEqual(plan_tbs(loaded.plan), plan_tbs(self.plan))
            self.assertEqual(loaded.image, self.image)
            image_path.write_bytes(self.image[:-1] + b"X")
            with self.assertRaises(Role1MigrationClientError):
                load_validated_migration(
                    plan_path,
                    manifest_path,
                    image_path,
                    ca_path,
                    campaign_authority,
                    self.plan.campaign_authority_spki_sha256,
                    trusted_now=datetime.fromtimestamp(NOW_MS / 1000, UTC),
                )

    def test_campaign_authority_key_file_policy_rejects_writable_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan_path = root / "plan.json"
            manifest_path = root / "manifest.bin"
            image_path = root / "image.bin"
            ca_path = root / "product-ca.der"
            key_path = write_campaign_public_key(root, self.campaign_private)
            plan_path.write_bytes(plan_json(self.plan, self.campaign_private))
            manifest_path.write_bytes(self.migration.signed_manifest)
            image_path.write_bytes(self.image)
            ca_path.write_bytes(
                self.migration.product_ca.public_bytes(serialization.Encoding.DER)
            )

            def load(key: Path) -> ValidatedMigration:
                campaign_authority = _load_trusted_campaign_authority_public_key(
                    key,
                    self.plan.campaign_authority_spki_sha256,
                )
                return load_validated_migration(
                    plan_path,
                    manifest_path,
                    image_path,
                    ca_path,
                    campaign_authority,
                    self.plan.campaign_authority_spki_sha256,
                    trusted_now=datetime.fromtimestamp(NOW_MS / 1000, UTC),
                )

            key_path.chmod(0o666)
            with self.assertRaises(Role1MigrationClientError):
                load(key_path)
            key_path.chmod(0o644)
            link = root / "campaign-authority-link.pem"
            link.symlink_to(key_path)
            with self.assertRaises(Role1MigrationClientError):
                load(link)

    def test_initial_self_authenticated_open_stream_result_and_close(self) -> None:
        incoming = server_script(
            self.plan,
            self.session,
            HELLO_ID,
            ATTEMPT_ID,
            first_sequence=100,
            transfer_required=True,
            ready_sequence=501,
        )
        stream = FakeTls(incoming, fragment=7)
        outcome = self.controller().run_initial_over_stream(
            stream, self.migration, self.token
        )
        self.assertEqual(outcome.completion_provenance, "streamed")
        self.assertTrue(stream.closed_reciprocally)
        self.assertEqual(len(stream.sent), 4)
        opened = decode_client_json(stream.sent[0])
        self.assertEqual(opened["type"], "migration.open")
        self.assertEqual(opened["messageId"], ATTEMPT_ID)
        self.assertEqual(opened["sequence"], "7")
        self.assertEqual(opened["sessionNonce"], b64(self.session))
        self.assertEqual(
            opened["payload"],
            {
                "pairingCredentialId": self.plan.pairing_credential_id_text,
                "controllerProof": opened["payload"]["controllerProof"],
                "challengeNonce": b64(self.session),
                "supportedProtocol": {"major": 2, "minor": 0},
                "credentialGeneration": str(self.plan.credential_generation),
                "campaignOperationId": CAMPAIGN_ID,
                "attemptOperationId": ATTEMPT_ID,
                "signedManifest": b64(self.migration.signed_manifest),
            },
        )
        first_chunk, second_chunk, finish = stream.sent[1:]
        self.assertEqual(first_chunk[:4], b"R1OT")
        self.assertEqual(first_chunk[4:8], b"\x01\x01\x00\x00")
        self.assertEqual(struct.unpack(">I", first_chunk[8:12])[0], 0)
        self.assertEqual(struct.unpack(">H", first_chunk[12:14])[0], 2048)
        self.assertEqual(first_chunk[14:16], b"\x00\x00")
        self.assertEqual(struct.unpack(">I", second_chunk[8:12])[0], 1)
        self.assertEqual(len(second_chunk) - R1OT_HEADER_BYTES, 452)
        self.assertEqual(finish, encode_r1ot_frame(R1OT_FINISH, 2, b""))
        self.assertNotIn(b"CRC", first_chunk[:R1OT_HEADER_BYTES])

    def test_cutover_fresh_self_authenticated_request_result_and_eof(self) -> None:
        stream = FakeTls(
            cutover_server_script(
                self.plan,
                self.session,
                HELLO_ID,
                ATTEMPT_ID,
                first_sequence=100,
            ),
            fragment=5,
        )
        outcome = self.controller().run_cutover_over_stream(
            stream,
            self.migration,
            self.token,
            self.operational_manifest,
        )
        self.assertEqual(outcome, CutoverOutcome("staged"))
        self.assertEqual(stream.send_calls, 1)
        cutover = decode_client_json(stream.sent[0])
        self.assertEqual(cutover["type"], "migration.cutover")
        self.assertEqual(cutover["messageId"], ATTEMPT_ID)
        self.assertEqual(cutover["correlationId"], None)
        self.assertEqual(cutover["sequence"], "7")
        self.assertEqual(
            cutover["payload"],
            {
                "pairingCredentialId": self.plan.pairing_credential_id_text,
                "controllerProof": cutover["payload"]["controllerProof"],
                "challengeNonce": b64(self.session),
                "supportedProtocol": {"major": 2, "minor": 0},
                "credentialGeneration": str(self.plan.credential_generation),
                "campaignOperationId": CAMPAIGN_ID,
                "attemptOperationId": ATTEMPT_ID,
                "signedOperationalManifest": b64(self.operational_manifest),
            },
        )
        self.assertFalse(stream.closed_reciprocally)
        self.assertEqual(stream.incoming, bytearray())
        summary = cutover_success_summary(outcome)
        self.assertEqual(summary, "Role-1 cutover: PASS (status=staged)")
        for secret in (
            b64(self.token),
            self.plan.board_id_text,
            self.plan.campaign_operation_id,
            b64(self.operational_manifest),
        ):
            self.assertNotIn(secret, summary)

    def test_cutover_accepts_exact_immutable_already_staged_result(self) -> None:
        stream = FakeTls(
            cutover_server_script(
                self.plan,
                self.session,
                HELLO_ID,
                ATTEMPT_ID,
                first_sequence=100,
                status="alreadyStaged",
            )
        )
        outcome = self.controller().run_cutover_over_stream(
            stream,
            self.migration,
            self.token,
            self.operational_manifest,
        )
        self.assertEqual(outcome.status, "alreadyStaged")

    def test_cutover_partial_zero_and_exception_writes_are_uncertain_no_retry(self) -> None:
        cases = (
            ("partial", {"short_call": 1}),
            ("zero", {"zero_call": 1}),
            ("exception", {"exception_call": 1}),
        )
        for label, injection in cases:
            with self.subTest(label=label):
                stream = FakeTls(
                    cutover_server_script(
                        self.plan,
                        self.session,
                        HELLO_ID,
                        ATTEMPT_ID,
                        first_sequence=100,
                    ),
                    **injection,
                )
                controller = self.controller()
                with self.assertRaises(UncertainWriteError):
                    controller.run_cutover_over_stream(
                        stream,
                        self.migration,
                        self.token,
                        self.operational_manifest,
                    )
                self.assertEqual(stream.send_calls, 1)
                with self.assertRaises(Role1MigrationClientError):
                    controller.run_cutover_over_stream(
                        stream,
                        self.migration,
                        self.token,
                        self.operational_manifest,
                    )
                self.assertEqual(stream.send_calls, 1)

    def test_cutover_rejects_same_stream_or_reused_session_material(self) -> None:
        first = FakeTls(
            cutover_server_script(
                self.plan,
                self.session,
                HELLO_ID,
                ATTEMPT_ID,
                first_sequence=100,
            )
        )
        controller = self.controller()
        controller.run_cutover_over_stream(
            first,
            self.migration,
            self.token,
            self.operational_manifest,
        )
        sent = first.send_calls
        with self.assertRaises(Role1MigrationClientError):
            controller.run_cutover_over_stream(
                first,
                self.migration,
                self.token,
                self.operational_manifest,
            )
        self.assertEqual(first.send_calls, sent)

        second = FakeTls(
            cutover_server_script(
                self.plan,
                self.session,
                HELLO_ID,
                ATTEMPT_ID,
                first_sequence=100,
            )
        )
        with self.assertRaises(Role1MigrationClientError):
            controller.run_cutover_over_stream(
                second,
                self.migration,
                self.token,
                self.operational_manifest,
            )
        self.assertEqual(second.send_calls, 0)

    def test_cutover_result_exact_bindings_fail_closed(self) -> None:
        def wrong_correlation(value: dict[str, object]) -> None:
            value["correlationId"] = RESULT_ID

        def wrong_board(value: dict[str, object]) -> None:
            value["boardId"] = b64(bytes(range(81, 97)))

        def wrong_session(value: dict[str, object]) -> None:
            value["sessionNonce"] = b64(bytes(range(65, 81)))

        def wrong_sequence(value: dict[str, object]) -> None:
            value["sequence"] = "99"

        def wrong_campaign(value: dict[str, object]) -> None:
            payload = value["payload"]
            assert isinstance(payload, dict)
            payload["campaignOperationId"] = RESULT_ID

        def wrong_status(value: dict[str, object]) -> None:
            payload = value["payload"]
            assert isinstance(payload, dict)
            payload["status"] = "completed"

        for label, mutate in (
            ("correlation", wrong_correlation),
            ("board", wrong_board),
            ("session", wrong_session),
            ("sequence", wrong_sequence),
            ("campaign", wrong_campaign),
            ("status", wrong_status),
        ):
            with self.subTest(label=label):
                messages = cutover_server_messages(
                    self.plan,
                    self.session,
                    HELLO_ID,
                    ATTEMPT_ID,
                    first_sequence=100,
                )
                mutate(messages[0])
                stream = FakeTls(b"".join(map(framed_json, messages)))
                with self.assertRaises(Role1MigrationClientError):
                    self.controller().run_cutover_over_stream(
                        stream,
                        self.migration,
                        self.token,
                        self.operational_manifest,
                    )
                self.assertEqual(stream.send_calls, 1)

    def test_cutover_duplicate_response_key_is_rejected(self) -> None:
        messages = cutover_server_messages(
            self.plan,
            self.session,
            HELLO_ID,
            ATTEMPT_ID,
            first_sequence=100,
        )
        result_body = json.dumps(messages[0], separators=(",", ":")).encode()
        needle = b'"status":"staged"'
        self.assertEqual(result_body.count(needle), 1)
        result_body = result_body.replace(
            needle, b'"status":"staged","status":"staged"'
        )
        incoming = struct.pack(">I", len(result_body)) + result_body
        with self.assertRaises(Role1MigrationClientError):
            self.controller().run_cutover_over_stream(
                FakeTls(incoming),
                self.migration,
                self.token,
                self.operational_manifest,
            )

    def test_cutover_full_write_without_exact_result_is_uncertain_no_retry(self) -> None:
        messages = cutover_server_messages(
            self.plan,
            self.session,
            HELLO_ID,
            ATTEMPT_ID,
            first_sequence=100,
        )
        stream = FakeTls(b"")
        controller = self.controller()
        with self.assertRaises(UncertainWriteError):
            controller.run_cutover_over_stream(
                stream,
                self.migration,
                self.token,
                self.operational_manifest,
            )
        self.assertEqual(stream.send_calls, 1)
        with self.assertRaises(Role1MigrationClientError):
            controller.run_cutover_over_stream(
                stream,
                self.migration,
                self.token,
                self.operational_manifest,
            )
        self.assertEqual(stream.send_calls, 1)

    def test_cutover_manifest_requires_exact_canonical_role3_profile(self) -> None:
        invalid: list[bytes] = [self.migration.signed_manifest]
        reserved = bytearray(self.operational_manifest)
        reserved[55] = 1
        invalid.append(bytes(reserved))
        digest = bytearray(self.operational_manifest)
        digest[72:104] = bytes(32)
        invalid.append(bytes(digest))
        readable = bytearray(self.operational_manifest)
        struct.pack_into(">I", readable, 108, (1 << 3) | (1 << 4) | (1 << 5))
        invalid.append(bytes(readable))
        wrong_partition = bytearray(self.operational_manifest)
        wrong_partition[52] = 1
        struct.pack_into(">I", wrong_partition, 56, 0x00430000)
        invalid.append(bytes(wrong_partition))
        for manifest in invalid:
            with self.subTest(offset=next(
                index
                for index, pair in enumerate(zip(manifest, self.operational_manifest))
                if pair[0] != pair[1]
            )):
                stream = FakeTls(b"")
                with self.assertRaises(Role1MigrationClientError):
                    self.controller().run_cutover_over_stream(
                        stream,
                        self.migration,
                        self.token,
                        manifest,
                    )
                self.assertEqual(stream.send_calls, 0)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "operational-manifest.bin"
            path.write_bytes(self.operational_manifest)
            self.assertEqual(
                load_validated_operational_manifest(path),
                self.operational_manifest,
            )

    def test_sticky_resume_exact_order_and_transfer_not_required(self) -> None:
        incoming = server_script(
            self.plan,
            self.session,
            RESUME_ID,
            ATTEMPT_ID,
            first_sequence=105,
            transfer_required=False,
            provenance="previouslyCompleted",
            recovery_handshake=True,
        )
        stream = FakeTls(incoming, fragment=3)
        outcome = self.controller(RESUME_ID).run_resume_over_stream(
            stream, self.migration, self.token
        )
        self.assertFalse(outcome.transfer_required)
        self.assertEqual(outcome.received_image_bytes, 0)
        self.assertEqual(outcome.completion_provenance, "previouslyCompleted")
        self.assertEqual(len(stream.sent), 1)
        resume = decode_client_json(stream.sent[0])
        self.assertEqual(resume["type"], "migration.resume")
        self.assertEqual(resume["messageId"], RESUME_ID)
        self.assertEqual(resume["payload"]["attemptOperationId"], ATTEMPT_ID)
        self.assertEqual(resume["payload"]["campaignOperationId"], CAMPAIGN_ID)
        self.assertEqual(resume["payload"]["challengeNonce"], b64(self.session))
        self.assertEqual(len(resume["payload"]["controllerProof"]), 43)
        self.assertNotEqual(resume["payload"]["controllerProof"], b64(self.token))
        self.assertEqual(
            resume["payload"]["credentialGeneration"],
            str(self.plan.credential_generation),
        )
        self.assertTrue(stream.closed_reciprocally)

    def test_power_cut_reconnect_is_fresh_and_restarts_offset_zero(self) -> None:
        initial = FakeTls(
            server_script(
                self.plan,
                self.session,
                HELLO_ID,
                ATTEMPT_ID,
                first_sequence=100,
                transfer_required=True,
                ready_sequence=501,
            ),
            short_call=3,
        )
        with self.assertRaises(UncertainWriteError):
            self.controller().run_initial_over_stream(
                initial, self.migration, self.token
            )
        self.assertEqual(initial.send_calls, 3)

        resume_session = bytes(range(0x51, 0x61))
        resume_attempt = "99999999-9999-4999-8999-999999999999"
        resumed_plan, resumed_plan_bytes = resign_plan(
            self.plan,
            self.campaign_private,
            next_request_sequence=9,
            minimum_board_sequence=502,
        )
        resumed_migration = replace(
            self.migration,
            plan=resumed_plan,
            canonical_signed_plan=resumed_plan_bytes,
        )
        resumed = FakeTls(
            server_script(
                resumed_plan,
                resume_session,
                RESUME_ID,
                resume_attempt,
                first_sequence=502,
                transfer_required=True,
                recovery_handshake=True,
            )
        )
        controller = Role1MigrationController(
            campaign_authority_public_key=self.campaign_private.public_key(),
            expected_campaign_authority_spki_sha256=(
                resumed_plan.campaign_authority_spki_sha256
            ),
            now_ms=lambda: NOW_MS,
            freshness=lambda _: SessionFreshness(
                resume_session, RESUME_ID, resume_attempt
            ),
        )
        outcome = controller.run_resume_over_stream(
            resumed, resumed_migration, self.token
        )
        self.assertEqual(outcome.completion_provenance, "streamed")
        resume = decode_client_json(resumed.sent[0])
        self.assertNotEqual(resume["sessionNonce"], b64(self.session))
        self.assertNotEqual(resume["payload"]["attemptOperationId"], ATTEMPT_ID)
        self.assertEqual(resume["sequence"], "9")
        first_raw = resumed.sent[1]
        self.assertEqual(first_raw[:4], b"R1OT")
        self.assertEqual(struct.unpack(">I", first_raw[8:12])[0], 0)

    def test_wrong_response_order_sequence_and_provenance_fail_closed(self) -> None:
        valid = server_script(
            self.plan,
            self.session,
            HELLO_ID,
            ATTEMPT_ID,
            first_sequence=100,
            transfer_required=True,
        )
        frames: list[bytes] = []
        cursor = 0
        for _ in range(2):
            length = struct.unpack(">I", valid[cursor : cursor + 4])[0]
            frames.append(valid[cursor : cursor + 4 + length])
            cursor += 4 + length
        with self.assertRaises(Role1MigrationClientError):
            self.controller().run_initial_over_stream(
                FakeTls(frames[1] + frames[0]),
                self.migration,
                self.token,
            )

        bad_ready = json.loads(frames[0][4:])
        bad_ready["sequence"] = "99"
        with self.assertRaises(Role1MigrationClientError):
            self.controller().run_initial_over_stream(
                FakeTls(framed_json(bad_ready) + frames[1]),
                self.migration,
                self.token,
            )

        bad_result = json.loads(frames[1][4:])
        bad_result["payload"]["completionProvenance"] = "previouslyCompleted"
        bad_result["payload"]["receivedImageBytes"] = "0"
        with self.assertRaises(Role1MigrationClientError):
            self.controller().run_initial_over_stream(
                FakeTls(frames[0] + framed_json(bad_result)),
                self.migration,
                self.token,
            )

        sticky_gap = server_script(
            self.plan,
            self.session,
            RESUME_ID,
            ATTEMPT_ID,
            first_sequence=100,
            ready_sequence=501,
            transfer_required=True,
            recovery_handshake=True,
        )
        with self.assertRaises(Role1MigrationClientError):
            self.controller(RESUME_ID).run_resume_over_stream(
                FakeTls(sticky_gap), self.migration, self.token
            )

    def test_exact_write_taints_session_and_never_retries(self) -> None:
        stream = FakeTls(b"", short_call=1)
        channel = _ExactWriteChannel(stream)
        with self.assertRaises(UncertainWriteError):
            channel.send_exact(b"0123456789")
        self.assertTrue(channel.tainted)
        with self.assertRaises(UncertainWriteError):
            channel.send_exact(b"0123456789")
        self.assertEqual(stream.send_calls, 1)

    def test_token_private_file_is_scrubbed_and_never_in_summary(self) -> None:
        validate_pairing_token(self.plan, self.token)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pairing-token.bin"
            path.write_bytes(self.token)
            path.chmod(stat.S_IRUSR | stat.S_IWUSR)
            captured: bytearray | None = None
            with pairing_token_buffer(path) as loaded:
                captured = loaded
                self.assertEqual(loaded, self.token)
                validate_pairing_token(self.plan, loaded)
            assert captured is not None
            self.assertEqual(captured, bytearray(32))
        summary = success_summary(
            self.controller(RESUME_ID).run_resume_over_stream(
                FakeTls(
                    server_script(
                        self.plan,
                        self.session,
                        RESUME_ID,
                        ATTEMPT_ID,
                        first_sequence=100,
                        transfer_required=False,
                        provenance="fullReadbackRecovery",
                        recovery_handshake=True,
                    )
                ),
                self.migration,
                self.token,
            )
        )
        self.assertNotIn(b64(self.token), summary)
        self.assertNotIn(self.plan.board_id_text, summary)
        self.assertNotIn(self.plan.image_sha256, summary)

    def test_tls_board_ca_uri_san_and_leaf_spki_continuity(self) -> None:
        validate_tls_peer(
            self.leaf.public_bytes(serialization.Encoding.DER),
            self.migration.product_ca,
            self.plan,
            datetime.now(UTC),
        )
        with self.assertRaises(Role1MigrationClientError):
            validate_tls_peer(
                self.leaf.public_bytes(serialization.Encoding.DER),
                self.migration.product_ca,
                replace(self.plan, board_certificate_spki_sha256="ab" * 32),
                datetime.now(UTC),
            )
        extra_ca, extra_leaf = make_ca_and_leaf(
            self.plan.board_id_text, extra_san=True
        )
        extra_spki = extra_leaf.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        with self.assertRaises(Role1MigrationClientError):
            validate_tls_peer(
                extra_leaf.public_bytes(serialization.Encoding.DER),
                extra_ca,
                replace(
                    self.plan,
                    board_certificate_spki_sha256=hashlib.sha256(
                        extra_spki
                    ).hexdigest(),
                ),
                datetime.now(UTC),
            )

    def test_frozen_wire_fixture_and_no_crc_field(self) -> None:
        fixture_path = SCRIPT_DIR / "tests" / "fixtures" / "role1-migration-wire-v1.json"
        fixture = json.loads(fixture_path.read_bytes())
        vectors = fixture["vectors"]
        chunk = encode_r1ot_frame(R1OT_IMAGE_CHUNK, 7, b"fixture-image")
        finish = encode_r1ot_frame(R1OT_FINISH, 8, b"")
        self.assertEqual(chunk[:16].hex(), vectors["imageChunkHeaderHex"])
        self.assertEqual(finish.hex(), vectors["finishHeaderHex"])
        self.assertEqual(fixture["contract"]["crc"], "absent")

        fixture_image = b"fixture-image"
        fixture_token = bytearray(range(0xA0, 0xC0))
        fixture_plan, fixture_migration, _ = make_plan_and_migration(
            fixture_image, fixture_token
        )
        hello = build_hello_frame(
            fixture_plan,
            HELLO_ID,
            7,
            self.session,
            NOW_MS,
            fixture_token,
            authorized_now_ms=NOW_MS,
        )
        opened = build_open_frame(
            fixture_migration,
            ATTEMPT_ID,
            8,
            self.session,
            NOW_MS,
            fixture_token,
            authorized_now_ms=NOW_MS,
        )
        resumed = build_resume_frame(
            fixture_migration,
            RESUME_ID,
            ATTEMPT_ID,
            9,
            self.session,
            NOW_MS,
            fixture_token,
            authorized_now_ms=NOW_MS,
        )
        try:
            def redact_proof(frame: bytearray) -> str:
                value = json.loads(frame[4:])
                value["payload"]["controllerProof"] = "@CONTROLLER_PROOF@"
                return json.dumps(value, separators=(",", ":"))

            hello_json = redact_proof(hello)
            resume_json = redact_proof(resumed)
            open_json = redact_proof(opened)
            self.assertEqual(hello_json, vectors["helloJsonRedacted"])
            self.assertEqual(open_json, vectors["openJsonRedacted"])
            self.assertEqual(resume_json, vectors["resumeJsonRedacted"])
        finally:
            for value in (hello, opened, resumed, fixture_token):
                for index in range(len(value)):
                    value[index] = 0


if __name__ == "__main__":
    unittest.main()
