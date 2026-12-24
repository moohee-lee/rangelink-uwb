from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from protocol.reference.crypto import (  # noqa: E402
    P256_ORDER,
    derive_key_schedule,
    domain_bytes,
    ecdh_shared_secret,
    fingerprint,
    sign_raw,
    verify_raw,
)
from protocol.reference.errors import (  # noqa: E402
    ConflictError,
    CryptoError,
    DecodeError,
    OutOfOrderError,
    ProtocolError,
    ValidationError,
)
from protocol.reference.handshake import (  # noqa: E402
    ClientHandshake,
    ConnectionIdRegistry,
    ServerHandshake,
    add_register_proof,
    add_session_hash,
    capability_digest,
    verify_session_hash,
)
from protocol.reference.record import (  # noqa: E402
    FLAG_ENCRYPTED,
    FLAG_RESPONSE,
    RecordHeader,
    SecureReceiver,
    decode_record,
    encode_record,
    tbs_record_image,
)
from protocol.reference.state import BoardStateOracle  # noqa: E402


TEST_ONLY_CLIENT_IDENTITY_SCALAR = 0x101
TEST_ONLY_CLIENT_EPHEMERAL_SCALAR = 0x102
TEST_ONLY_SERVER_IDENTITY_SCALAR = 0x201
TEST_ONLY_SERVER_EPHEMERAL_SCALAR = 0x202

CAPABILITIES = {
    "uwb_supported": True,
    "provisioned_sts_supported": True,
    "supported_address_lengths": [2, 8],
    "supported_config_ids": [4],
    "supported_channels": [9],
    "supported_preamble_indices": [11],
    "supported_slot_durations_ms": [2],
    "background_ranging_supported": False,
}


def test_key(scalar: int) -> ec.EllipticCurvePrivateKey:
    # Deterministic non-secret scalar: generated only at runtime for conformance tests.
    return ec.derive_private_key(scalar, ec.SECP256R1())


def handshake_pair():
    client_identity = test_key(TEST_ONLY_CLIENT_IDENTITY_SCALAR)
    client_ephemeral = test_key(TEST_ONLY_CLIENT_EPHEMERAL_SCALAR)
    server_identity = test_key(TEST_ONLY_SERVER_IDENTITY_SCALAR)
    server_ephemeral = test_key(TEST_ONLY_SERVER_EPHEMERAL_SCALAR)
    client = ClientHandshake(
        identity_private_key=client_identity,
        ephemeral_private_key=client_ephemeral,
        device_id=b"device-id-test!!",
        client_nonce=bytes(range(32)),
        capabilities=CAPABILITIES,
        expected_board_identity_fingerprint=fingerprint(server_identity),
    )
    server = ServerHandshake(
        identity_private_key=server_identity,
        ephemeral_private_key=server_ephemeral,
        board_id=b"board-id-test!!!",
        server_nonce=bytes(range(32, 64)),
        connection_id=b"TST1",
        capabilities=CAPABILITIES,
    )
    client_hello = client.create_client_hello(b"hello-request-id")
    server.accept_client_hello(client_hello.wire)
    server_hello = server.create_server_hello()
    client.accept_server_hello(server_hello.wire)
    client_finish = client.create_client_finish(b"finish-request-i")
    server.accept_client_finish(client_finish.wire)
    server_finish = server.create_server_finish(expires_at_ms=2_000_000)
    client_channel = client.accept_server_finish(server_finish.wire, now_ms=1_000_000)
    server_channel = server.established_channel()
    return client, server, client_channel, server_channel, client_identity, server_identity


class HandshakeAndFlowTests(unittest.TestCase):
    def test_test_only_deterministic_hkdf_golden_vector(self) -> None:
        shared = ecdh_shared_secret(
            test_key(TEST_ONLY_CLIENT_EPHEMERAL_SCALAR),
            test_key(TEST_ONLY_SERVER_EPHEMERAL_SCALAR).public_key(),
        )
        schedule = derive_key_schedule(
            shared,
            bytes(range(32)),
            bytes(range(32, 64)),
            b"TST1",
            bytes(range(64, 96)),
        )
        self.assertEqual(
            shared.hex().upper(),
            "FB33BB34F5DCAA7C35180240AD70B68D2B0B9F8647697F52227DEB72504C504D",
        )
        self.assertEqual(
            schedule.extract_salt.hex().upper(),
            "79B0071716D1E1943B9917D77B6B6A30E829346F6ECA58DD01130AB13FAD43A5",
        )
        self.assertEqual(
            schedule.client_to_server_write_key.hex().upper(),
            "24487B54769C4D1955612EB911C1A5AD7E47612CFFD3C1B30EE5403E09704366",
        )
        self.assertEqual(
            schedule.server_to_client_write_key.hex().upper(),
            "47C0F44E7B8A2BE011B9E9400F949F2B1B60CB5C0AB637787D72CA6C4EECBA82",
        )
        self.assertEqual(
            schedule.secure_channel_id.hex().upper(),
            "9FAA8B2ABADC96A526B22C75DF729831",
        )

    def test_complete_handshake_register_approve_session_and_telemetry_for_2_and_8_bytes(self) -> None:
        for address_length in (2, 8):
            with self.subTest(address_length=address_length):
                client, server, client_channel, server_channel, client_identity, _ = handshake_pair()
                self.assertEqual(client_channel.schedule, server_channel.schedule)
                self.assertNotEqual(
                    client_channel.schedule.client_to_server_write_key,
                    client_channel.schedule.server_to_client_write_key,
                )
                self.assertEqual(client_channel.binding, server_channel.binding)

                board = BoardStateOracle()
                registration_request_id = bytes((address_length,)) * 16
                register = {
                    "device_id": client.device_id,
                    "identity_public_key_fingerprint": fingerprint(client_identity),
                    "alias": f"Door {address_length}",
                    "protocol_version": [2, 0],
                    "capabilities": CAPABILITIES,
                    "capability_digest": capability_digest(CAPABILITIES),
                    "registration_nonce": b"R" * 32,
                    "requested_at_ms": 1_000_100,
                    "registration_operation_id": b"O" * 16,
                }
                register = add_register_proof(
                    client_channel.sender,
                    register,
                    registration_request_id,
                    client_identity,
                    client_channel.binding,
                )
                register_record = client_channel.sender.encode(
                    "register_request", register, registration_request_id
                )
                received_register = server_channel.receiver.decode(register_record.wire).record
                entry = board.register_pending(
                    received_register,
                    identity_public_key=client_identity.public_key(),
                    channel_binding=server_channel.binding,
                    registration_id=b"G" * 16,
                    now_ms=1_000_100,
                    expires_at_ms=1_100_000,
                )

                pending = server_channel.sender.encode(
                    "registration_status",
                    board.status_body(entry, updated_at_ms=1_000_200),
                    registration_request_id,
                    flags=FLAG_RESPONSE,
                )
                pending_received = client_channel.receiver.decode(pending.wire).record
                self.assertEqual(pending_received.body["state"], 1)

                # Exact transport retry reuses both old wires; both receivers classify it
                # as an exact duplicate rather than consuming a new nonce/sequence.
                self.assertTrue(server_channel.receiver.decode(register_record.wire).duplicate)
                cached_pending = server_channel.sender.encode(
                    "registration_status",
                    board.status_body(entry, updated_at_ms=1_000_200),
                    registration_request_id,
                    flags=FLAG_RESPONSE,
                )
                self.assertEqual(cached_pending.wire, pending.wire)
                self.assertTrue(client_channel.receiver.decode(cached_pending.wire).duplicate)

                # A logical resubmit uses a fresh transport request ID/sequence but the
                # stable operation ID. Its PoP is re-signed because the TBS header changed.
                retry_request_id = bytes((0x10 + address_length,)) * 16
                retry_base = dict(register)
                del retry_base["proof_of_possession_signature"]
                retry_body = add_register_proof(
                    client_channel.sender,
                    retry_base,
                    retry_request_id,
                    client_identity,
                    client_channel.binding,
                )
                retry_record = client_channel.sender.encode(
                    "register_request", retry_body, retry_request_id
                )
                received_retry = server_channel.receiver.decode(retry_record.wire).record
                retry_entry = board.register_pending(
                    received_retry,
                    identity_public_key=client_identity.public_key(),
                    channel_binding=server_channel.binding,
                    registration_id=b"X" * 16,
                    now_ms=1_000_210,
                    expires_at_ms=1_100_000,
                )
                self.assertIs(retry_entry, entry)
                retry_status = server_channel.sender.encode(
                    "registration_status",
                    board.status_body(entry, updated_at_ms=1_000_210),
                    retry_request_id,
                    flags=FLAG_RESPONSE,
                )
                self.assertEqual(
                    client_channel.receiver.decode(retry_status.wire).record.body[
                        "registration_operation_id"
                    ],
                    b"O" * 16,
                )

                # Status synchronization is a distinct transport exchange and never
                # reuses the registration submission's header request ID.
                status_query_id = bytes((0x18 + address_length,)) * 16
                query_record = client_channel.sender.encode(
                    "status_query",
                    {
                        "device_id": client.device_id,
                        "known_status_generation": entry.status_generation,
                        "registration_operation_id": entry.operation_id,
                    },
                    status_query_id,
                )
                queried = board.validate_status_query(
                    server_channel.receiver.decode(query_record.wire).record
                )
                query_status = server_channel.sender.encode(
                    "registration_status",
                    board.status_body(queried, updated_at_ms=1_000_220),
                    status_query_id,
                    flags=FLAG_RESPONSE,
                )
                self.assertEqual(
                    client_channel.receiver.decode(query_status.wire).record.header.request_id,
                    status_query_id,
                )

                board.transition(client.device_id, "approved", now_ms=1_000_300)
                approved = server_channel.sender.encode(
                    "registration_status",
                    board.status_body(entry, updated_at_ms=1_000_300),
                    b"approved-status!",
                )
                self.assertEqual(
                    client_channel.receiver.decode(approved.wire).record.body["credential_generation"],
                    1,
                )

                phone_address = bytes(range(address_length))
                session_request_id = bytes((0x20 + address_length,)) * 16
                session_request = {
                    "device_id": client.device_id,
                    "registration_id": entry.registration_id,
                    "credential_generation": entry.credential_generation,
                    "client_session_nonce": b"N" * 32,
                    "phone_address": phone_address,
                    "selected_channel": 9,
                    "selected_preamble_index": 11,
                    "supported_config_ids": [4],
                    "capability_digest": capability_digest(CAPABILITIES),
                    "requested_fira_profile": "production_provisioned_sts_deferred_ds_twr_6slot_v1",
                }
                request_record = client_channel.sender.encode(
                    "session_request", session_request, session_request_id
                )
                board.validate_session_request(server_channel.receiver.decode(request_record.wire).record)

                offer = {
                    "device_id": client.device_id,
                    "registration_id": entry.registration_id,
                    "credential_generation": entry.credential_generation,
                    "session_handle": b"H" * 16,
                    "session_nonce": b"S" * 32,
                    "session_id": 0x01020304,
                    "sub_session_id": 0,
                    "phone_address": phone_address,
                    "board_address": bytes(reversed(phone_address)),
                    "channel": 9,
                    "preamble_index": 11,
                    "slot_duration_rstu": 2400,
                    "fira_profile": "production_provisioned_sts_deferred_ds_twr_6slot_v1",
                    "fira_configuration": "unicast_deferred_ds_twr_provisioned_sts",
                    "androidx_config_id": 4,
                    "sts_mode": "provisioned",
                    "provisioned_sts_session_key": bytes(range(16)),
                    "expires_at_ms": 1_010_000,
                }
                offer = add_session_hash(
                    server_channel.sender,
                    "session_offer",
                    offer,
                    session_request_id,
                    response=True,
                )
                offer_record = server_channel.sender.encode(
                    "session_offer", offer, session_request_id, flags=FLAG_RESPONSE
                )
                received_offer = client_channel.receiver.decode(offer_record.wire).record
                verify_session_hash(received_offer)
                board.accept_session_offer(received_offer, now_ms=1_000_500)

                premature_start = {
                    "session_handle": offer["session_handle"],
                    "offer_hash": offer["offer_hash"],
                    "credential_generation": entry.credential_generation,
                    "start_generation": 1,
                    "start_deadline_ms": 1_001_000,
                }
                premature_record = server_channel.sender.encode(
                    "session_start",
                    premature_start,
                    bytes((0x28 + address_length,)) * 16,
                    flags=FLAG_RESPONSE,
                )
                with self.assertRaises(ConflictError):
                    board.validate_session_start(
                        client_channel.receiver.decode(premature_record.wire).record,
                        now_ms=1_000_550,
                    )

                accept_id = bytes((0x30 + address_length,)) * 16
                acceptance = {
                    "session_handle": offer["session_handle"],
                    "offer_hash": offer["offer_hash"],
                    "credential_generation": entry.credential_generation,
                    "accepted_fira_profile": "production_provisioned_sts_deferred_ds_twr_6slot_v1",
                    "accepted_at_ms": 1_000_600,
                }
                acceptance = add_session_hash(
                    client_channel.sender,
                    "session_accept",
                    acceptance,
                    accept_id,
                    response=False,
                )
                accept_record = client_channel.sender.encode(
                    "session_accept", acceptance, accept_id
                )
                received_accept = server_channel.receiver.decode(accept_record.wire).record
                board.validate_session_accept(received_accept, now_ms=1_000_600)

                start = {
                    "session_handle": offer["session_handle"],
                    "offer_hash": offer["offer_hash"],
                    "credential_generation": entry.credential_generation,
                    "start_generation": 1,
                    "start_deadline_ms": 1_001_000,
                }
                start_record = server_channel.sender.encode(
                    "session_start", start, accept_id, flags=FLAG_RESPONSE
                )
                received_start = client_channel.receiver.decode(start_record.wire).record
                board.validate_session_start(received_start, now_ms=1_000_700)

                telemetry = {
                    "device_id": client.device_id,
                    "registration_id": entry.registration_id,
                    "credential_generation": entry.credential_generation,
                    "session_handle": offer["session_handle"],
                    "sample_sequence": 1,
                    "measured_at_ms": 1_000_800,
                    "distance_mm": 1250,
                    "sts_quality": 87,
                    "ranging_flags": 0,
                    "authorized": True,
                    "sts_mode": "provisioned",
                    "fira_profile": "production_provisioned_sts_deferred_ds_twr_6slot_v1",
                }
                telemetry_record = server_channel.sender.encode(
                    "telemetry", telemetry, bytes((0x40 + address_length,)) * 16
                )
                received_telemetry = client_channel.receiver.decode(telemetry_record.wire).record
                board.validate_telemetry(received_telemetry)
                self.assertEqual(received_telemetry.body["distance_mm"], 1250)

                board.transition(client.device_id, "revoked", now_ms=1_000_900)
                with self.assertRaises(ConflictError):
                    board.validate_telemetry(received_telemetry)

    def test_record_header_is_exactly_36_bytes_big_endian(self) -> None:
        header = RecordHeader(0x0200, FLAG_ENCRYPTED, bytes(range(16)), 0x0102030405060708, 9)
        encoded = header.encode()
        self.assertEqual(len(encoded), 36)
        self.assertEqual(
            encoded.hex(),
            "5557020002000001"
            "000102030405060708090a0b0c0d0e0f"
            "0102030405060708"
            "00000009",
        )
        self.assertEqual(RecordHeader.decode(encoded), header)

    def test_exact_duplicate_is_cached_conflict_and_out_of_order_fail(self) -> None:
        client, _, client_channel, server_channel, _, _ = handshake_pair()
        request = {
            "device_id": client.device_id,
            "known_status_generation": 0,
            "registration_operation_id": b"O" * 16,
        }
        record = client_channel.sender.encode("status_query", request, b"status-query-id!")
        self.assertIs(record, client_channel.sender.encode("status_query", request, b"status-query-id!"))
        with self.assertRaises(ConflictError):
            client_channel.sender.encode(
                "status_query", request, b"status-query-id!", flags=FLAG_RESPONSE
            )
        first = server_channel.receiver.decode(record.wire)
        self.assertFalse(first.duplicate)
        self.assertTrue(server_channel.receiver.decode(record.wire).duplicate)
        changed = dict(request, known_status_generation=1)
        with self.assertRaises(ConflictError):
            client_channel.sender.encode("status_query", changed, b"status-query-id!")

        second = client_channel.sender.encode(
            "status_query", request, b"status-query-002"
        )
        third = client_channel.sender.encode(
            "status_query", request, b"status-query-003"
        )
        with self.assertRaises(OutOfOrderError):
            server_channel.receiver.decode(third.wire)
        server_channel.receiver.decode(second.wire)
        server_channel.receiver.decode(third.wire)


class NegativeCryptoTests(unittest.TestCase):
    def test_ciphertext_tag_header_and_sequence_tamper_fail_closed(self) -> None:
        client, _, client_channel, server_channel, _, _ = handshake_pair()
        record = client_channel.sender.encode(
            "status_query",
            {
                "device_id": client.device_id,
                "known_status_generation": 0,
                "registration_operation_id": b"O" * 16,
            },
            b"tamper-request!!",
        )
        for offset in (8, 24, 36, len(record.wire) - 1):
            mutated = bytearray(record.wire)
            mutated[offset] ^= 0x01
            receiver = SecureReceiver(
                server_channel.schedule.client_to_server_write_key,
                b"TST1",
                first_sequence=2,
            )
            with self.subTest(offset=offset), self.assertRaises(ProtocolError):
                receiver.decode(bytes(mutated))

    def test_server_signature_transcript_and_downgrade_are_rejected(self) -> None:
        client_identity = test_key(TEST_ONLY_CLIENT_IDENTITY_SCALAR)
        server_identity = test_key(TEST_ONLY_SERVER_IDENTITY_SCALAR)
        client = ClientHandshake(
            identity_private_key=client_identity,
            ephemeral_private_key=test_key(TEST_ONLY_CLIENT_EPHEMERAL_SCALAR),
            device_id=b"device-id-test!!",
            client_nonce=bytes(range(32)),
            capabilities=CAPABILITIES,
            expected_board_identity_fingerprint=fingerprint(server_identity),
        )
        server = ServerHandshake(
            identity_private_key=server_identity,
            ephemeral_private_key=test_key(TEST_ONLY_SERVER_EPHEMERAL_SCALAR),
            board_id=b"board-id-test!!!",
            server_nonce=bytes(range(32, 64)),
            connection_id=b"TST1",
            capabilities=CAPABILITIES,
        )
        hello = client.create_client_hello(b"hello-request-id")
        server.accept_client_hello(hello.wire)
        legitimate = server.create_server_hello()

        bad_signature_body = dict(legitimate.body)
        bad_signature = bytearray(bad_signature_body["transcript_signature"])
        bad_signature[0] ^= 1
        bad_signature_body["transcript_signature"] = bytes(bad_signature)
        bad_signature_wire = encode_record(
            "server_hello", bad_signature_body, hello.header.request_id, 0, flags=FLAG_RESPONSE
        ).wire
        with self.assertRaises(CryptoError):
            client.accept_server_hello(bad_signature_wire)

        downgrade_body = dict(legitimate.body)
        downgrade_body["selected_version"] = [1, 0]
        downgrade_body["transcript_signature"] = bytes(64)
        tbs = tbs_record_image(
            "server_hello",
            downgrade_body,
            hello.header.request_id,
            0,
            flags=FLAG_RESPONSE,
            omitted_field="transcript_signature",
        )
        downgrade_body["transcript_signature"] = sign_raw(
            server_identity,
            domain_bytes("server_hello_signature") + hello.wire + tbs,
        )
        downgrade_wire = encode_record(
            "server_hello", downgrade_body, hello.header.request_id, 0, flags=FLAG_RESPONSE
        ).wire
        with self.assertRaises(CryptoError):
            client.accept_server_hello(downgrade_wire)

    def test_client_finish_signature_tamper_after_valid_gcm_is_rejected(self) -> None:
        client_identity = test_key(TEST_ONLY_CLIENT_IDENTITY_SCALAR)
        server_identity = test_key(TEST_ONLY_SERVER_IDENTITY_SCALAR)
        client = ClientHandshake(
            identity_private_key=client_identity,
            ephemeral_private_key=test_key(TEST_ONLY_CLIENT_EPHEMERAL_SCALAR),
            device_id=b"device-id-test!!",
            client_nonce=bytes(range(32)),
            capabilities=CAPABILITIES,
            expected_board_identity_fingerprint=fingerprint(server_identity),
        )
        server = ServerHandshake(
            identity_private_key=server_identity,
            ephemeral_private_key=test_key(TEST_ONLY_SERVER_EPHEMERAL_SCALAR),
            board_id=b"board-id-test!!!",
            server_nonce=bytes(range(32, 64)),
            connection_id=b"TST1",
            capabilities=CAPABILITIES,
        )
        hello = client.create_client_hello(b"hello-request-id")
        server.accept_client_hello(hello.wire)
        client.accept_server_hello(server.create_server_hello().wire)
        finish = client.create_client_finish(b"finish-request-i")
        body = dict(finish.body)
        signature = bytearray(body["identity_proof_signature"])
        signature[10] ^= 1
        body["identity_proof_signature"] = bytes(signature)
        forged = encode_record(
            "client_finish",
            body,
            finish.header.request_id,
            1,
            key=client.schedule.client_to_server_write_key,
            connection_id=b"TST1",
        )
        with self.assertRaises(CryptoError):
            server.accept_client_finish(forged.wire)

    def test_raw_rs_low_s_and_connection_id_reuse_rules(self) -> None:
        key = test_key(TEST_ONLY_SERVER_IDENTITY_SCALAR)
        signature = sign_raw(key, b"test-only preimage")
        verify_raw(key.public_key(), b"test-only preimage", signature)
        r = signature[:32]
        s = int.from_bytes(signature[32:], "big")
        high_s = r + (P256_ORDER - s).to_bytes(32, "big")
        with self.assertRaises(CryptoError):
            verify_raw(key.public_key(), b"test-only preimage", high_s)

        registry = ConnectionIdRegistry()
        registry.reserve(b"ABCD")
        with self.assertRaises(ConflictError):
            registry.reserve(b"ABCD")
        registry.release(b"ABCD")
        registry.reserve(b"ABCD")

    def test_encrypted_record_mutation_fuzz_has_zero_accepts(self) -> None:
        client, _, client_channel, server_channel, _, _ = handshake_pair()
        record = client_channel.sender.encode(
            "status_query",
            {
                "device_id": client.device_id,
                "known_status_generation": 0,
                "registration_operation_id": b"O" * 16,
            },
            b"fuzz-request-id!",
        )
        rng = random.Random(0xA35)
        accepted = 0
        for _ in range(256):
            mutated = bytearray(record.wire)
            mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
            receiver = SecureReceiver(
                server_channel.schedule.client_to_server_write_key,
                b"TST1",
                first_sequence=2,
            )
            try:
                receiver.decode(bytes(mutated))
                accepted += 1
            except ProtocolError:
                pass
        self.assertEqual(accepted, 0)

    def test_oversize_and_malformed_duplicate_cbor_record_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            RecordHeader(0x0200, FLAG_ENCRYPTED, b"x" * 16, 1, 4045).encode()
        duplicate_map = bytes.fromhex("a2005000000000000000000000000000000000005000000000000000000000000000000000")
        header = RecordHeader(0x0001, 0, b"x" * 16, 0, len(duplicate_map)).encode()
        with self.assertRaises(DecodeError):
            decode_record(header + duplicate_map)


if __name__ == "__main__":
    unittest.main()
