#!/usr/bin/env python3
"""Verify public FiRa crypto KATs and the independent Android mode-3 profile."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESCCM


ROOT = Path(__file__).resolve().parents[1]
VECTOR_PATH = ROOT / "protocol/fixtures/fira_crypto_vectors.json"


def aes_cmac(key: bytes, data: bytes) -> bytes:
    calculator = cmac.CMAC(algorithms.AES(key))
    calculator.update(data)
    return calculator.finalize()


def kdf(key: bytes, label: bytes, context: bytes) -> bytes:
    if len(key) != 16 or len(label) != 8 or len(context) != 16:
        raise ValueError("FiRa 1.3 fixture KDF requires 16-byte keys/context and 8-byte labels")
    data = (1).to_bytes(4, "big") + label + context + (128).to_bytes(4, "big")
    return aes_cmac(key, data)


def slot_duration_microseconds(slot_duration_rstu: int) -> int:
    return (slot_duration_rstu * 5 + 3) // 6


def static_config_data(vector: dict[str, Any]) -> bytes:
    return (
        bytes((2, 0, 0, vector["channel"]))
        + slot_duration_microseconds(vector["slot_duration_rstu"]).to_bytes(2, "big")
        + bytes((0, 3, vector["preamble_index"], 2, 0, 1, 3))
        + vector["session_id"].to_bytes(4, "big")
    )


def derive_common(session_key: bytes, config_data: bytes, crypto_sts_index: int) -> dict[str, Any]:
    digest = aes_cmac(bytes(16), config_data)
    data_protection_key = kdf(session_key, b"DataPrtK", digest)
    phy_sts_index = int.from_bytes(
        kdf(data_protection_key, b"StsIndIn", digest)[12:], "big"
    ) & 0x7FFFFFFF
    rotation_context = digest[4:] + crypto_sts_index.to_bytes(4, "big")
    derived_authentication_iv = kdf(data_protection_key, b"DerAuthI", rotation_context)
    derived_authentication_key = kdf(data_protection_key, b"DerAuthK", rotation_context)
    derived_payload_key = kdf(data_protection_key, b"DerPaylK", rotation_context)
    return {
        "config_digest": digest,
        "data_protection_key": data_protection_key,
        "phy_sts_index_init": phy_sts_index,
        "derived_authentication_iv": derived_authentication_iv,
        "derived_authentication_key": derived_authentication_key,
        "derived_payload_key": derived_payload_key,
    }


def derive_static(vector: dict[str, Any]) -> dict[str, Any]:
    session_key = vector["session_key_ascii"].encode("ascii")
    derived = derive_common(session_key, static_config_data(vector), 0)
    key_info = bytes.fromhex(vector["key_info_hex"])
    if len(key_info) != 8:
        raise ValueError(f"{vector['name']}: Static STS key-info must be 8 bytes")
    counter = (
        int.from_bytes(derived["derived_authentication_iv"][12:], "big") & 0x7FFFFFFF
    ).to_bytes(4, "big")
    base_iv = key_info[2:] + key_info[:2] + bytes(4) + counter
    dw_rim_iv = key_info[2:] + key_info[1::-1] + (1).to_bytes(4, "big") + counter
    derived.update({"base_iv": base_iv, "dw_rim_iv": dw_rim_iv})
    return derived


def derive_provisioned(vector: dict[str, Any]) -> dict[str, Any]:
    session_key = vector["session_key_ascii"].encode("ascii")
    config_data = bytes.fromhex(vector["config_data_hex"])
    if "sts_config" in vector:
        profile = (
            bytes((2, vector["sts_config"], 0, vector["channel"]))
            + slot_duration_microseconds(vector["slot_duration_rstu"]).to_bytes(2, "big")
            + bytes((0, 3, vector["preamble_index"], 2, 0, 1, 3))
            + vector["session_id"].to_bytes(4, "big")
        )
        if config_data != profile:
            raise AssertionError(f"{vector['name']}: declared FiRa profile differs from KDF input")
    crypto_sts_index = vector["crypto_sts_index"]
    rotation_sts_index = vector.get("rotation_sts_index", crypto_sts_index)
    derived = derive_common(session_key, config_data, rotation_sts_index)
    if "slots_per_block" in vector:
        expected_rotation = derived["phy_sts_index_init"] + (
            (crypto_sts_index - derived["phy_sts_index_init"]) // vector["slots_per_block"]
        ) * vector["slots_per_block"]
        if rotation_sts_index != expected_rotation:
            raise AssertionError(f"{vector['name']}: key rotation is not at the block start")
    derived["privacy_key"] = kdf(session_key, b"PrivacyK", derived["config_digest"])
    v_counter = (
        int.from_bytes(derived["derived_authentication_iv"][12:], "big") & 0x7FFFFFFF
    )
    derived["sts_v"] = (
        derived["derived_authentication_iv"][:8]
        + crypto_sts_index.to_bytes(4, "big")
        + v_counter.to_bytes(4, "big")
    )
    return derived


def expect_hex(vector: dict[str, Any], field: str, actual: bytes) -> None:
    expected = bytes.fromhex(vector[field])
    if actual != expected:
        raise AssertionError(
            f"{vector['name']} {field}: expected {expected.hex().upper()}, "
            f"found {actual.hex().upper()}"
        )


def expect_integer(vector: dict[str, Any], field: str, actual: int) -> None:
    expected = vector[field]
    if actual != expected:
        raise AssertionError(f"{vector['name']} {field}: expected {expected:#x}, found {actual:#x}")
    expected_hex = vector.get(f"{field}_hex")
    if expected_hex is not None and actual != int(expected_hex, 16):
        raise AssertionError(f"{vector['name']} decimal/hex {field} fixture mismatch")


def expect_invalid_tag(aes: AESCCM, nonce: bytes, payload: bytes, aad: bytes, name: str) -> None:
    try:
        aes.decrypt(nonce, payload, aad)
    except InvalidTag:
        return
    raise AssertionError(f"{name}: tampered AES-CCM payload was accepted")


def verify_provisioned_aead(vector: dict[str, Any], derived: dict[str, Any]) -> int:
    plain = bytes.fromhex(vector["rcm_plain_hex"])
    secured = bytes.fromhex(vector["rcm_secured_hex"])
    header_length = vector["aead_header_length"]
    tag_length = vector["aead_tag_length"]
    nonce = (
        bytes(6)
        + vector["source_short_address"].to_bytes(2, "big")
        + vector["crypto_sts_index"].to_bytes(4, "big")
        + b"\x06"
    )
    aes = AESCCM(derived["derived_payload_key"], tag_length=tag_length)
    encrypted_payload = aes.encrypt(nonce, plain[header_length:], plain[:header_length])
    expected_payload = secured[header_length:]
    if plain[:header_length] + encrypted_payload != secured:
        raise AssertionError(f"{vector['name']}: AES-CCM RCM vector mismatch")
    if aes.decrypt(nonce, expected_payload, secured[:header_length]) != plain[header_length:]:
        raise AssertionError(f"{vector['name']}: AES-CCM round-trip mismatch")

    negative = vector["negative_tests"]
    xor_mask = negative["xor_mask"]
    tampered_ciphertext = bytearray(expected_payload)
    tampered_ciphertext[negative["ciphertext_byte_offset"]] ^= xor_mask
    expect_invalid_tag(aes, nonce, bytes(tampered_ciphertext), secured[:header_length], vector["name"])

    tampered_tag = bytearray(expected_payload)
    tag_start = len(tampered_tag) - tag_length
    tampered_tag[tag_start + negative["tag_byte_offset"]] ^= xor_mask
    expect_invalid_tag(aes, nonce, bytes(tampered_tag), secured[:header_length], vector["name"])

    wrong_nonce = nonce[:8] + (vector["crypto_sts_index"] + 1).to_bytes(4, "big") + nonce[12:]
    expect_invalid_tag(aes, wrong_nonce, expected_payload, secured[:header_length], vector["name"])

    tampered_config = bytearray(bytes.fromhex(vector["config_data_hex"]))
    tampered_config[negative["config_byte_offset"]] ^= xor_mask
    if aes_cmac(bytes(16), bytes(tampered_config)) == derived["config_digest"]:
        raise AssertionError(f"{vector['name']}: config tamper did not change digest")
    extra_checks = 0
    for field, suffix in (
        ("control_frame_with_termination_hex", b"\x00\xf8"),
        ("control_frame_invalid_termination_hex", b"\x00\x00"),
    ):
        if field in vector:
            framed = bytes.fromhex(vector[field])
            recovered = aes.decrypt(nonce, framed[header_length:], framed[:header_length])
            if recovered != plain[header_length:] + suffix:
                raise AssertionError(f"{vector['name']}: authenticated suffix fixture mismatch")
            extra_checks += 1
    if "control_frame_wrong_rotation_hex" in vector:
        framed = bytes.fromhex(vector["control_frame_wrong_rotation_hex"])
        expect_invalid_tag(aes, nonce, framed[header_length:], framed[:header_length], vector["name"])
        extra_checks += 1
    return 4 + extra_checks


def load_vectors(path: Path = VECTOR_PATH) -> list[dict[str, Any]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    vectors = document.get("vectors")
    if not isinstance(vectors, list) or not vectors:
        raise ValueError("FiRa fixture must contain a non-empty vectors array")
    names = [vector.get("name") for vector in vectors]
    if len(names) != len(set(names)):
        raise ValueError("FiRa fixture names must be unique")
    return vectors


def verify_vectors(vectors: list[dict[str, Any]]) -> int:
    check_count = 0
    for vector in vectors:
        mode = vector["mode"]
        if mode == "static":
            derived = derive_static(vector)
            expected_fields = (
                "config_digest",
                "data_protection_key",
                "derived_authentication_key",
                "derived_payload_key",
                "base_iv",
                "dw_rim_iv",
            )
        elif mode == "provisioned":
            derived = derive_provisioned(vector)
            expected_fields = (
                "config_digest",
                "privacy_key",
                "data_protection_key",
                "derived_authentication_iv",
                "derived_authentication_key",
                "derived_payload_key",
                "sts_v",
            )
        else:
            raise ValueError(f"{vector['name']}: unsupported STS mode {mode}")

        for field in expected_fields:
            expect_hex(vector, f"{field}_hex", derived[field])
            check_count += 1
        expect_integer(vector, "phy_sts_index_init", derived["phy_sts_index_init"])
        check_count += 1

        if mode == "provisioned":
            check_count += verify_provisioned_aead(vector, derived)

        print(
            f"{vector['name']}: mode={mode} session=0x{vector['session_id']:08X} "
            f"digest={derived['config_digest'].hex().upper()} PASS"
        )
    return check_count


def main() -> None:
    check_count = verify_vectors(load_vectors())
    print(f"FiRa vectors: PASS ({check_count} checks)")


if __name__ == "__main__":
    main()
