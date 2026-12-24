#!/usr/bin/env python3
from __future__ import annotations

import copy
import hashlib
import json
import re
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

EDGE = Path(__file__).resolve().parents[1]
REPO = EDGE.parent
sys.path.insert(0, str(EDGE / "simulator"))

from board_simulator import (  # noqa: E402
    BoardModel, MAX_FRAME, PROTOCOL, ProtocolError, TLSSimulator, b64id, b64token,
    canonical, edge_presence, generate_test_pki, receive_frame, send_frame,
)
from protocol.reference.lan import (  # noqa: E402
    EnvelopeValidator, b64url_decode, b64url_encode,
    materialize_controller_proof, upgrade_transition_hash,
    validate_hello_result_binding,
)

BOARD_ID = b64id(bytes(range(16)))
CREDENTIAL_ID = b64id(bytes(range(16, 32)))
PAIRING_TOKEN = b64token(bytes(range(32, 64)))
CLAIM_CODE = b64id(bytes(range(64, 80)))


class ContractClient:
    def __init__(self, port: int, ca: Path, epoch: str = "1",
                 sequences: dict[str, int] | None = None,
                 pairing_token: str | None = PAIRING_TOKEN,
                 transition: dict[str, str] | None = None) -> None:
        context = ssl.create_default_context(cafile=str(ca))
        context.check_hostname = False  # Test client; Edge binds the verified URI SAN to boardId.
        raw = socket.create_connection(("127.0.0.1", port), timeout=2)
        self.socket = context.wrap_socket(raw, server_hostname=None)
        self.socket.settimeout(2)
        self.epoch = epoch
        self.key_id = "1"
        self.sequences = copy.deepcopy(sequences or {})
        self.session_nonce = b64id(uuid.uuid4().bytes)
        self.pairing_token = pairing_token
        self.transition = copy.deepcopy(transition)

    def close(self) -> None:
        self.socket.close()

    def make(self, message_type: str, payload: dict, *, message_id: str | None = None,
             correlation_id: str | None = None, minor: int = 0,
             control: bool = False) -> dict:
        if control:
            sequence = 0
        else:
            sequence = self.sequences.get(self.epoch, 0) + 1
            self.sequences[self.epoch] = sequence
        now = int(time.time() * 1000)
        return {
            "protocol": {"major": 2, "minor": minor},
            "type": message_type,
            "messageId": message_id or str(uuid.uuid4()),
            "correlationId": correlation_id,
            "boardId": BOARD_ID,
            "pairingCredentialId": CREDENTIAL_ID,
            "keyId": self.key_id,
            "epoch": self.epoch,
            "sequence": str(sequence),
            "sessionNonce": self.session_nonce,
            "sentAtMs": str(now),
            "expiresAtMs": str(now + 30000),
            "payload": payload,
        }

    def claim(self, claim_code: str = CLAIM_CODE, *, button: bool = False) -> dict:
        challenge = b64id(uuid.uuid4().bytes)
        now = int(time.time() * 1000)
        request = {
            "protocol": PROTOCOL,
            "type": "pairing.claim.request",
            "messageId": str(uuid.uuid4()),
            "correlationId": None,
            "boardId": BOARD_ID,
            "pairingCredentialId": CREDENTIAL_ID,
            "keyId": "0",
            "epoch": "0",
            "sequence": "0",
            "sessionNonce": challenge,
            "sentAtMs": str(now),
            "expiresAtMs": str(now + 30000),
            "payload": {
                "pairingCredentialId": CREDENTIAL_ID,
                "claimCode": claim_code,
                "challengeNonce": challenge,
                "supportedProtocol": PROTOCOL,
            },
        }
        if button:
            request["type"] = "pairing.button.request"
            del request["payload"]["claimCode"]
        send_frame(self.socket, request)
        result, _ = receive_frame(self.socket)
        self.pairing_token = result["payload"]["pairingToken"]
        self.epoch = result["payload"]["boardEpoch"]
        self.key_id = result["payload"]["keyId"]
        self.session_nonce = b64id(uuid.uuid4().bytes)
        return result

    def hello(self) -> tuple[dict, dict]:
        challenge = self.session_nonce
        request = self.make("hello.request", {
            "pairingCredentialId": CREDENTIAL_ID,
            "controllerProof": b64token(b"\0" * 32),
            "challengeNonce": challenge,
            "supportedProtocol": PROTOCOL,
        })
        request = materialize_controller_proof(
            request, pairing_token=b64url_decode(self.pairing_token, size=32))
        send_frame(self.socket, request)
        result, _ = receive_frame(self.socket)
        snapshot, _ = receive_frame(self.socket)
        assert result["type"] == "hello.result" and result["correlationId"] == request["messageId"]
        assert result["payload"]["challengeNonce"] == challenge
        assert snapshot["type"] == "snapshot" and snapshot["correlationId"] == result["messageId"]
        assert int(snapshot["sequence"]) == int(result["sequence"]) + 1
        assert int(snapshot["payload"]["boardRevision"]) >= int(result["payload"]["boardRevision"])
        self.epoch = result["payload"]["boardEpoch"]
        return result, snapshot

    def probe(self) -> tuple[dict, dict]:
        if self.transition is None:
            controller_epoch = int.from_bytes(uuid.uuid4().bytes[:8], "big") or 1
            self.transition = {
                "transitionId": str(uuid.uuid4()),
                "transitionHash": "",
                "controllerEpoch": str(controller_epoch),
                "controllerGeneration": "1",
                "credentialGeneration": "1",
            }
        request = self.make("hello.request", {
            "pairingCredentialId": CREDENTIAL_ID,
            "controllerProof": b64token(b"\0" * 32),
            "challengeNonce": self.session_nonce,
            "supportedProtocol": {"major": 2, "baselineMinor": 0, "maxMinor": 1},
            **self.transition,
        }, control=True)
        if not self.transition["transitionHash"]:
            self.transition["transitionHash"] = b64url_encode(
                upgrade_transition_hash(request))
            request["payload"]["transitionHash"] = self.transition["transitionHash"]
        request = materialize_controller_proof(
            request, pairing_token=b64url_decode(self.pairing_token, size=32),
            credential_generation=int(self.transition["credentialGeneration"]))
        send_frame(self.socket, request)
        result, _ = receive_frame(self.socket)
        validator = EnvelopeValidator(
            expected_board_id=bytes(range(16)),
            expected_pairing_credential_id=bytes(range(16, 32)),
            expected_pairing_token=bytes(range(32, 64)),
            expected_lan_minor=0,
        )
        validated_request = validator.validate(
            request, now_ms=int(time.time() * 1000))
        validated_result = validator.validate(
            result, now_ms=int(time.time() * 1000))
        decision = validate_hello_result_binding(
            validated_request, validated_result)
        assert decision.close_required and decision.selected_minor == 1
        assert request["sequence"] == result["sequence"] == "0"
        assert result["payload"]["selectedProtocol"] == {"major": 2, "minor": 1}
        assert result["payload"]["receiptEpoch"] == result["epoch"]
        assert result["payload"]["transitionState"] in {
            "PREPARED_TARGET", "ACTIVE_TARGET",
        }
        for field in ("transitionId", "transitionHash", "controllerEpoch",
                      "controllerGeneration", "credentialGeneration"):
            assert result["payload"][field] == request["payload"][field]
        return request, result

    def commit21(self, *, receipt_epoch: str = "1") -> tuple[dict, dict]:
        assert self.transition is not None
        request = self.make("hello.request", {
            "pairingCredentialId": CREDENTIAL_ID,
            "controllerProof": b64token(b"\0" * 32),
            "challengeNonce": self.session_nonce,
            "supportedProtocol": {"major": 2, "baselineMinor": 0, "maxMinor": 1},
            "receiptEpoch": receipt_epoch,
            "acknowledgedReceiptGeneration": "0",
            "reconcileIntents": [],
            **self.transition,
        }, minor=1, control=True)
        request = materialize_controller_proof(
            request, pairing_token=b64url_decode(self.pairing_token, size=32),
            credential_generation=int(self.transition["credentialGeneration"]))
        send_frame(self.socket, request)
        result, _ = receive_frame(self.socket)
        validator = EnvelopeValidator(
            expected_board_id=bytes(range(16)),
            expected_pairing_credential_id=bytes(range(16, 32)),
            expected_pairing_token=bytes(range(32, 64)),
            expected_lan_minor=1,
        )
        validated_request = validator.validate(
            request, now_ms=int(time.time() * 1000))
        validated_result = validator.validate(
            result, now_ms=int(time.time() * 1000))
        decision = validate_hello_result_binding(
            validated_request, validated_result)
        assert decision.close_required and decision.transition_state == "ACTIVE_TARGET"
        assert request["sequence"] == result["sequence"] == "0"
        assert result["protocol"] == {"major": 2, "minor": 1}
        assert result["payload"]["receiptEpoch"] == receipt_epoch
        assert result["payload"]["transitionState"] == "ACTIVE_TARGET"
        for field in ("transitionId", "transitionHash", "controllerEpoch",
                      "controllerGeneration", "credentialGeneration"):
            assert result["payload"][field] == request["payload"][field]
        return request, result

    def hello21(self, intents: list[dict], *, receipt_epoch: str = "1",
                acknowledged_generation: str = "0") -> tuple[dict, dict, dict]:
        request = self.make("hello.request", {
            "pairingCredentialId": CREDENTIAL_ID,
            "controllerProof": b64token(b"\0" * 32),
            "challengeNonce": self.session_nonce,
            "supportedProtocol": {"major": 2, "baselineMinor": 0, "maxMinor": 1},
            "receiptEpoch": receipt_epoch,
            "acknowledgedReceiptGeneration": acknowledged_generation,
            "reconcileIntents": copy.deepcopy(intents),
        }, minor=1)
        request = materialize_controller_proof(
            request, pairing_token=b64url_decode(self.pairing_token, size=32))
        send_frame(self.socket, request)
        result, _ = receive_frame(self.socket)
        snapshot, _ = receive_frame(self.socket)
        assert result["protocol"] == {"major": 2, "minor": 1}
        assert result["payload"]["receiptEpoch"] == receipt_epoch
        assert snapshot["payload"]["receiptEpoch"] == receipt_epoch
        return request, result, snapshot


class StaticContractTests(unittest.TestCase):
    def test_lua_sha256_matches_python_hashlib(self) -> None:
        lua = os.environ.get("LUA") or shutil.which("lua")
        if not lua:
            self.skipTest("Lua is exercised by scripts/run_tests.sh")
        environment = os.environ.copy()
        environment["LUA_PATH"] = (
            f"{EDGE / 'driver/src/?.lua'};{EDGE / 'driver/src/?/init.lua'};;"
        )
        program = "local s=require'domain.sha256';io.write(s.hex(io.read('*a')))"
        for body in (b"", b"abc", bytes(range(256)) * 257):
            completed = subprocess.run(
                [lua, "-e", program], input=body, capture_output=True, check=True, env=environment
            )
            self.assertEqual(completed.stdout.decode(), hashlib.sha256(body).hexdigest())

    def test_profiles_capabilities_translations_and_exact_schema(self) -> None:
        pending = (EDGE / "driver/profiles/uwb-registration-pending.yml").read_text()
        approved = (EDGE / "driver/profiles/uwb-registration-approved.yml").read_text()
        terminal = (EDGE / "driver/profiles/uwb-registration-terminal.yml").read_text()
        self.assertNotIn("presenceSensor", pending)
        self.assertNotIn("rangingStatus", pending)
        self.assertNotIn("presenceSensor", approved)
        for name in ("refresh", "healthCheck",
                     "__NAMESPACE__.registrationStatus",
                     "__NAMESPACE__.registrationManagement",
                     "__NAMESPACE__.rangingStatus"):
            self.assertIn(name, approved)
        self.assertIn("__NAMESPACE__.registrationStatus", pending)
        self.assertIn("__NAMESPACE__.registrationApproval", pending)
        self.assertNotIn("presenceSensor", terminal)
        self.assertNotIn("rangingStatus", terminal)
        self.assertIn("__NAMESPACE__.registrationStatus", terminal)
        for profile in (pending, approved, terminal):
            self.assertNotIn("__NAMESPACE__.registrationControl", profile)
        for capability in ("registrationControl", "registrationStatus",
                           "registrationApproval", "registrationManagement",
                           "rangingStatus", "pairingStatus", "rangelinkPhoneManagement",
                           "rangelinkPhoneDirectory", "rangelinkApprovedPhone", "rangelinkPendingPhone", "rangelinkPhoneRange"):
            definition = json.loads((EDGE / f"capabilities/{capability}/definition.json").read_text())
            presentation = json.loads((EDGE / f"capabilities/{capability}/presentation.json").read_text())
            self.assertTrue(definition["attributes"])
            self.assertEqual(presentation["id"], f"__NAMESPACE__.{capability}")
            for locale in ("en", "ko"):
                path = EDGE / f"capabilities/{capability}/translations/{locale}.json"
                translation = json.loads(path.read_text())
                self.assertEqual(translation["tag"], locale)
                for attribute_name, attribute in definition["attributes"].items():
                    enum_values = (
                        attribute.get("schema", {})
                        .get("properties", {})
                        .get("value", {})
                        .get("enum")
                    )
                    if enum_values is None:
                        continue
                    translated_values = translation["attributes"][attribute_name]["i18n"]["value"]
                    self.assertEqual(set(translated_values), set(enum_values))
                    self.assertTrue(all(item["label"].strip() for item in translated_values.values()))
        pairing = json.loads((EDGE / "capabilities/pairingStatus/definition.json").read_text())
        self.assertEqual(set(pairing["attributes"]), {"pairingStatus", "safeDetail"})
        self.assertEqual(pairing["commands"], {})
        contract = json.loads((REPO / "protocol/contract.json").read_text())["v2"]["lan"]
        self.assertEqual(contract["limits"]["max_registrations_per_snapshot"], 8)
        frame_lua = (EDGE / "driver/src/domain/frame.lua").read_text()
        schema_lua = (EDGE / "driver/src/domain/schema.lua").read_text()
        self.assertIn("schema.supports(message.type)", frame_lua)
        self.assertIn("message.type, message.payload, minor, true)", frame_lua)
        for field in contract["envelope"]["required_fields"]:
            self.assertIn(field, frame_lua)
        for message_type, fields in contract["payload_required_fields"].items():
            self.assertIn(message_type, schema_lua)
            for field in fields:
                self.assertIn(field, frame_lua + schema_lua)
        source = "\n".join(path.read_text(errors="ignore") for path in (EDGE / "driver/src").rglob("*.lua"))
        self.assertNotIn("PRIVATE KEY", source)
        self.assertIn('verify = "peer"', (EDGE / "driver/src/transport.lua").read_text())
        self.assertNotIn("verify_none", source.lower())

    def test_phone_devices_have_cm_range_and_connection_measurement_states(self) -> None:
        root = EDGE / "capabilities/rangelinkPhoneRange"
        definition = json.loads((root / "definition.json").read_text())
        presentation = json.loads((root / "presentation.json").read_text())
        conditions = presentation["automation"]["conditions"]
        self.assertEqual(len(conditions), 2)
        self.assertEqual(conditions[0]["numberField"]["value"], "distanceCentimeters.value")
        self.assertEqual(conditions[0]["numberField"]["unit"], "distanceCentimeters.unit")
        self.assertEqual(conditions[0]["numberField"]["range"], [-100, 9900])
        self.assertEqual([v["key"] for v in conditions[1]["list"]["alternatives"]],
                         ["connected", "stale", "offline", "connecting"])
        self.assertEqual([v["value"] for v in conditions[1]["list"]["alternatives"]],
                         ["측정중", "측정없음", "연결끊김", "연결중"])
        states = definition["attributes"]["connectionState"]["schema"]["properties"]["value"]["enum"]
        self.assertEqual(states, [item["key"] for item in conditions[1]["list"]["alternatives"]])
        for locale in ("ko", "en"):
            translations = json.loads((root / "translations" / f"{locale}.json").read_text())
            self.assertEqual(set(translations["attributes"]["connectionState"]["i18n"]["value"]), set(states))
        self.assertEqual(definition["commands"], {})
        self.assertNotIn("presence", definition["attributes"])
        self.assertEqual(presentation["automation"]["actions"], [])
        directory = json.loads((EDGE / "capabilities/rangelinkPhoneDirectory/presentation.json").read_text())
        self.assertEqual(directory["detailView"], [])
        self.assertEqual(directory["automation"], {"conditions": [], "actions": []})
        bridge = (EDGE / "driver/profiles/uwb-bridge.yml").read_text()
        self.assertNotIn("rangelinkLinked", bridge)
        self.assertNotIn("rangelinkRequest", bridge)
        phone = (EDGE / "driver/profiles/uwb-phone.yml").read_text()
        self.assertIn("rangelinkPhoneRange", phone)
        self.assertNotIn("registrationManagement", phone)
        self.assertNotIn("presenceSensor", phone)

    def test_edge_production_actor_is_the_only_live_runtime_path(self) -> None:
        lifecycle = (EDGE / "driver/src/lifecycle.lua").read_text()
        discovery = (EDGE / "driver/src/discovery.lua").read_text()
        init = (EDGE / "driver/src/init.lua").read_text()
        commands = (EDGE / "driver/src/commands.lua").read_text()
        runtime = (EDGE / "driver/src/production_runtime.lua").read_text()
        context = (EDGE / "driver/src/domain/board_context.lua").read_text()
        transport = (EDGE / "driver/src/transport.lua").read_text()

        self.assertNotIn("get_parent_device", lifecycle)
        self.assertNotIn("pairing_store.clear", lifecycle)
        self.assertIn("runtime:child_init", lifecycle)
        self.assertIn("runtime:purge_parent_inline", lifecycle)
        self.assertNotIn('require "connection"', lifecycle)
        self.assertNotIn('require "state_store"', lifecycle)
        self.assertIn("mdns_txt.protocol_matches", discovery)
        self.assertIn("#found > config.mdns_max_records_per_scan", discovery)
        self.assertIn("discovery_guard.reserve_tls_attempt", discovery)
        self.assertIn("discovery_guard.prioritize", discovery)
        self.assertIn("runtime:preflight_candidate", discovery)
        self.assertIn("runtime:observe_candidate", discovery)
        self.assertNotIn('require "tls_gate"', discovery)
        self.assertNotIn('require "state_store"', discovery)
        self.assertNotIn('require "connection"', discovery)
        self.assertIn("shared_device_thread_enabled = false", init)
        install = init.index("production_runtime.install(driver)")
        run = init.index("driver:run()")
        self.assertLess(install, run)
        self.assertIn("runtime:submit_parent_intent", commands)
        self.assertNotIn("runtime:submit_child_intent", commands)
        self.assertNotIn('require "connection"', commands)
        self.assertNotIn('require "state_store"', commands)
        self.assertNotIn("wire.send", commands)
        self.assertNotIn("sessionNonce", commands)
        self.assertNotIn("sequence", commands)
        self.assertNotIn("get_parent_device", commands)
        for module in (
            "board_capsule_adapter", "board_protocol_adapter",
            "board_transport_adapter", "board_children_adapter",
        ):
            self.assertIn(f'require "{module}"', runtime)
        self.assertIn("handshake_limiter.new_state()", runtime)
        self.assertIn("transport.new_peer_authority()", runtime)
        self.assertIn("max_copy_depth = 10", runtime)
        self.assertIn("max_copy_nodes = 384", runtime)
        self.assertIn('context._children, "reconcile"', context)
        self.assertIn("verified_board_socket_not_tracked", context)
        self.assertIn("local MAX_COPY_DEPTH = 10", context)
        self.assertIn("local MAX_COPY_NODES = 384", context)
        self.assertIn("transport.new_connector", transport)
        self.assertIn("tls_peer_authority", transport)

        live_source = "\n".join((EDGE / f"driver/src/{name}").read_text() for name in (
            "init.lua", "lifecycle.lua", "discovery.lua", "commands.lua",
            "production_runtime.lua", "board_runtime.lua",
            "board_transport_adapter.lua", "board_protocol_adapter.lua",
            "board_children_adapter.lua", "board_capsule_adapter.lua",
        ))
        for legacy in (
            'require "connection"', 'require "state_store"',
            'require "processor"', 'require "tls_gate"',
            'require "freshness"', 'require "eventing"',
            'require "child_manager"',
        ):
            self.assertNotIn(legacy, live_source)

    def test_owner_cancellation_plan_requires_exact_scope_and_integration_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            request = root / "request.json"
            plan = {"board_id": BOARD_ID, "created_ms": "1700000000000",
                    "verification_code": "0123456789ab"}
            request.write_text(json.dumps(plan))
            command = [sys.executable, str(EDGE / "scripts/prepare_driver.py"),
                       "--namespace", "accountowned123", "--ca-cert", str(root / "absent.pem"),
                       "--output", str(root / "out"), "--cancel-revoke-request", str(request)]
            denied = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(denied.returncode, 0)
            self.assertIn("requires --integration-test-only", denied.stderr)
            for change in ({"board_id": "*"}, {"created_ms": "01"},
                           {"verification_code": "*"}, {"all_boards": True},
                           {"operation": "delete"}, {"operation": []}):
                request.write_text(json.dumps({**plan, **change}))
                denied = subprocess.run(command + ["--integration-test-only"],
                                        capture_output=True, text=True)
                self.assertNotEqual(denied.returncode, 0)
                self.assertIn("invalid owner cancellation plan", denied.stderr)
                self.assertFalse((root / "out").exists())

    def test_diagnostics_are_explicit_even_for_integration_packages(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pki = generate_test_pki(root / "pki", BOARD_ID)
            for mode, expected, failures in (
                (None, "false", False), ("summary", "summary", False), ("frames", "true", True)
            ):
                output = root / (mode or "default")
                command = [sys.executable, str(EDGE / "scripts/prepare_driver.py"),
                           "--namespace", "accountowned123", "--ca-cert", str(pki["ca"]),
                           "--output", str(output), "--integration-test-only"]
                if mode:
                    command += ["--timing-diagnostics", mode]
                if failures:
                    command += ["--failure-diagnostics"]
                subprocess.run(command, check=True, capture_output=True)
                manifest = json.loads((output / "BUILD-MANIFEST.json").read_text())
                self.assertEqual(manifest["distributionVariant"], "integration")
                self.assertEqual(manifest["mdnsService"], "_rangelink-test._tcp")
                self.assertEqual(manifest["timingDiagnostics"], mode or "off")
                self.assertEqual(manifest["failureDiagnostics"], failures)
                self.assertIn("packageKey: rangelink-integration-test-only",
                              (output / "driver/config.yml").read_text())
                code = ('local c=dofile(' + json.dumps(str(output / "driver/src/config.lua"))
                        + ');print(tostring(c.timing_diagnostics));print(tostring(c.failure_diagnostics))')
                result = subprocess.run([os.environ.get("LUA", "lua"), "-e", code],
                                        check=True, capture_output=True, text=True)
                self.assertEqual(result.stdout.strip().splitlines(), [expected, str(failures).lower()])

    def test_prepare_is_deterministic_and_refuses_unsafe_existing_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temporary_path = Path(temporary)
            pki = generate_test_pki(temporary_path / "pki", BOARD_ID)
            output = temporary_path / "prepared"
            command = [
                sys.executable,
                str(EDGE / "scripts/prepare_driver.py"),
                "--namespace", "accountowned123",
                "--ca-cert", str(pki["ca"]),
                "--output", str(output),
            ]
            subprocess.run(command, check=True, capture_output=True)
            variants = list((output / "driver/profiles").glob("uwb-bridge-phone-cards-a*-p*.yml"))
            self.assertEqual(variants, [])
            text = (output / "driver/profiles/uwb-bridge.yml").read_text()
            self.assertEqual(re.findall(r"^  - id: (.+)$", text, re.MULTILINE), ["main"])
            rows = re.findall(r"id: accountowned123.rangelink(Linked|Request)([1-8])$", text, re.MULTILINE)
            self.assertEqual(rows, [])
            self.assertIn("accountowned123.rangelinkPhoneDirectory", text)
            for family in ("Linked", "Request"):
                for index in range(1, 9):
                    name = f"rangelink{family}{index}"
                    root = output / "capabilities" / name
                    definition = json.loads((root / "definition.json").read_text())
                    presentation = json.loads((root / "presentation.json").read_text())
                    self.assertIn("recordId", definition["attributes"])
                    self.assertEqual(presentation["id"], f"accountowned123.{name}")
                    self.assertEqual(len(presentation["detailView"]), 0 if family == "Linked" else 1)
                    for condition in presentation["automation"]["conditions"]:
                        self.assertTrue(condition["label"].startswith(f"휴대폰 {index} "))
            adapter_source = (EDGE / "driver/src/board_children_adapter.lua").read_text()
            self.assertIn("try_create_device", adapter_source)
            first = (output / "BUILD-MANIFEST.json").read_bytes()
            subprocess.run(command, check=True, capture_output=True)
            second = (output / "BUILD-MANIFEST.json").read_bytes()
            self.assertEqual(hashlib.sha256(first).digest(), hashlib.sha256(second).digest())
            built = "\n".join(path.read_text(errors="ignore") for path in output.rglob("*") if path.is_file())
            self.assertNotIn("__NAMESPACE__", built)
            self.assertNotIn("PRIVATE KEY", built)
            self.assertFalse((output / "driver/src/expected-board-cert.pem").exists())
            self.assertTrue((output / "driver/src/domain/legacy_state_reader.lua").is_file())
            self.assertFalse((output / "driver/src/domain/session_policy.lua").exists())
            package_bytes = sum(
                path.stat().st_size
                for path in (output / "driver").rglob("*")
                if path.is_file()
            )
            self.assertLessEqual(package_bytes, 655_360 - 8_192)
            source_bytes = sum(
                path.stat().st_size
                for path in (output / "driver/src").rglob("*")
                if path.is_file()
            )
            self.assertLessEqual(source_bytes, 524_288 - 2_048)
            projected_contract = (output / "driver/src/protocol_contract.lua").read_text()
            self.assertIn("production_inbound_request_bytes", projected_contract)
            self.assertNotIn("legacy_v1", projected_contract)
            manifest = json.loads(first)
            self.assertEqual(manifest["schema"], 2)
            self.assertEqual(manifest["distributionVariant"], "production")
            self.assertEqual(manifest["mdnsService"], "_uwb-access._tcp")
            self.assertEqual(manifest["timingDiagnostics"], "off")
            self.assertIn("packageKey: rangelink-production", (output / "driver/config.yml").read_text())
            self.assertNotIn("boardId", manifest)
            bad_command = command.copy()
            bad_command[3] = "__NAMESPACE__"
            self.assertNotEqual(subprocess.run(bad_command, capture_output=True).returncode, 0)
            occupied = temporary_path / "occupied"
            occupied.mkdir()
            sentinel = occupied / "do-not-delete.txt"
            sentinel.write_text("owned by user")
            unsafe = command.copy()
            unsafe[-1] = str(occupied)
            self.assertNotEqual(subprocess.run(unsafe, capture_output=True).returncode, 0)
            self.assertEqual(sentinel.read_text(), "owned by user")

    def test_validator_enforces_hub_source_budget_including_non_lua_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pki = generate_test_pki(root / "pki", BOARD_ID)
            output = root / "prepared"
            subprocess.run([
                sys.executable, str(EDGE / "scripts/prepare_driver.py"),
                "--namespace", "accountowned123", "--ca-cert", str(pki["ca"]),
                "--output", str(output),
            ], check=True, capture_output=True)
            source = output / "driver/src"
            before = sum(path.stat().st_size for path in source.rglob("*") if path.is_file())
            remaining = 524_288 - 2_048 - before
            self.assertGreater(remaining, 0)
            padding = source / "budget-probe.dat"
            padding.write_bytes(b"x" * remaining)
            validate = [sys.executable, str(EDGE / "scripts/validate_package.py"), str(output)]
            self.assertEqual(subprocess.run(validate, capture_output=True).returncode, 0)
            with padding.open("ab") as file:
                file.write(b"x")
            result = subprocess.run(validate, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("driver source exceeds Hub download budget", result.stderr)
            package_bytes = sum(path.stat().st_size for path in (output / "driver").rglob("*") if path.is_file())
            self.assertLess(package_bytes, 655_360 - 8_192)


class SimulatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.pki = generate_test_pki(Path(self.temporary.name) / "pki", BOARD_ID)
        self.model = BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN)
        self.server = TLSSimulator(self.model, self.pki["cert"], self.pki["key"]).start()

    def tearDown(self) -> None:
        self.server.close()
        self.temporary.cleanup()

    def decision_payload(self, action: str, decision_id: str | None = None) -> dict:
        return {
            "recordId": self.model.registration["recordId"],
            "decisionId": decision_id or str(uuid.uuid4()),
            "registrationId": self.model.registration["registrationId"],
            "deviceId": self.model.registration["deviceId"],
            "action": action,
            "expectedStatusGeneration": self.model.registration["statusGeneration"],
            "policyRevision": self.model.registration["policyRevision"],
        }

    def approve(self, client: ContractClient, decision_id: str | None = None) -> tuple[dict, dict]:
        request = client.make("registration.decision", self.decision_payload("approve", decision_id))
        send_frame(client.socket, request)
        return receive_frame(client.socket)[0], receive_frame(client.socket)[0]

    def upgrade21(self) -> ContractClient:
        legacy = ContractClient(self.server.port, self.pki["ca"])
        legacy.hello()
        sequences = copy.deepcopy(legacy.sequences)
        legacy.close()
        probe = ContractClient(self.server.port, self.pki["ca"], sequences=sequences)
        probe.probe()
        transition = copy.deepcopy(probe.transition)
        probe.close()
        commit = ContractClient(
            self.server.port, self.pki["ca"], sequences=sequences,
            transition=transition)
        commit.commit21(receipt_epoch=self.model.epoch)
        commit.close()
        target = ContractClient(
            self.server.port, self.pki["ca"], sequences=sequences,
            transition=transition)
        target.hello21([], receipt_epoch=self.model.epoch)
        return target

    @staticmethod
    def direct_hello(sequence: int, supported: dict, *, minor: int = 0,
                     epoch: str = "1") -> dict:
        session_nonce = b64id(uuid.uuid4().bytes)
        now = int(time.time() * 1000)
        payload = {
            "pairingCredentialId": CREDENTIAL_ID,
            "controllerProof": b64token(b"\0" * 32),
            "challengeNonce": session_nonce,
            "supportedProtocol": copy.deepcopy(supported),
        }
        if minor == 1:
            payload.update({
                "receiptEpoch": epoch,
                "acknowledgedReceiptGeneration": "0",
                "reconcileIntents": [],
            })
        request = {
            "protocol": {"major": 2, "minor": minor},
            "type": "hello.request",
            "messageId": str(uuid.uuid4()),
            "correlationId": None,
            "boardId": BOARD_ID,
            "pairingCredentialId": CREDENTIAL_ID,
            "keyId": "1",
            "epoch": epoch,
            "sequence": str(sequence),
            "sessionNonce": session_nonce,
            "sentAtMs": str(now),
            "expiresAtMs": str(now + 30000),
            "payload": payload,
        }
        return materialize_controller_proof(
            request, pairing_token=b64url_decode(PAIRING_TOKEN, size=32))

    @staticmethod
    def direct_control(*, minor: int = 0, epoch: str = "1",
                       transition: dict[str, str] | None = None,
                       receipt_epoch: str | None = None) -> dict:
        session_nonce = b64id(uuid.uuid4().bytes)
        now = int(time.time() * 1000)
        stable = copy.deepcopy(transition) if transition is not None else {
            "transitionId": str(uuid.uuid4()),
            "transitionHash": "",
            "controllerEpoch": "5",
            "controllerGeneration": "6",
            "credentialGeneration": "1",
        }
        payload = {
            "pairingCredentialId": CREDENTIAL_ID,
            "controllerProof": b64token(b"\0" * 32),
            "challengeNonce": session_nonce,
            "supportedProtocol": {"major": 2, "baselineMinor": 0, "maxMinor": 1},
            **stable,
        }
        if minor == 1:
            payload.update({
                "receiptEpoch": receipt_epoch or epoch,
                "acknowledgedReceiptGeneration": "0",
                "reconcileIntents": [],
            })
        request = {
            "protocol": {"major": 2, "minor": minor},
            "type": "hello.request",
            "messageId": str(uuid.uuid4()),
            "correlationId": None,
            "boardId": BOARD_ID,
            "pairingCredentialId": CREDENTIAL_ID,
            "keyId": "1",
            "epoch": epoch,
            "sequence": "0",
            "sessionNonce": session_nonce,
            "sentAtMs": str(now),
            "expiresAtMs": str(now + 30000),
            "payload": payload,
        }
        if not stable["transitionHash"]:
            stable["transitionHash"] = b64url_encode(upgrade_transition_hash(request))
            request["payload"]["transitionHash"] = stable["transitionHash"]
        return materialize_controller_proof(
            request, pairing_token=b64url_decode(PAIRING_TOKEN, size=32),
            credential_generation=int(stable["credentialGeneration"]))

    def test_physical_claim_is_one_time_then_normal_hello(self) -> None:
        self.server.close()
        model = BoardModel(BOARD_ID, CREDENTIAL_ID, None, CLAIM_CODE)
        self.server = TLSSimulator(model, self.pki["cert"], self.pki["key"]).start()
        client = ContractClient(self.server.port, self.pki["ca"], epoch="0", pairing_token=None)
        result = client.claim()
        self.assertEqual(len(result["payload"]["pairingToken"]), 43)
        self.assertEqual(result["sequence"], "0")
        _, snapshot = client.hello()
        self.assertEqual(snapshot["payload"]["registrations"][0]["state"], "pending")
        client.close()
        replay = ContractClient(self.server.port, self.pki["ca"], epoch="0", pairing_token=None)
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            replay.claim()
        replay.close()

    def test_button_pairing_over_verified_tls_without_code_then_authenticated_hello(self) -> None:
        self.server.close()
        model = BoardModel(BOARD_ID, CREDENTIAL_ID, None, CLAIM_CODE)
        self.server = TLSSimulator(model, self.pki["cert"], self.pki["key"]).start()
        client = ContractClient(self.server.port, self.pki["ca"], epoch="0", pairing_token=None)
        result = client.claim(button=True)
        self.assertEqual(len(result["payload"]["pairingToken"]), 43)
        self.assertEqual(result["sequence"], "0")
        _, snapshot = client.hello()
        self.assertEqual(snapshot["payload"]["registrations"][0]["state"], "pending")
        client.close()
        replay = ContractClient(self.server.port, self.pki["ca"], epoch="0", pairing_token=None)
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            replay.claim(button=True)
        replay.close()

    def test_pending_approved_threshold_and_presence_transition(self) -> None:
        client = ContractClient(self.server.port, self.pki["ca"])
        _, initial = client.hello()
        self.assertEqual(initial["payload"]["registrations"][0]["state"], "pending")
        result, snapshot = self.approve(client)
        self.assertEqual(result["type"], "registration.result")
        self.assertEqual(snapshot["payload"]["registrations"][0]["state"], "approved")
        threshold_payload = {
            "recordId": self.model.registration["recordId"],
            "requestId": str(uuid.uuid4()),
            "registrationId": self.model.registration["registrationId"],
            "deviceId": self.model.registration["deviceId"],
            "thresholdMm": 2000,
            "expectedStatusGeneration": self.model.registration["statusGeneration"],
            "policyRevision": self.model.registration["policyRevision"],
        }
        send_frame(client.socket, client.make("threshold.set", threshold_payload))
        threshold_result, _ = receive_frame(client.socket)[0], receive_frame(client.socket)[0]
        self.assertEqual(threshold_result["payload"]["requestId"], threshold_payload["requestId"])
        transitions = self.model.set_distance(client.session_nonce, 1500)
        self.assertEqual([item["type"] for item in transitions], ["ranging.sample", "presence.changed"])
        signal = transitions[1]["payload"]
        self.assertEqual(edge_presence(self.model.registration, signal,
                                       self.model.registration["credentialGeneration"],
                                       int(time.time() * 1000)), "present")
        self.assertEqual(len(self.model.set_distance(client.session_nonce, 1400)), 1)
        client.close()

    def test_exact_replay_cached_and_modified_duplicate_rejected(self) -> None:
        client = ContractClient(self.server.port, self.pki["ca"])
        client.hello()
        request = client.make("registration.decision", self.decision_payload("approve"))
        send_frame(client.socket, request)
        first = [receive_frame(client.socket)[0], receive_frame(client.socket)[0]]
        send_frame(client.socket, request)
        duplicate = [receive_frame(client.socket)[0], receive_frame(client.socket)[0]]
        self.assertEqual(first, duplicate)
        modified = copy.deepcopy(request)
        modified["payload"]["action"] = "reject"
        send_frame(client.socket, modified)
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            receive_frame(client.socket)
        client.close()

    def test_application_idempotency_survives_new_tls_envelope(self) -> None:
        client = ContractClient(self.server.port, self.pki["ca"])
        client.hello()
        payload = self.decision_payload("approve")
        send_frame(client.socket, client.make("registration.decision", payload))
        first_result = receive_frame(client.socket)[0]
        receive_frame(client.socket)
        saved_sequences = copy.deepcopy(client.sequences)
        client.close()
        recovered = ContractClient(self.server.port, self.pki["ca"], self.model.epoch, saved_sequences)
        recovered.hello()
        retried = recovered.make("registration.decision", copy.deepcopy(payload))
        send_frame(recovered.socket, retried)
        cached = receive_frame(recovered.socket)[0]
        receive_frame(recovered.socket)
        self.assertEqual(cached["payload"], first_result["payload"])
        self.assertEqual(cached["correlationId"], retried["messageId"])
        conflict = copy.deepcopy(payload)
        conflict["action"] = "reject"
        send_frame(recovered.socket, recovered.make("registration.decision", conflict))
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            receive_frame(recovered.socket)
        recovered.close()

    def test_revoke_intent_survives_offline_and_tombstone_restore(self) -> None:
        client = ContractClient(self.server.port, self.pki["ca"])
        client.hello()
        self.approve(client)
        saved_epoch, saved_sequences = client.epoch, copy.deepcopy(client.sequences)
        stable_decision_id = str(uuid.uuid4())
        client.close()
        self.server.close()
        self.server = TLSSimulator(self.model, self.pki["cert"], self.pki["key"]).start()
        recovered = ContractClient(self.server.port, self.pki["ca"], saved_epoch, saved_sequences)
        recovered.hello()
        revoke = recovered.make("registration.decision",
                                self.decision_payload("revoke", stable_decision_id))
        send_frame(recovered.socket, revoke)
        receive_frame(recovered.socket)
        snapshot, _ = receive_frame(recovered.socket)
        self.assertEqual(snapshot["payload"]["revocationTombstones"][0]["state"], "revoked")
        persisted = self.model.export()
        restored = BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN)
        restored.restore(persisted)
        self.assertEqual(restored.tombstones[0]["recordId"], self.model.registration["recordId"])
        self.assertEqual(restored.registration["state"], "revoked")
        recovered.close()

    def test_refresh_reauthentication_restores_authoritative_snapshot(self) -> None:
        client = ContractClient(self.server.port, self.pki["ca"])
        _, first = client.hello()
        saved = copy.deepcopy(client.sequences)
        client.close()
        self.model.registration["alias"] = "Galaxy 새 이름 📱"
        self.model._advance_revision()  # Test-only board-side state change while Edge is disconnected.
        refreshed = ContractClient(self.server.port, self.pki["ca"], self.model.epoch, saved)
        _, snapshot = refreshed.hello()
        self.assertGreater(int(snapshot["payload"]["boardRevision"]),
                           int(first["payload"]["boardRevision"]))
        self.assertEqual(snapshot["payload"]["registrations"][0]["alias"], "Galaxy 새 이름 📱")
        refreshed.close()

    def test_stale_and_nonproduction_are_never_present(self) -> None:
        registration = copy.deepcopy(self.model.registration)
        registration["state"] = "approved"
        signal = {
            "credentialGeneration": registration["credentialGeneration"],
            "statusGeneration": registration["statusGeneration"],
            "boardRevision": registration["boardRevision"],
            "policyRevision": registration["policyRevision"],
            "state": "present", "qualityValid": True, "authenticated": True,
            "securityMode": "productionProvisionedSts",
            "measuredAtMs": str(int(time.time() * 1000) - 6000),
        }
        now = int(time.time() * 1000)
        self.assertEqual(edge_presence(registration, signal, registration["credentialGeneration"], now),
                         "not present")
        signal["measuredAtMs"] = str(now)
        signal["securityMode"] = "diagnosticStaticSts"
        self.assertEqual(edge_presence(registration, signal, registration["credentialGeneration"], now),
                         "not present")
        signal["securityMode"] = "productionProvisionedSts"
        signal["authenticated"] = False
        self.assertEqual(edge_presence(registration, signal, registration["credentialGeneration"], now),
                         "not present")

    def test_malformed_oversized_and_unknown_messages_are_bounded(self) -> None:
        left, right = socket.socketpair()
        try:
            left.sendall(struct.pack(">I", MAX_FRAME + 1))
            with self.assertRaises(ProtocolError):
                receive_frame(right)
        finally:
            left.close()
            right.close()
        left, right = socket.socketpair()
        try:
            left.sendall(struct.pack(">I", 5) + b"{nope")
            with self.assertRaises(ProtocolError):
                receive_frame(right)
        finally:
            left.close()
            right.close()
        client = ContractClient(self.server.port, self.pki["ca"])
        client.hello()
        malformed = client.make("registration.decision", self.decision_payload("approve"))
        malformed["unknownCritical"] = True
        send_frame(client.socket, malformed)
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            receive_frame(client.socket)
        client.close()

    def test_certificate_verification_failure(self) -> None:
        wrong = generate_test_pki(Path(self.temporary.name) / "wrong", BOARD_ID)
        context = ssl.create_default_context(cafile=str(wrong["ca"]))
        context.check_hostname = False
        raw = socket.create_connection(("127.0.0.1", self.server.port), timeout=2)
        with self.assertRaises(ssl.SSLCertVerificationError):
            context.wrap_socket(raw, server_hostname=None)

    def test_lan21_probe_restart_commit_and_downgrade_rejection(self) -> None:
        legacy = ContractClient(self.server.port, self.pki["ca"])
        c1_result, c1_snapshot = legacy.hello()
        sequences = copy.deepcopy(legacy.sequences)
        legacy.close()
        self.assertEqual(sequences[self.model.epoch], 1)
        self.assertEqual((c1_result["sequence"], c1_snapshot["sequence"]), ("1", "2"))
        probe = ContractClient(self.server.port, self.pki["ca"], sequences=sequences)
        c2_request, selected = probe.probe()
        self.assertEqual(selected["payload"]["receiptEpoch"], self.model.epoch)
        self.assertEqual(selected["payload"]["transitionState"], "PREPARED_TARGET")
        self.assertEqual((c2_request["sequence"], selected["sequence"]), ("0", "0"))
        transition = copy.deepcopy(probe.transition)
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            receive_frame(probe.socket)
        probe.close()
        self.assertEqual(self.model.lan_transition_state, "PREPARED_TARGET")
        self.assertEqual(self.model.in_sequence[self.model.epoch], 1)
        self.assertEqual(self.model.out_sequence, 2)

        persisted = self.model.export()
        self.server.close()
        restored = BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN)
        restored.restore(persisted)
        self.model = restored
        self.server = TLSSimulator(restored, self.pki["cert"], self.pki["key"]).start()
        commit = ContractClient(
            self.server.port, self.pki["ca"], sequences=sequences,
            transition=transition)
        c3_request, c3_result = commit.commit21(receipt_epoch=restored.epoch)
        self.assertEqual((c3_request["sequence"], c3_result["sequence"]), ("0", "0"))
        self.assertEqual(restored.lan_transition_state, "ACTIVE_TARGET")
        self.assertEqual(restored.in_sequence[restored.epoch], 1)
        self.assertEqual(restored.out_sequence, 2)
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            receive_frame(commit.socket)
        commit.close()

        target = ContractClient(
            self.server.port, self.pki["ca"], sequences=sequences,
            transition=transition)
        c4_request, result, snapshot = target.hello21(
            [], receipt_epoch=restored.epoch)
        self.assertEqual((c4_request["sequence"], result["sequence"],
                          snapshot["sequence"]), ("2", "3", "4"))
        self.assertEqual(result["payload"]["receiptEpoch"], restored.epoch)
        self.assertEqual(snapshot["payload"]["intentReceipts"], [])
        sequences = copy.deepcopy(target.sequences)
        target.close()

        downgrade = ContractClient(self.server.port, self.pki["ca"], sequences=sequences)
        request = downgrade.make("hello.request", {
            "pairingCredentialId": CREDENTIAL_ID,
            "controllerProof": b64token(b"\0" * 32),
            "challengeNonce": downgrade.session_nonce,
            "supportedProtocol": PROTOCOL,
        })
        request = materialize_controller_proof(
            request, pairing_token=b64url_decode(PAIRING_TOKEN, size=32))
        send_frame(downgrade.socket, request)
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            receive_frame(downgrade.socket)
        downgrade.close()

    def test_sequence_zero_probe_never_consumes_legacy_application_floor(self) -> None:
        old = BoardModel(
            BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN, lan_max_minor=0)
        compatibility = self.direct_hello(1, PROTOCOL)
        old.handle(compatibility, canonical(compatibility))
        probe = self.direct_control()
        with self.assertRaisesRegex(ProtocolError, "legacy_peer_does_not_parse_control"):
            old.handle(probe, canonical(probe))
        self.assertEqual(old.in_sequence[old.epoch], 1)

        fallback = self.direct_hello(2, PROTOCOL)
        fallback_result = old.handle(fallback, canonical(fallback))
        self.assertEqual([item["type"] for item in fallback_result],
                         ["hello.result", "snapshot"])
        self.assertEqual(old.in_sequence[old.epoch], 2)

        modern = BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN)
        compatibility = self.direct_hello(1, PROTOCOL)
        modern.handle(compatibility, canonical(compatibility))
        probe = self.direct_control()
        selected = modern.handle(probe, canonical(probe))
        self.assertEqual(modern.lan_transition_state, "PREPARED_TARGET")
        with self.assertRaisesRegex(ProtocolError, "prepared_target_rejects_legacy"):
            modern.handle(fallback, canonical(fallback))
        retry = self.direct_control(transition={
            field: probe["payload"][field] for field in (
                "transitionId", "transitionHash", "controllerEpoch",
                "controllerGeneration", "credentialGeneration")
        })
        replayed = modern.handle(retry, canonical(retry))
        self.assertNotEqual(replayed[0]["messageId"], selected[0]["messageId"])
        self.assertEqual(replayed[0]["payload"]["transitionState"], "PREPARED_TARGET")
        self.assertEqual(modern.in_sequence[modern.epoch], 1)

    def test_sequence_zero_prepared_cut_restart_and_fresh_status_retry(self) -> None:
        compatibility = self.direct_hello(1, PROTOCOL)
        self.model.handle(compatibility, canonical(compatibility))
        before_out = self.model.out_sequence
        probe = self.direct_control()
        stable = {
            field: probe["payload"][field] for field in (
                "transitionId", "transitionHash", "controllerEpoch",
                "controllerGeneration", "credentialGeneration")
        }
        self.model.cut_after_lan_stage = "PREPARED_BEFORE_RESPONSE"
        with self.assertRaisesRegex(ProtocolError, "cut_after_durable_prepared_target"):
            self.model.handle(probe, canonical(probe))
        self.assertEqual(self.model.lan_transition_state, "PREPARED_TARGET")
        self.assertEqual(self.model.in_sequence[self.model.epoch], 1)
        self.assertEqual(self.model.out_sequence, before_out)

        persisted = self.model.export()
        restored = BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN)
        restored.restore(persisted)
        retry = self.direct_control(transition=stable)
        self.assertNotEqual(retry["messageId"], probe["messageId"])
        self.assertNotEqual(retry["sessionNonce"], probe["sessionNonce"])
        result = restored.handle(retry, canonical(retry))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["sequence"], "0")
        self.assertEqual(result[0]["payload"]["transitionState"], "PREPARED_TARGET")
        self.assertEqual(restored.lan_transition_descriptor,
                         persisted["lan_transition_descriptor"])
        self.assertEqual(restored.in_sequence[restored.epoch], 1)
        self.assertEqual(restored.out_sequence, before_out)

    def test_sequence_zero_active_cut_restart_c2_status_then_c3_retry(self) -> None:
        compatibility = self.direct_hello(1, PROTOCOL)
        self.model.handle(compatibility, canonical(compatibility))
        probe = self.direct_control()
        self.model.handle(probe, canonical(probe))
        stable = {
            field: probe["payload"][field] for field in (
                "transitionId", "transitionHash", "controllerEpoch",
                "controllerGeneration", "credentialGeneration")
        }
        before_out = self.model.out_sequence
        commit = self.direct_control(minor=1, transition=stable)
        self.model.cut_after_lan_stage = "ACTIVE_BEFORE_RESPONSE"
        with self.assertRaisesRegex(ProtocolError, "cut_after_durable_active_target"):
            self.model.handle(commit, canonical(commit))
        self.assertEqual(self.model.lan_transition_state, "ACTIVE_TARGET")

        persisted = self.model.export()
        restored = BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN)
        restored.restore(persisted)
        c2_status = self.direct_control(transition=stable)
        self.assertNotEqual(c2_status["messageId"], probe["messageId"])
        self.assertNotEqual(c2_status["sessionNonce"], probe["sessionNonce"])
        status = restored.handle(c2_status, canonical(c2_status))
        self.assertEqual(status[0]["payload"]["transitionState"], "ACTIVE_TARGET")
        c3_retry = self.direct_control(minor=1, transition=stable)
        self.assertNotEqual(c3_retry["messageId"], commit["messageId"])
        self.assertNotEqual(c3_retry["sessionNonce"], commit["sessionNonce"])
        active = restored.handle(c3_retry, canonical(c3_retry))
        self.assertEqual(active[0]["payload"]["transitionState"], "ACTIVE_TARGET")
        self.assertEqual(restored.lan_transition_descriptor,
                         persisted["lan_transition_descriptor"])
        self.assertEqual(restored.in_sequence[restored.epoch], 1)
        self.assertEqual(restored.out_sequence, before_out)

    def test_sequence_zero_wrong_order_identity_and_hash_fail_closed(self) -> None:
        virgin = BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN)
        premature_probe = self.direct_control()
        with self.assertRaisesRegex(ProtocolError, "control_probe_before_compatibility"):
            virgin.handle(premature_probe, canonical(premature_probe))
        self.assertIsNone(virgin.lan_transition_descriptor)
        self.assertEqual(virgin.in_sequence, {})

        compatibility = self.direct_hello(1, PROTOCOL)
        self.model.handle(compatibility, canonical(compatibility))
        orphan_commit = self.direct_control(minor=1)
        with self.assertRaisesRegex(ProtocolError, "target_control_without_preparation"):
            self.model.handle(orphan_commit, canonical(orphan_commit))
        self.assertIsNone(self.model.lan_transition_descriptor)
        self.assertEqual(self.model.lan_transition_state, "ACTIVE_BASELINE")

        probe = self.direct_control()
        self.model.handle(probe, canonical(probe))
        durable = copy.deepcopy(self.model.lan_transition_descriptor)

        changed_identity = self.direct_control()
        with self.assertRaisesRegex(ProtocolError, "transition_descriptor_conflict"):
            self.model.handle(changed_identity, canonical(changed_identity))
        self.assertEqual(self.model.lan_transition_descriptor, durable)
        self.assertEqual(self.model.lan_transition_state, "PREPARED_TARGET")

        bad_hash = self.direct_control(transition={
            field: probe["payload"][field] for field in (
                "transitionId", "transitionHash", "controllerEpoch",
                "controllerGeneration", "credentialGeneration")
        })
        bad_hash["payload"]["transitionHash"] = (
            "A" if bad_hash["payload"]["transitionHash"][0] != "A" else "B"
        ) + bad_hash["payload"]["transitionHash"][1:]
        with self.assertRaisesRegex(ProtocolError, "transition_hash_mismatch"):
            self.model.handle(bad_hash, canonical(bad_hash))
        self.assertEqual(self.model.lan_transition_descriptor, durable)

        lower_generation = {
            field: probe["payload"][field] for field in (
                "transitionId", "transitionHash", "controllerEpoch",
                "controllerGeneration", "credentialGeneration")
        }
        lower_generation["controllerGeneration"] = "5"
        lower_generation["transitionHash"] = ""
        lower = self.direct_control(transition=lower_generation)
        with self.assertRaisesRegex(ProtocolError, "transition_descriptor_conflict"):
            self.model.handle(lower, canonical(lower))

        wrong_epoch_identity = copy.deepcopy(lower_generation)
        wrong_epoch_identity["controllerGeneration"] = "6"
        wrong_epoch_identity["transitionHash"] = ""
        wrong_epoch = self.direct_control(
            minor=1, epoch="2", transition=wrong_epoch_identity)
        with self.assertRaisesRegex(ProtocolError, "pairing_failed"):
            self.model.handle(wrong_epoch, canonical(wrong_epoch))

        stable = {
            field: probe["payload"][field] for field in (
                "transitionId", "transitionHash", "controllerEpoch",
                "controllerGeneration", "credentialGeneration")
        }
        invalid_c3 = self.direct_control(minor=1, transition=stable)
        invalid_c3["payload"]["acknowledgedReceiptGeneration"] = "1"
        with self.assertRaisesRegex(
                ProtocolError, "target_control_application_fields_invalid"):
            self.model.handle(invalid_c3, canonical(invalid_c3))

        tampered_state = self.model.export()
        tampered_state["lan_transition_descriptor"]["transitionHash"] = (
            "A" if durable["transitionHash"][0] != "A" else "B"
        ) + durable["transitionHash"][1:]
        with self.assertRaisesRegex(ProtocolError, "persisted_transition_hash_mismatch"):
            BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN).restore(tampered_state)

        self.assertEqual(self.model.lan_transition_state, "PREPARED_TARGET")
        self.assertEqual(self.model.in_sequence[self.model.epoch], 1)

    def test_fresh_application_hello_may_catch_up_but_command_gap_never_does(self) -> None:
        compatibility = self.direct_hello(1, PROTOCOL)
        self.model.handle(compatibility, canonical(compatibility))
        # Sequence 2 represents an expired sender-journal image that never
        # reached this board. The durable replacement uses a fresh sequence 3.
        replacement = self.direct_hello(3, PROTOCOL)
        selected = self.model.handle(replacement, canonical(replacement))
        self.assertEqual([item["type"] for item in selected], ["hello.result", "snapshot"])
        self.assertEqual(self.model.in_sequence[self.model.epoch], 3)
        self.assertEqual(self.model.lan_transition_state, "ACTIVE_BASELINE")

        strict = BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN)
        compatibility = self.direct_hello(1, PROTOCOL)
        strict.handle(compatibility, canonical(compatibility))
        command = self.direct_hello(3, PROTOCOL)
        command["type"] = "registration.decision"
        command["payload"] = {
            "recordId": strict.registration["recordId"],
            "decisionId": str(uuid.uuid4()),
            "registrationId": strict.registration["registrationId"],
            "deviceId": strict.registration["deviceId"],
            "action": "approve",
            "expectedStatusGeneration": strict.registration["statusGeneration"],
            "policyRevision": strict.registration["policyRevision"],
        }
        with self.assertRaisesRegex(ProtocolError, "sequence_gap_or_replay"):
            strict.handle(command, canonical(command))
        self.assertEqual(strict.in_sequence[strict.epoch], 1)

    def test_lan21_wrong_prepared_receipt_epoch_never_commits(self) -> None:
        legacy = ContractClient(self.server.port, self.pki["ca"])
        legacy.hello()
        sequences = copy.deepcopy(legacy.sequences)
        legacy.close()
        probe = ContractClient(self.server.port, self.pki["ca"], sequences=sequences)
        probe.probe()
        transition = copy.deepcopy(probe.transition)
        probe.close()
        target = ContractClient(
            self.server.port, self.pki["ca"], sequences=sequences,
            transition=transition)
        request = target.make("hello.request", {
            "pairingCredentialId": CREDENTIAL_ID,
            "controllerProof": b64token(b"\0" * 32),
            "challengeNonce": target.session_nonce,
            "supportedProtocol": {"major": 2, "baselineMinor": 0, "maxMinor": 1},
            "receiptEpoch": "2",
            "acknowledgedReceiptGeneration": "0",
            "reconcileIntents": [],
            **transition,
        }, minor=1, control=True)
        request = materialize_controller_proof(
            request, pairing_token=b64url_decode(PAIRING_TOKEN, size=32),
            credential_generation=int(transition["credentialGeneration"]))
        send_frame(target.socket, request)
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            receive_frame(target.socket)
        self.assertEqual(self.model.lan_transition_state, "PREPARED_TARGET")
        target.close()

    def test_lan21_wal_restart_not_applied_then_applying_is_conflict(self) -> None:
        target = self.upgrade21()
        payload = self.decision_payload("approve")
        operation_id = payload["decisionId"]
        intent = self.model._reconcile_intent(
            {"type": "registration.decision", "payload": payload}, operation_id)
        before_attempt = copy.deepcopy(target.sequences)
        self.model.cut_after_stage = "WITNESSED_NOT_APPLIED"
        send_frame(target.socket, target.make("registration.decision", payload, minor=1))
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            receive_frame(target.socket)
        target.close()

        persisted = self.model.export()
        self.server.close()
        restored = BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN)
        restored.restore(persisted)
        self.model = restored
        self.server = TLSSimulator(restored, self.pki["cert"], self.pki["key"]).start()
        reconcile = ContractClient(
            self.server.port, self.pki["ca"], sequences=before_attempt)
        _, _, snapshot = reconcile.hello21([intent], receipt_epoch=restored.epoch)
        self.assertEqual(snapshot["payload"]["intentReceipts"][0]["disposition"],
                         "notApplied")
        self.assertEqual(restored.registration["state"], "pending")

        before_retry = copy.deepcopy(reconcile.sequences)
        restored.cut_after_stage = "APPLYING_BEFORE_MUTATION"
        send_frame(reconcile.socket,
                   reconcile.make("registration.decision", payload, minor=1))
        with self.assertRaises((EOFError, OSError, ssl.SSLError)):
            receive_frame(reconcile.socket)
        reconcile.close()
        restored.cut_after_stage = None
        conflicted = ContractClient(
            self.server.port, self.pki["ca"], sequences=before_retry)
        _, _, snapshot = conflicted.hello21([intent], receipt_epoch=restored.epoch)
        self.assertEqual(snapshot["payload"]["intentReceipts"][0]["disposition"],
                         "conflict")
        self.assertEqual(restored.registration["state"], "pending")
        conflicted.close()

    def test_lan21_applied_receipt_is_typed_and_board_scoped(self) -> None:
        target = self.upgrade21()
        payload = self.decision_payload("approve")
        operation_id = payload["decisionId"]
        intent = self.model._reconcile_intent(
            {"type": "registration.decision", "payload": payload}, operation_id)
        send_frame(target.socket, target.make("registration.decision", payload, minor=1))
        result, _ = receive_frame(target.socket)
        self.assertEqual(result["payload"]["state"], "approved")
        sequences = copy.deepcopy(target.sequences)
        target.close()
        reconciled = ContractClient(self.server.port, self.pki["ca"], sequences=sequences)
        _, _, snapshot = reconciled.hello21([intent], receipt_epoch=self.model.epoch)
        self.assertEqual(snapshot["payload"]["intentReceipts"][0]["disposition"],
                         "applied")
        other = BoardModel(BOARD_ID, CREDENTIAL_ID, PAIRING_TOKEN)
        self.assertEqual(other.receipt_wal.export_state()["entries"], [])
        reconciled.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
