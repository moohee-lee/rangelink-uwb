from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stdout
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import check_mvp_contract  # noqa: E402
import fira_vectors  # noqa: E402
import protocol_codegen  # noqa: E402


class ProtocolRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = protocol_codegen.load_registry()

    def test_platform_pin_is_effective_configuration_not_comment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "android/gradle/wrapper").mkdir(parents=True)
            (root / "android/gradle/wrapper/gradle-wrapper.properties").write_text("gradle-9.7.1-bin.zip")
            (root / "tools").mkdir()
            (root / "tools/requirements.txt").write_text("cryptography==50.0.1\n")
            (root / "firmware").mkdir()
            ini = root / "firmware/platformio.ini"
            valid = "[env]\nplatform=espressif32@7.1.0\n[env:rangelink_diagnostic]\n[env:makerfabs_dw3000]\nextends=env:rangelink_diagnostic\n"
            with mock.patch.object(check_mvp_contract, "ROOT", root):
                ini.write_text(valid)
                check_mvp_contract.check_toolchain_pins(check_mvp_contract.Verifier())
                for invalid in (valid.replace("platform=espressif32@7.1.0", "platform=espressif32@6.9.0\n; espressif32@7.1.0"),
                                valid + "platform=espressif32@6.9.0\n"):
                    ini.write_text(invalid)
                    with self.assertRaisesRegex(check_mvp_contract.ContractError, "PlatformIO pin drifted"):
                        check_mvp_contract.check_toolchain_pins(check_mvp_contract.Verifier())
                ini.write_text(valid.replace("extends=env:rangelink_diagnostic", "extends=env:rangelink_production"))
                with self.assertRaisesRegex(check_mvp_contract.ContractError, "alias must extend"):
                    check_mvp_contract.check_toolchain_pins(check_mvp_contract.Verifier())

    def test_button_pairing_schema_cannot_accept_a_shared_code(self) -> None:
        changed = copy.deepcopy(self.registry)
        lan = changed["v2"]["lan"]
        lan["payload_schemas"]["pairing.button.request"]["claimCode"] = {
            "type": "base64url_no_padding", "decoded_size_bytes": 16, "secret": True}
        lan["payload_required_fields"]["pairing.button.request"].append("claimCode")
        with self.assertRaisesRegex(ValueError, "button pairing"):
            protocol_codegen.validate_registry(changed)

    def test_batch_extension_preserves_authorization_and_fixed_bounds(self) -> None:
        mutations = (
            lambda lan: lan["payload_object_schemas"]["rangingSample"].pop("authenticated"),
            lambda lan: lan["payload_object_schemas"]["rangingSample"]["qualityValid"].update(const=False),
            lambda lan: lan["payload_schemas"]["ranging.batch"]["samples"].update(min_items=0),
            lambda lan: lan["telemetry_batch_extension"].update(maximum_records=9),
            lambda lan: lan["telemetry_batch_extension"].update(flush_interval_ms=120),
            lambda lan: lan["telemetry_batch_extension"].update(retirement_request_magic="RLT1"),
            lambda lan: lan["telemetry_batch_extension"].update(retirement_reply_magic="RLU1"),
            lambda lan: lan["telemetry_batch_extension"].update(result_confirmation_request_magic="RLT2"),
            lambda lan: lan["telemetry_batch_extension"].update(receipt_ack_request_bytes=65),
            lambda lan: lan["telemetry_batch_extension"].update(receipt_ack_reply_magic="RLU3"),
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(mutation=index):
                changed = copy.deepcopy(self.registry)
                mutate(changed["v2"]["lan"])
                with self.assertRaises(ValueError):
                    protocol_codegen.validate_registry(changed)

    def test_generated_constants_are_current_and_expose_schema_keys(self) -> None:
        self.assertEqual(protocol_codegen.sync_generated(self.registry, check_only=True), [])
        generated = protocol_codegen.generated_files(self.registry)
        kotlin = next(value for path, value in generated.items() if path.suffix == ".kt")
        cpp = next(value for path, value in generated.items() if path.suffix == ".hpp")
        lua = generated[protocol_codegen.GENERATED_ROOT / "lua/protocol_contract.lua"]
        edge_lua = generated[
            protocol_codegen.GENERATED_ROOT / "lua/edge_protocol_contract.lua"
        ]
        self.assertIn("object BodyKey", kotlin)
        self.assertIn("const val OFFER_HASH: Int = 18", kotlin)
        self.assertIn("ANDROIDX_UWB_1_0_PROVISIONED_STS_KEY_BYTES: Int = 16", kotlin)
        self.assertIn("MAX_REGISTRATIONS_PER_SNAPSHOT: Int = 8", kotlin)
        self.assertIn("PAIRING_TOKEN_BYTES: Int = 32", kotlin)
        self.assertIn("BASELINE_MINOR: Int = 0", kotlin)
        self.assertIn("CURRENT_MINOR: Int = 1", kotlin)
        self.assertIn("MAX_RECONCILE_INTENTS: Int = 8", kotlin)
        self.assertIn("MAX_ACTIVE_UPGRADE_TRANSITIONS_PER_CREDENTIAL: Int = 1", kotlin)
        self.assertIn(
            "MAINTENANCE_MAXIMUM_AUTHENTICATED_FORWARD_GAP: Long = 32L", kotlin
        )
        self.assertIn("JSON_MAX_DEPTH: Int = 8", kotlin)
        self.assertIn("MAX_CANONICAL_HELLO_REQUEST_MINOR_0_BYTES: Int = 857", kotlin)
        self.assertIn(
            "MAX_CANONICAL_CONTROL_HELLO_RESULT_MINOR_0_BYTES: Int = 1044", kotlin
        )
        self.assertIn('UPGRADE_TRANSITION_HASH_DOMAIN: String = "RangeLink-v2/', kotlin)
        self.assertIn(
            'MIGRATION_OPEN_AUTH_HASH_DOMAIN: String = "RangeLink-v2/', kotlin
        )
        self.assertIn("MAX_CANONICAL_AUTHENTICATED_MIGRATION_CUTOVER_BYTES: Int = 1063", kotlin)
        self.assertIn("CONTROL_SEQUENCE: Long = 0L", kotlin)
        self.assertIn("PROBE_IN_FLIGHT", kotlin)
        self.assertIn("WITNESSED_NOT_APPLIED", kotlin)
        self.assertIn("RangeLink-v2/lan-registration-decision-payload", kotlin)
        self.assertIn("namespace body_key", cpp)
        self.assertIn("kAndroidxUwb10ProvisionedStsKeyBytes = 16", cpp)
        self.assertIn("kLanMaxRegistrationsPerSnapshot = 8", cpp)
        self.assertIn("kLanCurrentMinor = 1", cpp)
        self.assertIn("kLanMaxReceiptWalEntries = 8", cpp)
        self.assertIn("kLanMaxActiveUpgradeTransitionsPerCredential = 1", cpp)
        self.assertIn("kLanMaintenanceMaximumAuthenticatedForwardGap = 32", cpp)
        self.assertIn("kLanReceiptDispositionNotApplied", cpp)
        self.assertIn("kLanThresholdOperationHashDomain", cpp)
        self.assertIn("kLanJsonMaxStringBytes = 4096", cpp)
        self.assertIn("kLanMaxCanonicalControlHelloResultMinor0Bytes = 1044", cpp)
        self.assertIn("kLanUpgradeTransitionHashDomain", cpp)
        self.assertIn("kLanMigrationResumeAuthenticationHashDomain", cpp)
        self.assertIn("kLanMigrationOpenAuthenticationHashDomain", cpp)
        self.assertIn("kLanMigrationCutoverAuthenticationHashDomain", cpp)
        self.assertIn("kLanMaxCanonicalAuthenticatedMigrationOpenBytes = 1049", cpp)
        self.assertIn("kLanControlSequence = 0", cpp)
        self.assertIn("kLanTransitionPreparedTarget", cpp)
        self.assertIn("body_key = {", lua)
        self.assertIn("required_envelope_fields = {", lua)
        self.assertIn("max_registrations_per_snapshot = 8", lua)
        self.assertIn("current_minor = 1", lua)
        self.assertIn("max_reconcile_intents = 8", lua)
        self.assertIn("max_active_upgrade_transitions_per_credential = 1", lua)
        self.assertIn("maintenance_maximum_authenticated_forward_gap = 32", lua)
        self.assertIn("receipt_wal_stage = {", lua)
        self.assertIn("negotiation_transition_state = {", lua)
        self.assertIn("max_snapshot_json_nodes_minor_0 = 132", lua)
        self.assertIn("max_canonical_control_hello_result_minor_0_bytes = 1044", lua)
        self.assertIn('upgrade_transition = "RangeLink-v2/', lua)
        self.assertIn('migration_cutover_auth = "RangeLink-v2/', lua)
        self.assertIn("control_sequence = 0", lua)
        self.assertIn("operation_hash_domain = {", lua)
        self.assertIn('["end"] = 0x02', lua)
        self.assertIn("registry_sha256", edge_lua)
        self.assertIn("production_inbound_request_bytes = 4096", edge_lua)
        self.assertIn('upgrade_transition = "RangeLink-v2/', edge_lua)
        self.assertIn("tls_identity_rotation_old_identity_grace_ms", edge_lua)
        self.assertNotIn("body_key = {", edge_lua)
        self.assertNotIn("legacy_v1", edge_lua)

    def test_every_message_has_a_deterministic_cbor_schema(self) -> None:
        ble = self.registry["v2"]["ble"]
        self.assertEqual(set(ble["messages"]), set(ble["body_schemas"]))
        self.assertEqual(ble["body_encoding_rules"]["encoding"], "deterministic_cbor_rfc8949")
        for message_name, schema in ble["body_schemas"].items():
            with self.subTest(message=message_name):
                fields = schema["fields"]
                self.assertEqual([field["key"] for field in fields], list(range(len(fields))))
                self.assertTrue(all(type(field["required"]) is bool for field in fields))
        optional_fields = {
            (message_name, field["name"])
            for message_name, schema in ble["body_schemas"].items()
            for field in schema["fields"]
            if not field["required"]
        }
        self.assertEqual(optional_fields, {("server_hello", "certificate_chain_der")})

    def test_production_session_schema_is_semantic_and_androidx_key_is_16_bytes(self) -> None:
        ble = self.registry["v2"]["ble"]
        offer = {field["name"]: field for field in ble["body_schemas"]["session_offer"]["fields"]}
        self.assertEqual(offer["phone_address"]["allowed_sizes_bytes"], [2, 8])
        self.assertEqual(offer["board_address"]["allowed_sizes_bytes"], [2, 8])
        self.assertEqual(
            offer["fira_profile"]["const"],
            "production_provisioned_sts_deferred_ds_twr_6slot_v1",
        )
        self.assertEqual(
            offer["fira_configuration"]["const"],
            "unicast_deferred_ds_twr_provisioned_sts",
        )
        self.assertEqual(offer["androidx_config_id"]["const"], 4)
        self.assertEqual(offer["provisioned_sts_session_key"]["size_bytes"], 16)
        self.assertEqual(
            self.registry["v2"]["limits"]["androidx_uwb_1_0_provisioned_sts_key_lengths_bytes"],
            [16],
        )

    def test_lan_envelope_and_payload_requirements_cover_all_message_types(self) -> None:
        lan = self.registry["v2"]["lan"]
        envelope = lan["envelope"]
        self.assertEqual(
            lan["transport"],
            "server_authenticated_tls_1_2_raw_length_prefixed_json_plus_exact_wire_controller_proof",
        )
        self.assertEqual(
            lan["framing"],
            {
                "encoding": "utf8_json",
                "length_prefix_bytes": 4,
                "length_prefix_endian": "big",
                "http_used": False,
            },
        )
        self.assertFalse(lan["client_certificate_required"])
        self.assertEqual(
            lan["application_authentication"]["edge_driver_client_private_key_assets"],
            "forbidden",
        )
        self.assertEqual(lan["application_authentication"]["pairing_token_bytes"], 32)
        self.assertEqual(set(envelope["required_fields"]), set(envelope["fields"]))
        self.assertEqual(set(lan["message_types"]), set(lan["payload_required_fields"]))
        self.assertEqual(set(lan["message_types"]), set(lan["payload_schemas"]))
        self.assertEqual(self.registry["v2"]["version"], {"major": 2, "minor": 0})
        self.assertEqual(
            lan["version"], {"major": 2, "baselineMinor": 0, "currentMinor": 1}
        )
        self.assertEqual(envelope["fields"]["protocol"]["required_members"], {"major": 2})
        self.assertEqual(envelope["fields"]["protocol"]["allowed_minor_values"], [0, 1])
        for name in ("boardId", "pairingCredentialId", "sessionNonce"):
            self.assertEqual(envelope["fields"][name]["decoded_size_bytes"], 16)
        self.assertIn("controllerProof", lan["payload_required_fields"]["hello.request"])
        self.assertNotIn("pairingToken", lan["payload_required_fields"]["hello.request"])
        self.assertEqual(
            lan["payload_schemas"]["pairing.claim.result"]["pairingToken"]["decoded_size_bytes"],
            32,
        )
        self.assertIn("pairingAuthenticated", lan["payload_required_fields"]["hello.result"])
        self.assertEqual(lan["limits"]["max_registrations_per_snapshot"], 8)
        self.assertNotIn("recordId", lan["payload_required_fields"]["snapshot"])
        self.assertNotIn("recordId", lan["payload_schemas"]["snapshot"])
        self.assertIn(
            "sole identity of a snapshot",
            lan["payload_identity_semantics"]["envelope.messageId"],
        )
        self.assertEqual(lan["payload_required_fields"]["ack"], ["ackedMessageId"])
        self.assertNotIn("resultGeneration", lan["payload_schemas"]["ack"])
        self.assertEqual(
            lan["payload_object_schemas"]["registrationRecord"]["aliasValidated"],
            {"type": "boolean", "const": True},
        )
        self.assertEqual(
            lan["payload_schemas"]["registration.pending"]["aliasValidated"],
            {"type": "boolean", "const": True},
        )
        self.assertIn("immediately followed", lan["post_hello_snapshot_policy"]["requirement"])
        self.assertIn("canonical entire envelope", lan["replay_policy"])
        self.assertIn("exact next sequence", lan["replay_policy"])
        self.assertEqual(
            lan["receipt_reconciliation"]["wal_stages"],
            ["WITNESSED_NOT_APPLIED", "APPLYING", "APPLIED"],
        )
        self.assertEqual(
            lan["receipt_reconciliation"]["dispositions"],
            ["applied", "notApplied", "conflict"],
        )
        self.assertEqual(
            lan["receipt_reconciliation"]["receipt_eligible_intent_phases"],
            ["ATTEMPT_UNCERTAIN"],
        )
        self.assertIn(
            "PENDING has no wire attempt",
            lan["version_negotiation"]["control_transaction"]["unresolved_intents"],
        )
        self.assertEqual(
            set(lan["bootstrap_payload_extensions"]["hello.result"]),
            {
                "selectedProtocol", "receiptEpoch", "transitionId", "transitionHash",
                "controllerEpoch", "controllerGeneration", "transitionState",
            },
        )
        self.assertEqual(len(lan["version_negotiation"]["connection_sequence"]), 4)
        self.assertIn(
            "outside both application replay floors",
            lan["version_negotiation"]["control_transaction"]["identity"],
        )
        self.assertEqual(
            set(lan["minor_payload_extensions"]["1"]["hello.result"]),
            {"selectedProtocol", "receiptEpoch"},
        )
        self.assertIn(
            "authenticated board epoch",
            lan["receipt_reconciliation"]["epoch_ownership"],
        )
        self.assertEqual(lan["limits"]["json_max_nodes_by_minor"], {"0": 256, "1": 320})
        self.assertEqual(lan["limits"]["max_registration_subjects_per_snapshot"], 8)
        self.assertEqual(lan["limits"]["max_reconcile_intents"], 8)
        self.assertEqual(lan["limits"]["production_inbound_request_bytes"], 4096)
        self.assertEqual(lan["limits"]["production_outbound_minimum_frame_bytes"], 8192)
        self.assertEqual(
            lan["protocol_planes"]["maintenance_migration"]["envelope_minor"], 0
        )
        self.assertTrue(
            set(lan["protocol_planes"]["maintenance_migration"]["message_types"]).isdisjoint(
                lan["message_types"]
            )
        )
        maintenance = lan["protocol_planes"]["maintenance_migration"]
        self.assertEqual(
            lan["limits"]["maintenance_maximum_authenticated_forward_gap"], 32
        )
        self.assertEqual(
            maintenance["replay_policy"]["maximum_authenticated_forward_gap"], 32
        )
        first_records = maintenance["self_authenticated_first_records"]
        self.assertEqual(
            first_records["message_types"],
            ["migration.resume", "migration.open", "migration.cutover"],
        )
        common = {
            "pairingCredentialId", "controllerProof", "challengeNonce",
            "supportedProtocol", "credentialGeneration", "campaignOperationId",
            "attemptOperationId",
        }
        for name in first_records["message_types"]:
            self.assertTrue(
                common.issubset(first_records["required_payload_fields"][name])
            )
            self.assertEqual(
                first_records["payload_schemas"][name]["controllerProof"],
                {
                    "type": "base64url_no_padding",
                    "decoded_size_bytes": 32,
                    "secret": True,
                    "exact_wire_capture": True,
                },
            )
        self.assertIn(
            "attemptOperationId exactly equals envelope messageId",
            first_records["identity_constraints"],
        )
        self.assertIn(
            "application replay cache", maintenance["separation"]
        )
        self.assertEqual(
            lan["limits"][
                "maximum_canonical_self_authenticated_maintenance_request_bytes"
            ],
            {
                "migration.resume": 1051,
                "migration.open": 1049,
                "migration.cutover": 1063,
            },
        )

    def test_lan_minor_axis_cannot_change_ble_or_maintenance_version(self) -> None:
        global_mutation = copy.deepcopy(self.registry)
        global_mutation["v2"]["version"]["minor"] = 1
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "production wire version"):
            protocol_codegen.validate_registry(global_mutation)

        lan_mutation = copy.deepcopy(self.registry)
        lan_mutation["v2"]["lan"]["version"]["currentMinor"] = 2
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "LAN-only wire version"):
            protocol_codegen.validate_registry(lan_mutation)

        boolean_axis = copy.deepcopy(self.registry)
        boolean_axis["v2"]["lan"]["version"]["baselineMinor"] = False
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "LAN-only wire version"):
            protocol_codegen.validate_registry(boolean_axis)

        boolean_allowed = copy.deepcopy(self.registry)
        boolean_allowed["v2"]["lan"]["envelope"]["fields"]["protocol"][
            "allowed_minor_values"
        ] = [False, True]
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "selected LAN-only"):
            protocol_codegen.validate_registry(boolean_allowed)

        maintenance_mutation = copy.deepcopy(self.registry)
        maintenance_mutation["v2"]["lan"]["protocol_planes"]["maintenance_migration"][
            "envelope_minor"
        ] = 1
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "maintenance/migration"):
            protocol_codegen.validate_registry(maintenance_mutation)

    def test_lan_receipt_and_typed_hash_contract_mutations_fail_closed(self) -> None:
        disposition_mutation = copy.deepcopy(self.registry)
        disposition_mutation["v2"]["lan"]["receipt_reconciliation"]["dispositions"].append(
            "unknown"
        )
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "receipt/WAL"):
            protocol_codegen.validate_registry(disposition_mutation)

        domain_mutation = copy.deepcopy(self.registry)
        domain_mutation["v2"]["lan"]["operation_hashes"]["decision"]["domain_ascii"] += "-x"
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "operation-hash"):
            protocol_codegen.validate_registry(domain_mutation)

        layout_mutation = copy.deepcopy(self.registry)
        layout_mutation["v2"]["lan"]["operation_hashes"]["threshold"]["preimage"][-2:] = list(
            reversed(
                layout_mutation["v2"]["lan"]["operation_hashes"]["threshold"]["preimage"][-2:]
            )
        )
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "operation-hash"):
            protocol_codegen.validate_registry(layout_mutation)

        budget_mutation = copy.deepcopy(self.registry)
        budget_mutation["v2"]["lan"]["limits"]["json_max_nodes_by_minor"]["0"] = 320
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "tree limits"):
            protocol_codegen.validate_registry(budget_mutation)

        for invalid_minor in (0, 2, True):
            selected_mutation = copy.deepcopy(self.registry)
            selected_mutation["v2"]["lan"]["minor_payload_extensions"]["1"][
                "hello.result"
            ]["selectedProtocol"]["const"]["minor"] = invalid_minor
            with self.subTest(selected_minor=invalid_minor):
                with self.assertRaisesRegex(protocol_codegen.RegistryError, "exactly 2.1"):
                    protocol_codegen.validate_registry(selected_mutation)

    def test_lan_maintenance_auth_contract_mutations_fail_closed(self) -> None:
        missing_generation = copy.deepcopy(self.registry)
        records = missing_generation["v2"]["lan"]["protocol_planes"][
            "maintenance_migration"
        ]["self_authenticated_first_records"]
        records["required_payload_fields"]["migration.open"].remove(
            "credentialGeneration"
        )
        del records["payload_schemas"]["migration.open"]["credentialGeneration"]
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "maintenance/migration"):
            protocol_codegen.validate_registry(missing_generation)

        reordered_hash = copy.deepcopy(self.registry)
        preimage = reordered_hash["v2"]["lan"]["protocol_planes"][
            "maintenance_migration"
        ]["authenticated_request_hashes"]["common_preimage"]
        preimage[-2:] = reversed(preimage[-2:])
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "maintenance/migration"):
            protocol_codegen.validate_registry(reordered_hash)

        application_overlap = copy.deepcopy(self.registry)
        application_overlap["v2"]["lan"]["message_types"].append("migration.open")
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "maintenance/migration"):
            protocol_codegen.validate_registry(application_overlap)

        forward_gap_mismatch = copy.deepcopy(self.registry)
        forward_gap_mismatch["v2"]["lan"]["limits"][
            "maintenance_maximum_authenticated_forward_gap"
        ] = 31
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "maintenance/migration"):
            protocol_codegen.validate_registry(forward_gap_mismatch)

    def test_ble_registration_operation_id_is_distinct_from_transport_request_id(self) -> None:
        ble = self.registry["v2"]["ble"]
        for message_name, key in (
            ("register_request", 9),
            ("registration_status", 9),
            ("status_query", 2),
        ):
            fields = {
                field["name"]: field
                for field in ble["body_schemas"][message_name]["fields"]
            }
            self.assertEqual(fields["registration_operation_id"]["key"], key)
            self.assertEqual(fields["registration_operation_id"]["size_bytes"], 16)
        registration = self.registry["v2"]["registration"]
        self.assertIn("fresh header request_id", registration["operation_idempotency"])
        self.assertIn("fresh header request_id", registration["status_query_semantics"])

    def test_duplicate_v1_v2_uuid_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.registry)
        mutated["v2"]["ble"]["uuids"]["service"] = mutated["v1"]["ble"]["uuids"]["service"]
        with self.assertRaises(protocol_codegen.RegistryError):
            protocol_codegen.validate_registry(mutated)

    def test_non_16_byte_androidx_session_offer_key_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.registry)
        fields = mutated["v2"]["ble"]["body_schemas"]["session_offer"]["fields"]
        next(field for field in fields if field["name"] == "provisioned_sts_session_key")[
            "size_bytes"
        ] = 32
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "exactly 16 bytes"):
            protocol_codegen.validate_registry(mutated)

    def test_missing_lan_envelope_field_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.registry)
        del mutated["v2"]["lan"]["envelope"]["fields"]["payload"]
        with self.assertRaises(protocol_codegen.RegistryError):
            protocol_codegen.validate_registry(mutated)

    def test_synthetic_snapshot_record_id_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.registry)
        mutated["v2"]["lan"]["payload_required_fields"]["snapshot"].insert(0, "recordId")
        snapshot = mutated["v2"]["lan"]["payload_schemas"]["snapshot"]
        mutated["v2"]["lan"]["payload_schemas"]["snapshot"] = {
            "recordId": {"type": "uuid_lowercase"},
            **snapshot,
        }
        with self.assertRaisesRegex(protocol_codegen.RegistryError, "snapshot identity"):
            protocol_codegen.validate_registry(mutated)

    def test_mtls_or_driver_client_private_key_contract_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.registry)
        mutated["v2"]["lan"]["transport"] = "mutual_tls"
        mutated["v2"]["lan"]["client_certificate_required"] = True
        mutated["v2"]["lan"]["application_authentication"][
            "edge_driver_client_private_key_assets"
        ] = "bundled"
        with self.assertRaises(protocol_codegen.RegistryError):
            protocol_codegen.validate_registry(mutated)

    def test_legacy_v1_interop_fixture_bytes_are_frozen(self) -> None:
        fixture_path = ROOT / self.registry["fixtures"]["legacy_v1_ble"]["path"]
        legacy = json.loads(fixture_path.read_text(encoding="utf-8"))
        fixture = next(
            item
            for item in legacy["session_packets"]
            if item["name"] == "legacy_ch9_p11_interop_fixture"
        )
        encoded = check_mvp_contract.encode_v1_session(
            legacy["protocol_version"],
            fixture,
            bytes.fromhex(legacy["static_sts_key_info_hex"]),
        )
        self.assertEqual(encoded.hex().upper(), fixture["packet_hex"])
        self.assertEqual(len(encoded), 21)

    def test_qorvo_provisioned_vector_and_tamper_checks(self) -> None:
        with redirect_stdout(io.StringIO()):
            check_count = fira_vectors.verify_vectors(fira_vectors.load_vectors())
        self.assertEqual(check_count, 118)


if __name__ == "__main__":
    unittest.main()
