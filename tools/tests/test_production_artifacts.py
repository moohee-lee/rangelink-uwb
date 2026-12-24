from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import check_production_artifacts  # noqa: E402


ORIGINAL_AUTHORITY_LOADER = (
    check_production_artifacts._trusted_firmware_artifact_authority
)


@contextlib.contextmanager
def isolated_firmware_module_cache() -> object:
    saved = {
        name: sys.modules.pop(name)
        for name in check_production_artifacts.TRUSTED_FIRMWARE_MODULES
        if name in sys.modules
    }
    try:
        yield
    finally:
        for name in check_production_artifacts.TRUSTED_FIRMWARE_MODULES:
            sys.modules.pop(name, None)
        sys.modules.update(saved)


class ProductionLoggingPolicyTests(unittest.TestCase):
    def test_numeric_approval_binds_exact_expression_and_source(self) -> None:
        approvals = check_production_artifacts.load_numeric_log_approvals()
        path, arguments = next(item for item in approvals if "TLS IO read" in item[1])
        classify = check_production_artifacts.sensitive_log_identifiers
        approve = check_production_artifacts.approved_numeric_log_call
        self.assertTrue(approve(path, arguments, classify(arguments), approvals))
        self.assertFalse(approve("another.cpp", arguments, classify(arguments), approvals))
        for replacement in ("pairing_token", "value", "raw_transcript", "distance_mm"):
            changed = arguments.replace("static_cast<int>(received)", replacement)
            self.assertFalse(approve(path, changed, classify(changed), approvals))
        # Even a mistakenly added policy row cannot authorize a known secret.
        secret = '"%s", pairing_token'
        self.assertFalse(approve(path, secret, classify(secret), approvals | {(path, secret)}))

    def test_smartthings_package_exemption_is_not_a_vendor_bypass(self) -> None:
        path = ROOT / "android/app/src/main/java/com/astrix/rangelink/MainActivity.kt"
        allowed = 'packageManager.getLaunchIntentForPackage("com.samsung.android.oneconnect")'
        view = check_production_artifacts.product_marker_view
        forbidden = check_production_artifacts.FORBIDDEN_PRODUCTION_SOURCE_REGEXES
        self.assertFalse(any(p.search(view(path, allowed)) for p in forbidden))
        for appended in ('\nif (Build.MANUFACTURER == "Samsung") {}',
                         '\nval legacy = "Galaxy S25"',
                         '\nval wrong = "com.samsung.android.oneconnect.fake"'):
            self.assertTrue(any(p.search(view(path, allowed + appended)) for p in forbidden))
        self.assertTrue(any(p.search(view(ROOT / "another.kt", allowed)) for p in forbidden))

    def test_safe_status_log_has_no_sensitive_arguments(self) -> None:
        source = 'Serial.printf("[RL2] gate=%u\\n", runtime_gate);'
        calls = check_production_artifacts.iter_log_call_arguments(source)
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            check_production_artifacts.sensitive_log_identifiers(calls[0][1]),
            [],
        )

    def test_cpp_secret_and_precise_distance_arguments_are_rejected(self) -> None:
        source = (
            'ESP_LOGE(TAG, "auth failed %s %u", pairing_token, distance_mm);'
        )
        calls = check_production_artifacts.iter_log_call_arguments(source)
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            check_production_artifacts.sensitive_log_identifiers(calls[0][1]),
            ["distance_mm", "pairing_token"],
        )

    def test_kotlin_interpolated_pii_is_rejected(self) -> None:
        source = 'Log.w(TAG, "registration alias=$alias fingerprint=${identityFingerprint}")'
        calls = check_production_artifacts.iter_log_call_arguments(source)
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            check_production_artifacts.sensitive_log_identifiers(calls[0][1]),
            ["alias", "identityFingerprint"],
        )

    def test_semantic_identifier_variants_are_rejected(self) -> None:
        source = """
            ESP_LOGI(TAG, "%s", token);
            Log.d(TAG, "alias=$deviceAlias");
            Serial.printf("ssid=%s", wifiSsid);
            Timber.i("distance=%f", distanceMeters);
            Log.w(TAG, "fingerprint=%s", fingerprint.toHex());
        """
        calls = check_production_artifacts.iter_log_call_arguments(source)
        self.assertEqual(len(calls), 5)
        self.assertEqual(
            [
                check_production_artifacts.sensitive_log_identifiers(arguments)
                for _, arguments in calls
            ],
            [
                ["token"],
                ["deviceAlias"],
                ["wifiSsid"],
                ["distanceMeters"],
                ["fingerprint"],
            ],
        )

    def test_fake_sinks_and_literal_policy_words_are_ignored(self) -> None:
        source = r'''
            const char *fixture = "Log.w(TAG, token)";
            // ESP_LOGE(TAG, "%s", deviceAlias);
            /* Serial.printf("%s", wifiSsid); */
            Log.i(TAG, "token deviceAlias wifiSsid distanceMeters fingerprint.toHex()");
            Log.i(TAG, "safe", runtime_gate /* $deviceAlias token */);
        '''
        calls = check_production_artifacts.iter_log_call_arguments(source)
        self.assertEqual(len(calls), 2)
        self.assertEqual(
            [
                check_production_artifacts.sensitive_log_identifiers(arguments)
                for _, arguments in calls
            ],
            [[], []],
        )

    def test_cpp_preprocessor_and_decrement_do_not_hide_sinks(self) -> None:
        source = r'''
            #define LEAK(x) Serial.printf("%s", x)
            count--; Serial.printf("%s", token);
        '''
        calls = check_production_artifacts.iter_log_call_arguments(
            source, ".cpp"
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual(
            [
                check_production_artifacts.sensitive_log_identifiers(
                    arguments, ".cpp"
                )
                for _, arguments in calls
            ],
            [["x"], ["token"]],
        )

    def test_secret_credential_and_generic_wrapper_alias_are_rejected(self) -> None:
        source = r'''
            Log.e(TAG, "recovery=%s", recovery_secret);
            Serial.printf("wifi=%s", wifiCredential);
            void leak(const char *value) { Log.d(TAG, "%s", value); }
        '''
        calls = check_production_artifacts.iter_log_call_arguments(
            source, ".cpp"
        )
        self.assertEqual(len(calls), 3)
        self.assertEqual(
            [
                check_production_artifacts.sensitive_log_identifiers(
                    arguments, ".cpp"
                )
                for _, arguments in calls
            ],
            [["recovery_secret"], ["wifiCredential"], ["value"]],
        )

    def test_lua_block_comment_and_metadata_names_are_not_findings(self) -> None:
        source = r'''
            --[[ log.warn("fake " .. recovery_secret) ]]
            log.info("token count " .. tokenCount)
            log.warn("distance unavailable " .. distanceUnavailableReason)
        '''
        calls = check_production_artifacts.iter_log_call_arguments(
            source, ".lua"
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual(
            [
                check_production_artifacts.sensitive_log_identifiers(
                    arguments, ".lua"
                )
                for _, arguments in calls
            ],
            [[], []],
        )

    def test_kotlin_backtick_identifier_and_additional_sinks_are_rejected(self) -> None:
        source = r'''
            Log.e(TAG, "credential=" + `token`)
            Serial.write(wifiCredential, 32)
            System.out.println(deviceAlias)
            System.err.printf("%f", distanceMeters)
        '''
        calls = check_production_artifacts.iter_log_call_arguments(
            source, ".kt"
        )
        self.assertEqual(len(calls), 4)
        self.assertEqual(
            [
                check_production_artifacts.sensitive_log_identifiers(
                    arguments, ".kt"
                )
                for _, arguments in calls
            ],
            [
                ["token"],
                ["wifiCredential"],
                ["deviceAlias"],
                ["distanceMeters"],
            ],
        )

    def test_lua_equal_bracket_literals_and_comments_hide_fake_sinks(self) -> None:
        source = r'''
            local text = [=[ Log.e(TAG, recovery_secret) ]=]
            --[==[ Serial.write(wifiCredential, 32) ]==]
            log.info("safe literal")
        '''
        calls = check_production_artifacts.iter_log_call_arguments(
            source, ".lua"
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            check_production_artifacts.sensitive_log_identifiers(
                calls[0][1], ".lua"
            ),
            [],
        )

    def test_extended_android_kotlin_and_wrapper_sinks_are_rejected(self) -> None:
        source = r'''
            Log.wtf(TAG, token)
            Log.println(priority, TAG, deviceAlias)
            println(wifiCredential)
            logger.info(distanceMeters)
        '''
        calls = check_production_artifacts.iter_log_call_arguments(
            source, ".kt"
        )
        self.assertEqual(len(calls), 4)
        findings = [
            check_production_artifacts.sensitive_log_identifiers(
                arguments, ".kt"
            )
            for _, arguments in calls
        ]
        self.assertIn("token", findings[0])
        self.assertIn("deviceAlias", findings[1])
        self.assertIn("wifiCredential", findings[2])
        self.assertIn("distanceMeters", findings[3])

    def test_worker_stack_capacity_is_coarse_metadata_but_nested_secrets_are_not(self) -> None:
        self.assertEqual(check_production_artifacts.sensitive_log_identifiers(
            '"stack_free=%u", static_cast<unsigned>(uxTaskGetStackHighWaterMark(nullptr))', ".cpp"), [])
        self.assertIn("secret", check_production_artifacts.sensitive_log_identifiers(
            '"stack_free=%u", uxTaskGetStackHighWaterMark(secret)', ".cpp"))

    def test_cpp_raw_string_hides_fake_sink(self) -> None:
        source = r'''auto text = R"marker(foo " Log.e(TAG, token))marker";'''
        self.assertEqual(
            check_production_artifacts.iter_log_call_arguments(
                source, ".cpp"
            ),
            [],
        )

    def test_native_stream_fluent_and_flash_sinks_are_rejected(self) -> None:
        source = r'''
            std::cout << wifiCredential;
            __android_log_print(priority, TAG, "%s", token);
            LOGGER.info(deviceAlias);
            logger.atInfo().log(distanceMeters);
            Serial.printf_P(PSTR("%s"), recovery_secret);
        '''
        calls = check_production_artifacts.iter_log_call_arguments(
            source, ".cpp"
        )
        self.assertEqual(len(calls), 5)
        self.assertEqual(
            [
                check_production_artifacts.sensitive_log_identifiers(
                    arguments, ".cpp"
                )
                for _, arguments in calls
            ],
            [
                ["wifiCredential"],
                ["priority", "token"],
                ["deviceAlias"],
                ["distanceMeters"],
                ["PSTR", "recovery_secret"],
            ],
        )

    def test_literal_secret_is_rejected_and_prefixed_literal_is_safe(self) -> None:
        leaked = 'Serial.println("wifi password=' + 'hunter2")'
        calls = check_production_artifacts.iter_log_call_arguments(leaked)
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            check_production_artifacts.sensitive_log_identifiers(calls[0][1]),
            ["literal_wifi_password"],
        )
        safe = 'Serial.printf(u8"gate=%u", runtime_gate);'
        safe_calls = check_production_artifacts.iter_log_call_arguments(safe)
        self.assertEqual(len(safe_calls), 1)
        self.assertEqual(
            check_production_artifacts.sensitive_log_identifiers(
                safe_calls[0][1]
            ),
            [],
        )

    def test_kotlin_comments_do_not_manufacture_sinks(self) -> None:
        source = r'''
            // Log.e(TAG, token)
            /* logger.info(deviceAlias) */
            Log.i(TAG, "safe")
        '''
        calls = check_production_artifacts.iter_log_call_arguments(source, ".kt")
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            check_production_artifacts.sensitive_log_identifiers(
                calls[0][1], ".kt"
            ),
            [],
        )

    def test_extended_private_secret_patterns(self) -> None:
        fixtures = [
            "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN " + "DSA PRIVATE KEY-----",
            "gh" + "p_abcdefghijklmnopqrstuvwxyz123456",
            "xo" + "xb-1234567890-abcdefghijklmnopqrstuvwxyz",
            "wifi_" + 'psk="correct-horse-battery"',
        ]
        for fixture in fixtures:
            self.assertTrue(any(
                pattern.search(fixture)
                for pattern in check_production_artifacts.PRIVATE_SECRET_REGEXES
            ), fixture)

    def test_current_production_sources_are_free_of_sensitive_log_arguments(self) -> None:
        self.assertEqual(
            check_production_artifacts.check_no_sensitive_production_logging(),
            [],
        )

    def test_numeric_heap_statistics_do_not_hide_secret_arguments(self) -> None:
        safe = "heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)"
        self.assertEqual(check_production_artifacts.sensitive_log_identifiers(safe), [])
        unsafe = "heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | pairing_token[0])"
        self.assertIn("pairing_token", check_production_artifacts.sensitive_log_identifiers(unsafe))


class ProductionFirmwareArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.outputs: list[Path] = []
        self.release_specs: list[Path] = []
        self.blobs = [b"role-one", b"role-two", b"role-three"]
        schema_path = ROOT / (
            "firmware/contracts/production-role-triad-receipt-v1.schema.json"
        )
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        output_names = schema["$defs"]["outputArtifacts"]["required"]
        for index, blob in enumerate(self.blobs, start=1):
            output = self.root / f"role{index}"
            output.mkdir(mode=0o700)
            for name in output_names:
                artifact = output / name
                value = (
                    blob if name == "firmware.bin"
                    else f"role-{index}:{name}".encode("utf-8")
                )
                artifact.write_bytes(value)
                artifact.chmod(0o600)
            self.outputs.append(output)
            release_spec = self.root / f"role{index}-spec.json"
            release_spec.write_bytes(f"role-{index}-spec".encode("ascii"))
            release_spec.chmod(0o600)
            self.release_specs.append(release_spec)
        self.inputs = check_production_artifacts.ProductionArtifactInputs(
            role1_release_spec=self.release_specs[0],
            role1_output=self.outputs[0],
            role2_release_spec=self.release_specs[1],
            role2_output=self.outputs[1],
            role3_release_spec=self.release_specs[2],
            role3_output=self.outputs[2],
            triad_receipt=self.root / "triad.json",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def receipt(self) -> dict[str, object]:
        result: dict[str, object] = {}
        for index, (output, release_spec) in enumerate(
            zip(self.outputs, self.release_specs, strict=True), start=1
        ):
            artifacts: dict[str, dict[str, object]] = {}
            for path in sorted(output.iterdir()):
                value = path.read_bytes()
                artifacts[path.name] = {
                    "sha256": hashlib.sha256(value).hexdigest(),
                    "size": len(value),
                }
            result[f"role{index}"] = {
                "outputArtifacts": artifacts,
                "releaseSpecSha256": hashlib.sha256(
                    release_spec.read_bytes()
                ).hexdigest(),
            }
        return result

    def verifier(self, receipt: dict[str, object]) -> mock.Mock:
        verifier = mock.Mock()
        verifier.verify_production_role_triad.return_value = receipt
        verifier.verify_production_role_triad_receipt.return_value = receipt
        return verifier

    def authority_loader(self, verifier: object) -> object:
        @contextlib.contextmanager
        def load() -> object:
            with isolated_firmware_module_cache():
                with ORIGINAL_AUTHORITY_LOADER() as authority:
                    _real_verifier, private_directory, read_regular, limits = authority
                    yield verifier, private_directory, read_regular, limits

        return load

    def test_rederives_triad_and_requires_exact_published_receipt(self) -> None:
        receipt = self.receipt()
        verifier = self.verifier(receipt)
        with mock.patch.object(
            check_production_artifacts,
            "_trusted_firmware_artifact_authority",
            new=self.authority_loader(verifier),
        ):
            failures = check_production_artifacts._check_production_firmware_artifacts_in_process(
                self.inputs
            )
        self.assertEqual(failures, [])
        verifier.verify_production_role_triad.assert_called_once_with(
            role1_release_spec=self.inputs.role1_release_spec,
            role1_output=self.inputs.role1_output,
            role2_release_spec=self.inputs.role2_release_spec,
            role2_output=self.inputs.role2_output,
            role3_release_spec=self.inputs.role3_release_spec,
            role3_output=self.inputs.role3_output,
        )
        verifier.verify_production_role_triad_receipt.assert_called_once_with(
            self.inputs.triad_receipt,
            expected=receipt,
        )

    def test_scans_all_three_authenticated_firmware_images(self) -> None:
        marker = check_production_artifacts.FORBIDDEN_PRODUCT_TEXT_MARKERS[0]
        self.blobs[1] += marker
        (self.outputs[1] / "firmware.bin").write_bytes(self.blobs[1])
        os.chmod(self.outputs[1] / "firmware.bin", 0o600)
        receipt = self.receipt()
        with mock.patch.object(
            check_production_artifacts,
            "_trusted_firmware_artifact_authority",
            new=self.authority_loader(self.verifier(receipt)),
        ):
            failures = check_production_artifacts._check_production_firmware_artifacts_in_process(
                self.inputs
            )
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0].check, "production-artifact-isolation")
        self.assertIn("Role-2 production firmware", failures[0].detail)

    def test_binds_every_firmware_before_scanning_any_image(self) -> None:
        marker = check_production_artifacts.FORBIDDEN_PRODUCT_TEXT_MARKERS[0]
        self.blobs[1] += marker
        (self.outputs[1] / "firmware.bin").write_bytes(self.blobs[1])
        os.chmod(self.outputs[1] / "firmware.bin", 0o600)
        receipt = self.receipt()
        role3 = receipt["role3"]
        assert isinstance(role3, dict)
        artifacts = role3["outputArtifacts"]
        assert isinstance(artifacts, dict)
        binding = artifacts["firmware.bin"]
        assert isinstance(binding, dict)
        binding["sha256"] = "0" * 64
        with mock.patch.object(
            check_production_artifacts,
            "_trusted_firmware_artifact_authority",
            new=self.authority_loader(self.verifier(receipt)),
        ):
            failures = check_production_artifacts._check_production_firmware_artifacts_in_process(
                self.inputs
            )
        self.assertEqual(
            failures,
            [check_production_artifacts.Failure(
                "production-artifact-triad",
                "explicit Role-1/Role-2/Role-3 artifact set failed secure validation",
            )],
        )

    def test_rejects_reused_build_output_identity(self) -> None:
        inputs = check_production_artifacts.ProductionArtifactInputs(
            self.inputs.role1_release_spec,
            self.outputs[0],
            self.inputs.role2_release_spec,
            self.outputs[0],
            self.inputs.role3_release_spec,
            self.outputs[2],
            self.inputs.triad_receipt,
        )
        receipt = self.receipt()
        with mock.patch.object(
            check_production_artifacts,
            "_trusted_firmware_artifact_authority",
            new=self.authority_loader(self.verifier(receipt)),
        ):
            failures = check_production_artifacts._check_production_firmware_artifacts_in_process(
                inputs
            )
        self.assertEqual(failures[0].check, "production-artifact-triad")

    def test_non_firmware_mutation_after_triad_verification_is_rejected(
        self,
    ) -> None:
        receipt = self.receipt()
        verifier = self.verifier(receipt)

        def mutate_non_firmware(**_arguments: object) -> dict[str, object]:
            target = self.outputs[1] / "firmware.map"
            target.write_bytes(target.read_bytes() + b":tampered")
            target.chmod(0o600)
            return receipt

        verifier.verify_production_role_triad.side_effect = mutate_non_firmware
        with mock.patch.object(
            check_production_artifacts,
            "_trusted_firmware_artifact_authority",
            new=self.authority_loader(verifier),
        ):
            failures = check_production_artifacts._check_production_firmware_artifacts_in_process(
                self.inputs
            )
        self.assertEqual(
            failures,
            [check_production_artifacts.Failure(
                "production-artifact-triad",
                "explicit Role-1/Role-2/Role-3 artifact set failed secure validation",
            )],
        )

    def test_non_firmware_digest_mismatch_defeats_status_aba(self) -> None:
        verifier = mock.Mock()

        def swap_content(**_arguments: object) -> dict[str, object]:
            target = self.outputs[1] / "firmware.map"
            original = target.read_bytes()
            target.write_bytes(b"X" * len(original))
            target.chmod(0o600)
            return self.receipt()

        verifier.verify_production_role_triad.side_effect = swap_content
        verifier.verify_production_role_triad_receipt.side_effect = (
            lambda _path, expected: expected
        )
        with (
            mock.patch.object(
                check_production_artifacts,
                "_trusted_firmware_artifact_authority",
                new=self.authority_loader(verifier),
            ),
            # Model an ancestor ABA that restores every captured identity and
            # timestamp.  The pre-captured digest map must still reject it.
            mock.patch.object(
                check_production_artifacts,
                "_recheck_published_output",
            ),
        ):
            failures = check_production_artifacts._check_production_firmware_artifacts_in_process(
                self.inputs
            )
        self.assertEqual(failures[0].check, "production-artifact-triad")

    def test_release_spec_digest_mismatch_defeats_status_aba(self) -> None:
        verifier = mock.Mock()

        def swap_spec(**_arguments: object) -> dict[str, object]:
            target = self.release_specs[2]
            target.write_bytes(b"X" * len(target.read_bytes()))
            target.chmod(0o600)
            return self.receipt()

        verifier.verify_production_role_triad.side_effect = swap_spec
        verifier.verify_production_role_triad_receipt.side_effect = (
            lambda _path, expected: expected
        )
        with (
            mock.patch.object(
                check_production_artifacts,
                "_trusted_firmware_artifact_authority",
                new=self.authority_loader(verifier),
            ),
            mock.patch.object(
                check_production_artifacts,
                "_recheck_release_spec",
            ),
        ):
            failures = check_production_artifacts._check_production_firmware_artifacts_in_process(
                self.inputs
            )
        self.assertEqual(failures[0].check, "production-artifact-triad")

    def test_external_verifier_failure_does_not_disclose_path(self) -> None:
        external = "/private/tmp/customer-secret/build-output"
        verifier = mock.Mock()
        verifier.verify_production_role_triad.side_effect = RuntimeError(
            f"unsafe artifact at {external}"
        )
        with mock.patch.object(
            check_production_artifacts,
            "_trusted_firmware_artifact_authority",
            new=self.authority_loader(verifier),
        ):
            failures = check_production_artifacts._check_production_firmware_artifacts_in_process(
                self.inputs
            )
        self.assertEqual(failures[0].check, "production-artifact-triad")
        self.assertNotIn(external, failures[0].detail)

    def test_missing_external_artifact_path_is_sanitized(self) -> None:
        external = Path("/private/tmp/customer-secret/missing.bin")
        failures = check_production_artifacts.check_artifact(
            external, "external artifact"
        )
        self.assertEqual(failures[0].detail, "missing external artifact")
        self.assertNotIn(str(external), failures[0].detail)


class ProductionVerifierImportAuthorityTests(unittest.TestCase):
    def test_programmatic_gate_isolates_preloaded_verifier_graph(self) -> None:
        poisoned: dict[str, object] = {}
        for name in check_production_artifacts.TRUSTED_FIRMWARE_MODULES:
            fake = types.ModuleType(name)
            fake.__file__ = str(
                check_production_artifacts.FIRMWARE_SCRIPTS / f"{name}.py"
            )
            poisoned[name] = fake
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=check_production_artifacts._worker_result([]),
            stderr=b"",
        )
        inputs = check_production_artifacts.ProductionArtifactInputs(
            *(Path(f"/authority/input-{index}") for index in range(7))
        )
        with (
            mock.patch.dict(sys.modules, poisoned),
            mock.patch.object(
                check_production_artifacts.subprocess,
                "run",
                return_value=completed,
            ) as run,
        ):
            self.assertEqual(
                check_production_artifacts.check_production_firmware_artifacts(
                    inputs
                ),
                [],
            )
        command = run.call_args.args[0]
        self.assertEqual(command[1:3], ["-I", "-B"])
        self.assertIn("--artifact-worker", command)

    def test_rejects_each_preloaded_module_even_with_spoofed_origin(self) -> None:
        for name in check_production_artifacts.TRUSTED_FIRMWARE_MODULES:
            with self.subTest(name=name):
                fake = types.ModuleType(name)
                fake.__file__ = str(
                    check_production_artifacts.FIRMWARE_SCRIPTS / f"{name}.py"
                )
                with isolated_firmware_module_cache():
                    with mock.patch.dict(sys.modules, {name: fake}):
                        with self.assertRaises(
                            check_production_artifacts.ProductionArtifactValidationError
                        ):
                            with ORIGINAL_AUTHORITY_LOADER():
                                self.fail(
                                    "preloaded module authority was accepted"
                                )

    def test_hostile_pythonpath_cannot_override_repository_modules(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fake_root = Path(temporary).resolve()
            for name in check_production_artifacts.TRUSTED_FIRMWARE_MODULES:
                (fake_root / f"{name}.py").write_text(
                    "raise RuntimeError('hostile PYTHONPATH module loaded')\n",
                    encoding="utf-8",
                )
            environment = dict(os.environ)
            environment["PYTHONPATH"] = os.pathsep.join((
                str(fake_root), str(ROOT / "tools"),
            ))
            script = (
                "from pathlib import Path\n"
                "import sys\n"
                "import check_production_artifacts as c\n"
                "with c._trusted_firmware_artifact_authority():\n"
                " trusted = all(Path(sys.modules[name].__file__).resolve().parent == "
                "c.FIRMWARE_SCRIPTS for name in c.TRUSTED_FIRMWARE_MODULES)\n"
                "print('trusted' if trusted else 'untrusted')\n"
            )
            result = subprocess.run(
                [sys.executable, "-c", script],
                cwd=fake_root,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "trusted")

    def test_repeated_authority_calls_leave_no_local_module_cache(self) -> None:
        original_path = list(sys.path)
        for _ in range(2):
            with isolated_firmware_module_cache():
                with ORIGINAL_AUTHORITY_LOADER():
                    self.assertTrue(all(
                        name in sys.modules
                        for name in check_production_artifacts.TRUSTED_FIRMWARE_MODULES
                    ))
                self.assertTrue(all(
                    name not in sys.modules
                    for name in check_production_artifacts.TRUSTED_FIRMWARE_MODULES
                ))
            self.assertEqual(sys.path, original_path)

    def test_authority_cleanup_runs_when_consumer_raises(self) -> None:
        original_path = list(sys.path)
        with isolated_firmware_module_cache():
            with self.assertRaisesRegex(RuntimeError, "injected consumer failure"):
                with ORIGINAL_AUTHORITY_LOADER():
                    raise RuntimeError("injected consumer failure")
            self.assertTrue(all(
                name not in sys.modules
                for name in check_production_artifacts.TRUSTED_FIRMWARE_MODULES
            ))
        self.assertEqual(sys.path, original_path)


class ProductionArtifactCliTests(unittest.TestCase):
    def test_require_artifacts_rejects_implicit_stale_output(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(
            SystemExit
        ) as raised:
            check_production_artifacts.main(["--require-artifacts"])
        self.assertEqual(raised.exception.code, 2)

    def test_require_artifacts_rejects_empty_authority_path(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(
            SystemExit
        ) as raised:
            check_production_artifacts.main([
                "--require-artifacts", "--role1-release-spec", "",
            ])
        self.assertEqual(raised.exception.code, 2)

    def test_source_only_mode_does_not_load_artifact_inputs(self) -> None:
        empty = mock.Mock(return_value=[])
        with (
            mock.patch.object(
                check_production_artifacts,
                "check_no_committed_private_secrets", empty,
            ),
            mock.patch.object(
                check_production_artifacts,
                "check_no_sensitive_production_logging", empty,
            ),
            mock.patch.object(
                check_production_artifacts,
                "check_production_source_markers", empty,
            ),
            mock.patch.object(
                check_production_artifacts,
                "check_edge_template_state", empty,
            ),
            mock.patch.object(
                check_production_artifacts, "check_required_artifacts"
            ) as artifact_check,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            result = check_production_artifacts.main([])
        self.assertEqual(result, 0)
        artifact_check.assert_not_called()

    def test_artifact_mode_routes_all_seven_explicit_inputs(self) -> None:
        argv = ["--require-artifacts"]
        for role in (1, 2, 3):
            argv.extend([
                f"--role{role}-release-spec", f"/spec/role{role}.json",
                f"--role{role}-output", f"/output/role{role}",
            ])
        argv.extend(["--triad-receipt", "/receipt/triad.json"])
        with (
            mock.patch.object(
                check_production_artifacts,
                "check_no_committed_private_secrets", return_value=[],
            ),
            mock.patch.object(
                check_production_artifacts,
                "check_no_sensitive_production_logging", return_value=[],
            ),
            mock.patch.object(
                check_production_artifacts,
                "check_production_source_markers", return_value=[],
            ),
            mock.patch.object(
                check_production_artifacts,
                "check_edge_template_state", return_value=[],
            ),
            mock.patch.object(
                check_production_artifacts,
                "check_required_artifacts", return_value=[],
            ) as artifact_check,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            result = check_production_artifacts.main(argv)
        self.assertEqual(result, 0)
        supplied = artifact_check.call_args.args[0]
        self.assertEqual(supplied.role1_output, Path("/output/role1"))
        self.assertEqual(supplied.role2_output, Path("/output/role2"))
        self.assertEqual(supplied.role3_output, Path("/output/role3"))
        self.assertEqual(supplied.triad_receipt, Path("/receipt/triad.json"))


if __name__ == "__main__":
    unittest.main()
