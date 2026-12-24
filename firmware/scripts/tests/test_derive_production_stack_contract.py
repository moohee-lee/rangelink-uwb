#!/usr/bin/env python3

from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest import mock

REPOSITORY = Path(__file__).resolve().parents[3]
if str(REPOSITORY) not in sys.path:
    sys.path.insert(0, str(REPOSITORY))

from firmware.scripts import capture_production_stack_evidence as capture
from firmware.scripts import check_production_stack_budget as stack
from firmware.scripts import derive_production_stack_contract as derive
from firmware.scripts.tests import test_check_production_stack_budget as fixture_module


class ProductionStackContractDerivationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixture_module.ProductionStackBudgetTest(
            methodName="test_exact_direct_and_virtual_longest_paths_pass"
        )
        self.fixture.setUp()

    def tearDown(self) -> None:
        self.fixture.tearDown()

    def _derive(self) -> dict[str, object]:
        fixture = self.fixture
        with (
            mock.patch.object(
                capture,
                "role_project_owned_translation_unit_allowlist",
                return_value=fixture.SOURCE_AUTHORITY,
            ),
            mock.patch.object(
                stack,
                "role_project_owned_translation_unit_allowlist",
                return_value=fixture.SOURCE_AUTHORITY,
            ),
            mock.patch.object(
                stack.stack_capture,
                "role_project_owned_translation_unit_allowlist",
                return_value=fixture.SOURCE_AUTHORITY,
            ),
            mock.patch.object(
                derive.stack,
                "role_project_owned_translation_unit_allowlist",
                return_value=fixture.SOURCE_AUTHORITY,
            ),
            mock.patch.object(
                derive.stack.stack_capture,
                "role_project_owned_translation_unit_allowlist",
                return_value=fixture.SOURCE_AUTHORITY,
            ),
            mock.patch.object(derive.stack, "_validate_startup_authority"),
        ):
            return derive.derive(
                fixture.evidence,
                fixture.contract,
                project_root=fixture.project,
                execution_trace=fixture.trace,
                source_manifest=fixture.source_manifest,
                toolchain_manifest=fixture.toolchain_manifest,
                build_context=fixture.build_context,
                release_spec=fixture.release_spec,
                generated_sdkconfig=fixture.generated_sdkconfig,
            )

    def test_complete_contract_is_reported_but_never_authorizes_release(self) -> None:
        report = self._derive()

        self.assertTrue(report["completeAgainstCurrentContract"])
        self.assertFalse(report["authoritativeReleasePermit"])
        self.assertEqual(report["unresolvedExternalLeaves"], [])
        self.assertEqual(report["unresolvedIndirectCallsites"], [])
        self.assertEqual(report["indirectCallsites"][0]["resolvedTargets"], [
            "bool project::VirtualTarget::poll()"
        ])

    def test_empty_policy_reports_caller_scoped_unresolved_edges(self) -> None:
        self.fixture._write_contract(
            externalLeafPatterns=[],
            indirectTargets=[],
            unreachableLargeFramePatterns=[],
        )

        report = self._derive()

        self.assertFalse(report["completeAgainstCurrentContract"])
        external = report["unresolvedExternalLeaves"]
        self.assertEqual(len(external), 1)
        self.assertIn("memcpy", external[0]["name"])
        self.assertEqual(external[0]["callers"], ["void project::worker()"])
        indirect = report["unresolvedIndirectCallsites"]
        self.assertEqual(len(indirect), 1)
        self.assertEqual(indirect[0]["name"], "void loop()")
        self.assertEqual(indirect[0]["ruleCount"], 0)
        self.assertTrue(any(
            item["name"] == "void project::unusedLarge()"
            for item in report["largeFrames"]
        ))

    def test_forged_artifact_is_rejected_before_derivation(self) -> None:
        usage = self.fixture.evidence / "src" / "production_main.cpp.su"
        usage.write_text("forged\n", encoding="utf-8")

        with self.assertRaisesRegex(
            derive.stack.StackBudgetError, "artifact digest differs"
        ):
            self._derive()

    def test_stale_or_broad_policy_is_reported_incomplete(self) -> None:
        self.fixture._write_contract(
            externalLeafPatterns=[r"^void\* memcpy\(", r"neverExternal"],
            indirectTargets=[
                {
                    "callerPattern": r"^void loop\(\)$",
                    "targetPatterns": [r"VirtualTarget::poll"],
                },
                {
                    "callerPattern": r"neverCaller",
                    "targetPatterns": [r"VirtualTarget::poll"],
                },
            ],
            unreachableLargeFramePatterns=[
                r"project::unusedLarge",
                r"neverLarge",
            ],
        )

        report = self._derive()

        self.assertFalse(report["completeAgainstCurrentContract"])
        self.assertEqual(report["invalidExternalRules"][0]["index"], 1)
        self.assertEqual(report["invalidIndirectRules"][0]["index"], 1)
        self.assertEqual(
            report["invalidUnreachableLargeFrameRules"][0]["index"], 1
        )
