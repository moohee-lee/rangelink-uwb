from __future__ import annotations

import os
import sys
import tempfile
import types
import unittest
from fnmatch import fnmatchcase
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import production_build_contract as build_contract  # noqa: E402
import production_role_source_projection as projection  # noqa: E402
import ota_release_common as ota_common  # noqa: E402


class FakeEnvironment:
    def __init__(self, project: Path, environment: str) -> None:
        self.project = project
        self.environment = environment

    def subst(self, value: str) -> str:
        if value == "$PIOENV":
            return self.environment
        if value == "$PROJECT_DIR":
            return str(self.project)
        raise AssertionError(f"unexpected substitution: {value}")


def builder_class() -> type:
    class FakeLibraryBuilder:
        def __init__(self, path: Path, manifest: dict[str, object]) -> None:
            self.path = str(path)
            self._manifest = manifest

        @property
        def src_filter(self) -> str:
            return str(self._manifest["build"]["srcFilter"])  # type: ignore[index]

    return FakeLibraryBuilder


class ProductionRoleSourceProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.project = Path(self.temporary.name)
        self.production_library = self.project / "lib/rangelink_production"
        self.production_library.mkdir(parents=True)
        self.other_library = self.project / "lib/rangelink_core"
        self.other_library.mkdir(parents=True)
        self.manifest = {
            "name": "rangelink_production",
            "build": {"srcFilter": "+<*>"},
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_role3_projects_exact_forbidden_translation_units(self) -> None:
        fake_builder = builder_class()
        projection.install_source_projection(
            FakeEnvironment(self.project, "rangelink_production_v5"),
            fake_builder,
        )
        production = fake_builder(self.production_library, self.manifest)
        selected = production.src_filter.split()
        self.assertEqual(
            selected,
            [
                "+<*>",
                "-<role1_*.cpp>",
                "-<platform_role1_*.cpp>",
                "-<trusted_role1_migration_plan.cpp>",
                "-<platform_rescue_*.cpp>",
                "-<rescue_*.cpp>",
            ],
        )
        self.assertEqual(
            {
                Path(relative).name
                for relative in (
                    build_contract.ROLE3_FORBIDDEN_COMPILED_TRANSLATION_UNITS
                )
            },
            set(projection.ROLE3_FORBIDDEN_LIBRARY_SOURCES),
        )

        patterns = [token[2:-1] for token in selected[1:]]
        for source in projection.ROLE3_FORBIDDEN_LIBRARY_SOURCES:
            with self.subTest(source=source):
                self.assertTrue(
                    any(fnmatchcase(source, pattern) for pattern in patterns)
                )

    def test_other_library_is_unchanged_and_role1_excludes_role3(self) -> None:
        for environment in ("rangelink_production",):
            with self.subTest(environment=environment):
                fake_builder = builder_class()
                projection.install_source_projection(
                    FakeEnvironment(self.project, environment), fake_builder
                )
                production = fake_builder(self.production_library, self.manifest)
                other = fake_builder(
                    self.other_library,
                    {"name": "rangelink_core", "build": {"srcFilter": "+<core>"}},
                )
                self.assertEqual(
                    production.src_filter.split(),
                    [
                        "+<*>",
                        "-<platform_v5_*.cpp>",
                        "-<v5_active_publication.cpp>",
                    ],
                )
                self.assertEqual(other.src_filter, "+<core>")
                patterns = [
                    token[2:-1]
                    for token in production.src_filter.split()[1:]
                ]
                for source in projection.ROLE3_ONLY_LIBRARY_SOURCES:
                    self.assertTrue(
                        any(
                            fnmatchcase(source, pattern)
                            for pattern in patterns
                        )
                    )

    def test_role2_retains_rescue_and_excludes_role1_and_role3(self) -> None:
        fake_builder = builder_class()
        projection.install_source_projection(
            FakeEnvironment(self.project, "rangelink_production_rescue"),
            fake_builder,
        )
        production = fake_builder(self.production_library, self.manifest)
        selected = production.src_filter.split()
        self.assertEqual(
            selected,
            [
                "+<*>",
                "-<role1_*.cpp>",
                "-<platform_role1_*.cpp>",
                "-<trusted_role1_migration_plan.cpp>",
                "-<platform_v5_*.cpp>",
                "-<v5_active_publication.cpp>",
            ],
        )
        exclusions = [token[2:-1] for token in selected[1:]]
        for source in projection.ROLE1_ONLY_LIBRARY_SOURCES:
            self.assertTrue(
                any(fnmatchcase(source, pattern) for pattern in exclusions)
            )
        for source in projection.ROLE2_ONLY_LIBRARY_SOURCES:
            self.assertFalse(
                any(fnmatchcase(source, pattern) for pattern in exclusions)
            )
        for source in projection.ROLE3_ONLY_LIBRARY_SOURCES:
            self.assertTrue(
                any(fnmatchcase(source, pattern) for pattern in exclusions)
            )

    def test_manifest_drift_and_unknown_environment_fail_closed(self) -> None:
        with self.assertRaisesRegex(
            projection.ProductionRoleSourceProjectionError,
            "unsupported production environment",
        ):
            projection.source_filter_for_environment("diagnostic")

        fake_builder = builder_class()
        projection.install_source_projection(
            FakeEnvironment(self.project, "rangelink_production_v5"),
            fake_builder,
        )
        drifted = fake_builder(
            self.production_library,
            {
                "name": "rangelink_production",
                "build": {"srcFilter": "+<role3-only.cpp>"},
            },
        )
        with self.assertRaisesRegex(
            projection.ProductionRoleSourceProjectionError,
            "baseline source filter is not exact",
        ):
            _ = drifted.src_filter

    def test_platformio_installs_projection_before_phase_for_every_role(self) -> None:
        platformio = (SCRIPT_DIR.parent / "platformio.ini").read_text(
            encoding="utf-8"
        )
        for environment in sorted(projection.PRODUCTION_ENVIRONMENTS):
            marker = f"[env:{environment}]"
            start = platformio.index(marker)
            end = platformio.find("\n[", start + len(marker))
            block = platformio[start:] if end < 0 else platformio[start:end]
            source_projection = (
                "pre:scripts/production_role_source_projection.py"
            )
            phase = "pre:scripts/production_scons_phase.py"
            self.assertEqual(block.count(source_projection), 1)
            self.assertEqual(block.count(phase), 1)
            self.assertLess(block.index(source_projection), block.index(phase))

    def test_live_class_resolution_ignores_duplicate_module_objects(self) -> None:
        # SCons loads builder tools from `toolpath` with
        # spec_from_file_location(<bare name>, path) and registers them in
        # sys.modules under that bare name. Importing the same file through its
        # package path produces a second, independent class object. Patching the
        # duplicate leaves the real build unprojected, which is how a Role-1
        # image compiled the Role-3 v5 units while every local check passed.
        source = self.project / "piolib.py"
        source.write_text("class PlatformIOLibBuilder:\n    pass\n", encoding="utf-8")
        real_source = str(Path(os.path.realpath(source)))

        def module_from(name: str, origin: str) -> types.ModuleType:
            module = types.ModuleType(name)
            module.__file__ = origin
            module.PlatformIOLibBuilder = builder_class()
            return module

        live = module_from("piolib", str(source))
        duplicate = module_from("platformio.builder.tools.piolib", str(source))
        unrelated = module_from("piolib", str(self.project / "other.py"))
        no_file = types.ModuleType("piolib_stub")
        no_class = types.ModuleType("piolib_empty")
        no_class.__file__ = str(source)

        modules = {
            "piolib": live,
            "platformio.builder.tools.piolib": duplicate,
            "unrelated": unrelated,
            "stub": no_file,
            "empty": no_class,
            "placeholder": None,
        }
        resolved = projection.live_library_builder_classes(
            modules=modules, expected_source=real_source
        )
        # Both copies of the real file are returned so no reachable class is
        # left unprojected; a module loaded from another file is excluded.
        self.assertEqual(len(resolved), 2)
        self.assertIn(live.PlatformIOLibBuilder, resolved)
        self.assertIn(duplicate.PlatformIOLibBuilder, resolved)
        self.assertNotIn(unrelated.PlatformIOLibBuilder, resolved)

        # An empty module set must fail closed rather than silently skip.
        self.assertEqual(
            projection.live_library_builder_classes(
                modules={}, expected_source=real_source
            ),
            (),
        )

        environment = FakeEnvironment(self.project, "rangelink_production")
        for candidate in resolved:
            projection.install_source_projection(environment, candidate)
        projection.verify_source_projection(environment, resolved)

        expected = projection.source_filter_for_environment("rangelink_production")
        for candidate in resolved:
            builder = candidate(self.production_library, dict(self.manifest))
            self.assertEqual(builder.src_filter, expected)

        # Verification must reject a class that was never projected.
        with self.assertRaises(projection.ProductionRoleSourceProjectionError):
            projection.verify_source_projection(environment, (builder_class(),))
        with self.assertRaises(projection.ProductionRoleSourceProjectionError):
            projection.verify_source_projection(environment, ())

    def test_role_owned_source_census_is_explicit(self) -> None:
        source_directory = (
            SCRIPT_DIR.parent / "lib/rangelink_production/src"
        )
        role1 = {
            path.name
            for path in source_directory.glob("*.cpp")
            if "role1" in path.name
        }
        role2 = {
            path.name
            for path in source_directory.glob("*.cpp")
            if path.name.startswith("platform_rescue_")
            or path.name.startswith("rescue_")
        }
        role3 = {
            path.name
            for path in source_directory.glob("*.cpp")
            if path.name.startswith("platform_v5_")
            or path.name == "v5_active_publication.cpp"
        }
        # The parking platform adapter is reserved in the fail-closed build
        # contract while its composition TU may land concurrently.
        self.assertLessEqual(
            role1, set(projection.ROLE1_ONLY_LIBRARY_SOURCES)
        )
        self.assertLessEqual(
            set(projection.ROLE1_ONLY_LIBRARY_SOURCES) - role1,
            {"platform_role1_cutover_parking_adapter.cpp"},
        )
        self.assertEqual(role2, set(projection.ROLE2_ONLY_LIBRARY_SOURCES))
        # Reserved required TUs may be added concurrently, but an unexpected
        # role-3-named TU can never silently escape the explicit projection.
        self.assertLessEqual(
            role3, set(projection.ROLE3_ONLY_LIBRARY_SOURCES)
        )

        compiled_suffixes = {".c", ".cc", ".cpp", ".cxx", ".s", ".S"}
        filesystem_census = {
            f"lib/rangelink_production/src/{path.name}"
            for path in source_directory.iterdir()
            if path.is_file() and path.suffix in compiled_suffixes
        }
        classified_census = {
            *ota_common.COMMON_PRODUCTION_LIBRARY_COMPILED_TRANSLATION_UNITS,
            *ota_common.ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS,
            *ota_common.ROLE2_REQUIRED_COMPILED_TRANSLATION_UNITS,
            *ota_common.ROLE3_REQUIRED_COMPILED_TRANSLATION_UNITS,
        }
        self.assertEqual(filesystem_census, classified_census)

        project_root = SCRIPT_DIR.parent
        project_filesystem_census = {
            path.relative_to(project_root).as_posix()
            for source_root in (project_root / "src", project_root / "lib")
            for path in source_root.rglob("*")
            if path.is_file() and path.suffix in compiled_suffixes
        }
        project_classified_census = {
            *ota_common.COMMON_PROJECT_OWNED_COMPILED_TRANSLATION_UNITS,
            *ota_common.NONPRODUCTION_PROJECT_OWNED_TRANSLATION_UNITS,
            *classified_census,
        }
        self.assertEqual(project_filesystem_census, project_classified_census)
        for image_role in (1, 2, 3):
            allowed = set(
                ota_common.role_compiled_translation_unit_allowlist(image_role)
            )
            project_allowed = set(
                ota_common.role_project_owned_translation_unit_allowlist(
                    image_role
                )
            )
            required, forbidden = (
                ota_common.role_compiled_translation_unit_authority(image_role)
            )
            self.assertTrue(set(required) <= allowed)
            self.assertFalse(set(forbidden) & allowed)
            self.assertEqual(
                project_allowed,
                {
                    *ota_common.COMMON_PROJECT_OWNED_COMPILED_TRANSLATION_UNITS,
                    *allowed,
                },
            )
            self.assertFalse(
                project_allowed
                & set(ota_common.NONPRODUCTION_PROJECT_OWNED_TRANSLATION_UNITS)
            )


if __name__ == "__main__":
    unittest.main()
