from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parents[1]
HELPER = SCRIPT_DIR / "production_temp_root.sh"


class ProductionTempRootTests(unittest.TestCase):
    def invoke(
        self,
        function: str,
        *arguments: str,
        tmpdir: str | None,
    ) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        if tmpdir is None:
            environment.pop("TMPDIR", None)
        else:
            environment["TMPDIR"] = tmpdir
        return subprocess.run(
            [
                "/bin/bash",
                "--noprofile",
                "--norc",
                "-c",
                'source "$1"; shift; "$@"',
                "rangelink-temp-root-test",
                str(HELPER),
                function,
                *arguments,
            ],
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )

    def assert_failed(self, completed: subprocess.CompletedProcess[str]) -> None:
        self.assertNotEqual(completed.returncode, 0, completed.stdout)
        self.assertIn("production temp root:", completed.stderr)

    def test_unset_tmpdir_uses_validated_physical_system_parent(self) -> None:
        completed = self.invoke("rangelink_canonical_temp_parent", tmpdir=None)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), str(Path("/tmp").resolve()))

    def test_explicit_physical_system_parent_is_accepted(self) -> None:
        physical = str(Path("/tmp").resolve())
        completed = self.invoke(
            "rangelink_canonical_temp_parent", tmpdir=physical
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), physical)

    def test_explicit_system_leaf_alias_is_rejected(self) -> None:
        lexical = Path("/tmp")
        if not lexical.is_symlink():
            self.skipTest("host /tmp is not a leaf symlink")
        self.assert_failed(
            self.invoke(
                "rangelink_canonical_temp_parent", tmpdir=str(lexical)
            )
        )

    def test_inherited_host_tmpdir_alias_is_accepted_after_physical_validation(
        self,
    ) -> None:
        inherited = os.environ.get("TMPDIR")
        if not inherited:
            self.skipTest("host did not supply TMPDIR")
        completed = self.invoke(
            "rangelink_canonical_temp_parent", tmpdir=inherited
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            completed.stdout.strip(), str(Path(inherited).resolve())
        )

    def test_safe_ancestor_alias_trailing_slash_and_dotdot_are_normalized(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            base.chmod(0o700)
            physical = base / "physical"
            physical.mkdir(mode=0o700)
            leaf = physical / "nested" / "leaf"
            leaf.mkdir(parents=True, mode=0o700)
            alias = base / "alias"
            alias.symlink_to(physical, target_is_directory=True)
            requested = f"{alias}/nested/../nested/leaf/"

            completed = self.invoke(
                "rangelink_canonical_temp_parent", tmpdir=requested
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout.strip(), str(leaf.resolve()))

    def test_leaf_symlink_is_rejected_with_or_without_trailing_slash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            base.chmod(0o700)
            physical = base / "physical"
            physical.mkdir(mode=0o700)
            alias = base / "alias"
            alias.symlink_to(physical, target_is_directory=True)

            for requested in (str(alias), f"{alias}/"):
                with self.subTest(requested=requested):
                    self.assert_failed(
                        self.invoke(
                            "rangelink_canonical_temp_parent",
                            tmpdir=requested,
                        )
                    )

    def test_dangling_relative_and_control_character_paths_fail_closed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            cases = (
                str(base / "missing"),
                "relative/path",
                f"{base}\nchild",
            )
            for requested in cases:
                with self.subTest(requested=repr(requested)):
                    self.assert_failed(
                        self.invoke(
                            "rangelink_canonical_temp_parent",
                            tmpdir=requested,
                        )
                    )

    def test_user_owned_parent_requires_exact_mode_0700(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            for mode in (0o755, 0o777):
                with self.subTest(mode=oct(mode)):
                    base.chmod(mode)
                    self.assert_failed(
                        self.invoke(
                            "rangelink_canonical_temp_parent",
                            tmpdir=str(base.resolve()),
                        )
                    )
            base.chmod(0o700)
            completed = self.invoke(
                "rangelink_canonical_temp_parent", tmpdir=str(base.resolve())
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_created_directory_is_exact_child_owned_and_mode_0700(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            parent.chmod(0o700)
            completed = self.invoke(
                "rangelink_make_private_temp_directory",
                "rangelink-unit",
                tmpdir=str(parent),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            created = Path(completed.stdout.strip())
            try:
                self.assertEqual(created.parent, parent)
                self.assertFalse(created.is_symlink())
                status = created.stat()
                self.assertEqual(status.st_uid, os.getuid())
                self.assertEqual(stat.S_IMODE(status.st_mode), 0o700)
            finally:
                if created.exists():
                    shutil.rmtree(created)

    def test_invalid_prefix_fails_before_creating_any_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            parent.chmod(0o700)
            before = set(parent.iterdir())
            completed = self.invoke(
                "rangelink_make_private_temp_directory",
                "unsafe/prefix",
                tmpdir=str(parent),
            )
            self.assert_failed(completed)
            self.assertEqual(set(parent.iterdir()), before)

    def test_post_create_parent_identity_failure_removes_exact_empty_child(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            parent.chmod(0o700)
            marker = parent / "canonical-called"
            shell = r'''
source "$1"
parent="$2"
marker="$3"
uid="$(/usr/bin/id -u)"
rangelink_canonical_temp_parent() {
    if [[ -e "${marker}" ]]; then
        printf '%s\n' "${parent}/changed"
    else
        : >"${marker}"
        printf '%s\n' "${parent}"
    fi
}
rangelink_temp_directory_status() {
    printf '%s\n' "${uid} 700 1 1"
}
if rangelink_make_private_temp_directory rangelink-cleanup; then
    exit 91
fi
shopt -s nullglob
remaining=("${parent}"/rangelink-cleanup.*)
[[ ${#remaining[@]} -eq 0 ]]
'''
            completed = subprocess.run(
                [
                    "/bin/bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    shell,
                    "rangelink-temp-cleanup-test",
                    str(HELPER),
                    str(parent),
                    str(marker),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)


if __name__ == "__main__":
    unittest.main()
