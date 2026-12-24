from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import check_build_flash_layout as layout  # noqa: E402
from scons_execution_trace import canonical_json_line  # noqa: E402


def write_file(path: Path, value: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(value)
    os.chmod(path, 0o600)


def receipt(path: Path) -> dict[str, object]:
    status = path.stat()
    value = path.read_bytes()
    return {
        "device": status.st_dev,
        "inode": status.st_ino,
        "mode": stat.S_IMODE(status.st_mode),
        "mtimeNs": status.st_mtime_ns,
        "path": str(path),
        "sha256": hashlib.sha256(value).hexdigest(),
        "size": len(value),
        "uid": status.st_uid,
    }


def partition_image(ota_offset: int) -> bytes:
    entry = layout.PARTITION_ENTRY.pack(
        layout.PARTITION_MAGIC,
        layout.APP_TYPE,
        layout.OTA_0_SUBTYPE,
        ota_offset,
        0x400000,
        b"ota_0".ljust(16, b"\x00"),
        0,
    )
    return entry.ljust(0xC00, b"\xff")


class BuildFlashLayoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rangelink-layout-")
        self.root = Path(self.temporary.name).resolve(strict=True)
        os.chmod(self.root, 0o700)
        self.build = self.root / "build"
        self.evidence = self.root / "evidence"
        self.core = self.root / "core"
        for directory in (self.build, self.evidence, self.core):
            directory.mkdir(mode=0o700)
        self.platformio = self.root / "platformio.ini"
        write_file(
            self.platformio,
            b"[env:rangelink_production]\n"
            b"board_build.partitions = partitions_rangelink_16mb.csv\n"
            b"board_upload.offset_address = 0x30000\n"
            b"[env:rangelink_production_rescue]\n"
            b"board_build.partitions = partitions_rangelink_16mb.csv\n"
            b"board_upload.offset_address = 0x30000\n"
            b"[env:rangelink_production_v5]\n"
            b"board_build.partitions = partitions_rangelink_16mb.csv\n"
            b"board_upload.offset_address = 0x30000\n"
            b"[env:rangelink_diagnostic]\n"
            b"board_build.partitions = partitions_diagnostic_16mb.csv\n"
            b"board_upload.offset_address = 0x10000\n",
        )
        self.images = {
            "bootloader.bin": self.build / "bootloader.bin",
            "partitions.bin": self.build / "partitions.bin",
            "boot_app0.bin": self.core / layout.BOOT_APP0_RELATIVE_PATH,
            "firmware.bin": self.build / "firmware.bin",
        }
        write_file(self.images["bootloader.bin"], b"bootloader")
        write_file(self.images["partitions.bin"], partition_image(0x30000))
        write_file(self.images["boot_app0.bin"], b"boot-app-selector")
        write_file(self.images["firmware.bin"], b"production-firmware")
        self.write_markers()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def plan(self) -> list[dict[str, object]]:
        return [
            {"offset": "0x1000", "image": receipt(self.images["bootloader.bin"])},
            {"offset": "0x10000", "image": receipt(self.images["partitions.bin"])},
            {"offset": "0x18000", "image": receipt(self.images["boot_app0.bin"])},
            {"offset": "0x30000", "image": receipt(self.images["firmware.bin"])},
        ]

    @staticmethod
    def binding(image_role: int) -> dict[str, object]:
        return {
            "buildContextSha256": "01" * 32,
            "buildEnvironmentSha256": "02" * 32,
            "imageRole": image_role,
            "invocationNonce": "03" * 32,
            "releaseSpecSha256": "04" * 32,
            "sourceManifestSha256": "05" * 32,
            "toolchainManifestSha256": "06" * 32,
        }

    def write_markers(
        self,
        plan: list[dict[str, object]] | None = None,
        *,
        image_role: int = 1,
    ) -> None:
        binding = self.binding(image_role)
        self.complete = {
            **binding,
            "chainSha256": "11" * 32,
            "productionSignable": False,
            "receiptSha256": "22" * 32,
            "receiptSize": 1,
            "schema": 1,
        }
        terminal = {
            **binding,
            "actionPlanSha256": "31" * 32,
            "buildInventorySha256": "32" * 32,
            "flashPlan": plan if plan is not None else self.plan(),
            "graphSha256": "33" * 32,
            "phaseMarker": self.complete,
            "productionSignable": False,
            "schema": 1,
            "traceMarker": {},
        }
        for path, value in (
            (
                self.evidence / layout.PHASE_COMPLETE_NAME,
                canonical_json_line(self.complete),
            ),
            (
                self.evidence / layout.TERMINAL_MARKER_NAME,
                canonical_json_line(terminal),
            ),
        ):
            if path.exists():
                path.unlink()
            write_file(path, value)

    def check_production(
        self,
        environment: str = "rangelink_production",
        *,
        platformio_core_dir: Path | None = None,
    ) -> None:
        layout.check(
            environment,
            build_dir=self.build,
            platformio_path=self.platformio,
            phase_evidence_dir=self.evidence,
            platformio_core_dir=(
                self.core if platformio_core_dir is None else platformio_core_dir
            ),
        )

    def test_all_production_roles_use_terminal_flash_plan_without_idedata(self) -> None:
        self.assertFalse((self.build / "idedata.json").exists())
        for environment in (
            "rangelink_production",
            "rangelink_production_rescue",
            "rangelink_production_v5",
        ):
            with self.subTest(environment=environment):
                self.write_markers(
                    image_role=layout.PRODUCTION_IMAGE_ROLES[environment]
                )
                self.check_production(environment)

    def test_production_requires_phase_evidence(self) -> None:
        with self.assertRaisesRegex(layout.LayoutError, "phase-evidence-dir"):
            layout.check(
                "rangelink_production",
                build_dir=self.build,
                platformio_path=self.platformio,
            )

    def test_production_requires_audited_platformio_core(self) -> None:
        with self.assertRaisesRegex(layout.LayoutError, "platformio-core-dir"):
            layout.check(
                "rangelink_production",
                build_dir=self.build,
                platformio_path=self.platformio,
                phase_evidence_dir=self.evidence,
            )

    def test_boot_app0_terminal_path_cannot_authorize_itself(self) -> None:
        untrusted = self.root / "untrusted" / "boot_app0.bin"
        write_file(untrusted, self.images["boot_app0.bin"].read_bytes())
        plan = self.plan()
        plan[2]["image"] = receipt(untrusted)
        self.write_markers(plan)
        with self.assertRaisesRegex(layout.LayoutError, "path differs from authority"):
            self.check_production()

    def test_symlinked_or_wrong_platformio_core_fails_closed(self) -> None:
        linked_core = self.root / "linked-core"
        linked_core.symlink_to(self.core, target_is_directory=True)
        with self.subTest(case="symlink"):
            with self.assertRaisesRegex(layout.LayoutError, "canonical protected"):
                self.check_production(platformio_core_dir=linked_core)

        aliased_package_core = self.root / "aliased-package-core"
        aliased_package_core.mkdir(mode=0o700)
        (aliased_package_core / "packages").symlink_to(
            self.core / "packages", target_is_directory=True
        )
        with self.subTest(case="intermediate-symlink"):
            with self.assertRaisesRegex(layout.LayoutError, "canonical protected"):
                self.check_production(platformio_core_dir=aliased_package_core)

        wrong_core = self.root / "wrong-core"
        wrong_boot_app0 = wrong_core / layout.BOOT_APP0_RELATIVE_PATH
        write_file(wrong_boot_app0, self.images["boot_app0.bin"].read_bytes())
        with self.subTest(case="wrong-core"):
            with self.assertRaisesRegex(layout.LayoutError, "path differs from authority"):
                self.check_production(platformio_core_dir=wrong_core)

    def test_offset_digest_size_and_path_tamper_fail_closed(self) -> None:
        cases = ("offset", "digest", "size", "path")
        for case in cases:
            with self.subTest(case=case):
                plan = self.plan()
                if case == "offset":
                    plan[0]["offset"] = "0x2000"
                elif case == "digest":
                    plan[3]["image"]["sha256"] = "00" * 32  # type: ignore[index]
                elif case == "size":
                    plan[3]["image"]["size"] += 1  # type: ignore[index,operator]
                else:
                    plan[3]["image"]["path"] = str(  # type: ignore[index]
                        self.images["bootloader.bin"]
                    )
                self.write_markers(plan)
                with self.assertRaises(layout.LayoutError):
                    self.check_production()

    def test_image_mutation_after_terminal_receipt_fails(self) -> None:
        write_file(self.images["firmware.bin"], b"mutated-after-terminal")
        with self.assertRaisesRegex(layout.LayoutError, "flashPlan"):
            self.check_production()

    def test_forbidden_factory_image_fails_even_when_plan_is_valid(self) -> None:
        write_file(self.build / "firmware.factory.bin", b"forbidden")
        with self.assertRaisesRegex(layout.LayoutError, "firmware.factory.bin"):
            self.check_production()

    def test_diagnostic_legacy_idedata_path_remains_supported(self) -> None:
        diagnostic = self.root / "diagnostic"
        diagnostic.mkdir(mode=0o700)
        write_file(diagnostic / "partitions.bin", partition_image(0x10000))
        write_file(
            diagnostic / "idedata.json",
            json.dumps(
                {
                    "extra": {
                        "application_offset": "0x10000",
                        "flash_images": [
                            {"offset": "0x8000", "path": "partitions.bin"}
                        ],
                    }
                }
            ).encode("utf-8"),
        )
        layout.check(
            "rangelink_diagnostic",
            build_dir=diagnostic,
            platformio_path=self.platformio,
        )
        with self.assertRaisesRegex(layout.LayoutError, "PlatformIO core"):
            layout.check(
                "rangelink_diagnostic",
                build_dir=diagnostic,
                platformio_path=self.platformio,
                platformio_core_dir=self.core,
            )


if __name__ == "__main__":
    unittest.main()
