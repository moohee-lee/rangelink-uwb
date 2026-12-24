#!/usr/bin/env python3

from __future__ import annotations

import re
import unittest
from pathlib import Path


FIRMWARE_DIR = Path(__file__).resolve().parents[2]
TRACKED_CONFIG_FILES = (FIRMWARE_DIR / "sdkconfig.defaults",)
REQUIRED_REPRODUCIBILITY_SETTINGS = {
    "CONFIG_APP_REPRODUCIBLE_BUILD": "y",
    "CONFIG_APP_COMPILE_TIME_DATE": "n",
    "CONFIG_BOOTLOADER_COMPILE_TIME_DATE": "n",
    "CONFIG_APP_PROJECT_VER_FROM_CONFIG": "y",
    "CONFIG_APP_PROJECT_VER": '"1"',
    "CONFIG_BOOTLOADER_PROJECT_VER": "1",
}
ASSIGNMENT = re.compile(r"^(CONFIG_[A-Z0-9_]+)=([^\r\n]*)$")
DISABLED = re.compile(r"^# (CONFIG_[A-Z0-9_]+) is not set$")


class KconfigContractError(ValueError):
    """The tracked Kconfig fragment does not have one unambiguous contract."""


def parse_kconfig(text: str, source: str) -> dict[str, str]:
    settings: dict[str, str] = {}
    for line_number, line in enumerate(text.splitlines(), start=1):
        assignment = ASSIGNMENT.fullmatch(line)
        disabled = DISABLED.fullmatch(line)
        if assignment is None and disabled is None:
            continue
        name = assignment.group(1) if assignment is not None else disabled.group(1)
        value = assignment.group(2) if assignment is not None else "n"
        if name in settings:
            raise KconfigContractError(
                f"{source}:{line_number}: duplicate or contradictory setting for {name}"
            )
        settings[name] = value
    return settings


def validate_reproducibility_contract(text: str, source: str) -> None:
    settings = parse_kconfig(text, source)
    missing = sorted(set(REQUIRED_REPRODUCIBILITY_SETTINGS) - set(settings))
    if missing:
        raise KconfigContractError(
            f"{source}: missing reproducibility settings: {', '.join(missing)}"
        )
    mismatches = [
        f"{name}={settings[name]!r} (expected {expected!r})"
        for name, expected in REQUIRED_REPRODUCIBILITY_SETTINGS.items()
        if settings[name] != expected
    ]
    if mismatches:
        raise KconfigContractError(
            f"{source}: contradictory reproducibility settings: {', '.join(mismatches)}"
        )


class ReproducibleSdkconfigTests(unittest.TestCase):
    def test_repository_configs_have_exact_reproducibility_contract(self) -> None:
        # sdkconfig.rangelink_* files are deliberately ignored, host-generated
        # PlatformIO outputs.  The canonical build derives its private release
        # sdkconfig from this tracked fragment, so a clean checkout must not
        # depend on an ambient generated file being present.
        for path in TRACKED_CONFIG_FILES:
            with self.subTest(path=path.name):
                validate_reproducibility_contract(
                    path.read_text(encoding="utf-8"), path.as_posix()
                )

    def test_parser_rejects_enabled_and_disabled_contradiction(self) -> None:
        with self.assertRaisesRegex(
            KconfigContractError, "duplicate or contradictory setting"
        ):
            parse_kconfig(
                "CONFIG_APP_REPRODUCIBLE_BUILD=y\n"
                "# CONFIG_APP_REPRODUCIBLE_BUILD is not set\n",
                "contradictory-sdkconfig",
            )

    def test_contract_rejects_disabled_reproducible_build(self) -> None:
        text = "\n".join(
            (
                f"# {name} is not set" if value == "n" else f"{name}={value}"
            )
            for name, value in REQUIRED_REPRODUCIBILITY_SETTINGS.items()
        )
        text = text.replace(
            "CONFIG_APP_REPRODUCIBLE_BUILD=y",
            "# CONFIG_APP_REPRODUCIBLE_BUILD is not set",
        )
        with self.assertRaisesRegex(
            KconfigContractError, "contradictory reproducibility settings"
        ):
            validate_reproducibility_contract(text, "disabled-sdkconfig")

    def test_contract_rejects_missing_setting(self) -> None:
        text = "\n".join(
            f"{name}={value}"
            for name, value in REQUIRED_REPRODUCIBILITY_SETTINGS.items()
            if name != "CONFIG_APP_PROJECT_VER"
        )
        with self.assertRaisesRegex(KconfigContractError, "missing reproducibility"):
            validate_reproducibility_contract(text, "incomplete-sdkconfig")


if __name__ == "__main__":
    unittest.main()
