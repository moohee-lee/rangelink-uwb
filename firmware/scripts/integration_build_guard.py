"""Bind a reversible integration build to one generated test-only kit."""

Import("env")  # type: ignore[name-defined]  # Provided by PlatformIO/SCons.

import json
import os
from pathlib import Path

from SCons.Script import COMMAND_LINE_TARGETS


def stop(message: str) -> None:
    print(f"ERROR: {message}")
    env.Exit(1)


kit_value = os.environ.get("RANGELINK_INTEGRATION_KIT", "")
if not kit_value:
    stop("set RANGELINK_INTEGRATION_KIT via scripts/build_integration.sh")

kit = Path(kit_value).expanduser().resolve()
manifest_path = kit / "integration-kit.json"
generated = kit / "generated"
header = generated / "generated_product_trust_anchor.h"
sdkconfig = generated / "sdkconfig.integration.defaults"
sdkconfig_input_value = os.environ.get("RANGELINK_INTEGRATION_SDKCONFIG", "")
if not kit.is_dir() or not manifest_path.is_file() or not header.is_file() or not sdkconfig.is_file():
    stop("integration kit is incomplete")
try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as error:
    stop(f"integration kit manifest is invalid: {error}")
if manifest.get("schema") != 1 or manifest.get("mode") != "integration-test-only":
    stop("integration kit is not marked test-only")

if not sdkconfig_input_value:
    stop("integration sdkconfig input is missing")
sdkconfig_input = Path(sdkconfig_input_value).expanduser().resolve()
core_input_root = (Path(env.subst("$PROJECT_CORE_DIR")) / "integration-input").resolve()
try:
    sdkconfig_input.relative_to(core_input_root)
except ValueError:
    stop("integration sdkconfig input escaped the isolated PlatformIO core")
if sdkconfig_input.is_symlink() or not sdkconfig_input.is_file():
    stop("integration sdkconfig input is not a regular isolated file")

mutating = {"erase", "erase_flash", "program", "upload", "uploadfs", "uploadfsota"}
requested = {str(target).lower() for target in COMMAND_LINE_TARGETS}
if requested & mutating and os.environ.get("RANGELINK_INTEGRATION_UPLOAD_ACK") != "ERASE_AND_FLASH_LAB_BOARD":
    stop("integration upload must use scripts/upload_integration.sh")

env.Append(CPPPATH=[str(generated)])
env["ENV"]["SDKCONFIG_DEFAULTS"] = str(sdkconfig)
env.BoardConfig().update(
    "build.esp-idf.sdkconfig_path", str(sdkconfig_input)
)
print("RangeLink integration build: TEST ONLY - NOT FOR PRODUCTION")
