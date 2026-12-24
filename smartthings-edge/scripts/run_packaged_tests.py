#!/usr/bin/env python3
"""Execute runtime contracts against only the actual prepared Lua modules."""
from pathlib import Path
import argparse
import json
import os
import shutil
import subprocess
import tempfile

EDGE = Path(__file__).resolve().parents[1]
SUITES = (
    "board_capsule_adapter", "board_capsule_backend", "board_children_adapter", "failure_journal",
    "board_context", "board_protocol_adapter", "board_transport_adapter",
    "capsule_core", "controller_challenge", "controller_rotation",
    "production_handlers", "driver_startup", "production_runtime", "runtime_ingress", "runtime_owner",
    "tls_identity_rotation", "tls_peer_authority", "tls_rotation_capsule", "x509_san", "sdk_uuid",
    "envelope_json", "stored_snapshot", "computation_cache", "canonical_snapshot", "sha256", "registration_configuration", "wifi_power_configuration", "runtime_clock", "runtime_metrics", "range_metrics",
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    args = parser.parse_args()
    build = args.build.resolve()
    manifest = json.loads((build / "BUILD-MANIFEST.json").read_text())
    namespace = manifest["namespace"]
    lua = os.environ.get("LUA") or shutil.which("lua5.4") or shutil.which("lua")
    if not lua:
        raise SystemExit("Lua 5.4 is required")
    failures = []
    with tempfile.TemporaryDirectory(prefix="rangelink-packaged-tests-") as temporary:
        mirror = Path(temporary)
        (mirror / "driver").symlink_to(build / "driver", target_is_directory=True)
        (mirror / "tests/lua").mkdir(parents=True)
        shutil.copytree(EDGE / "tests/fixtures", mirror / "tests/fixtures")
        for suite in SUITES:
            test = mirror / f"tests/lua/test_{suite}.lua"
            source = (EDGE / f"tests/lua/test_{suite}.lua").read_text()
            # Production capabilities use the account namespace. Only adapt
            # that literal in test mocks; preserve every behavioral assertion.
            test.write_text(source.replace("__NAMESPACE__", namespace))
            result = subprocess.run([lua, str(test)], cwd=mirror)
            if result.returncode:
                failures.append(suite)
    if failures:
        print("Packaged runtime failures: " + ", ".join(failures))
        return 1
    print(f"Packaged runtime: PASS ({len(SUITES)} suites; no source-module fallback)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
