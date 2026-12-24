#!/usr/bin/env python3
"""Prepare account-owned metadata and the public product CA into a build tree."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOKEN_RE = re.compile(r"__[A-Z0-9_]+__")
NAMESPACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{2,63}$")
GENERATOR_ID = "smartthings-edge/scripts/prepare_driver.py"
DRIVER_PACKAGE_MAX_BYTES = 655_360
DRIVER_PACKAGE_REQUIRED_HEADROOM_BYTES = 8_192
DRIVER_SOURCE_MAX_BYTES = 524_288
DRIVER_SOURCE_REQUIRED_HEADROOM_BYTES = 2_048
STATIC_REQUIRE_RE = re.compile(r"require\s*(?:\(\s*)?[\"']([^\"']+)[\"']")
PCALL_REQUIRE_RE = re.compile(r"pcall\s*\(\s*require\s*,\s*[\"']([^\"']+)[\"']")


def run(*args: str) -> str:
    completed = subprocess.run(args, text=True, capture_output=True, check=False)
    if completed.returncode:
        raise SystemExit(f"command failed: {' '.join(args)}\n{completed.stderr.strip()}")
    return completed.stdout


def certificate_fingerprint(path: Path) -> str:
    output = run("openssl", "x509", "-in", str(path), "-noout", "-fingerprint", "-sha256")
    return re.sub(r"[^0-9A-Fa-f]", "", output.split("=", 1)[-1]).upper()


def assert_public_certificate(path: Path, label: str) -> str:
    if not path.is_file():
        raise SystemExit(f"{label} not found: {path}")
    raw = path.read_text(encoding="ascii")
    if "PRIVATE KEY" in raw or "BEGIN CERTIFICATE" not in raw:
        raise SystemExit(f"{label} must contain public PEM certificate(s), never a private key")
    return run("openssl", "x509", "-in", str(path), "-noout", "-text")


def replace_tokens(path: Path, replacements: dict[str, str]) -> None:
    for candidate in sorted(path.rglob("*")):
        if not candidate.is_file() or candidate.suffix.lower() not in {".lua", ".yml", ".yaml", ".json"}:
            continue
        text = candidate.read_text(encoding="utf-8")
        for token, value in replacements.items():
            text = text.replace(token, value)
        # Write bytes with explicit LF normalization instead of the
        # `newline=` keyword: that keyword only exists on Path.write_text from
        # Python 3.10, and the packaging gate is also executed by the system
        # 3.9 interpreter. Relying on it made determinism interpreter-dependent.
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        candidate.write_bytes(normalized.encode("utf-8"))


def brand_integration_package(build: Path) -> None:
    replacements = {
        "name: RangeLink LAN Bridge":
            "name: RangeLink Integration TEST ONLY",
        "packageKey: rangelink-production":
            "packageKey: rangelink-integration-test-only",
        'label = "RangeLink UWB Bridge"':
            'label = "RangeLink Integration Bridge"',
        'manufacturer = "RangeLink"':
            'manufacturer = "RangeLink Lab"',
        'model = "UWB LAN Bridge"':
            'model = "Integration TEST ONLY"',
        'vendor_provided_label = "RangeLink UWB Bridge"':
            'vendor_provided_label = "RangeLink Integration Bridge"',
        'mdns_service = "_uwb-access._tcp"':
            'mdns_service = "_rangelink-test._tcp"',
    }
    for path in (
        build / "driver" / "config.yml",
        build / "driver" / "src" / "discovery.lua",
        build / "driver" / "src" / "config.lua",
    ):
        text = path.read_text(encoding="utf-8")
        for old, new in replacements.items():
            if old in text:
                text = text.replace(old, new)
        path.write_text(text, encoding="utf-8", newline="\n")
    # The optional Hub pre-scan can suppress both startup and discovery logs.
    # Integration tests must reach the driver's own mDNS/TLS checks directly.
    # Production packages keep the pre-scan optimization from the source tree.
    (build / "driver" / "search-parameters.yml").unlink()


def generate_phone_capabilities(root: Path) -> None:
    for family, template in (("Linked", "rangelinkApprovedPhone"), ("Request", "rangelinkPendingPhone")):
        for index in range(1, 9):
            name = f"rangelink{family}{index}"
            target = root / name
            shutil.copytree(root / template, target)
            definition = json.loads((target / "definition.json").read_text())
            definition["name"] = f"Rangelink {family} {index}"
            (target / "definition.json").write_text(json.dumps(definition, ensure_ascii=False, indent=2) + "\n")
            presentation = target / "presentation.json"
            data = json.loads(presentation.read_text().replace(template, name))
            for condition in data["automation"]["conditions"]:
                condition["label"] = f"휴대폰 {index} {condition['label']}"
            presentation.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def prune_unreachable_lua_modules(source: Path) -> tuple[str, ...]:
    modules = {
        path.relative_to(source).with_suffix("").as_posix().replace("/", "."): path
        for path in sorted(source.rglob("*.lua"))
    }
    if "init" not in modules:
        raise SystemExit("driver Lua entrypoint is missing")
    reachable: set[str] = set()
    pending = ["init"]
    while pending:
        module = pending.pop()
        if module in reachable:
            continue
        path = modules[module]
        reachable.add(module)
        text = path.read_text(encoding="utf-8")
        dependencies = STATIC_REQUIRE_RE.findall(text) + PCALL_REQUIRE_RE.findall(text)
        for dependency in dependencies:
            if dependency in modules and dependency not in reachable:
                pending.append(dependency)
    removed = []
    for module, path in modules.items():
        if module not in reachable:
            removed.append(module)
            path.unlink()
    return tuple(sorted(removed))


def minify_driver_sources(source: Path) -> None:
    script = ROOT / "scripts" / "minify_driver.js"
    dependency = ROOT / "node_modules" / "luaparse" / "luaparse.js"
    if not dependency.is_file():
        raise SystemExit(
            "SmartThings build dependency missing; run: npm ci --prefix smartthings-edge"
        )
    run("node", str(script), str(source))


def driver_package_size(driver: Path) -> int:
    return sum(path.stat().st_size for path in driver.rglob("*") if path.is_file())


def content_manifest(root: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != "BUILD-MANIFEST.json":
            result[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def prepare_output_directory(build: Path) -> None:
    dangerous = {Path("/"), Path.home().resolve(), ROOT.resolve(), ROOT.parent.resolve()}
    if build in dangerous or build in ROOT.resolve().parents or len(build.parts) < 3:
        raise SystemExit(f"refusing unsafe output directory: {build}")
    if build.is_symlink():
        raise SystemExit("refusing symlink output directory")
    if not build.exists():
        return
    if not build.is_dir():
        raise SystemExit("output exists and is not a directory")
    entries = list(build.iterdir())
    if not entries:
        build.rmdir()
        return
    marker = build / "BUILD-MANIFEST.json"
    try:
        manifest = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit("refusing to overwrite output without a valid generated manifest") from exc
    if manifest.get("schema") not in {1, 2} or manifest.get("generator") != GENERATOR_ID:
        raise SystemExit("refusing to overwrite output not owned by this generator")
    shutil.rmtree(build)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--namespace", required=True, help="namespace owned by the logged-in SmartThings account")
    parser.add_argument("--ca-cert", required=True, type=Path, help="public product Root CA PEM")
    parser.add_argument("--output", type=Path, default=ROOT / "build",
                        help="generated output root (default: ignored smartthings-edge/build)")
    parser.add_argument(
        "--integration-test-only",
        action="store_true",
        help="brand an isolated private-channel package as non-production",
    )
    parser.add_argument("--cancel-owner-request", "--cancel-revoke-request", dest="cancel_owner_request", type=Path,
                        help="explicit owner recovery plan JSON; integration packages only")
    parser.add_argument("--timing-diagnostics", choices=("off", "summary", "frames"), default="off",
                        help="optional CPU summary every 30s or detailed frame timing (default: off)")
    parser.add_argument("--failure-diagnostics", action="store_true",
                        help="persist a bounded incident journal and replay it on Bridge refresh")
    args = parser.parse_args()
    build = args.output.resolve()
    cancellation = None
    if args.cancel_owner_request:
        if not args.integration_test_only:
            raise SystemExit("owner recovery plan requires --integration-test-only")
        cancellation = json.loads(args.cancel_owner_request.read_text())
        if (not isinstance(cancellation, dict)
                or set(cancellation) not in ({"board_id", "created_ms", "verification_code"},
                                            {"board_id", "created_ms", "verification_code", "operation"})
                or not isinstance(cancellation.get("operation", "revoke"), str)
                or cancellation.get("operation", "revoke") not in {"revoke", "setThreshold", "deleteRegistration"}
                or not isinstance(cancellation["board_id"], str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{21}[AQgw]", cancellation["board_id"])
                or not isinstance(cancellation["created_ms"], str)
                or not re.fullmatch(r"[1-9][0-9]{0,19}", cancellation["created_ms"])
                or not isinstance(cancellation["verification_code"], str)
                or not re.fullmatch(r"[0-9a-f]{12}", cancellation["verification_code"])):
            raise SystemExit("invalid owner cancellation plan")

    if not NAMESPACE_RE.fullmatch(args.namespace) or args.namespace in {"smartthings", "__NAMESPACE__"}:
        raise SystemExit("namespace must be the account-owned value reported by capabilities:namespaces")
    ca_text = assert_public_certificate(args.ca_cert, "CA certificate")
    if "CA:TRUE" not in ca_text:
        raise SystemExit("CA certificate must have Basic Constraints CA:TRUE")
    if "Certificate Sign" not in ca_text:
        raise SystemExit("CA certificate must permit certificate signing")
    if args.ca_cert.read_text(encoding="ascii").count("-----BEGIN CERTIFICATE-----") != 1:
        raise SystemExit("CA certificate input must contain exactly one public Root CA certificate")
    run("openssl", "verify", "-CAfile", str(args.ca_cert), str(args.ca_cert))

    certificate = args.ca_cert.resolve()
    if certificate == build or build in certificate.parents:
        raise SystemExit("certificate input must be outside the generated output")
    prepare_output_directory(build)
    shutil.copytree(ROOT / "driver", build / "driver")
    # The LAN 2.1 runtime consumes the same generated constants as firmware,
    # Android, the reference oracle, and the contract tests.  Keep the
    # generated file out of the hand-maintained driver tree, but copy it into
    # every deterministic package before hashing the build manifest.
    shutil.copyfile(
        ROOT.parent / "protocol" / "generated" / "lua" / "edge_protocol_contract.lua",
        build / "driver" / "src" / "protocol_contract.lua",
    )
    shutil.copytree(ROOT / "capabilities", build / "capabilities")
    generate_phone_capabilities(build / "capabilities")
    shutil.copyfile(args.ca_cert, build / "driver" / "src" / "board-root-ca.pem")
    replacements = {
        "__NAMESPACE__": args.namespace,
        "__CA_CERT_SHA256__": certificate_fingerprint(args.ca_cert),
    }
    replace_tokens(build, replacements)
    if args.integration_test_only:
        brand_integration_package(build)
    config = build / "driver" / "src" / "config.lua"
    diagnostics = {"off": "false", "summary": '"summary"', "frames": "true"}[args.timing_diagnostics]
    config.write_text(config.read_text().replace(
        "timing_diagnostics = false", "timing_diagnostics = " + diagnostics).replace(
        "failure_diagnostics = false", "failure_diagnostics = " + str(args.failure_diagnostics).lower()))
    if cancellation:
        config = build / "driver" / "src" / "config.lua"
        source = config.read_text()
        marker = "owner_cancellation = false,"
        if source.count(marker) != 1:
            raise SystemExit("owner cancellation default missing")
        fields = ", ".join(json.dumps(value) for value in (
            cancellation["board_id"], cancellation["created_ms"],
            cancellation["verification_code"], cancellation.get("operation", "revoke")))
        config.write_text(source.replace(marker, "owner_cancellation = {" + fields + "},"))
    removed_modules = prune_unreachable_lua_modules(build / "driver" / "src")
    if "domain.legacy_state_reader" in removed_modules:
        raise SystemExit("required identity-bound legacy migration reader is unreachable")
    minify_driver_sources(build / "driver" / "src")
    package_bytes = driver_package_size(build / "driver")
    allowed_bytes = DRIVER_PACKAGE_MAX_BYTES - DRIVER_PACKAGE_REQUIRED_HEADROOM_BYTES
    if package_bytes > allowed_bytes:
        raise SystemExit(
            "driver package exceeds the release budget: "
            f"{package_bytes} > {allowed_bytes} bytes "
            f"({DRIVER_PACKAGE_REQUIRED_HEADROOM_BYTES} bytes required headroom)"
        )
    source_bytes = driver_package_size(build / "driver" / "src")
    allowed_source_bytes = DRIVER_SOURCE_MAX_BYTES - DRIVER_SOURCE_REQUIRED_HEADROOM_BYTES
    if source_bytes > allowed_source_bytes:
        raise SystemExit(
            "driver source exceeds the Hub download budget: "
            f"{source_bytes} > {allowed_source_bytes} bytes "
            f"({DRIVER_SOURCE_REQUIRED_HEADROOM_BYTES} bytes required headroom)"
        )
    manifest = {
        "schema": 2,
        "generator": GENERATOR_ID,
        "namespace": args.namespace,
        "distributionVariant": "integration" if args.integration_test_only else "production",
        "mdnsService": "_rangelink-test._tcp" if args.integration_test_only else "_uwb-access._tcp",
        "timingDiagnostics": args.timing_diagnostics,
        "failureDiagnostics": args.failure_diagnostics,
        "caCertificateSha256": replacements["__CA_CERT_SHA256__"],
        "packageBytes": package_bytes,
        "sourceBytes": source_bytes,
        "files": content_manifest(build),
    }
    # `json.dumps` never emits CR, so encoding the exact string keeps the
    # manifest byte-identical across interpreters without the 3.10-only
    # `newline=` keyword.
    (build / "BUILD-MANIFEST.json").write_bytes(
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "validate_package.py"), str(build)], check=False
    )
    if result.returncode:
        return result.returncode
    print(
        f"prepared deterministic content under {build} "
        f"({package_bytes} package bytes; {source_bytes} source bytes, "
        f"{DRIVER_SOURCE_MAX_BYTES - source_bytes} bytes Hub headroom)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
