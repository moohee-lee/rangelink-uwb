#!/usr/bin/env python3
"""Fail closed on placeholders, insecure TLS, private keys, and profile drift."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

TOKEN_RE = re.compile(r"__[A-Z0-9_]+__")
PEER_DISABLED_RE = re.compile(r"verify\s*=\s*['\"]none['\"]", re.IGNORECASE)
PEER_REQUIRED_RE = re.compile(r"verify\s*=\s*['\"]peer['\"]", re.IGNORECASE)
LEGACY_RUNTIME_FILES = {
    "child_manager.lua", "connection.lua", "eventing.lua", "freshness.lua",
    "pairing_status.lua", "pairing_store.lua", "processor.lua",
    "state_store.lua", "tls_gate.lua",
}
DRIVER_PACKAGE_MAX_BYTES = 655_360
DRIVER_PACKAGE_REQUIRED_HEADROOM_BYTES = 8_192
DRIVER_SOURCE_MAX_BYTES = 524_288
DRIVER_SOURCE_REQUIRED_HEADROOM_BYTES = 2_048


def validate_capability_translations(root: Path) -> None:
    capabilities = root / "capabilities"
    if not capabilities.is_dir():
        fail("capability directory is missing")
    for capability in sorted(capabilities.iterdir()):
        if not capability.is_dir():
            continue
        definition_path = capability / "definition.json"
        if not definition_path.is_file():
            fail(f"capability definition is missing: {capability.name}")
        definition = json.loads(definition_path.read_text(encoding="utf-8"))
        attributes = definition.get("attributes", {})
        for locale in ("en", "ko"):
            translation_path = capability / "translations" / f"{locale}.json"
            if not translation_path.is_file():
                fail(f"capability translation is missing: {capability.name}/{locale}")
            translation = json.loads(translation_path.read_text(encoding="utf-8"))
            if translation.get("tag") != locale:
                fail(f"capability translation tag mismatch: {capability.name}/{locale}")
            translated_attributes = translation.get("attributes", {})
            for attribute_name, attribute in attributes.items():
                value_schema = (
                    attribute.get("schema", {})
                    .get("properties", {})
                    .get("value", {})
                )
                enum_values = value_schema.get("enum")
                if enum_values is None:
                    continue
                translated_values = (
                    translated_attributes.get(attribute_name, {})
                    .get("i18n", {})
                    .get("value")
                )
                if not isinstance(translated_values, dict):
                    fail(
                        "enum translation must contain i18n.value: "
                        f"{capability.name}/{locale}/{attribute_name}"
                    )
                if set(translated_values) != set(enum_values):
                    fail(
                        "enum translation values differ from the definition: "
                        f"{capability.name}/{locale}/{attribute_name}"
                    )
                if any(
                    not isinstance(item, dict) or not isinstance(item.get("label"), str)
                    or not item["label"].strip()
                    for item in translated_values.values()
                ):
                    fail(
                        "enum translation labels must be non-empty strings: "
                        f"{capability.name}/{locale}/{attribute_name}"
                    )


def fail(message: str) -> None:
    raise SystemExit(f"validation failed: {message}")


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else fail("usage: validate_package.py BUILD_ROOT")
    driver = root / "driver"
    ca_certificate = driver / "src" / "board-root-ca.pem"
    for required in (driver / "config.yml", driver / "src" / "init.lua", ca_certificate):
        if not required.is_file(): fail(f"missing {required}")
    for name in LEGACY_RUNTIME_FILES:
        if (driver / "src" / name).exists():
            fail(f"legacy alternate runtime must not be packaged: {name}")
    if not (driver / "src" / "domain" / "legacy_state_reader.lua").is_file():
        fail("identity-bound legacy migration reader is required")
    if (driver / "src" / "expected-board-cert.pem").exists():
        fail("per-board leaf certificates must not be packaged in the product driver")
    all_text = ""
    for path in sorted(root.rglob("*")):
        if not path.is_file(): continue
        raw = path.read_bytes()
        if b"PRIVATE KEY" in raw: fail(f"private-key material is forbidden: {path}")
        try: text = raw.decode("utf-8")
        except UnicodeDecodeError: continue
        all_text += "\n" + text
        if TOKEN_RE.search(text): fail(f"unresolved template token in {path}")
        if PEER_DISABLED_RE.search(text) or ("verify" + "_none") in text.lower():
            fail(f"disabled TLS peer verification in {path}")
        if path.suffix == ".json":
            try: json.loads(text)
            except json.JSONDecodeError as exc: fail(f"invalid JSON {path}: {exc}")
    if not PEER_REQUIRED_RE.search(all_text):
        fail("driver must require TLS peer verification")
    validate_capability_translations(root)
    if "getpeercertificate" not in all_text or not re.search(r":extensions\s*\(\s*\)", all_text):
        fail("driver must inspect the CA-verified peer certificate")
    if "urn:uwb-board:" not in all_text or "uniformResourceIdentifier" not in all_text:
        fail("driver must bind each peer certificate URI SAN to its discovered board ID")
    package_bytes = sum(path.stat().st_size for path in driver.rglob("*") if path.is_file())
    allowed_bytes = DRIVER_PACKAGE_MAX_BYTES - DRIVER_PACKAGE_REQUIRED_HEADROOM_BYTES
    if package_bytes > allowed_bytes:
        fail(
            f"driver package exceeds release budget: {package_bytes} > {allowed_bytes} bytes"
        )
    source_bytes = sum(path.stat().st_size for path in (driver / "src").rglob("*") if path.is_file())
    allowed_source_bytes = DRIVER_SOURCE_MAX_BYTES - DRIVER_SOURCE_REQUIRED_HEADROOM_BYTES
    if source_bytes > allowed_source_bytes:
        fail(
            f"driver source exceeds Hub download budget: {source_bytes} > {allowed_source_bytes} bytes"
        )
    pending = (driver / "profiles" / "uwb-registration-pending.yml").read_text()
    approved = (driver / "profiles" / "uwb-registration-approved.yml").read_text()
    terminal = (driver / "profiles" / "uwb-registration-terminal.yml").read_text()
    bridge = (driver / "profiles" / "uwb-bridge.yml").read_text()
    if "presenceSensor" in pending + approved + bridge:
        fail("distance measurement profiles must omit presenceSensor")
    for capability in ("refresh", "healthCheck", ".registrationStatus", ".registrationManagement", ".rangingStatus"):
        if capability not in approved: fail(f"approved profile missing {capability}")
    if ".registrationStatus" not in pending or ".registrationApproval" not in pending:
        fail("pending profile must expose read-only status and pending-only actions")
    if "presenceSensor" in terminal or ".rangingStatus" in terminal \
            or ".registrationStatus" not in terminal \
            or ".registrationApproval" in terminal \
            or ".registrationManagement" in terminal:
        fail("terminal profile capability boundary is invalid")
    if ".registrationControl" in pending + approved + terminal:
        fail("legacy all-state registration controls must not be exposed by production profiles")
    if ".pairingStatus" not in bridge:
        fail("bridge profile must expose pairing status")
    if "physicalClaimCode" in bridge:
        fail("button pairing must not require a manual claim preference")
    if ".rangelinkPhoneDirectory" not in bridge or "registrationPassword" not in bridge:
        fail("bridge phone management must use the separate capability and password preference")
    if any(name in bridge for name in ("wifiPowerMode", "wifiPowerPeriodMinutes", "wifiPowerActiveSeconds")):
        fail("save-only Wi-Fi policy must not expose legacy power preferences")
    if "stringType: password" not in bridge:
        fail("registration password must retain the platform password input type")
    if not re.search(r"distance_emit_interval_ms\s*=\s*500\b", all_text) \
            or not re.search(r"detail_emit_interval_ms\s*=\s*5000", all_text):
        fail("signed distances require a 500ms limit and separate five-second diagnostics")
    if "ranging.sample" not in all_text \
            or "TELEMETRY_RECEIVED" not in all_text \
            or "authorize_telemetry" not in all_text:
        fail("production actor telemetry authorization path is incomplete")
    for field in ("pairingCredentialId", "sessionNonce", "messageId", "correlationId", "expiresAtMs"):
        if field not in all_text: fail(f"canonical LAN envelope field missing: {field}")
    if re.search(r"pairingToken\s*=\s*[A-Za-z_][A-Za-z0-9_]*\.credential_material", all_text):
        fail("raw pairing token must never be reconstructed into hello.request")
    if not re.search(r"controllerProof\s*=\s*string\.rep\s*\(\s*['\"]A['\"]\s*,\s*43\s*\)", all_text) \
            or "controller_challenge_proof_domain" not in all_text \
            or not re.search(r"credential_kind\s*=\s*['\"]proof_key['\"]", all_text):
        fail("exact-wire controller-proof hello construction is incomplete")
    ca_text = subprocess.run(
        ["openssl", "x509", "-in", str(ca_certificate), "-noout", "-text"],
        check=True, capture_output=True, text=True,
    ).stdout
    if "CA:TRUE" not in ca_text: fail("packaged trust anchor must be a CA certificate")
    if "Certificate Sign" not in ca_text: fail("packaged trust anchor cannot sign certificates")
    fingerprint_output = subprocess.run(
        ["openssl", "x509", "-in", str(ca_certificate), "-noout", "-fingerprint", "-sha256"],
        check=True, capture_output=True, text=True,
    ).stdout
    ca_fingerprint = re.sub(r"[^0-9A-Fa-f]", "", fingerprint_output.split("=", 1)[-1]).upper()
    if ca_fingerprint not in (driver / "src" / "config.lua").read_text():
        fail("configured product CA fingerprint does not match the packaged trust anchor")
    subprocess.run(
        ["openssl", "verify", "-CAfile", str(ca_certificate), str(ca_certificate)],
        check=True, capture_output=True,
    )
    print("SmartThings Edge package validation passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
