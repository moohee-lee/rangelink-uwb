#!/usr/bin/env python3
"""Fail-closed checks for RangeLink production sources and built artifacts."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib
import io
import json
import os
import re
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


ROOT = Path(__file__).resolve().parents[1]
FIRMWARE_SCRIPTS = ROOT / "firmware/scripts"
TRUSTED_FIRMWARE_MODULES = (
    "factory_dry_run_common",
    "ninja_deps_v4",
    "product_trust_anchor",
    "ota_release_common",
    "scons_execution_trace",
    "scons_execution_trace_consumer",
    "production_build_contract",
    "check_build_flash_layout",
    "verify_production_role_pair",
    "verify_production_role_triad",
)
RELEASE_SPEC_MAX_BYTES = 128 * 1024
ARTIFACT_WORKER_SCHEMA = "rangelink.production-artifact-worker.v1"
ARTIFACT_WORKER_MAX_BYTES = 64 * 1024

TEXT_SUFFIXES = {
    ".c", ".cc", ".cpp", ".h", ".hpp", ".java", ".kt", ".kts", ".lua",
    ".py", ".sh", ".xml", ".yml", ".yaml", ".json", ".gradle", ".ini",
    ".properties", ".csv",
}

EXCLUDED_PARTS = {
    ".git", ".gradle", ".gradle-integration", ".gradle-local", ".idea",
    ".integration-pio", ".pio", ".deps", ".venv", "build",
    "build-integration", "artifacts", "__pycache__", "node_modules",
    "managed_components",
}

# These markers are exact legacy/product-assumption residue. Generic words such
# as "static" are not banned because production code must explicitly reject a
# diagnostic authentication mode.
# Textual identifiers are safe to search in arbitrary archive members. Short
# byte fixtures are not: DEX headers/opcodes and dependency constants can
# contain the same four/eight bytes by coincidence (for example the Android UWB
# dependency's default session key). Source-set ownership plus the R8 mapping
# below provide deterministic isolation without treating random binary bytes as
# symbols.
FORBIDDEN_PRODUCT_TEXT_MARKERS = (
    b"com.astrix.uwbmvp",
    b"LegacyCh9P11InteropFixture",
    b"LegacyV1OobProtocol",
    b"LegacyV1BleOobClient",
    b"LegacyV1UwbRangingController",
    b"DW3000-UWB-MVP",
    b"Galaxy S25",
    b"S25 Ultra",
    b"S25U",
    b"0x12345678",
    b"STATIC_STS_KEY_INFO",
    b"7a0a0001-7e6d-4f42-9a39-54b83f134001",
)

FORBIDDEN_PRODUCTION_SOURCE_REGEXES = (
    re.compile(r"\bGalaxy\b", re.IGNORECASE),
    re.compile(r"\bSamsung\b", re.IGNORECASE),
    re.compile(r"\bS25(?:U|\s*Ultra)?\b", re.IGNORECASE),
    re.compile(r"\bUWB[ _-]*MVP\b", re.IGNORECASE),
    re.compile(r"com\.astrix\.uwbmvp", re.IGNORECASE),
    re.compile(r"\b0x12345678\b", re.IGNORECASE),
    re.compile(r"7a0a0001-7e6d-4f42-9a39-54b83f134001", re.IGNORECASE),
    re.compile(r"\bSTATIC_STS_KEY_INFO\b"),
)

PRIVATE_SECRET_REGEXES = (
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY-----"
    ),
    re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    re.compile(
        r"\b(?:wifi_?psk|wifi_?password)\s*[:=]\s*"
        r"(?:\"[^\"\r\n]{8,}\"|'[^'\r\n]{8,}')",
        re.IGNORECASE,
    ),
)

PRODUCTION_LOG_SINK_REGEX = re.compile(
    r"\b(?:Serial\.(?:print|println|printf|printf_P|write)|ESP_LOG[A-Z0-9_]*|"
    r"(?:std::)?(?:printf|fprintf)|(?:android\.util\.)?Log\.[vdiew]|"
    r"(?:android\.util\.)?Log\.(?:wtf|println)|"
    r"__android_log_print|"
    r"System\.(?:out|err)\.(?:print|println|printf)|Timber\.[vdiew]|"
    r"(?:log|logger)\.at(?:trace|debug|info|warn|error)\(\)\.log|"
    r"(?:log|logger)\.(?:trace|debug|info|warn|error)|"
    r"kotlin\.io\.(?:print|println)|(?<![.\w])(?:print|println))\s*\(",
    re.IGNORECASE,
)

PRODUCTION_LOG_STREAM_REGEX = re.compile(
    r"\bstd::(?:cout|cerr|clog)\s*<<",
)

LOG_LITERAL_SECRET_REGEX = re.compile(
    r"\b((?:wifi[ _-]*)?(?:password|passphrase|psk)|token|secret|credential)"
    r"\s*[:=]\s*(?![%$<{])([A-Za-z0-9][A-Za-z0-9._/@+!-]{3,})",
    re.IGNORECASE,
)

# Identifier *segments* are matched after snake_case and camelCase splitting;
# exact-name matching is intentionally insufficient because names such as
# deviceAlias, wifiSsid and distanceMeters carry the same protected data.
SENSITIVE_LOG_SEGMENTS = {
    "alias",
    "credential",
    "distance",
    "fingerprint",
    "nonce",
    "password",
    "passphrase",
    "plaintext",
    "psk",
    "psts",
    "ssid",
    "secret",
    "token",
    "verifier",
}

# Metadata about a protected value is allowed when the value itself is not
# emitted (for example tokenCount or distanceUnavailableReason).
SAFE_LOG_METADATA_SEGMENTS = {
    "available",
    "count",
    "enabled",
    "kind",
    "length",
    "reason",
    "size",
    "status",
    "type",
    "unavailable",
    "valid",
}

# Production logging is deny-by-default for non-literal data. These are the
# only coarse status/error symbols currently approved at a sink; this also
# catches generic aliases such as `value` used inside logging wrappers.
APPROVED_LOG_IDENTIFIERS = {
    "TAG",
    "err",
    "false",
    "int",
    "long",
    "nullptr",
    "queue_err",
    "request_err",
    "runtime_gate",
    "size_t",
    "static_cast",
    "toHex",
    "toString",
    "tostring",
    "true",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "uint8_t",
    "unsigned",
    # Numeric allocator capacity diagnostics. Arguments are still scanned, so
    # nesting a secret expression in one of these calls remains forbidden.
    "heap_caps_get_free_size",
    "heap_caps_get_largest_free_block",
    "uxTaskGetStackHighWaterMark",
    "MALLOC_CAP_8BIT",
    "MALLOC_CAP_INTERNAL",
    "MALLOC_CAP_SPIRAM",
}

SENSITIVE_LOG_COMPOUNDS = {
    frozenset(("authentication", "key")),
    frozenset(("claim", "code")),
    frozenset(("private", "key")),
    frozenset(("raw", "transcript")),
    frozenset(("rx", "body")),
    frozenset(("session", "key")),
    frozenset(("sts", "v")),
    frozenset(("tx", "buffer")),
}


@dataclass(frozen=True)
class Failure:
    check: str
    detail: str


@dataclass(frozen=True)
class ProductionArtifactInputs:
    """Explicit authority inputs for one isolated three-role build set."""

    role1_release_spec: Path
    role1_output: Path
    role2_release_spec: Path
    role2_output: Path
    role3_release_spec: Path
    role3_output: Path
    triad_receipt: Path


class ProductionArtifactValidationError(RuntimeError):
    """An authenticated artifact set could not be consumed fail-closed."""


@dataclass(frozen=True)
class _PublishedOutputSnapshot:
    root: Path
    root_status: tuple[int, ...]
    file_statuses: dict[str, tuple[int, ...]]
    artifact_receipts: dict[str, dict[str, object]]
    firmware: bytes


@dataclass(frozen=True)
class _ReleaseSpecSnapshot:
    value: bytes
    status: tuple[int, ...]
    sha256: str


def iter_repository_text_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(ROOT)
        if any(part in EXCLUDED_PARTS for part in relative.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {"Makefile"}:
            continue
        files.append(path)
    return sorted(files)


def production_owned_files() -> list[Path]:
    roots = (
        ROOT / "android/app/src/main",
        ROOT / "android/app/src/production",
        ROOT / "firmware/src/production",
        ROOT / "firmware/lib/rangelink_core",
        ROOT / "firmware/lib/rangelink_production",
        ROOT / "smartthings-edge/driver",
    )
    files: list[Path] = []
    for source_root in roots:
        if not source_root.exists():
            continue
        for path in source_root.rglob("*"):
            if path.is_file() and path.suffix.lower() in TEXT_SUFFIXES:
                files.append(path)
    production_main = ROOT / "firmware/src/production_main.cpp"
    if production_main.is_file():
        files.append(production_main)
    return sorted(files)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def source_language(source_kind: str) -> str:
    suffix = source_kind.lower()
    if suffix in {".kt", ".kts"}:
        return "kotlin"
    if suffix == ".lua":
        return "lua"
    if suffix in {".py", ".sh", ".yml", ".yaml", ".properties", ".ini"}:
        return "hash"
    if suffix in {".xml"}:
        return "xml"
    return "c_like"


def mask_non_code(
    text: str,
    *,
    mask_strings: bool = True,
    source_kind: str = ".cpp",
) -> str:
    """Mask comments and optionally literals while preserving byte offsets."""
    output = list(text)
    cursor = 0
    length = len(text)
    language = source_language(source_kind)

    def blank(start: int, end: int) -> None:
        for index in range(start, end):
            if output[index] not in {"\n", "\r"}:
                output[index] = " "

    while cursor < length:
        if language == "xml" and text.startswith("<!--", cursor):
            end = text.find("-->", cursor + 4)
            end = length if end < 0 else end + 3
            blank(cursor, end)
            cursor = end
            continue
        if language == "lua" and text.startswith("--[", cursor):
            long_comment = re.match(r"--\[(=*)\[", text[cursor:])
            if long_comment is not None:
                closing = "]" + long_comment.group(1) + "]"
                body_start = cursor + long_comment.end()
                end = text.find(closing, body_start)
                end = length if end < 0 else end + len(closing)
                blank(cursor, end)
                cursor = end
                continue
        if ((language in {"c_like", "kotlin"} and
             text.startswith("//", cursor)) or
                (language == "lua" and text.startswith("--", cursor))):
            end = text.find("\n", cursor + 2)
            if end < 0:
                end = length
            blank(cursor, end)
            cursor = end
            continue
        if language in {"c_like", "kotlin"} and text.startswith("/*", cursor):
            end = text.find("*/", cursor + 2)
            end = length if end < 0 else end + 2
            blank(cursor, end)
            cursor = end
            continue
        if language == "hash" and text[cursor] == "#":
            end = text.find("\n", cursor + 1)
            if end < 0:
                end = length
            blank(cursor, end)
            cursor = end
            continue

        if language == "c_like":
            raw_string = re.match(
                r'(?:u8|u|U|L)?R"([^ ()\\\t\r\n]{0,16})\(',
                text[cursor:],
            )
            if raw_string is not None:
                closing = ")" + raw_string.group(1) + '"'
                body_start = cursor + raw_string.end()
                end = text.find(closing, body_start)
                end = length if end < 0 else end + len(closing)
                if mask_strings:
                    blank(cursor, end)
                cursor = end
                continue

        start = cursor
        if language == "c_like":
            prefix = re.match(r"(?:u8|u|U|L)(?=[\"'])", text[cursor:])
            if prefix is not None:
                cursor += prefix.end()

        quote = ""
        if text.startswith('"""', cursor) or text.startswith("'''", cursor):
            quote = text[cursor:cursor + 3]
        elif text[cursor] in {'"', "'"}:
            quote = text[cursor]
        if language == "lua" and text[cursor] == "[":
            long_string = re.match(r"\[(=*)\[", text[cursor:])
            if long_string is not None:
                quote = long_string.group(0)
        if not quote:
            cursor = start + 1
            continue

        cursor += len(quote)
        if language == "lua" and quote.startswith("["):
            equals = quote[1:-1]
            closing = "]" + equals + "]"
            end = text.find(closing, cursor)
            cursor = length if end < 0 else end + len(closing)
        elif len(quote) == 3:
            end = text.find(quote, cursor)
            cursor = length if end < 0 else end + len(quote)
        else:
            escaped = False
            while cursor < length:
                character = text[cursor]
                cursor += 1
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == quote:
                    break
        if mask_strings:
            blank(start, cursor)

    return "".join(output)


def iter_log_call_arguments(
    text: str,
    source_kind: str = ".cpp",
) -> list[tuple[int, str]]:
    """Return real, balanced log calls while ignoring comments/literals."""
    calls: list[tuple[int, str]] = []
    code = mask_non_code(text, source_kind=source_kind)
    for match in PRODUCTION_LOG_SINK_REGEX.finditer(code):
        cursor = match.end()
        arguments_start = cursor
        depth = 1
        while cursor < len(text) and depth:
            character = code[cursor]
            if character == "(":
                depth += 1
            elif character == ")":
                depth -= 1
            cursor += 1
        if depth == 0:
            calls.append((match.start(), text[arguments_start:cursor - 1]))
    for match in PRODUCTION_LOG_STREAM_REGEX.finditer(code):
        cursor = match.end()
        end = cursor
        while end < len(code) and code[end] not in {";", "\n", "\r"}:
            end += 1
        calls.append((match.start(), text[cursor:end]))
    return sorted(calls)


def semantic_identifier_segments(identifier: str) -> set[str]:
    words = re.findall(
        r"[A-Z]+(?=[A-Z][a-z]|[0-9]|$)|[A-Z]?[a-z]+|[0-9]+",
        identifier.replace("_", " "),
    )
    return {word.lower() for word in words}


def sensitive_log_identifier(identifier: str) -> bool:
    segments = semantic_identifier_segments(identifier)
    if segments & SAFE_LOG_METADATA_SEGMENTS:
        return False
    if segments & SENSITIVE_LOG_SEGMENTS:
        return True
    return any(compound <= segments for compound in SENSITIVE_LOG_COMPOUNDS)


def approved_log_identifier(identifier: str) -> bool:
    if identifier in APPROVED_LOG_IDENTIFIERS:
        return True
    segments = semantic_identifier_segments(identifier)
    return bool(segments & SAFE_LOG_METADATA_SEGMENTS)


def sensitive_log_identifiers(
    arguments: str,
    source_kind: str = ".cpp",
) -> list[str]:
    # Preserve Kotlin/Java-style interpolation, but remove comments first so a
    # review note containing "$deviceAlias" cannot manufacture a finding.
    comment_free = mask_non_code(
        arguments, mask_strings=False, source_kind=source_kind)
    interpolated = re.findall(
        r"\$(?:\{\s*([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|"
        r"([A-Za-z_][A-Za-z0-9_]*))",
        comment_free,
    )
    found: set[str] = set()
    for field, value in LOG_LITERAL_SECRET_REGEX.findall(comment_free):
        if value.lower() not in {
                "hidden", "masked", "none", "redacted", "unknown"}:
            normalized = re.sub(r"[^A-Za-z0-9]+", "_", field).strip("_")
            found.add(f"literal_{normalized.lower()}")
    for braced, plain in interpolated:
        identifier = braced or plain
        if sensitive_log_identifier(identifier) or not approved_log_identifier(
                identifier):
            found.add(identifier)

    # Literal text never represents a value flowing into a log sink. Member
    # expressions remain tokenized, so fingerprint.toHex() is caught through
    # its semantic "fingerprint" segment.
    without_strings = mask_non_code(arguments, source_kind=source_kind)
    for identifier in re.findall(
        r"\b[A-Za-z_][A-Za-z0-9_]*\b", without_strings
    ):
        if sensitive_log_identifier(identifier) or not approved_log_identifier(
                identifier):
            found.add(identifier)
    return sorted(found)


def check_no_committed_private_secrets() -> list[Failure]:
    failures: list[Failure] = []
    for path in iter_repository_text_files():
        text = read_text(path)
        for pattern in PRIVATE_SECRET_REGEXES:
            if pattern.search(text):
                failures.append(Failure(
                    "secret-scan",
                    f"private credential pattern {pattern.pattern!r} in {path.relative_to(ROOT)}",
                ))
    return failures


def check_no_sensitive_production_logging() -> list[Failure]:
    failures: list[Failure] = []
    # Approvals bind the complete reviewed expression to its owning source.
    # Do not globally allow generic names such as context, request or bytes.
    approvals = load_numeric_log_approvals()
    for path in production_owned_files():
        text = read_text(path)
        source_kind = path.suffix.lower()
        for offset, arguments in iter_log_call_arguments(text, source_kind):
            identifiers = sensitive_log_identifiers(arguments, source_kind)
            if not identifiers:
                continue
            if approved_numeric_log_call(
                path.relative_to(ROOT).as_posix(), arguments, identifiers, approvals
            ):
                continue
            line = text.count("\n", 0, offset) + 1
            failures.append(Failure(
                "sensitive-production-log",
                f"forbidden log argument(s) {', '.join(identifiers)} in "
                f"{path.relative_to(ROOT)}:{line}",
            ))
    return failures


def load_numeric_log_approvals() -> frozenset[tuple[str, str]]:
    policy = json.loads(Path(__file__).with_name("production_log_policy.json").read_text())
    if set(policy) != {"schema", "calls"} or policy["schema"] != 1:
        raise ValueError("invalid numeric logging policy schema")
    calls: set[tuple[str, str]] = set()
    for item in policy["calls"]:
        if (set(item) != {"path", "arguments", "classification"}
                or item["classification"] != "public-numeric-runtime-metadata"
                or not isinstance(item["path"], str)
                or Path(item["path"]).is_absolute()
                or ".." in Path(item["path"]).parts
                or not isinstance(item["arguments"], str)):
            raise ValueError("invalid numeric logging approval")
        entry = (item["path"], item["arguments"].strip())
        if entry in calls:
            raise ValueError("duplicate numeric logging approval")
        calls.add(entry)
    return frozenset(calls)


def approved_numeric_log_call(
    relative: str, arguments: str, identifiers: list[str],
    approvals: frozenset[tuple[str, str]],
) -> bool:
    # A review record can never exempt a recognized secret, PII or literal.
    if any(identifier.startswith("literal_") or sensitive_log_identifier(identifier)
           for identifier in identifiers):
        return False
    return (relative, arguments.strip()) in approvals


def product_marker_view(path: Path, text: str) -> str:
    # SmartThings' published Android package is an interoperability target,
    # not a handset-manufacturer branch. Exempt only these exact API uses.
    relative = path.relative_to(ROOT).as_posix()
    approved = {
        "android/app/src/main/AndroidManifest.xml":
            '<package android:name="com.samsung.android.oneconnect" />',
        "android/app/src/main/java/com/astrix/rangelink/MainActivity.kt":
            'packageManager.getLaunchIntentForPackage("com.samsung.android.oneconnect")',
    }.get(relative)
    return text.replace(approved, " " * len(approved)) if approved else text


def check_production_source_markers() -> list[Failure]:
    failures: list[Failure] = []
    for path in production_owned_files():
        text = product_marker_view(path, read_text(path))
        for pattern in FORBIDDEN_PRODUCTION_SOURCE_REGEXES:
            match = pattern.search(text)
            if match:
                line = text.count("\n", 0, match.start()) + 1
                failures.append(Failure(
                    "product-neutral-source",
                    f"{pattern.pattern!r} in {path.relative_to(ROOT)}:{line}",
                ))

    main_manifest = ROOT / "android/app/src/main/AndroidManifest.xml"
    if main_manifest.exists():
        manifest = read_text(main_manifest)
        uwb_declaration = re.search(
            r"<uses-feature\b(?=[^>]*android:name=[\"']android\.hardware\.uwb[\"'])"
            r"(?=[^>]*android:required=[\"']false[\"'])[^>]*/?>",
            manifest,
            re.DOTALL,
        )
        if uwb_declaration is None:
            failures.append(Failure(
                "optional-uwb",
                "main Android manifest must declare android.hardware.uwb required=false",
            ))
        for permission in (
            "android.permission.CHANGE_NETWORK_STATE",
            "android.permission.NEARBY_WIFI_DEVICES",
            "android.permission.ACCESS_LOCAL_NETWORK",
        ):
            if re.search(
                rf"<uses-permission\b[^>]*android:name=[\"']{re.escape(permission)}[\"']",
                manifest,
                re.DOTALL,
            ) is None:
                failures.append(Failure(
                    "android-network-permission",
                    f"main Android manifest must declare {permission}",
                ))

    diagnostic_fixture = ROOT / (
        "android/app/src/diagnostic/java/com/astrix/rangelink/legacy/"
        "LegacyCh9P11InteropFixture.kt"
    )
    if not diagnostic_fixture.is_file():
        failures.append(Failure(
            "legacy-isolation",
            "byte-exact legacy fixture is missing from the diagnostic source set",
        ))
    return failures


def artifact_blobs(path: Path) -> list[tuple[str, bytes]]:
    if path.suffix == ".apk":
        with zipfile.ZipFile(path) as archive:
            return [
                (member.filename, archive.read(member))
                for member in archive.infolist()
                if not member.is_dir()
            ]
    return [(path.name, path.read_bytes())]


def utf16le(marker: bytes) -> bytes:
    return b"".join(bytes((byte, 0)) for byte in marker)


def check_artifact(path: Path, label: str) -> list[Failure]:
    if not path.is_file():
        try:
            repository_path = path.relative_to(ROOT)
        except ValueError:
            # Explicit production artifacts are permitted outside the source
            # tree.  Never echo an external authority path into CI output.
            return [Failure("artifact-exists", f"missing {label}")]
        return [Failure(
            "artifact-exists", f"missing {label}: {repository_path}"
        )]

    try:
        blobs = artifact_blobs(path)
    except (OSError, RuntimeError, zipfile.BadZipFile):
        return [Failure(
            "artifact-read", f"{label} failed secure inspection"
        )]
    failures: list[Failure] = []
    for member, blob in blobs:
        failures.extend(check_artifact_blob(blob, label, member))
    return failures


def check_artifact_blob(blob: bytes, label: str, member: str) -> list[Failure]:
    failures: list[Failure] = []
    for marker in FORBIDDEN_PRODUCT_TEXT_MARKERS:
        if marker in blob or utf16le(marker) in blob:
            failures.append(Failure(
                "production-artifact-isolation",
                f"{label} contains {marker.decode(errors='replace')!r} "
                f"in {member}",
            ))
    return failures


def check_android_r8_mapping() -> list[Failure]:
    mapping = ROOT / "android/app/build/outputs/mapping/productionRelease/mapping.txt"
    if not mapping.is_file():
        return [Failure(
            "artifact-exists",
            f"missing production R8 mapping: {mapping.relative_to(ROOT)}",
        )]
    raw = mapping.read_bytes()
    failures: list[Failure] = []
    for marker in FORBIDDEN_PRODUCT_TEXT_MARKERS:
        if marker in raw:
            failures.append(Failure(
                "production-artifact-isolation",
                "production R8 mapping contains "
                f"{marker.decode(errors='replace')!r}",
            ))
    return failures


def _trusted_firmware_module_path(name: str) -> Path:
    if name not in TRUSTED_FIRMWARE_MODULES:
        raise ProductionArtifactValidationError(
            "firmware verifier module is outside the authority allowlist"
        )
    try:
        return (FIRMWARE_SCRIPTS / f"{name}.py").resolve(strict=True)
    except OSError as error:
        raise ProductionArtifactValidationError(
            "trusted firmware verifier module is unavailable"
        ) from error


def _validate_firmware_module_origin(name: str, module: object) -> None:
    origin = getattr(module, "__file__", None)
    if not isinstance(origin, str) or not origin:
        raise ProductionArtifactValidationError(
            "firmware verifier module has no trusted origin"
        )
    try:
        observed = Path(origin).resolve(strict=True)
    except OSError as error:
        raise ProductionArtifactValidationError(
            "firmware verifier module origin is unavailable"
        ) from error
    if observed != _trusted_firmware_module_path(name):
        raise ProductionArtifactValidationError(
            "firmware verifier module origin differs from repository authority"
        )


@contextlib.contextmanager
def _trusted_firmware_artifact_authority() -> object:
    """Yield one isolated, origin-checked verifier graph and remove it."""

    # Even a cached object claiming the expected ``__file__`` is rejected:
    # Python would otherwise reuse attacker-controlled code without consulting
    # the trusted path.  Production invokes this consumer in isolated mode, and
    # library callers receive the same fail-closed boundary.
    preexisting = [
        name for name in TRUSTED_FIRMWARE_MODULES if name in sys.modules
    ]
    if preexisting:
        raise ProductionArtifactValidationError(
            "firmware verifier graph was already loaded before authority setup"
        )

    original_sys_path = list(sys.path)
    modules: dict[str, object] = {}
    try:
        scripts = str(FIRMWARE_SCRIPTS.resolve(strict=True))
        sys.path[:] = [scripts] + [
            entry for entry in sys.path if entry != scripts
        ]
        for name in TRUSTED_FIRMWARE_MODULES:
            modules[name] = importlib.import_module(name)
        if set(modules) != set(TRUSTED_FIRMWARE_MODULES):
            raise ProductionArtifactValidationError(
                "firmware verifier graph census differs"
            )
        for name, module in modules.items():
            if sys.modules.get(name) is not module:
                raise ProductionArtifactValidationError(
                    "firmware verifier module cache identity changed"
                )
            _validate_firmware_module_origin(name, module)

        verifier = modules["verify_production_role_triad"]
        layout = modules["check_build_flash_layout"]
        trace = modules["scons_execution_trace_consumer"]
        yield (
            verifier,
            trace._private_directory,
            trace._read_regular,
            dict(layout.PUBLISHED_OUTPUT_LIMITS),
        )
    finally:
        # None of these names existed on entry, so removing the entire exact
        # local graph cannot erase caller-owned modules.  Pop even a replaced
        # entry to avoid leaking a race-injected object into later calls.
        for name in TRUSTED_FIRMWARE_MODULES:
            sys.modules.pop(name, None)
        sys.path[:] = original_sys_path


def _stable_artifact_status(status: os.stat_result) -> tuple[int, ...]:
    return (
        status.st_dev,
        status.st_ino,
        status.st_uid,
        status.st_mode,
        status.st_nlink,
        status.st_size,
        status.st_mtime_ns,
        status.st_ctime_ns,
    )


def _firmware_receipt_binding(
    receipt: dict[str, object], role: str, maximum: int
) -> tuple[str, int]:
    role_record = receipt.get(role)
    if not isinstance(role_record, dict):
        raise ProductionArtifactValidationError(
            "triad receipt lacks a role record"
        )
    outputs = role_record.get("outputArtifacts")
    if not isinstance(outputs, dict):
        raise ProductionArtifactValidationError(
            "triad receipt lacks authenticated output artifacts"
        )
    firmware = outputs.get("firmware.bin")
    if (
        not isinstance(firmware, dict)
        or set(firmware) != {"sha256", "size"}
    ):
        raise ProductionArtifactValidationError(
            "triad receipt lacks an exact firmware binding"
        )
    digest = firmware.get("sha256")
    size = firmware.get("size")
    if (
        not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        or isinstance(size, bool)
        or not isinstance(size, int)
        or size <= 0
        or size > maximum
    ):
        raise ProductionArtifactValidationError(
            "triad receipt firmware binding is malformed"
        )
    return digest, size


def _capture_published_output(
    output: Path,
    label: str,
    private_directory: object,
    read_regular: object,
    limits: dict[str, int],
) -> _PublishedOutputSnapshot:
    root = private_directory(output, f"{label} published output")
    root_status = _stable_artifact_status(root.stat())
    expected_names = set(limits)
    if set(os.listdir(root)) != expected_names:
        raise ProductionArtifactValidationError(
            f"{label} published output census differs"
        )

    statuses: dict[str, tuple[int, ...]] = {}
    receipts: dict[str, dict[str, object]] = {}
    firmware: bytes | None = None
    for name, maximum in sorted(limits.items()):
        blob, status = read_regular(
            root / name,
            f"{label} published artifact {name}",
            maximum,
            private=True,
        )
        statuses[name] = _stable_artifact_status(status)
        receipts[name] = {
            "sha256": hashlib.sha256(blob).hexdigest(),
            "size": len(blob),
        }
        if name == "firmware.bin":
            firmware = blob
    if (
        firmware is None
        or set(statuses) != expected_names
        or set(receipts) != expected_names
    ):
        raise ProductionArtifactValidationError(
            f"{label} published output snapshot is incomplete"
        )

    snapshot = _PublishedOutputSnapshot(
        root=root,
        root_status=root_status,
        file_statuses=statuses,
        artifact_receipts=receipts,
        firmware=firmware,
    )
    _recheck_published_output(
        output,
        label,
        snapshot,
        private_directory,
        expected_names,
    )
    return snapshot


def _recheck_published_output(
    output: Path,
    label: str,
    snapshot: _PublishedOutputSnapshot,
    private_directory: object,
    expected_names: set[str],
) -> None:
    root = private_directory(output, f"{label} published output recheck")
    if (
        root != snapshot.root
        or _stable_artifact_status(root.stat()) != snapshot.root_status
        or set(os.listdir(root)) != expected_names
    ):
        raise ProductionArtifactValidationError(
            f"{label} published output changed while validating"
        )
    for name, expected_status in snapshot.file_statuses.items():
        if _stable_artifact_status((root / name).lstat()) != expected_status:
            raise ProductionArtifactValidationError(
                f"{label} published artifact changed while validating"
            )


def _capture_release_spec(
    path: Path, label: str, read_regular: object
) -> _ReleaseSpecSnapshot:
    value, status = read_regular(
        path,
        f"{label} release spec",
        RELEASE_SPEC_MAX_BYTES,
        private=True,
    )
    return _ReleaseSpecSnapshot(
        value=value,
        status=_stable_artifact_status(status),
        sha256=hashlib.sha256(value).hexdigest(),
    )


def _recheck_release_spec(
    path: Path, label: str, snapshot: _ReleaseSpecSnapshot
) -> None:
    if _stable_artifact_status(path.lstat()) != snapshot.status:
        raise ProductionArtifactValidationError(
            f"{label} release spec changed while validating"
        )


def _bind_role_snapshot_to_receipt(
    receipt: dict[str, object],
    role: str,
    output: _PublishedOutputSnapshot,
    release_spec: _ReleaseSpecSnapshot,
    firmware_maximum: int,
) -> None:
    role_record = receipt.get(role)
    if not isinstance(role_record, dict):
        raise ProductionArtifactValidationError(
            "triad receipt lacks a role record"
        )
    if role_record.get("outputArtifacts") != output.artifact_receipts:
        raise ProductionArtifactValidationError(
            "triad receipt differs from the pre-captured output artifact set"
        )
    if role_record.get("releaseSpecSha256") != release_spec.sha256:
        raise ProductionArtifactValidationError(
            "triad receipt differs from the pre-captured release spec"
        )
    expected_digest, expected_size = _firmware_receipt_binding(
        receipt, role, firmware_maximum
    )
    if (
        len(output.firmware) != expected_size
        or hashlib.sha256(output.firmware).hexdigest() != expected_digest
    ):
        raise ProductionArtifactValidationError(
            "firmware differs from its triad receipt"
        )


def _verify_firmware_blobs_with_authority(
    inputs: ProductionArtifactInputs,
    verifier: object,
    private_directory: object,
    read_regular: object,
    limits: dict[str, int],
) -> list[tuple[str, bytes]]:
    outputs = (
        inputs.role1_output,
        inputs.role2_output,
        inputs.role3_output,
    )
    release_specs = (
        inputs.role1_release_spec,
        inputs.role2_release_spec,
        inputs.role3_release_spec,
    )
    expected_names = set(limits)
    spec_snapshots = tuple(
        _capture_release_spec(
            release_spec, f"Role-{index}", read_regular
        )
        for index, release_spec in enumerate(release_specs, start=1)
    )
    snapshots = tuple(
        _capture_published_output(
            output,
            f"Role-{index}",
            private_directory,
            read_regular,
            limits,
        )
        for index, output in enumerate(outputs, start=1)
    )
    identities = {
        (snapshot.root_status[0], snapshot.root_status[1])
        for snapshot in snapshots
    }
    if len(identities) != 3:
        raise ProductionArtifactValidationError(
            "three isolated production build outputs are required"
        )

    # The triad verifier snapshots and independently validates all three fixed
    # published-output sets.  Suppress its intermediate PASS because this outer
    # gate has not inspected Android or product markers yet.
    with contextlib.redirect_stdout(io.StringIO()):
        expected = verifier.verify_production_role_triad(
            role1_release_spec=inputs.role1_release_spec,
            role1_output=inputs.role1_output,
            role2_release_spec=inputs.role2_release_spec,
            role2_output=inputs.role2_output,
            role3_release_spec=inputs.role3_release_spec,
            role3_output=inputs.role3_output,
        )
        receipt = verifier.verify_production_role_triad_receipt(
            inputs.triad_receipt,
            expected=expected,
        )
    if receipt != expected or not isinstance(receipt, dict):
        raise ProductionArtifactValidationError(
            "published triad receipt differs from the re-derived receipt"
        )

    # Bind every role before scanning any role.  A late Role-3 mismatch cannot
    # leave a partial Role-1/Role-2 artifact acceptance.
    firmware: list[tuple[str, bytes]] = []
    maximum = limits["firmware.bin"]
    for index, (snapshot, spec_snapshot) in enumerate(
        zip(snapshots, spec_snapshots, strict=True), start=1
    ):
        _bind_role_snapshot_to_receipt(
            receipt,
            f"role{index}",
            snapshot,
            spec_snapshot,
            maximum,
        )
        firmware.append((
            f"Role-{index} production firmware", snapshot.firmware
        ))

    # Status checks remain defense in depth around the digest-bound inputs.
    for index, (output, snapshot) in enumerate(
        zip(outputs, snapshots, strict=True), start=1
    ):
        _recheck_published_output(
            output,
            f"Role-{index}",
            snapshot,
            private_directory,
            expected_names,
        )
    for index, (release_spec, spec_snapshot) in enumerate(
        zip(release_specs, spec_snapshots, strict=True), start=1
    ):
        _recheck_release_spec(
            release_spec, f"Role-{index}", spec_snapshot
        )
    return firmware


def _verified_firmware_blobs_in_process(
    inputs: ProductionArtifactInputs,
) -> list[tuple[str, bytes]]:
    """Re-derive the triad, validate its receipt, then bind all firmware."""

    try:
        with _trusted_firmware_artifact_authority() as authority:
            return _verify_firmware_blobs_with_authority(inputs, *authority)
    except (AttributeError, ImportError, OSError, RuntimeError, ValueError) as error:
        raise ProductionArtifactValidationError(
            "explicit three-role production artifacts failed secure validation"
        ) from error


def _artifact_validation_failure() -> list[Failure]:
    return [Failure(
        "production-artifact-triad",
        "explicit Role-1/Role-2/Role-3 artifact set failed secure validation",
    )]


def _check_production_firmware_artifacts_in_process(
    inputs: ProductionArtifactInputs,
) -> list[Failure]:
    try:
        firmware = _verified_firmware_blobs_in_process(inputs)
    except ProductionArtifactValidationError:
        # Paths are caller-controlled and may be outside the repository.  Do
        # not copy exception text (including external paths) into gate output.
        return _artifact_validation_failure()

    failures: list[Failure] = []
    for label, blob in firmware:
        failures.extend(check_artifact_blob(blob, label, "firmware.bin"))
    return failures


def _worker_input_arguments(inputs: ProductionArtifactInputs) -> list[str]:
    return [
        "--role1-release-spec", os.fspath(inputs.role1_release_spec),
        "--role1-output", os.fspath(inputs.role1_output),
        "--role2-release-spec", os.fspath(inputs.role2_release_spec),
        "--role2-output", os.fspath(inputs.role2_output),
        "--role3-release-spec", os.fspath(inputs.role3_release_spec),
        "--role3-output", os.fspath(inputs.role3_output),
        "--triad-receipt", os.fspath(inputs.triad_receipt),
    ]


def _canonical_worker_json(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _worker_result(failures: list[Failure]) -> bytes:
    return _canonical_worker_json({
        "failures": [
            {"check": failure.check, "detail": failure.detail}
            for failure in failures
        ],
        "schema": ARTIFACT_WORKER_SCHEMA,
    })


def _decode_worker_result(value: bytes) -> list[Failure]:
    if not value or len(value) > ARTIFACT_WORKER_MAX_BYTES:
        raise ProductionArtifactValidationError(
            "artifact worker result length is invalid"
        )

    def exact_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, item in pairs:
            if key in result:
                raise ProductionArtifactValidationError(
                    "artifact worker result repeats a key"
                )
            result[key] = item
        return result

    try:
        decoded = json.loads(
            value,
            object_pairs_hook=exact_object,
            parse_constant=lambda _item: (_ for _ in ()).throw(
                ProductionArtifactValidationError(
                    "artifact worker result contains a non-finite number"
                )
            ),
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProductionArtifactValidationError(
            "artifact worker result is not strict JSON"
        ) from error
    if (
        not isinstance(decoded, dict)
        or set(decoded) != {"failures", "schema"}
        or decoded.get("schema") != ARTIFACT_WORKER_SCHEMA
        or _canonical_worker_json(decoded) != value
    ):
        raise ProductionArtifactValidationError(
            "artifact worker result contract differs"
        )
    records = decoded.get("failures")
    if not isinstance(records, list) or len(records) > 64:
        raise ProductionArtifactValidationError(
            "artifact worker failure census is invalid"
        )
    failures: list[Failure] = []
    for record in records:
        if not isinstance(record, dict) or set(record) != {"check", "detail"}:
            raise ProductionArtifactValidationError(
                "artifact worker failure record differs"
            )
        check = record.get("check")
        detail = record.get("detail")
        if (
            check not in {
                "production-artifact-isolation",
                "production-artifact-triad",
            }
            or not isinstance(detail, str)
            or not detail
            or len(detail) > 1024
            or "\n" in detail
            or "\r" in detail
            or "\x00" in detail
        ):
            raise ProductionArtifactValidationError(
                "artifact worker failure value differs"
            )
        failures.append(Failure(check, detail))
    return failures


def check_production_firmware_artifacts(
    inputs: ProductionArtifactInputs,
) -> list[Failure]:
    """Validate firmware in a clean isolated interpreter authority."""

    command = [
        os.path.abspath(sys.executable),
        "-I",
        "-B",
        os.fspath(Path(__file__).resolve(strict=True)),
        "--artifact-worker",
        *_worker_input_arguments(inputs),
    ]
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=300,
        )
        if completed.returncode != 0 or completed.stderr:
            return _artifact_validation_failure()
        return _decode_worker_result(completed.stdout)
    except (
        OSError,
        subprocess.SubprocessError,
        ProductionArtifactValidationError,
    ):
        return _artifact_validation_failure()


def check_required_artifacts(
    inputs: ProductionArtifactInputs,
) -> list[Failure]:
    failures: list[Failure] = []
    failures.extend(check_android_r8_mapping())
    failures.extend(check_artifact(
        ROOT / "android/app/build/outputs/apk/production/release/"
        "app-production-release-unsigned.apk",
        "minified production APK",
    ))
    failures.extend(check_production_firmware_artifacts(inputs))
    return failures


def check_edge_template_state() -> list[Failure]:
    failures: list[Failure] = []
    edge_root = ROOT / "smartthings-edge"
    if not edge_root.exists():
        return [Failure("edge-template", "smartthings-edge directory is missing")]

    templates = [
        path for path in edge_root.rglob("*")
        if path.is_file() and "build" not in path.relative_to(edge_root).parts
    ]
    if templates and not any("__NAMESPACE__" in read_text(path) for path in templates if path.suffix in TEXT_SUFFIXES):
        failures.append(Failure(
            "edge-template",
            "Edge source must retain an explicit namespace template token until owner setup",
        ))

    runtime_templates = [
        path for path in (edge_root / "driver").rglob("*")
        if path.is_file() and path.suffix.lower() in TEXT_SUFFIXES
    ]
    for path in runtime_templates:
        text = read_text(path)
        if re.search(r"verify[_-]?none|verify\s*=\s*[\"']?none", text, re.IGNORECASE):
            failures.append(Failure(
                "edge-tls",
                f"insecure TLS verification in {path.relative_to(ROOT)}",
            ))

    generated = edge_root / "build"
    if generated.exists():
        for path in generated.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            text = read_text(path)
            if "__NAMESPACE__" in text:
                failures.append(Failure(
                    "edge-generated-placeholders",
                    f"unresolved namespace in {path.relative_to(ROOT)}",
                ))
            if re.search(r"verify[_-]?none|verify\s*=\s*[\"']?none", text, re.IGNORECASE):
                failures.append(Failure(
                    "edge-tls",
                    f"insecure TLS verification in {path.relative_to(ROOT)}",
                ))
    return failures


def _artifact_inputs_from_arguments(
    parser: argparse.ArgumentParser,
    arguments: argparse.Namespace,
) -> ProductionArtifactInputs | None:
    option_names = (
        "role1_release_spec",
        "role1_output",
        "role2_release_spec",
        "role2_output",
        "role3_release_spec",
        "role3_output",
        "triad_receipt",
    )
    values = tuple(getattr(arguments, name) for name in option_names)
    if arguments.require_artifacts or arguments.artifact_worker:
        if any(value is None for value in values):
            parser.error(
                "artifact validation requires all three --roleN-release-spec/"
                "--roleN-output pairs and --triad-receipt"
            )
        return ProductionArtifactInputs(
            role1_release_spec=arguments.role1_release_spec,
            role1_output=arguments.role1_output,
            role2_release_spec=arguments.role2_release_spec,
            role2_output=arguments.role2_output,
            role3_release_spec=arguments.role3_release_spec,
            role3_output=arguments.role3_output,
            triad_receipt=arguments.triad_receipt,
        )
    if any(value is not None for value in values):
        parser.error(
            "explicit firmware artifact inputs require --require-artifacts"
        )
    return None


def _nonempty_path(value: str) -> Path:
    if not value:
        raise argparse.ArgumentTypeError("artifact authority path is empty")
    return Path(value)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--require-artifacts",
        action="store_true",
        help=(
            "also require the minified APK and an authenticated isolated "
            "Role-1/Role-2/Role-3 firmware set"
        ),
    )
    parser.add_argument(
        "--artifact-worker",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument("--role1-release-spec", type=_nonempty_path)
    parser.add_argument("--role1-output", type=_nonempty_path)
    parser.add_argument("--role2-release-spec", type=_nonempty_path)
    parser.add_argument("--role2-output", type=_nonempty_path)
    parser.add_argument("--role3-release-spec", type=_nonempty_path)
    parser.add_argument("--role3-output", type=_nonempty_path)
    parser.add_argument("--triad-receipt", type=_nonempty_path)
    arguments = parser.parse_args(argv)
    if arguments.require_artifacts and arguments.artifact_worker:
        parser.error("artifact worker cannot run the outer artifact gate")
    artifact_inputs = _artifact_inputs_from_arguments(parser, arguments)

    if arguments.artifact_worker:
        assert artifact_inputs is not None
        sys.stdout.write(_worker_result(
            _check_production_firmware_artifacts_in_process(artifact_inputs)
        ).decode("ascii"))
        return 0

    failures: list[Failure] = []
    failures.extend(check_no_committed_private_secrets())
    failures.extend(check_no_sensitive_production_logging())
    failures.extend(check_production_source_markers())
    failures.extend(check_edge_template_state())
    if arguments.require_artifacts:
        assert artifact_inputs is not None
        failures.extend(check_required_artifacts(artifact_inputs))

    if failures:
        for failure in failures:
            print(f"[FAIL] {failure.check}: {failure.detail}")
        print(f"RangeLink production artifact checks: FAIL ({len(failures)} findings)")
        return 1

    scope = "sources + artifacts" if arguments.require_artifacts else "sources"
    print(f"RangeLink production artifact checks: PASS ({scope})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
