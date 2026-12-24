#!/usr/bin/env python3
"""Create the canonical local contract consumed by production_scons_phase.py."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import Iterable

from ota_release_common import OtaReleaseError, parse_release_spec
from production_scons_phase import (
    EXACT_CHILD_ENVIRONMENT_KEYS,
    EXACT_COMPONENT_MANAGER_ENVIRONMENT,
    PHASE_SCHEMA,
    PINNED_UPSTREAM_SHA256,
    canonical_json_line,
)


class ContractCreationError(RuntimeError):
    pass


MAX_INPUT_BYTES = 512 * 1024 * 1024


def fail(message: str) -> None:
    raise ContractCreationError(message)


def read_regular(path: Path, label: str, maximum: int = MAX_INPUT_BYTES) -> bytes:
    try:
        before = path.lstat()
    except OSError as error:
        fail(f"{label} cannot be inspected: {error}")
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid not in (0, os.getuid())
        or before.st_nlink != 1
        or stat.S_IMODE(before.st_mode) & 0o022
        or before.st_size < 0
        or before.st_size > maximum
    ):
        fail(f"{label} is not a trusted bounded regular file")
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            fail(f"{label} changed identity while opening")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                fail(f"{label} exceeds its size bound")
        after = os.fstat(descriptor)
        fields = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
        if any(getattr(opened, field) != getattr(after, field) for field in fields):
            fail(f"{label} changed while being read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def canonical_directory(path: Path, label: str, *, private: bool = False) -> Path:
    provided = Path(os.path.abspath(path))
    try:
        lexical = provided.lstat()
        resolved = provided.resolve(strict=True)
        status = resolved.stat()
    except OSError as error:
        fail(f"{label} is unavailable: {error}")
    if (
        provided != resolved
        or stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISDIR(status.st_mode)
        or status.st_uid not in (0, os.getuid())
        or stat.S_IMODE(status.st_mode) & (0o077 if private else 0o022)
    ):
        fail(f"{label} is not a canonical protected directory")
    return resolved


def write_exclusive(path: Path, value: bytes) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        cursor = 0
        while cursor < len(value):
            written = os.write(descriptor, value[cursor:])
            if written <= 0:
                fail("short phase-contract write")
            cursor += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    directory = os.open(
        path.parent,
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def environment_sha256(environment: dict[str, str]) -> str:
    if set(environment) != EXACT_CHILD_ENVIRONMENT_KEYS:
        fail("child environment is not the exact sealed schema")
    digest = hashlib.sha256()
    for key in sorted(environment):
        digest.update(
            key.encode("utf-8")
            + b"\x00"
            + environment[key].encode("utf-8")
            + b"\x00"
        )
    return digest.hexdigest()


def sealed_child_environment(
    child_home: Path, temporary: Path, source_date_epoch: str
) -> dict[str, str]:
    environment = {
        "HOME": str(child_home),
        **EXACT_COMPONENT_MANAGER_ENVIRONMENT,
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/bin:/bin",
        "PYTHONHASHSEED": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "SOURCE_DATE_EPOCH": source_date_epoch,
        "TMPDIR": str(temporary),
        "TZ": "UTC",
    }
    environment_sha256(environment)
    return environment


def decode_canonical_json(path: Path, label: str) -> tuple[dict[str, object], bytes]:
    value = read_regular(path, label)
    try:
        decoded = json.loads(value)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"{label} is not JSON: {error}")
    if not isinstance(decoded, dict):
        fail(f"{label} is not an object")
    canonical_forms = {
        json.dumps(decoded, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        canonical_json_line(decoded),
    }
    if value not in canonical_forms:
        fail(f"{label} is not canonical JSON")
    return decoded, value


def git_source_date_epoch(
    repository: Path, expected_head: str, temporary: Path
) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repository), "show", "-s", "--format=%H%n%ct", expected_head],
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        # macOS /usr/bin/git asks confstr(3) for the per-user temporary
        # directory.  The deliberately minimal environment otherwise makes it
        # emit a warning on stderr, which this evidence boundary correctly
        # rejects.  Bind it to the already private, canonical phase temporary
        # root rather than inheriting caller state or tolerating diagnostics.
        env={
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "TMPDIR": str(temporary),
            "TZ": "UTC",
        },
    )
    if completed.returncode != 0 or len(completed.stdout) > 4096 or completed.stderr:
        fail("git commit-time authority could not be resolved")
    try:
        lines = completed.stdout.decode("ascii", "strict").splitlines()
    except UnicodeError as error:
        fail(f"git commit-time authority is not ASCII: {error}")
    if len(lines) != 2 or lines[0] != expected_head or not lines[1].isdigit():
        fail("git commit-time authority differs from captured HEAD")
    if int(lines[1]) <= 0:
        fail("git commit timestamp is invalid")
    return lines[1]


def no_overlapping_roots(values: Iterable[Path], label: str) -> tuple[Path, ...]:
    roots = tuple(values)
    if not roots or len(roots) != len(set(roots)):
        fail(f"{label} is empty or duplicated")
    for index, left in enumerate(roots):
        for right in roots[index + 1 :]:
            if left == right or left in right.parents or right in left.parents:
                fail(f"{label} contains overlapping roots")
    return roots


def package_root(core: Path, relative: str, label: str) -> Path:
    return canonical_directory(core / relative, label)


def executable_roots(core: Path) -> tuple[Path, ...]:
    lexical = [
        package_root(core, "penv", "PlatformIO Python environment"),
        package_root(core, "packages/tool-cmake", "CMake package"),
        package_root(core, "packages/tool-ninja", "Ninja package"),
        package_root(core, "packages/toolchain-xtensa-esp-elf", "Xtensa toolchain"),
        canonical_directory(Path("/bin"), "system shell executable root"),
        canonical_directory(Path("/usr/bin"), "system executable root"),
    ]
    interpreters = [
        core / "penv/bin/python",
        *sorted((core / "penv").glob(".espidf-*/bin/python"), key=lambda item: os.fsencode(str(item))),
    ]
    if len(interpreters) != 2:
        fail("audited core does not expose exactly two Python interpreter authorities")
    for interpreter in interpreters:
        try:
            resolved_parent = interpreter.resolve(strict=True).parent
        except OSError as error:
            fail(f"Python interpreter authority is unavailable: {error}")
        lexical.append(canonical_directory(resolved_parent, "resolved Python executable root"))
    unique: list[Path] = []
    for root in lexical:
        if any(root == item or root in item.parents for item in unique):
            continue
        unique = [item for item in unique if item not in root.parents]
        unique.append(root)
    return no_overlapping_roots(unique, "executable authority roots")


def immutable_roots(core: Path) -> tuple[Path, ...]:
    relatives = (
        "platforms/espressif32",
        "penv",
        "packages/framework-arduinoespressif32",
        "packages/framework-arduinoespressif32-libs",
        "packages/framework-espidf",
        "packages/tool-cmake",
        "packages/tool-esp-rom-elfs",
        "packages/tool-esptoolpy",
        "packages/tool-ninja",
        "packages/tool-scons",
        "packages/toolchain-xtensa-esp-elf",
    )
    roots = [package_root(core, relative, f"immutable {relative}") for relative in relatives]
    return no_overlapping_roots(roots, "immutable input roots")


def upstream_files(core: Path) -> dict[str, str]:
    scons_candidates = sorted(
        (core / "packages/tool-scons").glob("scons-local-*/SCons"),
        key=lambda item: os.fsencode(str(item)),
    )
    platformio_candidates = sorted(
        (core / "penv").glob("lib/python*/site-packages/platformio"),
        key=lambda item: os.fsencode(str(item)),
    )
    if len(scons_candidates) != 1 or len(platformio_candidates) != 1:
        fail("audited core has an ambiguous SCons or PlatformIO package")
    platform = core / "platforms/espressif32/builder"
    platformio = platformio_candidates[0] / "builder"
    scons = scons_candidates[0]
    result = {
        "espidfAdapter": platform / "frameworks/espidf.py",
        "platformBuilder": platform / "main.py",
        "platformioBuilderMain": platformio / "main.py",
        "platformioHooks": platformio / "tools/piohooks.py",
        "sconsAction": scons / "Action.py",
        "sconsDblite": scons / "dblite.py",
        "sconsEnvironment": scons / "Environment.py",
        "sconsExecutor": scons / "Executor.py",
        "sconsMain": scons / "Script/Main.py",
        "sconsNodeFS": scons / "Node/FS.py",
        "sconsSConsign": scons / "SConsign.py",
    }
    for key, path in result.items():
        value = read_regular(path, f"upstream {key}")
        if hashlib.sha256(value).hexdigest() != PINNED_UPSTREAM_SHA256[key]:
            fail(f"upstream {key} digest differs from the selected builder")
    return {key: str(path) for key, path in result.items()}


def create_contract(args: argparse.Namespace) -> dict[str, object]:
    repository = canonical_directory(args.repository_root, "repository root")
    core = canonical_directory(args.platformio_core_dir, "PlatformIO core")
    project = canonical_directory(args.project_directory, "build project")
    build = canonical_directory(args.build_root, "SCons build root", private=True)
    temporary = canonical_directory(args.temporary_directory, "SCons temporary directory", private=True)
    evidence = canonical_directory(args.evidence_directory, "SCons evidence directory", private=True)
    writable = canonical_directory(args.writable_input_root, "writable input root", private=True)
    child_home = canonical_directory(args.child_home, "SCons child HOME", private=True)
    output_parent = canonical_directory(args.output.parent, "phase contract output parent", private=True)
    if args.output.exists() or output_parent != args.output.parent.resolve(strict=True):
        fail("phase contract output is not a fresh direct child")
    context, context_value = decode_canonical_json(args.build_context, "build context")
    source, source_value = decode_canonical_json(args.source_manifest, "source manifest")
    toolchain, toolchain_value = decode_canonical_json(args.toolchain_manifest, "toolchain manifest")
    del source, toolchain
    invocation = context.get("invocation")
    source_context = context.get("source")
    if (
        not isinstance(invocation, dict)
        or not isinstance(source_context, dict)
        or not isinstance(invocation.get("nonce"), str)
        or len(invocation["nonce"]) != 64
        or any(character not in "0123456789abcdef" for character in invocation["nonce"])
        or not isinstance(source_context.get("gitHead"), str)
    ):
        fail("build context lacks its invocation/source authority")
    if source_context.get("inputManifestSha256") != hashlib.sha256(source_value).hexdigest():
        fail("source manifest digest differs from build context")
    toolchain_context = context.get("toolchain")
    if not isinstance(toolchain_context, dict) or toolchain_context.get(
        "resolvedPackagesSha256"
    ) != hashlib.sha256(toolchain_value).hexdigest():
        fail("toolchain manifest digest differs from build context")
    try:
        spec, spec_sha256 = parse_release_spec(args.release_spec)
    except OtaReleaseError as error:
        fail(str(error))
    source_date_epoch = git_source_date_epoch(
        repository, str(source_context["gitHead"]), temporary
    )
    child_environment = sealed_child_environment(
        child_home, temporary, source_date_epoch
    )
    binding = {
        "buildContextSha256": hashlib.sha256(context_value).hexdigest(),
        "buildEnvironmentSha256": environment_sha256(child_environment),
        "imageRole": spec.image_role,
        "invocationNonce": invocation["nonce"],
        "releaseSpecSha256": spec_sha256,
        "sourceManifestSha256": hashlib.sha256(source_value).hexdigest(),
        "toolchainManifestSha256": hashlib.sha256(toolchain_value).hexdigest(),
    }
    contract = {
        "binding": binding,
        "buildRoot": str(build),
        "childEnvironment": child_environment,
        "evidenceDirectory": str(evidence),
        "executableAuthorityRoots": [str(path) for path in executable_roots(core)],
        "immutableInputRoots": [str(path) for path in immutable_roots(core)],
        "projectDirectory": str(project),
        "schema": PHASE_SCHEMA,
        "temporaryDirectory": str(temporary),
        "upstreamFiles": upstream_files(core),
        "writableInputRoots": [str(writable)],
    }
    write_exclusive(args.output, canonical_json_line(contract))
    return contract


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    for name in (
        "build-context",
        "build-root",
        "child-home",
        "evidence-directory",
        "output",
        "platformio-core-dir",
        "project-directory",
        "release-spec",
        "repository-root",
        "source-manifest",
        "temporary-directory",
        "toolchain-manifest",
        "writable-input-root",
    ):
        result.add_argument(f"--{name}", required=True, type=Path)
    return result


def main() -> int:
    try:
        create_contract(parser().parse_args())
    except ContractCreationError as error:
        print(f"production SCons phase contract: FAIL: {error}", file=sys.stderr)
        return 2
    print("production SCons phase contract: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
